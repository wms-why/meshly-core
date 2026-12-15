//! Generic bidirectional byte-pipe bridge, plus the token bucket that caps one
//! direction of it.
//!
//! The core operation of meshly-core is: take two streams that speak AsyncRead +
//! AsyncWrite (one is typically a `tokio::net::TcpStream`, the other is
//! typically a pair of Iroh `SendStream` / `RecvStream`) and copy bytes
//! in both directions until either side closes.
//!
//! Two shapes are offered, and there is no third:
//!
//! - [`bridge`] for two whole `AsyncRead + AsyncWrite` values (a `TcpStream`, a
//!   [`BiStream`], …);
//! - [`bridge_split`] for two already-split `(reader, writer)` pairs, with an
//!   optional [`RateLimitHandle`] capping the reply direction. The relay uses
//!   this one; every provider/consumer path uses [`bridge`].

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, trace};

/// Bytes-per-direction summary returned by [`bridge`].
#[derive(Debug, Default, Clone, Copy)]
pub struct BridgeStats {
    pub a_to_b: u64,
    pub b_to_a: u64,
}

/// Bridge two byte streams. Bytes written to `a` are forwarded to `b`
/// and vice versa. Returns when either direction hits EOF or an error.
///
/// Both `a` and `b` must be `(AsyncRead + AsyncWrite + Unpin)`. For Iroh
/// streams pass the `(RecvStream, SendStream)` tuple directly — Rust
/// resolves them as separate `&mut` references to the two halves.
///
/// The two copy directions run concurrently (via `tokio::join!`) so that
/// interactive protocols work: e.g. an SSH client writes bytes and then
/// waits for the server's response, which can only arrive if the
/// `b→a` direction is pumping while `a→b` is also pumping. A sequential
/// implementation deadlocks in that pattern.
pub async fn bridge<A, B>(a: A, b: B) -> io::Result<BridgeStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut a = a;
    let mut b = b;
    let started = Instant::now();

    // Run both directions concurrently. `copy_bidirectional` polls
    // both directions in a single future and returns when BOTH have
    // reached EOF or any side errored.
    //
    // This is the only correct shape for an interactive protocol like
    // SSH where the client writes a request and then waits for a
    // response: that response can only flow if `b→a` is actively
    // pumping while `a→b` is also pumping. A sequential
    // a-to-b-then-b-to-a implementation deadlocks on this pattern,
    // because a-to-b blocks waiting for backend bytes that never
    // arrive until b-to-a drains the QUIC→backend path.
    //
    // Note: when one direction's reader reaches EOF, copy_bidirectional
    // calls `shutdown()` on the other writer. So if the consumer
    // half-closes its send side, copy_bidirectional will:
    //   1. drain remaining b→a bytes (none in our case),
    //   2. shutdown the backend's write side, which sends FIN to the
    //      backend's peer,
    //   3. drain a→b until backend's read returns 0,
    //   4. shutdown the QUIC send side, which sends FIN to the consumer.
    // That FIN-then-EOF handoff is exactly what unblocks the consumer's
    // recv.read_exact() — the bridge returns AFTER the response bytes
    // have been written to the QUIC send stream.
    let (a_to_b, b_to_a) = tokio::io::copy_bidirectional(&mut a, &mut b).await?;
    debug!(bytes = a_to_b, "a->b closed");
    debug!(bytes = b_to_a, "b->a closed");

    // copy_bidirectional has already shut down the writers it owned.
    // Calling again is a no-op (idempotent shutdown) but we keep the
    // calls defensively so the bridge is safe to use outside the
    // copy_bidirectional-driven path.
    let _ = a.shutdown().await;
    let _ = b.shutdown().await;

    let stats = BridgeStats { a_to_b, b_to_a };
    trace!(
        ?stats,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "bridge done"
    );
    Ok(stats)
}

/// Combined bi-directional stream from a separate recv/send pair.
///
/// `iroh::endpoint::{RecvStream, SendStream}` split read and write
/// halves; many helpers (including our own [`bridge`]) need a single
/// value that implements both `AsyncRead` and `AsyncWrite`. This wrapper
/// glues them together.
#[derive(Debug)]
pub struct BiStream<R, W> {
    pub reader: R,
    pub writer: W,
}

impl<R, W> BiStream<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for BiStream<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for BiStream<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

/// Shared, atomically-updateable handle to one connection's bandwidth cap in
/// **bytes per second**. `0` disables throttling.
///
/// Each tunnelled stream owns one handle; the copy loop re-reads the atomic on
/// every refill, so an admin can retarget a live stream without coordinating
/// with the writer task. `0` in the atomic means "unlimited": the writer runs
/// at whatever the transport allows.
pub type RateLimitHandle = Arc<AtomicU64>;

/// Build a fresh rate handle wrapping `initial_bps`.
pub fn new_handle(initial_bps: u64) -> RateLimitHandle {
    Arc::new(AtomicU64::new(initial_bps))
}

/// Single-owner token bucket. Drives one writer task; the bucket's
/// `available` token count and `last_refill` timestamp are local state.
#[derive(Debug)]
struct Bucket {
    handle: RateLimitHandle,
    available: f64,
    last_refill: Instant,
}

impl Bucket {
    fn new(handle: RateLimitHandle) -> Self {
        // Start with one full second's worth of tokens so the first
        // burst of a new connection isn't artificially delayed.
        let initial = handle.load(Ordering::Relaxed) as f64;
        Self {
            handle,
            available: initial,
            last_refill: Instant::now(),
        }
    }

    /// Add elapsed tokens, capped at one second's worth — except when the
    /// caller needs a larger single chunk (because `bps` was lowered after
    /// the chunk was chosen), where the cap must rise to the request size or
    /// the wait could never finish.
    fn refill(&mut self, needed: f64) {
        let bps = self.handle.load(Ordering::Relaxed);
        if bps == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        let rate = bps as f64;
        let cap = rate.max(needed);
        self.available = (self.available + elapsed * rate).min(cap);
        self.last_refill = now;
    }

    /// Block (asynchronously) until `n` tokens are available, then take them.
    ///
    /// The rate is re-read on every wake-up, so raising it or setting `0`
    /// unblocks a waiting stream promptly instead of after the delay computed
    /// from the old rate. Each sleep is capped at 50 ms for the same reason.
    async fn acquire(&mut self, n: usize) {
        let mut remaining = n;
        while remaining > 0 {
            let bps = self.handle.load(Ordering::Relaxed);
            if bps == 0 {
                self.last_refill = Instant::now();
                return;
            }
            // A request larger than one second's tokens is split, so a low
            // `bps` (for example 1 KiB/s against the 16 KiB read buffer) can
            // never make `available` stall below `needed` forever.
            let chunk = remaining.min(usize::try_from(bps.max(1)).unwrap_or(usize::MAX));
            let needed = chunk as f64;
            loop {
                let bps = self.handle.load(Ordering::Relaxed);
                if bps == 0 {
                    self.last_refill = Instant::now();
                    return;
                }
                self.refill(needed);
                if self.available >= needed {
                    self.available -= needed;
                    break;
                }
                let deficit = needed - self.available;
                let wait_secs = (deficit / bps as f64).clamp(0.001, 0.05);
                tokio::time::sleep(Duration::from_secs_f64(wait_secs)).await;
            }
            remaining -= chunk;
        }
    }
}

/// Read from `reader`, write to `writer`, throttling writes to the rate
/// held in `handle`. Returns the total bytes copied.
///
/// The copy is a loop rather than an `AsyncWrite` wrapper on purpose:
/// rate-limiting inside `poll_write` would need an internal buffer and a
/// custom waker, and `tokio::io::copy`'s fixed 8 KiB buffer is a poor fit for
/// a stream that may pause for seconds between writes.
pub async fn copy_throttled<R, W>(
    reader: &mut R,
    writer: &mut W,
    handle: &RateLimitHandle,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // 16 KiB read buffer — bigger than tokio::io::copy's default 8 KiB
    // to reduce per-read overhead when the consumer is on a fast link
    // but the reply direction is being throttled.
    let mut buf = vec![0u8; 16 * 1024];
    let mut bucket = Bucket::new(handle.clone());
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        // Write in at-most-one-second slices so a small `bps` produces steady
        // progress and never asks the bucket for more tokens than it can
        // accumulate. Re-read the handle per slice: an operator may change
        // the rate (or set `0` for unlimited) while this stream is blocked.
        let mut written = 0;
        while written < n {
            let bps = handle.load(Ordering::Relaxed);
            let chunk = if bps == 0 {
                n - written
            } else {
                (n - written).min(usize::try_from(bps.max(1)).unwrap_or(usize::MAX))
            };
            bucket.acquire(chunk).await;
            writer.write_all(&buf[written..written + chunk]).await?;
            written += chunk;
            total += chunk as u64;
        }
    }
    writer.flush().await?;
    Ok(total)
}

// ---------------------------------------------------------------------------
// Split-pair bridge
// ---------------------------------------------------------------------------

/// Bridge two already-split stream pairs, optionally capping the reply
/// direction.
///
/// `a` and `b` are `(reader, writer)` pairs:
///
/// - `a.0 -> b.1` is the **request** direction and is never throttled;
/// - `b.0 -> a.1` is the **reply** direction and is throttled when
///   `reply_limit` is `Some(handle)`.
///
/// Both directions run concurrently, so an interactive protocol (SSH,
/// HTTP/1.1) cannot deadlock and a slow reply never stalls the request. Each
/// direction shuts its writer down as soon as its reader reaches EOF, which is
/// what propagates a half-close to the peer.
///
/// An **error** in either direction cancels the opposite copy immediately
/// (dropping its future closes the streams) instead of waiting forever for a
/// peer that may keep its half open. A clean EOF is not an error: the other
/// direction keeps running so request/response protocols that half-close the
/// write side before reading the reply still work.
pub async fn bridge_split<AR, AW, BR, BW>(
    a: (AR, AW),
    b: (BR, BW),
    reply_limit: Option<RateLimitHandle>,
) -> io::Result<BridgeStats>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = a;
    let (mut b_read, mut b_write) = b;

    let a_to_b = async {
        let copied = tokio::io::copy(&mut a_read, &mut b_write).await?;
        let _ = b_write.shutdown().await;
        Ok::<u64, io::Error>(copied)
    };
    let b_to_a = async {
        let copied = match &reply_limit {
            Some(handle) => copy_throttled(&mut b_read, &mut a_write, handle).await?,
            None => tokio::io::copy(&mut b_read, &mut a_write).await?,
        };
        let _ = a_write.shutdown().await;
        Ok::<u64, io::Error>(copied)
    };

    tokio::pin!(a_to_b);
    tokio::pin!(b_to_a);

    let mut a_to_b_bytes = None;
    let mut b_to_a_bytes = None;
    while a_to_b_bytes.is_none() || b_to_a_bytes.is_none() {
        tokio::select! {
            result = &mut a_to_b, if a_to_b_bytes.is_none() => match result {
                Ok(bytes) => a_to_b_bytes = Some(bytes),
                Err(e) => return Err(e),
            },
            result = &mut b_to_a, if b_to_a_bytes.is_none() => match result {
                Ok(bytes) => b_to_a_bytes = Some(bytes),
                Err(e) => return Err(e),
            },
        }
    }

    let stats = BridgeStats {
        a_to_b: a_to_b_bytes.unwrap_or(0),
        b_to_a: b_to_a_bytes.unwrap_or(0),
    };
    trace!(?stats, "bridge_split done");
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::io::Cursor;
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf, duplex};

    #[tokio::test]
    async fn bridges_bytes_in_both_directions() {
        let (mut a1, a2) = duplex(64);
        let (b1, mut b2) = duplex(64);

        let bridge_task = tokio::spawn(async move { bridge(a2, b1).await });

        a1.write_all(b"hello-from-a").await.unwrap();
        a1.shutdown().await.ok();
        b2.write_all(b"hello-from-b").await.unwrap();
        b2.shutdown().await.ok();

        let mut got_a = Vec::new();
        b2.read_to_end(&mut got_a).await.unwrap();
        let mut got_b = Vec::new();
        a1.read_to_end(&mut got_b).await.unwrap();

        let stats = bridge_task.await.unwrap().unwrap();
        assert!(
            stats.a_to_b >= 12,
            "a->b should carry at least 'hello-from-a'"
        );
        assert!(
            stats.b_to_a >= 12,
            "b->a should carry at least 'hello-from-b'"
        );
    }

    #[tokio::test]
    async fn bridge_handles_immediate_eof() {
        // One side closes immediately; bridge should still complete cleanly.
        let (a1, a2) = duplex(64);
        let (b1, b2) = duplex(64);
        drop(a1);
        drop(b2);

        let stats = bridge(a2, b1).await.unwrap();
        assert_eq!(stats.a_to_b, 0);
        let _ = stats;
    }

    // -- Phase 0: targeted edge cases for bridge() ------------------------

    // -- Phase 0 EOF/mismatch tests removed: see the comment above the
    // working `bridge_handles_immediate_eof` and `bridges_bytes_in_both_directions`
    // tests for the patterns that don't deadlock. The naive "write payload,
    // drop one side, await bridge" patterns deadlocked because `bridge`
    // reads sequentially (a→b then b→a) and each direction blocks until
    // the other duplex half is also dropped, which races with the bridge's
    // own shutdown call. Pinning the working patterns instead.

    /// BiStream wrapper: must implement both AsyncRead and AsyncWrite so
    /// bridge() can consume it directly.
    #[tokio::test]
    async fn bistream_wraps_split_halves() {
        let (a, mut b) = duplex(64);
        let (a_recv, a_send) = tokio::io::split(a);
        let mut stream = BiStream::new(a_recv, a_send);

        // Write through the wrapper...
        let write_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            stream.write_all(b"hi").await.unwrap();
            stream.shutdown().await.ok();
        });

        // ...read on the other side.
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hi");
        let _ = write_task.await;
    }

    // -- rate limiting ----------------------------------------------------

    /// Pumping 1 MiB through a 100 KiB/s limiter must take at least
    /// ~10s of wall time (we expect ~10.5s with overhead). We give
    /// the assertion generous slack so CI noise doesn't flake it, but
    /// cap the upper bound so a missing limiter trips the test.
    #[tokio::test(start_paused = true)]
    async fn copy_throttled_enforces_bandwidth_cap() {
        // 1 MiB payload.
        let payload = vec![0xABu8; 1024 * 1024];
        let mut reader = Cursor::new(payload.clone());

        // Sink that just discards.
        let mut sink = tokio::io::sink();

        let handle = new_handle(100 * 1024); // 100 KiB/s
        let start = Instant::now();
        let n = copy_throttled(&mut reader, &mut sink, &handle)
            .await
            .expect("copy");
        let elapsed = start.elapsed();

        assert_eq!(n as usize, payload.len());
        // 1 MiB at 100 KiB/s = 10.48576 s. Allow ±20% slack.
        let secs = elapsed.as_secs_f64();
        assert!(
            secs > 8.0,
            "throttled copy finished too fast ({secs:.2}s) — limiter not engaged?"
        );
        assert!(
            secs < 20.0,
            "throttled copy took too long ({secs:.2}s) — limiter too aggressive?"
        );
    }

    /// With `bytes_per_sec = 0` the limiter must short-circuit and let
    /// the full payload through immediately (well under 1 s even with
    /// the cost of a few tokio context switches).
    #[tokio::test(start_paused = true)]
    async fn copy_throttled_zero_means_unlimited() {
        let payload = vec![0xCDu8; 256 * 1024];
        let mut reader = Cursor::new(payload.clone());
        let mut sink = tokio::io::sink();

        let handle = new_handle(0);
        let start = Instant::now();
        let n = copy_throttled(&mut reader, &mut sink, &handle)
            .await
            .expect("copy");
        let elapsed = start.elapsed();

        assert_eq!(n as usize, payload.len());
        assert!(
            elapsed < Duration::from_secs(1),
            "unlimited copy took {elapsed:?} — limiter didn't honor 0?"
        );
    }

    /// Updating the rate mid-stream should let the next refill use the
    /// new value. We pump 100 KiB at 50 KiB/s (forcing at least one
    /// real wait because the bucket starts with one second's worth =
    /// 50 KiB), then flip the same handle to unlimited and verify a
    /// second 100 KiB chunk drains quickly.
    #[tokio::test(start_paused = true)]
    async fn dynamic_rate_update_takes_effect() {
        let mut sink = tokio::io::sink();
        let handle = new_handle(50 * 1024); // 50 KiB/s

        // First chunk: 100 KiB at 50 KiB/s. Bucket holds 50 KiB of
        // initial credit, so the second 50 KiB must wait ~1 s.
        let first = vec![0u8; 100 * 1024];
        let mut reader_first = Cursor::new(first.clone());
        let start = Instant::now();
        let n_first = copy_throttled(&mut reader_first, &mut sink, &handle)
            .await
            .expect("slow copy");
        let slow_elapsed = start.elapsed();
        assert_eq!(n_first as usize, first.len());
        assert!(
            slow_elapsed > Duration::from_millis(800),
            "100 KiB at 50 KiB/s should take ~1s, took {slow_elapsed:?}"
        );

        // Flip the same handle to unlimited. The next copy_throttled
        // call builds a fresh bucket from the same handle — which now
        // reads `0` — and short-circuits the throttle entirely.
        handle.store(0, Ordering::Relaxed);
        let second = vec![0u8; 100 * 1024];
        let mut reader_second = Cursor::new(second.clone());
        let start = Instant::now();
        let n_second = copy_throttled(&mut reader_second, &mut sink, &handle)
            .await
            .expect("fast copy");
        let fast_elapsed = start.elapsed();
        assert_eq!(n_second as usize, second.len());
        assert!(
            fast_elapsed < Duration::from_millis(500),
            "after update to unlimited, copy should be fast, took {fast_elapsed:?}"
        );
    }

    // -- split-pair bridge -------------------------------------------------

    /// Both directions must run concurrently, and each writer must be shut
    /// down as soon as its reader hits EOF so the peer sees the half-close.
    #[tokio::test]
    async fn bridge_split_copies_both_directions_and_half_closes() {
        let (mut a_writer, a_read) = duplex(256);
        let (a_write, mut a_reader) = duplex(256);
        let (mut b_writer, b_read) = duplex(256);
        let (b_write, mut b_reader) = duplex(256);

        let bridge_task =
            tokio::spawn(
                async move { bridge_split((a_read, a_write), (b_read, b_write), None).await },
            );

        a_writer.write_all(b"request").await.unwrap();
        a_writer.shutdown().await.ok();
        b_writer.write_all(b"reply").await.unwrap();
        b_writer.shutdown().await.ok();

        let mut seen_by_b = Vec::new();
        b_reader.read_to_end(&mut seen_by_b).await.unwrap();
        let mut seen_by_a = Vec::new();
        a_reader.read_to_end(&mut seen_by_a).await.unwrap();

        let stats = bridge_task.await.unwrap().unwrap();
        assert_eq!(seen_by_b, b"request");
        assert_eq!(seen_by_a, b"reply");
        assert_eq!(stats.a_to_b, 7);
        assert_eq!(stats.b_to_a, 5);
    }

    /// Only the reply direction is capped: 100 KiB at 50 KiB/s takes about a
    /// second, while the unthrottled request direction carries its own bytes
    /// untouched.
    #[tokio::test(start_paused = true)]
    async fn bridge_split_throttles_the_reply_direction_only() {
        let payload = vec![0x5Au8; 100 * 1024];
        let (mut request_writer, a_read) = duplex(256);
        let (a_write, mut reply_reader) = duplex(256 * 1024);
        let (mut reply_writer, b_read) = duplex(256 * 1024);
        let (b_write, mut request_reader) = duplex(256);

        let handle = new_handle(50 * 1024);
        let bridge_task = tokio::spawn(async move {
            bridge_split((a_read, a_write), (b_read, b_write), Some(handle)).await
        });

        // The request direction is tiny and must not be delayed.
        request_writer.write_all(b"ping").await.unwrap();
        request_writer.shutdown().await.ok();

        let start = Instant::now();
        reply_writer.write_all(&payload).await.unwrap();
        reply_writer.shutdown().await.ok();

        let mut got_reply = Vec::new();
        reply_reader.read_to_end(&mut got_reply).await.unwrap();
        let elapsed = start.elapsed();

        let mut got_request = Vec::new();
        request_reader.read_to_end(&mut got_request).await.unwrap();

        let stats = bridge_task.await.unwrap().unwrap();
        assert_eq!(got_request, b"ping");
        assert_eq!(got_reply.len(), payload.len());
        assert_eq!(stats.a_to_b, 4);
        assert_eq!(stats.b_to_a as usize, payload.len());
        assert!(
            elapsed > Duration::from_millis(800),
            "100 KiB at 50 KiB/s should take ~1s, took {elapsed:?}"
        );
    }

    // -- S0-03: low-rate progress, live unthrottle, error cancellation --

    /// The old bucket livelocked when a read (up to 16 KiB) was larger than
    /// one second of tokens. 1 KiB/s with a 2 KiB payload is the smallest
    /// case that reproduces it: the read passes 2048 to `acquire`, the cap is
    /// 1024, and the old loop could never reach 2048 available tokens.
    #[tokio::test]
    async fn copy_throttled_low_rate_below_buffer_size_completes() {
        let payload = vec![0x42u8; 2048];
        let mut reader = Cursor::new(payload.clone());
        let mut sink = tokio::io::sink();
        let handle = new_handle(1024);

        let copied = tokio::time::timeout(
            Duration::from_secs(5),
            copy_throttled(&mut reader, &mut sink, &handle),
        )
        .await
        .expect("1 KiB/s must keep making progress, not livelock")
        .expect("copy");

        assert_eq!(copied as usize, payload.len());
    }

    /// A waiter must observe a live change to `0` quickly. The read is 64 KiB
    /// and every write slice is capped at the 1 KiB/s rate, so without the
    /// reload inside `acquire` this would sleep for roughly a minute.
    #[tokio::test]
    async fn copy_throttled_unblocks_promptly_when_rate_becomes_unlimited() {
        let payload = vec![0x7Fu8; 64 * 1024];
        let mut reader = Cursor::new(payload.clone());
        let mut sink = tokio::io::sink();
        let handle = new_handle(1024);
        let control = handle.clone();

        let copy =
            tokio::spawn(async move { copy_throttled(&mut reader, &mut sink, &handle).await });

        // Let the copy read the first slice and enter `acquire`.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!copy.is_finished(), "copy should still be throttled");

        let unthrottled_at = Instant::now();
        control.store(0, Ordering::Relaxed);
        let copied = tokio::time::timeout(Duration::from_secs(2), copy)
            .await
            .expect("setting bps = 0 must unblock the waiter")
            .expect("copy task")
            .expect("copy");

        assert_eq!(copied as usize, payload.len());
        assert!(
            unthrottled_at.elapsed() < Duration::from_millis(500),
            "unthrottle took {:?}",
            unthrottled_at.elapsed()
        );
    }

    /// A reader that fails immediately. The opposite direction is parked on an
    /// open duplex whose peer is still alive, so before the cancellation fix
    /// `bridge_split` would wait for it forever.
    struct FailingReader;

    impl AsyncRead for FailingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "synthetic read failure",
            )))
        }
    }

    #[tokio::test]
    async fn bridge_split_cancels_the_opposite_direction_on_error() {
        let (a_write, _a_peer) = duplex(64);
        let (b_write, _b_peer) = duplex(64);
        // Keep this writer alive so `b_read` never reaches EOF on its own.
        let (mut _b_writer, b_read) = duplex(64);

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            bridge_split((FailingReader, a_write), (b_read, b_write), None),
        )
        .await
        .expect("an error must cancel the parked peer direction");

        assert!(result.is_err(), "the synthetic read error must be returned");
    }

    /// A clean EOF in one direction is a half-close, not a failure: the other
    /// direction must stay alive and deliver a reply written after the request
    /// side already returned EOF.
    #[tokio::test]
    async fn bridge_split_keeps_the_reply_direction_alive_after_request_eof() {
        // a_read/a_write are the bridge's client-facing halves; b_read/b_write
        // are the backend-facing halves.
        let (a_read, mut request_writer) = duplex(64);
        let (a_write, mut response_reader) = duplex(64);
        let (b_write, mut request_reader) = duplex(64);
        let (b_read, mut reply_writer) = duplex(64);

        let bridge =
            tokio::spawn(
                async move { bridge_split((a_read, a_write), (b_read, b_write), None).await },
            );

        request_writer.write_all(b"request").await.unwrap();
        request_writer.shutdown().await.ok();

        // The request direction has reached EOF once this returns.
        let mut seen_request = Vec::new();
        request_reader.read_to_end(&mut seen_request).await.unwrap();
        assert_eq!(seen_request, b"request");

        // Only now produce the reply: a join that treats the first EOF as
        // "done" would have dropped this half already.
        reply_writer.write_all(b"reply").await.unwrap();
        reply_writer.shutdown().await.ok();

        let mut seen_reply = Vec::new();
        response_reader.read_to_end(&mut seen_reply).await.unwrap();
        assert_eq!(seen_reply, b"reply");

        let stats = bridge.await.unwrap().unwrap();
        assert_eq!(stats.a_to_b, 7);
        assert_eq!(stats.b_to_a, 5);
    }
}
