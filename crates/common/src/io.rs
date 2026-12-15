//! Bounded reads for untrusted streams.
//!
//! Every server-side read from a socket or QUIC stream goes through this
//! module: one deadline (a slow peer must not pin a task forever) and one
//! cancellation token (an admin kick must abort even a blocked read). The
//! same deadline helper backs streaming uploads and responses so a body that
//! stops producing frames is aborted instead of waiting out the whole request
//! wall clock.

use std::future::Future;
use std::pin::Pin;
use std::task::Context;
use std::time::Duration;

use tokio::io::AsyncRead;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::CancellationToken;

use crate::protocol::{Frame, FrameError};

/// Default budget for one protocol frame on an untrusted stream.
pub const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Why a bounded read did not produce a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReadAbort {
    /// No result arrived before the deadline.
    #[error("read timed out after {0:?}")]
    Timeout(Duration),
    /// The owning session or listener was cancelled.
    #[error("read cancelled")]
    Cancelled,
}

/// Run `future` under a deadline and an optional cancellation token.
///
/// Cancellation is checked first (`biased`): a kicked session must stop even
/// if a timeout and the token fire together.
pub async fn timed_read<F: Future>(
    future: F,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<F::Output, ReadAbort> {
    let deadline = async { tokio::time::timeout(timeout, future).await };
    match cancel {
        Some(cancel) => tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ReadAbort::Cancelled),
            result = deadline => match result {
                Ok(value) => Ok(value),
                Err(_) => Err(ReadAbort::Timeout(timeout)),
            },
        },
        None => match deadline.await {
            Ok(value) => Ok(value),
            Err(_) => Err(ReadAbort::Timeout(timeout)),
        },
    }
}

/// Why a bounded frame read failed.
#[derive(Debug, thiserror::Error)]
pub enum FrameReadError {
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    #[error("read cancelled")]
    Cancelled,
    #[error(transparent)]
    Frame(#[from] FrameError),
}

/// Read one frame with a deadline and cancellation, the single primitive for
/// control, relay, admin and handshake frames.
pub async fn read_frame_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<Frame, FrameReadError> {
    let read = Frame::read_from(reader);
    match timed_read(read, timeout, cancel).await {
        Ok(Ok(frame)) => Ok(frame),
        Ok(Err(e)) => Err(FrameReadError::Frame(e)),
        Err(ReadAbort::Timeout(_)) => Err(FrameReadError::Timeout(timeout)),
        Err(ReadAbort::Cancelled) => Err(FrameReadError::Cancelled),
    }
}

/// Idle and total deadlines for a streaming body.
///
/// `poll_total` is checked before every frame; `poll_idle` only while the
/// body is waiting for the next frame. Every successful frame resets the idle
/// clock.
pub struct BodyDeadlines {
    idle: Duration,
    idle_sleep: Pin<Box<Sleep>>,
    total_sleep: Pin<Box<Sleep>>,
}

impl BodyDeadlines {
    pub fn new(idle: Duration, total: Duration) -> Self {
        let now = Instant::now();
        Self {
            idle,
            idle_sleep: Box::pin(tokio::time::sleep_until(now + idle)),
            total_sleep: Box::pin(tokio::time::sleep_until(now + total)),
        }
    }

    /// Whether the total body deadline has expired.
    pub fn poll_total(&mut self, cx: &mut Context<'_>) -> bool {
        self.total_sleep.as_mut().poll(cx).is_ready()
    }

    /// Whether the stream has been idle for longer than the idle budget.
    pub fn poll_idle(&mut self, cx: &mut Context<'_>) -> bool {
        self.idle_sleep.as_mut().poll(cx).is_ready()
    }

    /// Restart the idle clock after a frame arrived.
    pub fn reset_idle(&mut self) {
        self.idle_sleep.as_mut().reset(Instant::now() + self.idle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// A reader that never produces a byte.
    struct Never;

    impl AsyncRead for Never {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_frame_read_times_out() {
        let mut reader = Never;
        let err = read_frame_bounded(&mut reader, Duration::from_secs(15), None)
            .await
            .expect_err("a silent peer must not hold the read forever");
        assert!(matches!(err, FrameReadError::Timeout(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn a_cancelled_frame_read_returns_promptly() {
        let mut reader = Never;
        let cancel = CancellationToken::new();
        cancel.cancel();
        let err = read_frame_bounded(&mut reader, Duration::from_secs(3600), Some(&cancel))
            .await
            .expect_err("cancellation must win over the read deadline");
        assert!(matches!(err, FrameReadError::Cancelled), "got {err:?}");
    }

    #[tokio::test]
    async fn a_complete_frame_is_returned() {
        let mut bytes = Vec::new();
        Frame::AuthHello.write_to(&mut bytes).await.unwrap();
        let mut reader = bytes.as_slice();
        let frame = read_frame_bounded(&mut reader, FRAME_READ_TIMEOUT, None)
            .await
            .unwrap();
        assert!(matches!(frame, Frame::AuthHello));
    }

    #[tokio::test(start_paused = true)]
    async fn body_deadlines_fire_idle_and_total_independently() {
        let idle = Duration::from_secs(5);
        let total = Duration::from_secs(60);
        let mut deadlines = BodyDeadlines::new(idle, total);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(!deadlines.poll_idle(&mut cx));
        assert!(!deadlines.poll_total(&mut cx));
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(deadlines.poll_idle(&mut cx));
        assert!(!deadlines.poll_total(&mut cx));
        deadlines.reset_idle();
        assert!(!deadlines.poll_idle(&mut cx));
        tokio::time::advance(Duration::from_secs(55)).await;
        assert!(deadlines.poll_total(&mut cx));
    }
}
