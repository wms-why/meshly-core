//! Provider-side helpers shared by the tunnel handlers.
//!
//! Every handler that bridges an authenticated stream to a local backend
//! (TCP, `sshd`, static HTTP) goes through [`dial_backend`] so a wedged
//! backend surfaces as a clean error on the tunnel instead of leaking a task
//! that never completes.
//!
//! [`accept_streams`] is the shared accept loop: one QUIC connection can
//! carry many bi-streams, and the server pools provider connections (see
//! `meshly_core_server::pool`). A provider therefore serves every stream of a
//! connection independently, and one failed stream never closes the others.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::sync::{RwLock, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, warn};

/// Upper bound on streams served concurrently per QUIC connection.
///
/// The limit is both a memory guard and real backpressure: the permit is
/// acquired *before* `accept_bi()`, so a provider that is saturated stops
/// accepting new streams instead of spawning unbounded tasks and buffering
/// the unread stream state.
pub const MAX_STREAMS_PER_CONN: usize = 128;

/// Shared, updatable set of HMAC secrets a provider accepts.
///
/// The engine mounts each provider handler once at startup, but the secrets
/// can change at runtime (hot login adding the account `data_key` from an
/// `akid` claim, logout dropping it again). Handlers take a snapshot before
/// every handshake, so the read lock is never held across the handshake
/// await, and the engine updates the handle in place without rebuilding the
/// router.
#[derive(Clone, Default)]
pub struct AcceptedSecrets(Arc<RwLock<Vec<Vec<u8>>>>);

impl AcceptedSecrets {
    pub fn new(secrets: Vec<Vec<u8>>) -> Self {
        Self(Arc::new(RwLock::new(secrets)))
    }

    /// Clone the current secret list. The lock guard is released before the
    /// return value is handed back.
    pub async fn snapshot(&self) -> Vec<Vec<u8>> {
        self.0.read().await.clone()
    }

    /// Replace the accepted secrets (hot login / logout refresh).
    pub async fn replace(&self, secrets: Vec<Vec<u8>>) {
        *self.0.write().await = secrets;
    }
}

impl From<Vec<Vec<u8>>> for AcceptedSecrets {
    fn from(secrets: Vec<Vec<u8>>) -> Self {
        Self::new(secrets)
    }
}

impl std::fmt::Debug for AcceptedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AcceptedSecrets(<redacted>)")
    }
}

/// Dial `addr`, failing after `timeout`.
pub async fn dial_backend(addr: SocketAddr, timeout: Duration) -> Result<tokio::net::TcpStream> {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(anyhow::Error::new(e).context(format!("connect backend {addr}"))),
        Err(_) => Err(anyhow::anyhow!("backend connect to {addr} timed out")),
    }
}

/// Serve every bi-stream a peer opens on `conn`.
///
/// `handler` runs once per stream; each invocation owns its own halves and
/// is expected to run the data-plane handshake on them. A stream that fails
/// is logged and dropped — it must never tear down `conn`, because that
/// connection is shared with every other stream (and, when the server pools
/// connections, with every other consumer of this service).
///
/// The loop exits when the peer stops opening streams (connection closed /
/// reset), drains the streams still in flight, and returns `Ok(())`.
pub async fn accept_streams<F, Fut>(conn: Connection, service: &str, handler: F) -> Result<()>
where
    F: Fn(Connection, SendStream, RecvStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(MAX_STREAMS_PER_CONN));
    let handler = Arc::new(handler);
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        // Reap finished streams every iteration: a pooled connection lives for
        // minutes, so leaking completed handles would grow without bound.
        while tasks.try_join_next().is_some() {}

        // Acquire before accepting: at the cap we stop taking new streams
        // (real backpressure) instead of spawning tasks without bound. Racing
        // the connection's close keeps a saturated loop from waiting forever
        // on permits held by streams that will never finish.
        let permit = tokio::select! {
            permit = permits.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                // Only reachable if the semaphore is closed, which we never do.
                Err(_) => break,
            },
            _ = conn.closed() => {
                debug!(service, "provider: connection closed while saturated; draining streams");
                break;
            }
        };

        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(e) => {
                debug!(service, err = %e, "provider: accept_bi ended; draining streams");
                break;
            }
        };

        let conn = conn.clone();
        let handler = handler.clone();
        let service = service.to_string();
        tasks.spawn(async move {
            // Held for the stream's lifetime; dropping it frees a slot for
            // the next `accept_bi()`.
            let _permit = permit;
            if let Err(e) = handler(conn, send, recv).await {
                warn!(service, err = %e, "provider: stream ended with error; keeping the connection");
            }
        });
    }

    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listener that accepts: the dial must return a connected stream.
    #[tokio::test]
    async fn dials_a_listening_backend() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.is_ok() });

        let stream = dial_backend(addr, Duration::from_secs(5)).await.unwrap();
        assert!(accept.await.unwrap());
        drop(stream);
    }

    /// Nothing listening: the dial must fail rather than hang.
    #[tokio::test]
    async fn reports_a_closed_backend() {
        // Bind, then drop, so the port is free but nobody listens on it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        // Either a refusal (fast) or a timeout on a filtered port; both are
        // errors, and neither may escape as a stream.
        let err = dial_backend(addr, Duration::from_millis(250))
            .await
            .expect_err("connecting to a closed backend must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("connect backend") || msg.contains("timed out"),
            "unexpected error text: {msg:?}"
        );
    }
}
