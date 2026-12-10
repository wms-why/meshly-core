//! Provider-side helpers shared by the tunnel handlers.
//!
//! Every handler that bridges an authenticated stream to a local backend
//! (TCP, `sshd`, static HTTP) goes through [`dial_backend`] so a wedged
//! backend surfaces as a clean error on the tunnel instead of leaking a task
//! that never completes.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;

/// Dial `addr`, failing after `timeout`.
pub async fn dial_backend(addr: SocketAddr, timeout: Duration) -> Result<tokio::net::TcpStream> {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(anyhow::Error::new(e).context(format!("connect backend {addr}"))),
        Err(_) => Err(anyhow::anyhow!("backend connect to {addr} timed out")),
    }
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
