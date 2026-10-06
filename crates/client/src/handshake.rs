//! Data-plane HMAC handshake, shared by every provider-side handler.
//!
//! The handshake itself is protocol, not policy: it is identical for a
//! raw TCP `[[expose]]`, an HTTP `[[static]]` service and an `[[ssh]]`
//! service. Only what happens *after* `AuthOk` differs (bridge to a
//! socket, serve files, ...), so that part stays in the callers.
//!
//! See `common::protocol` for the frame layout and the proof
//! construction, and `consume::dial_direct` for the mirror-image
//! client-side half.

use anyhow::Result;
use iroh::endpoint::{RecvStream, SendStream};
use tokio::io::AsyncWriteExt;
use tracing::debug;

use meshly_core_common::protocol::{
    AUTH_ERR_BAD_PROOF, AuthErr, AuthNonce, AuthOk, AuthProof, Frame, verify_proof,
};

/// Outcome of the provider-side handshake.
#[derive(Debug)]
pub enum ServerHandshake {
    /// The peer proved knowledge of `shared_secret`; the raw
    /// recv/send halves are authenticated and ready to be bridged.
    Authenticated {
        recv: RecvStream,
        send: SendStream,
    },
    /// The peer misbehaved — wrong frame order, or a bad HMAC proof.
    ///
    /// The caller should drop the connection. Any `AuthErr` has
    /// already been written to the peer (best effort), so the remote
    /// can tell "rejected" from "vanished" instead of seeing a bare
    /// EOF.
    Rejected(&'static str),
}

/// Run the provider half of the data-plane handshake on a freshly
/// accepted bi-stream.
///
/// `service` must be the name the service was bound under; the HMAC
/// proof is service-bound, so a proof minted for another service will
/// not verify here even with the right secret.
///
/// On success the caller owns both halves and must either bridge them
/// or drop them.
pub async fn server_handshake(
    service: &str,
    shared_secret: &[u8],
    mut send: SendStream,
    mut recv: RecvStream,
) -> ServerHandshake {
    // The consumer must send `AuthHello` first to unblock our
    // `accept_bi()` (Quinn's bi-stream handshake only progresses once
    // the caller of `open_bi()` writes to its SendStream). We read and
    // discard the marker; anything else is a protocol error.
    match Frame::read_from(&mut recv).await {
        Ok(Frame::AuthHello) => {}
        Ok(other) => {
            tracing::warn!(service, got = ?other, "expected AuthHello as first frame");
            return ServerHandshake::Rejected("expected AuthHello as first frame");
        }
        Err(e) => {
            tracing::warn!(service, err = %e, "failed to read AuthHello");
            return ServerHandshake::Rejected("failed to read AuthHello");
        }
    }

    // Server-issued nonce. Fresh per stream, never reused.
    let mut nonce = [0u8; 32];
    rand::Rng::fill(&mut rand::rngs::OsRng, &mut nonce[..]);
    if let Err(e) = Frame::AuthNonce(AuthNonce { nonce }).write_to(&mut send).await {
        tracing::warn!(service, err = %e, "failed to write AuthNonce");
        return ServerHandshake::Rejected("failed to write AuthNonce");
    }

    // Client proof.
    let proof = match Frame::read_from(&mut recv).await {
        Ok(Frame::AuthProof(AuthProof { mac })) => mac,
        Ok(other) => {
            tracing::warn!(service, got = ?other, "expected AuthProof");
            return ServerHandshake::Rejected("expected AuthProof");
        }
        Err(e) => {
            tracing::warn!(service, err = %e, "failed to read AuthProof");
            return ServerHandshake::Rejected("failed to read AuthProof");
        }
    };

    if !verify_proof(shared_secret, service, &nonce, &proof) {
        tracing::warn!(service, "bad HMAC proof");
        // Send AuthErr so the peer can distinguish bad auth from EOF.
        let _ = Frame::AuthErr(AuthErr {
            code: AUTH_ERR_BAD_PROOF,
            reason: "bad HMAC proof".into(),
        })
        .write_to(&mut send)
        .await;
        let _ = send.shutdown().await;
        return ServerHandshake::Rejected("bad HMAC proof");
    }

    if let Err(e) = Frame::AuthOk(AuthOk).write_to(&mut send).await {
        tracing::warn!(service, err = %e, "failed to write AuthOk");
        return ServerHandshake::Rejected("failed to write AuthOk");
    }
    debug!(service, "auth ok");

    ServerHandshake::Authenticated { recv, send }
}

/// Dial `addr`, failing after `timeout`.
///
/// Shared by every provider handler that bridges to a local backend, so
/// a wedged backend surfaces as a clean error on the tunnel instead of
/// leaking a task that never completes.
pub async fn dial_backend(
    addr: std::net::SocketAddr,
    timeout: std::time::Duration,
) -> Result<tokio::net::TcpStream> {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(anyhow::Error::new(e).context(format!("connect backend {addr}"))),
        Err(_) => Err(anyhow::anyhow!("backend connect to {addr} timed out")),
    }
}
