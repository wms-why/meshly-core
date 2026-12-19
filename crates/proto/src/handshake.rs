//! The data-plane handshake, shared by both ends of a tunnel.
//!
//! Every stream that carries tunnel bytes starts with one of two exchanges:
//!
//! | First frame | Meaning                                              |
//! |-------------|------------------------------------------------------|
//! | `AuthHello` | a group consumer; prove the HMAC shared secret       |
//! | `AuthRelay` | the configured **server** relaying public HTTP       |
//!
//! The `AuthRelay` path exists so `https://{uuid}.{base_domain}` needs no
//! secret: the server opens the stream after resolving the uuid, so the only
//! thing to check is that the peer really is the server this client was
//! configured with AND that the service is public (has a `uuid`). A relayed
//! peer never gets to reach a group-only service.
//!
//! Both sides live here on purpose — the provider half ([`server_handshake`]),
//! the consumer half ([`client_hmac_handshake`]) and the server's relay half
//! ([`relay_open_handshake`]) — so the frame order can never drift between
//! implementations. See [`crate::protocol`] for the frame layout and the proof
//! construction.

use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::{RecvStream, SendStream};
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tracing::debug;

use crate::io::{FRAME_READ_TIMEOUT, FrameReadError, ReadAbort, read_frame_bounded, timed_read};
use crate::protocol::{
    AUTH_ERR_BAD_PROOF, AUTH_ERR_RELAY_DENIED, AuthErr, AuthNonce, AuthOk, AuthProof, Frame,
    compute_proof,
};

// ---------------------------------------------------------------------------
// Provider side
// ---------------------------------------------------------------------------

/// Everything a provider handler knows about the service it is serving.
pub struct ServeContext<'a> {
    /// Service name; also the ALPN suffix.
    pub service: &'a str,
    /// Secrets a group consumer may prove, in preference order.
    ///
    /// A service with an explicit `shared_secret` accepts **only** that
    /// secret. Otherwise it accepts the `data_key` of every group it is
    /// exposed to (so a peer in any of those groups can connect with the
    /// group default). An empty list rejects every proof.
    pub accepted_secrets: &'a [Vec<u8>],
    /// The only NodeID allowed to use the `AuthRelay` path, when the control
    /// plane has been resolved.
    pub server_node_id: Option<EndpointId>,
    /// Whether this service carries a public `uuid`. Group-only services
    /// (`[[ssh]]`, or `[[expose]]` without `uuid`) reject `AuthRelay`.
    pub public: bool,
}

/// Outcome of the provider-side handshake.
#[derive(Debug)]
pub enum ServerHandshake {
    /// The peer is authenticated; the raw recv/send halves are ready to be
    /// bridged (TCP), served (HTTP), or otherwise driven.
    Authenticated { recv: RecvStream, send: SendStream },
    /// The peer misbehaved — wrong frame order, a bad HMAC proof, or a
    /// denied relay. The caller should drop the connection. Any `AuthErr`
    /// has already been written to the peer (best effort), so the remote
    /// can tell "rejected" from "vanished" instead of seeing a bare EOF.
    Rejected(&'static str),
}

/// Whether a `AuthRelay` first frame is acceptable for this service.
///
/// Split out so the policy is testable without a live QUIC stream.
pub fn relay_allowed(public: bool, remote: EndpointId, server_node_id: Option<EndpointId>) -> bool {
    public && server_node_id == Some(remote)
}

/// Whether `proof` matches any accepted secret, in constant time.
///
/// Every candidate is evaluated (no early return) and the results are OR-ed,
/// so the number of secrets, and *which* secret matched, cannot be inferred
/// from timing.
pub fn any_secret_matches(
    secrets: &[Vec<u8>],
    service: &str,
    nonce: &[u8; 32],
    proof: &[u8; 32],
) -> bool {
    if secrets.is_empty() {
        return false;
    }
    let mut ok = subtle::Choice::from(0u8);
    for secret in secrets {
        ok |= compute_proof(secret, service, nonce).ct_eq(proof);
    }
    bool::from(ok)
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
    ctx: &ServeContext<'_>,
    remote: EndpointId,
    mut send: SendStream,
    mut recv: RecvStream,
) -> ServerHandshake {
    let service = ctx.service;

    // The peer must write the first frame to unblock our `accept_bi()`
    // (Quinn's bi-stream handshake only progresses once the caller of
    // `open_bi()` writes to its SendStream).
    let first = match read_frame_bounded(&mut recv, FRAME_READ_TIMEOUT, None).await {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(service, err = %e, "failed to read first frame");
            return ServerHandshake::Rejected("failed to read first frame");
        }
    };

    match first {
        Frame::AuthHello => {
            // Group path: unchanged HMAC exchange, service-bound nonce.
        }
        Frame::AuthRelay => {
            if !relay_allowed(ctx.public, remote, ctx.server_node_id) {
                let expected = ctx
                    .server_node_id
                    .map(|id| id.fmt_short().to_string())
                    .unwrap_or_else(|| "-".to_string());
                tracing::warn!(
                    service,
                    remote = %remote.fmt_short(),
                    expected = %expected,
                    public = ctx.public,
                    "rejected AuthRelay: not the configured server, or service is not public"
                );
                let _ = Frame::AuthErr(AuthErr {
                    code: AUTH_ERR_RELAY_DENIED,
                    reason: "relay not allowed for this service".into(),
                })
                .write_to(&mut send)
                .await;
                let _ = send.shutdown().await;
                return ServerHandshake::Rejected("AuthRelay denied");
            }
            if let Err(e) = Frame::AuthOk(AuthOk).write_to(&mut send).await {
                tracing::warn!(service, err = %e, "failed to write AuthOk");
                return ServerHandshake::Rejected("failed to write AuthOk");
            }
            debug!(
                service,
                remote = %remote.fmt_short(),
                "relay auth ok (public service, server NodeID verified)"
            );
            return ServerHandshake::Authenticated { recv, send };
        }
        other => {
            tracing::warn!(service, got = ?other, "expected AuthHello or AuthRelay as first frame");
            return ServerHandshake::Rejected("expected AuthHello or AuthRelay as first frame");
        }
    }

    // Server-issued nonce. Fresh per stream, never reused.
    let mut nonce = [0u8; 32];
    rand::Rng::fill(&mut rand::rngs::OsRng, &mut nonce[..]);
    if let Err(e) = Frame::AuthNonce(AuthNonce { nonce })
        .write_to(&mut send)
        .await
    {
        tracing::warn!(service, err = %e, "failed to write AuthNonce");
        return ServerHandshake::Rejected("failed to write AuthNonce");
    }

    // Client proof.
    let proof = match read_frame_bounded(&mut recv, FRAME_READ_TIMEOUT, None).await {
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

    if !any_secret_matches(ctx.accepted_secrets, service, &nonce, &proof) {
        tracing::warn!(
            service,
            candidates = ctx.accepted_secrets.len(),
            "bad HMAC proof"
        );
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

// ---------------------------------------------------------------------------
// Consumer side
// ---------------------------------------------------------------------------

/// Why a handshake did not complete.
///
/// Typed so callers classify failures (stale provider id, relay policy
/// refusal, plain connectivity) by variant instead of by matching on a
/// formatted message.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    /// The stream failed while a handshake frame was being written or read.
    #[error("handshake i/o failed: {0}")]
    Io(#[source] anyhow::Error),
    /// The peer answered `AuthErr`; it refused us on purpose.
    #[error("peer refused the handshake (code {code}): {reason}")]
    AuthErr { code: u8, reason: String },
    /// The peer sent a frame the handshake does not accept at this point.
    #[error("unexpected frame during handshake: {0}")]
    UnexpectedFrame(String),
    /// The stream died where an `AuthOk` / `AuthErr` was expected.
    ///
    /// The provider (or relay) closes the connection along with a rejection
    /// often enough that an EOF here is treated as a refusal, not a transport
    /// fault.
    #[error("connection lost during handshake: {0}")]
    ConnectionLost(#[source] anyhow::Error),
}

impl HandshakeError {
    /// Wrap a `Frame` error with the step it happened in.
    fn io(step: &'static str, e: crate::protocol::FrameError) -> Self {
        HandshakeError::Io(anyhow::Error::new(e).context(step))
    }

    /// Same, for the step whose failure means the peer went away.
    fn lost(step: &'static str, e: crate::protocol::FrameError) -> Self {
        HandshakeError::ConnectionLost(anyhow::Error::new(e).context(step))
    }
}

/// Map a bounded frame read error to an I/O handshake failure.
fn frame_read_error(step: &'static str, e: FrameReadError) -> HandshakeError {
    match e {
        FrameReadError::Frame(e) => HandshakeError::io(step, e),
        other => HandshakeError::Io(anyhow::Error::new(other).context(step)),
    }
}

/// Map a bounded frame read error on the final reply to `ConnectionLost`.
fn frame_read_error_lost(step: &'static str, e: FrameReadError) -> HandshakeError {
    match e {
        FrameReadError::Frame(e) => HandshakeError::lost(step, e),
        other => HandshakeError::ConnectionLost(anyhow::Error::new(other).context(step)),
    }
}

/// Run the consumer half of the data-plane handshake on a bi-stream that is
/// already open to the provider.
///
/// This is the mirror image of [`server_handshake`]'s `AuthHello` path: hello,
/// nonce, proof, ok. The same stream is used afterwards by the caller, so no
/// unauthenticated stream is ever leaked into the provider's handler.
pub async fn client_hmac_handshake(
    send: &mut SendStream,
    recv: &mut RecvStream,
    service: &str,
    shared_secret: &[u8],
) -> Result<(), HandshakeError> {
    // Quinn's bi-stream handshake only progresses once the caller of
    // `open_bi()` writes to its `SendStream`; the peer cannot observe
    // `accept_bi()` returning until that first write lands. Sending the
    // `AuthHello` frame is what unblocks the provider side before we block
    // waiting for its `AuthNonce` reply.
    Frame::AuthHello
        .write_to(send)
        .await
        .map_err(|e| HandshakeError::io("write AuthHello", e))?;

    let nonce = match read_frame_bounded(recv, FRAME_READ_TIMEOUT, None).await {
        Ok(Frame::AuthNonce(AuthNonce { nonce })) => nonce,
        Ok(Frame::AuthErr(AuthErr { code, reason })) => {
            return Err(HandshakeError::AuthErr { code, reason });
        }
        Ok(other) => {
            return Err(HandshakeError::UnexpectedFrame(format!(
                "expected AuthNonce, got {other:?}"
            )));
        }
        Err(e) => return Err(frame_read_error("read AuthNonce", e)),
    };

    Frame::AuthProof(AuthProof {
        mac: compute_proof(shared_secret, service, &nonce),
    })
    .write_to(send)
    .await
    .map_err(|e| HandshakeError::io("write AuthProof", e))?;

    match read_frame_bounded(recv, FRAME_READ_TIMEOUT, None).await {
        Ok(Frame::AuthOk(AuthOk)) => {
            debug!(service, "client: auth ok");
            Ok(())
        }
        Ok(Frame::AuthErr(AuthErr { code, reason })) => {
            Err(HandshakeError::AuthErr { code, reason })
        }
        Ok(other) => Err(HandshakeError::UnexpectedFrame(format!(
            "expected AuthOk, got {other:?}"
        ))),
        Err(e) => Err(frame_read_error_lost("read AuthOk", e)),
    }
}

// ---------------------------------------------------------------------------
// Server side of a public-HTTP relay
// ---------------------------------------------------------------------------

/// Tell the provider this stream is a server relay and wait for its answer.
///
/// The server has no shared secret: it proves itself purely by being the
/// NodeID the provider was configured with, so the exchange is one frame each
/// way. Bounded by `timeout` because a wedged provider must not hold a public
/// visitor's request open.
pub async fn relay_open_handshake(
    send: &mut SendStream,
    recv: &mut RecvStream,
    timeout: Duration,
) -> Result<(), HandshakeError> {
    // Writing `AuthRelay` is also what unblocks the provider's `accept_bi()`.
    Frame::AuthRelay
        .write_to(send)
        .await
        .map_err(|e| HandshakeError::io("write AuthRelay", e))?;

    let reply = match timed_read(Frame::read_from(recv), timeout, None).await {
        Ok(Ok(frame)) => frame,
        Ok(Err(e)) => return Err(HandshakeError::lost("read AuthOk", e)),
        Err(ReadAbort::Timeout(_)) => {
            return Err(HandshakeError::ConnectionLost(anyhow::anyhow!(
                "provider auth timed out after {timeout:?}"
            )));
        }
        Err(ReadAbort::Cancelled) => {
            return Err(HandshakeError::ConnectionLost(anyhow::anyhow!(
                "provider auth was cancelled"
            )));
        }
    };

    match reply {
        Frame::AuthOk(AuthOk) => {
            debug!("relay: provider accepted AuthRelay");
            Ok(())
        }
        Frame::AuthErr(AuthErr { code, reason }) => Err(HandshakeError::AuthErr { code, reason }),
        other => Err(HandshakeError::UnexpectedFrame(format!(
            "unexpected frame from provider: {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn id() -> EndpointId {
        SecretKey::generate().public()
    }

    #[test]
    fn accepts_any_configured_secret_and_only_those() {
        let nonce = [0x11u8; 32];
        let group_a = b"group-a-data-key".to_vec();
        let group_b = b"group-b-data-key".to_vec();
        let accepted = vec![group_a.clone(), group_b.clone()];

        for secret in [&group_a, &group_b] {
            let proof = compute_proof(secret, "ssh", &nonce);
            assert!(any_secret_matches(&accepted, "ssh", &nonce, &proof));
        }
        let outsider = compute_proof(b"not-a-member", "ssh", &nonce);
        assert!(!any_secret_matches(&accepted, "ssh", &nonce, &outsider));
        // Empty candidate list rejects everything, including a proof made
        // with an empty key.
        let empty_key = compute_proof(b"", "ssh", &nonce);
        assert!(!any_secret_matches(&[], "ssh", &nonce, &empty_key));
        assert!(!any_secret_matches(&[], "ssh", &nonce, &[0u8; 32]));
        // Proofs stay service-bound even with several accepted keys.
        let wrong_service = compute_proof(&group_a, "web", &nonce);
        assert!(!any_secret_matches(
            &accepted,
            "ssh",
            &nonce,
            &wrong_service
        ));
    }

    #[test]
    fn relay_requires_the_configured_server_and_a_public_service() {
        let server = id();
        let other = id();
        assert!(relay_allowed(true, server, Some(server)));
        assert!(
            !relay_allowed(true, other, Some(server)),
            "wrong peer must be denied"
        );
        assert!(
            !relay_allowed(false, server, Some(server)),
            "group-only services must never accept a relayed peer"
        );
        assert!(!relay_allowed(false, other, Some(server)));
        assert!(
            !relay_allowed(true, server, None),
            "an unresolved control plane must never allow relay"
        );
    }
}
