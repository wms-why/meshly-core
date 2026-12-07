//! Data-plane handshake, shared by every provider-side handler.
//!
//! Two first frames are accepted on a fresh bi-stream:
//!
//! | First frame | Meaning                                              |
//! |-------------|------------------------------------------------------|
//! | `AuthHello` | a group consumer; prove the HMAC shared secret       |
//! | `AuthRelay` | the configured **server** relaying public HTTP       |
//!
//! The second path exists so `https://{uuid}.{base_domain}` needs no secret:
//! the server opens the stream after resolving the uuid, so the only thing to
//! check is that the peer really is the server this client was configured
//! with AND that the service is public (has a `uuid`). A relayed peer never
//! gets to reach a group-only service.
//!
//! See `common::protocol` for the frame layout and the proof construction,
//! and `consume::dial_direct` for the mirror-image client-side half.

use anyhow::Result;
use iroh::EndpointId;
use iroh::endpoint::{RecvStream, SendStream};
use tokio::io::AsyncWriteExt;
use tracing::debug;

use subtle::ConstantTimeEq;

use meshly_core_common::protocol::{
    AUTH_ERR_BAD_PROOF, AUTH_ERR_RELAY_DENIED, AuthErr, AuthNonce, AuthOk, AuthProof, Frame,
    compute_proof,
};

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
    /// The only NodeID allowed to use the `AuthRelay` path.
    pub server_node_id: EndpointId,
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
pub fn relay_allowed(public: bool, remote: EndpointId, server_node_id: EndpointId) -> bool {
    public && remote == server_node_id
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
    let first = match Frame::read_from(&mut recv).await {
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
                tracing::warn!(
                    service,
                    remote = %remote.fmt_short(),
                    expected = %ctx.server_node_id.fmt_short(),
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
        assert!(relay_allowed(true, server, server));
        assert!(
            !relay_allowed(true, other, server),
            "wrong peer must be denied"
        );
        assert!(
            !relay_allowed(false, server, server),
            "group-only services must never accept a relayed peer"
        );
        assert!(!relay_allowed(false, other, server));
    }
}
