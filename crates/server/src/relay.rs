//! Relay protocol handler (ALPN `meshly-core/data`).
//!
//! Wire format on this ALPN:
//!
//! 1. Consumer opens a bi-stream.
//! 2. Consumer writes a single `Frame::DataOpen { target_service,
//!    target_provider, consumer_node_id, proof: [0u8; 32] }`.
//!    (proof is unused in v1.)
//! 3. Server checks:
//!    - target_service is registered and target_provider matches.
//!    - `consumer_node_id` parses to an EndpointID and matches
//!      `Connection::remote_id()`. A mismatch is treated as a protocol
//!      violation (likely a buggy or malicious client trying to claim
//!      someone else's NodeID to inherit their rate-override bucket).
//! 4. Server looks the consumer up in
//!    [`ServerState::lookup_relay_rate_override`]. The hit (or the
//!    configured default) becomes the initial cap for this connection.
//! 5. Server dials the provider on ALPN `meshly-core/<target_service>` and
//!    opens a bi-stream.
//! 6. Server performs a bidirectional byte relay between the two
//!    bi-streams, throttling the **reply** direction
//!    (provider → consumer) according to
//!    [`meshly_core_common::tunnel::RateLimitHandle`].

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointId};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use meshly_core_common::identity::canonical_node_id;
use meshly_core_common::io::{FRAME_READ_TIMEOUT, read_frame_bounded};
use meshly_core_common::parse_endpoint_id;
use meshly_core_common::policy::{Decision, DenyReason};
use meshly_core_common::protocol::{AUTH_ERR_QUOTA_EXCEEDED, AuthErr, Frame};
use meshly_core_common::tunnel::{RateLimitHandle, bridge_split, new_handle};

use crate::audit::{AuditLog, DenialEntry};
use crate::policy::{Action, PolicyEngine, deny_reason_to_auth_code};
use crate::pool::ProviderConnPool;
use crate::registry::ServerState;

/// Upper bound on dialing the provider and opening one bi-stream on it.
///
/// A relayed consumer must not be held hostage by a wedged provider: the
/// tunnel fails and the consumer retries through its normal reconnect path.
pub const RELAY_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Protocol handler for the data-plane relay.
#[derive(Debug, Clone)]
pub struct RelayHandler {
    pub endpoint: Endpoint,
    pub state: Arc<ServerState>,
    /// Default reply-bandwidth cap applied to every new relay
    /// connection. Each spawned relay task clones this into its own
    /// per-connection `RateLimitHandle`, which the writer reads on
    /// every refill — so flipping this at runtime affects only
    /// connections that haven't started yet; use
    /// [`ServerState::update_relay_rate`] to retarget an in-flight one.
    ///
    /// `None` means rate limiting is **off** at the master-switch level
    /// (the `relay.enabled` config knob is `false`). In that state the
    /// relay forwards all reply bytes as fast as QUIC allows and the
    /// per-connection rate handle is never allocated.
    pub default_reply_bps: Option<RateLimitHandle>,
    /// Gate 3: `relay` capability + the reply-bandwidth ceiling.
    pub policy: Arc<PolicyEngine>,
    /// Denial counters for `--status` / the admin snapshot.
    pub audit: Arc<AuditLog>,
    /// Shared server → provider connection pool. Must be the same `Arc` the
    /// registry holds (see [`ServerState::set_conn_pool`]) so eviction on
    /// session drop also flushes the connections this handler uses.
    pub pool: Arc<ProviderConnPool>,
}

impl RelayHandler {
    /// Build a relay handler with its own pool — convenient for tests and for
    /// embedders that do not share a pool with the HTTP ingress.
    pub fn new(
        endpoint: Endpoint,
        state: Arc<ServerState>,
        default_reply_bps: Option<RateLimitHandle>,
        policy: Arc<PolicyEngine>,
        audit: Arc<AuditLog>,
    ) -> Self {
        let pool = Arc::new(ProviderConnPool::new(endpoint.clone()));
        Self {
            endpoint,
            state,
            default_reply_bps,
            policy,
            audit,
            pool,
        }
    }
}

impl ProtocolHandler for RelayHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let remote = conn.remote_id();
        let remote_str = remote.fmt_short().to_string();
        debug!(remote = %remote_str, "data relay: connection accepted");

        match self.accept_loop(conn, remote).await {
            Ok(()) => Ok(()),
            Err(e) => {
                let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();
                Err(AcceptError::from_boxed(boxed))
            }
        }
    }

    async fn shutdown(&self) {}
}

impl RelayHandler {
    async fn accept_loop(&self, conn: Connection, remote: EndpointId) -> anyhow::Result<()> {
        let remote_str = remote.fmt_short().to_string();
        loop {
            let (mut consumer_send, mut consumer_recv) = match conn.accept_bi().await {
                Ok(p) => p,
                Err(e) => {
                    debug!(remote = %remote_str, err = %e,
                        "relay accept_bi ended; closing relay loop");
                    return Ok(());
                }
            };

            let frame = match read_frame_bounded(&mut consumer_recv, FRAME_READ_TIMEOUT, None).await
            {
                Ok(f) => f,
                Err(e) => {
                    warn!(remote = %remote_str, err = %e,
                        "relay: failed to read DataOpen");
                    let _ = consumer_send.shutdown().await;
                    continue;
                }
            };

            let (target_service, target_provider_str, consumer_node_id_str) = match frame {
                Frame::DataOpen {
                    target_service,
                    target_provider,
                    consumer_node_id,
                    ..
                } => (target_service, target_provider, consumer_node_id),
                other => {
                    warn!(remote = %remote_str, got = ?other,
                        "relay: expected DataOpen, got something else");
                    let _ = consumer_send.shutdown().await;
                    continue;
                }
            };

            let target_provider = match parse_endpoint_id(&target_provider_str) {
                Some(id) => id,
                None => {
                    warn!(remote = %remote_str, target = %target_provider_str,
                        "relay: malformed target provider id");
                    let _ = consumer_send.shutdown().await;
                    continue;
                }
            };

            // The consumer MUST declare itself, and the declared NodeID
            // MUST match the QUIC connection peer. A mismatch is the
            // strongest signal we have that someone is trying to ride
            // another consumer's rate bucket (or the client is buggy).
            let consumer_node_id = match parse_endpoint_id(&consumer_node_id_str) {
                Some(id) => id,
                None => {
                    warn!(remote = %remote_str, claimed = %consumer_node_id_str,
                        "relay: malformed consumer_node_id in DataOpen");
                    let _ = consumer_send.shutdown().await;
                    continue;
                }
            };
            if consumer_node_id != remote {
                warn!(
                    remote = %remote_str,
                    claimed = %consumer_node_id.fmt_short(),
                    "relay: consumer_node_id does not match connection peer; \
                     refusing to attribute this stream to the claimed NodeID"
                );
                let _ = consumer_send.shutdown().await;
                continue;
            }

            // Exposure is not bound to a group (decision G1): the consumer
            // needs a live session in any group, and the requested provider
            // must own a live service with this name in any group. The
            // returned group identity is the consumer's session group, which
            // owns the relay policy gate (capabilities/auth/cancellation).
            let group_id = match self.state.verify_relay_target(
                consumer_node_id,
                target_provider,
                &target_service,
            ) {
                Some(group_id) => {
                    debug!(
                        remote = %remote_str, service = %target_service,
                        consumer_scope = %self.state.registry.scope_key_prefix_for_group(&group_id),
                        "relay: target verified"
                    );
                    group_id
                }
                None => {
                    warn!(
                        remote = %remote_str, service = %target_service,
                        requested = %target_provider.fmt_short(),
                        "relay: rejected; consumer has no session or provider owns no such service"
                    );
                    let _ = consumer_send.shutdown().await;
                    continue;
                }
            };

            // Gate 3: `relay` capability. Denying this must NOT touch the
            // consumer's control session — only this tunnel is refused.
            let caps = self
                .state
                .session_caps(&group_id, consumer_node_id)
                .unwrap_or_default();
            let auth = self.state.session_auth(&group_id, consumer_node_id);
            let token_revoked = auth
                .as_ref()
                .is_some_and(|a| self.state.is_token_revoked(a.jti.as_str()));
            let audit_scope = self
                .state
                .registry
                .credential_for_group(&group_id)
                .map(|credential| credential.as_str().to_string())
                .unwrap_or_else(|| group_id.as_str().to_string());
            if let Decision::Deny(reason) = self.policy.authorize(Action::Relay {
                node: consumer_node_id,
                group_id: &group_id,
                caps: &caps,
                auth: auth.as_ref(),
                token_revoked,
            }) {
                let node = canonical_node_id(&consumer_node_id);
                self.audit.record_denial(
                    DenialEntry::new("relay_denied", reason)
                        .node(&node)
                        .scope(&audit_scope)
                        .detail("relay not permitted by server policy"),
                );
                warn!(
                    remote = %remote_str, service = %target_service, %reason,
                    "relay: denied by policy"
                );
                // The connection stays open in this loop, so the frame is
                // delivered cleanly before the stream shuts down.
                let reason_text = match reason {
                    meshly_core_common::policy::DenyReason::NotAuthenticated => "sign-in required",
                    meshly_core_common::policy::DenyReason::NotEntitled => {
                        "account plan does not entitle this capability"
                    }
                    _ => "relay not permitted by server policy",
                };
                let _ = Frame::AuthErr(AuthErr {
                    code: deny_reason_to_auth_code(reason),
                    reason: reason_text.into(),
                })
                .write_to(&mut consumer_send)
                .await;
                let _ = consumer_send.shutdown().await;
                continue;
            }
            let provider = target_provider;

            // The relay task lives past this connection loop, so it needs the
            // consumer session's cancellation token: `kick_node`, revocation
            // and token expiry cancel that token, and the task must drop the
            // tunnel even while it is blocked dialing or bridging.
            let Some(cancel) = self
                .state
                .group_by_id(&group_id)
                .and_then(|group| group.session_cancel(consumer_node_id))
            else {
                warn!(
                    remote = %remote_str,
                    service = %target_service,
                    "relay: consumer session disappeared before the tunnel started"
                );
                let _ = consumer_send.shutdown().await;
                continue;
            };

            // Bounded relay concurrency: never spawn an unlimited number of
            // tasks for one connection (or across connections). A full table
            // fails this stream closed and records an audit event.
            let Some(slot) = self.state.try_acquire_relay_slot() else {
                let node = canonical_node_id(&consumer_node_id);
                self.audit.record_denial(
                    DenialEntry::new("relay_denied", DenyReason::QuotaExceeded)
                        .node(&node)
                        .scope(&audit_scope)
                        .detail("relay concurrency limit reached"),
                );
                warn!(
                    remote = %remote_str,
                    service = %target_service,
                    "relay: concurrency limit reached; refusing stream"
                );
                let _ = Frame::AuthErr(AuthErr {
                    code: AUTH_ERR_QUOTA_EXCEEDED,
                    reason: "relay concurrency limit reached".into(),
                })
                .write_to(&mut consumer_send)
                .await;
                let _ = consumer_send.shutdown().await;
                continue;
            };

            // Initial reply rate for this connection: prefer the
            // per-consumer override, fall back to the server default.
            // When the master switch is off (`default_reply_bps ==
            // None`), pass `None` through so `run_relay` skips the
            // rate-handle allocation entirely.
            // The locally requested rate (nothing when the master switch is
            // off), then the policy ceiling. A local `0` override means
            // "unlimited" and is clamped by the policy anyway.
            let local_requested = self.default_reply_bps.as_ref().map(|handle| {
                self.state
                    .lookup_relay_rate_override(consumer_node_id)
                    .unwrap_or_else(|| handle.load(std::sync::atomic::Ordering::Relaxed))
            });
            let initial_reply_bps = self.policy.effective_relay_bps(local_requested);
            if let Some(bps) = initial_reply_bps {
                debug!(
                    consumer = %consumer_node_id.fmt_short(),
                    initial_reply_bps = bps,
                    "relay: picked initial rate for consumer"
                );
            } else {
                debug!(
                    consumer = %consumer_node_id.fmt_short(),
                    "relay: rate limiting disabled at master switch; forwarding unthrottled"
                );
            }

            let state = self.state.clone();
            let pool = self.pool.clone();
            let svc = target_service.clone();
            let remote_str2 = remote_str.clone();
            tokio::spawn(async move {
                let _slot = slot;
                if let Err(e) = run_relay(
                    pool,
                    state,
                    initial_reply_bps,
                    provider,
                    svc,
                    consumer_send,
                    consumer_recv,
                    cancel,
                )
                .await
                {
                    warn!(remote = %remote_str2, err = %e, "relay task ended with error");
                } else {
                    debug!(remote = %remote_str2, "relay task ended cleanly");
                }
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_relay(
    pool: Arc<ProviderConnPool>,
    state: Arc<ServerState>,
    initial_reply_bps: Option<u64>,
    provider: EndpointId,
    target_service: String,
    consumer_send: iroh::endpoint::SendStream,
    consumer_recv: iroh::endpoint::RecvStream,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let multi_stream = state.provider_supports_multi_stream(provider);
    let provider_stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            info!(
                provider = %provider.fmt_short(), service = %target_service,
                "relay: cancelled while dialing the provider"
            );
            return Ok(());
        }
        result = pool.open_bi(provider, &target_service, multi_stream, RELAY_DIAL_TIMEOUT) => result,
    }
    .context("relay: open provider stream")?;
    // The connection handle is kept alive until the bridge finishes; for a
    // pooled (multi-stream) provider the pool holds its own clone anyway. It is
    // also what tells a stream-level failure apart from a dead connection.
    let reused = provider_stream.reused;
    let provider_conn = provider_stream.conn;
    // The provider halves are watched for a lost connection: the relay cannot
    // handshake to probe a pooled connection (the consumer's frames pass
    // through it), so the bridge is the only place a half-open one shows up.
    let fault = ProviderFault::default();
    let prov_send = fault.watch(provider_stream.send);
    let prov_recv = fault.watch(provider_stream.recv);

    // Per-connection rate handle. Only allocated when the master
    // switch is on; `None` means the relay will byte-bridge both
    // directions as fast as QUIC allows.
    let stream_id = state.alloc_stream_id();
    let reply_bps = match initial_reply_bps {
        Some(bps) => {
            let handle = new_handle(bps);
            if !state.register_relay_rate(stream_id, handle.clone()) {
                warn!(stream_id, "relay: rate table full; refusing stream");
                return Err(anyhow::anyhow!("relay rate table full"));
            }
            Some(handle)
        }
        None => None,
    };

    info!(
        provider = %provider.fmt_short(), service = %target_service,
        stream_id, reply_bps = ?reply_bps.as_ref().map(|h| h.load(std::sync::atomic::Ordering::Relaxed)),
        "relay: tunnel established"
    );

    let copied = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            state.unregister_relay_rate(stream_id);
            info!(
                provider = %provider.fmt_short(), service = %target_service,
                stream_id,
                "relay: cancelled by session revocation"
            );
            return Ok(());
        }
        result = bridge_split(
            (consumer_recv, consumer_send),
            (prov_recv, prov_send),
            reply_bps,
        ) => result.context("relay: byte bridge"),
    };
    let copied = match copied {
        Ok(stats) => stats,
        Err(e) => {
            state.unregister_relay_rate(stream_id);
            // The relay is a transparent byte bridge, so a half-open pooled
            // connection only shows up here, when bytes the consumer already
            // sent hit it — the same discovery the public ingress makes in
            // `open_relay_tunnel`'s handshake. Without this the dead entry is
            // reused for every consumer and `last_used` is refreshed each time,
            // so the idle TTL never fires either.
            //
            // No retry: the consumer may already have written bytes into this
            // stream and they cannot be replayed. Detaching the entry is enough
            // — the next consumer dials fresh, which is the one-shot retry.
            if reused && fault.is_flagged() {
                warn!(
                    provider = %provider.fmt_short(), service = %target_service,
                    stream_id, err = %e,
                    "relay: pooled provider connection is dead; invalidating so the next stream redials"
                );
                pool.invalidate(provider, &target_service, &provider_conn)
                    .await;
            }
            return Err(e);
        }
    };

    state.unregister_relay_rate(stream_id);
    info!(
        provider = %provider.fmt_short(), service = %target_service,
        stream_id, request_bytes = copied.a_to_b, reply_bytes = copied.b_to_a,
        "relay: tunnel closed"
    );

    Ok(())
}

/// Flags a lost provider connection seen by the relay's byte bridge.
///
/// The relay is transparent: it cannot run a handshake to probe a pooled
/// connection, because the consumer's own frames travel through it. So a
/// half-open pooled connection only surfaces as a bridge failure — and so does
/// a consumer that simply hung up, which is why the direction matters. Wrapping
/// only the **provider** halves means a consumer-side error never flags, and the
/// [`std::io::ErrorKind`] filter keeps a per-stream reset (the provider stopped
/// or finished one stream) from counting as a dead connection.
#[derive(Debug, Clone, Default)]
struct ProviderFault(Arc<AtomicBool>);

impl ProviderFault {
    /// Wrap one provider stream half so failures on it are recorded.
    fn watch<T>(&self, inner: T) -> Watched<T> {
        Watched {
            inner,
            fault: self.clone(),
        }
    }

    /// Record `err` when it says the connection is gone. `iroh` reports a lost
    /// connection as `NotConnected`; `ConnectionReset` means one stream was
    /// reset, which a healthy shared connection survives.
    fn record(&self, err: &std::io::Error) {
        if matches!(
            err.kind(),
            std::io::ErrorKind::NotConnected | std::io::ErrorKind::BrokenPipe
        ) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Whether a provider stream operation hit a lost connection.
    fn is_flagged(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// One provider stream half that reports connection-lost failures to a
/// [`ProviderFault`].
#[derive(Debug)]
struct Watched<T> {
    inner: T,
    fault: ProviderFault,
}

impl<T: AsyncRead + Unpin> AsyncRead for Watched<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Err(e)) = &polled {
            this.fault.record(e);
        }
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Watched<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Err(e)) = &polled {
            this.fault.record(e);
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_flush(cx);
        if let Poll::Ready(Err(e)) = &polled {
            this.fault.record(e);
        }
        polled
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_shutdown(cx);
        if let Poll::Ready(Err(e)) = &polled {
            this.fault.record(e);
        }
        polled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A stream half whose every operation fails with one `ErrorKind`.
    #[derive(Debug, Clone, Copy)]
    struct Failing(std::io::ErrorKind);

    fn scripted(kind: std::io::ErrorKind) -> std::io::Error {
        std::io::Error::new(kind, "scripted")
    }

    impl AsyncRead for Failing {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(scripted(self.0)))
        }
    }

    impl AsyncWrite for Failing {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(scripted(self.0)))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(scripted(self.0)))
        }
    }

    /// A lost connection on the provider half must flag the fault, on reads and
    /// on writes alike — that is what lets `run_relay` invalidate a half-open
    /// pooled connection instead of failing every consumer until QUIC gives up.
    #[tokio::test]
    async fn a_lost_connection_on_a_provider_half_flags_the_fault() {
        let fault = ProviderFault::default();
        let mut send = fault.watch(Failing(std::io::ErrorKind::NotConnected));
        let error = send.write_all(b"hello").await.expect_err("the write fails");
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
        assert!(fault.is_flagged(), "a lost write flags the connection");

        let fault = ProviderFault::default();
        let mut recv = fault.watch(Failing(std::io::ErrorKind::BrokenPipe));
        let mut buf = [0u8; 8];
        recv.read(&mut buf).await.expect_err("the read fails");
        assert!(fault.is_flagged(), "a lost read flags the connection");
    }

    /// A provider that resets one stream is not a dead connection: the other
    /// streams on the same QUIC connection are still fine, so the entry stays.
    #[tokio::test]
    async fn a_per_stream_reset_does_not_flag_the_fault() {
        let fault = ProviderFault::default();
        let mut send = fault.watch(Failing(std::io::ErrorKind::ConnectionReset));
        send.write_all(b"hello").await.expect_err("the write fails");
        assert!(
            !fault.is_flagged(),
            "a per-stream reset must not invalidate the pooled connection"
        );
    }
}
