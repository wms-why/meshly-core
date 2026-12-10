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

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointId};
use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};

use meshly_core_common::identity::canonical_node_id;
use meshly_core_common::parse_endpoint_id;
use meshly_core_common::policy::{Capability, Decision};
use meshly_core_common::protocol::{AuthErr, Frame};
use meshly_core_common::tunnel::{RateLimitHandle, bridge_split, new_handle};

use crate::audit::{AuditLog, DenialEntry};
use crate::policy::{PolicyEngine, SessionCtx, UsageCheck, deny_reason_to_auth_code};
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

            let frame = match Frame::read_from(&mut consumer_recv).await {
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

            // Authorise against the *consumer's own* group: the consumer
            // must have an active session there, and the service must be
            // registered there by exactly the requested provider. This
            // replaces the old "first service with this name in any group"
            // lookup, which could route to another group's provider.
            let scope_key = match self.state.verify_relay_target(
                consumer_node_id,
                target_provider,
                &target_service,
            ) {
                Some(scope_key) => {
                    debug!(
                        remote = %remote_str, service = %target_service,
                        group_scope = %scope_key_prefix(&scope_key),
                        "relay: target verified within one group"
                    );
                    scope_key
                }
                None => {
                    warn!(
                        remote = %remote_str, service = %target_service,
                        requested = %target_provider.fmt_short(),
                        "relay: rejected; consumer and provider share no group for this service"
                    );
                    let _ = consumer_send.shutdown().await;
                    continue;
                }
            };

            // Gate 3: `relay` capability. Denying this must NOT touch the
            // consumer's control session — only this tunnel is refused.
            let caps = self
                .state
                .session_caps(&scope_key, consumer_node_id)
                .unwrap_or_default();
            let auth = self.state.session_auth(&scope_key, consumer_node_id);
            let token_revoked = auth
                .as_ref()
                .is_some_and(|a| self.state.is_token_revoked(&a.jti));
            let ctx = SessionCtx::new(consumer_node_id, scope_key.clone(), caps)
                .with_auth(auth, token_revoked);
            if let Decision::Deny(reason) =
                self.policy
                    .decide(&ctx, Capability::Relay, &UsageCheck::none())
            {
                let node = canonical_node_id(&consumer_node_id);
                self.audit.record_denial(
                    DenialEntry::new("relay_denied", reason)
                        .node(&node)
                        .scope(&scope_key)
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
                if let Err(e) = run_relay(
                    pool,
                    state,
                    initial_reply_bps,
                    provider,
                    svc,
                    consumer_send,
                    consumer_recv,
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

/// Redacted scope-key prefix for log lines. A derived key shows 10 chars; a
/// legacy token (its own secret) shows nothing.
fn scope_key_prefix(scope_key: &str) -> String {
    meshly_core_common::group::redact_scope_key(scope_key)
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
) -> anyhow::Result<()> {
    let multi_stream = state.provider_supports_multi_stream(provider);
    let provider_stream = pool
        .open_bi(provider, &target_service, multi_stream, RELAY_DIAL_TIMEOUT)
        .await
        .context("relay: open provider stream")?;
    // The connection handle is kept alive until the bridge finishes; for a
    // pooled (multi-stream) provider the pool holds its own clone anyway.
    let (_provider_conn, prov_send, prov_recv) = (
        provider_stream.conn,
        provider_stream.send,
        provider_stream.recv,
    );

    // Per-connection rate handle. Only allocated when the master
    // switch is on; `None` means the relay will byte-bridge both
    // directions as fast as QUIC allows.
    let stream_id = state.alloc_stream_id();
    let reply_bps = match initial_reply_bps {
        Some(bps) => {
            let handle = new_handle(bps);
            state.register_relay_rate(stream_id, handle.clone());
            Some(handle)
        }
        None => None,
    };

    info!(
        provider = %provider.fmt_short(), service = %target_service,
        stream_id, reply_bps = ?reply_bps.as_ref().map(|h| h.load(std::sync::atomic::Ordering::Relaxed)),
        "relay: tunnel established"
    );

    let copied = match bridge_split(
        (consumer_recv, consumer_send),
        (prov_recv, prov_send),
        reply_bps,
    )
    .await
    .context("relay: byte bridge")
    {
        Ok(stats) => stats,
        Err(e) => {
            state.unregister_relay_rate(stream_id);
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
