//! Consume mode: subscribe to a remote service and expose it on a local port.
//!
//! Flow on startup:
//!
//! 1. Connect to server's control plane, send `Hello`, then `Subscribe`.
//! 2. Read `SubscribeOk` to learn the provider's NodeID.
//! 3. Dial the provider directly on ALPN `meshly-core/<service>` (P2P path).
//!    On failure, fall back to server relay on ALPN `meshly-core/data`.
//! 4. Open a local TCP listener; for each accepted connection, open a
//!    new bi-stream on the (possibly relayed) provider connection and
//!    bridge bytes both ways.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, EndpointId};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use meshly_core_common::alpn::{alpn_data, alpn_for_service};
use meshly_core_common::handshake::{HandshakeError, client_hmac_handshake};
use meshly_core_common::protocol::Frame;
use meshly_core_common::tunnel::{BiStream, bridge};

use crate::control_client::GroupControl;
use crate::server_addr::ServerAddrCell;
use crate::status::{ConsumerState, RuntimeStatus};

/// Upper bound on concurrently bridged local TCP connections per consumer.
const MAX_CONCURRENT_FORWARDS: usize = 64;

/// Upper bound on dial attempts for one local connection before reporting
/// `ConsumerState::Failed` (the old loop could spin forever).
const MAX_DIAL_ATTEMPTS: u32 = 6;

/// How long a cached provider `EndpointId` is trusted before asking the
/// control session to resolve it again.
const PROVIDER_CACHE_TTL: Duration = Duration::from_secs(300);

/// Description of one remote service to consume.
#[derive(Clone)]
pub struct ConsumeSpec {
    pub name: String,
    pub local_bind: SocketAddr,
    pub shared_secret: Vec<u8>,
    /// Direct provider NodeID for a node-to-node pairing: when set, the
    /// consumer skips server discovery (`Subscribe`) and relay entirely and
    /// dials this node directly. `None` resolves through the group session.
    pub provider_node_id: Option<EndpointId>,
    /// Direct dial hints for the provider (`[[consume]]` / `[[ssh_forward]]`
    /// `addrs`). Only used on the direct path.
    pub provider_addrs: Vec<SocketAddr>,
    /// Custom relay URL for the direct dial. Only used on the direct path.
    pub provider_relay: Option<String>,
}

impl std::fmt::Debug for ConsumeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumeSpec")
            .field("name", &self.name)
            .field("local_bind", &self.local_bind)
            .field(
                "shared_secret",
                &if self.shared_secret.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .finish()
    }
}

/// Per-state timestamp for the provider cache. Kept outside `ConsumeState` so
/// embedders and tests that construct the public struct literally do not need
/// a new field; `Drop` removes the entry when the state goes away.
fn provider_cache_stamps() -> &'static StdMutex<HashMap<usize, Instant>> {
    static STAMPS: OnceLock<StdMutex<HashMap<usize, Instant>>> = OnceLock::new();
    STAMPS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn provider_cache_key(state: &Arc<ConsumeState>) -> usize {
    Arc::as_ptr(state) as usize
}

fn provider_cache_is_fresh(recorded: Instant, now: Instant) -> bool {
    now.saturating_duration_since(recorded) < PROVIDER_CACHE_TTL
}

fn record_provider_cache_stamp(state: &Arc<ConsumeState>) {
    let mut stamps = provider_cache_stamps()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    stamps.insert(provider_cache_key(state), Instant::now());
}

fn clear_provider_cache_stamp(state: &Arc<ConsumeState>) {
    let mut stamps = provider_cache_stamps()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    stamps.remove(&provider_cache_key(state));
}

impl Drop for ConsumeState {
    fn drop(&mut self) {
        let key = self as *const ConsumeState as usize;
        let mut stamps = provider_cache_stamps()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        stamps.remove(&key);
    }
}

/// Shared state for a consume service: holds the lazy / cached
/// connection to the provider.
pub struct ConsumeState {
    pub spec: ConsumeSpec,
    /// Control-plane identity **plus** the `addrs` / `relay_url` hints that
    /// discovery supplied, resolved lazily if the cell is empty.
    pub server_addr: Arc<ServerAddrCell>,
    /// The control session of the group this consumer resolves in.
    ///
    /// Subscriptions go through the group's long-lived session (`Hello`
    /// already done), so a consumer can only ever see providers in its own
    /// group and a reconnect in one group never disturbs another.
    pub group: Arc<GroupControl>,
    pub endpoint: Endpoint,
    pub cached_provider: Mutex<Option<EndpointId>>,
    pub reconnect: ReconnectConfig,
    pub status: Arc<RuntimeStatus>,
    /// Per-service QUIC keep-alive override, in seconds.
    ///
    /// `None` or `Some(0)` (what a plain `[[consume]]` gets) keep
    /// iroh's default transport config. `[[ssh_forward]]` uses a
    /// positive value because an SSH session is long-lived and mostly
    /// idle — exactly the shape that NAT and firewalls reap.
    pub keepalive_secs: Option<u64>,
    /// Service kind, for status and UX: `"tcp"` or `"ssh"`.
    pub kind: &'static str,
    /// SSH login hint from `[[ssh_forward]] user = "…"`.
    ///
    /// Only meaningful when `kind == "ssh"`; it is display-only and
    /// never participates in authentication.
    pub ssh_user: Option<String>,
    /// Stops the service: closes the local listener and aborts every
    /// in-flight forwarding task. Fired by the engine's own cancel
    /// token, so one shutdown signal stops everything.
    pub cancel: CancellationToken,
}

/// Build the connect options for a direct dial with a custom transport.
fn connect_opts(cfg: iroh::endpoint::QuicTransportConfig) -> iroh::endpoint::ConnectOptions {
    iroh::endpoint::ConnectOptions::new().with_transport_config(cfg)
}

/// The `ssh …` command a human should run against this forwarder, or
/// `None` for a non-SSH consumer.
///
/// Only meaningful once the listener has bound, because an ephemeral
/// bind's port is not known before that. The rendering itself lives in
/// [`crate::ssh`] so the provider and consumer sides cannot drift.
fn connect_hint(kind: &str, ssh_user: Option<&str>, local_addr: SocketAddr) -> Option<String> {
    if kind != "ssh" {
        return None;
    }
    Some(crate::ssh::render_connect_hint(ssh_user, local_addr))
}

/// Build the QUIC transport config for a direct dial, honouring the
/// per-service keep-alive override.
///
/// Returns `None` when the service did not ask for an override, in
/// which case the caller should dial with the endpoint's default config
/// rather than constructing a fresh one (a hand-rolled config would
/// silently drop every other iroh default).
///
/// `Some(0)` — and an absent value — mean "no override, keep iroh's
/// default". It is tempting to read `0` as "disable keep-alive", and
/// that is how the config used to document it, but iroh 1.0 does not
/// expose a way to do it: `QuicTransportConfigBuilder::keep_alive_interval`
/// takes a bare `Duration` and always stores `Some(..)`, and quinn
/// interprets `Some(ZERO)` as "send a keep-alive every zero seconds" —
/// a busy loop that would pin a CPU and flood the peer. So `0` is
/// treated as "unset" rather than doing something actively harmful.
fn transport_config_for(
    keepalive_secs: Option<u64>,
) -> Option<iroh::endpoint::QuicTransportConfig> {
    let secs = keepalive_secs.filter(|&s| s > 0)?;
    let d = Duration::from_secs(secs);
    let mut b = iroh::endpoint::QuicTransportConfig::builder();
    b = b.keep_alive_interval(d);
    b = b.default_path_keep_alive_interval(d);
    Some(b.build())
}

#[derive(Debug, Clone, Copy)]
pub struct ReconnectConfig {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub prefer_direct: bool,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 50,
            max_backoff_ms: 5000,
            prefer_direct: true,
        }
    }
}

/// Run the consumer service: bind local listener, accept TCP, forward to provider.
///
/// Returns `Ok(())` when [`ConsumeState::cancel`] fires, after aborting and
/// joining every in-flight forwarding task — no socket work outlives it.
pub async fn run(state: Arc<ConsumeState>) -> Result<()> {
    let listener = match TcpListener::bind(state.spec.local_bind).await {
        Ok(listener) => listener,
        Err(e) => {
            let msg = format!("bind local {}: {e}", state.spec.local_bind);
            warn!(service = %state.spec.name, err = %e, "local listener bind failed");
            state
                .status
                .set_consumer_state(&state.spec.name, ConsumerState::Failed, None, Some(&msg))
                .await;
            return Err(
                anyhow::Error::new(e).context(format!("bind local {}", state.spec.local_bind))
            );
        }
    };
    let local_addr = listener.local_addr()?;
    // Record the kind and the address the listener actually bound. The
    // config may have asked for an ephemeral port (`:0`), in which case
    // this is the only place the real port is ever known.
    //
    // `main.rs` pre-describes the kind so a `--status` dump can report
    // it even before the bind lands; repeating it here keeps the state
    // self-consistent for any caller that builds a `ConsumeState`
    // directly.
    state
        .status
        .describe_consumer(&state.spec.name, state.kind)
        .await;
    state
        .status
        .set_consumer_local_addr(&state.spec.name, &local_addr.to_string())
        .await;
    let provider = match state.spec.provider_node_id {
        Some(id) => id.fmt_short().to_string(),
        None => state
            .server_addr
            .current()
            .await
            .map(|addr| addr.id.fmt_short().to_string())
            .unwrap_or_else(|| "-".to_string()),
    };
    info!(
        service = %state.spec.name,
        requested = %state.spec.local_bind,
        local = %local_addr,
        provider = %provider,
        "consumer service ready"
    );
    if let Some(hint) = connect_hint(state.kind, state.ssh_user.as_deref(), local_addr) {
        info!(service = %state.spec.name, "connect with: {hint}");
    }

    let forward_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_FORWARDS));
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            // Shutdown wins over pending accepts, so a listener that is
            // never dialled cannot delay the engine's exit.
            _ = state.cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(t) => t,
                    Err(e) => {
                        warn!(err = %e, "accept failed");
                        continue;
                    }
                };
                let permit = tokio::select! {
                    biased;
                    _ = state.cancel.cancelled() => break,
                    permit = forward_permits.clone().acquire_owned() => {
                        match permit {
                            Ok(permit) => permit,
                            Err(_) => break,
                        }
                    }
                };
                let service_name = state.spec.name.clone();
                debug!(service = %service_name, ?peer, "local TCP accepted");
                let state = state.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(e) = forward_one(state, tcp).await {
                        warn!(service = %service_name, err = %e, "forward ended");
                    }
                });
            }
            // Reap finished forwards so the set does not grow without bound.
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    debug!(service = %state.spec.name, "consumer service stopped");
    Ok(())
}

/// Resolve once the local peer has closed its side of `tcp`.
///
/// `peek` leaves any bytes the client sent in place for the bridge, so this
/// watcher cannot eat application data. While bytes are pending we back off
/// briefly rather than spin; the normal case is a client that disconnects
/// while the tunnel is still retrying, which yields EOF immediately.
async fn wait_local_closed(tcp: &tokio::net::TcpStream) {
    let mut buf = [0u8; 1];
    loop {
        match tcp.peek(&mut buf).await {
            Ok(0) => return,
            Ok(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(_) => return,
        }
    }
}

async fn forward_one(state: Arc<ConsumeState>, tcp: tokio::net::TcpStream) -> Result<()> {
    let (conn, send, recv) = {
        let dial = dial_stream(&state);
        let local_closed = wait_local_closed(&tcp);
        tokio::pin!(dial);
        tokio::pin!(local_closed);
        tokio::select! {
            biased;
            _ = state.cancel.cancelled() => {
                return Err(anyhow!("consumer {:?} cancelled while dialing", state.spec.name));
            }
            _ = &mut local_closed => {
                debug!(
                    service = %state.spec.name,
                    "local socket closed while dialing; cancelling"
                );
                return Ok(());
            }
            result = &mut dial => result?,
        }
    };
    let service_name = state.spec.name.clone();
    // Keep the underlying Connection alive for the lifetime of `bridge`.
    let _keepalive = conn;
    let copied = bridge(tcp, BiStream::new(recv, send)).await?;
    debug!(
        service = %service_name,
        bytes = copied.a_to_b + copied.b_to_a,
        "forward complete"
    );
    Ok(())
}

/// Dial a stream that is ready to bridge to a local TCP connection.
///
/// Returns the underlying `Connection` (so the caller can hold it
/// alive for the duration of `bridge`), plus the bi-directional
/// `SendStream` / `RecvStream` that have already been authenticated
/// (direct path) or have already presented `DataOpen` (relay path).
/// The caller can therefore pass the streams straight into `bridge`.
///
/// A direct-only consumer (`provider_node_id = Some(..)`) makes exactly one
/// direct dial attempt: no backoff retry loop and no relay fallback. Group
/// consumers retry with exponential backoff on transient failure (the cached
/// provider EndpointId is refreshed if direct auth fails, likely because the
/// provider restarted under a new identity).
///
/// Status stays `Dialing` for the whole retry window; `Failed` + `last_error`
/// is written only when the consumer finally gives up (or the relay refuses
/// with a non-retryable policy error).
#[doc(hidden)]
pub async fn dial_stream(
    state: &Arc<ConsumeState>,
) -> Result<(
    Connection,
    iroh::endpoint::SendStream,
    iroh::endpoint::RecvStream,
)> {
    let name = state.spec.name.clone();
    if state.cancel.is_cancelled() {
        return Err(anyhow!(context_cancelled(&state.spec.name)));
    }
    state
        .status
        .set_consumer_state(&name, ConsumerState::Dialing, None, None)
        .await;

    if state.spec.provider_node_id.is_some() {
        let provider_id = ensure_provider_id(state).await?;
        match dial_direct(state, provider_id).await {
            Ok(x) => {
                state
                    .status
                    .set_consumer_state(&name, ConsumerState::Live, Some("direct"), None)
                    .await;
                return Ok(x);
            }
            Err(e) => {
                let msg = format!("{e:#}");
                warn!(service = %state.spec.name, err = %msg,
                    "direct P2P failed; direct-only pairing has no relay fallback");
                state
                    .status
                    .set_consumer_state(&name, ConsumerState::Failed, None, Some(&msg))
                    .await;
                return Err(e);
            }
        }
    }

    let mut backoff_ms = state.reconnect.initial_backoff_ms;
    let mut last_error: Option<anyhow::Error> = None;
    for attempt in 1..=MAX_DIAL_ATTEMPTS {
        if state.cancel.is_cancelled() {
            return Err(anyhow!(context_cancelled(&state.spec.name)));
        }
        let provider_id = ensure_provider_id(state).await?;
        if state.reconnect.prefer_direct {
            match dial_direct(state, provider_id).await {
                Ok(x) => {
                    state
                        .status
                        .set_consumer_state(&name, ConsumerState::Live, Some("direct"), None)
                        .await;
                    return Ok(x);
                }
                Err(e) => {
                    warn!(service = %state.spec.name, err = %e,
                        "direct P2P failed; falling back to server relay");
                    // If direct failed with an auth error, the cached
                    // provider id is stale; force a fresh subscribe on
                    // the next attempt.
                    if is_auth_error(&e) {
                        invalidate_provider_cache(state).await;
                    }
                }
            }
        }
        match dial_relay(state, provider_id).await {
            Ok(x) => {
                state
                    .status
                    .set_consumer_state(&name, ConsumerState::Live, Some("relay"), None)
                    .await;
                return Ok(x);
            }
            Err(e) => {
                if is_non_retryable_relay_error(&e) {
                    // Sign-in / plan refusal: retrying the same credentials on
                    // a backoff loop would spin forever. Surface it and stop.
                    let msg = format!("{e:#}");
                    warn!(service = %state.spec.name, err = %msg,
                        "relay refused by policy; not retrying");
                    state
                        .status
                        .set_consumer_state(&name, ConsumerState::Failed, None, Some(&msg))
                        .await;
                    return Err(e);
                }
                let msg = format!("{e:#}");
                last_error = Some(e);
                if attempt == MAX_DIAL_ATTEMPTS {
                    state
                        .status
                        .set_consumer_state(&name, ConsumerState::Failed, None, Some(&msg))
                        .await;
                    warn!(
                        service = %state.spec.name,
                        attempt,
                        max_attempts = MAX_DIAL_ATTEMPTS,
                        err = %msg,
                        "dial retry budget exhausted; giving up"
                    );
                    break;
                }
                let jitter_unit = rand::random::<f64>();
                let delay_ms = crate::jittered_delay_ms(backoff_ms, jitter_unit).max(1);
                warn!(
                    service = %state.spec.name,
                    err = %msg,
                    attempt,
                    max_attempts = MAX_DIAL_ATTEMPTS,
                    backoff_ms = delay_ms,
                    "relay dial failed; retrying with backoff"
                );
                tokio::select! {
                    biased;
                    _ = state.cancel.cancelled() => {
                        return Err(anyhow!(context_cancelled(&state.spec.name)));
                    }
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
                backoff_ms = (backoff_ms.saturating_mul(2)).min(state.reconnect.max_backoff_ms);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("dial attempts exhausted for {:?}", state.spec.name)))
}

fn context_cancelled(service: &str) -> String {
    format!("consumer {service:?} cancelled")
}

/// A relay refusal that reconnecting cannot fix (missing sign-in or a plan
/// that does not include relay). `dial_stream` returns it instead of looping.
#[derive(Debug, thiserror::Error)]
#[error("relay refused (code {code}): {message}")]
pub struct RelayPolicyError {
    pub code: u8,
    pub message: String,
}

/// Whether this dial error is a policy/auth refusal (non-retryable).
pub fn is_non_retryable_relay_error(e: &anyhow::Error) -> bool {
    use meshly_core_common::protocol::{AUTH_ERR_AUTH_REQUIRED, AUTH_ERR_CAPABILITY_DENIED};
    e.downcast_ref::<RelayPolicyError>().is_some_and(|err| {
        matches!(
            err.code,
            AUTH_ERR_AUTH_REQUIRED | AUTH_ERR_CAPABILITY_DENIED
        )
    })
}

/// Best-effort classification: is this error a handshake refusal from the
/// provider, which strongly suggests the cached provider id is stale?
///
/// Typed, not textual: the dial helpers wrap [`HandshakeError`] in the
/// returned [`anyhow::Error`], so a rename of a log message can never change
/// reconnect behaviour.
#[doc(hidden)]
pub fn is_auth_error(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<HandshakeError>(),
            Some(HandshakeError::AuthErr { .. } | HandshakeError::ConnectionLost(_))
        )
    })
}

#[doc(hidden)]
pub async fn dial_direct(
    state: &Arc<ConsumeState>,
    provider_id: EndpointId,
) -> Result<(
    Connection,
    iroh::endpoint::SendStream,
    iroh::endpoint::RecvStream,
)> {
    let service_name = state.spec.name.clone();
    let shared_secret = state.spec.shared_secret.clone();
    let alpn = alpn_for_service(&service_name)?;

    // `connect_with_opts` returns a `Connecting` (a future that can also
    // be upgraded to 0-RTT); the second `.await` is what yields the
    // `Connection`. Both stages report the same context, since from the
    // caller's point of view it is one operation.
    let provider_addr = provider_endpoint_addr(
        provider_id,
        &state.spec.provider_addrs,
        state.spec.provider_relay.as_deref(),
    )?;
    let conn = match transport_config_for(state.keepalive_secs) {
        Some(cfg) => state
            .endpoint
            .connect_with_opts(provider_addr, &alpn, connect_opts(cfg))
            .await
            .context("connect to provider")?
            .await
            .context("connect to provider")?,
        None => state
            .endpoint
            .connect(provider_addr, &alpn)
            .await
            .context("connect to provider")?,
    };
    // Run the HMAC handshake on the same bi-stream we will bridge, so
    // we do not need a second stream and do not leak an unauthenticated
    // one into the provider's handler. `client_hmac_handshake` is the exact
    // mirror of the provider half (see `meshly_core_common::handshake`).
    let (mut send, mut recv) = conn.open_bi().await?;
    client_hmac_handshake(&mut send, &mut recv, &service_name, &shared_secret)
        .await
        .map_err(direct_handshake_error)?;
    debug!(service = %service_name, "direct auth ok");
    Ok((conn, send, recv))
}

/// Build the `EndpointAddr` for a direct provider: its NodeID plus any
/// configured `addrs` / `relay_url` dial hints.
fn provider_endpoint_addr(
    provider_id: EndpointId,
    addrs: &[SocketAddr],
    relay: Option<&str>,
) -> Result<EndpointAddr> {
    use iroh::TransportAddr;
    let mut transports: Vec<TransportAddr> = addrs.iter().copied().map(TransportAddr::Ip).collect();
    if let Some(relay) = relay {
        let relay: iroh::RelayUrl = relay
            .parse()
            .with_context(|| format!("parse relay URL {relay:?}"))?;
        transports.push(TransportAddr::Relay(relay));
    }
    Ok(EndpointAddr::from_parts(provider_id, transports))
}

/// Map a handshake failure onto the dial error the reconnect loop sees.
///
/// The [`HandshakeError`] is kept in the [`anyhow::Error`] chain so
/// [`is_auth_error`] can classify it by type: both an `AuthErr` and a stream
/// that dies where the verdict was due mean "this provider does not accept
/// us", which makes a cached provider id stale.
fn direct_handshake_error(e: HandshakeError) -> anyhow::Error {
    anyhow::Error::new(e).context("direct provider handshake failed")
}

#[doc(hidden)]
pub async fn dial_relay(
    state: &Arc<ConsumeState>,
    provider_id: EndpointId,
) -> Result<(
    Connection,
    iroh::endpoint::SendStream,
    iroh::endpoint::RecvStream,
)> {
    let alpn = alpn_data();
    let server_addr = state
        .server_addr
        .resolve()
        .await
        .context("resolve control plane for relay")?;
    let conn = state
        .endpoint
        .connect(server_addr, &alpn)
        .await
        .context("connect to server relay")?;
    let (mut send, mut recv) = conn.open_bi().await?;
    // 1. Routing metadata so the server's relay handler knows where to
    //    dial. The `proof` field is a placeholder for v2 server-side
    //    verification; today the server does not have the shared_secret
    //    and forwards bytes transparently.
    Frame::DataOpen {
        target_service: state.spec.name.clone(),
        target_provider: provider_id.to_string(),
        consumer_node_id: meshly_core_common::canonical_node_id(
            &state.endpoint.secret_key().public(),
        ),
        proof: [0u8; 32],
    }
    .write_to(&mut send)
    .await?;
    // 2. The provider runs an HMAC handshake on the first bi-stream it
    //    accepts. The server's relay handler byte-bridges the two
    //    streams, so the AuthHello / AuthNonce / AuthProof / AuthOk
    //    frames flow transparently through it. `client_hmac_handshake`
    //    writes AuthHello immediately after DataOpen, which is what
    //    unblocks the provider's `accept_bi()` on the relayed stream:
    //    without it both sides block, because the relay cannot deliver a
    //    SYN to the provider until the server-to-provider `open_bi` has
    //    written something.
    client_hmac_handshake(
        &mut send,
        &mut recv,
        &state.spec.name,
        &state.spec.shared_secret,
    )
    .await
    .map_err(relay_handshake_error)?;
    debug!(service = %state.spec.name, "relay auth ok");
    Ok((conn, send, recv))
}

/// Map a handshake failure onto the dial error the reconnect loop sees.
///
/// A relay `AuthErr` becomes a [`RelayPolicyError`] so `dial_stream` can stop
/// retrying a refused account. Every other shape stays a plain error: the
/// provider-id cache is keyed by the control plane, and a relay hop dying says
/// nothing about it.
fn relay_handshake_error(e: HandshakeError) -> anyhow::Error {
    match e {
        HandshakeError::AuthErr { code, reason } => relay_refusal(code, &reason).into(),
        HandshakeError::ConnectionLost(inner) => {
            // Deliberately not an `is_auth_error`: a relayed stream that dies
            // mid-handshake is not evidence that the provider id is stale.
            inner.context("relay auth rejected: connection lost")
        }
        other => anyhow::Error::new(other),
    }
}

fn relay_refusal(code: u8, reason: &str) -> RelayPolicyError {
    use meshly_core_common::protocol::{AUTH_ERR_AUTH_REQUIRED, AUTH_ERR_CAPABILITY_DENIED};
    let message = match code {
        AUTH_ERR_AUTH_REQUIRED => {
            "relay requires sign-in (run 'meshly-core-client login')".to_string()
        }
        AUTH_ERR_CAPABILITY_DENIED => "account plan does not entitle relay".to_string(),
        _ => reason.to_string(),
    };
    RelayPolicyError { code, message }
}

/// Return the cached provider EndpointId, or subscribe to discover it.
///
/// A cache entry older than [`PROVIDER_CACHE_TTL`] is discarded and resolved
/// again, so a provider that restarted with a new identity cannot stay stale
/// forever just because no auth error was observed.
async fn ensure_provider_id(state: &Arc<ConsumeState>) -> Result<EndpointId> {
    if let Some(id) = state.spec.provider_node_id {
        return Ok(id);
    }
    let cached = *state.cached_provider.lock().await;
    if let Some(id) = cached {
        let now = Instant::now();
        let fresh = {
            let mut stamps = provider_cache_stamps()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let recorded = *stamps.entry(provider_cache_key(state)).or_insert(now);
            provider_cache_is_fresh(recorded, now)
        };
        if fresh {
            return Ok(id);
        }
        invalidate_provider_cache(state).await;
    }
    let id = state
        .group
        .subscribe(&state.spec.name)
        .await?
        .ok_or_else(|| {
            anyhow!(
                "group {:?} has no provider for service {:?}",
                state.group.name,
                state.spec.name
            )
        })?;
    *state.cached_provider.lock().await = Some(id);
    record_provider_cache_stamp(state);
    Ok(id)
}

async fn invalidate_provider_cache(state: &Arc<ConsumeState>) {
    *state.cached_provider.lock().await = None;
    clear_provider_cache_stamp(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ReconnectConfig::default` must use the documented values:
    /// 50 ms initial backoff, 5000 ms cap, prefer_direct=true.
    #[test]
    fn reconnect_config_default_values() {
        let d = ReconnectConfig::default();
        assert_eq!(d.initial_backoff_ms, 50);
        assert_eq!(d.max_backoff_ms, 5000);
        assert!(d.prefer_direct);
    }

    // -- is_auth_error classifier tests -----------------------------------

    /// An `AuthErr` is a refusal: the cached provider id must be dropped.
    #[test]
    fn is_auth_error_matches_auth_err_refusal() {
        let e = direct_handshake_error(HandshakeError::AuthErr {
            code: 1,
            reason: "bad HMAC proof".into(),
        });
        assert!(is_auth_error(&e));
    }

    /// A stream that dies where the verdict was due is treated as a refusal
    /// too, because the provider closes on rejection often enough that an EOF
    /// is indistinguishable from an `AuthErr` whose bytes never arrived.
    #[test]
    fn is_auth_error_matches_lost_verdict() {
        let e = direct_handshake_error(HandshakeError::ConnectionLost(anyhow!("eof")));
        assert!(is_auth_error(&e));
    }

    /// Transport/ordering faults during the handshake are not refusals.
    #[test]
    fn is_auth_error_rejects_io_and_unexpected_frames() {
        for e in [
            direct_handshake_error(HandshakeError::Io(anyhow!("write AuthHello"))),
            direct_handshake_error(HandshakeError::UnexpectedFrame("expected AuthNonce".into())),
        ] {
            assert!(!is_auth_error(&e), "unexpected classification for: {e:#}");
        }
    }

    /// The relay path intentionally classifies a mid-handshake disconnect as
    /// an ordinary error, and turns `AuthErr` into a policy refusal — neither
    /// is an `is_auth_error`.
    #[test]
    fn relay_failures_are_not_auth_errors() {
        let lost = relay_handshake_error(HandshakeError::ConnectionLost(anyhow!("eof")));
        assert!(
            !is_auth_error(&lost),
            "a relayed disconnect must not invalidate the provider id"
        );

        let refused = relay_handshake_error(HandshakeError::AuthErr {
            code: 7,
            reason: "sign-in required".into(),
        });
        assert!(!is_auth_error(&refused));
        assert!(is_non_retryable_relay_error(&refused));
    }

    /// Unrelated dial errors must never invalidate the cache.
    #[test]
    fn is_auth_error_rejects_unrelated_errors() {
        for msg in [
            "connection refused",
            "timeout while dialing",
            "bind: address already in use",
            "no provider for service \"ssh\"",
            "server has no provider for service \"web\"",
            "unexpected frame after hello: Foo",
        ] {
            let e = anyhow::anyhow!(msg);
            assert!(
                !is_auth_error(&e),
                "is_auth_error should reject unrelated error: {msg:?}"
            );
        }
    }

    /// Classification survives extra context layers, because the chain is
    /// walked rather than the top-level message inspected.
    #[test]
    fn is_auth_error_inside_wrapped_context() {
        let e = direct_handshake_error(HandshakeError::AuthErr {
            code: 1,
            reason: "bad".into(),
        })
        .context("dial_stream: giving up");
        assert!(is_auth_error(&e));
    }

    // -- SSH forward helpers ----------------------------------------------

    /// A plain `[[consume]]` entry must not advertise an `ssh` command:
    /// it may be forwarding a database, not a login shell.
    #[test]
    fn connect_hint_is_none_for_plain_tcp_consumers() {
        assert!(connect_hint("tcp", None, "127.0.0.1:3306".parse().unwrap()).is_none());
    }

    /// An SSH forward always gets a hint, with or without a login user.
    #[test]
    fn connect_hint_is_present_for_ssh_forwards() {
        let addr: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        assert_eq!(
            connect_hint("ssh", Some("ubuntu"), addr).as_deref(),
            Some("ssh -p 2222 ubuntu@127.0.0.1")
        );
        assert_eq!(
            connect_hint("ssh", None, addr).as_deref(),
            Some("ssh -p 2222 127.0.0.1")
        );
    }

    /// `Some(0)` is accepted by the config and means "no override" —
    /// it must NOT become a transport config, because quinn reads
    /// `Some(ZERO)` as "keep-alive every zero seconds" (a busy loop),
    /// and iroh 1.0 has no API to disable keep-alive outright.
    #[test]
    fn transport_config_treats_zero_as_no_override() {
        assert!(transport_config_for(None).is_none());
        assert!(transport_config_for(Some(0)).is_none());
        assert!(transport_config_for(Some(15)).is_some());
    }

    fn node_id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    async fn minimal_endpoint() -> Endpoint {
        Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(iroh::SecretKey::from_bytes(&[77u8; 32]))
            .bind()
            .await
            .expect("bind minimal endpoint")
    }

    fn server_addr_cell(addr: EndpointAddr) -> Arc<ServerAddrCell> {
        use meshly_core_common::config::{ResolvedServerTarget, ServerTargetMode};
        ServerAddrCell::new(
            ResolvedServerTarget {
                mode: ServerTargetMode::SelfHosted,
                url: None,
                node_id: Some(meshly_core_common::canonical_node_id(&addr.id)),
                region: None,
                addrs: Vec::new(),
                relay_url: None,
            },
            None,
            Some(addr),
        )
    }

    fn test_state(
        endpoint: Endpoint,
        local_bind: SocketAddr,
        provider: EndpointId,
        status: Arc<RuntimeStatus>,
        initial_backoff_ms: u64,
    ) -> Arc<ConsumeState> {
        Arc::new(ConsumeState {
            spec: ConsumeSpec {
                name: "svc".into(),
                local_bind,
                shared_secret: b"super-secret-consumer-key".to_vec(),
                provider_node_id: None,
                provider_addrs: Vec::new(),
                provider_relay: None,
            },
            server_addr: server_addr_cell(EndpointAddr::new(node_id(3))),
            group: GroupControl::new("test", "g1:test"),
            endpoint,
            cached_provider: Mutex::new(Some(provider)),
            reconnect: ReconnectConfig {
                initial_backoff_ms,
                max_backoff_ms: initial_backoff_ms.max(1),
                prefer_direct: false,
            },
            status,
            keepalive_secs: None,
            kind: "tcp",
            ssh_user: None,
            cancel: CancellationToken::new(),
        })
    }

    #[test]
    fn consume_spec_debug_redacts_the_shared_secret() {
        let spec = ConsumeSpec {
            name: "db".into(),
            local_bind: "127.0.0.1:3307".parse().unwrap(),
            shared_secret: b"super-secret-consumer-key".to_vec(),
            provider_node_id: None,
            provider_addrs: Vec::new(),
            provider_relay: None,
        };
        let debug = format!("{spec:?}");
        assert!(
            !debug.contains(&format!("{:?}", b"super-secret-consumer-key")),
            "{debug}"
        );
        assert!(debug.contains("<redacted>"), "{debug}");
    }

    #[test]
    fn provider_endpoint_addr_carries_ip_and_relay_hints() {
        use iroh::TransportAddr;
        let id = node_id(5);
        let ip: SocketAddr = "203.0.113.9:4433".parse().unwrap();
        let addr = provider_endpoint_addr(id, &[ip], Some("https://relay.example.com"))
            .expect("valid hints");
        assert_eq!(addr.id, id);
        assert!(
            addr.addrs.contains(&TransportAddr::Ip(ip)),
            "missing IP hint: {:?}",
            addr.addrs
        );
        assert!(
            addr.addrs
                .iter()
                .any(|a| matches!(a, TransportAddr::Relay(_))),
            "missing relay hint: {:?}",
            addr.addrs
        );

        let bare = provider_endpoint_addr(id, &[], None).expect("no hints");
        assert_eq!(bare.id, id);
        assert!(bare.addrs.is_empty());
    }

    #[test]
    fn provider_cache_ttl_expires() {
        let start = Instant::now();
        assert!(provider_cache_is_fresh(
            start,
            start + Duration::from_secs(1)
        ));
        assert!(!provider_cache_is_fresh(start, start + PROVIDER_CACHE_TTL));
    }

    #[tokio::test]
    async fn bind_failure_is_reported_as_consumer_failed() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = occupied.local_addr().unwrap();
        let endpoint = minimal_endpoint().await;
        let status = RuntimeStatus::new(vec!["svc".to_string()]);
        let state = test_state(endpoint, addr, node_id(2), status.clone(), 1);

        let err = run(state)
            .await
            .expect_err("an occupied port must fail to bind");
        assert!(format!("{err:#}").contains("bind local"), "{err:#}");
        let snap = status.snapshot().await;
        let consumer = snap.consumers.get("svc").expect("consumer status");
        assert_eq!(consumer.state, ConsumerState::Failed);
        assert!(
            consumer
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("bind local")),
            "last_error: {:?}",
            consumer.last_error
        );
    }

    #[tokio::test]
    async fn group_dial_retries_keep_status_dialing_until_retry_budget_is_spent() {
        let endpoint = minimal_endpoint().await;
        let status = RuntimeStatus::new(vec!["svc".to_string()]);
        let state = test_state(
            endpoint,
            "127.0.0.1:0".parse().unwrap(),
            node_id(2),
            status.clone(),
            5000,
        );
        let dial_state = state.clone();
        let dialer = tokio::spawn(async move { dial_stream(&dial_state).await });

        tokio::time::sleep(Duration::from_millis(100)).await;
        let snap = status.snapshot().await;
        let svc = snap.consumers.get("svc").expect("consumer status");
        assert_eq!(svc.state, ConsumerState::Dialing, "{svc:?}");
        assert!(
            svc.last_error.is_none(),
            "retries must not publish Failed/last_error: {svc:?}"
        );

        state.cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), dialer)
            .await
            .expect("cancelled dial returns")
            .expect("dial task did not panic");
        assert!(result.is_err(), "cancelled dial must return an error");
    }

    #[tokio::test]
    async fn dial_stream_stops_after_bounded_attempts_and_reports_failed() {
        let endpoint = minimal_endpoint().await;
        let status = RuntimeStatus::new(vec!["svc".to_string()]);
        let state = test_state(
            endpoint,
            "127.0.0.1:0".parse().unwrap(),
            node_id(2),
            status.clone(),
            1,
        );

        let result = tokio::time::timeout(Duration::from_secs(2), dial_stream(&state))
            .await
            .expect("dial_stream must not retry forever");
        assert!(result.is_err(), "unreachable provider cannot succeed");
        let snap = status.snapshot().await;
        assert_eq!(snap.consumers["svc"].state, ConsumerState::Failed);
    }

    #[tokio::test]
    async fn local_socket_close_aborts_dial_retries() {
        let endpoint = minimal_endpoint().await;
        let status = RuntimeStatus::new(vec!["svc".to_string()]);
        let state = test_state(
            endpoint,
            "127.0.0.1:0".parse().unwrap(),
            node_id(2),
            status,
            5000,
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        drop(client);

        let result = tokio::time::timeout(Duration::from_secs(1), forward_one(state, server_tcp))
            .await
            .expect("closing the local socket must cancel the retrying dial");
        assert!(result.is_ok(), "{result:?}");
    }
}
