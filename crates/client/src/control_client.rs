//! Client-side control plane: the session one group's consumers share, the
//! registrations and publishes sent over it, and the loop that keeps it alive.
//!
//! Flow on startup (one `Registration` per joined group):
//!
//! 1. Open a control connection to the server (`meshly-core/control`).
//! 2. Send `Hello { group_token, client_info }`, wait for `HelloOk`.
//! 3. For each service in the group, send `Register { service }` and receive
//!    `RegisterOk`.
//! 4. For each entry that asked for a public `uuid`, send `Publish` and record
//!    the URL from `PublishOk`. A refusal is a warning, never fatal: an old
//!    server without `[http]` must leave the group features working.
//!
//! The session then serves two purposes: it is the keep-alive whose death
//! makes the client reconnect, and it is what each group's consumers
//! `Subscribe` over instead of opening a control connection per dial.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, warn};

use meshly_core_common::alpn::alpn_control;
use meshly_core_common::auth::decode_unverified_claims;
use meshly_core_common::config_edit::CONFIG_EDIT_MAX_ERROR_MESSAGE_LEN;
use meshly_core_common::protocol::{
    CAPABILITY_CONFIG_EDIT, CAPABILITY_DISCOVER, CAPABILITY_MULTI_STREAM, CONTROL_ERR_CAPABILITY_DENIED,
    ConfigEdit, ConfigEditError, ConfigEditErrorKind, ConfigEditRequest, ConfigEditResponse,
    ConfigEditResult, ConfigEditState, Discover, DiscoverOk, Frame, Hello, HelloOk, PeerInfo,
    Register, RegisterOk, Subscribe, SubscribeOk,
};
use meshly_core_common::uuid::{redact_public_uuid, redact_public_uuid_in_url};

use crate::status::{self, AuthStatus, ControlState, RuntimeStatus};
use crate::{ClientEvent, ClientPhase, emit};

/// How often the client sends a control-plane heartbeat.
///
/// Should be strictly less than the server's `heartbeat.timeout_secs`
/// (default 90s) so the session never times out. 60s leaves comfortable
/// margin against the default and matches what server.toml ships.
pub const CLIENT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// How long the client waits for the server to finish a heartbeat stream.
///
/// The server shuts down its write side once it has recorded the heartbeat, so
/// waiting for that FIN is a real round-trip acknowledgement. A half-open
/// connection after a sleep/network switch fails this check and reconnects
/// instead of looking alive for the lifetime of the process.
pub const CLIENT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);

/// How often a group's peer snapshot is refreshed while the session is live.
const DISCOVER_INTERVAL: Duration = Duration::from_secs(30);

/// Upper bound on the initial discovery round, so a slow server cannot hold
/// back the `Registered` state (and therefore `--status` / `peers`).
const DISCOVER_FIRST_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound on a periodic discovery round, so a stalled half-open
/// connection cannot block the heartbeat arm of the session loop.
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(5);

/// Initial and maximum control-plane reconnect delay. The actual delay is
/// jittered down into `[half, full]` so a fleet of clients cannot stampede the
/// control plane at the same instant after a restart.
const CONTROL_RECONNECT_INITIAL_MS: u64 = 1_000;
const CONTROL_RECONNECT_MAX_MS: u64 = 60_000;

/// Consecutive transport-level `Publish` failures tolerated before
/// publishing is disabled for the process.
const MAX_PUBLISH_TRANSPORT_FAILURES: u32 = 3;

/// Upper bound on a config-edit target handler call. Shorter than the
/// server's 15 s forward timeout so a response still makes it back.
pub const CLIENT_CONFIG_EDIT_HANDLER_TIMEOUT: Duration = Duration::from_secs(12);
/// Upper bound on waiting for the server to answer a forwarded request.
pub const CLIENT_CONFIG_EDIT_TIMEOUT: Duration = Duration::from_secs(20);
/// How long `ConfigEditState` waits for the server to close the stream.
const CONFIG_EDIT_STATE_ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// Target-side hook called for a server-forwarded `ConfigEditRequest`.
///
/// `state` is the local advertisement (opt-in + exposure revision); `handle`
/// returns the response to send on the same bi-stream. Both are invoked off
/// the control read loop, and `handle` is bounded by the endpoint timeout.
pub trait ConfigEditHandler: Send + Sync + 'static {
    fn state(&self) -> ConfigEditState;
    fn handle(&self, request: ConfigEditRequest) -> ConfigEditResponse;
}

/// Handle for pushing a target's updated `ConfigEditState` into the client
/// engine. A change wakes the live control session and sends a fresh frame
/// immediately.
#[derive(Clone)]
pub struct ConfigEditStateHandle {
    tx: tokio::sync::watch::Sender<ConfigEditState>,
}

impl ConfigEditStateHandle {
    pub fn set(&self, state: ConfigEditState) {
        self.tx.send_replace(state);
    }

    pub fn set_state(&self, editable: bool, revision: u64) {
        self.tx.send_replace(ConfigEditState {
            editable,
            revision,
        });
    }

    pub fn current(&self) -> ConfigEditState {
        *self.tx.borrow()
    }
}

/// Optional config-edit target endpoint for the client engine.
pub struct ConfigEditEndpoint {
    handler: Arc<dyn ConfigEditHandler>,
    state_rx: tokio::sync::watch::Receiver<ConfigEditState>,
    handler_timeout: Duration,
}

impl ConfigEditEndpoint {
    /// Build an endpoint from a handler using the default 12 s timeout.
    pub fn new<H: ConfigEditHandler>(handler: H) -> (Arc<Self>, ConfigEditStateHandle) {
        Self::with_timeout(handler, CLIENT_CONFIG_EDIT_HANDLER_TIMEOUT)
    }

    /// Build from an `Arc` handler.
    pub fn from_arc(
        handler: Arc<dyn ConfigEditHandler>,
    ) -> (Arc<Self>, ConfigEditStateHandle) {
        let initial = handler.state();
        let (tx, state_rx) = tokio::sync::watch::channel(initial);
        (
            Arc::new(Self {
                handler,
                state_rx,
                handler_timeout: CLIENT_CONFIG_EDIT_HANDLER_TIMEOUT,
            }),
            ConfigEditStateHandle { tx },
        )
    }

    /// Build with an explicit handler timeout (tests / embedders with tighter
    /// local bounds).
    pub fn with_timeout<H: ConfigEditHandler>(
        handler: H,
        handler_timeout: Duration,
    ) -> (Arc<Self>, ConfigEditStateHandle) {
        let initial = handler.state();
        let (tx, state_rx) = tokio::sync::watch::channel(initial);
        (
            Arc::new(Self {
                handler: Arc::new(handler),
                state_rx,
                handler_timeout,
            }),
            ConfigEditStateHandle { tx },
        )
    }

    pub fn state(&self) -> ConfigEditState {
        *self.state_rx.borrow()
    }

    /// State to advertise after a fresh `HelloOk`: prefer a watch update that
    /// the embedder already pushed, otherwise ask the handler for its current
    /// state as required by the target hook contract.
    pub(crate) fn state_after_hello(&self) -> ConfigEditState {
        if self.state_rx.has_changed().unwrap_or(false) {
            *self.state_rx.borrow()
        } else {
            self.handler.state()
        }
    }

    pub fn state_receiver(&self) -> tokio::sync::watch::Receiver<ConfigEditState> {
        self.state_rx.clone()
    }

    async fn handle_bounded(
        &self,
        request: ConfigEditRequest,
        request_id: String,
    ) -> ConfigEditResponse {
        let handler = self.handler.clone();
        let panic_request_id = request_id.clone();
        let joined = tokio::task::spawn_blocking(move || {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler.handle(request)))
            {
                Ok(response) => response,
                Err(_) => ConfigEditResponse {
                    request_id: panic_request_id,
                    ok: false,
                    new_revision: None,
                    error: Some(ConfigEditError::new(
                        ConfigEditErrorKind::InternalError,
                        "config-edit handler failed",
                    )),
                },
            }
        });
        match tokio::time::timeout(self.handler_timeout, joined).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => ConfigEditResponse {
                request_id,
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::new(
                    ConfigEditErrorKind::InternalError,
                    "config-edit handler failed",
                )),
            },
            Err(_) => ConfigEditResponse {
                request_id,
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::new(
                    ConfigEditErrorKind::InternalError,
                    "config-edit handler timed out",
                )),
            },
        }
    }
}

impl std::fmt::Debug for ConfigEditEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigEditEndpoint")
            .field("state", &self.state())
            .field("handler_timeout", &self.handler_timeout)
            .finish()
    }
}

/// Validate an incoming request and run the target handler (if installed),
/// returning `None` only when there is no valid request id to answer.
async fn dispatch_config_edit(
    endpoint: Option<&ConfigEditEndpoint>,
    request: ConfigEditRequest,
) -> Option<ConfigEditResponse> {
    let request_id = request.request_id.clone();
    if meshly_core_common::config_edit::validate_request_id(&request_id).is_err() {
        return None;
    }
    if let Err(error) = request.validate() {
        return Some(ConfigEditResponse {
            request_id,
            ok: false,
            new_revision: None,
            error: Some(error),
        });
    }
    let Some(endpoint) = endpoint else {
        return Some(ConfigEditResponse {
            request_id,
            ok: false,
            new_revision: None,
            error: Some(ConfigEditError::new(
                ConfigEditErrorKind::CapabilityUnsupported,
                "no config-edit target handler installed",
            )),
        });
    };
    let base_revision = request.base_revision;
    let response = endpoint
        .handle_bounded(request, request_id.clone())
        .await;
    let revision_ok = !response.ok
        || response.new_revision == base_revision.checked_add(1);
    if response.request_id != request_id || response.validate().is_err() || !revision_ok {
        return Some(ConfigEditResponse {
            request_id,
            ok: false,
            new_revision: None,
            error: Some(ConfigEditError::new(
                ConfigEditErrorKind::InternalError,
                "config-edit handler returned an invalid response",
            )),
        });
    }
    Some(response)
}

/// Send the target's current `ConfigEditState` on a target-opened control
/// bi-stream. Callers MUST gate this on the server advertising `"config-edit"`.
pub async fn send_config_edit_state(conn: &Connection, state: ConfigEditState) -> Result<()> {
    let (mut send, mut recv) = conn.open_bi().await?;
    Frame::ConfigEditState(state).write_to(&mut send).await?;
    let _ = send.shutdown().await;
    // The server closes its write side without a response frame; waiting
    // briefly makes the update ordering visible to the next Discover.
    let _ = wait_for_stream_end(&mut recv, CONFIG_EDIT_STATE_ACK_TIMEOUT).await;
    Ok(())
}

/// Internal failure of one outbound `ConfigEdit` call, before it is folded
/// into either an `anyhow::Error` (low-level callers) or a contract-shaped
/// [`ConfigEditResult`] (embedder commands).
enum ConfigEditCallError {
    InvalidRequestId,
    Offline(String),
    TimedOut,
    Transport(anyhow::Error),
    Protocol(String),
    ServerRejected { code: u16, reason: String },
}

impl ConfigEditCallError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::InvalidRequestId => {
                anyhow::anyhow!("invalid config-edit request: invalid request_id")
            }
            Self::Offline(message) => anyhow::anyhow!(message),
            Self::TimedOut => anyhow::anyhow!("config-edit timed out waiting for result"),
            Self::Transport(error) => error,
            Self::Protocol(message) => anyhow::anyhow!(message),
            Self::ServerRejected { code, reason } => {
                anyhow::anyhow!("config-edit rejected: code={code} reason={reason}")
            }
        }
    }

    fn into_result(self, request_id: &str) -> ConfigEditResult {
        let (kind, message) = match self {
            Self::InvalidRequestId => (
                ConfigEditErrorKind::InvalidPayload,
                "invalid config-edit request_id".to_string(),
            ),
            Self::Offline(message) => (ConfigEditErrorKind::TargetOffline, message),
            Self::TimedOut => (
                ConfigEditErrorKind::TargetOffline,
                "config-edit timed out waiting for result".to_string(),
            ),
            Self::Transport(error) => (
                ConfigEditErrorKind::TargetOffline,
                format!("config-edit transport failed: {error}"),
            ),
            Self::Protocol(message) => (ConfigEditErrorKind::InternalError, message),
            Self::ServerRejected { code, reason } => (
                ConfigEditErrorKind::InternalError,
                format!("config-edit rejected: code={code} reason={reason}"),
            ),
        };
        let message = bounded_config_edit_message(message);
        ConfigEditResult {
            request_id: request_id.to_string(),
            ok: false,
            new_revision: None,
            error: Some(ConfigEditError::new(kind, message)),
        }
    }
}

/// Keep locally generated error messages within the contract's error length
/// cap so a local-result validation never fails on transport error text.
fn bounded_config_edit_message(mut message: String) -> String {
    if message.len() <= CONFIG_EDIT_MAX_ERROR_MESSAGE_LEN {
        return message;
    }
    let mut end = CONFIG_EDIT_MAX_ERROR_MESSAGE_LEN;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message
}

async fn config_edit_inner(
    conn: &Connection,
    target_node_id: &str,
    request_id: &str,
    base_revision: u64,
    payload: serde_json::Value,
) -> std::result::Result<ConfigEditResult, ConfigEditCallError> {
    let request = ConfigEdit {
        target_node_id: target_node_id.to_string(),
        request_id: request_id.to_string(),
        base_revision,
        payload,
    };
    if let Err(error) = request.validate() {
        if meshly_core_common::config_edit::validate_request_id(request_id).is_err() {
            return Err(ConfigEditCallError::InvalidRequestId);
        }
        return Ok(ConfigEditResult {
            request_id: request_id.to_string(),
            ok: false,
            new_revision: None,
            error: Some(error),
        });
    }

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|error| ConfigEditCallError::Transport(error.into()))?;
    Frame::ConfigEdit(request)
        .write_to(&mut send)
        .await
        .map_err(|error| ConfigEditCallError::Transport(error.into()))?;
    let _ = send.shutdown().await;
    let frame = match tokio::time::timeout(CLIENT_CONFIG_EDIT_TIMEOUT, Frame::read_from(&mut recv))
        .await
    {
        Err(_) => return Err(ConfigEditCallError::TimedOut),
        Ok(Err(error)) => return Err(ConfigEditCallError::Transport(error.into())),
        Ok(Ok(frame)) => frame,
    };
    match frame {
        Frame::ConfigEditResult(result) => {
            if result.request_id != request_id {
                return Err(ConfigEditCallError::Protocol(
                    "config-edit result request_id mismatch".to_string(),
                ));
            }
            result.validate().map_err(|error| {
                ConfigEditCallError::Protocol(format!(
                    "invalid config-edit result: {}",
                    error.kind
                ))
            })?;
            Ok(result)
        }
        Frame::ControlError { code, reason } => {
            if code == CONTROL_ERR_CAPABILITY_DENIED {
                return Ok(ConfigEditResult {
                    request_id: request_id.to_string(),
                    ok: false,
                    new_revision: None,
                    error: Some(ConfigEditError::new(
                        ConfigEditErrorKind::CapabilityUnsupported,
                        "server denied config-edit capability",
                    )),
                });
            }
            Err(ConfigEditCallError::ServerRejected { code, reason })
        }
        other => Err(ConfigEditCallError::Protocol(format!(
            "unexpected frame after config-edit: tag=0x{:02x}",
            other.tag()
        ))),
    }
}

async fn config_edit_with_capabilities_inner(
    conn: &Connection,
    capabilities: &[String],
    target_node_id: &str,
    request_id: &str,
    base_revision: u64,
    payload: serde_json::Value,
) -> std::result::Result<ConfigEditResult, ConfigEditCallError> {
    if !capabilities.iter().any(|c| c == CAPABILITY_CONFIG_EDIT) {
        if meshly_core_common::config_edit::validate_request_id(request_id).is_err() {
            return Err(ConfigEditCallError::InvalidRequestId);
        }
        return Ok(ConfigEditResult {
            request_id: request_id.to_string(),
            ok: false,
            new_revision: None,
            error: Some(ConfigEditError::new(
                ConfigEditErrorKind::CapabilityUnsupported,
                "server does not advertise config-edit",
            )),
        });
    }
    config_edit_inner(
        conn,
        target_node_id,
        request_id,
        base_revision,
        payload,
    )
    .await
}

/// Send a `ConfigEdit` to a target through the server and await the
/// `ConfigEditResult`. Callers MUST gate this on the server advertising
/// `"config-edit"`; use [`config_edit_with_capabilities`] or
/// [`ControlSession::config_edit`] for the gated path.
pub async fn config_edit(
    conn: &Connection,
    target_node_id: &str,
    request_id: &str,
    base_revision: u64,
    payload: serde_json::Value,
) -> Result<ConfigEditResult> {
    config_edit_inner(conn, target_node_id, request_id, base_revision, payload)
        .await
        .map_err(ConfigEditCallError::into_anyhow)
}

/// Gated initiator call: if the server did not advertise `"config-edit"` in
/// `HelloOk.capabilities`, return a typed `capability_unsupported` result
/// without opening a stream or sending any new frame.
pub async fn config_edit_with_capabilities(
    conn: &Connection,
    capabilities: &[String],
    target_node_id: &str,
    request_id: &str,
    base_revision: u64,
    payload: serde_json::Value,
) -> Result<ConfigEditResult> {
    config_edit_with_capabilities_inner(
        conn,
        capabilities,
        target_node_id,
        request_id,
        base_revision,
        payload,
    )
    .await
    .map_err(ConfigEditCallError::into_anyhow)
}

/// Protocol handler for incoming control connections on the client side.
///
/// The server sends periodic Heartbeat frames over the control connection;
/// we accept those bi-streams, read the heartbeat, and reply with a
/// heartbeat of our own. The connection is otherwise idle.
#[derive(Debug, Default)]
pub struct ControlResponseHandler;

impl ProtocolHandler for ControlResponseHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        // We don't initiate anything; we just consume server-pushed frames.
        let remote = conn.remote_id().fmt_short().to_string();
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(p) => p,
                Err(_) => return Ok(()),
            };
            let frame = match Frame::read_from(&mut recv).await {
                Ok(f) => f,
                Err(_) => break,
            };
            if let Frame::Heartbeat = frame {
                tracing::debug!(remote = %remote, "client: heartbeat received");
                let _ = Frame::Heartbeat.write_to(&mut send).await;
            }
            let _ = send.shutdown().await;
        }
        Ok(())
    }
}

/// One service to register on a group's control session.
#[derive(Debug, Clone)]
pub struct ServiceRegistration {
    pub name: String,
    /// `"tcp"` | `"static"` | `"ssh"`. Advisory metadata for `Discover`.
    pub kind: String,
    /// True when the provider configured its own `shared_secret`, so peers
    /// must not assume the group `data_key` works.
    pub requires_service_secret: bool,
}

/// Everything one group's control session needs to bring itself up.
#[derive(Clone)]
pub struct Registration {
    /// The `scope_key` (or legacy token) sent in `Hello.group_token`.
    pub scope_key: String,
    pub client_info: String,
    /// Human-readable node name for `Discover` results.
    pub node_label: Option<String>,
    /// Services scoped to this group, in config order.
    pub services: Vec<ServiceRegistration>,
    /// Services that asked for a public uuid and belong to this group.
    pub publishes: Vec<PublishRequest>,
}

/// A live, authenticated control session.
#[derive(Debug)]
pub struct ControlSession {
    pub conn: Connection,
    /// `HelloOk.authenticated` (None for an older server).
    pub authenticated: Option<bool>,
    /// `HelloOk.capabilities`. Empty means the server is older than groups
    /// and must not be sent `Discover`.
    pub capabilities: Vec<String>,
    /// Per-service `Publish` outcomes (empty when nothing asked for a uuid).
    pub outcomes: Vec<PublishOutcome>,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field(
                "scope_key",
                &meshly_core_common::group::redact_scope_key(&self.scope_key),
            )
            .field("client_info", &self.client_info)
            .field("node_label", &self.node_label)
            .field("services", &self.services)
            .field("publishes", &self.publishes)
            .finish()
    }
}

impl ControlSession {
    /// Whether the server advertised the given capability.
    pub fn supports(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c == capability)
    }

    /// Gated `ConfigEditState` send; no frame is sent to an old server.
    pub async fn send_config_edit_state(&self, state: ConfigEditState) -> Result<()> {
        if !self.supports(CAPABILITY_CONFIG_EDIT) {
            anyhow::bail!("server does not advertise config-edit");
        }
        send_config_edit_state(&self.conn, state).await
    }

    /// Gated initiator call; returns typed `capability_unsupported` without
    /// sending if this server did not advertise `"config-edit"`.
    pub async fn config_edit(
        &self,
        target_node_id: &str,
        request_id: &str,
        base_revision: u64,
        payload: serde_json::Value,
    ) -> Result<ConfigEditResult> {
        config_edit_with_capabilities(
            &self.conn,
            &self.capabilities,
            target_node_id,
            request_id,
            base_revision,
            payload,
        )
        .await
    }
}

/// Open a control connection to the server, send `Hello`, register the
/// group's services, then publish the ones that carry a `uuid`.
///
/// One `Registration` corresponds to exactly one joined group: a client with
/// two `[[join]]` entries calls this twice, separately, so a failure in one
/// group never touches the other.
///
/// A failed `Publish` is **not** fatal: an old server without `[http]`
/// answers with `ControlError`, and the group functionality must keep
/// working. The caller warns and moves on.
///
/// `server` accepts either a bare [`iroh::EndpointId`] (identity only, resolved
/// through n0's DNS/pkarr) or a full [`EndpointAddr`] carrying the
/// `addrs` / `relay_url` hints a discovery document supplied. Taking
/// `impl Into<EndpointAddr>` keeps existing callers unchanged while letting the
/// engine pass everything it resolved.
pub async fn register_with_server(
    endpoint: &Endpoint,
    server: impl Into<EndpointAddr>,
    registration: &Registration,
    auth_token: Option<&str>,
) -> Result<ControlSession> {
    register_with_server_inner(endpoint, server, registration, auth_token, false).await
}

/// [`register_with_server`] with an explicit choice of whether to advertise
/// the `"config-edit"` target capability in `Hello.capabilities`.
pub async fn register_with_server_with_config_edit(
    endpoint: &Endpoint,
    server: impl Into<EndpointAddr>,
    registration: &Registration,
    auth_token: Option<&str>,
    advertise_config_edit: bool,
) -> Result<ControlSession> {
    register_with_server_inner(
        endpoint,
        server,
        registration,
        auth_token,
        advertise_config_edit,
    )
    .await
}

async fn register_with_server_inner(
    endpoint: &Endpoint,
    server: impl Into<EndpointAddr>,
    registration: &Registration,
    auth_token: Option<&str>,
    advertise_config_edit: bool,
) -> Result<ControlSession> {
    let alpn = alpn_control();
    let conn = endpoint
        .connect(server.into(), &alpn)
        .await
        .context("connect to server control plane")?;

    // 1. Hello. `multi-stream` says this client's provider handlers serve
    //    many data streams per QUIC connection, so the server may pool the
    //    connection instead of dialing one per relayed stream.
    let (mut send, mut recv) = conn.open_bi().await?;
    let mut capabilities = vec![CAPABILITY_MULTI_STREAM.to_string()];
    if advertise_config_edit {
        capabilities.push(CAPABILITY_CONFIG_EDIT.to_string());
    }
    Frame::Hello(Hello {
        group_token: registration.scope_key.clone(),
        client_info: registration.client_info.clone(),
        node_label: registration.node_label.clone(),
        auth_token: auth_token.map(str::to_string),
        capabilities,
    })
    .write_to(&mut send)
    .await?;
    let hello_ok = Frame::read_from(&mut recv).await?;
    let (capabilities, authenticated) = match hello_ok {
        Frame::HelloOk(HelloOk {
            session_id,
            capabilities,
            authenticated,
        }) => {
            info!(
                session_id,
                capabilities = ?capabilities,
                "server hello-ok received"
            );
            (capabilities, authenticated)
        }
        Frame::ControlError { code, reason } => {
            anyhow::bail!("server rejected hello: code={code} reason={reason}");
        }
        other => anyhow::bail!("unexpected frame after hello: {other:?}"),
    };
    let _ = send.shutdown().await;
    drop(recv);

    // 2. Register each service on a fresh bi-stream, in the order given.
    for service in &registration.services {
        let (mut s, mut r) = conn.open_bi().await?;
        Frame::Register(Register {
            service: service.name.clone(),
            kind: Some(service.kind.clone()),
            requires_service_secret: service.requires_service_secret,
        })
        .write_to(&mut s)
        .await?;
        let resp = Frame::read_from(&mut r).await?;
        match resp {
            Frame::RegisterOk(RegisterOk { service: name }) => {
                info!(service = %name, group_service = %service.name, "server registered service");
            }
            Frame::ControlError { code, reason } => {
                anyhow::bail!(
                    "server rejected register({}): code={code} reason={reason}",
                    service.name
                );
            }
            other => anyhow::bail!("unexpected frame after register: {other:?}"),
        }
        let _ = s.shutdown().await;
        drop(r);
    }

    // 3. Publish each service that asked for a public uuid. Errors are
    //    recorded, never fatal: "public not available" must not take the
    //    group features down with it.
    let mut outcomes = Vec::with_capacity(registration.publishes.len());
    for req in &registration.publishes {
        let mut outcome = PublishOutcome {
            service: req.service.clone(),
            uuid: req.uuid.clone(),
            url: None,
            error: None,
            refused: false,
            code: None,
        };
        match publish_one(&conn, req).await {
            Ok(url) => outcome.url = Some(url),
            Err(e) => {
                outcome.error = Some(e.message);
                // An explicit `ControlError` (not enabled / uuid taken /
                // not the owner) will not change by reconnecting. A
                // transport failure might, so the caller retries it a few
                // times before giving up.
                outcome.refused = e.refused;
                outcome.code = e.code;
            }
        }
        outcomes.push(outcome);
    }

    Ok(ControlSession {
        conn,
        authenticated,
        capabilities,
        outcomes,
    })
}

/// Ask the server for this group's online peers.
///
/// Only call this when [`ControlSession::supports`] the `"discover"`
/// capability: an old server would answer `UnknownTag` and drop the session.
pub async fn discover(conn: &Connection) -> Result<Vec<PeerInfo>> {
    let (mut send, mut recv) = conn.open_bi().await?;
    Frame::Discover(Discover {}).write_to(&mut send).await?;
    let resp = Frame::read_from(&mut recv).await?;
    let _ = send.shutdown().await;
    match resp {
        Frame::DiscoverOk(DiscoverOk { peers }) => Ok(peers),
        Frame::ControlError { code, reason } => {
            anyhow::bail!("discover rejected: code={code} reason={reason}")
        }
        other => anyhow::bail!("unexpected frame after discover: {other:?}"),
    }
}

/// Resolve a service's provider on an existing control session.
///
/// Consumers share the group's long-lived session instead of opening (and
/// immediately closing) a control connection per dial, which is what keeps a
/// single node's identity and session consistent across many consumers.
pub async fn subscribe_on(conn: &Connection, service: &str) -> Result<Option<iroh::EndpointId>> {
    let (mut send, mut recv) = conn.open_bi().await?;
    Frame::Subscribe(Subscribe {
        service: service.to_string(),
    })
    .write_to(&mut send)
    .await?;
    let resp = Frame::read_from(&mut recv).await?;
    let _ = send.shutdown().await;
    match resp {
        Frame::SubscribeOk(SubscribeOk {
            provider_node_id, ..
        }) => match provider_node_id {
            Some(id) => Ok(Some(
                meshly_core_common::parse_endpoint_id(&id)
                    .with_context(|| format!("invalid provider id {id:?}"))?,
            )),
            None => Ok(None),
        },
        Frame::ControlError { code, reason } => {
            anyhow::bail!("subscribe rejected: code={code} reason={reason}")
        }
        other => anyhow::bail!("unexpected frame after subscribe: {other:?}"),
    }
}

/// Handle on one group's control session, shared by that group's consumers.
///
/// The control loop installs the live `Connection` here after every
/// registration and clears it when the session dies; consumers wait for it
/// rather than racing the reconnect loop.
pub struct GroupControl {
    /// Local group name (what the config calls it).
    pub name: String,
    /// `scope_key` / legacy token presented in `Hello`. Never logged in full.
    pub scope_key: String,
    conn: tokio::sync::Mutex<Option<Connection>>,
    capabilities: tokio::sync::RwLock<Vec<String>>,
    ready: tokio::sync::Notify,
    /// Wakes the live session's loop for an immediate peer discovery
    /// refresh. A request made while offline stores one permit, so the next
    /// live session consumes it promptly.
    refresh_peers: tokio::sync::Notify,
}

impl std::fmt::Debug for GroupControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupControl")
            .field("name", &self.name)
            .field(
                "scope_key",
                &meshly_core_common::group::redact_scope_key(&self.scope_key),
            )
            .finish()
    }
}

impl GroupControl {
    pub fn new(name: &str, scope_key: &str) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            scope_key: scope_key.to_string(),
            conn: tokio::sync::Mutex::new(None),
            capabilities: tokio::sync::RwLock::new(Vec::new()),
            ready: tokio::sync::Notify::new(),
            refresh_peers: tokio::sync::Notify::new(),
        })
    }

    /// Request one immediate peer discovery refresh on this group's live
    /// control loop. Non-blocking; the loop performs the same bounded
    /// `Discover` refresh it uses on its periodic tick.
    pub fn request_peer_refresh(&self) {
        self.refresh_peers.notify_one();
    }

    /// Install (or clear) the live control connection.
    pub async fn set_connection(&self, conn: Option<Connection>) {
        if conn.is_none() {
            self.capabilities.write().await.clear();
        }
        *self.conn.lock().await = conn;
        // Wake every waiting consumer; each re-reads the slot.
        self.ready.notify_waiters();
    }

    /// Install (or clear) the live control connection plus the `HelloOk`
    /// capability snapshot for that session. Capabilities are published
    /// before the connection so a reader that observes the connection also
    /// observes its capability set.
    pub async fn set_connection_with_capabilities(
        &self,
        conn: Option<Connection>,
        capabilities: Vec<String>,
    ) {
        *self.capabilities.write().await = capabilities;
        *self.conn.lock().await = conn;
        self.ready.notify_waiters();
    }

    /// The live session's advertised server capabilities (empty when offline).
    pub async fn capabilities(&self) -> Vec<String> {
        self.capabilities.read().await.clone()
    }

    /// Whether the current live session's server advertised `capability`.
    pub async fn supports(&self, capability: &str) -> bool {
        self.capabilities
            .read()
            .await
            .iter()
            .any(|c| c == capability)
    }

    async fn config_edit_with_live_session(
        &self,
        target_node_id: &str,
        request_id: &str,
        base_revision: u64,
        payload: serde_json::Value,
    ) -> std::result::Result<ConfigEditResult, ConfigEditCallError> {
        let conn = self
            .wait_connection(ControlWait::TIMEOUT)
            .await
            .ok_or_else(|| {
                ConfigEditCallError::Offline(format!(
                    "group {:?} has no live control session yet",
                    self.name
                ))
            })?;
        let capabilities = self.capabilities.read().await.clone();
        config_edit_with_capabilities_inner(
            &conn,
            &capabilities,
            target_node_id,
            request_id,
            base_revision,
            payload,
        )
        .await
    }

    /// Gated initiator API: send a `ConfigEdit` through this group's live
    /// session and await the `ConfigEditResult`.
    pub async fn config_edit(
        &self,
        target_node_id: &str,
        request_id: &str,
        base_revision: u64,
        payload: serde_json::Value,
    ) -> Result<ConfigEditResult> {
        self.config_edit_with_live_session(
            target_node_id,
            request_id,
            base_revision,
            payload,
        )
        .await
        .map_err(ConfigEditCallError::into_anyhow)
    }

    /// Command-channel variant of [`Self::config_edit`] that always returns a
    /// contract-shaped [`ConfigEditResult`]: local/transport failures become
    /// typed errors carrying the original `request_id` instead of aborting
    /// the caller. Capability gating is still applied before any frame is
    /// sent.
    pub async fn config_edit_result(
        &self,
        target_node_id: &str,
        request_id: &str,
        base_revision: u64,
        payload: serde_json::Value,
    ) -> ConfigEditResult {
        match self
            .config_edit_with_live_session(
                target_node_id,
                request_id,
                base_revision,
                payload,
            )
            .await
        {
            Ok(result) => result,
            Err(error) => error.into_result(request_id),
        }
    }

    /// Gated target state update through this group's live session.
    pub async fn send_config_edit_state(&self, state: ConfigEditState) -> Result<()> {
        let conn = self
            .wait_connection(ControlWait::TIMEOUT)
            .await
            .ok_or_else(|| {
                anyhow::anyhow!("group {:?} has no live control session yet", self.name)
            })?;
        if !self.supports(CAPABILITY_CONFIG_EDIT).await {
            anyhow::bail!("server does not advertise config-edit");
        }
        send_config_edit_state(&conn, state).await
    }

    /// Wait up to `timeout` for a live control connection.
    pub async fn wait_connection(&self, timeout: Duration) -> Option<Connection> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(conn) = self.conn.lock().await.clone() {
                return Some(conn);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            if tokio::time::timeout(remaining, self.ready.notified())
                .await
                .is_err()
            {
                return None;
            }
        }
    }

    /// Resolve `service`'s provider on this group's session.
    pub async fn subscribe(&self, service: &str) -> Result<Option<iroh::EndpointId>> {
        let conn = self
            .wait_connection(ControlWait::TIMEOUT)
            .await
            .ok_or_else(|| {
                anyhow::anyhow!("group {:?} has no live control session yet", self.name)
            })?;
        subscribe_on(&conn, service).await
    }

    /// Fetch this group's discovered peers, when the session is live.
    pub async fn discover(&self) -> Result<Vec<PeerInfo>> {
        let conn = self
            .wait_connection(ControlWait::TIMEOUT)
            .await
            .ok_or_else(|| {
                anyhow::anyhow!("group {:?} has no live control session yet", self.name)
            })?;
        discover(&conn).await
    }
}

/// How long a consumer waits for its group's control session before failing
/// the dial attempt (the consumer retries with its own backoff).
struct ControlWait;
impl ControlWait {
    const TIMEOUT: Duration = Duration::from_secs(5);
}

/// One already-registered service to publish.
#[derive(Clone)]
pub struct PublishRequest {
    pub service: String,
    pub uuid: String,
}

impl std::fmt::Debug for PublishRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishRequest")
            .field("service", &self.service)
            .field("uuid", &redact_public_uuid(&self.uuid))
            .finish()
    }
}

/// Result of one `Publish` attempt.
#[derive(Clone)]
pub struct PublishOutcome {
    pub service: String,
    pub uuid: String,
    /// Authoritative public URL, when the server accepted.
    pub url: Option<String>,
    /// Why the server refused (old server, uuid collision, bad uuid, ...).
    pub error: Option<String>,
    /// True when the server answered with `ControlError` rather than the
    /// connection dying. Such a failure is permanent for this config and
    /// must not be retried on every reconnect.
    pub refused: bool,
    /// `ControlError.code` when the server refused (e.g. 6 sign-in required).
    pub code: Option<u16>,
}

impl std::fmt::Debug for PublishOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishOutcome")
            .field("service", &self.service)
            .field("uuid", &redact_public_uuid(&self.uuid))
            .field(
                "url",
                &self
                    .url
                    .as_deref()
                    .map(|url| redact_public_uuid_in_url(url, &self.uuid)),
            )
            .field("error", &self.error)
            .field("refused", &self.refused)
            .field("code", &self.code)
            .finish()
    }
}

/// A failed `Publish`, split into "the server said no" and "the wire broke".
struct PublishError {
    message: String,
    refused: bool,
    code: Option<u16>,
}

#[allow(dead_code)]
impl PublishError {
    fn refused(message: String) -> Self {
        Self {
            code: None,
            message,
            refused: true,
        }
    }

    fn transport(error: impl std::fmt::Display) -> Self {
        Self {
            message: format!("{error}"),
            refused: false,
            code: None,
        }
    }
}

async fn publish_one(
    conn: &Connection,
    req: &PublishRequest,
) -> std::result::Result<String, PublishError> {
    use meshly_core_common::protocol::Publish;
    let (mut s, mut r) = conn.open_bi().await.map_err(PublishError::transport)?;
    Frame::Publish(Publish {
        service: req.service.clone(),
        uuid: req.uuid.clone(),
    })
    .write_to(&mut s)
    .await
    .map_err(PublishError::transport)?;
    let resp = Frame::read_from(&mut r)
        .await
        .map_err(PublishError::transport)?;
    let _ = s.shutdown().await;
    match resp {
        Frame::PublishOk(ok) => {
            let redacted_url = redact_public_uuid_in_url(&ok.url, &ok.uuid);
            info!(
                service = %ok.service,
                url = %redacted_url,
                "public endpoint published"
            );
            Ok(ok.url)
        }
        Frame::ControlError { code, reason } => {
            // 6 = CONTROL_ERR_AUTH_REQUIRED. Give the user the one action
            // that fixes it, and keep the group mesh untouched.
            let message = if code == meshly_core_common::protocol::CONTROL_ERR_AUTH_REQUIRED {
                "sign-in required (run 'meshly-core-client login')".to_string()
            } else if code == meshly_core_common::protocol::CONTROL_ERR_CAPABILITY_DENIED {
                "account plan does not entitle public publishing".to_string()
            } else {
                format!(
                    "server rejected publish({}): code={code} reason={reason}",
                    req.service
                )
            };
            Err(PublishError {
                message,
                refused: true,
                code: Some(code),
            })
        }
        other => Err(PublishError::transport(anyhow::anyhow!(
            "unexpected frame after publish: {other:?}"
        ))),
    }
}

/// Best-effort withdrawal of every published endpoint.
///
/// Called on shutdown only. A failure is irrelevant (the process is going
/// away, and the server drops published endpoints with the session anyway),
/// so this never propagates an error and each attempt is time-bounded.
pub async fn unpublish_all(conn: &Connection, services: &[String]) {
    use meshly_core_common::protocol::Unpublish;
    for service in services {
        let attempt = async {
            let (mut s, mut r) = conn.open_bi().await?;
            Frame::Unpublish(Unpublish {
                service: service.clone(),
            })
            .write_to(&mut s)
            .await?;
            let _ = Frame::read_from(&mut r).await;
            let _ = s.shutdown().await;
            Ok::<(), anyhow::Error>(())
        };
        match tokio::time::timeout(Duration::from_secs(2), attempt).await {
            Ok(Ok(())) => debug!(service = %service, "public endpoint withdrawn"),
            _ => debug!(service = %service, "unpublish failed or timed out; ignoring"),
        }
    }
}

/// Everything one group's control-plane task needs, so it does not borrow
/// from the engine.
pub(crate) struct ControlContext {
    pub(crate) endpoint: Endpoint,
    /// Control-plane identity **plus** every resolved dial hint. Shared so a
    /// background discovery refresh updates future reconnect attempts.
    pub(crate) server_addr: Arc<tokio::sync::RwLock<EndpointAddr>>,
    /// Shared handle consumers use to reach this group's session.
    pub(crate) control: Arc<GroupControl>,
    pub(crate) registration: Registration,
    pub(crate) group_name: String,
    /// Flipped once publishing is given up for this process: immediately on
    /// an explicit `ControlError` (permanent: not enabled / uuid taken / not
    /// the owner), or after [`MAX_PUBLISH_TRANSPORT_FAILURES`] consecutive
    /// transport failures (an old server closes the session when it sees tag
    /// 0x17, so retrying forever would churn the control connection). A
    /// single transient EOF does not disable it. A restart of the client
    /// retries from zero.
    pub(crate) publish_disabled: Arc<AtomicBool>,
    /// Consecutive rounds in which at least one `Publish` failed at the
    /// transport level. Reset by a round with no failures.
    pub(crate) publish_failures: Arc<AtomicU32>,
    pub(crate) status: Arc<RuntimeStatus>,
    pub(crate) events: tokio::sync::mpsc::Sender<ClientEvent>,
    pub(crate) cancel: crate::CancellationToken,
    pub(crate) auth: crate::auth::AuthCredential,
    pub(crate) config_edit: Option<Arc<ConfigEditEndpoint>>,
}

/// Register once, then keep one group's session alive; reconnect on failure.
///
/// Every joined group has its own invocation of this loop and its own
/// `Connection`, so a revocation or network failure in one group leaves the
/// others registered and their services reachable.
/// Exponential, jittered reconnect schedule for one group's control loop.
struct ControlBackoff {
    next_ms: u64,
}

impl ControlBackoff {
    fn new() -> Self {
        Self {
            next_ms: CONTROL_RECONNECT_INITIAL_MS,
        }
    }

    fn reset(&mut self) {
        self.next_ms = CONTROL_RECONNECT_INITIAL_MS;
    }

    /// Return the jittered delay for this attempt and advance the base.
    fn next_delay_ms(&mut self, jitter_unit: f64) -> u64 {
        let base = self.next_ms;
        self.next_ms = base
            .saturating_mul(2)
            .min(CONTROL_RECONNECT_MAX_MS);
        crate::jittered_delay_ms(base, jitter_unit)
    }
}

pub(crate) async fn control_loop(ctx: ControlContext) {
    let mut last_auth_token: Option<String> = None;
    let mut backoff = ControlBackoff::new();
    loop {
        if ctx.cancel.is_cancelled() {
            return;
        }
        ctx.control.set_connection(None).await;
        ctx.status
            .set_group_control_state(&ctx.group_name, ControlState::Registering, None)
            .await;

        // Resolve the token per attempt so `AuthCredential::File` picks up a
        // `login` that happened while the loop was reconnecting.
        let auth_token = ctx.auth.resolve();
        if auth_token != last_auth_token {
            // A credential change invalidates an earlier auth refusal;
            // retry Publish so a `login` performed while running recovers.
            ctx.publish_disabled.store(false, Ordering::Relaxed);
            last_auth_token = auth_token.clone();
        }
        update_auth_status(&ctx, auth_token.as_deref()).await;

        // A refused Publish disables publishing for the rest of this
        // process. Group registration is unaffected.
        let mut registration = ctx.registration.clone();
        if ctx.publish_disabled.load(Ordering::Relaxed) {
            registration.publishes.clear();
        }

        let server_addr = ctx.server_addr.read().await.clone();
        let registered = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return,
            r = register_with_server_inner(
                &ctx.endpoint,
                server_addr,
                &registration,
                auth_token.as_deref(),
                ctx.config_edit.is_some(),
            ) => r,
        };

        match registered {
            Ok(session) => {
                backoff.reset();
                let conn = session.conn.clone();
                let supports_config_edit = session.supports(CAPABILITY_CONFIG_EDIT);
                // Consumers can only subscribe once the session is live.
                ctx.control
                    .set_connection_with_capabilities(
                        Some(conn.clone()),
                        session.capabilities.clone(),
                    )
                    .await;
                info!(group = %ctx.group_name, "registered with server");
                // Advertise the target's initial state after HelloOk, but only
                // when the server advertised the capability (old servers must
                // never see a new tag).
                if supports_config_edit
                    && let Some(config_edit) = ctx.config_edit.as_ref()
                {
                    let state = config_edit.state_after_hello();
                    if let Err(e) = send_config_edit_state(&conn, state).await {
                        debug!(
                            group = %ctx.group_name,
                            err = %e,
                            "config-edit state frame failed; continuing session"
                        );
                    }
                }
                if session.authenticated == Some(false) && auth_token.is_some() {
                    warn!(
                        group = %ctx.group_name,
                        "server did not accept the entitlement token; managed relay/publish may be refused"
                    );
                    ctx.status
                        .set_auth_warning(Some(
                            "server rejected the entitlement token; managed relay and public publish are unavailable"
                                .into(),
                        ))
                        .await;
                }

                // Fill the peer snapshot *before* publishing `Registered`, so
                // the first settled status an embedder (or `--status` /
                // `peers`) sees already has discovery data. Bounded so a
                // stalled server cannot delay registration.
                let discovery = session.supports(CAPABILITY_DISCOVER);
                if discovery {
                    let refresh = refresh_peers(&conn, &ctx.group_name, &ctx.status);
                    if tokio::time::timeout(DISCOVER_FIRST_TIMEOUT, refresh)
                        .await
                        .is_err()
                    {
                        debug!(
                            group = %ctx.group_name,
                            "initial group discovery timed out; continuing"
                        );
                    }
                }
                ctx.status
                    .set_group_control_state(&ctx.group_name, ControlState::Registered, None)
                    .await;

                apply_publish_outcomes(&ctx, &session.outcomes).await;
                emit(&ctx.events, ClientEvent::Phase(ClientPhase::Registered));

                let published: Vec<String> = ctx
                    .registration
                    .publishes
                    .iter()
                    .filter(|p| {
                        session
                            .outcomes
                            .iter()
                            .any(|o| o.service == p.service && o.url.is_some())
                    })
                    .map(|p| p.service.clone())
                    .collect();

                if !discovery {
                    debug!(
                        group = %ctx.group_name,
                        "server did not advertise `discover`; skipping group discovery"
                    );
                }
                keep_session(
                    conn,
                    &ctx.group_name,
                    discovery,
                    &ctx.status,
                    &published,
                    &ctx.cancel,
                    ctx.config_edit.clone(),
                    supports_config_edit,
                    ctx.control.clone(),
                )
                .await;
                ctx.control.set_connection(None).await;
                let delay_ms = backoff.next_delay_ms(rand::random::<f64>());
                debug!(
                    group = %ctx.group_name,
                    retry_in_ms = delay_ms,
                    "control session closed; reconnecting"
                );
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
            }
            Err(e) => {
                let delay_ms = backoff.next_delay_ms(rand::random::<f64>());
                warn!(group = %ctx.group_name, err = %e,
                    retry_in_ms = delay_ms,
                    "register with server failed; retrying with backoff");
                let msg = format!("{e:#}");
                ctx.control.set_connection(None).await;
                ctx.status
                    .set_group_control_state(
                        &ctx.group_name,
                        ControlState::Reconnecting,
                        Some(&msg),
                    )
                    .await;
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
            }
        }
        if ctx.cancel.is_cancelled() {
            return;
        }
    }
}

/// Publish a sign-in snapshot without ever exposing the token.
async fn update_auth_status(ctx: &ControlContext, token: Option<&str>) {
    let mut auth = AuthStatus {
        signed_in: false,
        source: ctx.auth.source().map(str::to_string),
        ..AuthStatus::default()
    };
    if let Some(token) = token {
        match decode_unverified_claims(token) {
            Ok(claims) => {
                auth.signed_in = true;
                auth.plan = Some(claims.plan.clone());
                auth.scopes = claims.scopes.clone();
                auth.expires_at = Some(claims.exp);
                auth.user_id = Some(claims.sub.clone());
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if claims.exp <= now {
                    auth.warning =
                        Some("entitlement token expired; run 'meshly-core-client login'".into());
                }
            }
            Err(e) => {
                auth.warning = Some(format!("stored token is not verifiable here: {e}"));
            }
        }
    } else if !matches!(ctx.auth, crate::auth::AuthCredential::None) {
        auth.warning =
            Some("not signed in; managed relay and public publish are unavailable".into());
    }
    ctx.status.set_auth(auth).await;
}

/// Fold one publish round into the status snapshot and the failure budget.
async fn apply_publish_outcomes(ctx: &ControlContext, outcomes: &[PublishOutcome]) {
    let any_error = outcomes.iter().any(|o| o.error.is_some());
    let refused = outcomes.iter().any(|o| o.refused);
    if any_error {
        // A server refusal is permanent; a transport error gets a few
        // reconnect attempts first.
        let failures = if refused {
            ctx.publish_failures.load(Ordering::Relaxed)
        } else {
            ctx.publish_failures.fetch_add(1, Ordering::Relaxed) + 1
        };
        if should_disable_publishing(refused, failures) {
            ctx.publish_disabled.store(true, Ordering::Relaxed);
            warn!(
                group = %ctx.group_name,
                refused,
                consecutive_transport_failures = failures,
                "public publishing disabled for this process; \
                 group features are unaffected. Restart the client to retry publishing."
            );
        }
    } else if !outcomes.is_empty() {
        // A clean round resets the transient-failure budget.
        ctx.publish_failures.store(0, Ordering::Relaxed);
    }
    for outcome in outcomes {
        match (&outcome.url, &outcome.error) {
            (Some(url), _) => {
                ctx.status.set_publisher_url(&outcome.service, url).await;
            }
            (None, Some(err)) => {
                // Degradation, not failure: an old server, or a uuid
                // collision, must not stop the group path.
                warn!(
                    group = %ctx.group_name,
                    service = %outcome.service,
                    uuid_prefix = %redact_public_uuid(&outcome.uuid),
                    err = %err,
                    "public endpoint unavailable; group access continues"
                );
                ctx.status.set_publisher_error(&outcome.service, err).await;
            }
            (None, None) => {}
        }
    }
}

/// Hold one registered control session open until it dies or we are cancelled.
///
/// Two things must happen concurrently on the same connection: the server
/// pushes heartbeats to us on bi-streams it opens, and we push heartbeats to
/// it. iroh does not auto-drain incoming streams, so the drain loop has to run
/// or the server's writer eventually stalls on flow control.
#[allow(clippy::too_many_arguments)] // signalled inputs for the live control session
async fn keep_session(
    conn: iroh::endpoint::Connection,
    group_name: &str,
    discovery: bool,
    status: &Arc<RuntimeStatus>,
    published: &[String],
    cancel: &crate::CancellationToken,
    config_edit: Option<Arc<ConfigEditEndpoint>>,
    supports_config_edit: bool,
    control: Arc<GroupControl>,
) {
    // The first snapshot was taken by `control_loop` before it reported
    // `Registered`; only the periodic refreshes happen here.

    let mut drain = {
        let conn = conn.clone();
        let drain_config_edit = if supports_config_edit {
            config_edit.clone()
        } else {
            None
        };
        tokio::spawn(async move {
            loop {
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(p) => p,
                    Err(_) => return,
                };
                let frame = match Frame::read_from(&mut recv).await {
                    Ok(frame) => frame,
                    Err(_) => {
                        let _ = send.shutdown().await;
                        continue;
                    }
                };
                if let Frame::ConfigEditRequest(request) = frame
                    && supports_config_edit
                {
                    let endpoint = drain_config_edit.clone();
                    // Dispatch off the read loop; the handler is bounded
                    // by its timeout and a panic becomes internal_error.
                    tokio::spawn(async move {
                        let response = dispatch_config_edit(endpoint.as_deref(), request).await;
                        if let Some(response) = response {
                            let _ = Frame::ConfigEditResponse(response)
                                .write_to(&mut send)
                                .await;
                        }
                        let _ = send.shutdown().await;
                        drop(recv);
                    });
                    continue;
                }
                let _ = send.shutdown().await;
            }
        })
    };

    let mut state_changes = if supports_config_edit {
        config_edit.as_ref().map(|endpoint| {
            let mut rx = endpoint.state_receiver();
            rx.borrow_and_update();
            rx
        })
    } else {
        None
    };

    let mut discovery_tick = tokio::time::interval(DISCOVER_INTERVAL);
    // The first tick completes immediately; the initial refresh above
    // already covered it.
    discovery_tick.tick().await;

    // An interval, not a fresh `sleep` inside the loop: a `sleep` recreated
    // on every iteration would restart whenever discovery fired and the
    // heartbeat would never make progress.
    let mut heartbeat_tick = tokio::time::interval(CLIENT_HEARTBEAT_INTERVAL);
    heartbeat_tick.tick().await;

    // Set when the `select!` below observed the drain task finish. A
    // `JoinHandle` must not be awaited again after it completed, so the
    // teardown below only awaits the handle it actually aborted.
    let mut drain_finished = false;
    'session: loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break 'session,
            // The server closed the connection (or the drain task ended
            // for any reason). Waiting for the next heartbeat tick would
            // keep reporting a dead session as `Registered` for up to a
            // minute, so leave at once and reconnect.
            _ = &mut drain => {
                debug!(group = %group_name, "control connection closed; will reconnect");
                drain_finished = true;
                break 'session;
            }
            changed = wait_for_state_change(&mut state_changes), if state_changes.is_some() => {
                if changed {
                    let state = state_changes
                        .as_ref()
                        .map(|rx| *rx.borrow())
                        .unwrap_or(ConfigEditState {
                            editable: false,
                            revision: 0,
                        });
                    if let Err(e) = send_config_edit_state(&conn, state).await {
                        debug!(group = %group_name, err = %e, "config-edit state update failed");
                    }
                } else {
                    state_changes = None;
                }
            }
            _ = control.refresh_peers.notified(), if discovery => {
                refresh_peers(&conn, group_name, status).await;
            }
            _ = discovery_tick.tick(), if discovery => {
                refresh_peers(&conn, group_name, status).await;
            }
            _ = heartbeat_tick.tick() => {
                let (mut send, mut recv) = match conn.open_bi().await {
                    Ok(p) => p,
                    Err(_) => {
                        debug!(group = %group_name, "control connection closed; will reconnect");
                        break 'session;
                    }
                };
                if Frame::Heartbeat.write_to(&mut send).await.is_err() {
                    debug!(group = %group_name, "heartbeat write failed; will reconnect");
                    break 'session;
                }
                if send.shutdown().await.is_err() {
                    debug!(group = %group_name, "heartbeat shutdown failed; will reconnect");
                    break 'session;
                }
                // The server shuts its write side after recording the
                // heartbeat; waiting for that FIN is the round-trip proof.
                if !wait_for_stream_end(&mut recv, CLIENT_HEARTBEAT_TIMEOUT).await {
                    debug!(
                        group = %group_name,
                        "heartbeat acknowledgement timed out; will reconnect"
                    );
                    break 'session;
                }
                status.record_group_heartbeat(group_name).await;
            }
        }
    }

    // Best-effort withdrawal before dropping the connection. The server
    // also GCs published endpoints when the session dies, so this only makes
    // a clean shutdown immediate; a failure is ignored on purpose.
    if cancel.is_cancelled() && !published.is_empty() {
        unpublish_all(&conn, published).await;
    }

    // Nothing may outlive the session: the drain loop holds the connection.
    if !drain_finished {
        drain.abort();
        let _ = drain.await;
    }
}

/// Wait for the optional target-state watch receiver to change. `false`
/// means the sender was dropped and the watch arm should be disabled.
async fn wait_for_state_change(
    rx: &mut Option<tokio::sync::watch::Receiver<ConfigEditState>>,
) -> bool {
    match rx.as_mut() {
        Some(rx) => rx.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

/// Wait until the peer closes its write side, or fail after `timeout`./// Wait until the peer closes its write side, or fail after `timeout`.
///
/// Used as the heartbeat acknowledgement: server code reads the Heartbeat and
/// then shuts down the stream's send side, so EOF means the round trip
/// completed. A half-open connection never produces it.
async fn wait_for_stream_end<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
    timeout: Duration,
) -> bool {
    let wait = async {
        let mut buf = [0u8; 32];
        loop {
            match recv.read(&mut buf).await {
                Ok(0) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    };
    matches!(tokio::time::timeout(timeout, wait).await, Ok(true))
}

/// Refresh one group's discovered-peer list into the status snapshot.
async fn refresh_peers(
    conn: &iroh::endpoint::Connection,
    group_name: &str,
    status: &Arc<RuntimeStatus>,
) {
    match tokio::time::timeout(DISCOVER_TIMEOUT, discover(conn)).await {
        Ok(Ok(peers)) => {
            let snapshot = peers.iter().map(status::peer_status).collect();
            status.set_group_peers(group_name, snapshot).await;
        }
        // Discovery is best-effort: a hiccup must not tear the session down.
        Ok(Err(e)) => debug!(group = %group_name, err = %e, "group discovery failed"),
        Err(_) => debug!(group = %group_name, "group discovery timed out"),
    }
}

/// Whether a `Publish` round should stop future attempts.
///
/// `refused` means the server answered with `ControlError`: that will not
/// change until the config or the server does, so stop at once. Transport
/// failures are retried up to the threshold so a blip does not silently
/// kill a live public endpoint.
fn should_disable_publishing(refused: bool, consecutive_transport_failures: u32) -> bool {
    refused || consecutive_transport_failures >= MAX_PUBLISH_TRANSPORT_FAILURES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishing_is_disabled_immediately_on_a_server_refusal() {
        assert!(should_disable_publishing(true, 0));
        assert!(should_disable_publishing(true, 1));
    }

    #[test]
    fn publishing_tolerates_transient_failures_up_to_the_threshold() {
        assert!(!should_disable_publishing(false, 0));
        assert!(!should_disable_publishing(false, 1));
        assert!(!should_disable_publishing(false, 2));
        assert!(should_disable_publishing(false, 3));
    }

    #[test]
    fn control_reconnect_backoff_grows_caps_and_is_jittered() {
        let mut backoff = ControlBackoff::new();
        assert_eq!(backoff.next_delay_ms(0.0), CONTROL_RECONNECT_INITIAL_MS / 2);
        assert_eq!(backoff.next_delay_ms(0.0), CONTROL_RECONNECT_INITIAL_MS);
        assert_eq!(backoff.next_delay_ms(0.0), CONTROL_RECONNECT_INITIAL_MS * 2);
        let full = backoff.next_delay_ms(1.0);
        let capped_base = (CONTROL_RECONNECT_INITIAL_MS * 8).min(CONTROL_RECONNECT_MAX_MS);
        assert_eq!(full, capped_base);
        for _ in 0..10 {
            let _ = backoff.next_delay_ms(0.0);
        }
        assert_eq!(backoff.next_delay_ms(0.5), CONTROL_RECONNECT_MAX_MS * 3 / 4);
        assert_eq!(backoff.next_delay_ms(0.0), CONTROL_RECONNECT_MAX_MS / 2);
        backoff.reset();
        assert_eq!(backoff.next_delay_ms(0.0), CONTROL_RECONNECT_INITIAL_MS / 2);
    }

    #[tokio::test]
    async fn heartbeat_ack_wait_detects_a_stream_that_never_ends() {
        let (mut client, mut server) = tokio::io::duplex(64);
        assert!(
            !wait_for_stream_end(&mut client, Duration::from_millis(20)).await,
            "an open stream is not an acknowledgement"
        );
        server.shutdown().await.unwrap();
        assert!(
            wait_for_stream_end(&mut client, Duration::from_secs(1)).await,
            "EOF on the ack stream is an acknowledgement"
        );
    }

    #[test]
    fn control_debug_output_never_prints_secrets_or_uuids() {
        let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let secret = "super-secret-scope-key";
        let registration = Registration {
            scope_key: secret.into(),
            client_info: "test".into(),
            node_label: None,
            services: Vec::new(),
            publishes: vec![PublishRequest {
                service: "web".into(),
                uuid: uuid.into(),
            }],
        };
        let control = GroupControl::new("home", secret);
        let outcome = PublishOutcome {
            service: "web".into(),
            uuid: uuid.into(),
            url: Some(format!("https://{uuid}.mesh.example.com")),
            error: None,
            refused: false,
            code: None,
        };
        for debug in [
            format!("{registration:?}"),
            format!("{control:?}"),
            format!("{outcome:?}"),
        ] {
            assert!(!debug.contains(secret), "Debug leaked secret: {debug}");
            assert!(!debug.contains(uuid), "Debug leaked uuid: {debug}");
        }
    }
}
