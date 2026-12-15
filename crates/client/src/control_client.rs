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
use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};

use meshly_core_common::alpn::alpn_control;
use meshly_core_common::auth::decode_unverified_claims;
use meshly_core_common::protocol::{
    CAPABILITY_DISCOVER, CAPABILITY_MULTI_STREAM, Discover, DiscoverOk, Frame, Hello, HelloOk,
    PeerInfo, Register, RegisterOk, Subscribe, SubscribeOk,
};
use meshly_core_common::uuid::redact_public_uuid;

use crate::status::{self, AuthStatus, ControlState, RuntimeStatus};
use crate::{ClientEvent, ClientPhase, emit};

/// How often the client sends a control-plane heartbeat.
///
/// Should be strictly less than the server's `heartbeat.timeout_secs`
/// (default 90s) so the session never times out. 60s leaves comfortable
/// margin against the default and matches what server.toml ships.
pub const CLIENT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// How often a group's peer snapshot is refreshed while the session is live.
const DISCOVER_INTERVAL: Duration = Duration::from_secs(30);

/// Upper bound on the initial discovery round, so a slow server cannot hold
/// back the `Registered` state (and therefore `--status` / `peers`).
const DISCOVER_FIRST_TIMEOUT: Duration = Duration::from_secs(2);

/// Consecutive transport-level `Publish` failures tolerated before
/// publishing is disabled for the process.
const MAX_PUBLISH_TRANSPORT_FAILURES: u32 = 3;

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
#[derive(Debug, Clone)]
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

impl ControlSession {
    /// Whether the server advertised the given capability.
    pub fn supports(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c == capability)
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
    let alpn = alpn_control();
    let conn = endpoint
        .connect(server.into(), &alpn)
        .await
        .context("connect to server control plane")?;

    // 1. Hello. `multi-stream` says this client's provider handlers serve
    //    many data streams per QUIC connection, so the server may pool the
    //    connection instead of dialing one per relayed stream.
    let (mut send, mut recv) = conn.open_bi().await?;
    Frame::Hello(Hello {
        group_token: registration.scope_key.clone(),
        client_info: registration.client_info.clone(),
        node_label: registration.node_label.clone(),
        auth_token: auth_token.map(str::to_string),
        capabilities: vec![CAPABILITY_MULTI_STREAM.to_string()],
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
#[derive(Debug)]
pub struct GroupControl {
    /// Local group name (what the config calls it).
    pub name: String,
    /// `scope_key` / legacy token presented in `Hello`. Never logged in full.
    pub scope_key: String,
    conn: tokio::sync::Mutex<Option<Connection>>,
    ready: tokio::sync::Notify,
}

impl GroupControl {
    pub fn new(name: &str, scope_key: &str) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            scope_key: scope_key.to_string(),
            conn: tokio::sync::Mutex::new(None),
            ready: tokio::sync::Notify::new(),
        })
    }

    /// Install (or clear) the live control connection.
    pub async fn set_connection(&self, conn: Option<Connection>) {
        *self.conn.lock().await = conn;
        // Wake every waiting consumer; each re-reads the slot.
        self.ready.notify_waiters();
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
#[derive(Debug, Clone)]
pub struct PublishRequest {
    pub service: String,
    pub uuid: String,
}

/// Result of one `Publish` attempt.
#[derive(Debug, Clone)]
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
            info!(service = %ok.service, url = %ok.url, "public endpoint published");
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
    /// Control-plane identity **plus** every resolved dial hint.
    pub(crate) server_addr: EndpointAddr,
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
}

/// Register once, then keep one group's session alive; reconnect on failure.
///
/// Every joined group has its own invocation of this loop and its own
/// `Connection`, so a revocation or network failure in one group leaves the
/// others registered and their services reachable.
pub(crate) async fn control_loop(ctx: ControlContext) {
    let mut last_auth_token: Option<String> = None;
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

        let registered = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return,
            r = register_with_server(
                &ctx.endpoint,
                ctx.server_addr.clone(),
                &registration,
                auth_token.as_deref(),
            ) => r,
        };

        match registered {
            Ok(session) => {
                let conn = session.conn.clone();
                // Consumers can only subscribe once the session is live.
                ctx.control.set_connection(Some(conn.clone())).await;
                info!(group = %ctx.group_name, "registered with server");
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
                )
                .await;
                ctx.control.set_connection(None).await;
            }
            Err(e) => {
                warn!(group = %ctx.group_name, err = %e,
                    "register with server failed; retry in 5s");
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
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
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
async fn keep_session(
    conn: iroh::endpoint::Connection,
    group_name: &str,
    discovery: bool,
    status: &Arc<RuntimeStatus>,
    published: &[String],
    cancel: &crate::CancellationToken,
) {
    // The first snapshot was taken by `control_loop` before it reported
    // `Registered`; only the periodic refreshes happen here.

    let mut drain = {
        let conn = conn.clone();
        tokio::spawn(async move {
            loop {
                let (_send, mut recv) = match conn.accept_bi().await {
                    Ok(p) => p,
                    Err(_) => return,
                };
                let _ = Frame::read_from(&mut recv).await;
            }
        })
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
            _ = discovery_tick.tick(), if discovery => {
                refresh_peers(&conn, group_name, status).await;
            }
            _ = heartbeat_tick.tick() => {
                let (mut send, _recv) = match conn.open_bi().await {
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
                let _ = send.shutdown().await;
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

/// Refresh one group's discovered-peer list into the status snapshot.
async fn refresh_peers(
    conn: &iroh::endpoint::Connection,
    group_name: &str,
    status: &Arc<RuntimeStatus>,
) {
    match discover(conn).await {
        Ok(peers) => {
            let snapshot = peers.iter().map(status::peer_status).collect();
            status.set_group_peers(group_name, snapshot).await;
        }
        // Discovery is best-effort: a hiccup must not tear the session down.
        Err(e) => debug!(group = %group_name, err = %e, "group discovery failed"),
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
}
