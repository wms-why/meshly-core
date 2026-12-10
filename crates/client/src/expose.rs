//! Expose mode: publish a local TCP service to the group.
//!
//! Flow on startup:
//!
//! 1. Open a control connection to the server (`meshly-core/control`).
//! 2. Send `Hello { group_token, client_info }`, wait for `HelloOk`.
//! 3. For each [[expose]] entry, register the service:
//!    - send `Register { service }`; receive `RegisterOk`.
//!
//! Then, for each entry with a `uuid`, send `Publish { service, uuid }` and
//! record the URL from `PublishOk`. A refusal is a warning, never fatal: an
//! old server without `[http]` must leave the group features working.
//! 4. Register a per-service `ProtocolHandler` on the local Router that
//!    accepts P2P connections on ALPN `meshly-core/<service>`, runs the HMAC
//!    handshake with the consumer, then bridges to the local backend.
//!
//! The control connection also serves as a keep-alive: if it dies the
//! client tears down and reconnects.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use meshly_core_common::alpn::alpn_control;
use meshly_core_common::protocol::{
    Discover, DiscoverOk, Frame, Hello, HelloOk, PeerInfo, Register, RegisterOk, Subscribe,
    SubscribeOk, compute_proof,
};
use meshly_core_common::tunnel::{BiStream, bridge};

use crate::handshake::{ServeContext, ServerHandshake, server_handshake};

/// Description of one service to expose.
#[derive(Debug, Clone)]
pub struct ExposeSpec {
    pub name: String,
    pub local_addr: SocketAddr,
    /// Secrets a peer may prove: the explicit `shared_secret` when set, else
    /// the `data_key` of every group this service is exposed to.
    pub accepted_secrets: Vec<Vec<u8>>,
    /// NodeID of the server this client is configured with; the only peer
    /// allowed to use the relay (`AuthRelay`) path.
    pub server_node_id: iroh::EndpointId,
    /// Whether the config gave this service a `uuid`.
    pub public: bool,
}

/// Per-service ProtocolHandler for the data ALPN.
#[derive(Debug, Clone)]
pub struct ExposeHandler {
    pub spec: Arc<ExposeSpec>,
}

impl ProtocolHandler for ExposeHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        match self.handle(conn).await {
            Ok(()) => Ok(()),
            Err(e) => {
                warn!(service = %self.spec.name, err = %e, "expose: session ended with error");
                let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();
                Err(AcceptError::from_boxed(boxed))
            }
        }
    }
}

impl ExposeHandler {
    async fn handle(&self, conn: Connection) -> anyhow::Result<()> {
        info!(service = %self.spec.name, remote = %conn.remote_id().fmt_short(),
            "expose: incoming connection");

        // We accept the first bi-stream and run the auth handshake. The
        // handshake itself is shared with [[static]] / [[ssh]]: it accepts
        // the HMAC path (AuthHello) and, for public services, the server
        // relay path (AuthRelay) after checking the peer NodeID.
        let (send, recv) = conn.accept_bi().await?;
        let ctx = ServeContext {
            service: &self.spec.name,
            accepted_secrets: &self.spec.accepted_secrets,
            server_node_id: self.spec.server_node_id,
            public: self.spec.public,
        };
        let (recv, send) = match server_handshake(&ctx, conn.remote_id(), send, recv).await {
            ServerHandshake::Authenticated { recv, send } => (recv, send),
            ServerHandshake::Rejected(why) => {
                debug!(service = %self.spec.name, why, "expose: handshake rejected");
                return Ok(());
            }
        };
        debug!(service = %self.spec.name, "expose: auth ok, bridging to backend");

        // Dial local backend with a timeout.
        let backend = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(self.spec.local_addr),
        )
        .await
        .map_err(|_| anyhow::anyhow!("backend connect timed out"))?
        .with_context(|| format!("connect backend {}", self.spec.local_addr))?;

        let _stats = bridge(backend, BiStream::new(recv, send)).await?;
        info!(service = %self.spec.name, "expose: tunnel closed");
        Ok(())
    }
}

/// Helper: compute a proof client-side. Exposed for tests + reuse.
pub fn make_proof(secret: &[u8], service: &str, nonce: &[u8; 32]) -> [u8; 32] {
    compute_proof(secret, service, nonce)
}

/// Protocol handler for incoming control connections on the client side.
///
/// The server sends periodic Heartbeat frames over the control connection;
/// we accept those bi-streams, read the heartbeat, and reply with a
/// heartbeat of our own. The connection is otherwise idle.
#[derive(Debug, Default)]
pub struct ControlResponseHandler;

impl ProtocolHandler for ControlResponseHandler {
    async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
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
pub async fn register_with_server(
    endpoint: &Endpoint,
    server_node_id: iroh::EndpointId,
    registration: &Registration,
    auth_token: Option<&str>,
) -> Result<ControlSession> {
    let alpn = alpn_control();
    let conn = endpoint
        .connect(EndpointAddr::new(server_node_id), &alpn)
        .await
        .context("connect to server control plane")?;

    // 1. Hello.
    let (mut send, mut recv) = conn.open_bi().await?;
    Frame::Hello(Hello {
        group_token: registration.scope_key.clone(),
        client_info: registration.client_info.clone(),
        node_label: registration.node_label.clone(),
        auth_token: auth_token.map(str::to_string),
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

/// Identity bootstrap helper for the client (same pattern as server).
pub fn load_identity_for_client(
    identity_path: Option<&std::path::Path>,
) -> anyhow::Result<(iroh::SecretKey, String)> {
    let (key, paths) = match identity_path {
        Some(p) => meshly_core_common::load_or_generate_at(p)?,
        None => meshly_core_common::load_or_generate()?,
    };
    let node_id = meshly_core_common::canonical_node_id(&key.public());
    tracing::info!(node_id = %node_id, identity = %paths.key_file.display(),
        "client identity ready");
    Ok((key, node_id))
}
