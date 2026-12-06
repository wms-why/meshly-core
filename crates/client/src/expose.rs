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

use meshly_core_common::protocol::{
    compute_proof, Frame, Hello, HelloOk, Register, RegisterOk,
};
use meshly_core_common::tunnel::{bridge, BiStream};

use crate::handshake::{ServeContext, ServerHandshake, server_handshake};

/// Description of one service to expose.
#[derive(Debug, Clone)]
pub struct ExposeSpec {
    pub name: String,
    pub local_addr: SocketAddr,
    pub shared_secret: Vec<u8>,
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
            shared_secret: &self.spec.shared_secret,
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

/// Open a control connection to the server, send Hello, register all
/// services, then publish the ones that carry a `uuid`. Returns the live
/// `Connection` (for keep-alive) plus the per-service publish outcomes.
///
/// `service_names` carries every service this client publishes, from
/// every table: `[[expose]]`, `[[static]]` and `[[ssh]]`. The control
/// plane does not distinguish the kinds — a subscriber learns a name
/// and a provider NodeID either way — so the server only needs the
/// names. The section a name came from is recorded in the local
/// `--status` output, not on the wire.
///
/// A failed `Publish` is **not** fatal: an old server without `[http]`
/// answers with `ControlError`, and the group functionality must keep
/// working. The caller warns and moves on. This function is invoked once
/// on client startup and again on reconnect, with the same uuids, so a
/// reconnect lands on the same public URL.
pub async fn register_with_server(
    endpoint: &Endpoint,
    server_node_id: iroh::EndpointId,
    group_token: &str,
    client_info: &str,
    service_names: &[String],
    publishes: &[PublishRequest],
) -> Result<(Connection, Vec<PublishOutcome>)> {
    let conn = endpoint
        .connect(EndpointAddr::new(server_node_id), b"meshly-core/control")
        .await
        .context("connect to server control plane")?;

    // 1. Hello.
    let (mut send, mut recv) = conn.open_bi().await?;
    Frame::Hello(Hello {
        group_token: group_token.to_string(),
        client_info: client_info.to_string(),
    })
    .write_to(&mut send)
    .await?;
    let hello_ok = Frame::read_from(&mut recv).await?;
    match hello_ok {
        Frame::HelloOk(HelloOk { session_id }) => {
            info!(session_id, "server hello-ok received");
        }
        Frame::ControlError { code, reason } => {
            anyhow::bail!("server rejected hello: code={code} reason={reason}");
        }
        other => anyhow::bail!("unexpected frame after hello: {other:?}"),
    }
    let _ = send.shutdown().await;
    drop(recv);

    // 2. Register each service on a fresh bi-stream, in the order given.
    for name in service_names {
        let (mut s, mut r) = conn.open_bi().await?;
        Frame::Register(Register { service: name.clone() })
            .write_to(&mut s)
            .await?;
        let resp = Frame::read_from(&mut r).await?;
        match resp {
            Frame::RegisterOk(RegisterOk { service }) => {
                info!(service = %service, "server registered service");
            }
            Frame::ControlError { code, reason } => {
                anyhow::bail!("server rejected register({name}): code={code} reason={reason}");
            }
            other => anyhow::bail!("unexpected frame after register: {other:?}"),
        }
        let _ = s.shutdown().await;
        drop(r);
    }

    // 3. Publish each service that asked for a public uuid. Errors are
    //    recorded, never fatal: "public not available" must not take the
    //    group features down with it.
    let mut outcomes = Vec::with_capacity(publishes.len());
    for req in publishes {
        let mut outcome = PublishOutcome {
            service: req.service.clone(),
            uuid: req.uuid.clone(),
            url: None,
            error: None,
            refused: false,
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
            }
        }
        outcomes.push(outcome);
    }

    Ok((conn, outcomes))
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
}

/// A failed `Publish`, split into "the server said no" and "the wire broke".
struct PublishError {
    message: String,
    refused: bool,
}

impl PublishError {
    fn refused(message: String) -> Self {
        Self {
            message,
            refused: true,
        }
    }

    fn transport(error: impl std::fmt::Display) -> Self {
        Self {
            message: format!("{error}"),
            refused: false,
        }
    }
}

async fn publish_one(conn: &Connection, req: &PublishRequest) -> std::result::Result<String, PublishError> {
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
        Frame::ControlError { code, reason } => Err(PublishError::refused(format!(
            "server rejected publish({}): code={code} reason={reason}",
            req.service
        ))),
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
    let node_id = key.public().to_string();
    tracing::info!(node_id = %node_id, identity = %paths.key_file.display(),
        "client identity ready");
    Ok((key, node_id))
}