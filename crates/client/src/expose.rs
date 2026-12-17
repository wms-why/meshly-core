//! Expose mode: publish a local TCP service to the group.
//!
//! This module owns the **provider** half of a `[[expose]]` entry: the
//! per-service `ProtocolHandler` that accepts a P2P connection on ALPN
//! `meshly-core/<service>`, runs the shared data-plane handshake with the
//! consumer, then bridges the authenticated stream to the local TCP backend.
//!
//! The control-plane half (opening the session, registering and publishing the
//! service) lives in [`crate::control_client`]; [`crate::run`] wires the two
//! together.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use tracing::{debug, info, warn};

use meshly_core_common::handshake::{ServeContext, ServerHandshake, server_handshake};
use meshly_core_common::tunnel::{BiStream, bridge};

use crate::provider::{AcceptedSecrets, dial_backend};

/// How long a provider waits for the local backend to accept before giving
/// up on a stream.
pub(crate) const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Description of one service to expose.
#[derive(Debug, Clone)]
pub struct ExposeSpec {
    pub name: String,
    pub local_addr: SocketAddr,
    /// Secrets a peer may prove: the explicit `shared_secret` when set, else
    /// the `data_key` of every group this service is exposed to. Shared with
    /// the engine so hot login / logout refreshes it in place.
    pub accepted_secrets: AcceptedSecrets,
    /// NodeID of the server this client is configured with; the only peer
    /// allowed to use the relay (`AuthRelay`) path.
    pub server_node_id: Option<iroh::EndpointId>,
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

        // The same connection may carry many relayed consumers when the
        // server pools provider connections, so every bi-stream gets its own
        // authenticated bridge and its own failures.
        let spec = self.spec.clone();
        let service = self.spec.name.clone();
        crate::provider::accept_streams(conn, &service, move |conn, send, recv| {
            let spec = spec.clone();
            async move { serve_stream(spec, conn, send, recv).await }
        })
        .await
    }
}

/// Authenticate and bridge exactly one bi-stream to the local TCP backend.
async fn serve_stream(
    spec: Arc<ExposeSpec>,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
) -> anyhow::Result<()> {
    // The handshake itself is shared with [[static]] / [[ssh]]: it accepts
    // the HMAC path (AuthHello) and, for public services, the server relay
    // path (AuthRelay) after checking the peer NodeID.
    // Snapshot the accepted secrets before the handshake so the lock is not
    // held across the await; a hot login / logout applies to the next stream.
    let accepted_secrets = spec.accepted_secrets.snapshot().await;
    let ctx = ServeContext {
        service: &spec.name,
        accepted_secrets: &accepted_secrets,
        server_node_id: spec.server_node_id,
        public: spec.public,
    };
    let (recv, send) = match server_handshake(&ctx, conn.remote_id(), send, recv).await {
        ServerHandshake::Authenticated { recv, send } => (recv, send),
        ServerHandshake::Rejected(why) => {
            debug!(service = %spec.name, why, "expose: handshake rejected");
            return Ok(());
        }
    };
    debug!(service = %spec.name, "expose: auth ok, bridging to backend");

    // Dial local backend with a timeout.
    let backend = dial_backend(spec.local_addr, BACKEND_CONNECT_TIMEOUT).await?;

    let _stats = bridge(backend, BiStream::new(recv, send)).await?;
    info!(service = %spec.name, "expose: tunnel closed");
    Ok(())
}
