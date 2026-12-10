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
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use tracing::{debug, info, warn};

use meshly_core_common::handshake::{ServeContext, ServerHandshake, server_handshake};
use meshly_core_common::tunnel::{BiStream, bridge};

use crate::provider::dial_backend;

/// How long a provider waits for the local backend to accept before giving
/// up on a stream.
pub(crate) const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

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
        let backend = dial_backend(self.spec.local_addr, BACKEND_CONNECT_TIMEOUT).await?;

        let _stats = bridge(backend, BiStream::new(recv, send)).await?;
        info!(service = %self.spec.name, "expose: tunnel closed");
        Ok(())
    }
}
