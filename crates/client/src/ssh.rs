//! First-class SSH service support (`[[ssh]]`).
//!
//! An `[[ssh]]` entry is the same wire protocol as an `[[expose]]` entry
//! — ALPN `meshly-core/<name>`, the HMAC handshake in
//! [`crate::handshake`], then a raw byte pipe to the local `sshd` — but
//! it is declared as SSH so that the client and the frontends can treat
//! it as SSH rather than as anonymous TCP.
//!
//! What that buys, concretely:
//!
//! - **a login hint.** `user` is logged at startup (and surfaced in
//!   `--status`) so the operator sees the exact `ssh` invocation
//!   instead of having to remember which service maps to which port.
//! - **a keep-alive knob.** SSH sessions are long-lived and mostly
//!   idle, which is precisely the traffic shape that aggressive NAT and
//!   corporate firewalls reap. `keepalive_secs` overrides iroh's
//!   default for this service's tunnels.
//!
//! The consumer side lives in [`crate::consume`]: `[[ssh_forward]]`
//! builds an ordinary `ConsumeState` with a keep-alive override and the
//! `"ssh"` kind, so the whole subscribe / dial-with-fallback / bridge
//! path is shared instead of forked.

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

/// How long to wait for the local `sshd` to accept a connection before
/// giving up on a stream.
///
/// A consumer that authenticated successfully and then vanishes should
/// not pin a task open against a backend that is not listening.
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Render the `ssh …` command a human should run to reach a forwarded
/// SSH service listening on `local_addr`.
///
/// `user` is the optional `[[ssh_forward]] user = "…"` hint; when it is
/// absent the command falls back to the current local username. The
/// host is always `127.0.0.1` because the forwarder is, by definition,
/// a local listener — the provider cannot know how the consumer
/// reached it.
pub fn render_connect_hint(user: Option<&str>, local_addr: SocketAddr) -> String {
    match user {
        Some(u) => format!("ssh -p {} {u}@127.0.0.1", local_addr.port()),
        None => format!("ssh -p {} 127.0.0.1", local_addr.port()),
    }
}

/// Description of one SSH service to publish.
#[derive(Debug, Clone)]
pub struct SshSpec {
    /// Service name; also the ALPN suffix (`meshly-core/<name>`).
    pub name: String,
    /// Local `sshd` to bridge to.
    pub local_addr: SocketAddr,
    /// Secrets a peer may prove; see [`meshly_core_common::handshake::ServeContext`].
    pub accepted_secrets: AcceptedSecrets,
    /// Optional login hint, for display only.
    pub user: Option<String>,
    /// NodeID of the server this client is configured with.
    ///
    /// `[[ssh]]` is never public in v1 (there is no `uuid` field), so this
    /// is only used to reject a relayed peer with a precise `AuthErr`
    /// instead of a generic protocol error.
    pub server_node_id: Option<iroh::EndpointId>,
}

/// Per-service `ProtocolHandler` for an `[[ssh]]` service.
///
/// Behaviourally identical to [`crate::expose::ExposeHandler`]; it
/// exists so the service can be labelled SSH end-to-end.
#[derive(Debug, Clone)]
pub struct SshHandler {
    pub spec: Arc<SshSpec>,
}

impl ProtocolHandler for SshHandler {
    async fn accept(&self, conn: Connection) -> std::result::Result<(), AcceptError> {
        match self.handle(conn).await {
            Ok(()) => Ok(()),
            Err(e) => {
                warn!(service = %self.spec.name, err = %e, "ssh: session ended with error");
                let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();
                Err(AcceptError::from_boxed(boxed))
            }
        }
    }
}

impl SshHandler {
    async fn handle(&self, conn: Connection) -> Result<()> {
        let service = &self.spec.name;
        info!(
            service,
            remote = %conn.remote_id().fmt_short(),
            local_addr = %self.spec.local_addr,
            user = self.spec.user.as_deref().unwrap_or("-"),
            "ssh: incoming connection"
        );

        // One connection may carry several streams (the server pools
        // provider connections), so each stream is authenticated on its own.
        let spec = self.spec.clone();
        let service = self.spec.name.clone();
        crate::provider::accept_streams(conn, &service, move |conn, send, recv| {
            let spec = spec.clone();
            async move { serve_stream(spec, conn, send, recv).await }
        })
        .await
    }
}

/// Authenticate and bridge exactly one bi-stream to the local `sshd`.
async fn serve_stream(
    spec: Arc<SshSpec>,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
) -> Result<()> {
    let service = spec.name.as_str();
    let accepted_secrets = spec.accepted_secrets.snapshot().await;
    let ctx = ServeContext {
        service,
        accepted_secrets: &accepted_secrets,
        server_node_id: spec.server_node_id,
        // v1 has no public SSH: `AuthRelay` is always denied here.
        public: false,
    };
    let (recv, send) = match server_handshake(&ctx, conn.remote_id(), send, recv).await {
        ServerHandshake::Authenticated { recv, send } => (recv, send),
        ServerHandshake::Rejected(why) => {
            debug!(service, why, "ssh: handshake rejected");
            return Ok(());
        }
    };
    debug!(service, "ssh: auth ok, bridging to sshd");

    let backend = dial_backend(spec.local_addr, BACKEND_CONNECT_TIMEOUT).await?;
    let stats = bridge(backend, BiStream::new(recv, send)).await?;
    debug!(
        service,
        bytes = stats.a_to_b + stats.b_to_a,
        "ssh: tunnel closed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn connect_hint_includes_port_and_user() {
        let hint = render_connect_hint(Some("ubuntu"), addr("127.0.0.1:2222"));
        assert_eq!(hint, "ssh -p 2222 ubuntu@127.0.0.1");
    }

    #[test]
    fn connect_hint_without_user_falls_back_to_the_current_username() {
        let hint = render_connect_hint(None, addr("127.0.0.1:0"));
        assert_eq!(hint, "ssh -p 0 127.0.0.1");
    }

    #[test]
    fn connect_hint_names_the_forwarded_port_not_the_sshd_port() {
        // The provider side knows its sshd is on 22; the hint is for the
        // *forwarder*, whose port is usually ephemeral. Leaking 22 here
        // would send the operator to the wrong listener.
        let spec = SshSpec {
            name: "home".into(),
            local_addr: addr("127.0.0.1:22"),
            accepted_secrets: vec![b"s".to_vec()].into(),
            user: Some("root".into()),
            server_node_id: Some(iroh::SecretKey::generate().public()),
        };
        assert_eq!(spec.local_addr.port(), 22, "precondition: backend is on 22");
        let hint = render_connect_hint(spec.user.as_deref(), addr("127.0.0.1:49213"));
        assert!(hint.contains("49213"), "hint: {hint}");
        assert!(
            !hint.contains("-p 22"),
            "hint leaked the backend port: {hint}"
        );
    }
}
