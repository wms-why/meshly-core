//! Control-plane protocol handler (ALPN `meshly-core/control`).
//!
//! Each accepted Connection runs the following sequence:
//!
//! 1. Read `Hello { group_token, client_info }`. Verify the token.
//! 2. Reply `HelloOk { session_id }`.
//! 3. Loop on inbound frames until the client disconnects:
//!    - `Register { service }`  -> reply `RegisterOk` or `ControlError`
//!    - `Subscribe { service }` -> reply `SubscribeOk { provider, relay_required }`
//!    - `Publish { service, uuid }` -> reply `PublishOk { url }` or
//!      `ControlError` (no `[http]`, uuid taken, not the owner, bad uuid)
//!    - `Unpublish { service }` -> reply `UnpublishOk` (owner only)
//!    - `Heartbeat`             -> update last_heartbeat

use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};

use meshly_core_common::protocol::{
    CAPABILITY_DISCOVER, CONTROL_ERR_HELLO_ALREADY_RECEIVED, CONTROL_ERR_PUBLISH_FAILED,
    CONTROL_ERR_REGISTER_FAILED, CONTROL_ERR_UNPUBLISH_FAILED, DiscoverOk, Frame, HelloOk, Publish,
    Register, Subscribe, Unpublish,
};

use crate::registry::{Group, ServerState};

/// Server-side configuration knobs.
#[derive(Debug, Clone)]
pub struct ControlConfig {
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    /// Scheme of the URL returned in `PublishOk`. Comes from
    /// `[http].public_scheme` (default `https`), not from whether the
    /// listener terminates TLS — see `HttpConfig::public_url_scheme`.
    pub public_scheme: &'static str,
    /// Base domain of the public ingress, e.g.
    /// `meshly-server.mysoul.fun`. `None` when the server has no `[http]`
    /// section: `Publish` is then refused with a `ControlError`, which is
    /// exactly the degradation an old server shows a new client.
    pub public_base_domain: Option<String>,
}

/// Protocol handler for the control plane.
#[derive(Debug)]
pub struct ControlHandler {
    pub state: Arc<ServerState>,
    pub config: ControlConfig,
}

impl ProtocolHandler for ControlHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let remote = conn.remote_id();
        let remote_str = remote.fmt_short().to_string();
        debug!(remote = %remote_str, "control connection accepted");

        match self.run_session(conn, remote).await {
            Ok(()) => {
                debug!(remote = %remote_str, "control session ended cleanly");
                Ok(())
            }
            Err(e) => {
                warn!(remote = %remote_str, error = %e, "control session ended with error");
                let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();
                Err(AcceptError::from_boxed(boxed))
            }
        }
    }

    async fn shutdown(&self) {}
}

impl ControlHandler {
    async fn run_session(&self, conn: Connection, remote: EndpointId) -> anyhow::Result<()> {
        // 1. Wait for Hello on the first bi-stream.
        let (mut send, mut recv) = conn.accept_bi().await?;
        let hello_frame = Frame::read_from(&mut recv).await?;
        let hello = match hello_frame {
            Frame::Hello(h) => h,
            other => {
                warn!(remote = %remote.fmt_short(), got = ?other,
                    "expected Hello as first frame");
                return Ok(());
            }
        };

        // `group_token` carries a derived scope key (or a legacy token).
        // Admission, ad-hoc creation, and revocation are all decided by the
        // registry under one lock.
        let node_label = hello
            .node_label
            .clone()
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| hello.client_info.clone());
        let group = match self
            .state
            .accept_session(&hello.group_token, remote, node_label.clone())
        {
            Ok(g) => g,
            Err(reject) => {
                warn!(remote = %remote.fmt_short(), code = reject.code, reason = %reject.reason,
                    "control hello rejected");
                let _ = Frame::ControlError {
                    code: reject.code,
                    reason: reject.reason,
                }
                .write_to(&mut send)
                .await;
                let _ = send.shutdown().await;
                // Wait for the peer to read the rejection and close its side
                // before this handler (and its `Connection`) goes away; a
                // dropped connection resets the stream and the client would
                // see `ConnectionLost` instead of the `ControlError` code.
                let mut buf = [0u8; 1];
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(2), recv.read(&mut buf))
                        .await;
                return Ok(());
            }
        };

        info!(remote = %remote.fmt_short(), group = %group.display_name,
            info = %hello.client_info, label = %node_label,
            "client hello accepted");

        // 2. Send HelloOk. The capability list is how a new client learns
        //    that `Discover` is safe to send at all.
        let session_id: u64 = rand::random();
        Frame::HelloOk(HelloOk {
            session_id,
            capabilities: vec![CAPABILITY_DISCOVER.to_string()],
        })
        .write_to(&mut send)
        .await?;
        let _ = send.shutdown().await;
        drop(recv);

        // 3. Heartbeat writer task.
        let hb_send = conn.clone();
        let hb_interval = self.config.heartbeat_interval;
        let hb_task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(hb_interval).await;
                let (mut s, _r) = match hb_send.open_bi().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                if Frame::Heartbeat.write_to(&mut s).await.is_err() {
                    break;
                }
                let _ = s.shutdown().await;
            }
        });

        // 4. Main loop: accept new bi-streams for each command.
        loop {
            let (mut s, mut r) = match conn.accept_bi().await {
                Ok(p) => p,
                Err(e) => {
                    debug!(remote = %remote.fmt_short(), err = %e,
                        "control accept_bi ended");
                    break;
                }
            };

            let frame = match Frame::read_from(&mut r).await {
                Ok(f) => f,
                Err(e) => {
                    debug!(remote = %remote.fmt_short(), err = %e,
                        "control read frame failed");
                    break;
                }
            };

            match frame {
                Frame::Register(reg) => {
                    Self::handle_register(&self.state, group.as_ref(), remote, &reg, &mut s)
                        .await?;
                }
                Frame::Discover(_) => {
                    Self::handle_discover(&self.state, group.as_ref(), &mut s).await?;
                }
                Frame::Publish(pubreq) => {
                    Self::handle_publish(
                        &self.state,
                        &group.scope_key,
                        remote,
                        &pubreq,
                        &self.config,
                        &mut s,
                    )
                    .await?;
                }
                Frame::Unpublish(unpub) => {
                    Self::handle_unpublish(&self.state, &group.scope_key, remote, &unpub, &mut s)
                        .await?;
                }
                Frame::Subscribe(sub) => {
                    Self::handle_subscribe(group.as_ref(), &sub, &mut s).await?;
                }
                Frame::Heartbeat => {
                    group.record_heartbeat(remote);
                }
                Frame::Hello(_) => {
                    let _ = Frame::ControlError {
                        code: CONTROL_ERR_HELLO_ALREADY_RECEIVED,
                        reason: "Hello already received".into(),
                    }
                    .write_to(&mut s)
                    .await;
                }
                other => {
                    warn!(remote = %remote.fmt_short(), got = ?other,
                        "control: unexpected frame");
                }
            }

            let _ = s.shutdown().await;
        }

        hb_task.abort();
        self.state.drop_session(&group, remote);
        info!(remote = %remote.fmt_short(), group = %group.display_name,
            "control session closed");
        Ok(())
    }

    async fn handle_register(
        state: &Arc<ServerState>,
        group: &Group,
        remote: EndpointId,
        reg: &Register,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        match state.register_service(
            group,
            &reg.service,
            remote,
            reg.kind.as_deref(),
            reg.requires_service_secret,
        ) {
            Ok(prev) => {
                if let Some(prev_id) = prev {
                    warn!(service = %reg.service, prev = %prev_id.fmt_short(),
                        new = %remote.fmt_short(),
                        "service registration replaced previous provider");
                }
                info!(service = %reg.service, provider = %remote.fmt_short(),
                    kind = reg.kind.as_deref().unwrap_or("tcp"),
                    requires_service_secret = reg.requires_service_secret,
                    "service registered");
                Frame::RegisterOk(meshly_core_common::protocol::RegisterOk {
                    service: reg.service.clone(),
                })
                .write_to(send)
                .await?;
            }
            Err(e) => {
                let _ = Frame::ControlError {
                    code: CONTROL_ERR_REGISTER_FAILED,
                    reason: format!("register failed: {e}"),
                }
                .write_to(send)
                .await;
            }
        }
        Ok(())
    }

    /// `Publish`: expose one of this client's registered services at a
    /// public uuid.
    ///
    /// v1 has no allow-list. The only admission checks are (a) the server
    /// has a public ingress configured, (b) the uuid is canonical, and
    /// (c) the caller is the provider of `service` in its own group.
    async fn handle_publish(
        state: &Arc<ServerState>,
        group_key: &str,
        remote: EndpointId,
        pubreq: &Publish,
        config: &ControlConfig,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        let Some(domain) = config.public_base_domain.as_deref() else {
            warn!(service = %pubreq.service,
                "publish rejected: server has no [http] section");
            let _ = Frame::ControlError {
                code: CONTROL_ERR_PUBLISH_FAILED,
                reason: "public HTTP publishing is not enabled on this server".into(),
            }
            .write_to(send)
            .await;
            return Ok(());
        };

        match state.publish(group_key, &pubreq.service, remote, &pubreq.uuid) {
            Ok(entry) => {
                let url = format!("{}://{}.{}", config.public_scheme, entry.uuid, domain);
                info!(
                    service = %entry.service,
                    uuid_prefix = %&entry.uuid[..8],
                    provider = %remote.fmt_short(),
                    "public endpoint published"
                );
                Frame::PublishOk(meshly_core_common::protocol::PublishOk {
                    service: entry.service,
                    uuid: entry.uuid,
                    url,
                })
                .write_to(send)
                .await?;
            }
            Err(e) => {
                warn!(service = %pubreq.service,
                    uuid_prefix = %&pubreq.uuid[..8.min(pubreq.uuid.len())],
                    err = %e, "publish rejected");
                Frame::ControlError {
                    code: CONTROL_ERR_PUBLISH_FAILED,
                    reason: format!("publish failed: {e}"),
                }
                .write_to(send)
                .await?;
            }
        }
        Ok(())
    }

    /// `Unpublish`: withdraw a public endpoint. Only the provider that
    /// published it may revoke it; anything else is a `ControlError`.
    async fn handle_unpublish(
        state: &Arc<ServerState>,
        group_key: &str,
        remote: EndpointId,
        unpub: &Unpublish,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        match state.unpublish(group_key, &unpub.service, remote) {
            Ok(()) => {
                info!(service = %unpub.service, provider = %remote.fmt_short(),
                    "public endpoint revoked");
                Frame::UnpublishOk(meshly_core_common::protocol::UnpublishOk {
                    service: unpub.service.clone(),
                })
                .write_to(send)
                .await?;
            }
            Err(e) => {
                warn!(service = %unpub.service, err = %e, "unpublish rejected");
                Frame::ControlError {
                    code: CONTROL_ERR_UNPUBLISH_FAILED,
                    reason: format!("unpublish failed: {e}"),
                }
                .write_to(send)
                .await?;
            }
        }
        Ok(())
    }

    async fn handle_subscribe(
        group: &Group,
        sub: &Subscribe,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        match group.lookup_service(&sub.service) {
            Some(provider) => {
                let provider_str = meshly_core_common::canonical_node_id(&provider);
                info!(service = %sub.service, provider = %provider_str,
                    "subscription resolved");
                Frame::SubscribeOk(meshly_core_common::protocol::SubscribeOk {
                    service: sub.service.clone(),
                    provider_node_id: Some(provider_str),
                    relay_required: false,
                })
                .write_to(send)
                .await?;
            }
            None => {
                warn!(service = %sub.service, "subscription: service not found");
                Frame::SubscribeOk(meshly_core_common::protocol::SubscribeOk {
                    service: sub.service.clone(),
                    provider_node_id: None,
                    relay_required: false,
                })
                .write_to(send)
                .await?;
            }
        }
        Ok(())
    }

    /// `Discover`: answer with this group's online peers and their services.
    ///
    /// Only the session's own group is consulted; a peer never learns about
    /// any other group, public uuid, or password.
    async fn handle_discover(
        state: &Arc<ServerState>,
        group: &Group,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        let peers = state.discover(group);
        debug!(
            group = %group.display_name,
            peers = peers.len(),
            "discover snapshot served"
        );
        Frame::DiscoverOk(DiscoverOk { peers })
            .write_to(send)
            .await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tag constants are defined in `meshly_core_common::protocol` and used by both
// the client and server through `Frame::tag()`. No re-exports needed here.
// ---------------------------------------------------------------------------
