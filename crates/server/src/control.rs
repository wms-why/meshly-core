//! Control-plane protocol handler (ALPN `meshly-core/control`).
//!
//! Each accepted Connection runs the following sequence:
//!
//! 1. Read `Hello { group_token, client_info }`. Verify the token.
//!    Authentication placement rule: a valid, non-revoked entitlement token
//!    puts the session in the automatic account group derived from its `sub`,
//!    ignoring `hello.group_token`; only unauthenticated nodes use the manual
//!    `g1:` / legacy token path.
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

use meshly_core_common::auth::verify_entitlement_token_with_keys;
use meshly_core_common::group::{Credential, account_group_scope};
use meshly_core_common::identity::canonical_node_id;
use meshly_core_common::io::{FRAME_READ_TIMEOUT, FrameReadError, read_frame_bounded};
use meshly_core_common::policy::{Decision, DenyReason};
use meshly_core_common::config_edit::{
    CONFIG_EDIT_FORWARD_TIMEOUT_MS, CONFIG_EDIT_RATE_LIMIT_REQUESTS,
    CONFIG_EDIT_RATE_LIMIT_WINDOW_SECS,
};
use meshly_core_common::protocol::{
    CAPABILITY_CONFIG_EDIT, CAPABILITY_DISCOVER, CAPABILITY_MULTI_STREAM,
    CONTROL_ERR_HELLO_ALREADY_RECEIVED, CONTROL_ERR_PUBLISH_FAILED, CONTROL_ERR_REGISTER_FAILED,
    CONTROL_ERR_UNPUBLISH_FAILED, ConfigEdit, ConfigEditError, ConfigEditErrorKind,
    ConfigEditRequest, ConfigEditResult, ConfigEditState, DiscoverOk, Frame, HelloOk, Publish,
    Register, Subscribe, Unpublish,
};
use meshly_core_common::uuid::redact_public_uuid;

use crate::audit::{AuditLog, DenialEntry};
use crate::policy::{Action, PolicyEngine, SessionAuth, deny_reason_to_control_code};
use crate::registry::{Group, PublishError, RegisterError, ServerState};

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
    /// `mesh.example.com`. `None` when the server has no `[http]`
    /// section: `Publish` is then refused with a `ControlError`, which is
    /// exactly the degradation an old server shows a new client.
    pub public_base_domain: Option<String>,
}

/// Protocol handler for the control plane.
#[derive(Debug)]
pub struct ControlHandler {
    pub state: Arc<ServerState>,
    pub config: ControlConfig,
    /// Capability/quota decisions for gates 1 and 2.
    pub policy: Arc<PolicyEngine>,
    /// Denial counters for `--status` / the admin snapshot.
    pub audit: Arc<AuditLog>,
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
        let hello_frame = read_frame_bounded(&mut recv, FRAME_READ_TIMEOUT, None)
            .await
            .map_err(|e| anyhow::anyhow!("control hello read failed: {e}"))?;
        let hello = match hello_frame {
            Frame::Hello(h) => h,
            other => {
                warn!(remote = %remote.fmt_short(), got = ?other,
                    "expected Hello as first frame");
                return Ok(());
            }
        };

        // `group_token` carries a derived credential (or a legacy token).
        // Admission, ad-hoc creation, and revocation are all decided by the
        // registry under one lock.
        let node_label = hello
            .node_label
            .clone()
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| hello.client_info.clone());
        let presented = Credential::new(hello.group_token.clone());

        // The `u1:` namespace is reserved for automatic account groups and
        // must never be accepted as a client-supplied manual `group_token`,
        // authenticated or not.
        if presented.kind().is_account_namespace() {
            warn!(
                remote = %remote.fmt_short(),
                "control hello rejected: account group scope is reserved"
            );
            let _ = Frame::ControlError {
                code: meshly_core_common::protocol::CONTROL_ERR_UNKNOWN_GROUP,
                reason: "account group scope is reserved".into(),
            }
            .write_to(&mut send)
            .await;
            let _ = send.shutdown().await;
            let mut buf = [0u8; 1];
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(2), recv.read(&mut buf)).await;
            return Ok(());
        }
        // Gate 1: admit the session with the current capability snapshot.
        // `accept_session` runs `PolicyEngine::decide` under its write lock,
        // so the session quota is atomic with the insert. Capabilities never
        // deny `Hello` — a missing `relay`/`publish` only refuses those
        // operations later.
        let caps = self.policy.session_caps();

        // Gate 1, managed auth: a bad/expired/revoked/foreign token never rejects
        // the
        // Hello — it just leaves the session unauthenticated (mesh-only under
        // `[auth] required`). Never log the token itself.
        let auth_cfg = self.policy.auth_config();
        let session_auth: Option<SessionAuth> = match hello.auth_token.as_deref() {
            Some(token) if auth_cfg.key_set.has_any_key() => match verify_entitlement_token_with_keys(
                &auth_cfg.key_set,
                token,
                &remote,
                Some(&auth_cfg.issuer),
                self.policy.now_secs(),
                auth_cfg.clock_skew_secs,
            ) {
                Ok(verified) => {
                    if self.state.is_token_revoked(verified.claims.jti.as_str()) {
                        warn!(remote = %remote.fmt_short(), "auth token is revoked; continuing unauthenticated");
                        None
                    } else {
                        info!(
                            remote = %remote.fmt_short(),
                            user = %verified.claims.sub,
                            plan = %verified.claims.plan,
                            "client authenticated with entitlement token"
                        );
                        Some(SessionAuth {
                            user_id: verified.claims.sub.clone(),
                            jti: verified.claims.jti.clone(),
                            plan: verified.claims.plan.clone(),
                            scopes: verified.capabilities.clone(),
                            expires_at: verified.claims.exp,
                        })
                    }
                }
                Err(e) => {
                    warn!(remote = %remote.fmt_short(), err = %e,
                        "auth token rejected; continuing unauthenticated");
                    None
                }
            },
            _ => None,
        };
        let authenticated = session_auth.is_some();

        // Placement: an authenticated session belongs to its account group
        // (derived from the verified `sub`, ignoring any manual group token);
        // an unauthenticated session keeps the manual `g1:` / legacy token
        // path. An empty `group_token` is therefore fine when auth succeeds.
        let credential = match &session_auth {
            Some(auth) => Credential::new(account_group_scope(&auth.user_id)),
            None => presented,
        };

        // Provider capability negotiation: a client that serves many data
        // streams on one QUIC connection says so in `Hello`; a legacy client
        // omits the field and the server keeps dialing one connection per
        // relayed stream for it.
        let supports_multi_stream = hello
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_MULTI_STREAM);
        let supports_config_edit = hello
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_CONFIG_EDIT);

        let lease = match self.state.accept_session_with_auth(
            &credential,
            remote,
            node_label.clone(),
            caps,
            session_auth,
            supports_multi_stream,
            &self.policy,
        ) {
            Ok(lease) => lease,
            Err(reject) => {
                // Any policy denial at Gate 1 is audited, not just quota.
                if let Some(reason) = reject.deny_reason {
                    let node = canonical_node_id(&remote);
                    self.audit.record_denial(
                        DenialEntry::new("session_denied", reason)
                            .node(&node)
                            .scope(credential.as_str())
                            .detail(&reject.reason),
                    );
                }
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

        let group = lease.group;
        let session_id = lease.session_id;
        let cancel = lease.cancel;
        // Keep the live connection and target capability on the exact session
        // id installed by `Hello`; config-edit state/forwarding is scoped to it.
        self.state.attach_session_connection(
            &group,
            remote,
            session_id,
            conn.clone(),
            supports_config_edit,
        );

        info!(remote = %remote.fmt_short(), group = %group.display_name(),
            info = %hello.client_info, label = %node_label,
            "client hello accepted");

        // 2. Send HelloOk. The capability list is how a new client learns
        //    that `Discover` and `ConfigEdit` are safe to send at all.
        Frame::HelloOk(HelloOk {
            session_id,
            capabilities: vec![
                CAPABILITY_DISCOVER.to_string(),
                CAPABILITY_CONFIG_EDIT.to_string(),
            ],
            authenticated: Some(authenticated),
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
            let (mut s, mut r) = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    info!(remote = %remote.fmt_short(), group = %group.display_name(),
                        "control session cancelled by admin");
                    break;
                }
                accepted = conn.accept_bi() => match accepted {
                    Ok(p) => p,
                    Err(e) => {
                        debug!(remote = %remote.fmt_short(), err = %e,
                            "control accept_bi ended");
                        break;
                    }
                },
            };

            let frame = match read_frame_bounded(&mut r, FRAME_READ_TIMEOUT, Some(&cancel)).await {
                Ok(f) => f,
                Err(FrameReadError::Cancelled) => {
                    info!(remote = %remote.fmt_short(), group = %group.display_name(),
                        "control session cancelled by admin while reading a frame");
                    break;
                }
                Err(e) => {
                    debug!(remote = %remote.fmt_short(), err = %e,
                        "control read frame failed");
                    break;
                }
            };

            match frame {
                Frame::Register(reg) => {
                    self.handle_register(group.as_ref(), remote, &reg, &mut s)
                        .await?;
                }
                Frame::Discover(_) => {
                    self.handle_discover(group.as_ref(), &mut s).await?;
                }
                Frame::ConfigEdit(edit) => {
                    self.handle_config_edit(&group, remote, session_id, &edit, &mut s)
                        .await?;
                }
                Frame::ConfigEditState(state) => {
                    self.handle_config_edit_state(&group, remote, session_id, state);
                }
                Frame::Publish(pubreq) => {
                    self.handle_publish(&group, remote, &pubreq, &mut s)
                        .await?;
                }
                Frame::Unpublish(unpub) => {
                    Self::handle_unpublish(&self.state, &group, remote, &unpub, &mut s)
                        .await?;
                }
                Frame::Subscribe(sub) => {
                    Self::handle_subscribe(&self.state, group.as_ref(), &sub, &mut s).await?;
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
        self.state.drop_session(&group, remote, session_id);
        info!(remote = %remote.fmt_short(), group = %group.display_name(),
            "control session closed");
        Ok(())
    }

    async fn handle_register(
        &self,
        group: &Group,
        remote: EndpointId,
        reg: &Register,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        match self.state.register_service(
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
                if matches!(e, RegisterError::Full) {
                    let node = canonical_node_id(&remote);
                    let credential = self.state.registry.credential_for_group(&group.id);
                    let scope = credential
                        .as_ref()
                        .map(|c| c.as_str())
                        .unwrap_or(group.id.as_str());
                    self.audit.record_denial(
                        DenialEntry::new("register_denied", DenyReason::QuotaExceeded)
                            .node(&node)
                            .scope(scope)
                            .detail("group service table full"),
                    );
                }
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
    /// Gate 2. Order matters:
    /// 1. `publish` must be enabled by policy (never drops the session);
    /// 2. `publish_max_endpoints` must have room — an idempotent re-publish of
    ///    an already-live endpoint is exempt, so a reconnect at the cap works;
    /// 3. under `admission = "allowlist"`, the uuid (and the provider, when
    ///    the row names one) must be pre-registered.
    async fn handle_publish(
        &self,
        group: &Group,
        remote: EndpointId,
        pubreq: &Publish,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        let Some(domain) = self.config.public_base_domain.as_deref() else {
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

        // Admission is stateless and checked first; the capability/quota
        // decision runs under the registry's publish lock (see
        // `publish_checked`), so concurrent frames cannot overshoot
        // `publish_max_endpoints`.
        if let Decision::Deny(reason) = self.policy.authorize(Action::PublishAdmission {
            uuid: &pubreq.uuid,
            provider: remote,
        }) {
            record_publish_denial(&self.state, &self.audit, remote, group, &pubreq.uuid, reason);
            warn!(
                service = %pubreq.service,
                uuid_prefix = %redact_public_uuid(&pubreq.uuid),
                "publish denied: uuid is not allowlisted"
            );
            let _ = Frame::ControlError {
                code: deny_reason_to_control_code(reason),
                reason: "publish uuid is not allowlisted".into(),
            }
            .write_to(send)
            .await;
            return Ok(());
        }

        let caps = self
            .state
            .session_caps(&group.id, remote)
            .unwrap_or_default();
        let auth = self.state.session_auth(&group.id, remote);
        let token_revoked = auth
            .as_ref()
            .is_some_and(|a| self.state.is_token_revoked(a.jti.as_str()));
        let published = self.state.publish_checked(
            group.id.as_str(),
            &pubreq.service,
            remote,
            &pubreq.uuid,
            |already_published, published_count| {
                self.policy.authorize(Action::Publish {
                    node: remote,
                    group_id: &group.id,
                    caps: &caps,
                    auth: auth.as_ref(),
                    token_revoked,
                    published_endpoints: if already_published {
                        // Idempotent reconnect re-publish: the endpoint
                        // already exists and must not be charged again.
                        None
                    } else {
                        Some(published_count)
                    },
                })
            },
        );

        match published {
            Err(PublishError::PolicyDenied(reason)) => {
                record_publish_denial(&self.state, &self.audit, remote, group, &pubreq.uuid, reason);
                let control_reason = match reason {
                    DenyReason::NotAuthenticated => "sign-in required",
                    DenyReason::NotEntitled => "account plan does not entitle this capability",
                    DenyReason::QuotaExceeded => "publish quota exceeded",
                    _ => "publish not permitted by server policy",
                };
                warn!(
                    service = %pubreq.service,
                    uuid_prefix = %redact_public_uuid(&pubreq.uuid),
                    %reason, "publish denied by policy"
                );
                let _ = Frame::ControlError {
                    code: deny_reason_to_control_code(reason),
                    reason: control_reason.into(),
                }
                .write_to(send)
                .await;
            }
            Ok(entry) => {
                let url = format!("{}://{}.{}", self.config.public_scheme, entry.uuid, domain);
                info!(
                    service = %entry.service,
                    uuid_prefix = %redact_public_uuid(&entry.uuid),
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
                    uuid_prefix = %redact_public_uuid(&pubreq.uuid),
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

    /// Record one publish denial, with the uuid redacted to a prefix.
    /// `Unpublish`: withdraw a public endpoint. Only the provider that
    /// published it may revoke it; anything else is a `ControlError`.
    async fn handle_unpublish(
        state: &Arc<ServerState>,
        group: &Group,
        remote: EndpointId,
        unpub: &Unpublish,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        match state.unpublish(group.id.as_str(), &unpub.service, remote) {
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
        state: &Arc<ServerState>,
        group: &Group,
        sub: &Subscribe,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        match state.resolve_service(&sub.service, &group.id) {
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

    /// `Discover`: answer with the session group's online peers and their
    /// services (the group directory).
    ///
    /// For an account group membership is automatic; for a manual group any
    /// holder of the same scope key sees the same directory. No other group,
    /// public uuid, or password ever leaks through it.
    async fn handle_discover(
        &self,
        group: &Group,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        let peers = self.state.discover_at(
            group,
            self.policy.now_secs(),
            self.policy.auth_config().clock_skew_secs,
        );
        debug!(
            group = %group.display_name(),
            peers = peers.len(),
            "discover snapshot served"
        );
        Frame::DiscoverOk(DiscoverOk { peers })
            .write_to(send)
            .await?;
        Ok(())
    }

    /// Validate and update a target session's advertised config-edit state.
    /// Non-account/unauthenticated or non-capable sessions are ignored safely.
    fn handle_config_edit_state(
        &self,
        group: &Group,
        remote: EndpointId,
        session_id: u64,
        state: ConfigEditState,
    ) {
        let now = self.policy.now_secs();
        let skew = self.policy.auth_config().clock_skew_secs;
        let updated = self
            .state
            .update_config_edit_state(group, remote, session_id, state, now, skew);
        debug!(
            remote = %remote.fmt_short(),
            updated,
            editable = state.editable,
            revision = state.revision,
            "config-edit state frame processed"
        );
    }

    async fn handle_config_edit(
        &self,
        group: &Arc<Group>,
        remote: EndpointId,
        session_id: u64,
        edit: &ConfigEdit,
        send: &mut iroh::endpoint::SendStream,
    ) -> anyhow::Result<()> {
        if let Some(result) = self.process_config_edit(group, remote, session_id, edit).await {
            Frame::ConfigEditResult(result).write_to(send).await?;
        }
        Ok(())
    }

    async fn process_config_edit(
        &self,
        group: &Arc<Group>,
        remote: EndpointId,
        session_id: u64,
        edit: &ConfigEdit,
    ) -> Option<ConfigEditResult> {
        // Without a valid request_id there is nothing safe to echo back; close
        // just this bi-stream without mutating server state.
        if meshly_core_common::config_edit::validate_request_id(&edit.request_id).is_err() {
            debug!(remote = %remote.fmt_short(), "config-edit rejected: invalid request_id");
            return None;
        }
        let fail = |kind: ConfigEditErrorKind, message: &str| {
            config_edit_failure(&edit.request_id, kind, message)
        };

        // Server checks only the outer frame fields, object shape and compact
        // payload size; payload ops/fields stay opaque to the server.
        if let Err(err) = edit.validate_outer() {
            return Some(ConfigEditResult {
                request_id: edit.request_id.clone(),
                ok: false,
                new_revision: None,
                error: Some(err),
            });
        }

        let now = self.policy.now_secs();
        let skew = self.policy.auth_config().clock_skew_secs;
        if !self
            .state
            .config_edit_authorized(group, remote, session_id, now, skew)
        {
            return Some(fail(
                ConfigEditErrorKind::NotAuthorized,
                "initiator is not an authenticated same-account session",
            ));
        }

        let Some(target_id) = meshly_core_common::parse_endpoint_id(&edit.target_node_id) else {
            return Some(fail(
                ConfigEditErrorKind::InvalidPayload,
                "invalid target_node_id",
            ));
        };
        let Some(target) = self
            .state
            .config_edit_target_session(group, target_id, now, skew)
        else {
            return Some(fail(
                ConfigEditErrorKind::TargetOffline,
                "target has no live session in this account group",
            ));
        };
        if !target.authorized {
            return Some(fail(
                ConfigEditErrorKind::NotAuthorized,
                "target is not an authenticated same-account session",
            ));
        }
        if !target.supports_config_edit {
            return Some(fail(
                ConfigEditErrorKind::CapabilityUnsupported,
                "target did not advertise config-edit",
            ));
        }
        if !target.state.is_some_and(|state| state.editable) {
            return Some(fail(
                ConfigEditErrorKind::Disabled,
                "target disabled remote config edits",
            ));
        }
        if !self.state.config_edit_rate_limit_ok(
            group,
            remote,
            session_id,
            CONFIG_EDIT_RATE_LIMIT_REQUESTS,
            Duration::from_secs(CONFIG_EDIT_RATE_LIMIT_WINDOW_SECS),
        ) {
            return Some(fail(
                ConfigEditErrorKind::RateLimited,
                "config-edit request rate limit exceeded",
            ));
        }
        let Some(target_conn) = target.connection else {
            return Some(fail(
                ConfigEditErrorKind::TargetOffline,
                "target session has no live connection",
            ));
        };

        let request = ConfigEditRequest {
            from_node_id: canonical_node_id(&remote),
            request_id: edit.request_id.clone(),
            base_revision: edit.base_revision,
            payload: edit.payload.clone(),
        };
        let forward_timeout = Duration::from_millis(CONFIG_EDIT_FORWARD_TIMEOUT_MS);
        let forwarded = tokio::time::timeout(forward_timeout, async {
            let (mut send, mut recv) = target_conn.open_bi().await.map_err(|_| ())?;
            Frame::ConfigEditRequest(request)
                .write_to(&mut send)
                .await
                .map_err(|_| ())?;
            let _ = send.shutdown().await;
            Frame::read_from(&mut recv).await.map_err(|_| ())
        })
        .await;

        let response = match forwarded {
            Ok(Ok(Frame::ConfigEditResponse(response))) => response,
            _ => {
                debug!(
                    request_id = %edit.request_id,
                    target = %target_id.fmt_short(),
                    "config-edit forward failed or timed out"
                );
                return Some(fail(
                    ConfigEditErrorKind::TargetOffline,
                    "target did not answer the forwarded request",
                ));
            }
        };
        if response.request_id != edit.request_id || response.validate().is_err() {
            debug!(
                request_id = %edit.request_id,
                target = %target_id.fmt_short(),
                "target returned an invalid config-edit response"
            );
            return Some(fail(
                ConfigEditErrorKind::TargetOffline,
                "target returned an invalid response",
            ));
        }

        if response.ok {
            let Some(new_revision) = response.new_revision else {
                return Some(fail(
                    ConfigEditErrorKind::TargetOffline,
                    "target returned an invalid revision",
                ));
            };
            if edit.base_revision.checked_add(1) != Some(new_revision) {
                return Some(fail(
                    ConfigEditErrorKind::TargetOffline,
                    "target returned an invalid revision",
                ));
            }
            self.state.note_config_edit_revision(
                group,
                target_id,
                target.session_id,
                new_revision,
            );
            debug!(
                request_id = %edit.request_id,
                from = %remote.fmt_short(),
                target = %target_id.fmt_short(),
                new_revision,
                "config-edit applied"
            );
            Some(ConfigEditResult {
                request_id: edit.request_id.clone(),
                ok: true,
                new_revision: Some(new_revision),
                error: None,
            })
        } else {
            debug!(
                request_id = %edit.request_id,
                from = %remote.fmt_short(),
                target = %target_id.fmt_short(),
                kind = %response
                    .error
                    .as_ref()
                    .map(|e| e.kind.as_str())
                    .unwrap_or("invalid"),
                "config-edit rejected by target"
            );
            Some(ConfigEditResult {
                request_id: edit.request_id.clone(),
                ok: false,
                new_revision: None,
                error: response.error,
            })
        }
    }
}

/// Build a server-side failed `ConfigEditResult` with a sanitized message.
fn config_edit_failure(
    request_id: &str,
    kind: ConfigEditErrorKind,
    message: &str,
) -> ConfigEditResult {
    ConfigEditResult {
        request_id: request_id.to_string(),
        ok: false,
        new_revision: None,
        error: Some(ConfigEditError::new(kind, message)),
    }
}

// ---------------------------------------------------------------------------
// Tag constants are defined in `meshly_core_common::protocol` and used by both
// the client and server through `Frame::tag()`. No re-exports needed here.
// ---------------------------------------------------------------------------

fn record_publish_denial(
    state: &ServerState,
    audit: &AuditLog,
    remote: EndpointId,
    group: &Group,
    uuid: &str,
    reason: DenyReason,
) {
    let node = canonical_node_id(&remote);
    let credential = state.registry.credential_for_group(&group.id);
    let scope = credential
        .as_ref()
        .map(|c| c.as_str())
        .unwrap_or(group.id.as_str());
    audit.record_denial(
        DenialEntry::new("publish_denied", reason)
            .node(&node)
            .scope(scope)
            .uuid(uuid),
    );
}
