//! Groups, live control sessions and their registered services.
//!
//! [`Registry`] owns the group map and the `[groups]` ad-hoc policy. Service
//! and session admissions happen under the same group-map write lock that
//! reclamation takes, so "create if absent" / "reclaim when empty" stays
//! race-free.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use iroh::EndpointId;
use iroh::endpoint::Connection;
use meshly_core_common::config::{GroupConfig, GroupsPolicyConfig};
use meshly_core_common::group::{
    Credential, CredentialKind, GroupId, redact_scope_key,
};
use meshly_core_common::identity::canonical_node_id;
use meshly_core_common::policy::{CapabilitySet, Decision, DenyReason};
use meshly_core_common::protocol::{
    CONTROL_ERR_ADHOC_DISABLED, CONTROL_ERR_SCOPE_REVOKED, CONTROL_ERR_UNKNOWN_GROUP,
    ConfigEditState, PeerInfo, PeerServiceInfo,
};
use tokio_util::sync::CancellationToken;

use crate::clock::unix_now;
use crate::policy::{Action, PolicyEngine, SessionAuth, deny_reason_to_control_code};
use crate::revocations::Revocations;
use crate::session::Session;

/// Declared capacity of one group's service table. A `Register` for a new
/// service at the cap is refused (fail closed) instead of growing the map.
pub const MAX_SERVICES_PER_GROUP: usize = 1024;

/// Display prefix used for ad-hoc groups, whose real name is a derived,
/// effectively unguessable `scope_key`. Logs and `--status` show
/// `adhoc:<first 10 chars>` instead of the full key.
const ADHOC_DISPLAY_PREFIX: &str = "adhoc:";
/// Display prefix used for automatic account groups.
const ACCOUNT_DISPLAY_PREFIX: &str = "account:";

/// Monotonic, process-wide session identifier source. Every admitted control
/// session gets a fresh id; `drop_session` compares it so a stale session
/// closing after a reconnect cannot tear down the replacement session's
/// services or published endpoints.
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ADHOC_GROUP_ID: AtomicU64 = AtomicU64::new(1);

fn next_session_id() -> u64 {
    NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed)
}

fn next_adhoc_group_id() -> GroupId {
    GroupId::new(format!("adhoc:{}", NEXT_ADHOC_GROUP_ID.fetch_add(1, Ordering::Relaxed)))
}

/// Groups, live sessions, registered services and the ad-hoc policy.
#[derive(Debug)]
pub(crate) struct Registry {
    inner: RwLock<RegistryInner>,
    /// `[groups].allow_adhoc`: create a group on first use.
    allow_adhoc: bool,
    /// `[groups].max_adhoc_groups`; `0` means unlimited.
    max_adhoc_groups: usize,
}

/// How a group came to exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    /// Pre-registered with a `[[group]]` row.
    Static,
    /// Created on demand for an unknown `scope_key`.
    Adhoc,
    /// Created on demand from a verified entitlement account `sub`.
    Account,
}

impl GroupKind {
    /// Lowercase name, for `--status` and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            GroupKind::Static => "static",
            GroupKind::Adhoc => "adhoc",
            GroupKind::Account => "account",
        }
    }
}

/// A rejected `Hello`, carrying the `ControlError` code the client should
/// see. Shaped like a `ControlError` payload so `control.rs` only has to
/// serialize it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReject {
    pub code: u16,
    pub reason: String,
    /// The policy denial behind this rejection, when one applies.
    ///
    /// Gate 1 records this in the audit log; non-policy rejections (unknown
    /// group, revocation, ad-hoc disabled) leave it `None`.
    pub deny_reason: Option<DenyReason>,
}

impl SessionReject {
    fn unknown_group() -> Self {
        Self {
            code: CONTROL_ERR_UNKNOWN_GROUP,
            reason: "unknown group".into(),
            deny_reason: None,
        }
    }
}

struct RegistryInner {
    /// Opaque group identity → group.
    groups: HashMap<GroupId, Arc<Group>>,
    /// Presented group-token credential → the group it opens.
    credentials: HashMap<Credential, GroupId>,
}

// Manual Debug impl because the contents are mostly DashMap internals.
impl std::fmt::Debug for RegistryInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryInner")
            .field(
                "groups",
                &self
                    .groups
                    .values()
                    .map(|g| g.display_name())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// One group: its identity, display name, live sessions and services.
#[derive(Debug)]
pub struct Group {
    /// Opaque, non-secret group identity. Unique.
    pub id: GroupId,
    /// The credential that opens this group. Kept on the group so identity ->
    /// credential lookup is O(1) and disappears with the group.
    credential: Option<Credential>,
    /// Human-readable name for logs and `--status`. For ad-hoc groups this is
    /// a redacted prefix, never the full key.
    display_name: String,
    /// Lifecycle kind.
    kind: GroupKind,
    pub sessions: DashMap<EndpointId, Session>,
    pub services: DashMap<String, ServiceRecord>,
}

impl Group {
    fn new(
        id: GroupId,
        credential: Option<Credential>,
        display_name: String,
        kind: GroupKind,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            credential,
            display_name,
            kind,
            sessions: DashMap::new(),
            services: DashMap::new(),
        })
    }

    /// Display name for logs and `--status`.
    pub fn display_name(&self) -> String {
        self.display_name.clone()
    }

    pub fn kind(&self) -> GroupKind {
        self.kind
    }
}

/// Snapshot of a candidate config-edit target session, used by the control
/// handler before forwarding a request.
#[derive(Debug, Clone)]
pub struct ConfigEditTargetSession {
    pub session_id: u64,
    pub connection: Option<Connection>,
    pub supports_config_edit: bool,
    pub state: Option<ConfigEditState>,
    pub authorized: bool,
}

/// Result of admitting a control session: the group plus the exact session id
/// and cancellation token installed for this connection. The control loop must
/// keep the id so its eventual `drop_session` is a compare-and-remove and can
/// never tear down a newer reconnect of the same `(group, EndpointId)`.
#[derive(Debug, Clone)]
pub struct SessionLease {
    pub group: Arc<Group>,
    pub session_id: u64,
    pub cancel: CancellationToken,
}

/// One registered service.
#[derive(Debug, Clone)]
pub struct ServiceRecord {
    pub provider_id: EndpointId,
    /// `"tcp"` | `"static"` | `"ssh"`. Defaults to `"tcp"` when an old
    /// client registered without a kind.
    pub kind: String,
    /// True when the provider configured its own `shared_secret`, so a
    /// same-group peer cannot connect with the group `data_key`.
    pub requires_service_secret: bool,
}

/// Read-only description of one group, for `--status`.
#[derive(Debug, Clone)]
pub struct GroupSnapshot {
    pub display_name: String,
    /// Redacted scope key: 10 characters for a derived key, `<redacted>` for
    /// a legacy token.
    pub scope_key_prefix: String,
    pub kind: &'static str,
    pub sessions: usize,
    pub services: Vec<(String, EndpointId, String)>,
}

impl Registry {
    /// Build a fresh registry from the configured group definitions and the
    /// `[groups]` ad-hoc policy.
    pub(crate) fn new(groups: &[GroupConfig], policy: &GroupsPolicyConfig) -> Self {
        let mut map = HashMap::with_capacity(groups.len());
        let mut credentials = HashMap::with_capacity(groups.len());
        for g in groups {
            let Some(raw_scope) = g.scope_key() else {
                // `validate_server` rejects this; skip rather than panic so a
                // hand-built config cannot take the server down at startup.
                tracing::error!(group = %g.name, "group has neither password nor group_token; skipping");
                continue;
            };
            let credential = Credential::new(raw_scope);
            let id = GroupId::from_config_entry(credential.as_str());
            credentials.insert(credential.clone(), id.clone());
            map.insert(
                id.clone(),
                Group::new(
                    id,
                    Some(credential),
                    g.name.clone(),
                    GroupKind::Static,
                ),
            );
        }
        Self {
            inner: RwLock::new(RegistryInner {
                groups: map,
                credentials,
            }),
            allow_adhoc: policy.allow_adhoc,
            max_adhoc_groups: policy.max_adhoc_groups,
        }
    }

    /// Drop a session from its group and return the removed service names so
    /// the caller can clean up published endpoints.
    pub(crate) fn remove_session(
        &self,
        group: &Arc<Group>,
        client_id: EndpointId,
        session_id: u64,
    ) -> Vec<String> {
        group.drop_session(client_id, session_id)
    }

    /// Reclaim an ephemeral group once its last session is gone.
    pub(crate) fn reclaim_group_if_empty(&self, group: &Arc<Group>) {
        if !matches!(group.kind(), GroupKind::Adhoc | GroupKind::Account) {
            return;
        }
        // Reclaim only while holding the write lock, and only if the group is
        // still the one in the map. A concurrent `accept_session` either
        // lands before this (leaving >= 1 session) or after (creating a fresh
        // group), never inside an orphan.
        let Ok(mut inner) = self.inner.write() else {
            return;
        };
        if !group.sessions.is_empty() {
            return;
        }
        let still_ours = inner
            .groups
            .get(&group.id)
            .is_some_and(|cur| Arc::ptr_eq(cur, group));
        if still_ours {
            inner.groups.remove(&group.id);
            if group.kind() == GroupKind::Adhoc
                && let Some(credential) = &group.credential
                && inner
                    .credentials
                    .get(credential)
                    .is_some_and(|id| id == &group.id)
            {
                inner.credentials.remove(credential);
            }
            tracing::info!(
                group = %group.display_name(),
                "ephemeral group reclaimed: last session dropped"
            );
        }
    }

    /// Whether `provider` currently holds at least one live session that
    /// advertised `multi-stream` in `Hello`.
    ///
    /// The server only pools a provider's connections when this is `true`:
    /// a legacy provider accepts a single bi-stream per connection, so a
    /// shared connection would leave every consumer after the first hanging.
    pub(crate) fn provider_supports_multi_stream(&self, provider: EndpointId) -> bool {
        let Ok(inner) = self.inner.read() else {
            return false;
        };
        inner.groups.values().any(|group| {
            group
                .sessions
                .get(&provider)
                .is_some_and(|s| s.core.supports_multi_stream)
        })
    }

    /// Whether `provider` holds any live session, in any group.
    pub(crate) fn provider_has_session(&self, provider: EndpointId) -> bool {
        let Ok(inner) = self.inner.read() else {
            return true;
        };
        inner
            .groups
            .values()
            .any(|group| group.sessions.contains_key(&provider))
    }

    /// Look up a group by identity or credential, falling back to display
    /// name for operator tooling and tests.
    pub(crate) fn group(&self, key: &str) -> Option<Arc<Group>> {
        let inner = self.inner.read().ok()?;
        let identity = GroupId::new(key);
        if let Some(g) = inner.groups.get(&identity) {
            return Some(g.clone());
        }
        if let Some(id) = inner.credentials.get(&Credential::new(key))
            && let Some(g) = inner.groups.get(id)
        {
            return Some(g.clone());
        }
        inner
            .groups
            .values()
            .find(|g| g.display_name() == key)
            .cloned()
    }

    /// Look up a group by identity only, or by the credential that opens it.
    ///
    /// Display names are not unique (two `"home"` groups with different
    /// passwords), so this never falls back to them.
    pub(crate) fn group_by_scope_key(&self, scope_key: &str) -> Option<Arc<Group>> {
        let inner = self.inner.read().ok()?;
        let identity = GroupId::new(scope_key);
        if let Some(g) = inner.groups.get(&identity) {
            return Some(g.clone());
        }
        let id = inner.credentials.get(&Credential::new(scope_key))?;
        inner.groups.get(id).cloned()
    }

    /// Look up a group by opaque identity (no credential fallback).
    pub(crate) fn group_by_id(&self, group_id: &GroupId) -> Option<Arc<Group>> {
        self.inner.read().ok()?.groups.get(group_id).cloned()
    }

    /// Resolve an identity or credential string to a group identity.
    pub(crate) fn resolve_group_id(&self, key: &str) -> Option<GroupId> {
        let inner = self.inner.read().ok()?;
        let identity = GroupId::new(key);
        if inner.groups.contains_key(&identity) {
            return Some(identity);
        }
        inner.credentials.get(&Credential::new(key)).cloned()
    }

    /// Authenticate a presented credential (O(1)). Returns the matching group.
    #[allow(dead_code)]
    pub(crate) fn authenticate(&self, credential: &Credential) -> Option<Arc<Group>> {
        let inner = self.inner.read().ok()?;
        let id = inner.credentials.get(credential)?;
        inner.groups.get(id).cloned()
    }

    /// The credential that opens `group_id`, looked up by identity in O(1).
    pub(crate) fn credential_for_group(&self, group_id: &GroupId) -> Option<Credential> {
        let inner = self.inner.read().ok()?;
        if let Some(credential) = inner
            .groups
            .get(group_id)
            .and_then(|group| group.credential.clone())
        {
            return Some(credential);
        }
        group_id
            .is_account()
            .then(|| Credential::new(group_id.as_str()))
    }

    pub(crate) fn scope_key_prefix_for_group(&self, group_id: &GroupId) -> String {
        self.credential_for_group(group_id)
            .map(|credential| redact_scope_key(credential.as_str()))
            .unwrap_or_else(|| redact_scope_key(group_id.as_str()))
    }

}

/// Admission and read surface for groups.
impl Registry {
    /// Admit a control session for `credential`, creating an ad-hoc group when
    /// policy allows, and register the session atomically.
    #[allow(dead_code)] // convenience wrapper kept for tests; production uses `_with_auth`.
    pub(crate) fn accept_session(
        &self,
        credential: &Credential,
        node: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        policy: &PolicyEngine,
        revocations: &Revocations,
    ) -> Result<Arc<Group>, SessionReject> {
        self.accept_session_with_auth(
            credential,
            node,
            node_label,
            caps,
            None,
            false,
            policy,
            revocations,
        )
        .map(|lease| lease.group)
    }

    /// [`ServerState::accept_session`] with the verified entitlement and the
    /// provider capabilities advertised in `Hello`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn accept_session_with_auth(
        &self,
        credential: &Credential,
        node: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        auth: Option<SessionAuth>,
        supports_multi_stream: bool,
        policy: &PolicyEngine,
        revocations: &Revocations,
    ) -> Result<SessionLease, SessionReject> {
        let mut inner = self.inner.write().map_err(|_| SessionReject {
            code: CONTROL_ERR_UNKNOWN_GROUP,
            reason: "registry lock poisoned".into(),
            deny_reason: None,
        })?;

        // A revoked node is refused outright — before the ad-hoc path, so it
        // cannot re-enter by presenting a derived key for a group it used to
        // belong to.
        if revocations.is_node_revoked_at(node, unix_now()) {
            return Err(SessionReject {
                code: CONTROL_ERR_SCOPE_REVOKED,
                reason: "node revoked".into(),
                deny_reason: None,
            });
        }
        if let Some(reason) = revocations.revoked_token_reason(credential.as_str()) {
            return Err(SessionReject {
                code: CONTROL_ERR_SCOPE_REVOKED,
                reason: format!("token revoked: {reason}"),
                deny_reason: None,
            });
        }

        // The `u1:` namespace is reserved for account groups. The only way
        // to enter one is a verified entitlement whose `sub` derives exactly
        // that identity; a raw `group_token` is rejected by `control.rs` and
        // an internal caller cannot forge one here.
        let kind = credential.kind();
        let is_account = kind == CredentialKind::Account;
        if kind.is_account_namespace() {
            let matches_auth = credential
                .account_group_id()
                .zip(
                    auth.as_ref()
                        .map(|a| GroupId::from_account_subject(&a.user_id)),
                )
                .is_some_and(|(credential_id, subject_id)| credential_id == subject_id);
            if !is_account || !matches_auth {
                return Err(SessionReject {
                    code: CONTROL_ERR_UNKNOWN_GROUP,
                    reason: "account group scope is reserved".into(),
                    deny_reason: None,
                });
            }
        }

        let resolved_id = if is_account {
            auth.as_ref()
                .map(|a| GroupId::from_account_subject(&a.user_id))
        } else {
            inner.credentials.get(credential).cloned()
        };
        if let Some(group_id) = resolved_id
            && let Some(group) = inner.groups.get(&group_id)
        {
            let is_new_session = !group.sessions.contains_key(&node);
            if is_new_session {
                decide_new_session(policy, &inner, &group.id, node, &caps)?;
            }
            let (session_id, cancel) =
                group.install_session(node, node_label, caps, auth, supports_multi_stream);
            return Ok(SessionLease {
                group: group.clone(),
                session_id,
                cancel,
            });
        }

        // Account groups are created on demand from a verified entitlement,
        // independent of the client-controlled ad-hoc policy. They are not
        // static and not admin-managed, and are reclaimed when their last
        // session ends just like ad-hoc groups.
        if is_account {
            let Some(group_id) = auth
                .as_ref()
                .map(|a| GroupId::from_account_subject(&a.user_id))
            else {
                return Err(SessionReject {
                    code: CONTROL_ERR_UNKNOWN_GROUP,
                    reason: "account group scope is reserved".into(),
                    deny_reason: None,
                });
            };
            decide_new_session(policy, &inner, &group_id, node, &caps)?;
            let group = Group::new(
                group_id.clone(),
                Some(credential.clone()),
                account_display_name(group_id.as_str()),
                GroupKind::Account,
            );
            let (session_id, cancel) =
                group.install_session(node, node_label, caps, auth, supports_multi_stream);
            inner.groups.insert(group_id, group.clone());
            tracing::info!(
                group = %group.display_name(),
                "account group created on first authenticated hello"
            );
            return Ok(SessionLease {
                group,
                session_id,
                cancel,
            });
        }

        // `allow_adhoc = false` keeps the exact pre-groups answer: an unknown
        // credential is simply "unknown group".
        if !self.allow_adhoc {
            return Err(SessionReject::unknown_group());
        }
        // Ad-hoc groups exist only for derived `(name, password)` credentials.
        // A legacy `group_token` must be pre-registered in `[[group]]`, so an
        // arbitrary string (including an empty one) can never mint a group.
        if kind != CredentialKind::Derived {
            tracing::debug!(
                scope_key_prefix = %scope_key_prefix(credential.as_str()),
                "rejecting hello: not a derived scope key, so no ad-hoc group"
            );
            return Err(SessionReject {
                code: CONTROL_ERR_UNKNOWN_GROUP,
                reason: "ad-hoc groups require a derived scope key (g1:<64 hex>)".into(),
                deny_reason: None,
            });
        }
        if self.max_adhoc_groups > 0 {
            let live_adhoc = inner
                .groups
                .values()
                .filter(|g| g.kind() == GroupKind::Adhoc)
                .count();
            if live_adhoc >= self.max_adhoc_groups {
                return Err(SessionReject {
                    code: CONTROL_ERR_ADHOC_DISABLED,
                    reason: "ad-hoc group limit reached".into(),
                    deny_reason: None,
                });
            }
        }

        let group_id = next_adhoc_group_id();
        decide_new_session(policy, &inner, &group_id, node, &caps)?;
        let group = Group::new(
            group_id.clone(),
            Some(credential.clone()),
            adhoc_display_name(credential.as_str()),
            GroupKind::Adhoc,
        );
        let (session_id, cancel) =
            group.install_session(node, node_label, caps, auth, supports_multi_stream);
        inner.credentials.insert(credential.clone(), group_id.clone());
        inner.groups.insert(group_id, group.clone());
        tracing::info!(
            group = %group.display_name(),
            "ad-hoc group created on first hello"
        );
        Ok(SessionLease {
            group,
            session_id,
            cancel,
        })
    }

    /// Number of live ad-hoc groups (for status and tests).
    pub(crate) fn adhoc_group_count(&self) -> usize {
        self.inner
            .read()
            .map(|i| {
                i.groups
                    .values()
                    .filter(|g| g.kind() == GroupKind::Adhoc)
                    .count()
            })
            .unwrap_or(0)
    }

    /// Number of live account groups (for status and tests).
    pub(crate) fn account_group_count(&self) -> usize {
        self.inner
            .read()
            .map(|i| {
                i.groups
                    .values()
                    .filter(|g| g.kind() == GroupKind::Account)
                    .count()
            })
            .unwrap_or(0)
    }

    /// Resolve a service name within a group, returning the provider's
    /// endpoint id (None if the service is not currently registered).
    ///
    /// Production subscribe goes through [`ServerState::resolve_service`],
    /// which searches all groups; this keyed form is for tooling/tests.
    #[allow(dead_code)]
    pub(crate) fn lookup_service(&self, group_key: &str, service: &str) -> Option<EndpointId> {
        self.group(group_key)?.lookup_service(service)
    }

    /// Resolve `service` across **all** groups (exposure is not bound to a
    /// group). Deterministic rule: prefer the caller's `preferred_group`
    /// when it holds a live provider for the service, otherwise scan the
    /// remaining groups in ascending identity order and pick the first live
    /// provider.
    ///
    /// Only a provider with a live control session in the owning group is
    /// eligible; orphaned service records are ignored.
    pub(crate) fn resolve_service(
        &self,
        service: &str,
        preferred_group: &GroupId,
    ) -> Option<EndpointId> {
        let inner = self.inner.read().ok()?;
        if let Some(group) = inner.groups.get(preferred_group)
            && let Some(provider) = live_service_provider(group, service)
        {
            return Some(provider);
        }
        let mut others: Vec<(&GroupId, &Arc<Group>)> = inner
            .groups
            .iter()
            .filter(|(key, _)| *key != preferred_group)
            .collect();
        others.sort_by(|a, b| a.0.cmp(b.0));
        others
            .into_iter()
            .find_map(|(_, group)| live_service_provider(group, service))
    }

    /// Resolve a relay target safely.
    ///
    /// Exposure is not bound to a group (decision G1): the consumer needs a
    /// live control session in **any** group, and the requested provider must
    /// own a live service named `service` in **any** group. Node revocation
    /// still refuses both ends.
    ///
    /// The returned `GroupId` is the consumer's session group identity,
    /// because the relay policy gate (capabilities/auth/cancellation) belongs
    /// to that session. When the consumer has sessions in several groups, a
    /// group that also holds the provider's service is preferred; otherwise
    /// the smallest identity wins so the choice is deterministic.
    pub(crate) fn verify_relay_target(
        &self,
        consumer: EndpointId,
        provider: EndpointId,
        service: &str,
        revocations: &Revocations,
    ) -> Option<GroupId> {
        // A revoked endpoint must not relay in either direction.
        if revocations.is_node_revoked(consumer) || revocations.is_node_revoked(provider) {
            return None;
        }
        let inner = self.inner.read().ok()?;
        let mut groups: Vec<(&GroupId, &Arc<Group>)> = inner.groups.iter().collect();
        groups.sort_by(|a, b| a.0.cmp(b.0));
        let mut consumer_groups: Vec<GroupId> = groups
            .iter()
            .filter(|(_, group)| group.sessions.contains_key(&consumer))
            .map(|(id, _)| (*id).clone())
            .collect();
        if consumer_groups.is_empty() {
            return None;
        }

        // Prefer a consumer session in the same group as the provider's
        // service; otherwise return the first consumer session group.
        for group_id in &consumer_groups {
            if let Some(group) = inner.groups.get(group_id)
                && provider_owns_service(group, provider, service)
            {
                return Some(group_id.clone());
            }
        }
        let provider_has_service = groups
            .iter()
            .any(|(_, group)| provider_owns_service(group, provider, service));
        if provider_has_service {
            Some(consumer_groups.remove(0))
        } else {
            None
        }
    }

    /// Snapshot of one group's online peers and their services.
    ///
    /// Never includes `public_uuid`, passwords, `scope_key`s of other groups,
    /// or anything else a same-group peer should not see. Offline sessions
    /// and their services are gone from the maps, so they cannot appear here.
    pub(crate) fn discover(&self, group: &Group, revocations: &Revocations) -> Vec<PeerInfo> {
        self.discover_at(
            group,
            unix_now(),
            meshly_core_common::auth::DEFAULT_CLOCK_SKEW_SECS,
            revocations,
        )
    }

    /// [`ServerState::discover`] against an explicit clock (used by the
    /// control handler's policy clock/default skew).
    pub(crate) fn discover_at(
        &self,
        group: &Group,
        now: i64,
        skew: i64,
        revocations: &Revocations,
    ) -> Vec<PeerInfo> {
        let mut peers: Vec<PeerInfo> = group
            .sessions
            .iter()
            .map(|session| {
                let node = *session.key();
                let session = session.value();
                let mut services: Vec<PeerServiceInfo> = group
                    .services
                    .iter()
                    .filter(|e| e.value().provider_id == node)
                    .map(|e| PeerServiceInfo {
                        name: e.key().clone(),
                        kind: e.value().kind.clone(),
                        requires_service_secret: e.value().requires_service_secret,
                    })
                    .collect();
                services.sort_by(|a, b| a.name.cmp(&b.name));
                let config_editable = session.config_edit.supports_config_edit
                    && session.config_edit.state.is_some_and(|s| s.editable)
                    && group.session_verified_account(&node, session, now, skew, revocations);
                let config_revision = if config_editable {
                    session.config_edit.state.map(|s| s.revision)
                } else {
                    None
                };
                PeerInfo {
                    node_id: canonical_node_id(&node),
                    label: session.core.node_label.clone(),
                    services,
                    config_editable,
                    config_revision,
                }
            })
            .collect();
        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        peers
    }

    pub(crate) fn groups_snapshot_arcs(&self) -> Vec<Arc<Group>> {
        match self.inner.read() {
            Ok(i) => i.groups.values().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Read-only group descriptions, sorted by display name, for `--status`.
    pub(crate) fn groups_snapshot(&self) -> Vec<GroupSnapshot> {
        let groups = self.groups_snapshot_arcs();
        let mut out: Vec<GroupSnapshot> = groups
            .iter()
            .map(|g| {
                let mut services: Vec<(String, EndpointId, String)> = g
                    .services
                    .iter()
                    .map(|e| {
                        (
                            e.key().clone(),
                            e.value().provider_id,
                            e.value().kind.clone(),
                        )
                    })
                    .collect();
                services.sort_by(|a, b| a.0.cmp(&b.0));
                GroupSnapshot {
                    display_name: g.display_name(),
                    scope_key_prefix: self.scope_key_prefix_for_group(&g.id),
                    kind: g.kind().as_str(),
                    sessions: g.sessions.len(),
                    services,
                }
            })
            .collect();
        out.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        out
    }

    /// List of (group_name, service_name, provider_id) tuples.
    pub(crate) fn dump_services(&self) -> Vec<(String, String, EndpointId)> {
        let mut out = Vec::new();
        for group in self.groups_snapshot_arcs() {
            for entry in group.services.iter() {
                out.push((
                    group.display_name(),
                    entry.key().clone(),
                    entry.value().provider_id,
                ));
            }
        }
        out
    }

    /// The verified entitlement stored for one live session.
    pub(crate) fn session_auth(&self, group_id: &GroupId, node: EndpointId) -> Option<SessionAuth> {
        let group = self.group_by_id(group_id)?;
        group.sessions.get(&node).and_then(|s| s.core.auth.clone())
    }

    /// The capability snapshot stored for one live session.
    pub(crate) fn session_caps(&self, group_id: &GroupId, node: EndpointId) -> Option<CapabilitySet> {
        let group = self.group_by_id(group_id)?;
        group.sessions.get(&node).map(|s| s.core.caps.clone())
    }

    /// Number of active sessions across all groups.
    pub(crate) fn session_count(&self) -> usize {
        self.inner
            .read()
            .map(|i| i.groups.values().map(|g| g.sessions.len()).sum())
            .unwrap_or(0)
    }
}

/// `adhoc:` plus the redacted form of a scope key.
fn adhoc_display_name(scope_key: &str) -> String {
    format!("{ADHOC_DISPLAY_PREFIX}{}", scope_key_prefix(scope_key))
}

/// `account:` plus the redacted form of an account scope key.
fn account_display_name(scope_key: &str) -> String {
    format!("{ACCOUNT_DISPLAY_PREFIX}{}", scope_key_prefix(scope_key))
}

/// The provider for `service` in `group`, only when that provider still has a
/// live session in the group.
fn live_service_provider(group: &Group, service: &str) -> Option<EndpointId> {
    let record = group.services.get(service)?;
    let provider = record.provider_id;
    drop(record);
    group.sessions.contains_key(&provider).then_some(provider)
}

/// Whether `provider` owns `service` in `group`.
fn provider_owns_service(group: &Group, provider: EndpointId, service: &str) -> bool {
    group
        .services
        .get(service)
        .is_some_and(|record| record.provider_id == provider)
}

/// Redacted prefix of a `scope_key`, safe for logs and `--status`.
///
/// Delegates to the shared rule: 10 characters for a derived `g1:` key,
/// nothing for a legacy token (which is itself a secret).
pub(crate) fn scope_key_prefix(scope_key: &str) -> String {
    redact_scope_key(scope_key)
}

impl Group {
    /// The cancellation token of a live session, for the control loop.
    pub fn session_cancel(&self, client_id: EndpointId) -> Option<CancellationToken> {
        self.sessions
            .get(&client_id)
            .map(|s| s.control.cancel.clone())
    }

    /// Resolve a service name to its provider inside this group.
    pub fn lookup_service(&self, service: &str) -> Option<EndpointId> {
        self.services.get(service).map(|r| r.provider_id)
    }

    /// Register a service. If the service was already registered by another
    /// client, returns the previous record so the caller can log the
    /// conflict and clean up any public uuid it carried.
    ///
    /// The name is validated with the same rule set the ALPN and config use.
    pub fn register_service(
        &self,
        service: &str,
        provider: EndpointId,
        kind: Option<&str>,
        requires_service_secret: bool,
    ) -> Result<Option<ServiceRecord>, RegisterError> {
        meshly_core_common::alpn::validate_service_name(service)
            .map_err(|_| RegisterError::BadName)?;
        if !self.services.contains_key(service) && self.services.len() >= MAX_SERVICES_PER_GROUP {
            return Err(RegisterError::Full);
        }
        let prev = self.services.insert(
            service.to_string(),
            ServiceRecord {
                provider_id: provider,
                kind: kind.unwrap_or("tcp").to_string(),
                requires_service_secret,
            },
        );
        Ok(prev)
    }

    /// Insert or update a session for `client`, refreshing its label.
    ///
    /// The capability snapshot defaults to the Free set; production `Hello`
    /// goes through [`ServerState::accept_session`] with the policy engine's
    /// snapshot instead. Kept for tests and tooling that seed sessions.
    #[allow(dead_code)]
    pub fn touch_session(&self, client_id: EndpointId, node_label: String) {
        self.touch_session_with_caps(client_id, node_label, CapabilitySet::free_defaults());
    }

    /// Insert or update a session and its capability snapshot.
    pub fn touch_session_with_caps(
        &self,
        client_id: EndpointId,
        node_label: String,
        caps: CapabilitySet,
    ) {
        self.touch_session_with_caps_auth(client_id, node_label, caps, None, false);
    }

    /// Install a fresh session for `client_id`, cancelling any previous
    /// session's token. A reconnect therefore always gets a new monotonic
    /// `session_id` and a new `CancellationToken`; the old control task can
    /// only drop its own id later.
    fn install_session(
        &self,
        client_id: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        auth: Option<SessionAuth>,
        supports_multi_stream: bool,
    ) -> (u64, CancellationToken) {
        let session_id = next_session_id();
        let session = Session::new(session_id, node_label, caps, auth, supports_multi_stream);
        let cancel = session.control.cancel.clone();
        if let Some(old) = self.sessions.insert(client_id, session) {
            old.control.cancel.cancel();
        }
        (session_id, cancel)
    }

    /// Insert/update a session including its verified entitlement and the
    /// provider capabilities it advertised.
    pub fn touch_session_with_caps_auth(
        &self,
        client_id: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        auth: Option<SessionAuth>,
        supports_multi_stream: bool,
    ) {
        self.install_session(client_id, node_label, caps, auth, supports_multi_stream);
    }

    /// Refresh an existing session's heartbeat timestamp.
    ///
    /// No-op when the session is already gone (a heartbeat can race the
    /// reaper), and it never resurrects a dropped session.
    pub fn record_heartbeat(&self, client_id: EndpointId) {
        if let Some(mut session) = self.sessions.get_mut(&client_id) {
            session.core.last_heartbeat = Instant::now();
        }
    }

    /// Drop a session (and any services registered by it).
    ///
    /// Returns the removed service names so [`ServerState::drop_session`] can
    /// clean the public-endpoint table that lives one level up.
    pub fn drop_session(&self, client_id: EndpointId, session_id: u64) -> Vec<String> {
        let Some((_, session)) = self
            .sessions
            .remove_if(&client_id, |_, s| s.core.session_id == session_id)
        else {
            // A newer session replaced this one before it exited. Do not
            // cancel it and do not garbage-collect its services/endpoints.
            return Vec::new();
        };
        session.control.cancel.cancel();
        let to_remove: Vec<String> = self
            .services
            .iter()
            .filter(|e| e.value().provider_id == client_id)
            .map(|e| e.key().clone())
            .collect();
        for svc in &to_remove {
            self.services.remove(svc);
            tracing::info!(service = %svc, provider = %client_id.fmt_short(),
                "garbage-collected service from dropped session");
        }
        to_remove
    }

    /// Whether a live session is a verified authenticated account-group
    /// (`u1:`) session whose entitlement token is currently valid.
    fn session_verified_account(
        &self,
        node: &EndpointId,
        session: &Session,
        now: i64,
        skew: i64,
        revocations: &Revocations,
    ) -> bool {
        self.kind() == GroupKind::Account
            && self.id.is_account()
            && !revocations.is_node_revoked(*node)
            && session.core.auth.as_ref().is_some_and(|auth| {
                self.id == GroupId::from_account_subject(&auth.user_id)
                    && now <= auth.expires_at.saturating_add(skew)
                    && !revocations.is_token_revoked(auth.jti.as_str())
            })
    }

    /// Attach the live control connection and advertised `config-edit`
    /// capability to the exact session id installed by `Hello`.
    pub(crate) fn attach_session_connection(
        &self,
        node: EndpointId,
        session_id: u64,
        connection: Connection,
        supports_config_edit: bool,
    ) {
        if let Some(mut session) = self.sessions.get_mut(&node)
            && session.core.session_id == session_id
        {
            session.control.connection = Some(connection);
            session.config_edit.supports_config_edit = supports_config_edit;
        }
    }

    /// Whether `session_id` is still the live, verified account-group session
    /// for `node` (used before forwarding/relaying config-edit frames).
    pub(crate) fn config_edit_authorized(
        &self,
        node: EndpointId,
        session_id: u64,
        now: i64,
        skew: i64,
        revocations: &Revocations,
    ) -> bool {
        let Some(session) = self.sessions.get(&node) else {
            return false;
        };
        session.core.session_id == session_id
            && self.session_verified_account(&node, &session, now, skew, revocations)
    }

    /// Snapshot of a candidate config-edit target in the caller's own group.
    /// Returns `None` when no live session exists; `authorized` is false when
    /// the session is not a currently valid authenticated account session.
    pub(crate) fn config_edit_target_session(
        &self,
        node: EndpointId,
        now: i64,
        skew: i64,
        revocations: &Revocations,
    ) -> Option<ConfigEditTargetSession> {
        let session = self.sessions.get(&node)?;
        let authorized = self.session_verified_account(&node, &session, now, skew, revocations);
        Some(ConfigEditTargetSession {
            session_id: session.core.session_id,
            connection: session.control.connection.clone(),
            supports_config_edit: session.config_edit.supports_config_edit,
            state: session.config_edit.state,
            authorized,
        })
    }

    /// Update the target's reported state. Non-account/unauthenticated or
    /// non-capable sessions are ignored; the server clears state on drop.
    pub(crate) fn update_config_edit_state(
        &self,
        node: EndpointId,
        session_id: u64,
        state: ConfigEditState,
        now: i64,
        skew: i64,
        revocations: &Revocations,
    ) -> bool {
        let Some(mut session) = self.sessions.get_mut(&node) else {
            return false;
        };
        if session.core.session_id != session_id
            || !session.config_edit.supports_config_edit
            || !self.session_verified_account(&node, &session, now, skew, revocations)
        {
            return false;
        }
        session.config_edit.state = Some(state);
        true
    }

    /// On an applied edit (`ok: true`), update the target session's advertised
    /// revision so `Discover` cannot lag behind a successful response.
    pub(crate) fn note_config_edit_revision(
        &self,
        node: EndpointId,
        session_id: u64,
        new_revision: u64,
    ) {
        if let Some(mut session) = self.sessions.get_mut(&node)
            && session.core.session_id == session_id
            && let Some(state) = session.config_edit.state.as_mut()
        {
            state.revision = new_revision;
        }
    }

    /// Charge one config-edit request against the initiator session's sliding
    /// window. Returns `false` when the limit is exhausted.
    pub(crate) fn config_edit_rate_limit_ok(
        &self,
        node: EndpointId,
        session_id: u64,
        limit: usize,
        window: Duration,
    ) -> bool {
        let Some(session) = self.sessions.get(&node) else {
            return false;
        };
        session.core.session_id == session_id
            && session
                .config_edit
                .allow_config_edit_request(Instant::now(), limit, window)
    }
}

/// Evaluate Gate 1 for a genuinely new session.
///
/// Runs while holding the group-map write lock, so `active` cannot grow before
/// the caller inserts the session — the quota check and the insert are
/// atomic with respect to other `Hello`s. The decision itself still goes
/// through `PolicyEngine::authorize`, so licence and bundle rules run here too.
fn decide_new_session(
    policy: &PolicyEngine,
    inner: &RegistryInner,
    group_id: &GroupId,
    node: EndpointId,
    caps: &CapabilitySet,
) -> Result<(), SessionReject> {
    let active: u64 = inner
        .groups
        .values()
        .map(|group| group.sessions.len() as u64)
        .sum();
    match policy.authorize(Action::JoinGroup {
        node,
        group_id,
        caps,
        active_sessions: active,
    }) {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(SessionReject {
            code: deny_reason_to_control_code(reason),
            reason: match reason {
                DenyReason::QuotaExceeded => "session quota exceeded".to_string(),
                _ => "session not permitted by server policy".to_string(),
            },
            deny_reason: Some(reason),
        }),
    }
}

/// Reasons a service registration can be rejected.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error("invalid service name")]
    BadName,
    #[error("group service table is full")]
    Full,
}
