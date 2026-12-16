//! In-memory registry of groups, sessions, and services.
//!
//! Concurrency model: one `std::sync::RwLock<ServerStateInner>` guards the
//! group map. The map is keyed by **`scope_key`**, so `Hello` authentication
//! is an O(1) hash lookup rather than a linear scan over a token list. Inside
//! each group we use `DashMap` for `sessions` and `services` so per-group
//! lookups proceed in parallel without blocking the global lock.
//!
//! Group lifecycle ([`GroupKind`]):
//!
//! - `Static` — from a `[[group]]` row; lives for the process lifetime.
//! - `Adhoc` — created on the first `Hello` for an unknown `scope_key` when
//!   `[groups].allow_adhoc = true`, and atomically reclaimed when its last
//!   session drops.
//! - `Account` — created on demand for a verified entitlement `sub`'s derived
//!   `u1:` scope key, and atomically reclaimed like an ad-hoc group when its
//!   last session drops.
//!
//! Admission and reclamation both take the **same write lock**, which is what
//! makes "create if absent" and "reclaim when empty" race-free: a `Hello`
//! that arrives while a group is being reclaimed either lands before the
//! reclamation (and keeps the group alive by inserting a session) or after it
//! (and creates a fresh group). Neither can leave a session attached to an
//! orphaned `Arc<Group>` that is already gone from the map.
//!
//! Active relay streams register their rate-limit handles in the
//! `relay_rates` DashMap under a unique `stream_id`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use iroh::endpoint::Connection;
use iroh::{EndpointId, SecretKey};
use meshly_core_common::config::{GroupConfig, GroupsPolicyConfig, PublishPolicyConfig};
use meshly_core_common::group::{
    account_group_scope, has_account_scope_prefix, is_account_scope_key, is_derived_scope_key,
    redact_scope_key,
};
use meshly_core_common::identity::canonical_node_id;
use meshly_core_common::policy::{Capability, CapabilitySet, Decision, DenyReason};
use meshly_core_common::protocol::{
    CONTROL_ERR_ADHOC_DISABLED, CONTROL_ERR_SCOPE_REVOKED, CONTROL_ERR_UNKNOWN_GROUP,
    ConfigEditState, PeerInfo, PeerServiceInfo,
};
use meshly_core_common::uuid::{redact_public_uuid, validate_public_uuid};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditLog, DenialEntry};
use crate::policy::{
    PolicyEngine, SessionAuth, SessionCtx, UsageCheck, deny_reason_to_control_code,
};
use crate::pool::ProviderConnPool;

/// Display prefix used for ad-hoc groups, whose real name is a derived,
/// effectively unguessable `scope_key`. Logs and `--status` show
/// `adhoc:<first 10 chars>` instead of the full key.
const ADHOC_DISPLAY_PREFIX: &str = "adhoc:";
/// Display prefix used for automatic account groups.
const ACCOUNT_DISPLAY_PREFIX: &str = "account:";

/// Declared capacity of one group's service table. A `Register` for a new
/// service at the cap is refused (fail closed) instead of growing the map.
pub const MAX_SERVICES_PER_GROUP: usize = 1024;

/// Declared capacity of active relay streams. The same bound gates the relay
/// task semaphore and the `relay_rates` table.
pub const MAX_RELAY_STREAMS: usize = 1024;

/// Per-consumer reply-rate override table capacity.
pub const MAX_RELAY_RATE_OVERRIDES: usize = 100_000;

/// In-memory mirrors of the durable revocation table share its cap.
pub const MAX_REVOKED_NODES: usize = crate::revocations::MAX_REVOCATION_ENTRIES;
pub const MAX_REVOKED_TOKENS: usize = crate::revocations::MAX_REVOCATION_ENTRIES;

/// Monotonic, process-wide session identifier source. Every admitted control
/// session gets a fresh id; `drop_session` compares it so a stale session
/// closing after a reconnect cannot tear down the replacement session's
/// services or published endpoints.
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn next_session_id() -> u64 {
    NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed)
}

/// Top-level server state.
#[derive(Debug)]
pub struct ServerState {
    inner: RwLock<ServerStateInner>,
    /// Monotonic counter for relay stream ids. Stable for the lifetime
    /// of the server process; never reused.
    next_stream_id: AtomicU64,
    /// Active relay streams, keyed by `stream_id`. The value is the
    /// `Arc<AtomicU64>` rate handle the writer reads each refill.
    relay_rates: DashMap<u64, Arc<AtomicU64>>,
    /// Bounded concurrency for relay tasks; one permit per live task.
    relay_slots: Arc<Semaphore>,
    /// Shared audit log, attached by the server at startup so registry
    /// fail-closed capacity rejections land in the same log as policy denials.
    audit: RwLock<Option<Arc<AuditLog>>>,
    /// Per-consumer reply-rate overrides. Starts from `[[relay.rate_override]]`
    /// and is updated live by the admin `set_relay_rate` command.
    relay_rate_overrides: DashMap<EndpointId, u64>,
    /// Public HTTP endpoints, keyed by uuid. **Global**, not per group:
    /// a uuid is a DNS label on one base domain, so two groups must not
    /// be able to claim the same one.
    published: DashMap<String, PublishedEndpoint>,
    /// `[groups].allow_adhoc`: create a group on first use.
    allow_adhoc: bool,
    /// `[groups].max_adhoc_groups`; `0` means unlimited.
    max_adhoc_groups: usize,
    /// Revoked nodes (admin API). Checked before admitting a session and before
    /// relaying, and enforced until `expires_at` (if any).
    revoked_nodes: DashMap<EndpointId, RevocationRecord>,
    /// Revoked legacy tokens by `scope_key` (admin API).
    revoked_tokens: DashMap<String, RevocationRecord>,
    /// Serialises the "count published endpoints, decide, then insert" step.
    ///
    /// Without it, two concurrent `Publish` frames can both observe
    /// `published.len() == publish_max_endpoints - 1` and both insert. Never
    /// held across an `.await`.
    publish_lock: std::sync::Mutex<()>,
    /// Pooled server → provider connections, shared with the relay and the
    /// public HTTP ingress. Attached once at startup by `main.rs` (and by
    /// tests that want pool eviction); `None` means no pooling is wired, in
    /// which case eviction calls are no-ops.
    conn_pool: RwLock<Option<Arc<ProviderConnPool>>>,
}

/// A node/token revocation. Every record carries a finite expiry.
#[derive(Debug, Clone)]
pub struct RevocationRecord {
    pub reason: String,
    /// UTC Unix seconds.
    pub expires_at: i64,
    #[allow(dead_code)] // kept for operator tooling / future history output
    pub revoked_at: Instant,
}

impl RevocationRecord {
    fn active(&self, now: i64) -> bool {
        now < self.expires_at
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// One published public endpoint. `provider_id` is redundant with the
/// group's `ServiceRecord`; keeping it here lets a lookup answer without
/// re-walking groups, and lets `unpublish` verify ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedEndpoint {
    pub uuid: String,
    /// Group display name, for logs and `--status` only. Two isolated groups
    /// may legitimately share one (decision G2), so this is never an
    /// identity — use `scope_key` for that.
    pub group: String,
    /// The owning group's `scope_key`. The identity that `publish` /
    /// `unpublish` / `drop_session` compare, so same-named groups can never
    /// interfere with each other's public endpoints.
    pub scope_key: String,
    pub service: String,
    pub provider_id: EndpointId,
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

struct ServerStateInner {
    /// `scope_key` → group. The key is what `Hello.group_token` carries: a
    /// derived `g1:<hex>` or a legacy operator token.
    groups: HashMap<String, Arc<Group>>,
}

// Manual Debug impl because the contents are mostly DashMap internals.
impl std::fmt::Debug for ServerStateInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerStateInner")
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

/// One group: its identifier, display name, live sessions and services.
#[derive(Debug)]
pub struct Group {
    /// The identifier clients present in `Hello.group_token`. Unique.
    pub scope_key: String,
    /// Human-readable name for logs and `--status`. For ad-hoc groups this is
    /// a redacted prefix, never the full key.
    display_name: String,
    /// Lifecycle kind.
    kind: GroupKind,
    pub sessions: DashMap<EndpointId, Session>,
    pub services: DashMap<String, ServiceRecord>,
}

impl Group {
    fn new(scope_key: String, display_name: String, kind: GroupKind) -> Arc<Self> {
        Arc::new(Self {
            scope_key,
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

/// One live control session.
#[derive(Debug, Clone)]
pub struct Session {
    /// Unique monotonic id assigned when this session was installed.
    pub session_id: u64,
    pub last_heartbeat: Instant,
    /// The `Hello.node_label`, or the client's `client_info` when it did not
    /// send one. Never a secret.
    pub node_label: String,
    /// The verified entitlement, when the client presented a valid token.
    /// `None` means unauthenticated: mesh-only under `[auth] required`.
    pub auth: Option<SessionAuth>,
    /// The capability snapshot taken when the session was admitted.
    ///
    /// Gating points check *both* this snapshot and the live policy, so a
    /// policy update cannot retroactively grant a stale session more than it
    /// was told at `Hello`.
    pub caps: CapabilitySet,
    /// Cancelled by the admin plane (kick / rotation / delete / revocation) to
    /// close this QUIC control connection immediately.
    pub cancel: CancellationToken,
    /// Whether the client advertised [`CAPABILITY_MULTI_STREAM`] in `Hello`.
    ///
    /// Legacy clients omit it, which is why this defaults to `false`: their
    /// provider handlers accept one data stream per connection, so the server
    /// must not pool them.
    ///
    /// [`CAPABILITY_MULTI_STREAM`]: meshly_core_common::protocol::CAPABILITY_MULTI_STREAM
    pub supports_multi_stream: bool,
    /// Whether this session advertised `"config-edit"` in `Hello` (it can
    /// act as a config-edit target).
    pub supports_config_edit: bool,
    /// The live control connection, used by the server to open the forwarded
    /// `ConfigEditRequest` bi-stream to this target. Cleared on teardown.
    pub connection: Option<Connection>,
    /// Latest `ConfigEditState` reported by this target session. Cleared when
    /// the session ends.
    pub config_edit_state: Option<ConfigEditState>,
    /// Per-session config-edit request timestamps for the rate limiter.
    config_edit_requests: Arc<Mutex<VecDeque<Instant>>>,
}

impl Session {
    fn new(
        node_label: String,
        caps: CapabilitySet,
        auth: Option<SessionAuth>,
        supports_multi_stream: bool,
    ) -> Self {
        Self {
            session_id: next_session_id(),
            last_heartbeat: Instant::now(),
            node_label,
            auth,
            caps,
            cancel: CancellationToken::new(),
            supports_multi_stream,
            supports_config_edit: false,
            connection: None,
            config_edit_state: None,
            config_edit_requests: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn allow_config_edit_request(&self, now: Instant, limit: usize, window: Duration) -> bool {
        let Ok(mut requests) = self.config_edit_requests.lock() else {
            return false;
        };
        while let Some(front) = requests.front()
            && now.duration_since(*front) >= window
        {
            requests.pop_front();
        }
        if requests.len() >= limit {
            return false;
        }
        requests.push_back(now);
        true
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
    /// Set while this service is published on a public uuid. Mirrors the
    /// key of [`ServerState::published`] so `drop_session` and re-register
    /// can clean up without scanning the whole map.
    pub public_uuid: Option<String>,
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

impl ServerState {
    /// Build a fresh registry from the configured group definitions,
    /// the `[groups]` ad-hoc policy, and the per-consumer rate overrides.
    ///
    /// `rate_overrides` is a list of `(EndpointId, bytes_per_sec)`; entries
    /// with an unparseable `node_id` are skipped (the config validator
    /// should have caught those at load time).
    pub fn new(
        groups: &[GroupConfig],
        policy: &GroupsPolicyConfig,
        rate_overrides: &[(EndpointId, u64)],
    ) -> Arc<Self> {
        let mut map = HashMap::with_capacity(groups.len());
        for g in groups {
            let Some(scope_key) = g.scope_key() else {
                // `validate_server` rejects this; skip rather than panic so a
                // hand-built config cannot take the server down at startup.
                tracing::error!(group = %g.name, "group has neither password nor group_token; skipping");
                continue;
            };
            map.insert(
                scope_key.clone(),
                Group::new(scope_key, g.name.clone(), GroupKind::Static),
            );
        }
        let overrides = DashMap::with_capacity(rate_overrides.len());
        for (id, bps) in rate_overrides {
            overrides.insert(*id, *bps);
        }
        Arc::new(Self {
            inner: RwLock::new(ServerStateInner { groups: map }),
            next_stream_id: AtomicU64::new(1),
            relay_rates: DashMap::new(),
            relay_slots: Arc::new(Semaphore::new(MAX_RELAY_STREAMS)),
            audit: RwLock::new(None),
            relay_rate_overrides: overrides,
            published: DashMap::new(),
            allow_adhoc: policy.allow_adhoc,
            max_adhoc_groups: policy.max_adhoc_groups,
            revoked_nodes: DashMap::new(),
            revoked_tokens: DashMap::new(),
            publish_lock: std::sync::Mutex::new(()),
            conn_pool: RwLock::new(None),
        })
    }

    /// Attach the server-wide audit log for fail-closed table rejections.
    pub fn set_audit(&self, audit: Arc<AuditLog>) {
        match self.audit.write() {
            Ok(mut slot) => *slot = Some(audit),
            Err(poisoned) => *poisoned.into_inner() = Some(audit),
        }
    }

    /// The attached audit log, when the server wired one.
    pub fn audit(&self) -> Option<Arc<AuditLog>> {
        match self.audit.read() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn record_capacity_denial(&self, kind: &'static str, detail: &'static str) {
        if let Some(audit) = self.audit() {
            audit.record_denial(DenialEntry::new(kind, DenyReason::QuotaExceeded).detail(detail));
        } else {
            tracing::warn!(
                kind,
                reason = "quota_exceeded",
                detail,
                "registry capacity reached"
            );
        }
    }

    /// Try to reserve one relay task slot. `None` means the relay concurrency
    /// cap is full; the caller fails the stream closed.
    pub fn try_acquire_relay_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.relay_slots.clone().try_acquire_owned().ok()
    }

    /// Attach the shared provider connection pool.
    ///
    /// Called once at startup by the server binary, and by tests that assert
    /// pool eviction on session lifecycle events.
    pub fn set_conn_pool(&self, pool: Arc<ProviderConnPool>) {
        match self.conn_pool.write() {
            Ok(mut slot) => *slot = Some(pool),
            Err(p) => *p.into_inner() = Some(pool),
        }
    }

    /// The attached provider connection pool, if any.
    pub fn conn_pool(&self) -> Option<Arc<ProviderConnPool>> {
        match self.conn_pool.read() {
            Ok(slot) => slot.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// Whether `provider` currently holds at least one live session that
    /// advertised `multi-stream` in `Hello`.
    ///
    /// The server only pools a provider's connections when this is `true`:
    /// a legacy provider accepts a single bi-stream per connection, so a
    /// shared connection would leave every consumer after the first hanging.
    pub fn provider_supports_multi_stream(&self, provider: EndpointId) -> bool {
        let Ok(inner) = self.inner.read() else {
            return false;
        };
        inner.groups.values().any(|group| {
            group
                .sessions
                .get(&provider)
                .is_some_and(|s| s.supports_multi_stream)
        })
    }

    /// Whether `provider` holds any live session, in any group.
    fn provider_has_session(&self, provider: EndpointId) -> bool {
        let Ok(inner) = self.inner.read() else {
            return true;
        };
        inner
            .groups
            .values()
            .any(|group| group.sessions.contains_key(&provider))
    }

    /// Drop every pooled connection for `provider` when it has no session
    /// left. Called from every path that removes a session.
    fn evict_pool_if_offline(&self, provider: EndpointId) {
        if self.provider_has_session(provider) {
            return;
        }
        self.evict_pool(provider);
    }

    /// Drop every pooled connection for `provider`, unconditionally.
    fn evict_pool(&self, provider: EndpointId) {
        if let Some(pool) = self.conn_pool() {
            pool.evict_provider(provider);
        }
    }

    /// Look up a group by `scope_key`, falling back to its display name.
    ///
    /// Production paths always use the `scope_key`; the name fallback exists
    /// for operator tooling and tests.
    pub fn group(&self, key: &str) -> Option<Arc<Group>> {
        let inner = self.inner.read().ok()?;
        if let Some(g) = inner.groups.get(key) {
            return Some(g.clone());
        }
        inner
            .groups
            .values()
            .find(|g| g.display_name() == key)
            .cloned()
    }

    /// Look up a group by `scope_key` only (O(1), no display-name fallback).
    ///
    /// This is the identity used by `publish` / `unpublish`: display names
    /// are not unique (two `"home"` groups with different passwords), so
    /// resolving a publish target by name could hit the wrong group.
    pub fn group_by_scope_key(&self, scope_key: &str) -> Option<Arc<Group>> {
        self.inner.read().ok()?.groups.get(scope_key).cloned()
    }

    /// Authenticate by `scope_key` (O(1)). Returns the matching group.
    ///
    /// Production `Hello` goes through [`ServerState::accept_session`] (which
    /// also creates ad-hoc groups and inserts the session atomically); this
    /// is the read-only form used by tests and tooling.
    #[allow(dead_code)]
    pub fn authenticate(&self, scope_key: &str) -> Option<Arc<Group>> {
        self.inner.read().ok()?.groups.get(scope_key).cloned()
    }

    /// Admit a control session: authenticate `scope_key`, creating an ad-hoc
    /// group when policy allows, and register the session atomically.
    ///
    /// The revocation check, the cap check, the find-or-create, and the
    /// session insert all happen under **one** write lock, which is what
    /// makes this safe against a concurrent [`ServerState::drop_session`]
    /// reclamation.
    ///
    /// `caps` is the capability snapshot to store on the session (from
    /// `PolicyEngine::session_caps`). `policy` is evaluated **under the same
    /// write lock** that adds the session, so the `max_sessions` quota (and
    /// any future session-level rule in `PolicyEngine::decide`) is checked
    /// atomically and two concurrent `Hello`s cannot both slip past the last
    /// slot. Sessions that already exist for `node` are re-touched, not
    /// counted twice.
    #[allow(dead_code)] // convenience wrapper kept for tests; production uses `_with_auth`.
    pub fn accept_session(
        &self,
        scope_key: &str,
        node: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        policy: &PolicyEngine,
    ) -> Result<Arc<Group>, SessionReject> {
        self.accept_session_with_auth(scope_key, node, node_label, caps, None, false, policy)
            .map(|lease| lease.group)
    }

    /// [`ServerState::accept_session`] with the verified entitlement and the
    /// provider capabilities advertised in `Hello`.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_session_with_auth(
        &self,
        scope_key: &str,
        node: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        auth: Option<SessionAuth>,
        supports_multi_stream: bool,
        policy: &PolicyEngine,
    ) -> Result<SessionLease, SessionReject> {
        let mut inner = self.inner.write().map_err(|_| SessionReject {
            code: CONTROL_ERR_UNKNOWN_GROUP,
            reason: "registry lock poisoned".into(),
            deny_reason: None,
        })?;

        // A revoked node is refused outright — before the ad-hoc path, so it
        // cannot re-enter by presenting a derived key for a group it used to
        // belong to.
        if self.is_node_revoked_at(node, unix_now()) {
            return Err(SessionReject {
                code: CONTROL_ERR_SCOPE_REVOKED,
                reason: "node revoked".into(),
                deny_reason: None,
            });
        }
        if let Some(reason) = self.revoked_token_reason(scope_key) {
            return Err(SessionReject {
                code: CONTROL_ERR_SCOPE_REVOKED,
                reason: format!("token revoked: {reason}"),
                deny_reason: None,
            });
        }

        // The `u1:` namespace is reserved for account groups. The only way
        // to enter one is a verified entitlement whose `sub` derives exactly
        // that scope; a raw `group_token` is rejected by `control.rs` and an
        // internal caller cannot forge one here.
        let is_account = is_account_scope_key(scope_key);
        if has_account_scope_prefix(scope_key) {
            let matches_auth = auth
                .as_ref()
                .is_some_and(|a| account_group_scope(&a.user_id) == scope_key);
            if !is_account || !matches_auth {
                return Err(SessionReject {
                    code: CONTROL_ERR_UNKNOWN_GROUP,
                    reason: "account group scope is reserved".into(),
                    deny_reason: None,
                });
            }
        }

        if let Some(group) = inner.groups.get(scope_key) {
            let is_new_session = !group.sessions.contains_key(&node);
            if is_new_session {
                decide_new_session(policy, &inner, scope_key, node, &caps)?;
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
            decide_new_session(policy, &inner, scope_key, node, &caps)?;
            let group = Group::new(
                scope_key.to_string(),
                account_display_name(scope_key),
                GroupKind::Account,
            );
            let (session_id, cancel) =
                group.install_session(node, node_label, caps, auth, supports_multi_stream);
            inner.groups.insert(scope_key.to_string(), group.clone());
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
        // Ad-hoc groups exist only for derived `(name, password)` keys.
        // A legacy `group_token` must be pre-registered in `[[group]]`, so an
        // arbitrary string (including an empty one) can never mint a group.
        if !is_derived_scope_key(scope_key) {
            tracing::debug!(
                scope_key_prefix = %scope_key_prefix(scope_key),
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

        decide_new_session(policy, &inner, scope_key, node, &caps)?;
        let group = Group::new(
            scope_key.to_string(),
            adhoc_display_name(scope_key),
            GroupKind::Adhoc,
        );
        let (session_id, cancel) =
            group.install_session(node, node_label, caps, auth, supports_multi_stream);
        inner.groups.insert(scope_key.to_string(), group.clone());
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
    pub fn adhoc_group_count(&self) -> usize {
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
    pub fn account_group_count(&self) -> usize {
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
    pub fn lookup_service(&self, group_key: &str, service: &str) -> Option<EndpointId> {
        self.group(group_key)?.lookup_service(service)
    }

    /// Resolve `service` across **all** groups (exposure is not bound to a
    /// group). Deterministic rule: prefer the caller's `preferred_scope_key`
    /// group when it holds a live provider for the service, otherwise scan
    /// the remaining groups in ascending `scope_key` order and pick the first
    /// live provider.
    ///
    /// Only a provider with a live control session in the owning group is
    /// eligible; orphaned service records are ignored.
    pub fn resolve_service(&self, service: &str, preferred_scope_key: &str) -> Option<EndpointId> {
        let inner = self.inner.read().ok()?;
        if let Some(group) = inner.groups.get(preferred_scope_key)
            && let Some(provider) = live_service_provider(group, service)
        {
            return Some(provider);
        }
        let mut others: Vec<(&String, &Arc<Group>)> = inner
            .groups
            .iter()
            .filter(|(key, _)| key.as_str() != preferred_scope_key)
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
    /// The returned `scope_key` is the consumer's session group, because the
    /// relay policy gate (capabilities/auth/cancellation) belongs to that
    /// session. When the consumer has sessions in several groups, a group
    /// that also holds the provider's service is preferred; otherwise the
    /// smallest `scope_key` wins so the choice is deterministic.
    pub fn verify_relay_target(
        &self,
        consumer: EndpointId,
        provider: EndpointId,
        service: &str,
    ) -> Option<String> {
        // A revoked endpoint must not relay in either direction.
        if self.is_node_revoked(consumer) || self.is_node_revoked(provider) {
            return None;
        }
        let inner = self.inner.read().ok()?;
        let mut groups: Vec<(&String, &Arc<Group>)> = inner.groups.iter().collect();
        groups.sort_by(|a, b| a.0.cmp(b.0));
        let mut consumer_scopes: Vec<String> = groups
            .iter()
            .filter(|(_, group)| group.sessions.contains_key(&consumer))
            .map(|(scope, _)| (*scope).clone())
            .collect();
        if consumer_scopes.is_empty() {
            return None;
        }

        // Prefer a consumer session in the same group as the provider's
        // service; otherwise return the first consumer session scope.
        for scope in &consumer_scopes {
            if let Some(group) = inner.groups.get(scope)
                && provider_owns_service(group, provider, service)
            {
                return Some(scope.clone());
            }
        }
        let provider_has_service = groups
            .iter()
            .any(|(_, group)| provider_owns_service(group, provider, service));
        if provider_has_service {
            Some(consumer_scopes.remove(0))
        } else {
            None
        }
    }

    // -------------------------------------------------------------------
    // Admin API: revocations and imperative commands
    // -------------------------------------------------------------------

    /// Close every session for `node` (optionally only in one group).
    ///
    /// Cancelling the token is what actually closes the QUIC control
    /// connection: the session loop selects on it and drops the connection,
    /// which in turn cleans the group's services and `published` entries.
    pub fn kick_node(&self, node: EndpointId, scope_key: Option<&str>) -> usize {
        let groups: Vec<Arc<Group>> = match scope_key {
            Some(scope) => self.group_by_scope_key(scope).into_iter().collect(),
            None => self.groups_snapshot_arcs(),
        };
        let mut kicked = 0;
        for group in groups {
            if let Some(session) = group.sessions.get(&node) {
                let session_id = session.session_id;
                session.cancel.cancel();
                drop(session);
                self.drop_session(&group, node, session_id);
                kicked += 1;
            }
        }
        if kicked > 0 {
            // `drop_session` evicted when this was the node's last session;
            // repeat after the whole loop in case a scoped kick removed only
            // some of them.
            self.evict_pool_if_offline(node);
            tracing::warn!(
                node = %canonical_node_id(&node),
                kicked,
                scope = scope_key.map(scope_key_prefix).unwrap_or_default().as_str(),
                "admin kicked node"
            );
        }
        kicked
    }

    /// Cancel every live session whose verified entitlement carries `jti`.
    ///
    /// `drop_session` cancels the session token and removes the provider's
    /// services and public endpoints in one step, so a revoked token cannot
    /// keep serving visitors through an already-published uuid.
    pub fn kick_token(&self, jti: &str) -> usize {
        let mut jtis = HashSet::new();
        jtis.insert(jti);
        self.kick_tokens(&jtis)
    }

    /// Cancel every live session whose `auth.jti` is in `jtis`, snapshotting
    /// groups **once** for the whole set (a bundle can revoke thousands).
    pub fn kick_tokens(&self, jtis: &HashSet<&str>) -> usize {
        let no_scopes = HashSet::new();
        self.kick_tokens_and_scopes(jtis, &no_scopes)
    }

    /// Single-pass kick for a revocation command that targets both shapes
    /// (`jti` sessions and a legacy token used as a scope key). Each session
    /// is collected and dropped once, so the returned count never
    /// double-counts a session matching both predicates.
    pub fn kick_tokens_and_scopes(&self, jtis: &HashSet<&str>, scopes: &HashSet<&str>) -> usize {
        if jtis.is_empty() && scopes.is_empty() {
            return 0;
        }
        let mut targets: Vec<(Arc<Group>, EndpointId, u64)> = Vec::new();
        for group in self.groups_snapshot_arcs() {
            let scope_match = scopes.contains(group.scope_key.as_str());
            for entry in group.sessions.iter() {
                let jti_match = entry
                    .value()
                    .auth
                    .as_ref()
                    .is_some_and(|a| jtis.contains(a.jti.as_str()));
                if jti_match || scope_match {
                    targets.push((group.clone(), *entry.key(), entry.value().session_id));
                }
            }
        }
        let count = targets.len();
        for (group, node, session_id) in targets {
            self.drop_session(&group, node, session_id);
        }
        if count > 0 {
            tracing::warn!(
                kicked = count,
                "admin kicked live sessions for revoked token"
            );
        }
        count
    }

    /// Remove the published uuid regardless of which node owns it.
    ///
    /// Returns `false` for an unknown uuid. The owning group is found through
    /// [`PublishedEndpoint::scope_key`], never the display name.
    pub fn unpublish_by_uuid(&self, uuid: &str) -> bool {
        let Some((_, entry)) = self.published.remove(uuid) else {
            return false;
        };
        if let Some(group) = self.group_by_scope_key(&entry.scope_key)
            && let Some(mut record) = group.services.get_mut(&entry.service)
            && record.public_uuid.as_deref() == Some(uuid)
        {
            record.public_uuid = None;
        }
        tracing::info!(
            uuid_prefix = %redact_public_uuid(uuid),
            scope_key_prefix = %scope_key_prefix(&entry.scope_key),
            "admin unpublished uuid"
        );
        true
    }

    /// Update a live relay stream and/or the per-consumer override.
    ///
    /// `stream_id` targets one active connection; `node_id` changes the value
    /// future relay connections for that consumer receive. At least one must
    /// be present (the admin handler rejects an empty command).
    pub fn set_relay_rate(
        &self,
        stream_id: Option<u64>,
        node_id: Option<EndpointId>,
        bytes_per_sec: u64,
    ) -> bool {
        let mut applied = false;
        if let Some(stream_id) = stream_id {
            applied |= self.update_relay_rate(stream_id, bytes_per_sec);
        }
        if let Some(node_id) = node_id {
            if self.relay_rate_overrides.contains_key(&node_id)
                || self.relay_rate_overrides.len() < MAX_RELAY_RATE_OVERRIDES
            {
                self.relay_rate_overrides.insert(node_id, bytes_per_sec);
                applied = true;
            } else {
                tracing::warn!(
                    node = %canonical_node_id(&node_id),
                    "relay rate override table at capacity; rejecting new override"
                );
                self.record_capacity_denial("relay_denied", "relay rate override table full");
            }
        }
        applied
    }

    /// Revoke a node until `expires_at`.
    pub fn revoke_node(&self, node: EndpointId, reason: &str, expires_at: i64) {
        let _ = self.try_revoke_node(node, reason, expires_at);
    }

    /// Revoke a node, returning `false` when the bounded table is full.
    pub fn try_revoke_node(&self, node: EndpointId, reason: &str, expires_at: i64) -> bool {
        if !self.revoked_nodes.contains_key(&node) && self.revoked_nodes.len() >= MAX_REVOKED_NODES
        {
            tracing::warn!(
                node = %canonical_node_id(&node),
                reason,
                "revoked node table at capacity; refusing new revocation"
            );
            self.record_capacity_denial("revocation_denied", "revoked node table full");
            return false;
        }
        self.revoked_nodes.insert(
            node,
            RevocationRecord {
                reason: reason.to_string(),
                expires_at,
                revoked_at: Instant::now(),
            },
        );
        // A revoked node must not keep a pooled tunnel to a provider: cut the
        // cache unconditionally, even if a session is still winding down.
        self.evict_pool(node);
        tracing::warn!(node = %canonical_node_id(&node), reason, "node revoked");
        true
    }

    /// Revoke a legacy token / scope key used as one.
    pub fn revoke_token(&self, token: &str, reason: &str, expires_at: i64) {
        let _ = self.try_revoke_token(token, reason, expires_at);
    }

    /// Revoke a token, returning `false` when the bounded table is full.
    pub fn try_revoke_token(&self, token: &str, reason: &str, expires_at: i64) -> bool {
        if !self.revoked_tokens.contains_key(token)
            && self.revoked_tokens.len() >= MAX_REVOKED_TOKENS
        {
            tracing::warn!(
                scope_key_prefix = %scope_key_prefix(token),
                reason,
                "revoked token table at capacity; refusing new revocation"
            );
            self.record_capacity_denial("revocation_denied", "revoked token table full");
            return false;
        }
        self.revoked_tokens.insert(
            token.to_string(),
            RevocationRecord {
                reason: reason.to_string(),
                expires_at,
                revoked_at: Instant::now(),
            },
        );
        tracing::warn!(
            scope_key_prefix = %scope_key_prefix(token),
            reason,
            "token revoked"
        );
        true
    }

    /// Whether `token_id` is currently revoked (expired entries are swept).
    ///
    /// Entitlement-token verification can query this directly without
    /// reaching into the revocation map.
    #[allow(dead_code)] // consumed by entitlement-token verification
    pub fn is_token_revoked(&self, token_id: &str) -> bool {
        self.revoked_token_reason(token_id).is_some()
    }

    fn revoked_token_reason(&self, token_id: &str) -> Option<String> {
        let now = unix_now();
        let entry = self.revoked_tokens.get(token_id)?;
        if entry.active(now) {
            return Some(entry.reason.clone());
        }
        drop(entry);
        self.revoked_tokens.remove(token_id);
        None
    }

    /// Whether `node` is currently revoked (expired entries are swept).
    pub fn is_node_revoked(&self, node: EndpointId) -> bool {
        self.is_node_revoked_at(node, unix_now())
    }

    fn is_node_revoked_at(&self, node: EndpointId, now: i64) -> bool {
        let Some(entry) = self.revoked_nodes.get(&node) else {
            return false;
        };
        if entry.active(now) {
            return true;
        }
        drop(entry);
        self.revoked_nodes.remove(&node);
        false
    }

    /// Snapshot of revoked nodes, for `--status`.
    pub fn revoked_nodes_snapshot(&self) -> Vec<(EndpointId, String, i64)> {
        let now = unix_now();
        self.revoked_nodes
            .iter()
            .filter(|e| e.value().active(now))
            .map(|e| (*e.key(), e.value().reason.clone(), e.value().expires_at))
            .collect()
    }

    /// Snapshot of one group's online peers and their services.
    ///
    /// Never includes `public_uuid`, passwords, `scope_key`s of other groups,
    /// or anything else a same-group peer should not see. Offline sessions
    /// and their services are gone from the maps, so they cannot appear here.
    pub fn discover(&self, group: &Group) -> Vec<PeerInfo> {
        self.discover_at(
            group,
            unix_now(),
            meshly_core_common::auth::DEFAULT_CLOCK_SKEW_SECS,
        )
    }

    /// [`ServerState::discover`] against an explicit clock (used by the
    /// control handler's policy clock/default skew).
    pub fn discover_at(
        &self,
        group: &Group,
        now: i64,
        skew: i64,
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
                let config_editable = session.supports_config_edit
                    && session.config_edit_state.is_some_and(|s| s.editable)
                    && self.session_verified_account(group, &node, session, now, skew);
                let config_revision = if config_editable {
                    session.config_edit_state.map(|s| s.revision)
                } else {
                    None
                };
                PeerInfo {
                    node_id: canonical_node_id(&node),
                    label: session.node_label.clone(),
                    services,
                    config_editable,
                    config_revision,
                }
            })
            .collect();
        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        peers
    }

    /// Whether a live session is a verified authenticated account-group
    /// (`u1:`) session whose entitlement token is currently valid.
    fn session_verified_account(
        &self,
        group: &Group,
        node: &EndpointId,
        session: &Session,
        now: i64,
        skew: i64,
    ) -> bool {
        group.kind() == GroupKind::Account
            && is_account_scope_key(&group.scope_key)
            && !self.is_node_revoked(*node)
            && session.auth.as_ref().is_some_and(|auth| {
                account_group_scope(&auth.user_id) == group.scope_key
                    && now <= auth.expires_at.saturating_add(skew)
                    && !self.is_token_revoked(&auth.jti)
            })
    }

    /// Attach the live control connection and advertised `config-edit`
    /// capability to the exact session id installed by `Hello`.
    pub fn attach_session_connection(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        connection: Connection,
        supports_config_edit: bool,
    ) {
        if let Some(mut session) = group.sessions.get_mut(&node)
            && session.session_id == session_id
        {
            session.connection = Some(connection);
            session.supports_config_edit = supports_config_edit;
        }
    }

    /// Whether `session_id` is still the live, verified account-group session
    /// for `node` (used before forwarding/relaying config-edit frames).
    pub fn config_edit_authorized(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        now: i64,
        skew: i64,
    ) -> bool {
        let Some(session) = group.sessions.get(&node) else {
            return false;
        };
        session.session_id == session_id
            && self.session_verified_account(group, &node, &session, now, skew)
    }

    /// Snapshot of a candidate config-edit target in the caller's own group.
    /// Returns `None` when no live session exists; `authorized` is false when
    /// the session is not a currently valid authenticated account session.
    pub fn config_edit_target_session(
        &self,
        group: &Group,
        node: EndpointId,
        now: i64,
        skew: i64,
    ) -> Option<ConfigEditTargetSession> {
        let session = group.sessions.get(&node)?;
        let authorized = self.session_verified_account(group, &node, &session, now, skew);
        Some(ConfigEditTargetSession {
            session_id: session.session_id,
            connection: session.connection.clone(),
            supports_config_edit: session.supports_config_edit,
            state: session.config_edit_state,
            authorized,
        })
    }

    /// Update the target's reported state. Non-account/unauthenticated or
    /// non-capable sessions are ignored; the server clears state on drop.
    pub fn update_config_edit_state(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        state: ConfigEditState,
        now: i64,
        skew: i64,
    ) -> bool {
        let Some(mut session) = group.sessions.get_mut(&node) else {
            return false;
        };
        if session.session_id != session_id
            || !session.supports_config_edit
            || !self.session_verified_account(group, &node, &session, now, skew)
        {
            return false;
        }
        session.config_edit_state = Some(state);
        true
    }

    /// On an applied edit (`ok: true`), update the target session's advertised
    /// revision so `Discover` cannot lag behind a successful response.
    pub fn note_config_edit_revision(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        new_revision: u64,
    ) {
        if let Some(mut session) = group.sessions.get_mut(&node)
            && session.session_id == session_id
            && let Some(state) = session.config_edit_state.as_mut()
        {
            state.revision = new_revision;
        }
    }

    /// Charge one config-edit request against the initiator session's sliding
    /// window. Returns `false` when the limit is exhausted.
    pub fn config_edit_rate_limit_ok(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        limit: usize,
        window: Duration,
    ) -> bool {
        let Some(session) = group.sessions.get(&node) else {
            return false;
        };
        session.session_id == session_id
            && session.allow_config_edit_request(Instant::now(), limit, window)
    }

    /// Resolve a public uuid to the endpoint it points at.
    pub fn lookup_public(&self, uuid: &str) -> Option<PublishedEndpoint> {
        self.published.get(uuid).map(|e| e.clone())
    }

    /// Snapshot of every published endpoint, for `--status`.
    pub fn published_snapshot(&self) -> Vec<PublishedEndpoint> {
        let mut out: Vec<PublishedEndpoint> =
            self.published.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        out
    }

    /// Register a service under a group, cleaning any public endpoint the
    /// previous record had.
    pub fn register_service(
        &self,
        group: &Group,
        service: &str,
        provider: EndpointId,
        kind: Option<&str>,
        requires_service_secret: bool,
    ) -> Result<Option<EndpointId>, RegisterError> {
        let prev = group.register_service(service, provider, kind, requires_service_secret)?;
        if let Some(prev) = &prev
            && let Some(uuid) = &prev.public_uuid
        {
            self.published.remove(uuid);
        }
        Ok(prev.map(|r| r.provider_id))
    }

    /// Publish one already-registered service at `uuid` without a policy
    /// callback.
    ///
    /// Tooling/tests only. The gated server path is
    /// [`ServerState::publish_checked`], which evaluates the policy while
    /// holding the publish lock.
    #[allow(dead_code)]
    pub fn publish(
        &self,
        group_key: &str,
        service: &str,
        provider: EndpointId,
        uuid: &str,
    ) -> Result<PublishedEndpoint, PublishError> {
        self.publish_checked(group_key, service, provider, uuid, |_, _| Decision::Allow)
    }

    /// Publish with an atomic policy check.
    ///
    /// `decide(already_published, published_count)` runs under
    /// [`ServerState::publish_lock`], together with the insert, so two
    /// concurrent `Publish` frames can never both pass a
    /// `publish_max_endpoints` check and overshoot the cap. The callback sees
    /// the *exact* current count and whether this call is an idempotent
    /// re-publish, so the quota can exempt reconnects.
    ///
    /// Rules:
    ///
    /// - `uuid` must pass [`validate_public_uuid`];
    /// - the caller must be the provider of `service` in `group`
    ///   (nobody publishes somebody else's service);
    /// - the uuid is globally unique. Re-publishing the *same* triple is
    ///   idempotent (that is what a control-plane reconnect does); a
    ///   different service or provider reusing the uuid is rejected;
    /// - one service can carry at most one uuid.
    pub fn publish_checked<F>(
        &self,
        group_key: &str,
        service: &str,
        provider: EndpointId,
        uuid: &str,
        decide: F,
    ) -> Result<PublishedEndpoint, PublishError>
    where
        F: FnOnce(bool, u64) -> Decision,
    {
        // Never held across an `.await`: this is a pure in-memory section.
        let _guard = match self.publish_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        let already_published = self.is_already_published(group_key, service, provider, uuid);
        let published_count = self.published.len() as u64;
        if let Decision::Deny(reason) = decide(already_published, published_count) {
            return Err(PublishError::PolicyDenied(reason));
        }

        self.publish_unlocked(group_key, service, provider, uuid)
    }

    /// The actual insert, called only with [`ServerState::publish_lock`] held.
    fn publish_unlocked(
        &self,
        group_key: &str,
        service: &str,
        provider: EndpointId,
        uuid: &str,
    ) -> Result<PublishedEndpoint, PublishError> {
        validate_public_uuid(uuid).map_err(|_| PublishError::InvalidUuid)?;

        let group = self
            .group_by_scope_key(group_key)
            .ok_or(PublishError::ServiceNotRegistered)?;
        let mut record = group
            .services
            .get_mut(service)
            .ok_or(PublishError::ServiceNotRegistered)?;
        if record.provider_id != provider {
            return Err(PublishError::NotOwner);
        }
        if let Some(existing) = &record.public_uuid
            && existing != uuid
        {
            return Err(PublishError::ServiceAlreadyPublished(existing.clone()));
        }

        let entry = PublishedEndpoint {
            uuid: uuid.to_string(),
            group: group.display_name(),
            scope_key: group.scope_key.clone(),
            service: service.to_string(),
            provider_id: provider,
        };
        match self.published.entry(uuid.to_string()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(entry.clone());
            }
            dashmap::mapref::entry::Entry::Occupied(o) => {
                let cur = o.get();
                let same = cur.scope_key == group.scope_key
                    && cur.service == service
                    && cur.provider_id == provider;
                if !same {
                    return Err(PublishError::UuidTaken);
                }
            }
        }
        record.public_uuid = Some(uuid.to_string());
        Ok(entry)
    }

    /// Withdraw a public endpoint. Only the provider that published it may
    /// revoke it; an unknown service or one that was never published is a
    /// no-op success so a best-effort `Unpublish` on shutdown never fails
    /// loudly.
    pub fn unpublish(
        &self,
        group_key: &str,
        service: &str,
        provider: EndpointId,
    ) -> Result<(), PublishError> {
        let group = self
            .group_by_scope_key(group_key)
            .ok_or(PublishError::ServiceNotRegistered)?;
        let uuid = {
            let mut record = group
                .services
                .get_mut(service)
                .ok_or(PublishError::ServiceNotRegistered)?;
            if record.provider_id != provider {
                return Err(PublishError::NotOwner);
            }
            record.public_uuid.take()
        };
        if let Some(uuid) = uuid {
            // Only remove the reverse entry if it still points at this
            // exact endpoint; a re-publish under the same uuid raced in
            // between is not ours to delete. Compare the *scope key*, not
            // the display name: two isolated groups may share a name.
            let scope_key = group.scope_key.clone();
            self.published.remove_if(&uuid, |_, cur| {
                cur.scope_key == scope_key && cur.service == service && cur.provider_id == provider
            });
        }
        Ok(())
    }

    /// Drop a session and everything it published.
    ///
    /// This is the one place that tears down both halves: the group's
    /// service table and the global uuid reverse map. If the group was
    /// ad-hoc and this was its last session, the group itself is reclaimed
    /// under the same write lock that `accept_session` uses.
    pub fn drop_session(&self, group: &Arc<Group>, client_id: EndpointId, session_id: u64) {
        // Compare-and-remove: if a reconnect installed a newer session for
        // this `(group, EndpointId)`, leave the new session, its services and
        // its published endpoints untouched.
        for (service, uuid) in group.drop_session(client_id, session_id) {
            if let Some(uuid) = uuid {
                self.published.remove_if(&uuid, |_, cur| {
                    cur.provider_id == client_id && cur.scope_key == group.scope_key
                });
                tracing::info!(service = %service, uuid_prefix = %redact_public_uuid(&uuid),
                    "garbage-collected public endpoint from dropped session");
            }
        }

        // A provider that is now offline must not keep pooled tunnels: its next
        // reconnect dials fresh anyway, and a stale connection would make every
        // relayed stream wait out a dial timeout. This also covers heartbeat
        // expiry, which funnels through here.
        self.evict_pool_if_offline(client_id);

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
            .get(&group.scope_key)
            .is_some_and(|cur| Arc::ptr_eq(cur, group));
        if still_ours {
            inner.groups.remove(&group.scope_key);
            tracing::info!(
                group = %group.display_name(),
                "ephemeral group reclaimed: last session dropped"
            );
        }
    }

    /// Drop every session whose last heartbeat is older than `timeout`, and
    /// reclaim any ad-hoc group left empty. Returns the number of sessions
    /// dropped.
    ///
    /// Used by the server's periodic sweeper so `main.rs` stays a thin shell.
    pub fn sweep_expired(&self, timeout: Duration) -> usize {
        let cutoff = Instant::now()
            .checked_sub(timeout)
            .unwrap_or_else(Instant::now);
        let mut dropped = 0usize;
        for group in self.groups_snapshot_arcs() {
            let dead: Vec<(EndpointId, u64)> = group
                .sessions
                .iter()
                .filter(|s| s.value().last_heartbeat < cutoff)
                .map(|s| (*s.key(), s.value().session_id))
                .collect();
            for (id, session_id) in dead {
                tracing::warn!(client = %id.fmt_short(), group = %group.display_name(),
                    "session expired (no heartbeat); dropping");
                self.drop_session(&group, id, session_id);
                dropped += 1;
            }
            // Self-heal the service table in the background: a service whose
            // provider has no live session must not linger after a crash or a
            // missed drop path.
            let orphans: Vec<String> = group
                .services
                .iter()
                .filter(|e| !group.sessions.contains_key(&e.value().provider_id))
                .map(|e| e.key().clone())
                .collect();
            for svc in orphans {
                group.services.remove(&svc);
                tracing::info!(
                    service = %svc,
                    group = %group.display_name(),
                    "swept orphan service from group table"
                );
            }
        }

        // Expired revocations are swept in the background rather than on the
        // lookup hot path.
        let now = unix_now();
        let before_nodes = self.revoked_nodes.len();
        self.revoked_nodes.retain(|_, record| record.active(now));
        let before_tokens = self.revoked_tokens.len();
        self.revoked_tokens.retain(|_, record| record.active(now));
        let swept_revocations =
            (before_nodes - self.revoked_nodes.len()) + (before_tokens - self.revoked_tokens.len());

        // A relay rate handle whose task vanished without unregistering has no
        // other strong reference; sweep it. Live tasks hold their own clone.
        let before_rates = self.relay_rates.len();
        self.relay_rates
            .retain(|_, handle| Arc::strong_count(handle) > 1);
        let swept_rates = before_rates - self.relay_rates.len();

        if swept_revocations > 0 || swept_rates > 0 {
            tracing::info!(
                expired_revocations = swept_revocations,
                orphan_relay_rates = swept_rates,
                "registry sweeper reclaimed expired entries"
            );
        }
        dropped
    }

    fn groups_snapshot_arcs(&self) -> Vec<Arc<Group>> {
        match self.inner.read() {
            Ok(i) => i.groups.values().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Read-only group descriptions, sorted by display name, for `--status`.
    pub fn groups_snapshot(&self) -> Vec<GroupSnapshot> {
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
                    scope_key_prefix: scope_key_prefix(&g.scope_key),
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
    pub fn dump_services(&self) -> Vec<(String, String, EndpointId)> {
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
    pub fn session_auth(&self, scope_key: &str, node: EndpointId) -> Option<SessionAuth> {
        let group = self.group_by_scope_key(scope_key)?;
        group.sessions.get(&node).and_then(|s| s.auth.clone())
    }

    /// The capability snapshot stored for one live session.
    pub fn session_caps(&self, scope_key: &str, node: EndpointId) -> Option<CapabilitySet> {
        let group = self.group_by_scope_key(scope_key)?;
        group.sessions.get(&node).map(|s| s.caps.clone())
    }

    /// Number of distinct published public endpoints.
    ///
    /// Gated publishing reads the count inside
    /// [`ServerState::publish_checked`] instead (under the publish lock);
    /// this is for tooling and tests.
    #[allow(dead_code)]
    pub fn published_count(&self) -> usize {
        self.published.len()
    }

    /// Whether this exact publish call is a no-op reconnect re-publish.
    ///
    /// A reconnect re-sends `Publish` for endpoints that are already live;
    /// those must not count against `publish_max_endpoints` again, otherwise a
    /// server at the cap would refuse every reconnect.
    pub fn is_already_published(
        &self,
        scope_key: &str,
        service: &str,
        provider: EndpointId,
        uuid: &str,
    ) -> bool {
        self.published.get(uuid).is_some_and(|cur| {
            cur.scope_key == scope_key && cur.service == service && cur.provider_id == provider
        })
    }

    /// Published endpoints whose uuid is absent from `allowlist`, sorted by
    /// uuid. `--status` reports these so an operator flipping
    /// `admission = "allowlist"` can see exactly what will drop.
    pub fn unlisted_published(&self, allowlist: &[PublishPolicyConfig]) -> Vec<PublishedEndpoint> {
        let listed: std::collections::HashSet<&str> =
            allowlist.iter().map(|row| row.uuid.as_str()).collect();
        let mut out: Vec<PublishedEndpoint> = self
            .published
            .iter()
            .filter(|e| !listed.contains(e.value().uuid.as_str()))
            .map(|e| e.value().clone())
            .collect();
        out.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        out
    }

    /// Number of active sessions across all groups.
    pub fn session_count(&self) -> usize {
        self.inner
            .read()
            .map(|i| i.groups.values().map(|g| g.sessions.len()).sum())
            .unwrap_or(0)
    }

    /// Per-consumer reply-rate override, if one was configured for
    /// this consumer's NodeID.
    pub fn lookup_relay_rate_override(&self, consumer: EndpointId) -> Option<u64> {
        self.relay_rate_overrides.get(&consumer).map(|v| *v)
    }

    /// Snapshot of every per-consumer rate override, as
    /// `(EndpointId, bytes_per_sec)`. Useful for `--status`.
    pub fn relay_rate_overrides_snapshot(&self) -> Vec<(EndpointId, u64)> {
        self.relay_rate_overrides
            .iter()
            .map(|e| (*e.key(), *e.value()))
            .collect()
    }

    // -------------------------------------------------------------------
    // Relay-stream bookkeeping (the "dynamic per-connection rate" hook)
    // -------------------------------------------------------------------

    /// Allocate a fresh `stream_id` for a new relay task. Ids are
    /// monotonic and never reused within a process lifetime.
    pub fn alloc_stream_id(&self) -> u64 {
        self.next_stream_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Register a relay task's rate handle under `stream_id`.
    ///
    /// Bounded by [`MAX_RELAY_STREAMS`]; returns `false` when the table is full.
    pub fn register_relay_rate(&self, stream_id: u64, handle: Arc<AtomicU64>) -> bool {
        if !self.relay_rates.contains_key(&stream_id) && self.relay_rates.len() >= MAX_RELAY_STREAMS
        {
            tracing::warn!(
                stream_id,
                "relay rate table at capacity; refusing new stream"
            );
            self.record_capacity_denial("relay_denied", "relay rate table full");
            return false;
        }
        self.relay_rates.insert(stream_id, handle);
        true
    }

    /// Remove a relay's rate handle when the task ends. Idempotent.
    pub fn unregister_relay_rate(&self, stream_id: u64) {
        self.relay_rates.remove(&stream_id);
    }

    /// Dynamically update the reply bandwidth cap of a single relay
    /// connection. Returns `true` if `stream_id` was found and updated.
    #[allow(dead_code)] // exposed for the forthcoming control-plane admin path
    pub fn update_relay_rate(&self, stream_id: u64, bytes_per_sec: u64) -> bool {
        if let Some(h) = self.relay_rates.get(&stream_id) {
            h.store(bytes_per_sec, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Snapshot of `(stream_id, current_bps)` for every active relay.
    pub fn relay_rates_snapshot(&self) -> Vec<(u64, u64)> {
        self.relay_rates
            .iter()
            .map(|e| (*e.key(), e.value().load(Ordering::Relaxed)))
            .collect()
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
    group
        .sessions
        .contains_key(&provider)
        .then_some(provider)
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
fn scope_key_prefix(scope_key: &str) -> String {
    redact_scope_key(scope_key)
}

impl Group {
    /// The cancellation token of a live session, for the control loop.
    pub fn session_cancel(&self, client_id: EndpointId) -> Option<CancellationToken> {
        self.sessions.get(&client_id).map(|s| s.cancel.clone())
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
                public_uuid: None,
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
        let session = Session::new(node_label, caps, auth, supports_multi_stream);
        let session_id = session.session_id;
        let cancel = session.cancel.clone();
        if let Some(old) = self.sessions.insert(client_id, session) {
            old.cancel.cancel();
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
            session.last_heartbeat = Instant::now();
        }
    }

    /// Drop a session (and any services registered by it).
    ///
    /// Returns every removed `(service, public_uuid)` so
    /// [`ServerState::drop_session`] can clean the uuid reverse map that
    /// lives one level up.
    pub fn drop_session(
        &self,
        client_id: EndpointId,
        session_id: u64,
    ) -> Vec<(String, Option<String>)> {
        let Some((_, session)) = self
            .sessions
            .remove_if(&client_id, |_, s| s.session_id == session_id)
        else {
            // A newer session replaced this one before it exited. Do not
            // cancel it and do not garbage-collect its services/endpoints.
            return Vec::new();
        };
        session.cancel.cancel();
        let to_remove: Vec<(String, Option<String>)> = self
            .services
            .iter()
            .filter(|e| e.value().provider_id == client_id)
            .map(|e| (e.key().clone(), e.value().public_uuid.clone()))
            .collect();
        for (svc, _) in &to_remove {
            self.services.remove(svc);
            tracing::info!(service = %svc, provider = %client_id.fmt_short(),
                "garbage-collected service from dropped session");
        }
        to_remove
    }
}

/// Evaluate Gate 1 for a genuinely new session.
///
/// Runs while holding the group-map write lock, so `active` cannot grow before
/// the caller inserts the session — the quota check and the insert are
/// atomic with respect to other `Hello`s. The decision itself still goes
/// through `PolicyEngine::decide`, so licence and bundle rules run here too.
fn decide_new_session(
    policy: &PolicyEngine,
    inner: &ServerStateInner,
    scope_key: &str,
    node: EndpointId,
    caps: &CapabilitySet,
) -> Result<(), SessionReject> {
    let active: u64 = inner
        .groups
        .values()
        .map(|group| group.sessions.len() as u64)
        .sum();
    let ctx = SessionCtx::new(node, scope_key.to_string(), caps.clone());
    let usage = UsageCheck {
        active_sessions: Some(active),
        published_endpoints: None,
    };
    match policy.decide(&ctx, Capability::Mesh, &usage) {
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

/// Reasons a publish request can be rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublishError {
    #[error("uuid is not a canonical lowercase v4 uuid")]
    InvalidUuid,
    #[error("service is not registered")]
    ServiceNotRegistered,
    #[error("service belongs to a different provider")]
    NotOwner,
    #[error("uuid is already in use")]
    UuidTaken,
    #[error("service is already published at {0}")]
    ServiceAlreadyPublished(String),
    /// Policy denied the publish (capability or quota).
    #[error("publish denied by server policy: {0}")]
    PolicyDenied(DenyReason),
}

/// Identity bootstrap helper: load or generate the server's secret key.
pub fn load_identity(
    identity_path: Option<&std::path::Path>,
) -> anyhow::Result<(SecretKey, String)> {
    let (key, paths) = match identity_path {
        Some(p) => meshly_core_common::load_or_generate_at(p)?,
        None => meshly_core_common::load_or_generate()?,
    };
    let node_id = canonical_node_id(&key.public());
    tracing::info!(node_id = %node_id, identity = %paths.key_file.display(),
        "server identity ready");
    Ok((key, node_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use meshly_core_common::config::GroupConfig;

    fn state_with_static_group() -> Arc<ServerState> {
        ServerState::new(
            &[GroupConfig {
                name: "home".into(),
                password: None,
                group_token: Some("token".into()),
            }],
            &GroupsPolicyConfig::default(),
            &[],
        )
    }

    #[test]
    fn service_table_cap_fails_closed_and_allows_replacement() {
        let state = state_with_static_group();
        let group = state.group_by_scope_key("token").unwrap();
        let provider = SecretKey::generate().public();
        for i in 0..MAX_SERVICES_PER_GROUP {
            group
                .register_service(&format!("svc-{i}"), provider, None, false)
                .unwrap();
        }
        let err = group
            .register_service("svc-over-cap", provider, None, false)
            .unwrap_err();
        assert!(matches!(err, RegisterError::Full), "got {err:?}");
        assert_eq!(group.services.len(), MAX_SERVICES_PER_GROUP);
        // Updating an existing name is an in-place replace, not a new entry.
        assert!(
            group
                .register_service("svc-0", provider, None, false)
                .unwrap()
                .is_some()
        );
        assert_eq!(group.services.len(), MAX_SERVICES_PER_GROUP);
    }

    #[test]
    fn sweeper_reclaims_orphan_services_and_expired_revocations() {
        let state = state_with_static_group();
        let group = state.group_by_scope_key("token").unwrap();
        let provider = SecretKey::generate().public();
        group
            .register_service("orphan", provider, None, false)
            .unwrap();
        let now = unix_now();
        assert!(state.try_revoke_node(provider, "expired", now - 1));
        assert_eq!(state.revoked_nodes.len(), 1);
        // Neither lookup nor revocation was consulted: the background sweep
        // itself must drop the expired row and the session-less service.
        state.sweep_expired(Duration::from_secs(3600));
        assert!(state.revoked_nodes_snapshot().is_empty());
        assert!(group.services.is_empty());
    }

    #[test]
    fn relay_rate_table_is_capped_and_sweeps_orphans() {
        let state = state_with_static_group();
        let handles: Vec<_> = (0..MAX_RELAY_STREAMS)
            .map(|_| Arc::new(AtomicU64::new(0)))
            .collect();
        for (i, handle) in handles.iter().enumerate() {
            assert!(state.register_relay_rate(i as u64 + 1, handle.clone()));
        }
        assert!(!state.register_relay_rate(u64::MAX, Arc::new(AtomicU64::new(0))));
        assert_eq!(state.relay_rates.len(), MAX_RELAY_STREAMS);
        drop(handles);
        state.sweep_expired(Duration::from_secs(3600));
        assert!(state.relay_rates.is_empty());
    }

    #[test]
    fn revocation_table_cap_fails_closed_and_audits() {
        let state = state_with_static_group();
        let audit = AuditLog::new();
        state.set_audit(audit.clone());
        let now = unix_now();
        for i in 0..MAX_REVOKED_TOKENS {
            state.revoked_tokens.insert(
                format!("token-{i}"),
                RevocationRecord {
                    reason: "seed".into(),
                    expires_at: now + 3600,
                    revoked_at: Instant::now(),
                },
            );
        }
        assert!(!state.try_revoke_token("token-over-cap", "test", now + 3600));
        assert!(!state.is_token_revoked("token-over-cap"));
        let events = audit.events_since(0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "revocation_denied");
        assert_eq!(events[0].reason, DenyReason::QuotaExceeded);
    }

    #[test]
    fn sweep_drops_expired_tokens_in_the_background() {
        let state = state_with_static_group();
        let now = unix_now();
        assert!(state.try_revoke_token("expired-jti", "test", now - 1));
        assert!(state.try_revoke_token("live-jti", "test", now + 3600));
        assert_eq!(state.revoked_tokens.len(), 2);
        state.sweep_expired(Duration::from_secs(3600));
        assert!(state.revoked_tokens.contains_key("live-jti"));
        assert!(!state.revoked_tokens.contains_key("expired-jti"));
    }
}
