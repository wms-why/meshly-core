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
//! - `Managed` — reserved for the P4 Admin API; persistent.
//! - `Adhoc` — created on the first `Hello` for an unknown `scope_key` when
//!   `[groups].allow_adhoc = true`, and atomically reclaimed when its last
//!   session drops.
//!
//! Admission and reclamation both take the **same write lock**, which is what
//! makes "create if absent" and "reclaim when empty" race-free: a `Hello`
//! that arrives while a group is being reclaimed either lands before the
//! reclamation (and keeps the group alive by inserting a session) or after it
//! (and creates a fresh group). Neither can leave a session attached to an
//! orphaned `Arc<Group>` that is already gone from the map.
//!
//! [`ServerState::revoked_scopes`] is checked before any ad-hoc creation:
//! rotating a group's password must reject the old `scope_key` outright, not
//! let stale clients silently recreate an orphaned group under it.
//!
//! Active relay streams register their rate-limit handles in the
//! `relay_rates` DashMap under a unique `stream_id`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use iroh::{EndpointId, SecretKey};
use meshly_core_common::config::{GroupConfig, GroupsPolicyConfig, PublishPolicyConfig};
use meshly_core_common::group::{is_derived_scope_key, redact_scope_key};
use meshly_core_common::identity::canonical_node_id;
use meshly_core_common::policy::{Capability, CapabilitySet, Decision, DenyReason};
use meshly_core_common::protocol::{
    CONTROL_ERR_ADHOC_DISABLED, CONTROL_ERR_SCOPE_REVOKED, CONTROL_ERR_UNKNOWN_GROUP, PeerInfo,
    PeerServiceInfo,
};
use meshly_core_common::uuid::validate_public_uuid;

use crate::policy::{PolicyEngine, SessionCtx, UsageCheck, deny_reason_to_control_code};

/// Display prefix used for ad-hoc groups, whose real name is a derived,
/// effectively unguessable `scope_key`. Logs and `--status` show
/// `adhoc:<first 10 chars>` instead of the full key.
const ADHOC_DISPLAY_PREFIX: &str = "adhoc:";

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
    /// Per-consumer reply-rate overrides from the server config.
    relay_rate_overrides: HashMap<EndpointId, u64>,
    /// Public HTTP endpoints, keyed by uuid. **Global**, not per group:
    /// a uuid is a DNS label on one base domain, so two groups must not
    /// be able to claim the same one.
    published: DashMap<String, PublishedEndpoint>,
    /// `[groups].allow_adhoc`: create a group on first use.
    allow_adhoc: bool,
    /// `[groups].max_adhoc_groups`; `0` means unlimited.
    max_adhoc_groups: usize,
    /// Revoked `scope_key`s. A revoked key is refused even when
    /// `allow_adhoc = true`, so a rotated password cannot silently re-create
    /// an orphaned group for clients still holding the old one.
    revoked_scopes: DashMap<String, RevocationEntry>,
    /// Serialises the "count published endpoints, decide, then insert" step.
    ///
    /// Without it, two concurrent `Publish` frames can both observe
    /// `published.len() == publish_max_endpoints - 1` and both insert. Never
    /// held across an `.await`.
    publish_lock: std::sync::Mutex<()>,
}

/// Why a group's credentials were revoked.
#[derive(Debug, Clone)]
pub struct RevocationEntry {
    pub reason: String,
    /// When the revocation happened. Kept for the P4 Admin API, which will
    /// report rotation history.
    #[allow(dead_code)]
    pub revoked_at: Instant,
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
    /// Registered by the P4 Admin API and persisted there.
    #[allow(dead_code)] // constructed by the admin path in a later phase
    Managed,
    /// Created on demand for an unknown `scope_key`.
    Adhoc,
}

impl GroupKind {
    /// Lowercase name, for `--status` and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            GroupKind::Static => "static",
            GroupKind::Managed => "managed",
            GroupKind::Adhoc => "adhoc",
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
                    .map(|g| g.display_name.as_str())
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
    pub display_name: String,
    pub kind: GroupKind,
    pub sessions: DashMap<EndpointId, Session>,
    pub services: DashMap<String, ServiceRecord>,
}

/// One live control session.
#[derive(Debug, Clone)]
pub struct Session {
    pub last_heartbeat: Instant,
    /// The `Hello.node_label`, or the client's `client_info` when it did not
    /// send one. Never a secret.
    pub node_label: String,
    /// The capability snapshot taken when the session was admitted.
    ///
    /// Gating points check *both* this snapshot and the live policy, so a
    /// policy update cannot retroactively grant a stale session more than it
    /// was told at `Hello`.
    pub caps: CapabilitySet,
}

impl Session {
    fn new(node_label: String, caps: CapabilitySet) -> Self {
        Self {
            last_heartbeat: Instant::now(),
            node_label,
            caps,
        }
    }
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
                Arc::new(Group {
                    scope_key,
                    display_name: g.name.clone(),
                    kind: GroupKind::Static,
                    sessions: DashMap::new(),
                    services: DashMap::new(),
                }),
            );
        }
        let mut overrides = HashMap::with_capacity(rate_overrides.len());
        for (id, bps) in rate_overrides {
            overrides.insert(*id, *bps);
        }
        Arc::new(Self {
            inner: RwLock::new(ServerStateInner { groups: map }),
            next_stream_id: AtomicU64::new(1),
            relay_rates: DashMap::new(),
            relay_rate_overrides: overrides,
            published: DashMap::new(),
            allow_adhoc: policy.allow_adhoc,
            max_adhoc_groups: policy.max_adhoc_groups,
            revoked_scopes: DashMap::new(),
            publish_lock: std::sync::Mutex::new(()),
        })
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
            .find(|g| g.display_name == key)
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
    pub fn accept_session(
        &self,
        scope_key: &str,
        node: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        policy: &PolicyEngine,
    ) -> Result<Arc<Group>, SessionReject> {
        let mut inner = self.inner.write().map_err(|_| SessionReject {
            code: CONTROL_ERR_UNKNOWN_GROUP,
            reason: "registry lock poisoned".into(),
            deny_reason: None,
        })?;

        if let Some(entry) = self.revoked_scopes.get(scope_key) {
            return Err(SessionReject {
                code: CONTROL_ERR_SCOPE_REVOKED,
                reason: format!("group credentials rotated or revoked: {}", entry.reason),
                deny_reason: None,
            });
        }

        if let Some(group) = inner.groups.get(scope_key) {
            let is_new_session = !group.sessions.contains_key(&node);
            if is_new_session {
                decide_new_session(policy, &inner, scope_key, node, &caps)?;
            }
            group.touch_session_with_caps(node, node_label, caps);
            return Ok(group.clone());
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
                .filter(|g| g.kind == GroupKind::Adhoc)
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
        let group = Arc::new(Group {
            scope_key: scope_key.to_string(),
            display_name: adhoc_display_name(scope_key),
            kind: GroupKind::Adhoc,
            sessions: DashMap::new(),
            services: DashMap::new(),
        });
        group.touch_session_with_caps(node, node_label, caps);
        inner.groups.insert(scope_key.to_string(), group.clone());
        tracing::info!(
            group = %group.display_name,
            "ad-hoc group created on first hello"
        );
        Ok(group)
    }

    /// Revoke a `scope_key`. Subsequent `Hello`s are rejected with
    /// `CONTROL_ERR_SCOPE_REVOKED`, even when ad-hoc creation is enabled.
    ///
    /// Existing sessions are **not** kicked here; the caller (P4 Admin) is
    /// expected to drop them via [`ServerState::drop_session`].
    #[allow(dead_code)] // P4 Admin API writes this table
    pub fn revoke_scope(&self, scope_key: &str, reason: &str) {
        self.revoked_scopes.insert(
            scope_key.to_string(),
            RevocationEntry {
                reason: reason.to_string(),
                revoked_at: Instant::now(),
            },
        );
        tracing::warn!(
            scope_key_prefix = %scope_key_prefix(scope_key),
            reason,
            "group scope revoked"
        );
    }

    /// Whether `scope_key` was revoked.
    #[allow(dead_code)] // P4 Admin API / tests
    pub fn is_scope_revoked(&self, scope_key: &str) -> bool {
        self.revoked_scopes.contains_key(scope_key)
    }

    /// Number of live ad-hoc groups (for status and tests).
    pub fn adhoc_group_count(&self) -> usize {
        self.inner
            .read()
            .map(|i| {
                i.groups
                    .values()
                    .filter(|g| g.kind == GroupKind::Adhoc)
                    .count()
            })
            .unwrap_or(0)
    }

    /// Resolve a service name within a group, returning the provider's
    /// endpoint id (None if the service is not currently registered).
    ///
    /// Production subscribe goes through [`Group::lookup_service`] on the
    /// already-authenticated group; this keyed form is for tooling/tests.
    #[allow(dead_code)]
    pub fn lookup_service(&self, group_key: &str, service: &str) -> Option<EndpointId> {
        self.group(group_key)?.lookup_service(service)
    }

    /// Resolve a relay target safely.
    ///
    /// Returns the shared `scope_key` only when **both** hold in one group:
    /// the consumer has an active control session there, and `service` is
    /// registered there by exactly `provider`.
    ///
    /// This replaces the old "first service with this name in any group"
    /// lookup, which (a) routed to the wrong provider when two groups used
    /// the same service name and (b) let a consumer reach a provider in a
    /// group it had not joined.
    pub fn verify_relay_target(
        &self,
        consumer: EndpointId,
        provider: EndpointId,
        service: &str,
    ) -> Option<String> {
        let inner = self.inner.read().ok()?;
        for (scope_key, group) in inner.groups.iter() {
            if !group.sessions.contains_key(&consumer) {
                continue;
            }
            if group
                .services
                .get(service)
                .is_some_and(|r| r.provider_id == provider)
            {
                return Some(scope_key.clone());
            }
        }
        None
    }

    /// Snapshot of one group's online peers and their services.
    ///
    /// Never includes `public_uuid`, passwords, `scope_key`s of other groups,
    /// or anything else a same-group peer should not see. Offline sessions
    /// and their services are gone from the maps, so they cannot appear here.
    pub fn discover(&self, group: &Group) -> Vec<PeerInfo> {
        let mut peers: Vec<PeerInfo> = group
            .sessions
            .iter()
            .map(|session| {
                let node = *session.key();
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
                PeerInfo {
                    node_id: canonical_node_id(&node),
                    label: session.node_label.clone(),
                    services,
                }
            })
            .collect();
        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        peers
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
            group: group.display_name.clone(),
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
    pub fn drop_session(&self, group: &Arc<Group>, client_id: EndpointId) {
        for (service, uuid) in group.drop_session(client_id) {
            if let Some(uuid) = uuid {
                self.published.remove_if(&uuid, |_, cur| {
                    cur.provider_id == client_id && cur.scope_key == group.scope_key
                });
                tracing::info!(service = %service, uuid_prefix = %&uuid[..8.min(uuid.len())],
                    "garbage-collected public endpoint from dropped session");
            }
        }

        if group.kind != GroupKind::Adhoc {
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
                group = %group.display_name,
                "ad-hoc group reclaimed: last session dropped"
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
            let dead: Vec<EndpointId> = group
                .sessions
                .iter()
                .filter(|s| s.value().last_heartbeat < cutoff)
                .map(|s| *s.key())
                .collect();
            for id in dead {
                tracing::warn!(client = %id.fmt_short(), group = %group.display_name,
                    "session expired (no heartbeat); dropping");
                self.drop_session(&group, id);
                dropped += 1;
            }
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
                    display_name: g.display_name.clone(),
                    scope_key_prefix: scope_key_prefix(&g.scope_key),
                    kind: g.kind.as_str(),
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
                    group.display_name.clone(),
                    entry.key().clone(),
                    entry.value().provider_id,
                ));
            }
        }
        out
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
        self.relay_rate_overrides.get(&consumer).copied()
    }

    /// Snapshot of every per-consumer rate override, as
    /// `(EndpointId, bytes_per_sec)`. Useful for `--status`.
    pub fn relay_rate_overrides_snapshot(&self) -> Vec<(EndpointId, u64)> {
        self.relay_rate_overrides
            .iter()
            .map(|(k, v)| (*k, *v))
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
    pub fn register_relay_rate(&self, stream_id: u64, handle: Arc<AtomicU64>) {
        self.relay_rates.insert(stream_id, handle);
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

/// Redacted prefix of a `scope_key`, safe for logs and `--status`.
///
/// Delegates to the shared rule: 10 characters for a derived `g1:` key,
/// nothing for a legacy token (which is itself a secret).
fn scope_key_prefix(scope_key: &str) -> String {
    redact_scope_key(scope_key)
}

impl Group {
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
        let mut entry = self
            .sessions
            .entry(client_id)
            .or_insert_with(|| Session::new(node_label.clone(), caps.clone()));
        entry.last_heartbeat = Instant::now();
        entry.node_label = node_label;
        entry.caps = caps;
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
    pub fn drop_session(&self, client_id: EndpointId) -> Vec<(String, Option<String>)> {
        self.sessions.remove(&client_id);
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
/// through `PolicyEngine::decide`, so P3/P4 rules run here too.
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
