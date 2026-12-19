//! Top-level server state: groups/sessions/services, public endpoints, relay
//! rate bookkeeping, revocations, audit and the connection pool composed into
//! one shared handle. Group, session and service ownership lives in
//! [`crate::registry_core`].

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::{EndpointId, SecretKey};
use meshly_core_common::config::{GroupConfig, GroupsPolicyConfig};
use meshly_core_common::group::{Credential, GroupId};
use meshly_core_common::identity::canonical_node_id;
use meshly_core_common::policy::{CapabilitySet, DenyReason};
use meshly_core_common::protocol::{ConfigEditState, PeerInfo};

use crate::audit::{AuditLog, DenialEntry};
use crate::clock::unix_now;
use crate::policy::{PolicyEngine, SessionAuth};
use crate::pool::ProviderConnPool;
use crate::publish::PublishTable;
use crate::registry_core::Registry;
use crate::relay_meter::RelayMeter;
use crate::revocations::Revocations;

pub use crate::publish::{PublishError, PublishedEndpoint};
pub use crate::registry_core::{
    ConfigEditTargetSession, Group, GroupKind, GroupSnapshot, MAX_SERVICES_PER_GROUP,
    RegisterError, ServiceRecord, SessionLease, SessionReject,
};
pub use crate::relay_meter::{MAX_RELAY_RATE_OVERRIDES, MAX_RELAY_STREAMS};
pub use crate::revocations::RevocationRecord;
pub use crate::session::Session;

/// Top-level server state: a composition of independently owned tables.
#[derive(Debug)]
pub struct ServerState {
    /// Groups, sessions, services and the `[groups]` ad-hoc policy.
    pub(crate) registry: Registry,
    /// Public HTTP endpoints and their publish critical section.
    pub(crate) publishes: PublishTable,
    /// Relay stream ids, rate handles, task slots, and per-consumer overrides.
    pub(crate) relay_meter: RelayMeter,
    /// In-memory revoked-node and revoked-token tables.
    pub(crate) revocations: Revocations,
    /// Shared audit log, attached by the server at startup so registry
    /// fail-closed capacity rejections land in the same log as policy denials.
    pub(crate) audit: RwLock<Option<Arc<AuditLog>>>,
    /// Pooled server → provider connections, shared with the relay and the
    /// public HTTP ingress. Attached once at startup by `main.rs` (and by
    /// tests that want pool eviction); `None` means no pooling is wired, in
    /// which case eviction calls are no-ops.
    pub(crate) conn_pool: RwLock<Option<Arc<ProviderConnPool>>>,
}

impl ServerState {
    /// Build a fresh server state from the configured group definitions,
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
        Arc::new(Self {
            registry: Registry::new(groups, policy),
            publishes: PublishTable::new(),
            relay_meter: RelayMeter::new(rate_overrides),
            revocations: Revocations::new(),
            audit: RwLock::new(None),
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

    pub(crate) fn record_capacity_denial(&self, kind: &'static str, detail: &'static str) {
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

    /// Drop every pooled connection for `provider` when it has no session
    /// left. Called from every path that removes a session.
    pub(crate) fn evict_pool_if_offline(&self, provider: EndpointId) {
        if self.registry.provider_has_session(provider) {
            return;
        }
        self.evict_pool(provider);
    }

    /// Drop every pooled connection for `provider`, unconditionally.
    pub(crate) fn evict_pool(&self, provider: EndpointId) {
        if let Some(pool) = self.conn_pool() {
            pool.evict_provider(provider);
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
        for group in self.registry.groups_snapshot_arcs() {
            let dead: Vec<(EndpointId, u64)> = group
                .sessions
                .iter()
                .filter(|s| s.value().core.last_heartbeat < cutoff)
                .map(|s| (*s.key(), s.value().core.session_id))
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
        let swept_revocations = self.revocations.sweep(unix_now());

        // A relay rate handle whose task vanished without unregistering has no
        // other strong reference; sweep it. Live tasks hold their own clone.
        let swept_rates = self.relay_meter.sweep_orphans();

        if swept_revocations > 0 || swept_rates > 0 {
            tracing::info!(
                expired_revocations = swept_revocations,
                orphan_relay_rates = swept_rates,
                "registry sweeper reclaimed expired entries"
            );
        }
        dropped
    }

    /// Whether `provider` currently holds at least one live session that
    /// advertised `multi-stream` in `Hello`.
    pub fn provider_supports_multi_stream(&self, provider: EndpointId) -> bool {
        self.registry.provider_supports_multi_stream(provider)
    }

    /// Look up a group by `scope_key`, falling back to its display name.
    pub fn group(&self, key: &str) -> Option<Arc<Group>> {
        self.registry.group(key)
    }

    /// Look up a group by identity or credential (no display-name fallback).
    pub fn group_by_scope_key(&self, scope_key: &str) -> Option<Arc<Group>> {
        self.registry.group_by_scope_key(scope_key)
    }

    /// Look up a group by opaque identity (no credential fallback).
    pub fn group_by_id(&self, group_id: &GroupId) -> Option<Arc<Group>> {
        self.registry.group_by_id(group_id)
    }

    /// Authenticate by presented credential (O(1)). Returns the matching group.
    #[allow(dead_code)]
    pub fn authenticate(&self, scope_key: &str) -> Option<Arc<Group>> {
        self.registry.authenticate(&Credential::new(scope_key))
    }

    /// Admit a control session and register it atomically.
    #[allow(dead_code)]
    pub fn accept_session(
        &self,
        credential: &Credential,
        node: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        policy: &PolicyEngine,
    ) -> Result<Arc<Group>, SessionReject> {
        self.registry.accept_session(
            credential,
            node,
            node_label,
            caps,
            policy,
            &self.revocations,
        )
    }

    /// [`ServerState::accept_session`] with the verified entitlement and the
    /// provider capabilities advertised in `Hello`.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_session_with_auth(
        &self,
        credential: &Credential,
        node: EndpointId,
        node_label: String,
        caps: CapabilitySet,
        auth: Option<SessionAuth>,
        supports_multi_stream: bool,
        policy: &PolicyEngine,
    ) -> Result<SessionLease, SessionReject> {
        self.registry.accept_session_with_auth(
            credential,
            node,
            node_label,
            caps,
            auth,
            supports_multi_stream,
            policy,
            &self.revocations,
        )
    }

    /// Number of live ad-hoc groups (for status and tests).
    pub fn adhoc_group_count(&self) -> usize {
        self.registry.adhoc_group_count()
    }

    /// Number of live account groups (for status and tests).
    pub fn account_group_count(&self) -> usize {
        self.registry.account_group_count()
    }

    /// Resolve a service name within a group.
    #[allow(dead_code)]
    pub fn lookup_service(&self, group_key: &str, service: &str) -> Option<EndpointId> {
        self.registry.lookup_service(group_key, service)
    }

    /// Resolve `service` across **all** groups.
    pub fn resolve_service(&self, service: &str, preferred_group: &GroupId) -> Option<EndpointId> {
        self.registry.resolve_service(service, preferred_group)
    }

    /// Resolve a relay target safely.
    pub fn verify_relay_target(
        &self,
        consumer: EndpointId,
        provider: EndpointId,
        service: &str,
    ) -> Option<GroupId> {
        self.registry
            .verify_relay_target(consumer, provider, service, &self.revocations)
    }

    /// Snapshot of one group's online peers and their services.
    pub fn discover(&self, group: &Group) -> Vec<PeerInfo> {
        self.registry.discover(group, &self.revocations)
    }

    /// [`ServerState::discover`] against an explicit clock.
    pub fn discover_at(&self, group: &Group, now: i64, skew: i64) -> Vec<PeerInfo> {
        self.registry
            .discover_at(group, now, skew, &self.revocations)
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
        group.attach_session_connection(node, session_id, connection, supports_config_edit)
    }

    /// Whether `session_id` is still the live, verified account-group session.
    pub fn config_edit_authorized(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        now: i64,
        skew: i64,
    ) -> bool {
        group.config_edit_authorized(node, session_id, now, skew, &self.revocations)
    }

    /// Snapshot of a candidate config-edit target in the caller's own group.
    pub fn config_edit_target_session(
        &self,
        group: &Group,
        node: EndpointId,
        now: i64,
        skew: i64,
    ) -> Option<ConfigEditTargetSession> {
        group.config_edit_target_session(node, now, skew, &self.revocations)
    }

    /// Update the target's reported state.
    pub fn update_config_edit_state(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        state: ConfigEditState,
        now: i64,
        skew: i64,
    ) -> bool {
        group.update_config_edit_state(node, session_id, state, now, skew, &self.revocations)
    }

    /// On an applied edit, update the target session's advertised revision.
    pub fn note_config_edit_revision(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        new_revision: u64,
    ) {
        group.note_config_edit_revision(node, session_id, new_revision)
    }

    /// Charge one config-edit request against the initiator session's window.
    pub fn config_edit_rate_limit_ok(
        &self,
        group: &Group,
        node: EndpointId,
        session_id: u64,
        limit: usize,
        window: Duration,
    ) -> bool {
        group.config_edit_rate_limit_ok(node, session_id, limit, window)
    }

    /// Read-only group descriptions, sorted by display name, for `--status`.
    pub fn groups_snapshot(&self) -> Vec<GroupSnapshot> {
        self.registry.groups_snapshot()
    }

    /// List of (group_name, service_name, provider_id) tuples.
    pub fn dump_services(&self) -> Vec<(String, String, EndpointId)> {
        self.registry.dump_services()
    }

    /// The verified entitlement stored for one live session.
    pub fn session_auth(&self, group_id: &GroupId, node: EndpointId) -> Option<SessionAuth> {
        self.registry.session_auth(group_id, node)
    }

    /// The capability snapshot stored for one live session.
    pub fn session_caps(&self, group_id: &GroupId, node: EndpointId) -> Option<CapabilitySet> {
        self.registry.session_caps(group_id, node)
    }

    /// Number of active sessions across all groups.
    pub fn session_count(&self) -> usize {
        self.registry.session_count()
    }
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
    use std::sync::atomic::AtomicU64;

    use crate::audit::AuditLog;
    use crate::clock::unix_now;
    use crate::revocations::MAX_REVOCATION_ENTRIES;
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
        assert_eq!(state.revocations.revoked_node_count(), 1);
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
        assert_eq!(state.relay_rates_snapshot().len(), MAX_RELAY_STREAMS);
        drop(handles);
        state.sweep_expired(Duration::from_secs(3600));
        assert!(state.relay_rates_snapshot().is_empty());
    }

    #[test]
    fn revocation_table_cap_fails_closed_and_audits() {
        let state = state_with_static_group();
        let audit = AuditLog::new();
        state.set_audit(audit.clone());
        let now = unix_now();
        for i in 0..MAX_REVOCATION_ENTRIES {
            state.revocations.seed_token(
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
        assert_eq!(state.revocations.revoked_token_count(), 2);
        state.sweep_expired(Duration::from_secs(3600));
        assert!(state.revocations.has_revoked_token("live-jti"));
        assert!(!state.revocations.has_revoked_token("expired-jti"));
    }
}
