//! ServerState orchestration for revocations and admin session kicks.

use std::collections::HashSet;
use std::sync::Arc;

use iroh::EndpointId;
use meshly_core_common::group::GroupId;
use meshly_core_common::identity::canonical_node_id;

use crate::registry::ServerState;
use crate::registry_core::{Group, scope_key_prefix};

impl ServerState {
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
            Some(scope) => self
                .registry
                .group_by_scope_key(scope)
                .into_iter()
                .collect(),
            None => self.registry.groups_snapshot_arcs(),
        };
        let mut kicked = 0;
        for group in groups {
            if let Some(session) = group.sessions.get(&node) {
                let session_id = session.core.session_id;
                session.control.cancel.cancel();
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
        for group in self.registry.groups_snapshot_arcs() {
            let scope_match = self
                .registry
                .credential_for_group(&group.id)
                .is_some_and(|credential| scopes.contains(credential.as_str()));
            for entry in group.sessions.iter() {
                let jti_match = entry
                    .value()
                    .core
                    .auth
                    .as_ref()
                    .is_some_and(|a| jtis.contains(a.jti.as_str()));
                if jti_match || scope_match {
                    targets.push((group.clone(), *entry.key(), entry.value().core.session_id));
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

    /// Revoke a node until `expires_at`.
    pub fn revoke_node(&self, node: EndpointId, reason: &str, expires_at: i64) {
        let _ = self.try_revoke_node(node, reason, expires_at);
    }

    /// Revoke a node, returning `false` when the bounded table is full.
    pub fn try_revoke_node(&self, node: EndpointId, reason: &str, expires_at: i64) -> bool {
        if !self.revocations.revoke_node(node, reason, expires_at) {
            self.record_capacity_denial("revocation_denied", "revoked node table full");
            return false;
        }
        // A revoked node must not keep a pooled tunnel to a provider: cut the
        // cache unconditionally, even if a session is still winding down.
        self.evict_pool(node);
        tracing::warn!(node = %canonical_node_id(&node), reason, "node revoked");
        true
    }

    /// Revoke a legacy token / scope key or entitlement jti string.
    pub fn revoke_token(&self, token: &str, reason: &str, expires_at: i64) {
        let _ = self.try_revoke_token(token, reason, expires_at);
    }

    /// Revoke a token, returning `false` when the bounded table is full.
    pub fn try_revoke_token(&self, token: &str, reason: &str, expires_at: i64) -> bool {
        if !self.revocations.revoke_token(token, reason, expires_at) {
            self.record_capacity_denial("revocation_denied", "revoked token table full");
            return false;
        }
        true
    }

    /// Whether `token_id` is currently revoked (expired entries are swept).
    ///
    /// Entitlement-token verification can query this directly without
    /// reaching into the revocation map.
    #[allow(dead_code)] // consumed by entitlement-token verification
    pub fn is_token_revoked(&self, token_id: &str) -> bool {
        self.revocations.is_token_revoked(token_id)
    }

    /// Whether the credential that opens `group_id` is revoked.
    pub(crate) fn is_group_credential_revoked(&self, group_id: &GroupId) -> bool {
        match self.registry.credential_for_group(group_id) {
            Some(credential) => self.is_token_revoked(credential.as_str()),
            None => self.is_token_revoked(group_id.as_str()),
        }
    }

    /// Whether `node` is currently revoked (expired entries are swept).
    pub fn is_node_revoked(&self, node: EndpointId) -> bool {
        self.revocations.is_node_revoked(node)
    }

    /// Snapshot of revoked nodes, for `--status`.
    pub fn revoked_nodes_snapshot(&self) -> Vec<(EndpointId, String, i64)> {
        self.revocations.revoked_nodes_snapshot()
    }
}
