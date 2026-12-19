//! Revocation state and durable revocation entry vocabulary.
//!
//! Revocations are not declarative: the snapshot bundle describes the current bundle
//! (which the web control plane may replace wholesale), while the durable
//! snapshot (`state.json`) keeps every node/credential/jti revocation ever
//! applied until it expires. A later bundle that omits a previously revoked
//! `jti` must never un-revoke it after a restart. Every entry must expire (a
//! missing `expires_at` defaults to `now + 30 days`), so the table stays
//! bounded and sweepable.
//!
//! `revocations.json` is legacy input only: the snapshot store migrates it
//! once on load and renames it aside. This module retains its parser solely
//! for that migration.

use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use dashmap::DashMap;
use iroh::EndpointId;
use crate::admin_contract::{AdminPolicyBundle, RevocationKind, now_secs};
use meshly_core_proto::group::redact_scope_key;
use meshly_core_proto::identity::canonical_node_id;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::clock::unix_now;

/// Hard cap on the number of live stored revocations. A write that would
/// exceed it is refused (fail closed) instead of growing without bound.
pub const MAX_REVOCATION_ENTRIES: usize = 100_000;
/// Warn once a live table grows past this percentage of the cap.
pub(crate) const CAP_WARN_PERCENT: usize = 80;
/// Lifetime of a revocation entry that did not carry an explicit `expires_at`.
pub const DEFAULT_REVOCATION_TTL_SECS: i64 = 30 * 24 * 60 * 60;

/// A node/credential/jti revocation kept in memory. Every record carries a finite
/// expiry.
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

/// In-memory revocation mirrors. The durable snapshot format lives in
/// [`crate::store::StateStore`]; this table is the live, bounded, sweepable copy.
#[derive(Debug)]
pub(crate) struct Revocations {
    /// Revoked nodes (admin API). Checked before admitting a session and before
    /// relaying, and enforced until `expires_at` (if any).
    revoked_nodes: DashMap<EndpointId, RevocationRecord>,
    /// Revoked legacy tokens / entitlement jti strings (admin API).
    revoked_tokens: DashMap<String, RevocationRecord>,
}

impl Revocations {
    pub(crate) fn new() -> Self {
        Self {
            revoked_nodes: DashMap::new(),
            revoked_tokens: DashMap::new(),
        }
    }

    /// Revoke a node until `expires_at`.
    pub(crate) fn revoke_node(&self, node: EndpointId, reason: &str, expires_at: i64) -> bool {
        self.try_revoke_node(node, reason, expires_at)
    }

    /// Revoke a node, returning `false` when the bounded table is full.
    pub(crate) fn try_revoke_node(&self, node: EndpointId, reason: &str, expires_at: i64) -> bool {
        if !self.revoked_nodes.contains_key(&node)
            && self.revoked_nodes.len() >= MAX_REVOCATION_ENTRIES
        {
            warn!(
                node = %canonical_node_id(&node),
                reason,
                "revoked node table at capacity; refusing new revocation"
            );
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
        true
    }

    /// Revoke a token id / presented credential string.
    pub(crate) fn revoke_token(&self, token: &str, reason: &str, expires_at: i64) -> bool {
        self.try_revoke_token(token, reason, expires_at)
    }

    /// Revoke a token, returning `false` when the bounded table is full.
    pub(crate) fn try_revoke_token(&self, token: &str, reason: &str, expires_at: i64) -> bool {
        if !self.revoked_tokens.contains_key(token)
            && self.revoked_tokens.len() >= MAX_REVOCATION_ENTRIES
        {
            warn!(
                scope_key_prefix = %redact_scope_key(token),
                reason,
                "revoked token table at capacity; refusing new revocation"
            );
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
        warn!(
            scope_key_prefix = %redact_scope_key(token),
            reason,
            "token revoked"
        );
        true
    }

    /// Whether `token_id` is currently revoked (expired entries are swept).
    #[allow(dead_code)] // consumed by entitlement-token verification
    pub(crate) fn is_token_revoked(&self, token_id: &str) -> bool {
        self.revoked_token_reason(token_id).is_some()
    }

    pub(crate) fn revoked_token_reason(&self, token_id: &str) -> Option<String> {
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
    pub(crate) fn is_node_revoked(&self, node: EndpointId) -> bool {
        self.is_node_revoked_at(node, unix_now())
    }

    pub(crate) fn is_node_revoked_at(&self, node: EndpointId, now: i64) -> bool {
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
    pub(crate) fn revoked_nodes_snapshot(&self) -> Vec<(EndpointId, String, i64)> {
        let now = unix_now();
        self.revoked_nodes
            .iter()
            .filter(|e| e.value().active(now))
            .map(|e| (*e.key(), e.value().reason.clone(), e.value().expires_at))
            .collect()
    }

    /// Sweep expired entries from both tables. Returns the number removed.
    pub(crate) fn sweep(&self, now: i64) -> usize {
        let before = self.revoked_nodes.len() + self.revoked_tokens.len();
        self.revoked_nodes.retain(|_, record| record.active(now));
        self.revoked_tokens.retain(|_, record| record.active(now));
        before - (self.revoked_nodes.len() + self.revoked_tokens.len())
    }

    #[cfg(test)]
    pub(crate) fn seed_token(&self, token: String, record: RevocationRecord) {
        self.revoked_tokens.insert(token, record);
    }

    #[cfg(test)]
    pub(crate) fn revoked_token_count(&self) -> usize {
        self.revoked_tokens.len()
    }

    #[cfg(test)]
    pub(crate) fn has_revoked_token(&self, token: &str) -> bool {
        self.revoked_tokens.contains_key(token)
    }

    #[cfg(test)]
    pub(crate) fn revoked_node_count(&self) -> usize {
        self.revoked_nodes.len()
    }
}

fn default_expires_at() -> i64 {
    now_secs().saturating_add(DEFAULT_REVOCATION_TTL_SECS)
}

fn deserialize_expires_at<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<i64>::deserialize(deserializer)?.unwrap_or_else(default_expires_at))
}

/// One durable revocation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredRevocation {
    pub kind: RevocationKind,
    pub target: String,
    #[serde(default)]
    pub reason: String,
    /// UTC Unix seconds. Always finite; omitted values default to 30 days
    /// from load/parse time so a stored entry can never live forever.
    #[serde(
        default = "default_expires_at",
        deserialize_with = "deserialize_expires_at"
    )]
    pub expires_at: i64,
    /// UTC Unix seconds when the revocation was recorded.
    pub revoked_at: i64,
}

impl StoredRevocation {
    pub(crate) fn active(&self, now: i64) -> bool {
        now < self.expires_at
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LegacyRevocationKind {
    Token,
    Node,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyStoredRevocation {
    kind: LegacyRevocationKind,
    target: String,
    #[serde(default)]
    reason: String,
    #[serde(default = "default_expires_at", deserialize_with = "deserialize_expires_at")]
    expires_at: i64,
    revoked_at: i64,
}

impl LegacyStoredRevocation {
    fn into_stored(self, path: &Path) -> Result<StoredRevocation> {
        let kind = match self.kind {
            LegacyRevocationKind::Token => RevocationKind::Credential,
            LegacyRevocationKind::Node => RevocationKind::Node,
        };
        if kind == RevocationKind::Node && meshly_core_proto::parse_endpoint_id(&self.target).is_none() {
            bail!(
                "revocations file {} has invalid node target {:?}",
                path.display(),
                self.target
            );
        }
        Ok(StoredRevocation {
            kind,
            target: self.target,
            reason: self.reason,
            expires_at: self.expires_at,
            revoked_at: self.revoked_at,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRevocationFile {
    #[serde(default)]
    entries: Vec<LegacyStoredRevocation>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LegacyRevocationRepr {
    Wrapped(LegacyRevocationFile),
    Bare(Vec<LegacyStoredRevocation>),
}

/// Read a legacy `revocations.json` file for one-way migration into the
/// snapshot. Missing expiry fields default to thirty days from parse time;
/// expired entries are swept and active entries are capped. Legacy `token`
/// entries become `credential` entries; the in-memory lookup remains keyed by
/// the raw target string, so a migrated jti still blocks that exact string.
pub(crate) fn load_legacy_revocations(path: &Path, now: i64) -> Result<Vec<StoredRevocation>> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse {}", path.display()))?;
    let raw_entries = value
        .as_array()
        .or_else(|| value.get("entries").and_then(|v| v.as_array()));
    if let Some(entries) = raw_entries {
        for entry in entries {
            if entry.get("kind").and_then(|k| k.as_str()) == Some("scope") {
                bail!(
                    "revocations file {} contains a `scope` entry, but group scope revocation was removed; delete the file before restarting",
                    path.display()
                );
            }
        }
    }
    let repr: LegacyRevocationRepr = serde_json::from_value(value)
        .with_context(|| format!("parse {}", path.display()))?;
    let entries = match repr {
        LegacyRevocationRepr::Wrapped(file) => file.entries,
        LegacyRevocationRepr::Bare(entries) => entries,
    };
    let entries = entries
        .into_iter()
        .map(|entry| entry.into_stored(path))
        .collect::<Result<Vec<_>>>()?;
    let active: Vec<StoredRevocation> = entries
        .into_iter()
        .filter(|entry| entry.active(now))
        .collect();
    if active.len() > MAX_REVOCATION_ENTRIES {
        bail!(
            "revocations file {} has {} active entries (maximum {MAX_REVOCATION_ENTRIES})",
            path.display(),
            active.len()
        );
    }
    Ok(active)
}

/// Merge `additions` into the active table.
///
/// Expired existing rows are swept first and expired additions are ignored:
/// an expired instruction never extends or recreates a revocation. If a live
/// row already matches `(kind, target)`, the original `reason` and
/// `revoked_at` are kept and `expires_at` becomes the later of the two, so a
/// re-revocation can widen a revocation but never shorten it. Because the
/// expired row was swept, a *new* still-active instruction for a target whose
/// old row already expired is recorded as a fresh entry (new `reason` and
/// `revoked_at`), not merged into the dead row.
pub(crate) fn merge_additions(
    entries: Vec<StoredRevocation>,
    additions: &[StoredRevocation],
    now: i64,
    cap: usize,
) -> Result<Vec<StoredRevocation>> {
    let mut merged: Vec<StoredRevocation> = entries
        .into_iter()
        .filter(|entry| entry.active(now))
        .collect();
    let mut index: HashMap<(RevocationKind, String), usize> = merged
        .iter()
        .enumerate()
        .map(|(idx, entry)| ((entry.kind, entry.target.clone()), idx))
        .collect();
    for addition in additions {
        if !addition.active(now) {
            continue;
        }
        let key = (addition.kind, addition.target.clone());
        if let Some(&idx) = index.get(&key) {
            let existing = &mut merged[idx];
            existing.expires_at = existing.expires_at.max(addition.expires_at);
        } else {
            index.insert(key, merged.len());
            merged.push(addition.clone());
        }
    }
    if merged.len() > cap {
        bail!(
            "revocation store would exceed its maximum of {cap} entries ({} requested)",
            merged.len()
        );
    }
    Ok(merged)
}

/// Build the durable entries described by one declarative bundle. Already
/// expired `revoked_jtis` are skipped (nothing left to reject).
pub fn entries_from_bundle(bundle: &AdminPolicyBundle, now: i64) -> Result<Vec<StoredRevocation>> {
    let mut out = Vec::new();
    for entry in &bundle.revoked_jtis {
        if entry.expires_at <= now.max(0) as u64 {
            continue;
        }
        let expires_at = i64::try_from(entry.expires_at).map_err(|_| {
            anyhow!(
                "revoked jti {:?} expires_at {} is not representable as i64",
                entry.jti,
                entry.expires_at
            )
        })?;
        out.push(StoredRevocation {
            kind: RevocationKind::Jti,
            target: entry.jti.clone(),
            reason: "revoked by policy bundle".into(),
            expires_at,
            revoked_at: now,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: RevocationKind, target: &str, expires_at: i64) -> StoredRevocation {
        StoredRevocation {
            kind,
            target: target.into(),
            reason: "test".into(),
            expires_at,
            revoked_at: 1000,
        }
    }

    #[test]
    fn merge_keeps_existing_entries_and_caps_the_table() {
        let existing = vec![entry(RevocationKind::Jti, "old", 5000)];
        let additions = vec![
            entry(RevocationKind::Jti, "new", 5000),
            entry(RevocationKind::Jti, "old", 9999),
            entry(RevocationKind::Jti, "dead", 100),
        ];
        let merged = merge_additions(existing.clone(), &additions, 1000, 10).unwrap();
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].target, "old");
        assert_eq!(merged[0].reason, existing[0].reason);
        assert_eq!(merged[0].revoked_at, existing[0].revoked_at);
        assert_eq!(merged[0].expires_at, 9999);
        assert_eq!(merged[1].target, "new");

        let too_many = vec![
            entry(RevocationKind::Jti, "a", 5000),
            entry(RevocationKind::Jti, "b", 5000),
            entry(RevocationKind::Jti, "c", 5000),
        ];
        let err = merge_additions(Vec::new(), &too_many, 1000, 2).unwrap_err();
        assert!(format!("{err:#}").contains("maximum"), "{err:#}");
    }

    #[test]
    fn re_revocation_widens_deadline_but_never_shortens() {
        let first = entry(RevocationKind::Jti, "jti-1", 2000);
        let later = StoredRevocation {
            kind: RevocationKind::Jti,
            target: "jti-1".into(),
            reason: "second".into(),
            expires_at: 3000,
            revoked_at: 1200,
        };
        let merged = merge_additions(vec![first], &[later], 1000, 10).unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].expires_at, 3000);
        assert_eq!(merged[0].reason, "test");
        assert_eq!(merged[0].revoked_at, 1000);

        let shorter = StoredRevocation {
            kind: RevocationKind::Jti,
            target: "jti-1".into(),
            reason: "third".into(),
            expires_at: 1500,
            revoked_at: 1300,
        };
        let merged = merge_additions(merged, &[shorter], 1000, 10).unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].expires_at, 3000);
    }

    #[test]
    fn expired_entry_is_swept_and_a_new_active_instruction_is_recorded_fresh() {
        let old = entry(RevocationKind::Jti, "jti-old", 1500);
        let fresh = StoredRevocation {
            kind: RevocationKind::Jti,
            target: "jti-old".into(),
            reason: "fresh".into(),
            expires_at: 3000,
            revoked_at: 2000,
        };
        let merged = merge_additions(vec![old.clone()], std::slice::from_ref(&fresh), 2000, 10).unwrap();
        assert_eq!(merged, vec![fresh]);

        let merged = merge_additions(merged, &[old], 3000, 10).unwrap();
        assert!(merged.is_empty());
    }

    #[test]
    fn legacy_corrupt_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revocations.json");
        std::fs::write(&path, b"{ not json").unwrap();
        let err = load_legacy_revocations(&path, 1000).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("parse"), "{text}");
    }

    #[test]
    fn legacy_scope_entry_fails_closed_naming_the_removed_concept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revocations.json");
        let raw = serde_json::json!({
            "entries": [{
                "kind": "scope",
                "target": "g1:abcdef",
                "reason": "old",
                "expires_at": null,
                "revoked_at": 1000
            }]
        });
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        let err = load_legacy_revocations(&path, 1000).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("scope"), "{text}");
        assert!(text.contains("removed"), "{text}");
        assert!(text.contains("delete the file"), "{text}");
    }

    #[test]
    fn legacy_token_entry_maps_to_credential_and_keeps_node() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revocations.json");
        let node = meshly_core_proto::canonical_node_id(&iroh::SecretKey::generate().public());
        let raw = serde_json::json!({
            "entries": [
                {"kind": "token", "target": "g1:abcdef", "reason": "old token", "expires_at": 5000, "revoked_at": 1000},
                {"kind": "node", "target": node, "reason": "n", "expires_at": 5000, "revoked_at": 1000}
            ]
        });
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        let loaded = load_legacy_revocations(&path, 1000).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].kind, RevocationKind::Credential);
        assert_eq!(loaded[0].target, "g1:abcdef");
        assert_eq!(loaded[1].kind, RevocationKind::Node);
    }

    #[test]
    fn legacy_missing_expires_at_defaults_to_thirty_days() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revocations.json");
        let before = now_secs();
        let node = meshly_core_proto::canonical_node_id(&iroh::SecretKey::generate().public());
        let raw = serde_json::json!({
            "entries": [{
                "kind": "node",
                "target": node,
                "reason": "no expiry",
                "revoked_at": before
            }]
        });
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        let loaded = load_legacy_revocations(&path, before).unwrap();
        let after = now_secs();
        assert_eq!(loaded.len(), 1);
        assert!(
            loaded[0].expires_at >= before.saturating_add(DEFAULT_REVOCATION_TTL_SECS)
                && loaded[0].expires_at <= after.saturating_add(DEFAULT_REVOCATION_TTL_SECS),
            "expires_at {} must default to now + {}",
            loaded[0].expires_at,
            DEFAULT_REVOCATION_TTL_SECS
        );
    }

    #[test]
    fn entries_from_bundle_skips_expired_and_fills_default_reason() {
        let mut policy = crate::policy_model::Policy::default_free();
        policy.rev = 1;
        let bundle = AdminPolicyBundle {
            policy,
            publish_allowlist: None,
            revoked_jtis: vec![
                crate::admin_contract::RevokedJtiEntry {
                    jti: "expired".into(),
                    expires_at: 1,
                },
                crate::admin_contract::RevokedJtiEntry {
                    jti: "live".into(),
                    expires_at: 2000,
                },
            ],
        };
        let entries = entries_from_bundle(&bundle, 1000).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, RevocationKind::Jti);
        assert_eq!(entries[0].target, "live");
        assert_eq!(entries[0].expires_at, 2000);
        assert_eq!(entries[0].reason, "revoked by policy bundle");
    }
}
