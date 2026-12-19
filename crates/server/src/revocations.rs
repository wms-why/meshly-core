//! Durable, add-only revocation store (`<state_dir>/revocations.json`).
//!
//! Revocations are not declarative: `policy.json` describes the current bundle
//! (which the web control plane may replace wholesale), while this file keeps
//! every node/token revocation ever applied until it expires. A later
//! bundle that omits a previously revoked `jti` must never un-revoke it after
//! a restart. Every entry must expire (a missing `expires_at` defaults to
//! `now + 30 days`), so the table stays bounded and sweepable.
//!
//! Writes go through the same atomic `0600` + parent-dir fsync helper as
//! `policy.json`, and the merged table is capped. A corrupt file fails closed:
//! startup refuses to boot rather than silently starting with no revocations.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use dashmap::DashMap;
use iroh::EndpointId;
use meshly_core_common::admin::{AdminPolicyBundle, RevocationKind, now_secs};
use meshly_core_common::group::redact_scope_key;
use meshly_core_common::identity::canonical_node_id;
use serde::{Deserialize, Serialize};
use tracing::{error, warn};

use crate::clock::unix_now;
use crate::registry::ServerState;
use crate::store::write_private_atomic;

/// File name inside the state directory.
pub const REVOCATIONS_FILE: &str = "revocations.json";
/// Hard cap on the number of live stored revocations. A write that would
/// exceed it is refused (fail closed) instead of growing without bound.
pub const MAX_REVOCATION_ENTRIES: usize = 100_000;
/// Warn once a live table grows past this percentage of the cap.
const CAP_WARN_PERCENT: usize = 80;
/// Lifetime of a revocation entry that did not carry an explicit `expires_at`.
pub const DEFAULT_REVOCATION_TTL_SECS: i64 = 30 * 24 * 60 * 60;

/// A node/token revocation kept in memory. Every record carries a finite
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

/// In-memory revocation mirrors. The durable file format lives in
/// [`RevocationStore`]; this table is the live, bounded, sweepable copy.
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
    fn active(&self, now: i64) -> bool {
        now < self.expires_at
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationFile {
    #[serde(default)]
    entries: Vec<StoredRevocation>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RevocationRepr {
    Wrapped(RevocationFile),
    Bare(Vec<StoredRevocation>),
}

/// The on-disk revocation table.
#[derive(Debug, Clone)]
pub struct RevocationStore {
    path: PathBuf,
}

impl RevocationStore {
    /// Store at `<state_dir>/revocations.json`.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join(REVOCATIONS_FILE),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load active entries, sweeping expired ones in memory. A missing file
    /// is an empty table; an existing unreadable/unparseable file is an error
    /// (fail closed).
    pub fn load(&self, now: i64) -> Result<Vec<StoredRevocation>> {
        Ok(self.load_inner(now)?.0)
    }

    fn load_inner(&self, now: i64) -> Result<(Vec<StoredRevocation>, bool, bool)> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), false, false));
            }
            Err(e) => {
                return Err(e).with_context(|| format!("read {}", self.path.display()));
            }
        };
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse {}", self.path.display()))?;
        let raw_entries = value
            .as_array()
            .or_else(|| value.get("entries").and_then(|v| v.as_array()));
        if let Some(entries) = raw_entries {
            for entry in entries {
                if entry.get("kind").and_then(|k| k.as_str()) == Some("scope") {
                    bail!(
                        "revocations file {} contains a `scope` entry, but group scope revocation was removed; delete the file before restarting",
                        self.path.display()
                    );
                }
            }
        }
        let repr: RevocationRepr = serde_json::from_value(value)
            .with_context(|| format!("parse {}", self.path.display()))?;
        let entries = match repr {
            RevocationRepr::Wrapped(file) => file.entries,
            RevocationRepr::Bare(entries) => entries,
        };
        let total = entries.len();
        let active: Vec<StoredRevocation> = entries
            .into_iter()
            .filter(|entry| entry.active(now))
            .collect();
        if active.len() > MAX_REVOCATION_ENTRIES {
            bail!(
                "revocations file {} has {} active entries (maximum {MAX_REVOCATION_ENTRIES})",
                self.path.display(),
                active.len()
            );
        }
        let swept = active.len() < total;
        Ok((active, true, swept))
    }

    /// Add `additions` to the durable table, sweeping expired entries before
    /// writing. Existing entries are never removed by an omission in the new
    /// slice. A duplicate target widens `expires_at` to the later deadline
    /// (never shortens it) while keeping the original `reason` and
    /// `revoked_at`. If the merged table would exceed the cap, **nothing is
    /// written** and an error is returned.
    ///
    /// A table that grows past 80 % of the cap logs a `warn!` with the live
    /// count and cap (never targets); a refused write logs an `error!`.
    pub fn append(&self, additions: &[StoredRevocation], now: i64) -> Result<()> {
        self.append_with_cap(additions, now, MAX_REVOCATION_ENTRIES)
    }

    fn append_with_cap(&self, additions: &[StoredRevocation], now: i64, cap: usize) -> Result<()> {
        let (entries, existed, _swept) = self.load_inner(now)?;
        let merged = match merge_additions(entries, additions, now, cap) {
            Ok(merged) => merged,
            Err(e) => {
                error!(cap, err = %e, "revocation store write refused");
                return Err(e);
            }
        };
        let added_active = additions.iter().any(|entry| entry.active(now));
        if !existed && !added_active {
            return Ok(());
        }
        if let Err(e) = self.save_entries(&merged) {
            error!(cap, err = %e, "revocation store write refused");
            return Err(e);
        }
        if merged.len() > cap.saturating_mul(CAP_WARN_PERCENT) / 100 {
            warn!(
                entries = merged.len(),
                cap,
                "revocation store is past {CAP_WARN_PERCENT}% of its cap; writes will be refused once full"
            );
        }
        Ok(())
    }

    fn save_entries(&self, entries: &[StoredRevocation]) -> Result<()> {
        if entries.len() > MAX_REVOCATION_ENTRIES {
            bail!(
                "revocation store would have {} entries (maximum {MAX_REVOCATION_ENTRIES})",
                entries.len()
            );
        }
        let bytes = serde_json::to_vec_pretty(&RevocationFile {
            entries: entries.to_vec(),
        })
        .context("serialize revocations")?;
        write_private_atomic(&self.path, &bytes)
            .with_context(|| format!("save revocations {}", self.path.display()))
    }

    /// Restore the durable table into `state`, sweeping expired entries from
    /// disk as well. Returns the number of active entries restored.
    ///
    /// A corrupt file, an over-cap table, or an invalid stored node target is
    /// fatal: callers treat this as startup failure.
    pub fn restore(&self, state: &ServerState) -> Result<usize> {
        let now = now_secs();
        let (entries, existed, swept) = self.load_inner(now)?;
        if existed && swept {
            self.save_entries(&entries)
                .with_context(|| format!("sweep expired revocations in {}", self.path.display()))?;
        }
        for entry in &entries {
            let reason = if entry.reason.is_empty() {
                "revoked (restored)"
            } else {
                entry.reason.as_str()
            };
            match entry.kind {
                RevocationKind::Token => {
                    state.revoke_token(&entry.target, reason, entry.expires_at)
                }
                RevocationKind::Node => {
                    let node =
                        meshly_core_common::parse_endpoint_id(&entry.target).ok_or_else(|| {
                            anyhow!(
                                "revocations file {} has invalid node target {:?}",
                                self.path.display(),
                                entry.target
                            )
                        })?;
                    state.revoke_node(node, reason, entry.expires_at);
                }
            }
        }
        Ok(entries.len())
    }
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
fn merge_additions(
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
            kind: RevocationKind::Token,
            target: entry.jti.clone(),
            reason: "revoked by policy bundle".into(),
            expires_at,
            revoked_at: now,
        });
    }
    Ok(out)
}

/// Free-function form of [`RevocationStore::restore`], for callers that
/// already hold the state directory.
pub fn restore(store: &RevocationStore, state: &ServerState) -> Result<usize> {
    store.restore(state)
}

/// Union a bundle's revocations into the durable store before the bundle is
/// applied.
pub fn persist_bundle(store: &RevocationStore, bundle: &AdminPolicyBundle) -> Result<()> {
    let now = now_secs();
    let entries = entries_from_bundle(bundle, now)?;
    store.append(&entries, now)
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
    fn save_is_atomic_private_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(&dir.path().join("state"));
        assert!(store.load(1500).unwrap().is_empty());

        let entries = vec![
            entry(RevocationKind::Token, "jti-1", 2000),
            entry(RevocationKind::Node, &"ab".repeat(32), 3000),
        ];
        store.append(&entries, 1000).unwrap();

        let loaded = store.load(1500).unwrap();
        assert_eq!(loaded, entries);
        let raw = std::fs::read_to_string(store.path()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["entries"].as_array().unwrap().len(), 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // No temp files left behind.
        let leftovers: Vec<_> = std::fs::read_dir(store.path().parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name() != REVOCATIONS_FILE)
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn merge_keeps_existing_entries_and_caps_the_table() {
        let existing = vec![entry(RevocationKind::Token, "old", 5000)];
        let additions = vec![
            entry(RevocationKind::Token, "new", 5000),
            // Duplicate target does not grow the table.
            entry(RevocationKind::Token, "old", 9999),
            // Expired addition is dropped.
            entry(RevocationKind::Token, "dead", 100),
        ];
        let merged = merge_additions(existing.clone(), &additions, 1000, 10).unwrap();
        assert_eq!(merged.len(), 2);
        // The duplicate widens the deadline but keeps the original identity.
        assert_eq!(merged[0].target, "old");
        assert_eq!(merged[0].reason, existing[0].reason);
        assert_eq!(merged[0].revoked_at, existing[0].revoked_at);
        assert_eq!(merged[0].expires_at, 9999);
        assert_eq!(merged[1].target, "new");

        let too_many = vec![
            entry(RevocationKind::Token, "a", 5000),
            entry(RevocationKind::Token, "b", 5000),
            entry(RevocationKind::Token, "c", 5000),
        ];
        let err = merge_additions(Vec::new(), &too_many, 1000, 2).unwrap_err();
        assert!(format!("{err:#}").contains("maximum"), "{err:#}");
    }

    #[test]
    fn append_refuses_to_write_past_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path());
        let entries: Vec<StoredRevocation> = (0..=MAX_REVOCATION_ENTRIES)
            .map(|i| entry(RevocationKind::Token, &format!("jti-{i}"), 5000))
            .collect();
        let err = store.append(&entries, 1000).unwrap_err();
        assert!(format!("{err:#}").contains("maximum"), "{err:#}");
        assert!(!store.path().exists(), "a refused write creates nothing");
    }

    #[test]
    fn corrupt_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path());
        std::fs::write(store.path(), b"{ not json").unwrap();
        let err = store.load(1000).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("parse"), "{text}");
    }

    #[test]
    fn legacy_scope_entry_fails_closed_naming_the_removed_concept() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path());
        let raw = serde_json::json!({
            "entries": [{
                "kind": "scope",
                "target": "g1:abcdef",
                "reason": "old",
                "expires_at": null,
                "revoked_at": 1000
            }]
        });
        std::fs::write(store.path(), serde_json::to_vec(&raw).unwrap()).unwrap();
        let err = store.load(1000).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("scope"), "{text}");
        assert!(text.contains("removed"), "{text}");
        assert!(text.contains("delete the file"), "{text}");
    }

    #[test]
    fn missing_stored_expires_at_defaults_to_thirty_days() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path());
        let before = now_secs();
        let raw = serde_json::json!({
            "entries": [{
                "kind": "node",
                "target": "ab".repeat(32),
                "reason": "no expiry",
                "revoked_at": before
            }]
        });
        std::fs::write(store.path(), serde_json::to_vec(&raw).unwrap()).unwrap();
        let loaded = store.load(before).unwrap();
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
    fn expired_entries_are_swept_on_load_and_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path());
        std::fs::write(
            store.path(),
            serde_json::to_vec(&RevocationFile {
                entries: vec![
                    entry(RevocationKind::Token, "jti-expired", 1500),
                    entry(RevocationKind::Token, "jti-live", 5000),
                ],
            })
            .unwrap(),
        )
        .unwrap();

        // Loading at now=2000 hides the expired entry.
        let loaded = store.load(2000).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].target, "jti-live");

        // A write at now=2000 sweeps it from disk as well.
        store
            .append(&[entry(RevocationKind::Token, "jti-new", 5000)], 2000)
            .unwrap();
        let raw = std::fs::read_to_string(store.path()).unwrap();
        assert!(!raw.contains("jti-expired"));
        assert!(raw.contains("jti-live"));
        assert!(raw.contains("jti-new"));
    }

    #[test]
    fn entries_from_bundle_skips_expired_and_fills_default_reason() {
        let mut policy = meshly_core_common::policy::Policy::default_free();
        policy.rev = 1;
        let bundle = AdminPolicyBundle {
            policy,
            publish_allowlist: None,
            revoked_jtis: vec![
                meshly_core_common::admin::RevokedJtiEntry {
                    jti: "expired".into(),
                    expires_at: 1,
                },
                meshly_core_common::admin::RevokedJtiEntry {
                    jti: "live".into(),
                    expires_at: 2000,
                },
            ],
        };
        let entries = entries_from_bundle(&bundle, 1000).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, RevocationKind::Token);
        assert_eq!(entries[0].target, "live");
        assert_eq!(entries[0].expires_at, 2000);
        assert_eq!(entries[0].reason, "revoked by policy bundle");
    }

    #[test]
    fn re_revocation_widens_deadline_but_never_shortens() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path());

        let first = StoredRevocation {
            kind: RevocationKind::Token,
            target: "jti-1".into(),
            reason: "first".into(),
            expires_at: 2000,
            revoked_at: 1000,
        };
        store.append(&[first], 1000).unwrap();

        let later = StoredRevocation {
            kind: RevocationKind::Token,
            target: "jti-1".into(),
            reason: "second".into(),
            expires_at: 3000,
            revoked_at: 1200,
        };
        store.append(&[later], 1000).unwrap();
        let loaded = store.load(1000).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].expires_at, 3000);
        assert_eq!(loaded[0].reason, "first");
        assert_eq!(loaded[0].revoked_at, 1000);

        let shorter = StoredRevocation {
            kind: RevocationKind::Token,
            target: "jti-1".into(),
            reason: "third".into(),
            expires_at: 1500,
            revoked_at: 1300,
        };
        store.append(&[shorter], 1000).unwrap();
        let loaded = store.load(1000).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].expires_at, 3000);
        assert_eq!(loaded[0].reason, "first");
        assert_eq!(loaded[0].revoked_at, 1000);
    }

    #[test]
    fn expired_entry_is_swept_and_a_new_active_instruction_is_recorded_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path());
        store
            .append(&[entry(RevocationKind::Token, "jti-old", 1500)], 1000)
            .unwrap();

        let fresh = StoredRevocation {
            kind: RevocationKind::Token,
            target: "jti-old".into(),
            reason: "fresh".into(),
            expires_at: 3000,
            revoked_at: 2000,
        };
        // The old row expired at 1500; at now=2000 the new active instruction
        // is recorded as a fresh row, not merged into the dead one.
        store.append(std::slice::from_ref(&fresh), 2000).unwrap();
        let loaded = store.load(2000).unwrap();
        assert_eq!(loaded, vec![fresh]);

        // An expired instruction is ignored even when the target is live.
        let expired = entry(RevocationKind::Token, "jti-old", 2500);
        store.append(&[expired], 3000).unwrap();
        let loaded = store.load(3000).unwrap();
        assert!(loaded.is_empty());
    }

    #[derive(Clone, Default)]
    struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Capture {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    thread_local! {
        static LOG_CAPTURE: std::cell::RefCell<Option<std::sync::Arc<std::sync::Mutex<Vec<u8>>>>> =
            const { std::cell::RefCell::new(None) };
    }

    struct ThreadLocalSink;

    struct ThreadLocalWriter(Option<std::sync::Arc<std::sync::Mutex<Vec<u8>>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadLocalSink {
        type Writer = ThreadLocalWriter;

        fn make_writer(&'a self) -> Self::Writer {
            ThreadLocalWriter(LOG_CAPTURE.with(|slot| slot.borrow().clone()))
        }
    }

    impl std::io::Write for ThreadLocalWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Some(capture) = &self.0 {
                capture.lock().unwrap().extend_from_slice(buf);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn install_log_capture() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(ThreadLocalSink)
                .with_ansi(false)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
        });
    }

    #[test]
    fn append_warns_past_eighty_percent_and_errors_when_refused() {
        install_log_capture();
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path());
        let capture = Capture::default();
        LOG_CAPTURE.with(|slot| *slot.borrow_mut() = Some(capture.0.clone()));

        // Exactly 80 % (8 of a 10-entry cap) does not warn.
        let at_eighty: Vec<StoredRevocation> = (0..8)
            .map(|i| entry(RevocationKind::Token, &format!("secret-target-{i}"), 5000))
            .collect();
        store.append_with_cap(&at_eighty, 1000, 10).unwrap();
        assert!(
            !capture.text().contains("WARN"),
            "no warning at 80%: {}",
            capture.text()
        );

        // The 9th entry takes the table past 80 %.
        store
            .append_with_cap(
                &[entry(RevocationKind::Token, "secret-target-8", 5000)],
                1000,
                10,
            )
            .unwrap();
        let warn_text = capture.text();
        assert!(warn_text.contains("WARN"), "{warn_text}");
        assert!(
            warn_text.contains("entries=9") && warn_text.contains("cap=10"),
            "warning must include the live count and cap: {warn_text}"
        );
        assert!(
            !warn_text.contains("secret-target"),
            "warning must never log targets: {warn_text}"
        );

        // Two more entries exceed the cap and the write is refused.
        let err = store
            .append_with_cap(
                &[
                    entry(RevocationKind::Token, "secret-target-9", 5000),
                    entry(RevocationKind::Token, "secret-target-10", 5000),
                ],
                1000,
                10,
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("maximum"), "{err:#}");
        let error_text = capture.text();
        assert!(error_text.contains("ERROR"), "{error_text}");
        assert!(
            error_text.contains("revocation store write refused"),
            "{error_text}"
        );
        assert!(
            !error_text.contains("secret-target"),
            "error must never log targets: {error_text}"
        );
        // The refused write left the previous table intact.
        assert_eq!(store.load(1000).unwrap().len(), 9);
        LOG_CAPTURE.with(|slot| *slot.borrow_mut() = None);
    }
}
