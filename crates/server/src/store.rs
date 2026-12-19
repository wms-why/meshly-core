//! Durable server state: one atomic snapshot at `<state_dir>/state.json`.
//!
//! Decision 6: the last applied policy bundle and the add-only revocation table
//! survive any disconnect and any restart — no TTL, no fail-open/closed, no
//! expiry beyond the clock-checked `expires_at` on each revocation entry.
//!
//! Layout (`schema_version` 1):
//!
//! ```json
//! { "schema_version": 1, "bundle": { ... }, "revocations": [ ... ] }
//! ```
//!
//! Legacy `<state_dir>/policy.json` and `<state_dir>/revocations.json` are
//! read once during migration, unioned exactly like the old boot path, then
//! renamed to `*.bak` only after the first snapshot write succeeds. Once a
//! snapshot exists it is authoritative and old files are ignored. A corrupt
//! or invalid snapshot, or a corrupt legacy file during migration, fails
//! closed with recovery guidance instead of booting open.
//!
//! The snapshot write is atomic (`NamedTempFile` + `fsync` + `persist`) with
//! `0600` permissions, because it contains policy and revocation data.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::admin_contract::{
    AdminPolicyBundle, MAX_REVOKED_JTI_HORIZON_SECS, MAX_REVOKED_JTIS, MAX_REVOKED_JTI_LEN,
    RevocationKind, now_secs,
};
use crate::policy::PolicyEngine;
use crate::policy_model::PolicySource;
use crate::registry::ServerState;
use crate::revocations::{
    self, MAX_REVOCATION_ENTRIES, StoredRevocation,
};
use meshly_core_proto::uuid::validate_public_uuid;

/// Current snapshot schema version.
pub const STATE_SCHEMA_VERSION: u32 = 1;
/// Authoritative snapshot file inside the state directory.
pub const STATE_FILE: &str = "state.json";
/// Legacy policy bundle file, read only during migration.
pub const LEGACY_POLICY_FILE: &str = "policy.json";
/// Legacy revocation table file, read only during migration.
pub const LEGACY_REVOCATIONS_FILE: &str = "revocations.json";

/// One complete durable state snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSnapshot {
    pub schema_version: u32,
    #[serde(default)]
    pub bundle: Option<AdminPolicyBundle>,
    #[serde(default)]
    pub revocations: Vec<StoredRevocation>,
}

impl StateSnapshot {
    /// Empty snapshot used when an admin mutation creates the first durable
    /// state.
    pub fn empty() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            bundle: None,
            revocations: Vec::new(),
        }
    }
}

/// The one durable snapshot store at `<state_dir>/state.json`.
#[derive(Debug, Clone)]
pub struct StateStore {
    state_dir: PathBuf,
    path: PathBuf,
}

impl StateStore {
    /// Store at `<state_dir>/state.json`.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            path: state_dir.join(STATE_FILE),
        }
    }

    /// The exact snapshot file path (used by tests and logs).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The state directory that also holds the legacy migration inputs.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn legacy_policy_path(&self) -> PathBuf {
        self.state_dir.join(LEGACY_POLICY_FILE)
    }

    pub fn legacy_revocations_path(&self) -> PathBuf {
        self.state_dir.join(LEGACY_REVOCATIONS_FILE)
    }

    /// Load the authoritative snapshot without migration or sweeping.
    /// A missing file is `Ok(None)`; unreadable/corrupt/unsupported files are
    /// errors (fail closed).
    pub fn load(&self) -> Result<Option<StateSnapshot>> {
        self.read_snapshot()
    }

    fn read_snapshot(&self) -> Result<Option<StateSnapshot>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| format!("read {}", self.path.display()));
            }
        };
        let snapshot: StateSnapshot = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse {}", self.path.display()))?;
        if snapshot.schema_version != STATE_SCHEMA_VERSION {
            bail!(
                "state snapshot {} has unsupported schema_version {} (this build speaks {})",
                self.path.display(),
                snapshot.schema_version,
                STATE_SCHEMA_VERSION
            );
        }
        Ok(Some(snapshot))
    }

    /// Load the snapshot for startup/offline status, migrating legacy files
    /// when the snapshot does not exist yet. Expired revocations are swept and
    /// active count is capped; a changed snapshot is written back atomically.
    pub fn load_or_migrate(&self, state: &ServerState, now: i64) -> Result<Option<StateSnapshot>> {
        if let Some(mut snapshot) = self.read_snapshot()? {
            for entry in &snapshot.revocations {
                if entry.kind == RevocationKind::Node
                    && meshly_core_proto::parse_endpoint_id(&entry.target).is_none()
                {
                    bail!(
                        "state snapshot {} has invalid node target {:?}",
                        self.path.display(),
                        entry.target
                    );
                }
            }
            if let Some(bundle) = &snapshot.bundle {
                validate_bundle(state, bundle)
                    .map_err(anyhow::Error::msg)
                    .with_context(|| {
                        format!(
                            "validate persisted policy bundle from {}; repair or remove the file before restarting",
                            self.path.display()
                        )
                    })?;
            }
            let total = snapshot.revocations.len();
            let active: Vec<StoredRevocation> = snapshot
                .revocations
                .into_iter()
                .filter(|entry| entry.active(now))
                .collect();
            if active.len() > MAX_REVOCATION_ENTRIES {
                bail!(
                    "state snapshot {} has {} active revocations (maximum {MAX_REVOCATION_ENTRIES})",
                    self.path.display(),
                    active.len()
                );
            }
            let swept = active.len() < total;
            snapshot.revocations = active;
            if swept {
                self.save(&snapshot).with_context(|| {
                    format!("sweep expired revocations in {}", self.path.display())
                })?;
            }
            return Ok(Some(snapshot));
        }

        let policy_path = self.legacy_policy_path();
        let revocations_path = self.legacy_revocations_path();
        let policy_exists = policy_path.exists();
        let revocations_exist = revocations_path.exists();
        if !policy_exists && !revocations_exist {
            return Ok(None);
        }

        let bundle = if policy_exists {
            let bytes = std::fs::read(&policy_path).with_context(|| {
                format!(
                    "read {}; repair or remove the file before restarting",
                    policy_path.display()
                )
            })?;
            let bundle: AdminPolicyBundle = serde_json::from_slice(&bytes).with_context(|| {
                format!(
                    "parse {}; repair or remove the file before restarting",
                    policy_path.display()
                )
            })?;
            validate_bundle(state, &bundle)
                .map_err(anyhow::Error::msg)
                .with_context(|| {
                    format!(
                        "validate persisted policy bundle from {}; repair or remove the file before restarting",
                        policy_path.display()
                    )
                })?;
            Some(bundle)
        } else {
            None
        };

        let mut revocations = if revocations_exist {
            revocations::load_legacy_revocations(&revocations_path, now).with_context(|| {
                format!(
                    "migrate legacy revocations from {}; repair or remove the file before restarting",
                    revocations_path.display()
                )
            })?
        } else {
            Vec::new()
        };

        if let Some(bundle) = &bundle {
            let additions = revocations::entries_from_bundle(bundle, now).with_context(|| {
                format!(
                    "read bundle revocations for migration from {}",
                    policy_path.display()
                )
            })?;
            revocations = revocations::merge_additions(
                revocations,
                &additions,
                now,
                MAX_REVOCATION_ENTRIES,
            )
            .map_err(anyhow::Error::msg)
            .with_context(|| {
                format!(
                    "merge legacy revocations from {} into snapshot",
                    revocations_path.display()
                )
            })?;
        }

        let snapshot = StateSnapshot {
            schema_version: STATE_SCHEMA_VERSION,
            bundle,
            revocations,
        };
        self.save(&snapshot).with_context(|| {
            format!(
                "write migrated state snapshot {}",
                self.path.display()
            )
        })?;

        // Rename only after the snapshot write succeeded, so a failed
        // migration never loses the only copy of the old state.
        if policy_exists {
            rename_aside(&policy_path)?;
        }
        if revocations_exist {
            rename_aside(&revocations_path)?;
        }
        Ok(Some(snapshot))
    }

    /// Atomically write the complete snapshot, creating the state directory
    /// if needed.
    pub fn save(&self, snapshot: &StateSnapshot) -> Result<()> {
        if snapshot.schema_version != STATE_SCHEMA_VERSION {
            bail!(
                "refusing to persist unsupported state snapshot schema_version {}",
                snapshot.schema_version
            );
        }
        let bytes = serde_json::to_vec_pretty(snapshot).context("serialize state snapshot")?;
        write_private_atomic(&self.path, &bytes)
            .with_context(|| format!("save state snapshot {}", self.path.display()))
    }
}

fn rename_aside(path: &Path) -> Result<()> {
    let mut bak_name = OsString::from(path.as_os_str());
    bak_name.push(".bak");
    let backup = PathBuf::from(bak_name);
    let _ = std::fs::remove_file(&backup);
    std::fs::rename(path, &backup).with_context(|| {
        format!(
            "rename legacy state {} aside to {}",
            path.display(),
            backup.display()
        )
    })
}

/// Atomically write `bytes` to `path` with `0600` permissions: named temp
/// file in the same directory, `write_all`, `sync_all`, `persist`, then fsync
/// the parent directory so the rename itself survives a power failure.
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("create state dir {}", dir.display()))?;

    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("create temp file in {}", dir.display()))?;
    tmp.write_all(bytes)
        .with_context(|| format!("write {}", tmp.path().display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("sync {}", tmp.path().display()))?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("persist {}", path.display()))?;
    sync_parent_dir(dir).with_context(|| format!("fsync parent dir {}", dir.display()))?;
    Ok(())
}

/// Fsync a directory after a rename. Some filesystems/platforms do not allow
/// reopening or syncing a directory; those answer `EINVAL`/`ENOTSUP` and are
/// ignored, everything else is an error.
fn sync_parent_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let file = match std::fs::File::open(dir) {
            Ok(file) => file,
            Err(e) if dir_sync_unsupported(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        match file.sync_all() {
            Ok(()) => Ok(()),
            Err(e) if dir_sync_unsupported(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(unix)]
fn dir_sync_unsupported(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
    ) || matches!(e.raw_os_error(), Some(22) | Some(45) | Some(95))
}

/// Restore the last persisted snapshot at startup, migrating legacy files if
/// needed.
///
/// A missing snapshot and missing legacy files is a normal cold start
/// (`Ok(None)`). A file that exists but cannot be read, parsed or validated
/// is an error: the server must fail closed instead of silently booting with
/// the default/open policy when its authoritative state is corrupt.
pub fn restore_persisted_bundle(
    store: &StateStore,
    state: &ServerState,
    policy: &PolicyEngine,
) -> Result<Option<u64>> {
    let now = now_secs();
    let Some(snapshot) = store.load_or_migrate(state, now).with_context(|| {
        format!(
            "restore persisted state from {}; repair or remove the corrupt file before restarting",
            store.path().display()
        )
    })?
    else {
        return Ok(None);
    };

    for entry in &snapshot.revocations {
        let reason = if entry.reason.is_empty() {
            "revoked (restored)"
        } else {
            entry.reason.as_str()
        };
        match entry.kind {
            RevocationKind::Credential | RevocationKind::Jti => {
                state.revoke_token(&entry.target, reason, entry.expires_at);
            }
            RevocationKind::Node => {
                let node = meshly_core_proto::parse_endpoint_id(&entry.target).ok_or_else(|| {
                    anyhow::anyhow!(
                        "state snapshot {} has invalid node target {:?}",
                        store.path().display(),
                        entry.target
                    )
                })?;
                state.revoke_node(node, reason, entry.expires_at);
            }
        }
    }

    let Some(bundle) = &snapshot.bundle else {
        return Ok(None);
    };
    let rev = bundle.policy.rev;
    validate_bundle(state, bundle)
        .map_err(anyhow::Error::msg)
        .with_context(|| {
            format!(
                "validate persisted policy bundle from {}; repair or remove the file before restarting",
                store.path().display()
            )
        })?;
    apply_bundle(state, policy, bundle)
        .map_err(anyhow::Error::msg)
        .with_context(|| {
            format!(
                "apply persisted policy bundle from {}; repair or remove the file before restarting",
                store.path().display()
            )
        })?;
    Ok(Some(rev))
}

/// Validate everything a bundle can change **before** any mutation or disk
/// write: the policy schema, every allowlist row, and every revocation entry.
///
/// A failure here is a pure `400` — `PolicyEngine` and `ServerState` are
/// untouched, and `rev` does not advance.
pub fn validate_bundle(_state: &ServerState, bundle: &AdminPolicyBundle) -> Result<(), String> {
    bundle
        .policy
        .validate()
        .map_err(|e| format!("invalid policy: {e}"))?;

    if let Some(rows) = &bundle.publish_allowlist {
        let mut seen = std::collections::HashSet::new();
        for (idx, row) in rows.iter().enumerate() {
            validate_public_uuid(&row.uuid)
                .map_err(|e| format!("publish_allowlist[{idx}].uuid: {e}"))?;
            if !seen.insert(row.uuid.as_str()) {
                return Err(format!(
                    "publish_allowlist[{idx}]: duplicate uuid {:?}",
                    row.uuid
                ));
            }
            if let Some(provider) = &row.provider
                && meshly_core_proto::parse_endpoint_id(provider).is_none()
            {
                return Err(format!(
                    "publish_allowlist[{idx}].provider {:?} is not a valid EndpointID",
                    provider
                ));
            }
            if row.max_conns == 0 {
                return Err(format!("publish_allowlist[{idx}].max_conns must be > 0"));
            }
            if row.idle_timeout_secs == 0 {
                return Err(format!(
                    "publish_allowlist[{idx}].idle_timeout_secs must be > 0"
                ));
            }
        }
    }

    if bundle.revoked_jtis.len() > MAX_REVOKED_JTIS {
        return Err(format!(
            "revoked_jtis has {} entries (maximum {MAX_REVOKED_JTIS})",
            bundle.revoked_jtis.len()
        ));
    }
    let now = crate::admin_contract::now_secs();
    let horizon = now.saturating_add(MAX_REVOKED_JTI_HORIZON_SECS);
    let mut seen_jtis = std::collections::HashSet::new();
    for (idx, entry) in bundle.revoked_jtis.iter().enumerate() {
        if entry.jti.trim().is_empty() {
            return Err(format!("revoked_jtis[{idx}].jti must not be empty"));
        }
        if entry.jti.len() > MAX_REVOKED_JTI_LEN {
            return Err(format!(
                "revoked_jtis[{idx}].jti is longer than {MAX_REVOKED_JTI_LEN} bytes"
            ));
        }
        if entry.jti.chars().any(char::is_control) {
            return Err(format!(
                "revoked_jtis[{idx}].jti must not contain control characters"
            ));
        }
        if !seen_jtis.insert(entry.jti.as_str()) {
            return Err(format!(
                "revoked_jtis[{idx}]: duplicate jti {:?}",
                entry.jti
            ));
        }
        let expires_at = i64::try_from(entry.expires_at).map_err(|_| {
            format!(
                "revoked_jtis[{idx}].expires_at {} is not representable as i64",
                entry.expires_at
            )
        })?;
        if expires_at > horizon {
            return Err(format!(
                "revoked_jtis[{idx}].expires_at {expires_at} is beyond the allowed horizon \
                 ({MAX_REVOKED_JTI_HORIZON_SECS}s from now)"
            ));
        }
    }
    Ok(())
}

/// Apply one validated bundle to the live engine and registry.
///
/// Order matters: capabilities/allowlist first (so new groups are admitted
/// under the new policy), then revocations last.
pub fn apply_bundle(
    state: &ServerState,
    policy: &PolicyEngine,
    bundle: &AdminPolicyBundle,
) -> Result<(), String> {
    // Validation is idempotent and must precede every mutation, including on
    // the startup-restore path.
    validate_bundle(state, bundle)?;

    let mut document = bundle.policy.clone();
    document.source = PolicySource::Remote;
    let rev = document.rev;

    if let Some(rows) = &bundle.publish_allowlist {
        policy.set_publish_allowlist(rows.clone());
    }
    policy.replace(document);

    if !bundle.revoked_jtis.is_empty() {
        let now = crate::admin_contract::now_secs();
        let mut jtis: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for entry in &bundle.revoked_jtis {
            // Already-expired tokens are not recorded: there is nothing left
            // to reject, and keeping them would only grow the table.
            if entry.expires_at <= now.max(0) as u64 {
                continue;
            }
            let expires_at = i64::try_from(entry.expires_at).unwrap_or(i64::MAX);
            state.revoke_token(&entry.jti, "revoked by policy bundle", expires_at);
            jtis.insert(entry.jti.as_str());
        }
        if !jtis.is_empty() {
            let kicked = state.kick_tokens(&jtis);
            if kicked > 0 {
                tracing::info!(kicked, "revoked_jtis bundle entries kicked live sessions");
            }
        }
    }
    tracing::info!(rev, "managed policy bundle applied");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_contract::{
        AdminCommandRequest, RevocationKind, RevocationRequest, RevokedJtiEntry,
    };
    use crate::policy_model::Policy;

    fn bundle(rev: u64) -> AdminPolicyBundle {
        let mut policy = Policy::default_free();
        policy.rev = rev;
        AdminPolicyBundle {
            policy,
            publish_allowlist: None,
            revoked_jtis: Vec::new(),
        }
    }

    fn test_state() -> std::sync::Arc<ServerState> {
        ServerState::new(
            &[],
            &crate::server_config::GroupsPolicyConfig::default(),
            &[],
        )
    }

    fn revocation(kind: RevocationKind, target: &str, expires_at: i64) -> StoredRevocation {
        StoredRevocation {
            kind,
            target: target.into(),
            reason: "test".into(),
            expires_at,
            revoked_at: 1000,
        }
    }

    #[test]
    fn round_trip_is_atomic_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(&dir.path().join("state"));
        assert!(store.load().unwrap().is_none());

        let snapshot = StateSnapshot {
            schema_version: STATE_SCHEMA_VERSION,
            bundle: Some(bundle(7)),
            revocations: vec![
                revocation(RevocationKind::Jti, "jti-1", 5000),
                revocation(RevocationKind::Credential, "cred-1", 5000),
            ],
        };
        store.save(&snapshot).unwrap();
        assert_eq!(store.load().unwrap().unwrap(), snapshot);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(store.path()).unwrap()).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["bundle"]["policy"]["rev"], 7);
        assert_eq!(parsed["revocations"].as_array().unwrap().len(), 2);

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
            .filter(|e| e.file_name() != STATE_FILE)
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn corrupted_snapshot_fails_closed_instead_of_booting_open() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        std::fs::write(store.path(), b"{ this is not json").unwrap();

        let state = test_state();
        let policy = PolicyEngine::default_free();
        let err = restore_persisted_bundle(&store, &state, &policy)
            .expect_err("a corrupt state.json must abort startup");
        let text = format!("{err:#}");
        assert!(
            text.contains("parse") || text.contains("repair or remove"),
            "recovery guidance missing: {text}"
        );

        // A missing snapshot is still the cold-start path.
        std::fs::remove_file(store.path()).unwrap();
        assert_eq!(
            restore_persisted_bundle(&store, &state, &policy).unwrap(),
            None
        );
    }

    #[test]
    fn migration_writes_snapshot_unions_revocations_and_renames_legacy_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let now = now_secs();
        let node_id = iroh::SecretKey::generate().public();
        let node = meshly_core_proto::canonical_node_id(&node_id);

        let mut b = bundle(5);
        b.revoked_jtis = vec![RevokedJtiEntry {
            jti: "bundle-jti".into(),
            expires_at: (now + 3600) as u64,
        }];
        let policy_path = store.legacy_policy_path();
        std::fs::write(&policy_path, serde_json::to_vec(&b).unwrap()).unwrap();
        let legacy_revocations = serde_json::json!({
            "entries": [
                {"kind": "token", "target": "legacy-token", "reason": "old", "expires_at": now + 3600, "revoked_at": now},
                {"kind": "node", "target": node, "reason": "old node", "expires_at": now + 3600, "revoked_at": now}
            ]
        });
        let legacy_revocations_text = serde_json::to_vec(&legacy_revocations).unwrap();
        let revocations_path = store.legacy_revocations_path();
        std::fs::write(&revocations_path, &legacy_revocations_text).unwrap();

        let state = test_state();
        let policy = PolicyEngine::default_free();
        assert_eq!(
            restore_persisted_bundle(&store, &state, &policy).unwrap(),
            Some(5)
        );
        assert!(state.is_token_revoked("legacy-token"));
        assert!(state.is_token_revoked("bundle-jti"));
        assert!(state.is_node_revoked(node_id));

        let snapshot = store.load().unwrap().unwrap();
        assert_eq!(snapshot.schema_version, STATE_SCHEMA_VERSION);
        assert_eq!(snapshot.bundle.as_ref().unwrap().policy.rev, 5);
        assert!(
            snapshot
                .revocations
                .iter()
                .any(|e| e.kind == RevocationKind::Credential && e.target == "legacy-token"),
            "old token entry must migrate to credential: {:?}",
            snapshot.revocations
        );
        assert!(
            snapshot
                .revocations
                .iter()
                .any(|e| e.kind == RevocationKind::Node && e.target == node)
        );
        assert!(
            snapshot
                .revocations
                .iter()
                .any(|e| e.kind == RevocationKind::Jti && e.target == "bundle-jti"),
            "bundle revoked_jtis must migrate to jti kind: {:?}",
            snapshot.revocations
        );

        assert!(!policy_path.exists());
        assert!(!revocations_path.exists());
        assert!(dir.path().join("policy.json.bak").exists());
        assert_eq!(
            std::fs::read(dir.path().join("revocations.json.bak")).unwrap(),
            legacy_revocations_text
        );
    }

    #[test]
    fn migrated_old_token_entry_still_blocks_exact_target_string() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let now = now_secs();
        let raw = serde_json::to_vec(&serde_json::json!({
            "entries": [{
                "kind": "token",
                "target": "jti-migrated-as-token",
                "reason": "old jti revocation",
                "expires_at": now + 3600,
                "revoked_at": now
            }]
        }))
        .unwrap();
        std::fs::write(store.legacy_revocations_path(), raw).unwrap();

        let state = test_state();
        let policy = PolicyEngine::default_free();
        assert_eq!(
            restore_persisted_bundle(&store, &state, &policy).unwrap(),
            None
        );
        assert!(state.is_token_revoked("jti-migrated-as-token"));
        let snapshot = store.load().unwrap().unwrap();
        assert!(snapshot.bundle.is_none());
        assert_eq!(snapshot.revocations.len(), 1);
        assert_eq!(snapshot.revocations[0].kind, RevocationKind::Credential);
        assert!(store.legacy_revocations_path().with_extension("json.bak").exists());
    }

    #[test]
    fn snapshot_is_authoritative_and_ignores_corrupt_legacy_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let now = now_secs();
        let snapshot = StateSnapshot {
            schema_version: STATE_SCHEMA_VERSION,
            bundle: Some(bundle(9)),
            revocations: vec![revocation(RevocationKind::Jti, "snap-jti", now + 3600)],
        };
        store.save(&snapshot).unwrap();
        std::fs::write(store.legacy_policy_path(), b"{ corrupt").unwrap();
        std::fs::write(store.legacy_revocations_path(), b"{ corrupt").unwrap();

        let state = test_state();
        let policy = PolicyEngine::default_free();
        assert_eq!(
            restore_persisted_bundle(&store, &state, &policy).unwrap(),
            Some(9)
        );
        assert!(state.is_token_revoked("snap-jti"));
        // Old files are ignored untouched when state.json already exists.
        assert!(store.legacy_policy_path().exists());
        assert!(store.legacy_revocations_path().exists());
        assert!(!dir.path().join("policy.json.bak").exists());
    }

    #[test]
    fn corrupt_legacy_policy_file_fails_closed_without_writing_or_renaming() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let legacy_policy = b"{ not json";
        std::fs::write(store.legacy_policy_path(), legacy_policy).unwrap();
        std::fs::write(
            store.legacy_revocations_path(),
            b"{\"entries\":[]}",
        )
        .unwrap();

        let state = test_state();
        let policy = PolicyEngine::default_free();
        let err = restore_persisted_bundle(&store, &state, &policy)
            .expect_err("corrupt legacy policy.json must fail closed");
        let text = format!("{err:#}");
        assert!(
            text.contains("parse") || text.contains("repair or remove"),
            "recovery guidance missing: {text}"
        );
        assert!(!store.path().exists(), "no snapshot after failed migration");
        assert!(store.legacy_policy_path().exists());
        assert!(store.legacy_revocations_path().exists());
        assert!(!dir.path().join("policy.json.bak").exists());
        assert!(!dir.path().join("revocations.json.bak").exists());
    }

    #[test]
    fn corrupt_legacy_revocations_file_fails_closed_without_writing_or_renaming() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        std::fs::write(
            store.legacy_policy_path(),
            serde_json::to_vec(&bundle(1)).unwrap(),
        )
        .unwrap();
        let raw = serde_json::json!({
            "entries": [{
                "kind": "scope",
                "target": "g1:abcdef",
                "reason": "old",
                "expires_at": null,
                "revoked_at": 1000
            }]
        });
        std::fs::write(
            store.legacy_revocations_path(),
            serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();

        let state = test_state();
        let policy = PolicyEngine::default_free();
        let err = restore_persisted_bundle(&store, &state, &policy)
            .expect_err("legacy scope revocation must fail closed");
        let text = format!("{err:#}");
        assert!(text.contains("scope"), "{text}");
        assert!(text.contains("removed"), "{text}");
        assert!(text.contains("delete the file"), "{text}");
        assert!(!store.path().exists());
        assert!(store.legacy_policy_path().exists());
        assert!(store.legacy_revocations_path().exists());
    }

    #[test]
    fn expired_legacy_entries_are_swept_during_migration() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let now = now_secs();
        let raw = serde_json::json!({
            "entries": [
                {"kind": "token", "target": "expired", "reason": "old", "expires_at": now - 10, "revoked_at": now - 100},
                {"kind": "token", "target": "active", "reason": "live", "expires_at": now + 3600, "revoked_at": now}
            ]
        });
        std::fs::write(
            store.legacy_revocations_path(),
            serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();
        let state = test_state();
        let policy = PolicyEngine::default_free();
        assert_eq!(
            restore_persisted_bundle(&store, &state, &policy).unwrap(),
            None
        );
        let snapshot = store.load().unwrap().unwrap();
        assert_eq!(snapshot.revocations.len(), 1);
        assert_eq!(snapshot.revocations[0].target, "active");
        assert!(!state.is_token_revoked("expired"));
        assert!(state.is_token_revoked("active"));
    }

    #[test]
    fn expired_snapshot_revocations_are_swept_and_not_resurrected() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let now = now_secs();
        let snapshot = StateSnapshot {
            schema_version: STATE_SCHEMA_VERSION,
            bundle: None,
            revocations: vec![
                revocation(RevocationKind::Jti, "jti-expired", now - 10),
                revocation(RevocationKind::Jti, "jti-live", now + 3600),
            ],
        };
        store.save(&snapshot).unwrap();

        let state = test_state();
        let policy = PolicyEngine::default_free();
        assert_eq!(
            restore_persisted_bundle(&store, &state, &policy).unwrap(),
            None
        );
        let raw = std::fs::read_to_string(store.path()).unwrap();
        assert!(!raw.contains("jti-expired"), "{raw}");
        assert!(raw.contains("jti-live"), "{raw}");
        assert!(!state.is_token_revoked("jti-expired"));
        assert!(state.is_token_revoked("jti-live"));

        // A second restore reads the swept snapshot and cannot resurrect it.
        let state2 = test_state();
        assert_eq!(
            restore_persisted_bundle(&store, &state2, &policy).unwrap(),
            None
        );
        assert!(!state2.is_token_revoked("jti-expired"));
        assert!(state2.is_token_revoked("jti-live"));
    }

    #[test]
    fn bundle_validation_rejects_bad_revoked_jtis() {
        let state = test_state();
        let mut b = bundle(1);
        b.revoked_jtis = vec![RevokedJtiEntry {
            jti: "   ".into(),
            expires_at: 1,
        }];
        assert!(validate_bundle(&state, &b).is_err());

        let mut b = bundle(1);
        b.revoked_jtis = vec![RevokedJtiEntry {
            jti: "x".repeat(MAX_REVOKED_JTI_LEN + 1),
            expires_at: 1,
        }];
        assert!(validate_bundle(&state, &b).is_err());

        let mut b = bundle(1);
        b.revoked_jtis = vec![RevokedJtiEntry {
            jti: "ok".into(),
            expires_at: 1,
        }];
        validate_bundle(&state, &b).unwrap();

        let now = now_secs();

        let mut b = bundle(1);
        b.revoked_jtis = vec![
            RevokedJtiEntry {
                jti: "dup".into(),
                expires_at: (now + 3600) as u64,
            },
            RevokedJtiEntry {
                jti: "dup".into(),
                expires_at: (now + 3601) as u64,
            },
        ];
        let err = validate_bundle(&state, &b).unwrap_err();
        assert!(err.contains("duplicate"), "{err}");

        let mut b = bundle(1);
        b.revoked_jtis = vec![RevokedJtiEntry {
            jti: "bad\njti".into(),
            expires_at: (now + 3600) as u64,
        }];
        let err = validate_bundle(&state, &b).unwrap_err();
        assert!(err.contains("control"), "{err}");

        let mut b = bundle(1);
        b.revoked_jtis = vec![RevokedJtiEntry {
            jti: "far-future".into(),
            expires_at: (now + MAX_REVOKED_JTI_HORIZON_SECS + 60) as u64,
        }];
        let err = validate_bundle(&state, &b).unwrap_err();
        assert!(err.contains("horizon"), "{err}");

        let mut b = bundle(1);
        b.revoked_jtis = vec![RevokedJtiEntry {
            jti: "huge".into(),
            expires_at: (i64::MAX as u64) + 1,
        }];
        let err = validate_bundle(&state, &b).unwrap_err();
        assert!(err.contains("i64"), "{err}");
    }

    #[test]
    fn bundle_rejects_removed_group_fields_and_legacy_policy_files_refused() {
        for field in [
            r#""groups":[]"#,
            r#""revoked_scopes":[]"#,
            r#""groups_declarative":false"#,
        ] {
            let json =
                format!(r#"{{"policy":{{"schema_version":1,"rev":1,"capabilities":[]}},{field}}}"#);
            let err = serde_json::from_str::<AdminPolicyBundle>(&json).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{field}: {err}");
        }

        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let legacy = r#"{"policy":{"schema_version":1,"rev":1,"capabilities":[]},"groups":[],"revoked_scopes":[],"groups_declarative":false}"#;
        std::fs::write(store.legacy_policy_path(), legacy).unwrap();
        let state = test_state();
        let policy = PolicyEngine::default_free();
        let err = restore_persisted_bundle(&store, &state, &policy)
            .expect_err("a legacy policy.json carrying removed group fields must fail closed");
        let text = format!("{err:#}");
        assert!(
            text.contains("parse") || text.contains("repair or remove"),
            "recovery guidance missing: {text}"
        );
        assert!(
            text.contains("unknown field") || text.contains("groups"),
            "error should identify the rejected legacy field: {text}"
        );
        assert!(!store.path().exists());
        assert!(store.legacy_policy_path().exists());
    }

    #[test]
    fn request_types_round_trip_through_json() {
        let cmd = AdminCommandRequest::SetRelayRate {
            stream_id: Some(3),
            node_id: None,
            bytes_per_sec: 1024,
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("\"action\":\"set_relay_rate\""));
        assert_eq!(
            serde_json::from_str::<AdminCommandRequest>(&json).unwrap(),
            cmd
        );

        for (kind, wire) in [
            (RevocationKind::Credential, "credential"),
            (RevocationKind::Jti, "jti"),
            (RevocationKind::Node, "node"),
        ] {
            let r = RevocationRequest {
                kind,
                target: "x".into(),
                reason: Some("test".into()),
                expires_at: None,
            };
            let json = serde_json::to_string(&r).unwrap();
            assert!(json.contains(&format!("\"kind\":\"{wire}\"")), "{json}");
            assert_eq!(
                serde_json::from_str::<RevocationRequest>(&json).unwrap(),
                r
            );
        }
        assert!(
            serde_json::from_str::<RevocationRequest>(r#"{"kind":"scope","target":"g1:abc"}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<RevocationRequest>(r#"{"kind":"token","target":"g1:abc"}"#)
                .is_err(),
            "legacy token kind must not be accepted by the new wire vocabulary"
        );
    }
}
