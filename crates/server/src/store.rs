//! Persistence for the managed policy bundle (`<state_dir>/policy.json`).
//!
//! Decision 6: the last applied bundle survives any disconnect and any
//! restart — no TTL, no fail-open/closed, no expiry. The only thing consulted
//! against the local clock is the revocation table (token/node `expires_at`).
//!
//! The write is atomic (`NamedTempFile` + `fsync` + `persist`) with `0600`
//! permissions, because the bundle contains managed group scope keys.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use meshly_core_common::admin::AdminPolicyBundle;
use meshly_core_common::group::{is_derived_scope_key, validate_group_name};
use meshly_core_common::policy::PolicySource;
use meshly_core_common::uuid::validate_public_uuid;

use crate::policy::PolicyEngine;
use crate::registry::{GroupKind, ServerState};

/// File name inside the state directory.
pub const POLICY_FILE: &str = "policy.json";

/// The on-disk bundle store.
#[derive(Debug, Clone)]
pub struct PolicyStore {
    path: PathBuf,
}

impl PolicyStore {
    /// Store at `<state_dir>/policy.json`.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join(POLICY_FILE),
        }
    }

    /// The exact file path (used by tests and logs).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the bundle if the file exists.
    pub fn load(&self) -> Result<Option<AdminPolicyBundle>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| format!("read {}", self.path.display()));
            }
        };
        let bundle: AdminPolicyBundle = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse {}", self.path.display()))?;
        Ok(Some(bundle))
    }

    /// Atomically write the bundle, creating the state directory if needed.
    pub fn save(&self, bundle: &AdminPolicyBundle) -> Result<()> {
        let dir = self
            .path
            .parent()
            .context("policy store path has no parent directory")?;
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create state dir {}", dir.display()))?;
        let bytes = serde_json::to_vec_pretty(bundle).context("serialize policy bundle")?;

        let mut tmp = tempfile::NamedTempFile::new_in(dir)
            .with_context(|| format!("create temp file in {}", dir.display()))?;
        tmp.write_all(&bytes)
            .with_context(|| format!("write {}", tmp.path().display()))?;
        tmp.as_file()
            .sync_all()
            .with_context(|| format!("sync {}", tmp.path().display()))?;
        tmp.persist(&self.path)
            .map_err(|e| e.error)
            .with_context(|| format!("persist {}", self.path.display()))?;
        Ok(())
    }
}

/// Restore the last persisted managed bundle at startup.
///
/// A missing file is a normal cold start (`Ok(None)`). A file that exists but
/// cannot be read, parsed or validated is an error: the server must fail
/// closed instead of silently booting with the default/open policy when its
/// authoritative managed bundle is corrupt.
pub fn restore_persisted_bundle(
    store: &PolicyStore,
    state: &ServerState,
    policy: &PolicyEngine,
) -> Result<Option<u64>> {
    let Some(bundle) = store.load()? else {
        return Ok(None);
    };
    let rev = bundle.policy.rev;
    apply_bundle(state, policy, &bundle)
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
/// write: the policy schema, every allowlist row, every managed group, and
/// every revocation entry.
///
/// A failure here is a pure `400` — `PolicyEngine` and `ServerState` are
/// untouched, and `rev` does not advance.
pub fn validate_bundle(state: &ServerState, bundle: &AdminPolicyBundle) -> Result<(), String> {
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
                && meshly_core_common::parse_endpoint_id(provider).is_none()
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

    if let Some(groups) = &bundle.groups {
        for group in groups {
            if !is_derived_scope_key(&group.scope_key) {
                return Err("groups[].scope_key must be a derived g1:<64 hex> key".into());
            }
            validate_group_name(&group.display_name)
                .map_err(|e| format!("groups[].display_name {:?}: {e}", group.display_name))?;
            if let Some(existing) = state.group_by_scope_key(&group.scope_key)
                && existing.kind() == GroupKind::Static
            {
                return Err(format!(
                    "group {} is a static [[group]] and cannot be overwritten",
                    meshly_core_common::redact_scope_key(&group.scope_key)
                ));
            }
        }
    }

    if let Some(revoked) = &bundle.revoked_scopes {
        for entry in revoked {
            if entry.scope_key.trim().is_empty() {
                return Err("revoked_scopes[].scope_key must not be empty".into());
            }
        }
    }
    Ok(())
}

/// Apply one validated bundle to the live engine and registry.
///
/// Order matters: capabilities/allowlist first (so new groups are admitted
/// under the new policy), then managed groups, then revocations last — a
/// bundle that both adds and revokes a scope must end revoked.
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

    if let Some(groups) = &bundle.groups {
        for group in groups {
            state
                .upsert_managed_group(&group.scope_key, &group.display_name)
                .map_err(|e| format!("group {:?}: {e}", redact(&group.scope_key)))?;
        }
    }
    if let Some(revoked) = &bundle.revoked_scopes {
        for entry in revoked {
            let reason = if entry.reason.is_empty() {
                "revoked by policy bundle"
            } else {
                entry.reason.as_str()
            };
            state.revoke_scope(&entry.scope_key, reason);
            state.kick_scope(&entry.scope_key);
        }
    }
    tracing::info!(rev, "managed policy bundle applied");
    Ok(())
}

/// Never log a full scope key.
fn redact(scope_key: &str) -> String {
    meshly_core_common::redact_scope_key(scope_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::admin::{
        AdminCommandRequest, ManagedGroupSpec, ScopeRevocationSpec, UpsertGroupRequest,
    };
    use meshly_core_common::policy::Policy;

    fn bundle(rev: u64) -> AdminPolicyBundle {
        let mut policy = Policy::default_free();
        policy.rev = rev;
        AdminPolicyBundle {
            policy,
            publish_allowlist: None,
            groups: None,
            revoked_scopes: None,
        }
    }

    #[test]
    fn round_trip_is_atomic_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let store = PolicyStore::new(&dir.path().join("state"));
        assert!(store.load().unwrap().is_none());

        let mut b = bundle(7);
        b.groups = Some(vec![ManagedGroupSpec {
            scope_key: format!("g1:{}", "ab".repeat(32)),
            display_name: "home".into(),
        }]);
        store.save(&b).unwrap();
        assert_eq!(store.load().unwrap().unwrap(), b);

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
            .filter(|e| e.file_name() != POLICY_FILE)
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn corrupted_policy_file_fails_closed_instead_of_booting_open() {
        let dir = tempfile::tempdir().unwrap();
        let store = PolicyStore::new(dir.path());
        std::fs::write(store.path(), b"{ this is not json").unwrap();

        let state = ServerState::new(
            &[],
            &meshly_core_common::config::GroupsPolicyConfig::default(),
            &[],
        );
        let policy = PolicyEngine::default_free();
        let err = restore_persisted_bundle(&store, &state, &policy)
            .expect_err("a corrupt policy.json must abort startup");
        let text = format!("{err:#}");
        assert!(
            text.contains("parse") || text.contains("repair or remove"),
            "recovery guidance missing: {text}"
        );

        // A missing file is still the cold-start path.
        std::fs::remove_file(store.path()).unwrap();
        assert_eq!(
            restore_persisted_bundle(&store, &state, &policy).unwrap(),
            None
        );
    }

    #[test]
    fn request_types_round_trip_through_json() {
        let g = UpsertGroupRequest {
            scope_key: format!("g1:{}", "cd".repeat(32)),
            display_name: "work".into(),
        };
        let json = serde_json::to_string(&g).unwrap();
        assert_eq!(
            serde_json::from_str::<UpsertGroupRequest>(&json).unwrap(),
            g
        );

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

        let r = ScopeRevocationSpec {
            scope_key: format!("g1:{}", "ef".repeat(32)),
            reason: "rotated".into(),
        };
        assert_eq!(
            serde_json::from_str::<ScopeRevocationSpec>(&serde_json::to_string(&r).unwrap())
                .unwrap(),
            r
        );
    }
}
