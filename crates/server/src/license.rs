//! Startup, CLI and monitor glue for the offline licence.
//!
//! [`meshly_core_common::license`] owns the format and the verification rules;
//! this module is only the server's plumbing: where the file lives, how it is
//! loaded at boot, how `license install` reaches it, and the periodic
//! re-classification that downgrades a running server at expiry.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use meshly_core_common::config::LicenseConfig;
use meshly_core_common::license::{
    LicenseError, LicenseState, days_remaining, default_license_path, default_sig_path,
    install_license, load_license_from_disk, now_secs, resolve_license_pubkey,
};
use tracing::{info, warn};

use crate::policy::PolicyEngine;

/// How often the running server re-checks the licence against the clock.
///
/// Expiry is enforced on every policy read anyway (the effective policy is
/// derived from the licence state); this interval only controls how promptly
/// the *log* and `--status` snapshot move to `expiring_soon` / `expired`.
pub const LICENSE_MONITOR_INTERVAL_SECS: u64 = 3_600;

/// `<config_dir>/meshly/identity.key`, where the server keeps its identity when
/// `--identity` is omitted. The licence file itself stays next to the server
/// state at `<config_dir>/meshly-core/license.json`.
pub fn default_identity_path() -> Result<PathBuf, LicenseError> {
    meshly_core_common::default_key_file_path()
        .map_err(|e| LicenseError::Io(e.to_string()))
}

/// The server's NodeID **if and only if** an identity key already exists.
///
/// Licence CLI commands are read-only: `license status` must not create or
/// rewrite `identity.key`. When no key exists the caller passes `None`, which
/// skips the node-binding check for that invocation only.
pub fn load_existing_node_id(identity_path: Option<&Path>) -> Option<iroh::EndpointId> {
    let path = match identity_path {
        Some(path) if path.is_file() => path.to_path_buf(),
        Some(_) => return None,
        // Read-only: a pre-0.1.4 key still in `meshly-core/` is used where it is
        // rather than moved.
        None => meshly_core_common::key_file_candidates()
            .ok()?
            .into_iter()
            .find(|path| path.is_file())?,
    };
    meshly_core_common::load_or_generate_at(&path)
        .ok()
        .map(|(key, _)| key.public())
}

/// The configured licence path, or the default
/// (`<config_dir>/meshly-core/license.json`).
pub fn resolve_license_path(config: Option<&LicenseConfig>) -> Result<PathBuf, LicenseError> {
    match config.and_then(|c| c.path.clone()) {
        Some(path) => Ok(path),
        None => default_license_path(),
    }
}

/// Load the licence at `path` with the public key in force.
///
/// With no public key configured, [`resolve_license_pubkey`] fails and this
/// passes an empty key to [`load_license_from_disk`], which reports
/// [`LicenseState::Invalid`] for an existing file (fail closed) and
/// [`LicenseState::None`] when no file is installed.
pub fn load_path(path: &Path, server_node_id: Option<iroh::EndpointId>) -> LicenseState {
    let pubkey = resolve_license_pubkey().unwrap_or_default();
    load_license_from_disk(path, &pubkey, server_node_id, now_secs())
}

/// Load the licence from disk, logging what was found.
///
/// A missing, corrupt, or unverifiable licence is **not** fatal: the server
/// starts on Free standalone and reports the problem in `--status`.
pub fn load_at_startup(
    config: Option<&LicenseConfig>,
    server_node_id: iroh::EndpointId,
) -> (LicenseState, PathBuf) {
    let path = match resolve_license_path(config) {
        Ok(path) => path,
        Err(e) => {
            warn!("license: {e}; running Free standalone");
            return (
                LicenseState::Invalid {
                    error: e.to_string(),
                },
                PathBuf::new(),
            );
        }
    };
    let state = load_path(&path, Some(server_node_id));
    log_state(&state, &path);
    (state, path)
}

fn log_state(state: &LicenseState, path: &Path) {
    match state {
        LicenseState::None => info!(
            "license: none at {}; running Free standalone",
            path.display()
        ),
        LicenseState::Valid {
            payload,
            remaining_secs,
        } => info!(
            "license: {} plan={} mode={:?} expires in {} days",
            payload.license_id,
            payload.plan,
            payload.mode,
            days_remaining(*remaining_secs)
        ),
        LicenseState::ExpiringSoon {
            payload,
            remaining_secs,
        } => warn!(
            "license: {} expires in {} days; renew before it lapses",
            payload.license_id,
            days_remaining(*remaining_secs)
        ),
        LicenseState::Expired { expired_secs, .. } => warn!(
            "license: expired {} days ago; running Free standalone",
            *expired_secs / 86_400
        ),
        LicenseState::Invalid { error } => {
            warn!("license: {error}; running Free standalone")
        }
    }
}

/// Install a licence pair supplied on the command line.
///
/// The signature is verified **before** anything is written (see
/// [`install_license`]), so a bad `--license`/`--signature` pair leaves the
/// previously installed licence untouched.
pub fn install_from_cli(
    src_payload: &Path,
    src_sig: Option<&Path>,
    dst_payload: &Path,
    server_node_id: Option<iroh::EndpointId>,
) -> Result<LicenseState, LicenseError> {
    let pubkey = resolve_license_pubkey()?;
    let sig_path = match src_sig {
        Some(path) => path.to_path_buf(),
        None => default_sig_path(src_payload),
    };
    install_license(
        src_payload,
        &sig_path,
        dst_payload,
        &pubkey,
        server_node_id,
        now_secs(),
    )
}

/// Re-classify the loaded licence periodically and log transitions.
///
/// Established sessions are untouched: the policy engine derives the effective
/// policy from the licence on every read, so an expiry only changes which
/// *new* capabilities can be granted.
pub async fn monitor_license(engine: Arc<PolicyEngine>, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if engine.refresh_license_at(now_secs()) {
            let snapshot = engine.license_snapshot();
            match snapshot.state {
                "expiring_soon" => warn!(
                    "license: {}; existing sessions keep working, renew soon",
                    snapshot.warning.as_deref().unwrap_or("expiring soon")
                ),
                "expired" => warn!(
                    "license: {}; new sessions now run under Free standalone",
                    snapshot.warning.as_deref().unwrap_or("expired")
                ),
                other => info!("license: state changed to {other}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::license::ServerMode;

    #[test]
    fn configured_path_wins_over_the_default() {
        let cfg = LicenseConfig {
            path: Some(PathBuf::from("/etc/meshly/license.json")),
        };
        assert_eq!(
            resolve_license_path(Some(&cfg)).unwrap(),
            PathBuf::from("/etc/meshly/license.json")
        );
        assert!(
            resolve_license_path(None)
                .unwrap()
                .ends_with("license.json")
        );
    }

    #[test]
    fn missing_file_loads_as_none_and_logs_freely() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = LicenseConfig {
            path: Some(dir.path().join("license.json")),
        };
        let id = iroh::SecretKey::generate().public();
        // Clear the key so the result does not depend on the developer's env.
        let (state, path) = load_at_startup(Some(&cfg), id);
        assert_eq!(path, dir.path().join("license.json"));
        // No pubkey configured (the embedded one is empty today) => None is
        // still reported: no file, nothing to verify, Free standalone.
        assert_eq!(state, LicenseState::None);
        assert_eq!(state.snapshot().mode, ServerMode::Standalone);
    }
}
