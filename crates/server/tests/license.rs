//! Offline-licence integration tests.
//!
//! Eight scenario groups: fail-closed verification, key independence, tamper,
//! node binding, mode determination, the 30-day warning, expiry downgrade with
//! a live session, and the `license install` / `license status` CLI.

use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock};

use clap::Parser;
use iroh::SecretKey;
use tempfile::tempdir;

use meshly_core_server::server_config::GroupConfig;
use meshly_core_proto::group::{Credential, GroupId};
use meshly_core_server::license_file::{
    CLOCK_SKEW_SECS, EXPIRY_WARNING_SECS, LICENSE_SCHEMA_VERSION, LicenseError, LicensePayload,
    LicenseState, ServerMode, default_license_path, default_sig_path, load_license_from_disk,
    now_secs, verify_license,
};
use meshly_core_server::policy_model::{Capability, CapabilitySet, Policy, QuotaTable};

use meshly_core_server::cli::{Cli, Command, LicenseAction};
use meshly_core_server::policy::{Action, ClockFn, PolicyEngine};

/// A clock the test moves by hand; the engine reads it on every access.
fn clock_at(start: i64) -> (Arc<AtomicI64>, ClockFn) {
    let now = Arc::new(AtomicI64::new(start));
    let reader = now.clone();
    (now, Arc::new(move || reader.load(Ordering::SeqCst)))
}
use meshly_core_server::registry::ServerState;

/// Fixed clock for payload-only tests (2027-01-15T08:00:00Z).
const NOW: i64 = 1_800_000_000;

/// Throwaway signing key, generated once per test process.
static TEST_KEY: LazyLock<minisign::KeyPair> = LazyLock::new(|| {
    minisign::KeyPair::generate_unencrypted_keypair().expect("generate test key pair")
});

fn test_pubkey() -> String {
    TEST_KEY.pk.to_base64()
}

fn sign(bytes: &[u8]) -> String {
    minisign::sign(None, &TEST_KEY.sk, bytes, None, None)
        .expect("sign")
        .to_string()
}

fn payload(now: i64, mode: ServerMode, caps: CapabilitySet) -> LicensePayload {
    LicensePayload {
        schema_version: LICENSE_SCHEMA_VERSION,
        license_id: "lic-integration".into(),
        subject: "acme".into(),
        plan: "pro".into(),
        mode,
        capabilities: caps,
        quotas: QuotaTable::default(),
        issued_at: now - 60,
        expires_at: now + 365 * 86_400,
        node_ids: Vec::new(),
    }
}

fn pro_caps() -> CapabilitySet {
    [Capability::Metrics, Capability::AuditExport]
        .into_iter()
        .collect()
}

fn sign_payload(p: &LicensePayload) -> (Vec<u8>, String) {
    let bytes = serde_json::to_vec(p).unwrap();
    let sig = sign(&bytes);
    (bytes, sig)
}

/// Verify with the test key and the fixed clock.
fn verify(
    p: &LicensePayload,
    node: Option<iroh::EndpointId>,
) -> Result<LicenseState, LicenseError> {
    let (bytes, sig) = sign_payload(p);
    verify_license(&bytes, &sig, &test_pubkey(), node, NOW)
}

// ---------------------------------------------------------------------
// 1. Fail closed
// ---------------------------------------------------------------------

#[test]
fn no_public_key_fails_closed_even_for_a_valid_signature() {
    let (bytes, sig) = sign_payload(&payload(NOW, ServerMode::Standalone, pro_caps()));
    assert_eq!(
        verify_license(&bytes, &sig, "", None, NOW),
        Err(LicenseError::NoPublicKey)
    );
    assert_eq!(
        verify_license(&bytes, &sig, "  \n ", None, NOW),
        Err(LicenseError::NoPublicKey)
    );

    // A server with no embedded key and no env override must ignore an
    // installed, correctly signed licence rather than trusting it.
    let dir = tempdir().unwrap();
    let path = dir.path().join("license.json");
    std::fs::write(&path, &bytes).unwrap();
    std::fs::write(default_sig_path(&path), &sig).unwrap();
    let state = load_license_from_disk(&path, "", None, NOW);
    assert!(
        matches!(state, LicenseState::Invalid { ref error } if error.contains("public key")),
        "{state:?}"
    );
    assert_eq!(state.snapshot().mode, ServerMode::Standalone);
    assert!(!state.snapshot().capabilities.contains(Capability::Metrics));
}

// ---------------------------------------------------------------------
// 2. The release key is not a licence key
// ---------------------------------------------------------------------

#[test]
fn update_release_key_cannot_authorise_a_licence() {
    let (bytes, sig) = sign_payload(&payload(NOW, ServerMode::Standalone, pro_caps()));
    assert!(matches!(
        verify_license(
            &bytes,
            &sig,
            meshly_core_update::MINISIGN_PUBLIC_KEY,
            None,
            NOW
        ),
        Err(LicenseError::UnknownKeyId(_))
    ));
    // Signing with the licence key does not make the document a valid
    // *release* manifest either; the constants are distinct.
    assert_ne!(
        meshly_core_server::license_file::LICENSE_PUBLIC_KEY,
        meshly_core_update::MINISIGN_PUBLIC_KEY
    );
}

// ---------------------------------------------------------------------
// 3. Tampering
// ---------------------------------------------------------------------

#[test]
fn tampered_payloads_and_signatures_are_rejected() {
    let (bytes, sig) = sign_payload(&payload(NOW, ServerMode::Managed, pro_caps()));

    let mut bit_flip = bytes.clone();
    let idx = bit_flip.len() / 2;
    bit_flip[idx] ^= 0x01;
    assert_eq!(
        verify_license(&bit_flip, &sig, &test_pubkey(), None, NOW),
        Err(LicenseError::SignatureMismatch)
    );

    let mut extended = bytes.clone();
    extended.extend_from_slice(b" ");
    assert_eq!(
        verify_license(&extended, &sig, &test_pubkey(), None, NOW),
        Err(LicenseError::SignatureMismatch)
    );

    let truncated = &sig[..sig.len() / 2];
    assert!(matches!(
        verify_license(&bytes, truncated, &test_pubkey(), None, NOW),
        Err(LicenseError::InvalidSignature(_))
    ));
}

// ---------------------------------------------------------------------
// 4. Node binding
// ---------------------------------------------------------------------

#[test]
fn node_binding_accepts_the_right_server_and_rejects_others() {
    let this = SecretKey::generate().public();
    let other = SecretKey::generate().public();

    // Not bound: any server may install it.
    assert!(matches!(
        verify(
            &payload(NOW, ServerMode::Standalone, pro_caps()),
            Some(this)
        ),
        Ok(LicenseState::Valid { .. })
    ));

    // Bound to this server.
    let mut bound = payload(NOW, ServerMode::Standalone, pro_caps());
    bound.node_ids = vec![meshly_core_proto::canonical_node_id(&this)];
    assert!(matches!(
        verify(&bound, Some(this)),
        Ok(LicenseState::Valid { .. })
    ));

    // Bound to a different server.
    let mut wrong = payload(NOW, ServerMode::Standalone, pro_caps());
    wrong.node_ids = vec![meshly_core_proto::canonical_node_id(&other)];
    match verify(&wrong, Some(this)) {
        Err(LicenseError::NodeNotBound { node_id }) => {
            assert_eq!(node_id, meshly_core_proto::canonical_node_id(&this));
        }
        other => panic!("expected NodeNotBound, got {other:?}"),
    }
}

// ---------------------------------------------------------------------
// 5. Mode determination
// ---------------------------------------------------------------------

#[test]
fn mode_comes_only_from_a_valid_license_payload() {
    // No licence, no mode: Free standalone.
    let none = PolicyEngine::from_local(Policy::default_free());
    assert_eq!(none.effective_mode(), ServerMode::Standalone);
    assert_eq!(
        none.current().source,
        meshly_core_server::policy_model::PolicySource::Local
    );

    // Standalone payload: metrics/audit granted, remote admin not.
    let standalone = verify(&payload(NOW, ServerMode::Standalone, pro_caps()), None).unwrap();
    let (_, clock) = clock_at(NOW);
    let engine = PolicyEngine::with_clock(Policy::default_free(), standalone, clock);
    assert_eq!(engine.effective_mode(), ServerMode::Standalone);
    let snap = engine.license_snapshot();
    assert_eq!(snap.state, "valid");
    assert_eq!(snap.plan, "pro");
    assert!(snap.capabilities.contains(Capability::Metrics));
    assert!(!snap.capabilities.contains(Capability::AdminRemote));

    // Managed payload with admin-remote: managed mode.
    let managed_caps: CapabilitySet = [Capability::Metrics, Capability::AdminRemote]
        .into_iter()
        .collect();
    let managed = verify(
        &payload(NOW, ServerMode::Managed, managed_caps.clone()),
        None,
    )
    .unwrap();
    let (_, clock) = clock_at(NOW);
    let engine = PolicyEngine::with_clock(Policy::default_free(), managed, clock);
    assert_eq!(engine.effective_mode(), ServerMode::Managed);
    let node = SecretKey::generate().public();
    let caps = engine.session_caps();
    let group_id = GroupId::new("g1:test");
    assert!(
        engine
            .authorize(Action::Capability {
                node,
                group_id: &group_id,
                caps: &caps,
                capability: Capability::AdminRemote,
            })
            .is_allow()
    );

    // Managed *mode* alone never grants admin-remote: the payload must list it.
    let managed_no_admin = payload(NOW, ServerMode::Managed, pro_caps());
    let (_, clock) = clock_at(NOW);
    let engine = PolicyEngine::with_clock(
        Policy::default_free(),
        verify(&managed_no_admin, None).unwrap(),
        clock,
    );
    assert_eq!(engine.effective_mode(), ServerMode::Managed);
    assert!(
        engine
            .authorize(Action::Capability {
                node,
                group_id: &group_id,
                caps: &caps,
                capability: Capability::AdminRemote,
            })
            .is_deny()
    );

    // Expired managed licence: mode falls back to standalone.
    let mut expiring = payload(NOW, ServerMode::Managed, managed_caps);
    expiring.expires_at = NOW;
    let (_, clock) = clock_at(NOW);
    let engine = PolicyEngine::with_clock(
        Policy::default_free(),
        verify(&expiring, None).unwrap(),
        clock,
    );
    assert!(matches!(
        engine.license_state(),
        LicenseState::Expired { .. }
    ));
    assert_eq!(engine.effective_mode(), ServerMode::Standalone);
}

trait DecisionExt {
    fn is_allow(&self) -> bool;
    fn is_deny(&self) -> bool;
}

impl DecisionExt for meshly_core_server::policy_model::Decision {
    fn is_allow(&self) -> bool {
        matches!(self, meshly_core_server::policy_model::Decision::Allow)
    }
    fn is_deny(&self) -> bool {
        matches!(self, meshly_core_server::policy_model::Decision::Deny(_))
    }
}

// ---------------------------------------------------------------------
// 6. 30-day warning
// ---------------------------------------------------------------------

#[test]
fn warning_starts_exactly_thirty_days_before_expiry() {
    let now = now_secs();
    let mut p = payload(now, ServerMode::Standalone, pro_caps());
    p.expires_at = now + EXPIRY_WARNING_SECS + 1;
    let state = verify_license(
        &serde_json::to_vec(&p).unwrap(),
        &sign(&serde_json::to_vec(&p).unwrap()),
        &test_pubkey(),
        None,
        now,
    )
    .unwrap();
    assert_eq!(state.snapshot().state, "valid");
    assert_eq!(state.snapshot().warning, None);

    p.expires_at = now + EXPIRY_WARNING_SECS;
    let state = verify_license(
        &serde_json::to_vec(&p).unwrap(),
        &sign(&serde_json::to_vec(&p).unwrap()),
        &test_pubkey(),
        None,
        now,
    )
    .unwrap();
    let snap = state.snapshot();
    assert_eq!(snap.state, "expiring_soon");
    assert_eq!(snap.days_remaining, Some(30));
    assert!(snap.warning.unwrap().contains("30 days"));

    // The server downgrade path is the same classification.
    assert_eq!(state.reclassify_at(now), state);
}

// ---------------------------------------------------------------------
// 7. Expiry downgrade with a live session
// ---------------------------------------------------------------------

#[test]
fn expiry_downgrades_new_sessions_but_keeps_existing_ones() {
    let now = 3_000_000;
    let mut p = payload(now, ServerMode::Managed, pro_caps());
    p.expires_at = now + 10;
    let (clock, clock_fn) = clock_at(now);
    let state = LicenseState::Valid {
        payload: p,
        remaining_secs: 10,
    };
    let engine = PolicyEngine::with_clock(Policy::default_free(), state, clock_fn);

    let group = GroupConfig {
        name: "default".into(),
        password: None,
        group_token: Some("license-test-token".into()),
    };
    let state = ServerState::new(
        &[group],
        &meshly_core_server::server_config::GroupsPolicyConfig::default(),
        &[],
    );
    let consumer = SecretKey::generate().public();
    let group = state
        .accept_session(
            &Credential::new("license-test-token"),
            consumer,
            "consumer".into(),
            engine.session_caps(),
            &engine,
        )
        .expect("session accepted while licensed");
    assert!(engine.session_caps().contains(Capability::Metrics));

    // The licence lapses while the session is live. No monitor tick: the
    // clock alone downgrades the very next read.
    clock.store(now + 11, Ordering::SeqCst);
    assert_eq!(engine.license_snapshot().state, "expired");
    assert!(!engine.current().capabilities.contains(Capability::Metrics));

    // The existing session is untouched...
    assert_eq!(state.session_count(), 1);
    assert!(
        state
            .group_by_scope_key(group.id.as_str())
            .is_some_and(|g| g.sessions.contains_key(&consumer))
    );
    // ...and may still use the core data plane.
    let caps = engine.session_caps();
    assert_eq!(
        engine.authorize(Action::Capability {
            node: consumer,
            group_id: &group.id,
            caps: &caps,
            capability: Capability::Mesh,
        }),
        meshly_core_server::policy_model::Decision::Allow
    );
    // ...but licensed-only capabilities are no longer granted.
    assert_eq!(
        engine.authorize(Action::Capability {
            node: consumer,
            group_id: &group.id,
            caps: &caps,
            capability: Capability::Metrics,
        }),
        meshly_core_server::policy_model::Decision::Deny(
            meshly_core_server::policy_model::DenyReason::NotLicensed
        )
    );
}

// ---------------------------------------------------------------------
// 8. CLI: license install / license status
// ---------------------------------------------------------------------

fn cli_config(dir: &std::path::Path, license_path: &std::path::Path) -> std::path::PathBuf {
    let config = dir.join("server.toml");
    std::fs::write(
        &config,
        format!(
            r#"
[common]
identity_path = "{}"

[[group]]
name = "default"
group_token = "license-cli-token"

[license]
path = "{}"
"#,
            dir.join("identity.key").display(),
            license_path.display(),
        ),
    )
    .unwrap();
    config
}

fn run_cli_with_pubkey(
    config: &std::path::Path,
    args: &[&str],
    pubkey: &str,
) -> std::process::Output {
    ProcessCommand::new(env!("CARGO_BIN_EXE_meshly-core-server"))
        .arg("--config")
        .arg(config)
        .args(args)
        .env("MESHLY_LICENSE_PUBKEY", pubkey)
        .env_remove("MESHLY_UPDATE_PUBKEY")
        .output()
        .expect("run meshly-core-server")
}

fn run_cli(config: &std::path::Path, args: &[&str]) -> std::process::Output {
    run_cli_with_pubkey(config, args, &test_pubkey())
}

#[test]
fn cli_installs_and_reports_a_license() {
    let dir = tempdir().unwrap();
    let license_path = dir.path().join("installed").join("license.json");
    let config = cli_config(dir.path(), &license_path);

    let p = payload(now_secs(), ServerMode::Standalone, pro_caps());
    let (bytes, sig) = sign_payload(&p);
    let src = dir.path().join("license.json");
    std::fs::write(&src, &bytes).unwrap();
    std::fs::write(default_sig_path(&src), &sig).unwrap();

    let out = run_cli(
        &config,
        &[
            "license",
            "install",
            src.to_str().unwrap(),
            "--signature",
            default_sig_path(&src).to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(license_path.exists());
    assert!(default_sig_path(&license_path).exists());
    // stdout is pure JSON: no tracing lines may precede the document.
    let install_json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("pure JSON stdout on install");
    assert_eq!(install_json["license"]["state"], "valid");

    let out = run_cli(&config, &["license", "status"]);
    assert!(out.status.success());
    let status_json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("pure JSON stdout on status");
    assert_eq!(status_json["license"]["state"], "valid");
    assert_eq!(status_json["license"]["plan"], "pro");
    assert_eq!(status_json["license"]["mode"], "standalone");
    // `--license-path` alias overrides the configured destination.
    let other_path = dir.path().join("explicit").join("license.json");
    std::fs::copy(&license_path, &other_path).ok();
    let out = run_cli(
        &config,
        &[
            "license",
            "status",
            "--license-path",
            other_path.to_str().unwrap(),
        ],
    );
    assert!(out.status.success());

    // A bad signature leaves the installed licence untouched.
    let mut tampered = bytes.clone();
    tampered[10] ^= 0x01;
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, tampered).unwrap();
    std::fs::write(default_sig_path(&bad), &sig).unwrap();
    let out = run_cli(
        &config,
        &[
            "license",
            "install",
            bad.to_str().unwrap(),
            "--sig",
            default_sig_path(&bad).to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&license_path).unwrap(), bytes);

    // With no file, `status` reports `none`, not an error.
    let empty = tempdir().unwrap();
    let empty_config = cli_config(empty.path(), &empty.path().join("license.json"));
    let out = run_cli(&empty_config, &["license", "status"]);
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["license"]["state"], "none");
}

#[test]
fn cli_env_list_accepts_a_retiring_key_and_rejects_it_when_removed() {
    let dir = tempdir().unwrap();
    let license_path = dir.path().join("retiring-installed").join("license.json");
    let config = cli_config(dir.path(), &license_path);

    let retiring = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let (bytes, _) = sign_payload(&payload(now_secs(), ServerMode::Standalone, pro_caps()));
    let sig = minisign::sign(None, &retiring.sk, &bytes[..], None, None)
        .unwrap()
        .to_string();
    let src = dir.path().join("retiring.json");
    std::fs::write(&src, &bytes).unwrap();
    std::fs::write(default_sig_path(&src), &sig).unwrap();

    let list = format!("{},{}", test_pubkey(), retiring.pk.to_base64());
    let out = run_cli_with_pubkey(
        &config,
        &[
            "license",
            "install",
            src.to_str().unwrap(),
            "--signature",
            default_sig_path(&src).to_str().unwrap(),
        ],
        &list,
    );
    assert!(
        out.status.success(),
        "retiring-key install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_cli_with_pubkey(&config, &["license", "status"], &list);
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["license"]["state"], "valid");

    // Removing the retiring key from the trusted set fails closed with an
    // explicit unknown key id instead of trying another key.
    let out = run_cli_with_pubkey(&config, &["license", "status"], &test_pubkey());
    assert_eq!(out.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["license"]["state"], "invalid");
    assert!(
        json["license"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("unknown key id")),
        "{json}"
    );
}

#[test]
fn cli_rejects_a_license_signed_by_another_key() {
    let dir = tempdir().unwrap();
    let license_path = dir.path().join("license.json");
    let config = cli_config(dir.path(), &license_path);

    let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let (bytes, _) = sign_payload(&payload(now_secs(), ServerMode::Standalone, pro_caps()));
    let sig = minisign::sign(None, &other.sk, &bytes[..], None, None)
        .unwrap()
        .to_string();
    let src = dir.path().join("incoming").join("license.json");
    std::fs::create_dir_all(src.parent().unwrap()).unwrap();
    std::fs::write(&src, &bytes).unwrap();
    std::fs::write(default_sig_path(&src), sig).unwrap();

    let out = run_cli(
        &config,
        &[
            "license",
            "install",
            src.to_str().unwrap(),
            "--signature",
            default_sig_path(&src).to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    assert!(!license_path.exists(), "nothing may be written");
}

#[test]
fn cli_status_exits_nonzero_for_expired_and_invalid_licenses() {
    let dir = tempdir().unwrap();
    let license_path = dir.path().join("license.json");
    let config = cli_config(dir.path(), &license_path);
    let now = now_secs();

    // Structurally valid signature, but already expired.
    let mut p = payload(now, ServerMode::Standalone, pro_caps());
    p.issued_at = now - 10 * 86_400;
    p.expires_at = now - 86_400;
    let (bytes, sig) = sign_payload(&p);
    std::fs::write(&license_path, &bytes).unwrap();
    std::fs::write(default_sig_path(&license_path), sig).unwrap();

    let out = run_cli(&config, &["license", "status"]);
    assert_eq!(out.status.code(), Some(1), "expired must exit 1");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["license"]["state"], "expired");
    assert_eq!(json["license"]["mode"], "standalone");
    assert!(json["license"].get("days_remaining").is_none());

    // Corrupt payload/signature pair: `invalid`, also exit 1.
    std::fs::write(&license_path, b"{}").unwrap();
    std::fs::write(default_sig_path(&license_path), b"garbage").unwrap();
    let out = run_cli(&config, &["license", "status"]);
    assert_eq!(out.status.code(), Some(1), "invalid must exit 1");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["license"]["state"], "invalid");

    // Absent licence: exit 0.
    std::fs::remove_file(&license_path).unwrap();
    let out = run_cli(&config, &["license", "status"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["license"]["state"],
        "none"
    );
}

#[test]
fn cli_status_needs_no_config_and_creates_no_identity() {
    let dir = tempdir().unwrap();
    let license_path = dir.path().join("license.json");
    let p = payload(now_secs(), ServerMode::Standalone, pro_caps());
    let (bytes, sig) = sign_payload(&p);
    std::fs::write(&license_path, &bytes).unwrap();
    std::fs::write(default_sig_path(&license_path), sig).unwrap();

    // No `server.toml` in cwd, no `-c`, fresh HOME: status must still work,
    // and it must not generate `identity.key` anywhere.
    let out = ProcessCommand::new(env!("CARGO_BIN_EXE_meshly-core-server"))
        .args([
            "license",
            "status",
            "--path",
            license_path.to_str().unwrap(),
        ])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        // Keep `dirs` predictable on Linux too (see discovery_cli.rs).
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        // `dirs` ignores HOME on Windows (known-folder API).
        .env("MESHLY_CONFIG_DIR", dir.path().join(".config"))
        .env("MESHLY_LICENSE_PUBKEY", test_pubkey())
        .output()
        .expect("run meshly-core-server");
    assert!(
        out.status.success(),
        "status without config failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["license"]["state"], "valid");
    assert_eq!(json["license"]["node_bound"], false);

    let identity_keys: Vec<_> = walk(&dir.path().to_path_buf())
        .into_iter()
        .filter(|p| p.file_name().is_some_and(|n| n == "identity.key"))
        .collect();
    assert!(
        identity_keys.is_empty(),
        "license status must not create an identity key: {identity_keys:?}"
    );
}

fn walk(dir: &PathBuf) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

#[test]
fn cli_parses_license_alongside_version_and_update_flags() {
    // `--version` with no tag still prints the binary version.
    let cli = Cli::try_parse_from(["meshly-core-server", "--version"]).unwrap();
    assert_eq!(cli.version.as_deref(), Some(""));
    assert!(cli.command.is_none());

    // The update path still owns `--version <TAG>`.
    let cli = Cli::try_parse_from([
        "meshly-core-server",
        "--update",
        "--version",
        "v0.2.0",
        "--dry-run",
    ])
    .unwrap();
    assert!(cli.update);
    assert!(cli.dry_run);
    assert_eq!(cli.version.as_deref(), Some("v0.2.0"));
    assert!(cli.command.is_none());

    // `license` subcommands parse with both aliases and a global `-c`.
    let cli = Cli::try_parse_from([
        "meshly-core-server",
        "license",
        "install",
        "license.json",
        "--sig",
        "license.json.minisig",
        "--license-path",
        "/tmp/installed.json",
    ])
    .unwrap();
    match cli.command {
        Some(Command::License {
            action:
                LicenseAction::Install {
                    payload,
                    signature,
                    path,
                },
        }) => {
            assert_eq!(payload, PathBuf::from("license.json"));
            assert_eq!(signature, Some(PathBuf::from("license.json.minisig")));
            assert_eq!(path, Some(PathBuf::from("/tmp/installed.json")));
        }
        other => panic!("unexpected parse: {other:?}"),
    }

    let cli = Cli::try_parse_from([
        "meshly-core-server",
        "license",
        "status",
        "--license-path",
        "/tmp/license.json",
        "--config",
        "other.toml",
    ])
    .unwrap();
    assert_eq!(cli.config, PathBuf::from("other.toml"));
    match cli.command {
        Some(Command::License {
            action: LicenseAction::Status { path },
        }) => assert_eq!(path, Some(PathBuf::from("/tmp/license.json"))),
        other => panic!("unexpected parse: {other:?}"),
    }
}

#[test]
fn default_license_path_is_conventional() {
    let path = default_license_path().expect("config dir");
    assert!(path.ends_with("meshly-core/license.json"));
    assert!(now_secs() > 1_700_000_000);
    assert_eq!(CLOCK_SKEW_SECS, 300);
}
