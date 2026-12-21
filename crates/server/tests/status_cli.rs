//! `status` integration tests.
//!
//! Three surfaces: the parse tree, the offline document (`--offline`, the old
//! `--status`), and the live read over a real local admin socket. The live
//! case drives the same `AdminServer` the binary links, so nothing here
//! duplicates production code.

use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

use clap::Parser;
#[cfg(unix)]
use meshly_core_server::server_config::{GroupConfig, GroupsPolicyConfig};
#[cfg(unix)]
use meshly_core_server::license_file::LicenseState;
#[cfg(unix)]
use meshly_core_server::policy_model::Policy;
#[cfg(unix)]
use meshly_core_server::admin::AdminServer;
use meshly_core_server::cli::{Cli, Command};
#[cfg(unix)]
use meshly_core_server::policy::PolicyEngine;
#[cfg(unix)]
use meshly_core_server::registry::ServerState;
#[cfg(unix)]
use meshly_core_server::store::StateStore;
#[cfg(unix)]
use meshly_core_server::{audit, status};
use serde_json::Value;
use tempfile::tempdir;
#[cfg(unix)]
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

/// A config a bare `status --offline` can resolve: one static group and an
/// identity inside the temp dir, so the run touches nothing outside it.
fn offline_config(dir: &Path) -> PathBuf {
    let config = dir.join("server.toml");
    std::fs::write(
        &config,
        format!(
            r#"
[common]
identity_path = "{}"

[[group]]
name = "static"
group_token = "status-cli-token"
"#,
            dir.join("identity.key").display(),
        ),
    )
    .unwrap();
    config
}

/// Run the binary from `cwd` with an isolated `HOME` (the default licence path
/// lives under it, and a stray real licence must not change the result).
fn run_binary(cwd: &Path, args: &[&str]) -> std::process::Output {
    ProcessCommand::new(env!("CARGO_BIN_EXE_meshly-core-server"))
        .current_dir(cwd)
        .env("HOME", cwd)
        // Keep `dirs` predictable on Linux too (see discovery_cli.rs).
        .env("XDG_CONFIG_HOME", cwd.join(".config"))
        // `dirs` ignores HOME on Windows (known-folder API).
        .env("MESHLY_CONFIG_DIR", cwd.join(".config"))
        .env_remove("MESHLY_LICENSE_PUBKEY")
        .args(args)
        .output()
        .expect("run meshly-core-server")
}

/// As [`run_binary`], for a test that already sits inside a Tokio runtime.
#[cfg(unix)]
async fn run_binary_async(cwd: PathBuf, args: Vec<&str>) -> std::process::Output {
    let args: Vec<String> = args.into_iter().map(str::to_string).collect();
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_binary(&cwd, &refs)
    })
    .await
    .expect("join status task")
}

#[cfg(unix)]
fn test_state() -> Arc<ServerState> {
    ServerState::new(
        &[GroupConfig {
            name: "static".into(),
            password: None,
            group_token: Some("status-cli-token".into()),
        }],
        &GroupsPolicyConfig::default(),
        &[],
    )
}

/// The production admin router over a state with no sessions.
#[cfg(unix)]
fn admin_server(state: Arc<ServerState>, state_dir: &Path) -> Arc<AdminServer> {
    AdminServer::new(
        iroh::SecretKey::generate().public(),
        state,
        PolicyEngine::new_with_explicit_caps(Policy::default_free(), LicenseState::None, false),
        audit::AuditLog::new(),
        Arc::new(StateStore::new(state_dir)),
        None,
        Vec::new(),
        None,
    )
}

// ---------------------------------------------------------------------
// 1. Parsing
// ---------------------------------------------------------------------

#[test]
fn parses_status_offline() {
    let cli = Cli::try_parse_from(["meshly-core-server", "status", "--offline"]).unwrap();
    let Some(Command::Status(args)) = cli.command else {
        panic!("expected the status subcommand");
    };
    assert!(args.offline);
    assert!(!args.compact);
    assert!(args.socket.is_none());
    assert!(args.url.is_none());

    let cli = Cli::try_parse_from([
        "meshly-core-server",
        "status",
        "--socket",
        "/tmp/admin.sock",
        "--compact",
    ])
    .unwrap();
    let Some(Command::Status(args)) = cli.command else {
        panic!("expected the status subcommand");
    };
    assert!(!args.offline);
    assert!(args.compact);
    assert_eq!(args.socket.as_deref(), Some(Path::new("/tmp/admin.sock")));
}

// ---------------------------------------------------------------------
// 2. Offline: the resolved-config document
// ---------------------------------------------------------------------

#[test]
fn offline_document_reports_the_resolved_config() {
    let dir = tempdir().unwrap();
    let config = offline_config(dir.path());
    let config = config.to_str().unwrap();

    let out = run_binary(dir.path(), &["-c", config, "status", "--offline"]);
    assert!(
        out.status.success(),
        "status --offline failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Pure JSON on stdout: no tracing line may precede the document.
    let json: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    assert_eq!(json["source"], "offline");
    assert_eq!(json["schema"], 1);
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["session_count"], 0);
    assert_eq!(json["pid"], Value::Null);
    assert_eq!(json["started_at_ms"], Value::Null);
    assert_eq!(json["uptime_secs"], 0);
    assert_eq!(json["healthy"], true);
    assert!(json["node_id"].is_string());
    assert!(json["license"].is_object());

    // `--compact` is the same document on one line.
    let out = run_binary(
        dir.path(),
        &["-c", config, "status", "--offline", "--compact"],
    );
    assert!(out.status.success());
    let compact: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    assert_eq!(compact["source"], "offline");
    assert_eq!(
        out.stdout.iter().filter(|byte| **byte == b'\n').count(),
        1,
        "--compact must print one line"
    );
}

fn offline_config_with_state_dir(dir: &Path, state_dir: &Path) -> PathBuf {
    let config = dir.join("server.toml");
    std::fs::write(
        &config,
        format!(
            r#"
[common]
identity_path = "{}"

[admin]
state_dir = "{}"

[[group]]
name = "static"
group_token = "status-cli-token"
"#,
            dir.join("identity.key").display(),
            state_dir.display(),
        ),
    )
    .unwrap();
    config
}

fn write_state_snapshot_policy(state_dir: &Path, rev: u64) {
    use meshly_core_server::admin_contract::AdminPolicyBundle;
    use meshly_core_server::policy_model::Policy;
    use meshly_core_server::store::{StateSnapshot, StateStore, STATE_SCHEMA_VERSION};

    std::fs::create_dir_all(state_dir).unwrap();
    let mut policy = Policy::default_free();
    policy.rev = rev;
    let snapshot = StateSnapshot {
        schema_version: STATE_SCHEMA_VERSION,
        bundle: Some(AdminPolicyBundle {
            policy,
            publish_allowlist: None,
            revoked_jtis: Vec::new(),
        }),
        revocations: Vec::new(),
    };
    StateStore::new(state_dir).save(&snapshot).unwrap();
}

#[test]
fn offline_status_migrates_legacy_files_and_applies_persisted_bundle() {
    use meshly_core_server::admin_contract::{
        AdminPolicyBundle, RevocationKind, RevokedJtiEntry,
    };
    use meshly_core_server::policy_model::Policy;
    use meshly_core_server::store::StateStore;

    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let config = offline_config_with_state_dir(dir.path(), &state_dir);
    let now = meshly_core_server::admin_contract::now_secs();

    let mut policy = Policy::default_free();
    policy.rev = 5;
    let bundle = AdminPolicyBundle {
        policy,
        publish_allowlist: None,
        revoked_jtis: vec![RevokedJtiEntry {
            jti: "bundle-jti".into(),
            expires_at: (now + 3600) as u64,
        }],
    };
    std::fs::write(
        state_dir.join("policy.json"),
        serde_json::to_vec(&bundle).unwrap(),
    )
    .unwrap();
    let legacy_revocations = serde_json::json!({
        "entries": [{
            "kind": "token",
            "target": "legacy-token",
            "reason": "old",
            "expires_at": now + 3600,
            "revoked_at": now
        }]
    });
    std::fs::write(
        state_dir.join("revocations.json"),
        serde_json::to_vec(&legacy_revocations).unwrap(),
    )
    .unwrap();

    let out = run_binary(
        dir.path(),
        &["-c", config.to_str().unwrap(), "status", "--offline"],
    );
    assert!(
        out.status.success(),
        "status --offline failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    assert_eq!(json["policy"]["rev"], 5);

    let snapshot = StateStore::new(&state_dir).load().unwrap().unwrap();
    assert_eq!(snapshot.bundle.as_ref().unwrap().policy.rev, 5);
    assert!(snapshot.revocations.iter().any(|entry| {
        entry.kind == RevocationKind::Credential && entry.target == "legacy-token"
    }));
    assert!(snapshot.revocations.iter().any(|entry| {
        entry.kind == RevocationKind::Jti && entry.target == "bundle-jti"
    }));
    assert!(!state_dir.join("policy.json").exists());
    assert!(!state_dir.join("revocations.json").exists());
    assert!(state_dir.join("policy.json.bak").exists());
    assert!(state_dir.join("revocations.json.bak").exists());
}

#[test]
fn offline_status_reads_snapshot_and_corrupt_snapshot_fails_closed() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    write_state_snapshot_policy(&state_dir, 7);
    // A stale/corrupt legacy file is ignored once state.json is authoritative.
    std::fs::write(state_dir.join("policy.json"), b"{ corrupt").unwrap();
    let config = offline_config_with_state_dir(dir.path(), &state_dir);

    let out = run_binary(
        dir.path(),
        &["-c", config.to_str().unwrap(), "status", "--offline"],
    );
    assert!(
        out.status.success(),
        "status --offline failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    assert_eq!(json["policy"]["rev"], 7);
    assert!(state_dir.join("policy.json").exists());

    std::fs::write(state_dir.join("state.json"), b"{ corrupt").unwrap();
    let out = run_binary(
        dir.path(),
        &["-c", config.to_str().unwrap(), "status", "--offline"],
    );
    assert!(
        !out.status.success(),
        "a corrupt state.json must fail closed in --offline"
    );
    assert!(out.stdout.is_empty(), "no document on failed restore");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("parse") || stderr.contains("repair or remove"),
        "recovery guidance missing: {stderr}"
    );
}

// ---------------------------------------------------------------------
// 3. Live: the admin socket, and an unreachable one
// ---------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn missing_socket_is_unreachable() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("absent.sock");

    let out = run_binary(
        dir.path(),
        &["status", "--socket", socket.to_str().unwrap()],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "no document must be printed when the target is unreachable"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--offline"),
        "the hint must point at --offline: {stderr}"
    );
}

/// A remote read is signature-only; asking for one without the signing flags
/// is a usage error (64), not a degraded server (1) or an unreachable one (3).
#[test]
fn remote_url_needs_the_signing_flags() {
    let dir = tempdir().unwrap();
    // Nothing listens on port 9: the check must fire before any connection.
    let url = "http://127.0.0.1:9";

    let out = run_binary(dir.path(), &["status", "--url", url]);
    assert_eq!(
        out.status.code(),
        Some(64),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "a usage error must not print a document"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.lines().count(), 1, "one line of hint: {stderr}");
    assert!(
        stderr.contains("--signing-key") && stderr.contains("--server-id"),
        "the hint must name both flags: {stderr}"
    );

    // Half the pair is still a usage error.
    for extra in [
        &["--signing-key", "11"][..],
        &["--server-id", "22"][..],
    ] {
        let mut args = vec!["status", "--url", url];
        args.extend_from_slice(extra);
        let out = run_binary(dir.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(64),
            "args {extra:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn live_document_comes_from_the_admin_socket() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    let state = test_state();
    let server = admin_server(state.clone(), &dir.path().join("state"));

    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task_socket = socket.clone();
    tokio::spawn(async move {
        let _ = server.spawn_local_socket(task_socket, task_cancel).await;
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let socket_arg = socket.to_string_lossy().into_owned();
    let out = run_binary_async(
        dir.path().to_path_buf(),
        vec!["status", "--socket", &socket_arg],
    )
    .await;
    assert!(
        out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    assert_eq!(json["source"], "live");
    assert_eq!(json["schema"], 1);
    assert_eq!(json["mode"], "standalone");
    assert_eq!(json["session_count"], 0);
    assert!(json["pid"].as_u64().is_some());
    assert!(json["node_id"].is_string());
    assert_eq!(json["healthy"], true);
    // Live-only fields the offline document never carries.
    assert!(json["supported_capabilities"].is_array());
    assert!(json["audit_latest_seq"].is_u64());

    // `--compact` re-emits the same document on exactly one line.
    let out = run_binary_async(
        dir.path().to_path_buf(),
        vec!["status", "--socket", &socket_arg, "--compact"],
    )
    .await;
    assert!(
        out.status.success(),
        "status --compact failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout.iter().filter(|byte| **byte == b'\n').count(),
        1,
        "--compact must print one line"
    );
    let compact: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    for key in ["source", "schema", "mode", "session_count", "pid", "node_id"] {
        assert_eq!(compact[key], json[key], "--compact changed {key}");
    }

    // The offline shape and the live shape share one schema version.
    let offline = status::build(
        &state,
        "node",
        None,
        &PolicyEngine::new_with_explicit_caps(Policy::default_free(), LicenseState::None, false),
        &audit::AuditLog::new(),
        &status::RuntimeInfo::offline(),
    );
    for key in ["schema", "version", "healthy", "generated_at_ms"] {
        assert!(offline.get(key).is_some(), "offline document lacks {key}");
    }

    cancel.cancel();
}

// ---------------------------------------------------------------------
// 4. A live body: verbatim by default, one line with `--compact`
// ---------------------------------------------------------------------

/// Serve one canned HTTP response on a loopback port and return its address.
fn serve_once(body: &'static str) -> std::net::SocketAddr {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        // Drain the request head so the client's write completes.
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
    });
    addr
}

/// A pretty body is passed through verbatim, re-emitted on one line with
/// `--compact`, and a body that is not JSON is never reformatted.
#[test]
fn compact_applies_to_a_live_body() {
    let dir = tempdir().unwrap();
    let key = "1111111111111111111111111111111111111111111111111111111111111111";
    let server_id = "2222222222222222222222222222222222222222222222222222222222222222";
    let pretty = "{\n  \"source\": \"live\",\n  \"pid\": 7\n}";

    let status = |addr: std::net::SocketAddr, compact: bool| {
        let url = format!("http://{addr}");
        let mut args = vec![
            "status".to_string(),
            "--url".to_string(),
            url,
            "--signing-key".to_string(),
            key.to_string(),
            "--server-id".to_string(),
            server_id.to_string(),
        ];
        if compact {
            args.push("--compact".into());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_binary(dir.path(), &refs)
    };

    let out = status(serve_once(pretty), false);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{pretty}\n"),
        "without --compact the body must be printed verbatim"
    );

    let out = status(serve_once(pretty), true);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.lines().count(), 1, "--compact must print one line");
    let value: Value = serde_json::from_str(text.trim_end()).expect("pure JSON stdout");
    assert_eq!(value["source"], "live");
    assert_eq!(value["pid"], 7);

    let out = status(serve_once("not json at all"), true);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "not json at all\n",
        "a non-JSON body must fall back to verbatim output"
    );
}
