//! `status` subcommand wiring: JSON shape, exit codes, and the deprecated
//! `run --status` forwarder.
//!
//! Everything here is offline: the "server" is a freshly generated NodeID that
//! nothing answers on, and the other cases never boot the engine, so no test
//! needs a live control plane.

#![cfg(feature = "cli")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use meshly_core_client::status::{
    ClientState, ControlState, ControlStatus, RuntimeSnapshot, state_file_path,
};

const BIN: &str = env!("CARGO_BIN_EXE_meshly-core-client");

fn temp_home() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

fn cli(args: &[&str], home: &Path) -> Output {
    Command::new(BIN)
        .args(args)
        .env("HOME", home)
        // Keep `dirs` predictable on Linux too.
        .env("XDG_CONFIG_HOME", home.join(".config"))
        // `dirs` ignores HOME on Windows (known-folder API), so the config
        // dir override is what actually isolates the run there.
        .env("MESHLY_CONFIG_DIR", home.join(".config"))
        // A developer's real credential must not change these outcomes.
        .env_remove("MESHLY_AUTH_TOKEN")
        .output()
        .expect("run meshly-core-client")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Generate a real NodeID with the `id` helper, so the config passes parsing
/// and the engine fails to *reach* the server rather than to understand it.
fn fresh_node_id(home: &Path) -> String {
    let identity = home.join("server-identity.key");
    let out = Command::new(BIN)
        .args(["id", "--quiet", "--identity"])
        .arg(&identity)
        .output()
        .expect("run meshly-core-client id");
    assert!(out.status.success(), "{}", stderr(&out));
    String::from_utf8(out.stdout)
        .expect("stdout is utf-8")
        .trim()
        .to_string()
}

/// A valid config that requires no control session, pointed at a NodeID
/// nothing is listening on.
fn direct_config(home: &Path) -> PathBuf {
    let config = home.join("direct.toml");
    let identity = home.join("direct-identity.key");
    let identity = identity.display().to_string().replace('\\', "\\\\");
    let body = format!(
        "server_node_id = \"{}\"\n\n\
         [common]\n\
         identity_path = \"{}\"\n\n\
         [[consume]]\n\
         name = \"probe\"\n\
         local_bind = \"127.0.0.1:0\"\n\
         shared_secret = \"service-secret\"\n",
        fresh_node_id(home),
        identity,
    );
    std::fs::write(&config, body).expect("write direct.toml");
    config
}

/// A valid, filled-in config pointed at a NodeID nothing is listening on.
fn unreachable_config(home: &Path) -> PathBuf {
    let config = home.join("client.toml");
    let identity = home.join("client-identity.key");
    // Windows paths need their backslashes escaped inside a TOML string.
    let identity = identity.display().to_string().replace('\\', "\\\\");
    let body = format!(
        "server_node_id = \"{}\"\n\n\
         [common]\n\
         identity_path = \"{}\"\n\n\
         [[join]]\n\
         name = \"offline\"\n\
         password = \"offline-test-password\"\n\n\
         [[consume]]\n\
         name = \"probe\"\n\
         local_bind = \"127.0.0.1:0\"\n",
        fresh_node_id(home),
        identity,
    );
    std::fs::write(&config, body).expect("write client.toml");
    config
}

#[test]
fn unreachable_server_exits_78() {
    let home = temp_home();
    let config = unreachable_config(home.path());
    let out = cli(
        &[
            "status",
            "-c",
            config.to_str().unwrap(),
            "--probe",
            "--json",
            "--timeout-secs",
            "2",
        ],
        home.path(),
    );

    assert_eq!(out.status.code(), Some(78), "stderr: {}", stderr(&out));
    assert!(
        out.stdout.is_empty(),
        "no document on an unreachable server"
    );
    assert!(
        stderr(&out).contains("unreachable"),
        "stderr should say the server was unreachable: {}",
        stderr(&out)
    );
}

#[test]
fn status_probe_without_a_control_session_succeeds_against_an_unreachable_server() {
    let home = temp_home();
    let config = direct_config(home.path());
    let out = cli(
        &[
            "status",
            "-c",
            config.to_str().unwrap(),
            "--probe",
            "--json",
            "--timeout-secs",
            "2",
        ],
        home.path(),
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is a JSON document");
    assert_eq!(doc["source"], "probe", "{doc}");
    assert_eq!(doc["control_plane_required"], false, "{doc}");
    assert_eq!(doc["healthy"], true, "{doc}");
    assert_eq!(doc["state"], "unregistered", "{doc}");
    assert!(doc["control_plane"]["node_id"].is_null(), "{doc}");
}

#[test]
fn run_status_without_a_control_session_starts_against_an_unreachable_server() {
    let home = temp_home();
    let config = direct_config(home.path());
    let out = cli(
        &[
            "run",
            "-c",
            config.to_str().unwrap(),
            "--status",
            "--status-timeout-secs",
            "20",
        ],
        home.path(),
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is a JSON document");
    assert_eq!(doc["control_plane_required"], false, "{doc}");
    assert_eq!(doc["healthy"], true, "{doc}");
    assert!(
        stderr(&out).contains("deprecated"),
        "the old spelling must say so on stderr: {}",
        stderr(&out)
    );
}

#[test]
fn state_file_answers_without_a_server() {
    let home = temp_home();
    let config = unreachable_config(home.path());
    let identity = home.path().join("client-identity.key");
    let state_path = state_file_path(Some(&identity)).expect("state file path");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_millis() as i64;
    let state = ClientState {
        schema: 1,
        pid: std::process::id(),
        started_at_ms: now - 4_000,
        node_id: "ab".repeat(32),
        version: env!("CARGO_PKG_VERSION").to_string(),
        config_path: Some(config.display().to_string()),
        generated_at_ms: now,
        runtime: RuntimeSnapshot {
            control: ControlStatus {
                state: ControlState::Registered,
                ..Default::default()
            },
            control_plane_required: true,
            ..Default::default()
        },
    };
    std::fs::write(
        &state_path,
        serde_json::to_vec(&state).expect("serialize state"),
    )
    .expect("write state file");

    let out = cli(
        &["status", "-c", config.to_str().unwrap(), "--json"],
        home.path(),
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is a JSON document");
    assert_eq!(doc["source"], "state_file", "{doc}");
    assert_eq!(doc["healthy"], true, "{doc}");
    assert_eq!(doc["control_plane_required"], true, "{doc}");
    assert_eq!(doc["state"], "registered", "{doc}");
    assert_eq!(doc["config_path"], config.display().to_string(), "{doc}");
    assert!(
        doc["uptime_ms"].as_u64().expect("uptime_ms") >= 4_000,
        "{doc}"
    );
}

#[test]
fn missing_state_file_is_an_error_not_a_silent_probe() {
    let home = temp_home();
    let config = unreachable_config(home.path());
    let out = cli(
        &["status", "-c", config.to_str().unwrap(), "--json"],
        home.path(),
    );

    assert!(!out.status.success(), "stderr: {}", stderr(&out));
    assert!(out.stdout.is_empty(), "no document on a hard error");
    let err = stderr(&out);
    assert!(err.contains("no client state file"), "{err}");
    assert!(err.contains("--probe"), "{err}");
}

#[test]
fn invalid_config_exits_79_without_retry() {
    let home = temp_home();
    let config = home.path().join("broken.toml");
    std::fs::write(&config, "this is [not toml").expect("write broken config");

    let out = cli(
        &["status", "-c", config.to_str().unwrap(), "--json"],
        home.path(),
    );
    assert_eq!(out.status.code(), Some(79), "stderr: {}", stderr(&out));
}

#[test]
fn empty_template_config_is_valid_and_starts() {
    let home = temp_home();
    let config = home.path().join("empty.toml");
    std::fs::write(&config, "").expect("write empty config");

    // No state file yet: the hard error is "no state file", not "invalid
    // config". This pins the empty template as accepted.
    let out = cli(
        &["status", "-c", config.to_str().unwrap(), "--json"],
        home.path(),
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("no client state file"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn run_status_is_deprecated_but_still_reports() {
    let home = temp_home();
    let config = unreachable_config(home.path());
    let out = cli(
        &[
            "run",
            "-c",
            config.to_str().unwrap(),
            "--status",
            "--status-timeout-secs",
            "20",
        ],
        home.path(),
    );

    assert_eq!(out.status.code(), Some(78), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("deprecated"),
        "the old spelling must say so on stderr: {}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("unreachable"),
        "the unreachable startup error is reported: {}",
        stderr(&out)
    );
}

#[test]
fn json_and_quiet_together_are_a_usage_error() {
    let home = temp_home();
    let out = cli(&["status", "--json", "--quiet"], home.path());
    assert_eq!(out.status.code(), Some(64), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("cannot be used with"),
        "clap should explain the conflict: {}",
        stderr(&out)
    );
}

#[test]
fn status_features_report_unavailable_reason_without_failing_health() {
    use meshly_core_client::status::{ConsumerState, ConsumerStatus, ControlPlaneStatus};

    let home = temp_home();
    let config = home.path().join("features.toml");
    let identity = home.path().join("features-identity.key");
    let identity_toml = identity.display().to_string().replace('\\', "\\\\");
    let body = format!(
        r#"
[common]
identity_path = "{identity_toml}"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "service-secret"

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
shared_secret = "service-secret"
"#
    );
    std::fs::write(&config, body).expect("write feature config");

    let state_path = state_file_path(Some(&identity)).expect("state path");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as i64;
    let state = ClientState {
        schema: 1,
        pid: std::process::id(),
        started_at_ms: now - 2_000,
        node_id: "ab".repeat(32),
        version: env!("CARGO_PKG_VERSION").to_string(),
        config_path: Some(config.display().to_string()),
        generated_at_ms: now,
        runtime: RuntimeSnapshot {
            control_plane: ControlPlaneStatus {
                node_id: Some("cd".repeat(32)),
                ..Default::default()
            },
            consumers: [(
                "db".to_string(),
                ConsumerStatus {
                    state: ConsumerState::Deferred,
                    kind: Some("tcp".into()),
                    last_error: Some(
                        "not started: no control session (add [[join]] or sign in)".into(),
                    ),
                    ..Default::default()
                },
            )]
            .into(),
            ..Default::default()
        },
    };
    std::fs::write(
        &state_path,
        serde_json::to_vec(&state).expect("serialize state"),
    )
    .expect("write state file");

    let out = cli(
        &["status", "-c", config.to_str().unwrap(), "--json"],
        home.path(),
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("status --json document");
    assert_eq!(doc["healthy"], true, "{doc}");
    let features = doc["features"].as_array().expect("features array");
    let web = features
        .iter()
        .find(|f| f["kind"] == "expose" && f["name"] == "web")
        .expect("expose feature entry");
    assert_eq!(web["available"], true, "{web}");
    assert!(web.get("reason").is_none(), "{web}");
    let db = features
        .iter()
        .find(|f| f["kind"] == "consume" && f["name"] == "db")
        .expect("consume feature entry");
    assert_eq!(db["available"], false, "{db}");
    assert!(
        db["reason"]
            .as_str()
            .unwrap_or("")
            .contains("no control session"),
        "{db}"
    );

    let human = cli(&["status", "-c", config.to_str().unwrap()], home.path());
    assert_eq!(human.status.code(), Some(0), "stderr: {}", stderr(&human));
    let text = String::from_utf8(human.stdout).expect("stdout is utf-8");
    assert!(
        text.contains("feature consume db  unavailable  not started: no control session"),
        "{text}"
    );
    assert!(text.contains("control_plane_required=false"), "{text}");
}
