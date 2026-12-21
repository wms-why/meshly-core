//! `meshly-core-server id` / `invite`, and the discovery fields in `status`.
//!
//! These spawn the real binary: `CARGO_BIN_EXE_*` is package-scoped, so the
//! binary-level round trip (stdout → `decode_invite`) can only be asserted
//! here, not from `crates/e2e`. Everything the binary does is a library call,
//! so the two suites cannot drift.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use meshly_core_proto::discovery::{WELL_KNOWN_CONTROL_PATH, normalize_node_id};
use meshly_core_proto::invite::{InvitePayload, decode_invite};
use meshly_core_proto::parse_endpoint_id;
use serde_json::Value;

fn binary(args: &[&str], cwd: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_meshly-core-server"))
        .current_dir(cwd)
        .env("HOME", cwd)
        // Keep `dirs` predictable on Linux too: a runner that exports
        // XDG_CONFIG_HOME would otherwise put the identity outside the
        // isolated HOME, which is the whole point of the override.
        .env("XDG_CONFIG_HOME", cwd.join(".config"))
        // `dirs` ignores HOME on Windows (known-folder API).
        .env("MESHLY_CONFIG_DIR", cwd.join(".config"))
        .env_remove("MESHLY_LICENSE_PUBKEY")
        .args(args)
        .output()
        .expect("run the binary")
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// A config with one derivable group, one legacy-token group, and `[http]`.
fn config(dir: &Path, http_extra: &str) -> PathBuf {
    let path = dir.join("server.toml");
    std::fs::write(
        &path,
        format!(
            r#"
[common]
identity_path = "{}"

[[group]]
name = "home"
password = "home-password"

[[group]]
name = "legacy"
group_token = "legacy-token"

[http]
base_domain = "mesh.example.com"
listen = "127.0.0.1:8443"
{http_extra}
"#,
            dir.join("identity.key").display()
        ),
    )
    .unwrap();
    path
}

#[test]
fn id_quiet_prints_only_the_canonical_node_id() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");

    let output = binary(&["id", "--quiet", "-c", config.to_str().unwrap()], dir.path());
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert_eq!(text.lines().count(), 1, "{text:?}");
    let node_id = text.trim();
    assert_eq!(node_id.len(), 64, "{node_id}");
    assert!(
        node_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "canonical lowercase hex: {node_id}"
    );
    assert!(stderr(&output).is_empty(), "stdout only: {}", stderr(&output));

    // It is the identity in the config, not a fresh key.
    let (secret, _) = meshly_core_proto::load_or_generate_at(&dir.path().join("identity.key"))
        .expect("identity exists");
    assert_eq!(node_id, meshly_core_proto::canonical_node_id(&secret.public()));
}

#[test]
fn id_names_the_key_file_unless_quiet() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");
    let output = binary(&["id", "-c", config.to_str().unwrap()], dir.path());
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("node_id: "), "{text}");
    assert!(text.contains("identity.key"), "the key path is half the answer: {text}");
}

#[test]
fn id_base32_is_the_form_the_engine_accepts() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");

    let hex = stdout(&binary(
        &["id", "--quiet", "-c", config.to_str().unwrap()],
        dir.path(),
    ));
    let base32 = stdout(&binary(
        &["id", "--base32", "--quiet", "-c", config.to_str().unwrap()],
        dir.path(),
    ));
    let base32 = base32.trim().to_string();
    assert_eq!(base32.len(), 52, "unpadded base32 of 32 bytes: {base32}");
    assert!(!base32.contains('='), "{base32}");

    // Both spellings are the same identity, both for the engine's parser and
    // for the discovery normaliser.
    assert_eq!(
        parse_endpoint_id(&base32),
        parse_endpoint_id(hex.trim()),
        "{base32} vs {}",
        hex.trim()
    );
    assert_eq!(
        normalize_node_id(&base32).as_deref(),
        Some(hex.trim())
    );
}

#[test]
fn id_works_before_any_config_exists() {
    let dir = tempfile::tempdir().unwrap();
    // No server.toml at all: `id` is how a fresh host learns its key path, so
    // it must not require one.
    let output = binary(&["id", "--quiet"], dir.path());
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output).trim().len(), 64);

    // The default location is inside the isolated HOME.
    assert!(
        dir.path().join("meshly").exists()
            || dir.path().join(".config/meshly").exists()
            || dir.path().join("Library/Application Support/meshly").exists(),
        "the key was created under the test HOME"
    );
}

#[test]
fn invite_uri_round_trips_to_this_server() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");
    let config = config.to_str().unwrap();

    let node_id = stdout(&binary(&["id", "--quiet", "-c", config], dir.path()))
        .trim()
        .to_string();
    let output = binary(&["invite", "-c", config], dir.path());
    assert!(output.status.success(), "{}", stderr(&output));

    let text = stdout(&output);
    assert_eq!(text.lines().count(), 1, "one line, no prose: {text:?}");
    let uri = text.trim();
    assert!(uri.starts_with("meshly2."), "{uri}");

    match decode_invite(uri).expect("the printed code decodes") {
        InvitePayload::Server(server) => {
            assert_eq!(server.srv, node_id);
            assert_eq!(server.url.as_deref(), Some("https://mesh.example.com"));
        }
        other => panic!("expected a server invite, got {}", other.kind()),
    }
}

#[test]
fn invite_cmd_format_is_one_import_line() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");
    let output = binary(
        &["invite", "--format", "cmd", "-c", config.to_str().unwrap()],
        dir.path(),
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert_eq!(text.lines().count(), 1, "{text:?}");
    let uri = text
        .trim()
        .strip_prefix("meshly import ")
        .expect("the command a human pastes");
    assert!(uri.starts_with("meshly2."), "{uri}");
    decode_invite(uri).expect("decodes");
}

#[test]
fn invite_group_codes_need_a_plaintext_password() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");
    let config = config.to_str().unwrap();

    // A static group with `password`: used directly.
    let output = binary(&["invite", "--group", "home", "-c", config], dir.path());
    assert!(output.status.success(), "{}", stderr(&output));
    match decode_invite(stdout(&output).trim()).expect("decodes") {
        InvitePayload::Group(group) => {
            assert_eq!(group.group, "home");
            assert_eq!(group.password, "home-password");
        }
        other => panic!("expected a group invite, got {}", other.kind()),
    }

    // A `group_token` group has no plaintext password to recover, and the
    // server must say so instead of inventing one.
    let output = binary(&["invite", "--group", "legacy", "-c", config], dir.path());
    assert!(!output.status.success(), "must refuse");
    let err = stderr(&output);
    assert!(err.contains("group_token"), "{err}");
    assert!(err.contains("--password-stdin"), "{err}");
}

#[test]
fn invite_password_can_come_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");

    let mut child = Command::new(env!("CARGO_BIN_EXE_meshly-core-server"))
        .current_dir(dir.path())
        .env("HOME", dir.path())
        // Keep `dirs` predictable on Linux too (see discovery_cli.rs).
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        // `dirs` ignores HOME on Windows (known-folder API).
        .env("MESHLY_CONFIG_DIR", dir.path().join(".config"))
        .args([
            "invite",
            "--group",
            "legacy",
            "--password-stdin",
            "-c",
            config.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"operator-supplied\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));

    match decode_invite(stdout(&output).trim()).expect("decodes") {
        InvitePayload::Group(group) => {
            assert_eq!(group.password, "operator-supplied");
            assert_eq!(group.group, "legacy");
        }
        other => panic!("expected a group invite, got {}", other.kind()),
    }
}

#[test]
fn invite_renders_qr_and_svg() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");
    let config = config.to_str().unwrap();

    let qr = stdout(&binary(&["invite", "--format", "qr", "-c", config], dir.path()));
    assert!(qr.contains('█'), "ANSI QR uses half blocks");

    let svg = stdout(&binary(&["invite", "--format", "svg", "-c", config], dir.path()));
    assert!(svg.contains("<svg"), "{svg}");
}

#[test]
fn invite_rejects_contradictory_flags() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");
    let config = config.to_str().unwrap();

    let output = binary(
        &[
            "invite",
            "--url",
            "https://mesh.example.com",
            "--no-url",
            "-c",
            config,
        ],
        dir.path(),
    );
    assert!(!output.status.success());

    // `--password` is meaningless without `--group`: clap refuses it rather
    // than silently dropping a credential.
    let output = binary(&["invite", "--password", "x", "-c", config], dir.path());
    assert!(!output.status.success());
}

#[test]
fn invite_url_can_be_overridden_or_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "");
    let config = config.to_str().unwrap();

    let overridden = stdout(&binary(
        &[
            "invite",
            "--url",
            "https://other.example.com/",
            "-c",
            config,
        ],
        dir.path(),
    ));
    assert_eq!(
        decode_invite(overridden.trim()).unwrap().url(),
        Some("https://other.example.com")
    );

    let dropped = stdout(&binary(&["invite", "--no-url", "-c", config], dir.path()));
    assert_eq!(decode_invite(dropped.trim()).unwrap().url(), None);
}

#[test]
fn status_offline_reports_the_discovery_endpoint() {
    let dir = tempfile::tempdir().unwrap();

    let first = config(dir.path(), "");
    let output = binary(
        &["status", "--offline", "-c", first.to_str().unwrap()],
        dir.path(),
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let doc: Value = serde_json::from_slice(&output.stdout).expect("JSON document");
    assert_eq!(doc["public_http"]["discovery"], true);
    assert_eq!(
        doc["public_http"]["discovery_url"],
        format!("https://mesh.example.com{WELL_KNOWN_CONTROL_PATH}")
    );

    let dir2 = tempfile::tempdir().unwrap();
    let second = config(dir2.path(), "discovery = false");
    let output = binary(
        &["status", "--offline", "-c", second.to_str().unwrap()],
        dir2.path(),
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let doc: Value = serde_json::from_slice(&output.stdout).expect("JSON document");
    assert_eq!(doc["public_http"]["discovery"], false);
    assert_eq!(doc["public_http"]["discovery_url"], Value::Null);
}
