//! The identity helper must agree with the `meshly-core-client id` CLI.
//!
//! An embedder shows the NodeID it gets from the library; the CLI prints the
//! same string. If those ever diverge, a user pasting the GUI's NodeID into a
//! server config would get an unreachable service, so pin the agreement here.

use std::process::Command;

fn cli_id(args: &[&str], identity: &std::path::Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_meshly-core-client"))
        .arg("id")
        .arg("--identity")
        .arg(identity)
        .args(args)
        .output()
        .expect("run meshly-core-client id");
    assert!(
        out.status.success(),
        "id {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("stdout is utf-8")
        .trim()
        .to_string()
}

#[test]
fn node_id_matches_cli_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = dir.path().join("identity.key");

    // Generate once, so both sides read the same existing key file rather than
    // racing to create it.
    let _ = cli_id(&["--quiet"], &identity);
    assert!(
        identity.exists(),
        "the CLI should have persisted the identity"
    );

    assert_eq!(
        meshly_core_client::node_id(Some(&identity)).expect("library node id"),
        cli_id(&["--quiet"], &identity)
    );
}

#[test]
fn node_id_hex_matches_cli_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = dir.path().join("identity.key");

    let _ = cli_id(&["--quiet"], &identity);

    assert_eq!(
        meshly_core_client::node_id_hex(Some(&identity)).expect("library node id"),
        cli_id(&["--quiet"], &identity)
    );
}

#[test]
fn node_id_base32_matches_cli_flag_and_parses_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = dir.path().join("identity.key");

    let hex = cli_id(&["--quiet"], &identity);
    let base32 = cli_id(&["--quiet", "--base32"], &identity);

    // `--base32` used to fall through to iroh's `Display`, which is hex, so the
    // flag printed the same string as the default. It must be a second form.
    assert_ne!(base32, hex, "--base32 must not print the hex form");
    assert_eq!(
        meshly_core_client::node_id_base32(Some(&identity)).expect("library base32 node id"),
        base32
    );

    // And the engine must accept what we print, or a pasted NodeID is useless.
    let parsed: iroh::PublicKey = base32.parse().expect("iroh parses unpadded base32");
    assert_eq!(parsed.to_string(), hex);
}

/// The `uuid` subcommand (and the `uuid` config field) was removed until the
/// public identity is designed per service; the CLI must reject it as unknown.
#[test]
fn uuid_subcommand_is_removed() {
    let out = Command::new(env!("CARGO_BIN_EXE_meshly-core-client"))
        .arg("uuid")
        .output()
        .expect("run meshly-core-client uuid");
    assert!(
        !out.status.success(),
        "uuid must not be a subcommand anymore"
    );
    assert_eq!(
        out.status.code(),
        Some(64),
        "EX_USAGE for an unknown subcommand"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unrecognized subcommand"), "{stderr}");
}
