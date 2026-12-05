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
    String::from_utf8(out.stdout).expect("stdout is utf-8").trim().to_string()
}

#[test]
fn node_id_matches_cli_base32() {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = dir.path().join("identity.key");

    // Generate once, so both sides read the same existing key file rather than
    // racing to create it.
    let _ = cli_id(&["--quiet", "--base32"], &identity);
    assert!(identity.exists(), "the CLI should have persisted the identity");

    assert_eq!(
        meshly_core_client::node_id(Some(&identity)).expect("library node id"),
        cli_id(&["--quiet", "--base32"], &identity)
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
