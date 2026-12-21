//! Regression checks for the architectural gate script (`scripts/check-arch.sh`).
//!
//! The gate must scan `examples/` and `scripts/` for phase tags and hardcoded
//! placeholder default origins, while staying quiet on legitimate 64-char hex
//! NodeID test data. Each case runs the real script in an isolated fixture
//! repository so the behaviour is verified rather than grepped.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("locate repository root")
}

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    for sub in ["crates", "docs", "examples", "scripts"] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    fs::write(root.join("Cargo.lock"), "").unwrap();
    fs::write(root.join("AGENTS.md"), "").unwrap();
    fs::copy(
        repo_root().join("scripts/check-arch.sh"),
        root.join("scripts/check-arch.sh"),
    )
    .unwrap();
    // The gate reads its ratchet state from `scripts/arch-baseline` and treats
    // a missing or incomplete one as a hard error. A fixture tree has no
    // recorded violations, so it gets the scalars and nothing else.
    fs::write(
        root.join("scripts/arch-baseline"),
        "cap-file-lines 1500\ncap-impl-lines 600\nmax-client-run-entries 13\nmax-doc-hidden 20\n",
    )
    .unwrap();
    // Legitimate 64-char hex test vectors in every scanned directory: the
    // phase-tag and default-origin gates must not fire on them.
    let node_id = "0123456789abcdef".repeat(4);
    assert_eq!(node_id.len(), 64);
    fs::write(
        root.join("docs/node-id.toml"),
        format!("node_id = \"{node_id}\"\n"),
    )
    .unwrap();
    fs::write(
        root.join("examples/node-id.toml"),
        format!("node_id = \"{node_id}\"\n"),
    )
    .unwrap();
    fs::write(
        root.join("scripts/fixture.sh"),
        format!("# node_id={node_id}\n"),
    )
    .unwrap();
    (dir, root)
}

fn run_gate(root: &Path) -> Output {
    Command::new("bash")
        .arg(root.join("scripts/check-arch.sh"))
        .current_dir(root)
        .output()
        .expect("run check-arch.sh")
}

fn combined(out: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn clean_fixture_with_64_hex_node_ids_passes() {
    let (_dir, root) = fixture();
    let out = run_gate(&root);
    assert!(out.status.success(), "{}", combined(&out));
}

#[test]
fn shared_crate_test_module_is_not_owned_by_a_consumer() {
    // R11 counts production consumers. A `#[cfg(test)] mod tests;` file with no
    // `pub` items used to abort the whole gate (grep exit 1 under `set -e`),
    // and once that was fixed it still looked like an orphan module.
    let (_dir, root) = fixture();
    fs::create_dir_all(root.join("crates/proto/src")).unwrap();
    fs::write(
        root.join("crates/proto/Cargo.toml"),
        "[package]\nname = \"meshly-core-proto\"\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/proto/src/lib.rs"),
        "#[cfg(test)]\nmod tests;\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/proto/src/tests.rs"),
        "fn helper() -> u8 { 1 }\n",
    )
    .unwrap();
    fs::write(
        root.join("scripts/arch-baseline"),
        "cap-file-lines 1500\ncap-impl-lines 600\nmax-client-run-entries 13\nmax-doc-hidden 20\nshared-crate crates/proto\n",
    )
    .unwrap();
    let out = run_gate(&root);
    assert!(out.status.success(), "{}", combined(&out));
    assert!(combined(&out).contains("ok: R11"), "{}", combined(&out));
}

#[test]
fn shared_crate_module_without_pub_items_fails_r11_loudly() {
    let (_dir, root) = fixture();
    fs::create_dir_all(root.join("crates/proto/src")).unwrap();
    fs::write(
        root.join("crates/proto/Cargo.toml"),
        "[package]\nname = \"meshly-core-proto\"\n",
    )
    .unwrap();
    fs::write(root.join("crates/proto/src/lib.rs"), "mod internal;\n").unwrap();
    fs::write(
        root.join("crates/proto/src/internal.rs"),
        "fn helper() -> u8 { 1 }\n",
    )
    .unwrap();
    fs::write(
        root.join("scripts/arch-baseline"),
        "cap-file-lines 1500\ncap-impl-lines 600\nmax-client-run-entries 13\nmax-doc-hidden 20\nshared-crate crates/proto\n",
    )
    .unwrap();
    let out = run_gate(&root);
    assert!(!out.status.success(), "{}", combined(&out));
    let rendered = combined(&out);
    assert!(
        rendered.contains("R11: meshly_core_proto::internal"),
        "R11 must name the offending module instead of dying silently: {rendered}"
    );
}

#[test]
fn phase_tags_are_rejected_in_docs_examples_and_scripts() {
    for dir in ["docs", "examples", "scripts"] {
        let (_dir, root) = fixture();
        let bad = root.join(dir).join("phase-tag.txt");
        // Build the tag dynamically so this test file itself stays clean
        // under R2 while the fixture exercises the gate.
        fs::write(&bad, format!("old phase {}{} marker\n", 'P', 3)).unwrap();
        let out = run_gate(&root);
        assert!(
            !out.status.success(),
            "a phase tag under {dir}/ must fail the gate:\n{}",
            combined(&out)
        );
        let rendered = combined(&out);
        assert!(rendered.contains("R2"), "{dir}: {rendered}");
    }
}

#[test]
fn hardcoded_default_origin_is_rejected_in_examples_and_scripts() {
    for dir in ["examples", "scripts"] {
        for origin in ["meshly.invalid", "meshly-server.invalid"] {
            let (_dir, root) = fixture();
            let bad = root.join(dir).join("default-origin.toml");
            fs::write(&bad, format!("url = \"https://{origin}\"\n")).unwrap();
            let out = run_gate(&root);
            assert!(
                !out.status.success(),
                "a hardcoded default origin under {dir}/ must fail the gate:\n{}",
                combined(&out)
            );
            let rendered = combined(&out);
            assert!(rendered.contains("R6"), "{dir}/{origin}: {rendered}");
        }
    }
}
