//! The two version lines of `meshly-core`, checked against the manifests.
//!
//! `meshly-core` publishes two kinds of things, and they version
//! independently:
//!
//! - The **library line** — `[workspace.package].version`, currently `0.1.0`.
//!   It is what an embedder links against: `meshly-core-proto`, `meshly-core-config`, `meshly-core-update` and the
//!   internal test crates inherit it, and a change to it is a change to the
//!   embeddable API.
//! - The **release line** — the version of the two published binaries,
//!   `meshly-core-client` and `meshly-core-server`, currently `0.1.6`. Release
//!   tags name it, `--version` prints it, and the self-update engine compares
//!   against it.
//!
//! The two lines are deliberately *not* the same number and do not move
//! together: a library change must not force a release, and a release must
//! not look like a library break. Both nevertheless stay under the `0.1`
//! prefix — the product is pre-1.0, and the umbrella's `docs/development.md`
//! pins that prefix for every component. What must hold is that the release
//! line is *one* version — the two binaries ship from one tag, so a tag can
//! only mean one thing — and that the release gate validates the tag against
//! that version rather than against the library line.
//!
//! This suite is the cross-crate half of that policy: it reads the manifests
//! (the only place Cargo takes a version from) and the release workflow.

use std::path::{Path, PathBuf};

/// Repository root, two levels above `crates/e2e`.
fn repo_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(rel)
}

/// A parsed `Cargo.toml`.
fn manifest(rel: &str) -> toml::Value {
    let text = std::fs::read_to_string(repo_path(rel))
        .unwrap_or_else(|e| panic!("read {rel}: {e}"));
    toml::from_str(&text).unwrap_or_else(|e| panic!("parse {rel}: {e}"))
}

/// The `[package]` table of a crate manifest.
fn package(rel: &str) -> toml::Value {
    let mut value = manifest(rel);
    let table = value
        .get_mut("package")
        .unwrap_or_else(|| panic!("{rel} has no [package] table"));
    table.clone()
}

/// The version a crate resolves to, following `version.workspace = true`.
///
/// Returns `None` when the crate declares no version at all, which is a
/// manifest error this suite reports rather than papering over.
fn effective_version(rel: &str) -> Option<String> {
    let package = package(rel);
    match package.get("version") {
        Some(toml::Value::String(v)) => Some(v.clone()),
        Some(toml::Value::Table(t)) if t.get("workspace") == Some(&toml::Value::Boolean(true)) => {
            Some(workspace_version())
        }
        other => panic!("{rel} has an unexpected version: {other:?}"),
    }
}

/// `[workspace.package].version` — the library line.
fn workspace_version() -> String {
    manifest("Cargo.toml")["workspace"]["package"]["version"]
        .as_str()
        .expect("[workspace.package].version must be a string")
        .to_string()
}

/// The crates that embedders link against: they inherit the library line.
const LIBRARY_CRATES: [&str; 5] = [
    "crates/proto/Cargo.toml",
    "crates/config/Cargo.toml",
    "crates/update/Cargo.toml",
    "crates/e2e/Cargo.toml",
    "crates/test-support/Cargo.toml",
];

/// The crates that ship as binaries: they carry the release line.
const BINARY_CRATES: [&str; 2] = ["crates/client/Cargo.toml", "crates/server/Cargo.toml"];

#[test]
fn the_library_line_is_the_workspace_version() {
    let workspace = workspace_version();
    for crate_ in LIBRARY_CRATES {
        assert_eq!(
            effective_version(crate_).as_deref(),
            Some(workspace.as_str()),
            "{crate_} must inherit the library line from [workspace.package].version"
        );
    }
}

#[test]
fn the_binary_crates_carry_the_release_line() {
    for crate_ in BINARY_CRATES {
        let package = package(crate_);
        assert!(
            package.get("version").is_some_and(toml::Value::is_str),
            "{crate_} must declare the release line explicitly, not inherit it: \
             the release line moves on its own schedule"
        );
    }
}

#[test]
fn the_release_line_is_one_version() {
    let client = effective_version("crates/client/Cargo.toml").expect("client version");
    let server = effective_version("crates/server/Cargo.toml").expect("server version");
    assert_eq!(
        client, server,
        "meshly-core-client and meshly-core-server ship from one release tag, \
         so their versions must be the same release line"
    );
}

#[test]
fn the_two_lines_are_independent() {
    let library = workspace_version();
    let release = effective_version("crates/client/Cargo.toml").expect("client version");
    assert_ne!(
        library, release,
        "the library line and the release line must not be the same number: \
         a library change must not force a release, and a release must not \
         look like a library break"
    );
}

#[test]
fn the_version_lines_stay_under_the_0_1_prefix() {
    let library = workspace_version();
    let release = effective_version("crates/client/Cargo.toml").expect("client version");
    for (label, version) in [("library line", &library), ("release line", &release)] {
        assert!(
            version.starts_with("0.1."),
            "the {label} is {version}, but the product is pre-1.0 and every component \
             versions under the `0.1` prefix (docs/development.md §1): bump `z`, not `x.y`"
        );
    }
}

#[test]
fn the_release_gate_validates_the_tag_against_the_release_line() {
    let workflow = std::fs::read_to_string(repo_path(".github/workflows/release.yml"))
        .expect("read the release workflow");

    assert!(
        workflow.contains("crates/client/Cargo.toml")
            && workflow.contains("crates/server/Cargo.toml"),
        "the release gate must read the release line from the two binary crates"
    );
    // The gate must not fall back to the root manifest: that is the library
    // line, which is not what a tag names.
    assert!(
        !workflow.contains("workspace.package.version")
            && !workflow.contains("[\"workspace\"][\"package\"][\"version\"]"),
        "the release gate must not validate a tag against the library line"
    );
}
