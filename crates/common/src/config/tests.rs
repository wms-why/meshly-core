//! TOML backwards-compatibility guards.
//!
//! Every config file this repo ships — `examples/` and `deploy/` — has to keep
//! loading under the split between [`ClientConfig`] and [`ServerConfig`]. These
//! tests read the real files rather than literal copies, so a new example is
//! covered the moment it lands.

use super::ClientConfig;
#[cfg(feature = "server-config")]
use super::ServerConfig;

/// Repository root: `CARGO_MANIFEST_DIR` is `crates/common`.
fn repo_path(rel: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(rel)
}

fn read(rel: &str) -> String {
    let path = repo_path(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Every `examples/client-*.toml`, sorted, as bare file names.
fn client_examples() -> Vec<String> {
    let dir = repo_path("examples");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| {
            entry
                .expect("read examples entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("client-") && name.ends_with(".toml"))
        .collect();
    names.sort();
    assert!(
        !names.is_empty(),
        "no examples/client-*.toml under {}",
        dir.display()
    );
    names
}

#[test]
fn every_example_client_toml_parses_as_a_client_config() {
    for name in client_examples() {
        let text = read(&format!("examples/{name}"));
        let cfg: ClientConfig = toml::from_str(&text)
            .unwrap_or_else(|e| panic!("{name} must parse as ClientConfig: {e}"));
        // None of the shipped examples is an empty shell: each declares at
        // least one service table, so a silent "parsed everything as default"
        // regression would show up here.
        assert!(
            !cfg.expose.is_empty()
                || !cfg.static_services.is_empty()
                || !cfg.ssh.is_empty()
                || !cfg.consume.is_empty()
                || !cfg.ssh_forward.is_empty(),
            "{name} parsed into a client config with no services"
        );
        assert!(
            !cfg.join.is_empty() || cfg.group_token.is_some(),
            "{name} has no group identity"
        );
    }
}

#[test]
fn every_example_client_toml_validates() {
    // The static example points at a placeholder directory. The rule under test
    // is the schema, not the operator's filesystem, so serve from the repo root.
    let root = repo_path("");
    for name in client_examples() {
        let text = read(&format!("examples/{name}"));
        let mut cfg: ClientConfig = toml::from_str(&text).expect("parses as ClientConfig");
        for entry in &mut cfg.static_services {
            entry.root_dir = root.clone();
        }
        cfg.validate()
            .unwrap_or_else(|e| panic!("{name} must validate: {e}"));
    }
}

#[cfg(feature = "server-config")]
#[test]
fn example_server_toml_parses_and_validates() {
    let text = read("examples/server.toml");
    let cfg: ServerConfig =
        toml::from_str(&text).expect("examples/server.toml must parse as ServerConfig");
    assert_eq!(cfg.groups.len(), 1);
    assert!(cfg.http.is_some());
    cfg.validate()
        .expect("examples/server.toml must validate");
}

#[cfg(feature = "server-config")]
#[test]
fn deploy_server_toml_example_parses_and_validates() {
    let text = read("deploy/server.toml.example");
    let cfg: ServerConfig =
        toml::from_str(&text).expect("deploy/server.toml.example must parse as ServerConfig");
    assert!(!cfg.groups.is_empty());
    assert!(cfg.heartbeat.interval_secs > 0);
    assert!(cfg.relay.is_some());
    assert!(cfg.http.is_some());
    cfg.validate()
        .expect("deploy/server.toml.example must validate");
}

/// The two roles are disjoint for real files, not just for hand-written
/// snippets: a client example is not a `ServerConfig` and vice versa.
#[cfg(feature = "server-config")]
#[test]
fn shipped_examples_are_rejected_by_the_other_role() {
    for name in client_examples() {
        let text = read(&format!("examples/{name}"));
        assert!(
            toml::from_str::<ServerConfig>(&text).is_err(),
            "{name} must not deserialize into ServerConfig"
        );
    }
    for rel in ["examples/server.toml", "deploy/server.toml.example"] {
        assert!(
            toml::from_str::<ClientConfig>(&read(rel)).is_err(),
            "{rel} must not deserialize into ClientConfig"
        );
    }
}
