//! Server-config example and role-separation guards.

use meshly_core_config::config::ClientConfig;
use meshly_core_server::server_config::ServerConfig;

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
    names
}

#[test]
fn example_server_toml_parses_and_validates() {
    let text = read("examples/server.toml");
    let cfg: ServerConfig =
        toml::from_str(&text).expect("examples/server.toml must parse as ServerConfig");
    assert_eq!(cfg.groups.len(), 1);
    assert!(cfg.http.is_some());
    cfg.validate().expect("examples/server.toml must validate");
}

#[test]
fn shipped_examples_are_rejected_by_the_other_role() {
    for name in client_examples() {
        let text = read(&format!("examples/{name}"));
        assert!(
            toml::from_str::<ServerConfig>(&text).is_err(),
            "{name} must not deserialize into ServerConfig"
        );
    }
    let rel = "examples/server.toml";
    assert!(
        toml::from_str::<ClientConfig>(&read(rel)).is_err(),
        "{rel} must not deserialize into ClientConfig"
    );
}
