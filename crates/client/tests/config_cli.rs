//! CLI wiring for config discovery: `config init` / `config path`, and the
//! "config not ready" exit code that the autostart supervisor retries on.

use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_meshly-core-client");

fn cli(args: &[&str], home: &Path) -> std::process::Output {
    Command::new(BIN)
        .args(args)
        .env("HOME", home)
        // Keep `dirs` predictable on Linux too.
        .env("XDG_CONFIG_HOME", home.join(".config"))
        // `dirs` ignores HOME on Windows (known-folder API), so the config
        // dir override is what actually isolates the run there.
        .env("MESHLY_CONFIG_DIR", home.join(".config"))
        .env_remove("MESHLY_AUTH_TOKEN")
        .output()
        .expect("run meshly-core-client")
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn config_init_writes_the_template_and_never_clobbers() {
    let home = std::env::temp_dir().join(format!("meshly-cfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let path = home.join("meshly/client.toml");
    let p = path.to_str().unwrap();

    let out = cli(&["config", "init", "--path", p], &home);
    assert!(out.status.success(), "{}", stderr(&out));
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains("meshly client configuration"));

    // Idempotent: a hand-edited file survives a re-run (the installer calls
    // this on every upgrade).
    std::fs::write(&path, "# edited\n").unwrap();
    let out = cli(&["config", "init", "--path", p], &home);
    assert!(out.status.success());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "# edited\n");

    let out = cli(&["config", "init", "--path", p, "--force"], &home);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), written);

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn run_starts_for_a_missing_config() {
    let home = std::env::temp_dir().join(format!("meshly-cfg-missing-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&home);
    let missing = home.join("nope.toml");
    let out = cli(
        &[
            "run",
            "-c",
            missing.to_str().unwrap(),
            "--status",
            "--status-timeout-secs",
            "20",
        ],
        &home,
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is a JSON status document");
    assert_eq!(doc["control_plane_required"], false, "{doc}");
    assert_eq!(doc["healthy"], true, "{doc}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn run_starts_for_the_commented_template() {
    let home = std::env::temp_dir().join(format!("meshly-cfg-template-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&home);
    let path = home.join("client.toml");
    let out = cli(&["config", "init", "--path", path.to_str().unwrap()], &home);
    assert!(out.status.success(), "{}", stderr(&out));

    // The shipped file has nothing enabled: no control session is required,
    // so `run` binds the endpoint and starts instead of waiting on a probe.
    let out = cli(
        &[
            "run",
            "-c",
            path.to_str().unwrap(),
            "--status",
            "--status-timeout-secs",
            "20",
        ],
        &home,
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is a JSON status document");
    assert_eq!(doc["control_plane_required"], false, "{doc}");
    assert_eq!(doc["healthy"], true, "{doc}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn config_path_names_every_search_location_when_empty() {
    let home = std::env::temp_dir().join(format!("meshly-cfg-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();

    let out = cli(&["config", "path"], &home);
    assert!(!out.status.success());
    let err = stderr(&out);
    // Both candidates, in priority order, plus the hint.
    let exe_dir = Path::new(BIN).parent().unwrap().to_path_buf();
    let first = err.find(&exe_dir.join("client.toml").display().to_string());
    let second = err.find(
        &Path::new("meshly")
            .join("client.toml")
            .display()
            .to_string(),
    );
    assert!(first.is_some(), "{err}");
    assert!(second.is_some(), "{err}");
    assert!(first < second, "exe dir must be searched first: {err}");
    assert!(err.contains("config init"), "{err}");
    let _ = std::fs::remove_dir_all(&home);
}
