//! End-to-end wiring for the two commands an operator actually types:
//! `import` (apply an invite code) and `server {set,reset,status,trust}`.
//!
//! These drive the real binary, because the flags, the colours of the output
//! and the exit codes are half the contract. The library-level rules are
//! covered by the unit tests next to each module; what is checked here is that
//! the two halves are wired together, that nothing secret reaches stdout, and
//! that `trust` is the only verb that can move a pin.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use meshly_core_client::discovery::DiscoveryOptions;
use meshly_core_config::config::ClientConfig;
use meshly_core_proto::discovery::{
    CacheTrustKind, DiscoveryDocument, DiscoveryServerEntry, ServerCache, ServerCacheEntry,
    TrustStatus, now_unix_secs,
};
use meshly_core_proto::invite::{
    GroupInvite, INVITE_SCHEMA_VERSION, InvitePayload, ServerInvite, ServiceInvite, encode,
};

const BIN: &str = env!("CARGO_BIN_EXE_meshly-core-client");

/// Seed `[1; 32]`.
const PRIMARY: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
/// Seed `[2; 32]`.
const OTHER: &str = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";

const GROUP_PASSWORD: &str = "correct-horse-battery-staple";
const SERVICE_SECRET: &str = "per-service-secret-value";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("meshly-server-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create home");
    dir
}

fn cli(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .args(args)
        .env("HOME", home)
        // Keep `dirs` predictable on Linux too, so a stray default config in a
        // developer's real home cannot change the outcome.
        .env("XDG_CONFIG_HOME", home.join(".config"))
        // `dirs` ignores HOME on Windows (known-folder API), so the config
        // dir override is what actually isolates the run there.
        .env("MESHLY_CONFIG_DIR", home.join(".config"))
        .output()
        .expect("run meshly-core-client")
}

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn expect_ok(out: &std::process::Output, what: &str) -> String {
    assert!(out.status.success(), "{what} failed: {}", stderr(out));
    stdout(out)
}

/// A `meshly2.` code for one control plane, plus its group.
fn group_code(srv: &str, url: Option<&str>, group: &str) -> String {
    encode(&InvitePayload::Group(GroupInvite {
        v: INVITE_SCHEMA_VERSION,
        srv: srv.to_string(),
        url: url.map(str::to_string),
        addrs: Vec::new(),
        relay: None,
        group: group.to_string(),
        password: GROUP_PASSWORD.to_string(),
        label: Some("Company Homelab".into()),
    }))
    .expect("encode group code")
}

/// The same group, with a rotated password.
fn rotated_group_code(password: &str) -> String {
    encode(&InvitePayload::Group(GroupInvite {
        v: INVITE_SCHEMA_VERSION,
        srv: PRIMARY.to_string(),
        url: Some("https://mesh.example.com".into()),
        addrs: Vec::new(),
        relay: None,
        group: "homelab".to_string(),
        password: password.to_string(),
        label: None,
    }))
    .expect("encode group code")
}

/// A `meshly2.` code for the control plane alone.
fn server_code(srv: &str, url: Option<&str>) -> String {
    encode(&InvitePayload::Server(ServerInvite {
        url: url.map(str::to_string),
        label: Some("Company Homelab".into()),
        ..ServerInvite::new(srv)
    }))
    .expect("encode server code")
}

/// A `meshly2.` code for a group and one service in it.
fn service_code(srv: &str, group: &str, service: &str, bind: Option<&str>) -> String {
    encode(&InvitePayload::Service(ServiceInvite {
        v: INVITE_SCHEMA_VERSION,
        srv: srv.to_string(),
        direct: false,
        url: None,
        group: Some(group.to_string()),
        password: Some(GROUP_PASSWORD.to_string()),
        grp: None,
        svc: service.to_string(),
        sec: Some(SERVICE_SECRET.to_string()),
        bind: bind.map(str::to_string),
        label: None,
        kind: None,
        addrs: Vec::new(),
        relay: None,
    }))
    .expect("encode service code")
}

// ---------------------------------------------------------------------------
// A loopback discovery endpoint
// ---------------------------------------------------------------------------

/// One discovery document, in the shape the server serves it.
fn document(node_id: &str) -> DiscoveryDocument {
    DiscoveryDocument {
        version: 1,
        generated_at: now_unix_secs(),
        ttl_secs: 300,
        default_server_id: "primary".into(),
        servers: vec![DiscoveryServerEntry {
            id: "primary".into(),
            name: Some("test".into()),
            node_id: node_id.to_string(),
            region: None,
            public_base_domain: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        signature: None,
    }
}

/// A plaintext loopback server that answers every request with `document`.
///
/// Plain `http://` is accepted for loopback only (the same rule the engine
/// applies), so this needs no TLS certificate to exercise the real fetch path.
struct MockServer {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl MockServer {
    fn start(node_id: &str) -> Self {
        let body = serde_json::to_vec(&document(node_id)).expect("serialize document");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().expect("clone socket"));
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let end = line == "\r\n";
                    if !line.is_empty() {
                        seen.lock().expect("lock").push(line.trim_end().to_string());
                    }
                    line.clear();
                    if end {
                        break;
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        Self { url, requests }
    }

    fn requested(&self) -> Vec<String> {
        self.requests.lock().expect("lock").clone()
    }
}

/// `server status --json`, parsed.
fn status_json(home: &Path, config: &Path, cache: &Path) -> serde_json::Value {
    let out = cli(
        home,
        &[
            "server",
            "status",
            "-c",
            config.to_str().unwrap(),
            "--cache",
            cache.to_str().unwrap(),
            "--json",
        ],
    );
    let text = expect_ok(&out, "server status --json");
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("status --json is not JSON: {err}\n{text}"))
}

fn seed_cache(path: &Path, url: &str, node_id: &str, trust_kind: CacheTrustKind) {
    let mut cache = ServerCache::default();
    cache.record(
        url,
        ServerCacheEntry {
            pinned_node_id: node_id.to_string(),
            trust_kind,
            etag: None,
            fetched_at: now_unix_secs(),
            server_id: Some("primary".into()),
            document: document(node_id),
        },
    );
    cache.save(path).expect("seed server-cache.json");
}

fn cached_pin(path: &Path, url: &str) -> Option<String> {
    ServerCache::load(path)
        .expect("load cache")
        .entry(url)
        .map(|entry| entry.pinned_node_id.clone())
}

fn cached_kind(path: &Path, url: &str) -> Option<CacheTrustKind> {
    ServerCache::load(path)
        .expect("load cache")
        .entry(url)
        .map(|entry| entry.trust_kind)
}

// ---------------------------------------------------------------------------
// import
// ---------------------------------------------------------------------------

#[test]
fn import_of_a_group_code_writes_join_and_never_prints_the_password() {
    let home = home("import-group");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();

    // A dry run reports and writes nothing at all.
    let args = [
        "import",
        &group_code(PRIMARY, Some("https://mesh.example.com"), "homelab"),
        "-c",
        config_s,
        "--dry-run",
    ];
    let out = cli(&home, &args);
    let text = expect_ok(&out, "import --dry-run");
    assert!(text.contains("dry run"), "{text}");
    assert!(!config.exists(), "a dry run must not create the file");

    // The real thing.
    let args = [
        "import",
        &group_code(PRIMARY, Some("https://mesh.example.com"), "homelab"),
        "-c",
        config_s,
    ];
    let out = cli(&home, &args);
    let text = expect_ok(&out, "import");
    assert!(text.contains(r#"[[join]] "homelab" added"#), "{text}");
    assert!(
        text.contains(PRIMARY),
        "the server identity is useful: {text}"
    );
    assert!(text.contains("https://mesh.example.com"), "{text}");
    assert!(text.contains("next: run"), "{text}");

    // Nothing secret on stdout...
    assert!(!text.contains(GROUP_PASSWORD), "password leaked: {text}");

    // ...because it is in the file, which is the only place it belongs.
    let written = std::fs::read_to_string(&config).expect("read config");
    assert!(written.contains(GROUP_PASSWORD), "{written}");
    assert!(
        written.contains("[join]") || written.contains("[[join]]"),
        "{written}"
    );

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn import_of_a_service_code_adds_a_consume_entry_with_the_override_bind() {
    let home = home("import-service");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();

    let out = cli(
        &home,
        &[
            "import",
            &service_code(PRIMARY, "homelab", "dsh", Some("127.0.0.1:19093")),
            "-c",
            config_s,
            "--bind",
            "127.0.0.1:12345",
        ],
    );
    let text = expect_ok(&out, "import service");
    assert!(
        text.contains(r#"[[consume]] kind="tcp" "dsh" added"#),
        "{text}"
    );
    assert!(!text.contains(SERVICE_SECRET), "secret leaked: {text}");

    let written = std::fs::read_to_string(&config).expect("read config");
    assert!(written.contains("12345"), "{written}");
    assert!(!written.contains("19093"), "the flag wins: {written}");

    // A non-loopback bind is refused, and nothing is written.
    let other = home.join("other.toml");
    let out = cli(
        &home,
        &[
            "import",
            &service_code(PRIMARY, "homelab", "dsh", None),
            "-c",
            other.to_str().unwrap(),
            "--bind",
            "0.0.0.0:8080",
        ],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("loopback"), "{}", stderr(&out));
    assert!(!other.exists(), "a refused import writes nothing");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn import_dry_run_of_a_password_change_needs_no_yes() {
    let home = home("import-dry-run");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();

    expect_ok(
        &cli(
            &home,
            &[
                "import",
                &group_code(PRIMARY, None, "homelab"),
                "-c",
                config_s,
            ],
        ),
        "first import",
    );
    let before = std::fs::read_to_string(&config).expect("read config");

    // Changing an existing password normally asks (`--yes` or a `[y/N]`). A
    // preview replaces nothing, so stdin is not a terminal here and there is no
    // `--yes` — it must still report the change.
    let out = cli(
        &home,
        &[
            "import",
            &rotated_group_code("rotated-password"),
            "-c",
            config_s,
            "--dry-run",
        ],
    );
    let text = expect_ok(&out, "dry run of a password change");
    assert!(text.contains("dry run, nothing written"), "{text}");
    assert!(text.contains("password changed"), "{text}");
    assert!(!text.contains("rotated-password"), "redacted: {text}");
    assert_eq!(
        std::fs::read_to_string(&config).expect("read config"),
        before,
        "a dry run writes nothing"
    );

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn import_refuses_a_different_control_plane_unless_switched() {
    let home = home("import-conflict");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();

    expect_ok(
        &cli(
            &home,
            &[
                "import",
                &server_code(PRIMARY, Some("https://a.example.com")),
                "-c",
                config_s,
            ],
        ),
        "first server",
    );

    let conflicting = [
        "import",
        &group_code(OTHER, Some("https://b.example.com"), "homelab"),
        "-c",
        config_s,
    ];
    let out = cli(&home, &conflicting);
    assert!(!out.status.success(), "a different server must be refused");
    let err = stderr(&out);
    assert!(err.contains("--switch-server"), "{err}");
    assert!(err.contains(PRIMARY), "the current pin is shown: {err}");
    assert!(err.contains(OTHER), "the offered pin is shown: {err}");
    let unchanged = std::fs::read_to_string(&config).expect("read config");
    assert!(
        unchanged.contains(PRIMARY),
        "nothing was applied: {unchanged}"
    );
    assert!(!unchanged.contains("homelab"), "{unchanged}");

    // The same code with the explicit override.
    let out = cli(
        &home,
        &[conflicting.as_slice(), &["--switch-server"]].concat(),
    );
    let text = expect_ok(&out, "import --switch-server");
    assert!(text.contains("homelab"), "{text}");
    let switched = std::fs::read_to_string(&config).expect("read config");
    assert!(switched.contains(OTHER), "{switched}");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn import_of_a_server_only_code_leaves_a_profile_to_finish_later() {
    let home = home("import-server-only");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();

    let text = expect_ok(
        &cli(
            &home,
            &["import", &server_code(PRIMARY, None), "-c", config_s],
        ),
        "import server",
    );
    assert!(text.contains("next:"), "{text}");
    assert!(
        text.contains("[[join]]"),
        "the hint says what to add: {text}"
    );

    // The next step merges into the server that is already there.
    let text = expect_ok(
        &cli(
            &home,
            &[
                "import",
                &group_code(PRIMARY, None, "homelab"),
                "-c",
                config_s,
            ],
        ),
        "import group after server",
    );
    assert!(text.contains("homelab"), "{text}");
    assert!(
        !text.contains("--switch-server"),
        "same server, no conflict: {text}"
    );

    let _ = std::fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// server set / reset / status
// ---------------------------------------------------------------------------

#[test]
fn server_set_status_and_reset_round_trip() {
    let home = home("server-set");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();
    let cache = home.join("server-cache.json");

    let out = cli(
        &home,
        &[
            "server",
            "set",
            "https://mesh.example.com/",
            "--region",
            "eu",
            "--addr",
            "203.0.113.7:11204",
            "-c",
            config_s,
        ],
    );
    let text = expect_ok(&out, "server set");
    assert!(text.contains("url = https://mesh.example.com"), "{text}");
    assert!(text.contains("region = eu"), "{text}");

    let parsed = status_json(&home, &config, &cache);
    assert_eq!(parsed["mode"], "self_hosted");
    assert_eq!(parsed["url"], "https://mesh.example.com");
    assert!(parsed["declared_node_id"].is_null(), "{parsed}");
    assert!(parsed["cache"].is_null(), "{parsed}");

    // The human form says the same thing, and the region survived.
    let text = expect_ok(&cli(&home, &["server", "status", "-c", config_s]), "status");
    assert!(text.contains("mode: self_hosted"), "{text}");
    assert!(text.contains("url: https://mesh.example.com"), "{text}");
    let written = std::fs::read_to_string(&config).expect("read config");
    assert!(written.contains("eu"), "{written}");

    // A NodeID target needs no discovery at all.
    let out = cli(&home, &["server", "set", OTHER, "-c", config_s]);
    let text = expect_ok(&out, "server set node-id");
    assert!(text.contains("no discovery"), "{text}");
    let parsed = status_json(&home, &config, &cache);
    assert_eq!(parsed["declared_node_id"], OTHER);
    assert!(parsed["url"].is_null(), "{parsed}");

    // Reset returns to the official default, and says so twice is fine.
    let text = expect_ok(&cli(&home, &["server", "reset", "-c", config_s]), "reset");
    assert!(text.contains("official"), "{text}");
    let parsed = status_json(&home, &config, &cache);
    assert_eq!(parsed["mode"], "official");
    assert_eq!(
        parsed["url"],
        meshly_core_proto::defaults::default_server_url()
    );
    assert!(parsed["declared_node_id"].is_null(), "{parsed}");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn server_set_rejects_junk_without_touching_the_file() {
    let home = home("server-set-junk");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();

    for bad in ["ftp://mesh.example.com", "not-a-node-id"] {
        let out = cli(&home, &["server", "set", bad, "-c", config_s]);
        assert!(!out.status.success(), "{bad} must be refused");
        assert!(!config.exists(), "{bad} wrote a file: {}", stderr(&out));
    }

    let _ = std::fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// server trust
// ---------------------------------------------------------------------------

#[tokio::test]
async fn server_trust_needs_yes_then_moves_the_pin() {
    let home = home("server-trust");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();
    let cache = home.join("server-cache.json");
    let cache_s = cache.to_str().unwrap();

    let server = MockServer::start(OTHER);
    expect_ok(
        &cli(&home, &["server", "set", &server.url, "-c", config_s]),
        "point at the mock server",
    );
    // A signed *old* document: the most misleading kind to inherit, because a
    // human override verifies nothing.
    seed_cache(&cache, &server.url, PRIMARY, CacheTrustKind::Signature);
    assert_eq!(cached_pin(&cache, &server.url).as_deref(), Some(PRIMARY));

    // Non-interactive and no `--yes`: refuse, and name both fingerprints.
    let out = cli(
        &home,
        &["server", "trust", "-c", config_s, "--cache", cache_s],
    );
    assert!(!out.status.success(), "trust must not run unattended");
    let err = stderr(&out);
    assert!(err.contains("--yes"), "{err}");
    assert!(err.contains(PRIMARY), "the old fingerprint is shown: {err}");
    assert!(err.contains(OTHER), "the new fingerprint is shown: {err}");
    assert_eq!(
        cached_pin(&cache, &server.url).as_deref(),
        Some(PRIMARY),
        "a refused trust writes nothing"
    );

    // With `--yes` it pins the new identity.
    let text = expect_ok(
        &cli(
            &home,
            &[
                "server", "trust", "-c", config_s, "--cache", cache_s, "--yes",
            ],
        ),
        "trust --yes",
    );
    assert!(text.contains(PRIMARY), "{text}");
    assert!(text.contains(OTHER), "{text}");
    assert!(text.contains("restart"), "the operator is told: {text}");
    assert_eq!(cached_pin(&cache, &server.url).as_deref(), Some(OTHER));
    // Accepting a fingerprint by hand is TOFU, whatever the old entry claimed.
    assert_eq!(
        cached_kind(&cache, &server.url),
        Some(CacheTrustKind::Tofu),
        "a human override is not a signature"
    );

    // The request really went to the well-known path.
    let requests = server.requested();
    assert!(
        requests
            .iter()
            .any(|line| line.contains("/.well-known/meshly-control.json")),
        "{requests:?}"
    );

    // And the engine now agrees, instead of refusing with `tofu_mismatch`.
    let text = std::fs::read_to_string(&config).expect("read config");
    let config: ClientConfig = toml::from_str(&text).expect("parse config");
    let target = config.resolved_server_target();
    let options = DiscoveryOptions {
        cache_path: Some(cache.clone()),
        anchors: Vec::new(),
    };
    let plane = meshly_core_client::discovery::resolve_with(&target, &options)
        .await
        .expect("resolve after trust");
    assert_eq!(plane.node_id, OTHER);
    assert_eq!(plane.trust, TrustStatus::TofuMatched);

    // A second `trust` finds nothing to do.
    let text = expect_ok(
        &cli(
            &home,
            &[
                "server", "trust", "-c", config_s, "--cache", cache_s, "--yes",
            ],
        ),
        "trust again",
    );
    assert!(text.contains("has not changed"), "{text}");

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn server_trust_refuses_an_identity_only_config() {
    let home = home("server-trust-static");
    let config = home.join("client.toml");
    let config_s = config.to_str().unwrap();

    expect_ok(
        &cli(&home, &["server", "set", PRIMARY, "-c", config_s]),
        "set",
    );

    let out = cli(&home, &["server", "trust", "-c", config_s, "--yes"]);
    assert!(!out.status.success(), "nothing to fetch");
    assert!(stderr(&out).contains("no [server].url"), "{}", stderr(&out));

    let _ = std::fs::remove_dir_all(&home);
}
