//! Discovery end-to-end: a client with **no** NodeID finds the control plane
//! from a URL, caches it, survives an unreachable discovery endpoint, and
//! refuses a swapped identity until an operator trusts it.
//!
//! Everything below is the production path: the real
//! [`meshly_core_client::run`] with discovery options engine, the real control
//! handler, and the real `meshly-core-server` HTTP ingress bound to loopback in
//! plaintext (which is exactly what the URL validator allows for `127.0.0.1`).
//! The only test seams are the in-memory address lookup (no DNS or relay in a
//! sandbox) and the cache file path — a test that wrote to the platform config
//! directory would be reading and overwriting a real user's TOFU pins.
//!
//! The binary-level half of the CLI contract (`meshly-core-server id --quiet`,
//! `invite` stdout → `decode_invite`) lives in
//! `crates/server/tests/discovery_cli.rs`, because `CARGO_BIN_EXE_*` is
//! package-scoped; the last test here asserts the same library calls the binary
//! makes, so the two cannot drift.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use iroh::Endpoint;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::protocol::Router;
use tempfile::{TempDir, tempdir};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use meshly_core_client::discovery::DiscoveryOptions;
use meshly_core_client::{
    CancellationToken, ClientEvent, ControlState, EngineOptions, RuntimeSnapshot, run,
};
use meshly_core_config::config::{ClientConfig, CommonConfig, ExposeConfig, JoinGroupConfig, ServerTargetConfig};
use meshly_core_server::server_config::{GroupConfig, GroupsPolicyConfig, HttpConfig, ServerConfig};
use meshly_core_proto::discovery::{
    ServerCache, WELL_KNOWN_CONTROL_PATH, normalize_node_id,
};
use meshly_core_proto::invite::{InvitePayload, decode_invite};
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::PolicyEngine;
use meshly_core_server::pool::ProviderConnPool;
use meshly_core_server::registry::ServerState;
use meshly_core_server::{http, identity, invite};

const GROUP: &str = "home";
const PASSWORD: &str = "home-password";
const SERVICE: &str = "web";
const WAIT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Server harness
// ---------------------------------------------------------------------------

struct ControlServer {
    endpoint: Endpoint,
    router: Router,
    state: Arc<ServerState>,
    /// Canonical hex NodeID, i.e. what the discovery document must advertise.
    node_id: String,
    _dir: TempDir,
}

fn group_config(name: &str) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        password: Some(PASSWORD.into()),
        group_token: None,
    }
}

fn make_state() -> Arc<ServerState> {
    ServerState::new(
        &[group_config(GROUP)],
        &GroupsPolicyConfig::default(),
        &[],
    )
}

/// A control plane with its own identity, reachable through `lookup`.
async fn start_control(lookup: &Arc<MemoryLookup>) -> ControlServer {
    let dir = tempdir().unwrap();
    let state = make_state();
    let handler = Arc::new(ControlHandler {
        state: state.clone(),
        config: ControlConfig {
            heartbeat_interval: Duration::from_secs(3600),
            heartbeat_timeout: Duration::from_secs(1800),
            public_scheme: "http",
            public_base_domain: None,
        },
        policy: PolicyEngine::default_free(),
        audit: meshly_core_server::audit::AuditLog::new(),
    });
    let (endpoint, router) = meshly_core_test_support::test_provider_in_lookup(
        dir.path(),
        meshly_core_proto::alpn::alpn_control(),
        handler,
        lookup.clone(),
    )
    .await
    .expect("spawn the control plane");
    let node_id = meshly_core_proto::canonical_node_id(&endpoint.id());
    ControlServer {
        endpoint,
        router,
        state,
        node_id,
        _dir: dir,
    }
}

/// The control plane's loopback discovery listener.
struct DiscoveryListener {
    addr: SocketAddr,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl DiscoveryListener {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Stop serving and wait until the port is actually closed.
    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(WAIT, self.task).await;
        // The client's next attempt must see a refused connection, not a
        // half-closed listener: poll until the port is free.
        for _ in 0..100 {
            match TcpStream::connect(self.addr).await {
                Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(_) => return,
            }
        }
        panic!("the discovery listener on {} never closed", self.addr);
    }
}

/// `[http]` for a loopback, plaintext discovery endpoint.
///
/// `base_domain` is the literal host a client dials here (`127.0.0.1`), which
/// is what makes the apex check match the `Host` header the test client sends.
fn http_config(port: u16) -> HttpConfig {
    let text = format!(
        r#"
[common.logging]
level = "info"

[[group]]
name = "{GROUP}"
password = "{PASSWORD}"

[http]
base_domain = "127.0.0.1"
listen = "127.0.0.1:{port}"
"#
    );
    ServerConfig::load_from_str(&text)
        .expect("valid test server config")
        .http
        .expect("[http] present")
}

/// Bind `port` (0 picks a free one) and serve the discovery component for
/// `server`.
async fn start_discovery(server: &ControlServer, port: u16) -> DiscoveryListener {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap_or_else(|err| panic!("bind discovery on port {port}: {err}"));
    let addr = listener.local_addr().unwrap();
    let cfg = http_config(addr.port());
    let pool = Arc::new(ProviderConnPool::new(server.endpoint.clone()));
    let cancel = CancellationToken::new();
    let task = tokio::spawn(http::serve(
        listener,
        server.state.clone(),
        pool,
        http::IngressOptions {
            http: cfg,
            policies: Vec::new(),
            policy: PolicyEngine::default_free(),
            node_id: server.endpoint.id(),
        },
        cancel.clone(),
    ));
    DiscoveryListener {
        addr,
        cancel,
        task,
    }
}

// ---------------------------------------------------------------------------
// Client harness
// ---------------------------------------------------------------------------

/// A client that names **only** a discovery URL: no `[server].node_id`.
fn discover_config(dir: &Path, url: &str) -> ClientConfig {
    ClientConfig {
        server: Some(ServerTargetConfig {
            url: Some(url.to_string()),
            ..Default::default()
        }),
        common: CommonConfig {
            identity_path: Some(dir.join("identity.key")),
            ..Default::default()
        },
        join: vec![JoinGroupConfig {
            name: GROUP.into(),
            password: PASSWORD.into(),
        }],
        expose: vec![ExposeConfig {
            name: SERVICE.into(),
            // Never dialled: these tests are about the control plane, and a
            // provider that binds a port would only add flakiness.
            local_addr: "127.0.0.1:1".parse().unwrap(),
            shared_secret: None,
            groups: Vec::new(),
        }],
        ..Default::default()
    }
}

fn cache_path(dir: &Path) -> PathBuf {
    dir.join("server-cache.json")
}

fn discovery_options(dir: &Path) -> DiscoveryOptions {
    DiscoveryOptions {
        cache_path: Some(cache_path(dir)),
        anchors: Vec::new(),
    }
}

/// Run the engine until `ready` holds, then stop it.
async fn run_until_ready(
    cfg: ClientConfig,
    discovery: DiscoveryOptions,
    lookup: Arc<MemoryLookup>,
    what: &str,
    ready: impl Fn(&RuntimeSnapshot) -> bool,
) -> RuntimeSnapshot {
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let mut task = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)).with_discovery_options(Some(discovery)), cancel.clone(), tx));

    let snapshot = loop {
        tokio::select! {
            // The engine returning before `ready` is a startup failure: report
            // it instead of hanging until the timeout.
            joined = &mut task => {
                panic!("the engine stopped before {what}: {joined:?}");
            }
            received = rx.recv() => {
                match received {
                    Some(ClientEvent::Status(snapshot)) if ready(&snapshot) => break snapshot,
                    Some(_) => {}
                    None => panic!("the engine closed the status channel before {what}"),
                }
            }
        }
    };

    cancel.cancel();
    let _ = tokio::time::timeout(WAIT, task).await;
    snapshot
}

/// Run the engine and return the startup error it fails with.
async fn run_expect_startup_error(
    cfg: ClientConfig,
    discovery: DiscoveryOptions,
    lookup: Arc<MemoryLookup>,
) -> anyhow::Error {
    let (tx, _rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    match tokio::time::timeout(
        WAIT,
        run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)).with_discovery_options(Some(discovery)), cancel.clone(), tx),
    )
    .await
    {
        Ok(Ok(())) => panic!("the engine started although resolution should have failed"),
        Ok(Err(err)) => err,
        Err(_) => panic!("the engine neither started nor failed within {WAIT:?}"),
    }
}

fn registered(snapshot: &RuntimeSnapshot) -> bool {
    snapshot.control.state == ControlState::Registered
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A client with a URL and nothing else connects, pins the identity, and the
/// server sees the group's service published.
#[tokio::test(flavor = "multi_thread")]
async fn a_url_only_client_discovers_pins_and_registers() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = start_control(&lookup).await;
    let discovery = start_discovery(&server, 0).await;
    let url = discovery.url();

    let dir = tempdir().unwrap();
    // The registry assertion has to happen while the session is live: a
    // disconnected client's registrations are garbage-collected (which is also
    // why the predicate, not a post-hoc read, is the right place for it).
    let state = server.state.clone();
    let snapshot = run_until_ready(
        discover_config(dir.path(), &url),
        discovery_options(dir.path()),
        lookup.clone(),
        "the client registers and publishes",
        move |snapshot| {
            registered(snapshot)
                && state.groups_snapshot().iter().any(|group| {
                    group.display_name == GROUP
                        && group.services.iter().any(|(name, _, _)| name == SERVICE)
                })
        },
    )
    .await;

    assert_eq!(snapshot.control_plane.source, "live", "{}", snapshot.control_plane.source);
    assert_eq!(snapshot.control_plane.mode, "self_hosted");
    assert_eq!(snapshot.control_plane.trust, "tofu_first_use");
    assert_eq!(
        snapshot.control_plane.node_id.as_deref(),
        Some(server.node_id.as_str()),
        "the discovered identity is the one the engine dialled"
    );
    assert_eq!(snapshot.control_plane.url.as_deref(), Some(url.as_str()));

    // The fingerprint is on disk, so the next start can tell "same server" from
    // "somebody swapped it".
    let cache = ServerCache::load(&cache_path(dir.path())).expect("cache written");
    let entry = cache.entry(&url).expect("an entry for the URL");
    assert_eq!(entry.pinned_node_id, server.node_id);
    assert_eq!(entry.server_id.as_deref(), Some("primary"));
    assert!(entry.etag.is_some(), "the client stores the ETag for revalidation");

    // The wait above already proved the registry half: the exposed service
    // was visible in the group, which is what a consumer's `Discover` resolves.

    discovery.shutdown().await;
    server.router.shutdown().await.unwrap();
    server.endpoint.close().await;
}

/// With the discovery endpoint gone, a restart still connects — from the cache.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_survives_an_unreachable_discovery_endpoint() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = start_control(&lookup).await;
    let discovery = start_discovery(&server, 0).await;
    let url = discovery.url();
    let dir = tempdir().unwrap();

    // First start: live resolution, fingerprint pinned.
    let first = run_until_ready(
        discover_config(dir.path(), &url),
        discovery_options(dir.path()),
        lookup.clone(),
        "the first client registers",
        registered,
    )
    .await;
    assert_eq!(first.control_plane.source, "live");

    // The control plane keeps running; only its HTTP discovery endpoint goes
    // away (a proxy outage, a firewall change, a TLS misconfiguration).
    discovery.shutdown().await;

    let second = run_until_ready(
        discover_config(dir.path(), &url),
        discovery_options(dir.path()),
        lookup.clone(),
        "the restarted client registers from the cache",
        registered,
    )
    .await;
    assert_eq!(
        second.control_plane.source, "cached",
        "an unreachable discovery endpoint must degrade to the cache"
    );
    assert_eq!(second.control_plane.trust, "tofu_matched");
    assert_eq!(
        second.control_plane.node_id.as_deref(),
        Some(server.node_id.as_str())
    );

    server.router.shutdown().await.unwrap();
    server.endpoint.close().await;
}

/// A different server behind the same URL is refused until an operator trusts
/// the new fingerprint explicitly.
#[tokio::test(flavor = "multi_thread")]
async fn a_swapped_server_identity_is_refused_until_it_is_trusted() {
    let lookup = Arc::new(MemoryLookup::new());
    let first = start_control(&lookup).await;
    let discovery = start_discovery(&first, 0).await;
    let url = discovery.url();
    let port = discovery.addr.port();
    let dir = tempdir().unwrap();

    // Pin server A.
    let snapshot = run_until_ready(
        discover_config(dir.path(), &url),
        discovery_options(dir.path()),
        lookup.clone(),
        "the first server registers the client",
        registered,
    )
    .await;
    assert_eq!(snapshot.control_plane.trust, "tofu_first_use");

    // The same URL now answers with server B's identity (reinstall, restored
    // backup, or a compromised reverse proxy — the client cannot tell).
    discovery.shutdown().await;
    let second = start_control(&lookup).await;
    assert_ne!(second.node_id, first.node_id);
    let discovery = start_discovery(&second, port).await;
    assert_eq!(discovery.url(), url, "the same URL serves the new identity");

    let err = run_expect_startup_error(
        discover_config(dir.path(), &url),
        discovery_options(dir.path()),
        lookup.clone(),
    )
    .await;
    let rendered = format!("{err:#}");
    assert!(rendered.contains("changed"), "{rendered}");
    assert!(rendered.contains(&first.node_id), "{rendered}");
    assert!(rendered.contains(&second.node_id), "{rendered}");

    // The operator confirms: the pin moves, and the next start connects.
    let mut cache = ServerCache::load(&cache_path(dir.path())).expect("load the cache");
    cache
        .trust_server_fingerprint(&url, &second.node_id, &cache_path(dir.path()))
        .expect("trust the new fingerprint");

    let recovered = run_until_ready(
        discover_config(dir.path(), &url),
        discovery_options(dir.path()),
        lookup.clone(),
        "the trusted server registers the client",
        registered,
    )
    .await;
    assert_eq!(recovered.control_plane.trust, "tofu_matched");
    assert_eq!(
        recovered.control_plane.node_id.as_deref(),
        Some(second.node_id.as_str())
    );

    discovery.shutdown().await;
    second.router.shutdown().await.unwrap();
    second.endpoint.close().await;
    first.router.shutdown().await.unwrap();
    first.endpoint.close().await;
}

/// The CLI surfaces a self-hosted operator pastes around:
/// `meshly-core-server id --quiet` and `invite --format uri`.
///
/// These are the exact library calls `main.rs` makes, so the strings asserted
/// here are the strings the binary prints (the binary-level run lives in
/// `crates/server/tests/discovery_cli.rs`).
#[tokio::test(flavor = "multi_thread")]
async fn the_id_and_invite_commands_describe_the_same_server() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("server.toml");
    let identity_path = dir.path().join("identity.key");
    std::fs::write(
        &config_path,
        format!(
            r#"
[common]
identity_path = "{}"

[[group]]
name = "{GROUP}"
password = "{PASSWORD}"

[http]
base_domain = "mesh.example.com"
listen = "127.0.0.1:8443"
"#,
            identity_path.display()
        ),
    )
    .unwrap();

    let resolved = identity::resolve_path(None, &config_path).expect("identity path");
    assert_eq!(resolved, identity_path);
    let (secret_key, key_path) = identity::load(&resolved).expect("load the identity");

    // `id --quiet`: exactly one line, the canonical NodeID.
    let quiet = identity::format(&secret_key.public(), &key_path, false, true);
    assert_eq!(quiet.lines().count(), 1);
    let node_id = quiet.trim();
    assert_eq!(
        normalize_node_id(node_id).as_deref(),
        Some(node_id),
        "canonical lowercase hex"
    );

    // `invite --format uri`: decodes to the same server.
    let cfg = ServerConfig::load(&config_path).expect("load the config");
    let text = invite::compose(
        &cfg,
        &secret_key.public(),
        &invite::InviteRequest::default(),
        invite::InviteFormat::Uri,
    )
    .expect("compose an invite");
    assert_eq!(text.lines().count(), 1);
    let decoded = decode_invite(text.trim()).expect("the printed code decodes");
    assert_eq!(decoded.server_node_id(), node_id);
    assert_eq!(decoded.url(), Some("https://mesh.example.com"));

    // A group code carries the join credential, so `import` can do both.
    let group_text = invite::compose(
        &cfg,
        &secret_key.public(),
        &invite::InviteRequest {
            group: Some(GROUP.into()),
            ..Default::default()
        },
        invite::InviteFormat::Uri,
    )
    .expect("compose a group invite");
    match decode_invite(group_text.trim()).expect("decodes") {
        InvitePayload::Group(group) => {
            assert_eq!(group.srv, node_id);
            assert_eq!(group.group, GROUP);
            assert_eq!(group.password, PASSWORD);
            assert_eq!(group.url.as_deref(), Some("https://mesh.example.com"));
        }
        other => panic!("expected a group invite, got {}", other.kind()),
    }

    // The discovery document the server would serve names the same identity.
    let http_cfg = cfg.http.as_ref().expect("[http] present");
    let document =
        meshly_core_server::discovery::generated_document(http_cfg, &secret_key.public())
            .expect("generated document");
    assert_eq!(document.servers[0].node_id, node_id);
    assert!(document.default_server_id == "primary");
    assert!(WELL_KNOWN_CONTROL_PATH.ends_with("meshly-control.json"));
}
