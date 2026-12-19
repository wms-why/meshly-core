//! Node-group end-to-end engine tests.
//!
//! These run the real [`meshly_core_client::run`] engine against a real
//! `ControlHandler`/`ServerState` (or a scripted old server), over a shared
//! in-memory address lookup so no DNS or relay is involved.
//!
//! `EngineOptions::address_lookup` is the test seam that lets the engine
//! resolve a same-host server; production `run` is unchanged.


use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::Endpoint;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use meshly_core_client::{
    CancellationToken, ClientEvent, EngineOptions, GroupStatus, RuntimeSnapshot, run,
};
use meshly_core_config::config::{ClientConfig, CommonConfig, ExposeConfig, JoinGroupConfig};
use meshly_core_server::server_config::{GroupConfig, GroupsPolicyConfig};
use meshly_core_proto::protocol::{CONTROL_DISCOVER, CONTROL_HELLO, Frame, HelloOk, RegisterOk};

use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::registry::ServerState;

fn password_group(name: &str, password: &str) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        password: Some(password.into()),
        group_token: None,
    }
}

fn make_state(pairs: &[(&str, &str)]) -> Arc<ServerState> {
    let groups: Vec<GroupConfig> = pairs
        .iter()
        .map(|(name, password)| password_group(name, password))
        .collect();
    ServerState::new(&groups, &GroupsPolicyConfig::default(), &[])
}

fn make_handler(state: Arc<ServerState>) -> Arc<ControlHandler> {
    Arc::new(ControlHandler {
        state,
        config: ControlConfig {
            heartbeat_interval: Duration::from_secs(3600),
            heartbeat_timeout: Duration::from_secs(1800),
            public_scheme: "https",
            public_base_domain: None,
        },
        policy: meshly_core_server::policy::PolicyEngine::default_free(),
        audit: meshly_core_server::audit::AuditLog::new(),
    })
}

/// Spawn the real control handler on the shared lookup.
async fn spawn_control_server(
    state: Arc<ServerState>,
    lookup: Arc<MemoryLookup>,
) -> (Endpoint, Router) {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_provider_in_lookup(
        dir.path(),
        meshly_core_proto::alpn::alpn_control(),
        make_handler(state),
        lookup,
    )
    .await
    .unwrap()
}

/// A minimal `ClientConfig` with its own identity file.
fn base_config(dir: &tempfile::TempDir, server: &Endpoint) -> ClientConfig {
    ClientConfig {
        server_node_id: Some(server.id().to_string()),
        common: CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn expose(name: &str, groups: &[&str]) -> ExposeConfig {
    ExposeConfig {
        name: name.into(),
        // Never dialled in these tests: the handlers only bind logically.
        local_addr: "127.0.0.1:1".parse::<SocketAddr>().unwrap(),
        shared_secret: None,
        groups: groups.iter().map(|g| (*g).to_string()).collect(),
    }
}

/// Wait until a status snapshot satisfies `predicate`.
async fn wait_for_status<F>(
    events: &mut mpsc::Receiver<ClientEvent>,
    timeout: Duration,
    what: &str,
    predicate: F,
) -> RuntimeSnapshot
where
    F: Fn(&RuntimeSnapshot) -> bool,
{
    tokio::time::timeout(timeout, async {
        loop {
            match events.recv().await {
                Some(ClientEvent::Status(snap)) if predicate(&snap) => return snap,
                Some(_) => {}
                None => panic!("engine closed the event channel while waiting for {what}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

fn service_names(group: &GroupStatus) -> BTreeMap<String, Vec<String>> {
    group
        .peers
        .iter()
        .map(|peer| {
            (
                peer.node_id.clone(),
                peer.services.iter().map(|s| s.name.clone()).collect(),
            )
        })
        .collect()
}

fn all_services(group: &GroupStatus) -> Vec<String> {
    let mut names: Vec<String> = group
        .peers
        .iter()
        .flat_map(|p| p.services.iter().map(|s| s.name.clone()))
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------
// (a) One engine, two groups: services never leak, discovery is live.
// ---------------------------------------------------------------------
#[tokio::test]
async fn engine_isolates_two_groups_and_populates_discovery_on_registered() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[("home", "home-pw"), ("work", "work-pw")]);
    let (server, router) = spawn_control_server(state, lookup.clone()).await;

    let dir = tempdir().unwrap();
    let mut cfg = base_config(&dir, &server);
    cfg.join = vec![
        JoinGroupConfig {
            name: "home".into(),
            password: "home-pw".into(),
        },
        JoinGroupConfig {
            name: "work".into(),
            password: "work-pw".into(),
        },
    ];
    cfg.expose = vec![expose("nas", &["home"]), expose("db", &["work"])];

    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    // The key assertion for the `peers` / `--status` race: by the time the
    // engine reports this group `Registered`, its peers are already filled in.
    let snapshot = wait_for_status(
        &mut rx,
        Duration::from_secs(20),
        "both groups registered with peers",
        |snap| {
            snap.groups.len() == 2
                && snap.groups.values().all(|g| {
                    g.control.state == meshly_core_client::ControlState::Registered
                        && !g.peers.is_empty()
                })
        },
    )
    .await;

    let home = &snapshot.groups["home"];
    let work = &snapshot.groups["work"];

    // Each group sees only the service scoped to it — the same process
    // registers `nas` in home and `db` in work, so a leak would show both.
    assert_eq!(all_services(home), vec!["nas".to_string()], "home services");
    assert_eq!(all_services(work), vec!["db".to_string()], "work services");
    assert!(
        !all_services(home).contains(&"db".to_string()),
        "db must not leak into home"
    );
    assert!(
        !all_services(work).contains(&"nas".to_string()),
        "nas must not leak into work"
    );

    // One peer (this engine) in each group, keyed by canonical hex NodeID,
    // and the grouping is by peer so repeated service names cannot confuse it.
    for group in [home, work] {
        assert_eq!(group.peers.len(), 1, "only this client is online");
        assert_eq!(group.peers[0].node_id.len(), 64);
        assert!(
            group.peers[0]
                .node_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "node ids are canonical lowercase hex"
        );
        assert_eq!(service_names(group).len(), 1);
    }
    // The aggregate `control` stays `Registered` for embedders that predate
    // per-group status.
    assert_eq!(
        snapshot.control.state,
        meshly_core_client::ControlState::Registered
    );
    // And nothing in the snapshot carries a password.
    let json = serde_json::to_string(&snapshot).unwrap();
    assert!(!json.contains("home-pw") && !json.contains("work-pw"));

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// (b) Old server (no `"discover"` capability): never sent tag 0x1B.
// ---------------------------------------------------------------------

/// A scripted control server that answers `Hello` with no capabilities and
/// records every frame tag it receives.
#[derive(Debug, Clone, Default)]
struct OldServer {
    tags: Arc<Mutex<Vec<u8>>>,
}

impl OldServer {
    fn tags(&self) -> Vec<u8> {
        self.tags.lock().unwrap().clone()
    }
}

impl ProtocolHandler for OldServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => return Ok(()),
            };
            let frame = match Frame::read_from(&mut recv).await {
                Ok(frame) => frame,
                Err(_) => continue,
            };
            self.tags.lock().unwrap().push(frame.tag());
            match frame {
                Frame::Hello(_) => {
                    let _ = Frame::HelloOk(HelloOk {
                        session_id: 7,
                        capabilities: Vec::new(),
                        authenticated: None,
                    })
                    .write_to(&mut send)
                    .await;
                }
                Frame::Register(reg) => {
                    let _ = Frame::RegisterOk(RegisterOk {
                        service: reg.service,
                    })
                    .write_to(&mut send)
                    .await;
                }
                _ => {}
            }
            let _ = send.shutdown().await;
        }
    }

    async fn shutdown(&self) {}
}

#[tokio::test]
async fn old_server_never_receives_a_discover_frame() {
    let lookup = Arc::new(MemoryLookup::new());
    let handler = Arc::new(OldServer::default());
    let dir = tempdir().unwrap();
    let (server, router) = meshly_core_test_support::test_provider_in_lookup(
        dir.path(),
        meshly_core_proto::alpn::alpn_control(),
        handler.clone(),
        lookup.clone(),
    )
    .await
    .unwrap();

    let dir = tempdir().unwrap();
    let mut cfg = base_config(&dir, &server);
    // A legacy token config with one service, so Registration runs too.
    cfg.group_token = Some("legacy-test-token".into());
    cfg.expose = vec![expose("web", &[])];
    // Legacy configs have no group data_key, so a service needs an explicit
    // secret to pass the engine's own config validation.
    cfg.expose[0].shared_secret = Some("legacy-service-secret".into());

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    let snapshot = wait_for_status(
        &mut rx,
        Duration::from_secs(20),
        "registered against the old server",
        |snap| snap.control.state == meshly_core_client::ControlState::Registered,
    )
    .await;
    assert_eq!(snapshot.groups["default"].kind, "legacy");
    assert!(snapshot.groups["default"].peers.is_empty());

    // Give the engine a window in which it would have sent `Discover` if it
    // trusted the (missing) capability.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let tags = handler.tags();
    assert!(
        tags.contains(&CONTROL_HELLO),
        "expected a Hello, got tags {tags:?}"
    );
    assert!(
        !tags.contains(&CONTROL_DISCOVER),
        "old server must never receive a Discover (0x1B) frame, got {tags:?}"
    );
    assert_eq!(
        tags.iter().filter(|t| **t == CONTROL_HELLO).count(),
        1,
        "one control session: {tags:?}"
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}
