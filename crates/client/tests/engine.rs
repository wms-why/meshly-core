//! Engine-level tests for the embeddable client.
//!
//! These bind a real Iroh endpoint on loopback/UDP and dial a local probe
//! server for the startup reachability gate; the control plane itself never
//! answers `Hello`, so the control loop stays in its pre-registration states.

use std::sync::Arc;
use std::time::Duration;

use iroh::Endpoint;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use meshly_core_client::expose::{ExposeHandler, ExposeSpec};
use meshly_core_client::status::{FeatureKind, feature_statuses};
use meshly_core_client::{
    AuthCredential, CancellationToken, ClientEvent, ClientPhase, ConsumerState, ControlState,
    EngineOptions, RuntimeSnapshot, is_config_invalid, is_server_unreachable,
    is_startup_not_ready, run,
};
use meshly_core_proto::alpn::{alpn_control, alpn_for_service};
use meshly_core_config::config::{ClientConfig, ConsumeConfig, JoinGroupConfig, ServerTargetConfig, StaticConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// Accepts the startup probe connection and holds it until the client closes.
#[derive(Debug)]
struct ProbeServer;

impl ProtocolHandler for ProbeServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let _ = conn.closed().await;
        Ok(())
    }
}

/// Spawn an endpoint that answers the control ALPN well enough for the
/// startup reachability probe (connect + close, no `Hello`).
async fn spawn_probe_server(
    dir: &tempfile::TempDir,
    lookup: &Arc<MemoryLookup>,
) -> (Endpoint, Router) {
    meshly_core_test_support::test_provider_in_lookup(
        dir.path(),
        alpn_control(),
        Arc::new(ProbeServer),
        lookup.clone(),
    )
    .await
    .expect("spawn probe server")
}

/// A client config with no services and its own freshly generated identity.
fn test_config(dir: &tempfile::TempDir, server_node_id: &str) -> ClientConfig {
    let identity_path = dir.path().join("identity.key");
    ClientConfig {
        server_node_id: Some(server_node_id.to_string()),
        group_token: Some("test-group-token".to_string()),
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(identity_path),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn run_emits_phase_and_status_then_stops_on_cancel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempfile::tempdir().expect("server tempdir");
    let (server, router) = spawn_probe_server(&server_dir, &lookup).await;
    let cfg = test_config(&dir, &server.id().to_string());

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    // Starting → EndpointBound is the proof the config started successfully.
    let mut phase_started = false;
    let mut phase_bound = false;
    let mut got_status = false;
    let mut bound_node_id = None;

    let collect = async {
        while !(phase_started && phase_bound && got_status) {
            match rx.recv().await {
                Some(ClientEvent::Phase(ClientPhase::Starting)) => phase_started = true,
                Some(ClientEvent::Phase(ClientPhase::EndpointBound { node_id })) => {
                    phase_bound = true;
                    bound_node_id = Some(node_id);
                }
                Some(ClientEvent::Status(snap)) => {
                    got_status = true;
                    assert_status_is_initial(&snap);
                }
                Some(_) => {}
                None => panic!("engine closed the event channel before reporting startup"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), collect)
        .await
        .expect("engine reported starting + endpoint bound + initial status");

    // The NodeID in the event must be the one the identity file yields.
    let node_id = bound_node_id.expect("EndpointBound carried a node id");
    assert_eq!(
        meshly_core_client::node_id(Some(&dir.path().join("identity.key"))).expect("node id"),
        node_id
    );

    cancel.cancel();

    // Directly after cancelling, `run` must return promptly. No task outlives
    // the future: teardown aborts and joins every spawned task, then closes
    // the endpoint before returning.
    let outcome = tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("run returned after cancel")
        .expect("run task did not panic");
    outcome.expect("run returned Ok");

    // Stopping/Stopped go through `try_send`, so they are best-effort: drain
    // whatever is left without asserting on it.
    while rx.try_recv().is_ok() {}
    router.shutdown().await.ok();
}

#[tokio::test]
async fn unreachable_control_plane_fails_startup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = test_config(&dir, &iroh::SecretKey::generate().public().to_string());
    let (tx, _rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let err = tokio::time::timeout(
        Duration::from_secs(20),
        run(cfg, EngineOptions::default().with_address_lookup(Some(Arc::new(MemoryLookup::new()))), cancel, tx),
    )
    .await
    .expect("unreachable server fails startup promptly")
    .expect_err("startup must fail when the control plane is unreachable");
    assert!(is_server_unreachable(&err), "{err:#}");
}

#[tokio::test]
async fn direct_consumer_starts_when_the_control_plane_is_unreachable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let provider = iroh::SecretKey::generate().public();
    let cfg = ClientConfig {
        server_node_id: Some(iroh::SecretKey::generate().public().to_string()),
        consume: vec![ConsumeConfig {
            name: "probe".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("service-secret".into()),
            group: None,
            node_id: Some(provider.to_string()),
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate().expect("direct config is valid");

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(Arc::new(MemoryLookup::new()))), cancel.clone(), tx));

    let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap))
                    if snap
                        .consumers
                        .get("probe")
                        .is_some_and(|c| c.local_addr.is_some()) =>
                {
                    break snap;
                }
                Some(_) => {}
                None => panic!("engine closed before the direct consumer bound"),
            }
        }
    })
    .await
    .expect("direct consumer started despite the unreachable control plane");
    assert!(!snapshot.control_plane_required, "{snapshot:?}");
    assert!(snapshot.control_plane.node_id.is_none(), "{snapshot:?}");
    assert!(meshly_core_client::status::is_healthy(&snapshot));
    assert!(snapshot.groups.is_empty());
    let consumer = &snapshot.consumers["probe"];
    assert_ne!(consumer.state, ConsumerState::Deferred);
    assert!(consumer.local_addr.is_some());

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("run returned after cancel")
        .expect("run task did not panic")
        .expect("run returned Ok");
}

#[tokio::test]
async fn group_less_signed_out_config_starts_without_a_reachable_control_plane() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = ClientConfig {
        server_node_id: Some(iroh::SecretKey::generate().public().to_string()),
        consume: vec![ConsumeConfig {
            name: "probe".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("service-secret".into()),
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate().expect("group-less config is valid");

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(Arc::new(MemoryLookup::new()))), cancel.clone(), tx));

    let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap))
                    if snap
                        .consumers
                        .get("probe")
                        .is_some_and(|c| c.state == ConsumerState::Deferred) =>
                {
                    break snap;
                }
                Some(_) => {}
                None => panic!("engine closed before reporting deferred consumer"),
            }
        }
    })
    .await
    .expect("group-less signed-out engine starts without the control plane");
    assert!(!snapshot.control_plane_required, "{snapshot:?}");
    assert!(snapshot.control_plane.node_id.is_none(), "{snapshot:?}");
    assert!(snapshot.groups.is_empty());
    assert!(
        meshly_core_client::status::is_healthy(&snapshot),
        "{snapshot:?}"
    );
    let consumer = &snapshot.consumers["probe"];
    assert_eq!(consumer.state, ConsumerState::Deferred);
    assert!(consumer.local_addr.is_none());

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("run returned after cancel")
        .expect("run task did not panic")
        .expect("run returned Ok");
}

#[tokio::test]
async fn self_hosted_url_without_relay_fails_startup_when_discovery_is_unreachable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = ClientConfig {
        server: Some(ServerTargetConfig {
            url: Some("http://127.0.0.1:1".into()),
            ..Default::default()
        }),
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    let (tx, _rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let err = tokio::time::timeout(
        Duration::from_secs(25),
        run(cfg, EngineOptions::default().with_address_lookup(Some(Arc::new(MemoryLookup::new()))), cancel, tx),
    )
    .await
    .expect("unreachable discovery fails startup promptly")
    .expect_err("a self-hosted URL target without a relay must not fall back to n0");
    assert!(is_startup_not_ready(&err), "{err:#}");
    assert!(!is_server_unreachable(&err), "{err:#}");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("relay_url"), "{rendered}");
}

#[tokio::test]
async fn join_group_still_fails_when_the_control_plane_is_unreachable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = ClientConfig {
        server_node_id: Some(iroh::SecretKey::generate().public().to_string()),
        join: vec![JoinGroupConfig {
            name: "home".into(),
            password: "home-password".into(),
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    let (tx, _rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let err = tokio::time::timeout(
        Duration::from_secs(25),
        run(cfg, EngineOptions::default().with_address_lookup(Some(Arc::new(MemoryLookup::new()))), cancel, tx),
    )
    .await
    .expect("unreachable server fails startup promptly")
    .expect_err("a joined config needs a reachable control plane");
    assert!(is_server_unreachable(&err), "{err:#}");
}

#[tokio::test]
async fn signed_in_group_less_client_still_fails_when_the_control_plane_is_unreachable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = ClientConfig {
        server_node_id: Some(iroh::SecretKey::generate().public().to_string()),
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    let (tx, _rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let err = tokio::time::timeout(
        Duration::from_secs(25),
        run(cfg, EngineOptions::default().with_auth(AuthCredential::Bearer("signed-in-token".into())).with_address_lookup(Some(Arc::new(MemoryLookup::new()))), cancel, tx),
    )
    .await
    .expect("unreachable server fails startup promptly")
    .expect_err("a signed-in client needs a reachable control plane");
    assert!(is_server_unreachable(&err), "{err:#}");
}

#[tokio::test]
async fn pre_cancelled_token_returns_promptly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = test_config(&dir, &iroh::SecretKey::generate().public().to_string());

    let (tx, mut rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    cancel.cancel();

    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        run(cfg, EngineOptions::default().with_address_lookup(Some(Arc::new(MemoryLookup::new()))), cancel, tx),
    )
    .await
    .expect("run returned promptly for a pre-cancelled token");
    outcome.expect("run returned Ok");

    // The initial snapshot is best-effort here: `run` observes an
    // already-cancelled token and may tear down before the status task
    // publishes it. Drain without asserting.
    while rx.try_recv().is_ok() {}
}

/// The role split is a type-level fact: a `server.toml` body does not even
/// deserialize into a `ClientConfig`, so the engine needs no "am I really the
/// client?" guard on its way in.
#[test]
fn server_toml_is_not_a_client_config() {
    let server_toml = r#"
[[group]]
name = "g"
group_token = "t"
"#;
    let err = toml::from_str::<ClientConfig>(server_toml)
        .expect_err("a server.toml must not deserialize as a ClientConfig");
    assert!(format!("{err}").contains("group"), "got: {err}");
}

/// An embedder may build `ClientConfig` directly, bypassing `load_from_str`.
/// The engine validates it itself and reports a typed config error instead of
/// silently treating an unknown group as a deferred consumer.
#[tokio::test]
async fn engine_rejects_unvalidated_multi_group_config_with_unknown_group() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempfile::tempdir().expect("server tempdir");
    let (server, router) = spawn_probe_server(&server_dir, &lookup).await;

    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        join: vec![
            JoinGroupConfig {
                name: "home".into(),
                password: "home-password".into(),
            },
            JoinGroupConfig {
                name: "work".into(),
                password: "work-password".into(),
            },
        ],
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: None,
            group: Some("typo".into()),
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };

    let (tx, _rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let err = tokio::time::timeout(
        Duration::from_secs(20),
        run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel, tx),
    )
    .await
    .expect("engine validates config before any discovery/probe")
    .expect_err("unknown group must fail startup");
    assert!(
        is_config_invalid(&err),
        "expected ConfigInvalid, got: {err:#}"
    );
    assert!(format!("{err:#}").contains("typo"), "{err:#}");
    router.shutdown().await.ok();
}

#[tokio::test]
async fn engine_accepts_unvalidated_multi_group_consumer_with_valid_group() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempfile::tempdir().expect("server tempdir");
    let (server, router) = spawn_probe_server(&server_dir, &lookup).await;

    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        join: vec![
            JoinGroupConfig {
                name: "home".into(),
                password: "home-password".into(),
            },
            JoinGroupConfig {
                name: "work".into(),
                password: "work-password".into(),
            },
        ],
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: None,
            group: Some("home".into()),
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap))
                    if snap
                        .consumers
                        .get("db")
                        .is_some_and(|c| c.local_addr.is_some()) =>
                {
                    break snap;
                }
                Some(_) => {}
                None => panic!("engine closed before consumer started"),
            }
        }
    })
    .await
    .expect("valid group config starts and binds consumer");
    assert_eq!(snapshot.consumers["db"].group.as_deref(), Some("home"));

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("run returned after cancel")
        .expect("run task did not panic")
        .expect("run returned Ok");
    router.shutdown().await.ok();
}

/// A missing `[[static]].root_dir` is a per-feature gap: the engine starts,
/// the handler stays mounted, and status reports the feature unavailable with
/// the concrete filesystem reason.
#[tokio::test]
async fn missing_static_root_dir_starts_and_is_reported_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempfile::tempdir().expect("server tempdir");
    let (server, router) = spawn_probe_server(&server_dir, &lookup).await;
    let missing = dir.path().join("missing-root-dir");
    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        group_token: Some("test-group-token".to_string()),
        static_services: vec![StaticConfig {
            name: "files".into(),
            root_dir: missing.clone(),
            allow_directory_listing: false,
            shared_secret: Some("service-secret".into()),
            groups: Vec::new(),
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    let cfg_for_status = cfg.clone();

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap)) if snap.control_plane.node_id.is_some() => {
                    break snap;
                }
                Some(_) => {}
                None => panic!("engine closed before reporting status"),
            }
        }
    })
    .await
    .expect("engine started despite missing root_dir");

    let features = feature_statuses(&cfg_for_status, &snapshot);
    let files = features
        .iter()
        .find(|f| f.kind == FeatureKind::Static && f.name == "files")
        .expect("static feature entry");
    assert!(!files.available, "{files:?}");
    let reason = files.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("root_dir") && reason.contains("does not exist"),
        "unexpected reason: {reason:?}"
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("run returned after cancel")
        .expect("run task did not panic")
        .expect("run returned Ok");
    router.shutdown().await.ok();
}

/// The startup contract: a config with no group, no login and no provider
/// section still starts and reports healthy once the control plane is
/// reachable. Consumers are deferred (no local listener) without a session.
#[tokio::test]
async fn group_less_config_starts_and_defers_consumers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempfile::tempdir().expect("server tempdir");
    let (server, router) = spawn_probe_server(&server_dir, &lookup).await;

    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        consume: vec![ConsumeConfig {
            name: "probe".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("service-secret".into()),
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate().expect("group-less config is valid");

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap)) if snap.consumers.contains_key("probe") => {
                    break snap;
                }
                Some(_) => {}
                None => panic!("engine closed before reporting status"),
            }
        }
    })
    .await
    .expect("zero-group engine reported status");
    assert!(snapshot.groups.is_empty());
    assert!(
        meshly_core_client::status::is_healthy(&snapshot),
        "{snapshot:?}"
    );
    let consumer = &snapshot.consumers["probe"];
    assert_eq!(consumer.state, ConsumerState::Deferred);
    assert!(
        consumer.local_addr.is_none(),
        "no listener binds without a session"
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("run returned after cancel")
        .expect("run task did not panic")
        .expect("run returned Ok");
    router.shutdown().await.ok();
}

/// A consume entry with an explicit provider `node_id` is a direct
/// node-to-node pairing: it starts (binds its local listener) with no group
/// and no control session.
#[tokio::test]
async fn direct_consumer_starts_without_a_group_or_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempfile::tempdir().expect("server tempdir");
    let (server, router) = spawn_probe_server(&server_dir, &lookup).await;
    let provider = iroh::SecretKey::generate().public();

    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        consume: vec![ConsumeConfig {
            name: "probe".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("service-secret".into()),
            group: None,
            node_id: Some(provider.to_string()),
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate().expect("direct consumer config is valid");

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap))
                    if snap
                        .consumers
                        .get("probe")
                        .is_some_and(|c| c.local_addr.is_some()) =>
                {
                    break snap;
                }
                Some(_) => {}
                None => panic!("engine closed before the direct consumer bound"),
            }
        }
    })
    .await
    .expect("direct consumer bound without a session");
    let consumer = &snapshot.consumers["probe"];
    assert_ne!(consumer.state, ConsumerState::Deferred);
    assert_eq!(consumer.group.as_deref(), Some("direct"));
    assert!(consumer.local_addr.is_some());
    assert!(snapshot.groups.is_empty());

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("run returned after cancel")
        .expect("run task did not panic")
        .expect("run returned Ok");
    router.shutdown().await.ok();
}

/// A client joining two groups describes both in the snapshot, and never
/// leaks a password or a full scope key.
#[tokio::test]
async fn multi_group_config_reports_every_group_without_secrets() {
    use meshly_core_config::config::{CommonConfig, JoinGroupConfig};

    let dir = tempfile::tempdir().expect("tempdir");
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempfile::tempdir().expect("server tempdir");
    let (server, router) = spawn_probe_server(&server_dir, &lookup).await;
    let mut cfg = test_config(&dir, &server.id().to_string());
    cfg.group_token = None;
    cfg.join = vec![
        JoinGroupConfig {
            name: "home".into(),
            password: "home-secret-password".into(),
        },
        JoinGroupConfig {
            name: "work".into(),
            password: "work-secret-password".into(),
        },
    ];
    cfg.common = CommonConfig {
        identity_path: Some(dir.path().join("identity.key")),
        ..Default::default()
    };

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap)) => {
                    let both = snap.groups.contains_key("home") && snap.groups.contains_key("work");
                    if both {
                        break snap;
                    }
                }
                None => panic!("engine closed the event channel before a status arrived"),
                _ => {}
            }
        }
    })
    .await
    .expect("a status describing both groups arrived");

    assert_eq!(snapshot.groups.len(), 2);
    for name in ["home", "work"] {
        let group = &snapshot.groups[name];
        assert_eq!(group.kind, "derived");
        assert!(group.scope_key_prefix.starts_with("g1:"));
        assert_eq!(group.scope_key_prefix.len(), 10, "prefix is redacted");
    }

    let json = serde_json::to_string(&snapshot).expect("snapshot serializes");
    for secret in ["home-secret-password", "work-secret-password"] {
        assert!(!json.contains(secret), "snapshot leaked {secret:?}");
    }
    // Only the redacted 10-char prefix appears, once per group; the full
    // 67-char scope key is never in the snapshot.
    assert_eq!(
        json.matches("g1:").count(),
        2,
        "one redacted prefix per group"
    );
    assert!(!json.contains(&"a".repeat(64)));

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("run returned after cancel")
        .expect("run task did not panic")
        .expect("run returned Ok");
    while rx.try_recv().is_ok() {}
    router.shutdown().await.ok();
}

fn assert_status_is_initial(snap: &RuntimeSnapshot) {
    // The control task may already have moved to `Registering` by the time the
    // first snapshot is read, so only the pre-registration states are legal.
    assert!(
        matches!(
            snap.control.state,
            ControlState::Unregistered | ControlState::Registering
        ),
        "unexpected initial control state: {:?}",
        snap.control.state
    );
    assert!(snap.consumers.is_empty());
}

async fn spawn_echo_backend() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match tcp.read(&mut buf).await {
                        Ok(0) => {
                            let _ = tcp.shutdown().await;
                            return;
                        }
                        Ok(n) => {
                            if tcp.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            });
        }
    });
    addr
}

/// A direct consumer paired with a real provider exchanges bytes end to end,
/// with no group and no server subscription involved.
#[tokio::test]
async fn direct_consumer_forwards_to_a_real_provider_without_a_group() {
    let lookup = Arc::new(MemoryLookup::new());
    let backend = spawn_echo_backend().await;

    let provider_dir = tempfile::tempdir().expect("provider tempdir");
    let handler = Arc::new(ExposeHandler {
        spec: Arc::new(ExposeSpec {
            name: "probe".into(),
            local_addr: backend,
            accepted_secrets: vec![b"direct-secret".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        }),
    });
    let (provider, provider_router) = meshly_core_test_support::test_provider_in_lookup(
        provider_dir.path(),
        alpn_for_service("probe").unwrap(),
        handler,
        lookup.clone(),
    )
    .await
    .expect("spawn provider");

    let server_dir = tempfile::tempdir().expect("server tempdir");
    let (server, server_router) = spawn_probe_server(&server_dir, &lookup).await;

    let dir = tempfile::tempdir().expect("client tempdir");
    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        consume: vec![ConsumeConfig {
            name: "probe".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("direct-secret".into()),
            group: None,
            node_id: Some(provider.id().to_string()),
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: meshly_core_config::config::CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate().expect("direct config validates");

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, EngineOptions::default().with_address_lookup(Some(lookup)), cancel.clone(), tx));

    let local_addr = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap)) => {
                    if let Some(addr) = snap
                        .consumers
                        .get("probe")
                        .and_then(|c| c.local_addr.clone())
                    {
                        break addr;
                    }
                }
                Some(_) => {}
                None => panic!("engine closed before direct consumer bound"),
            }
        }
    })
    .await
    .expect("direct consumer bound");
    let local_addr: std::net::SocketAddr = local_addr.parse().unwrap();

    let mut tcp = tokio::net::TcpStream::connect(local_addr)
        .await
        .expect("connect local consumer");
    tcp.write_all(b"hello-direct").await.unwrap();
    let mut got = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(10), tcp.read_exact(&mut got))
        .await
        .expect("echo read timed out")
        .expect("echo read failed");
    assert_eq!(&got, b"hello-direct");

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    server_router.shutdown().await.ok();
    provider_router.shutdown().await.ok();
}
