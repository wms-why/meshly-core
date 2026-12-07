//! Engine-level tests for the embeddable client.
//!
//! These bind a real Iroh endpoint on loopback/UDP but never touch the
//! control plane: the config has no reachable server, so the control loop
//! just retries in the background. That is exactly the state we cancel from.

use std::time::Duration;

use meshly_core_client::{
    CancellationToken, ClientEvent, ClientPhase, ControlState, RuntimeSnapshot, run,
};
use meshly_core_common::config::RootConfig;
use tokio::sync::mpsc;

/// A client config with no services and its own freshly generated identity.
fn test_config(dir: &tempfile::TempDir) -> RootConfig {
    let identity_path = dir.path().join("identity.key");
    let server = iroh::SecretKey::generate().public().to_string();
    RootConfig {
        server_node_id: Some(server),
        group_token: Some("test-group-token".to_string()),
        common: meshly_core_common::config::CommonConfig {
            identity_path: Some(identity_path),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn run_emits_phase_and_status_then_stops_on_cancel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = test_config(&dir);

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run(cfg, cancel.clone(), tx));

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
}

#[tokio::test]
async fn pre_cancelled_token_returns_promptly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = test_config(&dir);

    let (tx, mut rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    cancel.cancel();

    let outcome = tokio::time::timeout(Duration::from_secs(20), run(cfg, cancel, tx))
        .await
        .expect("run returned promptly for a pre-cancelled token");
    outcome.expect("run returned Ok");

    // The initial snapshot is best-effort here: `run` observes an
    // already-cancelled token and may tear down before the status task
    // publishes it. Drain without asserting.
    while rx.try_recv().is_ok() {}
}

#[tokio::test]
async fn server_config_is_rejected() {
    let mut cfg = RootConfig::default();
    // `[[group]]` presence is what marks a config as server-side.
    cfg.groups.push(meshly_core_common::config::GroupConfig {
        name: "g".to_string(),
        password: None,
        group_token: Some("t".to_string()),
    });

    let (tx, _rx) = mpsc::channel(4);
    let err = run(cfg, CancellationToken::new(), tx)
        .await
        .expect_err("a server config must not start as a client");
    assert!(format!("{err:#}").contains("[[group]]"), "got: {err:#}");
}

/// A client joining two groups describes both in the snapshot, and never
/// leaks a password or a full scope key.
#[tokio::test]
async fn multi_group_config_reports_every_group_without_secrets() {
    use meshly_core_common::config::{CommonConfig, JoinGroupConfig};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = test_config(&dir);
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
    let engine = tokio::spawn(run(cfg, cancel.clone(), tx));

    let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
        let mut last = None;
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap)) => {
                    let both = snap.groups.contains_key("home") && snap.groups.contains_key("work");
                    last = Some(snap);
                    if both {
                        break last.unwrap();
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
