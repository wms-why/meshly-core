//! Client-side config-edit tests (`config-edit`, G4).
//!
//! Scripted fake servers exercise the real client library: capability-gated
//! Hello advertisement, target state updates, server-opened request dispatch
//! with timeout/panic answers, and the gated initiator API.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::Endpoint;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use serde_json::json;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, mpsc};

use meshly_core_client::control_client::{
    Registration, register_with_server, register_with_server_with_config_edit,
};
use meshly_core_client::{
    AuthCredential, CAPABILITY_CONFIG_EDIT, CancellationToken, ClientCommand, ClientEvent,
    ClientPhase, ConfigEditEndpoint, ConfigEditError, ConfigEditErrorKind, ConfigEditHandler,
    ConfigEditRequest, ConfigEditResponse, ConfigEditState, config_edit,
    run_with_auth_config_edit_commands_and_address_lookup, run_with_config_edit_and_address_lookup,
    run_with_config_edit_commands_and_address_lookup,
    run_with_config_edit_commands_and_address_lookup_with_timeout,
};
use meshly_core_common::alpn::alpn_control;
use meshly_core_common::auth::{EntitlementClaims, sign_entitlement_token};
use meshly_core_common::config::{ClientConfig, CommonConfig};
use meshly_core_common::protocol::{
    CAPABILITY_DISCOVER, ConfigEditResult, DiscoverOk, Frame, HelloOk, PeerInfo,
};

fn registration() -> Registration {
    Registration {
        scope_key: "legacy-test-token".into(),
        client_info: "config-edit-client-test/0.1".into(),
        node_label: None,
        services: Vec::new(),
        publishes: Vec::new(),
    }
}

async fn make_client(lookup: Arc<MemoryLookup>) -> Endpoint {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap()
        .0
}

fn payload() -> serde_json::Value {
    json!({
        "schemaVersion": 1,
        "ops": [{"op": "delete", "table": "ssh", "name": "old-ssh"}]
    })
}

/// Scripted server for the low-level client API tests.
#[derive(Debug)]
struct ScriptedControlServer {
    hello_caps: Vec<String>,
    captured: Mutex<Vec<Frame>>,
    responses: Mutex<VecDeque<Frame>>,
    discover_peers: Mutex<VecDeque<Vec<PeerInfo>>>,
    stall_config_edit: bool,
}

impl ScriptedControlServer {
    fn new(hello_caps: Vec<String>, responses: Vec<Frame>) -> Arc<Self> {
        Arc::new(Self {
            hello_caps,
            captured: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
            discover_peers: Mutex::new(VecDeque::new()),
            stall_config_edit: false,
        })
    }

    fn new_stalling_config_edit(hello_caps: Vec<String>) -> Arc<Self> {
        Arc::new(Self {
            hello_caps,
            captured: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::new()),
            discover_peers: Mutex::new(VecDeque::new()),
            stall_config_edit: true,
        })
    }

    fn push_discover_peers(&self, peers: Vec<PeerInfo>) {
        self.discover_peers.lock().unwrap().push_back(peers);
    }

    fn captured(&self) -> Vec<Frame> {
        self.captured.lock().unwrap().clone()
    }
}

impl ProtocolHandler for ScriptedControlServer {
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
            self.captured.lock().unwrap().push(frame.clone());
            if matches!(frame, Frame::ConfigEdit(_)) && self.stall_config_edit {
                tokio::select! {
                    _ = conn.closed() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
                let _ = send.shutdown().await;
                continue;
            }
            let response = match frame {
                Frame::Hello(_) => Some(Frame::HelloOk(HelloOk {
                    session_id: 1,
                    capabilities: self.hello_caps.clone(),
                    authenticated: Some(true),
                })),
                Frame::Discover(_) => {
                    let peers = self
                        .discover_peers
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_default();
                    Some(Frame::DiscoverOk(DiscoverOk { peers }))
                }
                Frame::ConfigEdit(_) => self.responses.lock().unwrap().pop_front(),
                _ => None,
            };
            if let Some(response) = response {
                let _ = response.write_to(&mut send).await;
            }
            let _ = send.shutdown().await;
        }
    }

    async fn shutdown(&self) {}
}

async fn spawn_scripted(
    handler: Arc<ScriptedControlServer>,
    lookup: Arc<MemoryLookup>,
) -> (Endpoint, Router) {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_provider_in_lookup(dir.path(), alpn_control(), handler, lookup)
        .await
        .unwrap()
}

async fn connect(endpoint: &Endpoint, server: &Endpoint) -> Connection {
    endpoint
        .connect(server.addr(), &alpn_control())
        .await
        .expect("connect fake server")
}

#[tokio::test]
async fn initiator_happy_error_and_oversize_requests() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_handler = ScriptedControlServer::new(
        Vec::new(),
        vec![
            Frame::ConfigEditResult(ConfigEditResult {
                request_id: "req-1".into(),
                ok: true,
                new_revision: Some(8),
                error: None,
            }),
            Frame::ConfigEditResult(ConfigEditResult {
                request_id: "req-2".into(),
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::stale_revision(8)),
            }),
        ],
    );
    let (server, router) = spawn_scripted(server_handler.clone(), lookup.clone()).await;
    let client = make_client(lookup.clone()).await;
    let conn = connect(&client, &server).await;
    let target = "a".repeat(64);

    let ok = config_edit(&conn, &target, "req-1", 7, payload())
        .await
        .expect("happy path result");
    assert!(ok.ok);
    assert_eq!(ok.new_revision, Some(8));
    assert!(ok.error.is_none());

    let stale = config_edit(&conn, &target, "req-2", 7, payload())
        .await
        .expect("error result");
    assert!(!stale.ok);
    assert_eq!(stale.new_revision, None);
    let error = stale.error.expect("stale error");
    assert_eq!(error.kind, ConfigEditErrorKind::StaleRevision);
    assert_eq!(error.current_revision, Some(8));

    let captured = server_handler.captured();
    assert_eq!(captured.len(), 2);
    for frame in &captured {
        match frame {
            Frame::ConfigEdit(edit) => {
                assert_eq!(edit.target_node_id, target);
                assert_eq!(edit.payload, payload());
            }
            other => panic!("expected ConfigEdit, got {other:?}"),
        }
    }

    // Oversize payload is rejected locally with a typed too_large result and
    // never put on the wire.
    let huge = json!({"schemaVersion": 1, "ops": [], "pad": "x".repeat(17_000)});
    let too_large = config_edit(&conn, &target, "req-big", 0, huge)
        .await
        .expect("oversize result");
    assert!(!too_large.ok);
    assert_eq!(
        too_large.error.expect("oversize error").kind,
        ConfigEditErrorKind::TooLarge
    );
    assert_eq!(
        server_handler
            .captured()
            .iter()
            .filter(|f| matches!(f, Frame::ConfigEdit(_)))
            .count(),
        2,
        "oversize request must not be sent"
    );

    drop(conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn capability_advertisement_and_old_server_gating() {
    let lookup = Arc::new(MemoryLookup::new());

    // Advertising target capability present.
    let capable = ScriptedControlServer::new(
        vec![CAPABILITY_CONFIG_EDIT.to_string()],
        vec![Frame::ConfigEditResult(ConfigEditResult {
            request_id: "req-1".into(),
            ok: true,
            new_revision: Some(1),
            error: None,
        })],
    );
    let (server, router) = spawn_scripted(capable.clone(), lookup.clone()).await;
    let client = make_client(lookup.clone()).await;
    let session =
        register_with_server_with_config_edit(&client, server.id(), &registration(), None, true)
            .await
            .expect("register with target capability");
    assert!(session.supports(CAPABILITY_CONFIG_EDIT));
    let captured = capable.captured();
    match &captured[0] {
        Frame::Hello(hello) => {
            assert!(
                hello
                    .capabilities
                    .iter()
                    .any(|c| c == CAPABILITY_CONFIG_EDIT),
                "Hello must advertise config-edit when a handler is installed: {:?}",
                hello.capabilities
            );
        }
        other => panic!("expected Hello, got {other:?}"),
    }

    let state = ConfigEditState {
        editable: true,
        revision: 7,
    };
    session
        .send_config_edit_state(state)
        .await
        .expect("state frame sent");
    let captured = capable.captured();
    assert_eq!(captured.len(), 2);
    match &captured[1] {
        Frame::ConfigEditState(got) => assert_eq!(*got, state),
        other => panic!("expected ConfigEditState, got {other:?}"),
    }

    let result = session
        .config_edit(&"a".repeat(64), "req-1", 0, payload())
        .await
        .expect("gated initiator result");
    assert!(result.ok);
    assert_eq!(result.new_revision, Some(1));
    drop(session);
    drop(client);
    router.shutdown().await.ok();

    // Old server: no config-edit capability, so no new frame may be sent.
    let old = ScriptedControlServer::new(Vec::new(), Vec::new());
    let (old_server, old_router) = spawn_scripted(old.clone(), lookup.clone()).await;
    let old_client = make_client(lookup).await;
    let old_session = register_with_server(&old_client, old_server.id(), &registration(), None)
        .await
        .expect("register against old server");
    assert!(!old_session.supports(CAPABILITY_CONFIG_EDIT));
    match &old.captured()[0] {
        Frame::Hello(hello) => assert!(
            !hello
                .capabilities
                .iter()
                .any(|c| c == CAPABILITY_CONFIG_EDIT),
            "advertise flag false must omit config-edit"
        ),
        other => panic!("expected Hello, got {other:?}"),
    }
    let denied = old_session
        .config_edit(&"a".repeat(64), "req-1", 0, payload())
        .await
        .expect("typed capability failure");
    assert!(!denied.ok);
    assert_eq!(
        denied.error.expect("capability error").kind,
        ConfigEditErrorKind::CapabilityUnsupported
    );
    assert!(old_session.send_config_edit_state(state).await.is_err());
    assert_eq!(
        old.captured().len(),
        1,
        "old server must only have received Hello"
    );

    drop(old_session);
    drop(old_client);
    old_router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// Engine target test: server-opened ConfigEditRequest dispatch.
// ---------------------------------------------------------------------

struct EngineTestHandler {
    calls: Arc<Mutex<Vec<ConfigEditRequest>>>,
}

impl ConfigEditHandler for EngineTestHandler {
    fn state(&self) -> ConfigEditState {
        ConfigEditState {
            editable: true,
            revision: 7,
        }
    }

    fn handle(&self, request: ConfigEditRequest) -> ConfigEditResponse {
        self.calls.lock().unwrap().push(request.clone());
        match request.request_id.as_str() {
            "req-panic" => panic!("handler panic"),
            "req-slow" => {
                std::thread::sleep(Duration::from_millis(200));
                ConfigEditResponse {
                    request_id: request.request_id,
                    ok: true,
                    new_revision: Some(request.base_revision + 1),
                    error: None,
                }
            }
            "req-badresp" => ConfigEditResponse {
                request_id: "wrong-id".into(),
                ok: true,
                new_revision: Some(8),
                error: None,
            },
            _ => ConfigEditResponse {
                request_id: request.request_id,
                ok: true,
                new_revision: Some(request.base_revision + 1),
                error: None,
            },
        }
    }
}

#[derive(Debug, Default)]
struct TargetRecords {
    hello_caps: Vec<String>,
    states: Vec<ConfigEditState>,
    responses: Vec<ConfigEditResponse>,
}

#[derive(Debug)]
struct TargetTestServer {
    records: Arc<Mutex<TargetRecords>>,
    notify: Arc<Notify>,
    events: mpsc::UnboundedSender<String>,
}

impl ProtocolHandler for TargetTestServer {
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
            match frame {
                Frame::Hello(hello) => {
                    self.records.lock().unwrap().hello_caps = hello.capabilities.clone();
                    let _ = Frame::HelloOk(HelloOk {
                        session_id: 1,
                        capabilities: vec![CAPABILITY_CONFIG_EDIT.to_string()],
                        authenticated: Some(true),
                    })
                    .write_to(&mut send)
                    .await;
                    let _ = send.shutdown().await;
                    let conn = conn.clone();
                    let records = self.records.clone();
                    let notify = self.notify.clone();
                    let events = self.events.clone();
                    tokio::spawn(async move {
                        run_target_driver(conn, records, notify, events).await;
                    });
                }
                Frame::ConfigEditState(state) => {
                    self.records.lock().unwrap().states.push(state);
                    let _ = send.shutdown().await;
                    let _ = self.events.send(format!("state:{}", state.revision));
                    self.notify.notify_waiters();
                }
                _ => {
                    let _ = send.shutdown().await;
                }
            }
        }
    }

    async fn shutdown(&self) {}
}

async fn wait_state_count(records: &Arc<Mutex<TargetRecords>>, notify: &Arc<Notify>, n: usize) {
    loop {
        if records.lock().unwrap().states.len() >= n {
            return;
        }
        let notified = notify.notified();
        if records.lock().unwrap().states.len() >= n {
            return;
        }
        notified.await;
    }
}

async fn send_fake_request(
    conn: &Connection,
    records: &Arc<Mutex<TargetRecords>>,
    request: ConfigEditRequest,
) -> ConfigEditResponse {
    let (mut send, mut recv) = conn.open_bi().await.expect("open server->target stream");
    Frame::ConfigEditRequest(request)
        .write_to(&mut send)
        .await
        .expect("write ConfigEditRequest");
    let _ = send.shutdown().await;
    let frame = tokio::time::timeout(Duration::from_secs(3), Frame::read_from(&mut recv))
        .await
        .expect("target response timeout")
        .expect("target response frame");
    match frame {
        Frame::ConfigEditResponse(response) => {
            records.lock().unwrap().responses.push(response.clone());
            response
        }
        other => panic!("expected ConfigEditResponse, got {other:?}"),
    }
}

async fn run_target_driver(
    conn: Connection,
    records: Arc<Mutex<TargetRecords>>,
    notify: Arc<Notify>,
    events: mpsc::UnboundedSender<String>,
) {
    wait_state_count(&records, &notify, 1).await;
    let _ = events.send("initial_state".into());
    let from = "a".repeat(64);
    let request = |id: &str, base: u64| ConfigEditRequest {
        from_node_id: from.clone(),
        request_id: id.into(),
        base_revision: base,
        payload: payload(),
    };
    let ok = send_fake_request(&conn, &records, request("req-ok", 7)).await;
    assert!(ok.ok);
    assert_eq!(ok.new_revision, Some(8));

    let panic_resp = send_fake_request(&conn, &records, request("req-panic", 7)).await;
    assert!(!panic_resp.ok);
    assert_eq!(
        panic_resp.error.expect("panic error").kind,
        ConfigEditErrorKind::InternalError
    );

    let slow_resp = send_fake_request(&conn, &records, request("req-slow", 7)).await;
    assert!(!slow_resp.ok);
    assert_eq!(
        slow_resp.error.expect("timeout error").kind,
        ConfigEditErrorKind::InternalError
    );

    let bad_resp = send_fake_request(&conn, &records, request("req-badresp", 7)).await;
    assert!(!bad_resp.ok);
    assert_eq!(
        bad_resp.error.expect("invalid response error").kind,
        ConfigEditErrorKind::InternalError
    );

    let after = send_fake_request(&conn, &records, request("req-ok-2", 8)).await;
    assert!(after.ok);
    assert_eq!(after.new_revision, Some(9));
    let _ = events.send("responses_done".into());
}

fn base_config(dir: &tempfile::TempDir, server: &Endpoint) -> ClientConfig {
    ClientConfig {
        server_node_id: Some(server.id().to_string()),
        common: CommonConfig {
            identity_path: Some(dir.path().join("identity.key")),
            ..Default::default()
        },
        group_token: Some("legacy-test-token".into()),
        ..Default::default()
    }
}

async fn wait_event(rx: &mut mpsc::UnboundedReceiver<String>, expected: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(event) if event == expected => return,
                Some(_) => {}
                None => panic!("fake server event channel closed waiting for {expected}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for event {expected}"));
}

#[tokio::test]
async fn engine_target_handles_requests_state_updates_and_failures() {
    let lookup = Arc::new(MemoryLookup::new());
    let records = Arc::new(Mutex::new(TargetRecords::default()));
    let notify = Arc::new(Notify::new());
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let handler = Arc::new(TargetTestServer {
        records: records.clone(),
        notify: notify.clone(),
        events: event_tx,
    });
    let dir = tempdir().unwrap();
    let (server, router) = meshly_core_test_support::test_provider_in_lookup(
        dir.path(),
        alpn_control(),
        handler,
        lookup.clone(),
    )
    .await
    .unwrap();

    let calls = Arc::new(Mutex::new(Vec::new()));
    let edit_handler = EngineTestHandler {
        calls: calls.clone(),
    };
    let (endpoint, state_handle) =
        ConfigEditEndpoint::with_timeout(edit_handler, Duration::from_millis(50));

    let cfg_dir = tempdir().unwrap();
    let cfg = base_config(&cfg_dir, &server);
    let (events_tx, _events_rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_config_edit_and_address_lookup(
        cfg,
        Some(endpoint),
        cancel.clone(),
        events_tx,
        lookup,
    ));

    wait_event(&mut event_rx, "initial_state").await;
    {
        let rec = records.lock().unwrap();
        assert!(
            rec.hello_caps.iter().any(|c| c == CAPABILITY_CONFIG_EDIT),
            "target Hello advertises config-edit: {:?}",
            rec.hello_caps
        );
        assert_eq!(
            rec.states,
            vec![ConfigEditState {
                editable: true,
                revision: 7
            }]
        );
    }

    wait_event(&mut event_rx, "responses_done").await;
    {
        let rec = records.lock().unwrap();
        assert_eq!(rec.responses.len(), 5);
        assert!(rec.responses[0].ok);
        assert_eq!(rec.responses[0].new_revision, Some(8));
        for index in [1usize, 2, 3] {
            assert!(!rec.responses[index].ok);
            assert_eq!(
                rec.responses[index]
                    .error
                    .as_ref()
                    .expect("failure error")
                    .kind,
                ConfigEditErrorKind::InternalError
            );
        }
        assert!(rec.responses[4].ok);
        assert_eq!(rec.responses[4].new_revision, Some(9));
    }
    {
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 5);
        assert_eq!(calls[0].from_node_id, "a".repeat(64));
        assert_eq!(calls[0].request_id, "req-ok");
        assert_eq!(calls[0].base_revision, 7);
        assert_eq!(calls[0].payload, payload());
    }

    // Pushing a new state through the watch handle sends another state frame.
    state_handle.set_state(true, 8);
    wait_event(&mut event_rx, "state:8").await;
    assert_eq!(
        records.lock().unwrap().states.last().copied(),
        Some(ConfigEditState {
            editable: true,
            revision: 8
        })
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// Embedder command channel (`run_with_config_edit_commands`).
// ---------------------------------------------------------------------

async fn wait_client_event<F>(
    rx: &mut mpsc::Receiver<ClientEvent>,
    label: &str,
    mut matches: F,
) -> ClientEvent
where
    F: FnMut(&ClientEvent) -> bool,
{
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(event) if matches(&event) => return event,
                Some(_) => {}
                None => panic!("client event channel closed waiting for {label}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for client event {label}"))
}

async fn wait_registered(rx: &mut mpsc::Receiver<ClientEvent>) {
    wait_client_event(rx, "Registered", |event| {
        matches!(event, ClientEvent::Phase(ClientPhase::Registered))
    })
    .await;
}

async fn wait_config_edit_result(
    rx: &mut mpsc::Receiver<ClientEvent>,
    request_id: &str,
) -> ConfigEditResult {
    match wait_client_event(rx, request_id, |event| {
        matches!(event, ClientEvent::ConfigEditResult(result) if result.request_id == request_id)
    })
    .await
    {
        ClientEvent::ConfigEditResult(result) => result,
        _ => unreachable!("predicate matched ConfigEditResult"),
    }
}

#[tokio::test]
async fn engine_command_config_edit_success_errors_and_old_server() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_handler = ScriptedControlServer::new(
        vec![CAPABILITY_CONFIG_EDIT.to_string()],
        vec![
            Frame::ConfigEditResult(ConfigEditResult {
                request_id: "cmd-ok".into(),
                ok: true,
                new_revision: Some(8),
                error: None,
            }),
            Frame::ConfigEditResult(ConfigEditResult {
                request_id: "cmd-stale".into(),
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::stale_revision(8)),
            }),
        ],
    );
    let (server, router) = spawn_scripted(server_handler.clone(), lookup.clone()).await;
    let cfg_dir = tempdir().unwrap();
    let cfg = base_config(&cfg_dir, &server);
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_config_edit_commands_and_address_lookup(
        cfg,
        None,
        cmd_rx,
        cancel.clone(),
        events_tx,
        lookup.clone(),
    ));
    wait_registered(&mut events_rx).await;

    let target = "b".repeat(64);
    cmd_tx
        .send(ClientCommand::ConfigEdit {
            target_node_id: target.clone(),
            request_id: "cmd-ok".into(),
            base_revision: 7,
            payload: payload(),
        })
        .unwrap();
    let ok = wait_config_edit_result(&mut events_rx, "cmd-ok").await;
    assert!(ok.ok);
    assert_eq!(ok.new_revision, Some(8));
    assert!(ok.error.is_none());

    cmd_tx
        .send(ClientCommand::ConfigEdit {
            target_node_id: target.clone(),
            request_id: "cmd-stale".into(),
            base_revision: 7,
            payload: payload(),
        })
        .unwrap();
    let stale = wait_config_edit_result(&mut events_rx, "cmd-stale").await;
    assert!(!stale.ok);
    assert_eq!(stale.new_revision, None);
    let stale_error = stale.error.expect("stale error");
    assert_eq!(stale_error.kind, ConfigEditErrorKind::StaleRevision);
    assert_eq!(stale_error.current_revision, Some(8));

    // Local validation failure preserves request_id and sends no frame.
    let huge = json!({"schemaVersion": 1, "ops": [], "pad": "x".repeat(17_000)});
    cmd_tx
        .send(ClientCommand::ConfigEdit {
            target_node_id: target.clone(),
            request_id: "cmd-too-large".into(),
            base_revision: 0,
            payload: huge,
        })
        .unwrap();
    let too_large = wait_config_edit_result(&mut events_rx, "cmd-too-large").await;
    assert!(!too_large.ok);
    assert_eq!(
        too_large.error.expect("too large error").kind,
        ConfigEditErrorKind::TooLarge
    );

    let edits: Vec<_> = server_handler
        .captured()
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::ConfigEdit(edit) => Some(edit),
            _ => None,
        })
        .collect();
    assert_eq!(edits.len(), 2, "only valid requests reach the server");
    assert_eq!(edits[0].target_node_id, target);
    assert_eq!(edits[0].request_id, "cmd-ok");
    assert_eq!(edits[0].base_revision, 7);
    assert_eq!(edits[0].payload, payload());
    assert_eq!(edits[1].request_id, "cmd-stale");

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10), engine)
        .await
        .expect("engine stops")
        .expect("engine task")
        .expect("engine ok");
    drop(cmd_tx);
    router.shutdown().await.ok();

    // Old server without the capability: typed error, no ConfigEdit frame.
    let old_handler = ScriptedControlServer::new(Vec::new(), Vec::new());
    let (old_server, old_router) = spawn_scripted(old_handler.clone(), lookup.clone()).await;
    let old_cfg_dir = tempdir().unwrap();
    let old_cfg = base_config(&old_cfg_dir, &old_server);
    let (old_cmd_tx, old_cmd_rx) = mpsc::unbounded_channel();
    let (old_events_tx, mut old_events_rx) = mpsc::channel(128);
    let old_cancel = CancellationToken::new();
    let old_engine = tokio::spawn(run_with_config_edit_commands_and_address_lookup(
        old_cfg,
        None,
        old_cmd_rx,
        old_cancel.clone(),
        old_events_tx,
        lookup,
    ));
    wait_registered(&mut old_events_rx).await;
    old_cmd_tx
        .send(ClientCommand::ConfigEdit {
            target_node_id: "e".repeat(64),
            request_id: "cmd-old".into(),
            base_revision: 0,
            payload: payload(),
        })
        .unwrap();
    let old_result = wait_config_edit_result(&mut old_events_rx, "cmd-old").await;
    assert!(!old_result.ok);
    assert_eq!(
        old_result.error.expect("old server error").kind,
        ConfigEditErrorKind::CapabilityUnsupported
    );
    assert!(
        old_handler
            .captured()
            .iter()
            .all(|frame| !matches!(frame, Frame::ConfigEdit(_))),
        "old server must not receive any config-edit frame"
    );
    old_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10), old_engine)
        .await
        .expect("old engine stops")
        .expect("engine task")
        .expect("engine ok");
    drop(old_cmd_tx);
    old_router.shutdown().await.ok();
}

#[tokio::test]
async fn engine_command_config_edit_timeout_and_offline() {
    let lookup = Arc::new(MemoryLookup::new());
    let stalling =
        ScriptedControlServer::new_stalling_config_edit(vec![CAPABILITY_CONFIG_EDIT.to_string()]);
    let (server, router) = spawn_scripted(stalling.clone(), lookup.clone()).await;
    let cfg_dir = tempdir().unwrap();
    let cfg = base_config(&cfg_dir, &server);
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(
        run_with_config_edit_commands_and_address_lookup_with_timeout(
            cfg,
            None,
            cmd_rx,
            Duration::from_millis(150),
            cancel.clone(),
            events_tx,
            lookup.clone(),
        ),
    );
    wait_registered(&mut events_rx).await;
    cmd_tx
        .send(ClientCommand::ConfigEdit {
            target_node_id: "c".repeat(64),
            request_id: "cmd-timeout".into(),
            base_revision: 0,
            payload: payload(),
        })
        .unwrap();
    let timed_out = wait_config_edit_result(&mut events_rx, "cmd-timeout").await;
    assert!(!timed_out.ok);
    assert_eq!(
        timed_out.error.expect("timeout error").kind,
        ConfigEditErrorKind::TargetOffline
    );
    assert!(
        stalling
            .captured()
            .iter()
            .any(|frame| matches!(frame, Frame::ConfigEdit(_))),
        "the edit was sent before the bounded wait expired"
    );
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10), engine)
        .await
        .expect("engine stops")
        .expect("engine task")
        .expect("engine ok");
    drop(cmd_tx);
    router.shutdown().await.ok();

    // Offline control plane: startup fails before any session, and the error
    // is the retryable `ServerUnreachable` (CLI exit 78), not a crash.
    let offline_lookup = Arc::new(MemoryLookup::new());
    let (dead_server, dead_router) = spawn_scripted(
        ScriptedControlServer::new(Vec::new(), Vec::new()),
        offline_lookup.clone(),
    )
    .await;
    let offline_cfg_dir = tempdir().unwrap();
    let offline_cfg = base_config(&offline_cfg_dir, &dead_server);
    drop(dead_server);
    dead_router.shutdown().await.ok();

    let (offline_cmd_tx, offline_cmd_rx) = mpsc::unbounded_channel();
    let (offline_events_tx, _offline_events_rx) = mpsc::channel(128);
    let offline_cancel = CancellationToken::new();
    let offline_engine = tokio::spawn(
        run_with_config_edit_commands_and_address_lookup_with_timeout(
            offline_cfg,
            None,
            offline_cmd_rx,
            Duration::from_millis(200),
            offline_cancel.clone(),
            offline_events_tx,
            offline_lookup,
        ),
    );
    let err = tokio::time::timeout(Duration::from_secs(20), offline_engine)
        .await
        .expect("offline engine returns promptly")
        .expect("engine task")
        .expect_err("unreachable server must fail startup");
    assert!(
        meshly_core_client::is_server_unreachable(&err),
        "expected ServerUnreachable, got: {err:#}"
    );
    drop(offline_cmd_tx);
}

#[tokio::test]
async fn engine_command_refresh_peers_triggers_immediate_discover() {
    let lookup = Arc::new(MemoryLookup::new());
    let handler = ScriptedControlServer::new(
        vec![
            CAPABILITY_DISCOVER.to_string(),
            CAPABILITY_CONFIG_EDIT.to_string(),
        ],
        Vec::new(),
    );
    let initial_peer = PeerInfo {
        node_id: "c".repeat(64),
        label: "initial".into(),
        services: Vec::new(),
        config_editable: false,
        config_revision: None,
    };
    let refreshed_peer = PeerInfo {
        node_id: "d".repeat(64),
        label: "editable-target".into(),
        services: Vec::new(),
        config_editable: true,
        config_revision: Some(9),
    };
    handler.push_discover_peers(vec![initial_peer]);
    handler.push_discover_peers(vec![refreshed_peer]);
    let (server, router) = spawn_scripted(handler.clone(), lookup.clone()).await;
    let cfg_dir = tempdir().unwrap();
    let cfg = base_config(&cfg_dir, &server);
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_config_edit_commands_and_address_lookup(
        cfg,
        None,
        cmd_rx,
        cancel.clone(),
        events_tx,
        lookup,
    ));
    wait_registered(&mut events_rx).await;

    let discover_count = |handler: &Arc<ScriptedControlServer>| {
        handler
            .captured()
            .iter()
            .filter(|frame| matches!(frame, Frame::Discover(_)))
            .count()
    };
    assert_eq!(discover_count(&handler), 1);

    cmd_tx.send(ClientCommand::RefreshPeers).unwrap();
    let event = wait_client_event(&mut events_rx, "refreshed peers", |event| {
        matches!(event, ClientEvent::Status(snapshot) if snapshot
            .groups
            .values()
            .flat_map(|group| group.peers.iter())
            .any(|peer| peer.node_id == "d".repeat(64)
                && peer.config_editable
                && peer.config_revision == Some(9)))
    })
    .await;
    match event {
        ClientEvent::Status(snapshot) => {
            let peer = snapshot
                .groups
                .values()
                .flat_map(|group| group.peers.iter())
                .find(|peer| peer.node_id == "d".repeat(64))
                .expect("refreshed peer");
            assert_eq!(peer.label, "editable-target");
            assert!(peer.config_editable);
            assert_eq!(peer.config_revision, Some(9));
        }
        _ => unreachable!("predicate matched Status"),
    }
    assert_eq!(
        discover_count(&handler),
        2,
        "RefreshPeers must send a new Discover immediately"
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10), engine)
        .await
        .expect("engine stops")
        .expect("engine task")
        .expect("engine ok");
    drop(cmd_tx);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn engine_command_cancel_aborts_pending_config_edit() {
    let lookup = Arc::new(MemoryLookup::new());
    let stalling =
        ScriptedControlServer::new_stalling_config_edit(vec![CAPABILITY_CONFIG_EDIT.to_string()]);
    let (server, router) = spawn_scripted(stalling.clone(), lookup.clone()).await;
    let cfg_dir = tempdir().unwrap();
    let cfg = base_config(&cfg_dir, &server);
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(
        run_with_config_edit_commands_and_address_lookup_with_timeout(
            cfg,
            None,
            cmd_rx,
            Duration::from_secs(30),
            cancel.clone(),
            events_tx,
            lookup,
        ),
    );
    wait_registered(&mut events_rx).await;
    cmd_tx
        .send(ClientCommand::ConfigEdit {
            target_node_id: "f".repeat(64),
            request_id: "cmd-cancel".into(),
            base_revision: 0,
            payload: payload(),
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if stalling
                .captured()
                .iter()
                .any(|frame| matches!(frame, Frame::ConfigEdit(_)))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("config edit reached server before cancel");

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), engine)
        .await
        .expect("engine stops promptly with a pending command")
        .expect("engine task")
        .expect("engine ok");
    while let Ok(event) = events_rx.try_recv() {
        if let ClientEvent::ConfigEditResult(result) = event {
            assert_ne!(
                result.request_id, "cmd-cancel",
                "a cancelled pending command must not emit a result"
            );
        }
    }
    drop(cmd_tx);
    router.shutdown().await.ok();
}

/// A locally decodable entitlement token for client-side account-session
/// tests (the scripted server does not verify signatures).
fn bearer_token(node_id: &str, sub: &str) -> String {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = EntitlementClaims {
        iss: "https://meshly.example".into(),
        sub: sub.into(),
        jti: "jti-client-account-session".into(),
        node: node_id.into(),
        scopes: vec!["meshly.core.relay".into()],
        plan: "pro".into(),
        iat: now,
        exp: now + 3600,
    };
    sign_entitlement_token(&signing, &claims)
}

#[tokio::test]
async fn account_session_serves_config_edit_commands_without_a_configured_group() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_handler = ScriptedControlServer::new(
        vec![CAPABILITY_CONFIG_EDIT.to_string()],
        vec![Frame::ConfigEditResult(ConfigEditResult {
            request_id: "account-cmd".into(),
            ok: true,
            new_revision: Some(8),
            error: None,
        })],
    );
    let (server, router) = spawn_scripted(server_handler.clone(), lookup.clone()).await;
    let cfg_dir = tempdir().unwrap();
    let mut cfg = base_config(&cfg_dir, &server);
    cfg.group_token = None;
    let node_id = meshly_core_client::node_id(Some(&cfg_dir.path().join("identity.key")))
        .expect("generate identity");
    let token = bearer_token(&node_id, "alice");

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_auth_config_edit_commands_and_address_lookup(
        cfg,
        AuthCredential::Bearer(token.clone()),
        None,
        cmd_rx,
        cancel.clone(),
        events_tx,
        lookup,
    ));
    wait_registered(&mut events_rx).await;

    {
        let captured = server_handler.captured();
        let hello = captured
            .iter()
            .find_map(|frame| match frame {
                Frame::Hello(hello) => Some(hello),
                _ => None,
            })
            .expect("account session sent Hello");
        assert_eq!(
            hello.group_token, "",
            "account placement is server-derived; u1: is reserved"
        );
        assert_eq!(hello.auth_token.as_deref(), Some(token.as_str()));
    }

    cmd_tx
        .send(ClientCommand::ConfigEdit {
            target_node_id: "b".repeat(64),
            request_id: "account-cmd".into(),
            base_revision: 7,
            payload: payload(),
        })
        .unwrap();
    let result = wait_config_edit_result(&mut events_rx, "account-cmd").await;
    assert!(
        result.ok,
        "config-edit command uses the account control: {result:?}"
    );
    assert_eq!(result.new_revision, Some(8));

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}
