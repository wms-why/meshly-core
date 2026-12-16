//! Client-side config-edit tests (`config-edit`, G4).
//!
//! Scripted fake servers exercise the real client library: capability-gated
//! Hello advertisement, target state updates, server-opened request dispatch
//! with timeout/panic answers, and the gated initiator API.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::Endpoint;
use serde_json::json;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, mpsc};

use meshly_core_client::control_client::{
    Registration, register_with_server, register_with_server_with_config_edit,
};
use meshly_core_client::{
    CAPABILITY_CONFIG_EDIT, CancellationToken, ConfigEditEndpoint, ConfigEditError,
    ConfigEditErrorKind, ConfigEditHandler, ConfigEditRequest, ConfigEditResponse, ConfigEditState,
    config_edit, run_with_config_edit_and_address_lookup,
};
use meshly_core_common::alpn::alpn_control;
use meshly_core_common::config::{ClientConfig, CommonConfig};
use meshly_core_common::protocol::{ConfigEditResult, DiscoverOk, Frame, HelloOk};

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
}

impl ScriptedControlServer {
    fn new(hello_caps: Vec<String>, responses: Vec<Frame>) -> Arc<Self> {
        Arc::new(Self {
            hello_caps,
            captured: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        })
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
            let response = match frame {
                Frame::Hello(_) => Some(Frame::HelloOk(HelloOk {
                    session_id: 1,
                    capabilities: self.hello_caps.clone(),
                    authenticated: Some(true),
                })),
                Frame::Discover(_) => Some(Frame::DiscoverOk(DiscoverOk { peers: Vec::new() })),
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
    meshly_core_test_support::test_provider_in_lookup(
        dir.path(),
        alpn_control(),
        handler,
        lookup,
    )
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
    let session = register_with_server_with_config_edit(
        &client,
        server.id(),
        &registration(),
        None,
        true,
    )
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
    let old_session = register_with_server(
        &old_client,
        old_server.id(),
        &registration(),
        None,
    )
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
            records
                .lock()
                .unwrap()
                .responses
                .push(response.clone());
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
            rec.hello_caps
                .iter()
                .any(|c| c == CAPABILITY_CONFIG_EDIT),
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
