//! Server-side config-edit integration tests (`config-edit`, G4).
//!
//! Real `ControlHandler` over Iroh with two client endpoints; no payload
//! semantics are interpreted by the server (the target here is a scripted
//! responder that inspects what the server forwarded).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId};
use serde_json::json;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;

use meshly_core_proto::alpn::alpn_control;
use meshly_core_proto::auth::{EntitlementClaims, sign_entitlement_token};
use meshly_core_server::server_config::{AuthMode, GroupConfig, GroupsPolicyConfig};
use meshly_core_proto::group::account_group_scope;
use meshly_core_proto::keyset::KeySet;
use meshly_core_proto::protocol::{
    CAPABILITY_CONFIG_EDIT, CAPABILITY_DISCOVER, ConfigEdit, ConfigEditError,
    ConfigEditErrorKind, ConfigEditRequest, ConfigEditResponse, ConfigEditResult,
    ConfigEditState, Discover, DiscoverOk, Frame, Hello, HelloOk, PeerInfo,
};

use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::{PolicyEngine, ServerAuthConfig};
use meshly_core_server::registry::{GroupKind, ServerState};

const TOKEN: &str = "manual-test-token";
const GROUP_NAME: &str = "default";
const ISSUER: &str = "https://meshly.example";

fn group_config() -> GroupConfig {
    GroupConfig {
        name: GROUP_NAME.into(),
        password: None,
        group_token: Some(TOKEN.into()),
    }
}

fn make_state() -> Arc<ServerState> {
    ServerState::new(&[group_config()], &GroupsPolicyConfig::default(), &[])
}

fn signing_key() -> SigningKey {
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    SigningKey::from_bytes(&seed)
}

fn auth_config(mode: AuthMode) -> ServerAuthConfig {
    ServerAuthConfig {
        mode,
        key_set: KeySet::new().with_legacy_key(signing_key().verifying_key()),
        issuer: ISSUER.into(),
        clock_skew_secs: 300,
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn token_for_sub_jti(
    node: EndpointId,
    sub: &str,
    jti: &str,
    iat: i64,
    exp: i64,
) -> String {
    sign_entitlement_token(
        &signing_key(),
        &EntitlementClaims {
            iss: ISSUER.into(),
            sub: sub.into(),
            jti: jti.into(),
            node: node.to_string(),
            scopes: Vec::new(),
            plan: "pro".into(),
            iat,
            exp,
            akid: None,
        },
    )
}

async fn spawn_server(
    policy: Arc<PolicyEngine>,
    lookup: Arc<MemoryLookup>,
) -> (Endpoint, Router, Arc<ServerState>) {
    let dir = tempdir().unwrap();
    let (endpoint, _key) = meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap();
    let state = make_state();
    let router = Router::builder(endpoint.clone())
        .accept(
            alpn_control(),
            ControlHandler {
                state: state.clone(),
                config: ControlConfig {
                    heartbeat_interval: Duration::from_secs(3600),
                    heartbeat_timeout: Duration::from_secs(1800),
                    public_scheme: "https",
                    public_base_domain: None,
                },
                policy,
                audit: AuditLog::new(),
            },
        )
        .spawn();
    (endpoint, router, state)
}

async fn make_client(lookup: Arc<MemoryLookup>) -> Endpoint {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap()
        .0
}

async fn hello(
    endpoint: &Endpoint,
    server: &Endpoint,
    group_token: &str,
    auth_token: Option<String>,
    capabilities: &[&str],
) -> (Connection, HelloOk) {
    let conn = endpoint
        .connect(server.addr(), &alpn_control())
        .await
        .expect("connect control plane");
    let (mut send, mut recv) = conn.open_bi().await.expect("open hello stream");
    Frame::Hello(Hello {
        group_token: group_token.into(),
        client_info: "config-edit-test/0.1".into(),
        node_label: Some("config-edit-test".into()),
        auth_token,
        capabilities: capabilities.iter().map(|s| (*s).to_string()).collect(),
    })
    .write_to(&mut send)
    .await
    .expect("write hello");
    let answer = tokio::time::timeout(Duration::from_secs(5), Frame::read_from(&mut recv))
        .await
        .expect("hello timeout")
        .expect("read hello");
    let _ = send.shutdown().await;
    match answer {
        Frame::HelloOk(ok) => (conn, ok),
        other => panic!("expected HelloOk, got {other:?}"),
    }
}

async fn account_hello(
    endpoint: &Endpoint,
    server: &Endpoint,
    sub: &str,
    jti: &str,
    iat: i64,
    exp: i64,
    capabilities: &[&str],
) -> (Connection, HelloOk) {
    let token = token_for_sub_jti(endpoint.id(), sub, jti, iat, exp);
    hello(endpoint, server, "", Some(token), capabilities).await
}

async fn send_state(conn: &Connection, state: ConfigEditState) {
    let (mut send, mut recv) = conn.open_bi().await.expect("open state stream");
    Frame::ConfigEditState(state)
        .write_to(&mut send)
        .await
        .expect("write state");
    let _ = send.shutdown().await;
    let mut buf = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf)).await;
}

async fn discover(conn: &Connection) -> Vec<PeerInfo> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Discover(Discover {})
        .write_to(&mut send)
        .await
        .unwrap();
    let _ = send.shutdown().await;
    match tokio::time::timeout(Duration::from_secs(5), Frame::read_from(&mut recv))
        .await
        .expect("discover timeout")
        .expect("read discover")
    {
        Frame::DiscoverOk(DiscoverOk { peers }) => peers,
        other => panic!("expected DiscoverOk, got {other:?}"),
    }
}

async fn request_edit(
    conn: &Connection,
    edit: ConfigEdit,
) -> Result<Frame, meshly_core_proto::protocol::FrameError> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::ConfigEdit(edit).write_to(&mut send).await.unwrap();
    let _ = send.shutdown().await;
    tokio::time::timeout(Duration::from_secs(5), Frame::read_from(&mut recv))
        .await
        .expect("config-edit result timeout")
}

fn edit_for(
    target: &Endpoint,
    request_id: &str,
    base_revision: u64,
    payload: serde_json::Value,
) -> ConfigEdit {
    ConfigEdit {
        target_node_id: target.id().to_string(),
        request_id: request_id.into(),
        base_revision,
        payload,
    }
}

fn edit_payload() -> serde_json::Value {
    json!({
        "schemaVersion": 1,
        "ops": [{"op": "delete", "table": "ssh", "name": "old-ssh"}]
    })
}

fn expect_result(frame: Frame) -> ConfigEditResult {
    match frame {
        Frame::ConfigEditResult(result) => result,
        other => panic!("expected ConfigEditResult, got {other:?}"),
    }
}

fn expect_failure(frame: Frame, kind: ConfigEditErrorKind) -> ConfigEditError {
    let result = expect_result(frame);
    assert!(!result.ok, "unexpected success: {result:?}");
    assert_eq!(result.new_revision, None);
    assert!(!result.request_id.is_empty());
    let error = result.error.expect("failed result must carry error");
    assert_eq!(error.kind, kind, "error = {error:?}");
    error
}

type Captured = Arc<Mutex<Vec<ConfigEditRequest>>>;

async fn spawn_target_responder(
    conn: Connection,
    responses: Vec<ConfigEditResponse>,
) -> (tokio::task::JoinHandle<()>, Captured) {
    let captured: Captured = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = captured.clone();
    let task = tokio::spawn(async move {
        let mut responses: VecDeque<ConfigEditResponse> = responses.into();
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            let frame = match Frame::read_from(&mut recv).await {
                Ok(frame) => frame,
                Err(_) => {
                    let _ = send.shutdown().await;
                    continue;
                }
            };
            if let Frame::ConfigEditRequest(request) = frame {
                captured_clone.lock().unwrap().push(request);
                if let Some(response) = responses.pop_front() {
                    let _ = Frame::ConfigEditResponse(response)
                        .write_to(&mut send)
                        .await;
                }
            }
            let _ = send.shutdown().await;
        }
    });
    (task, captured)
}

fn ok_response(request_id: &str, new_revision: u64) -> ConfigEditResponse {
    ConfigEditResponse {
        request_id: request_id.into(),
        ok: true,
        new_revision: Some(new_revision),
        error: None,
    }
}

async fn wait_until<F: Fn() -> bool>(what: &str, condition: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn same_account_target_advertises_and_discover_exposes_revision() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let iat = now();

    let target = make_client(lookup.clone()).await;
    let (target_conn, target_ok) = account_hello(
        &target,
        &server,
        "alice",
        "jti-alice-target",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    assert_eq!(target_ok.authenticated, Some(true));
    assert!(
        target_ok
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_CONFIG_EDIT)
    );
    assert!(
        target_ok
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_DISCOVER)
    );
    send_state(
        &target_conn,
        ConfigEditState {
            editable: true,
            revision: 7,
        },
    )
    .await;

    let initiator = make_client(lookup.clone()).await;
    let (initiator_conn, _) = account_hello(
        &initiator,
        &server,
        "alice",
        "jti-alice-initiator",
        iat,
        iat + 3600,
        &[],
    )
    .await;
    let peers = discover(&initiator_conn).await;
    let target_peer = peers
        .iter()
        .find(|p| p.node_id == target.id().to_string())
        .expect("target is in the account directory");
    assert!(target_peer.config_editable);
    assert_eq!(target_peer.config_revision, Some(7));

    // A non-editable peer entry keeps old JSON bytes (fields omitted).
    let initiator_peer = peers
        .iter()
        .find(|p| p.node_id == initiator.id().to_string())
        .expect("initiator is in the account directory");
    assert!(!initiator_peer.config_editable);
    assert_eq!(initiator_peer.config_revision, None);
    let json = serde_json::to_value(initiator_peer).unwrap();
    assert!(json.get("config_editable").is_none());
    assert!(json.get("config_revision").is_none());

    drop(target_conn);
    drop(initiator_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn relayed_config_edit_sets_from_node_and_updates_discover_revision() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let iat = now();

    let target = make_client(lookup.clone()).await;
    let (target_conn, _) = account_hello(
        &target,
        &server,
        "alice",
        "jti-alice-target",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    send_state(
        &target_conn,
        ConfigEditState {
            editable: true,
            revision: 7,
        },
    )
    .await;
    let (target_task, captured) =
        spawn_target_responder(target_conn.clone(), vec![ok_response("req-1", 8)]).await;

    let initiator = make_client(lookup.clone()).await;
    let (initiator_conn, _) = account_hello(
        &initiator,
        &server,
        "alice",
        "jti-alice-initiator",
        iat,
        iat + 3600,
        &[],
    )
    .await;
    let payload = edit_payload();
    let result = expect_result(
        request_edit(
            &initiator_conn,
            edit_for(&target, "req-1", 7, payload.clone()),
        )
        .await
        .unwrap(),
    );
    assert!(result.ok);
    assert_eq!(result.new_revision, Some(8));
    assert!(result.error.is_none());

    {
        let forwarded = captured.lock().unwrap();
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].from_node_id, initiator.id().to_string());
        assert_eq!(forwarded[0].request_id, "req-1");
        assert_eq!(forwarded[0].base_revision, 7);
        assert_eq!(forwarded[0].payload, payload);
    }

    let peers = discover(&initiator_conn).await;
    let target_peer = peers
        .iter()
        .find(|p| p.node_id == target.id().to_string())
        .unwrap();
    assert!(target_peer.config_editable);
    assert_eq!(target_peer.config_revision, Some(8));

    target_task.abort();
    let _ = target_task.await;
    drop(target_conn);
    drop(initiator_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn cross_account_manual_unauthenticated_and_revoked_are_denied() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let iat = now();

    // Alice's target.
    let alice_target = make_client(lookup.clone()).await;
    let (alice_target_conn, _) = account_hello(
        &alice_target,
        &server,
        "alice",
        "jti-alice-target",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    send_state(
        &alice_target_conn,
        ConfigEditState {
            editable: true,
            revision: 3,
        },
    )
    .await;
    let (alice_task, alice_captured) =
        spawn_target_responder(alice_target_conn.clone(), vec![ok_response("req-ok", 4)]).await;

    // Bob is in another account group; his target exists but is not visible to
    // Alice. The answer is target_offline (no cross-account existence leak).
    let bob_target = make_client(lookup.clone()).await;
    let (bob_target_conn, _) = account_hello(
        &bob_target,
        &server,
        "bob",
        "jti-bob-target",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    send_state(
        &bob_target_conn,
        ConfigEditState {
            editable: true,
            revision: 1,
        },
    )
    .await;

    let alice = make_client(lookup.clone()).await;
    let (alice_conn, _) = account_hello(
        &alice,
        &server,
        "alice",
        "jti-alice-initiator",
        iat,
        iat + 3600,
        &[],
    )
    .await;
    expect_failure(
        request_edit(&alice_conn, edit_for(&bob_target, "req-bob", 1, edit_payload()))
            .await
            .unwrap(),
        ConfigEditErrorKind::TargetOffline,
    );
    assert!(alice_captured.lock().unwrap().is_empty());

    // Manual-group unauthenticated session: state is ignored and requests are
    // not_authorized.
    let manual = make_client(lookup.clone()).await;
    let (manual_conn, manual_ok) = hello(&manual, &server, TOKEN, None, &[CAPABILITY_CONFIG_EDIT]).await;
    assert_eq!(manual_ok.authenticated, Some(false));
    send_state(
        &manual_conn,
        ConfigEditState {
            editable: true,
            revision: 9,
        },
    )
    .await;
    let manual_peers = discover(&manual_conn).await;
    assert!(
        manual_peers.iter().all(|p| !p.config_editable && p.config_revision.is_none()),
        "manual group sessions must never advertise editable: {manual_peers:?}"
    );
    expect_failure(
        request_edit(
            &manual_conn,
            edit_for(&alice_target, "req-manual", 3, edit_payload()),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::NotAuthorized,
    );

    // Authenticated session whose token was later revoked.
    let revoked = make_client(lookup.clone()).await;
    let revoked_jti = "jti-alice-revoked";
    let (revoked_conn, _) = account_hello(
        &revoked,
        &server,
        "alice",
        revoked_jti,
        iat,
        iat + 3600,
        &[],
    )
    .await;
    state.revoke_token(revoked_jti, "test", iat + 3600);
    expect_failure(
        request_edit(
            &revoked_conn,
            edit_for(&alice_target, "req-revoked", 3, edit_payload()),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::NotAuthorized,
    );

    // Expired token at Hello leaves the session unauthenticated in its manual
    // group; its request is not_authorized too.
    let expired = make_client(lookup.clone()).await;
    let expired_token = token_for_sub_jti(
        expired.id(),
        "alice",
        "jti-alice-expired",
        iat - 7200,
        iat - 3600,
    );
    let (expired_conn, expired_ok) =
        hello(&expired, &server, TOKEN, Some(expired_token), &[]).await;
    assert_eq!(expired_ok.authenticated, Some(false));
    expect_failure(
        request_edit(
            &expired_conn,
            edit_for(&alice_target, "req-expired", 3, edit_payload()),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::NotAuthorized,
    );

    // A revoked target token makes the target ineligible rather than editable.
    let target_revoked = make_client(lookup.clone()).await;
    let target_jti = "jti-alice-target-revoked";
    let (target_revoked_conn, _) = account_hello(
        &target_revoked,
        &server,
        "alice",
        target_jti,
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    send_state(
        &target_revoked_conn,
        ConfigEditState {
            editable: true,
            revision: 2,
        },
    )
    .await;
    state.revoke_token(target_jti, "test", iat + 3600);
    expect_failure(
        request_edit(
            &alice_conn,
            edit_for(&target_revoked, "req-target-revoked", 2, edit_payload()),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::NotAuthorized,
    );

    alice_task.abort();
    let _ = alice_task.await;
    drop(alice_target_conn);
    drop(bob_target_conn);
    drop(manual_conn);
    drop(revoked_conn);
    drop(expired_conn);
    drop(target_revoked_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn capability_unsupported_disabled_and_target_offline() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let iat = now();

    // Target without the config-edit capability.
    let no_cap = make_client(lookup.clone()).await;
    let (no_cap_conn, _) = account_hello(
        &no_cap,
        &server,
        "alice",
        "jti-no-cap",
        iat,
        iat + 3600,
        &[],
    )
    .await;
    // A state frame from a non-capable target is ignored safely.
    send_state(
        &no_cap_conn,
        ConfigEditState {
            editable: true,
            revision: 4,
        },
    )
    .await;

    let initiator = make_client(lookup.clone()).await;
    let (init_conn, _) = account_hello(
        &initiator,
        &server,
        "alice",
        "jti-init",
        iat,
        iat + 3600,
        &[],
    )
    .await;
    expect_failure(
        request_edit(&init_conn, edit_for(&no_cap, "req-nocap", 4, edit_payload()))
            .await
            .unwrap(),
        ConfigEditErrorKind::CapabilityUnsupported,
    );
    let peers = discover(&init_conn).await;
    let no_cap_peer = peers
        .iter()
        .find(|p| p.node_id == no_cap.id().to_string())
        .unwrap();
    assert!(!no_cap_peer.config_editable);
    assert_eq!(no_cap_peer.config_revision, None);

    // Capable target that has never reported state, then reports editable false.
    let disabled_target = make_client(lookup.clone()).await;
    let (disabled_conn, _) = account_hello(
        &disabled_target,
        &server,
        "alice",
        "jti-disabled",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    expect_failure(
        request_edit(
            &init_conn,
            edit_for(&disabled_target, "req-missing-state", 5, edit_payload()),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::Disabled,
    );
    send_state(
        &disabled_conn,
        ConfigEditState {
            editable: false,
            revision: 5,
        },
    )
    .await;
    expect_failure(
        request_edit(
            &init_conn,
            edit_for(&disabled_target, "req-disabled", 5, edit_payload()),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::Disabled,
    );
    let peers = discover(&init_conn).await;
    let disabled_peer = peers
        .iter()
        .find(|p| p.node_id == disabled_target.id().to_string())
        .unwrap();
    assert!(!disabled_peer.config_editable);
    assert_eq!(disabled_peer.config_revision, None);

    // Unknown NodeID and a target whose live session ended both answer
    // target_offline without queueing.
    let unknown = iroh::SecretKey::generate().public().to_string();
    let unknown_edit = ConfigEdit {
        target_node_id: unknown,
        request_id: "req-unknown".into(),
        base_revision: 0,
        payload: edit_payload(),
    };
    expect_failure(
        request_edit(&init_conn, unknown_edit).await.unwrap(),
        ConfigEditErrorKind::TargetOffline,
    );

    send_state(
        &disabled_conn,
        ConfigEditState {
            editable: true,
            revision: 6,
        },
    )
    .await;
    let target_id = disabled_target.id();
    disabled_conn.close(0u32.into(), b"bye");
    wait_until("target session dropped", || {
        state
            .group(&account_group_scope("alice"))
            .is_none_or(|g| !g.sessions.contains_key(&target_id))
    })
    .await;
    expect_failure(
        request_edit(
            &init_conn,
            edit_for(&disabled_target, "req-offline", 6, edit_payload()),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::TargetOffline,
    );

    drop(no_cap_conn);
    drop(disabled_conn);
    drop(init_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn oversized_and_invalid_outer_requests_are_rejected_without_forwarding() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let iat = now();

    let target = make_client(lookup.clone()).await;
    let (target_conn, _) = account_hello(
        &target,
        &server,
        "alice",
        "jti-target",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    send_state(
        &target_conn,
        ConfigEditState {
            editable: true,
            revision: 1,
        },
    )
    .await;
    let (target_task, captured) =
        spawn_target_responder(target_conn.clone(), vec![ok_response("req-ok", 2)]).await;

    let initiator = make_client(lookup.clone()).await;
    let (init_conn, _) = account_hello(
        &initiator,
        &server,
        "alice",
        "jti-init",
        iat,
        iat + 3600,
        &[],
    )
    .await;

    let huge_payload = json!({
        "schemaVersion": 1,
        "ops": [],
        "pad": "x".repeat(17_000)
    });
    expect_failure(
        request_edit(
            &init_conn,
            edit_for(&target, "req-huge", 1, huge_payload),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::TooLarge,
    );

    expect_failure(
        request_edit(&init_conn, edit_for(&target, "req-nonobj", 1, json!("nope")))
            .await
            .unwrap(),
        ConfigEditErrorKind::InvalidPayload,
    );

    // Uppercase/non-canonical target NodeID is an outer-field error.
    let mut bad_target = edit_for(&target, "req-bad-target", 1, edit_payload());
    bad_target.target_node_id = "A".repeat(64);
    expect_failure(
        request_edit(&init_conn, bad_target).await.unwrap(),
        ConfigEditErrorKind::InvalidPayload,
    );

    // Invalid request_id has no safe echo target: the stream closes without a
    // response and the session keeps serving subsequent requests.
    let bad_request_id = edit_for(&target, "bad id", 1, edit_payload());
    let (mut send, mut recv) = init_conn.open_bi().await.unwrap();
    Frame::ConfigEdit(bad_request_id)
        .write_to(&mut send)
        .await
        .unwrap();
    let _ = send.shutdown().await;
    let response = tokio::time::timeout(Duration::from_secs(5), Frame::read_from(&mut recv))
        .await
        .expect("invalid request_id stream closes");
    assert!(response.is_err(), "must not answer invalid request_id");
    assert!(captured.lock().unwrap().is_empty());

    let ok = expect_result(
        request_edit(&init_conn, edit_for(&target, "req-ok", 1, edit_payload()))
            .await
            .unwrap(),
    );
    assert!(ok.ok);
    assert_eq!(captured.lock().unwrap().len(), 1);

    target_task.abort();
    let _ = target_task.await;
    drop(target_conn);
    drop(init_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn rate_limit_is_per_initiator_session() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let iat = now();

    let target = make_client(lookup.clone()).await;
    let (target_conn, _) = account_hello(
        &target,
        &server,
        "alice",
        "jti-target",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    send_state(
        &target_conn,
        ConfigEditState {
            editable: true,
            revision: 0,
        },
    )
    .await;
    let responses: Vec<ConfigEditResponse> = (0..10)
        .map(|i| ok_response(&format!("req-{i}"), 1))
        .collect();
    let (target_task, captured) = spawn_target_responder(target_conn.clone(), responses).await;

    let initiator = make_client(lookup.clone()).await;
    let (init_conn, _) = account_hello(
        &initiator,
        &server,
        "alice",
        "jti-init",
        iat,
        iat + 3600,
        &[],
    )
    .await;
    for i in 0..10 {
        let result = expect_result(
            request_edit(
                &init_conn,
                edit_for(&target, &format!("req-{i}"), 0, edit_payload()),
            )
            .await
            .unwrap(),
        );
        assert!(result.ok, "request {i} should pass: {result:?}");
    }
    assert_eq!(captured.lock().unwrap().len(), 10);
    expect_failure(
        request_edit(
            &init_conn,
            edit_for(&target, "req-10", 0, edit_payload()),
        )
        .await
        .unwrap(),
        ConfigEditErrorKind::RateLimited,
    );
    assert_eq!(captured.lock().unwrap().len(), 10);

    target_task.abort();
    let _ = target_task.await;
    drop(target_conn);
    drop(init_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn target_response_errors_and_invariants_are_mapped_without_state_changes() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let iat = now();

    let target = make_client(lookup.clone()).await;
    let (target_conn, _) = account_hello(
        &target,
        &server,
        "alice",
        "jti-target",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    send_state(
        &target_conn,
        ConfigEditState {
            editable: true,
            revision: 7,
        },
    )
    .await;

    let responses = vec![
        // Normal target-side stale revision is forwarded intact.
        ConfigEditResponse {
            request_id: "req-stale".into(),
            ok: false,
            new_revision: None,
            error: Some(ConfigEditError::stale_revision(8)),
        },
        // Forbidden ok=true + error.
        ConfigEditResponse {
            request_id: "req-bad-ok".into(),
            ok: true,
            new_revision: Some(8),
            error: Some(ConfigEditError::kind(ConfigEditErrorKind::InternalError)),
        },
        // Wrong new_revision for base_revision + 1.
        ok_response("req-bad-rev", 9),
        // Mismatched request_id.
        ok_response("someone-else", 8),
        // ok=false without error.
        ConfigEditResponse {
            request_id: "req-no-error".into(),
            ok: false,
            new_revision: None,
            error: None,
        },
    ];
    let (target_task, _captured) = spawn_target_responder(target_conn.clone(), responses).await;

    let initiator = make_client(lookup.clone()).await;
    let (init_conn, _) = account_hello(
        &initiator,
        &server,
        "alice",
        "jti-init",
        iat,
        iat + 3600,
        &[],
    )
    .await;

    let stale = expect_failure(
        request_edit(&init_conn, edit_for(&target, "req-stale", 7, edit_payload()))
            .await
            .unwrap(),
        ConfigEditErrorKind::StaleRevision,
    );
    assert_eq!(stale.current_revision, Some(8));

    for (id, base) in [
        ("req-bad-ok", 7),
        ("req-bad-rev", 7),
        ("req-mismatch", 7),
        ("req-no-error", 7),
    ] {
        let _ = expect_failure(
            request_edit(&init_conn, edit_for(&target, id, base, edit_payload()))
                .await
                .unwrap(),
            ConfigEditErrorKind::TargetOffline,
        );
    }

    let peers = discover(&init_conn).await;
    let target_peer = peers
        .iter()
        .find(|p| p.node_id == target.id().to_string())
        .unwrap();
    assert!(target_peer.config_editable);
    assert_eq!(
        target_peer.config_revision,
        Some(7),
        "invalid/stale responses must not move the advertised revision"
    );

    target_task.abort();
    let _ = target_task.await;
    drop(target_conn);
    drop(init_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn account_group_is_reclaimed_on_target_teardown() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let iat = now();

    let target = make_client(lookup.clone()).await;
    let (target_conn, _) = account_hello(
        &target,
        &server,
        "alice",
        "jti-target",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    send_state(
        &target_conn,
        ConfigEditState {
            editable: true,
            revision: 2,
        },
    )
    .await;
    let scope = account_group_scope("alice");
    let group = state.group(&scope).expect("account group exists");
    assert_eq!(group.kind(), GroupKind::Account);
    assert_eq!(
        group
            .sessions
            .get(&target.id())
            .unwrap()
            .config_edit
            .state,
        Some(ConfigEditState {
            editable: true,
            revision: 2
        })
    );

    target_conn.close(0u32.into(), b"bye");
    wait_until("target config-edit state cleared with teardown", || {
        state
            .group(&scope)
            .is_none_or(|g| !g.sessions.contains_key(&target.id()))
    })
    .await;

    // Reconnecting the same NodeID starts with no state (not editable).
    let (reconn, _) = account_hello(
        &target,
        &server,
        "alice",
        "jti-target-2",
        iat,
        iat + 3600,
        &[CAPABILITY_CONFIG_EDIT],
    )
    .await;
    let peers = discover(&reconn).await;
    let target_peer = peers
        .iter()
        .find(|p| p.node_id == target.id().to_string())
        .unwrap();
    assert!(!target_peer.config_editable);
    assert_eq!(target_peer.config_revision, None);

    drop(reconn);
    router.shutdown().await.ok();
}
