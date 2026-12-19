//! Local-policy integration tests: the three gating points, publish admission,
//! quotas, audit counters, and backward compatibility.

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointId, SecretKey};
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;

use meshly_core_proto::alpn::{alpn_control, alpn_data, alpn_for_service};
use meshly_core_server::server_config::{GroupConfig, GroupsPolicyConfig, PublishPolicyConfig};
use meshly_core_server::policy_model::{Capability, CapabilitySet, Policy, PublishAdmission, QuotaTable};
use meshly_core_proto::protocol::{
    AUTH_ERR_CAPABILITY_DENIED, CONTROL_ERR_CAPABILITY_DENIED, CONTROL_ERR_QUOTA_EXCEEDED,
    Discover, DiscoverOk, Frame, Hello, HelloOk, Publish, PublishOk, Register, RegisterOk,
    Subscribe, SubscribeOk,
};
use meshly_core_proto::tunnel::RateLimitHandle;

use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::{Action, PolicyEngine};
use meshly_core_server::registry::{PublishError, ServerState};
use meshly_core_server::relay::RelayHandler;

const TOKEN: &str = "policy-test-token";
const GROUP_NAME: &str = "default";
const DOMAIN: &str = "meshly-server.test";

const UUID_A: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
const UUID_B: &str = "9b1c4d2e-5f3a-4b21-8c7d-1e2f3a4b5c6d";
const UUID_C: &str = "11111111-2222-4333-8444-555555555555";
const UUID_D: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

// ---------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------

fn group_config() -> GroupConfig {
    GroupConfig {
        name: GROUP_NAME.into(),
        password: None,
        group_token: Some(TOKEN.into()),
    }
}

fn make_state(rate_overrides: &[(EndpointId, u64)]) -> Arc<ServerState> {
    ServerState::new(
        &[group_config()],
        &GroupsPolicyConfig::default(),
        rate_overrides,
    )
}

fn free_policy() -> Policy {
    Policy::default_free()
}

/// Free defaults minus `cap`, with `f` applied to the document.
fn policy_without(cap: Capability, f: impl FnOnce(&mut Policy)) -> Policy {
    let mut policy = Policy::default_free();
    policy.capabilities.remove(cap);
    f(&mut policy);
    policy
}

fn allowlist_policy(quotas: QuotaTable) -> Policy {
    let mut policy = Policy::default_free();
    policy.publish_admission = PublishAdmission::Allowlist;
    policy.quotas = quotas;
    policy
}

fn allow_row(uuid: &str, provider: Option<EndpointId>) -> PublishPolicyConfig {
    PublishPolicyConfig {
        uuid: uuid.into(),
        provider: provider.map(|id| id.to_string()),
        max_conns: 64,
        bytes_per_sec: 0,
        idle_timeout_secs: 120,
    }
}

fn control_config() -> ControlConfig {
    ControlConfig {
        heartbeat_interval: Duration::from_secs(3600),
        heartbeat_timeout: Duration::from_secs(1800),
        public_scheme: "https",
        public_base_domain: Some(DOMAIN.into()),
    }
}

/// A server endpoint serving both the control and the data relay ALPNs.
async fn spawn_server(
    state: Arc<ServerState>,
    policy: Arc<PolicyEngine>,
    audit: Arc<AuditLog>,
    allowlist: Vec<PublishPolicyConfig>,
    default_reply_bps: Option<RateLimitHandle>,
    lookup: Arc<MemoryLookup>,
) -> (Endpoint, Router) {
    let dir = tempdir().unwrap();
    let (endpoint, _key) = meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap();
    policy.set_publish_allowlist(allowlist);
    let pool = Arc::new(meshly_core_server::pool::ProviderConnPool::new(
        endpoint.clone(),
    ));
    state.set_conn_pool(pool.clone());
    let router = Router::builder(endpoint.clone())
        .accept(
            alpn_control(),
            ControlHandler {
                state: state.clone(),
                config: control_config(),
                policy: policy.clone(),
                audit: audit.clone(),
            },
        )
        .accept(
            alpn_data(),
            RelayHandler {
                endpoint: endpoint.clone(),
                state,
                default_reply_bps,
                policy,
                audit,
                pool,
            },
        )
        .spawn();
    (endpoint, router)
}

async fn make_client(lookup: Arc<MemoryLookup>) -> Endpoint {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap()
        .0
}

// ---------------------------------------------------------------------
// Control-plane helpers
// ---------------------------------------------------------------------

async fn hello(
    endpoint: &Endpoint,
    server: &Endpoint,
    token: &str,
    node_label: Option<&str>,
) -> (Connection, Result<HelloOk, (u16, String)>) {
    let conn = endpoint
        .connect(server.addr(), &alpn_control())
        .await
        .expect("connect control plane");
    let (mut send, mut recv) = conn.open_bi().await.expect("open hello stream");
    Frame::Hello(Hello {
        group_token: token.to_string(),
        client_info: "policy-test/0.1".into(),
        node_label: node_label.map(str::to_string),
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut send)
    .await
    .expect("write hello");
    let answer = match Frame::read_from(&mut recv)
        .await
        .expect("read hello response")
    {
        Frame::HelloOk(ok) => Ok(ok),
        Frame::ControlError { code, reason } => Err((code, reason)),
        other => panic!("unexpected hello response: {other:?}"),
    };
    let _ = send.shutdown().await;
    (conn, answer)
}

async fn expect_hello(endpoint: &Endpoint, server: &Endpoint) -> Connection {
    let (conn, answer) = hello(endpoint, server, TOKEN, Some("policy-test")).await;
    answer.expect("hello should be accepted");
    conn
}

async fn register(conn: &Connection, service: &str) {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Register(Register {
        service: service.to_string(),
        kind: Some("tcp".into()),
        requires_service_secret: false,
    })
    .write_to(&mut send)
    .await
    .unwrap();
    match Frame::read_from(&mut recv).await.unwrap() {
        Frame::RegisterOk(RegisterOk { service: got }) => assert_eq!(got, service),
        other => panic!("unexpected register response: {other:?}"),
    }
    let _ = send.shutdown().await;
}

async fn publish(conn: &Connection, service: &str, uuid: &str) -> Frame {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Publish(Publish {
        service: service.to_string(),
        uuid: uuid.to_string(),
    })
    .write_to(&mut send)
    .await
    .unwrap();
    let response = Frame::read_from(&mut recv).await.unwrap();
    let _ = send.shutdown().await;
    response
}

async fn subscribe(conn: &Connection, service: &str) -> Option<EndpointId> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Subscribe(Subscribe {
        service: service.to_string(),
    })
    .write_to(&mut send)
    .await
    .unwrap();
    let provider = match Frame::read_from(&mut recv).await.unwrap() {
        Frame::SubscribeOk(SubscribeOk {
            provider_node_id, ..
        }) => provider_node_id,
        other => panic!("unexpected subscribe response: {other:?}"),
    };
    let _ = send.shutdown().await;
    provider.map(|id| id.parse().expect("canonical node id"))
}

async fn discover(conn: &Connection) -> Vec<meshly_core_proto::protocol::PeerInfo> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Discover(Discover {})
        .write_to(&mut send)
        .await
        .unwrap();
    let peers = match Frame::read_from(&mut recv).await.unwrap() {
        Frame::DiscoverOk(DiscoverOk { peers }) => peers,
        other => panic!("unexpected discover response: {other:?}"),
    };
    let _ = send.shutdown().await;
    peers
}

/// Open a data-plane tunnel to the relay and send `DataOpen`.
async fn open_relay(
    consumer: &Endpoint,
    server: &Endpoint,
    provider_id: EndpointId,
    service: &str,
) -> (
    Connection,
    iroh::endpoint::SendStream,
    iroh::endpoint::RecvStream,
) {
    let conn = consumer
        .connect(server.addr(), &alpn_data())
        .await
        .expect("connect relay");
    let (mut send, recv) = conn.open_bi().await.unwrap();
    Frame::DataOpen {
        target_service: service.to_string(),
        target_provider: provider_id.to_string(),
        consumer_node_id: consumer.id().to_string(),
        proof: [0u8; 32],
    }
    .write_to(&mut send)
    .await
    .unwrap();
    (conn, send, recv)
}

async fn wait_for<F: Fn() -> bool>(what: &str, timeout: Duration, condition: F) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

// ---------------------------------------------------------------------
// Echo provider for relay tests
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
struct EchoHandler;

impl ProtocolHandler for EchoHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => return Ok(()),
            };
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut recv, &mut send).await;
                let _ = send.shutdown().await;
            });
        }
    }

    async fn shutdown(&self) {}
}

async fn spawn_echo_provider(service: &str, lookup: Arc<MemoryLookup>) -> (Endpoint, Router) {
    let dir = tempdir().unwrap();
    let (endpoint, _key) = meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap();
    let router = Router::builder(endpoint.clone())
        .accept(alpn_for_service(service).unwrap(), EchoHandler)
        .spawn();
    (endpoint, router)
}

/// Provider control session + registration, for relay tests.
async fn register_provider(provider: &Endpoint, server: &Endpoint, service: &str) -> Connection {
    let conn = expect_hello(provider, server).await;
    register(&conn, service).await;
    conn
}

// ---------------------------------------------------------------------
// 1. Default policy: free capabilities on, open admission, status shape.
// ---------------------------------------------------------------------
#[tokio::test]
async fn default_policy_allows_publish_and_serialises_for_status() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[]);
    let policy = PolicyEngine::default_free();
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state.clone(),
        policy.clone(),
        audit.clone(),
        Vec::new(),
        None,
        lookup.clone(),
    )
    .await;

    let client = make_client(lookup).await;
    let conn = expect_hello(&client, &server).await;
    register(&conn, "web").await;
    match publish(&conn, "web", UUID_A).await {
        Frame::PublishOk(PublishOk { uuid, .. }) => assert_eq!(uuid, UUID_A),
        other => panic!("default admission must be open, got {other:?}"),
    }
    assert_eq!(audit.denials_snapshot().total, 0);
    assert!(state.unlisted_published(&[]).len() == 1);

    // `--status` serialises the policy document with canonical capability
    // names and the audit counters.
    let value = serde_json::to_value(policy.current()).unwrap();
    assert_eq!(value["publish_admission"], "open");
    assert!(
        value["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "meshly.core.mesh")
    );
    let denials = serde_json::to_value(audit.denials_snapshot()).unwrap();
    assert_eq!(denials["total"], 0);
    assert_eq!(denials["audit_events_buffered"], 0);

    drop(conn);
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// 2. Publish disabled (gate 2).
// ---------------------------------------------------------------------
#[tokio::test]
async fn disabled_publish_returns_capability_denied_and_counts() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[]);
    let policy = PolicyEngine::from_local(policy_without(Capability::Publish, |_| {}));
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state,
        policy,
        audit.clone(),
        Vec::new(),
        None,
        lookup.clone(),
    )
    .await;

    let client = make_client(lookup).await;
    let conn = expect_hello(&client, &server).await;
    register(&conn, "web").await;
    match publish(&conn, "web", UUID_A).await {
        Frame::ControlError { code, reason } => {
            assert_eq!(code, CONTROL_ERR_CAPABILITY_DENIED);
            assert_eq!(reason, "publish not permitted by server policy");
        }
        other => panic!("publish should be denied, got {other:?}"),
    }

    let snap = audit.denials_snapshot();
    assert_eq!(snap.total, 1);
    assert_eq!(snap.by_kind["publish_denied"], 1);
    assert_eq!(snap.by_reason["policy_denied"], 1);

    // The control session is still alive.
    assert!(subscribe(&conn, "web").await.is_some());

    drop(conn);
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// 3. Allowlist admission (gate 2, second half).
// ---------------------------------------------------------------------
#[tokio::test]
async fn allowlist_admission_accepts_only_registered_uuids_and_providers() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[]);
    let client = make_client(lookup.clone()).await;
    let provider = client.id();
    let other: EndpointId = SecretKey::generate().public();
    let allowlist = vec![
        allow_row(UUID_B, Some(provider)),
        allow_row(UUID_C, Some(other)),
        allow_row(UUID_D, None),
    ];
    let policy = PolicyEngine::from_local(allowlist_policy(QuotaTable::default()));
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state.clone(),
        policy,
        audit.clone(),
        allowlist.clone(),
        None,
        lookup.clone(),
    )
    .await;

    let conn = expect_hello(&client, &server).await;
    for (service, uuid) in [("a", UUID_A), ("b", UUID_B), ("c", UUID_C), ("d", UUID_D)] {
        register(&conn, service).await;
        let response = publish(&conn, service, uuid).await;
        match uuid {
            UUID_A => match response {
                Frame::ControlError { code, reason } => {
                    assert_eq!(code, CONTROL_ERR_CAPABILITY_DENIED);
                    assert_eq!(reason, "publish uuid is not allowlisted");
                }
                other => panic!("unlisted uuid must be denied, got {other:?}"),
            },
            UUID_B => assert!(
                matches!(response, Frame::PublishOk(_)),
                "matching provider should be allowed, got {response:?}"
            ),
            UUID_C => match response {
                Frame::ControlError { code, .. } => {
                    assert_eq!(code, CONTROL_ERR_CAPABILITY_DENIED)
                }
                other => panic!("wrong provider must be denied, got {other:?}"),
            },
            UUID_D => assert!(
                matches!(response, Frame::PublishOk(_)),
                "provider-less row should be allowed, got {response:?}"
            ),
            _ => unreachable!(),
        }
    }

    let snap = audit.denials_snapshot();
    assert_eq!(snap.by_kind["publish_denied"], 2, "two allowlist denials");
    assert!(
        state.unlisted_published(&allowlist).is_empty(),
        "every live endpoint has a `[[publish]]` row"
    );

    drop(conn);
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// 4. Quotas.
// ---------------------------------------------------------------------
#[tokio::test]
async fn max_sessions_quota_rejects_new_sessions_but_not_existing_ones() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[]);
    let mut policy_doc = free_policy();
    policy_doc.quotas.max_sessions = Some(1);
    let policy = PolicyEngine::from_local(policy_doc);
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state,
        policy,
        audit.clone(),
        Vec::new(),
        None,
        lookup.clone(),
    )
    .await;

    let first = make_client(lookup.clone()).await;
    let first_conn = expect_hello(&first, &server).await;

    // A second connection for the same NodeID re-touches the existing
    // session; it is not a new session and must be admitted.
    let retouch = expect_hello(&first, &server).await;

    let second = make_client(lookup.clone()).await;
    let (_second_conn, answer) = hello(&second, &server, TOKEN, Some("second")).await;
    let (code, reason) = answer.expect_err("the session quota must reject the second client");
    assert_eq!(code, CONTROL_ERR_QUOTA_EXCEEDED);
    assert_eq!(reason, "session quota exceeded");

    let snap = audit.denials_snapshot();
    assert_eq!(snap.by_kind["session_denied"], 1);
    assert_eq!(snap.by_reason["quota_exceeded"], 1);

    drop(retouch);
    drop(first_conn);
    drop(first);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn publish_max_endpoints_quota_allows_idempotent_republish() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[]);
    let mut policy_doc = free_policy();
    policy_doc.quotas.publish_max_endpoints = Some(1);
    let policy = PolicyEngine::from_local(policy_doc);
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state,
        policy,
        audit.clone(),
        Vec::new(),
        None,
        lookup.clone(),
    )
    .await;

    let client = make_client(lookup).await;
    let conn = expect_hello(&client, &server).await;
    register(&conn, "a").await;
    register(&conn, "b").await;

    assert!(matches!(
        publish(&conn, "a", UUID_A).await,
        Frame::PublishOk(_)
    ));
    match publish(&conn, "b", UUID_B).await {
        Frame::ControlError { code, reason } => {
            assert_eq!(code, CONTROL_ERR_QUOTA_EXCEEDED);
            assert_eq!(reason, "publish quota exceeded");
        }
        other => panic!("second endpoint must hit the quota, got {other:?}"),
    }
    // A reconnect re-publishes the already-live endpoint; it must not be
    // charged against the quota again.
    assert!(
        matches!(publish(&conn, "a", UUID_A).await, Frame::PublishOk(_)),
        "idempotent re-publish must succeed at the cap"
    );

    let snap = audit.denials_snapshot();
    assert_eq!(snap.by_kind["publish_denied"], 1);
    assert_eq!(snap.by_reason["quota_exceeded"], 1);

    drop(conn);
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// 5. Relay gate (gate 3) and bandwidth clamp.
// ---------------------------------------------------------------------
#[tokio::test]
async fn disabled_relay_refuses_the_tunnel_but_not_the_control_session() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[]);
    let policy = PolicyEngine::from_local(policy_without(Capability::Relay, |_| {}));
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state.clone(),
        policy,
        audit.clone(),
        Vec::new(),
        None,
        lookup.clone(),
    )
    .await;

    let provider = make_client(lookup.clone()).await;
    let provider_conn = register_provider(&provider, &server, "web").await;

    let consumer = make_client(lookup.clone()).await;
    let consumer_conn = expect_hello(&consumer, &server).await;

    let (data_conn, mut send, mut recv) =
        open_relay(&consumer, &server, provider.id(), "web").await;
    // The relay writes `AuthErr` on the same stream before shutting it down.
    match Frame::read_from(&mut recv).await {
        Ok(Frame::AuthErr(err)) => {
            assert_eq!(err.code, AUTH_ERR_CAPABILITY_DENIED);
            assert_eq!(err.reason, "relay not permitted by server policy");
        }
        // A torn-down stream is also a refusal; the audit check below is the
        // authoritative one.
        Err(_) => {}
        Ok(other) => panic!("expected AuthErr, got {other:?}"),
    }
    let _ = send.shutdown().await;
    drop(data_conn);

    // Control plane is untouched: subscribe and discover still answer, and
    // the session is still registered.
    assert_eq!(subscribe(&consumer_conn, "web").await, Some(provider.id()));
    assert!(!discover(&consumer_conn).await.is_empty());

    wait_for("relay denial to be audited", Duration::from_secs(2), || {
        audit
            .denials_snapshot()
            .by_kind
            .get("relay_denied")
            .copied()
            == Some(1)
    })
    .await;
    assert_eq!(audit.denials_snapshot().by_reason["policy_denied"], 1);

    drop(provider_conn);
    drop(consumer_conn);
    router.shutdown().await.ok();
}

/// A relay tunnel with a policy cap and a local `0` (= unlimited) override
/// must end up throttled at the policy cap.
#[tokio::test]
async fn relay_bytes_per_sec_clamps_a_local_unlimited_override() {
    let lookup = Arc::new(MemoryLookup::new());
    let consumer = make_client(lookup.clone()).await;
    // Local per-consumer override `0` = unlimited.
    let state = make_state(&[(consumer.id(), 0)]);
    let mut policy_doc = free_policy();
    policy_doc.quotas.relay_bytes_per_sec = Some(500);
    let policy = PolicyEngine::from_local(policy_doc);
    let audit = AuditLog::new();
    // Local master switch on with a larger default, so the clamp is visible.
    let (server, router) = spawn_server(
        state.clone(),
        policy,
        audit,
        Vec::new(),
        Some(meshly_core_proto::tunnel::new_handle(10_000)),
        lookup.clone(),
    )
    .await;

    let (provider, echo_router) = spawn_echo_provider("web", lookup.clone()).await;
    let provider_conn = register_provider(&provider, &server, "web").await;

    let consumer_conn = expect_hello(&consumer, &server).await;
    let (_data_conn, mut send, _recv) = open_relay(&consumer, &server, provider.id(), "web").await;
    send.write_all(b"ping").await.unwrap();

    wait_for("relay rate handle", Duration::from_secs(5), || {
        !state.relay_rates_snapshot().is_empty()
    })
    .await;
    let rates = state.relay_rates_snapshot();
    assert_eq!(rates.len(), 1);
    assert_eq!(
        rates[0].1, 500,
        "the local 0/unlimited override is clamped to the policy cap"
    );

    drop(consumer_conn);
    drop(provider_conn);
    echo_router.shutdown().await.ok();
    router.shutdown().await.ok();
}

/// Same clamp with the local master switch off: a policy cap alone must
/// throttle, even though `[relay].enabled = false`.
#[tokio::test]
async fn relay_policy_cap_throttles_with_the_master_switch_off() {
    let lookup = Arc::new(MemoryLookup::new());
    let consumer = make_client(lookup.clone()).await;
    let state = make_state(&[]);
    let mut policy_doc = free_policy();
    policy_doc.quotas.relay_bytes_per_sec = Some(777);
    let policy = PolicyEngine::from_local(policy_doc);
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state.clone(),
        policy,
        audit,
        Vec::new(),
        None,
        lookup.clone(),
    )
    .await;

    let (provider, echo_router) = spawn_echo_provider("web", lookup.clone()).await;
    let provider_conn = register_provider(&provider, &server, "web").await;
    let consumer_conn = expect_hello(&consumer, &server).await;

    let (_data_conn, mut send, _recv) = open_relay(&consumer, &server, provider.id(), "web").await;
    send.write_all(b"ping").await.unwrap();

    wait_for("relay rate handle", Duration::from_secs(5), || {
        !state.relay_rates_snapshot().is_empty()
    })
    .await;
    assert_eq!(state.relay_rates_snapshot()[0].1, 777);

    drop(consumer_conn);
    drop(provider_conn);
    echo_router.shutdown().await.ok();
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// 6. Legacy client compatibility (gate 1 must not require new fields).
// ---------------------------------------------------------------------
#[tokio::test]
async fn legacy_hello_without_node_label_works_under_default_policy() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[]);
    let policy = PolicyEngine::default_free();
    let audit = AuditLog::new();
    let (server, router) =
        spawn_server(state, policy, audit, Vec::new(), None, lookup.clone()).await;

    let client = make_client(lookup).await;
    // Exactly the pre-groups `Hello` shape: no `node_label`.
    let (conn, answer) = hello(&client, &server, TOKEN, None).await;
    let ok = answer.expect("legacy hello accepted");
    assert!(ok.capabilities.iter().any(|c| c == "discover"));
    register(&conn, "web").await;
    assert!(subscribe(&conn, "web").await.is_some());

    drop(conn);
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// 7. `unlisted_published` migration aid for switching to allowlist.
// ---------------------------------------------------------------------
#[tokio::test]
async fn unlisted_published_reports_endpoints_missing_from_the_allowlist() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = make_state(&[]);
    let policy = PolicyEngine::default_free();
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state.clone(),
        policy.clone(),
        audit,
        Vec::new(),
        None,
        lookup.clone(),
    )
    .await;

    let client = make_client(lookup).await;
    let conn = expect_hello(&client, &server).await;
    register(&conn, "a").await;
    register(&conn, "b").await;
    assert!(matches!(
        publish(&conn, "a", UUID_A).await,
        Frame::PublishOk(_)
    ));
    assert!(matches!(
        publish(&conn, "b", UUID_B).await,
        Frame::PublishOk(_)
    ));

    // The operator flips admission to allowlist and lists only UUID_A.
    let allowlist = vec![allow_row(UUID_A, None)];
    policy.replace(allowlist_policy(QuotaTable::default()));

    let unlisted = state.unlisted_published(&allowlist);
    assert_eq!(unlisted.len(), 1, "only UUID_B is unlisted: {unlisted:?}");
    assert_eq!(unlisted[0].uuid, UUID_B);
    assert_eq!(unlisted[0].service, "b");

    drop(conn);
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// 8. Concurrency: the endpoint quota cannot be overshot.
// ---------------------------------------------------------------------

/// Eight threads race to publish distinct endpoints against
/// `publish_max_endpoints = 1`. Exactly one may win: the count, the policy
/// decision and the insert happen under `ServerState::publish_lock`.
#[test]
fn concurrent_publishes_cannot_exceed_publish_max_endpoints() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let state = make_state(&[]);
    let group = state.group(TOKEN).expect("group");
    let mut document = free_policy();
    document.quotas.publish_max_endpoints = Some(1);
    let policy = PolicyEngine::from_local(document);

    let successes = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for i in 0..8 {
            let state = state.clone();
            let group = group.clone();
            let policy = policy.clone();
            let successes = &successes;
            scope.spawn(move || {
                let provider: EndpointId = SecretKey::generate().public();
                let service = format!("svc-{i}");
                state
                    .register_service(group.as_ref(), &service, provider, Some("tcp"), false)
                    .expect("register");
                let uuid = meshly_core_proto::new_public_uuid();
                let caps = policy.session_caps();
                let group_id = group.id.clone();
                let outcome =
                    state.publish_checked(TOKEN, &service, provider, &uuid, |already, count| {
                        policy.authorize(Action::Publish {
                            node: provider,
                            group_id: &group_id,
                            caps: &caps,
                            auth: None,
                            token_revoked: false,
                            published_endpoints: if already { None } else { Some(count) },
                        })
                    });
                match outcome {
                    Ok(_) => {
                        successes.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(PublishError::PolicyDenied(_)) => {}
                    Err(e) => panic!("unexpected publish error: {e}"),
                }
            });
        }
    });

    assert_eq!(
        successes.load(Ordering::SeqCst),
        1,
        "exactly one publish may pass the cap"
    );
    assert_eq!(
        state.published_count(),
        1,
        "the endpoint table cannot overshoot"
    );
    let _ = CapabilitySet::free_defaults();
}

#[tokio::test]
async fn kicking_a_consumer_cancels_its_live_relay_task() {
    let lookup = Arc::new(MemoryLookup::new());
    let consumer = make_client(lookup.clone()).await;
    let state = make_state(&[]);
    let policy = PolicyEngine::from_local(free_policy());
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state.clone(),
        policy,
        audit,
        Vec::new(),
        Some(meshly_core_proto::tunnel::new_handle(10_000)),
        lookup.clone(),
    )
    .await;

    let (provider, echo_router) = spawn_echo_provider("web", lookup.clone()).await;
    let provider_conn = register_provider(&provider, &server, "web").await;
    let consumer_conn = expect_hello(&consumer, &server).await;
    let (_data_conn, mut send, _recv) = open_relay(&consumer, &server, provider.id(), "web").await;
    send.write_all(b"ping").await.unwrap();

    wait_for(
        "relay task registered its rate handle",
        Duration::from_secs(5),
        || !state.relay_rates_snapshot().is_empty(),
    )
    .await;
    assert_eq!(state.kick_node(consumer.id(), None), 1);
    wait_for(
        "kicked relay task to unregister",
        Duration::from_secs(3),
        || state.relay_rates_snapshot().is_empty(),
    )
    .await;

    drop(consumer_conn);
    drop(provider_conn);
    echo_router.shutdown().await.ok();
    router.shutdown().await.ok();
}

#[tokio::test]
async fn relay_concurrency_limit_fails_closed_and_audits() {
    use meshly_core_proto::protocol::{AUTH_ERR_QUOTA_EXCEEDED, AuthErr};

    let lookup = Arc::new(MemoryLookup::new());
    let consumer = make_client(lookup.clone()).await;
    let state = make_state(&[]);
    let policy = PolicyEngine::from_local(free_policy());
    let audit = AuditLog::new();
    let (server, router) = spawn_server(
        state.clone(),
        policy,
        audit.clone(),
        Vec::new(),
        None,
        lookup.clone(),
    )
    .await;
    let (provider, echo_router) = spawn_echo_provider("web", lookup.clone()).await;
    let provider_conn = register_provider(&provider, &server, "web").await;
    let consumer_conn = expect_hello(&consumer, &server).await;

    // Saturate the relay task table; the next stream must be refused, not
    // spawned without bound.
    let mut slots = Vec::new();
    while let Some(slot) = state.try_acquire_relay_slot() {
        slots.push(slot);
    }
    let (_data_conn, mut send, mut recv) =
        open_relay(&consumer, &server, provider.id(), "web").await;
    match tokio::time::timeout(Duration::from_secs(3), Frame::read_from(&mut recv))
        .await
        .expect("relay answers the refused stream")
        .unwrap()
    {
        Frame::AuthErr(AuthErr { code, .. }) => assert_eq!(code, AUTH_ERR_QUOTA_EXCEEDED),
        other => panic!("expected quota AuthErr, got {other:?}"),
    }
    let snap = audit.denials_snapshot();
    assert_eq!(snap.by_kind.get("relay_denied"), Some(&1));
    assert_eq!(snap.by_reason.get("quota_exceeded"), Some(&1));

    let _ = send.shutdown().await;
    drop(slots);
    drop(consumer_conn);
    drop(provider_conn);
    echo_router.shutdown().await.ok();
    router.shutdown().await.ok();
}
