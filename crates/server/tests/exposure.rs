//! Public exposure is not bound to a group (decision G1).
//!
//! These tests drive the real control plane + relay + provider data handler:
//! a consumer in one group can subscribe to and open a relayed data stream to
//! a service published by a provider in another group, while unregistered
//! services and revoked endpoints stay refused.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::Endpoint;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;

use meshly_core_proto::alpn::{alpn_control, alpn_data, alpn_for_service};
use meshly_core_proto::auth::{EntitlementClaims, sign_entitlement_token};
use meshly_core_server::server_config::{AuthMode, GroupConfig, GroupsPolicyConfig};
use meshly_core_proto::group::derive_scope_key;
use meshly_core_proto::protocol::{
    Discover, DiscoverOk, Frame, Hello, HelloOk, Register, RegisterOk, Subscribe, SubscribeOk,
};

use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::{PolicyEngine, ServerAuthConfig};
use meshly_core_server::registry::ServerState;
use meshly_core_server::relay::RelayHandler;

const MANUAL_TOKEN: &str = "exposure-test-token";
const ISSUER: &str = "https://meshly.example";

fn password_group(name: &str, password: &str) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        password: Some(password.into()),
        group_token: None,
    }
}

fn legacy_group() -> GroupConfig {
    GroupConfig {
        name: "default".into(),
        password: None,
        group_token: Some(MANUAL_TOKEN.into()),
    }
}

fn signing_key() -> SigningKey {
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    SigningKey::from_bytes(&seed)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn token_for(node: iroh::EndpointId, sub: &str, jti: &str) -> String {
    let iat = now();
    let claims = EntitlementClaims {
        iss: ISSUER.into(),
        sub: sub.into(),
        jti: jti.into(),
        node: node.to_string(),
        scopes: vec!["meshly.core.relay".into(), "meshly.core.publish".into()],
        plan: "pro".into(),
        iat,
        exp: iat + 3600,
        akid: None,
    };
    sign_entitlement_token(&signing_key(), &claims)
}

async fn spawn_server(
    state: Arc<ServerState>,
    policy: Arc<PolicyEngine>,
    lookup: Arc<MemoryLookup>,
) -> (Endpoint, Router) {
    let dir = tempdir().unwrap();
    let (endpoint, _key) =
        meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup).await.unwrap();
    let pool = Arc::new(meshly_core_server::pool::ProviderConnPool::new(
        endpoint.clone(),
    ));
    state.set_conn_pool(pool.clone());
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
                policy: policy.clone(),
                audit: AuditLog::new(),
            },
        )
        .accept(
            alpn_data(),
            RelayHandler {
                endpoint: endpoint.clone(),
                state,
                default_reply_bps: None,
                policy,
                audit: AuditLog::new(),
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
    let (endpoint, _key) =
        meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup).await.unwrap();
    let router = Router::builder(endpoint.clone())
        .accept(alpn_for_service(service).unwrap(), EchoHandler)
        .spawn();
    (endpoint, router)
}

async fn connect_session(
    endpoint: &Endpoint,
    server: &Endpoint,
    group_token: &str,
    auth_token: Option<&str>,
) -> (Connection, HelloOk) {
    let conn = endpoint
        .connect(server.addr(), &alpn_control())
        .await
        .expect("connect control plane");
    let (mut send, mut recv) = conn.open_bi().await.expect("open hello stream");
    Frame::Hello(Hello {
        group_token: group_token.into(),
        client_info: "exposure-test/0.1".into(),
        node_label: Some("exposure-test".into()),
        auth_token: auth_token.map(str::to_string),
        capabilities: Vec::new(),
    })
    .write_to(&mut send)
    .await
    .expect("write hello");
    let answer = match Frame::read_from(&mut recv).await.unwrap() {
        Frame::HelloOk(ok) => ok,
        Frame::ControlError { code, reason } => panic!("hello rejected: {code} {reason}"),
        other => panic!("unexpected hello response: {other:?}"),
    };
    let _ = send.shutdown().await;
    (conn, answer)
}

async fn register(conn: &Connection, service: &str) {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Register(Register {
        service: service.into(),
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

async fn subscribe(conn: &Connection, service: &str) -> Option<iroh::EndpointId> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Subscribe(Subscribe {
        service: service.into(),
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

async fn relay_echo(
    consumer: &Endpoint,
    server: &Endpoint,
    provider: iroh::EndpointId,
    service: &str,
) {
    let conn = consumer
        .connect(server.addr(), &alpn_data())
        .await
        .expect("connect relay");
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::DataOpen {
        target_service: service.into(),
        target_provider: provider.to_string(),
        consumer_node_id: consumer.id().to_string(),
        proof: [0u8; 32],
    }
    .write_to(&mut send)
    .await
    .unwrap();

    let payload = b"cross-group-relay-ok";
    send.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut got))
        .await
        .expect("relay read timed out")
        .expect("relay read failed");
    assert_eq!(got, payload, "relayed bytes should reach the provider backend");
}

async fn assert_relay_refused(
    consumer: &Endpoint,
    server: &Endpoint,
    provider: iroh::EndpointId,
    service: &str,
) {
    let conn = consumer
        .connect(server.addr(), &alpn_data())
        .await
        .expect("connect relay");
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::DataOpen {
        target_service: service.into(),
        target_provider: provider.to_string(),
        consumer_node_id: consumer.id().to_string(),
        proof: [0u8; 32],
    }
    .write_to(&mut send)
    .await
    .unwrap();
    let _ = send.write_all(b"must-not-pass").await;

    let mut buf = [0u8; 32];
    match tokio::time::timeout(Duration::from_secs(3), recv.read(&mut buf)).await {
        Ok(Ok(None)) | Ok(Err(_)) => {}
        Ok(Ok(Some(n))) => panic!("relay unexpectedly delivered {n} bytes: {:?}", &buf[..n]),
        Err(_) => panic!("relay did not refuse/close the stream"),
    }
}

#[tokio::test]
async fn manual_group_consumer_reaches_another_manual_groups_exposed_service() {
    let lookup = Arc::new(MemoryLookup::new());
    let home = derive_scope_key("home", "home-pw").unwrap();
    let work = derive_scope_key("work", "work-pw").unwrap();
    let state = ServerState::new(
        &[
            password_group("home", "home-pw"),
            password_group("work", "work-pw"),
        ],
        &GroupsPolicyConfig::default(),
        &[],
    );
    let policy = PolicyEngine::default_free();
    let (server, server_router) = spawn_server(state, policy, lookup.clone()).await;

    let (provider, provider_router) = spawn_echo_provider("web", lookup.clone()).await;
    let (_provider_conn, ok) = connect_session(&provider, &server, &home, None).await;
    assert_eq!(ok.authenticated, Some(false));
    register(&_provider_conn, "web").await;

    let consumer = make_client(lookup.clone()).await;
    let (consumer_conn, ok) = connect_session(&consumer, &server, &work, None).await;
    assert_eq!(ok.authenticated, Some(false));

    assert_eq!(
        subscribe(&consumer_conn, "web").await,
        Some(provider.id()),
        "Subscribe across groups resolves the exposed provider"
    );
    assert_eq!(
        subscribe(&consumer_conn, "unregistered").await,
        None,
        "an unregistered service still fails to resolve"
    );
    relay_echo(&consumer, &server, provider.id(), "web").await;

    drop(consumer_conn);
    drop(_provider_conn);
    provider_router.shutdown().await.ok();
    server_router.shutdown().await.ok();
}

#[tokio::test]
async fn revoked_provider_or_consumer_is_refused_for_cross_group_relay() {
    let lookup = Arc::new(MemoryLookup::new());
    let home = derive_scope_key("home", "home-pw").unwrap();
    let work = derive_scope_key("work", "work-pw").unwrap();
    let state = ServerState::new(
        &[
            password_group("home", "home-pw"),
            password_group("work", "work-pw"),
        ],
        &GroupsPolicyConfig::default(),
        &[],
    );
    let policy = PolicyEngine::default_free();
    let (server, server_router) = spawn_server(state.clone(), policy, lookup.clone()).await;

    let (home_provider, home_router) = spawn_echo_provider("web", lookup.clone()).await;
    let (_home_conn, _) = connect_session(&home_provider, &server, &home, None).await;
    register(&_home_conn, "web").await;

    let (work_provider, work_router) = spawn_echo_provider("web", lookup.clone()).await;
    let (_work_conn, _) = connect_session(&work_provider, &server, &work, None).await;
    register(&_work_conn, "web").await;

    let consumer = make_client(lookup.clone()).await;
    let (_consumer_conn, _) = connect_session(&consumer, &server, &work, None).await;

    // Baseline: unrevoked cross-group relay works.
    relay_echo(&consumer, &server, home_provider.id(), "web").await;

    // Revoked provider: cross-group relay refused.
    state.revoke_node(home_provider.id(), "test provider revocation", i64::MAX);
    assert_relay_refused(&consumer, &server, home_provider.id(), "web").await;

    // Same-group relay is still fine until the consumer itself is revoked.
    relay_echo(&consumer, &server, work_provider.id(), "web").await;
    state.revoke_node(consumer.id(), "test consumer revocation", i64::MAX);
    assert_relay_refused(&consumer, &server, work_provider.id(), "web").await;

    drop(_consumer_conn);
    drop(_home_conn);
    drop(_work_conn);
    home_router.shutdown().await.ok();
    work_router.shutdown().await.ok();
    server_router.shutdown().await.ok();
}

#[tokio::test]
async fn account_group_and_manual_group_exposures_are_mutually_reachable() {
    let lookup = Arc::new(MemoryLookup::new());
    let state = ServerState::new(
        &[legacy_group()],
        &GroupsPolicyConfig::default(),
        &[],
    );
    let policy = PolicyEngine::default_free();
    policy.set_auth_config(ServerAuthConfig {
        mode: AuthMode::Off,
        key_set: meshly_core_proto::keyset::KeySet::new()
            .with_legacy_key(signing_key().verifying_key()),
        issuer: ISSUER.into(),
        clock_skew_secs: 300,
    });
    let (server, server_router) = spawn_server(state.clone(), policy, lookup.clone()).await;

    // Account-group provider, empty manual group_token.
    let (account_provider, account_provider_router) =
        spawn_echo_provider("web", lookup.clone()).await;
    let account_token = token_for(account_provider.id(), "alice", "jti-alice-provider");
    let (_account_provider_conn, ok) = connect_session(
        &account_provider,
        &server,
        "",
        Some(&account_token),
    )
    .await;
    assert_eq!(ok.authenticated, Some(true));
    register(&_account_provider_conn, "web").await;

    // Manual-group consumer.
    let manual_consumer = make_client(lookup.clone()).await;
    let (manual_consumer_conn, ok) =
        connect_session(&manual_consumer, &server, MANUAL_TOKEN, None).await;
    assert_eq!(ok.authenticated, Some(false));
    assert_eq!(
        subscribe(&manual_consumer_conn, "web").await,
        Some(account_provider.id())
    );
    relay_echo(&manual_consumer, &server, account_provider.id(), "web").await;

    // Manual-group provider.
    let (manual_provider, manual_provider_router) =
        spawn_echo_provider("ssh", lookup.clone()).await;
    let (_manual_provider_conn, ok) =
        connect_session(&manual_provider, &server, MANUAL_TOKEN, None).await;
    assert_eq!(ok.authenticated, Some(false));
    register(&_manual_provider_conn, "ssh").await;

    // Account-group consumer reaches the manual provider too.
    let account_consumer = make_client(lookup.clone()).await;
    let account_consumer_token = token_for(account_consumer.id(), "bob", "jti-bob-consumer");
    let (account_consumer_conn, ok) = connect_session(
        &account_consumer,
        &server,
        "",
        Some(&account_consumer_token),
    )
    .await;
    assert_eq!(ok.authenticated, Some(true));
    assert_eq!(
        subscribe(&account_consumer_conn, "ssh").await,
        Some(manual_provider.id())
    );
    relay_echo(&account_consumer, &server, manual_provider.id(), "ssh").await;

    // Directory semantics still follow group membership, not exposure.
    let account_peers = discover(&account_consumer_conn).await;
    assert_eq!(account_peers.len(), 1, "bob only sees his account group");
    let manual_peers = discover(&manual_consumer_conn).await;
    assert_eq!(
        manual_peers.len(),
        2,
        "manual group directory lists both manual sessions"
    );

    drop(manual_consumer_conn);
    drop(account_consumer_conn);
    drop(_manual_provider_conn);
    drop(_account_provider_conn);
    manual_provider_router.shutdown().await.ok();
    account_provider_router.shutdown().await.ok();
    server_router.shutdown().await.ok();
}
