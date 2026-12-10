//! Managed-auth integration tests: managed-only gating under
//! `[auth] mode = "required"`.
//!
//! A missing or invalid token never rejects `Hello` — the session is simply
//! unauthenticated, so the direct P2P mesh keeps working. Relay and public
//! publish are refused with the documented auth codes instead.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId};
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;

use meshly_core_common::alpn::{alpn_control, alpn_data};
use meshly_core_common::auth::{EntitlementClaims, sign_entitlement_token};
use meshly_core_common::config::{AuthMode, GroupConfig, GroupsPolicyConfig, PublishPolicyConfig};
use meshly_core_common::protocol::{
    AUTH_ERR_AUTH_REQUIRED, AuthErr, CONTROL_ERR_AUTH_REQUIRED, CONTROL_ERR_CAPABILITY_DENIED,
    Discover, DiscoverOk, Frame, Hello, HelloOk, Publish, PublishOk, Register, RegisterOk,
};

use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::{PolicyEngine, ServerAuthConfig};
use meshly_core_server::registry::ServerState;
use meshly_core_server::relay::RelayHandler;

const TOKEN: &str = "auth-test-token";
const GROUP_NAME: &str = "default";
const DOMAIN: &str = "meshly-server.test";
const ISSUER: &str = "https://meshly.example";
const UUID_A: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";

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

fn control_config() -> ControlConfig {
    ControlConfig {
        heartbeat_interval: Duration::from_secs(3600),
        heartbeat_timeout: Duration::from_secs(1800),
        public_scheme: "https",
        public_base_domain: Some(DOMAIN.into()),
    }
}

async fn spawn_server(
    policy: Arc<PolicyEngine>,
    lookup: Arc<MemoryLookup>,
) -> (Endpoint, Router, Arc<ServerState>) {
    let dir = tempdir().unwrap();
    let (endpoint, _key) = meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap();
    policy.set_publish_allowlist(Vec::<PublishPolicyConfig>::new());
    let state = make_state();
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
                audit: AuditLog::new(),
            },
        )
        .accept(
            alpn_data(),
            RelayHandler {
                endpoint: endpoint.clone(),
                state: state.clone(),
                default_reply_bps: None,
                policy,
                audit: AuditLog::new(),
                pool,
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

/// Deterministic signing key for the pinned Ed25519 test vector family.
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
        verifying_key: Some(signing_key().verifying_key()),
        issuer: ISSUER.into(),
        clock_skew_secs: 300,
    }
}

fn token_for(node: EndpointId, now: i64, scopes: &[&str], exp: i64) -> String {
    let claims = EntitlementClaims {
        iss: ISSUER.into(),
        sub: "user-1".into(),
        jti: "11111111-1111-4111-8111-111111111111".into(),
        node: node.to_string(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        plan: "pro".into(),
        iat: now,
        exp,
    };
    sign_entitlement_token(&signing_key(), &claims)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn hello(
    endpoint: &Endpoint,
    server: &Endpoint,
    auth_token: Option<&str>,
) -> (Connection, Result<HelloOk, (u16, String)>) {
    let conn = endpoint
        .connect(server.addr(), &alpn_control())
        .await
        .expect("connect control plane");
    let (mut send, mut recv) = conn.open_bi().await.expect("open hello stream");
    Frame::Hello(Hello {
        group_token: TOKEN.into(),
        client_info: "auth-test/0.1".into(),
        node_label: Some("auth-test".into()),
        auth_token: auth_token.map(str::to_string),
        capabilities: Vec::new(),
    })
    .write_to(&mut send)
    .await
    .expect("write hello");
    let answer = match Frame::read_from(&mut recv).await.unwrap() {
        Frame::HelloOk(ok) => Ok(ok),
        Frame::ControlError { code, reason } => Err((code, reason)),
        other => panic!("unexpected hello response: {other:?}"),
    };
    let _ = send.shutdown().await;
    (conn, answer)
}

async fn discover(conn: &Connection) -> Vec<meshly_core_common::protocol::PeerInfo> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Discover(Discover {})
        .write_to(&mut send)
        .await
        .unwrap();
    match Frame::read_from(&mut recv).await.unwrap() {
        Frame::DiscoverOk(DiscoverOk { peers }) => peers,
        other => panic!("unexpected discover response: {other:?}"),
    }
}

async fn register(conn: &Connection, service: &str) -> Frame {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Register(Register {
        service: service.into(),
        kind: Some("tcp".into()),
        requires_service_secret: false,
    })
    .write_to(&mut send)
    .await
    .unwrap();
    let response = Frame::read_from(&mut recv).await.unwrap();
    let _ = send.shutdown().await;
    response
}

async fn publish(conn: &Connection, service: &str) -> Frame {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Publish(Publish {
        service: service.into(),
        uuid: UUID_A.into(),
    })
    .write_to(&mut send)
    .await
    .unwrap();
    let response = Frame::read_from(&mut recv).await.unwrap();
    let _ = send.shutdown().await;
    response
}

async fn relay_frame(
    consumer: &Endpoint,
    server: &Endpoint,
    provider_id: EndpointId,
) -> Result<Frame, anyhow::Error> {
    let conn = consumer.connect(server.addr(), &alpn_data()).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::DataOpen {
        target_service: "web".into(),
        target_provider: provider_id.to_string(),
        consumer_node_id: consumer.id().to_string(),
        proof: [0u8; 32],
    }
    .write_to(&mut send)
    .await
    .unwrap();
    Ok(Frame::read_from(&mut recv).await?)
}

/// A relay accepted by policy forwards bytes to the provider; the provider
/// here has no handler, so the stream simply never yields a frame. Any
/// outcome other than an immediate `AuthErr` means the gate let us through.
async fn assert_relay_not_refused(consumer: &Endpoint, server: &Endpoint, provider_id: EndpointId) {
    if let Ok(Frame::AuthErr(AuthErr { code, reason })) =
        relay_frame(consumer, server, provider_id).await
    {
        panic!("relay refused unexpectedly: code={code} reason={reason}")
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[tokio::test]
async fn unauthenticated_hello_is_accepted_mesh_only_and_relay_is_refused() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    // Every session is scoped to the server node's own identity; auth mode is
    // global, so the exact node passed here does not matter.
    policy.set_auth_config(auth_config(AuthMode::Required));

    let provider = make_client(lookup.clone()).await;
    let (pconn, hello_ok) = hello(&provider, &server, None).await;
    let hello_ok = hello_ok.expect("mesh-only hello must not be refused");
    assert_eq!(hello_ok.authenticated, Some(false));

    // Mesh capability is never gated: discovery and registration still work.
    discover(&pconn).await;
    match register(&pconn, "web").await {
        Frame::RegisterOk(RegisterOk { service }) => assert_eq!(service, "web"),
        other => panic!("register should be allowed, got {other:?}"),
    }

    // Publish is a managed capability and is refused for sign-in.
    match publish(&pconn, "web").await {
        Frame::ControlError { code, .. } => {
            assert_eq!(code, CONTROL_ERR_AUTH_REQUIRED);
        }
        other => panic!("expected auth-required publish refusal, got {other:?}"),
    }

    // Relay (gate 3) is refused with the data-plane code.
    let consumer = make_client(lookup.clone()).await;
    let (cconn, hello_ok) = hello(&consumer, &server, None).await;
    assert_eq!(hello_ok.unwrap().authenticated, Some(false));
    match relay_frame(&consumer, &server, provider.id()).await {
        Ok(Frame::AuthErr(AuthErr { code, .. })) => assert_eq!(code, AUTH_ERR_AUTH_REQUIRED),
        other => panic!("expected relay auth-required refusal, got {other:?}"),
    }

    drop((pconn, cconn));
    router.shutdown().await.ok();
}

#[tokio::test]
async fn valid_token_authenticates_and_entitles_relay_and_publish() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));

    let provider = make_client(lookup.clone()).await;
    let token = token_for(
        provider.id(),
        now(),
        &["meshly.core.relay", "meshly.core.publish"],
        now() + 3600,
    );
    let (_pconn, hello_ok) = hello(&provider, &server, Some(&token)).await;
    assert_eq!(hello_ok.unwrap().authenticated, Some(true));

    let provider_conn = hello(&provider, &server, Some(&token)).await.0;
    register(&provider_conn, "web").await;
    match publish(&provider_conn, "web").await {
        Frame::PublishOk(PublishOk { uuid, .. }) => assert_eq!(uuid, UUID_A),
        other => panic!("entitled publish should succeed, got {other:?}"),
    }

    let consumer = make_client(lookup.clone()).await;
    let consumer_token = token_for(consumer.id(), now(), &["meshly.core.relay"], now() + 3600);
    let (_cconn, hello_ok) = hello(&consumer, &server, Some(&consumer_token)).await;
    assert_eq!(hello_ok.unwrap().authenticated, Some(true));
    assert_relay_not_refused(&consumer, &server, provider.id()).await;

    router.shutdown().await.ok();
}

#[tokio::test]
async fn expired_token_is_unauthenticated_and_not_entitled() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));

    let provider = make_client(lookup.clone()).await;
    let token = token_for(
        provider.id(),
        now() - 7200,
        &["meshly.core.relay", "meshly.core.publish"],
        now() - 3600,
    );
    let (conn, hello_ok) = hello(&provider, &server, Some(&token)).await;
    assert_eq!(
        hello_ok
            .expect("expired token must not reject Hello")
            .authenticated,
        Some(false)
    );
    register(&conn, "web").await;
    match publish(&conn, "web").await {
        Frame::ControlError { code, .. } => assert_eq!(code, CONTROL_ERR_AUTH_REQUIRED),
        other => panic!("expected auth-required refusal, got {other:?}"),
    }
    router.shutdown().await.ok();
}

#[tokio::test]
async fn token_for_a_different_node_does_not_authenticate() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));

    let provider = make_client(lookup.clone()).await;
    let other = make_client(lookup.clone()).await;
    let token = token_for(other.id(), now(), &["meshly.core.relay"], now() + 3600);
    let (_conn, hello_ok) = hello(&provider, &server, Some(&token)).await;
    assert_eq!(hello_ok.unwrap().authenticated, Some(false));
    router.shutdown().await.ok();
}

#[tokio::test]
async fn token_without_the_capability_scope_is_not_entitled() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));

    let provider = make_client(lookup.clone()).await;
    let token = token_for(provider.id(), now(), &["meshly.core.relay"], now() + 3600);
    let (conn, hello_ok) = hello(&provider, &server, Some(&token)).await;
    assert_eq!(hello_ok.unwrap().authenticated, Some(true));
    match publish(&conn, "web").await {
        Frame::ControlError { code, .. } => assert_eq!(code, CONTROL_ERR_CAPABILITY_DENIED),
        other => panic!("expected not-entitled refusal, got {other:?}"),
    }
    router.shutdown().await.ok();
}

#[tokio::test]
async fn auth_mode_off_keeps_managed_capabilities_open() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, _state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(ServerAuthConfig {
        mode: AuthMode::Off,
        verifying_key: None,
        issuer: ISSUER.into(),
        clock_skew_secs: 300,
    });

    let provider = make_client(lookup.clone()).await;
    let (_conn, hello_ok) = hello(&provider, &server, None).await;
    assert_eq!(hello_ok.unwrap().authenticated, Some(false));

    let provider_conn = hello(&provider, &server, None).await.0;
    register(&provider_conn, "web").await;
    match publish(&provider_conn, "web").await {
        Frame::PublishOk(PublishOk { uuid, .. }) => assert_eq!(uuid, UUID_A),
        other => panic!("auth off must keep publish open, got {other:?}"),
    }

    let consumer = make_client(lookup.clone()).await;
    assert_relay_not_refused(&consumer, &server, provider.id()).await;
    router.shutdown().await.ok();
}

#[tokio::test]
async fn revoked_token_is_refused_at_relay_with_auth_required() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));

    let provider = make_client(lookup.clone()).await;
    let token = token_for(
        provider.id(),
        now(),
        &["meshly.core.relay", "meshly.core.publish"],
        now() + 3600,
    );
    let provider_conn = hello(&provider, &server, Some(&token)).await.0;
    register(&provider_conn, "web").await;

    let consumer = make_client(lookup.clone()).await;
    let consumer_token = token_for(consumer.id(), now(), &["meshly.core.relay"], now() + 3600);
    let _consumer_conn = hello(&consumer, &server, Some(&consumer_token)).await.0;

    // Revoke every jti the server might have seen.
    state.revoke_token(
        "11111111-1111-4111-8111-111111111111",
        "test revocation",
        Some(now() + 3600),
    );

    match relay_frame(&consumer, &server, provider.id()).await {
        Ok(Frame::AuthErr(AuthErr { code, .. })) => assert_eq!(code, AUTH_ERR_AUTH_REQUIRED),
        other => panic!("revoked token must be refused at relay, got {other:?}"),
    }
    router.shutdown().await.ok();
}
