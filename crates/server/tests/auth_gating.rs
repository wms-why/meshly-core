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

use meshly_core_proto::alpn::{alpn_control, alpn_data};
use meshly_core_proto::auth::{
    EntitlementClaims, sign_entitlement_token, sign_entitlement_token_with_kid,
};
use meshly_core_proto::keyset::{KeyId, KeySet, KeyStatus};
use meshly_core_server::server_config::{AuthMode, GroupConfig, GroupsPolicyConfig, PublishPolicyConfig};
use meshly_core_proto::group::account_group_scope;
use meshly_core_proto::protocol::{
    AUTH_ERR_AUTH_REQUIRED, AuthErr, CONTROL_ERR_AUTH_REQUIRED, CONTROL_ERR_CAPABILITY_DENIED,
    CONTROL_ERR_UNKNOWN_GROUP, Discover, DiscoverOk, Frame, Hello, HelloOk, Publish, PublishOk,
    Register, RegisterOk,
};

use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::{PolicyEngine, ServerAuthConfig};
use meshly_core_server::registry::{GroupKind, ServerState};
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
        key_set: KeySet::new().with_legacy_key(signing_key().verifying_key()),
        issuer: ISSUER.into(),
        clock_skew_secs: 300,
    }
}

fn token_for_sub_jti(
    node: EndpointId,
    sub: &str,
    jti: &str,
    now: i64,
    scopes: &[&str],
    exp: i64,
) -> String {
    let claims = EntitlementClaims {
        iss: ISSUER.into(),
        sub: sub.into(),
        jti: jti.into(),
        node: node.to_string(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        plan: "pro".into(),
        iat: now,
        exp,
        akid: None,
    };
    sign_entitlement_token(&signing_key(), &claims)
}

fn token_for(node: EndpointId, now: i64, scopes: &[&str], exp: i64) -> String {
    token_for_sub_jti(
        node,
        "user-1",
        "11111111-1111-4111-8111-111111111111",
        now,
        scopes,
        exp,
    )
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
    hello_with(endpoint, server, TOKEN, auth_token).await
}

async fn hello_with(
    endpoint: &Endpoint,
    server: &Endpoint,
    group_token: &str,
    auth_token: Option<&str>,
) -> (Connection, Result<HelloOk, (u16, String)>) {
    let conn = endpoint
        .connect(server.addr(), &alpn_control())
        .await
        .expect("connect control plane");
    let (mut send, mut recv) = conn.open_bi().await.expect("open hello stream");
    Frame::Hello(Hello {
        group_token: group_token.into(),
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

async fn discover(conn: &Connection) -> Vec<meshly_core_proto::protocol::PeerInfo> {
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
        key_set: KeySet::new(),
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
        now() + 3600,
    );

    match relay_frame(&consumer, &server, provider.id()).await {
        Ok(Frame::AuthErr(AuthErr { code, .. })) => assert_eq!(code, AUTH_ERR_AUTH_REQUIRED),
        other => panic!("revoked token must be refused at relay, got {other:?}"),
    }
    router.shutdown().await.ok();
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
async fn authenticated_sessions_join_their_account_group_regardless_of_manual_token() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));

    let now = now();
    let provider = make_client(lookup.clone()).await;
    let provider_token = token_for_sub_jti(
        provider.id(),
        "alice",
        "jti-alice-provider",
        now,
        &["meshly.core.relay", "meshly.core.publish"],
        now + 3600,
    );
    // An empty group_token is accepted when auth succeeds.
    let (provider_conn, answer) = hello_with(&provider, &server, "", Some(&provider_token)).await;
    let provider_conn = provider_conn;
    assert_eq!(
        answer.expect("auth with empty group_token").authenticated,
        Some(true)
    );
    register(&provider_conn, "web").await;

    // The same `sub` joins the same account group even with a different
    // manual token.
    let consumer = make_client(lookup.clone()).await;
    let consumer_token = token_for_sub_jti(
        consumer.id(),
        "alice",
        "jti-alice-consumer",
        now,
        &["meshly.core.relay"],
        now + 3600,
    );
    let (consumer_conn, answer) =
        hello_with(&consumer, &server, "manual-other", Some(&consumer_token)).await;
    let consumer_conn = consumer_conn;
    assert_eq!(answer.unwrap().authenticated, Some(true));

    let alice_scope = account_group_scope("alice");
    let group = state.group(&alice_scope).expect("account group created on demand");
    assert_eq!(group.kind(), GroupKind::Account);
    assert_eq!(state.account_group_count(), 1);

    // Same `sub`: Discover lists each other's NodeID and services.
    let peers = discover(&consumer_conn).await;
    assert_eq!(peers.len(), 2, "both alice nodes in the account group: {peers:?}");
    let provider_peer = peers
        .iter()
        .find(|p| p.node_id == provider.id().to_string())
        .expect("provider is visible to the same account");
    assert!(
        provider_peer.services.iter().any(|s| s.name == "web"),
        "provider service is in the account directory"
    );

    // A different `sub` with the same manual token is in a different account
    // group and cannot see alice's nodes/services.
    let other = make_client(lookup.clone()).await;
    let other_token = token_for_sub_jti(
        other.id(),
        "bob",
        "jti-bob",
        now,
        &["meshly.core.relay"],
        now + 3600,
    );
    let (other_conn, answer) =
        hello_with(&other, &server, "manual-other", Some(&other_token)).await;
    let other_conn = other_conn;
    assert_eq!(answer.unwrap().authenticated, Some(true));
    let other_peers = discover(&other_conn).await;
    assert_eq!(other_peers.len(), 1, "bob sees only his own account group: {other_peers:?}");
    assert_eq!(other_peers[0].node_id, other.id().to_string());
    assert!(
        other_peers
            .iter()
            .all(|p| p.node_id != provider.id().to_string()),
        "alice's provider must not leak into bob's directory"
    );
    assert_eq!(state.account_group_count(), 2);

    // Account groups are ephemeral: they disappear with their last session.
    drop(other_conn);
    other.close().await;
    wait_until("bob account group reclaimed", || {
        state.group(&account_group_scope("bob")).is_none()
    })
    .await;
    drop(consumer_conn);
    consumer.close().await;
    drop(provider_conn);
    provider.close().await;
    wait_until("alice account group reclaimed", || {
        state.group(&alice_scope).is_none()
    })
    .await;
    assert_eq!(state.account_group_count(), 0);

    router.shutdown().await.ok();
}

#[tokio::test]
async fn u1_group_token_is_rejected_as_reserved() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let now = now();

    for (authenticated, forged) in [
        (false, account_group_scope("alice")),
        (false, "u1:not-hex".to_string()),
        (true, account_group_scope("alice")),
    ] {
        let client = make_client(lookup.clone()).await;
        let token = authenticated.then(|| {
            token_for_sub_jti(
                client.id(),
                "alice",
                "jti-alice-reserved",
                now,
                &["meshly.core.relay"],
                now + 3600,
            )
        });
        let (_conn, answer) = hello_with(&client, &server, &forged, token.as_deref()).await;
        let (code, reason) = answer.expect_err("reserved u1: token must be rejected");
        assert_eq!(code, CONTROL_ERR_UNKNOWN_GROUP);
        assert!(reason.contains("reserved"), "reason: {reason}");
    }
    assert_eq!(
        state.account_group_count(),
        0,
        "a rejected reserved token must not mint an account group"
    );

    router.shutdown().await.ok();
}

#[tokio::test]
async fn revoked_and_expired_tokens_fall_back_to_the_manual_group() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(auth_config(AuthMode::Required));
    let now = now();

    let revoked_jti = "jti-revoked-fallback";
    state.revoke_token(revoked_jti, "test", now + 3600);
    let revoked_node = make_client(lookup.clone()).await;
    let revoked_token = token_for_sub_jti(
        revoked_node.id(),
        "alice",
        revoked_jti,
        now,
        &["meshly.core.relay"],
        now + 3600,
    );
    let (revoked_conn, answer) =
        hello_with(&revoked_node, &server, TOKEN, Some(&revoked_token)).await;
    assert_eq!(
        answer.expect("revoked token falls back").authenticated,
        Some(false)
    );

    let expired_node = make_client(lookup.clone()).await;
    let expired_token = token_for_sub_jti(
        expired_node.id(),
        "alice",
        "jti-expired-fallback",
        now - 7200,
        &["meshly.core.relay"],
        now - 3600,
    );
    let (expired_conn, answer) =
        hello_with(&expired_node, &server, TOKEN, Some(&expired_token)).await;
    assert_eq!(
        answer.expect("expired token falls back").authenticated,
        Some(false)
    );

    // Both unauthenticated sessions are in the same manual group.
    let manual_peers = discover(&revoked_conn).await;
    assert_eq!(
        manual_peers.len(),
        2,
        "revoked/expired sessions share the manual group: {manual_peers:?}"
    );
    assert_eq!(state.account_group_count(), 0);

    // A valid token for alice with the same manual token still lands in the
    // account group, not the manual group.
    let account_node = make_client(lookup.clone()).await;
    let account_token = token_for_sub_jti(
        account_node.id(),
        "alice",
        "jti-valid-account",
        now,
        &["meshly.core.relay"],
        now + 3600,
    );
    let (account_conn, answer) =
        hello_with(&account_node, &server, TOKEN, Some(&account_token)).await;
    assert_eq!(answer.unwrap().authenticated, Some(true));
    let account_peers = discover(&account_conn).await;
    assert_eq!(
        account_peers.len(),
        1,
        "account group does not include manual fallback sessions: {account_peers:?}"
    );
    assert_eq!(account_peers[0].node_id, account_node.id().to_string());

    drop(revoked_conn);
    drop(expired_conn);
    drop(account_conn);
    router.shutdown().await.ok();
}

fn key_set_auth_config() -> ServerAuthConfig {
    let active = signing_key();
    let retiring = SigningKey::from_bytes(&[0x22; 32]);
    let mut key_set = KeySet::new();
    key_set
        .insert(
            KeyId::new("active-1").unwrap(),
            active.verifying_key(),
            KeyStatus::Active,
        )
        .unwrap();
    key_set
        .insert(
            KeyId::new("retiring-1").unwrap(),
            retiring.verifying_key(),
            KeyStatus::Retiring,
        )
        .unwrap();
    ServerAuthConfig {
        mode: AuthMode::Required,
        key_set,
        issuer: ISSUER.into(),
        clock_skew_secs: 300,
    }
}

fn claims_for(node: EndpointId, jti: &str, now: i64) -> EntitlementClaims {
    EntitlementClaims {
        iss: ISSUER.into(),
        sub: "user-1".into(),
        jti: jti.into(),
        node: node.to_string(),
        scopes: vec!["meshly.core.relay".into()],
        plan: "pro".into(),
        iat: now,
        exp: now + 3600,
        akid: None,
    }
}

#[tokio::test]
async fn key_set_accepts_active_and_retiring_kids_and_fails_closed() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    let (server, router, state) = spawn_server(policy.clone(), lookup.clone()).await;
    policy.set_auth_config(key_set_auth_config());
    let active = signing_key();
    let retiring = SigningKey::from_bytes(&[0x22; 32]);
    let now = now();

    for (signing, kid_name) in [(&active, "active-1"), (&retiring, "retiring-1")] {
        let client = make_client(lookup.clone()).await;
        let claims = claims_for(client.id(), &format!("jti-{kid_name}"), now);
        let token = sign_entitlement_token_with_kid(signing, &KeyId::new(kid_name).unwrap(), &claims);
        let (_conn, answer) = hello(&client, &server, Some(&token)).await;
        assert_eq!(
            answer.unwrap().authenticated,
            Some(true),
            "kid {kid_name} must authenticate"
        );
    }

    // Unknown kid fails closed even though the active key would verify the
    // signature.
    let unknown_node = make_client(lookup.clone()).await;
    let token = sign_entitlement_token_with_kid(
        &active,
        &KeyId::new("ghost").unwrap(),
        &claims_for(unknown_node.id(), "jti-ghost", now),
    );
    let (_conn, answer) = hello(&unknown_node, &server, Some(&token)).await;
    assert_eq!(answer.unwrap().authenticated, Some(false));

    // Missing kid is rejected when only keyed entries are configured.
    let legacy_node = make_client(lookup.clone()).await;
    let token = sign_entitlement_token(&active, &claims_for(legacy_node.id(), "jti-legacy", now));
    let (_conn, answer) = hello(&legacy_node, &server, Some(&token)).await;
    assert_eq!(answer.unwrap().authenticated, Some(false));

    // A kid does not bypass the revocation table.
    let revoked_node = make_client(lookup.clone()).await;
    let jti = "jti-revoked-by-kid";
    state.revoke_token(jti, "test", now + 3600);
    let token = sign_entitlement_token_with_kid(
        &active,
        &KeyId::new("active-1").unwrap(),
        &claims_for(revoked_node.id(), jti, now),
    );
    let (_conn, answer) = hello(&revoked_node, &server, Some(&token)).await;
    assert_eq!(answer.unwrap().authenticated, Some(false));

    router.shutdown().await.ok();
}
