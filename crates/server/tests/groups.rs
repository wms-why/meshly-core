//! Node-group integration tests: ad-hoc lifecycle, revocation, discovery, and
//! cross-group relay isolation.
//!

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId, SecretKey};
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;

use meshly_core_server::server_config::{GroupConfig, GroupsPolicyConfig};
use meshly_core_proto::group::{Credential, derive_scope_key};
use meshly_core_server::policy_model::CapabilitySet;
use meshly_core_proto::protocol::{
    CAPABILITY_DISCOVER, CONTROL_ERR_ADHOC_DISABLED, CONTROL_ERR_UNKNOWN_GROUP, DiscoverOk, Frame,
    Hello, HelloOk, PeerInfo, Register, RegisterOk, SubscribeOk,
};

use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::registry::{GroupKind, ServerState};

const PUBLIC_DOMAIN: &str = "meshly-server.test";

fn policy(allow_adhoc: bool, max_adhoc_groups: usize) -> GroupsPolicyConfig {
    GroupsPolicyConfig {
        allow_adhoc,
        max_adhoc_groups,
    }
}

fn password_group(name: &str, password: &str) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        password: Some(password.into()),
        group_token: None,
    }
}

fn make_state(groups: &[GroupConfig], policy: GroupsPolicyConfig) -> Arc<ServerState> {
    ServerState::new(groups, &policy, &[])
}

fn make_handler(state: Arc<ServerState>) -> Arc<ControlHandler> {
    Arc::new(ControlHandler {
        state,
        config: ControlConfig {
            heartbeat_interval: Duration::from_secs(3600),
            heartbeat_timeout: Duration::from_secs(1800),
            public_scheme: "https",
            public_base_domain: Some(PUBLIC_DOMAIN.to_string()),
        },
        policy: meshly_core_server::policy::PolicyEngine::default_free(),
        audit: meshly_core_server::audit::AuditLog::new(),
    })
}

async fn spawn_server(state: Arc<ServerState>) -> (Endpoint, Router) {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_provider(
        dir.path(),
        meshly_core_proto::alpn::alpn_control(),
        make_handler(state),
    )
    .await
    .unwrap()
}

async fn make_client() -> Endpoint {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_endpoint(dir.path())
        .await
        .unwrap()
        .0
}

/// Open a control connection and send `Hello`; returns the connection and the
/// server's answer (so a test can assert a rejection).
async fn hello(
    endpoint: &Endpoint,
    server: &Endpoint,
    scope_key: &str,
    label: &str,
) -> (Connection, Result<HelloOk, (u16, String)>) {
    let conn = endpoint
        .connect(server.addr(), &meshly_core_proto::alpn::alpn_control())
        .await
        .expect("connect control plane");
    let (mut send, mut recv) = conn.open_bi().await.expect("open hello stream");
    Frame::Hello(Hello {
        group_token: scope_key.to_string(),
        client_info: "groups-test/0.1".into(),
        node_label: Some(label.to_string()),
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

async fn expect_hello(
    endpoint: &Endpoint,
    server: &Endpoint,
    scope_key: &str,
    label: &str,
) -> Connection {
    let (conn, answer) = hello(endpoint, server, scope_key, label).await;
    let ok = answer.expect("hello should be accepted");
    assert!(
        ok.capabilities.iter().any(|c| c == CAPABILITY_DISCOVER),
        "server must advertise discovery: {:?}",
        ok.capabilities
    );
    conn
}

async fn register(conn: &Connection, service: &str, kind: &str, requires_service_secret: bool) {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Register(Register {
        service: service.to_string(),
        kind: Some(kind.to_string()),
        requires_service_secret,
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

async fn discover(conn: &Connection) -> Vec<PeerInfo> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Discover(meshly_core_proto::protocol::Discover {})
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

async fn subscribe(conn: &Connection, service: &str) -> Option<EndpointId> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    Frame::Subscribe(meshly_core_proto::protocol::Subscribe {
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

/// Poll `condition` until it holds or `timeout` elapses.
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
// Discovery
// ---------------------------------------------------------------------

#[tokio::test]
async fn discover_lists_same_group_peers_and_services() {
    let scope = derive_scope_key("home", "pw").unwrap();
    let state = make_state(&[password_group("home", "pw")], policy(false, 0));
    let (server, router) = spawn_server(state.clone()).await;

    let provider = make_client().await;
    let provider_conn = expect_hello(&provider, &server, &scope, "provider-host").await;
    register(&provider_conn, "nas", "static", false).await;
    register(&provider_conn, "ssh", "ssh", true).await;

    let consumer = make_client().await;
    let consumer_conn = expect_hello(&consumer, &server, &scope, "consumer-host").await;

    let peers = discover(&consumer_conn).await;
    assert_eq!(peers.len(), 2, "both sessions are in the group: {peers:?}");

    let provider_peer = peers
        .iter()
        .find(|p| p.node_id == provider.id().to_string())
        .expect("provider appears in discovery");
    assert_eq!(provider_peer.label, "provider-host");
    // Canonical 64-char lowercase hex, never base32.
    assert_eq!(provider_peer.node_id.len(), 64);
    assert!(
        provider_peer
            .node_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    let nas = provider_peer
        .services
        .iter()
        .find(|s| s.name == "nas")
        .expect("nas service listed");
    assert_eq!(nas.kind, "static");
    assert!(!nas.requires_service_secret);
    let ssh = provider_peer
        .services
        .iter()
        .find(|s| s.name == "ssh")
        .expect("ssh service listed");
    assert_eq!(ssh.kind, "ssh");
    assert!(ssh.requires_service_secret);

    drop(consumer_conn);
    drop(provider_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn discover_never_leaks_a_public_uuid_or_another_group() {
    let home = derive_scope_key("home", "home-pw").unwrap();
    let work = derive_scope_key("work", "work-pw").unwrap();
    let state = make_state(
        &[
            password_group("home", "home-pw"),
            password_group("work", "work-pw"),
        ],
        policy(false, 0),
    );
    let (server, router) = spawn_server(state.clone()).await;

    // One provider in each group, each exposing a same-named service.
    let home_provider = make_client().await;
    let home_conn = expect_hello(&home_provider, &server, &home, "home-provider").await;
    register(&home_conn, "web", "tcp", false).await;
    let home_id = home_provider.id();
    let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
    state
        .publish(&home, "web", home_id, uuid)
        .expect("publish should succeed");

    let work_provider = make_client().await;
    let work_conn = expect_hello(&work_provider, &server, &work, "work-provider").await;
    register(&work_conn, "web", "tcp", false).await;

    let home_consumer = make_client().await;
    let consumer_conn = expect_hello(&home_consumer, &server, &home, "home-consumer").await;

    let peers = discover(&consumer_conn).await;
    assert_eq!(peers.len(), 2, "only home-group peers: {peers:?}");
    assert!(
        peers.iter().any(|p| p.node_id == home_id.to_string()),
        "home provider visible"
    );
    assert!(
        !peers
            .iter()
            .any(|p| p.node_id == work_provider.id().to_string()),
        "the work group's provider must not leak into home discovery"
    );
    // The wire snapshot carries no uuid at all.
    let json = serde_json::to_string(&DiscoverOk { peers }).unwrap();
    assert!(
        !json.contains(uuid),
        "DiscoverOk leaked a public uuid: {json}"
    );
    assert!(
        !json.contains(PUBLIC_DOMAIN),
        "DiscoverOk leaked the ingress domain"
    );

    // And subscribing to the same name in each group resolves that group's
    // own provider, not "the first one with this name".
    assert_eq!(subscribe(&consumer_conn, "web").await, Some(home_id));
    assert_eq!(subscribe(&work_conn, "web").await, Some(work_provider.id()));

    drop(consumer_conn);
    drop(home_conn);
    drop(work_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn disconnecting_a_peer_removes_it_from_discovery() {
    let scope = derive_scope_key("home", "pw").unwrap();
    let state = make_state(&[password_group("home", "pw")], policy(false, 0));
    let (server, router) = spawn_server(state.clone()).await;

    let consumer = make_client().await;
    let consumer_conn = expect_hello(&consumer, &server, &scope, "consumer").await;

    let provider = make_client().await;
    let provider_conn = expect_hello(&provider, &server, &scope, "provider").await;
    register(&provider_conn, "nas", "tcp", false).await;
    assert_eq!(discover(&consumer_conn).await.len(), 2);

    drop(provider_conn);
    provider.close().await;

    let state_for_check = state.clone();
    wait_for(
        "provider to disappear from discovery",
        Duration::from_secs(5),
        || state_for_check.session_count() == 1,
    )
    .await;
    let peers = discover(&consumer_conn).await;
    assert_eq!(peers.len(), 1, "only the consumer remains: {peers:?}");
    assert!(
        peers[0].services.is_empty(),
        "the provider's services are gone too"
    );

    drop(consumer_conn);
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// Ad-hoc groups and revocation
// ---------------------------------------------------------------------

#[tokio::test]
async fn allow_adhoc_false_rejects_an_unknown_scope() {
    let state = make_state(&[password_group("home", "pw")], policy(false, 0));
    let (server, router) = spawn_server(state.clone()).await;

    let client = make_client().await;
    let unknown = derive_scope_key("stranger", "nope").unwrap();
    let (conn, answer) = hello(&client, &server, &unknown, "stranger").await;
    let (code, reason) = answer.expect_err("unknown group must be rejected");
    assert_eq!(code, CONTROL_ERR_UNKNOWN_GROUP);
    assert!(reason.contains("unknown group"), "reason: {reason}");
    assert_eq!(state.adhoc_group_count(), 0);

    drop(conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn allow_adhoc_creates_a_group_and_gcs_it_on_last_disconnect() {
    let state = make_state(&[], policy(true, 0));
    let (server, router) = spawn_server(state.clone()).await;

    let scope = derive_scope_key("travel", "trip-pw").unwrap();
    let client = make_client().await;
    let conn = expect_hello(&client, &server, &scope, "laptop").await;

    assert_eq!(state.adhoc_group_count(), 1);
    let group = state.group(&scope).expect("ad-hoc group exists");
    assert_eq!(group.kind(), GroupKind::Adhoc);
    // The display name is a redacted prefix, never the whole key.
    assert!(group.display_name().starts_with("adhoc:"));
    assert!(!group.display_name().contains(&scope));

    drop(conn);
    client.close().await;
    wait_for(
        "ad-hoc group to be reclaimed",
        Duration::from_secs(5),
        || state.adhoc_group_count() == 0,
    )
    .await;
    assert!(
        state.group(&scope).is_none(),
        "group is gone from the index"
    );

    router.shutdown().await.ok();
}

#[tokio::test]
async fn max_adhoc_groups_is_enforced() {
    let state = make_state(&[], policy(true, 1));
    let (server, router) = spawn_server(state.clone()).await;

    let first = derive_scope_key("one", "pw").unwrap();
    let second = derive_scope_key("two", "pw").unwrap();

    let client_a = make_client().await;
    let _conn_a = expect_hello(&client_a, &server, &first, "a").await;
    assert_eq!(state.adhoc_group_count(), 1);

    let client_b = make_client().await;
    let (conn_b, answer) = hello(&client_b, &server, &second, "b").await;
    let (code, reason) = answer.expect_err("cap must reject a second ad-hoc group");
    // The cap has its own code so a client can tell "server will not create
    // more groups" from "wrong credentials".
    assert_eq!(code, CONTROL_ERR_ADHOC_DISABLED);
    assert!(reason.contains("limit"), "reason: {reason}");
    assert_eq!(state.adhoc_group_count(), 1);

    drop(conn_b);
    router.shutdown().await.ok();
}

// ---------------------------------------------------------------------
// Isolation and relay authorisation
// ---------------------------------------------------------------------

#[tokio::test]
async fn same_name_different_password_is_two_isolated_groups() {
    let one = derive_scope_key("home", "first-password").unwrap();
    let two = derive_scope_key("home", "second-password").unwrap();
    assert_ne!(one, two);

    let state = make_state(
        // Same display name, different password: two genuinely isolated
        // groups on one server (decision G2).
        &[
            password_group("home", "first-password"),
            password_group("home", "second-password"),
        ],
        policy(false, 0),
    );
    let (server, router) = spawn_server(state.clone()).await;

    let old_client = make_client().await;
    let old_conn = expect_hello(&old_client, &server, &one, "old").await;
    let new_client = make_client().await;
    let new_conn = expect_hello(&new_client, &server, &two, "new").await;

    // Each group sees only its own member.
    let old_peers = discover(&old_conn).await;
    let new_peers = discover(&new_conn).await;
    assert_eq!(old_peers.len(), 1);
    assert_eq!(new_peers.len(), 1);
    assert_eq!(old_peers[0].node_id, old_client.id().to_string());
    assert_eq!(new_peers[0].node_id, new_client.id().to_string());

    drop(old_conn);
    drop(new_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn relay_is_allowed_across_groups_but_denies_strangers_and_revoked() {
    let home = derive_scope_key("home", "home-pw").unwrap();
    let work = derive_scope_key("work", "work-pw").unwrap();
    let state = make_state(
        &[
            password_group("home", "home-pw"),
            password_group("work", "work-pw"),
        ],
        policy(false, 0),
    );

    // Triple for a legitimate home-group connection.
    let home_consumer: EndpointId = SecretKey::generate().public();
    let home_provider: EndpointId = SecretKey::generate().public();
    let home_group = state
        .accept_session(
            &Credential::new(home.as_str()),
            home_consumer,
            "home-consumer".into(),
            CapabilitySet::free_defaults(),
            &meshly_core_server::policy::PolicyEngine::default_free(),
        )
        .expect("home group");
    home_group.touch_session(home_provider, "home-provider".into());
    state
        .register_service(&home_group, "ssh", home_provider, Some("ssh"), false)
        .unwrap();

    // A work-group consumer and provider that use the same service name.
    let work_consumer: EndpointId = SecretKey::generate().public();
    let work_provider: EndpointId = SecretKey::generate().public();
    let work_group = state
        .accept_session(
            &Credential::new(work.as_str()),
            work_consumer,
            "work-consumer".into(),
            CapabilitySet::free_defaults(),
            &meshly_core_server::policy::PolicyEngine::default_free(),
        )
        .expect("work group");
    work_group.touch_session(work_provider, "work-provider".into());
    state
        .register_service(&work_group, "ssh", work_provider, Some("ssh"), false)
        .unwrap();

    // Same group: the consumer's own group is returned.
    assert_eq!(
        state.verify_relay_target(home_consumer, home_provider, "ssh"),
        Some(home_group.id.clone())
    );
    assert_eq!(
        state.verify_relay_target(work_consumer, work_provider, "ssh"),
        Some(work_group.id.clone())
    );

    // Exposure is not bound to a group (G1): a consumer in one group may
    // reach a provider in another group. The returned scope is the consumer
    // session's group, because that is where its capabilities/auth live.
    assert_eq!(
        state.verify_relay_target(work_consumer, home_provider, "ssh"),
        Some(work_group.id.clone())
    );
    assert_eq!(
        state.verify_relay_target(home_consumer, work_provider, "ssh"),
        Some(home_group.id.clone())
    );

    // A consumer with no session at all is refused.
    let stranger: EndpointId = SecretKey::generate().public();
    assert_eq!(
        state.verify_relay_target(stranger, home_provider, "ssh"),
        None
    );
    // A provider that does not own the requested service is refused.
    let other_provider: EndpointId = SecretKey::generate().public();
    assert_eq!(
        state.verify_relay_target(home_consumer, other_provider, "ssh"),
        None
    );
    assert_eq!(
        state.verify_relay_target(home_consumer, home_provider, "web"),
        None
    );

    // Node revocation still refuses both ends.
    state.revoke_node(home_provider, "test provider revocation", i64::MAX);
    assert_eq!(
        state.verify_relay_target(work_consumer, home_provider, "ssh"),
        None,
        "revoked provider must not relay"
    );
    state.revoke_node(work_consumer, "test consumer revocation", i64::MAX);
    assert_eq!(
        state.verify_relay_target(work_consumer, work_provider, "ssh"),
        None,
        "revoked consumer must not relay"
    );
}

#[tokio::test]
async fn subscribe_resolves_a_service_from_another_group() {
    let home = derive_scope_key("home", "home-pw").unwrap();
    let work = derive_scope_key("work", "work-pw").unwrap();
    let state = make_state(
        &[
            password_group("home", "home-pw"),
            password_group("work", "work-pw"),
        ],
        policy(false, 0),
    );
    let (server, router) = spawn_server(state.clone()).await;

    let provider = make_client().await;
    let provider_conn = expect_hello(&provider, &server, &home, "home-provider").await;
    register(&provider_conn, "nas", "tcp", false).await;

    let consumer = make_client().await;
    let consumer_conn = expect_hello(&consumer, &server, &work, "work-consumer").await;
    assert_eq!(
        subscribe(&consumer_conn, "nas").await,
        Some(provider.id()),
        "a consumer in another group can subscribe to the exposed service"
    );
    assert_eq!(
        subscribe(&consumer_conn, "missing").await,
        None,
        "an unregistered service still resolves to nothing"
    );

    drop(consumer_conn);
    drop(provider_conn);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn server_registry_never_holds_the_plaintext_password() {
    let password = "very-secret-password";
    let state = make_state(&[password_group("home", password)], policy(false, 0));
    let expected = derive_scope_key("home", password).unwrap();

    let group = state
        .group(&expected)
        .expect("indexed by derived scope key");
    assert!(!group.id.as_str().contains(password));
    assert!(
        state
            .group_by_scope_key(&expected)
            .is_some_and(|g| g.id == group.id),
        "the credential still resolves to the group identity"
    );
    assert_ne!(
        group.id.as_str(),
        expected,
        "identity is distinct from the credential that opens it"
    );
    // Nothing in the registry's Debug output (what a log line or a panic
    // message would print) contains the password.
    let debug = format!("{state:?}");
    assert!(
        !debug.contains(password),
        "registry Debug leaked the password"
    );
    // The scope key is not the data key and cannot stand in for it.
    let data_key = meshly_core_proto::group::derive_data_key("home", password).unwrap();
    assert_ne!(
        expected.trim_start_matches("g1:"),
        hex::encode(data_key)
    );
}

#[tokio::test]
async fn adhoc_rejects_empty_and_non_derived_scope_keys() {
    let state = make_state(&[], policy(true, 0));
    let (server, router) = spawn_server(state.clone()).await;

    for key in ["", "not-a-derived-key", "g1:deadbeef", &"x".repeat(64)] {
        let client = make_client().await;
        let (conn, answer) = hello(&client, &server, key, "garbage").await;
        let (code, reason) = answer.expect_err("non-derived key must not mint a group");
        assert_eq!(code, CONTROL_ERR_UNKNOWN_GROUP, "key {key:?}");
        assert!(reason.contains("derived"), "reason: {reason}");
        drop(conn);
        client.close().await;
    }
    assert_eq!(state.adhoc_group_count(), 0, "no group was created");

    router.shutdown().await.ok();
}

/// Decision G2 allows two isolated groups with the same display name. Their
/// public endpoints must still be tracked by `scope_key`, never by name.
#[tokio::test]
async fn same_named_groups_cannot_interfere_with_publish() {
    let first = derive_scope_key("home", "first-password").unwrap();
    let second = derive_scope_key("home", "second-password").unwrap();
    assert_ne!(first, second);

    let state = make_state(
        &[
            password_group("home", "first-password"),
            password_group("home", "second-password"),
        ],
        policy(false, 0),
    );

    let provider_a: EndpointId = SecretKey::generate().public();
    let provider_b: EndpointId = SecretKey::generate().public();
    let group_a = state
        .accept_session(
            &Credential::new(first.as_str()),
            provider_a,
            "a".into(),
            CapabilitySet::free_defaults(),
            &meshly_core_server::policy::PolicyEngine::default_free(),
        )
        .expect("first home");
    let group_b = state
        .accept_session(
            &Credential::new(second.as_str()),
            provider_b,
            "b".into(),
            CapabilitySet::free_defaults(),
            &meshly_core_server::policy::PolicyEngine::default_free(),
        )
        .expect("second home");
    state
        .register_service(&group_a, "web", provider_a, Some("tcp"), false)
        .unwrap();
    state
        .register_service(&group_b, "web", provider_b, Some("tcp"), false)
        .unwrap();

    let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
    let entry = state
        .publish(&first, "web", provider_a, uuid)
        .expect("first group publishes");
    assert_eq!(entry.group, "home", "status keeps the display name");
    assert_eq!(entry.group_id, group_a.id, "ownership is tracked by group identity");

    // A uuid is globally unique, so the same-named sibling cannot steal it,
    // even though both groups expose a service called "web".
    assert_eq!(
        state.publish(&second, "web", provider_b, uuid),
        Err(meshly_core_server::registry::PublishError::UuidTaken)
    );

    // Unpublishing in the *other* same-named group must not remove the first
    // group's endpoint.
    state
        .unpublish(&second, "web", provider_b)
        .expect("no-op in the sibling group");
    assert_eq!(
        state.lookup_public(uuid).map(|e| e.provider_id),
        Some(provider_a),
        "the first group's endpoint survived the sibling's unpublish"
    );

    // And the owner can still withdraw it.
    state.unpublish(&first, "web", provider_a).unwrap();
    assert!(state.lookup_public(uuid).is_none());

    // `drop_session` is scoped the same way: dropping the sibling provider
    // leaves the first group's endpoint alone.
    let uuid2 = "9b1c4d2e-5f3a-4b21-8c7d-1e2f3a4b5c6d";
    state
        .publish(&first, "web", provider_a, uuid2)
        .expect("first group publishes again");
    let session_id_b = group_b
        .sessions
        .get(&provider_b)
        .expect("provider_b session")
        .core
        .session_id;
    state.drop_session(&group_b, provider_b, session_id_b);
    assert!(
        state.lookup_public(uuid2).is_some(),
        "dropping a same-named sibling must not GC another group's endpoint"
    );
}
