//! Zero-config account-session engine test.
//!
//! With no `[[join]]` / `group_token`, a signed-in client opens a control
//! session using its entitlement token alone. The server derives the account
//! group (`u1:<sha256(sub)>`), services register there, and a group-less
//! consumer binds its local listener instead of staying deferred.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh::address_lookup::memory::MemoryLookup;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use meshly_core_client::status::{FeatureKind, feature_statuses};
use meshly_core_client::{
    AuthCredential, CancellationToken, ClientEvent, ConsumerState, ControlState, RuntimeSnapshot,
    run_with_address_lookup, run_with_auth_and_address_lookup,
    run_with_auth_discovery_options_and_address_lookup,
};
use meshly_core_proto::alpn::alpn_for_service;
use meshly_core_proto::auth::{EntitlementClaims, sign_entitlement_token};
use meshly_core_server::server_config::{AuthMode, GroupsPolicyConfig};
use meshly_core_config::config::{ClientConfig, CommonConfig, ConsumeConfig, ExposeConfig, ServerTargetConfig};
use meshly_core_proto::group::{account_group_scope, derive_account_data_key};
use meshly_core_proto::handshake::{HandshakeError, client_hmac_handshake};
use meshly_core_proto::keyset::KeySet;
use meshly_core_proto::protocol::AUTH_ERR_BAD_PROOF;

use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::{PolicyEngine, ServerAuthConfig};
use meshly_core_server::registry::{GroupKind, ServerState};

const ISSUER: &str = "https://meshly.example";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x44; 32])
}

fn account_token(node_id: &str, sub: &str) -> String {
    account_token_with_akid(node_id, sub, None)
}

/// `akid` for 32 bytes of `0x5A`, unpadded base64url (43 chars).
const AKID_B64: &str = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo";

/// A distinct `akid` for rotation tests: 32 bytes of `0x5B`, unpadded base64url.
const AKID2_B64: &str = "W1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1s";

fn account_token_with_akid(node_id: &str, sub: &str, akid: Option<&str>) -> String {
    account_token_with_akid_and_jti(node_id, sub, akid, "jti-account-engine")
}

fn account_token_with_akid_and_jti(
    node_id: &str,
    sub: &str,
    akid: Option<&str>,
    jti: &str,
) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = EntitlementClaims {
        iss: ISSUER.into(),
        sub: sub.into(),
        jti: jti.into(),
        node: node_id.into(),
        scopes: vec!["meshly.core.relay".into()],
        plan: "pro".into(),
        iat: now,
        exp: now + 3600,
        akid: akid.map(str::to_string),
    };
    sign_entitlement_token(&signing_key(), &claims)
}

/// A tiny TCP echo backend for forwarding tests.
async fn spawn_echo_backend() -> SocketAddr {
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

async fn wait_for_status<F>(
    events: &mut mpsc::Receiver<ClientEvent>,
    what: &str,
    predicate: F,
) -> RuntimeSnapshot
where
    F: Fn(&RuntimeSnapshot) -> bool,
{
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match events.recv().await {
                Some(ClientEvent::Status(snap)) if predicate(&snap) => return snap,
                Some(_) => {}
                None => panic!("engine closed the event channel while waiting for {what}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

#[tokio::test]
async fn signed_in_group_less_client_uses_the_automatic_account_group() {
    let lookup = Arc::new(MemoryLookup::new());
    let policy = PolicyEngine::default_free();
    policy.set_auth_config(ServerAuthConfig {
        mode: AuthMode::Required,
        key_set: KeySet::new().with_legacy_key(signing_key().verifying_key()),
        issuer: ISSUER.into(),
        clock_skew_secs: 300,
    });
    let state = ServerState::new(&[], &GroupsPolicyConfig::default(), &[]);
    let handler = Arc::new(ControlHandler {
        state: state.clone(),
        config: ControlConfig {
            heartbeat_interval: Duration::from_secs(3600),
            heartbeat_timeout: Duration::from_secs(1800),
            public_scheme: "https",
            public_base_domain: None,
        },
        policy,
        audit: AuditLog::new(),
    });
    let server_dir = tempdir().unwrap();
    let (server, router) = meshly_core_test_support::test_provider_in_lookup(
        server_dir.path(),
        meshly_core_proto::alpn::alpn_control(),
        handler,
        lookup.clone(),
    )
    .await
    .unwrap();

    let cfg_dir = tempdir().unwrap();
    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        expose: vec![ExposeConfig {
            name: "web".into(),
            local_addr: "127.0.0.1:1".parse::<SocketAddr>().unwrap(),
            shared_secret: Some("service-secret".into()),
            groups: Vec::new(),
        }],
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("service-secret".into()),
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(cfg_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate()
        .expect("group-less config with secrets is valid");

    let node_id = meshly_core_client::node_id(Some(&cfg_dir.path().join("identity.key")))
        .expect("generate identity");
    let token = account_token(&node_id, "alice");
    let expected_scope = account_group_scope("alice");

    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_auth_and_address_lookup(
        cfg,
        AuthCredential::Bearer(token),
        cancel.clone(),
        tx,
        lookup,
    ));

    let snapshot = wait_for_status(
        &mut rx,
        "account session registered, provider indexed, consumer bound",
        |snap| {
            let account_ready = snap.groups.get("account").is_some_and(|group| {
                group.kind == "account"
                    && group.control.state == ControlState::Registered
                    && group.peers.iter().any(|peer| {
                        peer.node_id == node_id
                            && peer.services.iter().any(|service| service.name == "web")
                    })
            });
            let consumer = snap
                .consumers
                .get("db")
                .is_some_and(|consumer| consumer.local_addr.is_some());
            account_ready && consumer
        },
    )
    .await;

    let account = &snapshot.groups["account"];
    assert_eq!(account.control.state, ControlState::Registered);
    assert!(
        account.scope_key_prefix.len() < 30,
        "scope key stays redacted"
    );
    let consumer = &snapshot.consumers["db"];
    assert_eq!(consumer.group.as_deref(), Some("account"));
    assert_ne!(consumer.state, meshly_core_client::ConsumerState::Deferred);
    assert!(consumer.local_addr.is_some());
    assert!(snapshot.auth.signed_in);

    let group = state
        .group(&expected_scope)
        .expect("authenticated session created the account group");
    assert_eq!(group.kind(), GroupKind::Account);
    assert_eq!(
        state
            .resolve_service("web", &state.group(&expected_scope).expect("account group").id)
            .map(|id| id.to_string()),
        Some(node_id.clone()),
        "provider registered in the account group",
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}

async fn spawn_required_auth_server(
    server_dir: &tempfile::TempDir,
    lookup: Arc<MemoryLookup>,
) -> (iroh::Endpoint, iroh::protocol::Router, Arc<ServerState>) {
    let policy = PolicyEngine::default_free();
    policy.set_auth_config(ServerAuthConfig {
        mode: AuthMode::Required,
        key_set: KeySet::new().with_legacy_key(signing_key().verifying_key()),
        issuer: ISSUER.into(),
        clock_skew_secs: 300,
    });
    let state = ServerState::new(&[], &GroupsPolicyConfig::default(), &[]);
    let handler = Arc::new(ControlHandler {
        state: state.clone(),
        config: ControlConfig {
            heartbeat_interval: Duration::from_secs(3600),
            heartbeat_timeout: Duration::from_secs(1800),
            public_scheme: "https",
            public_base_domain: None,
        },
        policy,
        audit: AuditLog::new(),
    });
    let (server, router) = meshly_core_test_support::test_provider_in_lookup(
        server_dir.path(),
        meshly_core_proto::alpn::alpn_control(),
        handler,
        lookup,
    )
    .await
    .unwrap();
    (server, router, state)
}

/// A group-less client that starts signed out polls the credential file; a
/// `login` written while it is running creates the account session, registers
/// providers there and starts the deferred consumers without a restart.
#[tokio::test]
async fn login_while_running_starts_the_account_session_and_deferred_consumers() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempdir().unwrap();
    let (server, router, state) = spawn_required_auth_server(&server_dir, lookup.clone()).await;

    let cfg_dir = tempdir().unwrap();
    let auth_path = cfg_dir.path().join("auth.json");
    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        expose: vec![ExposeConfig {
            name: "web".into(),
            local_addr: "127.0.0.1:1".parse::<SocketAddr>().unwrap(),
            shared_secret: Some("service-secret".into()),
            groups: Vec::new(),
        }],
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("service-secret".into()),
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(cfg_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    let node_id = meshly_core_client::node_id(Some(&cfg_dir.path().join("identity.key")))
        .expect("generate identity");

    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_auth_and_address_lookup(
        cfg,
        AuthCredential::File(auth_path.clone()),
        cancel.clone(),
        tx,
        lookup,
    ));

    let startup = wait_for_status(&mut rx, "signed-out startup deferred consumer", |snap| {
        snap.groups.is_empty()
            && snap
                .consumers
                .get("db")
                .is_some_and(|c| c.state == meshly_core_client::ConsumerState::Deferred)
    })
    .await;
    assert!(!startup.auth.signed_in);
    assert!(
        startup.control_plane.node_id.is_none(),
        "no control plane is resolved before a session is needed: {startup:?}"
    );

    let token = account_token(&node_id, "alice");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    meshly_core_client::auth::login_with_token(&token, ISSUER, &node_id, &auth_path, now)
        .expect("write auth.json while the engine is running");
    let expected_scope = account_group_scope("alice");

    let snapshot = wait_for_status(
        &mut rx,
        "hot-login account registration and consumer bind",
        |snap| {
            let account_ready = snap.groups.get("account").is_some_and(|group| {
                group.kind == "account"
                    && group.control.state == ControlState::Registered
                    && group.peers.iter().any(|peer| {
                        peer.node_id == node_id
                            && peer.services.iter().any(|service| service.name == "web")
                    })
            });
            let consumer = snap
                .consumers
                .get("db")
                .is_some_and(|consumer| consumer.local_addr.is_some());
            account_ready && consumer
        },
    )
    .await;

    assert!(snapshot.auth.signed_in);
    let server_id = server.id().to_string();
    assert_eq!(
        snapshot.control_plane.node_id.as_deref(),
        Some(server_id.as_str()),
        "lazy resolution publishes the server node id into status"
    );
    assert_eq!(snapshot.control_plane.source, "static");
    assert_eq!(snapshot.control_plane.trust, "pinned_by_config");
    assert_eq!(
        state
            .resolve_service("web", &state.group(&expected_scope).expect("account group").id)
            .map(|id| id.to_string()),
        Some(node_id.clone()),
        "provider registered after hot login",
    );
    let consumer = &snapshot.consumers["db"];
    assert_eq!(consumer.group.as_deref(), Some("account"));
    assert!(consumer.local_addr.is_some());

    // Sign out while running: the account session is torn down, the group
    // disappears from status, and its consumer returns to deferred.
    meshly_core_client::auth::remove_auth_file(&auth_path).expect("remove auth.json");
    let signed_out = wait_for_status(&mut rx, "logout tears down account session", |snap| {
        snap.groups.is_empty()
            && !snap.auth.signed_in
            && snap.consumers.get("db").is_some_and(|c| {
                c.state == meshly_core_client::ConsumerState::Deferred
                    && c.local_addr.is_none()
                    && c.last_error
                        .as_deref()
                        .is_some_and(|e| e.contains("no control session"))
            })
    })
    .await;
    assert!(signed_out.groups.is_empty());
    let deferred = &signed_out.consumers["db"];
    assert_eq!(deferred.state, meshly_core_client::ConsumerState::Deferred);
    assert!(deferred.local_addr.is_none());

    // Sign in again: a fresh token re-establishes the account session and
    // starts the deferred consumer again.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    meshly_core_client::auth::login_with_token(&token, ISSUER, &node_id, &auth_path, now)
        .expect("write auth.json again while the engine is running");
    let re_signed_in = wait_for_status(&mut rx, "re-login restores account session", |snap| {
        let account_ready = snap.groups.get("account").is_some_and(|group| {
            group.kind == "account" && group.control.state == ControlState::Registered
        });
        let consumer = snap
            .consumers
            .get("db")
            .is_some_and(|consumer| consumer.local_addr.is_some());
        account_ready && consumer
    })
    .await;
    assert!(re_signed_in.auth.signed_in);
    assert_eq!(
        re_signed_in.consumers["db"].group.as_deref(),
        Some("account")
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}

/// A same-account token refresh (same `sub`, new `jti`/expiry/akid) must not
/// tear the account session down: the control loop, command controls and
/// consumers stay alive and the consumer keeps its bound local address.
#[tokio::test]
async fn same_subject_token_refresh_keeps_account_session_and_consumer() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempdir().unwrap();
    let (server, router, _state) = spawn_required_auth_server(&server_dir, lookup.clone()).await;

    let cfg_dir = tempdir().unwrap();
    let auth_path = cfg_dir.path().join("auth.json");
    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("test-secret".into()),
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(cfg_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    let node_id = meshly_core_client::node_id(Some(&cfg_dir.path().join("identity.key")))
        .expect("generate identity");

    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_auth_and_address_lookup(
        cfg,
        AuthCredential::File(auth_path.clone()),
        cancel.clone(),
        tx,
        lookup,
    ));

    wait_for_status(&mut rx, "signed-out startup deferred consumer", |snap| {
        snap.groups.is_empty()
            && snap
                .consumers
                .get("db")
                .is_some_and(|c| c.state == ConsumerState::Deferred)
    })
    .await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let first_token = account_token_with_akid_and_jti(&node_id, "alice", Some(AKID_B64), "jti-1");
    meshly_core_client::auth::login_with_token(&first_token, ISSUER, &node_id, &auth_path, now)
        .expect("write first auth.json");

    let signed_in = wait_for_status(&mut rx, "initial login binds consumer", |snap| {
        snap.groups.get("account").is_some_and(|group| {
            group.kind == "account" && group.control.state == ControlState::Registered
        }) && snap
            .consumers
            .get("db")
            .is_some_and(|consumer| consumer.local_addr.is_some())
    })
    .await;
    let initial_addr = signed_in.consumers["db"]
        .local_addr
        .clone()
        .expect("consumer bound");
    let initial_scope_prefix = signed_in.groups["account"].scope_key_prefix.clone();

    // Same `sub` and same `akid`: the refreshed data key is unchanged, so the
    // account session and the already-bound consumer must be kept. A different
    // scope list makes the auth-status refresh observable as a status event.
    let refreshed_claims = EntitlementClaims {
        iss: ISSUER.into(),
        sub: "alice".into(),
        jti: "jti-2".into(),
        node: node_id.clone(),
        scopes: vec!["meshly.core.relay".into(), "meshly.core.extra".into()],
        plan: "pro".into(),
        iat: now,
        exp: now + 3600,
        akid: Some(AKID_B64.into()),
    };
    let refreshed_token = sign_entitlement_token(&signing_key(), &refreshed_claims);
    meshly_core_client::auth::login_with_token(&refreshed_token, ISSUER, &node_id, &auth_path, now)
        .expect("write refreshed auth.json");

    let mut last_snapshot: Option<RuntimeSnapshot> = None;
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::Status(snap)) => {
                    last_snapshot = Some(snap.clone());
                    let account = snap.groups.get("account").unwrap_or_else(|| {
                        panic!("account session disappeared across same-subject refresh: {snap:?}")
                    });
                    assert_eq!(account.kind, "account", "{snap:?}");
                    assert_eq!(
                        account.scope_key_prefix, initial_scope_prefix,
                        "same subject keeps the same account scope: {snap:?}"
                    );
                    if let Some(consumer) = snap.consumers.get("db") {
                        assert_ne!(
                            consumer.state,
                            ConsumerState::Failed,
                            "consumer failed across same-subject refresh: {snap:?}"
                        );
                        if let Some(addr) = consumer.local_addr.as_deref() {
                            assert_eq!(
                                addr, initial_addr,
                                "consumer was re-bound across same-subject refresh: {snap:?}"
                            );
                        }
                    }
                    if account.has_data_key
                        && account.control.state == ControlState::Registered
                        && snap.consumers.get("db").is_some_and(|consumer| {
                            consumer.local_addr.as_deref() == Some(initial_addr.as_str())
                        })
                    {
                        return snap;
                    }
                }
                Some(_) => {}
                None => panic!("engine closed the event channel during token refresh"),
            }
        }
    })
    .await;
    let refreshed = result.unwrap_or_else(|_| {
        panic!(
            "timed out waiting for the same-subject token refresh; last snapshot: {last_snapshot:?}"
        )
    });
    assert_eq!(
        refreshed.consumers["db"].local_addr.as_deref(),
        Some(initial_addr.as_str())
    );
    assert_ne!(refreshed.consumers["db"].state, ConsumerState::Failed);

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}

/// Rotating `akid` under the same `sub` changes the account data key, so the
/// account session is rebuilt and the consumer re-spawns with the new key.
/// The provider accepts only the rotated key afterwards, so a successful echo
/// through the consumer proves the restarted consumer uses the new key.
#[tokio::test]
async fn different_akid_token_restarts_account_consumer_with_the_new_key() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempdir().unwrap();
    let (server, router, _state) = spawn_required_auth_server(&server_dir, lookup.clone()).await;
    let backend = spawn_echo_backend().await;

    let provider_dir = tempdir().unwrap();
    let provider_auth = provider_dir.path().join("auth.json");
    let provider_cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        expose: vec![ExposeConfig {
            name: "web".into(),
            local_addr: backend,
            shared_secret: None,
            groups: Vec::new(),
        }],
        common: CommonConfig {
            identity_path: Some(provider_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    provider_cfg
        .validate()
        .expect("group-less provider without shared_secret is valid");
    let provider_id = meshly_core_client::node_id(Some(&provider_dir.path().join("identity.key")))
        .expect("generate provider identity");
    let provider_endpoint_id: iroh::EndpointId = provider_id.parse().unwrap();

    let consumer_dir = tempdir().unwrap();
    let consumer_auth = consumer_dir.path().join("auth.json");
    let consumer_cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        consume: vec![ConsumeConfig {
            name: "web".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: None,
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(consumer_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    consumer_cfg
        .validate()
        .expect("group-less consumer without shared_secret is valid");
    let consumer_id = meshly_core_client::node_id(Some(&consumer_dir.path().join("identity.key")))
        .expect("generate consumer identity");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let sub = "akid-rotation-user";
    let provider_token =
        account_token_with_akid_and_jti(&provider_id, sub, Some(AKID_B64), "jti-p1");
    meshly_core_client::auth::login_with_token(
        &provider_token,
        ISSUER,
        &provider_id,
        &provider_auth,
        now,
    )
    .expect("write provider auth.json");

    let (ptx, mut prx) = mpsc::channel(128);
    let pcancel = CancellationToken::new();
    let provider_engine = tokio::spawn(run_with_auth_and_address_lookup(
        provider_cfg,
        AuthCredential::File(provider_auth.clone()),
        pcancel.clone(),
        ptx,
        lookup.clone(),
    ));
    wait_for_status(&mut prx, "provider account registered", |snap| {
        snap.groups.get("account").is_some_and(|group| {
            group.control.state == ControlState::Registered && group.has_data_key
        })
    })
    .await;

    let consumer_token =
        account_token_with_akid_and_jti(&consumer_id, sub, Some(AKID_B64), "jti-c1");
    meshly_core_client::auth::login_with_token(
        &consumer_token,
        ISSUER,
        &consumer_id,
        &consumer_auth,
        now,
    )
    .expect("write consumer auth.json");
    let (ctx, mut crx) = mpsc::channel(128);
    let ccancel = CancellationToken::new();
    let consumer_engine = tokio::spawn(run_with_auth_and_address_lookup(
        consumer_cfg,
        AuthCredential::File(consumer_auth.clone()),
        ccancel.clone(),
        ctx,
        lookup.clone(),
    ));
    let initial = wait_for_status(
        &mut crx,
        "consumer bound with the initial akid key",
        |snap| {
            let registered = snap.groups.get("account").is_some_and(|group| {
                group.control.state == ControlState::Registered
                    && group.has_data_key
                    && group.peers.iter().any(|peer| {
                        peer.node_id == provider_id
                            && peer.services.iter().any(|service| service.name == "web")
                    })
            });
            registered
                && snap
                    .consumers
                    .get("web")
                    .is_some_and(|consumer| consumer.local_addr.is_some())
        },
    )
    .await;
    let initial_addr: SocketAddr = initial.consumers["web"]
        .local_addr
        .as_deref()
        .expect("consumer bound")
        .parse()
        .unwrap();
    let mut tcp = tokio::net::TcpStream::connect(initial_addr)
        .await
        .expect("connect initial consumer");
    tcp.write_all(b"hello-akid-one").await.unwrap();
    let mut got = [0u8; 14];
    tokio::time::timeout(Duration::from_secs(15), tcp.read_exact(&mut got))
        .await
        .expect("echo read timed out")
        .expect("echo read failed");
    assert_eq!(&got, b"hello-akid-one");

    // Rotate both tokens under the same `sub` to a different `akid`.
    let rotated_provider =
        account_token_with_akid_and_jti(&provider_id, sub, Some(AKID2_B64), "jti-p2");
    let rotated_consumer =
        account_token_with_akid_and_jti(&consumer_id, sub, Some(AKID2_B64), "jti-c2");
    meshly_core_client::auth::login_with_token(
        &rotated_provider,
        ISSUER,
        &provider_id,
        &provider_auth,
        now,
    )
    .expect("write rotated provider auth.json");
    meshly_core_client::auth::login_with_token(
        &rotated_consumer,
        ISSUER,
        &consumer_id,
        &consumer_auth,
        now,
    )
    .expect("write rotated consumer auth.json");

    let old_key = derive_account_data_key(&[0x5Au8; 32]);
    let new_key = derive_account_data_key(&[0x5Bu8; 32]);
    let probe_dir = tempdir().unwrap();
    let (probe_ep, _probe_key) =
        meshly_core_test_support::test_endpoint_in_lookup(probe_dir.path(), lookup.clone())
            .await
            .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if probe_handshake(&probe_ep, provider_endpoint_id, "web", &new_key)
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("provider accepts the rotated akid key");
    match probe_handshake(&probe_ep, provider_endpoint_id, "web", &old_key).await {
        Err(HandshakeError::AuthErr { code, .. }) => assert_eq!(code, AUTH_ERR_BAD_PROOF),
        other => panic!("expected the pre-rotation key to be rejected, got {other:?}"),
    }

    let rotated = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match crx.recv().await {
                Some(ClientEvent::Status(snap)) => {
                    let Some(addr) = snap
                        .consumers
                        .get("web")
                        .and_then(|consumer| consumer.local_addr.clone())
                    else {
                        continue;
                    };
                    let account_ready = snap.groups.get("account").is_some_and(|group| {
                        group.control.state == ControlState::Registered && group.has_data_key
                    });
                    if !account_ready {
                        continue;
                    }
                    let Ok(mut tcp) = tokio::net::TcpStream::connect(&addr).await else {
                        continue;
                    };
                    if tcp.write_all(b"hello-akid-two").await.is_err() {
                        continue;
                    }
                    let mut got = [0u8; 14];
                    let echoed =
                        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut got))
                            .await
                            .ok()
                            .and_then(|result| result.ok())
                            .is_some();
                    if echoed && &got == b"hello-akid-two" {
                        return snap;
                    }
                }
                Some(_) => {}
                None => panic!("engine closed the event channel during akid rotation"),
            }
        }
    })
    .await
    .expect("consumer restarts and forwards with the rotated key");
    assert!(rotated.consumers["web"].local_addr.is_some());

    pcancel.cancel();
    ccancel.cancel();
    for engine in [provider_engine, consumer_engine] {
        tokio::time::timeout(Duration::from_secs(20), engine)
            .await
            .expect("engine returned after cancel")
            .expect("engine task did not panic")
            .expect("engine returned Ok");
    }
    router.shutdown().await.ok();
}

/// Switching to a token for a different `sub` replaces the account session:
/// the old scope/consumers are torn down and the new account registers and
/// re-binds its consumer.
#[tokio::test]
async fn different_subject_token_replaces_the_account_session() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempdir().unwrap();
    let (server, router, state) = spawn_required_auth_server(&server_dir, lookup.clone()).await;

    let cfg_dir = tempdir().unwrap();
    let auth_path = cfg_dir.path().join("auth.json");
    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        expose: vec![ExposeConfig {
            name: "web".into(),
            local_addr: "127.0.0.1:1".parse::<SocketAddr>().unwrap(),
            shared_secret: Some("test-secret".into()),
            groups: Vec::new(),
        }],
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("test-secret".into()),
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(cfg_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    let node_id = meshly_core_client::node_id(Some(&cfg_dir.path().join("identity.key")))
        .expect("generate identity");

    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_auth_and_address_lookup(
        cfg,
        AuthCredential::File(auth_path.clone()),
        cancel.clone(),
        tx,
        lookup,
    ));

    wait_for_status(&mut rx, "signed-out startup deferred consumer", |snap| {
        snap.groups.is_empty()
            && snap
                .consumers
                .get("db")
                .is_some_and(|c| c.state == ConsumerState::Deferred)
    })
    .await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let alice_token = account_token_with_akid_and_jti(&node_id, "alice", None, "jti-alice");
    meshly_core_client::auth::login_with_token(&alice_token, ISSUER, &node_id, &auth_path, now)
        .expect("write alice auth.json");

    let alice = wait_for_status(&mut rx, "alice account session bound", |snap| {
        snap.groups.get("account").is_some_and(|group| {
            group.kind == "account" && group.control.state == ControlState::Registered
        }) && snap
            .consumers
            .get("db")
            .is_some_and(|consumer| consumer.local_addr.is_some())
    })
    .await;
    let alice_scope_prefix = alice.groups["account"].scope_key_prefix.clone();

    let bob_token = account_token_with_akid_and_jti(&node_id, "bob", None, "jti-bob");
    meshly_core_client::auth::login_with_token(&bob_token, ISSUER, &node_id, &auth_path, now)
        .expect("write bob auth.json");

    let bob = wait_for_status(&mut rx, "bob account session replaces alice", |snap| {
        let account = snap.groups.get("account");
        let replaced = account.is_some_and(|group| {
            group.kind == "account"
                && group.scope_key_prefix != alice_scope_prefix
                && group.control.state == ControlState::Registered
        });
        let bound = snap.consumers.get("db").is_some_and(|consumer| {
            consumer.group.as_deref() == Some("account")
                && consumer.local_addr.is_some()
                && consumer.state != ConsumerState::Failed
        });
        replaced && bound
    })
    .await;
    assert_ne!(bob.groups["account"].scope_key_prefix, alice_scope_prefix);
    assert_eq!(bob.consumers["db"].group.as_deref(), Some("account"));
    assert!(bob.consumers["db"].local_addr.is_some());
    assert_ne!(bob.consumers["db"].state, ConsumerState::Failed);
    let bob_scope = account_group_scope("bob");
    assert_eq!(
        state
            .resolve_service("web", &state.group(&bob_scope).expect("bob account group").id)
            .map(|id| id.to_string()),
        Some(node_id.clone()),
        "provider re-registered under the new account scope"
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}

/// A group-less client that starts signed out polls the credential file; a
/// `login` whose control plane is unreachable must not kill the engine. The
/// account session stays `Reconnecting` with the resolution error, the run
/// turns `control_plane_required`, and health clears until the server answers.
#[tokio::test]
async fn hot_login_with_an_unreachable_control_plane_keeps_the_engine_running() {
    let lookup = Arc::new(MemoryLookup::new());
    let cfg_dir = tempdir().unwrap();
    let auth_path = cfg_dir.path().join("auth.json");
    let cfg = ClientConfig {
        server: Some(ServerTargetConfig {
            url: Some("http://127.0.0.1:1".into()),
            // An explicit relay keeps the signed-out startup from resolving
            // discovery; the hot-login control loop still hits the
            // unreachable URL and reports the reconnect error.
            relay_url: Some("https://relay.example.com".into()),
            ..Default::default()
        }),
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: Some("service-secret".into()),
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(cfg_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    let node_id = meshly_core_client::node_id(Some(&cfg_dir.path().join("identity.key")))
        .expect("generate identity");
    let discovery = meshly_core_client::discovery::DiscoveryOptions {
        cache_path: Some(cfg_dir.path().join("server-cache.json")),
        anchors: Vec::new(),
    };

    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_auth_discovery_options_and_address_lookup(
        cfg,
        AuthCredential::File(auth_path.clone()),
        discovery,
        cancel.clone(),
        tx,
        lookup,
    ));

    let startup = wait_for_status(&mut rx, "signed-out startup deferred consumer", |snap| {
        snap.groups.is_empty()
            && !snap.control_plane_required
            && snap
                .consumers
                .get("db")
                .is_some_and(|c| c.state == meshly_core_client::ConsumerState::Deferred)
    })
    .await;
    assert!(!startup.auth.signed_in);
    assert!(startup.control_plane.node_id.is_none(), "{startup:?}");
    assert!(meshly_core_client::status::is_healthy(&startup));

    let token = account_token(&node_id, "alice");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    meshly_core_client::auth::login_with_token(&token, ISSUER, &node_id, &auth_path, now)
        .expect("write auth.json while the engine is running");

    let snapshot = wait_for_status(
        &mut rx,
        "hot-login account session reconnects with a recorded error",
        |snap| {
            snap.control_plane_required
                && snap.groups.get("account").is_some_and(|group| {
                    group.control.state == ControlState::Reconnecting
                        && group.control.last_error.is_some()
                })
        },
    )
    .await;
    assert!(
        !meshly_core_client::status::is_healthy(&snapshot),
        "{snapshot:?}"
    );
    assert!(
        !engine.is_finished(),
        "the engine must keep running while the control plane is unreachable"
    );

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
}

/// Two engines signed in to the same account with the same `akid` connect
/// provider and consumer with **no** explicit `shared_secret` on either side.
#[tokio::test]
async fn same_account_akid_connects_provider_and_consumer_without_shared_secret() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempdir().unwrap();
    let (server, router, _state) = spawn_required_auth_server(&server_dir, lookup.clone()).await;
    let backend = spawn_echo_backend().await;

    let provider_dir = tempdir().unwrap();
    let provider_cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        expose: vec![ExposeConfig {
            name: "web".into(),
            local_addr: backend,
            shared_secret: None,
            groups: Vec::new(),
        }],
        common: CommonConfig {
            identity_path: Some(provider_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    provider_cfg
        .validate()
        .expect("group-less provider without shared_secret is valid");
    let provider_id = meshly_core_client::node_id(Some(&provider_dir.path().join("identity.key")))
        .expect("generate provider identity");
    let provider_token = account_token_with_akid(&provider_id, "akid-user", Some(AKID_B64));

    let consumer_dir = tempdir().unwrap();
    let consumer_cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        consume: vec![ConsumeConfig {
            name: "web".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: None,
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(consumer_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    consumer_cfg
        .validate()
        .expect("group-less consumer without shared_secret is valid");
    let consumer_id = meshly_core_client::node_id(Some(&consumer_dir.path().join("identity.key")))
        .expect("generate consumer identity");
    let consumer_token = account_token_with_akid(&consumer_id, "akid-user", Some(AKID_B64));

    let (ptx, mut prx) = mpsc::channel(128);
    let pcancel = CancellationToken::new();
    let provider_engine = tokio::spawn(run_with_auth_and_address_lookup(
        provider_cfg,
        AuthCredential::Bearer(provider_token),
        pcancel.clone(),
        ptx,
        lookup.clone(),
    ));

    // Wait until the provider is registered before starting the consumer: the
    // control loop refreshes peers lazily, so a consumer that registers and
    // discovers before the provider exists would not see it for a while.
    let provider_snapshot = wait_for_status(
        &mut prx,
        "provider account registered with a data key",
        |snap| {
            snap.groups.get("account").is_some_and(|group| {
                group.control.state == ControlState::Registered
                    && group.has_data_key
                    && group.peers.iter().any(|peer| {
                        peer.node_id == provider_id
                            && peer.services.iter().any(|service| service.name == "web")
                    })
            })
        },
    )
    .await;
    assert!(provider_snapshot.groups["account"].has_data_key);

    let (ctx, mut crx) = mpsc::channel(128);
    let ccancel = CancellationToken::new();
    let consumer_engine = tokio::spawn(run_with_auth_and_address_lookup(
        consumer_cfg,
        AuthCredential::Bearer(consumer_token),
        ccancel.clone(),
        ctx,
        lookup.clone(),
    ));

    let consumer_snapshot = wait_for_status(
        &mut crx,
        "consumer account registered, provider discovered and listener bound",
        |snap| {
            let account_ready = snap.groups.get("account").is_some_and(|group| {
                group.control.state == ControlState::Registered
                    && group.has_data_key
                    && group.peers.iter().any(|peer| {
                        peer.node_id == provider_id
                            && peer.services.iter().any(|service| service.name == "web")
                    })
            });
            let bound = snap
                .consumers
                .get("web")
                .is_some_and(|consumer| consumer.local_addr.is_some());
            account_ready && bound
        },
    )
    .await;
    let local_addr: SocketAddr = consumer_snapshot.consumers["web"]
        .local_addr
        .as_deref()
        .expect("consumer bound")
        .parse()
        .unwrap();

    let mut tcp = tokio::net::TcpStream::connect(local_addr)
        .await
        .expect("connect local consumer");
    tcp.write_all(b"hello-akid").await.unwrap();
    let mut got = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(15), tcp.read_exact(&mut got))
        .await
        .expect("echo read timed out")
        .expect("echo read failed");
    assert_eq!(&got, b"hello-akid");

    pcancel.cancel();
    ccancel.cancel();
    for engine in [provider_engine, consumer_engine] {
        tokio::time::timeout(Duration::from_secs(20), engine)
            .await
            .expect("engine returned after cancel")
            .expect("engine task did not panic")
            .expect("engine returned Ok");
    }
    router.shutdown().await.ok();
}

/// A token without `akid` leaves the account group discovery-only: the
/// provider feature is unavailable with a reason, the consumer stays deferred
/// with a reason, and the engine still starts and registers the session.
#[tokio::test]
async fn account_token_without_akid_reports_provider_unavailable_and_defers_consumer() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempdir().unwrap();
    let (server, router, _state) = spawn_required_auth_server(&server_dir, lookup.clone()).await;
    let cfg_dir = tempdir().unwrap();
    let cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        expose: vec![ExposeConfig {
            name: "web".into(),
            local_addr: "127.0.0.1:1".parse().unwrap(),
            shared_secret: None,
            groups: Vec::new(),
        }],
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: None,
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(cfg_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate().expect("group-less no-secret config valid");
    let node_id = meshly_core_client::node_id(Some(&cfg_dir.path().join("identity.key")))
        .expect("generate identity");
    let token = account_token(&node_id, "no-akid-user");

    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_auth_and_address_lookup(
        cfg.clone(),
        AuthCredential::Bearer(token),
        cancel.clone(),
        tx,
        lookup,
    ));

    let snapshot = wait_for_status(
        &mut rx,
        "account registered and consumer deferred for missing akid",
        |snap| {
            snap.groups
                .get("account")
                .is_some_and(|group| group.control.state == ControlState::Registered)
                && snap.consumers.get("db").is_some_and(|consumer| {
                    consumer.state == ConsumerState::Deferred && consumer.last_error.is_some()
                })
        },
    )
    .await;
    assert!(!snapshot.groups["account"].has_data_key);
    let db = &snapshot.consumers["db"];
    assert_eq!(db.state, ConsumerState::Deferred);
    assert!(db.local_addr.is_none());
    let consumer_reason = db.last_error.as_deref().unwrap_or("");
    assert!(
        consumer_reason.contains("no shared_secret")
            && consumer_reason.contains("account data key"),
        "unexpected consumer reason: {consumer_reason:?}"
    );

    let features = feature_statuses(&cfg, &snapshot);
    let web = features
        .iter()
        .find(|f| f.kind == FeatureKind::Expose && f.name == "web")
        .expect("expose feature");
    assert!(!web.available, "{web:?}");
    let provider_reason = web.reason.as_deref().unwrap_or("");
    assert!(
        provider_reason.contains("no shared_secret")
            && provider_reason.contains("account data key"),
        "unexpected provider reason: {provider_reason:?}"
    );
    assert!(!engine.is_finished(), "engine must keep running");

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
    router.shutdown().await.ok();
}

/// Signed out (no token), a group-less config with no explicit secret has the
/// same shape: provider unavailable with a reason, consumer deferred with a
/// reason, engine healthy and running.
#[tokio::test]
async fn signed_out_group_less_without_shared_secret_starts_and_reports_gaps() {
    let lookup = Arc::new(MemoryLookup::new());
    let cfg_dir = tempdir().unwrap();
    let cfg = ClientConfig {
        expose: vec![ExposeConfig {
            name: "web".into(),
            local_addr: "127.0.0.1:1".parse().unwrap(),
            shared_secret: None,
            groups: Vec::new(),
        }],
        consume: vec![ConsumeConfig {
            name: "db".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: None,
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(cfg_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate().expect("group-less no-secret config valid");

    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let engine = tokio::spawn(run_with_address_lookup(
        cfg.clone(),
        cancel.clone(),
        tx,
        lookup,
    ));

    let snapshot = wait_for_status(&mut rx, "signed-out startup defers consumer", |snap| {
        snap.groups.is_empty()
            && snap.consumers.get("db").is_some_and(|consumer| {
                consumer.state == ConsumerState::Deferred && consumer.last_error.is_some()
            })
    })
    .await;
    assert!(!snapshot.auth.signed_in);
    assert!(meshly_core_client::status::is_healthy(&snapshot));
    let db = &snapshot.consumers["db"];
    assert!(db.local_addr.is_none());
    assert!(db.last_error.is_some());

    let features = feature_statuses(&cfg, &snapshot);
    let web = features
        .iter()
        .find(|f| f.kind == FeatureKind::Expose && f.name == "web")
        .expect("expose feature");
    assert!(!web.available, "{web:?}");
    let provider_reason = web.reason.as_deref().unwrap_or("");
    assert!(
        provider_reason.contains("no shared_secret")
            && provider_reason.contains("account data key"),
        "unexpected provider reason: {provider_reason:?}"
    );
    assert!(!engine.is_finished(), "engine must keep running");

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(20), engine)
        .await
        .expect("engine returned after cancel")
        .expect("engine task did not panic")
        .expect("engine returned Ok");
}

/// Probe a provider's data-plane handshake with an arbitrary secret.
async fn probe_handshake(
    endpoint: &iroh::Endpoint,
    provider_id: iroh::EndpointId,
    service: &str,
    secret: &[u8],
) -> Result<(), HandshakeError> {
    let conn = endpoint
        .connect(
            iroh::EndpointAddr::new(provider_id),
            &alpn_for_service(service).unwrap(),
        )
        .await
        .expect("connect to provider");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
    let result = client_hmac_handshake(&mut send, &mut recv, service, secret).await;
    conn.close(0u32.into(), b"probe");
    result
}

/// A group-less engine starts signed out with no `shared_secret` on either
/// side: the provider rejects handshakes and the consumer stays deferred. A
/// hot login with an `akid` token refreshes the provider's accepted secrets so
/// data flows end to end; deleting the auth file drops them back to empty and
/// defers the consumer again.
#[tokio::test]
async fn hot_login_refreshes_provider_secrets_and_logout_drops_them() {
    let lookup = Arc::new(MemoryLookup::new());
    let server_dir = tempdir().unwrap();
    let (server, router, _state) = spawn_required_auth_server(&server_dir, lookup.clone()).await;
    let backend = spawn_echo_backend().await;

    let provider_dir = tempdir().unwrap();
    let provider_auth = provider_dir.path().join("auth.json");
    let provider_cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        expose: vec![ExposeConfig {
            name: "web".into(),
            local_addr: backend,
            shared_secret: None,
            groups: Vec::new(),
        }],
        common: CommonConfig {
            identity_path: Some(provider_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    provider_cfg
        .validate()
        .expect("group-less provider without shared_secret is valid");
    let provider_id =
        meshly_core_client::node_id(Some(&provider_dir.path().join("identity.key")))
            .expect("generate provider identity");
    let provider_endpoint_id: iroh::EndpointId = provider_id.parse().unwrap();

    let consumer_dir = tempdir().unwrap();
    let consumer_auth = consumer_dir.path().join("auth.json");
    let consumer_cfg = ClientConfig {
        server_node_id: Some(server.id().to_string()),
        consume: vec![ConsumeConfig {
            name: "web".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: None,
            group: None,
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        }],
        common: CommonConfig {
            identity_path: Some(consumer_dir.path().join("identity.key")),
            ..Default::default()
        },
        ..Default::default()
    };
    consumer_cfg
        .validate()
        .expect("group-less consumer without shared_secret is valid");
    let consumer_id =
        meshly_core_client::node_id(Some(&consumer_dir.path().join("identity.key")))
            .expect("generate consumer identity");

    let (ptx, mut prx) = mpsc::channel(128);
    let pcancel = CancellationToken::new();
    let provider_engine = tokio::spawn(run_with_auth_and_address_lookup(
        provider_cfg.clone(),
        AuthCredential::File(provider_auth.clone()),
        pcancel.clone(),
        ptx,
        lookup.clone(),
    ));
    let (ctx, mut crx) = mpsc::channel(128);
    let ccancel = CancellationToken::new();
    let consumer_engine = tokio::spawn(run_with_auth_and_address_lookup(
        consumer_cfg.clone(),
        AuthCredential::File(consumer_auth.clone()),
        ccancel.clone(),
        ctx,
        lookup.clone(),
    ));

    let provider_startup = wait_for_status(&mut prx, "provider signed-out startup", |snap| {
        snap.groups.is_empty()
    })
    .await;
    let features = feature_statuses(&provider_cfg, &provider_startup);
    let web = features
        .iter()
        .find(|f| f.kind == FeatureKind::Expose && f.name == "web")
        .expect("expose feature");
    assert!(!web.available, "{web:?}");
    let consumer_startup = wait_for_status(&mut crx, "consumer signed-out startup deferred", |snap| {
        snap.groups.is_empty()
            && snap.consumers.get("web").is_some_and(|consumer| {
                consumer.state == ConsumerState::Deferred && consumer.last_error.is_some()
            })
    })
    .await;
    assert!(consumer_startup.consumers["web"].local_addr.is_none());

    // Signed out: the provider has no accepted secret, so even the derived
    // account key is refused on the wire.
    let probe_dir = tempdir().unwrap();
    let (probe_ep, _probe_key) =
        meshly_core_test_support::test_endpoint_in_lookup(probe_dir.path(), lookup.clone())
            .await
            .unwrap();
    let derived_key = derive_account_data_key(&[0x5Au8; 32]);
    match probe_handshake(&probe_ep, provider_endpoint_id, "web", &derived_key).await {
        Err(HandshakeError::AuthErr { code, .. }) => assert_eq!(code, AUTH_ERR_BAD_PROOF),
        other => panic!("expected bad-proof while signed out, got {other:?}"),
    }

    // Hot login: write tokens carrying the same `akid` for both engines.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let provider_token =
        account_token_with_akid(&provider_id, "hot-akid-user", Some(AKID_B64));
    let consumer_token =
        account_token_with_akid(&consumer_id, "hot-akid-user", Some(AKID_B64));
    meshly_core_client::auth::login_with_token(
        &provider_token,
        ISSUER,
        &provider_id,
        &provider_auth,
        now,
    )
    .expect("write provider auth.json");

    // Wait for the provider to register before logging in the consumer: a
    // consumer that discovers before the provider exists would not see it
    // until the next peer refresh.
    let provider_signed_in = wait_for_status(
        &mut prx,
        "provider hot-login account session with data key",
        |snap| {
            snap.groups.get("account").is_some_and(|group| {
                group.control.state == ControlState::Registered && group.has_data_key
            })
        },
    )
    .await;
    let features = feature_statuses(&provider_cfg, &provider_signed_in);
    let web = features
        .iter()
        .find(|f| f.kind == FeatureKind::Expose && f.name == "web")
        .expect("expose feature");
    assert!(web.available, "{web:?}");

    meshly_core_client::auth::login_with_token(
        &consumer_token,
        ISSUER,
        &consumer_id,
        &consumer_auth,
        now,
    )
    .expect("write consumer auth.json");

    let consumer_signed_in = wait_for_status(
        &mut crx,
        "consumer hot-login account session, provider discovered and listener bound",
        |snap| {
            let account_ready = snap.groups.get("account").is_some_and(|group| {
                group.control.state == ControlState::Registered
                    && group.has_data_key
                    && group.peers.iter().any(|peer| {
                        peer.node_id == provider_id
                            && peer.services.iter().any(|service| service.name == "web")
                    })
            });
            let bound = snap
                .consumers
                .get("web")
                .is_some_and(|consumer| consumer.local_addr.is_some());
            account_ready && bound
        },
    )
    .await;
    let local_addr: SocketAddr = consumer_signed_in.consumers["web"]
        .local_addr
        .as_deref()
        .expect("consumer bound")
        .parse()
        .unwrap();

    let mut tcp = tokio::net::TcpStream::connect(local_addr)
        .await
        .expect("connect local consumer");
    tcp.write_all(b"hello-hot-login").await.unwrap();
    let mut got = [0u8; 15];
    tokio::time::timeout(Duration::from_secs(15), tcp.read_exact(&mut got))
        .await
        .expect("echo read timed out")
        .expect("echo read failed");
    assert_eq!(&got, b"hello-hot-login");

    // Logout: deleting both auth files tears the account sessions down, the
    // provider's accepted secrets return to empty and the consumer defers.
    meshly_core_client::auth::remove_auth_file(&provider_auth).expect("remove provider auth");
    meshly_core_client::auth::remove_auth_file(&consumer_auth).expect("remove consumer auth");
    let provider_signed_out = wait_for_status(&mut prx, "provider logout removes account", |snap| {
        snap.groups.is_empty()
    })
    .await;
    let features = feature_statuses(&provider_cfg, &provider_signed_out);
    let web = features
        .iter()
        .find(|f| f.kind == FeatureKind::Expose && f.name == "web")
        .expect("expose feature");
    assert!(!web.available, "{web:?}");

    let consumer_signed_out = wait_for_status(
        &mut crx,
        "consumer logout returns to deferred",
        |snap| {
            snap.groups.is_empty()
                && snap.consumers.get("web").is_some_and(|consumer| {
                    consumer.state == ConsumerState::Deferred && consumer.local_addr.is_none()
                })
        },
    )
    .await;
    assert_eq!(consumer_signed_out.consumers["web"].state, ConsumerState::Deferred);

    match probe_handshake(&probe_ep, provider_endpoint_id, "web", &derived_key).await {
        Err(HandshakeError::AuthErr { code, .. }) => assert_eq!(code, AUTH_ERR_BAD_PROOF),
        other => panic!("expected bad-proof after logout, got {other:?}"),
    }

    pcancel.cancel();
    ccancel.cancel();
    for engine in [provider_engine, consumer_engine] {
        tokio::time::timeout(Duration::from_secs(20), engine)
            .await
            .expect("engine returned after cancel")
            .expect("engine task did not panic")
            .expect("engine returned Ok");
    }
    router.shutdown().await.ok();
}
