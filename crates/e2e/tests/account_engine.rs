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
use tokio::sync::mpsc;

use meshly_core_client::{
    AuthCredential, CancellationToken, ClientEvent, ControlState, RuntimeSnapshot,
    run_with_auth_and_address_lookup, run_with_auth_discovery_options_and_address_lookup,
};
use meshly_core_common::auth::{EntitlementClaims, sign_entitlement_token};
use meshly_core_common::config::{
    AuthMode, ClientConfig, CommonConfig, ConsumeConfig, ExposeConfig, GroupsPolicyConfig,
    ServerTargetConfig,
};
use meshly_core_common::group::account_group_scope;
use meshly_core_common::keyset::KeySet;

use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::{PolicyEngine, ServerAuthConfig};
use meshly_core_server::registry::{GroupKind, ServerState};

const ISSUER: &str = "https://meshly.example";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x44; 32])
}

fn account_token(node_id: &str, sub: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = EntitlementClaims {
        iss: ISSUER.into(),
        sub: sub.into(),
        jti: "jti-account-engine".into(),
        node: node_id.into(),
        scopes: vec!["meshly.core.relay".into()],
        plan: "pro".into(),
        iat: now,
        exp: now + 3600,
    };
    sign_entitlement_token(&signing_key(), &claims)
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
        meshly_core_common::alpn::alpn_control(),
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
            .resolve_service("web", &expected_scope)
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
        meshly_core_common::alpn::alpn_control(),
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
    assert_eq!(
        state
            .resolve_service("web", &expected_scope)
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
