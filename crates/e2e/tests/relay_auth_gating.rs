//! Managed-auth end-to-end: a real `RelayHandler` refusing an unauthenticated
//! consumer must surface `RelayPolicyError` from `dial_stream` immediately, not
//! retry.

use std::sync::Arc;
use std::time::Duration;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::protocol::Router;
use tempfile::tempdir;
use tokio::sync::Mutex;

use meshly_core_client::status::RuntimeStatus;
use meshly_core_client::{
    CancellationToken, ConsumeSpec, ConsumeState, ReconnectConfig, RelayPolicyError,
    ServerAddrCell, dial_stream, is_non_retryable_relay_error,
};
use meshly_core_client::{GroupControl, Registration, ServiceRegistration, register_with_server};
use meshly_core_proto::alpn::{alpn_control, alpn_data};
use meshly_core_server::server_config::{AuthMode, GroupConfig, GroupsPolicyConfig, PublishPolicyConfig};
use meshly_core_config::config::{ResolvedServerTarget, ServerTargetMode};
use meshly_core_proto::protocol::AUTH_ERR_AUTH_REQUIRED;

use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::policy::{PolicyEngine, ServerAuthConfig};
use meshly_core_server::registry::ServerState;
use meshly_core_server::relay::RelayHandler;

const TOKEN: &str = "relay-auth-test-token";

fn group_config() -> GroupConfig {
    GroupConfig {
        name: "default".into(),
        password: None,
        group_token: Some(TOKEN.into()),
    }
}

fn registration(services: Vec<ServiceRegistration>) -> Registration {
    Registration {
        scope_key: TOKEN.into(),
        client_info: "relay-auth-test/0.1".into(),
        node_label: None,
        services,
    }
}

#[tokio::test]
async fn unauthenticated_relay_is_refused_without_retrying() {
    let lookup = Arc::new(MemoryLookup::new());
    let dir = tempdir().unwrap();
    let (server, _key) =
        meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup.clone())
            .await
            .unwrap();

    let state = ServerState::new(&[group_config()], &GroupsPolicyConfig::default(), &[]);
    let policy = PolicyEngine::default_free();
    policy.set_publish_allowlist(Vec::<PublishPolicyConfig>::new());
    policy.set_auth_config(ServerAuthConfig {
        mode: AuthMode::Required,
        key_set: meshly_core_proto::keyset::KeySet::new(),
        issuer: "https://meshly.example".into(),
        clock_skew_secs: 300,
    });

    let pool = Arc::new(meshly_core_server::pool::ProviderConnPool::new(
        server.clone(),
    ));
    state.set_conn_pool(pool.clone());

    let router = Router::builder(server.clone())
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
                endpoint: server.clone(),
                state: state.clone(),
                default_reply_bps: None,
                policy: policy.clone(),
                audit: AuditLog::new(),
                pool,
            },
        )
        .spawn();

    let provider_dir = tempdir().unwrap();
    let (provider, _) =
        meshly_core_test_support::test_endpoint_in_lookup(provider_dir.path(), lookup.clone())
            .await
            .unwrap();
    let provider_session = register_with_server(
        &provider,
        server.id(),
        &registration(vec![ServiceRegistration {
            name: "web".into(),
            kind: "tcp".into(),
            requires_service_secret: false,
        }]),
        None,
    )
    .await
    .expect("mesh-only provider session must be accepted");
    assert_eq!(provider_session.authenticated, Some(false));

    let consumer_dir = tempdir().unwrap();
    let (consumer, _) =
        meshly_core_test_support::test_endpoint_in_lookup(consumer_dir.path(), lookup.clone())
            .await
            .unwrap();
    let consumer_session =
        register_with_server(&consumer, server.id(), &registration(Vec::new()), None)
            .await
            .expect("mesh-only consumer session must be accepted");
    assert_eq!(consumer_session.authenticated, Some(false));

    let group = GroupControl::new("default", TOKEN);
    group.set_connection(Some(consumer_session.conn)).await;
    let state = Arc::new(ConsumeState {
        spec: ConsumeSpec {
            name: "web".into(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: b"secret".to_vec(),
            provider_node_id: None,
            provider_addrs: Vec::new(),
            provider_relay: None,
        },
        server_addr: ServerAddrCell::new(
            ResolvedServerTarget {
                mode: ServerTargetMode::SelfHosted,
                url: None,
                node_id: Some(meshly_core_proto::canonical_node_id(&server.id())),
                region: None,
                addrs: Vec::new(),
                relay_url: None,
            },
            None,
            Some(iroh::EndpointAddr::new(server.id())),
        ),
        group,
        endpoint: consumer,
        cached_provider: Mutex::new(None),
        reconnect: ReconnectConfig {
            initial_backoff_ms: 10,
            max_backoff_ms: 50,
            prefer_direct: false,
        },
        status: RuntimeStatus::new(["web".to_string()]),
        keepalive_secs: None,
        kind: "tcp",
        ssh_user: None,
        cancel: CancellationToken::new(),
    });

    // The server answers DataOpen with AuthErr(7) immediately. If the client
    // regressed to the retry loop this would hit the timeout instead.
    let err = tokio::time::timeout(Duration::from_secs(2), dial_stream(&state))
        .await
        .expect("dial_stream must return the refusal, not retry")
        .expect_err("unauthenticated relay must fail");
    let refusal = err
        .downcast_ref::<RelayPolicyError>()
        .expect("refusal must be typed so dial_stream can stop retrying");
    assert_eq!(refusal.code, AUTH_ERR_AUTH_REQUIRED);
    assert!(is_non_retryable_relay_error(&err));

    router.shutdown().await.ok();
}
