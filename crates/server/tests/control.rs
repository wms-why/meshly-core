//! Control plane integration tests.
//!
//! These exercise the production `ControlHandler` (the `ProtocolHandler`
//! registered on ALPN `meshly-core/control`) end-to-end over a real Iroh
//! transport, built straight from the `meshly_core_server` library.

use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointId;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;

use meshly_core_common::group::Credential;
use meshly_core_common::config::GroupConfig;
use meshly_core_common::policy::{Capability, Policy, PublishAdmission};
use meshly_core_common::protocol::{
    Frame, Hello, HelloOk, Publish, PublishOk, Register, RegisterOk, Subscribe, SubscribeOk,
    Unpublish, UnpublishOk,
};

use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::registry::ServerState;

const TEST_GROUP_TOKEN: &str = "test-group-token";
const TEST_GROUP_NAME: &str = "default";
const PUBLIC_DOMAIN: &str = "meshly-server.test";
const PUBLIC_UUID: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";

/// Build a `ServerState` with a single group that accepts `TEST_GROUP_TOKEN`.
fn make_state() -> Arc<ServerState> {
    ServerState::new(
        &[GroupConfig {
            name: TEST_GROUP_NAME.into(),
            password: None,
            group_token: Some(TEST_GROUP_TOKEN.into()),
        }],
        &meshly_core_common::config::GroupsPolicyConfig::default(),
        &[],
    )
}

/// Build a `ControlHandler` with stable heartbeat config so the test
/// doesn't sit in the writer loop.
fn make_handler(state: Arc<ServerState>) -> Arc<ControlHandler> {
    make_handler_with_policy(
        state,
        meshly_core_server::policy::PolicyEngine::default_free(),
    )
}

fn make_handler_with_policy(
    state: Arc<ServerState>,
    policy: Arc<meshly_core_server::policy::PolicyEngine>,
) -> Arc<ControlHandler> {
    Arc::new(ControlHandler {
        state,
        config: ControlConfig {
            heartbeat_interval: Duration::from_secs(3600),
            heartbeat_timeout: Duration::from_secs(1800),
            public_scheme: "https",
            public_base_domain: Some(PUBLIC_DOMAIN.to_string()),
        },
        policy,
        audit: meshly_core_server::audit::AuditLog::new(),
    })
}

/// Read a single frame from `r`, but treat a `ConnectionLost` IO error
/// as a valid signal that the server tore the connection down before
/// delivering — the test caller will decide whether that's the
/// expected outcome (e.g. server rejected hello and closed).
async fn read_frame_or_lost<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Frame, tokio::io::Error> {
    match Frame::read_from(r).await {
        Ok(f) => Ok(f),
        Err(e) => match e {
            meshly_core_common::protocol::FrameError::Io(io) => Err(io),
            other => panic!("read frame failed: {other:?}"),
        },
    }
}

/// Read a single frame; panics on any error.
async fn read_frame<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Frame {
    match read_frame_or_lost(r).await {
        Ok(f) => f,
        Err(e) => panic!("read frame from server: {e}"),
    }
}

// ----------------------------------------------------------------------
// Test 1: hello → register happy path
// ----------------------------------------------------------------------
#[tokio::test]
async fn server_handles_hello_then_register() {
    let state = make_state();
    let dir = tempdir().unwrap();
    let (server_ep, router) = meshly_core_test_support::test_provider(
        dir.path(),
        meshly_core_common::alpn::alpn_control(),
        make_handler(state.clone()),
    )
    .await
    .unwrap();
    let server_addr = server_ep.addr();

    let client_dir = tempdir().unwrap();
    let (client_ep, _key) = meshly_core_test_support::test_endpoint(client_dir.path())
        .await
        .unwrap();

    let conn = client_ep
        .connect(server_addr, &meshly_core_common::alpn::alpn_control())
        .await
        .expect("connect to server control plane");

    // Stream 1: Hello -> HelloOk
    let (mut send, mut recv) = conn.open_bi().await.expect("open bi for hello");
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "test/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut send)
    .await
    .expect("write hello");
    let resp = read_frame(&mut recv).await;
    match resp {
        Frame::HelloOk(HelloOk {
            session_id,
            capabilities: _,
            authenticated: Some(false),
        }) => {
            assert_ne!(session_id, 0, "session_id should be non-zero");
        }
        other => panic!("expected HelloOk, got {other:?}"),
    }
    send.shutdown().await.ok();

    // Stream 2: Register -> RegisterOk
    let (mut s, mut r) = conn.open_bi().await.expect("open bi for register");
    Frame::Register(Register {
        service: "ssh".into(),
        kind: None,
        requires_service_secret: false,
    })
    .write_to(&mut s)
    .await
    .expect("write register");
    let resp = read_frame(&mut r).await;
    match resp {
        Frame::RegisterOk(RegisterOk { service }) => {
            assert_eq!(service, "ssh");
        }
        other => panic!("expected RegisterOk, got {other:?}"),
    }
    s.shutdown().await.ok();

    // Verify the service was registered.
    let provider_id = state
        .lookup_service(TEST_GROUP_NAME, "ssh")
        .expect("service ssh should be registered");
    assert_eq!(provider_id, client_ep.secret_key().public());

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// Test 2: wrong group_token -> ControlError
// ----------------------------------------------------------------------
#[tokio::test]
async fn server_rejects_hello_with_wrong_group_token() {
    let state = make_state();
    let dir = tempdir().unwrap();
    let (server_ep, router) = meshly_core_test_support::test_provider(
        dir.path(),
        meshly_core_common::alpn::alpn_control(),
        make_handler(state.clone()),
    )
    .await
    .unwrap();
    let server_addr = server_ep.addr();

    let client_dir = tempdir().unwrap();
    let (client_ep, _key) = meshly_core_test_support::test_endpoint(client_dir.path())
        .await
        .unwrap();

    let conn = client_ep
        .connect(server_addr, &meshly_core_common::alpn::alpn_control())
        .await
        .expect("connect to server control plane");

    let (mut send, mut recv) = conn.open_bi().await.expect("open bi for hello");
    Frame::Hello(Hello {
        group_token: "wrong-token".into(),
        client_info: "test/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut send)
    .await
    .expect("write hello");
    send.shutdown().await.ok();
    // The server returns from its handler right after writing the
    // error, which causes iroh to close the whole QUIC connection.
    // Either outcome is valid: we read the ControlError before the
    // close, or the close arrives first. Both signal rejection.
    let resp = read_frame_or_lost(&mut recv).await;
    match resp {
        Ok(Frame::ControlError { code, reason }) => {
            assert_eq!(code, 1, "AUTH/UNKNOWN_GROUP code = 1");
            assert!(
                reason.contains("unknown group"),
                "reason should explain: {reason}"
            );
        }
        Ok(other) => panic!("expected ControlError, got {other:?}"),
        Err(e) => {
            // ConnectionLost is acceptable — the server rejected the
            // hello and tore down the connection before we could read
            // the error frame.
            assert!(
                matches!(
                    e.kind(),
                    tokio::io::ErrorKind::NotConnected | tokio::io::ErrorKind::UnexpectedEof
                ),
                "unexpected io error: {e:?}"
            );
        }
    }

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// Test 3: provider registers, consumer subscribes -> gets provider id
// ----------------------------------------------------------------------
#[tokio::test]
async fn server_returns_subscribe_ok_with_provider_node_id() {
    let state = make_state();
    let dir = tempdir().unwrap();
    let (server_ep, router) = meshly_core_test_support::test_provider(
        dir.path(),
        meshly_core_common::alpn::alpn_control(),
        make_handler(state.clone()),
    )
    .await
    .unwrap();
    let server_addr = server_ep.addr();

    // Provider endpoint: registers the service "web".
    let provider_dir = tempdir().unwrap();
    let (provider_ep, _pkey) = meshly_core_test_support::test_endpoint(provider_dir.path())
        .await
        .unwrap();
    let provider_id = provider_ep.secret_key().public();

    let provider_conn = provider_ep
        .connect(
            server_addr.clone(),
            &meshly_core_common::alpn::alpn_control(),
        )
        .await
        .expect("provider connects");
    let (mut ps, mut pr) = provider_conn.open_bi().await.expect("provider open bi");
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "provider/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut ps)
    .await
    .expect("provider hello");
    let resp = read_frame(&mut pr).await;
    assert!(matches!(resp, Frame::HelloOk(_)), "got {resp:?}");
    ps.shutdown().await.ok();
    drop(provider_conn);

    // Server registry reflects the registered provider.
    // (Note: drop_session was not called, so the provider's session is
    // still alive in the registry. We directly insert the service
    // record since the test focuses on subscribe lookup semantics; the
    // full register+session lifecycle is covered by Test 1.)
    state
        .group(TEST_GROUP_NAME)
        .unwrap()
        .register_service("web", provider_id, None, false)
        .expect("register service web");

    // Consumer endpoint: subscribes to "web".
    let consumer_dir = tempdir().unwrap();
    let (consumer_ep, _ckey) = meshly_core_test_support::test_endpoint(consumer_dir.path())
        .await
        .unwrap();

    let consumer_conn = consumer_ep
        .connect(server_addr, &meshly_core_common::alpn::alpn_control())
        .await
        .expect("consumer connects");
    let (mut cs, mut cr) = consumer_conn
        .open_bi()
        .await
        .expect("consumer open bi hello");
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "consumer/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut cs)
    .await
    .expect("consumer hello");
    let resp = read_frame(&mut cr).await;
    assert!(matches!(resp, Frame::HelloOk(_)), "got {resp:?}");
    cs.shutdown().await.ok();
    drop(cr);

    let (mut cs2, mut cr2) = consumer_conn
        .open_bi()
        .await
        .expect("consumer open bi subscribe");
    Frame::Subscribe(Subscribe {
        service: "web".into(),
    })
    .write_to(&mut cs2)
    .await
    .expect("consumer subscribe");
    let resp = read_frame(&mut cr2).await;
    match resp {
        Frame::SubscribeOk(SubscribeOk {
            service,
            provider_node_id: Some(id),
            relay_required,
        }) => {
            assert_eq!(service, "web");
            assert_eq!(id, provider_id.to_string(), "id mismatch");
            assert!(!relay_required, "relay_required should be false in v1");
        }
        other => panic!("expected SubscribeOk with provider id, got {other:?}"),
    }
    cs2.shutdown().await.ok();

    drop(consumer_conn);
    drop(consumer_ep);
    drop(provider_ep);
    router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// Test 4: subscribe for unknown service -> SubscribeOk { provider: None }
// ----------------------------------------------------------------------
#[tokio::test]
async fn server_returns_subscribe_err_when_service_unknown() {
    let state = make_state();
    let dir = tempdir().unwrap();
    let (server_ep, router) = meshly_core_test_support::test_provider(
        dir.path(),
        meshly_core_common::alpn::alpn_control(),
        make_handler(state.clone()),
    )
    .await
    .unwrap();
    let server_addr = server_ep.addr();

    let client_dir = tempdir().unwrap();
    let (client_ep, _key) = meshly_core_test_support::test_endpoint(client_dir.path())
        .await
        .unwrap();

    let conn = client_ep
        .connect(server_addr, &meshly_core_common::alpn::alpn_control())
        .await
        .expect("connect");
    let (mut s, mut r) = conn.open_bi().await.expect("open bi hello");
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "test/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut s)
    .await
    .expect("hello");
    let resp = read_frame(&mut r).await;
    assert!(matches!(resp, Frame::HelloOk(_)), "got {resp:?}");
    s.shutdown().await.ok();
    drop(r);

    let (mut s, mut r) = conn.open_bi().await.expect("open bi subscribe");
    Frame::Subscribe(Subscribe {
        service: "no-such-service".into(),
    })
    .write_to(&mut s)
    .await
    .expect("subscribe");
    let resp = read_frame(&mut r).await;
    // The server replies with SubscribeOk { provider_node_id: None }
    // for an unknown service (it does NOT reply ControlError). This is
    // the contract the client consumes.
    match resp {
        Frame::SubscribeOk(SubscribeOk {
            service,
            provider_node_id,
            relay_required: _,
        }) => {
            assert_eq!(service, "no-such-service");
            assert!(
                provider_node_id.is_none(),
                "expected provider_node_id None, got {provider_node_id:?}"
            );
        }
        other => panic!("expected SubscribeOk with None provider, got {other:?}"),
    }

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// Public endpoints: Publish / Unpublish over the control plane
// ----------------------------------------------------------------------

/// Bind a server with `state` and one client endpoint, then connect and
/// complete `Hello`. Returns `(server_endpoint, router, client_endpoint,
/// connection)`; the caller must keep all four alive.
async fn open_control(
    state: Arc<ServerState>,
) -> (
    iroh::Endpoint,
    iroh::protocol::Router,
    iroh::Endpoint,
    iroh::endpoint::Connection,
) {
    let dir = tempdir().unwrap();
    let (server_ep, router) = meshly_core_test_support::test_provider(
        dir.path(),
        meshly_core_common::alpn::alpn_control(),
        make_handler(state),
    )
    .await
    .unwrap();
    let server_addr = server_ep.addr();

    let client_dir = tempdir().unwrap();
    let (client_ep, _key) = meshly_core_test_support::test_endpoint(client_dir.path())
        .await
        .unwrap();
    let conn = client_ep
        .connect(server_addr, &meshly_core_common::alpn::alpn_control())
        .await
        .expect("connect to control plane");

    let (mut s, mut r) = conn.open_bi().await.expect("open bi for hello");
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "test/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut s)
    .await
    .expect("write hello");
    match read_frame(&mut r).await {
        Frame::HelloOk(_) => {}
        other => panic!("expected HelloOk, got {other:?}"),
    }
    s.shutdown().await.ok();
    (server_ep, router, client_ep, conn)
}

/// One request/response exchange on a fresh bi-stream.
async fn command(conn: &iroh::endpoint::Connection, frame: Frame) -> Frame {
    let (mut s, mut r) = conn.open_bi().await.expect("open bi for command");
    frame.write_to(&mut s).await.expect("write command");
    let resp = read_frame(&mut r).await;
    s.shutdown().await.ok();
    resp
}

#[tokio::test]
async fn publish_registers_a_public_endpoint() {
    let state = make_state();
    let (_server_ep, router, client_ep, conn) = open_control(state.clone()).await;
    let provider = client_ep.secret_key().public();

    let reg = command(
        &conn,
        Frame::Register(Register {
            service: "web".into(),
            kind: None,
            requires_service_secret: false,
        }),
    )
    .await;
    assert!(matches!(reg, Frame::RegisterOk(_)), "got {reg:?}");

    let resp = command(
        &conn,
        Frame::Publish(Publish {
            service: "web".into(),
            uuid: PUBLIC_UUID.into(),
        }),
    )
    .await;
    match resp {
        Frame::PublishOk(PublishOk { service, uuid, url }) => {
            assert_eq!(service, "web");
            assert_eq!(uuid, PUBLIC_UUID);
            assert_eq!(url, format!("https://{PUBLIC_UUID}.{PUBLIC_DOMAIN}"));
        }
        other => panic!("expected PublishOk, got {other:?}"),
    }

    let entry = state
        .lookup_public(PUBLIC_UUID)
        .expect("uuid should resolve after publish");
    assert_eq!(entry.service, "web");
    assert_eq!(entry.group, TEST_GROUP_NAME);
    assert_eq!(entry.provider_id, provider);

    // Re-publishing the same triple is idempotent (this is what a control
    // reconnect does) and keeps the same URL.
    let again = command(
        &conn,
        Frame::Publish(Publish {
            service: "web".into(),
            uuid: PUBLIC_UUID.into(),
        }),
    )
    .await;
    assert!(matches!(again, Frame::PublishOk(_)), "got {again:?}");

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn publish_rejects_uuid_already_taken_by_another_service() {
    let state = make_state();
    let (_server_ep, router, client_ep, conn) = open_control(state.clone()).await;

    for service in ["web", "api"] {
        let reg = command(
            &conn,
            Frame::Register(Register {
                service: service.into(),
                kind: None,
                requires_service_secret: false,
            }),
        )
        .await;
        assert!(matches!(reg, Frame::RegisterOk(_)), "got {reg:?}");
    }

    let first = command(
        &conn,
        Frame::Publish(Publish {
            service: "web".into(),
            uuid: PUBLIC_UUID.into(),
        }),
    )
    .await;
    assert!(matches!(first, Frame::PublishOk(_)), "got {first:?}");

    let second = command(
        &conn,
        Frame::Publish(Publish {
            service: "api".into(),
            uuid: PUBLIC_UUID.into(),
        }),
    )
    .await;
    match second {
        Frame::ControlError { code, reason } => {
            assert_eq!(code, 4, "publish errors use code 4");
            assert!(reason.contains("publish failed"), "reason: {reason}");
        }
        other => panic!("expected ControlError, got {other:?}"),
    }
    // The original mapping is untouched.
    assert_eq!(state.lookup_public(PUBLIC_UUID).unwrap().service, "web");

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn publish_rejects_a_service_the_caller_does_not_own() {
    let state = make_state();
    let (_server_ep, router, owner_ep, owner_conn) = open_control(state.clone()).await;
    let owner_id = owner_ep.secret_key().public();

    // The owner registers "web"...
    let reg = command(
        &owner_conn,
        Frame::Register(Register {
            service: "web".into(),
            kind: None,
            requires_service_secret: false,
        }),
    )
    .await;
    assert!(matches!(reg, Frame::RegisterOk(_)), "got {reg:?}");

    // ...and a second client in the same group tries to publish it.
    let dir = tempdir().unwrap();
    let (other_ep, _key) = meshly_core_test_support::test_endpoint(dir.path())
        .await
        .unwrap();
    let other_conn = other_ep
        .connect(_server_ep.addr(), &meshly_core_common::alpn::alpn_control())
        .await
        .expect("second client connects");
    let (mut s, mut r) = other_conn.open_bi().await.unwrap();
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "test/0.2".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut s)
    .await
    .unwrap();
    assert!(matches!(read_frame(&mut r).await, Frame::HelloOk(_)));
    s.shutdown().await.ok();

    let resp = command(
        &other_conn,
        Frame::Publish(Publish {
            service: "web".into(),
            uuid: PUBLIC_UUID.into(),
        }),
    )
    .await;
    match resp {
        Frame::ControlError { code, reason } => {
            assert_eq!(code, 4);
            assert!(
                reason.contains("different provider") || reason.contains("not registered"),
                "reason: {reason}"
            );
        }
        other => panic!("expected ControlError, got {other:?}"),
    }
    assert!(
        state.lookup_public(PUBLIC_UUID).is_none(),
        "a non-owner publish must not create a mapping"
    );
    assert_eq!(
        state.lookup_service(TEST_GROUP_NAME, "web"),
        Some(owner_id),
        "ownership must not change"
    );

    drop(other_conn);
    drop(other_ep);
    drop(owner_conn);
    drop(owner_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn publish_rejects_a_non_canonical_uuid() {
    let state = make_state();
    let (_server_ep, router, client_ep, conn) = open_control(state.clone()).await;

    let reg = command(
        &conn,
        Frame::Register(Register {
            service: "web".into(),
            kind: None,
            requires_service_secret: false,
        }),
    )
    .await;
    assert!(matches!(reg, Frame::RegisterOk(_)), "got {reg:?}");

    for bad in [
        "not-a-uuid",
        "3F2A1C9E-7B4D-4A10-9C2E-6F8B1D3A5C70",
        "3f2a1c9e7b4d4a109c2e6f8b1d3a5c70",
    ] {
        let resp = command(
            &conn,
            Frame::Publish(Publish {
                service: "web".into(),
                uuid: bad.into(),
            }),
        )
        .await;
        match resp {
            Frame::ControlError { code, .. } => assert_eq!(code, 4),
            other => panic!("expected ControlError for {bad:?}, got {other:?}"),
        }
    }
    assert!(state.lookup_public(PUBLIC_UUID).is_none());

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn unpublish_removes_the_public_endpoint_but_keeps_the_service() {
    let state = make_state();
    let (_server_ep, router, client_ep, conn) = open_control(state.clone()).await;

    let reg = command(
        &conn,
        Frame::Register(Register {
            service: "web".into(),
            kind: None,
            requires_service_secret: false,
        }),
    )
    .await;
    assert!(matches!(reg, Frame::RegisterOk(_)), "got {reg:?}");
    let pubresp = command(
        &conn,
        Frame::Publish(Publish {
            service: "web".into(),
            uuid: PUBLIC_UUID.into(),
        }),
    )
    .await;
    assert!(matches!(pubresp, Frame::PublishOk(_)), "got {pubresp:?}");

    let resp = command(
        &conn,
        Frame::Unpublish(Unpublish {
            service: "web".into(),
        }),
    )
    .await;
    match resp {
        Frame::UnpublishOk(UnpublishOk { service }) => assert_eq!(service, "web"),
        other => panic!("expected UnpublishOk, got {other:?}"),
    }
    assert!(state.lookup_public(PUBLIC_UUID).is_none());
    assert!(
        state.lookup_service(TEST_GROUP_NAME, "web").is_some(),
        "unpublish must not unregister the service"
    );

    // Revoking someone else's published service is refused; a service that
    // was never published is an idempotent success.
    let other_dir = tempdir().unwrap();
    let (other_ep, _k) = meshly_core_test_support::test_endpoint(other_dir.path())
        .await
        .unwrap();
    let other_conn = other_ep
        .connect(_server_ep.addr(), &meshly_core_common::alpn::alpn_control())
        .await
        .unwrap();
    let (mut s, mut r) = other_conn.open_bi().await.unwrap();
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "test/0.2".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut s)
    .await
    .unwrap();
    assert!(matches!(read_frame(&mut r).await, Frame::HelloOk(_)));
    s.shutdown().await.ok();

    let resp = command(
        &other_conn,
        Frame::Unpublish(Unpublish {
            service: "web".into(),
        }),
    )
    .await;
    match resp {
        Frame::ControlError { code, .. } => assert_eq!(code, 5),
        other => panic!("expected ControlError, got {other:?}"),
    }

    drop(other_conn);
    drop(other_ep);
    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn publish_is_refused_when_the_server_has_no_http_ingress() {
    let state = make_state();
    let dir = tempdir().unwrap();
    let handler = Arc::new(ControlHandler {
        state: state.clone(),
        config: ControlConfig {
            heartbeat_interval: Duration::from_secs(3600),
            heartbeat_timeout: Duration::from_secs(1800),
            public_scheme: "https",
            // No `[http]` section: public publishing is disabled.
            public_base_domain: None,
        },
        policy: meshly_core_server::policy::PolicyEngine::default_free(),
        audit: meshly_core_server::audit::AuditLog::new(),
    });
    let (server_ep, router) = meshly_core_test_support::test_provider(
        dir.path(),
        meshly_core_common::alpn::alpn_control(),
        handler,
    )
    .await
    .unwrap();

    let client_dir = tempdir().unwrap();
    let (client_ep, _key) = meshly_core_test_support::test_endpoint(client_dir.path())
        .await
        .unwrap();
    let conn = client_ep
        .connect(server_ep.addr(), &meshly_core_common::alpn::alpn_control())
        .await
        .unwrap();
    let (mut s, mut r) = conn.open_bi().await.unwrap();
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "test/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut s)
    .await
    .unwrap();
    assert!(matches!(read_frame(&mut r).await, Frame::HelloOk(_)));
    s.shutdown().await.ok();

    let reg = command(
        &conn,
        Frame::Register(Register {
            service: "web".into(),
            kind: None,
            requires_service_secret: false,
        }),
    )
    .await;
    assert!(matches!(reg, Frame::RegisterOk(_)), "got {reg:?}");

    let resp = command(
        &conn,
        Frame::Publish(Publish {
            service: "web".into(),
            uuid: PUBLIC_UUID.into(),
        }),
    )
    .await;
    match resp {
        Frame::ControlError { code, reason } => {
            assert_eq!(code, 4);
            assert!(reason.contains("not enabled"), "reason: {reason}");
        }
        other => panic!("expected ControlError, got {other:?}"),
    }
    assert!(state.lookup_public(PUBLIC_UUID).is_none());

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn dropping_a_session_garbage_collects_its_public_endpoint() {
    let state = make_state();
    let (_server_ep, router, client_ep, conn) = open_control(state.clone()).await;

    let reg = command(
        &conn,
        Frame::Register(Register {
            service: "web".into(),
            kind: None,
            requires_service_secret: false,
        }),
    )
    .await;
    assert!(matches!(reg, Frame::RegisterOk(_)), "got {reg:?}");
    let pubresp = command(
        &conn,
        Frame::Publish(Publish {
            service: "web".into(),
            uuid: PUBLIC_UUID.into(),
        }),
    )
    .await;
    assert!(matches!(pubresp, Frame::PublishOk(_)), "got {pubresp:?}");

    let group = state.group(TEST_GROUP_NAME).unwrap();
    let client_id = client_ep.secret_key().public();
    let session_id = group.sessions.get(&client_id).unwrap().core.session_id;
    state.drop_session(&group, client_id, session_id);

    assert!(state.lookup_public(PUBLIC_UUID).is_none());
    assert!(state.lookup_service(TEST_GROUP_NAME, "web").is_none());

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn register_rejects_a_name_that_would_break_the_alpn_scheme() {
    let state = make_state();
    let (_server_ep, router, client_ep, conn) = open_control(state.clone()).await;

    // `register_service` now runs the same `validate_service_name` the
    // config and `alpn_for_service` use, instead of only `len <= 32`.
    for bad in ["Bad Name!", "SSH", "control", "ssh_22", "-web"] {
        let resp = command(
            &conn,
            Frame::Register(Register {
                service: bad.into(),
                kind: None,
                requires_service_secret: false,
            }),
        )
        .await;
        match resp {
            Frame::ControlError { code, reason } => {
                assert_eq!(code, 3, "register errors use code 3");
                assert!(reason.contains("register failed"), "reason: {reason}");
            }
            other => panic!("expected ControlError for {bad:?}, got {other:?}"),
        }
        assert!(state.lookup_service(TEST_GROUP_NAME, bad).is_none());
    }

    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// Test 5: heartbeat timeout reaps the session
// ----------------------------------------------------------------------
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn server_reaps_expired_session_on_heartbeat_timeout() {
    use std::time::Instant;

    // Build a state whose group will record sessions.
    let state = make_state();
    let group = state.group(TEST_GROUP_NAME).expect("group present");

    // Synthetic provider id (no Iroh endpoint needed for this test;
    // we only care about the registry's session bookkeeping).
    let fake_provider: EndpointId = iroh::SecretKey::generate().public();

    // Insert a session + service record as if the provider had
    // registered earlier, but with an OLD last_heartbeat (older than
    // the production `heartbeat.timeout_secs`) so the sweeper can
    // classify it as expired deterministically. `Instant` is not
    // mockable by tokio's paused clock, so we set the value directly.
    group.touch_session(fake_provider, "test".to_string());
    {
        let old = Instant::now() - Duration::from_secs(120);
        let mut entry = group
            .sessions
            .get_mut(&fake_provider)
            .expect("session present");
        entry.core.last_heartbeat = old;
    }
    group
        .register_service("ssh", fake_provider, None, false)
        .expect("register service");
    assert_eq!(state.session_count(), 1);
    assert!(state.lookup_service(TEST_GROUP_NAME, "ssh").is_some());

    // The heartbeat timeout used in production (`heartbeat.timeout_secs`).
    let timeout = Duration::from_secs(60);

    // Run the same sweep the server's sweeper runs after the timer
    // fires. With the session's last_heartbeat already 120 s in the
    // past, the cutoff (now - 60 s) is greater than last_heartbeat
    // and the session is reaped.
    sweep_dead_sessions(&state, timeout);

    assert_eq!(
        state.session_count(),
        0,
        "session should be reaped after timeout"
    );
    assert!(
        state.lookup_service(TEST_GROUP_NAME, "ssh").is_none(),
        "service should be reaped alongside session"
    );
}

/// Drop sessions whose last heartbeat is older than `timeout`.
/// Mirror of `sweep_dead_sessions` in `server/src/main.rs`.
fn sweep_dead_sessions(state: &Arc<ServerState>, timeout: Duration) {
    let cutoff = std::time::Instant::now() - timeout;
    for entry in state.dump_services() {
        let group_name = &entry.0;
        if let Some(g) = state.group(group_name) {
            let dead: Vec<_> = g
                .sessions
                .iter()
                .filter(|s| s.core.last_heartbeat < cutoff)
                .map(|s| *s.key())
                .collect();
            for id in dead {
                let session_id = g.sessions.get(&id).map(|s| s.core.session_id).unwrap_or(0);
                g.drop_session(id, session_id);
            }
        }
    }
    // Silence unused-import warning if VecDeque is removed.
    let _ = std::collections::VecDeque::<u8>::new();
}

// Tiny compile-time sanity check: confirm our module references line up.
#[allow(dead_code)]
fn _module_link_check(_f: Frame) -> EndpointId {
    // This function exists solely so the compiler will fail loudly if
    // any of the `use` paths above drift out of sync with the source.
    iroh::SecretKey::generate().public()
}

async fn open_control_with_policy(
    state: Arc<ServerState>,
    policy: Arc<meshly_core_server::policy::PolicyEngine>,
) -> (
    iroh::Endpoint,
    iroh::protocol::Router,
    iroh::Endpoint,
    iroh::endpoint::Connection,
) {
    let dir = tempdir().unwrap();
    let (server_ep, router) = meshly_core_test_support::test_provider(
        dir.path(),
        meshly_core_common::alpn::alpn_control(),
        make_handler_with_policy(state, policy),
    )
    .await
    .unwrap();
    let client_dir = tempdir().unwrap();
    let (client_ep, _key) = meshly_core_test_support::test_endpoint(client_dir.path())
        .await
        .unwrap();
    let conn = client_ep
        .connect(server_ep.addr(), &meshly_core_common::alpn::alpn_control())
        .await
        .expect("connect to control plane");
    let (mut s, mut r) = conn.open_bi().await.expect("open bi for hello");
    Frame::Hello(Hello {
        group_token: TEST_GROUP_TOKEN.into(),
        client_info: "test/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut s)
    .await
    .expect("write hello");
    assert!(matches!(read_frame(&mut r).await, Frame::HelloOk(_)));
    s.shutdown().await.ok();
    (server_ep, router, client_ep, conn)
}

async fn register_web(conn: &iroh::endpoint::Connection) {
    let response = command(
        conn,
        Frame::Register(Register {
            service: "web".into(),
            kind: None,
            requires_service_secret: false,
        }),
    )
    .await;
    assert!(matches!(response, Frame::RegisterOk(_)), "{response:?}");
}

async fn assert_non_ascii_publish_denied(conn: &iroh::endpoint::Connection) {
    for uuid in ["你好啊", "🚀🔥💥"] {
        let response = command(
            conn,
            Frame::Publish(Publish {
                service: "web".into(),
                uuid: uuid.into(),
            }),
        )
        .await;
        assert!(
            matches!(response, Frame::ControlError { .. }),
            "non-ASCII uuid {uuid:?} must be rejected without panicking, got {response:?}"
        );
    }
    // The session loop must still be alive after every rejection path.
    let response = command(
        conn,
        Frame::Register(Register {
            service: "ssh".into(),
            kind: None,
            requires_service_secret: false,
        }),
    )
    .await;
    assert!(matches!(response, Frame::RegisterOk(_)), "{response:?}");
}

#[tokio::test]
async fn non_ascii_publish_uuid_never_panics_on_invalid_uuid() {
    let state = make_state();
    let (_server_ep, router, client_ep, conn) = open_control(state).await;
    register_web(&conn).await;
    assert_non_ascii_publish_denied(&conn).await;
    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn non_ascii_publish_uuid_never_panics_on_allowlist_denial() {
    let mut doc = Policy::default_free();
    doc.publish_admission = PublishAdmission::Allowlist;
    let policy = meshly_core_server::policy::PolicyEngine::from_local(doc);
    let (_server_ep, router, client_ep, conn) =
        open_control_with_policy(make_state(), policy).await;
    register_web(&conn).await;
    assert_non_ascii_publish_denied(&conn).await;
    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn non_ascii_publish_uuid_never_panics_on_policy_denial() {
    let mut doc = Policy::default_free();
    doc.capabilities.remove(Capability::Publish);
    let policy = meshly_core_server::policy::PolicyEngine::from_local(doc);
    let (_server_ep, router, client_ep, conn) =
        open_control_with_policy(make_state(), policy).await;
    register_web(&conn).await;
    assert_non_ascii_publish_denied(&conn).await;
    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}

#[tokio::test]
async fn reconnect_installs_a_new_session_and_stale_drop_keeps_its_state() {
    let state = make_state();
    let group = state.group(TEST_GROUP_NAME).expect("group");
    let node = iroh::SecretKey::generate().public();
    let policy = meshly_core_server::policy::PolicyEngine::default_free();
    let caps = policy.session_caps();

    state
        .accept_session(&Credential::new(TEST_GROUP_TOKEN), node, "old".into(), caps.clone(), &policy)
        .expect("old session");
    let (old_id, old_cancel) = {
        let session = group.sessions.get(&node).expect("old session stored");
        (session.core.session_id, session.control.cancel.clone())
    };
    state
        .register_service(&group, "web", node, Some("tcp"), false)
        .expect("register web");
    state
        .publish(group.id.as_str(), "web", node, PUBLIC_UUID)
        .expect("publish web");

    // The same EndpointId reconnects before the old control task exits.
    state
        .accept_session(&Credential::new(TEST_GROUP_TOKEN), node, "new".into(), caps, &policy)
        .expect("new session");
    assert!(old_cancel.is_cancelled(), "old token is replaced");
    let (new_id, new_cancel) = {
        let session = group.sessions.get(&node).expect("new session stored");
        (session.core.session_id, session.control.cancel.clone())
    };
    assert!(new_id > old_id, "session ids must be monotonic");

    // The old control task finally notices its cancellation and drops the
    // session it remembers. The compare-and-remove must ignore it.
    state.drop_session(&group, node, old_id);
    let current = group.sessions.get(&node).expect("new session survives");
    assert_eq!(current.core.session_id, new_id);
    assert!(
        !new_cancel.is_cancelled(),
        "new token must not be cancelled"
    );
    drop(current);
    assert_eq!(
        state.lookup_service(TEST_GROUP_NAME, "web"),
        Some(node),
        "new session's service must survive the stale drop"
    );
    assert!(
        state.lookup_public(PUBLIC_UUID).is_some(),
        "new session's public endpoint must survive the stale drop"
    );

    // When the *current* session exits, cleanup happens normally.
    state.drop_session(&group, node, new_id);
    assert!(state.lookup_service(TEST_GROUP_NAME, "web").is_none());
    assert!(state.lookup_public(PUBLIC_UUID).is_none());
    assert!(group.sessions.get(&node).is_none());
}

#[tokio::test]
async fn kick_cancels_a_session_blocked_reading_a_partial_frame() {
    let state = make_state();
    let (_server_ep, router, client_ep, conn) = open_control(state.clone()).await;
    let client_id = client_ep.secret_key().public();

    // Start a command stream with only one byte of the 3-byte frame header:
    // the server enters `read_frame_bounded` and would otherwise block forever.
    let (mut send, _recv) = conn.open_bi().await.expect("open partial command");
    send.write_all(&[0u8]).await.expect("write partial header");
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(state.kick_node(client_id, None), 1);
    tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .expect("admin kick must close the connection even while a frame read is blocked");
    assert_eq!(state.session_count(), 0);

    drop(send);
    drop(conn);
    drop(client_ep);
    router.shutdown().await.ok();
}
