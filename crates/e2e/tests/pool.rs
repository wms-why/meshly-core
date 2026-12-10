//! Provider connection pooling, end to end.
//!
//! These suites drive the real `ControlHandler`, `RelayHandler`,
//! `ServerState` and `ProviderConnPool` over a live Iroh transport, with a
//! provider built from the `meshly_core_client` library. They pin the two
//! halves of the pooling contract:
//!
//! - a provider that advertises `multi-stream` in `Hello` gets **one** QUIC
//!   connection reused for every relayed stream and every public-HTTP relay
//!   stream, including after a stream is rejected for a bad proof;
//! - a provider that does not advertise it keeps the legacy behaviour — one
//!   connection per stream, and its single-stream handler still works.
//!
//! The suites also assert the lifecycle side: a dead pooled connection is
//! redialed transparently, and session drop / node kick evict a provider's
//! entries.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointId};
use tempfile::tempdir;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;

use meshly_core_client::provider::accept_streams;
use meshly_core_client::{Registration, ServiceRegistration, register_with_server};
use meshly_core_common::alpn::{alpn_control, alpn_data, alpn_for_service};
use meshly_core_common::config::{GroupConfig, GroupsPolicyConfig, PublishPolicyConfig};
use meshly_core_common::handshake::{ServeContext, ServerHandshake, server_handshake};
use meshly_core_common::protocol::{
    AUTH_ERR_BAD_PROOF, AUTH_ERR_RELAY_DENIED, AuthErr, AuthNonce, AuthOk, AuthProof, Frame, Hello,
    Register, RegisterOk, compute_proof,
};
use meshly_core_server::audit::AuditLog;
use meshly_core_server::control::{ControlConfig, ControlHandler};
use meshly_core_server::http::{ProviderTunnel, open_relay_tunnel};
use meshly_core_server::policy::PolicyEngine;
use meshly_core_server::pool::ProviderConnPool;
use meshly_core_server::registry::ServerState;
use meshly_core_server::relay::RelayHandler;

const TOKEN: &str = "pool-test-group-token";
const SECRET: &[u8] = b"pool-test-data-key";
const SERVICE: &str = "web";
/// Upper bound on any single test step, so a pooling regression that hangs
/// fails the suite instead of wedging CI.
const STEP_TIMEOUT: Duration = Duration::from_secs(15);

// ----------------------------------------------------------------------
// Harness
// ----------------------------------------------------------------------

fn group_config() -> GroupConfig {
    GroupConfig {
        name: "pool".into(),
        password: None,
        group_token: Some(TOKEN.into()),
    }
}

fn registration(services: Vec<ServiceRegistration>) -> Registration {
    Registration {
        scope_key: TOKEN.into(),
        client_info: "pool-test/0.1".into(),
        node_label: None,
        services,
        publishes: Vec::new(),
    }
}

async fn make_endpoint(lookup: Arc<MemoryLookup>) -> Endpoint {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap()
        .0
}

/// Server with the control plane, the data relay and one shared pool.
struct TestServer {
    endpoint: Endpoint,
    state: Arc<ServerState>,
    pool: Arc<ProviderConnPool>,
    router: Router,
}

impl TestServer {
    async fn spawn(lookup: Arc<MemoryLookup>) -> Self {
        let endpoint = make_endpoint(lookup).await;
        let state = ServerState::new(&[group_config()], &GroupsPolicyConfig::default(), &[]);
        let policy = PolicyEngine::default_free();
        policy.set_publish_allowlist(Vec::<PublishPolicyConfig>::new());
        let pool = Arc::new(ProviderConnPool::new(endpoint.clone()));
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
                    state: state.clone(),
                    default_reply_bps: None,
                    policy,
                    audit: AuditLog::new(),
                    pool: pool.clone(),
                },
            )
            .spawn();

        Self {
            endpoint,
            state,
            pool,
            router,
        }
    }
}

// ----------------------------------------------------------------------
// Provider handlers
// ----------------------------------------------------------------------

/// Everything one provider service needs to authenticate a stream.
#[derive(Debug)]
struct EchoSpec {
    service: String,
    accepted_secrets: Vec<Vec<u8>>,
    server_node_id: EndpointId,
    public: bool,
}

impl EchoSpec {
    fn new(service: &str, server_node_id: EndpointId, public: bool) -> Arc<Self> {
        Arc::new(Self {
            service: service.into(),
            accepted_secrets: vec![SECRET.to_vec()],
            server_node_id,
            public,
        })
    }
}

/// Authenticate one stream, then echo it: read to EOF, write the bytes back.
async fn serve_echo(
    spec: Arc<EchoSpec>,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
) -> anyhow::Result<()> {
    let ctx = ServeContext {
        service: &spec.service,
        accepted_secrets: &spec.accepted_secrets,
        server_node_id: spec.server_node_id,
        public: spec.public,
    };
    let (mut recv, mut send) = match server_handshake(&ctx, conn.remote_id(), send, recv).await {
        ServerHandshake::Authenticated { recv, send } => (recv, send),
        ServerHandshake::Rejected(_) => return Ok(()),
    };
    let mut payload = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut recv, &mut payload).await?;
    send.write_all(&payload).await?;
    send.shutdown().await?;
    Ok(())
}

fn boxed_accept_error(e: anyhow::Error) -> AcceptError {
    let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();
    AcceptError::from_boxed(boxed)
}

/// Multi-stream provider: serves every stream of a connection concurrently.
#[derive(Debug, Clone)]
struct MultiStreamEcho {
    spec: Arc<EchoSpec>,
    conns: Arc<AtomicUsize>,
}

impl ProtocolHandler for MultiStreamEcho {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.conns.fetch_add(1, Ordering::SeqCst);
        let spec = self.spec.clone();
        accept_streams(conn, &self.spec.service, move |conn, send, recv| {
            let spec = spec.clone();
            async move { serve_echo(spec, conn, send, recv).await }
        })
        .await
        .map_err(boxed_accept_error)
    }
}

/// Legacy provider: exactly one bi-stream per connection, then hang up.
#[derive(Debug, Clone)]
struct LegacyEcho {
    spec: Arc<EchoSpec>,
    conns: Arc<AtomicUsize>,
}

impl ProtocolHandler for LegacyEcho {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.conns.fetch_add(1, Ordering::SeqCst);
        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => return Ok(()),
        };
        // The connection handle is kept alive across the echo: dropping the
        // last handle closes the connection (with code 0) and discards bytes
        // the relay has not read yet. `accept_streams` holds a clone for the
        // same reason.
        let served = serve_echo(self.spec.clone(), conn.clone(), send, recv).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(conn);
        served.map_err(boxed_accept_error)
    }
}

/// Spawn a provider endpoint serving `SERVICE` with `handler`.
async fn spawn_provider<T>(lookup: Arc<MemoryLookup>, handler: Arc<T>) -> (Endpoint, Router)
where
    T: ProtocolHandler + 'static,
{
    let endpoint = make_endpoint(lookup).await;
    let router = Router::builder(endpoint.clone())
        .accept(alpn_for_service(SERVICE).unwrap(), handler)
        .spawn();
    (endpoint, router)
}

// ----------------------------------------------------------------------
// Registration + consumer helpers
// ----------------------------------------------------------------------

/// Register `endpoint` (advertising `multi-stream`, as the real client does).
async fn register(endpoint: &Endpoint, server: &Endpoint, services: Vec<&str>) -> Connection {
    let services = services
        .into_iter()
        .map(|name| ServiceRegistration {
            name: name.into(),
            kind: "tcp".into(),
            requires_service_secret: false,
        })
        .collect();
    let session = tokio::time::timeout(
        STEP_TIMEOUT,
        register_with_server(endpoint, server.id(), &registration(services), None),
    )
    .await
    .expect("control registration timed out")
    .expect("control registration failed");
    session.conn
}

/// Register `endpoint` the way an old client does: no `capabilities` field.
async fn register_legacy(endpoint: &Endpoint, server: &Endpoint, service: &str) -> Connection {
    let conn = endpoint
        .connect(server.addr(), &alpn_control())
        .await
        .expect("connect control plane");
    let (mut send, mut recv) = conn.open_bi().await.expect("hello stream");
    Frame::Hello(Hello {
        group_token: TOKEN.into(),
        client_info: "legacy-pool-test/0.1".into(),
        node_label: None,
        auth_token: None,
        capabilities: Vec::new(),
    })
    .write_to(&mut send)
    .await
    .expect("write hello");
    match Frame::read_from(&mut recv).await.expect("read hello ok") {
        Frame::HelloOk(_) => {}
        other => panic!("unexpected hello response: {other:?}"),
    }
    let _ = send.shutdown().await;

    let (mut rs, mut rr) = conn.open_bi().await.expect("register stream");
    Frame::Register(Register {
        service: service.into(),
        kind: Some("tcp".into()),
        requires_service_secret: false,
    })
    .write_to(&mut rs)
    .await
    .expect("write register");
    match Frame::read_from(&mut rr).await.expect("read register ok") {
        Frame::RegisterOk(RegisterOk { service: got }) => assert_eq!(got, service),
        other => panic!("unexpected register response: {other:?}"),
    }
    let _ = rs.shutdown().await;
    conn
}

/// What the provider answered to the consumer's HMAC handshake.
#[derive(Debug)]
enum AuthOutcome {
    Accepted,
    Rejected(u8),
    /// The stream closed before a verdict arrived (Quinn can lose buffered
    /// bytes when the provider tears the stream down).
    Closed,
}

/// Run the HMAC handshake inline on a relayed stream.
async fn hmac_handshake<R, W>(
    send: &mut W,
    recv: &mut R,
    secret: &[u8],
    service: &str,
) -> AuthOutcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if Frame::AuthHello.write_to(send).await.is_err() {
        return AuthOutcome::Closed;
    }
    let nonce = match Frame::read_from(recv).await {
        Ok(Frame::AuthNonce(AuthNonce { nonce })) => nonce,
        Ok(Frame::AuthErr(AuthErr { code, .. })) => return AuthOutcome::Rejected(code),
        _ => return AuthOutcome::Closed,
    };
    let mac = compute_proof(secret, service, &nonce);
    if Frame::AuthProof(AuthProof { mac })
        .write_to(send)
        .await
        .is_err()
    {
        return AuthOutcome::Closed;
    }
    match Frame::read_from(recv).await {
        Ok(Frame::AuthOk(AuthOk)) => AuthOutcome::Accepted,
        Ok(Frame::AuthErr(AuthErr { code, .. })) => AuthOutcome::Rejected(code),
        _ => AuthOutcome::Closed,
    }
}

/// Open a relayed stream to `provider`, authenticate with `secret`, send
/// `payload` and return what the provider echoes back.
async fn relay_round_trip(
    consumer: &Endpoint,
    server: &Endpoint,
    provider: EndpointId,
    secret: &[u8],
    payload: &[u8],
) -> AuthOutcome {
    let conn = consumer
        .connect(server.addr(), &alpn_data())
        .await
        .expect("connect relay");
    let (mut send, mut recv) = conn.open_bi().await.expect("open relay stream");
    Frame::DataOpen {
        target_service: SERVICE.into(),
        target_provider: provider.to_string(),
        consumer_node_id: consumer.id().to_string(),
        proof: [0u8; 32],
    }
    .write_to(&mut send)
    .await
    .expect("write data open");

    let outcome = hmac_handshake(&mut send, &mut recv, secret, SERVICE).await;
    if matches!(outcome, AuthOutcome::Accepted) {
        send.write_all(payload).await.expect("write payload");
        send.shutdown().await.expect("shutdown payload");
        let mut echoed = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut recv, &mut echoed)
            .await
            .expect("read echo");
        assert_eq!(echoed, payload, "provider must echo the payload");
    }
    let _ = send.shutdown().await;
    conn.close(0u32.into(), b"done");
    outcome
}

async fn wait_for<F: Fn() -> bool>(what: &str, condition: F) {
    let deadline = Instant::now() + STEP_TIMEOUT;
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Give the provider's handler a moment to observe a connection it may not
/// have accepted yet. Only used before asserting a *count* (never a success).
async fn settle() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}

// ----------------------------------------------------------------------
// 1. Relay reuse
// ----------------------------------------------------------------------

#[tokio::test]
async fn relay_reuses_one_provider_connection() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;

    let conns = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(MultiStreamEcho {
        spec: EchoSpec::new(SERVICE, server.endpoint.id(), false),
        conns: conns.clone(),
    });
    let (provider, _provider_router) = spawn_provider(lookup.clone(), handler).await;
    let _provider_session = register(&provider, &server.endpoint, vec![SERVICE]).await;
    assert!(
        server.state.provider_supports_multi_stream(provider.id()),
        "a client that advertises multi-stream must be recorded as such"
    );

    let consumer = make_endpoint(lookup.clone()).await;
    let _consumer_session = register(&consumer, &server.endpoint, Vec::new()).await;

    // Sequential streams.
    for _ in 0..2 {
        let outcome =
            relay_round_trip(&consumer, &server.endpoint, provider.id(), SECRET, b"ping").await;
        assert!(matches!(outcome, AuthOutcome::Accepted), "{outcome:?}");
    }
    wait_for("the provider to accept its connection", || {
        conns.load(Ordering::SeqCst) >= 1
    })
    .await;

    // Concurrent streams, which is where a per-stream dial would show up.
    let mut tasks = JoinSet::new();
    for _ in 0..3 {
        let consumer = consumer.clone();
        let server = server.endpoint.clone();
        let provider_id = provider.id();
        tasks.spawn(async move {
            relay_round_trip(&consumer, &server, provider_id, SECRET, b"ping").await
        });
    }
    while let Some(res) = tasks.join_next().await {
        let outcome = res.expect("relay task panicked");
        assert!(matches!(outcome, AuthOutcome::Accepted), "{outcome:?}");
    }

    settle().await;
    assert_eq!(
        conns.load(Ordering::SeqCst),
        1,
        "all relayed streams must share one pooled provider connection"
    );

    server.router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// 2. Public HTTP (`AuthRelay`) reuse
// ----------------------------------------------------------------------

#[tokio::test]
async fn auth_relay_requests_reuse_one_provider_connection() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;

    let conns = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(MultiStreamEcho {
        // `public: true` + the server NodeID is exactly what the ingress
        // relies on when it writes `AuthRelay` on a visitor's behalf.
        spec: EchoSpec::new(SERVICE, server.endpoint.id(), true),
        conns: conns.clone(),
    });
    let (provider, _provider_router) = spawn_provider(lookup.clone(), handler).await;
    let _provider_session = register(&provider, &server.endpoint, vec![SERVICE]).await;
    assert!(server.state.provider_supports_multi_stream(provider.id()));

    // This is the ingress's tunnel path: the shared pool, then `AuthRelay`.
    async fn request(pool: &ProviderConnPool, provider: EndpointId, body: &'static [u8]) {
        let ProviderTunnel {
            conn: _conn,
            mut send,
            mut recv,
        } = open_relay_tunnel(pool, provider, SERVICE, true)
            .await
            .expect("pooled AuthRelay tunnel");
        send.write_all(body).await.expect("write request");
        send.shutdown().await.expect("shutdown request");
        let mut echoed = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut recv, &mut echoed)
            .await
            .expect("read response");
        assert_eq!(echoed, body);
    }

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: pool.test\r\n\r\n";
    for _ in 0..2 {
        request(&server.pool, provider.id(), REQUEST).await;
    }
    wait_for("the provider to accept a connection", || {
        conns.load(Ordering::SeqCst) >= 1
    })
    .await;

    let mut tasks = JoinSet::new();
    for _ in 0..3 {
        let pool = server.pool.clone();
        let provider_id = provider.id();
        tasks.spawn(async move { request(&pool, provider_id, REQUEST).await });
    }
    while let Some(res) = tasks.join_next().await {
        res.expect("request task panicked");
    }

    settle().await;
    assert_eq!(
        conns.load(Ordering::SeqCst),
        1,
        "public HTTP relay requests must share one pooled provider connection"
    );

    server.router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// 3. Bad proof isolation
// ----------------------------------------------------------------------

#[tokio::test]
async fn bad_proof_does_not_poison_the_pooled_connection() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;

    let conns = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(MultiStreamEcho {
        spec: EchoSpec::new(SERVICE, server.endpoint.id(), false),
        conns: conns.clone(),
    });
    let (provider, _provider_router) = spawn_provider(lookup.clone(), handler).await;
    let _provider_session = register(&provider, &server.endpoint, vec![SERVICE]).await;

    let consumer = make_endpoint(lookup.clone()).await;
    let _consumer_session = register(&consumer, &server.endpoint, Vec::new()).await;

    // Warm the pool with a valid stream.
    let outcome = relay_round_trip(&consumer, &server.endpoint, provider.id(), SECRET, b"ok").await;
    assert!(matches!(outcome, AuthOutcome::Accepted), "{outcome:?}");

    // A consumer with the wrong secret must be rejected on its stream only.
    let rejected = relay_round_trip(
        &consumer,
        &server.endpoint,
        provider.id(),
        b"wrong",
        b"nope",
    )
    .await;
    match rejected {
        AuthOutcome::Rejected(code) => assert_eq!(code, AUTH_ERR_BAD_PROOF),
        AuthOutcome::Closed => {} // provider shutdown raced the error frame
        AuthOutcome::Accepted => panic!("a bad HMAC proof must never be accepted"),
    }

    // A subsequent valid consumer still rides the same pooled connection.
    let outcome = relay_round_trip(
        &consumer,
        &server.endpoint,
        provider.id(),
        SECRET,
        b"still-ok",
    )
    .await;
    assert!(matches!(outcome, AuthOutcome::Accepted), "{outcome:?}");

    settle().await;
    assert_eq!(
        conns.load(Ordering::SeqCst),
        1,
        "a rejected stream must not close the pooled provider connection"
    );

    server.router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// 4. Transparent redial
// ----------------------------------------------------------------------

#[tokio::test]
async fn dead_pooled_connection_is_evicted_and_redialed() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;

    let conns = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(MultiStreamEcho {
        spec: EchoSpec::new(SERVICE, server.endpoint.id(), false),
        conns: conns.clone(),
    });
    let (provider, _provider_router) = spawn_provider(lookup.clone(), handler).await;

    let first = server
        .pool
        .open_bi(provider.id(), SERVICE, true, STEP_TIMEOUT)
        .await
        .expect("first pooled connection");
    let conn = first.conn;
    drop((first.send, first.recv));
    wait_for("the provider to accept the first connection", || {
        conns.load(Ordering::SeqCst) == 1
    })
    .await;

    // Reuse first, so the pool really caches the connection.
    let reused = server
        .pool
        .open_bi(provider.id(), SERVICE, true, STEP_TIMEOUT)
        .await
        .expect("reused connection");
    assert!(
        reused.reused,
        "the second stream must reuse the pooled connection"
    );
    drop(reused);
    assert_eq!(conns.load(Ordering::SeqCst), 1);

    // Kill it from the server side: the next call must not reuse a dead entry.
    conn.close(0u32.into(), b"stale");

    let fresh = server
        .pool
        .open_bi(provider.id(), SERVICE, true, STEP_TIMEOUT)
        .await
        .expect("redial after a dead pooled connection");
    assert!(!fresh.reused, "a dead entry must be redialed, not reused");
    drop(fresh);
    wait_for("the provider to accept a second connection", || {
        conns.load(Ordering::SeqCst) == 2
    })
    .await;

    server.router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// 5. Legacy single-stream provider
// ----------------------------------------------------------------------

#[tokio::test]
async fn legacy_single_stream_provider_keeps_working() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;

    let conns = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(LegacyEcho {
        spec: EchoSpec::new(SERVICE, server.endpoint.id(), false),
        conns: conns.clone(),
    });
    let (provider, _provider_router) = spawn_provider(lookup.clone(), handler).await;
    let _legacy_session = register_legacy(&provider, &server.endpoint, SERVICE).await;
    assert!(
        !server.state.provider_supports_multi_stream(provider.id()),
        "a legacy Hello without capabilities must not enable pooling"
    );

    let consumer = make_endpoint(lookup.clone()).await;
    let _consumer_session = register(&consumer, &server.endpoint, Vec::new()).await;

    for _ in 0..3 {
        let outcome = relay_round_trip(
            &consumer,
            &server.endpoint,
            provider.id(),
            SECRET,
            b"legacy",
        )
        .await;
        assert!(matches!(outcome, AuthOutcome::Accepted), "{outcome:?}");
    }

    // Legacy handlers accept exactly one stream per connection, so three
    // requests must have dialed three connections — and none of them hung.
    wait_for("three provider connections", || {
        conns.load(Ordering::SeqCst) == 3
    })
    .await;

    server.router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// 6. Eviction on session drop / node kick
// ----------------------------------------------------------------------

#[tokio::test]
async fn session_drop_and_kick_evict_provider_connections() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;

    let conns = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(MultiStreamEcho {
        spec: EchoSpec::new(SERVICE, server.endpoint.id(), false),
        conns: conns.clone(),
    });
    let (provider, _provider_router) = spawn_provider(lookup.clone(), handler).await;

    let session = register(&provider, &server.endpoint, vec![SERVICE]).await;
    let pooled = server
        .pool
        .open_bi(provider.id(), SERVICE, true, STEP_TIMEOUT)
        .await
        .expect("pooled connection");
    assert!(!pooled.reused, "the first call dials");
    drop(pooled);
    assert!(!server.pool.is_empty(), "the connection must be pooled");

    // Dropping the provider's last control session evicts it.
    session.close(0u32.into(), b"bye");
    wait_for("pool eviction on session drop", || server.pool.is_empty()).await;

    // A reconnected provider is pooled again, and an admin kick evicts it.
    let session = register(&provider, &server.endpoint, vec![SERVICE]).await;
    let pooled = server
        .pool
        .open_bi(provider.id(), SERVICE, true, STEP_TIMEOUT)
        .await
        .expect("pooled connection after reconnect");
    assert!(!pooled.reused, "a fresh pool dials");
    drop(pooled);
    assert!(!server.pool.is_empty(), "the connection must be pooled");

    let kicked = server.state.kick_node(provider.id(), None);
    assert_eq!(kicked, 1, "the provider session must be found and kicked");
    assert!(
        server.pool.is_empty(),
        "kicking a node must evict its pooled connections"
    );

    drop(session);
    server.router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// 7. Sweep / eviction racing `open_bi`
// ----------------------------------------------------------------------
//
// `attach` locks a fresh slot before publishing it, so a sweeper can never
// detach the slot a caller is about to fill. Without that invariant a caller
// dials into an orphan: no caching, no single-flight, one QUIC connection per
// racing request.

#[tokio::test]
async fn sweep_racing_open_bi_keeps_single_flight_and_the_cache() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;

    let conns = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(MultiStreamEcho {
        spec: EchoSpec::new(SERVICE, server.endpoint.id(), false),
        conns: conns.clone(),
    });
    let (provider, _provider_router) = spawn_provider(lookup.clone(), handler).await;

    // A pool of this test's own, swept in a tight loop with a long TTL, so the
    // only thing the sweeper can ever find is an empty slot mid-fill. The
    // structural guarantee (a fresh slot is locked before it is published) is
    // unit-tested in `meshly_core_server::pool`; this drives it through a real
    // QUIC dial.
    let pool = Arc::new(ProviderConnPool::with_limits(
        server.endpoint.clone(),
        Duration::from_secs(60),
        32,
        Duration::from_secs(30),
    ));
    let sweeper = tokio::spawn({
        let pool = pool.clone();
        async move {
            loop {
                pool.sweep();
                tokio::task::yield_now().await;
            }
        }
    });

    const CALLERS: usize = 12;
    let mut tasks = JoinSet::new();
    for _ in 0..CALLERS {
        let pool = pool.clone();
        let provider_id = provider.id();
        tasks.spawn(async move { pool.open_bi(provider_id, SERVICE, true, STEP_TIMEOUT).await });
    }
    let mut reused = 0usize;
    while let Some(result) = tasks.join_next().await {
        let stream = result
            .expect("open_bi task panicked")
            .expect("open_bi must succeed under concurrent sweeps");
        if stream.reused {
            reused += 1;
        }
        drop(stream);
    }
    sweeper.abort();

    assert_eq!(
        reused,
        CALLERS - 1,
        "exactly one caller dials, every other caller reuses that connection"
    );
    assert_eq!(
        pool.len(),
        1,
        "the connection must live in the slot the map holds, not in a detached one"
    );

    // The provider accepts a connection asynchronously, so give any extra dial
    // a chance to show up before asserting that there was only one.
    wait_for("the provider to accept the single dial", || {
        conns.load(Ordering::SeqCst) >= 1
    })
    .await;
    settle().await;
    assert_eq!(
        conns.load(Ordering::SeqCst),
        1,
        "a concurrent sweep must not split one dial into several connections"
    );

    // And it is still reusable afterwards.
    let stream = pool
        .open_bi(provider.id(), SERVICE, true, STEP_TIMEOUT)
        .await
        .expect("the cached connection must still be usable");
    assert!(
        stream.reused,
        "the pool must still hold the cached connection"
    );

    server.router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// 8. Half-open pooled connection: invalidate + retry once
// ----------------------------------------------------------------------

/// What a scripted provider does with the Nth stream it accepts (0-based).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamReply {
    /// Read `AuthRelay` and answer `AuthOk`: a working provider.
    Accept,
    /// Drop the stream without answering, like a connection that looks healthy
    /// (stream credits still exist) but is actually gone.
    Reset,
    /// Answer `AuthErr`: refuse this stream on purpose.
    Deny,
}

#[derive(Debug)]
struct ScriptedProvider {
    /// Reply for stream N; the last entry repeats.
    script: Vec<StreamReply>,
    streams: Arc<AtomicUsize>,
    conns: Arc<AtomicUsize>,
}

impl ProtocolHandler for ScriptedProvider {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.conns.fetch_add(1, Ordering::SeqCst);
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => return Ok(()),
            };
            let index = self.streams.fetch_add(1, Ordering::SeqCst);
            let reply = self
                .script
                .get(index)
                .or_else(|| self.script.last())
                .copied()
                .unwrap_or(StreamReply::Accept);
            match reply {
                StreamReply::Accept => {
                    // Mirror the real provider: consume `AuthRelay` first.
                    if !matches!(Frame::read_from(&mut recv).await, Ok(Frame::AuthRelay)) {
                        continue;
                    }
                    let _ = Frame::AuthOk(AuthOk).write_to(&mut send).await;
                    let _ = send.shutdown().await;
                }
                StreamReply::Deny => {
                    let _ = Frame::AuthErr(AuthErr {
                        code: AUTH_ERR_RELAY_DENIED,
                        reason: "scripted denial".into(),
                    })
                    .write_to(&mut send)
                    .await;
                    let _ = send.shutdown().await;
                }
                StreamReply::Reset => {
                    let _ = recv.stop(0u32.into());
                    let _ = send.reset(0u32.into());
                }
            }
        }
    }
}

async fn scripted_provider(
    lookup: Arc<MemoryLookup>,
    script: Vec<StreamReply>,
) -> (Endpoint, Router, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let conns = Arc::new(AtomicUsize::new(0));
    let streams = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(ScriptedProvider {
        script,
        streams: streams.clone(),
        conns: conns.clone(),
    });
    let (provider, router) = spawn_provider(lookup, handler).await;
    (provider, router, conns, streams)
}

#[tokio::test]
async fn half_open_pooled_connection_is_invalidated_and_retried() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;
    let (provider, _router, conns, streams) = scripted_provider(
        lookup.clone(),
        vec![StreamReply::Accept, StreamReply::Reset, StreamReply::Accept],
    )
    .await;

    // First request: fresh connection, accepted, cached.
    let tunnel = open_relay_tunnel(&server.pool, provider.id(), SERVICE, true)
        .await
        .expect("first tunnel");
    drop(tunnel);
    assert_eq!(conns.load(Ordering::SeqCst), 1);
    assert_eq!(server.pool.len(), 1, "the connection must be cached");

    // Second request reuses the pooled connection; the provider resets the
    // stream, so the failure only shows up inside `AuthRelay`. The ingress must
    // invalidate that connection and retry on a fresh one instead of 502ing.
    let tunnel = open_relay_tunnel(&server.pool, provider.id(), SERVICE, true)
        .await
        .expect("the stale pooled connection must be invalidated and retried");
    drop(tunnel);

    assert_eq!(
        streams.load(Ordering::SeqCst),
        3,
        "accept, reset, then accept again on the retried connection"
    );
    assert_eq!(
        conns.load(Ordering::SeqCst),
        2,
        "the retry dials exactly one fresh connection"
    );
    assert_eq!(
        server.pool.len(),
        1,
        "the pool must hold the fresh connection, not the stale one"
    );
    let stream = server
        .pool
        .open_bi(provider.id(), SERVICE, true, STEP_TIMEOUT)
        .await
        .expect("the retried connection must be pooled");
    assert!(
        stream.reused,
        "the retried connection must be the cached one"
    );

    server.router.shutdown().await.ok();
}

#[tokio::test]
async fn auth_err_from_a_pooled_provider_is_not_retried() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;
    let (provider, _router, conns, streams) =
        scripted_provider(lookup.clone(), vec![StreamReply::Accept, StreamReply::Deny]).await;

    open_relay_tunnel(&server.pool, provider.id(), SERVICE, true)
        .await
        .expect("first tunnel");

    let err = open_relay_tunnel(&server.pool, provider.id(), SERVICE, true)
        .await
        .expect_err("a refusal must surface");
    assert!(
        format!("{err:#}").contains("refused"),
        "unexpected error: {err:#}"
    );

    assert_eq!(
        streams.load(Ordering::SeqCst),
        2,
        "an AuthErr must not be retried"
    );
    assert_eq!(
        conns.load(Ordering::SeqCst),
        1,
        "an AuthErr must not redial"
    );
    assert_eq!(
        server.pool.len(),
        1,
        "a refusal leaves the healthy pooled connection in place"
    );

    server.router.shutdown().await.ok();
}

#[tokio::test]
async fn auth_err_on_a_fresh_dial_is_not_retried() {
    let lookup = Arc::new(MemoryLookup::new());
    let server = TestServer::spawn(lookup.clone()).await;
    let (provider, _router, conns, streams) =
        scripted_provider(lookup.clone(), vec![StreamReply::Deny]).await;

    let err = open_relay_tunnel(&server.pool, provider.id(), SERVICE, true)
        .await
        .expect_err("a refusal must surface");
    assert!(
        format!("{err:#}").contains("refused"),
        "unexpected error: {err:#}"
    );

    assert_eq!(
        streams.load(Ordering::SeqCst),
        1,
        "no retry on a fresh dial"
    );
    assert_eq!(conns.load(Ordering::SeqCst), 1, "no extra connection");
    assert_eq!(server.pool.len(), 1, "the dialed connection stays cached");

    server.router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// 9. A sweep decision must not act on a stale snapshot
// ----------------------------------------------------------------------
//
// `sweep()` decides staleness in one pass and removes in a second, and the
// second pass never re-checks. With many stale entries queued, phase 2 runs
// long enough for a concurrent `open_bi` to finish a dial into one of those
// slots — and the sweeper then removes and closes that brand-new connection,
// which the caller is about to use.

/// Accepts a connection and holds it open, counting the accepts.
#[derive(Debug)]
struct HoldConns {
    conns: Arc<AtomicUsize>,
}

impl ProtocolHandler for HoldConns {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.conns.fetch_add(1, Ordering::SeqCst);
        conn.closed().await;
        Ok(())
    }

    async fn shutdown(&self) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_decision_must_not_act_on_a_stale_snapshot() {
    /// Distinct `(provider, service)` keys, so one sweep pass has a long
    /// phase-1/phase-2 queue to work through while callers dial.
    const SERVICES: usize = 128;
    /// Bursts of "make every entry stale, then dial fresh into every slot".
    const BURSTS: usize = 24;

    let lookup = Arc::new(MemoryLookup::new());
    let dir = tempdir().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));

    // One provider endpoint accepting `meshly-core/svc-NNN` for every key.
    let (provider, _) =
        meshly_core_test_support::test_endpoint_in_lookup_offline(dir.path(), lookup.clone())
            .await
            .expect("bind the provider endpoint");
    let handler = Arc::new(HoldConns {
        conns: conns.clone(),
    });
    let mut builder = Router::builder(provider.clone());
    for index in 0..SERVICES {
        let alpn = alpn_for_service(&format!("svc-{index:03}")).expect("a valid service name");
        builder = builder.accept(alpn, handler.clone());
    }
    let router = builder.spawn();

    let (dialer, _) =
        meshly_core_test_support::test_endpoint_in_lookup_offline(dir.path(), lookup.clone())
            .await
            .expect("bind the dialing endpoint");
    let pool = Arc::new(ProviderConnPool::with_limits(
        dialer,
        // Long TTL: nothing here is stale by age, so every removal the sweeper
        // makes is a decision it took from a snapshot that is no longer true.
        Duration::from_secs(60),
        4096,
        Duration::from_secs(30),
    ));

    // A sweeper hammering on its own OS thread for the whole test, like the
    // production one on another worker: `sweep()` is synchronous, so the race
    // needs real parallelism.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sweeper = std::thread::spawn({
        let pool = pool.clone();
        let stop = stop.clone();
        move || {
            while !stop.load(Ordering::SeqCst) {
                pool.sweep();
                std::thread::yield_now();
            }
        }
    });

    let mut live: Vec<Connection> = Vec::new();
    let mut broken = Vec::new();

    for burst in 0..BURSTS {
        // Make every cached entry stale: a closed connection is exactly what
        // `sweep()` phase 1 collects.
        for conn in live.drain(..) {
            conn.close(0u32.into(), b"test-stale");
        }

        // Every key dials fresh into its slot while the sweeper is running.
        let mut tasks = JoinSet::new();
        for index in 0..SERVICES {
            let pool = pool.clone();
            let provider_id = provider.id();
            let service = format!("svc-{index:03}");
            tasks.spawn(async move {
                let result = pool.open_bi(provider_id, &service, true, STEP_TIMEOUT).await;
                (service, result)
            });
        }

        while let Some(joined) = tasks.join_next().await {
            let (service, result) = joined.expect("an open_bi task panicked");
            match result {
                Err(e) => broken.push(format!("burst {burst}, {service}: open_bi failed: {e:#}")),
                Ok(stream) => {
                    if stream.conn.close_reason().is_some() {
                        broken.push(format!(
                            "burst {burst}, {service}: the sweeper closed a connection the caller just dialed"
                        ));
                    }
                    live.push(stream.conn.clone());
                }
            }
        }

        // Every key must still be cached: a sweep decision that detached a slot
        // while its caller was dialing leaves the fresh connection in an orphan
        // the map no longer holds.
        assert_eq!(
            pool.len(),
            SERVICES,
            "burst {burst}: every refreshed key must stay in the pool"
        );
    }

    stop.store(true, Ordering::SeqCst);
    sweeper.join().expect("the sweeper thread panicked");

    assert!(
        broken.is_empty(),
        "a sweep decision acted on a stale snapshot — {}",
        broken.join("; ")
    );

    router.shutdown().await.ok();
}
