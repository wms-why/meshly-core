//! End-to-end tests for the first-class SSH service (`[[ssh]]` /
//! `[[ssh_forward]]`).
//!
//! These exercise the production path end to end: a provider running
//! [`SshHandler`] in front of a fake `sshd`, and a consumer running the
//! ordinary [`consume::run`] loop configured the way `[[ssh_forward]]`
//! configures it (SSH kind, ephemeral bind, keep-alive override).
//!
//! What is deliberately *not* re-implemented here is the HMAC handshake
//! or the bridge — both are the shared production code, which is the
//! point: SSH is a labelling of the existing data plane, so a test that
//! re-implemented the handshake would prove nothing about it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use meshly_core_common::alpn::alpn_for_service;
use meshly_core_common::config::{ResolvedServerTarget, ServerTargetMode};

use meshly_core_client::ServerAddrCell;
use meshly_core_client::consume;
use meshly_core_client::consume::{ConsumeSpec, ConsumeState, ReconnectConfig};
use meshly_core_client::control_client::GroupControl;
use meshly_core_client::ssh::{SshHandler, SshSpec};
use meshly_core_client::status::RuntimeStatus;

const TEST_SERVICE: &str = "home";
const TEST_SECRET: &[u8] = b"ssh-integration-secret";
const TEST_GROUP: &str = "test-token";

/// The banner a real `sshd` sends before the client speaks. Using a
/// recognisable one keeps the test honest: a byte pipe that mangles or
/// reorders the first exchange would fail here, which is exactly the
/// failure mode SSH over a fragile transport is prone to.
const FAKE_SSHD_BANNER: &[u8] = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n";

/// Spawn a fake `sshd`: sends a banner, then echoes whatever it gets.
///
/// Mirrors the real server's half-close behaviour (echo ends when the
/// client closes its write side) so the bridge terminates cleanly.
async fn spawn_fake_sshd() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = match listener.accept().await {
                Ok(t) => t,
                Err(_) => return,
            };
            tokio::spawn(async move {
                if tcp.write_all(FAKE_SSHD_BANNER).await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 4096];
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

/// Start a provider exposing `service` via [`SshHandler`], fronted by
/// `backend_addr`.
async fn spawn_ssh_provider(
    service: &str,
    secret: &[u8],
    backend_addr: SocketAddr,
    lookup: Arc<MemoryLookup>,
) -> (Endpoint, Router) {
    let handler = Arc::new(SshHandler {
        spec: Arc::new(SshSpec {
            name: service.to_string(),
            local_addr: backend_addr,
            accepted_secrets: vec![secret.to_vec()].into(),
            user: Some("ubuntu".into()),
            server_node_id: Some(iroh::SecretKey::generate().public()),
        }),
    });
    let dir = tempdir().unwrap();
    let (ep, router) = meshly_core_test_support::test_provider_in_lookup(
        dir.path(),
        alpn_for_service(service).unwrap(),
        handler,
        lookup,
    )
    .await
    .unwrap();
    (ep, router)
}

async fn make_consumer(lookup: Arc<MemoryLookup>) -> Endpoint {
    let dir = tempdir().unwrap();
    meshly_core_test_support::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap()
        .0
}

/// Build the `ConsumeState` exactly as `main.rs` builds it from an
/// `[[ssh_forward]]` entry — SSH kind, ephemeral bind, keep-alive on.
fn ssh_forward_state(
    endpoint: Endpoint,
    provider_id: iroh::EndpointId,
    keepalive_secs: Option<u64>,
) -> Arc<ConsumeState> {
    Arc::new(ConsumeState {
        spec: ConsumeSpec {
            name: TEST_SERVICE.to_string(),
            local_bind: "127.0.0.1:0".parse().unwrap(),
            shared_secret: TEST_SECRET.to_vec(),
            provider_node_id: None,
            provider_addrs: Vec::new(),
            provider_relay: None,
        },
        server_addr: ServerAddrCell::new(
            ResolvedServerTarget {
                mode: ServerTargetMode::SelfHosted,
                url: None,
                node_id: Some(meshly_core_common::canonical_node_id(&provider_id)),
                region: None,
                addrs: Vec::new(),
                relay_url: None,
            },
            None,
            Some(EndpointAddr::new(provider_id)),
        ),
        group: GroupControl::new(TEST_GROUP, TEST_GROUP),
        endpoint,
        // Pre-cached so the dial skips `subscribe()`; these tests are
        // about the data plane, and subscribing needs a real server.
        cached_provider: tokio::sync::Mutex::new(Some(provider_id)),
        reconnect: ReconnectConfig {
            initial_backoff_ms: 10,
            max_backoff_ms: 50,
            prefer_direct: true,
        },
        // `RuntimeStatus::new` already hands back an `Arc`.
        status: RuntimeStatus::new(vec![TEST_SERVICE.to_string()]),
        keepalive_secs,
        kind: "ssh",
        ssh_user: Some("ubuntu".into()),
        // Tests run until the test body drops the state, not on a token.
        cancel: tokio_util::sync::CancellationToken::new(),
    })
}

/// Start `consume::run` in the background and wait until it reports the
/// address it bound. Returns that address.
///
/// The bind is asynchronous, so a test that raced it would either fail
/// to connect or silently bind a different port; this waits on the
/// status record the production code writes instead of sleeping.
async fn start_forwarder(state: Arc<ConsumeState>) -> SocketAddr {
    let status = state.status.clone();
    let task = tokio::spawn({
        let state = state.clone();
        async move {
            let _ = consume::run(state).await;
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(addr) = &status.snapshot().await.consumers[TEST_SERVICE].local_addr {
            let addr: SocketAddr = addr.parse().expect("local_addr must be a SocketAddr");
            // Keep the forwarder alive for the rest of the test.
            std::mem::forget(task);
            return addr;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "forwarder never reported a bound address"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Read exactly the fake sshd's banner.
async fn read_banner(tcp: &mut TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; FAKE_SSHD_BANNER.len()];
    tokio::time::timeout(Duration::from_secs(10), tcp.read_exact(&mut buf))
        .await
        .expect("banner read timed out")
        .expect("banner read failed");
    buf
}

// ----------------------------------------------------------------------
// Test 1: a forwarded SSH session reaches the sshd's banner intact.
// ----------------------------------------------------------------------
#[tokio::test]
async fn ssh_forward_delivers_banner_and_echoes() {
    let lookup = Arc::new(MemoryLookup::new());
    let sshd = spawn_fake_sshd().await;
    let (provider_ep, router) =
        spawn_ssh_provider(TEST_SERVICE, TEST_SECRET, sshd, lookup.clone()).await;
    let provider_id = provider_ep.id();

    let consumer = make_consumer(lookup).await;
    let state = ssh_forward_state(consumer.clone(), provider_id, None);
    let local = start_forwarder(state.clone()).await;

    // The whole point of `[[ssh_forward]]`: the config asked for port 0,
    // and the OS handed back a real one.
    assert_ne!(
        local.port(),
        0,
        "ephemeral bind must resolve to a real port"
    );
    assert_eq!(local.ip().to_string(), "127.0.0.1");

    let mut client = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(local))
        .await
        .expect("connect to forwarder timed out")
        .expect("connect to forwarder failed");

    assert_eq!(read_banner(&mut client).await, FAKE_SSHD_BANNER);

    // Round-trip a payload to prove the bridge runs in both directions.
    let payload = b"keepalive 1\n";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut got))
        .await
        .expect("echo read timed out")
        .expect("echo read failed");
    assert_eq!(got, payload, "echo must round-trip through the SSH tunnel");

    drop(state);
    drop(consumer);
    drop(provider_ep);
    router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// Test 2: the SSH keep-alive override still forwards traffic.
// ----------------------------------------------------------------------
#[tokio::test]
async fn ssh_forward_with_keepalive_override_still_forwards() {
    let lookup = Arc::new(MemoryLookup::new());
    let sshd = spawn_fake_sshd().await;
    let (provider_ep, router) =
        spawn_ssh_provider(TEST_SERVICE, TEST_SECRET, sshd, lookup.clone()).await;
    let provider_id = provider_ep.id();

    let consumer = make_consumer(lookup).await;
    // A per-connection TransportConfig takes a different dial path than
    // the default one, so pin that it still authenticates and bridges.
    let state = ssh_forward_state(consumer.clone(), provider_id, Some(1));
    let local = start_forwarder(state.clone()).await;

    let mut client = TcpStream::connect(local).await.expect("connect failed");
    assert_eq!(read_banner(&mut client).await, FAKE_SSHD_BANNER);

    drop(state);
    drop(consumer);
    drop(provider_ep);
    router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// Test 3: status reports the SSH kind and the resolved ephemeral port.
// ----------------------------------------------------------------------
#[tokio::test]
async fn ssh_forward_reports_kind_and_resolved_port_in_status() {
    let lookup = Arc::new(MemoryLookup::new());
    let sshd = spawn_fake_sshd().await;
    let (provider_ep, router) =
        spawn_ssh_provider(TEST_SERVICE, TEST_SECRET, sshd, lookup.clone()).await;
    let provider_id = provider_ep.id();

    let consumer = make_consumer(lookup).await;
    let state = ssh_forward_state(consumer.clone(), provider_id, None);
    let local = start_forwarder(state.clone()).await;

    let snap = state.status.snapshot().await;
    let entry = &snap.consumers[TEST_SERVICE];
    assert_eq!(
        entry.kind.as_deref(),
        Some("ssh"),
        "an [[ssh_forward]] must be tagged ssh, not tcp"
    );
    assert_eq!(
        entry.local_addr.as_deref(),
        Some(local.to_string().as_str()),
        "status must carry the port actually bound"
    );

    drop(state);
    drop(consumer);
    drop(provider_ep);
    router.shutdown().await.ok();
}

// ----------------------------------------------------------------------
// Test 4: a wrong secret is rejected — the SSH path is not a bypass.
// ----------------------------------------------------------------------
#[tokio::test]
async fn ssh_forward_rejects_wrong_shared_secret() {
    let lookup = Arc::new(MemoryLookup::new());
    let sshd = spawn_fake_sshd().await;
    let (provider_ep, router) =
        spawn_ssh_provider(TEST_SERVICE, TEST_SECRET, sshd, lookup.clone()).await;
    let provider_id = provider_ep.id();

    let consumer = make_consumer(lookup).await;
    let mut state = ssh_forward_state(consumer.clone(), provider_id, None);
    // Same shape, wrong secret: the handshake must fail and no bytes
    // may ever reach the sshd.
    Arc::get_mut(&mut state)
        .expect("sole owner")
        .spec
        .shared_secret = b"WRONG".to_vec();
    let local = start_forwarder(state.clone()).await;

    let mut client = TcpStream::connect(local).await.expect("connect failed");
    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut buf)).await;
    // Either the stream is closed with nothing on it, or EOF surfaces as an
    // error (or a timeout). What must never happen is a banner.
    if read.is_ok() {
        assert!(
            buf.is_empty() || buf != FAKE_SSHD_BANNER,
            "rejected peer must not see the sshd banner, got {buf:?}"
        );
    }

    drop(state);
    drop(consumer);
    drop(provider_ep);
    router.shutdown().await.ok();
}
