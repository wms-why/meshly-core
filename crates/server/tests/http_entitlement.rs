//! Public HTTP ingress must stop serving an endpoint whose provider session's
//! entitlement token is revoked or expired, even though the endpoint was
//! published while the token was valid.
//!
//! Drives the real ingress (`meshly_core_server::http::serve`) over a real
//! loopback socket with a minimal HTTP/1.1 client.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::Endpoint;
use iroh::endpoint::presets;
use meshly_core_common::config::{GroupsPolicyConfig, HttpConfig, ServerConfig};
use meshly_core_server::http;
use meshly_core_server::policy::{PolicyEngine, SessionAuth};
use meshly_core_server::pool::ProviderConnPool;
use meshly_core_server::registry::ServerState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const BASE: &str = "mesh.example.test";
const SCOPE: &str = "g1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SCOPE_B: &str = "g1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const UUID_REVOKED: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
const UUID_EXPIRED: &str = "9b1c4d2e-5f3a-4b21-8c7d-1e2f3a4b5c6d";
const UUID_SCOPE_REVOKED: &str = "7c3d5e2f-1a4b-4c6d-8e9f-0a1b2c3d4e5f";
const UUID_NODE_REVOKED: &str = "2e4f6a8c-0b1d-4e3f-9a7b-1c2d3e4f5a6b";

struct Ingress {
    addr: SocketAddr,
    endpoint: Endpoint,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Ingress {
    async fn shutdown(self) {
        self.cancel.cancel();
        match tokio::time::timeout(Duration::from_secs(5), self.task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => panic!("ingress stopped with an error: {err:#}"),
            Ok(Err(err)) => panic!("ingress task panicked: {err}"),
            Err(_) => panic!("ingress did not stop within 5s"),
        }
        self.endpoint.close().await;
    }
}

fn http_config(listen: SocketAddr) -> HttpConfig {
    ServerConfig::load_from_str(&format!(
        r#"
[common.logging]
level = "info"

[[group]]
name = "home"
group_token = "test-token"

[http]
base_domain = "{BASE}"
listen = "{listen}"
discovery = false
"#
    ))
    .expect("valid test config")
    .http
    .expect("[http] present")
}

async fn start(state: Arc<ServerState>, policy: Arc<PolicyEngine>) -> Ingress {
    let endpoint = Endpoint::builder(presets::N0).bind().await.unwrap();
    let node_id = endpoint.id();
    let pool = Arc::new(ProviderConnPool::new(endpoint.clone()));
    let cfg = http_config("127.0.0.1:0".parse().unwrap());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let task = tokio::spawn(http::serve(
        listener,
        state,
        pool,
        http::IngressOptions {
            http: cfg,
            policies: Vec::new(),
            policy,
            node_id,
        },
        cancel.clone(),
    ));
    Ingress {
        addr,
        endpoint,
        cancel,
        task,
    }
}

struct Reply {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

async fn request(addr: SocketAddr, host: &str, path: &str) -> Reply {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a complete response head");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = raw[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("numeric status");
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    Reply {
        status,
        headers,
        body,
    }
}

#[tokio::test]
async fn public_ingress_refuses_revoked_and_expired_provider_tokens() {
    let state = ServerState::new(&[], &GroupsPolicyConfig::default(), &[]);
    let policy = PolicyEngine::default_free();
    let now = policy.now_secs();
    let skew = policy.auth_config().clock_skew_secs;

    state.upsert_managed_group(SCOPE, "home").unwrap();

    let revoked_provider = iroh::SecretKey::generate().public();
    let revoked_lease = state
        .accept_session_with_auth(
            SCOPE,
            revoked_provider,
            "revoked".into(),
            policy.session_caps(),
            Some(SessionAuth {
                user_id: "user-1".into(),
                jti: "jti-revoked".into(),
                plan: "pro".into(),
                scopes: policy.session_caps(),
                expires_at: now + 3600,
            }),
            false,
            &policy,
        )
        .unwrap();
    state
        .register_service(
            &revoked_lease.group,
            "revoked",
            revoked_provider,
            Some("tcp"),
            false,
        )
        .unwrap();
    state
        .publish(SCOPE, "revoked", revoked_provider, UUID_REVOKED)
        .unwrap();
    state.revoke_token("jti-revoked", "test revocation", Some(now + 3600));

    let expired_provider = iroh::SecretKey::generate().public();
    let expired_lease = state
        .accept_session_with_auth(
            SCOPE,
            expired_provider,
            "expired".into(),
            policy.session_caps(),
            Some(SessionAuth {
                user_id: "user-2".into(),
                jti: "jti-expired".into(),
                plan: "pro".into(),
                scopes: policy.session_caps(),
                expires_at: now - 3600 - skew - 1,
            }),
            false,
            &policy,
        )
        .unwrap();
    state
        .register_service(
            &expired_lease.group,
            "expired",
            expired_provider,
            Some("tcp"),
            false,
        )
        .unwrap();
    state
        .publish(SCOPE, "expired", expired_provider, UUID_EXPIRED)
        .unwrap();

    let ingress = start(state, policy).await;

    for uuid in [UUID_REVOKED, UUID_EXPIRED] {
        let host = format!("{uuid}.{BASE}");
        let reply = request(ingress.addr, &host, "/").await;
        assert_eq!(reply.status, 403, "{}", reply.text());
        assert_eq!(reply.text(), "forbidden\n");
        assert_eq!(
            reply.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
    }

    ingress.shutdown().await;
}

#[tokio::test]
async fn public_ingress_refuses_revoked_scope_and_revoked_provider_node() {
    let state = ServerState::new(&[], &GroupsPolicyConfig::default(), &[]);
    let policy = PolicyEngine::default_free();
    state.upsert_managed_group(SCOPE, "home").unwrap();
    state.upsert_managed_group(SCOPE_B, "work").unwrap();

    // Session without an entitlement token: only the scope/node revocation
    // gates added to the already-published path can stop these.
    let scope_provider = iroh::SecretKey::generate().public();
    let scope_group = state
        .accept_session(
            SCOPE,
            scope_provider,
            "scope-revoked".into(),
            policy.session_caps(),
            &policy,
        )
        .unwrap();
    state
        .register_service(
            &scope_group,
            "scope-revoked",
            scope_provider,
            Some("tcp"),
            false,
        )
        .unwrap();
    state
        .publish(SCOPE, "scope-revoked", scope_provider, UUID_SCOPE_REVOKED)
        .unwrap();

    let node_provider = iroh::SecretKey::generate().public();
    let node_group = state
        .accept_session(
            SCOPE_B,
            node_provider,
            "node-revoked".into(),
            policy.session_caps(),
            &policy,
        )
        .unwrap();
    state
        .register_service(
            &node_group,
            "node-revoked",
            node_provider,
            Some("tcp"),
            false,
        )
        .unwrap();
    state
        .publish(SCOPE_B, "node-revoked", node_provider, UUID_NODE_REVOKED)
        .unwrap();

    state.revoke_scope(SCOPE, "test");
    state.revoke_node(node_provider, "test", None);

    let ingress = start(state, policy).await;
    for uuid in [UUID_SCOPE_REVOKED, UUID_NODE_REVOKED] {
        let host = format!("{uuid}.{BASE}");
        let reply = request(ingress.addr, &host, "/").await;
        assert_eq!(reply.status, 403, "{}", reply.text());
        assert_eq!(reply.text(), "forbidden\n");
    }
    ingress.shutdown().await;
}
