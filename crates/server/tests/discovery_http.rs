//! `GET /.well-known/meshly-control.json` on the apex domain.
//!
//! Drives the real ingress (`meshly_core_server::http::serve`) over a real
//! loopback socket with a hand-rolled HTTP/1.1 client: the point is the wire,
//! not the handler function, so headers, `HEAD`, `304` and the error shapes are
//! asserted exactly as a client or a reverse proxy would see them.
//!
//! The apex must stay a *discovery* host and nothing else: `{uuid}.{base}`
//! remains the tunnel, an unknown host stays 400, and `[http].discovery =
//! false` turns the document off without turning the apex into something else.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::Endpoint;
use iroh::endpoint::presets;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use meshly_core_server::server_config::{GroupsPolicyConfig, HttpConfig, ServerConfig};
use meshly_core_proto::discovery::{DiscoveryDocument, WELL_KNOWN_CONTROL_PATH};
use meshly_core_server::http;
use meshly_core_server::policy::PolicyEngine;
use meshly_core_server::pool::ProviderConnPool;
use meshly_core_server::registry::ServerState;

const BASE: &str = "mesh.example.test";
const UNKNOWN_UUID_HOST: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";

/// One running ingress, cancelled on drop of [`Ingress::shutdown`].
struct Ingress {
    addr: SocketAddr,
    node_id: iroh::EndpointId,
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

fn http_config(discovery: bool, listen: SocketAddr) -> HttpConfig {
    // Parsed from TOML on purpose: the config layer is what an operator
    // actually writes, and a field rename must fail here rather than in
    // production.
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
discovery = {discovery}
region = "eu"
public_addrs = ["203.0.113.7:11204"]
"#
    ))
    .expect("valid test config")
    .http
    .expect("[http] present")
}

async fn start(discovery: bool) -> Ingress {
    let endpoint = Endpoint::builder(presets::N0).bind().await.unwrap();
    let node_id = endpoint.id();
    let state = ServerState::new(&[], &GroupsPolicyConfig::default(), &[]);
    let pool = Arc::new(ProviderConnPool::new(endpoint.clone()));
    let cfg = http_config(discovery, "127.0.0.1:0".parse().unwrap());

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
            policy: PolicyEngine::default_free(),
            node_id,
        },
        cancel.clone(),
    ));
    Ingress {
        addr,
        node_id,
        endpoint,
        cancel,
        task,
    }
}

/// A parsed HTTP/1.1 response: status, lowercased headers, raw body.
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

/// Send one request and read the whole response.
///
/// Deliberately minimal: origin-form request line, one `Host`, `Connection:
/// close`, then read to EOF. That is exactly what the assertions need and it
/// keeps a second HTTP client out of the dev-dependencies.
async fn request(
    addr: SocketAddr,
    method: &str,
    host: Option<&str>,
    path: &str,
    extra: &[(&str, &str)],
) -> Reply {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(host) = host {
        request.push_str(&format!("Host: {host}\r\n"));
    }
    request.push_str("Connection: close\r\n");
    for (name, value) in extra {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    parse_reply(&raw)
}

fn parse_reply(raw: &[u8]) -> Reply {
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
async fn the_apex_serves_a_valid_discovery_document() {
    let ingress = start(true).await;
    let reply = request(
        ingress.addr,
        "GET",
        Some(BASE),
        WELL_KNOWN_CONTROL_PATH,
        &[],
    )
    .await;

    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(
        reply.header("content-type"),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(reply.header("cache-control"), Some("public, max-age=300"));
    let etag = reply.header("etag").expect("etag");
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
    assert_eq!(
        reply.header("content-length"),
        Some(reply.body.len().to_string().as_str())
    );

    let document = DiscoveryDocument::from_slice(&reply.body).expect("v1 document");
    assert_eq!(document.default_server_id, "primary");
    assert_eq!(document.servers.len(), 1);
    let entry = &document.servers[0];
    assert_eq!(
        entry.node_id,
        meshly_core_proto::canonical_node_id(&ingress.node_id),
        "the document names this server's identity"
    );
    assert_eq!(entry.public_base_domain.as_deref(), Some(BASE));
    assert_eq!(entry.region.as_deref(), Some("eu"));
    assert_eq!(entry.addrs.len(), 1, "[http].public_addrs is published");

    ingress.shutdown().await;
}

#[tokio::test]
async fn head_returns_the_headers_and_no_body() {
    let ingress = start(true).await;
    let get = request(
        ingress.addr,
        "GET",
        Some(BASE),
        WELL_KNOWN_CONTROL_PATH,
        &[],
    )
    .await;
    let head = request(
        ingress.addr,
        "HEAD",
        Some(BASE),
        WELL_KNOWN_CONTROL_PATH,
        &[],
    )
    .await;

    assert_eq!(head.status, 200);
    assert!(head.body.is_empty(), "HEAD must not carry a body");
    // Same validators as the GET, including the length a client would read.
    assert_eq!(head.header("etag"), get.header("etag"));
    assert_eq!(head.header("cache-control"), get.header("cache-control"));
    assert_eq!(
        head.header("content-length"),
        Some(get.body.len().to_string().as_str())
    );
    ingress.shutdown().await;
}

#[tokio::test]
async fn if_none_match_revalidates_with_304() {
    let ingress = start(true).await;
    let first = request(
        ingress.addr,
        "GET",
        Some(BASE),
        WELL_KNOWN_CONTROL_PATH,
        &[],
    )
    .await;
    let etag = first.header("etag").expect("etag").to_string();

    let again = request(
        ingress.addr,
        "GET",
        Some(BASE),
        WELL_KNOWN_CONTROL_PATH,
        &[("If-None-Match", &etag)],
    )
    .await;
    assert_eq!(again.status, 304);
    assert!(again.body.is_empty(), "304 must not carry a body");
    assert_eq!(again.header("etag"), Some(etag.as_str()));
    assert_eq!(again.header("cache-control"), Some("public, max-age=300"));

    // A stale tag gets the document again.
    let stale = request(
        ingress.addr,
        "GET",
        Some(BASE),
        WELL_KNOWN_CONTROL_PATH,
        &[("If-None-Match", "\"0\"")],
    )
    .await;
    assert_eq!(stale.status, 200);
    assert!(!stale.body.is_empty());

    ingress.shutdown().await;
}

#[tokio::test]
async fn the_host_is_normalised_before_the_apex_check() {
    let ingress = start(true).await;
    // Case and port are part of the wire form, not part of the name.
    let reply = request(
        ingress.addr,
        "GET",
        Some("MESH.Example.Test:8443"),
        WELL_KNOWN_CONTROL_PATH,
        &[],
    )
    .await;
    assert_eq!(reply.status, 200, "Host is folded and stripped of its port");
    ingress.shutdown().await;
}

#[tokio::test]
async fn other_paths_and_methods_on_the_apex_are_refused() {
    let ingress = start(true).await;

    let wrong_path = request(ingress.addr, "GET", Some(BASE), "/", &[]).await;
    assert_eq!(wrong_path.status, 404);
    assert_eq!(wrong_path.text(), "not found\n");

    let deeper = request(ingress.addr, "GET", Some(BASE), "/admin/v1/snapshot", &[]).await;
    assert_eq!(deeper.status, 404, "the apex has no other routes");

    let post = request(
        ingress.addr,
        "POST",
        Some(BASE),
        WELL_KNOWN_CONTROL_PATH,
        &[("Content-Length", "0")],
    )
    .await;
    assert_eq!(post.status, 405);
    assert_eq!(post.header("allow"), Some("GET, HEAD"));

    // A wrong path with a wrong method is still 404: the apex must not
    // advertise that a document lives here.
    let post_elsewhere = request(
        ingress.addr,
        "POST",
        Some(BASE),
        "/nothing-here",
        &[("Content-Length", "0")],
    )
    .await;
    assert_eq!(post_elsewhere.status, 404);

    ingress.shutdown().await;
}

#[tokio::test]
async fn every_other_host_keeps_its_old_behaviour() {
    let ingress = start(true).await;

    // An unknown uuid under the base domain: 404 (the tunnel is unchanged).
    let unknown_uuid = request(
        ingress.addr,
        "GET",
        Some(&format!("{UNKNOWN_UUID_HOST}.{BASE}")),
        "/",
        &[],
    )
    .await;
    // Identical body to the apex 404 on purpose: the response must not reveal
    // whether an unknown uuid exists or the host was not a tunnel host at all.
    assert_eq!(unknown_uuid.status, 404);
    assert_eq!(unknown_uuid.text(), "not found\n");

    // A host that is not under the base domain at all: 400, as before.
    let foreign = request(ingress.addr, "GET", Some("example.com"), "/", &[]).await;
    assert_eq!(foreign.status, 400);

    // No Host header: 400, as before.
    let no_host = request(ingress.addr, "GET", None, "/", &[]).await;
    assert_eq!(no_host.status, 400);

    ingress.shutdown().await;
}

#[tokio::test]
async fn discovery_can_be_turned_off() {
    let ingress = start(false).await;
    let reply = request(
        ingress.addr,
        "GET",
        Some(BASE),
        WELL_KNOWN_CONTROL_PATH,
        &[],
    )
    .await;
    // Same shape as any other apex path: no hint that a document could exist.
    assert_eq!(reply.status, 404);
    assert_eq!(reply.text(), "not found\n");
    ingress.shutdown().await;
}
