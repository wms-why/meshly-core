//! Public HTTP ingress: `https://{uuid}.{base_domain}/…` → QUIC tunnel → provider.
//!
//! This is the only part of the server a **visitor** talks to. It is
//! deliberately separate from the relay: visitors have no group token, no
//! HMAC secret and no meshly client. Their only credential is the uuid in
//! the Host header.
//!
//! # Per request
//!
//! 1. **Host** is parsed strictly: exactly one `Host` header, origin-form
//!    request line, no `CONNECT`, lowercase, port ignored, and the leftmost
//!    label must be a canonical public uuid under `{base_domain}`.
//! 2. The uuid is resolved through [`ServerState::lookup_public`]. Unknown
//!    → 404; anything that goes wrong on the provider side → 502. Error
//!    bodies are fixed strings and never mention a service name or NodeID.
//! 3. The server dials the provider on `meshly-core/<service>`, runs
//!    [`meshly_core_common::handshake::relay_open_handshake`] (it writes the
//!    `AuthRelay` frame first and waits for `AuthOk`), and only then hands the
//!    bi-stream over. The provider only accepts this from the NodeID configured
//!    as its `server_node_id`, and only when its service carries a `uuid`.
//! 4. The bi-stream is handed to `hyper::client::conn::http1::handshake`:
//!    the tunnel *is* an HTTP/1.1 connection. Method, URI, headers and body
//!    stream are forwarded, and the response status/headers/body stream
//!    come back the same way. Nothing is buffered or cached.
//!
//! # What v1 does not do
//!
//! - **No connection reuse.** Every visitor request opens one tunnel and
//!   sends `Connection: close`, so the provider's HTTP/1.1 loop terminates
//!   when the response ends. A pool would need a per-uuid tunnel cache plus
//!   invalidation on provider reconnect; out of scope.
//! - **No `Upgrade` / WebSocket.** Requests carrying `Upgrade` are answered
//!   with 501. Ordinary requests are unaffected.
//! - **No bandwidth throttling.** `[[publish]].bytes_per_sec` is parsed and
//!   validated, but the body is streamed straight through; capping it would
//!   require wrapping both body streams (`common::tunnel::copy_throttled`
//!   works on `AsyncRead`, which is what the hyper body abstraction hides).
//! - **No dynamic allow-list.** Any group member may publish its own
//!   service (that decision lives in `control.rs`, not here).
//!
//! # Limits and trust
//!
//! - **Origin authentication comes first.** With
//!   `[http].require_client_cert = true` the TLS listener demands a client
//!   certificate that chains to the Cloudflare Origin Pull CA (Authenticated
//!   Origin Pulls), so a connection that did not come from Cloudflare fails
//!   during the handshake. Such a connection is *edge authenticated*, and its
//!   `CF-Connecting-IP` is believed.
//! - **Proxy CIDRs are the other trust source.** Without mTLS,
//!   `CF-Connecting-IP` is
//!   only believed when the TCP peer is inside `[http].trusted_proxy_cidrs`
//!   (default: empty), which is what a plaintext listener behind a trusted
//!   front proxy needs — e.g. Caddy on loopback with
//!   `trusted_proxy_cidrs = ["127.0.0.1/32", "::1/128"]`. Anyone else gets
//!   their connection address recorded, so a direct client cannot spoof a
//!   fresh identity per request.
//! - **A trusted proxy's `X-Forwarded-Proto` wins.** Either source above makes
//!   the peer trusted, and a trusted peer already terminated the visitor's
//!   TLS: when it sends `x-forwarded-proto` that value is forwarded unchanged
//!   (a plaintext loopback hop must not report `http` to a backend that is
//!   really served over `https`). Untrusted peers get the header overwritten
//!   with this listener's own scheme.
//! - **No exemptions.** There is deliberately no "allow loopback" or "allow
//!   this IP" bypass for mTLS: a direct origin connection must fail.
//! - **Rate/concurrency:** 60-request burst per source IP refilling at
//!   10/s, 1024 global in-flight requests, `[[publish]].max_conns` per uuid.
//!   Waiting on the per-IP bucket (`lock().await`) rather than rejecting on a
//!   lock race means an ordinary browser page load is not spuriously 429'd.
//! - **Timeouts:** 15 s to send request headers, `[http].max_request_secs`
//!   (default 300) for the whole request, and `[[publish]].idle_timeout_secs`
//!   (default 120) as a **body idle** timeout — no new frame for that long
//!   aborts the stream and releases the permits.
//! - **Request body:** at most 100 MiB (Cloudflare Free's limit), enforced
//!   from `Content-Length` and frame-by-frame for chunked bodies (413).
//! - **Bookkeeping:** per-IP buckets and per-uuid semaphores are swept every
//!   5 minutes (idle buckets after 10), with hard caps of 100k IPs and 10k
//!   uuids so a rotating source cannot grow memory without bound.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame as BodyFrame, Incoming, SizeHint};
use hyper::header::{
    ALLOW, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue,
    IF_NONE_MATCH, UPGRADE,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use iroh::EndpointId;
use iroh::endpoint::Connection;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::policy::PolicyEngine;
use crate::pool::{PooledStream, ProviderConnPool};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use meshly_core_common::config::{HttpConfig, PublishPolicyConfig};
use meshly_core_common::discovery::{WELL_KNOWN_CONTROL_PATH, etag_matches};
use meshly_core_common::handshake::{HandshakeError, relay_open_handshake};
use meshly_core_common::io::BodyDeadlines;
use meshly_core_common::net::IpCidr;
use meshly_core_common::policy::DenyReason;
use meshly_core_common::tunnel::BiStream;
use meshly_core_common::uuid::validate_public_uuid;

use crate::audit::{AuditLog, DenialEntry};
use crate::discovery::DiscoveryPayload;
use crate::registry::{PublishedEndpoint, ServerState};

/// Boxed body error: `hyper::Error`, `io::Error` and everything else the
/// body pipeline can produce, erased so one response type covers them all.
type BoxError = Box<dyn std::error::Error + Send + Sync>;
type RespBody = BoxBody<Bytes, BoxError>;

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Time a visitor gets to send a complete request head (and, on a kept-alive
/// connection, to start the next one). A slowloris that dribbles headers is
/// cut off here rather than pinning a task forever.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Default **body idle timeout** when `[[publish]]` does not set
/// `idle_timeout_secs`: abort the response stream after this long without a
/// frame. This is the meaning of `idle_timeout_secs` — not a response-head
/// deadline.
const DEFAULT_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Largest request body forwarded. Aligned with Cloudflare Free's upload
/// limit. Enforced up front from `Content-Length` and, for chunked bodies,
/// frame-by-frame by [`RequestBody`].
const MAX_REQUEST_BODY_BYTES: u64 = 100 * 1024 * 1024;

/// Per-IP buckets untouched for this long are swept.
const IP_BUCKET_IDLE_TTL: Duration = Duration::from_secs(10 * 60);
/// Sweep cadence for the per-IP and per-uuid maps.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Hard caps. A rotating or spoofed source cannot grow the maps past these;
/// at the cap, new entries are refused fail-closed with an audit event.
const MAX_TRACKED_IPS: usize = 100_000;
const MAX_TRACKED_UUIDS: usize = 10_000;
/// Bounded concurrent TCP connections accepted by the listener. Separate from
/// the per-request global permit: accept must never spawn unbounded tasks.
const MAX_ACCEPT_CONNS: usize = 2048;

/// QUIC dial and `AuthRelay` handshake budget, aligned with the client's
/// `handshake::dial_backend` timeout. A dead provider must fail the visitor
/// fast instead of leaving curl hanging.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(5);

/// Global cap on concurrent in-flight requests. Independent of the
/// per-uuid limits, so one endpoint cannot starve the others.
const GLOBAL_MAX_CONNS: usize = 1024;

/// Per-source-IP request budget: tokens, and tokens added per second.
/// Comfortably above what a browser needs for one page, low enough that a
/// script cannot hammer the ingress.
const PER_IP_BURST: f64 = 60.0;
const PER_IP_REFILL_PER_SEC: f64 = 10.0;

struct LivePublishPolicy {
    max_conns: usize,
    idle_timeout: Duration,
}

/// Per-UUID in-flight permit. Decrementing on drop means a live policy change
/// (lowering `max_conns`) is observed by the very next request without
/// rebuilding a semaphore.
struct UuidPermit {
    counter: Arc<AtomicUsize>,
}

impl Drop for UuidPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UuidLimitError {
    Limit,
    TableFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpDecision {
    Allowed,
    RateLimited,
    TableFull,
}

struct Limits {
    global: Arc<Semaphore>,
    /// Bounded TCP connection slots; held by the accept loop task.
    accept: Arc<Semaphore>,
    /// Live policy, read per request so a `PolicyEngine::replace` or
    /// `set_publish_allowlist` immediately changes the per-uuid ceiling and
    /// body idle timeout. Never frozen at startup.
    policy: Arc<PolicyEngine>,
    per_uuid: DashMap<String, Arc<AtomicUsize>>,
    per_ip: DashMap<IpAddr, Arc<Mutex<TokenBucket>>>,
    /// Number of entries inserted into `per_uuid`, including an in-progress
    /// insertion reservation, so the hard cap holds under races.
    tracked_uuids: AtomicUsize,
    /// Unix seconds of the last "IP table at hard cap" warning, so a flood
    /// of new sources cannot turn into a flood of log lines.
    cap_warn_at: AtomicU64,
}

struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new() -> Self {
        Self {
            tokens: PER_IP_BURST,
            last: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * PER_IP_REFILL_PER_SEC).min(PER_IP_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

impl Limits {
    /// Take one token for `ip`, waiting if a concurrent request for the same
    /// IP holds the bucket.
    ///
    /// Waiting (rather than `try_lock` → reject) matters: a browser opens
    /// many connections at once, and rejecting whichever lost the lock race
    /// would 429 an ordinary page load. The bucket itself is the rate limit;
    /// the mutex is only there to serialise its arithmetic.
    async fn allow_ip(&self, ip: IpAddr) -> IpDecision {
        // Copy the Arc out of the map before awaiting: a DashMap guard must
        // not be held across an await point.
        let bucket = match self.per_ip.get(&ip) {
            Some(entry) => entry.value().clone(),
            None => {
                if self.per_ip.len() >= MAX_TRACKED_IPS {
                    // Fail closed for *new* sources without scanning the whole
                    // table on the hot path; the background sweep frees idle
                    // buckets on its own cadence.
                    self.warn_cap_once_per_minute();
                    return IpDecision::TableFull;
                }
                self.per_ip
                    .entry(ip)
                    .or_insert_with(|| Arc::new(Mutex::new(TokenBucket::new())))
                    .value()
                    .clone()
            }
        };
        let mut guard = bucket.lock().await;
        if guard.take() {
            IpDecision::Allowed
        } else {
            IpDecision::RateLimited
        }
    }

    fn warn_cap_once_per_minute(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = self.cap_warn_at.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 60 {
            return;
        }
        if self
            .cap_warn_at
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            warn!(
                tracked_ips = self.per_ip.len(),
                "public ingress: per-IP table at hard cap; refusing new sources"
            );
        }
    }

    /// Resolve the live `[[publish]]` row for `uuid` and clamp it to the
    /// current policy. `publish_allowlist` is updated live by admin bundles.
    fn live_publish_policy(&self, uuid: &str) -> LivePublishPolicy {
        let rows = self.policy.publish_allowlist();
        let row = rows.iter().find(|row| row.uuid.eq_ignore_ascii_case(uuid));
        let local_requested = row.map(|row| row.max_conns).unwrap_or(64);
        let max_conns = self
            .policy
            .effective_publish_max_conns(local_requested)
            .max(1) as usize;
        let idle_timeout = row
            .map(|row| Duration::from_secs(row.idle_timeout_secs.max(1)))
            .unwrap_or(DEFAULT_BODY_IDLE_TIMEOUT);
        LivePublishPolicy {
            max_conns,
            idle_timeout,
        }
    }

    fn reserve_uuid_slot(&self) -> bool {
        let mut current = self.tracked_uuids.load(Ordering::Acquire);
        loop {
            if current >= MAX_TRACKED_UUIDS {
                return false;
            }
            match self.tracked_uuids.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// Acquire one per-uuid in-flight slot, comparing the live counter with
    /// `max_conns`. At the tracking cap a new uuid fails closed: we never
    /// return a fresh unshared counter.
    fn try_acquire_uuid(&self, uuid: &str, max_conns: usize) -> Result<UuidPermit, UuidLimitError> {
        if let Some(entry) = self.per_uuid.get(uuid) {
            let counter = entry.value().clone();
            if !increment_below(&counter, max_conns) {
                return Err(UuidLimitError::Limit);
            }
            drop(entry);
            return Ok(UuidPermit { counter });
        }
        if !self.reserve_uuid_slot() {
            return Err(UuidLimitError::TableFull);
        }
        let fresh = Arc::new(AtomicUsize::new(0));
        let entry = self
            .per_uuid
            .entry(uuid.to_string())
            .or_insert_with(|| fresh.clone());
        let counter = entry.value().clone();
        let inserted = Arc::ptr_eq(&counter, &fresh);
        if !inserted {
            self.tracked_uuids.fetch_sub(1, Ordering::AcqRel);
        }
        if !increment_below(&counter, max_conns) {
            return Err(UuidLimitError::Limit);
        }
        drop(entry);
        Ok(UuidPermit { counter })
    }

    /// Drop entries nothing is using.
    ///
    /// `strong_count == 1` means only the map holds it: an in-flight request
    /// clones the `Arc` (the bucket before locking, the counter via its
    /// permit), so a live entry always counts higher. That is both the
    /// idleness test and the safety check — no timer bookkeeping needed.
    fn sweep(&self) {
        let now = Instant::now();
        self.per_ip.retain(|_, bucket| {
            if Arc::strong_count(bucket) > 1 {
                return true;
            }
            match bucket.try_lock() {
                Ok(guard) => now.duration_since(guard.last) < IP_BUCKET_IDLE_TTL,
                // Locked means in use; `strong_count` should already have
                // caught that, but keeping it is the safe answer.
                Err(_) => true,
            }
        });
        let mut removed = 0usize;
        self.per_uuid.retain(|_, counter| {
            let keep = counter.load(Ordering::Acquire) > 0 || Arc::strong_count(counter) > 1;
            if !keep {
                removed += 1;
            }
            keep
        });
        if removed > 0 {
            self.tracked_uuids.fetch_sub(removed, Ordering::AcqRel);
        }
    }
}

fn increment_below(counter: &AtomicUsize, max_conns: usize) -> bool {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= max_conns {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

// ---------------------------------------------------------------------------
// Ingress
// ---------------------------------------------------------------------------

pub struct HttpIngress {
    state: Arc<ServerState>,
    /// Shared server → provider pool (also attached to `state`), so a public
    /// request reuses the provider connection a relay stream just opened.
    pool: Arc<ProviderConnPool>,
    /// Lowercase base domain; no scheme, port or trailing dot.
    base_domain: String,
    /// `https` when the listener terminates TLS, `http` otherwise. Used for
    /// `X-Forwarded-Proto`.
    scheme: &'static str,
    limits: Arc<Limits>,
    /// Networks whose `CF-Connecting-IP` is believed. Empty (the default)
    /// means no proxy header is trusted.
    trusted_proxies: Vec<IpCidr>,
    /// Whether the TLS listener demands a client certificate. Only for the
    /// startup log and the sanity check below: the *enforcement* is the
    /// `rustls` verifier, so a plaintext ingress can never set this.
    require_client_cert: bool,
    /// Hard per-request wall-clock cap.
    max_request: Duration,
    /// Shared audit log for fail-closed capacity rejections, when wired.
    audit: Option<Arc<AuditLog>>,
    /// The discovery document served on the bare `base_domain`, if enabled.
    ///
    /// Built once at startup (see [`crate::discovery`]): the request path
    /// clones a `Bytes` and an `ETag`, never touching disk.
    discovery: Option<Arc<DiscoveryPayload>>,
}

/// Bind the ingress and serve until `cancel` fires.
///
/// Returns an error only on bind/TLS-load failures; a per-connection error is
/// logged and forgotten, because one bad client must never take the listener
/// down.
///
/// [`IngressOptions`] carries the validated `[http]` section, the per-endpoint
/// limits, the policy engine shared with the control/relay gating points (read
/// per request, so an update applies immediately) and this server's identity.
/// The identity is passed explicitly rather than read off `state`: it is what
/// the discovery document publishes, and the document must describe the process
/// that is actually serving.
pub async fn run(
    state: Arc<ServerState>,
    pool: Arc<ProviderConnPool>,
    options: IngressOptions,
    cancel: CancellationToken,
) -> Result<()> {
    let listen = options.http.listen;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind public ingress {listen}"))?;
    serve(listener, state, pool, options, cancel).await
}

/// Everything the ingress needs besides its listener, the shared registry and
/// the connection pool.
///
/// One struct rather than five positional arguments: the pieces come from
/// different places in startup (config, licence-gated policy, identity), and a
/// swapped pair of `Arc`s would still compile.
pub struct IngressOptions {
    /// `[http]`, already validated.
    pub http: HttpConfig,
    /// `[[publish]]` per-endpoint limits.
    pub policies: Vec<PublishPolicyConfig>,
    /// The policy engine shared with the control and relay gating points.
    pub policy: Arc<PolicyEngine>,
    /// This server's identity: what the discovery document publishes.
    pub node_id: EndpointId,
}

/// [`run`] on an already-bound listener: the caller owns the port.
///
/// Split so a test (or a supervisor that pre-binds) can learn the address from
/// `local_addr()` and still get the production accept loop.
pub async fn serve(
    listener: TcpListener,
    state: Arc<ServerState>,
    pool: Arc<ProviderConnPool>,
    options: IngressOptions,
    cancel: CancellationToken,
) -> Result<()> {
    let IngressOptions {
        http: cfg,
        // Kept for embedder compatibility; the live rows now come from
        // `PolicyEngine::publish_allowlist()` on every request.
        policies: _,
        policy,
        node_id,
    } = options;
    let tls = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert), Some(key)) => {
            if cfg.require_client_cert {
                // Built-in Cloudflare AOP CA unless the operator supplied a
                // bundle. Either way the verifier is mandatory, so a
                // certificate-less connection dies in the handshake.
                let roots = match &cfg.client_ca_pem {
                    Some(path) => crate::tls::load_client_roots(path)
                        .with_context(|| format!("load [http].client_ca_pem {}", path.display()))?,
                    None => crate::tls::builtin_client_roots()
                        .context("load the built-in Cloudflare Origin Pull CA")?,
                };
                Some(
                    crate::tls::load_tls_with_client_auth(cert, key, roots)
                        .context("load public ingress TLS (client cert required)")?,
                )
            } else {
                Some(crate::tls::load_tls(cert, key).context("load public ingress TLS")?)
            }
        }
        (None, None) => None,
        // `validate_server` already rejects half-configured TLS; keep a
        // runtime guard so a hand-built config cannot silently fall back to
        // plaintext on a port meant for 443.
        _ => anyhow::bail!("[http].tls_cert and [http].tls_key must be set together"),
    };
    // A client certificate is a TLS feature; asking for one on a plaintext
    // listener means the config was assembled in code, not parsed from TOML.
    if cfg.require_client_cert && tls.is_none() {
        anyhow::bail!("[http].require_client_cert requires [http].tls_cert and [http].tls_key");
    }
    let require_client_cert = cfg.require_client_cert;

    let base_domain = cfg.base_domain.to_ascii_lowercase();
    let audit = state.audit();
    let limits = Arc::new(build_limits(policy));
    let trusted_proxies = cfg.trusted_proxies();
    // One document, built once: `[http].discovery = false` means the apex
    // answers 404 like any other non-tunnel host.
    let discovery = if cfg.discovery {
        Some(crate::discovery::payload_for(&cfg, &node_id)?)
    } else {
        None
    };
    if let Some(payload) = &discovery {
        info!(
            source = payload.source().label(),
            etag = payload.etag(),
            bytes = payload.body().len(),
            well_known = WELL_KNOWN_CONTROL_PATH,
            "public ingress: control-plane discovery enabled on the apex domain"
        );
    } else {
        info!("public ingress: [http].discovery = false; the apex domain serves 404");
    }
    if require_client_cert {
        info!(
            client_ca = cfg.client_ca_label(),
            "public ingress: a verified client certificate is required on every connection"
        );
    } else if trusted_proxies.is_empty() {
        info!("public ingress: no trusted proxy networks; CF-Connecting-IP ignored");
    } else {
        info!(
            trusted_proxies = trusted_proxies.len(),
            "public ingress: CF-Connecting-IP trusted only from [http].trusted_proxy_cidrs"
        );
    }
    let ingress = Arc::new(HttpIngress {
        state,
        pool,
        base_domain: base_domain.clone(),
        scheme: if tls.is_some() { "https" } else { "http" },
        limits,
        trusted_proxies,
        require_client_cert,
        max_request: cfg.max_request(),
        audit,
        discovery,
    });

    let local = listener.local_addr().unwrap_or(cfg.listen);
    info!(
        listen = %local,
        base_domain = %base_domain,
        tls = tls.is_some(),
        client_cert = if require_client_cert { "required" } else { "off" },
        client_ca = cfg.client_ca_label(),
        "public HTTP ingress listening"
    );

    let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The first tick is immediate; harmless, and it keeps the select simple.
    loop {
        let accepted = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = sweep.tick() => {
                ingress.limits.sweep();
                continue;
            }
            r = listener.accept() => r,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                warn!(err = %e, "public ingress accept failed");
                continue;
            }
        };
        let Some(conn_permit) = ingress.limits.accept.clone().try_acquire_owned().ok() else {
            warn!(
                source_ip = %peer.ip(),
                reason = "connection_limit",
                "public ingress: connection limit reached; refusing accept"
            );
            if let Some(audit) = &ingress.audit {
                audit.record_denial(
                    DenialEntry::new("http_denied", DenyReason::QuotaExceeded)
                        .detail("connection limit reached"),
                );
            }
            drop(stream);
            continue;
        };
        let ingress = ingress.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _conn_permit = conn_permit;
            if let Err(e) = ingress.serve_conn(stream, peer, tls).await {
                debug!(source_ip = %peer.ip(), err = %e, "public ingress connection ended");
            }
        });
    }

    info!("public HTTP ingress stopped");
    Ok(())
}

fn build_limits(policy: Arc<PolicyEngine>) -> Limits {
    Limits {
        global: Arc::new(Semaphore::new(GLOBAL_MAX_CONNS)),
        accept: Arc::new(Semaphore::new(MAX_ACCEPT_CONNS)),
        policy,
        per_uuid: DashMap::new(),
        per_ip: DashMap::new(),
        tracked_uuids: AtomicUsize::new(0),
        cap_warn_at: AtomicU64::new(0),
    }
}

impl HttpIngress {
    async fn serve_conn(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Result<()> {
        let _ = stream.set_nodelay(true);
        match tls {
            Some(cfg) => {
                let accepted = tokio::time::timeout(
                    Duration::from_secs(10),
                    TlsAcceptor::from(cfg).accept(stream),
                )
                .await
                .context("TLS handshake timed out")?
                .context("TLS handshake failed")?;
                // The handshake only completes with a certificate when the
                // configured verifier accepted it (it is mandatory, so a
                // missing or untrusted certificate aborts here, before any
                // HTTP bytes are read). Presence therefore means "verified by
                // our client CA", i.e. the request really came through the
                // edge.
                let edge_authenticated = accepted
                    .get_ref()
                    .1
                    .peer_certificates()
                    .is_some_and(|certs| !certs.is_empty());
                // Unreachable with a mandatory verifier; a guard rather than
                // a bypass, so a TLS config built without client auth can
                // never be mistaken for an authenticated edge.
                if self.require_client_cert && !edge_authenticated {
                    anyhow::bail!(
                        "public ingress: client certificate required but the handshake reported none"
                    );
                }
                self.serve_http(accepted, peer, edge_authenticated).await
            }
            // A plaintext listener has no way to authenticate its edge.
            None => self.serve_http(stream, peer, false).await,
        }
    }

    async fn serve_http<I>(
        self: Arc<Self>,
        raw: I,
        peer: SocketAddr,
        edge_authenticated: bool,
    ) -> Result<()>
    where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let io = TokioIo::new(raw);
        let ingress = self.clone();
        let service = service_fn(move |req: Request<Incoming>| {
            let ingress = ingress.clone();
            async move { Ok::<_, Infallible>(ingress.handle(req, peer, edge_authenticated).await) }
        });
        let conn = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT)
            .keep_alive(true)
            .serve_connection(io, service);
        conn.await.context("HTTP/1.1 connection failed")
    }

    /// One request. Always returns a response: the visitor never sees a
    /// dropped connection because a provider was slow.
    async fn handle(
        self: Arc<Self>,
        req: Request<Incoming>,
        peer: SocketAddr,
        edge_authenticated: bool,
    ) -> Response<RespBody> {
        let started = Instant::now();
        let peer_ip = peer.ip();
        let trusted_proxy = is_trusted_proxy(&self.trusted_proxies, peer_ip, edge_authenticated);
        let source_ip = resolve_source_ip(
            req.headers(),
            peer_ip,
            &self.trusted_proxies,
            edge_authenticated,
        );

        // Per-IP budget first: it is the cheapest gate and does not depend
        // on the request being well formed.
        match self.limits.allow_ip(source_ip).await {
            IpDecision::Allowed => {}
            IpDecision::RateLimited => {
                warn!(source_ip = %source_ip, "public ingress: per-IP rate limit hit");
                return fixed_error(StatusCode::TOO_MANY_REQUESTS);
            }
            IpDecision::TableFull => {
                warn!(
                    source_ip = %source_ip,
                    reason = "ip_table_full",
                    "public ingress: per-IP table at hard cap; refusing new source"
                );
                if let Some(audit) = &self.audit {
                    audit.record_denial(
                        DenialEntry::new("http_denied", DenyReason::QuotaExceeded)
                            .detail("per-IP table full"),
                    );
                }
                return fixed_error(StatusCode::TOO_MANY_REQUESTS);
            }
        }

        // Global concurrency. `try_acquire` keeps the handler non-blocking:
        // a visitor that cannot be served immediately is rejected instead of
        // queued until a timeout it cannot see.
        let global_permit = match self.limits.global.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(source_ip = %source_ip, "public ingress: global concurrency limit hit");
                return fixed_error(StatusCode::SERVICE_UNAVAILABLE);
            }
        };

        // The bare base domain is the control plane's discovery endpoint, not a
        // uuid route. Handled before [`Self::route`] so an apex request cannot
        // be reported as an unknown uuid (400): the apex exists, and saying so
        // is the point of the document.
        if let Some(response) = self.apex_response(&req) {
            return response;
        }

        let route = match self.route(&req) {
            Ok(r) => r,
            Err(status) => {
                debug!(source_ip = %source_ip, %status, "public ingress: rejected request");
                return fixed_error(status);
            }
        };
        let uuid_prefix = meshly_core_common::uuid::redact_public_uuid(&route.uuid);

        if content_length(&req) > MAX_REQUEST_BODY_BYTES {
            warn!(
                source_ip = %source_ip, uuid_prefix = %uuid_prefix,
                request_bytes = content_length(&req),
                "public ingress: request body over the {} MiB limit",
                MAX_REQUEST_BODY_BYTES / (1024 * 1024)
            );
            return fixed_error(StatusCode::PAYLOAD_TOO_LARGE);
        }

        // Per-uuid concurrency from the live policy row. The permit travels
        // with the response body so it is held for as long as bytes can still
        // be streamed; a full tracking table fails closed (503).
        let live_policy = self.limits.live_publish_policy(&route.uuid);
        let uuid_permit = match self
            .limits
            .try_acquire_uuid(&route.uuid, live_policy.max_conns)
        {
            Ok(permit) => permit,
            Err(UuidLimitError::Limit) => {
                warn!(
                    source_ip = %source_ip, uuid_prefix = %uuid_prefix,
                    "public ingress: per-endpoint concurrency limit hit"
                );
                return fixed_error(StatusCode::SERVICE_UNAVAILABLE);
            }
            Err(UuidLimitError::TableFull) => {
                warn!(
                    source_ip = %source_ip, uuid_prefix = %uuid_prefix,
                    reason = "uuid_table_full",
                    "public ingress: per-UUID table at hard cap; refusing request"
                );
                if let Some(audit) = &self.audit {
                    audit.record_denial(
                        DenialEntry::new("http_denied", DenyReason::QuotaExceeded)
                            .uuid(&route.uuid)
                            .detail("per-UUID table full"),
                    );
                }
                return fixed_error(StatusCode::SERVICE_UNAVAILABLE);
            }
        };

        // `idle_timeout_secs` is a *body idle* timeout, read from the live
        // policy above. The total cap comes from `[http].max_request_secs`;
        // both are enforced by `RequestBody` and `ForwardBody`.
        let idle = live_policy.idle_timeout;

        let audit = Audit {
            source_ip,
            uuid_prefix,
            service: route.endpoint.service.clone(),
            started,
            status: StatusCode::OK,
            // Filled in by `RequestBody` as the upload is forwarded; the
            // `Content-Length` above is only used for the up-front limit
            // check, never counted twice.
            request_bytes: Arc::new(AtomicU64::new(0)),
        };

        // No outer `timeout` here: `forward` bounds the response-head wait,
        // and `ForwardBody` bounds the stream. Wrapping the whole future
        // would drop `conn_task` without aborting it, leaking a task per
        // timed-out request.
        let guard = RequestGuard {
            global: global_permit,
            uuid: uuid_permit,
            audit,
        };
        self.forward(req, &route, guard, idle, trusted_proxy).await
    }

    /// Handle a request addressed to the bare `base_domain`.
    ///
    /// `None` means "not the apex", and the uuid path continues untouched.
    /// On the apex the only resource is the discovery document: every other
    /// path is a 404 (the apex has no tunnel routes and must not look like a
    /// bad host), and any method other than `GET`/`HEAD` on the document is a
    /// 405 with `Allow`.
    fn apex_response(&self, req: &Request<Incoming>) -> Option<Response<RespBody>> {
        let host = single_host(req.headers()).ok()?;
        if !is_apex_host(host, &self.base_domain) {
            return None;
        }
        Some(self.serve_apex(req))
    }

    fn serve_apex(&self, req: &Request<Incoming>) -> Response<RespBody> {
        // The same request shapes the uuid path refuses: a proxy-form request
        // line, `CONNECT`, or an upgrade must not reach anything here either.
        if req.method() == Method::CONNECT
            || req.uri().scheme().is_some()
            || req.uri().authority().is_some()
            || req.headers().contains_key(UPGRADE)
        {
            return fixed_error(StatusCode::BAD_REQUEST);
        }
        // Path first: a wrong path stays 404 even with a wrong method, so the
        // response does not advertise that a document lives here.
        let Some(payload) = &self.discovery else {
            return fixed_error(StatusCode::NOT_FOUND);
        };
        if req.uri().path() != WELL_KNOWN_CONTROL_PATH {
            return fixed_error(StatusCode::NOT_FOUND);
        }
        let head_only = match *req.method() {
            Method::GET => false,
            Method::HEAD => true,
            _ => return method_not_allowed(),
        };
        let if_none_match = req
            .headers()
            .get(IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok());
        if etag_matches(if_none_match, payload.etag()) {
            return not_modified(payload);
        }
        discovery_response(payload, head_only)
    }

    /// Parse the Host header and resolve it to a published endpoint.
    fn route(&self, req: &Request<Incoming>) -> Result<Route, StatusCode> {
        if req.method() == Method::CONNECT {
            return Err(StatusCode::BAD_REQUEST);
        }
        // absolute-form (`GET http://host/path HTTP/1.1`) gives hyper a URI
        // with an authority; a proxy request must not reach a provider.
        if req.uri().scheme().is_some() || req.uri().authority().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        if req.headers().contains_key(UPGRADE) {
            // v1 does not forward upgrades; see module docs.
            return Err(StatusCode::NOT_IMPLEMENTED);
        }
        let host = single_host(req.headers())?;
        let uuid = uuid_from_host(host, &self.base_domain).ok_or(StatusCode::BAD_REQUEST)?;
        let endpoint = self
            .state
            .lookup_public(&uuid)
            .ok_or(StatusCode::NOT_FOUND)?;
        // Revoked legacy tokens or provider nodes apply to already-published
        // endpoints too, not only to new sessions/relays.
        if self.state.is_group_credential_revoked(&endpoint.group_id)
            || self.state.is_node_revoked(endpoint.provider_id)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        // A provider session carrying a verified entitlement must still hold
        // a live token: revocation or expiry applies to already-published
        // endpoints immediately, not only to new publishes/relays.
        if let Some(auth) = self
            .state
            .session_auth(&endpoint.group_id, endpoint.provider_id)
        {
            let policy = &self.limits.policy;
            let skew = policy.auth_config().clock_skew_secs;
            if self.state.is_token_revoked(auth.jti.as_str())
                || policy.now_secs() > auth.expires_at.saturating_add(skew)
            {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(Route {
            uuid,
            host: host.to_string(),
            endpoint,
        })
    }

    async fn forward(
        self: Arc<Self>,
        req: Request<Incoming>,
        route: &Route,
        guard: RequestGuard,
        idle: Duration,
        trusted_proxy: bool,
    ) -> Response<RespBody> {
        let RequestGuard {
            global: global_permit,
            uuid: uuid_permit,
            audit,
        } = guard;
        let source_ip = audit.source_ip;
        let provider = route.endpoint.provider_id;
        let service = route.endpoint.service.clone();

        let tunnel = match self.open_tunnel(provider, &service).await {
            Ok(t) => t,
            Err(e) => {
                warn!(
                    source_ip = %audit.source_ip, uuid_prefix = %audit.uuid_prefix,
                    err = %e, "public ingress: provider tunnel failed"
                );
                return fixed_error(StatusCode::BAD_GATEWAY);
            }
        };

        // Move the QUIC connection into the task that drives the HTTP/1.1
        // connection: that task owns the response body (`ForwardBody` keeps
        // its handle and aborts it on drop), so the provider connection must
        // outlive `forward()` itself. Dropping it here would tear down a
        // non-pooled tunnel mid-response.
        let ProviderTunnel {
            conn: keepalive,
            send,
            recv,
        } = tunnel;
        let io = TokioIo::new(BiStream::new(recv, send));
        let (mut sender, conn) =
            match tokio::time::timeout(PROVIDER_TIMEOUT, hyper::client::conn::http1::handshake(io))
                .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    warn!(
                        source_ip = %audit.source_ip, uuid_prefix = %audit.uuid_prefix,
                        err = %e, "public ingress: tunnel HTTP handshake failed"
                    );
                    return fixed_error(StatusCode::BAD_GATEWAY);
                }
                Err(_) => {
                    warn!(
                        source_ip = %audit.source_ip, uuid_prefix = %audit.uuid_prefix,
                        "public ingress: tunnel HTTP handshake timed out"
                    );
                    return fixed_error(StatusCode::BAD_GATEWAY);
                }
            };
        let conn_task = tokio::spawn(async move {
            let _keepalive = keepalive;
            let _ = conn.await;
        });

        let (mut parts, body) = req.into_parts();
        rewrite_upstream_headers(
            &mut parts.headers,
            source_ip,
            self.scheme,
            &route.host,
            trusted_proxy,
        );
        // No reuse in v1: ask the provider to close after this response so
        // the tunnel (and the `conn_task` that owns it) ends with the body.
        parts
            .headers
            .insert(CONNECTION, HeaderValue::from_static("close"));
        parts.version = Version::HTTP_11;
        let remaining = self.max_request.saturating_sub(audit.started.elapsed());
        let body = RequestBody::new(body, audit.request_bytes.clone(), idle, remaining);
        let out_req = Request::from_parts(parts, body);

        let resp = match tokio::time::timeout(remaining, sender.send_request(out_req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                warn!(
                    source_ip = %audit.source_ip, uuid_prefix = %audit.uuid_prefix,
                    err = %e, "public ingress: provider request failed"
                );
                conn_task.abort();
                return fixed_error(StatusCode::BAD_GATEWAY);
            }
            Err(_) => {
                warn!(
                    source_ip = %audit.source_ip, uuid_prefix = %audit.uuid_prefix,
                    "public ingress: provider response timed out"
                );
                conn_task.abort();
                return fixed_error(StatusCode::GATEWAY_TIMEOUT);
            }
        };

        let (mut resp_parts, resp_body) = resp.into_parts();
        strip_hop_by_hop(&mut resp_parts.headers);
        resp_parts.version = Version::HTTP_11;
        let expected = resp_body.size_hint().exact();
        let remaining = self.max_request.saturating_sub(audit.started.elapsed());
        let body = ForwardBody {
            inner: resp_body.map_err(|e| -> BoxError { Box::new(e) }).boxed(),
            audit: Some(audit.finish(resp_parts.status)),
            conn_task: Some(conn_task),
            response_bytes: 0,
            expected,
            saw_error: false,
            deadlines: BodyDeadlines::new(idle, remaining),
            _global: global_permit,
            _uuid: uuid_permit,
        };
        Response::from_parts(resp_parts, BoxBody::new(body))
    }

    /// Dial the provider (or reuse a pooled connection) and run the
    /// `AuthRelay` handshake.
    async fn open_tunnel(&self, provider: EndpointId, service: &str) -> Result<ProviderTunnel> {
        // A provider that advertised `multi-stream` is pooled: one QUIC
        // connection serves every visitor, with one bi-stream per request.
        // Legacy providers keep the one-connection-per-request behaviour.
        let multi_stream = self.state.provider_supports_multi_stream(provider);
        open_relay_tunnel(&self.pool, provider, service, multi_stream).await
    }
}

/// One provider bi-stream that has completed the `AuthRelay` handshake.
///
/// The `Connection` is kept (not just the stream) so a pooled connection stays
/// alive for the whole request: the caller moves it into the task that drives
/// the HTTP/1.1 connection, which outlives the request head and owns the
/// response body.
#[derive(Debug)]
pub struct ProviderTunnel {
    pub conn: Connection,
    pub send: iroh::endpoint::SendStream,
    pub recv: iroh::endpoint::RecvStream,
}

/// Open a provider bi-stream and run the `AuthRelay` handshake on it.
///
/// A pooled connection can be half-open: QUIC `open_bi()` is local once stream
/// credits exist, so a dead connection only fails here, during the handshake.
/// When that happens on a **reused** connection this invalidates it and retries
/// exactly once on a fresh dial. An `AuthErr` is never retried — the provider
/// refused on purpose, and a second connection would be refused the same way —
/// and neither is a failure on a connection that was just dialed.
///
/// Public so the cross-crate suites can drive the retry policy without spinning
/// up the whole TCP/TLS ingress.
pub async fn open_relay_tunnel(
    pool: &ProviderConnPool,
    provider: EndpointId,
    service: &str,
    multi_stream: bool,
) -> Result<ProviderTunnel> {
    let mut stream = pool
        .open_bi(provider, service, multi_stream, PROVIDER_TIMEOUT)
        .await
        .context("provider tunnel")?;
    let mut retried = false;

    loop {
        let PooledStream {
            conn,
            mut send,
            mut recv,
            reused,
        } = stream;

        // First frame: tell the provider this is a server relay, not an HMAC
        // consumer, then wait for its answer under the provider timeout. The
        // exchange itself lives in `common::handshake`, so the frame order can
        // never drift from the provider's half; its `HandshakeError` already
        // names what went wrong (refusal code, timeout, unexpected frame).
        match relay_open_handshake(&mut send, &mut recv, PROVIDER_TIMEOUT).await {
            Ok(()) => return Ok(ProviderTunnel { conn, send, recv }),
            Err(e) => {
                let transport_fault =
                    matches!(e, HandshakeError::Io(_) | HandshakeError::ConnectionLost(_));
                if reused && transport_fault && !retried {
                    warn!(
                        provider = %provider.fmt_short(), service, err = %e,
                        "public ingress: pooled provider connection is dead; invalidating and redialing once"
                    );
                    retried = true;
                    pool.invalidate(provider, service, &conn).await;
                    stream = pool
                        .open_bi(provider, service, multi_stream, PROVIDER_TIMEOUT)
                        .await
                        .context("provider tunnel retry")?;
                    continue;
                }
                return Err(anyhow::Error::new(e).context("provider relay handshake failed"));
            }
        }
    }
}

struct Route {
    uuid: String,
    host: String,
    endpoint: PublishedEndpoint,
}

/// Everything that must travel from `handle` into `forward` and then onto
/// the response body: the two concurrency permits (released only when
/// streaming ends) and the audit record (completed at end of stream).
struct RequestGuard {
    global: OwnedSemaphorePermit,
    uuid: UuidPermit,
    audit: Audit,
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

struct Audit {
    source_ip: IpAddr,
    /// First 8 chars of the uuid — enough to correlate, never enough to
    /// recreate the public address from a log.
    uuid_prefix: String,
    service: String,
    started: Instant,
    status: StatusCode,
    /// Actual request bytes forwarded, counted frame by frame by
    /// [`RequestBody`]. Starts at 0: `Content-Length` is only used for the
    /// up-front size check in `handle`, never added here.
    request_bytes: Arc<AtomicU64>,
}

impl Audit {
    fn finish(mut self, status: StatusCode) -> Audit {
        self.status = status;
        self
    }

    fn log(&self, response_bytes: u64, aborted: bool) {
        info!(
            source_ip = %self.source_ip,
            uuid_prefix = %self.uuid_prefix,
            service = %self.service,
            status = self.status.as_u16(),
            request_bytes = self.request_bytes.load(Ordering::Relaxed),
            response_bytes,
            duration_ms = self.started.elapsed().as_millis() as u64,
            aborted,
            "public ingress request"
        );
    }
}

/// Request body wrapper: forwards the visitor's upload frame by frame,
/// counts the bytes for the audit line, and enforces
/// [`MAX_REQUEST_BODY_BYTES`] for bodies whose size was not declared in a
/// `Content-Length` header (chunked uploads). The total request deadline in
/// `forward` bounds how long the upload may take.
struct RequestBody {
    inner: Incoming,
    remaining: u64,
    counter: Arc<AtomicU64>,
    deadlines: BodyDeadlines,
}

impl RequestBody {
    fn new(inner: Incoming, counter: Arc<AtomicU64>, idle: Duration, total: Duration) -> Self {
        Self {
            inner,
            remaining: MAX_REQUEST_BODY_BYTES,
            counter,
            deadlines: BodyDeadlines::new(idle, total),
        }
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<BodyFrame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.deadlines.poll_total(cx) {
            warn!("public ingress: request exceeded the maximum duration");
            return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request exceeded the maximum duration",
            )) as BoxError)));
        }
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled {
            this.deadlines.reset_idle();
            if let Some(data) = frame.data_ref() {
                let n = data.len() as u64;
                if n > this.remaining {
                    let over = MAX_REQUEST_BODY_BYTES - this.remaining + n;
                    warn!(
                        limit = MAX_REQUEST_BODY_BYTES,
                        received = over,
                        "public ingress: request body over the configured limit"
                    );
                    return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "request body too large",
                    )) as BoxError)));
                }
                this.remaining -= n;
                this.counter.fetch_add(n, Ordering::Relaxed);
            }
        }
        if polled.is_pending() && this.deadlines.poll_idle(cx) {
            warn!("public ingress: request body idle timeout");
            return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request body idle timeout",
            )) as BoxError)));
        }
        match polled {
            Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Box::new(e) as BoxError))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Response body wrapper that counts bytes, enforces the idle/total
/// deadlines, aborts the tunnel when the visitor goes away, and emits the
/// audit line exactly once. It also owns the concurrency permits, so they
/// are released when streaming actually ends — not when the response
/// headers are produced.
struct ForwardBody {
    inner: RespBody,
    audit: Option<Audit>,
    conn_task: Option<tokio::task::JoinHandle<()>>,
    response_bytes: u64,
    /// Body length from `Content-Length`, when the response declared one.
    /// hyper drops a body instead of polling the final `None` once the
    /// declared length is satisfied, so this is how `Drop` can tell a
    /// completed response from a visitor that disconnected mid-stream.
    expected: Option<u64>,
    saw_error: bool,
    /// Response body idle timeout (`[[publish]].idle_timeout_secs`) and
    /// request total deadline (`[http].max_request_secs`).
    deadlines: BodyDeadlines,
    _global: OwnedSemaphorePermit,
    _uuid: UuidPermit,
}

impl Body for ForwardBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<BodyFrame<Bytes>, BoxError>>> {
        let this = self.get_mut();

        // Total wall-clock cap for the request, measured from the moment the
        // ingress accepted it.
        if this.deadlines.poll_total(cx) {
            return this.fail("request exceeded the maximum duration");
        }

        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(data) = frame.data_ref() {
                this.response_bytes = this.response_bytes.saturating_add(data.len() as u64);
            }
            // Any progress (data or trailers) restarts the idle clock.
            this.deadlines.reset_idle();
        }
        if matches!(polled, Poll::Ready(Some(Err(_)))) {
            this.saw_error = true;
        }

        // Nothing new arrived: has the stream been idle too long?
        if polled.is_pending() && this.deadlines.poll_idle(cx) {
            return this.fail("response body idle timeout");
        }

        if matches!(polled, Poll::Ready(None)) {
            if let Some(audit) = this.audit.take() {
                let aborted = this.aborted();
                audit.log(this.response_bytes, aborted);
            }
            if let Some(task) = this.conn_task.take() {
                task.abort();
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl ForwardBody {
    /// A response is "aborted" only when we know the visitor did not get
    /// all of it: a body error, or fewer bytes than the declared length.
    /// Unknown-length streams are reported as complete — we cannot tell.
    fn aborted(&self) -> bool {
        self.saw_error || self.expected.is_some_and(|n| self.response_bytes < n)
    }

    /// Terminate the stream with an error, log the audit line once and
    /// release the tunnel (and, via `Drop`, the permits).
    fn fail(&mut self, reason: &'static str) -> Poll<Option<Result<BodyFrame<Bytes>, BoxError>>> {
        warn!(
            source_ip = %self.audit.as_ref().map(|a| a.source_ip).unwrap_or_else(|| "0.0.0.0".parse().unwrap()),
            uuid_prefix = %self.audit.as_ref().map(|a| a.uuid_prefix.as_str()).unwrap_or("-"),
            reason,
            "public ingress: aborting response body"
        );
        if let Some(audit) = self.audit.take() {
            audit.log(self.response_bytes, true);
        }
        if let Some(task) = self.conn_task.take() {
            task.abort();
        }
        Poll::Ready(Some(Err(
            Box::new(std::io::Error::new(std::io::ErrorKind::TimedOut, reason)) as BoxError,
        )))
    }
}

impl Drop for ForwardBody {
    fn drop(&mut self) {
        if let Some(task) = self.conn_task.take() {
            task.abort();
        }
        if let Some(audit) = self.audit.take() {
            let aborted = self.aborted();
            audit.log(self.response_bytes, aborted);
        }
    }
}

// ---------------------------------------------------------------------------
// Host handling
// ---------------------------------------------------------------------------

/// Exactly one `Host` header, no commas, no whitespace.
fn single_host(headers: &HeaderMap) -> Result<&str, StatusCode> {
    let mut values = headers.get_all(HOST).iter();
    let first = values.next().ok_or(StatusCode::BAD_REQUEST)?;
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host = first.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    let host = host.trim();
    if host.is_empty() || host.contains(char::is_whitespace) || host.contains(',') {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(host)
}

/// `{uuid}.{base_domain}` → uuid.
///
/// Port is ignored (`Host: <uuid>.example.test:8443` is valid on the wire),
/// case is folded, and a trailing dot is rejected rather than normalized:
/// one endpoint must have exactly one spelling.
fn uuid_from_host(host: &str, base_domain: &str) -> Option<String> {
    let bare = strip_port(host)?;
    let lower = bare.to_ascii_lowercase();
    let suffix = format!(".{base_domain}");
    if !lower.ends_with(&suffix) {
        return None;
    }
    let label = &lower[..lower.len() - suffix.len()];
    if label.is_empty() || label.contains('.') {
        return None;
    }
    validate_public_uuid(label).ok()?;
    Some(label.to_string())
}

/// Whether `host` names the bare base domain rather than a uuid under it.
///
/// Same normalisation as [`uuid_from_host`]: port ignored, case folded, a
/// trailing dot rejected (one name, one spelling). `mesh.example.com.` is not
/// the apex here, it is an unknown host — which keeps DNS-canonicalisation
/// quirks from silently changing which route a request takes.
fn is_apex_host(host: &str, base_domain: &str) -> bool {
    strip_port(host).is_some_and(|bare| bare.to_ascii_lowercase() == base_domain)
}

/// Strip a `:port` suffix. IPv6 literals are not valid public hosts (the
/// public name is always `{uuid}.{domain}`), so bracketed forms are rejected.
fn strip_port(host: &str) -> Option<&str> {
    if host.starts_with('[') {
        return None;
    }
    match host.rsplit_once(':') {
        Some((host, port)) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(host)
        }
        None => Some(host),
    }
}

/// Real client address.
///
/// Two sources are believed, in this order:
///
/// 1. **(preferred)** `edge_authenticated` — the connection presented a
///    client certificate that `[http].client_ca_pem` (or the built-in
///    Cloudflare Origin Pull CA) verified. Nothing but the edge can complete
///    that handshake, so `CF-Connecting-IP` is exactly what Cloudflare saw.
/// 2. **(fallback)** the TCP peer is inside an operator-configured
///    `[http].trusted_proxy_cidrs`. That is the pre-mTLS path, kept for a
///    plaintext listener behind a front proxy. The default list is empty, so
///    by default every proxy header is ignored: otherwise anyone who can
///    reach the origin could spoof a fresh address per request, bypass the
///    per-IP token bucket, poison the audit log, and grow the per-IP table.
///
/// Otherwise the peer address is the source. `X-Forwarded-For` / `Forwarded`
/// are always appended to (see `rewrite_upstream_headers`); when neither
/// source is trusted, the value we append — the last element — is the TCP
/// peer, and anything before it is visitor-supplied and unverified.
fn resolve_source_ip(
    headers: &HeaderMap,
    peer: IpAddr,
    trusted: &[IpCidr],
    edge_authenticated: bool,
) -> IpAddr {
    if !is_trusted_proxy(trusted, peer, edge_authenticated) {
        return peer;
    }
    headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer)
}

/// Is the peer on the other side of this connection our own front proxy?
///
/// True when the connection proved itself with a client certificate
/// (`edge_authenticated`), or when its address is inside one of the
/// operator-configured `[http].trusted_proxy_cidrs`. Only then are the
/// `X-Forwarded-*` / `Forwarded` headers it sent believable.
fn is_trusted_proxy(trusted: &[IpCidr], peer: IpAddr, edge_authenticated: bool) -> bool {
    edge_authenticated || trusted.iter().any(|cidr| cidr.contains(peer))
}

fn content_length(req: &Request<Incoming>) -> u64 {
    req.headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Header rewriting
// ---------------------------------------------------------------------------

const HOP_BY_HOP: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
];

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    // RFC 7230 §6.1: `Connection` names additional hop-by-hop headers for
    // this hop. Collect them before removing `Connection` itself; names are
    // case-insensitive and may be split across several `Connection` values.
    let mut dynamic = Vec::new();
    for value in headers.get_all(CONNECTION) {
        let Ok(text) = value.to_str() else { continue };
        for token in text.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(token.to_ascii_lowercase().as_bytes()) {
                dynamic.push(name);
            }
        }
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    headers.remove("upgrade");
    for name in dynamic {
        headers.remove(name);
    }
}

/// All comma-separated tokens from every value of `name`, in wire order.
fn comma_separated_header_tokens(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect()
}

fn set_header(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), v);
    }
}

/// Add the proxy headers a backend needs, leaving `Host` untouched so the
/// backend sees the public address (`{uuid}.{base_domain}`) the visitor used.
///
/// `trusted_proxy` is `is_trusted_proxy` for this connection: a trusted peer
/// terminated the visitor's TLS and its `x-forwarded-proto` describes what the
/// visitor actually used, so that value is kept. An untrusted peer could only
/// be spoofing it, and gets the listener's own scheme instead.
fn rewrite_upstream_headers(
    headers: &mut HeaderMap,
    source_ip: IpAddr,
    scheme: &str,
    public_host: &str,
    trusted_proxy: bool,
) {
    strip_hop_by_hop(headers);

    // X-Forwarded-For: merge every value the upstream sent (header lists may
    // arrive as several lines), then append. The visitor can spoof the prefix;
    // `source_ip` itself comes from `CF-Connecting-IP` or the TCP peer, so a
    // backend that trusts the last entry gets the honest value.
    let mut xff_tokens = comma_separated_header_tokens(headers, "x-forwarded-for");
    xff_tokens.push(source_ip.to_string());
    set_header(headers, "x-forwarded-for", &xff_tokens.join(", "));
    // `x-forwarded-proto`: a trusted proxy is the only party that saw the
    // visitor's TLS, and its own value is the last one in the chain. Take the
    // last token across every line; an untrusted peer could only be spoofing,
    // so it always gets the listener's scheme. A plaintext loopback hop would
    // otherwise rewrite `https` to `http` and break backends that build
    // absolute URLs from this header.
    let proto_tokens = comma_separated_header_tokens(headers, "x-forwarded-proto");
    if trusted_proxy && let Some(last) = proto_tokens.last() {
        set_header(headers, "x-forwarded-proto", last);
    } else {
        set_header(headers, "x-forwarded-proto", scheme);
    }
    set_header(headers, "x-forwarded-host", public_host);

    // RFC 7239 Forwarded. `for` needs brackets+quotes for IPv6.
    let for_node = match source_ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("\"[{v6}]\""),
    };
    let forwarded = match headers.get("forwarded").and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.is_empty() => format!("{existing}, for={for_node}"),
        _ => format!("for={for_node}"),
    };
    set_header(headers, "forwarded", &forwarded);
}

// ---------------------------------------------------------------------------
// Fixed responses
// ---------------------------------------------------------------------------

/// Fixed-text error response. The body always matches the status: no visitor
/// ever sees "bad request" on a 404, and nothing here names a service or a
/// NodeID.
fn fixed_error(status: StatusCode) -> Response<RespBody> {
    let text = match status {
        StatusCode::BAD_REQUEST => "bad request\n",
        StatusCode::FORBIDDEN => "forbidden\n",
        StatusCode::NOT_FOUND => "not found\n",
        StatusCode::METHOD_NOT_ALLOWED => "method not allowed\n",
        StatusCode::NOT_IMPLEMENTED => "not implemented\n",
        StatusCode::PAYLOAD_TOO_LARGE => "payload too large\n",
        StatusCode::TOO_MANY_REQUESTS => "too many requests\n",
        StatusCode::SERVICE_UNAVAILABLE => "service unavailable\n",
        StatusCode::BAD_GATEWAY => "bad gateway\n",
        StatusCode::GATEWAY_TIMEOUT => "gateway timeout\n",
        _ => "error\n",
    };
    simple(status, text)
}

// ---------------------------------------------------------------------------
// Control-plane discovery on the apex domain
// ---------------------------------------------------------------------------

/// How long a proxy or client may reuse the document without revalidating.
///
/// Matches `[http]`'s generated `ttl_secs`; a client that honours the header
/// and one that honours the document agree on when to refresh.
const DISCOVERY_CACHE_CONTROL: &str = "public, max-age=300";

/// `405` with the methods the endpoint does accept.
fn method_not_allowed() -> Response<RespBody> {
    let mut resp = fixed_error(StatusCode::METHOD_NOT_ALLOWED);
    resp.headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
    resp
}

/// `200 OK` with the document (or just its headers, for `HEAD`).
///
/// `Content-Length` is always the full document length, including for `HEAD`:
/// a client uses it to size its read even when it never asks for the body.
fn discovery_response(payload: &DiscoveryPayload, head_only: bool) -> Response<RespBody> {
    let body = if head_only {
        Bytes::new()
    } else {
        payload.body().clone()
    };
    let mut resp = Response::new(
        Full::new(body)
            .map_err(|never| -> BoxError { match never {} })
            .boxed(),
    );
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    set_header(headers, "content-type", "application/json; charset=utf-8");
    set_header(headers, "cache-control", DISCOVERY_CACHE_CONTROL);
    set_header(headers, "etag", payload.etag());
    set_header(headers, "content-length", &payload.body().len().to_string());
    resp
}

/// `304 Not Modified`: the validators only, and no body at all.
fn not_modified(payload: &DiscoveryPayload) -> Response<RespBody> {
    let mut resp = Response::new(
        Full::new(Bytes::new())
            .map_err(|never| -> BoxError { match never {} })
            .boxed(),
    );
    *resp.status_mut() = StatusCode::NOT_MODIFIED;
    let headers = resp.headers_mut();
    set_header(headers, "cache-control", DISCOVERY_CACHE_CONTROL);
    set_header(headers, "etag", payload.etag());
    resp
}

fn simple(status: StatusCode, text: &'static str) -> Response<RespBody> {
    let mut resp = Response::new(
        Full::new(Bytes::from_static(text.as_bytes()))
            .map_err(|never| -> BoxError { match never {} })
            .boxed(),
    );
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "mesh.example.com";
    const UUID: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";

    #[test]
    fn host_parses_the_uuid_label() {
        assert_eq!(
            uuid_from_host(&format!("{UUID}.{BASE}"), BASE).as_deref(),
            Some(UUID)
        );
    }

    #[test]
    fn host_is_case_insensitive_and_ignores_port() {
        let upper = format!("{UUID}.{}", BASE.to_uppercase());
        assert_eq!(uuid_from_host(&upper, BASE).as_deref(), Some(UUID));
        assert_eq!(
            uuid_from_host(&format!("{UUID}.{BASE}:8443"), BASE).as_deref(),
            Some(UUID)
        );
    }

    #[test]
    fn host_rejects_other_domains_and_extra_labels() {
        for host in [
            format!("{UUID}.evil.test"),
            format!("{UUID}.{BASE}.evil.test"),
            format!("evil.{BASE}"),
            format!("a.{UUID}.{BASE}"),
            BASE.to_string(),
            format!("{UUID}.{BASE}."),
        ] {
            assert!(
                uuid_from_host(&host, BASE).is_none(),
                "{host:?} should be rejected"
            );
        }
    }

    #[test]
    fn host_rejects_bad_uuid_shapes() {
        for label in [
            "not-a-uuid",
            "3f2a1c9e7b4d4a109c2e6f8b1d3a5c70",
            "3f2a1c9e-7b4d-1a10-9c2e-6f8b1d3a5c70",
            "",
        ] {
            let host = format!("{label}.{BASE}");
            assert!(uuid_from_host(&host, BASE).is_none(), "{host:?}");
        }
    }

    #[test]
    fn strip_port_handles_bad_suffixes() {
        assert_eq!(strip_port("a.test:443"), Some("a.test"));
        assert_eq!(strip_port("a.test"), Some("a.test"));
        assert_eq!(strip_port("a.test:"), None);
        assert_eq!(strip_port("a.test:https"), None);
        assert_eq!(strip_port("[::1]:443"), None);
    }

    #[test]
    fn single_host_requires_exactly_one_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(single_host(&headers), Err(StatusCode::BAD_REQUEST));
        headers.insert(HOST, HeaderValue::from_static("a.test"));
        assert_eq!(single_host(&headers), Ok("a.test"));
        headers.append(HOST, HeaderValue::from_static("b.test"));
        assert_eq!(single_host(&headers), Err(StatusCode::BAD_REQUEST));
    }

    #[test]
    fn forward_headers_are_added_and_host_is_preserved() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("public.example"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        rewrite_upstream_headers(
            &mut headers,
            "198.51.100.7".parse().unwrap(),
            "https",
            "public.example",
            false,
        );
        assert_eq!(headers[HOST], "public.example");
        assert_eq!(headers["x-forwarded-for"], "203.0.113.9, 198.51.100.7");
        assert_eq!(headers["x-forwarded-proto"], "https");
        assert_eq!(headers["x-forwarded-host"], "public.example");
        assert_eq!(headers["forwarded"], "for=198.51.100.7");
    }

    #[test]
    fn hop_by_hop_headers_are_stripped() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("x-custom", HeaderValue::from_static("ok"));
        strip_hop_by_hop(&mut headers);
        assert!(headers.get(CONNECTION).is_none());
        assert!(headers.get("keep-alive").is_none());
        assert_eq!(headers["x-custom"], "ok");
    }

    #[test]
    fn connection_listed_headers_are_stripped_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.append(
            CONNECTION,
            HeaderValue::from_static("keep-alive, X-Foo, x-bar"),
        );
        headers.append(CONNECTION, HeaderValue::from_static("X-Baz"));
        headers.insert("x-foo", HeaderValue::from_static("drop me"));
        headers.insert("x-bar", HeaderValue::from_static("drop me too"));
        headers.insert("x-baz", HeaderValue::from_static("drop me as well"));
        headers.insert("x-keep", HeaderValue::from_static("ok"));
        strip_hop_by_hop(&mut headers);
        assert!(headers.get(CONNECTION).is_none());
        assert!(headers.get("x-foo").is_none());
        assert!(headers.get("x-bar").is_none());
        assert!(headers.get("x-baz").is_none());
        assert_eq!(headers["x-keep"], "ok");
    }

    #[test]
    fn multi_valued_forwarded_headers_are_merged() {
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.6"));
        headers.append("x-forwarded-proto", HeaderValue::from_static("http"));
        headers.append(
            "x-forwarded-proto",
            HeaderValue::from_static("https, http"),
        );
        rewrite_upstream_headers(
            &mut headers,
            "192.0.2.40".parse().unwrap(),
            "http",
            "public.example",
            true,
        );
        assert_eq!(headers.get_all("x-forwarded-for").iter().count(), 1);
        assert_eq!(
            headers["x-forwarded-for"],
            "203.0.113.9, 198.51.100.6, 192.0.2.40"
        );
        assert_eq!(headers.get_all("x-forwarded-proto").iter().count(), 1);
        assert_eq!(
            headers["x-forwarded-proto"], "http",
            "a trusted proxy's last proto token wins"
        );
    }

    #[test]
    fn multi_valued_forwarded_proto_from_untrusted_peer_is_replaced() {
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.append("x-forwarded-proto", HeaderValue::from_static("https"));
        rewrite_upstream_headers(
            &mut headers,
            "192.0.2.40".parse().unwrap(),
            "http",
            "public.example",
            false,
        );
        assert_eq!(headers.get_all("x-forwarded-proto").iter().count(), 1);
        assert_eq!(headers["x-forwarded-proto"], "http");
    }

    #[test]
    fn ipv6_forwarded_value_is_quoted_and_bracketed() {
        let mut headers = HeaderMap::new();
        rewrite_upstream_headers(
            &mut headers,
            "2001:db8::1".parse().unwrap(),
            "http",
            "h.example",
            false,
        );
        assert_eq!(headers["forwarded"], "for=\"[2001:db8::1]\"");
        assert_eq!(headers["x-forwarded-proto"], "http");
    }

    /// hop 2 is plaintext on loopback, so the listener's own scheme is `http`
    /// while the visitor used `https`. A trusted proxy (mTLS edge, or loopback
    /// in `trusted_proxy_cidrs`) already said `https`: keep it.
    #[test]
    fn a_trusted_proxy_keeps_its_x_forwarded_proto() {
        let mut headers = hdrs(&[("x-forwarded-proto", "https")]);
        rewrite_upstream_headers(
            &mut headers,
            "198.51.100.7".parse().unwrap(),
            "http",
            "public.example",
            true,
        );
        assert_eq!(headers["x-forwarded-proto"], "https");
    }

    /// Without a trusted proxy the header is visitor-supplied and must not
    /// survive: the listener's own scheme replaces it.
    #[test]
    fn an_untrusted_peer_cannot_set_x_forwarded_proto() {
        let mut headers = hdrs(&[("x-forwarded-proto", "https")]);
        rewrite_upstream_headers(
            &mut headers,
            "198.51.100.7".parse().unwrap(),
            "http",
            "public.example",
            false,
        );
        assert_eq!(headers["x-forwarded-proto"], "http");
    }

    /// A trusted proxy that sent no proto header gets the listener's scheme;
    /// trusting the peer does not mean inventing a value.
    #[test]
    fn a_trusted_proxy_without_a_proto_header_falls_back_to_the_listener_scheme() {
        for value in ["", "   "] {
            let mut headers = hdrs(&[("x-forwarded-proto", value)]);
            rewrite_upstream_headers(
                &mut headers,
                "198.51.100.7".parse().unwrap(),
                "http",
                "public.example",
                true,
            );
            assert_eq!(headers["x-forwarded-proto"], "http");
        }
        let mut empty = HeaderMap::new();
        rewrite_upstream_headers(
            &mut empty,
            "198.51.100.7".parse().unwrap(),
            "http",
            "public.example",
            true,
        );
        assert_eq!(empty["x-forwarded-proto"], "http");
    }

    /// The two trust sources are the same predicate for both the source IP and
    /// the forwarded proto: loopback in `trusted_proxy_cidrs`, or a verified
    /// client certificate.
    #[test]
    fn is_trusted_proxy_matches_both_trust_sources() {
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let remote: IpAddr = "198.51.100.7".parse().unwrap();
        let loopback_cidrs = [IpCidr::parse("127.0.0.1/32").unwrap()];
        assert!(is_trusted_proxy(&loopback_cidrs, loopback, false));
        assert!(!is_trusted_proxy(&loopback_cidrs, remote, false));
        assert!(is_trusted_proxy(&[], remote, true));
        assert!(!is_trusted_proxy(&[], remote, false));
    }

    #[test]
    fn per_ip_bucket_refills_over_time() {
        let mut b = TokenBucket::new();
        // Burn the burst.
        for _ in 0..PER_IP_BURST as usize {
            assert!(b.take());
        }
        assert!(!b.take());
        // Pretend a second passed: the refill is rate * 1s.
        b.last = Instant::now() - Duration::from_secs(1);
        let allowed = b.take();
        assert!(allowed, "one second of refill should admit one request");
    }

    // -- B1: trusted-proxy handling ---------------------------------------

    fn hdrs(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_static(k),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn cf_connecting_ip_is_ignored_from_an_untrusted_peer() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let headers = hdrs(&[("cf-connecting-ip", "198.51.100.7")]);
        // Default: no trusted networks, no client certificate.
        assert_eq!(resolve_source_ip(&headers, peer, &[], false), peer);
        // A network that does not contain the peer is equally untrusted.
        let not_matching = [IpCidr::parse("10.0.0.0/8").unwrap()];
        assert_eq!(
            resolve_source_ip(&headers, peer, &not_matching, false),
            peer
        );
    }

    #[test]
    fn cf_connecting_ip_is_used_from_a_trusted_peer() {
        let peer: IpAddr = "173.245.50.3".parse().unwrap();
        let trusted = [IpCidr::parse("173.245.48.0/20").unwrap()];
        let headers = hdrs(&[("cf-connecting-ip", "198.51.100.7")]);
        assert_eq!(
            resolve_source_ip(&headers, peer, &trusted, false),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    /// The four combinations of `edge_authenticated` x "peer is a trusted
    /// proxy". Only mTLS and a trusted peer may believe `CF-Connecting-IP`;
    /// everything else records the TCP peer.
    #[test]
    fn source_ip_matrix_over_edge_auth_and_trusted_proxies() {
        let cf: IpAddr = "198.51.100.7".parse().unwrap();
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let trusted = [IpCidr::parse("203.0.113.0/24").unwrap()];
        let untrusted = [IpCidr::parse("10.0.0.0/8").unwrap()];
        let headers = hdrs(&[("cf-connecting-ip", "198.51.100.7")]);

        // mTLS + any cidr config -> the header is believed.
        assert_eq!(resolve_source_ip(&headers, peer, &trusted, true), cf);
        assert_eq!(resolve_source_ip(&headers, peer, &untrusted, true), cf);
        assert_eq!(resolve_source_ip(&headers, peer, &[], true), cf);

        // No mTLS + peer inside a trusted cidr -> the header is believed.
        assert_eq!(resolve_source_ip(&headers, peer, &trusted, false), cf);

        // No mTLS + peer outside every cidr (or no list) -> the peer wins.
        assert_eq!(resolve_source_ip(&headers, peer, &untrusted, false), peer);
        assert_eq!(resolve_source_ip(&headers, peer, &[], false), peer);

        // mTLS with a missing / garbage header falls back to the peer, never
        // to a header-derived value.
        assert_eq!(resolve_source_ip(&HeaderMap::new(), peer, &[], true), peer);
        let bad = hdrs(&[("cf-connecting-ip", "not-an-ip")]);
        assert_eq!(resolve_source_ip(&bad, peer, &[], true), peer);
    }

    #[test]
    fn trusted_peer_with_a_garbage_cf_header_falls_back_to_the_peer() {
        let peer: IpAddr = "173.245.50.3".parse().unwrap();
        let trusted = [IpCidr::parse("173.245.48.0/20").unwrap()];
        for bad in ["not-an-ip", "", "1.2.3.4:5678"] {
            let headers = hdrs(&[("cf-connecting-ip", bad)]);
            assert_eq!(resolve_source_ip(&headers, peer, &trusted, false), peer);
            // Same for a verified edge: a malformed header is never parsed
            // into a source address.
            assert_eq!(resolve_source_ip(&headers, peer, &trusted, true), peer);
        }
        // Missing header likewise.
        assert_eq!(
            resolve_source_ip(&HeaderMap::new(), peer, &trusted, false),
            peer
        );
    }

    // -- B5: error text matches the status -------------------------------

    #[test]
    fn error_bodies_match_their_status() {
        for (status, expected) in [
            (StatusCode::BAD_REQUEST, "bad request\n"),
            (StatusCode::NOT_FOUND, "not found\n"),
            (StatusCode::NOT_IMPLEMENTED, "not implemented\n"),
            (StatusCode::PAYLOAD_TOO_LARGE, "payload too large\n"),
            (StatusCode::TOO_MANY_REQUESTS, "too many requests\n"),
            (StatusCode::SERVICE_UNAVAILABLE, "service unavailable\n"),
            (StatusCode::BAD_GATEWAY, "bad gateway\n"),
            (StatusCode::GATEWAY_TIMEOUT, "gateway timeout\n"),
        ] {
            let resp = fixed_error(status);
            assert_eq!(resp.status(), status);
            let body = resp.into_body();
            let bytes = futures::executor::block_on(async {
                use http_body_util::BodyExt;
                body.collect().await.unwrap().to_bytes()
            });
            assert_eq!(std::str::from_utf8(&bytes).unwrap(), expected);
        }
    }

    // -- B3: concurrent requests from one IP are not spuriously rejected --

    fn engine_with_row(uuid: &str, max_conns: u32, idle_timeout_secs: u64) -> Arc<PolicyEngine> {
        let engine = crate::policy::PolicyEngine::default_free();
        engine.set_publish_allowlist(vec![PublishPolicyConfig {
            uuid: uuid.to_string(),
            provider: None,
            max_conns,
            bytes_per_sec: 0,
            idle_timeout_secs,
        }]);
        engine
    }

    #[tokio::test]
    async fn a_burst_from_one_ip_is_admitted_concurrently() {
        let limits = Arc::new(build_limits(crate::policy::PolicyEngine::default_free()));
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..(PER_IP_BURST as usize) {
            let limits = limits.clone();
            tasks.spawn(async move { limits.allow_ip(ip).await });
        }
        let mut granted = 0usize;
        while let Some(result) = tasks.join_next().await {
            if result.unwrap() == IpDecision::Allowed {
                granted += 1;
            }
        }
        assert_eq!(
            granted, PER_IP_BURST as usize,
            "every request inside the burst must be admitted, even concurrently"
        );
        assert_eq!(
            limits.allow_ip(ip).await,
            IpDecision::RateLimited,
            "the burst must still be exhausted afterwards"
        );
    }

    // -- B2: idle entries are swept, active ones survive ------------------

    #[tokio::test]
    async fn sweep_drops_idle_buckets_and_uuid_counters() {
        let limits = build_limits(crate::policy::PolicyEngine::default_free());
        let idle_ip: IpAddr = "198.51.100.1".parse().unwrap();
        let active_ip: IpAddr = "198.51.100.2".parse().unwrap();
        assert_eq!(limits.allow_ip(idle_ip).await, IpDecision::Allowed);
        assert_eq!(limits.allow_ip(active_ip).await, IpDecision::Allowed);

        // Age the idle bucket past the TTL.
        {
            let bucket = limits.per_ip.get(&idle_ip).unwrap().value().clone();
            let mut guard = bucket.lock().await;
            guard.last = Instant::now() - IP_BUCKET_IDLE_TTL - Duration::from_secs(1);
        }
        // An in-flight request holds a clone of the active bucket.
        let active = limits.per_ip.get(&active_ip).unwrap().value().clone();

        limits.sweep();
        assert!(!limits.per_ip.contains_key(&idle_ip));
        assert!(limits.per_ip.contains_key(&active_ip));
        drop(active);

        // Once nothing holds it and it is fresh, it stays.
        limits.sweep();
        assert!(limits.per_ip.contains_key(&active_ip));

        // Counters use the same rule: a held permit keeps the entry.
        let permit = limits.try_acquire_uuid(UUID, 4).unwrap();
        limits.sweep();
        assert_eq!(limits.per_uuid.len(), 1);
        assert_eq!(limits.tracked_uuids.load(Ordering::Acquire), 1);
        drop(permit);
        limits.sweep();
        assert!(limits.per_uuid.is_empty());
        assert_eq!(limits.tracked_uuids.load(Ordering::Acquire), 0);
    }

    // -- S1-02: a full per-IP table fails closed without a hot-path scan --

    #[tokio::test]
    async fn full_ip_table_refuses_without_scanning_the_table() {
        let limits = build_limits(crate::policy::PolicyEngine::default_free());
        let expired_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let now = Instant::now();
        let expired = TokenBucket {
            tokens: 1.0,
            last: now - IP_BUCKET_IDLE_TTL - Duration::from_secs(1),
        };
        limits
            .per_ip
            .insert(expired_ip, Arc::new(Mutex::new(expired)));
        for i in 2..=(MAX_TRACKED_IPS as u32) {
            let ip: IpAddr = std::net::Ipv4Addr::from(i).into();
            limits
                .per_ip
                .insert(ip, Arc::new(Mutex::new(TokenBucket::new())));
        }
        assert_eq!(limits.per_ip.len(), MAX_TRACKED_IPS);
        let new_ip: IpAddr = "203.0.113.200".parse().unwrap();
        assert_eq!(limits.allow_ip(new_ip).await, IpDecision::TableFull);
        // The hot path must not have run the expired sweep.
        assert!(limits.per_ip.contains_key(&expired_ip));
        limits.sweep();
        assert!(!limits.per_ip.contains_key(&expired_ip));
        assert_eq!(limits.allow_ip(new_ip).await, IpDecision::Allowed);
    }

    // -- S1-03: live per-UUID policy and fail-closed tracking cap --------

    #[test]
    fn live_policy_row_is_keyed_by_lowercase_uuid() {
        let engine = engine_with_row(&UUID.to_ascii_uppercase(), 3, 30);
        let limits = build_limits(engine);
        let live = limits.live_publish_policy(UUID);
        assert_eq!(live.max_conns, 3);
        assert_eq!(live.idle_timeout, Duration::from_secs(30));
        // An endpoint without a row uses the default 64, unclamped here.
        let defaulted = limits.live_publish_policy("9b1c4d2e-5f3a-4b21-8c7d-1e2f3a4b5c6d");
        assert_eq!(defaulted.max_conns, 64);
        assert_eq!(defaulted.idle_timeout, DEFAULT_BODY_IDLE_TIMEOUT);
    }

    #[test]
    fn live_policy_max_conns_cap_clamps_rows_and_the_default() {
        let mut document = meshly_core_common::policy::Policy::default_free();
        document.quotas.publish_max_conns = Some(4);
        let policy = crate::policy::PolicyEngine::from_local(document);
        policy.set_publish_allowlist(vec![PublishPolicyConfig {
            uuid: UUID.to_string(),
            provider: None,
            max_conns: 32,
            bytes_per_sec: 0,
            idle_timeout_secs: 30,
        }]);
        let limits = build_limits(policy.clone());
        // A configured row is clamped by the policy ceiling.
        assert_eq!(limits.live_publish_policy(UUID).max_conns, 4);
        // An endpoint without a row uses the 64 default, also clamped.
        assert_eq!(
            limits
                .live_publish_policy("9b1c4d2e-5f3a-4b21-8c7d-1e2f3a4b5c6d")
                .max_conns,
            4
        );
        // Four permits are admitted; the fifth is refused.
        let mut permits = Vec::new();
        for _ in 0..4 {
            permits.push(limits.try_acquire_uuid(UUID, 4).unwrap());
        }
        assert_eq!(
            limits.try_acquire_uuid(UUID, 4).err(),
            Some(UuidLimitError::Limit)
        );

        // A live policy update is observed by the next request.
        let mut relaxed = meshly_core_common::policy::Policy::default_free();
        relaxed.quotas.publish_max_conns = Some(12);
        policy.replace(relaxed);
        assert_eq!(
            limits
                .live_publish_policy("11111111-2222-4333-8444-555555555555")
                .max_conns,
            12
        );
    }

    #[test]
    fn tightening_and_relaxing_the_live_allowlist_applies_to_existing_uuid() {
        let engine = engine_with_row(UUID, 4, 30);
        let limits = build_limits(engine.clone());
        let p1 = limits.try_acquire_uuid(UUID, 4).unwrap();
        let p2 = limits.try_acquire_uuid(UUID, 4).unwrap();
        assert_eq!(limits.live_publish_policy(UUID).max_conns, 4);

        // Admin bundle tightens max_conns to 1 and idle timeout to 5s.
        engine.set_publish_allowlist(vec![PublishPolicyConfig {
            uuid: UUID.to_string(),
            provider: None,
            max_conns: 1,
            bytes_per_sec: 0,
            idle_timeout_secs: 5,
        }]);
        let live = limits.live_publish_policy(UUID);
        assert_eq!(live.max_conns, 1);
        assert_eq!(live.idle_timeout, Duration::from_secs(5));
        // Two are already in flight; the live limit refuses the next one now.
        assert_eq!(
            limits.try_acquire_uuid(UUID, live.max_conns).err(),
            Some(UuidLimitError::Limit)
        );
        drop((p1, p2));

        // Relaxing again admits new requests immediately.
        engine.set_publish_allowlist(vec![PublishPolicyConfig {
            uuid: UUID.to_string(),
            provider: None,
            max_conns: 3,
            bytes_per_sec: 0,
            idle_timeout_secs: 7,
        }]);
        let live = limits.live_publish_policy(UUID);
        assert_eq!(live.max_conns, 3);
        assert_eq!(live.idle_timeout, Duration::from_secs(7));
        let p3 = limits.try_acquire_uuid(UUID, live.max_conns).unwrap();
        drop(p3);
    }

    #[test]
    fn per_uuid_tracking_cap_fails_closed() {
        let limits = build_limits(crate::policy::PolicyEngine::default_free());
        let mut permits = Vec::with_capacity(MAX_TRACKED_UUIDS);
        for i in 0..MAX_TRACKED_UUIDS {
            permits.push(
                limits
                    .try_acquire_uuid(&format!("uuid-{i}"), 4)
                    .expect("below the cap"),
            );
        }
        assert_eq!(
            limits.try_acquire_uuid("one-too-many", 4).err(),
            Some(UuidLimitError::TableFull),
            "at the cap a new uuid must fail closed, never get a private counter"
        );
        drop(permits);
        limits.sweep();
        assert_eq!(limits.per_uuid.len(), 0);
        assert_eq!(limits.tracked_uuids.load(Ordering::Acquire), 0);
    }

    // -- B4: body idle and total deadlines -------------------------------

    struct NeverBody;

    impl Body for NeverBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<Option<Result<BodyFrame<Bytes>, BoxError>>> {
            Poll::Pending
        }
    }

    async fn body_with_deadlines(idle: Duration, total: Duration) -> ForwardBody {
        let sem = Arc::new(Semaphore::new(1));
        ForwardBody {
            inner: BoxBody::new(NeverBody),
            audit: None,
            conn_task: None,
            response_bytes: 0,
            expected: None,
            saw_error: false,
            deadlines: BodyDeadlines::new(idle, total),
            _global: sem.clone().acquire_owned().await.unwrap(),
            _uuid: UuidPermit {
                counter: Arc::new(AtomicUsize::new(1)),
            },
        }
    }

    async fn poll_once(body: &mut ForwardBody) -> Poll<Option<Result<BodyFrame<Bytes>, BoxError>>> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *body).poll_frame(cx))).await
    }

    #[tokio::test(start_paused = true)]
    async fn idle_body_is_aborted_after_the_idle_timeout() {
        let mut body = body_with_deadlines(Duration::from_secs(5), Duration::from_secs(60)).await;
        // Still inside the idle window.
        assert!(poll_once(&mut body).await.is_pending());
        tokio::time::advance(Duration::from_secs(6)).await;
        match poll_once(&mut body).await {
            Poll::Ready(Some(Err(_))) => {}
            other => panic!("expected an idle-timeout error, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn body_is_aborted_at_the_total_deadline_even_if_active() {
        // A long idle window cannot save a stream past the total cap.
        let mut body = body_with_deadlines(Duration::from_secs(600), Duration::from_secs(10)).await;
        tokio::time::advance(Duration::from_secs(11)).await;
        match poll_once(&mut body).await {
            Poll::Ready(Some(Err(_))) => {}
            other => panic!("expected a total-deadline error, got {other:?}"),
        }
    }
}
