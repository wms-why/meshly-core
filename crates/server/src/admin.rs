//! The v1 admin control plane: local Unix socket / loopback TCP and the
//! managed-only public HTTPS binding.
//!
//! One router serves six endpoints (`docs/control-protocol.md`). The local
//! binding is Free (`capability admin`) and unauthenticated because it is a
//! `0600` socket or a loopback port. The remote binding is managed-only and
//! requires an Ed25519 signature on every request, a ±300 s timestamp, and a
//! nonce that has not been seen before.
//!
//! Nothing here logs or echoes a full `scope_key`, a signing key, or a stack
//! trace: error responses are fixed JSON objects.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use iroh::EndpointId;
use meshly_core_common::admin::{
    ADMIN_REPLAY_WINDOW_SECS, AdminCommandRequest, AdminPolicyBundle, RevocationKind,
    RevocationRequest, UpsertGroupRequest, now_secs, verify_request_signature,
};
use meshly_core_common::canonical_node_id;
use meshly_core_common::config::HttpConfig;
use meshly_core_common::io::{ReadAbort, timed_read};
use meshly_core_common::policy::{Capability, Decision, DenyReason};
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::audit::{AuditLog, DenialEntry};
use crate::policy::{PolicyEngine, SessionCtx, UsageCheck};
use crate::registry::{GroupKind, ServerState};
use crate::revocations::{self, RevocationStore, StoredRevocation};
use crate::store::{self, PolicyStore};

/// Hard cap on an admin request body (the web sends small JSON documents).
pub const MAX_ADMIN_BODY_BYTES: usize = 1024 * 1024;

/// Per-IP token bucket for the remote binding.
const BUCKET_BURST: f64 = 60.0;
const BUCKET_REFILL_PER_SEC: f64 = 10.0;
/// Hard cap on tracked source IPs (`http.rs` uses the same lesson: never let a
/// flood turn a rate-limit table into an OOM).
const MAX_ADMIN_IPS: usize = 65_536;
/// Hard cap on cached nonces; above this the cache is pruned, and if it is
/// still full the request fails closed.
const MAX_REPLAY_ENTRIES: usize = 100_000;
/// Idle age after which a per-IP bucket is swept.
const BUCKET_IDLE_SECS: u64 = 600;
/// Request-head budget on an admin connection.
pub const ADMIN_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Request-body budget before signature verification; an unauthenticated
/// client must not be able to slow-read the 1 MiB cap forever.
pub const ADMIN_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded concurrent admin connections across all bindings.
pub const MAX_ADMIN_CONNECTIONS: usize = 256;
/// Background sweep cadence for the replay and IP-bucket tables.
pub const ADMIN_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Resolved `[admin]` listener settings.
#[derive(Debug, Clone)]
pub struct AdminListeners {
    pub state_dir: PathBuf,
    pub local_enabled: bool,
    pub local_socket: Option<PathBuf>,
    pub local_listen: Option<SocketAddr>,
    pub remote: Option<SocketAddr>,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub trusted_proxies: Vec<meshly_core_common::net::IpCidr>,
    pub public_key: Option<ed25519_dalek::VerifyingKey>,
}

impl AdminListeners {
    /// Resolve from the config, loading the remote TLS material.
    pub fn resolve(cfg: &meshly_core_common::config::AdminConfig) -> Result<Self> {
        let state_dir = cfg
            .state_dir()
            .context("could not resolve [admin].state_dir")?;
        let tls = match (&cfg.listen, &cfg.tls_cert, &cfg.tls_key) {
            (Some(_), Some(cert), Some(key)) => {
                Some(crate::tls::load_tls(cert, key).context("load admin TLS")?)
            }
            _ => None,
        };
        let public_key = match &cfg.public_key {
            Some(hex) => Some(
                meshly_core_common::admin::parse_verifying_key_hex(hex)
                    .context("[admin].public_key")?,
            ),
            None => None,
        };
        Ok(Self {
            state_dir,
            local_enabled: cfg.local_enabled(),
            local_socket: cfg.local_socket(),
            local_listen: cfg.local_listen,
            remote: cfg.listen,
            tls,
            trusted_proxies: cfg.trusted_proxies(),
            public_key,
        })
    }
}

/// Shared router state.
pub struct AdminServer {
    pub node_id: EndpointId,
    pub state: Arc<ServerState>,
    pub policy: Arc<PolicyEngine>,
    pub audit: Arc<AuditLog>,
    pub store: Arc<PolicyStore>,
    /// Durable, add-only revocation table parallel to the policy store.
    pub revocations: Arc<RevocationStore>,
    pub http: Option<HttpConfig>,
    pub trusted_proxies: Vec<meshly_core_common::net::IpCidr>,
    /// Verifying key for the managed remote binding, when configured.
    pub remote_key: Option<ed25519_dalek::VerifyingKey>,
    /// Public for tooling/tests (the audit surface historically exposed it).
    /// `record_nonce` serialises check-and-insert under `replay_lock`.
    pub replay: DashMap<String, i64>,
    replay_lock: Mutex<()>,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    /// Bounded concurrent connections across the local and remote bindings.
    connections: Arc<Semaphore>,
    /// Serialises check-`rev` → validate → persist → apply. Never held across
    /// an `.await`: `apply_policy` is a synchronous function.
    policy_write_lock: std::sync::Mutex<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceError {
    Replayed,
    CacheFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BucketOutcome {
    Allowed,
    RateLimited,
    TableFull,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl AdminServer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node_id: EndpointId,
        state: Arc<ServerState>,
        policy: Arc<PolicyEngine>,
        audit: Arc<AuditLog>,
        store: Arc<PolicyStore>,
        http: Option<HttpConfig>,
        trusted_proxies: Vec<meshly_core_common::net::IpCidr>,
        remote_key: Option<ed25519_dalek::VerifyingKey>,
    ) -> Arc<Self> {
        let revocations = Arc::new(RevocationStore::new(store.state_dir()));
        Arc::new(Self {
            node_id,
            state,
            policy,
            audit,
            store,
            revocations,
            http,
            trusted_proxies,
            remote_key,
            replay: DashMap::new(),
            replay_lock: Mutex::new(()),
            buckets: Mutex::new(HashMap::new()),
            connections: Arc::new(Semaphore::new(MAX_ADMIN_CONNECTIONS)),
            policy_write_lock: std::sync::Mutex::new(()),
        })
    }

    fn node_id_hex(&self) -> String {
        canonical_node_id(&self.node_id)
    }

    fn try_acquire_connection(&self) -> Option<OwnedSemaphorePermit> {
        match self.connections.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                self.audit.record_denial(
                    DenialEntry::new("admin_denied", DenyReason::QuotaExceeded)
                        .detail("connection limit reached"),
                );
                warn!(
                    limit = MAX_ADMIN_CONNECTIONS,
                    "admin: connection limit reached; refusing connection"
                );
                None
            }
        }
    }

    /// Sweep the admin replay cache and per-IP buckets. Called by the
    /// background task; the request path never scans a full table.
    pub fn sweep_tables(&self) {
        let now_secs_value = now_secs();
        let replay_cutoff = now_secs_value - ADMIN_REPLAY_WINDOW_SECS * 2;
        {
            let _guard = self
                .replay_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.replay.retain(|_, ts| *ts > replay_cutoff);
        }
        let now = Instant::now();
        if let Some(cutoff) = now.checked_sub(Duration::from_secs(BUCKET_IDLE_SECS)) {
            let mut buckets = self
                .buckets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            buckets.retain(|_, bucket| bucket.last >= cutoff);
        }
    }

    // -------------------------------------------------------------------
    // Listeners
    // -------------------------------------------------------------------

    /// Bind the Unix socket (Unix only), set `0600`, and serve.
    #[cfg(unix)]
    pub async fn spawn_local_socket(
        self: Arc<Self>,
        path: PathBuf,
        cancel: CancellationToken,
    ) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create admin socket dir {}", parent.display()))?;
        }
        // A stale socket from a crashed process is not a bind error.
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let listener = tokio::net::UnixListener::bind(&path)
            .with_context(|| format!("bind admin socket {}", path.display()))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod admin socket {}", path.display()))?;
        info!(socket = %path.display(), "admin: local unix socket listening");
        self.serve_unix(listener, cancel, path).await;
        Ok(())
    }

    #[cfg(not(unix))]
    pub async fn spawn_local_socket(
        self: Arc<Self>,
        path: PathBuf,
        _cancel: CancellationToken,
    ) -> Result<()> {
        warn!(socket = %path.display(), "admin: unix sockets are not supported on this platform");
        Ok(())
    }

    #[cfg(unix)]
    async fn serve_unix(
        self: Arc<Self>,
        listener: tokio::net::UnixListener,
        cancel: CancellationToken,
        path: PathBuf,
    ) {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = listener.accept() => r,
            };
            let stream = match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    warn!(err = %e, "admin socket accept failed");
                    continue;
                }
            };
            let Some(permit) = self.try_acquire_connection() else {
                drop(stream);
                continue;
            };
            let server = self.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = server.serve_io(stream, cancel).await {
                    debug!(err = %e, "admin socket connection ended");
                }
            });
        }
        let _ = std::fs::remove_file(&path);
        info!("admin: local unix socket stopped");
    }

    /// Serve plain HTTP on a loopback TCP address.
    pub async fn serve_loopback(
        self: Arc<Self>,
        addr: SocketAddr,
        cancel: CancellationToken,
    ) -> Result<()> {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind admin local TCP {addr}"))?;
        info!(listen = %addr, "admin: local TCP listening");
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = listener.accept() => r,
            };
            let (stream, peer) = match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    warn!(err = %e, "admin local accept failed");
                    continue;
                }
            };
            let Some(permit) = self.try_acquire_connection() else {
                drop(stream);
                continue;
            };
            let server = self.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let io = TokioIo::new(stream);
                if let Err(e) = server.serve_http(io, peer, false, cancel).await {
                    debug!(err = %e, "admin local connection ended");
                }
            });
        }
        Ok(())
    }

    /// Serve the managed remote binding (TLS is mandatory, enforced by the
    /// config validator and again here).
    pub async fn serve_remote(
        self: Arc<Self>,
        addr: SocketAddr,
        tls: Arc<rustls::ServerConfig>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind admin remote {addr}"))?;
        info!(listen = %addr, "admin: managed remote HTTPS listening");
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = listener.accept() => r,
            };
            let (stream, peer) = match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    warn!(err = %e, "admin remote accept failed");
                    continue;
                }
            };
            let Some(permit) = self.try_acquire_connection() else {
                drop(stream);
                continue;
            };
            let server = self.clone();
            let acceptor = acceptor.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let stream =
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            debug!(err = %e, "admin TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            debug!("admin TLS handshake timed out");
                            return;
                        }
                    };
                let io = TokioIo::new(stream);
                if let Err(e) = server.serve_http(io, peer, true, cancel).await {
                    debug!(err = %e, "admin remote connection ended");
                }
            });
        }
        Ok(())
    }

    #[cfg(unix)]
    async fn serve_io(
        self: Arc<Self>,
        stream: tokio::net::UnixStream,
        cancel: CancellationToken,
    ) -> Result<()> {
        let peer = loopback_peer();
        self.serve_http(TokioIo::new(stream), peer, false, cancel)
            .await
    }

    // -------------------------------------------------------------------
    // HTTP
    // -------------------------------------------------------------------

    async fn serve_http<I>(
        self: Arc<Self>,
        io: TokioIo<I>,
        peer: SocketAddr,
        remote: bool,
        cancel: CancellationToken,
    ) -> Result<()>
    where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let server = self.clone();
        let service = service_fn(move |req: Request<Incoming>| {
            let server = server.clone();
            let cancel = cancel.clone();
            async move { Ok::<_, Infallible>(server.handle(req, peer, remote, cancel).await) }
        });
        hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(ADMIN_HEADER_READ_TIMEOUT)
            .serve_connection(io, service)
            .await
            .context("admin HTTP connection")
    }

    async fn handle(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
        remote: bool,
        cancel: CancellationToken,
    ) -> Response<Full<Bytes>> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| path.clone());
        debug!(method = %method, path = %path, remote, "admin request");

        // Capability gates run before parsing/auth so an expired managed
        // licence answers 403 immediately, even to a signed request.
        if remote {
            if !(self.policy.effective_mode() == meshly_core_common::license::ServerMode::Managed
                && self.policy.current().allows(Capability::AdminRemote))
            {
                return err(StatusCode::FORBIDDEN, "not_licensed");
            }
            let client_ip = self.client_ip(&req, peer);
            match self.allow_bucket(client_ip) {
                BucketOutcome::Allowed => {}
                BucketOutcome::RateLimited => {
                    return err(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
                }
                BucketOutcome::TableFull => {
                    return err(StatusCode::SERVICE_UNAVAILABLE, "ip_table_full");
                }
            }
        } else if !self.policy.current().allows(Capability::Admin) {
            return err(StatusCode::FORBIDDEN, "policy_denied");
        }

        let (parts, body) = req.into_parts();
        let collect = Limited::new(body, MAX_ADMIN_BODY_BYTES).collect();
        let body = match timed_read(collect, ADMIN_BODY_READ_TIMEOUT, Some(&cancel)).await {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(e)) => {
                return if e
                    .downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some()
                {
                    err(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")
                } else {
                    // Truncated or aborted stream: a client error, not 413.
                    err(StatusCode::BAD_REQUEST, "bad_request")
                };
            }
            Err(ReadAbort::Timeout(_)) => {
                return err(StatusCode::REQUEST_TIMEOUT, "request_timeout");
            }
            Err(ReadAbort::Cancelled) => {
                return err(StatusCode::SERVICE_UNAVAILABLE, "shutting_down");
            }
        };
        if remote && let Err(resp) = self.verify_remote(&parts, &body, &path_and_query) {
            return resp;
        }

        let result = match (&method, path.as_str()) {
            (&Method::POST, "/admin/v1/policy") => self.apply_policy(&body),
            (&Method::GET, "/admin/v1/snapshot") => Ok(json_response(
                StatusCode::OK,
                crate::status::admin_snapshot(
                    &self.state,
                    &self.node_id_hex(),
                    self.http.as_ref(),
                    &self.policy,
                    &self.audit,
                ),
            )),
            (&Method::GET, "/admin/v1/audit") => self.audit_events(parts.uri.query()),
            (&Method::POST, "/admin/v1/command") => self.run_command(&body),
            (&Method::POST, "/admin/v1/groups") => self.upsert_group(&body),
            (&Method::DELETE, p) if p.starts_with("/admin/v1/groups/") => {
                let scope = p.trim_start_matches("/admin/v1/groups/");
                self.delete_group(scope, parts.uri.query())
            }
            (&Method::POST, "/admin/v1/revocations") => self.revoke(&body),
            _ => Err(ApiError::not_found("unknown endpoint")),
        };

        match result {
            Ok(resp) => resp,
            Err(e) => {
                let status = e.status;
                if status.is_client_error() {
                    debug!(status = status.as_u16(), error = %e.code, "admin request rejected");
                } else {
                    warn!(status = status.as_u16(), error = %e.code, "admin request failed");
                }
                let mut body = json!({ "error": e.code });
                if let Some(extra) = e.extra {
                    body = extra;
                }
                json_response(status, body)
            }
        }
    }

    /// Verify the Ed25519 signature over the canonical message for `parts`
    /// and `body`, then reject a replayed nonce.
    fn verify_remote(
        &self,
        parts: &hyper::http::request::Parts,
        body: &[u8],
        path_and_query: &str,
    ) -> Result<(), Response<Full<Bytes>>> {
        let Some(key) = self.remote_key.as_ref() else {
            return Err(err(StatusCode::FORBIDDEN, "not_licensed"));
        };
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let missing = |code: &str| err(StatusCode::UNAUTHORIZED, code);
        let Some(ts) =
            header(meshly_core_common::admin::HEADER_TIMESTAMP).and_then(|s| s.parse::<i64>().ok())
        else {
            return Err(missing("missing_timestamp"));
        };
        let Some(nonce) = header(meshly_core_common::admin::HEADER_NONCE) else {
            return Err(missing("missing_nonce"));
        };
        let Some(sig) = header(meshly_core_common::admin::HEADER_SIGNATURE) else {
            return Err(missing("missing_signature"));
        };
        let method = parts.method.as_str();
        if verify_request_signature(
            key,
            method,
            path_and_query,
            ts,
            &nonce,
            body,
            &self.node_id_hex(),
            &sig,
            meshly_core_common::admin::now_secs(),
        )
        .is_err()
        {
            return Err(err(StatusCode::UNAUTHORIZED, "bad_signature"));
        }
        // Replay cache: the same nonce inside twice the window is refused.
        // The mutex makes check-and-insert atomic; a full table fails closed
        // with an audit event and is swept in the background, never by a
        // full-table scan on the request path.
        let now = now_secs();
        match self.record_nonce(&nonce, now) {
            Ok(()) => Ok(()),
            Err(NonceError::Replayed) => Err(err(StatusCode::UNAUTHORIZED, "replayed_nonce")),
            Err(NonceError::CacheFull) => {
                Err(err(StatusCode::SERVICE_UNAVAILABLE, "replay_cache_full"))
            }
        }
    }

    fn record_nonce(&self, nonce: &str, now: i64) -> Result<(), NonceError> {
        let _guard = self
            .replay_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut known) = self.replay.get_mut(nonce) {
            if (now - *known).abs() <= ADMIN_REPLAY_WINDOW_SECS * 2 {
                return Err(NonceError::Replayed);
            }
            *known = now;
            return Ok(());
        }
        if self.replay.len() >= MAX_REPLAY_ENTRIES {
            drop(_guard);
            self.audit.record_denial(
                DenialEntry::new("admin_denied", DenyReason::QuotaExceeded)
                    .detail("replay cache full"),
            );
            return Err(NonceError::CacheFull);
        }
        self.replay.insert(nonce.to_string(), now);
        Ok(())
    }

    fn client_ip(&self, req: &Request<Incoming>, peer: SocketAddr) -> IpAddr {
        let trusted = self
            .trusted_proxies
            .iter()
            .any(|cidr| cidr.contains(peer.ip()));
        if trusted {
            // Prefer the header the trusted edge sets itself.
            if let Some(cf) = req
                .headers()
                .get("cf-connecting-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                return cf;
            }
            // Fallback: the **last** X-Forwarded-For element was appended by
            // the trusted proxy. The leftmost one is attacker-supplied and
            // rotating it would defeat the per-IP bucket.
            if let Some(forwarded) = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next_back())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                return forwarded;
            }
        }
        peer.ip()
    }

    fn allow_bucket(&self, ip: IpAddr) -> BucketOutcome {
        let now = Instant::now();
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = buckets.get_mut(&ip) {
            let elapsed = now.saturating_duration_since(entry.last).as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * BUCKET_REFILL_PER_SEC).min(BUCKET_BURST);
            entry.last = now;
            if entry.tokens < 1.0 {
                return BucketOutcome::RateLimited;
            }
            entry.tokens -= 1.0;
            return BucketOutcome::Allowed;
        }
        if buckets.len() >= MAX_ADMIN_IPS {
            // Fail closed without scanning the table; the background sweep
            // frees idle buckets, and the caller records the audit event.
            drop(buckets);
            self.audit.record_denial(
                DenialEntry::new("admin_denied", DenyReason::QuotaExceeded)
                    .detail("source IP table full"),
            );
            return BucketOutcome::TableFull;
        }
        buckets.insert(
            ip,
            Bucket {
                tokens: BUCKET_BURST - 1.0,
                last: now,
            },
        );
        BucketOutcome::Allowed
    }

    // -------------------------------------------------------------------
    // Endpoint handlers
    // -------------------------------------------------------------------

    fn apply_policy(&self, body: &[u8]) -> Result<Response<Full<Bytes>>, ApiError> {
        let bundle: AdminPolicyBundle = serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request(format!("invalid json: {e}")))?;

        // One writer at a time: check-rev → validate-all → persist → apply.
        // The lock is a `std::sync::Mutex` and nothing here awaits, so it is
        // never held across a suspension point.
        let _guard = match self.policy_write_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        // Validate everything (policy, allowlist rows, managed groups) before
        // touching the engine or the disk, so a bad bundle is a pure 400.
        store::validate_bundle(&self.state, &bundle).map_err(ApiError::bad_request)?;

        let current_rev = self.policy.current().rev;
        if bundle.policy.rev <= current_rev {
            return Err(ApiError {
                status: StatusCode::CONFLICT,
                code: "stale_rev".into(),
                extra: Some(json!({
                    "error": "stale_rev",
                    "current_rev": current_rev,
                    "received_rev": bundle.policy.rev,
                })),
            });
        }
        let rev = bundle.policy.rev;

        // Persist revocations first (add-only, unioned with what is already
        // recorded): a bundle that omits an earlier revocation must not erase
        // it, and a failed write leaves live state untouched.
        if let Err(e) = revocations::persist_bundle(&self.revocations, &bundle) {
            warn!(err = %e, "admin: revocation persistence failed; live state unchanged");
            return Err(revocation_persist_error(&e));
        }

        // Persist first: if the disk write fails, live state is untouched and
        // memory cannot diverge from the file that survives a restart.
        if let Err(e) = self.store.save(&bundle) {
            warn!(err = %e, "admin: policy bundle persistence failed; live state unchanged");
            return Err(ApiError::internal("persist_failed"));
        }
        let report = match store::apply_bundle(&self.state, &self.policy, &bundle) {
            Ok(report) => report,
            Err(e) => {
                // Validation passed and the file is written, so this is a bug or
                // a lock failure; make it loud but do not pretend it applied.
                warn!(err = %e, "admin: validated bundle failed to apply");
                return Err(ApiError::internal("apply_failed"));
            }
        };
        info!(rev, "admin: policy bundle persisted and applied");
        Ok(json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "rev": rev,
                "pruned_group_prefixes": report.pruned_group_prefixes,
            }),
        ))
    }

    fn audit_events(&self, query: Option<&str>) -> Result<Response<Full<Bytes>>, ApiError> {
        // §2: `audit-export` is a Pro capability. On Free this answers
        // `403 not_licensed`; Pro and Managed both succeed.
        let ctx = SessionCtx::new(self.node_id, String::new(), self.policy.session_caps());
        if let Decision::Deny(reason) =
            self.policy
                .decide(&ctx, Capability::AuditExport, &UsageCheck::none())
        {
            let code = match reason {
                meshly_core_common::policy::DenyReason::NotLicensed => "not_licensed",
                _ => "policy_denied",
            };
            return Err(ApiError::forbidden(code));
        }
        let since = query
            .and_then(|q| query_param(q, "since"))
            .map(|v| v.parse::<u64>())
            .transpose()
            .map_err(|_| ApiError::bad_request("invalid since cursor"))?
            .unwrap_or(0);
        let events = self.audit.events_since(since);
        Ok(json_response(
            StatusCode::OK,
            json!({
                "events": events,
                "latest_seq": self.audit.latest_seq(),
                "retained": self.audit.retained(),
            }),
        ))
    }

    fn run_command(&self, body: &[u8]) -> Result<Response<Full<Bytes>>, ApiError> {
        let cmd: AdminCommandRequest = serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request(format!("invalid json: {e}")))?;
        match cmd {
            AdminCommandRequest::Kick { node_id, scope_key } => {
                let node = meshly_core_common::parse_endpoint_id(&node_id)
                    .ok_or_else(|| ApiError::bad_request("invalid node_id"))?;
                if let Some(scope) = &scope_key
                    && self.state.group_by_scope_key(scope).is_none()
                {
                    return Err(ApiError::not_found("unknown scope_key"));
                }
                let kicked = self.state.kick_node(node, scope_key.as_deref());
                Ok(json_response(
                    StatusCode::OK,
                    json!({"ok": true, "kicked": kicked}),
                ))
            }
            AdminCommandRequest::Unpublish { uuid } => {
                let removed = self.state.unpublish_by_uuid(&uuid);
                Ok(json_response(
                    StatusCode::OK,
                    json!({"ok": true, "removed": removed}),
                ))
            }
            AdminCommandRequest::RotateGroupToken {
                old_scope_key,
                new_scope_key,
                display_name,
                reason,
            } => {
                if !meshly_core_common::is_derived_scope_key(&new_scope_key) {
                    return Err(ApiError::bad_request(
                        "new_scope_key must be a derived g1:<64 hex> key",
                    ));
                }
                if old_scope_key == new_scope_key {
                    return Err(ApiError::bad_request(
                        "old_scope_key and new_scope_key must differ",
                    ));
                }
                let now = now_secs();
                // Persist the revocation *before* rotating live state: if the
                // rotate below fails (400), the old scope stays durably
                // revoked even though the group may still exist and use it.
                // The next `POST /admin/v1/policy` converges the group.
                let entry = StoredRevocation {
                    kind: RevocationKind::Scope,
                    target: old_scope_key.clone(),
                    reason: reason
                        .as_deref()
                        .filter(|r| !r.is_empty())
                        .unwrap_or("group token rotated")
                        .to_string(),
                    expires_at: None,
                    revoked_at: now,
                };
                self.revocations.append(&[entry], now).map_err(|e| {
                    warn!(err = %e, "admin: revocation persistence failed; group unchanged");
                    revocation_persist_error(&e)
                })?;
                let group = self
                    .state
                    .rotate_group_scope(
                        &old_scope_key,
                        &new_scope_key,
                        display_name.as_deref(),
                        reason.as_deref(),
                    )
                    .map_err(|e| ApiError::bad_request(e.to_string()))?;
                Ok(json_response(
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "name": group.display_name(),
                        "new_scope_key_prefix": meshly_core_common::redact_scope_key(&new_scope_key),
                    }),
                ))
            }
            AdminCommandRequest::SetRelayRate {
                stream_id,
                node_id,
                bytes_per_sec,
            } => {
                if stream_id.is_none() && node_id.is_none() {
                    return Err(ApiError::bad_request("stream_id or node_id is required"));
                }
                let node = match node_id.as_deref() {
                    Some(id) => Some(
                        meshly_core_common::parse_endpoint_id(id)
                            .ok_or_else(|| ApiError::bad_request("invalid node_id"))?,
                    ),
                    None => None,
                };
                let applied = self.state.set_relay_rate(stream_id, node, bytes_per_sec);
                Ok(json_response(
                    StatusCode::OK,
                    json!({"ok": true, "applied": applied}),
                ))
            }
        }
    }

    fn upsert_group(&self, body: &[u8]) -> Result<Response<Full<Bytes>>, ApiError> {
        let req: UpsertGroupRequest = serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request(format!("invalid json: {e}")))?;
        let group = self
            .state
            .upsert_managed_group(&req.scope_key, &req.display_name)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        Ok(json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "name": group.display_name(),
                "scope_key_prefix": meshly_core_common::redact_scope_key(&req.scope_key),
            }),
        ))
    }

    fn delete_group(
        &self,
        scope: &str,
        query: Option<&str>,
    ) -> Result<Response<Full<Bytes>>, ApiError> {
        // Path segments may arrive percent-encoded; `g1:<hex>` has no reserved
        // characters, but `%3A` is common from URL builders.
        let scope = percent_decode(scope);
        let revoke = query
            .and_then(|q| query_param(q, "revoke"))
            .is_some_and(|v| v == "true" || v == "1");
        let reason = query
            .and_then(|q| query_param(q, "reason"))
            .map(|raw| percent_decode(&raw))
            .unwrap_or_default();
        if revoke {
            let Some(group) = self.state.group_by_scope_key(&scope) else {
                return Err(ApiError::not_found("managed group not found"));
            };
            if group.kind() != GroupKind::Managed {
                return Err(ApiError::not_found("managed group not found"));
            }
            let now = now_secs();
            let entry = StoredRevocation {
                kind: RevocationKind::Scope,
                target: scope.clone(),
                reason: if reason.is_empty() {
                    "deleted by admin".into()
                } else {
                    reason.clone()
                },
                expires_at: None,
                revoked_at: now,
            };
            self.revocations.append(&[entry], now).map_err(|e| {
                warn!(err = %e, "admin: revocation persistence failed; group unchanged");
                revocation_persist_error(&e)
            })?;
        }
        let removed = self.state.delete_managed_group(&scope, revoke, &reason);
        if !removed {
            return Err(ApiError::not_found("managed group not found"));
        }
        Ok(json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "deleted": true,
                "revoked": revoke,
                "scope_key_prefix": meshly_core_common::redact_scope_key(&scope),
            }),
        ))
    }

    fn revoke(&self, body: &[u8]) -> Result<Response<Full<Bytes>>, ApiError> {
        let req: RevocationRequest = serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request(format!("invalid json: {e}")))?;
        let reason = req.reason.as_deref().unwrap_or("revoked by admin");
        let now = now_secs();

        // Validate node targets before writing anything durable.
        let node = if req.kind == RevocationKind::Node {
            Some(
                meshly_core_common::parse_endpoint_id(&req.target)
                    .ok_or_else(|| ApiError::bad_request("invalid node_id"))?,
            )
        } else {
            None
        };
        let target = match req.kind {
            RevocationKind::Node => {
                meshly_core_common::canonical_node_id(node.as_ref().expect("validated node target"))
            }
            RevocationKind::Scope | RevocationKind::Token => req.target.clone(),
        };
        let expires_at = match req.kind {
            RevocationKind::Scope => None,
            RevocationKind::Token | RevocationKind::Node => req.expires_at,
        };
        let entry = StoredRevocation {
            kind: req.kind,
            target,
            reason: reason.to_string(),
            expires_at,
            revoked_at: now,
        };

        // Persist before applying: a failed write leaves live state unchanged
        // and returns an error instead of pretending the revocation is active.
        self.revocations.append(&[entry], now).map_err(|e| {
            warn!(err = %e, "admin: revocation persistence failed; live state unchanged");
            revocation_persist_error(&e)
        })?;

        match req.kind {
            RevocationKind::Scope => {
                self.state.revoke_scope(&req.target, reason);
                let kicked = self.state.kick_scope(&req.target);
                Ok(json_response(
                    StatusCode::OK,
                    json!({"ok": true, "kicked": kicked}),
                ))
            }
            RevocationKind::Token => {
                self.state.revoke_token(&req.target, reason, req.expires_at);
                // A `jti` targets verified sessions; a legacy token target is
                // a scope key, so kick both shapes in one pass without
                // double-counting.
                let mut jtis = std::collections::HashSet::new();
                let mut scopes = std::collections::HashSet::new();
                jtis.insert(req.target.as_str());
                scopes.insert(req.target.as_str());
                let kicked = self.state.kick_tokens_and_scopes(&jtis, &scopes);
                Ok(json_response(
                    StatusCode::OK,
                    json!({"ok": true, "kicked": kicked}),
                ))
            }
            RevocationKind::Node => {
                let node = node.expect("validated node target");
                self.state.revoke_node(node, reason, req.expires_at);
                let kicked = self.state.kick_node(node, None);
                Ok(json_response(
                    StatusCode::OK,
                    json!({"ok": true, "kicked": kicked}),
                ))
            }
        }
    }
}

/// Map a durable-store write failure to a fixed API error code: an over-cap
/// table is `revocation_store_full`, any other I/O/parse failure is
/// `persist_failed`.
fn revocation_persist_error(e: &anyhow::Error) -> ApiError {
    let text = format!("{e:#}");
    if text.contains("maximum") || text.contains("exceed") {
        ApiError::internal("revocation_store_full")
    } else {
        ApiError::internal("persist_failed")
    }
}

fn loopback_peer() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
        )))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"{}"))))
}

fn err(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    json_response(status, json!({ "error": code }))
}

/// An endpoint failure. `code` is a fixed, non-sensitive string.
struct ApiError {
    status: StatusCode,
    code: String,
    extra: Option<Value>,
}

impl ApiError {
    fn bad_request(code: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: code.into(),
            extra: None,
        }
    }
    fn forbidden(code: &str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: code.into(),
            extra: None,
        }
    }
    fn not_found(code: &str) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: code.into(),
            extra: None,
        }
    }
    fn internal(code: &str) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: code.into(),
            extra: None,
        }
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.to_string())
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_nibble(bytes[i + 1]);
            let lo = hex_nibble(bytes[i + 2]);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Bind and serve every configured local/remote binding.
///
/// Returns the join handles so `main` can cancel and await them on shutdown.
pub fn spawn_all(
    server: Arc<AdminServer>,
    listeners: &AdminListeners,
    cancel: CancellationToken,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut tasks = Vec::new();
    if listeners.local_enabled {
        #[cfg(unix)]
        if let Some(socket) = listeners.local_socket.clone() {
            let server = server.clone();
            let cancel = cancel.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(e) = server.spawn_local_socket(socket, cancel).await {
                    tracing::error!(err = %e, "admin local socket stopped with an error");
                }
            }));
        }
        if let Some(addr) = listeners.local_listen {
            let server = server.clone();
            let cancel = cancel.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(e) = server.serve_loopback(addr, cancel).await {
                    tracing::error!(err = %e, "admin local TCP stopped with an error");
                }
            }));
        }
    }
    if let (Some(addr), Some(tls)) = (listeners.remote, listeners.tls.clone()) {
        let server = server.clone();
        let cancel = cancel.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = server.serve_remote(addr, tls, cancel).await {
                tracing::error!(err = %e, "admin remote listener stopped with an error");
            }
        }));
    }
    {
        let server = server.clone();
        let cancel = cancel.clone();
        tasks.push(tokio::spawn(async move {
            let mut sweep = tokio::time::interval(ADMIN_SWEEP_INTERVAL);
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            sweep.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = sweep.tick() => server.sweep_tables(),
                }
            }
        }));
    }
    tasks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_handles_percent_and_non_ascii_without_panicking() {
        assert_eq!(percent_decode("g1%3Aabc"), "g1:abc");
        assert_eq!(percent_decode("hello%20world"), "hello world");
        assert_eq!(percent_decode("reason=%E4%BD%A0%E5%A5%BD"), "reason=你好");
        // The old implementation sliced `input[i+1..i+3]`, which panics when
        // the byte after `%` is in the middle of a multi-byte UTF-8 scalar.
        assert_eq!(percent_decode("你好%"), "你好%");
        assert_eq!(percent_decode("%你"), "%你");
        assert_eq!(percent_decode("%🚀"), "%🚀");
        assert_eq!(percent_decode("🚀%41🔥"), "🚀A🔥");
        assert_eq!(percent_decode("%ZZ"), "%ZZ");
        assert_eq!(percent_decode("%"), "%");
    }

    fn test_admin_server() -> (Arc<AdminServer>, Arc<AuditLog>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::new(
            &[],
            &meshly_core_common::config::GroupsPolicyConfig::default(),
            &[],
        );
        let policy = PolicyEngine::default_free();
        let audit = AuditLog::new();
        let store = Arc::new(PolicyStore::new(dir.path()));
        let server = AdminServer::new(
            iroh::SecretKey::generate().public(),
            state,
            policy,
            audit.clone(),
            store,
            None,
            Vec::new(),
            None,
        );
        (server, audit, dir)
    }

    #[test]
    fn replay_cache_full_fails_closed_audits_and_waits_for_sweep() {
        let (server, audit, _dir) = test_admin_server();
        let now = now_secs();
        let expired_at = now - ADMIN_REPLAY_WINDOW_SECS * 2 - 10;
        server.replay.insert("expired".into(), expired_at);
        for i in 0..(MAX_REPLAY_ENTRIES - 1) {
            server.replay.insert(format!("nonce-{i}"), now);
        }
        assert_eq!(
            server.record_nonce("brand-new", now),
            Err(NonceError::CacheFull)
        );
        // Fail-closed rejection wrote an audit event and did not scan the map.
        let events = audit.events_since(0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "admin_denied");
        assert_eq!(events[0].reason, DenyReason::QuotaExceeded);
        assert!(server.replay.contains_key("expired"));
        server.sweep_tables();
        assert!(!server.replay.contains_key("expired"));
        assert_eq!(server.record_nonce("brand-new", now), Ok(()));
        // A repeated nonce inside the window is still refused.
        assert_eq!(
            server.record_nonce("brand-new", now),
            Err(NonceError::Replayed)
        );
    }

    #[test]
    fn admin_ip_table_full_fails_closed_audits_and_waits_for_sweep() {
        let (server, audit, _dir) = test_admin_server();
        let now = Instant::now();
        let expired_ip: IpAddr = "10.0.0.1".parse().unwrap();
        {
            let mut buckets = server.buckets.lock().unwrap();
            buckets.insert(
                expired_ip,
                Bucket {
                    tokens: 1.0,
                    last: now - Duration::from_secs(BUCKET_IDLE_SECS) - Duration::from_secs(1),
                },
            );
            for i in 2..=(MAX_ADMIN_IPS as u32) {
                let ip: IpAddr = std::net::Ipv4Addr::from(i).into();
                buckets.insert(
                    ip,
                    Bucket {
                        tokens: BUCKET_BURST,
                        last: now,
                    },
                );
            }
        }
        let new_ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(server.allow_bucket(new_ip), BucketOutcome::TableFull);
        let events = audit.events_since(0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "admin_denied");
        // The hot path did not prune the expired bucket.
        assert!(server.buckets.lock().unwrap().contains_key(&expired_ip));
        server.sweep_tables();
        assert!(!server.buckets.lock().unwrap().contains_key(&expired_ip));
        assert_eq!(server.allow_bucket(new_ip), BucketOutcome::Allowed);
    }

    #[test]
    fn admin_connection_limit_fails_closed_and_audits() {
        let (server, audit, _dir) = test_admin_server();
        let mut permits = Vec::new();
        while let Some(permit) = server.try_acquire_connection() {
            permits.push(permit);
        }
        assert_eq!(permits.len(), MAX_ADMIN_CONNECTIONS);
        let events = audit.events_since(0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "admin_denied");
        assert_eq!(events[0].reason, DenyReason::QuotaExceeded);
        drop(permits);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_admin_headers_are_cut_off() {
        let (server, _audit, _dir) = test_admin_server();
        let (server_io, mut client) = tokio::io::duplex(1024);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(server.clone().serve_http(
            TokioIo::new(server_io),
            loopback_peer(),
            false,
            cancel.clone(),
        ));
        use tokio::io::AsyncWriteExt;
        client
            .write_all(b"GET /admin/v1/snapshot HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(ADMIN_HEADER_READ_TIMEOUT + Duration::from_secs(1)).await;
        let mut buf = [0u8; 64];
        use tokio::io::AsyncReadExt;
        let read = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buf))
            .await
            .expect("header timeout must close the connection");
        assert!(read.map(|n| n == 0).unwrap_or(true));
        cancel.cancel();
        let _ = task.await;
    }

    #[tokio::test(start_paused = true)]
    async fn slow_admin_body_times_out_before_handling() {
        let (server, _audit, _dir) = test_admin_server();
        let (server_io, mut client) = tokio::io::duplex(4096);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(server.clone().serve_http(
            TokioIo::new(server_io),
            loopback_peer(),
            false,
            cancel.clone(),
        ));
        use tokio::io::AsyncWriteExt;
        client
            .write_all(
                b"POST /admin/v1/policy HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nx",
            )
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(ADMIN_BODY_READ_TIMEOUT + Duration::from_secs(1)).await;
        let mut buf = vec![0u8; 1024];
        use tokio::io::AsyncReadExt;
        let n = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buf))
            .await
            .expect("body timeout must answer")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.starts_with("HTTP/1.1 408"), "response was {text:?}");
        assert!(text.contains("request_timeout"), "response was {text:?}");
        cancel.cancel();
        let _ = task.await;
    }
}
