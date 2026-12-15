//! Control-plane resolution for the client: fetch the discovery document,
//! apply the trust gate, cache the result, and degrade to that cache when the
//! control plane's HTTP endpoint is unreachable.
//!
//! # The three outcomes
//!
//! | source   | when                                                        |
//! | -------- | ----------------------------------------------------------- |
//! | `static` | the config names a NodeID and no URL — nothing to discover   |
//! | `live`   | the document was fetched (or revalidated with a `304`)       |
//! | `cached` | the fetch failed and `server-cache.json` had a usable entry  |
//!
//! There is no fourth outcome. In particular an unreachable control plane with
//! no cache is an error, never a fallback to some built-in NodeID: the binary
//! deliberately carries no server identity (a compiled-in NodeID would be both
//! a trust anchor nobody can rotate and a target every offline install dials).
//!
//! Falling back is only ever allowed after a *transport* failure. A `200 OK`
//! whose body does not parse, or whose `version` this build does not speak, is
//! a trust event: it is reported as an error even when a perfectly good cached
//! entry exists, because a control plane that suddenly serves garbage must not
//! keep a client quietly running on a stale identity.
//!
//! # Zero outbound for self-hosted installs
//!
//! A target with `url: None` returns before any HTTP client is built. That is
//! the whole point of the identity-only self-hosted path: no DNS, no TLS, no
//! request to an official domain — ever. The discovery path only exists for
//! targets that actually carry a URL.
//!
//! # Feature gate
//!
//! The HTTP client needs `reqwest` + a TLS provider, which embedders that only
//! want the mesh engine must not pay for. With `discovery` off, this module
//! still exposes the static path; a URL target fails with a message naming the
//! feature instead of quietly dialling the default domain.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use meshly_core_common::config::{ResolvedServerTarget, ServerTargetMode};
#[cfg(feature = "discovery")]
use meshly_core_common::discovery::{
    self, DiscoveryDocument, DiscoveryError, ServerCache, ServerCacheEntry, TrustRequest,
};
use meshly_core_common::discovery::{TrustAnchor, TrustStatus};
#[cfg(feature = "discovery")]
use tracing::warn;

/// Timeout for one discovery fetch.
///
/// A control-plane document is a few hundred bytes served by the same host as
/// the QUIC endpoint; ten seconds is generous for a mobile link and short
/// enough that startup does not feel hung.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Where a resolved control plane came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionSource {
    /// Fetched from the control plane just now (or revalidated with a `304`).
    Live,
    /// Read from `server-cache.json` because the control plane was unreachable.
    Cached,
    /// The config named the identity; nothing was fetched.
    Static,
}

impl ResolutionSource {
    /// Stable lowercase name, as reported by `meshly server status`.
    pub fn as_str(self) -> &'static str {
        match self {
            ResolutionSource::Live => "live",
            ResolutionSource::Cached => "cached",
            ResolutionSource::Static => "static",
        }
    }
}

impl std::fmt::Display for ResolutionSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The control plane the engine should dial, plus how it was decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedControlPlane {
    /// Official or self-hosted, from the config.
    pub mode: ServerTargetMode,
    /// Where the identity came from.
    pub source: ResolutionSource,
    /// Normalised discovery URL, when the target had one.
    pub url: Option<String>,
    /// The server NodeID to dial, canonical 64 lowercase hex.
    pub node_id: String,
    /// How that identity was trusted.
    pub trust: TrustStatus,
    /// Direct dial hints from the document (or the config).
    pub addrs: Vec<SocketAddr>,
    /// Custom relay from the document (or the config).
    pub relay_url: Option<String>,
    /// Region the entry was selected by, when one was configured.
    pub region: Option<String>,
}

impl ResolvedControlPlane {
    /// The NodeID as an iroh identity.
    pub fn endpoint_id(&self) -> Result<iroh::EndpointId> {
        meshly_core_common::parse_endpoint_id(&self.node_id)
            .with_context(|| format!("resolved server NodeID {:?}", self.node_id))
    }

    /// The `EndpointAddr` to dial: identity plus every hint we have.
    ///
    /// A server without hints dials exactly as before (identity only, resolved
    /// through n0's DNS/pkarr); the hints are purely an accelerator for a
    /// self-hosted server that is reachable by IP before its relay/DNS view
    /// converges. A custom relay URL also switches the endpoint to an isolated
    /// `RelayMode::Custom` with no n0 DNS/pkarr discovery.
    pub fn endpoint_addr(&self) -> Result<iroh::EndpointAddr> {
        use iroh::TransportAddr;
        let id = self.endpoint_id()?;
        let mut addrs: Vec<TransportAddr> =
            self.addrs.iter().copied().map(TransportAddr::Ip).collect();
        if let Some(relay) = &self.relay_url {
            let relay: iroh::RelayUrl = relay
                .parse()
                .with_context(|| format!("parse relay URL {relay:?}"))?;
            addrs.push(TransportAddr::Relay(relay));
        }
        Ok(iroh::EndpointAddr::from_parts(id, addrs))
    }
}

/// Knobs a test (or an embedder) needs; the engine uses [`Default`].
#[derive(Debug, Clone, Default)]
pub struct DiscoveryOptions {
    /// Where `server-cache.json` lives. `None` means `<config_dir>/meshly/`.
    pub cache_path: Option<PathBuf>,
    /// Trusted roots for signed documents.
    ///
    /// Empty by default: an unsigned document from a self-hosted server is the
    /// documented TOFU case. An embedder that distributes a signing root can
    /// fill this in and get `verified_signature` instead.
    pub anchors: Vec<TrustAnchor>,
}

impl DiscoveryOptions {
    /// Where the cache lives, falling back to `<config_dir>/meshly/`.
    #[cfg(feature = "discovery")]
    fn resolved_cache_path(&self) -> Result<PathBuf> {
        match &self.cache_path {
            Some(path) => Ok(path.clone()),
            None => ServerCache::default_path().context("locate server-cache.json"),
        }
    }
}

/// Resolve the control plane to dial, using the default cache location.
pub async fn resolve(target: &ResolvedServerTarget) -> Result<ResolvedControlPlane> {
    resolve_with(target, &DiscoveryOptions::default()).await
}

/// [`resolve`] with explicit options.
pub async fn resolve_with(
    target: &ResolvedServerTarget,
    options: &DiscoveryOptions,
) -> Result<ResolvedControlPlane> {
    match &target.url {
        None => resolve_static(target),
        Some(url) => resolve_via_http(target, url, options).await,
    }
}

/// The identity-only path: no URL, therefore no HTTP, no DNS, no request.
fn resolve_static(target: &ResolvedServerTarget) -> Result<ResolvedControlPlane> {
    let node_id = target.node_id.clone().context(
        "the client config names neither a control-plane URL nor a NodeID; set `[server].url` \
         (discovery) or `[server].node_id` (identity-only)",
    )?;
    Ok(ResolvedControlPlane {
        mode: target.mode,
        source: ResolutionSource::Static,
        url: None,
        node_id,
        // An explicit NodeID *is* a pin: that is the strongest evidence there
        // is, and no network input took part.
        trust: TrustStatus::PinnedByConfig,
        addrs: target.addrs.clone(),
        relay_url: target.relay_url.clone(),
        region: target.region.clone(),
    })
}

#[cfg(feature = "discovery")]
async fn resolve_via_http(
    target: &ResolvedServerTarget,
    url: &str,
    options: &DiscoveryOptions,
) -> Result<ResolvedControlPlane> {
    use meshly_core_common::discovery::now_unix_secs;

    let cache_path = options.resolved_cache_path()?;
    // A corrupt cache is an error, not an empty cache: silently forgetting a
    // TOFU pin would turn the next start into a first-use acceptance.
    let mut cache =
        ServerCache::load(&cache_path).with_context(|| format!("load {}", cache_path.display()))?;
    let cached = cache.entry(url).cloned();

    let fetched = fetch(url, cached.as_ref().and_then(|e| e.etag.as_deref())).await;
    let fetched = match fetched {
        Ok(fetched) => fetched,
        // A 2xx response that does not parse or does not validate is a trust
        // event, not a network hiccup: the cached entry must not mask it. A
        // control plane that suddenly serves garbage or an unsupported version
        // is exactly what an operator needs to see, not something to keep
        // running quietly on a stale identity.
        Err(err @ FetchError::InvalidDocument { .. }) => {
            return Err(anyhow::Error::new(err).context(format!(
                "refusing to fall back to the cached server entry for {url}; fix the control \
                 plane, or pin `[server].node_id` to connect without discovery"
            )));
        }
        Err(FetchError::Transient(reason)) => {
            let Some(entry) = cached.clone() else {
                return Err(anyhow::anyhow!(
                    "control-plane discovery failed for {url} ({reason}) and {} holds no cached \
                     entry; check the network, or connect offline with `meshly import` or an \
                     explicit `[server].node_id`",
                    cache_path.display()
                ));
            };
            warn!(
                url = %url,
                err = %reason,
                cache = %cache_path.display(),
                "control-plane discovery is unreachable; continuing from the cached server entry"
            );
            // Re-run the trust gate on the cached document so an explicit pin
            // still wins (and still refuses a mismatch) while offline.
            let selection = entry.selection(target.region.as_deref())?;
            let trust = discovery::decide_trust(TrustRequest {
                url,
                document: &entry.document,
                candidate_node_id: &selection.node_id,
                pinned_node_id: target.node_id.as_deref(),
                anchors: &options.anchors,
                cached: Some(&entry),
            })
            .context("cached server entry failed the trust gate")?;
            return Ok(ResolvedControlPlane {
                mode: target.mode,
                source: ResolutionSource::Cached,
                url: Some(url.to_string()),
                node_id: selection.node_id,
                trust,
                addrs: if selection.addrs.is_empty() {
                    target.addrs.clone()
                } else {
                    selection.addrs
                },
                // An operator-configured relay is authoritative: discovery must
                // not redirect an isolated client to a relay it was not told to trust.
                relay_url: target.relay_url.clone().or_else(|| selection.relay_url.clone()),
                region: target.region.clone(),
            });
        }
    };

    let (document, etag, source) = match fetched {
        Fetched::Document { document, etag } => (document, etag, ResolutionSource::Live),
        Fetched::NotModified => {
            let entry = cached.clone().context(
                "the control plane answered 304 Not Modified but no cached document exists; \
                 clear the cache and retry",
            )?;
            (entry.document, entry.etag, ResolutionSource::Live)
        }
    };

    let selection = document.resolve_server(target.region.as_deref())?;
    let trust = discovery::decide_trust(TrustRequest {
        url,
        document: &document,
        candidate_node_id: &selection.node_id,
        pinned_node_id: target.node_id.as_deref(),
        anchors: &options.anchors,
        cached: cached.as_ref(),
    })?;

    // Record what we just trusted. The pin is the config's if there is one:
    // discovery must not overwrite an operator's explicit choice.
    let entry = ServerCacheEntry {
        pinned_node_id: target
            .node_id
            .clone()
            .unwrap_or_else(|| selection.node_id.clone()),
        trust_kind: trust.cache_trust_kind(),
        etag,
        fetched_at: now_unix_secs(),
        server_id: Some(selection.id.clone()),
        document,
    };
    cache.record(url, entry);
    // A cache write failure must not stop a client that already has a usable
    // identity; it does mean the next offline start has no pin to fall back on.
    if let Err(err) = cache.save(&cache_path) {
        warn!(
            url = %url,
            path = %cache_path.display(),
            err = %err,
            "could not persist the server cache; the next offline start will re-resolve"
        );
    }

    Ok(ResolvedControlPlane {
        mode: target.mode,
        source,
        url: Some(url.to_string()),
        node_id: selection.node_id,
        trust,
        addrs: if selection.addrs.is_empty() {
            target.addrs.clone()
        } else {
            selection.addrs
        },
        // An operator-configured relay is authoritative: discovery must
        // not redirect an isolated client to a relay it was not told to trust.
        relay_url: target.relay_url.clone().or_else(|| selection.relay_url.clone()),
        region: target.region.clone(),
    })
}

#[cfg(not(feature = "discovery"))]
async fn resolve_via_http(
    _target: &ResolvedServerTarget,
    url: &str,
    _options: &DiscoveryOptions,
) -> Result<ResolvedControlPlane> {
    anyhow::bail!(
        "this build was compiled without control-plane discovery (the `discovery` feature is off), \
         so the URL {url} cannot be resolved; enable the feature or pin the server identity with \
         `[server].node_id`"
    )
}

#[cfg(feature = "discovery")]
mod http {
    use super::*;
    use meshly_core_common::WELL_KNOWN_CONTROL_PATH;
    use meshly_core_common::discovery::discovery_document_url;
    use reqwest::header::{ACCEPT, ETAG, IF_NONE_MATCH};
    use tracing::debug;

    /// Redirects a discovery fetch will follow before giving up.
    ///
    /// Apex-to-`www` moves are the only realistic reason to follow one at all;
    /// anything longer is a sign the URL is not the control plane we meant.
    pub(super) const MAX_REDIRECT_HOPS: usize = 2;

    /// A successful fetch: either a new document or "the one you have is
    /// current".
    pub(super) enum Fetched {
        Document {
            document: DiscoveryDocument,
            etag: Option<String>,
        },
        NotModified,
    }

    /// Why a fetch produced no usable document.
    ///
    /// The split is the security-relevant part:
    ///
    /// * [`FetchError::Transient`] — the control plane told us nothing (DNS,
    ///   TCP, TLS, timeout, 5xx, a refused redirect, an unreadable body). A
    ///   previously validated cache entry may be used instead.
    /// * [`FetchError::InvalidDocument`] — a 2xx body that does not parse or
    ///   does not validate (including an unsupported major version). That is a
    ///   trust event and must **never** be masked by the cache.
    #[derive(Debug, thiserror::Error)]
    pub(super) enum FetchError {
        #[error("{0}")]
        Transient(String),
        #[error("the control plane served an unusable discovery document: {source}")]
        InvalidDocument {
            #[source]
            source: DiscoveryError,
        },
    }

    /// Install the rustls provider `reqwest` was built without.
    ///
    /// The workspace builds `reqwest` with `rustls-no-provider` to keep a
    /// single TLS stack (see the workspace `Cargo.toml`); building a client
    /// before a provider is installed panics. Idempotent, and iroh installs the
    /// same `ring` provider.
    fn ensure_crypto_provider() -> Result<()> {
        if rustls::crypto::CryptoProvider::get_default().is_some() {
            return Ok(());
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            anyhow::bail!("no rustls crypto provider could be installed; cannot speak HTTPS");
        }
        Ok(())
    }

    /// Whether a URL points at this machine's loopback interface.
    ///
    /// Plaintext `http://` is only ever acceptable there (local integration
    /// tests), and a redirect must not be able to escape that.
    pub(super) fn is_loopback_host(url: &reqwest::Url) -> bool {
        matches!(
            url.host_str(),
            Some("127.0.0.1") | Some("::1") | Some("[::1]")
        )
    }

    /// Whether a redirect from `previous` to `next` may be followed.
    ///
    /// Extracted from the closure so the policy is testable without a TLS
    /// server. The rule that matters: **no cross-scheme redirect**, because an
    /// `https://` document redirecting to `http://` would hand the identity
    /// that `AuthRelay` trusts to anyone on the path.
    pub(super) fn redirect_decision(
        previous: &[reqwest::Url],
        next: &reqwest::Url,
    ) -> Result<(), &'static str> {
        let Some(origin) = previous.last() else {
            return Err("discovery redirect received without a previous request");
        };
        if previous.len() >= MAX_REDIRECT_HOPS {
            return Err("too many discovery redirects");
        }
        if origin.scheme() != next.scheme() {
            return Err("discovery must not be redirected across schemes (https -> http)");
        }
        if next.scheme() == "http" && !is_loopback_host(next) {
            return Err("discovery must not be redirected to a plaintext, non-loopback URL");
        }
        Ok(())
    }

    fn http_client() -> Result<reqwest::Client> {
        ensure_crypto_provider()?;
        reqwest::Client::builder()
            // The document URL is exactly one resource; a redirect chain there
            // is either a CDN quirk or an attempt to move the trust anchor.
            // Same-scheme, in-range hops are followed; a downgrade is refused.
            .redirect(reqwest::redirect::Policy::custom(
                |attempt| match redirect_decision(attempt.previous(), attempt.url()) {
                    Ok(()) => attempt.follow(),
                    Err(reason) => attempt.error(reason),
                },
            ))
            .timeout(FETCH_TIMEOUT)
            .user_agent(concat!("meshly-core-client/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("build HTTP client")
    }

    /// Turn a transport error into a message that names the URL and, for a
    /// refused redirect, says which rule fired.
    fn describe(url: &str, err: &reqwest::Error) -> FetchError {
        if err.is_redirect() {
            FetchError::Transient(format!(
                "GET {url} was redirected somewhere this client refuses to follow: {err}"
            ))
        } else {
            FetchError::Transient(format!("GET {url}: {err}"))
        }
    }

    /// `GET {url}/.well-known/meshly-control.json`, with `If-None-Match` when a
    /// cached `ETag` is available.
    pub(super) async fn fetch(base: &str, etag: Option<&str>) -> Result<Fetched, FetchError> {
        let document_url = discovery_document_url(base);
        debug!(
            url = %document_url,
            well_known = WELL_KNOWN_CONTROL_PATH,
            conditional = etag.is_some(),
            "fetching control-plane discovery document"
        );
        let client = http_client().map_err(|err| FetchError::Transient(format!("{err:#}")))?;
        let mut request = client
            .get(&document_url)
            .header(ACCEPT, "application/json")
            .timeout(FETCH_TIMEOUT);
        if let Some(etag) = etag {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let response = request
            .send()
            .await
            .map_err(|err| describe(&document_url, &err))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_MODIFIED {
            debug!(url = %document_url, "discovery document is unchanged (304)");
            return Ok(Fetched::NotModified);
        }
        if !status.is_success() {
            return Err(FetchError::Transient(format!(
                "discovery endpoint {document_url} returned HTTP {status}"
            )));
        }
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        // A body that dies mid-stream is a transport failure; a body that
        // arrives intact but is not a v1 document is not.
        let body = response
            .bytes()
            .await
            .map_err(|err| describe(&document_url, &err))?;
        let document = DiscoveryDocument::from_slice(&body)
            .map_err(|source| FetchError::InvalidDocument { source })?;
        Ok(Fetched::Document { document, etag })
    }
}

#[cfg(feature = "discovery")]
use http::{FetchError, Fetched, fetch};

/// Fetch the control-plane document at `base`, with no trust decision.
///
/// [`resolve`] refuses a document whose NodeID is not the one already pinned —
/// which is exactly the situation `meshly server trust` has to *show* an
/// operator before they accept it. So this shares the transport (redirect
/// policy, timeout, `ETag`, schema validation) but returns the document instead
/// of a verdict. A 2xx body that is not a v1 document is still a hard error, so
/// `trust` can never pin something the engine would refuse to load.
#[cfg(feature = "discovery")]
pub async fn fetch_document(base: &str) -> Result<(DiscoveryDocument, Option<String>)> {
    match fetch(base, None).await {
        Ok(Fetched::Document { document, etag }) => Ok((document, etag)),
        // The request carries no `If-None-Match`, so 304 is a broken server.
        Ok(Fetched::NotModified) => Err(anyhow::anyhow!(
            "{base} answered 304 Not Modified to an unconditional request"
        )),
        Err(err) => Err(anyhow::Error::new(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "discovery")]
    use meshly_core_common::discovery::{
        CacheTrustKind, DISCOVERY_SCHEMA_VERSION, DiscoveryServerEntry, SERVER_CACHE_FILE,
    };
    // The redirect policy is exercised directly, without a TLS server.
    #[cfg(feature = "discovery")]
    use super::http::{MAX_REDIRECT_HOPS, redirect_decision};

    fn node_id(seed: u8) -> String {
        meshly_core_common::canonical_node_id(&iroh::SecretKey::from_bytes(&[seed; 32]).public())
    }

    #[cfg(feature = "discovery")]
    fn document(server: &str) -> DiscoveryDocument {
        DiscoveryDocument {
            version: DISCOVERY_SCHEMA_VERSION,
            generated_at: meshly_core_common::discovery::now_unix_secs(),
            ttl_secs: 300,
            default_server_id: "primary".into(),
            servers: vec![DiscoveryServerEntry {
                id: "primary".into(),
                name: None,
                node_id: server.into(),
                region: None,
                public_base_domain: None,
                addrs: vec!["10.0.0.5:11204".parse().unwrap()],
                relay_url: Some("https://relay.example.com".into()),
            }],
            signature: None,
        }
    }

    /// A control-plane target pointing at a port nothing listens on.
    #[cfg(feature = "discovery")]
    fn unreachable_target() -> ResolvedServerTarget {
        ResolvedServerTarget {
            mode: ServerTargetMode::SelfHosted,
            url: Some("http://127.0.0.1:1".into()),
            node_id: None,
            region: None,
            addrs: Vec::new(),
            relay_url: None,
        }
    }

    #[cfg(feature = "discovery")]
    fn cached_entry(server: &str, etag: Option<&str>) -> ServerCacheEntry {
        ServerCacheEntry {
            pinned_node_id: server.into(),
            trust_kind: CacheTrustKind::Tofu,
            etag: etag.map(str::to_string),
            fetched_at: meshly_core_common::discovery::now_unix_secs(),
            server_id: Some("primary".into()),
            document: document(server),
        }
    }

    #[cfg(feature = "discovery")]
    fn options(cache_path: &std::path::Path) -> DiscoveryOptions {
        DiscoveryOptions {
            cache_path: Some(cache_path.to_path_buf()),
            anchors: Vec::new(),
        }
    }

    #[tokio::test]
    async fn an_identity_only_target_resolves_statically_and_makes_no_request() {
        let server = node_id(1);
        let target = ResolvedServerTarget {
            mode: ServerTargetMode::SelfHosted,
            url: None,
            node_id: Some(server.clone()),
            region: None,
            addrs: vec!["10.0.0.5:11204".parse().unwrap()],
            relay_url: Some("https://relay.example.com".into()),
        };
        // A cache path inside a directory that does not exist: touching the
        // cache at all would fail, so a success proves the static path never
        // reached for it (or for the network).
        let options = DiscoveryOptions {
            cache_path: Some(PathBuf::from("/nonexistent/meshly/server-cache.json")),
            anchors: Vec::new(),
        };
        let resolved = resolve_with(&target, &options).await.expect("static");
        assert_eq!(resolved.source, ResolutionSource::Static);
        assert_eq!(resolved.source.as_str(), "static");
        assert_eq!(resolved.url, None);
        assert_eq!(resolved.node_id, server);
        assert_eq!(resolved.trust, TrustStatus::PinnedByConfig);
        assert_eq!(resolved.endpoint_addr().unwrap().addrs.len(), 2);
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn an_unreachable_control_plane_falls_back_to_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let server = node_id(2);

        let mut cache = ServerCache::default();
        cache.record("http://127.0.0.1:1", cached_entry(&server, Some("\"abc\"")));
        cache.save(&cache_path).unwrap();

        let resolved = resolve_with(&unreachable_target(), &options(&cache_path))
            .await
            .expect("cached fallback");
        assert_eq!(resolved.source, ResolutionSource::Cached);
        assert_eq!(resolved.node_id, server);
        // The document's hints survive the offline start, which is what makes a
        // cached entry usable on a network where DNS is gone.
        assert_eq!(resolved.addrs, vec!["10.0.0.5:11204".parse().unwrap()]);
        assert_eq!(
            resolved.relay_url.as_deref(),
            Some("https://relay.example.com")
        );
        assert_eq!(resolved.trust, TrustStatus::TofuMatched);
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn an_explicit_config_relay_wins_over_the_discovery_document() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let server = node_id(4);

        let mut cache = ServerCache::default();
        cache.record("http://127.0.0.1:1", cached_entry(&server, Some("\"abc\"")));
        cache.save(&cache_path).unwrap();

        let mut target = unreachable_target();
        target.relay_url = Some("https://configured-relay.example.com".into());
        let resolved = resolve_with(&target, &options(&cache_path))
            .await
            .expect("cached fallback");
        assert_eq!(
            resolved.relay_url.as_deref(),
            Some("https://configured-relay.example.com"),
            "the configured relay must win over the document's relay"
        );
        assert_eq!(resolved.endpoint_addr().unwrap().addrs.len(), 2);
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn an_unreachable_control_plane_without_a_cache_is_a_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let err = resolve_with(&unreachable_target(), &options(&cache_path))
            .await
            .expect_err("no cache, no control plane");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("no cached entry"),
            "the error must say what is missing: {rendered}"
        );
        assert!(
            rendered.contains("meshly import"),
            "the error must name the offline recovery path: {rendered}"
        );
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn a_cached_entry_that_contradicts_the_pin_is_still_refused_offline() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let cached = node_id(3);
        let mut cache = ServerCache::default();
        cache.record("http://127.0.0.1:1", cached_entry(&cached, None));
        cache.save(&cache_path).unwrap();

        let mut target = unreachable_target();
        target.node_id = Some(node_id(4));
        let err = resolve_with(&target, &options(&cache_path))
            .await
            .expect_err("the pin disagrees with the cache");
        assert!(
            format!("{err:#}").contains("pins server NodeID"),
            "pin mismatch must survive the offline path: {err:#}"
        );
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn a_live_document_is_fetched_pinned_cached_and_revalidated() {
        let server = node_id(5);
        let body = serde_json::to_vec(&document(&server)).unwrap();
        let provider = spawn_document_server(body, Some("\"v1\"")).await;
        let url = provider.url.clone();

        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let target = ResolvedServerTarget {
            mode: ServerTargetMode::Official,
            url: Some(url.clone()),
            node_id: None,
            region: None,
            addrs: Vec::new(),
            relay_url: None,
        };

        let resolved = resolve_with(&target, &options(&cache_path))
            .await
            .expect("live fetch");
        assert_eq!(resolved.source, ResolutionSource::Live);
        assert_eq!(resolved.node_id, server);
        // First contact with an unsigned document is TOFU, and the fingerprint
        // is written to the cache.
        assert_eq!(resolved.trust, TrustStatus::TofuFirstUse);
        let cached = ServerCache::load(&cache_path).unwrap();
        assert_eq!(
            cached.entry(&url).unwrap().pinned_node_id,
            server,
            "the fingerprint must be persisted"
        );
        assert_eq!(cached.entry(&url).unwrap().etag.as_deref(), Some("\"v1\""));

        // Second run: the cached ETag is sent, the server answers 304, and the
        // identity is reported as matched rather than first-use.
        let again = resolve_with(&target, &options(&cache_path))
            .await
            .expect("revalidated fetch");
        assert_eq!(again.source, ResolutionSource::Live);
        assert_eq!(again.trust, TrustStatus::TofuMatched);

        provider.abort();
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn a_changed_server_identity_blocks_the_client() {
        let first = node_id(6);
        let second = node_id(7);
        let provider =
            spawn_document_server(serde_json::to_vec(&document(&first)).unwrap(), None).await;
        let url = provider.url.clone();

        // The cache already remembers `second` from an earlier deployment (or
        // from before a reverse proxy was compromised). The document now claims
        // `first`: exactly the case the TOFU pin exists to catch.
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let mut cache = ServerCache::default();
        cache.record(&url, cached_entry(&second, None));
        cache.save(&cache_path).unwrap();

        let target = ResolvedServerTarget {
            mode: ServerTargetMode::SelfHosted,
            url: Some(url.clone()),
            node_id: None,
            region: None,
            addrs: Vec::new(),
            relay_url: None,
        };
        let err = resolve_with(&target, &options(&cache_path))
            .await
            .expect_err("a changed identity must block");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("changed"), "{rendered}");
        assert!(
            rendered.contains(&first) && rendered.contains(&second),
            "both fingerprints: {rendered}"
        );

        provider.abort();
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn a_corrupt_cache_is_reported_rather_than_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        std::fs::write(&cache_path, b"{ truncated").unwrap();
        let err = resolve_with(&unreachable_target(), &options(&cache_path))
            .await
            .expect_err("a corrupt cache must not be treated as empty");
        assert!(format!("{err:#}").contains("server cache"), "{err:#}");
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn a_2xx_body_that_is_not_json_is_fail_closed_even_with_a_cache() {
        // A previously trusted entry for the same URL must not mask a broken
        // document: a control plane serving garbage is exactly what an
        // operator has to see.
        let provider = spawn_raw("HTTP/1.1 200 OK", b"{\"version\": 1, ".to_vec()).await;
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let mut cache = ServerCache::default();
        cache.record(&provider.url, cached_entry(&node_id(8), None));
        cache.save(&cache_path).unwrap();

        let err = resolve_with(&target_for(&provider.url), &options(&cache_path))
            .await
            .expect_err("an unparsable 200 must not fall back to the cache");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("unusable discovery document"),
            "the error must say the document is unusable: {rendered}"
        );
        assert!(
            rendered.contains("refusing to fall back"),
            "the error must say the cache was not used: {rendered}"
        );
        provider.abort();
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn a_2xx_document_with_an_unsupported_version_is_fail_closed_even_with_a_cache() {
        let mut unsupported = document(&node_id(9));
        unsupported.version = 2;
        let provider =
            spawn_raw("HTTP/1.1 200 OK", serde_json::to_vec(&unsupported).unwrap()).await;
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let mut cache = ServerCache::default();
        cache.record(&provider.url, cached_entry(&node_id(8), None));
        cache.save(&cache_path).unwrap();

        let err = resolve_with(&target_for(&provider.url), &options(&cache_path))
            .await
            .expect_err("an unsupported major version must not fall back to the cache");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("version 2") && rendered.contains("not supported"),
            "the error must name the rejected version: {rendered}"
        );
        assert!(rendered.contains("refusing to fall back"), "{rendered}");
        provider.abort();
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn a_same_scheme_loopback_redirect_is_followed() {
        // The realistic case (apex -> www) must keep working: the policy only
        // refuses *cross-scheme* and off-box plaintext moves.
        let server = node_id(10);
        let document_server =
            spawn_document_server(serde_json::to_vec(&document(&server)).unwrap(), None).await;
        let apex = spawn_redirect(format!(
            "{}/.well-known/meshly-control.json",
            document_server.url
        ))
        .await;

        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let resolved = resolve_with(&target_for(&apex.url), &options(&cache_path))
            .await
            .expect("a loopback redirect is followed");
        assert_eq!(resolved.source, ResolutionSource::Live);
        assert_eq!(resolved.node_id, server);

        apex.abort();
        document_server.abort();
    }

    #[cfg(feature = "discovery")]
    #[tokio::test]
    async fn a_redirect_to_a_plaintext_non_loopback_host_is_refused() {
        let apex =
            spawn_redirect("http://192.0.2.1/.well-known/meshly-control.json".to_string()).await;
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(SERVER_CACHE_FILE);
        let err = resolve_with(&target_for(&apex.url), &options(&cache_path))
            .await
            .expect_err("a plaintext off-box redirect must be refused");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("refuses to follow") || rendered.contains("redirect"),
            "the error must name the redirect: {rendered}"
        );
        apex.abort();
    }

    /// The scheme rule, unit-tested without needing a TLS server.
    #[cfg(feature = "discovery")]
    #[test]
    fn the_redirect_policy_refuses_a_scheme_downgrade() {
        let https = reqwest::Url::parse("https://mesh.example.com/.well-known/meshly-control.json")
            .unwrap();
        let plain =
            reqwest::Url::parse("http://mesh.example.com/.well-known/meshly-control.json").unwrap();
        let loopback =
            reqwest::Url::parse("http://127.0.0.1:8443/.well-known/meshly-control.json").unwrap();
        let off_box =
            reqwest::Url::parse("http://192.0.2.1/.well-known/meshly-control.json").unwrap();

        // Same scheme, once: the apex -> www case.
        assert!(redirect_decision(std::slice::from_ref(&https), &https).is_ok());
        // https -> http is the downgrade this policy exists to stop.
        let err = redirect_decision(std::slice::from_ref(&https), &plain).unwrap_err();
        assert!(err.contains("across schemes"), "{err}");
        // Plaintext is acceptable only while it stays on loopback.
        assert!(redirect_decision(std::slice::from_ref(&loopback), &loopback).is_ok());
        let err = redirect_decision(&[loopback], &off_box).unwrap_err();
        assert!(err.contains("non-loopback"), "{err}");
        // A long chain is refused, and a policy call with no history is a bug.
        let chain = vec![https.clone(); MAX_REDIRECT_HOPS];
        assert!(redirect_decision(&chain, &https).is_err());
        assert!(redirect_decision(&[], &https).is_err());
    }

    /// A loopback HTTP server that answers every request with `respond`.
    ///
    /// Loopback `http://` is the one plaintext case the URL validator allows,
    /// precisely so this kind of test does not need a certificate.
    #[cfg(feature = "discovery")]
    struct TestServer {
        url: String,
        task: tokio::task::JoinHandle<()>,
    }

    #[cfg(feature = "discovery")]
    impl TestServer {
        fn abort(self) {
            self.task.abort();
        }
    }

    /// `respond` receives the lowercased request text and returns the raw
    /// response (status line and headers) plus the body to append.
    #[cfg(feature = "discovery")]
    async fn spawn_server<F>(respond: F) -> TestServer
    where
        F: Fn(&str) -> (String, Vec<u8>) + Send + 'static,
    {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind test server");
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buffer = vec![0u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_ascii_lowercase();
                let (head, body) = respond(&request);
                let mut bytes = head.into_bytes();
                bytes.extend_from_slice(&body);
                let _ = socket.write_all(&bytes).await;
                let _ = socket.flush().await;
            }
        });
        TestServer {
            url: format!("http://{addr}"),
            task,
        }
    }

    /// Serve a document, answering `304 Not Modified` when the request's
    /// `If-None-Match` matches `etag`.
    #[cfg(feature = "discovery")]
    async fn spawn_document_server(body: Vec<u8>, etag: Option<&'static str>) -> TestServer {
        spawn_server(move |request| {
            let not_modified = etag.is_some_and(|tag| {
                request.contains("if-none-match:") && request.contains(&tag.to_ascii_lowercase())
            });
            if not_modified {
                return ("HTTP/1.1 304 Not Modified\r\n\r\n".to_string(), Vec::new());
            }
            let extra = etag
                .map(|tag| format!("ETag: {tag}\r\n"))
                .unwrap_or_default();
            (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n",
                    body.len()
                ),
                body.clone(),
            )
        })
        .await
    }

    /// Serve a fixed status line and body, whatever was asked for.
    #[cfg(feature = "discovery")]
    async fn spawn_raw(status_line: &'static str, body: Vec<u8>) -> TestServer {
        spawn_server(move |_request| {
            (
                format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                ),
                body.clone(),
            )
        })
        .await
    }

    /// Answer everything with a redirect to `location`.
    #[cfg(feature = "discovery")]
    async fn spawn_redirect(location: String) -> TestServer {
        spawn_server(move |_request| {
            (
                format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"),
                Vec::new(),
            )
        })
        .await
    }

    /// A discovery target for `url`, with no pin and no hints.
    #[cfg(feature = "discovery")]
    fn target_for(url: &str) -> ResolvedServerTarget {
        ResolvedServerTarget {
            mode: ServerTargetMode::SelfHosted,
            url: Some(url.to_string()),
            node_id: None,
            region: None,
            addrs: Vec::new(),
            relay_url: None,
        }
    }
}
