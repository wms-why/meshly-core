//! Control-plane discovery: the v1 document, its trust decision, and the
//! offline cache that makes a cold start survive an unreachable server.
//!
//! # Why this is a trust module, not a JSON parser
//!
//! `server_node_id` is doing double duty in this project: it is the QUIC
//! identity of the control plane **and** the allow-list entry the server's
//! `AuthRelay` checks before forwarding a public HTTP visitor to a provider.
//! Taking it from a DNS name therefore means a DNS or reverse-proxy compromise
//! would hand an attacker the relay allow-list. So resolution is a state
//! machine with one rule: a *changed* identity is refused unless something
//! authoritative said so.
//!
//! ```text
//! candidate_node_id
//!   ├─ config pins a node_id?           equal → PinnedByConfig, else → hard error
//!   ├─ document carries a signature?
//!   │    ├─ trusted root for its key_id? verify → VerifiedSignature / hard error
//!   │    └─ no root configured          → fall through to TOFU
//!   └─ cache has a pinned fingerprint?
//!        ├─ no   → TofuFirstUse
//!        ├─ same → TofuMatched
//!        └─ else → hard error (fail-closed; `meshly server trust` is the way out)
//! ```
//!
//! `TofuMismatch` is deliberately *not* recoverable in code: an attacker who
//! can serve a new document would otherwise be one `--force` flag away from
//! being trusted. The CLI and the Desktop app ask a human instead.
//!
//! # No HTTP here
//!
//! This module never opens a socket. `meshly-core-proto` has to keep building
//! with `--no-default-features` (no `reqwest`, no TLS), so the HTTP client
//! lives in `meshly-core-client`'s discovery module; everything it needs to
//! decide *whether* a fetched document may be used is here.
//!
//! # One implementation per invariant
//!
//! [`normalize_node_id`] is the single NodeID normaliser (64 lowercase hex,
//! base32 accepted on input) and [`normalize_server_url`] the single
//! control-plane URL validator. `meshly_core_config::config::client` and
//! `crate::invite` both call them rather than re-deriving the rules.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Endpoint path of the discovery document, relative to the control-plane URL.
///
/// Kept here (not in the client crate) so the server-side route and the
/// client-side fetcher cannot drift.
pub const WELL_KNOWN_CONTROL_PATH: &str = "/.well-known/meshly-control.json";

/// The only discovery schema major version this build understands.
pub const DISCOVERY_SCHEMA_VERSION: u32 = 1;

/// Domain-separation prefix of the bytes an Ed25519 discovery signature
/// covers.
///
/// Without it, a signature over a discovery document would be a signature over
/// *any* JSON with the same shape, and a stolen signature could be replayed
/// into another context.
pub const DISCOVERY_SIGNATURE_DOMAIN: &[u8] = b"meshly/discovery-v1\n";

/// Lower bound applied to a document's `ttl_secs`.
pub const TTL_MIN_SECS: u64 = 60;
/// Upper bound applied to a document's `ttl_secs`.
pub const TTL_MAX_SECS: u64 = 86_400;
/// Maximum age of a signature-verified document, in seconds.
///
/// The signature proves *who* wrote the document; this bound proves it is not
/// an old, validly signed document replayed to roll a client back to a retired
/// identity. Seven days accommodates a slow release cadence while keeping the
/// replay window short.
pub const MAX_SIGNED_DOCUMENT_AGE_SECS: i64 = 7 * 24 * 60 * 60;
/// Tolerated clock skew for a signed document stamped slightly in the future.
pub const MAX_DOCUMENT_CLOCK_SKEW_SECS: i64 = 300;

/// File name of the local resolution cache, inside `<config_dir>/meshly/`.
pub const SERVER_CACHE_FILE: &str = "server-cache.json";
/// Cache schema version written to (and required from) `server-cache.json`.
pub const SERVER_CACHE_VERSION: u32 = 1;

/// Length of the canonical NodeID form: 32 bytes as lowercase hex.
pub const NODE_ID_HEX_LEN: usize = 64;

/// Everything that can go wrong while reading, validating or trusting a
/// discovery document.
///
/// `PinMismatch`, `TofuMismatch` and `BadSignature` are the fail-closed ones:
/// they must stop a client from dialling, not warn and continue.
// No `Clone`/`PartialEq` here: the I/O and JSON variants carry their real
// `#[source]` errors, which are neither. Callers match on the variant.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error(
        "discovery document version {found} is not supported; this build speaks version \
         {DISCOVERY_SCHEMA_VERSION}"
    )]
    UnsupportedVersion { found: u32 },

    #[error("discovery document lists no servers")]
    NoServers,

    #[error("discovery document default_server_id {0:?} does not match any servers[].id")]
    UnknownDefaultServer(String),

    #[error("discovery document declares server id {0:?} more than once")]
    DuplicateServerId(String),

    #[error("discovery document declares an invalid server id {0:?} (expected [a-z0-9-]{{1,32}})")]
    InvalidServerId(String),

    #[error(
        "discovery document server {id:?} has an invalid node_id {node_id:?} (expected 64 hex chars)"
    )]
    InvalidNodeId { id: String, node_id: String },

    #[error("discovery document server {id:?} has an invalid {field}: {reason}")]
    InvalidServerField {
        id: String,
        field: &'static str,
        reason: String,
    },

    #[error(
        "discovery document offers no server for region {region:?}; available regions: {available:?}"
    )]
    UnknownRegion {
        region: String,
        available: Vec<String>,
    },

    #[error("discovery document signature uses algorithm {0:?}; only Ed25519 is supported")]
    UnsupportedSignatureAlgorithm(String),

    #[error("discovery document signature has an empty key_id")]
    EmptySignatureKeyId,

    #[error("discovery document signature is not a base64url-encoded 64-byte Ed25519 signature")]
    BadSignatureEncoding,

    #[error("discovery document signature verification failed")]
    BadSignature,

    #[error(
        "discovery document signature is required (trust anchors are configured or the cached \
         entry was signature-verified), but the document is unsigned or names an unknown key"
    )]
    MissingSignature,

    #[error(
        "signed discovery document is stale: generated_at {generated_at}, now {now}, maximum age \
         is {max_age_secs}s"
    )]
    SignedDocumentStale {
        generated_at: i64,
        now: i64,
        max_age_secs: i64,
    },

    #[error(
        "signed discovery document is stamped in the future: generated_at {generated_at}, now \
         {now}, allowed clock skew is {skew_secs}s"
    )]
    SignedDocumentFromFuture {
        generated_at: i64,
        now: i64,
        skew_secs: i64,
    },

    #[error(
        "signed discovery document rolled back: cached generated_at {cached_generated_at}, offered \
         {generated_at}"
    )]
    SignedDocumentRollback {
        cached_generated_at: i64,
        generated_at: i64,
    },

    #[error(
        "config pins server NodeID {pinned}, but the discovered server is {candidate}; refusing to \
         connect to an unexpected control plane"
    )]
    PinMismatch { pinned: String, candidate: String },

    #[error(
        "server NodeID for {url} changed: cached {cached}, discovery now offers {candidate}; \
         refusing to connect (an operator must confirm with `meshly server trust`)"
    )]
    TofuMismatch {
        url: String,
        cached: String,
        candidate: String,
    },

    #[error("discovery trust anchor {0:?} is not a 64-hex Ed25519 public key")]
    InvalidTrustAnchor(String),

    #[error("control-plane URL {url:?} is invalid: {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error(
        "control-plane URL {0:?} uses plain http; only https is allowed (http is permitted for \
         127.0.0.1 / [::1] loopback tests)"
    )]
    InsecureScheme(String),

    /// Carrying the path and the OS error, for both reads and writes.
    #[error("server cache {path:?}: {source}")]
    CacheIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "server cache {path:?} is not valid JSON ({source}); delete it and re-run `meshly server \
         trust`"
    )]
    CacheParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error(
        "server cache {path:?} has unsupported version {found}; this build speaks \
         {SERVER_CACHE_VERSION}"
    )]
    CacheVersion { path: PathBuf, found: u32 },

    #[error("server cache has no entry for {0}; there is nothing to trust")]
    CacheEntryMissing(String),

    #[error("discovery JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl DiscoveryError {
    /// Whether this error must stop a connection attempt rather than degrade.
    ///
    /// Everything except a transport-level failure is fail-closed: a document
    /// that does not validate, a signature that does not verify and an
    /// identity that changed all mean "do not dial".
    pub fn is_fail_closed(&self) -> bool {
        !matches!(
            self,
            DiscoveryError::CacheIo { .. } | DiscoveryError::UnknownRegion { .. }
        )
    }
}

// ---------------------------------------------------------------------------
// The v1 document
// ---------------------------------------------------------------------------

/// A `servers[]` entry: one control plane the document advertises.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryServerEntry {
    /// Stable logical identifier (`[a-z0-9-]{1,32}`), e.g. `"primary"`.
    pub id: String,
    /// Human-readable display name; defaults to the public base domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The server's Iroh NodeID, canonical 64 lowercase hex.
    pub node_id: String,
    /// Optional region tag (`"global"`, `"ap"`, `"eu"`, …) for `[server].region`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Public HTTP root domain, for UI hints and validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_base_domain: Option<String>,
    /// Optional direct `ip:port` hints handed to iroh for faster dialling.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
    /// Optional custom iroh relay URL.
    ///
    /// When set, clients use only this relay (`RelayMode::Custom`) and disable
    /// n0's public DNS/pkarr discovery and DERP serving.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
}

impl DiscoveryServerEntry {
    /// The entry's NodeID in canonical form, or `None` if it is malformed.
    ///
    /// [`normalize_node_id`] accepts hex in either case and unpadded base32,
    /// so a document that spells the same key differently still resolves to
    /// the same pinned fingerprint.
    pub fn normalized_node_id(&self) -> Option<String> {
        normalize_node_id(&self.node_id)
    }

    /// This entry, ready to be dialled.
    pub fn selection(&self) -> Result<ServerSelection, DiscoveryError> {
        let node_id = self
            .normalized_node_id()
            .ok_or_else(|| self.invalid_node_id_error())?;
        Ok(ServerSelection {
            id: self.id.clone(),
            node_id,
            addrs: self.addrs.clone(),
            relay_url: self.relay_url.clone(),
            region: self.region.clone(),
            name: self.name.clone(),
        })
    }

    fn invalid_node_id_error(&self) -> DiscoveryError {
        DiscoveryError::InvalidNodeId {
            id: self.id.clone(),
            node_id: self.node_id.clone(),
        }
    }
}

/// The `signature` object of a discovery document.
///
/// Reserved for externally produced (multi-server) payloads: the server that
/// *serves* the document never holds the private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverySignature {
    /// Signature algorithm; only `"Ed25519"` is accepted.
    pub alg: String,
    /// Identifier of the signing key, so a client can hold several roots
    /// through a rotation.
    pub key_id: String,
    /// base64url (no padding) Ed25519 signature over
    /// [`DiscoveryDocument::canonical_signing_input`].
    pub sig: String,
}

/// The v1 discovery document served at [`WELL_KNOWN_CONTROL_PATH`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryDocument {
    /// Schema major version; must be [`DISCOVERY_SCHEMA_VERSION`].
    pub version: u32,
    /// Unix seconds when the document was produced.
    pub generated_at: i64,
    /// Suggested refresh interval; clients clamp it to
    /// `[TTL_MIN_SECS, TTL_MAX_SECS]`.
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    /// `servers[].id` of the server to use when no region is configured.
    pub default_server_id: String,
    /// At least one entry; ids are unique.
    pub servers: Vec<DiscoveryServerEntry>,
    /// Optional outer signature (externally signed payloads only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<DiscoverySignature>,
}

fn default_ttl_secs() -> u64 {
    300
}

/// One resolved server: identity plus everything iroh needs to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSelection {
    /// `servers[].id` of the chosen entry.
    pub id: String,
    /// Canonical 64 lowercase hex NodeID.
    pub node_id: String,
    /// Direct dial hints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
    /// Optional custom relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Region tag of the chosen entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Display name of the chosen entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl DiscoveryDocument {
    /// Parse and validate a document from raw bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        let doc: Self = serde_json::from_slice(bytes)?;
        doc.validate()?;
        Ok(doc)
    }

    /// Check every constraint the schema states, and reject anything else.
    ///
    /// Deliberately does **not** mutate the document: the canonical signing
    /// input is derived from the parsed value, so normalising as a side effect
    /// of validating would make a second verification fail.
    pub fn validate(&self) -> Result<(), DiscoveryError> {
        if self.version != DISCOVERY_SCHEMA_VERSION {
            return Err(DiscoveryError::UnsupportedVersion {
                found: self.version,
            });
        }
        if self.servers.is_empty() {
            return Err(DiscoveryError::NoServers);
        }

        let mut seen: Vec<&str> = Vec::with_capacity(self.servers.len());
        for entry in &self.servers {
            validate_server_id(&entry.id)?;
            if seen.contains(&entry.id.as_str()) {
                return Err(DiscoveryError::DuplicateServerId(entry.id.clone()));
            }
            seen.push(&entry.id);

            if entry.normalized_node_id().is_none() {
                return Err(entry.invalid_node_id_error());
            }
            if let Some(name) = &entry.name
                && name.trim().is_empty()
            {
                return Err(DiscoveryError::InvalidServerField {
                    id: entry.id.clone(),
                    field: "name",
                    reason: "is present but empty".into(),
                });
            }
            if let Some(region) = &entry.region
                && let Err(reason) = validate_region(region)
            {
                return Err(DiscoveryError::InvalidServerField {
                    id: entry.id.clone(),
                    field: "region",
                    reason: reason.into(),
                });
            }
            if let Some(relay) = &entry.relay_url {
                validate_relay_url(relay).map_err(|reason| DiscoveryError::InvalidServerField {
                    id: entry.id.clone(),
                    field: "relay_url",
                    reason,
                })?;
            }
        }

        if !self.servers.iter().any(|s| s.id == self.default_server_id) {
            return Err(DiscoveryError::UnknownDefaultServer(
                self.default_server_id.clone(),
            ));
        }

        if let Some(sig) = &self.signature {
            if !sig.alg.eq_ignore_ascii_case("Ed25519") {
                return Err(DiscoveryError::UnsupportedSignatureAlgorithm(
                    sig.alg.clone(),
                ));
            }
            if sig.key_id.trim().is_empty() {
                return Err(DiscoveryError::EmptySignatureKeyId);
            }
            let raw = URL_SAFE_NO_PAD
                .decode(sig.sig.trim())
                .map_err(|_| DiscoveryError::BadSignatureEncoding)?;
            if raw.len() != 64 {
                return Err(DiscoveryError::BadSignatureEncoding);
            }
        }

        Ok(())
    }

    /// Refresh interval, clamped to `[TTL_MIN_SECS, TTL_MAX_SECS]`.
    ///
    /// A `ttl_secs` of `1` would hammer the control plane; `u64::MAX` would
    /// pin a stale document for centuries.
    pub fn effective_ttl_secs(&self) -> u64 {
        self.ttl_secs.clamp(TTL_MIN_SECS, TTL_MAX_SECS)
    }

    /// Pick the server to use: `region` when configured, else
    /// `default_server_id`.
    pub fn select_server(
        &self,
        region: Option<&str>,
    ) -> Result<&DiscoveryServerEntry, DiscoveryError> {
        match region {
            Some(wanted) => {
                let wanted = wanted.trim();
                match self.servers.iter().find(|s| {
                    s.region
                        .as_deref()
                        .is_some_and(|r| r.eq_ignore_ascii_case(wanted))
                }) {
                    Some(entry) => Ok(entry),
                    None => Err(DiscoveryError::UnknownRegion {
                        region: wanted.to_string(),
                        available: self
                            .servers
                            .iter()
                            .filter_map(|s| s.region.clone())
                            .collect(),
                    }),
                }
            }
            None => self
                .servers
                .iter()
                .find(|s| s.id == self.default_server_id)
                .ok_or_else(|| {
                    DiscoveryError::UnknownDefaultServer(self.default_server_id.clone())
                }),
        }
    }

    /// Resolve the server to dial, normalising its NodeID.
    pub fn resolve_server(&self, region: Option<&str>) -> Result<ServerSelection, DiscoveryError> {
        self.select_server(region)?.selection()
    }

    /// The exact bytes an Ed25519 signature over this document covers.
    ///
    /// Domain prefix, then the document re-serialised with `signature`
    /// removed. Serialising the *parsed* document (rather than the received
    /// bytes) is what makes the canonical form independent of whitespace, key
    /// order and omitted optional fields in the payload.
    pub fn canonical_signing_input(&self) -> Result<Vec<u8>, DiscoveryError> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        let json = serde_json::to_vec(&unsigned)?;
        let mut out = Vec::with_capacity(DISCOVERY_SIGNATURE_DOMAIN.len() + json.len());
        out.extend_from_slice(DISCOVERY_SIGNATURE_DOMAIN);
        out.extend_from_slice(&json);
        Ok(out)
    }

    /// Which configured anchor (if any) matches the document's `key_id`.
    ///
    /// `Ok(None)` with a signature present is the documented downgrade to TOFU
    /// (a self-hosted operator signing with a key nobody published), not an
    /// error.
    pub fn signing_anchor<'a>(
        &self,
        anchors: &'a [TrustAnchor],
    ) -> Result<Option<&'a TrustAnchor>, DiscoveryError> {
        let Some(sig) = &self.signature else {
            return Ok(None);
        };
        if !sig.alg.eq_ignore_ascii_case("Ed25519") {
            return Err(DiscoveryError::UnsupportedSignatureAlgorithm(
                sig.alg.clone(),
            ));
        }
        Ok(anchors.iter().find(|a| a.key_id == sig.key_id))
    }

    /// Verify the embedded signature against `anchor`.
    ///
    /// Returns [`DiscoveryError::BadSignature`] for a wrong signature *and* for
    /// a missing one: a caller that reached here decided this document must be
    /// signed, so "unsigned" is indistinguishable from "forged".
    pub fn verify_signature(&self, anchor: &TrustAnchor) -> Result<(), DiscoveryError> {
        let sig = self
            .signature
            .as_ref()
            .ok_or(DiscoveryError::BadSignature)?;
        let raw = URL_SAFE_NO_PAD
            .decode(sig.sig.trim())
            .map_err(|_| DiscoveryError::BadSignatureEncoding)?;
        if raw.len() != 64 {
            return Err(DiscoveryError::BadSignatureEncoding);
        }
        let signature =
            Signature::from_slice(&raw).map_err(|_| DiscoveryError::BadSignatureEncoding)?;
        let message = self.canonical_signing_input()?;
        anchor
            .key
            .verify_strict(&message, &signature)
            .map_err(|_| DiscoveryError::BadSignature)
    }
}

/// Region tags are cosmetic, but they key the `[server].region` filter, so an
/// empty or untokenisable value would silently select nothing.
fn validate_region(region: &str) -> Result<(), &'static str> {
    let trimmed = region.trim();
    if trimmed.is_empty() {
        return Err("is present but empty");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err("must match [a-z0-9_-]");
    }
    Ok(())
}

/// Validate a `servers[].id` / `[http].server_id` tag.
///
/// Public because `server.toml` has to reject the same shapes the document
/// schema does: one rule, two call sites, instead of a second regex that
/// drifts.
pub fn validate_server_id(id: &str) -> Result<(), DiscoveryError> {
    let ok = !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(DiscoveryError::InvalidServerId(id.to_string()))
    }
}

/// Public form of [`validate_region`], for `server.toml` validation.
///
/// The internal helper returns a `&'static str` reason because it feeds
/// [`DiscoveryError::InvalidServerField`]; a config error wants an owned
/// message.
pub fn validate_region_tag(region: &str) -> Result<(), String> {
    validate_region(region).map_err(str::to_string)
}

// ---------------------------------------------------------------------------
// Caching validators (`ETag`)
// ---------------------------------------------------------------------------

/// Length, in hex characters, of the `ETag` digest prefix.
///
/// 32 hex chars (128 bits) of the sha256 of the exact payload bytes: collision
/// resistance is irrelevant here (the ETag never authorises anything), but a
/// short value keeps the header small.
const ETAG_HEX_LEN: usize = 32;

/// `ETag` for a discovery document: a quoted sha256 prefix of the exact bytes.
///
/// Both ends use this: the server tags the body it serves, the client sends the
/// tag back as `If-None-Match`. Hashing the *served bytes* (not the parsed
/// document) is what makes a hosted, externally signed payload stable.
pub fn document_etag(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = hex::encode(Sha256::digest(bytes));
    format!("\"{}\"", &digest[..ETAG_HEX_LEN])
}

/// Whether an `If-None-Match` request header matches `etag`.
///
/// Handles what a real client sends: one or more comma-separated tags, an
/// optional `W/` weakness prefix, and the `*` wildcard. A missing or
/// non-UTF-8 header never matches (the caller then sends a full response).
pub fn etag_matches(if_none_match: Option<&str>, etag: &str) -> bool {
    let Some(header) = if_none_match else {
        return false;
    };
    header.split(',').any(|candidate| {
        let candidate = candidate.trim();
        candidate == "*"
            || candidate.trim_start_matches("W/") == etag.trim_start_matches("W/")
    })
}

// ---------------------------------------------------------------------------
// NodeID and URL normalisation (single source of truth)
// ---------------------------------------------------------------------------

/// Normalise a server NodeID to the canonical 64 lowercase hex characters.
///
/// Accepts what the codebase actually emits and stores: canonical hex (either
/// case) and the unpadded base32 form `id --base32` prints. Anything else is
/// `None` rather than a guess — a truncated key must never be padded into a
/// wrong one.
pub fn normalize_node_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let id = crate::endpoint::parse_endpoint_id(trimmed)?;
    Some(crate::identity::canonical_node_id(&id))
}

/// Parsed pieces of a URL, before any policy is applied.
struct ParsedUrl {
    scheme: String,
    authority: String,
    path: String,
}

/// Split `scheme://authority[/path]` and reject the shapes no client can use.
fn parse_url(raw: &str) -> Result<ParsedUrl, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("URL is empty".into());
    }
    let (scheme, rest) = s
        .split_once("://")
        .ok_or_else(|| "expected `https://<host>`".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    if rest.is_empty() {
        return Err("URL has no host".into());
    }
    if rest.contains('?') {
        return Err("query strings are not allowed".into());
    }
    if rest.contains('#') {
        return Err("fragments are not allowed".into());
    }
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => {
            let trimmed = path.trim_end_matches('/');
            let path = if trimmed.is_empty() {
                String::new()
            } else {
                format!("/{trimmed}")
            };
            (authority, path)
        }
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err("URL has no host".into());
    }
    if authority.contains('@') {
        return Err("userinfo is not allowed".into());
    }

    // Host and optional port. IPv6 literals are bracketed.
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (host, rest) = after_bracket
            .split_once(']')
            .ok_or_else(|| "unterminated IPv6 literal".to_string())?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("{host:?} is not an IPv6 address"));
        }
        let port = match rest {
            "" => None,
            other => Some(
                other
                    .strip_prefix(':')
                    .ok_or_else(|| "unexpected characters after the IPv6 literal".to_string())?,
            ),
        };
        (format!("[{host}]"), port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host.to_string(), Some(port)),
            None => (authority.to_string(), None),
        }
    };

    if host.is_empty() {
        return Err("URL has no host".into());
    }
    if !host.starts_with('[')
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!("host {host:?} contains invalid characters"));
    }

    let mut normalized_authority = host.to_ascii_lowercase();
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("port {port:?} is not a number"));
        }
        let parsed: u16 = port
            .parse()
            .map_err(|_| format!("port {port:?} is out of range"))?;
        if parsed == 0 {
            return Err("port 0 is not usable".into());
        }
        normalized_authority = format!("{normalized_authority}:{parsed}");
    }

    Ok(ParsedUrl {
        scheme,
        authority: normalized_authority,
        path,
    })
}

/// Whether `authority` names a loopback host (`127.0.0.1` or `[::1]`).
fn is_loopback_authority(authority: &str) -> bool {
    let host = if authority.starts_with('[') {
        match authority.split_once(']') {
            Some((host, _)) => format!("{host}]"),
            None => authority.to_string(),
        }
    } else {
        match authority.split_once(':') {
            Some((host, _)) => host.to_string(),
            None => authority.to_string(),
        }
    };
    host == "127.0.0.1" || host == "[::1]"
}

/// Validate and normalise a control-plane URL.
///
/// Rules, all of them deliberate:
///
/// * `https://` only — the document it returns picks the identity the relay
///   allow-list trusts, so plaintext is not acceptable;
/// * `http://127.0.0.1` and `http://[::1]` are allowed so local integration
///   tests can serve a document without a certificate;
/// * no query string, no fragment, no userinfo;
/// * scheme and host are lowercased and a trailing `/` is dropped, so
///   `https://X/` and `https://x` are the same cache bucket.
pub fn normalize_server_url(raw: &str) -> Result<String, DiscoveryError> {
    let parsed = parse_url(raw).map_err(|reason| DiscoveryError::InvalidUrl {
        url: raw.trim().to_string(),
        reason,
    })?;
    match parsed.scheme.as_str() {
        "https" => {}
        "http" => {
            if !is_loopback_authority(&parsed.authority) {
                return Err(DiscoveryError::InsecureScheme(raw.trim().to_string()));
            }
        }
        other => {
            return Err(DiscoveryError::InvalidUrl {
                url: raw.trim().to_string(),
                reason: format!("scheme {other:?} is not supported; use https"),
            });
        }
    }
    Ok(format!(
        "{}://{}{}",
        parsed.scheme, parsed.authority, parsed.path
    ))
}

/// Validate an `iroh` relay URL from a discovery document or a client config.
///
/// `iroh` relays speak `http(s)://`, and clients reach them over the network,
/// so plain `http` is rejected for anything but loopback.
pub fn validate_relay_url(raw: &str) -> Result<(), String> {
    let parsed = parse_url(raw)?;
    match parsed.scheme.as_str() {
        "https" => Ok(()),
        "http" if is_loopback_authority(&parsed.authority) => Ok(()),
        "http" => Err("relay over plain http is only allowed for loopback".into()),
        other => Err(format!("unsupported relay scheme {other:?}")),
    }
}

/// The discovery document URL for a control-plane base URL.
pub fn discovery_document_url(base: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), WELL_KNOWN_CONTROL_PATH)
}

// ---------------------------------------------------------------------------
// Trust decision
// ---------------------------------------------------------------------------

/// How a candidate `server_node_id` was trusted.
///
/// Serialised in `snake_case` because it is reported verbatim by
/// `meshly server status` and by the Desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustStatus {
    /// The config pins the NodeID and the document agreed.
    PinnedByConfig,
    /// A trusted root's signature over the document verified.
    VerifiedSignature,
    /// No pin, no usable signature: first contact, fingerprint recorded.
    TofuFirstUse,
    /// The fingerprint matched the cached one.
    TofuMatched,
    /// The fingerprint differs from the cached one. Always an error.
    TofuMismatch,
}

impl TrustStatus {
    /// Stable lowercase name, for logs and status documents.
    pub fn as_str(self) -> &'static str {
        match self {
            TrustStatus::PinnedByConfig => "pinned_by_config",
            TrustStatus::VerifiedSignature => "verified_signature",
            TrustStatus::TofuFirstUse => "tofu_first_use",
            TrustStatus::TofuMatched => "tofu_matched",
            TrustStatus::TofuMismatch => "tofu_mismatch",
        }
    }

    /// What to store as `trust_kind` in `server-cache.json`.
    pub fn cache_trust_kind(self) -> CacheTrustKind {
        match self {
            TrustStatus::PinnedByConfig => CacheTrustKind::Pinned,
            TrustStatus::VerifiedSignature => CacheTrustKind::Signature,
            TrustStatus::TofuFirstUse | TrustStatus::TofuMatched | TrustStatus::TofuMismatch => {
                CacheTrustKind::Tofu
            }
        }
    }
}

impl std::fmt::Display for TrustStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One trusted root key for discovery signatures.
///
/// A client may hold several so a key rotation does not need a flag day: the
/// document's `key_id` selects which one applies.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    /// Matches `DiscoverySignature::key_id`.
    pub key_id: String,
    /// The root's Ed25519 public key.
    pub key: VerifyingKey,
}

impl TrustAnchor {
    /// Build an anchor from an already-parsed key.
    pub fn new(key_id: impl Into<String>, key: VerifyingKey) -> Self {
        Self {
            key_id: key_id.into(),
            key,
        }
    }

    /// Build an anchor from a 64-hex Ed25519 public key.
    pub fn from_hex(key_id: impl Into<String>, hex_key: &str) -> Result<Self, DiscoveryError> {
        let key = crate::auth::parse_verifying_key_hex(hex_key.trim())
            .map_err(|_| DiscoveryError::InvalidTrustAnchor(hex_key.trim().to_string()))?;
        Ok(Self::new(key_id, key))
    }
}

/// Everything the trust decision looks at, passed as one struct so the
/// precedence cannot be reordered by accident at a call site.
pub struct TrustRequest<'a> {
    /// Normalised discovery URL; the cache bucket key.
    pub url: &'a str,
    /// The fetched (and structurally validated) document.
    pub document: &'a DiscoveryDocument,
    /// The NodeID this document's chosen entry advertises, canonical hex.
    pub candidate_node_id: &'a str,
    /// NodeID pinned in the config (`[server].node_id` or legacy
    /// `server_node_id`), canonical hex.
    pub pinned_node_id: Option<&'a str>,
    /// Roots this client trusts for signatures.
    pub anchors: &'a [TrustAnchor],
    /// The cache entry previously stored for `url`, if any.
    pub cached: Option<&'a ServerCacheEntry>,
}

/// Apply the trust state machine and say how the identity was accepted.
///
/// This is the only place the precedence lives. `TofuMismatch` and
/// `PinMismatch` are returned as errors on purpose: a caller that logs and
/// continues would defeat the whole relay allow-list.
pub fn decide_trust(request: TrustRequest<'_>) -> Result<TrustStatus, DiscoveryError> {
    // 1. An explicit pin in the config outranks everything: it is the operator
    //    saying "this is the identity, whatever the network says".
    if let Some(pinned) = request.pinned_node_id {
        return if pinned == request.candidate_node_id {
            Ok(TrustStatus::PinnedByConfig)
        } else {
            Err(DiscoveryError::PinMismatch {
                pinned: pinned.to_string(),
                candidate: request.candidate_node_id.to_string(),
            })
        };
    }

    // 2. A signature that verifies against a configured root is authoritative.
    //    Once a client has anchors or has seen a signature-verified document,
    //    a missing/unverifiable signature is a downgrade attempt and must fail
    //    closed rather than silently falling through to TOFU.
    let signature_required = !request.anchors.is_empty()
        || request
            .cached
            .is_some_and(|entry| entry.trust_kind == CacheTrustKind::Signature);
    if let Some(sig) = &request.document.signature {
        if let Some(anchor) = request.anchors.iter().find(|a| a.key_id == sig.key_id) {
            request.document.verify_signature(anchor)?;
            validate_signed_document(request.document, request.cached)?;
            return Ok(TrustStatus::VerifiedSignature);
        }
        if signature_required {
            return Err(DiscoveryError::MissingSignature);
        }
        // No anchors and no prior signature trust: an unverifiable signature
        // is the self-hosted operator case (a key nobody published), which is
        // treated exactly like an unsigned document below.
    } else if signature_required {
        return Err(DiscoveryError::MissingSignature);
    }

    // 3. Unverified: pin the fingerprint on first use, and refuse any change.
    match request.cached {
        None => Ok(TrustStatus::TofuFirstUse),
        Some(entry) => {
            let cached = normalize_node_id(&entry.pinned_node_id).ok_or_else(|| {
                DiscoveryError::TofuMismatch {
                    url: request.url.to_string(),
                    cached: entry.pinned_node_id.clone(),
                    candidate: request.candidate_node_id.to_string(),
                }
            })?;
            if cached == request.candidate_node_id {
                Ok(TrustStatus::TofuMatched)
            } else {
                Err(DiscoveryError::TofuMismatch {
                    url: request.url.to_string(),
                    cached,
                    candidate: request.candidate_node_id.to_string(),
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// server-cache.json
// ---------------------------------------------------------------------------

/// What kind of evidence pinned a cache entry's fingerprint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheTrustKind {
    /// Trust-on-first-use: nobody signed or pinned it.
    #[default]
    Tofu,
    /// A trusted root's signature verified.
    Signature,
    /// The config pins the NodeID; the cache is only an offline copy.
    Pinned,
}

/// One cached resolution, keyed by normalised discovery URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCacheEntry {
    /// The TOFU fingerprint (or the config pin): canonical 64 lowercase hex.
    pub pinned_node_id: String,
    /// How the fingerprint was established.
    #[serde(default)]
    pub trust_kind: CacheTrustKind,
    /// HTTP `ETag` of the document, so the next fetch can revalidate with
    /// `If-None-Match` instead of re-downloading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// Unix seconds of the fetch that produced this entry.
    pub fetched_at: i64,
    /// `servers[].id` of the entry that was selected, so an offline start
    /// picks the same server even when the document offers several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    /// The last document that passed trust, used verbatim when the control
    /// plane's HTTP endpoint is unreachable at startup.
    pub document: DiscoveryDocument,
}

impl ServerCacheEntry {
    /// The server this entry describes, preferring the recorded selection.
    pub fn selection(&self, region: Option<&str>) -> Result<ServerSelection, DiscoveryError> {
        if region.is_none()
            && let Some(id) = &self.server_id
            && let Some(entry) = self.document.servers.iter().find(|s| &s.id == id)
        {
            return entry.selection();
        }
        self.document.resolve_server(region)
    }

    /// Unix seconds at which this entry stops being fresh.
    pub fn expires_at(&self) -> i64 {
        self.fetched_at
            .saturating_add(self.document.effective_ttl_secs() as i64)
    }

    /// Whether `now` is still inside the document's TTL.
    pub fn is_fresh_at(&self, now: i64) -> bool {
        now < self.expires_at()
    }
}

/// The on-disk resolution cache: `<config_dir>/meshly/server-cache.json`.
///
/// Bucketed by normalised discovery URL, because one machine may talk to the
/// official control plane and to a self-hosted one from different profiles,
/// and each has its own fingerprint to remember.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCache {
    /// Cache schema version; [`SERVER_CACHE_VERSION`] today.
    #[serde(default = "default_cache_version")]
    pub version: u32,
    /// Entries keyed by normalised discovery URL.
    #[serde(default)]
    pub entries: BTreeMap<String, ServerCacheEntry>,
}

fn default_cache_version() -> u32 {
    SERVER_CACHE_VERSION
}

impl Default for ServerCache {
    fn default() -> Self {
        Self {
            version: SERVER_CACHE_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

impl ServerCache {
    /// `<config_dir>/meshly/server-cache.json`, beside the identity key.
    pub fn default_path() -> Result<PathBuf, DiscoveryError> {
        let base = crate::identity::config_dir().ok_or_else(|| DiscoveryError::CacheIo {
            path: PathBuf::from(SERVER_CACHE_FILE),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no platform config directory is known for this user",
            ),
        })?;
        Ok(Self::path_in(&base))
    }

    /// `<config_dir>/meshly/server-cache.json` for an explicit config dir.
    pub fn path_in(config_dir: &Path) -> PathBuf {
        config_dir
            .join(crate::identity::CONFIG_DIR_NAME)
            .join(SERVER_CACHE_FILE)
    }

    /// Load the cache. A missing file is an empty cache, not an error.
    ///
    /// A *malformed* file **is** an error: silently treating it as empty would
    /// downgrade the next start from `tofu_matched` to `tofu_first_use` and
    /// accept whatever identity the network offers.
    pub fn load(path: &Path) -> Result<Self, DiscoveryError> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(DiscoveryError::CacheIo {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let cache: Self =
            serde_json::from_slice(&bytes).map_err(|source| DiscoveryError::CacheParse {
                path: path.to_path_buf(),
                source,
            })?;
        if cache.version != SERVER_CACHE_VERSION {
            return Err(DiscoveryError::CacheVersion {
                path: path.to_path_buf(),
                found: cache.version,
            });
        }
        Ok(cache)
    }

    /// Write the cache atomically (`0600` on Unix).
    ///
    /// A `NamedTempFile` in the target directory, written, `sync_all`-ed and
    /// persisted with `persist` (which atomically replaces the destination on
    /// Unix and Windows alike). A crash mid-write leaves the previous cache
    /// intact instead of a truncated file, and Windows never has to unlink the
    /// destination first (which briefly made it look like a first-use cache).
    pub fn save(&self, path: &Path) -> Result<(), DiscoveryError> {
        let io_err = |source: std::io::Error| DiscoveryError::CacheIo {
            path: path.to_path_buf(),
            source,
        };
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(io_err)?;
        let bytes = serde_json::to_vec_pretty(self)?;

        let mut tmp = tempfile::Builder::new()
            .prefix(".server-cache.")
            .suffix(".tmp")
            .tempfile_in(parent)
            .map_err(io_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(io_err)?;
        }
        tmp.write_all(&bytes).map_err(io_err)?;
        tmp.write_all(b"\n").map_err(io_err)?;
        tmp.as_file().sync_all().map_err(io_err)?;
        tmp.persist(path).map_err(|e| io_err(e.error))?;
        Ok(())
    }

    /// The entry for a discovery URL, normalising the key first.
    pub fn entry(&self, url: &str) -> Option<&ServerCacheEntry> {
        let key = normalize_server_url(url).unwrap_or_else(|_| url.trim().to_string());
        self.entries.get(&key)
    }

    /// Insert or replace the entry for a discovery URL.
    pub fn record(&mut self, url: &str, entry: ServerCacheEntry) {
        let key = normalize_server_url(url).unwrap_or_else(|_| url.trim().to_string());
        self.entries.insert(key, entry);
    }

    /// Update the TOFU fingerprint for `url` and persist.
    ///
    /// This is the `meshly server trust` / "trust the new server" path: the
    /// only way a changed fingerprint becomes acceptable, and it is never
    /// called automatically.
    pub fn trust_server_fingerprint(
        &mut self,
        url: &str,
        node_id: &str,
        path: &Path,
    ) -> Result<(), DiscoveryError> {
        let key = normalize_server_url(url)?;
        let normalized =
            normalize_node_id(node_id).ok_or_else(|| DiscoveryError::InvalidNodeId {
                id: key.clone(),
                node_id: node_id.to_string(),
            })?;
        let entry = self
            .entries
            .get_mut(&key)
            .ok_or_else(|| DiscoveryError::CacheEntryMissing(key.clone()))?;
        entry.pinned_node_id = normalized;
        entry.fetched_at = now_unix_secs();
        self.save(path)
    }
}


/// Validate the `generated_at` of an already signature-verified document.
///
/// Two independent attacks are closed here: an old but genuinely signed
/// document replayed to roll the identity back, and an indefinitely old
/// document replayed when the local cache is gone. Monotonicity allows an
/// equal timestamp so a 304-cached document re-resolves unchanged.
fn validate_signed_document(
    document: &DiscoveryDocument,
    cached: Option<&ServerCacheEntry>,
) -> Result<(), DiscoveryError> {
    if let Some(entry) = cached
        && (entry.trust_kind == CacheTrustKind::Signature || entry.document.signature.is_some())
        && document.generated_at < entry.document.generated_at
    {
        return Err(DiscoveryError::SignedDocumentRollback {
            cached_generated_at: entry.document.generated_at,
            generated_at: document.generated_at,
        });
    }
    let now = now_unix_secs();
    if document.generated_at > now.saturating_add(MAX_DOCUMENT_CLOCK_SKEW_SECS) {
        return Err(DiscoveryError::SignedDocumentFromFuture {
            generated_at: document.generated_at,
            now,
            skew_secs: MAX_DOCUMENT_CLOCK_SKEW_SECS,
        });
    }
    if now.saturating_sub(document.generated_at) > MAX_SIGNED_DOCUMENT_AGE_SECS {
        return Err(DiscoveryError::SignedDocumentStale {
            generated_at: document.generated_at,
            now,
            max_age_secs: MAX_SIGNED_DOCUMENT_AGE_SECS,
        });
    }
    Ok(())
}

/// Unix seconds, or 0 if the system clock is before the epoch.
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    const URL: &str = "https://mesh.example.com";

    /// A real NodeID: `discovery` documents must carry dialable keys, and
    /// `iroh`'s parser rejects points that are not on the curve.
    fn node_id(seed: u8) -> String {
        crate::identity::canonical_node_id(&iroh::SecretKey::from_bytes(&[seed; 32]).public())
    }

    fn server_id() -> String {
        node_id(1)
    }

    fn other_id() -> String {
        node_id(2)
    }

    fn entry(id: &str, node_id: &str, region: Option<&str>) -> DiscoveryServerEntry {
        DiscoveryServerEntry {
            id: id.to_string(),
            name: None,
            node_id: node_id.to_string(),
            region: region.map(str::to_string),
            public_base_domain: None,
            addrs: Vec::new(),
            relay_url: None,
        }
    }

    fn document() -> DiscoveryDocument {
        DiscoveryDocument {
            version: DISCOVERY_SCHEMA_VERSION,
            generated_at: now_unix_secs(),
            ttl_secs: 300,
            default_server_id: "primary".to_string(),
            servers: vec![entry("primary", &server_id(), Some("global"))],
            signature: None,
        }
    }

    fn sign(mut doc: DiscoveryDocument, key: &SigningKey, key_id: &str) -> DiscoveryDocument {
        let msg = doc.canonical_signing_input().expect("canonical bytes");
        let sig = key.sign(&msg);
        doc.signature = Some(DiscoverySignature {
            alg: "Ed25519".to_string(),
            key_id: key_id.to_string(),
            sig: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        });
        doc
    }

    fn anchor(key: &SigningKey) -> TrustAnchor {
        TrustAnchor::new("test-root", key.verifying_key())
    }

    fn cache_entry(node_id: &str) -> ServerCacheEntry {
        let mut doc = document();
        doc.servers[0].node_id = node_id.to_string();
        ServerCacheEntry {
            pinned_node_id: node_id.to_string(),
            trust_kind: CacheTrustKind::Tofu,
            etag: None,
            fetched_at: 1_796_990_400,
            server_id: Some("primary".to_string()),
            document: doc,
        }
    }

    fn request<'a>(
        doc: &'a DiscoveryDocument,
        candidate: &'a str,
        pinned: Option<&'a str>,
        anchors: &'a [TrustAnchor],
        cached: Option<&'a ServerCacheEntry>,
    ) -> TrustRequest<'a> {
        TrustRequest {
            url: URL,
            document: doc,
            candidate_node_id: candidate,
            pinned_node_id: pinned,
            anchors,
            cached,
        }
    }

    /// Assert a failure without requiring `DiscoveryError: PartialEq`: the I/O
    /// and JSON variants keep their real `#[source]` errors, which are neither
    /// `Clone` nor comparable.
    fn assert_err<T: std::fmt::Debug>(
        result: Result<T, DiscoveryError>,
        check: impl Fn(&DiscoveryError) -> bool,
        what: &str,
    ) {
        match result {
            Ok(value) => panic!("expected {what}, got Ok({value:?})"),
            Err(err) => assert!(check(&err), "expected {what}, got {err:?}"),
        }
    }

    // -- document validation ------------------------------------------------

    #[test]
    fn accepts_the_documented_single_server_document() {
        document().validate().expect("valid document");
    }

    #[test]
    fn rejects_an_unknown_major_version() {
        let mut doc = document();
        doc.version = 2;
        assert_err(
            doc.validate(),
            |e| matches!(e, DiscoveryError::UnsupportedVersion { found: 2 }),
            "UnsupportedVersion",
        );
    }

    #[test]
    fn rejects_an_empty_server_list() {
        let mut doc = document();
        doc.servers.clear();
        assert_err(
            doc.validate(),
            |e| matches!(e, DiscoveryError::NoServers),
            "NoServers",
        );
    }

    #[test]
    fn rejects_a_default_id_that_is_not_listed() {
        let mut doc = document();
        doc.default_server_id = "nope".into();
        assert_err(
            doc.validate(),
            |e| matches!(e, DiscoveryError::UnknownDefaultServer(id) if id == "nope"),
            "UnknownDefaultServer",
        );
    }

    #[test]
    fn rejects_duplicate_and_malformed_server_ids() {
        let mut doc = document();
        doc.servers.push(entry("primary", &other_id(), Some("eu")));
        assert_err(
            doc.validate(),
            |e| matches!(e, DiscoveryError::DuplicateServerId(id) if id == "primary"),
            "DuplicateServerId",
        );

        let mut doc = document();
        doc.servers[0].id = "Primary".into();
        doc.default_server_id = "Primary".into();
        assert_err(
            doc.validate(),
            |e| matches!(e, DiscoveryError::InvalidServerId(id) if id == "Primary"),
            "InvalidServerId",
        );
    }

    #[test]
    fn rejects_a_malformed_node_id() {
        let mut doc = document();
        doc.servers[0].node_id = "not-a-node-id".into();
        assert_err(
            doc.validate(),
            |e| matches!(e, DiscoveryError::InvalidNodeId { node_id, .. } if node_id == "not-a-node-id"),
            "InvalidNodeId",
        );
    }

    #[test]
    fn rejects_an_insecure_relay_url() {
        let mut doc = document();
        doc.servers[0].relay_url = Some("http://relay.example.com".into());
        assert!(matches!(
            doc.validate(),
            Err(DiscoveryError::InvalidServerField {
                field: "relay_url",
                ..
            })
        ));

        doc.servers[0].relay_url = Some("https://relay.example.com".into());
        doc.validate().expect("https relay is fine");
    }

    #[test]
    fn rejects_an_unsupported_signature_algorithm() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut doc = sign(document(), &key, "test-root");
        doc.signature.as_mut().unwrap().alg = "RSA".into();
        assert_err(
            doc.validate(),
            |e| matches!(e, DiscoveryError::UnsupportedSignatureAlgorithm(alg) if alg == "RSA"),
            "UnsupportedSignatureAlgorithm",
        );
    }

    #[test]
    fn rejects_a_tampered_signature_encoding() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut doc = sign(document(), &key, "test-root");
        doc.signature.as_mut().unwrap().sig = "not-base64!".into();
        assert_err(
            doc.validate(),
            |e| matches!(e, DiscoveryError::BadSignatureEncoding),
            "BadSignatureEncoding",
        );
    }

    #[test]
    fn ttl_is_clamped_into_the_documented_range() {
        let mut doc = document();
        doc.ttl_secs = 1;
        assert_eq!(doc.effective_ttl_secs(), TTL_MIN_SECS);
        doc.ttl_secs = u64::MAX;
        assert_eq!(doc.effective_ttl_secs(), TTL_MAX_SECS);
        doc.ttl_secs = 600;
        assert_eq!(doc.effective_ttl_secs(), 600);
    }

    // -- selection ----------------------------------------------------------

    #[test]
    fn selects_the_default_server_without_a_region() {
        let doc = document();
        assert_eq!(doc.resolve_server(None).unwrap().id, "primary");
    }

    #[test]
    fn selects_by_region_and_lists_the_alternatives() {
        let mut doc = document();
        doc.servers.push(entry("eu-1", &other_id(), Some("eu")));
        let picked = doc.resolve_server(Some("EU")).expect("case-insensitive");
        assert_eq!(picked.id, "eu-1");
        assert_eq!(picked.node_id, other_id());

        match doc.resolve_server(Some("ap")) {
            Err(DiscoveryError::UnknownRegion { region, available }) => {
                assert_eq!(region, "ap");
                assert_eq!(available, vec!["global".to_string(), "eu".to_string()]);
            }
            other => panic!("expected UnknownRegion, got {other:?}"),
        }
    }

    #[test]
    fn a_selection_carries_the_dial_hints() {
        let mut doc = document();
        doc.servers[0].addrs = vec!["1.2.3.4:11204".parse().unwrap()];
        doc.servers[0].relay_url = Some("https://relay.example.com".into());
        let selection = doc.resolve_server(None).unwrap();
        assert_eq!(selection.node_id, server_id());
        assert_eq!(selection.addrs.len(), 1);
        assert_eq!(
            selection.relay_url.as_deref(),
            Some("https://relay.example.com")
        );
    }

    // -- normalisation ------------------------------------------------------

    #[test]
    fn node_ids_normalise_to_lowercase_hex() {
        let hex = server_id();
        assert_eq!(normalize_node_id(&hex).as_deref(), Some(hex.as_str()));
        assert_eq!(
            normalize_node_id(&hex.to_ascii_uppercase()).as_deref(),
            Some(hex.as_str())
        );
        // Unpadded base32 (the form `id --base32` prints) resolves to the same
        // key: 32 zero bytes encode as 52 'A's.
        assert_eq!(
            normalize_node_id(&"A".repeat(52)).as_deref(),
            Some("0".repeat(64).as_str())
        );
    }

    #[test]
    fn broken_node_ids_are_not_guessed_at() {
        for bad in [
            "",
            "   ",
            "abc",
            &"zz".repeat(32),
            &"a".repeat(63),
            &"A".repeat(51),
        ] {
            assert!(normalize_node_id(bad).is_none(), "rejects {bad:?}");
        }
    }

    #[test]
    fn server_urls_are_normalised() {
        assert_eq!(
            normalize_server_url(" HTTPS://Mesh.Example.com/// ").unwrap(),
            "https://mesh.example.com"
        );
        assert_eq!(
            normalize_server_url("https://mesh.example.com/base/").unwrap(),
            "https://mesh.example.com/base"
        );
        assert_eq!(
            normalize_server_url("http://127.0.0.1:8443").unwrap(),
            "http://127.0.0.1:8443"
        );
        assert_eq!(
            normalize_server_url("http://[::1]:8443").unwrap(),
            "http://[::1]:8443"
        );
    }

    #[test]
    fn server_urls_reject_plain_http_queries_and_fragments() {
        assert!(matches!(
            normalize_server_url("http://mesh.example.com"),
            Err(DiscoveryError::InsecureScheme(_))
        ));
        assert!(matches!(
            normalize_server_url("https://mesh.example.com/?a=1"),
            Err(DiscoveryError::InvalidUrl { .. })
        ));
        assert!(matches!(
            normalize_server_url("https://mesh.example.com/#x"),
            Err(DiscoveryError::InvalidUrl { .. })
        ));
        assert!(matches!(
            normalize_server_url("https://user:pw@mesh.example.com"),
            Err(DiscoveryError::InvalidUrl { .. })
        ));
        assert!(matches!(
            normalize_server_url("mesh.example.com"),
            Err(DiscoveryError::InvalidUrl { .. })
        ));
        assert!(matches!(
            normalize_server_url("https://mesh.example.com:notaport"),
            Err(DiscoveryError::InvalidUrl { .. })
        ));
        assert!(matches!(
            normalize_server_url("https://mesh.example.com:0"),
            Err(DiscoveryError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn the_document_url_is_built_from_the_normalised_base() {
        assert_eq!(
            discovery_document_url("https://mesh.example.com/"),
            "https://mesh.example.com/.well-known/meshly-control.json"
        );
    }

    // -- trust decision -----------------------------------------------------

    #[test]
    fn a_config_pin_outranks_everything() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        // A properly signed document whose NodeID differs from the pin must
        // still be refused: the pin is the operator's word, not the network's.
        let doc = sign(document(), &key, "test-root");
        let anchors = [anchor(&key)];
        let cached = cache_entry(&other_id());

        assert_eq!(
            decide_trust(request(
                &doc,
                &server_id(),
                Some(&server_id()),
                &anchors,
                Some(&cached)
            ))
            .unwrap(),
            TrustStatus::PinnedByConfig
        );

        match decide_trust(request(
            &doc,
            &other_id(),
            Some(&server_id()),
            &anchors,
            Some(&cached),
        )) {
            Err(DiscoveryError::PinMismatch { pinned, candidate }) => {
                assert_eq!(pinned, server_id());
                assert_eq!(candidate, other_id());
            }
            other => panic!("expected PinMismatch, got {other:?}"),
        }
    }

    #[test]
    fn a_verified_signature_is_trusted_and_updates_the_cache_kind() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let doc = sign(document(), &key, "test-root");
        let anchors = [anchor(&key)];
        let status = decide_trust(request(&doc, &server_id(), None, &anchors, None)).unwrap();
        assert_eq!(status, TrustStatus::VerifiedSignature);
        assert_eq!(status.as_str(), "verified_signature");
        assert_eq!(status.cache_trust_kind(), CacheTrustKind::Signature);
    }

    #[test]
    fn a_broken_signature_is_fail_closed() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let mut doc = sign(document(), &key, "test-root");
        // Tamper with a signed field: the signature no longer covers it.
        doc.servers[0].region = Some("evil".into());
        let anchors = [anchor(&key)];
        assert_err(
            decide_trust(request(&doc, &server_id(), None, &anchors, None)),
            |e| matches!(e, DiscoveryError::BadSignature),
            "BadSignature",
        );
        assert!(DiscoveryError::BadSignature.is_fail_closed());
    }

    #[test]
    fn configured_anchors_refuse_a_signature_from_an_unknown_root() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let doc = sign(document(), &key, "self-hosted-root");
        // Configured anchors are authoritative: a signature naming some other
        // key is exactly the downgrade an attacker would try by rewriting
        // `key_id`, so it must not silently fall through to TOFU.
        let other = SigningKey::from_bytes(&[4u8; 32]);
        let anchors = [anchor(&other)];
        assert_err(
            decide_trust(request(&doc, &server_id(), None, &anchors, None)),
            |e| matches!(e, DiscoveryError::MissingSignature),
            "MissingSignature",
        );
    }

    #[test]
    fn configured_anchors_refuse_a_stripped_signature() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let mut doc = sign(document(), &key, "test-root");
        doc.signature = None;
        let anchors = [anchor(&key)];
        assert_err(
            decide_trust(request(&doc, &server_id(), None, &anchors, None)),
            |e| matches!(e, DiscoveryError::MissingSignature),
            "MissingSignature",
        );
    }

    #[test]
    fn a_cached_signature_verified_entry_refuses_a_stripped_signature() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let signed = sign(document(), &key, "test-root");
        let mut cached = cache_entry(&server_id());
        cached.trust_kind = CacheTrustKind::Signature;
        cached.document = signed;
        let unsigned = document();
        // Even with no anchors configured in this process, a cache entry that
        // was established by signature must not regress to TOFU.
        assert_err(
            decide_trust(request(
                &unsigned,
                &server_id(),
                None,
                &[],
                Some(&cached),
            )),
            |e| matches!(e, DiscoveryError::MissingSignature),
            "MissingSignature",
        );
    }

    #[test]
    fn a_signature_verified_update_rejects_a_rollback() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let mut cached = cache_entry(&server_id());
        let mut old_doc = document();
        old_doc.generated_at -= 60;
        let old = sign(old_doc, &key, "test-root");
        let mut new_doc = document();
        new_doc.generated_at = old.generated_at - 1;
        let new = sign(new_doc, &key, "test-root");
        cached.trust_kind = CacheTrustKind::Signature;
        cached.document = old;
        let anchors = [anchor(&key)];
        assert_err(
            decide_trust(request(
                &new,
                &server_id(),
                None,
                &anchors,
                Some(&cached),
            )),
            |e| matches!(e, DiscoveryError::SignedDocumentRollback { .. }),
            "SignedDocumentRollback",
        );
    }

    #[test]
    fn a_signature_verified_equal_or_newer_document_is_accepted() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let mut cached = cache_entry(&server_id());
        let first = sign(document(), &key, "test-root");
        let same = first.clone();
        let mut newer_doc = document();
        newer_doc.generated_at = first.generated_at + 1;
        let newer = sign(newer_doc, &key, "test-root");
        cached.trust_kind = CacheTrustKind::Signature;
        cached.document = first;
        let anchors = [anchor(&key)];
        let status = decide_trust(request(
            &same,
            &server_id(),
            None,
            &anchors,
            Some(&cached),
        ))
        .unwrap();
        assert_eq!(status, TrustStatus::VerifiedSignature);
        let status = decide_trust(request(
            &newer,
            &server_id(),
            None,
            &anchors,
            Some(&cached),
        ))
        .unwrap();
        assert_eq!(status, TrustStatus::VerifiedSignature);
    }

    #[test]
    fn a_signed_document_cannot_be_ancient_or_from_the_future() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let anchors = [anchor(&key)];
        let mut stale_doc = document();
        stale_doc.generated_at = now_unix_secs() - MAX_SIGNED_DOCUMENT_AGE_SECS - 1;
        let stale = sign(stale_doc, &key, "test-root");
        assert_err(
            decide_trust(request(&stale, &server_id(), None, &anchors, None)),
            |e| matches!(e, DiscoveryError::SignedDocumentStale { .. }),
            "SignedDocumentStale",
        );
        let mut future_doc = document();
        future_doc.generated_at = now_unix_secs() + MAX_DOCUMENT_CLOCK_SKEW_SECS + 1;
        let future = sign(future_doc, &key, "test-root");
        assert_err(
            decide_trust(request(&future, &server_id(), None, &anchors, None)),
            |e| matches!(e, DiscoveryError::SignedDocumentFromFuture { .. }),
            "SignedDocumentFromFuture",
        );
    }

    #[test]
    fn tofu_pins_on_first_use_then_matches() {
        let doc = document();
        assert_eq!(
            decide_trust(request(&doc, &server_id(), None, &[], None)).unwrap(),
            TrustStatus::TofuFirstUse
        );
        let cached = cache_entry(&server_id());
        let status = decide_trust(request(&doc, &server_id(), None, &[], Some(&cached))).unwrap();
        assert_eq!(status, TrustStatus::TofuMatched);
        assert_eq!(status.as_str(), "tofu_matched");
        assert_eq!(status.cache_trust_kind(), CacheTrustKind::Tofu);
    }

    #[test]
    fn a_changed_fingerprint_is_fail_closed_and_names_both_fingerprints() {
        let doc = document();
        let cached = cache_entry(&other_id());
        match decide_trust(request(&doc, &server_id(), None, &[], Some(&cached))) {
            Err(DiscoveryError::TofuMismatch {
                url,
                cached,
                candidate,
            }) => {
                assert_eq!(url, URL);
                assert_eq!(cached, other_id());
                assert_eq!(candidate, server_id());
            }
            other => panic!("expected TofuMismatch, got {other:?}"),
        }
        assert_eq!(TrustStatus::TofuMismatch.as_str(), "tofu_mismatch");
    }

    #[test]
    fn an_unparseable_cached_fingerprint_is_also_fail_closed() {
        let doc = document();
        let mut cached = cache_entry(&other_id());
        cached.pinned_node_id = "garbage".into();
        assert!(matches!(
            decide_trust(request(&doc, &server_id(), None, &[], Some(&cached))),
            Err(DiscoveryError::TofuMismatch { .. })
        ));
    }

    // -- cache --------------------------------------------------------------

    #[test]
    fn cache_round_trips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SERVER_CACHE_FILE);
        let mut cache = ServerCache::default();
        cache.record(URL, cache_entry(&server_id()));
        cache.save(&path).expect("save");

        let loaded = ServerCache::load(&path).expect("load");
        assert_eq!(loaded, cache);
        assert_eq!(
            loaded
                .entry("https://mesh.example.com/")
                .unwrap()
                .pinned_node_id,
            server_id()
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_cache_is_written_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SERVER_CACHE_FILE);
        let mut cache = ServerCache::default();
        cache.record(URL, cache_entry(&server_id()));
        cache.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "the server cache must not be group/world readable"
        );
    }

    #[test]
    fn a_missing_cache_is_empty_but_a_corrupt_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SERVER_CACHE_FILE);
        assert_eq!(ServerCache::load(&path).unwrap(), ServerCache::default());

        std::fs::write(&path, b"{not json").unwrap();
        assert!(matches!(
            ServerCache::load(&path),
            Err(DiscoveryError::CacheParse { .. })
        ));
    }

    #[test]
    fn an_unknown_cache_version_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SERVER_CACHE_FILE);
        std::fs::write(&path, br#"{"version":99,"entries":{}}"#).unwrap();
        assert_err(
            ServerCache::load(&path),
            |e| matches!(e, DiscoveryError::CacheVersion { found: 99, .. }),
            "CacheVersion",
        );
    }

    #[test]
    fn trust_server_fingerprint_moves_the_pin_and_persists_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SERVER_CACHE_FILE);
        let mut cache = ServerCache::default();
        cache.record(URL, cache_entry(&other_id()));
        cache.save(&path).unwrap();

        cache
            .trust_server_fingerprint(URL, &server_id(), &path)
            .expect("trust the new fingerprint");
        assert_eq!(
            ServerCache::load(&path)
                .unwrap()
                .entry(URL)
                .unwrap()
                .pinned_node_id,
            server_id()
        );
        assert!(matches!(
            cache.trust_server_fingerprint(URL, "garbage", &path),
            Err(DiscoveryError::InvalidNodeId { .. })
        ));
        assert_err(
            cache.trust_server_fingerprint("https://other.example.com", &server_id(), &path),
            |e| matches!(e, DiscoveryError::CacheEntryMissing(url) if url == "https://other.example.com"),
            "CacheEntryMissing",
        );
    }

    #[test]
    fn a_cached_entry_reproduces_its_selection_offline_and_expires() {
        let entry = cache_entry(&server_id());
        assert_eq!(entry.selection(None).unwrap().id, "primary");
        assert!(entry.is_fresh_at(entry.fetched_at + 100));
        assert!(!entry.is_fresh_at(entry.expires_at()));
    }

    #[test]
    fn the_document_etag_tracks_the_exact_served_bytes() {
        let a = serde_json::to_vec(&document()).unwrap();
        let mut b = a.clone();
        // Whitespace matters: the tag is over the bytes on the wire, which is
        // what keeps a hosted, externally signed payload stable.
        b.push(b' ');

        let tag = document_etag(&a);
        assert_eq!(tag, document_etag(&a));
        assert_ne!(tag, document_etag(&b));
        assert!(tag.starts_with('"') && tag.ends_with('"'), "{tag}");
        assert_eq!(tag.len(), 2 + 32);
    }

    #[test]
    fn if_none_match_accepts_what_clients_actually_send() {
        let tag = document_etag(b"{}");
        assert!(etag_matches(Some(&tag), &tag));
        assert!(etag_matches(Some("*"), &tag));
        assert!(etag_matches(Some(&format!("W/{tag}")), &tag));
        assert!(etag_matches(Some(&format!("\"other\", {tag}")), &tag));

        assert!(!etag_matches(Some("\"other\""), &tag));
        assert!(!etag_matches(Some(""), &tag));
        assert!(!etag_matches(None, &tag));
    }

    #[test]
    fn the_public_validators_match_the_schema() {
        assert!(validate_server_id("primary").is_ok());
        assert!(validate_server_id("eu-1").is_ok());
        assert!(validate_server_id("Primary").is_err());
        assert!(validate_server_id("").is_err());
        assert!(validate_server_id(&"a".repeat(33)).is_err());

        assert!(validate_region_tag("ap").is_ok());
        assert!(validate_region_tag("us-east_1").is_ok());
        assert!(validate_region_tag("EU").is_err());
        assert!(validate_region_tag("").is_err());
    }

    #[test]
    fn anchors_can_be_built_from_hex_and_reject_garbage() {
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let hex = hex::encode(key.verifying_key().as_bytes());
        assert!(TrustAnchor::from_hex("root", &hex).is_ok());
        assert_err(
            TrustAnchor::from_hex("root", "nope"),
            |e| matches!(e, DiscoveryError::InvalidTrustAnchor(value) if value == "nope"),
            "InvalidTrustAnchor",
        );
    }

    #[test]
    fn saving_twice_replaces_the_cache_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SERVER_CACHE_FILE);
        let mut first = ServerCache::default();
        first.record(URL, cache_entry(&server_id()));
        first.save(&path).unwrap();

        let mut second = ServerCache::default();
        second.record(URL, cache_entry(&other_id()));
        second.save(&path).unwrap();

        assert_eq!(
            ServerCache::load(&path).unwrap().entry(URL).unwrap().pinned_node_id,
            other_id(),
            "persist must replace the previous cache atomically"
        );
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name != SERVER_CACHE_FILE)
            .collect();
        assert!(leftovers.is_empty(), "leftover files: {leftovers:?}");
    }

    #[test]
    fn a_failed_save_leaves_no_temp_file_behind() {
        let dir = tempfile::tempdir().unwrap();
        // A directory at the destination makes the final replace fail, which
        // is the one step that happens after the temp file exists.
        let path = dir.path().join(SERVER_CACHE_FILE);
        std::fs::create_dir(&path).unwrap();

        let mut cache = ServerCache::default();
        cache.record(URL, cache_entry(&server_id()));
        assert!(matches!(
            cache.save(&path),
            Err(DiscoveryError::CacheIo { .. })
        ));

        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }
}
