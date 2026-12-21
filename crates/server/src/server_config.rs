//! `server.toml`: the server-side schema.
//!
//! Everything a server may set lives here — the configured groups and the ad-hoc
//! group policy, the reply-bandwidth relay cap, the public HTTP ingress, the
//! per-endpoint limits, the local policy/licence/admin plane and the
//! entitlement-token mode. None of it is a client knob, so none of it can be
//! set from a `client.toml`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use meshly_core_config::config::{CommonConfig, ConfigError, REDACTED};
use meshly_core_proto::uuid::{redact_public_uuid, validate_public_uuid};

/// Server-side: a configured group.
///
/// Exactly one of `password` (a derived-scope group) or `group_token` (the
/// legacy shared token) must be set. With `password`, the server derives the
/// `scope_key` at startup and never keeps the plaintext password on the hot
/// path; with `group_token`, the token doubles as the group identifier.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    /// Group display name; informational only, must be unique per server.
    pub name: String,
    /// Group password. Mutually exclusive with `group_token`. Derived into a
    /// `scope_key` at startup; never logged or written to a status output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Legacy shared token. Mutually exclusive with `password`, and must not
    /// start with `g1:` (the derived-scope namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_token: Option<String>,
}

impl std::fmt::Debug for GroupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupConfig")
            .field("name", &self.name)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("group_token", &self.group_token.as_ref().map(|_| REDACTED))
            .finish()
    }
}

impl GroupConfig {
    /// The server-side group identifier: the derived `scope_key` for a
    /// password group, or the legacy token verbatim.
    ///
    /// `None` only for a hand-built config that sets neither field;
    /// `validate` rejects those.
    pub fn scope_key(&self) -> Option<String> {
        match (&self.password, &self.group_token) {
            (Some(password), _) => meshly_core_proto::group::derive_scope_key(&self.name, password).ok(),
            (None, Some(token)) => Some(token.clone()),
            (None, None) => None,
        }
    }

    /// Whether this is a legacy token group (as opposed to a derived one).
    pub fn is_legacy(&self) -> bool {
        self.group_token.is_some()
    }
}

/// Server-side: `[groups]` policy for dynamically created groups.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupsPolicyConfig {
    /// Create a group on the fly for a `Hello` whose `scope_key` is not
    /// pre-registered. `false` (the default) is the safe self-hosted
    /// baseline: only `[[group]]` entries are accepted.
    #[serde(default)]
    pub allow_adhoc: bool,
    /// Upper bound on live ad-hoc groups. `0` means unlimited. Ad-hoc groups
    /// are garbage-collected as soon as their last session drops, so this is
    /// a memory-exhaustion guard rather than a quota.
    #[serde(default)]
    pub max_adhoc_groups: usize,
}

/// Server-side: the local `[policy]` section.
///
/// This is the on-disk form of [`crate::policy_model::Policy`]: the same shape a
/// remote admin bundle carries, so a remote update swaps the data without
/// changing any call site.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Capability overrides, canonical (`meshly.core.relay`) or short
    /// (`relay`) names. `None` means [`CapabilitySet::free_defaults`]; when
    /// present, `mesh` is always added back (it is never disableable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
    #[serde(default)]
    pub quotas: QuotaConfig,
    #[serde(default)]
    pub publish: PublishPolicySection,
}

/// Server-side: `[auth]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// No entitlement enforcement (default; legacy behaviour).
    #[default]
    Off,
    /// Managed relay and public publish require a valid entitlement token.
    Required,
}

fn default_auth_clock_skew_secs() -> u64 {
    300
}

/// One entry in `[[auth.verifying_keys]]` or `[[admin.verifying_keys]]`.
///
/// `kid` follows the shared key-rotation contract
/// (`^[a-z0-9][a-z0-9._-]{0,31}$`), `public_key` is a 64-hex Ed25519 key, and
/// `status` is `active` (default) or `retiring`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyingKeyConfig {
    /// Stable key identifier used by tokens and admin requests.
    pub kid: String,
    /// 64-hex Ed25519 verifying key.
    pub public_key: String,
    /// Whether this key may still sign or only verifies retiring artifacts.
    #[serde(default)]
    pub status: meshly_core_proto::keyset::KeyStatus,
}

impl std::fmt::Debug for VerifyingKeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyingKeyConfig")
            .field("kid", &self.kid)
            .field("public_key", &REDACTED)
            .field("status", &self.status)
            .finish()
    }
}

/// Validate and build a [`meshly_core_proto::keyset::KeySet`] from config fields.
///
/// The legacy single `public_key` becomes the explicit legacy key for objects
/// without a `kid`; every `verifying_keys` entry is keyed by its `kid`. Errors
/// name the field and `kid`/reason, never the key material.
fn build_key_set(
    legacy_public_key: Option<&str>,
    entries: &[VerifyingKeyConfig],
) -> Result<meshly_core_proto::keyset::KeySet, String> {
    let mut set = meshly_core_proto::keyset::KeySet::new();
    if let Some(hex) = legacy_public_key {
        let key = meshly_core_proto::auth::parse_verifying_key_hex(hex)
            .map_err(|err| format!("public_key: {err}"))?;
        set.set_legacy_key(key);
    }
    for (idx, entry) in entries.iter().enumerate() {
        let kid = meshly_core_proto::keyset::KeyId::new(&entry.kid)
            .map_err(|err| format!("verifying_keys[{idx}].kid {:?}: {err}", entry.kid))?;
        let key = meshly_core_proto::auth::parse_verifying_key_hex(&entry.public_key).map_err(|err| {
            format!(
                "verifying_keys[{idx}].public_key (kid {:?}): {err}",
                entry.kid
            )
        })?;
        set.insert(kid, key, entry.status).map_err(|err| {
            format!("verifying_keys[{idx}].kid {:?}: {err}", entry.kid)
        })?;
    }
    Ok(set)
}

/// Server-side: `[auth]` entitlement-token policy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub mode: AuthMode,
    /// 64-hex Ed25519 public key of the web control plane. Required when
    /// `mode = "required"`; validated whenever present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Accepted issuer; defaults to [`meshly_core_proto::defaults::DEFAULT_WEB_URL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Clock skew for `iat`/`exp`, in seconds (default 300).
    #[serde(default = "default_auth_clock_skew_secs")]
    pub clock_skew_secs: u64,
    /// Trusted keyed verifying keys (`[[auth.verifying_keys]]`). The legacy
    /// single `public_key` remains the key for tokens with no `kid`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifying_keys: Vec<VerifyingKeyConfig>,
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthConfig")
            .field("mode", &self.mode)
            .field("public_key", &self.public_key.as_ref().map(|_| REDACTED))
            .field("issuer", &self.issuer)
            .field("clock_skew_secs", &self.clock_skew_secs)
            .field("verifying_keys", &self.verifying_keys)
            .finish()
    }
}

impl AuthConfig {
    /// Issuer used for verification.
    pub fn issuer(&self) -> &str {
        self.issuer
            .as_deref()
            .unwrap_or(meshly_core_proto::auth::DEFAULT_ISSUER)
    }

    /// Clock skew clamped to a sane range.
    pub fn clock_skew(&self) -> i64 {
        self.clock_skew_secs.min(i64::MAX as u64) as i64
    }

    /// Resolve and validate the trusted key set.
    pub fn key_set(&self) -> Result<meshly_core_proto::keyset::KeySet, String> {
        build_key_set(self.public_key.as_deref(), &self.verifying_keys)
    }
}

/// Server-side: `[admin]` — the local and managed-remote control plane.
///
/// The local binding (Unix socket and/or loopback TCP) is always available
/// under the Free `admin` capability. The public `listen` binding is
/// **managed-only**: a standalone server must refuse to start with it.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Directory for the persisted `state.json` snapshot and the default
    /// `admin.sock`. Defaults to `<config_dir>/meshly-core/state`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    /// Start the local admin listener. Default `true`; only an explicit
    /// `false` turns it off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_enabled: Option<bool>,
    /// Unix-domain socket path. Defaults to `<state_dir>/admin.sock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_socket: Option<PathBuf>,
    /// Optional loopback TCP binding for local admin (Windows compatibility,
    /// and `ctl --url http://127.0.0.1:PORT`). Must be a loopback address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_listen: Option<SocketAddr>,
    /// Public HTTPS admin binding. **Managed-only**; requires TLS and a web
    /// request-signing public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    /// PEM certificate chain for the remote listener. Requires `tls_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for the remote listener. Requires `tls_cert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    /// Source networks whose `X-Forwarded-For`/`CF-Connecting-IP` is believed.
    /// Empty (the default) means never trust proxy headers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_cidrs: Vec<String>,
    /// 64-hex Ed25519 public key the web control plane signs requests with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Trusted keyed verifying keys (`[[admin.verifying_keys]]`). The legacy
    /// single `public_key` remains the key for requests with no key id header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifying_keys: Vec<VerifyingKeyConfig>,
}

impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field("state_dir", &self.state_dir)
            .field("local_enabled", &self.local_enabled)
            .field("local_socket", &self.local_socket)
            .field("local_listen", &self.local_listen)
            .field("listen", &self.listen)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("trusted_cidrs", &self.trusted_cidrs)
            .field("public_key", &self.public_key.as_ref().map(|_| REDACTED))
            .field("verifying_keys", &self.verifying_keys)
            .finish()
    }
}

impl AdminConfig {
    /// Whether the local admin listener should start.
    pub fn local_enabled(&self) -> bool {
        self.local_enabled.unwrap_or(true)
    }

    /// Parsed `trusted_cidrs`; typos are rejected by `validate`.
    pub fn trusted_proxies(&self) -> Vec<crate::net::IpCidr> {
        self.trusted_cidrs
            .iter()
            .filter_map(|s| crate::net::IpCidr::parse(s).ok())
            .collect()
    }

    /// Resolve and validate the trusted key set.
    pub fn key_set(&self) -> Result<meshly_core_proto::keyset::KeySet, String> {
        build_key_set(self.public_key.as_deref(), &self.verifying_keys)
    }

    /// Resolve the state directory.
    pub fn state_dir(&self) -> Option<PathBuf> {
        self.state_dir
            .clone()
            .or_else(|| meshly_core_proto::config_dir().map(|base| base.join("meshly-core").join("state")))
    }

    /// Resolve the local Unix socket path (`None` on platforms without one).
    pub fn local_socket(&self) -> Option<PathBuf> {
        self.local_socket
            .clone()
            .or_else(|| self.state_dir().map(|d| d.join("admin.sock")))
    }
}

/// Server-side: `[license]`.
///
/// Only the file location is configurable. Trusted licence public keys are
/// compiled (`LICENSE_PUBLIC_KEYS`) or supplied through the comma-separated
/// `MESHLY_LICENSE_PUBKEY` env override, never TOML. `mode`, capabilities and
/// quotas are strictly what the signed payload says — a TOML `mode` key is
/// rejected by `deny_unknown_fields` on purpose.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseConfig {
    /// Path to the licence JSON payload. Defaults to
    /// `<config_dir>/meshly-core/license.json`; the signature is
    /// `<path>.minisig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

/// Server-side: `[policy.quotas]`.
///
/// Every cap is optional and `None` means unlimited, which is the Free/Pro
/// standalone default (decision 10: self-hosting is not metered). Only
/// managed installations set values.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_max_endpoints: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_max_conns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_retention_days: Option<u32>,
}

/// Server-side: `[policy.publish]`.
///
/// Note this is nested under `[policy]` on purpose: the top-level `publish`
/// key already belongs to `[[publish]]` (array-of-tables), and TOML forbids
/// using one key for both a table and an array-of-tables.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishPolicySection {
    /// `"open"` (default, v1 behaviour) or `"allowlist"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<String>,
}

impl PolicyConfig {
    /// Convert the TOML section into the runtime [`Policy`] document.
    ///
    /// Always guarantees `Capability::Mesh`: a config that omits it (or that
    /// a future remote bundle omits it) still has a working data plane.
    pub fn to_policy(&self) -> Result<crate::policy_model::Policy, crate::policy_model::PolicyError> {
        use crate::policy_model::{
            Capability, CapabilitySet, POLICY_SCHEMA_VERSION, Policy, PolicySource,
            PublishAdmission,
        };

        let capabilities = match &self.capabilities {
            Some(names) => {
                let mut set: CapabilitySet = names
                    .iter()
                    .map(|n| Capability::parse(n).map_err(crate::policy_model::PolicyError::from))
                    .collect::<Result<_, _>>()?;
                // The data plane is never disableable, even if a config
                // forgets to list it.
                set.insert(Capability::Mesh);
                set
            }
            None => CapabilitySet::free_defaults(),
        };

        let admission = match self.publish.admission.as_deref() {
            None | Some("open") => PublishAdmission::Open,
            Some("allowlist") => PublishAdmission::Allowlist,
            Some(other) => {
                return Err(crate::policy_model::PolicyError::UnknownAdmission(
                    other.to_string(),
                ));
            }
        };

        Ok(Policy {
            schema_version: POLICY_SCHEMA_VERSION,
            rev: 0,
            source: PolicySource::Local,
            capabilities,
            quotas: crate::policy_model::QuotaTable {
                max_sessions: self.quotas.max_sessions,
                publish_max_endpoints: self.quotas.publish_max_endpoints,
                publish_max_conns: self.quotas.publish_max_conns,
                relay_bytes_per_sec: self.quotas.relay_bytes_per_sec,
                audit_retention_days: self.quotas.audit_retention_days.unwrap_or(0),
            },
            publish_admission: admission,
        })
    }
}

/// Server-side: heartbeat tuning.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatConfig {
    /// Seconds between heartbeats sent by the server to each client.
    pub interval_secs: u64,
    /// Seconds without a heartbeat before a client is declared offline.
    pub timeout_secs: u64,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            interval_secs: 30,
            timeout_secs: 90,
        }
    }
}

/// Server-side: relay-plane tuning.
///
/// **Server-only.** Caps the rate at which the relay forwards **replies**
/// (provider → consumer) through the server. The cap is enforced per
/// active connection; each connection's limit can later be changed
/// dynamically via the rate-handle registry held by
/// `meshly_core_server::registry::ServerState`.
///
/// This type is part of the common crate because `server.toml` deserializes
/// into it; it is re-exported like every other section type, but it is
/// server-authoritative and a client file cannot carry a `[relay]` section at
/// all — the client schema has no such field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// Master switch for reply-bandwidth throttling.
    ///
    /// `false` (the default) bypasses the rate limiter entirely: the
    /// relay forwards all reply bytes as fast as the underlying QUIC
    /// streams allow, and per-consumer overrides are parsed but not
    /// applied. `true` engages the limiter using `bytes_per_sec` as
    /// the default cap, with `rate_overrides` taking precedence for
    /// specific consumers.
    #[serde(default)]
    pub enabled: bool,

    /// Per-connection reply bandwidth cap in **bytes per second**
    /// applied to consumers that don't appear in `rate_overrides`.
    /// `0` disables throttling (unlimited) **for that specific
    /// consumer** — the master `enabled` switch still governs whether
    /// throttling runs at all.
    ///
    /// Only consulted when `enabled = true`. Defaults to 100 KiB/s
    /// (102_400 bytes/s) when omitted, but that value is harmless if
    /// the master switch is off.
    #[serde(default = "default_relay_bytes_per_sec")]
    pub bytes_per_sec: u64,

    /// Per-consumer overrides keyed by the consumer's EndpointID (as
    /// 64-char hex or unpadded base32). When a consumer opens a
    /// relayed tunnel, the server looks it up here and uses the
    /// override as the initial rate for that connection. Consumers not
    /// listed fall back to `bytes_per_sec` above.
    ///
    /// The data plane's `DataOpen` frame carries the consumer's own
    /// NodeID so the server can match it against this table; if the
    /// frame's `consumer_node_id` doesn't match the connection's
    /// `remote_id()` the server rejects the open. Like `bytes_per_sec`,
    /// these rows only take effect when `enabled = true`.
    #[serde(
        default,
        rename = "rate_override",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rate_overrides: Vec<RelayRateOverride>,
}

fn default_relay_bytes_per_sec() -> u64 {
    100 * 1024
}

/// `[http].discovery` defaults to on: without it a client that only knows a URL
/// cannot learn this server's NodeID, which is the permissionless self-hosting
/// path.
fn default_discovery() -> bool {
    true
}

impl Default for RelayConfig {
    fn default() -> Self {
        // Master switch is OFF by default: rate limiting is opt-in.
        // The 100 KiB/s default for `bytes_per_sec` is dormant in that
        // state; flipping `enabled = true` activates it.
        Self {
            enabled: false,
            bytes_per_sec: default_relay_bytes_per_sec(),
            rate_overrides: Vec::new(),
        }
    }
}

/// Server-side: one row of the per-consumer rate-override table.
///
/// `node_id` is the consumer's EndpointID, accepted in the same string
/// forms as the rest of the project (hex is what `EndpointId::to_string()`
/// prints; unpadded base32 is also recognized — see `parse_endpoint_id`).
/// `bytes_per_sec = 0` means
/// unlimited for that specific consumer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRateOverride {
    pub node_id: String,
    pub bytes_per_sec: u64,
}

/// Server-side: public HTTP ingress (`[http]`).
///
/// Requests arrive on `listen` addressed to `{uuid}.{base_domain}`; the
/// server resolves the uuid to a provider and relays the request over the
/// QUIC tunnel. TLS is optional: with neither `tls_cert` nor `tls_key` the
/// listener speaks plain HTTP, which is what a co-located reverse proxy or a
/// local end-to-end test wants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    /// Public base domain, e.g. `mesh.example.com`. The uuid is the
    /// leftmost DNS label: `https://{uuid}.{base_domain}`.
    pub base_domain: String,
    /// Address the ingress listens on, e.g. `0.0.0.0:443`.
    pub listen: SocketAddr,
    /// PEM certificate chain for the TLS listener. Requires `tls_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for the TLS listener. Requires `tls_cert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    /// Scheme published in the URL returned by `PublishOk`, i.e. what a
    /// visitor should type.
    ///
    /// Defaults to `https`, which is right for the production setup (TLS
    /// terminated by this listener or by a front proxy). Set it to `http`
    /// only for a plaintext deployment, where `https` would be a dead link.
    /// This never affects `X-Forwarded-Proto`, which reports what the visitor
    /// actually used: the trusted proxy's value when there is one, otherwise
    /// this listener's own scheme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_scheme: Option<String>,
    /// Source networks whose `CF-Connecting-IP` header is believed.
    ///
    /// **Empty by default: no proxy header is trusted**, so the recorded
    /// source is always the TCP peer. Add the Cloudflare ranges (or your own
    /// load balancer's) only when this listener is genuinely behind them;
    /// otherwise anyone who can reach the origin can spoof the source and
    /// bypass per-IP rate limiting. A co-located reverse proxy on loopback
    /// (the supported Caddy deployment) is the narrow case:
    /// `["127.0.0.1/32", "::1/128"]` together with a loopback bind. This is
    /// "who my proxy is", not a trusted internet range. Accepts
    /// `addr/prefix` or a bare address (`/32`, `/128`).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        rename = "trusted_proxy_cidrs"
    )]
    pub trusted_proxy_cidrs: Vec<String>,
    /// Hard wall-clock cap for one visitor request, in seconds, covering
    /// the provider dial, the response head and the whole body stream.
    /// Defaults to 300 (5 minutes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_secs: Option<u64>,
    /// Demand a verified client certificate on every TLS connection.
    ///
    /// This is the **preferred** way to prove an origin connection really
    /// came from Cloudflare (Authenticated Origin Pulls): Cloudflare presents
    /// a certificate issued by its Origin Pull CA, and a direct connection to
    /// the origin fails during the TLS handshake. Defaults to `false`, which
    /// keeps every pre-mTLS deployment behaving exactly as before.
    ///
    /// Requires `tls_cert` + `tls_key`; `validate` rejects it without
    /// them (there is no client certificate on a plaintext listener).
    #[serde(default)]
    pub require_client_cert: bool,
    /// PEM bundle of the trust anchors for `require_client_cert`.
    ///
    /// Absent means the built-in Cloudflare Origin Pull CA
    /// (`crates/server/assets/cloudflare-origin-pull-ca.pem`, inlined at
    /// compile time). Point this at your own CA's certificate to protect an
    /// origin behind a different front proxy. Setting it while
    /// `require_client_cert = false` is rejected: an inert trust bundle is a
    /// misleading config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca_pem: Option<PathBuf>,
    /// Serve the control-plane discovery document on the bare `base_domain`.
    ///
    /// Defaults to `true`: a client that names only `[server] url = …` needs
    /// `GET /.well-known/meshly-control.json` to find this server's NodeID.
    /// Turning it off is for an install that no client should discover (e.g. a
    /// private deployment behind `meshly import` codes only).
    #[serde(default = "default_discovery")]
    pub discovery: bool,
    /// Logical id of this server inside the discovery document
    /// (`[a-z0-9-]{1,32}`). Defaults to `"primary"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    /// Display name for the document; defaults to `base_domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// Region tag (`[a-z0-9_-]`), so a client can select this server from a
    /// multi-server document with `[server].region`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Direct `ip:port` hints published in the document, for a client that can
    /// reach this server before DNS or the relay view settles. Empty by
    /// default, which is right for anything reachable by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_addrs: Vec<SocketAddr>,
    /// Custom `iroh` relay published in the document, if this server does not
    /// use the default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Host an externally produced (and possibly signed) v1 document verbatim.
    ///
    /// For the official multi-region setup: the file is validated as a v1
    /// `DiscoveryDocument` at startup and then served **byte for byte**, never
    /// re-serialised, because a re-serialisation would break the Ed25519
    /// signature over the canonical bytes. The server never holds the signing
    /// key. Setting this makes `server_id` / `server_name` / `region` /
    /// `public_addrs` / `relay_url` meaningless, so combinations are rejected
    /// rather than silently ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_payload_path: Option<PathBuf>,
}

impl HttpConfig {
    /// Whether the listener terminates TLS itself.
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
    }

    /// The scheme this listener actually speaks, used for
    /// `X-Forwarded-Proto`.
    pub fn scheme(&self) -> &'static str {
        if self.tls_enabled() { "https" } else { "http" }
    }

    /// The scheme published to visitors (`PublishOk.url`). Defaults to
    /// `https` even on a plaintext listener, because that listener is
    /// normally fed by a TLS-terminating proxy.
    pub fn public_url_scheme(&self) -> &str {
        self.public_scheme.as_deref().unwrap_or("https")
    }

    /// Where the client-certificate trust roots come from, for the startup
    /// log and `--status`. Never the PEM content itself.
    ///
    /// `n/a` when client certificates are off (including every plaintext
    /// listener): there is nothing to trust.
    pub fn client_ca_label(&self) -> &'static str {
        if !self.require_client_cert {
            "n/a"
        } else if self.client_ca_pem.is_some() {
            "custom"
        } else {
            "builtin-cloudflare-aop"
        }
    }

    /// Parsed `trusted_proxy_cidrs`. `validate` already rejected
    /// typos; an unparseable entry here is skipped defensively.
    pub fn trusted_proxies(&self) -> Vec<crate::net::IpCidr> {
        self.trusted_proxy_cidrs
            .iter()
            .filter_map(|s| crate::net::IpCidr::parse(s).ok())
            .collect()
    }

    /// Per-request wall-clock cap. `None` (omitted) and `0` both mean the
    /// 300 s default; `validate` rejects `0` so this only guards a
    /// hand-built config.
    pub fn max_request(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.max_request_secs.unwrap_or(300).max(1))
    }

    /// `servers[].id` this server publishes. Defaults to `"primary"`.
    pub fn server_id(&self) -> &str {
        self.server_id.as_deref().unwrap_or("primary")
    }

    /// Human-readable name in the document; the base domain unless overridden.
    pub fn server_name(&self) -> &str {
        self.server_name.as_deref().unwrap_or(&self.base_domain)
    }

    /// Public discovery URL, when discovery is enabled.
    ///
    /// Uses the scheme visitors are told to use (`public_url_scheme`), because
    /// that is where a client's TLS will actually terminate (Caddy in the
    /// supported deployment).
    pub fn discovery_url(&self) -> Option<String> {
        self.discovery.then(|| {
            format!(
                "{}://{}{}",
                self.public_url_scheme(),
                self.base_domain,
                meshly_core_proto::discovery::WELL_KNOWN_CONTROL_PATH
            )
        })
    }
}

/// Server-side: one row of the per-endpoint limit table (`[[publish]]`).
///
/// Under `publish_admission = "open"` these rows only clamp per-endpoint
/// limits; under `"allowlist"` they are also the admission key, so a uuid is
/// publishable only when listed here (and, when `provider` is set, only from
/// that NodeID).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishPolicyConfig {
    /// Public uuid (canonical lowercase v4, 36 chars).
    pub uuid: String,
    /// Provider NodeID this row is bound to. When set, `Publish` is admitted
    /// only if the caller's NodeID matches exactly under
    /// `publish_admission = "allowlist"`; `None` allows any provider in the
    /// group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Concurrent in-flight requests for this uuid.
    #[serde(default = "default_publish_max_conns")]
    pub max_conns: u32,
    /// Per-endpoint cap in bytes per second. `0` = unlimited. Parsed; v1
    /// enforces concurrency, per-IP rate and timeouts, not bandwidth (see
    /// `server/src/http.rs`).
    #[serde(default)]
    pub bytes_per_sec: u64,
    /// **Response-body idle timeout** in seconds: if no frame arrives for
    /// this long, the stream is aborted and its concurrency permit released.
    /// This is not a response-head deadline and not a keep-alive idle limit;
    /// the total request cap is `[http].max_request_secs`.
    #[serde(default = "default_publish_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

impl std::fmt::Debug for PublishPolicyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishPolicyConfig")
            .field("uuid", &redact_public_uuid(&self.uuid))
            .field("provider", &self.provider)
            .field("max_conns", &self.max_conns)
            .field("bytes_per_sec", &self.bytes_per_sec)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .finish()
    }
}

fn default_publish_max_conns() -> u32 {
    64
}

fn default_publish_idle_timeout_secs() -> u64 {
    120
}

/// The `server.toml` schema.
///
/// Only server-authoritative keys exist here: the configured group registry, the
/// local policy, licence and admin plane, the domain-wide relay and ingress
/// settings and the per-endpoint publish limits. Client-side sections are
/// absent, so `deny_unknown_fields` turns a stray `[[expose]]` or
/// `server_node_id` into a parse error instead of a silently ignored key.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Common fields shared by both server and client (logging, identity path).
    #[serde(default)]
    pub common: CommonConfig,
    /// The groups this server manages (`[[group]]`).
    #[serde(default, rename = "group", skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupConfig>,
    /// Ad-hoc group policy (`[groups]`).
    ///
    /// `Some` only when the TOML contains a `[groups]` section. A server that
    /// omits it gets [`GroupsPolicyConfig::default`] (no ad-hoc groups, which
    /// is the safe self-hosted baseline).
    #[serde(default, rename = "groups", skip_serializing_if = "Option::is_none")]
    pub groups_policy: Option<GroupsPolicyConfig>,
    /// Heartbeat tuning.
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    /// Relay tuning (bandwidth limits, etc).
    ///
    /// `Some` only when the TOML contains a `[relay]` section. A server config
    /// that omits it deserializes to `None` and falls back to
    /// [`RelayConfig::default`] at use time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayConfig>,
    /// Public HTTP ingress (`[http]`).
    ///
    /// `Some` only when the TOML contains an `[http]` section; a server that
    /// omits it does not serve public HTTP endpoints at all, and `Publish`
    /// frames are refused with a `ControlError`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpConfig>,
    /// Per-endpoint v1 limits (`[[publish]]`).
    ///
    /// v1 has **no allow-list**: any connection that passed the group-token
    /// handshake may publish one of its own services. These rows therefore
    /// only carry limits; a `[[publish]]` row with an unknown uuid is inert.
    #[serde(default, rename = "publish", skip_serializing_if = "Vec::is_empty")]
    pub publish: Vec<PublishPolicyConfig>,
    /// The local policy (capabilities, quotas, publish admission).
    ///
    /// `Some` only when the TOML contains a `[policy]` section. Absent means
    /// [`Policy::default_free`] (mesh/relay/publish/admin, no quotas, open
    /// admission) — the behaviour of a server with no `[policy]` section at
    /// all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyConfig>,
    /// Offline licence file location (`[license]`).
    ///
    /// Absent means "look in the default location"
    /// ([`crate::license_file::default_license_path`]). There is deliberately **no
    /// `mode` key**: the server mode comes only from a verified licence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<LicenseConfig>,
    /// The admin control plane (`[admin]`).
    ///
    /// Absent means "local admin under the default state directory, no remote
    /// listener".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<AdminConfig>,
    /// Entitlement-token enforcement (`[auth]`).
    ///
    /// `mode = "required"` means managed relay and public publish need a
    /// valid token; the peer mesh (direct P2P) never does. There is no TOML
    /// field for a token itself — secrets stay out of config files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthConfig>,
}

/// Redacting `Debug` for the whole config tree.
///
/// Every nested struct redacts its own secrets, and the impl stays manual so a
/// field can never end up in a derived `Debug` by accident.
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("common", &self.common)
            .field("groups", &self.groups)
            .field("groups_policy", &self.groups_policy)
            .field("heartbeat", &self.heartbeat)
            .field("relay", &self.relay)
            .field("http", &self.http)
            .field("publish", &self.publish)
            .field("policy", &self.policy)
            .field("license", &self.license)
            .field("admin", &self.admin)
            .field("auth", &self.auth)
            .finish()
    }
}

impl ServerConfig {
    /// Load a `ServerConfig` from a TOML file and validate it.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        Self::load_from_str(&text)
    }

    /// Parse and validate a `ServerConfig` from a TOML string.
    pub fn load_from_str(text: &str) -> Result<Self, ConfigError> {
        let cfg: ServerConfig = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate the configuration: at least one group source, one scope key per
    /// group, and the per-section constraints of relay, ingress, publish
    /// limits, policy, auth, admin and licence.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_sections()?;

        let v = |s: String| ConfigError::Validate(s);

        // Logging level sanity.
        match self.common.logging.level.as_str() {
            "trace" | "debug" | "info" | "warn" | "error" => {}
            other => return Err(v(format!("unknown logging.level: {other:?}"))),
        }

        Ok(())
    }

    /// The per-section server rules, split out so [`ServerConfig::validate`]
    /// stays a flat sequence.
    fn validate_sections(&self) -> Result<(), ConfigError> {
        let v = |s: String| ConfigError::Validate(s);
        let policy = self.groups_policy.clone().unwrap_or_default();
        if self.groups.is_empty() && !policy.allow_adhoc {
            return Err(v(
                "server config needs at least one [[group]], or [groups] with allow_adhoc = true"
                    .into(),
            ));
        }

        // Display names only have to be unique among legacy token groups:
        // their name is the only human identity they have. For password
        // groups the identity is `(name, password)`, so two rows may share a
        // display name as long as their derived scope keys differ (decision
        // G2: same name + different password = two isolated groups).
        let mut seen_legacy_names = std::collections::HashSet::new();
        let mut seen_scopes = std::collections::HashSet::new();
        for g in &self.groups {
            match (&g.password, &g.group_token) {
                (Some(_), Some(_)) => {
                    return Err(v(format!(
                        "group {:?}: set either `password` or `group_token`, not both",
                        g.name
                    )));
                }
                (None, None) => {
                    return Err(v(format!(
                        "group {:?}: one of `password` or `group_token` is required",
                        g.name
                    )));
                }
                (Some(password), None) => {
                    meshly_core_proto::group::validate_group_name(&g.name)
                        .map_err(|err| v(format!("group {:?}: {err}", g.name)))?;
                    meshly_core_proto::group::validate_group_password(password)
                        .map_err(|err| v(format!("group {:?}: {err}", g.name)))?;
                }
                (None, Some(token)) => {
                    if !seen_legacy_names.insert(g.name.as_str()) {
                        return Err(v(format!("duplicate group name: {:?}", g.name)));
                    }
                    if token.is_empty() {
                        return Err(v(format!("group {:?}: group_token is empty", g.name)));
                    }
                    if meshly_core_proto::group::has_derived_scope_prefix(token) {
                        return Err(v(format!(
                            "group {:?}: legacy group_token must not start with `g1:` \
                             (that prefix is reserved for derived scope keys)",
                            g.name
                        )));
                    }
                }
            }
            let scope = g
                .scope_key()
                .ok_or_else(|| v(format!("group {:?}: could not derive a scope key", g.name)))?;
            if !seen_scopes.insert(scope) {
                return Err(v(format!(
                    "group {:?}: another [[group]] resolves to the same scope key \
                     (same name and password)",
                    g.name
                )));
            }
        }

        // `[policy]`: unknown capability names or admission values are typos
        // that would silently gate the wrong thing, so they fail load. `0`
        // numeric caps are rejected because "0" would be ambiguous between
        // "unlimited" and "blocked" (`None` already means unlimited);
        // omitting the key is how you spell unlimited.
        if let Some(policy) = &self.policy {
            if let Some(names) = &policy.capabilities {
                for name in names {
                    crate::policy_model::Capability::parse(name)
                        .map_err(|err| v(format!("policy.capabilities: {err}")))?;
                }
            }
            if let Some(admission) = &policy.publish.admission
                && !matches!(admission.as_str(), "open" | "allowlist")
            {
                return Err(v(format!(
                    "policy.publish.admission {admission:?} must be \"open\" or \"allowlist\""
                )));
            }
            if policy.quotas.publish_max_conns == Some(0) {
                return Err(v(
                    "policy.quotas.publish_max_conns must be > 0 (omit it for unlimited)".into(),
                ));
            }
            if policy.quotas.relay_bytes_per_sec == Some(0) {
                return Err(v(
                    "policy.quotas.relay_bytes_per_sec must be > 0 (omit it for unlimited)".into(),
                ));
            }
            // Final consistency pass: the same conversion the server runs at
            // startup, so a config that validates cannot fail to load later.
            policy
                .to_policy()
                .map_err(|err| v(format!("policy: {err}")))?;
        }

        // `[auth]`: a required mode without a key would silently gate every
        // managed relay/publish, so it is a load-time error. Every configured
        // key entry is validated (kid shape, uniqueness, 64-hex key).
        if let Some(auth) = &self.auth {
            let keys = auth
                .key_set()
                .map_err(|err| v(format!("[auth] {err}")))?;
            if auth.mode == AuthMode::Required && keys.is_empty() {
                return Err(v(
                    "[auth] mode = \"required\" needs [auth].public_key or \
                     [[auth.verifying_keys]] (64-hex Ed25519)"
                        .into(),
                ));
            }
            if let Some(issuer) = &auth.issuer
                && issuer.trim().is_empty()
            {
                return Err(v("[auth].issuer must not be empty".into()));
            }
        }

        // `[admin]`: a loopback-only local listener, and a remote listener
        // that is TLS + signature mandatory. Refusing a plaintext public admin
        // port here is the whole point of the section.
        if let Some(admin) = &self.admin {
            if let Some(addr) = admin.local_listen
                && !addr.ip().is_loopback()
            {
                return Err(v(format!(
                    "[admin].local_listen {addr} must be a loopback address                      (use [admin].listen for the managed remote binding)"
                )));
            }
            match (&admin.tls_cert, &admin.tls_key) {
                (Some(_), None) => {
                    return Err(v("[admin].tls_cert requires [admin].tls_key".into()));
                }
                (None, Some(_)) => {
                    return Err(v("[admin].tls_key requires [admin].tls_cert".into()));
                }
                _ => {}
            }
            let keys = admin
                .key_set()
                .map_err(|err| v(format!("[admin] {err}")))?;
            if admin.listen.is_some() {
                if admin.tls_cert.is_none() || admin.tls_key.is_none() {
                    return Err(v(
                        "[admin].listen requires [admin].tls_cert and [admin].tls_key; \
                         plaintext remote admin is refused"
                            .into(),
                    ));
                }
                if keys.is_empty() {
                    return Err(v(
                        "[admin].listen requires [admin].public_key or \
                         [[admin.verifying_keys]]; remote requests must carry a \
                         verifiable signature"
                            .into(),
                    ));
                }
            }
            for entry in &admin.trusted_cidrs {
                crate::net::IpCidr::parse(entry)
                    .map_err(|err| v(format!("[admin].trusted_cidrs {entry:?}: {err}")))?;
            }
            if admin.local_enabled() && admin.local_listen.is_none() && admin.state_dir().is_none()
            {
                return Err(v(
                    "[admin] local admin is enabled but has neither a socket path nor a \
                     loopback TCP address"
                        .into(),
                ));
            }
        }

        // Each [[relay.rate_override]] entry must reference a valid
        // EndpointID. We parse eagerly here so config load fails loudly
        // on typos instead of silently dropping the row at lookup time.
        let mut seen_ids: std::collections::HashSet<iroh::EndpointId> =
            std::collections::HashSet::new();
        for (idx, ov) in self
            .relay
            .as_ref()
            .map(|r| r.rate_overrides.as_slice())
            .unwrap_or(&[])
            .iter()
            .enumerate()
        {
            let id = meshly_core_proto::endpoint::parse_endpoint_id(&ov.node_id).ok_or_else(|| {
                v(format!(
                    "relay.rate_override[{}].node_id {:?} is not a valid EndpointID \
                     (expected 64-char hex or unpadded base32)",
                    idx, ov.node_id
                ))
            })?;
            if !seen_ids.insert(id) {
                return Err(v(format!(
                    "relay.rate_override[{}]: duplicate node_id {:?}",
                    idx, ov.node_id
                )));
            }
        }
        // Public HTTP ingress / per-endpoint limits. `[http]` is what makes
        // `Publish` meaningful at all; a `[[publish]]` row without it is
        // inert (v1 treats the rows as limits, not an allow-list).
        if let Some(http) = &self.http {
            if http.base_domain.is_empty() {
                return Err(v("[http].base_domain is empty".into()));
            }
            if http.base_domain.contains('/')
                || http.base_domain.contains(':')
                || http.base_domain.contains(char::is_whitespace)
            {
                return Err(v(format!(
                    "[http].base_domain {:?} must be a bare DNS name (no scheme, port, or path)",
                    http.base_domain
                )));
            }
            if let Some(scheme) = &http.public_scheme
                && !matches!(scheme.as_str(), "http" | "https")
            {
                return Err(v(format!(
                    "[http].public_scheme {scheme:?} must be \"http\" or \"https\""
                )));
            }
            for entry in &http.trusted_proxy_cidrs {
                crate::net::IpCidr::parse(entry)
                    .map_err(|err| v(format!("[http].trusted_proxy_cidrs {entry:?}: {err}")))?;
            }
            if http.max_request_secs == Some(0) {
                return Err(v("[http].max_request_secs must be > 0".into()));
            }
            match (&http.tls_cert, &http.tls_key) {
                (Some(_), None) => {
                    return Err(v("[http].tls_cert requires [http].tls_key".into()));
                }
                (None, Some(_)) => {
                    return Err(v("[http].tls_key requires [http].tls_cert".into()));
                }
                _ => {}
            }
            // Origin authentication. A client certificate needs TLS in the
            // first place, and a trust bundle without the requirement is an
            // ambiguous config (the operator probably meant to enable it).
            if http.require_client_cert && !http.tls_enabled() {
                return Err(v(
                    "[http].require_client_cert requires [http].tls_cert and [http].tls_key".into(),
                ));
            }
            if let Some(path) = &http.client_ca_pem {
                if !http.require_client_cert {
                    return Err(v(
                        "[http].client_ca_pem requires [http].require_client_cert = true".into(),
                    ));
                }
                // Existence and shape only: the full parse (and the client
                // verifier build) happens at startup, where a rejection is
                // reported with the offending path. Checking here catches the
                // common typo before the listener is bound.
                match std::fs::read_to_string(path) {
                    Err(err) => {
                        return Err(v(format!("[http].client_ca_pem {}: {err}", path.display())));
                    }
                    Ok(text) => {
                        if !text.contains("-----BEGIN CERTIFICATE-----") {
                            return Err(v(format!(
                                "[http].client_ca_pem {}: no PEM certificate found",
                                path.display()
                            )));
                        }
                    }
                }
            }

            // ---- control-plane discovery -----------------------------------
            // The document this server publishes is what makes a
            // `[server] url`-only client work, so a field that would not
            // reach the document (because a hosted payload is authoritative)
            // is rejected rather than ignored.
            meshly_core_proto::discovery::validate_server_id(http.server_id())
                .map_err(|err| v(format!("[http].server_id: {err}")))?;
            if let Some(region) = &http.region {
                meshly_core_proto::discovery::validate_region_tag(region)
                    .map_err(|reason| v(format!("[http].region {region:?}: {reason}")))?;
            }
            for addr in &http.public_addrs {
                if addr.port() == 0 {
                    return Err(v(format!(
                        "[http].public_addrs: {addr} has port 0, which no client can dial"
                    )));
                }
                if addr.ip().is_unspecified() {
                    return Err(v(format!(
                        "[http].public_addrs: {addr} is a wildcard bind address, not a reachable \
                         host; publish the address clients should dial"
                    )));
                }
            }
            if let Some(relay) = &http.relay_url {
                meshly_core_proto::discovery::validate_relay_url(relay)
                    .map_err(|reason| v(format!("[http].relay_url: {reason}")))?;
            }
            if let Some(path) = &http.discovery_payload_path {
                if !http.discovery {
                    return Err(v(
                        "[http].discovery_payload_path requires [http].discovery = true; the \
                         payload would never be served"
                            .into(),
                    ));
                }
                for (field, present) in [
                    ("server_id", http.server_id.is_some()),
                    ("server_name", http.server_name.is_some()),
                    ("region", http.region.is_some()),
                    ("public_addrs", !http.public_addrs.is_empty()),
                    ("relay_url", http.relay_url.is_some()),
                ] {
                    if present {
                        return Err(v(format!(
                            "[http].{field} is ignored when [http].discovery_payload_path is \
                             set: the hosted payload is authoritative"
                        )));
                    }
                }
                // Shape only: the bytes are served verbatim, so a parse here
                // is the only chance to catch a broken or version-skewed
                // payload before clients do.
                match std::fs::read(path) {
                    Err(err) => {
                        return Err(v(format!(
                            "[http].discovery_payload_path {}: {err}",
                            path.display()
                        )));
                    }
                    Ok(bytes) => {
                        meshly_core_proto::discovery::DiscoveryDocument::from_slice(&bytes).map_err(|err| {
                            v(format!(
                                "[http].discovery_payload_path {}: {err}",
                                path.display()
                            ))
                        })?;
                    }
                }
            }
        }
        // `[[publish]]` rows: canonical uuid, no duplicates, provider (when
        // present) a real EndpointID, sane limits. v1 does not use the rows
        // as an allow-list, but a typo here should still fail at load time.
        let mut seen_published: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (idx, row) in self.publish.iter().enumerate() {
            validate_public_uuid(&row.uuid)
                .map_err(|err| v(format!("publish[{idx}].uuid {:?}: {err}", row.uuid)))?;
            if !seen_published.insert(row.uuid.as_str()) {
                return Err(v(format!("publish[{idx}]: duplicate uuid {:?}", row.uuid)));
            }
            if let Some(provider) = &row.provider
                && meshly_core_proto::endpoint::parse_endpoint_id(provider).is_none()
            {
                return Err(v(format!(
                    "publish[{idx}].provider {:?} is not a valid EndpointID \
                     (expected 64-char hex or unpadded base32)",
                    row.provider
                )));
            }
            if row.max_conns == 0 {
                return Err(v(format!("publish[{idx}].max_conns must be > 0")));
            }
            if row.idle_timeout_secs == 0 {
                return Err(v(format!("publish[{idx}].idle_timeout_secs must be > 0")));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_SERVER: &str = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "secret"
"#;

    #[test]
    fn parses_valid_server() {
        let cfg = ServerConfig::load_from_str(GOOD_SERVER).unwrap();
        assert_eq!(cfg.groups.len(), 1);
    }

    /// Load each example TOML from disk, validate it (with any root_dir
    /// rewrite so we can test in isolation), then re-serialize and
    /// re-parse, asserting structural equality.
    ///
    /// For configs that reference a real directory (static), we rewrite
    /// the `root_dir` to a guaranteed-existing tempdir so validation
    /// passes regardless of the host filesystem.
    #[test]
    fn roundtrip_example_server_toml() {
        let cfg = load_example("server.toml").expect("server.toml must parse");
        let s = toml::to_string(&cfg).unwrap();
        let back: ServerConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.groups.len(), cfg.groups.len());
        assert_eq!(back.groups[0].name, cfg.groups[0].name);
        assert_eq!(back.groups[0].group_token, cfg.groups[0].group_token);
        assert_eq!(back.common.logging.level, cfg.common.logging.level);
    }

    /// Helper: load a `ServerConfig` from the workspace's `examples/` dir
    /// without running validate (some examples have placeholder
    /// `server_node_id` strings that pass serde but aren't valid NodeIDs
    /// at runtime, and the static example references a path that may not
    /// exist on the test host).
    fn load_example(name: &str) -> Result<ServerConfig, ConfigError> {
        // examples/ lives two directories up from this file: .../common/src/config.rs
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("examples")
            .join(name);
        let text = std::fs::read_to_string(&path).map_err(|e| ConfigError::Io {
            path: path.clone(),
            source: e,
        })?;
        let cfg: ServerConfig = toml::from_str(&text)?;
        // Don't validate — placeholder server_node_id ("REPLACE_ME_…")
        // and root_dir paths would fail. Round-tripping tests are
        // structural and don't care about validation.
        Ok(cfg)
    }

    // -- relay tuning ------------------------------------------------------

    /// Counterpart: a server config without `[relay]` must still parse
    /// + validate cleanly so omitting the section picks up the defaults.
    #[test]
    fn server_config_without_relay_section_is_allowed() {
        let cfg_str = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"
"#;
        let cfg = ServerConfig::load_from_str(cfg_str).expect("omitted [relay] is fine");
        assert!(cfg.relay.is_none(), "no [relay] => None, not default");
    }

    /// And a server config WITH `[relay]` is accepted and the value is
    /// read faithfully.
    #[test]
    fn server_config_with_relay_section_is_read() {
        let cfg_str = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"

[relay]
bytes_per_sec = 4096
"#;
        let cfg = ServerConfig::load_from_str(cfg_str).expect("[relay] on server is fine");
        let relay = cfg.relay.as_ref().expect("Some(_))");
        assert_eq!(relay.bytes_per_sec, 4096);
        assert!(relay.rate_overrides.is_empty());
    }

    /// `[[relay.rate_override]]` rows with valid EndpointIDs round-trip
    /// through validation.
    #[test]
    fn server_config_with_rate_overrides_is_accepted() {
        // 32-byte all-zero payload is a valid ed25519 public key (the
        // identity point) — avoids the test breaking on random-looking
        // hex strings that decode to non-curve points.
        let nid_hex = "00".repeat(32);
        let cfg_str = format!(
            r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"

[relay]
bytes_per_sec = 102400

[[relay.rate_override]]
node_id = "{nid_hex}"
bytes_per_sec = 1048576
"#
        );
        let cfg = ServerConfig::load_from_str(&cfg_str).expect("valid override accepted");
        let relay = cfg.relay.as_ref().expect("Some(_))");
        assert_eq!(relay.rate_overrides.len(), 1);
        assert_eq!(relay.rate_overrides[0].bytes_per_sec, 1048576);
        assert_eq!(relay.rate_overrides[0].node_id, nid_hex);
    }

    /// `[[relay.rate_override]]` rows with garbage in `node_id` are
    /// rejected at config load, not silently dropped at lookup time.
    #[test]
    fn server_config_with_malformed_rate_override_is_rejected() {
        let cfg_str = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"

[[relay.rate_override]]
node_id = "not-a-real-endpoint-id"
bytes_per_sec = 4096
"#;
        let err = ServerConfig::load_from_str(cfg_str).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(
                s.contains("rate_override") && s.contains("node_id"),
                "msg: {s}"
            ),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    /// Two `[[relay.rate_override]]` rows claiming the same NodeID is a
    /// config error.
    #[test]
    fn server_config_with_duplicate_rate_override_is_rejected() {
        let nid_hex = "00".repeat(32);
        let cfg_str = format!(
            r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"

[[relay.rate_override]]
node_id = "{nid_hex}"
bytes_per_sec = 4096

[[relay.rate_override]]
node_id = "{nid_hex}"
bytes_per_sec = 8192
"#
        );
        let err = ServerConfig::load_from_str(&cfg_str).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(
                s.contains("rate_override") && s.contains("duplicate"),
                "msg: {s}"
            ),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn relay_master_switch_defaults_to_off() {
        let cfg_str = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"

[relay]
bytes_per_sec = 999999
"#;
        let cfg = ServerConfig::load_from_str(cfg_str).expect("[relay] with bytes_per_sec parses");
        let relay = cfg.relay.as_ref().expect("Some(_))");
        assert!(
            !relay.enabled,
            "relay.enabled must default to false when omitted"
        );
        // The bytes_per_sec is parsed faithfully but is dormant because
        // the master switch is off.
        assert_eq!(relay.bytes_per_sec, 999999);
    }

    #[test]
    fn relay_master_switch_explicit_on_is_accepted() {
        let cfg_str = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"

[relay]
enabled = true
bytes_per_sec = 4096
"#;
        let cfg = ServerConfig::load_from_str(cfg_str).expect("explicit enabled = true parses");
        let relay = cfg.relay.as_ref().expect("Some(_))");
        assert!(relay.enabled);
        assert_eq!(relay.bytes_per_sec, 4096);
    }

    #[test]
    fn relay_master_switch_explicit_off_is_accepted() {
        let cfg_str = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"

[relay]
enabled = false
"#;
        let cfg = ServerConfig::load_from_str(cfg_str).expect("explicit enabled = false parses");
        let relay = cfg.relay.as_ref().expect("Some(_))");
        assert!(!relay.enabled);
        // bytes_per_sec falls back to the 100 KiB/s default; that's
        // dormant when the switch is off.
        assert_eq!(relay.bytes_per_sec, 100 * 1024);
    }

    #[test]
    fn relay_section_omitted_means_disabled() {
        let cfg_str = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"
"#;
        let cfg = ServerConfig::load_from_str(cfg_str).expect("omitted [relay] is fine");
        assert!(cfg.relay.is_none(), "no [relay] => None");
    }

    #[test]
    fn relay_rate_limit_default_for_relay_config() {
        // The struct-level `Default` must produce a disabled switch so
        // any code that constructs a `RelayConfig::default()` (rather
        // than deserializing one) starts from "off".
        let d = RelayConfig::default();
        assert!(!d.enabled, "default RelayConfig must be disabled");
        assert!(d.rate_overrides.is_empty());
    }

    #[test]
    fn rejects_duplicate_group_names() {
        let bad = r#"
[[group]]
name = "homelab"
group_token = "a"

[[group]]
name = "homelab"
group_token = "b"
"#;
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("duplicate") || s.contains("homelab"));
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    // -- [[ssh]] / [[ssh_forward]] ---------------------------------------

    // -- the whole-file contract -------------------------------------------

    /// A server with neither a static group nor an ad-hoc policy has nothing to
    /// serve, and the message names the fix.
    #[test]
    fn empty_server_config_needs_a_group() {
        let err = ServerConfig::default().validate().unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("allow_adhoc"), "{s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_bad_log_level() {
        let bad = r#"
[[group]]
name = "g"
group_token = "tok"

[common.logging]
level = "verbose"
"#;
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("logging.level")),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// The half of the role split that serde enforces: every client-only
    /// section is an unknown field on `ServerConfig`, so a copy-pasted
    /// `client.toml` fails to parse instead of being silently ignored.
    #[test]
    fn client_sections_are_rejected_by_the_server_schema() {
        let base = r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"
"#;
        for (key, section) in [
            ("join", "[[join]]\nname = \"home\"\npassword = \"pw\""),
            (
                "expose",
                "[[expose]]\nname = \"web\"\nlocal_addr = \"127.0.0.1:8080\"",
            ),
            (
                "static",
                "[[static]]\nname = \"files\"\nroot_dir = \"/tmp\"",
            ),
            (
                "ssh",
                "[[ssh]]\nname = \"home\"\nlocal_addr = \"127.0.0.1:22\"",
            ),
            (
                "consume",
                "[[consume]]\nname = \"db\"\nlocal_bind = \"127.0.0.1:3307\"",
            ),
            (
                "ssh_forward",
                "[[ssh_forward]]\nname = \"office\"\nlocal_bind = \"127.0.0.1:0\"",
            ),
            ("reconnect", "[reconnect]\nprefer_direct = true"),
        ] {
            let text = format!("{base}\n{section}\n");
            let err = ServerConfig::load_from_str(&text).unwrap_err();
            assert!(
                matches!(err, ConfigError::Parse(_)),
                "[[{key}]] must not deserialize into ServerConfig, got {err:?}"
            );
            assert!(
                err.to_string().contains(key),
                "the parse error for [{key}] should name the key: {err}"
            );
        }

        // `server_node_id` / `group_token` are top-level keys: they have to come
        // before the first table, or TOML would read them as members of it.
        for key in ["server_node_id", "group_token"] {
            let text = format!("{key} = \"abcd\"\n{base}");
            let err = ServerConfig::load_from_str(&text).unwrap_err();
            assert!(
                matches!(err, ConfigError::Parse(_)),
                "{key} must not deserialize into ServerConfig, got {err:?}"
            );
            assert!(
                err.to_string().contains(key),
                "the parse error for {key} should name the key: {err}"
            );
        }
    }

    #[test]
    fn group_secrets_are_redacted_from_debug() {
        let cfg = ServerConfig::load_from_str(
            r#"
[[group]]
name = "home"
password = "server-side-password"
"#,
        )
        .unwrap();
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("server-side-password"), "{debug}");
        assert!(debug.contains("<redacted>"));

        let cfg = ServerConfig::load_from_str(
            r#"
[[group]]
name = "legacy"
group_token = "legacy-token-must-not-leak"
"#,
        )
        .unwrap();
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("legacy-token-must-not-leak"), "{debug}");
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn publish_policy_uuid_is_redacted_from_debug() {
        let row = PublishPolicyConfig {
            uuid: "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".into(),
            provider: None,
            max_conns: 64,
            bytes_per_sec: 0,
            idle_timeout_secs: 120,
        };
        let debug = format!("{row:?}");
        assert!(
            !debug.contains("3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70"),
            "{debug}"
        );
        assert!(debug.contains("3f2a1c9e"), "{debug}");
    }

    /// The policy section carries no secrets (capabilities, quotas, admission),
    /// so it appears verbatim — a config dump has to stay useful.
    #[test]
    fn server_config_debug_includes_the_policy_section() {
        let cfg = ServerConfig::load_from_str(POLICY_SERVER).unwrap();
        assert!(format!("{cfg:?}").contains("PolicyConfig"));
    }

    // -- public HTTP ingress and `[[publish]]` -----------------------------

    const UUID_A: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";

    fn server_with(extra: &str) -> String {
        format!(
            r#"
[common.logging]
level = "info"

[[group]]
name = "homelab"
group_token = "tok"

{extra}
"#
        )
    }

    #[test]
    fn parses_server_http_and_publish_sections() {
        let cfg_str = server_with(&format!(
            r#"
[http]
base_domain = "mesh.example.com"
listen = "0.0.0.0:443"
tls_cert = "/etc/meshly/origin.crt"
tls_key = "/etc/meshly/origin.key"

[[publish]]
uuid = "{UUID_A}"
provider = "{}"
max_conns = 8
bytes_per_sec = 1048576
idle_timeout_secs = 30
"#,
            "00".repeat(32)
        ));
        let cfg = ServerConfig::load_from_str(&cfg_str).unwrap();
        let http = cfg.http.as_ref().expect("[http] present");
        assert_eq!(http.base_domain, "mesh.example.com");
        assert!(http.tls_enabled());
        assert_eq!(http.scheme(), "https");
        assert_eq!(cfg.publish.len(), 1);
        assert_eq!(cfg.publish[0].max_conns, 8);

        // Defaults fill in when the optional limit keys are absent.
        let cfg_str = server_with(&format!(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"

[[publish]]
uuid = "{UUID_A}"
"#
        ));
        let cfg = ServerConfig::load_from_str(&cfg_str).unwrap();
        assert!(!cfg.http.as_ref().unwrap().tls_enabled());
        // The published URL is https by default even on a plaintext
        // listener; the operator can opt into `http` explicitly.
        assert_eq!(cfg.http.as_ref().unwrap().public_url_scheme(), "https");
        assert_eq!(cfg.publish[0].max_conns, 64);
        assert_eq!(cfg.publish[0].idle_timeout_secs, 120);
        assert_eq!(cfg.publish[0].bytes_per_sec, 0);
    }

    #[test]
    fn discovery_defaults_to_a_single_generated_server() {
        // Absent keys mean the zero-configuration case: one `primary` entry,
        // named after the base domain, served on the apex.
        let cfg = ServerConfig::load_from_str(&server_with(
            r#"
[http]
base_domain = "mesh.example.com"
listen = "127.0.0.1:8443"
"#,
        ))
        .unwrap();
        let http = cfg.http.as_ref().unwrap();
        assert!(http.discovery);
        assert_eq!(http.server_id(), "primary");
        assert_eq!(http.server_name(), "mesh.example.com");
        assert_eq!(http.region, None);
        assert!(http.public_addrs.is_empty());
        assert_eq!(http.relay_url, None);
        assert_eq!(http.discovery_payload_path, None);
        assert_eq!(
            http.discovery_url().as_deref(),
            Some("https://mesh.example.com/.well-known/meshly-control.json")
        );

        // A plaintext deployment publishes the URL a client can actually open.
        let mut plaintext = http.clone();
        plaintext.public_scheme = Some("http".into());
        assert_eq!(
            plaintext.discovery_url().as_deref(),
            Some("http://mesh.example.com/.well-known/meshly-control.json")
        );
        plaintext.discovery = false;
        assert_eq!(plaintext.discovery_url(), None);
    }

    #[test]
    fn parses_the_full_discovery_section() {
        let cfg = ServerConfig::load_from_str(&server_with(
            r#"
[http]
base_domain = "mesh.example.com"
listen = "127.0.0.1:8443"
discovery = true
server_id = "eu-1"
server_name = "EU Primary"
region = "eu"
public_addrs = ["203.0.113.7:11204", "[2001:db8::7]:11204"]
relay_url = "https://relay.example.com"
"#,
        ))
        .unwrap();
        let http = cfg.http.as_ref().unwrap();
        assert_eq!(http.server_id(), "eu-1");
        assert_eq!(http.server_name(), "EU Primary");
        assert_eq!(http.region.as_deref(), Some("eu"));
        assert_eq!(http.public_addrs.len(), 2);
        assert_eq!(http.relay_url.as_deref(), Some("https://relay.example.com"));
    }

    #[test]
    fn rejects_a_bad_discovery_section() {
        let body = |extra: &str| {
            server_with(&format!(
                r#"
[http]
base_domain = "mesh.example.com"
listen = "127.0.0.1:8443"
{extra}
"#
            ))
        };

        for (extra, needle) in [
            ("server_id = \"Primary\"", "server_id"),
            ("server_id = \"\"", "server_id"),
            ("region = \"EU\"", "region"),
            ("relay_url = \"ftp://relay.example.com\"", "relay_url"),
            ("public_addrs = [\"0.0.0.0:11204\"]", "wildcard"),
            ("public_addrs = [\"203.0.113.7:0\"]", "port 0"),
            (
                "discovery = false\ndiscovery_payload_path = \"/tmp/d.json\"",
                "never be served",
            ),
        ] {
            let err = ServerConfig::load_from_str(&body(extra)).unwrap_err();
            let rendered = err.to_string();
            assert!(
                rendered.contains(needle),
                "expected {needle:?} for {extra:?}, got {rendered}"
            );
        }
    }

    #[test]
    fn a_hosted_payload_is_validated_and_bounded_to_its_own_fields() {
        let dir = std::env::temp_dir().join(format!("meshly-payload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("discovery.json");
        let node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
        let payload = format!(
            r#"{{"version":1,"generated_at":1,"ttl_secs":300,"default_server_id":"a","servers":[{{"id":"a","node_id":"{node_id}"}}]}}"#
        );
        std::fs::write(&path, &payload).unwrap();

        let body = |extra: &str| {
            server_with(&format!(
                r#"
[http]
base_domain = "mesh.example.com"
listen = "127.0.0.1:8443"
discovery_payload_path = "{}"
{extra}
"#,
                path.display()
            ))
        };

        // The payload alone is fine.
        let cfg = ServerConfig::load_from_str(&body("")).unwrap();
        let http = cfg.http.as_ref().unwrap();
        assert_eq!(http.discovery_payload_path.as_deref(), Some(path.as_path()));

        // The generated-mode fields would never reach the wire.
        for extra in [
            "server_id = \"primary\"",
            "server_name = \"x\"",
            "region = \"eu\"",
            "public_addrs = [\"203.0.113.7:11204\"]",
            "relay_url = \"https://relay.example.com\"",
        ] {
            let err = ServerConfig::load_from_str(&body(extra)).unwrap_err();
            assert!(
                err.to_string().contains("authoritative"),
                "{extra:?}: {err}"
            );
        }

        // A payload that is not a v1 document is rejected at load time, before
        // any client can be handed an unusable document.
        std::fs::write(
            &path,
            br#"{"version":2,"generated_at":1,"default_server_id":"a","servers":[]}"#,
        )
        .unwrap();
        let err = ServerConfig::load_from_str(&body("")).unwrap_err();
        assert!(err.to_string().contains("discovery_payload_path"), "{err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parses_proxy_trust_and_request_cap() {
        let cfg_str = server_with(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
trusted_proxy_cidrs = ["173.245.48.0/20", "127.0.0.1", "2400:cb00::/32"]
max_request_secs = 42
"#,
        );
        let cfg = ServerConfig::load_from_str(&cfg_str).unwrap();
        let http = cfg.http.expect("[http] present");
        let parsed = http.trusted_proxies();
        assert_eq!(parsed.len(), 3);
        assert!(parsed[0].contains("173.245.50.1".parse().unwrap()));
        assert!(parsed[1].contains("127.0.0.1".parse().unwrap()));
        assert!(parsed[2].contains("2400:cb00::1".parse().unwrap()));
        assert_eq!(http.max_request(), std::time::Duration::from_secs(42));

        // Defaults: trust nobody, 300 s cap.
        let cfg_str = server_with(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
"#,
        );
        let http = ServerConfig::load_from_str(&cfg_str).unwrap().http.unwrap();
        assert!(http.trusted_proxies().is_empty());
        assert_eq!(http.max_request(), std::time::Duration::from_secs(300));
    }

    #[test]
    fn rejects_bad_proxy_trust_and_zero_request_cap() {
        for extra in [
            "trusted_proxy_cidrs = [\"nope\"]",
            "trusted_proxy_cidrs = [\"10.0.0.0/33\"]",
            "max_request_secs = 0",
        ] {
            let cfg_str = server_with(&format!(
                r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
{extra}
"#
            ));
            let err = ServerConfig::load_from_str(&cfg_str).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validate(_)),
                "{extra} should be rejected, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_half_configured_tls() {
        let cfg_str = server_with(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
tls_cert = "/etc/meshly/origin.crt"
"#,
        );
        let err = ServerConfig::load_from_str(&cfg_str).unwrap_err();
        match err {
            ConfigError::Validate(msg) => assert!(msg.contains("tls_key"), "msg: {msg}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    // -- origin authentication (client certificates) ----------------------

    #[test]
    fn client_cert_defaults_off_and_needs_tls() {
        // Default: off, and the label says there is nothing to trust.
        let cfg_str = server_with(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
"#,
        );
        let http = ServerConfig::load_from_str(&cfg_str).unwrap().http.unwrap();
        assert!(!http.require_client_cert);
        assert!(http.client_ca_pem.is_none());
        assert_eq!(http.client_ca_label(), "n/a");

        // Without TLS there is no client certificate to ask for.
        let cfg_str = server_with(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
require_client_cert = true
"#,
        );
        match ServerConfig::load_from_str(&cfg_str).unwrap_err() {
            ConfigError::Validate(msg) => {
                assert!(msg.contains("require_client_cert"), "msg: {msg}");
                assert!(msg.contains("tls_cert"), "msg: {msg}");
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn client_ca_pem_requires_client_certs_and_a_real_file() {
        // A trust bundle with the requirement off is ambiguous: reject it.
        let cfg_str = server_with(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
tls_cert = "/etc/meshly/origin.crt"
tls_key = "/etc/meshly/origin.key"
client_ca_pem = "/etc/meshly/client-ca.pem"
"#,
        );
        match ServerConfig::load_from_str(&cfg_str).unwrap_err() {
            ConfigError::Validate(msg) => {
                assert!(msg.contains("client_ca_pem"), "msg: {msg}");
                assert!(msg.contains("require_client_cert"), "msg: {msg}");
            }
            other => panic!("expected validate error, got {other:?}"),
        }

        let dir = tempfile::tempdir().unwrap();
        let not_pem = dir.path().join("not-a-cert.pem");
        std::fs::write(&not_pem, b"hello\n").unwrap();
        let missing = dir.path().join("missing.pem");

        for path in [not_pem.display().to_string(), missing.display().to_string()] {
            let cfg_str = server_with(&format!(
                r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
tls_cert = "/etc/meshly/origin.crt"
tls_key = "/etc/meshly/origin.key"
require_client_cert = true
client_ca_pem = "{path}"
"#
            ));
            assert!(
                matches!(
                    ServerConfig::load_from_str(&cfg_str),
                    Err(ConfigError::Validate(_))
                ),
                "client_ca_pem {path:?} should be rejected"
            );
        }

        // A real PEM bundle (the built-in Cloudflare AOP CA) loads, and the
        // label switches to `custom` when the operator supplies one.
        let good = dir.path().join("ca.pem");
        std::fs::write(
            &good,
            include_str!("../assets/cloudflare-origin-pull-ca.pem"),
        )
        .unwrap();
        let cfg_str = server_with(&format!(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
tls_cert = "/etc/meshly/origin.crt"
tls_key = "/etc/meshly/origin.key"
require_client_cert = true
client_ca_pem = "{}"
"#,
            good.display()
        ));
        let http = ServerConfig::load_from_str(&cfg_str).unwrap().http.unwrap();
        assert!(http.require_client_cert);
        assert_eq!(http.client_ca_label(), "custom");

        // Requirement on, no bundle: the built-in CA.
        let cfg_str = server_with(
            r#"
[http]
base_domain = "example.test"
listen = "127.0.0.1:8080"
tls_cert = "/etc/meshly/origin.crt"
tls_key = "/etc/meshly/origin.key"
require_client_cert = true
"#,
        );
        let http = ServerConfig::load_from_str(&cfg_str).unwrap().http.unwrap();
        assert_eq!(http.client_ca_label(), "builtin-cloudflare-aop");
    }

    #[test]
    fn rejects_bad_base_domain() {
        for bad in [
            "https://example.test",
            "example.test:443",
            "example.test/path",
            "",
        ] {
            let cfg_str = server_with(&format!(
                r#"
[http]
base_domain = "{bad}"
listen = "127.0.0.1:8080"
"#
            ));
            let err = ServerConfig::load_from_str(&cfg_str).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validate(_)),
                "base_domain {bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_bad_publish_rows() {
        // Duplicate uuid.
        let cfg_str = server_with(&format!(
            r#"
[[publish]]
uuid = "{UUID_A}"

[[publish]]
uuid = "{UUID_A}"
"#
        ));
        assert!(matches!(
            ServerConfig::load_from_str(&cfg_str),
            Err(ConfigError::Validate(_))
        ));

        // Malformed uuid.
        let cfg_str = server_with(
            r#"
[[publish]]
uuid = "nope"
"#,
        );
        assert!(matches!(
            ServerConfig::load_from_str(&cfg_str),
            Err(ConfigError::Validate(_))
        ));

        // Malformed provider NodeID.
        let cfg_str = server_with(&format!(
            r#"
[[publish]]
uuid = "{UUID_A}"
provider = "not-a-node-id"
"#
        ));
        assert!(matches!(
            ServerConfig::load_from_str(&cfg_str),
            Err(ConfigError::Validate(_))
        ));

        // Zero limits are rejected: they would either strand every request
        // (max_conns = 0) or divide by an idle timeout of zero.
        for extra in [
            format!("[[publish]]\nuuid = \"{UUID_A}\"\nmax_conns = 0"),
            format!("[[publish]]\nuuid = \"{UUID_A}\"\nidle_timeout_secs = 0"),
        ] {
            let cfg_str = server_with(&extra);
            assert!(matches!(
                ServerConfig::load_from_str(&cfg_str),
                Err(ConfigError::Validate(_))
            ));
        }
    }

    // -- Groups: client configuration ------------------------------------

    // -- groups ------------------------------------------------------------

    #[test]
    fn server_accepts_password_groups_and_derives_scope_keys() {
        let cfg = ServerConfig::load_from_str(
            r#"
[[group]]
name = "home"
password = "home-pw"

[[group]]
name = "work"
password = "work-pw"
"#,
        )
        .unwrap();
        assert_ne!(
            cfg.groups[0].scope_key().unwrap(),
            cfg.groups[1].scope_key().unwrap()
        );
        assert_eq!(
            cfg.groups[0].scope_key().unwrap(),
            group_derive_scope_key("home", "home-pw")
        );
        assert!(!cfg.groups[0].is_legacy());
    }

    /// Local copy of the expected derivation, to keep this test independent
    /// of the helper it is checking.
    fn group_derive_scope_key(name: &str, password: &str) -> String {
        meshly_core_proto::group::derive_scope_key(name, password).unwrap()
    }

    #[test]
    fn duplicate_scope_keys_are_rejected_on_the_server() {
        let bad = r#"
[[group]]
name = "home"
password = "same-pw"

[[group]]
name = "home-alias"
password = "same-pw"
"#;
        // Different *(name, password)* pairs derive different keys, so this
        // is legal. The duplicate is the same pair declared under one name.
        assert!(ServerConfig::load_from_str(bad).is_ok());

        let bad = r#"
[[group]]
name = "home"
password = "pw"

[[group]]
name = "home"
password = "pw"
"#;
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(
                    s.contains("duplicate") || s.contains("scope key"),
                    "msg: {s}"
                )
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn group_must_set_exactly_one_of_password_or_token() {
        for body in [
            "name = \"home\"\n",
            "name = \"home\"\npassword = \"pw\"\ngroup_token = \"tok\"\n",
        ] {
            let bad = format!("[[group]]\n{body}");
            assert!(
                matches!(
                    ServerConfig::load_from_str(&bad),
                    Err(ConfigError::Validate(_))
                ),
                "{body:?} should be rejected"
            );
        }
    }

    #[test]
    fn server_with_zero_static_groups_needs_allow_adhoc() {
        let bad = r#"
[groups]
allow_adhoc = false
"#;
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("allow_adhoc"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }

        let cfg = ServerConfig::load_from_str(
            r#"
[groups]
allow_adhoc = true
max_adhoc_groups = 5
"#,
        )
        .unwrap();
        assert!(cfg.groups.is_empty());
        let policy = cfg.groups_policy.clone().unwrap();
        assert!(policy.allow_adhoc);
        assert_eq!(policy.max_adhoc_groups, 5);
    }

    // -- local policy ------------------------------------------------------

    const POLICY_SERVER: &str = r#"
[[group]]
name = "home"
password = "home-pw"

[policy]
capabilities = ["mesh", "meshly.core.relay", "publish"]

[policy.publish]
admission = "allowlist"

[policy.quotas]
max_sessions = 10
publish_max_endpoints = 4
publish_max_conns = 8
relay_bytes_per_sec = 1048576
audit_retention_days = 30
"#;

    #[test]
    fn policy_section_parses_and_converts_to_a_policy_document() {
        use crate::policy_model::{Capability, PublishAdmission};

        let cfg = ServerConfig::load_from_str(POLICY_SERVER).unwrap();
        let policy = cfg
            .policy
            .as_ref()
            .expect("policy present")
            .to_policy()
            .unwrap();
        assert_eq!(policy.schema_version, crate::policy_model::POLICY_SCHEMA_VERSION);
        assert_eq!(policy.rev, 0);
        assert_eq!(policy.source, crate::policy_model::PolicySource::Local);
        assert_eq!(policy.publish_admission, PublishAdmission::Allowlist);
        assert!(policy.capabilities.contains(Capability::Mesh));
        assert!(policy.capabilities.contains(Capability::Relay));
        assert!(policy.capabilities.contains(Capability::Publish));
        assert!(!policy.capabilities.contains(Capability::Admin));
        assert_eq!(policy.quotas.max_sessions, Some(10));
        assert_eq!(policy.quotas.publish_max_endpoints, Some(4));
        assert_eq!(policy.quotas.publish_max_conns, Some(8));
        assert_eq!(policy.quotas.relay_bytes_per_sec, Some(1048576));
        assert_eq!(policy.quotas.audit_retention_days, 30);
    }

    #[test]
    fn policy_without_capabilities_starts_from_free_defaults() {
        let cfg = ServerConfig::load_from_str(
            r#"
[[group]]
name = "home"
group_token = "t"

[policy.publish]
admission = "open"
"#,
        )
        .unwrap();
        let policy = cfg.policy.as_ref().unwrap().to_policy().unwrap();
        assert_eq!(
            policy.capabilities,
            crate::policy_model::CapabilitySet::free_defaults()
        );
        assert_eq!(
            policy.publish_admission,
            crate::policy_model::PublishAdmission::Open
        );
        assert_eq!(policy.quotas, crate::policy_model::QuotaTable::default());
    }

    #[test]
    fn mesh_is_re_added_even_when_the_policy_omits_it() {
        let cfg = ServerConfig::load_from_str(
            r#"
[[group]]
name = "home"
group_token = "t"

[policy]
capabilities = ["publish"]
"#,
        )
        .unwrap();
        let policy = cfg.policy.as_ref().unwrap().to_policy().unwrap();
        assert!(
            policy
                .capabilities
                .contains(crate::policy_model::Capability::Mesh),
            "the data plane is never disableable"
        );
        assert!(
            !policy
                .capabilities
                .contains(crate::policy_model::Capability::Relay)
        );
    }

    #[test]
    fn unknown_capability_name_fails_validation() {
        let bad = r#"
[[group]]
name = "home"
group_token = "t"

[policy]
capabilities = ["mesh", "meshly.core.telepathy"]
"#;
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("unknown capability"), "msg: {s}");
                assert!(s.contains("telepathy"), "msg: {s}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn invalid_publish_admission_fails_validation() {
        let bad = r#"
[[group]]
name = "home"
group_token = "t"

[policy.publish]
admission = "closed"
"#;
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("admission"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn zero_numeric_quotas_are_rejected_as_ambiguous() {
        for extra in ["publish_max_conns = 0", "relay_bytes_per_sec = 0"] {
            let bad = format!(
                "[[group]]\nname = \"home\"\ngroup_token = \"t\"\n\n[policy.quotas]\n{extra}\n"
            );
            let err = ServerConfig::load_from_str(&bad).unwrap_err();
            match err {
                ConfigError::Validate(s) => {
                    assert!(s.contains("must be > 0"), "{extra}: {s}")
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn policy_alone_does_not_make_a_valid_server() {
        let bad = r#"
[policy]
capabilities = ["mesh"]
"#;
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("allow_adhoc"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    // -- offline licence ---------------------------------------------------

    #[test]
    fn license_section_parses_and_defaults_to_no_path() {
        let cfg = ServerConfig::load_from_str(
            r#"
[[group]]
name = "home"
group_token = "t"

[license]
path = "/etc/meshly/license.json"
"#,
        )
        .unwrap();
        assert_eq!(
            cfg.license.as_ref().unwrap().path.as_deref(),
            Some(std::path::Path::new("/etc/meshly/license.json"))
        );

        let cfg = ServerConfig::load_from_str(
            r#"
[[group]]
name = "home"
group_token = "t"

[license]
"#,
        )
        .unwrap();
        assert!(cfg.license.as_ref().unwrap().path.is_none());
    }

    #[test]
    fn license_mode_toggle_is_rejected() {
        let bad = r#"
[[group]]
name = "home"
group_token = "t"

[license]
mode = "managed"
"#;
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        // SERDE rejects the unknown field before validation runs: the mode is
        // only ever determined by the signed licence.
        assert!(matches!(err, ConfigError::Parse(_)), "got {err:?}");
        assert!(format!("{err}").contains("mode") || format!("{err}").contains("unknown"));
    }

    #[test]
    fn license_alone_does_not_make_a_valid_server() {
        let bad = "[license]\npath = \"/tmp/license.json\"\n";
        let err = ServerConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("allow_adhoc"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    // -- admin control plane ----------------------------------------------

    // -- admin control plane -----------------------------------------------

    fn server_with_admin(admin: &str) -> String {
        format!("[[group]]\nname = \"home\"\ngroup_token = \"t\"\n\n[admin]\n{admin}\n")
    }

    #[test]
    fn admin_parses_defaults_and_resolves_state_dir() {
        let cfg = ServerConfig::load_from_str(&server_with_admin("")).unwrap();
        let admin = cfg.admin.as_ref().unwrap();
        assert!(admin.local_enabled());
        assert!(admin.state_dir().unwrap().ends_with("meshly-core/state"));
        assert!(admin.local_socket().unwrap().ends_with("admin.sock"));
        assert!(admin.trusted_proxies().is_empty());
    }

    #[test]
    fn admin_defaults_apply_without_an_admin_section() {
        let cfg = ServerConfig::load_from_str("[[group]]\nname = \"home\"\ngroup_token = \"t\"\n")
            .unwrap();
        assert!(cfg.admin.is_none());
        let default = AdminConfig::default();
        assert!(default.local_enabled());
        // The server resolves `AdminConfig::default()` so local admin and
        // `<state_dir>/state.json` restore are on even without `[admin]`.
        assert!(default.local_socket().is_some());
        assert!(default.state_dir().unwrap().ends_with("meshly-core/state"));
    }

    #[test]
    fn admin_local_listen_must_be_loopback() {
        let err =
            ServerConfig::load_from_str(&server_with_admin("local_listen = \"0.0.0.0:9000\""))
                .unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("loopback"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
        ServerConfig::load_from_str(&server_with_admin("local_listen = \"127.0.0.1:9000\""))
            .expect("loopback local_listen is fine");
        ServerConfig::load_from_str(&server_with_admin("local_listen = \"[::1]:9000\""))
            .expect("IPv6 loopback is fine");
    }

    #[test]
    fn admin_remote_listen_requires_tls_and_public_key() {
        let cases = [
            ("listen = \"0.0.0.0:9443\"", "tls_cert"),
            (
                "listen = \"0.0.0.0:9443\"\ntls_cert = \"/tmp/c\"\ntls_key = \"/tmp/k\"",
                "public_key",
            ),
        ];
        for (body, needle) in cases {
            let err = ServerConfig::load_from_str(&server_with_admin(body)).unwrap_err();
            match err {
                ConfigError::Validate(s) => assert!(s.contains(needle), "{needle}: {s}"),
                other => panic!("unexpected {other:?}"),
            }
        }

        // Half-set TLS is refused even without `listen`.
        let err =
            ServerConfig::load_from_str(&server_with_admin("tls_cert = \"/tmp/c\"")).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validate(ref s) if s.contains("tls_key")),
            "{err:?}"
        );
    }

    #[test]
    fn admin_public_key_must_parse() {
        let err = ServerConfig::load_from_str(&server_with_admin("public_key = \"not-a-key\""))
            .unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("public_key"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
        let key = "11".repeat(32);
        ServerConfig::load_from_str(&server_with_admin(&format!("public_key = \"{key}\"")))
            .expect("64-hex key parses");
    }

    #[test]
    fn admin_trusted_cidrs_are_validated() {
        let err =
            ServerConfig::load_from_str(&server_with_admin("trusted_cidrs = [\"not-a-cidr\"]"))
                .unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("trusted_cidrs"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn verifying_key_hex(seed: u8) -> String {
        let signing = meshly_core_proto::auth::parse_signing_key_hex(&hex::encode([seed; 32])).unwrap();
        hex::encode(signing.verifying_key().to_bytes())
    }

    #[test]
    fn auth_verifying_keys_parse_and_keep_the_legacy_key() {
        let active = verifying_key_hex(1);
        let retiring = verifying_key_hex(2);
        let legacy = verifying_key_hex(3);
        let cfg = ServerConfig::load_from_str(&format!(
            r#"
[[group]]
name = "home"
group_token = "t"

[auth]
mode = "required"
public_key = "{legacy}"

[[auth.verifying_keys]]
kid = "active-1"
public_key = "{active}"
status = "active"

[[auth.verifying_keys]]
kid = "retiring-1"
public_key = "{retiring}"
status = "retiring"
"#
        ))
        .unwrap();
        let debug = format!("{:?}", cfg.auth.as_ref().unwrap());
        for secret in [&active, &retiring, &legacy] {
            assert!(!debug.contains(secret), "key leaked in Debug: {debug}");
        }
        let keys = cfg.auth.as_ref().unwrap().key_set().unwrap();
        assert_eq!(keys.len(), 3);
        assert!(keys.has_legacy_key());
        assert_eq!(
            keys.get(&meshly_core_proto::keyset::KeyId::new("active-1").unwrap())
                .unwrap()
                .status,
            meshly_core_proto::keyset::KeyStatus::Active
        );
        assert_eq!(
            keys.get(&meshly_core_proto::keyset::KeyId::new("retiring-1").unwrap())
                .unwrap()
                .status,
            meshly_core_proto::keyset::KeyStatus::Retiring
        );
    }

    #[test]
    fn auth_required_needs_a_legacy_or_keyed_key() {
        let err = ServerConfig::load_from_str(
            "[[group]]\nname = \"home\"\ngroup_token = \"t\"\n\n[auth]\nmode = \"required\"\n",
        )
        .unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("[auth].public_key"), "msg: {s}");
                assert!(s.contains("verifying_keys"), "msg: {s}");
            }
            other => panic!("unexpected {other:?}"),
        }
        let key = verifying_key_hex(1);
        ServerConfig::load_from_str(&format!(
            r#"
[[group]]
name = "home"
group_token = "t"

[auth]
mode = "required"

[[auth.verifying_keys]]
kid = "active-1"
public_key = "{key}"
"#
        ))
        .expect("a keyed key satisfies required mode");
    }

    #[test]
    fn auth_verifying_keys_reject_bad_kid_duplicates_and_bad_keys() {
        let key = verifying_key_hex(1);
        let base = "[[group]]\nname = \"home\"\ngroup_token = \"t\"\n\n[auth]\nmode = \"required\"\n";
        for (entry, needle) in [
            (
                format!("\n[[auth.verifying_keys]]\nkid = \"UPPER\"\npublic_key = \"{key}\"\n"),
                "kid",
            ),
            (
                "\n[[auth.verifying_keys]]\nkid = \"active-1\"\npublic_key = \"not-a-key\"\n".to_string(),
                "public_key",
            ),
            (
                format!(
                    "\n[[auth.verifying_keys]]\nkid = \"active-1\"\npublic_key = \"{key}\"\n\n[[auth.verifying_keys]]\nkid = \"active-1\"\npublic_key = \"{key}\"\n"
                ),
                "duplicate key id",
            ),
        ] {
            let err = ServerConfig::load_from_str(&format!("{base}{entry}")).unwrap_err();
            match err {
                ConfigError::Validate(s) => assert!(s.contains(needle), "{needle}: {s}"),
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn admin_verifying_keys_parse_validate_and_work_without_legacy_key() {
        let active = verifying_key_hex(1);
        let retiring = verifying_key_hex(2);
        let admin = format!(
            r#"
[admin]
state_dir = "/tmp/state"
listen = "0.0.0.0:9443"
tls_cert = "/tmp/c"
tls_key = "/tmp/k"

[[admin.verifying_keys]]
kid = "active-1"
public_key = "{active}"

[[admin.verifying_keys]]
kid = "retiring-1"
public_key = "{retiring}"
status = "retiring"
"#
        );
        let cfg = ServerConfig::load_from_str(&format!(
            "[[group]]\nname = \"home\"\ngroup_token = \"t\"\n{admin}"
        ))
        .unwrap();
        let keys = cfg.admin.as_ref().unwrap().key_set().unwrap();
        assert_eq!(keys.len(), 2);
        assert!(!keys.has_legacy_key());
        assert!(keys.lookup(&meshly_core_proto::keyset::KeyId::new("active-1").unwrap()).is_some());
        assert!(keys
            .lookup(&meshly_core_proto::keyset::KeyId::new("retiring-1").unwrap())
            .is_some());

        let err = ServerConfig::load_from_str(&format!(
            r#"
[[group]]
name = "home"
group_token = "t"

[admin]
listen = "0.0.0.0:9443"
tls_cert = "/tmp/c"
tls_key = "/tmp/k"

[[admin.verifying_keys]]
kid = "active-1"
public_key = "{active}"

[[admin.verifying_keys]]
kid = "active-1"
public_key = "{retiring}"
"#
        ))
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::Validate(ref s) if s.contains("duplicate key id")),
            "{err:?}"
        );

        let err = ServerConfig::load_from_str(
            "[[group]]\nname = \"home\"\ngroup_token = \"t\"\n\n[admin]\nlisten = \"0.0.0.0:9443\"\ntls_cert = \"/tmp/c\"\ntls_key = \"/tmp/k\"\n",
        )
        .unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("[admin].public_key"), "msg: {s}");
                assert!(s.contains("verifying_keys"), "msg: {s}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
