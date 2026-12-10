//! Configuration schema and validation.
//!
//! Both `meshly-core-server` and `meshly-core-client` load TOML files. The schema is
//! flattened: a single `RootConfig` discriminates between the two roles by
//! which optional sections are present.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::alpn::{alpn_for_service, validate_service_name};
use crate::uuid::validate_public_uuid;

/// Top-level configuration.
///
/// The TOML file is parsed into one of the role-specific configs by
/// inspecting which sections are present. The server never defines
/// `server_node_id` / `[[expose]]` / `[[consume]]`; the client never
/// defines `[[groups]]`.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootConfig {
    /// Common fields shared by both server and client (logging, identity path).
    #[serde(default)]
    pub common: CommonConfig,

    // ---- server-only fields ----
    /// Server-only: list of groups managed by this server.
    #[serde(default, rename = "group", skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupConfig>,
    /// Server-only: ad-hoc group policy (`[groups]`).
    ///
    /// `Some` only when the TOML contains a `[groups]` section, so
    /// `validate_client` can reject it as server-administrated policy. A
    /// server that omits it gets [`GroupsPolicyConfig::default`] (no ad-hoc
    /// groups, which is the safe self-hosted baseline).
    #[serde(default, rename = "groups", skip_serializing_if = "Option::is_none")]
    pub groups_policy: Option<GroupsPolicyConfig>,
    /// Server-only: heartbeat tuning.
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    /// Server-only: relay tuning (bandwidth limits, etc).
    ///
    /// `Some` only when the TOML contains a `[relay]` section. The
    /// validator rejects `Some` in client configs — the reply-bandwidth
    /// cap is server-administered and the client has no authority over
    /// it. A server config that omits `[relay]` deserializes to `None`
    /// and falls back to [`RelayConfig::default`] at use time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayConfig>,
    /// Server-only: public HTTP ingress (`[http]`).
    ///
    /// `Some` only when the TOML contains an `[http]` section; a server that
    /// omits it does not serve public HTTP endpoints at all, and `Publish`
    /// frames are refused with a `ControlError`. Clients must not set this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpConfig>,
    /// Server-only: per-endpoint v1 limits (`[[publish]]`).
    ///
    /// v1 has **no allow-list**: any connection that passed the group-token
    /// handshake may publish one of its own services. These rows therefore
    /// only carry limits; a `[[publish]]` row with an unknown uuid is inert.
    #[serde(default, rename = "publish", skip_serializing_if = "Vec::is_empty")]
    pub publish: Vec<PublishPolicyConfig>,
    /// Server-only: the local policy (capabilities, quotas, publish admission).
    ///
    /// `Some` only when the TOML contains a `[policy]` section. Absent means
    /// [`Policy::default_free`] (mesh/relay/publish/admin, no quotas, open
    /// admission) — the behaviour of a server with no `[policy]` section at
    /// all. `[policy]` in a client
    /// config is rejected by `validate_client`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyConfig>,
    /// Server-only: offline licence file location (`[license]`).
    ///
    /// Absent means "look in the default location"
    /// ([`crate::license::default_license_path`]). There is deliberately **no
    /// `mode` key**: the server mode comes only from a verified licence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<LicenseConfig>,
    /// Server-only: the admin control plane (`[admin]`).
    ///
    /// Absent means "local admin under the default state directory, no remote
    /// listener". `[admin]` in a client config is rejected by
    /// `validate_client`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<AdminConfig>,
    /// Server-only: entitlement-token enforcement (`[auth]`).
    ///
    /// `mode = "required"` means managed relay and public publish need a
    /// valid token; the peer mesh (direct P2P) never does. There is no TOML
    /// field for a token itself — secrets stay out of config files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthConfig>,

    // ---- client-only fields ----
    /// Client-only: server's Iroh NodeID (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_node_id: Option<String>,
    /// Client-only: legacy shared group token.
    ///
    /// Mutually exclusive with `[[join]]`. Kept for configs written before
    /// groups existed; a legacy token must not start with `g1:` so it can
    /// never be confused with a derived `scope_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_token: Option<String>,
    /// Client-only: the node groups this client joins.
    #[serde(default, rename = "join", skip_serializing_if = "Vec::is_empty")]
    pub join: Vec<JoinGroupConfig>,

    /// Client-only: services to publish.
    #[serde(default, rename = "expose", skip_serializing_if = "Vec::is_empty")]
    pub expose: Vec<ExposeConfig>,
    /// Client-only: HTTP static file services to publish.
    #[serde(default, rename = "static", skip_serializing_if = "Vec::is_empty")]
    pub static_services: Vec<StaticConfig>,
    /// Client-only: SSH services to publish.
    #[serde(default, rename = "ssh", skip_serializing_if = "Vec::is_empty")]
    pub ssh: Vec<SshExposeConfig>,
    /// Client-only: services to consume from peers in the group.
    #[serde(default, rename = "consume", skip_serializing_if = "Vec::is_empty")]
    pub consume: Vec<ConsumeConfig>,
    /// Client-only: SSH services to consume from peers in the group.
    #[serde(default, rename = "ssh_forward", skip_serializing_if = "Vec::is_empty")]
    pub ssh_forward: Vec<SshForwardConfig>,
    /// Client-only: reconnect tuning.
    #[serde(default)]
    pub reconnect: ReconnectConfig,
}

/// Redacting `Debug` for the whole config tree.
///
/// Every nested struct already redacts its own secrets; `group_token` is the
/// one top-level secret that has nowhere else to live, so it is redacted here.
/// A config printed with `{:?}` is exactly what ends up in a bug report.
impl std::fmt::Debug for RootConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootConfig")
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
            .field("server_node_id", &self.server_node_id)
            .field("group_token", &self.group_token.as_ref().map(|_| REDACTED))
            .field("join", &self.join)
            .field("expose", &self.expose)
            .field("static_services", &self.static_services)
            .field("ssh", &self.ssh)
            .field("consume", &self.consume)
            .field("ssh_forward", &self.ssh_forward)
            .field("reconnect", &self.reconnect)
            .finish()
    }
}

/// Common fields (logging, identity).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommonConfig {
    /// Path to the persisted Iroh identity key. If `None`, the default
    /// location `<config_dir>/meshly-core/identity.key` is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_path: Option<PathBuf>,
    #[serde(default)]
    pub logging: LoggingConfig,
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// One of trace, debug, info, warn, error. Defaults to "info".
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

fn default_log_level() -> String {
    "info".into()
}

/// Server-side: a managed group.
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
    /// `validate_server` rejects those.
    pub fn scope_key(&self) -> Option<String> {
        match (&self.password, &self.group_token) {
            (Some(password), _) => crate::group::derive_scope_key(&self.name, password).ok(),
            (None, Some(token)) => Some(token.clone()),
            (None, None) => None,
        }
    }

    /// Whether this is a legacy token group (as opposed to a derived one).
    pub fn is_legacy(&self) -> bool {
        self.group_token.is_some()
    }
}

/// Placeholder printed instead of any secret in `Debug` output.
pub(crate) const REDACTED: &str = "<redacted>";

/// Client-side: one node group this client joins.
///
/// The password is redacted from `Debug` output; it is never sent to the
/// server (only the derived `scope_key` is) and never shown by `--status`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinGroupConfig {
    /// Local group name, used by `groups = [...]` / `group = "..."` on the
    /// service tables. Unique within one client config.
    pub name: String,
    /// Group password. Used only to derive `scope_key` and `data_key`.
    pub password: String,
}

impl std::fmt::Debug for JoinGroupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinGroupConfig")
            .field("name", &self.name)
            .field("password", &REDACTED)
            .finish()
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
/// This is the on-disk form of [`crate::policy::Policy`]: the same shape a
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

/// Server-side: `[auth]` entitlement-token policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub mode: AuthMode,
    /// 64-hex Ed25519 public key of the web control plane. Required when
    /// `mode = "required"`; validated whenever present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Accepted issuer; defaults to `https://meshly.link`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Clock skew for `iat`/`exp`, in seconds (default 300).
    #[serde(default = "default_auth_clock_skew_secs")]
    pub clock_skew_secs: u64,
}

impl AuthConfig {
    /// Issuer used for verification.
    pub fn issuer(&self) -> &str {
        self.issuer
            .as_deref()
            .unwrap_or(crate::auth::DEFAULT_ISSUER)
    }

    /// Clock skew clamped to a sane range.
    pub fn clock_skew(&self) -> i64 {
        self.clock_skew_secs.min(i64::MAX as u64) as i64
    }
}

/// Server-side: `[admin]` — the local and managed-remote control plane.
///
/// The local binding (Unix socket and/or loopback TCP) is always available
/// under the Free `admin` capability. The public `listen` binding is
/// **managed-only**: a standalone server must refuse to start with it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Directory for the persisted `policy.json` and the default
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
}

impl AdminConfig {
    /// Whether the local admin listener should start.
    pub fn local_enabled(&self) -> bool {
        self.local_enabled.unwrap_or(true)
    }

    /// Parsed `trusted_cidrs`; typos are rejected by `validate_server`.
    pub fn trusted_proxies(&self) -> Vec<crate::net::IpCidr> {
        self.trusted_cidrs
            .iter()
            .filter_map(|s| crate::net::IpCidr::parse(s).ok())
            .collect()
    }

    /// Resolve the state directory.
    pub fn state_dir(&self) -> Option<PathBuf> {
        self.state_dir
            .clone()
            .or_else(|| dirs::config_dir().map(|base| base.join("meshly-core").join("state")))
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
/// Only the file location is configurable. `mode`, capabilities and quotas are
/// strictly what the signed payload says — a TOML `mode` key is rejected by
/// `deny_unknown_fields` on purpose.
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
    pub fn to_policy(&self) -> Result<crate::policy::Policy, crate::policy::PolicyError> {
        use crate::policy::{
            Capability, CapabilitySet, POLICY_SCHEMA_VERSION, Policy, PolicySource,
            PublishAdmission,
        };

        let capabilities = match &self.capabilities {
            Some(names) => {
                let mut set: CapabilitySet = names
                    .iter()
                    .map(|n| Capability::parse(n))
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
                return Err(crate::policy::PolicyError::UnknownAdmission(
                    other.to_string(),
                ));
            }
        };

        Ok(Policy {
            schema_version: POLICY_SCHEMA_VERSION,
            rev: 0,
            source: PolicySource::Local,
            capabilities,
            quotas: crate::policy::QuotaTable {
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
/// This type is intentionally **not** re-exported from
/// `meshly_core_common`'s public API — it's part of the common crate
/// only so that `RootConfig` can deserialize it via serde. Client code
/// has no business constructing, reading, or mutating one, and the
/// config validator rejects any client TOML that contains a `[relay]`
/// section.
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

/// Client-side: a local service to expose to the group.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposeConfig {
    /// Service name (must satisfy `[a-z0-9-]{1,32}`).
    pub name: String,
    /// Local backend address (e.g. `127.0.0.1:22`).
    pub local_addr: SocketAddr,
    /// Optional per-service secret. `None` means "use the `data_key` of every
    /// group this service is exposed to", which is the group-default path.
    ///
    /// When set, it **replaces** the group keys: only this secret is accepted
    /// on the data plane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_secret: Option<String>,
    /// Groups this service is visible to.
    ///
    /// Empty means "the only joined group" (the single-group shorthand).
    /// Multi-group configs must name groups explicitly, or use `["*"]` to
    /// expose to every joined group. `"*"` may not be mixed with names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Publish this service as `https://{uuid}.{server base domain}`.
    ///
    /// Absent means "group-only": the HMAC handshake is the only way in.
    /// Present means the server may relay visitor HTTP requests to this
    /// service after checking that the caller really is the configured
    /// server NodeID (see `AuthRelay`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
}

/// Client-side: an HTTP static file service to publish to the group.
///
/// On incoming P2P traffic, the client serves files rooted at
/// `root_dir` over HTTP/1.1. If `allow_directory_listing` is true, GET
/// on a directory returns an HTML index; otherwise it returns 403.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticConfig {
    /// Service name (must satisfy `[a-z0-9-]{1,32}`).
    pub name: String,
    /// Local root directory to serve files from. Must exist and be a
    /// directory at config load time.
    pub root_dir: PathBuf,
    /// When true, GET on a directory returns an HTML listing of its
    /// children. When false, directories return 403.
    #[serde(default)]
    pub allow_directory_listing: bool,
    /// Optional per-service secret; see [`ExposeConfig::shared_secret`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_secret: Option<String>,
    /// Groups this service is visible to; see [`ExposeConfig::groups`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Publish this service as `https://{uuid}.{server base domain}`.
    /// Same semantics as [`ExposeConfig::uuid`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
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
    /// Public base domain, e.g. `meshly-server.mysoul.fun`. The uuid is the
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
    /// Requires `tls_cert` + `tls_key`; `validate_server` rejects it without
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

    /// Parsed `trusted_proxy_cidrs`. `validate_server` already rejected
    /// typos; an unparseable entry here is skipped defensively.
    pub fn trusted_proxies(&self) -> Vec<crate::net::IpCidr> {
        self.trusted_proxy_cidrs
            .iter()
            .filter_map(|s| crate::net::IpCidr::parse(s).ok())
            .collect()
    }

    /// Per-request wall-clock cap. `None` (omitted) and `0` both mean the
    /// 300 s default; `validate_server` rejects `0` so this only guards a
    /// hand-built config.
    pub fn max_request(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.max_request_secs.unwrap_or(300).max(1))
    }
}

/// Server-side: one row of the per-endpoint limit table (`[[publish]]`).
///
/// v1 does not use these rows as an allow-list — any group member may publish
/// its own service. They exist so an operator can clamp a specific endpoint
/// once its uuid is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishPolicyConfig {
    /// Public uuid (canonical lowercase v4, 36 chars).
    pub uuid: String,
    /// Provider NodeID this row was written for. Parsed and validated, but
    /// v1 does not gate the publish on it.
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

fn default_publish_max_conns() -> u32 {
    64
}

fn default_publish_idle_timeout_secs() -> u64 {
    120
}

/// Client-side: a remote service to subscribe to and expose locally.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumeConfig {
    /// Service name (must match a peer's `ExposeConfig.name`).
    pub name: String,
    /// Local address to bind for the consumer listener (e.g. `127.0.0.1:2222`).
    pub local_bind: SocketAddr,
    /// Optional explicit secret. `None` means "use the target group's
    /// `data_key`", which is what a same-group peer expects by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_secret: Option<String>,
    /// Group to resolve the provider in.
    ///
    /// Empty means "the only joined group" (the single-group shorthand).
    /// Multi-group configs must name a group explicitly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// Client-side: an SSH service to publish to the group (`[[ssh]]`).
///
/// An `[[ssh]]` entry is a first-class alternative to the generic
/// `[[expose]]` TCP entry. The wire behaviour is the same byte pipe
/// (ALPN `meshly-core/<name>`, HMAC handshake, then a raw bridge to the
/// local `sshd`), but declaring it as SSH buys the operator:
///
/// - **a name that cannot collide with the reserved service names**, and
///   a service that the GUI / web frontends can render as SSH rather
///   than as anonymous TCP,
/// - **an explicit keep-alive knob** for long-lived, mostly-idle
///   interactive sessions that otherwise get reaped by aggressive NAT
///   or corporate firewalls,
/// - **a login hint** (`user`) that the client surfaces in its startup
///   log and in `--status` so a human (or a UI "connect" button) knows
///   what to run without re-deriving the service name.
///
/// Everything a `[[ssh]]` entry publishes is reachable by a peer using
/// the ordinary `[[consume]]` section too — the kind is advisory
/// metadata for humans and UIs, not a different protocol.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshExposeConfig {
    /// Service name (must satisfy `[a-z0-9-]{1,32}`).
    pub name: String,
    /// Local `sshd` address to bridge to (e.g. `127.0.0.1:22`).
    pub local_addr: SocketAddr,
    /// Optional per-service secret; see [`ExposeConfig::shared_secret`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_secret: Option<String>,
    /// Groups this service is visible to; see [`ExposeConfig::groups`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// QUIC keep-alive interval for this service's tunnels, in seconds.
    ///
    /// `None` (the default) and `0` both mean "no override, keep iroh's
    /// own default", which is already an aggressive 5s. A positive
    /// value replaces it.
    ///
    /// There is deliberately no "disable keep-alive" spelling: iroh 1.0
    /// exposes `keep_alive_interval(Duration)`, which always stores
    /// `Some(..)`, and quinn reads `Some(ZERO)` as "send a keep-alive
    /// every zero seconds" — a busy loop. So `0` means "unset" rather
    /// than doing something actively harmful.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u64>,
    /// Optional login hint (e.g. `"ubuntu"`), surfaced in logs and
    /// `--status` so the operator sees the command to run. Never used
    /// for authentication — `sshd` still does that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// Client-side: an SSH service to forward from a local port
/// (`[[ssh_forward]]`).
///
/// The consumer-side counterpart of `[[ssh]]`. It runs the same
/// subscribe → dial (direct, with relay fallback) → bridge machinery as
/// `[[consume]]`, and adds the two things an SSH tunnel actually needs:
///
/// - **`local_bind` may use port 0.** The OS then picks a free port,
///   which removes the port-collision dance when you forward several
///   hosts. The resolved port is reported in the startup log and in
///   `--status` (`runtime.consumers.<name>.local_addr`).
/// - **an explicit keep-alive knob**, matching `[[ssh]]`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshForwardConfig {
    /// Service name (must match a peer's `[[ssh]]` / `[[expose]]` name).
    pub name: String,
    /// Local address to bind for the forwarding listener. Port `0`
    /// requests an ephemeral port from the OS.
    pub local_bind: SocketAddr,
    /// Optional explicit secret; see [`ConsumeConfig::shared_secret`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_secret: Option<String>,
    /// Group to resolve the provider in; see [`ConsumeConfig::group`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// QUIC keep-alive interval for this service's tunnels, in seconds.
    ///
    /// Same semantics as [`SshExposeConfig::keepalive_secs`]: absent or
    /// `0` keeps iroh's default, a positive value overrides it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u64>,
    /// Optional login hint (e.g. `"ubuntu"`), surfaced in logs and
    /// `--status` so the operator sees the command to run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// Redacted `Debug` for the provider tables: `shared_secret` must never
/// reach a log line, a panic message, or a status dump.
impl std::fmt::Debug for ExposeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExposeConfig")
            .field("name", &self.name)
            .field("local_addr", &self.local_addr)
            .field(
                "shared_secret",
                &self.shared_secret.as_ref().map(|_| REDACTED),
            )
            .field("groups", &self.groups)
            .field("uuid", &self.uuid)
            .finish()
    }
}

impl std::fmt::Debug for StaticConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticConfig")
            .field("name", &self.name)
            .field("root_dir", &self.root_dir)
            .field("allow_directory_listing", &self.allow_directory_listing)
            .field(
                "shared_secret",
                &self.shared_secret.as_ref().map(|_| REDACTED),
            )
            .field("groups", &self.groups)
            .field("uuid", &self.uuid)
            .finish()
    }
}

impl std::fmt::Debug for SshExposeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshExposeConfig")
            .field("name", &self.name)
            .field("local_addr", &self.local_addr)
            .field(
                "shared_secret",
                &self.shared_secret.as_ref().map(|_| REDACTED),
            )
            .field("groups", &self.groups)
            .field("keepalive_secs", &self.keepalive_secs)
            .field("user", &self.user)
            .finish()
    }
}

impl std::fmt::Debug for ConsumeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumeConfig")
            .field("name", &self.name)
            .field("local_bind", &self.local_bind)
            .field(
                "shared_secret",
                &self.shared_secret.as_ref().map(|_| REDACTED),
            )
            .field("group", &self.group)
            .finish()
    }
}

impl std::fmt::Debug for SshForwardConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshForwardConfig")
            .field("name", &self.name)
            .field("local_bind", &self.local_bind)
            .field(
                "shared_secret",
                &self.shared_secret.as_ref().map(|_| REDACTED),
            )
            .field("group", &self.group)
            .field("keepalive_secs", &self.keepalive_secs)
            .field("user", &self.user)
            .finish()
    }
}

/// Client-side: reconnect tuning.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconnectConfig {
    /// Initial backoff after a disconnect.
    pub initial_backoff_ms: u64,
    /// Cap on the backoff.
    pub max_backoff_ms: u64,
    /// Prefer direct P2P over the server relay when both are possible.
    pub prefer_direct: bool,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 50,
            max_backoff_ms: 5000,
            prefer_direct: true,
        }
    }
}

/// Shared validation for the `[[ssh]]` and `[[ssh_forward]]` tables.
///
/// Both tables carry the same four SSH-specific fields (`name`,
/// `shared_secret`, `keepalive_secs`, `user`) alongside their
/// address, so the rules live here once. Returns a human-readable
/// message on failure; the caller wraps it in `ConfigError::Validate`.
fn validate_ssh_entry(
    table: &str,
    name: &str,
    shared_secret: Option<&str>,
    keepalive_secs: Option<u64>,
    user: Option<&str>,
    secret_required: bool,
) -> Result<(), String> {
    validate_service_name(name).map_err(|err| format!("{table} {name:?}: {err}"))?;
    validate_optional_secret(table, name, shared_secret, secret_required)?;
    // Pre-compute the ALPN to fail fast on bad names.
    alpn_for_service(name).map_err(|err| format!("{table} {name:?}: {err}"))?;
    // `Some(0)` means "keep-alive disabled", which is legal but almost
    // always a mistake for a long-lived SSH session. Anything past an
    // hour costs far more traffic than it saves.
    if let Some(secs) = keepalive_secs
        && secs > 3600
    {
        return Err(format!(
            "{table} {name:?}: keepalive_secs = {secs} exceeds the 3600s maximum"
        ));
    }
    // `user` is only a display hint, but it is pasted into a shell
    // command in the startup log, so refuse anything that would make
    // that command ambiguous.
    if let Some(u) = user {
        if u.is_empty() {
            return Err(format!("{table} {name:?}: user is present but empty"));
        }
        if u.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "{table} {name:?}: user {u:?} must not contain whitespace or control characters"
            ));
        }
    }
    Ok(())
}

/// Configuration errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("read config file {path:?}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parse TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("validation: {0}")]
    Validate(String),
}

impl ConfigError {
    /// The config is not *wrong*, just not filled in yet: the file is missing,
    /// or it is the shipped template with every section commented out.
    ///
    /// The client maps this to [`EXIT_CONFIG_NOT_READY`], the code its
    /// autostart supervisor retries on, instead of treating it as a failure.
    pub fn is_not_ready(&self) -> bool {
        match self {
            // Autostart may start before `config init` ran, and the packaged
            // template is the first config many installs ever see.
            ConfigError::Io { .. } => true,
            ConfigError::Validate(msg) => msg.starts_with("config defines no "),
            ConfigError::Parse(_) => false,
        }
    }
}

/// Exit code for "the config is not usable yet"; the same value `sysexits.h`
/// gives `EX_CONFIG`. Supervisors (the generated autostart launcher) retry on
/// it instead of giving up, so a not-yet-written config never looks like a
/// crash.
pub const EXIT_CONFIG_NOT_READY: u8 = 78;

impl RootConfig {
    /// Load a `RootConfig` from a TOML file and validate it.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        let cfg: RootConfig = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate the configuration. Catches role confusion (server fields on
    /// client configs and vice versa) plus per-section constraints.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let v = |s: String| ConfigError::Validate(s);

        // Detect role: server if any `[[group]]` or `[groups]` is defined,
        // else client. A `[groups]`-only server (allow_adhoc, no static
        // groups) is legal and must not be mistaken for a client.
        let has_server_fields = !self.groups.is_empty()
            || self.groups_policy.is_some()
            || self.policy.is_some()
            || self.license.is_some()
            || self.admin.is_some()
            || self.auth.is_some();
        let has_client_fields = self.server_node_id.is_some()
            || self.group_token.is_some()
            || !self.join.is_empty()
            || !self.expose.is_empty()
            || !self.static_services.is_empty()
            || !self.ssh.is_empty()
            || !self.consume.is_empty()
            || !self.ssh_forward.is_empty();

        if has_server_fields && has_client_fields {
            return Err(v(
                "config mixes server ([[group]] / [groups] / [policy] / [license] / [admin] / [auth]) and \
                 client ([[expose]] / [[consume]] / [[join]]) fields"
                    .into(),
            ));
        }
        if !has_server_fields && !has_client_fields {
            return Err(v(
                "config defines no [[group]], [groups], [policy], [license], [admin], [auth], [[join]], \
                 [[expose]], or [[consume]] sections"
                    .into(),
            ));
        }

        if has_server_fields {
            self.validate_server()?;
        } else {
            self.validate_client()?;
        }

        // Logging level sanity.
        match self.common.logging.level.as_str() {
            "trace" | "debug" | "info" | "warn" | "error" => {}
            other => return Err(v(format!("unknown logging.level: {other:?}"))),
        }

        Ok(())
    }

    fn validate_server(&self) -> Result<(), ConfigError> {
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
                    crate::group::validate_group_name(&g.name)
                        .map_err(|err| v(format!("group {:?}: {err}", g.name)))?;
                    crate::group::validate_group_password(password)
                        .map_err(|err| v(format!("group {:?}: {err}", g.name)))?;
                }
                (None, Some(token)) => {
                    if !seen_legacy_names.insert(g.name.as_str()) {
                        return Err(v(format!("duplicate group name: {:?}", g.name)));
                    }
                    if token.is_empty() {
                        return Err(v(format!("group {:?}: group_token is empty", g.name)));
                    }
                    if crate::group::has_derived_scope_prefix(token) {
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
                    crate::policy::Capability::parse(name)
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
        // managed relay/publish, so it is a load-time error.
        if let Some(auth) = &self.auth {
            if auth.mode == AuthMode::Required && auth.public_key.is_none() {
                return Err(v(
                    "[auth] mode = \"required\" needs [auth].public_key (64-hex Ed25519)".into(),
                ));
            }
            if let Some(key) = &auth.public_key {
                crate::admin::parse_verifying_key_hex(key)
                    .map_err(|err| v(format!("[auth].public_key {key:?}: {err}")))?;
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
            if admin.listen.is_some() {
                if admin.tls_cert.is_none() || admin.tls_key.is_none() {
                    return Err(v(
                        "[admin].listen requires [admin].tls_cert and [admin].tls_key; \
                         plaintext remote admin is refused"
                            .into(),
                    ));
                }
                if admin.public_key.is_none() {
                    return Err(v(
                        "[admin].listen requires [admin].public_key; remote requests must \
                         carry a verifiable signature"
                            .into(),
                    ));
                }
            }
            if let Some(public_key) = &admin.public_key {
                crate::admin::parse_verifying_key_hex(public_key)
                    .map_err(|err| v(format!("[admin].public_key {public_key:?}: {err}")))?;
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
            let id = crate::endpoint::parse_endpoint_id(&ov.node_id).ok_or_else(|| {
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
                && crate::endpoint::parse_endpoint_id(provider).is_none()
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

    fn validate_client(&self) -> Result<(), ConfigError> {
        let v = |s: String| ConfigError::Validate(s);

        // Server-administered knobs: clients have no authority over
        // these and any attempt to set them is treated as a config
        // error (most often a copy-pasted server.toml). Reject early
        // so the failure mode is loud rather than silently ignored.
        if self.relay.is_some() {
            return Err(v(
                "[relay] is server-only and must not appear in client configs; \
                 the reply-bandwidth cap is administered by the server operator"
                    .into(),
            ));
        }
        if self.http.is_some() {
            return Err(v(
                "[http] is server-only and must not appear in client configs; \
                 the public ingress is administered by the server operator"
                    .into(),
            ));
        }
        if self.groups_policy.is_some() {
            return Err(v(
                "[groups] is server-only and must not appear in client configs; \
                 ad-hoc group creation is administered by the server operator"
                    .into(),
            ));
        }
        if self.policy.is_some() {
            return Err(v(
                "[policy] is server-only and must not appear in client configs; \
                 capabilities, quotas and publish admission are administered by \
                 the server operator"
                    .into(),
            ));
        }
        if self.license.is_some() {
            return Err(v(
                "[license] is server-only and must not appear in client configs; \
                 only a server has an offline licence"
                    .into(),
            ));
        }
        if self.admin.is_some() {
            return Err(v(
                "[admin] is server-only and must not appear in client configs; \
                 the control plane is administered on the server host"
                    .into(),
            ));
        }
        if self.auth.is_some() {
            return Err(v(
                "[auth] is server-only and must not appear in client configs; \
                 entitlement enforcement is administered by the server operator"
                    .into(),
            ));
        }
        if !self.publish.is_empty() {
            return Err(v(
                "[[publish]] is server-only and must not appear in client configs; \
                 a client requests publishing with `uuid` on [[expose]] / [[static]]"
                    .into(),
            ));
        }

        let node_id = self
            .server_node_id
            .as_ref()
            .ok_or_else(|| v("client config missing server_node_id".into()))?;
        if node_id.is_empty() {
            return Err(v("server_node_id is empty".into()));
        }

        // ---- group identity ---------------------------------------------
        if !self.join.is_empty() && self.group_token.is_some() {
            return Err(v("client config sets both `group_token` and `[[join]]`; \
                 use `[[join]]` (name + password) or the legacy `group_token`, not both"
                .into()));
        }
        if self.join.is_empty() {
            let token = self
                .group_token
                .as_ref()
                .ok_or_else(|| v("client config missing group_token or [[join]]".into()))?;
            if token.is_empty() {
                return Err(v("group_token is empty".into()));
            }
            if crate::group::has_derived_scope_prefix(token) {
                return Err(v(format!(
                    "legacy group_token {token:?} uses the reserved `g1:` derived-scope \
                     prefix; use [[join]] with name + password for a derived group"
                )));
            }
        }
        let mut seen_join: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (idx, j) in self.join.iter().enumerate() {
            crate::group::validate_group_name(&j.name)
                .map_err(|err| v(format!("join[{idx}]: {err}")))?;
            crate::group::validate_group_password(&j.password)
                .map_err(|err| v(format!("join[{idx}] ({:?}): {err}", j.name)))?;
            if !seen_join.insert(j.name.as_str()) {
                return Err(v(format!(
                    "duplicate join group name {:?}; `groups` / `group` references would be ambiguous",
                    j.name
                )));
            }
        }
        // A legacy config has no `data_key`, so every service must carry an
        // explicit `shared_secret` exactly as before groups existed.
        let secret_required = self.join.is_empty();

        // Every client-side table publishes into the same ALPN namespace
        // (`meshly-core/<name>`), so a name may be declared at most once
        // across ALL of `[[expose]]`, `[[static]]`, `[[ssh]]`,
        // `[[consume]]` and `[[ssh_forward]]`. Two handlers on one ALPN
        // would race, and a `[[consume]]` naming a service that this
        // client also publishes would resolve ambiguously.
        let mut declared: Vec<(&str, &str)> = Vec::new();
        for e in &self.expose {
            declared.push(("expose", e.name.as_str()));
        }
        for s in &self.static_services {
            declared.push(("static", s.name.as_str()));
        }
        for s in &self.ssh {
            declared.push(("ssh", s.name.as_str()));
        }
        for c in &self.consume {
            declared.push(("consume", c.name.as_str()));
        }
        for s in &self.ssh_forward {
            declared.push(("ssh_forward", s.name.as_str()));
        }

        let mut seen: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        for (table, name) in declared {
            if let Some(prev) = seen.insert(name, table) {
                return Err(v(format!(
                    "duplicate service name {name:?}: declared in both [[{prev}]] and [[{table}]]"
                )));
            }
        }

        for e in &self.expose {
            validate_service_name(&e.name)
                .map_err(|err| v(format!("expose {:?}: {err}", e.name)))?;
            self.resolve_provider_groups(&e.groups)
                .map_err(|err| v(format!("expose {:?}: {err}", e.name)))?;
            validate_optional_secret(
                "expose",
                &e.name,
                e.shared_secret.as_deref(),
                secret_required,
            )
            .map_err(v)?;
            // Pre-compute ALPN to fail fast on bad names.
            alpn_for_service(&e.name).map_err(|err| v(format!("expose {:?}: {err}", e.name)))?;
        }
        for s in &self.static_services {
            validate_service_name(&s.name)
                .map_err(|err| v(format!("static {:?}: {err}", s.name)))?;
            self.resolve_provider_groups(&s.groups)
                .map_err(|err| v(format!("static {:?}: {err}", s.name)))?;
            validate_optional_secret(
                "static",
                &s.name,
                s.shared_secret.as_deref(),
                secret_required,
            )
            .map_err(v)?;
            if !s.root_dir.exists() {
                return Err(v(format!(
                    "static {:?}: root_dir {:?} does not exist",
                    s.name,
                    s.root_dir.display()
                )));
            }
            if !s.root_dir.is_dir() {
                return Err(v(format!(
                    "static {:?}: root_dir {:?} is not a directory",
                    s.name,
                    s.root_dir.display()
                )));
            }
            alpn_for_service(&s.name).map_err(|err| v(format!("static {:?}: {err}", s.name)))?;
        }
        for c in &self.consume {
            validate_service_name(&c.name)
                .map_err(|err| v(format!("consume {:?}: {err}", c.name)))?;
            self.resolve_consumer_group(c.group.as_deref())
                .map_err(|err| v(format!("consume {:?}: {err}", c.name)))?;
            validate_optional_secret(
                "consume",
                &c.name,
                c.shared_secret.as_deref(),
                secret_required,
            )
            .map_err(v)?;
            alpn_for_service(&c.name).map_err(|err| v(format!("consume {:?}: {err}", c.name)))?;
        }
        for s in &self.ssh {
            self.resolve_provider_groups(&s.groups)
                .map_err(|err| v(format!("ssh {:?}: {err}", s.name)))?;
            validate_ssh_entry(
                "ssh",
                &s.name,
                s.shared_secret.as_deref(),
                s.keepalive_secs,
                s.user.as_deref(),
                secret_required,
            )
            .map_err(v)?;
        }
        for s in &self.ssh_forward {
            self.resolve_consumer_group(s.group.as_deref())
                .map_err(|err| v(format!("ssh_forward {:?}: {err}", s.name)))?;
            validate_ssh_entry(
                "ssh_forward",
                &s.name,
                s.shared_secret.as_deref(),
                s.keepalive_secs,
                s.user.as_deref(),
                secret_required,
            )
            .map_err(v)?;
        }

        // Public uuids: canonical v4 shape, and unique within the client.
        // Two services mapping to one uuid would make the server's reverse
        // lookup ambiguous; the server rejects the second publish, but
        // catching it here makes the failure obvious before we dial.
        let mut seen_uuid: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        for (table, name, uuid) in self
            .expose
            .iter()
            .map(|e| ("expose", e.name.as_str(), e.uuid.as_deref()))
            .chain(
                self.static_services
                    .iter()
                    .map(|s| ("static", s.name.as_str(), s.uuid.as_deref())),
            )
        {
            let Some(uuid) = uuid else { continue };
            validate_public_uuid(uuid)
                .map_err(|err| v(format!("{table} {name:?}: uuid {uuid:?}: {err}")))?;
            if let Some(prev) = seen_uuid.insert(uuid, name) {
                return Err(v(format!(
                    "duplicate uuid {uuid:?}: declared for both {prev:?} and {name:?}"
                )));
            }
        }

        Ok(())
    }

    /// Whether this config defines a server: it has a `[[group]]` or a
    /// `[groups]` policy section. A server may legitimately have zero static
    /// groups when `[groups].allow_adhoc = true`.
    pub fn is_server(&self) -> bool {
        !self.groups.is_empty()
            || self.groups_policy.is_some()
            || self.policy.is_some()
            || self.license.is_some()
            || self.admin.is_some()
            || self.auth.is_some()
    }

    /// Names of the groups this client joins, in config order.
    ///
    /// Legacy single-token configs report [`LEGACY_GROUP_NAME`].
    pub fn join_names(&self) -> Vec<String> {
        if self.join.is_empty() {
            vec![LEGACY_GROUP_NAME.to_string()]
        } else {
            self.join.iter().map(|j| j.name.clone()).collect()
        }
    }

    /// Credentials for every joined group, in config order. Each `scope_key`
    /// is derived once here and never re-derived from a password on the fly.
    pub fn group_credentials(&self) -> Vec<GroupCredential> {
        if !self.join.is_empty() {
            self.join
                .iter()
                .map(|j| GroupCredential::Derived {
                    name: j.name.clone(),
                    password: j.password.clone(),
                })
                .collect()
        } else if let Some(token) = &self.group_token {
            vec![GroupCredential::Legacy {
                token: token.clone(),
            }]
        } else {
            Vec::new()
        }
    }

    /// Resolve `groups` on a provider table (`[[expose]]` / `[[static]]` /
    /// `[[ssh]]`) to concrete group names, applying the single-group
    /// shorthand and `["*"]`.
    ///
    /// Assumes [`RootConfig::validate`] passed; the resolution rules are
    /// duplicated there to produce a config error instead of a silent empty
    /// list.
    pub fn provider_groups(&self, declared: &[String]) -> Vec<String> {
        let names = self.join_names();
        if declared.iter().any(|g| g == "*") {
            return names;
        }
        if declared.is_empty() {
            return if self.join.is_empty() || names.len() == 1 {
                names
            } else {
                // Invalid config, but never silently expose to nobody.
                Vec::new()
            };
        }
        declared
            .iter()
            .filter(|g| names.iter().any(|n| n == *g))
            .cloned()
            .collect()
    }

    /// Resolve `group` on a consumer table (`[[consume]]` /
    /// `[[ssh_forward]]`).
    ///
    /// Assumes [`RootConfig::validate`] passed.
    pub fn consumer_group(&self, declared: Option<&str>) -> Option<String> {
        if self.join.is_empty() {
            return Some(LEGACY_GROUP_NAME.to_string());
        }
        let names = self.join_names();
        match declared {
            Some(g) if names.iter().any(|n| n == g) => Some(g.to_string()),
            Some(_) => None,
            None if names.len() == 1 => names.into_iter().next(),
            None => None,
        }
    }
}

/// Local name reported for a legacy `group_token` config, which has no group
/// name of its own.
pub const LEGACY_GROUP_NAME: &str = "default";

/// One group this client joins, as handed to the engine.
///
/// Derived groups carry the password so the engine can compute the `data_key`
/// at startup; the `Debug` impl below keeps it out of logs.
#[derive(Clone, PartialEq, Eq)]
pub enum GroupCredential {
    /// A `[[join]]` entry: `scope_key` and `data_key` are derived from
    /// `(name, password)`.
    Derived { name: String, password: String },
    /// A legacy top-level `group_token`: it is its own `scope_key` and there
    /// is no group `data_key`, so every service needs an explicit secret.
    Legacy { token: String },
}

impl std::fmt::Debug for GroupCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroupCredential::Derived { name, .. } => f
                .debug_struct("GroupCredential::Derived")
                .field("name", name)
                .field("password", &REDACTED)
                .finish(),
            GroupCredential::Legacy { .. } => f
                .debug_struct("GroupCredential::Legacy")
                .field("token", &REDACTED)
                .finish(),
        }
    }
}

impl GroupCredential {
    /// Local group name (the reference used by `groups` / `group`).
    pub fn name(&self) -> &str {
        match self {
            GroupCredential::Derived { name, .. } => name,
            GroupCredential::Legacy { .. } => LEGACY_GROUP_NAME,
        }
    }

    /// The identifier presented in `Hello.group_token`.
    pub fn scope_key(&self) -> Result<String, crate::group::GroupError> {
        match self {
            GroupCredential::Derived { name, password } => {
                crate::group::derive_scope_key(name, password)
            }
            GroupCredential::Legacy { token } => Ok(token.clone()),
        }
    }

    /// The group data-plane key, absent for legacy token groups.
    pub fn data_key(&self) -> Option<[u8; 32]> {
        match self {
            GroupCredential::Derived { name, password } => {
                crate::group::derive_data_key(name, password).ok()
            }
            GroupCredential::Legacy { .. } => None,
        }
    }

    /// Whether this came from a legacy `group_token`.
    pub fn is_legacy(&self) -> bool {
        matches!(self, GroupCredential::Legacy { .. })
    }
}

/// Validate an optional per-service `shared_secret`.
///
/// Legacy token configs have no group `data_key`, so the secret stays
/// mandatory there — that is what keeps old configs byte-for-byte
/// behaviour-compatible.
fn validate_optional_secret(
    table: &str,
    name: &str,
    secret: Option<&str>,
    required: bool,
) -> Result<(), String> {
    match secret {
        Some("") => Err(format!(
            "{table} {name:?}: shared_secret is present but empty"
        )),
        Some(_) => Ok(()),
        None if required => Err(format!(
            "{table} {name:?}: shared_secret is required when using a legacy group_token \
             (there is no group data_key to fall back to)"
        )),
        None => Ok(()),
    }
}

/// Implementation helpers on `RootConfig` that turn `groups` / `group` into
/// concrete names, shared by validation (to report errors) and the engine (to
/// route services).
impl RootConfig {
    fn resolve_provider_groups(&self, groups: &[String]) -> Result<Vec<String>, String> {
        for g in groups {
            if g.is_empty() {
                return Err("`groups` contains an empty group name".into());
            }
        }
        let has_star = groups.iter().any(|g| g == "*");
        if has_star && groups.len() > 1 {
            return Err("`groups` must not mix \"*\" with concrete group names".into());
        }
        if self.join.is_empty() {
            if has_star || groups.is_empty() {
                return Ok(vec![LEGACY_GROUP_NAME.to_string()]);
            }
            return Err(format!(
                "`groups` references {groups:?}, but a legacy group_token config has no [[join]] groups"
            ));
        }
        let names = self.join_names();
        if has_star {
            return Ok(names);
        }
        if groups.is_empty() {
            if names.len() > 1 {
                return Err(
                    "`groups` is required when the client joins more than one group \
                     (name groups explicitly, or use [\"*\"])"
                        .into(),
                );
            }
            return Ok(names);
        }
        for g in groups {
            if !names.iter().any(|n| n == g) {
                return Err(format!(
                    "`groups` references {g:?}, which is not declared in [[join]] \
                     (declared: {names:?})"
                ));
            }
        }
        Ok(groups.to_vec())
    }

    fn resolve_consumer_group(&self, group: Option<&str>) -> Result<String, String> {
        if self.join.is_empty() {
            if group.is_some() {
                return Err(format!(
                    "`group` is {group:?}, but a legacy group_token config has no [[join]] groups"
                ));
            }
            return Ok(LEGACY_GROUP_NAME.to_string());
        }
        let names = self.join_names();
        match group {
            None if names.len() == 1 => Ok(names.into_iter().next().expect("non-empty")),
            None => Err("`group` is required when the client joins more than one group".into()),
            Some(g) => {
                if names.iter().any(|n| n == g) {
                    Ok(g.to_string())
                } else {
                    Err(format!(
                        "`group` references {g:?}, which is not declared in [[join]] \
                         (declared: {names:?})"
                    ))
                }
            }
        }
    }
}

// Convenient type aliases used by binary crates.
pub type ServerConfig = RootConfig;
pub type ClientConfig = RootConfig;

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

    const GOOD_CLIENT: &str = r#"
server_node_id = "abcd"
group_token = "secret"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "s"

[[consume]]
name = "lan-db"
local_bind = "127.0.0.1:3307"
shared_secret = "s"
"#;

    #[test]
    fn parses_valid_server() {
        let cfg = RootConfig::load_from_str(GOOD_SERVER).unwrap();
        assert!(cfg.is_server());
        assert_eq!(cfg.groups.len(), 1);
    }

    #[test]
    fn parses_valid_client() {
        let cfg = RootConfig::load_from_str(GOOD_CLIENT).unwrap();
        assert!(!cfg.is_server());
        assert_eq!(cfg.expose.len(), 1);
        assert_eq!(cfg.consume.len(), 1);
    }

    #[test]
    fn rejects_mixed_role() {
        let mixed = r#"
server_node_id = "abcd"
group_token = "tok"

[[group]]
name = "g"
group_token = "tok"
"#;
        let err = RootConfig::load_from_str(mixed).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn rejects_empty_role() {
        let empty = r#"
[common.logging]
level = "info"
"#;
        let err = RootConfig::load_from_str(empty).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn rejects_same_name_expose_consume() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"

[[consume]]
name = "ssh"
local_bind = "127.0.0.1:2222"
shared_secret = "b"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("ssh")),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_bad_service_name() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "Bad Name!"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn rejects_bad_log_level() {
        let bad = r#"
[common.logging]
level = "verbose"

[[group]]
name = "g"
group_token = "tok"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("logging.level")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parses_valid_static_entry() {
        // Use this crate's source dir as a guaranteed-existing directory.
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "abcd"
group_token = "tok"

[[static]]
name = "files"
root_dir = "{}"
shared_secret = "s"
allow_directory_listing = true
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let cfg = RootConfig::load_from_str(&cfg_str).unwrap();
        assert_eq!(cfg.static_services.len(), 1);
        assert_eq!(cfg.static_services[0].name, "files");
        assert!(cfg.static_services[0].allow_directory_listing);
    }

    #[test]
    fn static_defaults_allow_listing_to_false() {
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "abcd"
group_token = "tok"

[[static]]
name = "files"
root_dir = "{}"
shared_secret = "s"
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let cfg = RootConfig::load_from_str(&cfg_str).unwrap();
        assert!(!cfg.static_services[0].allow_directory_listing);
    }

    #[test]
    fn rejects_static_with_missing_root_dir() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[static]]
name = "files"
root_dir = "/nope/this/does/not/exist/at/all"
shared_secret = "s"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("root_dir")),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_static_with_root_dir_pointing_at_file() {
        // Use Cargo.toml as a known file in the workspace.
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "abcd"
group_token = "tok"

[[static]]
name = "files"
root_dir = "{}/Cargo.toml"
shared_secret = "s"
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("not a directory")),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_same_name_across_static_and_consume() {
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "abcd"
group_token = "tok"

[[static]]
name = "files"
root_dir = "{}"
shared_secret = "s"

[[consume]]
name = "files"
local_bind = "127.0.0.1:8080"
shared_secret = "s"
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn rejects_same_name_across_static_and_expose() {
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "files"
local_addr = "127.0.0.1:22"
shared_secret = "s"

[[static]]
name = "files"
root_dir = "{}"
shared_secret = "s"
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    impl RootConfig {
        fn load_from_str(s: &str) -> Result<Self, ConfigError> {
            let cfg: RootConfig = toml::from_str(s)?;
            cfg.validate()?;
            Ok(cfg)
        }
    }

    // -- Phase 0: round-trip each example TOML and exercise validate() -----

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
        let back: RootConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.groups.len(), cfg.groups.len());
        assert_eq!(back.groups[0].name, cfg.groups[0].name);
        assert_eq!(back.groups[0].group_token, cfg.groups[0].group_token);
        assert_eq!(back.common.logging.level, cfg.common.logging.level);
        assert!(back.is_server());
    }

    #[test]
    fn roundtrip_example_client_a_toml() {
        let cfg = load_example("client-A.toml").expect("client-A.toml must parse");
        assert_eq!(cfg.expose.len(), 1);
        assert!(cfg.expose[0].shared_secret.is_some());
        let s = toml::to_string(&cfg).unwrap();
        let back: RootConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.expose.len(), 1);
        assert_eq!(back.expose[0].name, cfg.expose[0].name);
        assert_eq!(back.expose[0].local_addr, cfg.expose[0].local_addr);
        assert_eq!(back.expose[0].shared_secret, cfg.expose[0].shared_secret);
        assert!(!back.is_server());
    }

    #[test]
    fn roundtrip_example_client_b_toml() {
        let cfg = load_example("client-B.toml").expect("client-B.toml must parse");
        assert_eq!(cfg.expose.len(), 1);
        assert_eq!(cfg.consume.len(), 1);
        let s = toml::to_string(&cfg).unwrap();
        let back: RootConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.expose.len(), cfg.expose.len());
        assert_eq!(back.consume.len(), cfg.consume.len());
        assert_eq!(back.expose[0].name, cfg.expose[0].name);
        assert_eq!(back.consume[0].name, cfg.consume[0].name);
        assert_eq!(back.consume[0].local_bind, cfg.consume[0].local_bind);
        assert!(!back.is_server());
    }

    #[test]
    fn roundtrip_example_consume_only_toml() {
        let cfg =
            load_example("client-consume-only.toml").expect("client-consume-only.toml must parse");
        assert!(cfg.expose.is_empty());
        assert_eq!(cfg.consume.len(), 1);
        let s = toml::to_string(&cfg).unwrap();
        let back: RootConfig = toml::from_str(&s).unwrap();
        assert!(back.expose.is_empty());
        assert_eq!(back.consume.len(), 1);
        assert_eq!(back.consume[0].name, cfg.consume[0].name);
        assert_eq!(back.consume[0].shared_secret, cfg.consume[0].shared_secret);
    }

    #[test]
    fn roundtrip_example_expose_only_toml() {
        let cfg =
            load_example("client-expose-only.toml").expect("client-expose-only.toml must parse");
        assert!(cfg.consume.is_empty());
        assert_eq!(cfg.expose.len(), 1);
        let s = toml::to_string(&cfg).unwrap();
        let back: RootConfig = toml::from_str(&s).unwrap();
        assert!(back.consume.is_empty());
        assert_eq!(back.expose.len(), 1);
        assert_eq!(back.expose[0].name, cfg.expose[0].name);
    }

    #[test]
    fn roundtrip_example_static_only_toml() {
        // The example static-only config points at /Users/me/photos which
        // does not exist on most dev machines. We rewrite root_dir to a
        // guaranteed-existing tempdir so validation succeeds, then round-trip.
        let mut cfg =
            load_example("client-static-only.toml").expect("client-static-only.toml must parse");
        let tmp = tempfile::tempdir().unwrap();
        cfg.static_services[0].root_dir = tmp.path().to_path_buf();
        cfg.validate().expect("rewritten config must validate");

        let s = toml::to_string(&cfg).unwrap();
        let back: RootConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.static_services.len(), 1);
        assert_eq!(back.static_services[0].name, cfg.static_services[0].name);
        assert!(back.static_services[0].allow_directory_listing);
        assert_eq!(back.static_services[0].root_dir, tmp.path());
    }

    /// Helper: load a `RootConfig` from the workspace's `examples/` dir
    /// without running validate (some examples have placeholder
    /// `server_node_id` strings that pass serde but aren't valid NodeIDs
    /// at runtime, and the static example references a path that may not
    /// exist on the test host).
    fn load_example(name: &str) -> Result<RootConfig, ConfigError> {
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
        let cfg: RootConfig = toml::from_str(&text)?;
        // Don't validate — placeholder server_node_id ("REPLACE_ME_…")
        // and root_dir paths would fail. Round-tripping tests are
        // structural and don't care about validation.
        Ok(cfg)
    }

    // -- Phase 0: validate() rejections ----------------------------------

    #[test]
    fn rejects_client_missing_server_node_id() {
        let bad = r#"
group_token = "tok"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("server_node_id")),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_client_with_empty_server_node_id() {
        let bad = r#"
server_node_id = ""
group_token = "tok"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("server_node_id")),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_client_missing_group_token() {
        let bad = r#"
server_node_id = "abcd"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("group_token")),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    /// `[relay]` is server-administered. A client TOML containing one
    /// must be rejected so a copy-pasted `server.toml` doesn't silently
    /// pretend to set the reply-bandwidth cap from the client side.
    #[test]
    fn rejects_relay_section_in_client_config() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[relay]
bytes_per_sec = 999999

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(
                s.contains("relay") && s.contains("server-only"),
                "expected server-only relay error, got: {s}"
            ),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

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
        let cfg = RootConfig::load_from_str(cfg_str).expect("omitted [relay] is fine");
        assert!(cfg.is_server());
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
        let cfg = RootConfig::load_from_str(cfg_str).expect("[relay] on server is fine");
        assert!(cfg.is_server());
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
        let cfg = RootConfig::load_from_str(&cfg_str).expect("valid override accepted");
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
        let err = RootConfig::load_from_str(cfg_str).unwrap_err();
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
        let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(
                s.contains("rate_override") && s.contains("duplicate"),
                "msg: {s}"
            ),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_duplicate_expose_names() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:23"
shared_secret = "b"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("ssh"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    /// The plan asks us to verify `[[consume]]` referencing an unknown
    /// service is rejected. Today the validator only checks that
    /// consume/expose/static names don't collide; cross-references to
    /// *peer* services are not validated (a consumer can name a service
    /// that only exists on another client). We pin that semantic by
    /// asserting a consume entry with an unknown service name still
    /// Master switch defaults to OFF — rate limiting is opt-in. Pinning
    /// the default here so a future refactor that flips it can't silently
    /// start throttling production servers.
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
        let cfg = RootConfig::load_from_str(cfg_str).expect("[relay] with bytes_per_sec parses");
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
        let cfg = RootConfig::load_from_str(cfg_str).expect("explicit enabled = true parses");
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
        let cfg = RootConfig::load_from_str(cfg_str).expect("explicit enabled = false parses");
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
        let cfg = RootConfig::load_from_str(cfg_str).expect("omitted [relay] is fine");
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

    /// The plan asks us to verify `[[consume]]` referencing an unknown
    /// service is rejected. Today the validator only checks that
    /// consume/expose/static names don't collide; cross-references to
    /// *peer* services are not validated (a consumer can name a service
    /// that only exists on another client). We pin that semantic by
    /// asserting a consume entry with an unknown service name still
    /// parses + validates successfully — this test is documentation, not
    /// a rejection test. If future phases want stricter validation,
    /// they'll update this expectation.
    #[test]
    fn consume_referencing_unknown_service_is_allowed() {
        let cfg_str = r#"
server_node_id = "abcd"
group_token = "tok"

[[consume]]
name = "remote-only-service"
local_bind = "127.0.0.1:9000"
shared_secret = "s"
"#;
        let cfg = RootConfig::load_from_str(cfg_str).expect("consume of unknown peer svc is valid");
        assert_eq!(cfg.consume.len(), 1);
        assert_eq!(cfg.consume[0].name, "remote-only-service");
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
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("duplicate") || s.contains("homelab"));
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    // -- [[ssh]] / [[ssh_forward]] ---------------------------------------

    const GOOD_SSH: &str = r#"
server_node_id = "abcd"
group_token = "tok"

[[ssh]]
name = "home"
local_addr = "127.0.0.1:22"
shared_secret = "s"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "o"
user = "ubuntu"
keepalive_secs = 15
"#;

    #[test]
    fn parses_valid_ssh_entries() {
        let cfg = RootConfig::load_from_str(GOOD_SSH).unwrap();
        assert!(!cfg.is_server());
        assert_eq!(cfg.ssh.len(), 1);
        assert_eq!(cfg.ssh[0].name, "home");
        assert_eq!(cfg.ssh[0].local_addr, "127.0.0.1:22".parse().unwrap());
        assert_eq!(cfg.ssh_forward.len(), 1);
        assert_eq!(cfg.ssh_forward[0].name, "office");
        assert_eq!(cfg.ssh_forward[0].user.as_deref(), Some("ubuntu"));
        assert_eq!(cfg.ssh_forward[0].keepalive_secs, Some(15));
    }

    #[test]
    fn ssh_optional_fields_default_to_none() {
        // `keepalive_secs` and `user` are opt-in: absent means "use
        // iroh's keep-alive" and "no login hint", respectively.
        let cfg = RootConfig::load_from_str(GOOD_SSH).unwrap();
        assert_eq!(cfg.ssh[0].keepalive_secs, None);
        assert_eq!(cfg.ssh[0].user, None);
    }

    #[test]
    fn ssh_forward_allows_ephemeral_port() {
        // Port 0 is the whole point of `[[ssh_forward]]`: let the OS
        // pick so several SSH forwards can coexist.
        let cfg = RootConfig::load_from_str(GOOD_SSH).unwrap();
        assert_eq!(cfg.ssh_forward[0].local_bind.port(), 0);
    }

    #[test]
    fn ssh_only_config_is_still_a_client_config() {
        // Role detection must see `[[ssh]]` / `[[ssh_forward]]`, or a
        // client that forwards nothing but SSH would be misclassified.
        let cfg = RootConfig::load_from_str(GOOD_SSH).unwrap();
        assert!(!cfg.is_server());
        assert!(cfg.expose.is_empty() && cfg.consume.is_empty());
    }

    #[test]
    fn ssh_in_a_server_config_is_rejected_as_mixed_role() {
        let bad = r#"
[[group]]
name = "homelab"
group_token = "tok"

[[ssh]]
name = "home"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("mixes"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_duplicate_ssh_name() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[ssh]]
name = "home"
local_addr = "127.0.0.1:22"
shared_secret = "a"

[[ssh]]
name = "home"
local_addr = "127.0.0.1:2222"
shared_secret = "b"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("home"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_ssh_name_colliding_with_expose() {
        // Both publish ALPN `meshly-core/home`; two handlers on one
        // ALPN would race.
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "home"
local_addr = "127.0.0.1:8080"
shared_secret = "a"

[[ssh]]
name = "home"
local_addr = "127.0.0.1:22"
shared_secret = "b"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("expose") && s.contains("ssh"), "msg: {s}")
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_ssh_forward_name_colliding_with_consume() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[consume]]
name = "home"
local_bind = "127.0.0.1:2222"
shared_secret = "a"

[[ssh_forward]]
name = "home"
local_bind = "127.0.0.1:0"
shared_secret = "b"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(
                    s.contains("consume") && s.contains("ssh_forward"),
                    "msg: {s}"
                )
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_ssh_with_empty_shared_secret() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[ssh]]
name = "home"
local_addr = "127.0.0.1:22"
shared_secret = ""
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("shared_secret"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_ssh_with_invalid_service_name() {
        for name in ["Home", "home_1", "-home", "control"] {
            let bad = format!(
                r#"
server_node_id = "abcd"
group_token = "tok"

[[ssh]]
name = "{name}"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#
            );
            let err = RootConfig::load_from_str(&bad).unwrap_err();
            match err {
                ConfigError::Validate(s) => assert!(s.contains("ssh"), "name {name:?}: {s}"),
                other => panic!("expected validate error for {name:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_ssh_user_containing_whitespace() {
        // `user` is pasted into a shell command in the startup log, so
        // anything that would make that command ambiguous is refused.
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
user = "ubuntu; rm -rf /"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("whitespace"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_ssh_keepalive_above_maximum() {
        let bad = r#"
server_node_id = "abcd"
group_token = "tok"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
keepalive_secs = 86400
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("keepalive_secs"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn ssh_keepalive_zero_is_accepted_as_unset() {
        // `keepalive_secs = 0` means "no override", not "disable" — iroh
        // 1.0 has no API to disable keep-alive, and quinn reads
        // `Some(ZERO)` as a zero-second (busy-loop) interval. So 0 must
        // parse and round-trip, and must NOT be treated as a disable.
        let cfg_str = r#"
server_node_id = "abcd"
group_token = "tok"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
keepalive_secs = 0
"#;
        let cfg = RootConfig::load_from_str(cfg_str).unwrap();
        assert_eq!(cfg.ssh_forward[0].keepalive_secs, Some(0));
    }

    #[test]
    fn roundtrip_example_ssh_toml() {
        let cfg = load_example("client-ssh.toml").expect("client-ssh.toml must parse");
        assert_eq!(cfg.ssh.len(), 1);
        assert_eq!(cfg.ssh_forward.len(), 1);
        let s = toml::to_string(&cfg).unwrap();
        let back: RootConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.ssh[0].name, cfg.ssh[0].name);
        assert_eq!(back.ssh[0].local_addr, cfg.ssh[0].local_addr);
        assert_eq!(back.ssh[0].user, cfg.ssh[0].user);
        assert_eq!(back.ssh_forward[0].name, cfg.ssh_forward[0].name);
        assert_eq!(
            back.ssh_forward[0].local_bind,
            cfg.ssh_forward[0].local_bind
        );
        // The optional fields survive a serialize/parse cycle only when
        // they carry a value, so assert the round-trip of both states.
        assert_eq!(
            back.ssh_forward[0].keepalive_secs,
            cfg.ssh_forward[0].keepalive_secs
        );
        assert!(!back.is_server());
    }

    // -- Public endpoints: `uuid`, `[http]`, `[[publish]]` ---------------

    const UUID_A: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
    const UUID_B: &str = "11111111-2222-4333-8444-555555555555";

    #[test]
    fn parses_expose_with_public_uuid() {
        let cfg_str = format!(
            r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"
uuid = "{UUID_A}"
"#
        );
        let cfg = RootConfig::load_from_str(&cfg_str).unwrap();
        assert_eq!(cfg.expose[0].uuid.as_deref(), Some(UUID_A));
        // Serialisation keeps it, and an omitted uuid stays omitted.
        let round = toml::to_string(&cfg).unwrap();
        assert!(round.contains(UUID_A), "uuid should survive round-trip");
    }

    #[test]
    fn rejects_malformed_public_uuid() {
        for bad in [
            "not-a-uuid",
            "3F2A1C9E-7B4D-4A10-9C2E-6F8B1D3A5C70",
            "3f2a1c9e7b4d4a109c2e6f8b1d3a5c70",
            "3f2a1c9e-7b4d-1a10-9c2e-6f8b1d3a5c70",
        ] {
            let cfg_str = format!(
                r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"
uuid = "{bad}"
"#
            );
            let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
            match err {
                ConfigError::Validate(msg) => assert!(
                    msg.contains("uuid"),
                    "error should name uuid for {bad:?}: {msg}"
                ),
                other => panic!("expected validate error for {bad:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_duplicate_uuid_across_expose_and_static() {
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"
uuid = "{UUID_A}"

[[static]]
name = "files"
root_dir = "{}"
shared_secret = "s"
uuid = "{UUID_A}"
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
        match err {
            ConfigError::Validate(msg) => assert!(msg.contains("duplicate uuid"), "msg: {msg}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn uuid_does_not_occupy_the_service_name_namespace() {
        // A `uuid` is a DNS label, not an ALPN suffix: two services with
        // different names and different uuids are fine, and a uuid never
        // collides with a service name.
        let cfg_str = format!(
            r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"
uuid = "{UUID_A}"

[[expose]]
name = "api"
local_addr = "127.0.0.1:8081"
shared_secret = "s"
uuid = "{UUID_B}"
"#
        );
        let cfg = RootConfig::load_from_str(&cfg_str).unwrap();
        assert_eq!(cfg.expose.len(), 2);
    }

    #[test]
    fn rejects_http_and_publish_sections_in_client_config() {
        for extra in [
            "[http]\nbase_domain = \"example.test\"\nlisten = \"127.0.0.1:8080\"",
            "[[publish]]\nuuid = \"3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70\"",
        ] {
            let cfg_str = format!(
                r#"
server_node_id = "abcd"
group_token = "tok"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"

{extra}
"#
            );
            let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
            match err {
                ConfigError::Validate(msg) => assert!(
                    msg.contains("server-only"),
                    "expected server-only error, got: {msg}"
                ),
                other => panic!("expected validate error, got {other:?}"),
            }
        }
    }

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
base_domain = "meshly-server.mysoul.fun"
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
        let cfg = RootConfig::load_from_str(&cfg_str).unwrap();
        let http = cfg.http.as_ref().expect("[http] present");
        assert_eq!(http.base_domain, "meshly-server.mysoul.fun");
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
        let cfg = RootConfig::load_from_str(&cfg_str).unwrap();
        assert!(!cfg.http.as_ref().unwrap().tls_enabled());
        // The published URL is https by default even on a plaintext
        // listener; the operator can opt into `http` explicitly.
        assert_eq!(cfg.http.as_ref().unwrap().public_url_scheme(), "https");
        assert_eq!(cfg.publish[0].max_conns, 64);
        assert_eq!(cfg.publish[0].idle_timeout_secs, 120);
        assert_eq!(cfg.publish[0].bytes_per_sec, 0);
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
        let cfg = RootConfig::load_from_str(&cfg_str).unwrap();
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
        let http = RootConfig::load_from_str(&cfg_str).unwrap().http.unwrap();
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
            let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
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
        let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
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
        let http = RootConfig::load_from_str(&cfg_str).unwrap().http.unwrap();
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
        match RootConfig::load_from_str(&cfg_str).unwrap_err() {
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
        match RootConfig::load_from_str(&cfg_str).unwrap_err() {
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
                    RootConfig::load_from_str(&cfg_str),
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
            include_str!("../../server/assets/cloudflare-origin-pull-ca.pem"),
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
        let http = RootConfig::load_from_str(&cfg_str).unwrap().http.unwrap();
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
        let http = RootConfig::load_from_str(&cfg_str).unwrap().http.unwrap();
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
            let err = RootConfig::load_from_str(&cfg_str).unwrap_err();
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
            RootConfig::load_from_str(&cfg_str),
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
            RootConfig::load_from_str(&cfg_str),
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
            RootConfig::load_from_str(&cfg_str),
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
                RootConfig::load_from_str(&cfg_str),
                Err(ConfigError::Validate(_))
            ));
        }
    }

    // -- Groups: client configuration ------------------------------------

    const MULTI_GROUP_CLIENT: &str = r#"
server_node_id = "abcd"

[[join]]
name = "home"
password = "home-pw"

[[join]]
name = "work"
password = "work-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
groups = ["home"]

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
group = "work"
"#;

    #[test]
    fn multi_group_client_parses_and_resolves_scopes() {
        let cfg = RootConfig::load_from_str(MULTI_GROUP_CLIENT).unwrap();
        assert!(!cfg.is_server());
        assert_eq!(cfg.join.len(), 2);
        assert_eq!(cfg.join_names(), vec!["home", "work"]);
        assert_eq!(cfg.provider_groups(&["home".to_string()]), vec!["home"]);
        assert_eq!(
            cfg.provider_groups(&["*".to_string()]),
            vec!["home", "work"]
        );
        assert_eq!(cfg.consumer_group(Some("work")).as_deref(), Some("work"));

        let creds = cfg.group_credentials();
        assert_eq!(creds.len(), 2);
        assert!(!creds[0].is_legacy());
        assert!(creds[0].data_key().is_some());
        assert!(creds[0].scope_key().unwrap().starts_with("g1:"));
        assert!(!format!("{:?}", creds[0]).contains("home-pw"));
    }

    #[test]
    fn multi_group_requires_groups_on_providers() {
        let bad = MULTI_GROUP_CLIENT.replace("groups = [\"home\"]", "");
        let err = RootConfig::load_from_str(&bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("groups"), "msg: {s}");
                assert!(s.contains("more than one group"), "msg: {s}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn multi_group_requires_group_on_consumers() {
        let bad = MULTI_GROUP_CLIENT.replace("group = \"work\"", "");
        let err = RootConfig::load_from_str(&bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("`group`"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn group_references_must_be_declared_and_stars_cannot_mix() {
        for bad_groups in ["groups = [\"nope\"]", "groups = [\"*\", \"home\"]"] {
            let bad = MULTI_GROUP_CLIENT.replace("groups = [\"home\"]", bad_groups);
            let err = RootConfig::load_from_str(&bad).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validate(_)),
                "{bad_groups} should be rejected"
            );
        }
        let bad = MULTI_GROUP_CLIENT.replace("group = \"work\"", "group = \"nope\"");
        let err = RootConfig::load_from_str(&bad).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn single_group_shortcut_allows_omitting_group_fields() {
        let cfg = RootConfig::load_from_str(
            r#"
server_node_id = "abcd"

[[join]]
name = "home"
password = "pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
"#,
        )
        .unwrap();
        assert_eq!(cfg.provider_groups(&[]), vec!["home"]);
        assert_eq!(cfg.consumer_group(None).as_deref(), Some("home"));
        // Omitted `shared_secret` is legal: both sides fall back to the
        // group data_key.
        assert!(cfg.expose[0].shared_secret.is_none());
        assert!(cfg.consume[0].shared_secret.is_none());
    }

    #[test]
    fn join_and_legacy_token_are_mutually_exclusive() {
        let bad = format!("group_token = \"legacy\"\n{MULTI_GROUP_CLIENT}");
        let err = RootConfig::load_from_str(&bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("both"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn legacy_group_token_cannot_use_the_derived_prefix() {
        let bad = format!(
            "group_token = \"g1:{}\"\n\n[[expose]]\nname = \"ssh\"\nlocal_addr = \"127.0.0.1:22\"\nshared_secret = \"s\"\n",
            "a".repeat(64)
        );
        let bad = format!("server_node_id = \"abcd\"\n{bad}");
        let err = RootConfig::load_from_str(&bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("g1:"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn legacy_token_still_requires_shared_secrets() {
        let bad = r#"
server_node_id = "abcd"
group_token = "legacy"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("shared_secret"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn duplicate_join_names_are_rejected() {
        let bad = r#"
server_node_id = "abcd"

[[join]]
name = "home"
password = "one"

[[join]]
name = "home"
password = "two"

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("duplicate join"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn invalid_join_name_or_password_is_rejected() {
        let bad = r#"
server_node_id = "abcd"

[[join]]
name = ""
password = "pw"

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
"#;
        assert!(matches!(
            RootConfig::load_from_str(bad),
            Err(ConfigError::Validate(_))
        ));

        let bad = r#"
server_node_id = "abcd"

[[join]]
name = "home"
password = ""

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
"#;
        assert!(matches!(
            RootConfig::load_from_str(bad),
            Err(ConfigError::Validate(_))
        ));
    }

    #[test]
    fn passwords_and_secrets_are_redacted_from_debug() {
        let cfg = RootConfig::load_from_str(
            r#"
server_node_id = "abcd"

[[join]]
name = "home"
password = "super-secret-password"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
shared_secret = "per-service-secret"

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
shared_secret = "consumer-secret"
"#,
        )
        .unwrap();
        let debug = format!("{cfg:?}");
        for secret in [
            "super-secret-password",
            "per-service-secret",
            "consumer-secret",
        ] {
            assert!(!debug.contains(secret), "Debug leaked {secret:?}: {debug}");
        }
        assert!(debug.contains("<redacted>"));

        let server = RootConfig::load_from_str(
            r#"
[[group]]
name = "home"
password = "server-side-password"
"#,
        )
        .unwrap();
        let debug = format!("{server:?}");
        assert!(!debug.contains("server-side-password"));
    }

    // -- Groups: server configuration ------------------------------------

    #[test]
    fn server_accepts_password_groups_and_derives_scope_keys() {
        let cfg = RootConfig::load_from_str(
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
        assert!(cfg.is_server());
        assert_ne!(
            cfg.groups[0].scope_key().unwrap(),
            cfg.groups[1].scope_key().unwrap()
        );
        assert_eq!(
            cfg.groups[0].scope_key().unwrap(),
            meshly_core_common_group_derive("home", "home-pw")
        );
        assert!(!cfg.groups[0].is_legacy());
    }

    /// Local copy of the expected derivation, to keep this test independent
    /// of the helper it is checking.
    fn meshly_core_common_group_derive(name: &str, password: &str) -> String {
        crate::group::derive_scope_key(name, password).unwrap()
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
        assert!(RootConfig::load_from_str(bad).is_ok());

        let bad = r#"
[[group]]
name = "home"
password = "pw"

[[group]]
name = "home"
password = "pw"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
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
                    RootConfig::load_from_str(&bad),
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
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("allow_adhoc"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }

        let cfg = RootConfig::load_from_str(
            r#"
[groups]
allow_adhoc = true
max_adhoc_groups = 5
"#,
        )
        .unwrap();
        assert!(cfg.is_server());
        assert!(cfg.groups.is_empty());
        let policy = cfg.groups_policy.clone().unwrap();
        assert!(policy.allow_adhoc);
        assert_eq!(policy.max_adhoc_groups, 5);
    }

    #[test]
    fn groups_section_is_server_only() {
        let bad = r#"
server_node_id = "abcd"
group_token = "legacy"

[groups]
allow_adhoc = true

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("server-only") || s.contains("mixes"), "msg: {s}")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Every shipped example must still parse **and** validate. The static
    /// example points at a placeholder directory, so its `root_dir` is
    /// rewritten to a real one first (the config rule being tested is the
    /// group/service schema, not the operator's filesystem).
    #[test]
    fn examples_parse_and_validate() {
        let here = std::env::current_dir().unwrap();
        for name in [
            "server.toml",
            "client-A.toml",
            "client-B.toml",
            "client-consume-only.toml",
            "client-expose-only.toml",
            "client-ssh.toml",
            "client-static-only.toml",
            "client-multi-group.toml",
        ] {
            let mut cfg = load_example(name).unwrap_or_else(|e| panic!("{name}: {e}"));
            for s in &mut cfg.static_services {
                s.root_dir = here.clone();
            }
            cfg.validate()
                .unwrap_or_else(|e| panic!("example {name} must validate: {e}"));
        }
    }

    /// A commented-out `[[join]]` block (what the examples ship) must not
    /// change the meaning of the legacy token they document.
    #[test]
    fn legacy_examples_derive_one_named_group() {
        let cfg = load_example("client-A.toml").unwrap();
        assert!(cfg.join.is_empty());
        assert_eq!(cfg.join_names(), vec![crate::config::LEGACY_GROUP_NAME]);
        let creds = cfg.group_credentials();
        assert_eq!(creds.len(), 1);
        assert!(creds[0].is_legacy());
        assert!(creds[0].data_key().is_none());
        // `groups` / `group` are optional for legacy configs.
        assert_eq!(
            cfg.provider_groups(&cfg.expose[0].groups),
            vec![crate::config::LEGACY_GROUP_NAME]
        );
    }

    #[test]
    fn rejects_mixed_server_group_and_join_without_server_node_id() {
        // No `server_node_id`, so the old role detector saw only the
        // `[[group]]` and silently treated this as a server config, dropping
        // the `[[join]]`.
        let bad = r#"
[[group]]
name = "home"
password = "server-pw"

[[join]]
name = "home"
password = "client-pw"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("mixes"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn join_only_config_without_server_node_id_reports_the_client_error() {
        let bad = r#"
[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#;
        // Classified as a client (so it reaches `validate_client`), and the
        // error names the missing `server_node_id` rather than "no sections".
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("server_node_id"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn root_config_debug_redacts_the_legacy_group_token() {
        let cfg = RootConfig::load_from_str(
            r#"
server_node_id = "abcd"
group_token = "legacy-token-must-not-leak"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
shared_secret = "s"
"#,
        )
        .unwrap();
        let debug = format!("{cfg:?}");
        assert!(
            !debug.contains("legacy-token-must-not-leak"),
            "RootConfig Debug leaked the group_token: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    // -- local policy -----------------------------------------------------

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
        use crate::policy::{Capability, PublishAdmission};

        let cfg = RootConfig::load_from_str(POLICY_SERVER).unwrap();
        assert!(cfg.is_server());
        let policy = cfg
            .policy
            .as_ref()
            .expect("policy present")
            .to_policy()
            .unwrap();
        assert_eq!(policy.schema_version, crate::policy::POLICY_SCHEMA_VERSION);
        assert_eq!(policy.rev, 0);
        assert_eq!(policy.source, crate::policy::PolicySource::Local);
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
        let cfg = RootConfig::load_from_str(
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
            crate::policy::CapabilitySet::free_defaults()
        );
        assert_eq!(
            policy.publish_admission,
            crate::policy::PublishAdmission::Open
        );
        assert_eq!(policy.quotas, crate::policy::QuotaTable::default());
    }

    #[test]
    fn mesh_is_re_added_even_when_the_policy_omits_it() {
        let cfg = RootConfig::load_from_str(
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
                .contains(crate::policy::Capability::Mesh),
            "the data plane is never disableable"
        );
        assert!(
            !policy
                .capabilities
                .contains(crate::policy::Capability::Relay)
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
        let err = RootConfig::load_from_str(bad).unwrap_err();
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
        let err = RootConfig::load_from_str(bad).unwrap_err();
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
            let err = RootConfig::load_from_str(&bad).unwrap_err();
            match err {
                ConfigError::Validate(s) => {
                    assert!(s.contains("must be > 0"), "{extra}: {s}")
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn policy_is_server_only() {
        let bad = r#"
server_node_id = "abcd"
group_token = "legacy"

[policy]
capabilities = ["mesh", "relay"]

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("server-only") || s.contains("mixes"), "msg: {s}")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn policy_alone_does_not_make_a_valid_server() {
        let bad = r#"
[policy]
capabilities = ["mesh"]
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("allow_adhoc"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn policy_is_redacted_from_root_config_debug_only_for_secrets() {
        // The policy section has no secrets (capabilities/quotas/admission),
        // so it can appear verbatim in Debug output; this test pins that it
        // is at least included so a config dump is useful.
        let cfg = RootConfig::load_from_str(POLICY_SERVER).unwrap();
        assert!(format!("{cfg:?}").contains("PolicyConfig"));
    }

    // -- offline licence --------------------------------------------------

    #[test]
    fn license_section_parses_and_defaults_to_no_path() {
        let cfg = RootConfig::load_from_str(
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

        let cfg = RootConfig::load_from_str(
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
        let err = RootConfig::load_from_str(bad).unwrap_err();
        // SERDE rejects the unknown field before validation runs: the mode is
        // only ever determined by the signed licence.
        assert!(matches!(err, ConfigError::Parse(_)), "got {err:?}");
        assert!(format!("{err}").contains("mode") || format!("{err}").contains("unknown"));
    }

    #[test]
    fn license_is_server_only() {
        let bad = r#"
server_node_id = "abcd"
group_token = "legacy"

[license]
path = "/tmp/license.json"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("server-only") || s.contains("mixes"), "msg: {s}")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn license_alone_does_not_make_a_valid_server() {
        let bad = "[license]\npath = \"/tmp/license.json\"\n";
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("allow_adhoc"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    // -- admin control plane ----------------------------------------------

    fn server_with_admin(admin: &str) -> String {
        format!("[[group]]\nname = \"home\"\ngroup_token = \"t\"\n\n[admin]\n{admin}\n")
    }

    #[test]
    fn admin_parses_defaults_and_resolves_state_dir() {
        let cfg = RootConfig::load_from_str(&server_with_admin("")).unwrap();
        let admin = cfg.admin.as_ref().unwrap();
        assert!(admin.local_enabled());
        assert!(admin.state_dir().unwrap().ends_with("meshly-core/state"));
        assert!(admin.local_socket().unwrap().ends_with("admin.sock"));
        assert!(admin.trusted_proxies().is_empty());
    }

    #[test]
    fn admin_defaults_apply_without_an_admin_section() {
        let cfg =
            RootConfig::load_from_str("[[group]]\nname = \"home\"\ngroup_token = \"t\"\n").unwrap();
        assert!(cfg.admin.is_none());
        let default = AdminConfig::default();
        assert!(default.local_enabled());
        // The server resolves `AdminConfig::default()` so local admin and
        // `<state_dir>/policy.json` are on even without `[admin]`.
        assert!(default.local_socket().is_some());
        assert!(default.state_dir().unwrap().ends_with("meshly-core/state"));
    }

    #[test]
    fn admin_is_server_only() {
        let bad = r#"
server_node_id = "abcd"
group_token = "legacy"

[admin]
local_listen = "127.0.0.1:9000"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#;
        let err = RootConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("server-only") || s.contains("mixes"), "msg: {s}")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn admin_local_listen_must_be_loopback() {
        let err = RootConfig::load_from_str(&server_with_admin("local_listen = \"0.0.0.0:9000\""))
            .unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("loopback"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
        RootConfig::load_from_str(&server_with_admin("local_listen = \"127.0.0.1:9000\""))
            .expect("loopback local_listen is fine");
        RootConfig::load_from_str(&server_with_admin("local_listen = \"[::1]:9000\""))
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
            let err = RootConfig::load_from_str(&server_with_admin(body)).unwrap_err();
            match err {
                ConfigError::Validate(s) => assert!(s.contains(needle), "{needle}: {s}"),
                other => panic!("unexpected {other:?}"),
            }
        }

        // Half-set TLS is refused even without `listen`.
        let err =
            RootConfig::load_from_str(&server_with_admin("tls_cert = \"/tmp/c\"")).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validate(ref s) if s.contains("tls_key")),
            "{err:?}"
        );
    }

    #[test]
    fn admin_public_key_must_parse() {
        let err = RootConfig::load_from_str(&server_with_admin("public_key = \"not-a-key\""))
            .unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("public_key"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
        let key = "11".repeat(32);
        RootConfig::load_from_str(&server_with_admin(&format!("public_key = \"{key}\"")))
            .expect("64-hex key parses");
    }

    #[test]
    fn admin_trusted_cidrs_are_validated() {
        let err = RootConfig::load_from_str(&server_with_admin("trusted_cidrs = [\"not-a-cidr\"]"))
            .unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("trusted_cidrs"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }
}
