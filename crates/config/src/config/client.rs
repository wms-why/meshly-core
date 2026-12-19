//! `client.toml`: the client-side schema.
//!
//! Everything a client may set lives here — the server it dials, the group it
//! joins, the services it publishes and the ones it forwards. Nothing on this
//! type is server-administrated, so a client config cannot claim a capability,
//! a quota or a public ingress even by accident.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{CommonConfig, ConfigError, GroupCredential, LEGACY_GROUP_NAME, REDACTED};
use meshly_core_proto::alpn::{alpn_for_service, validate_service_name};
use meshly_core_proto::discovery::{normalize_node_id, normalize_server_url, validate_relay_url};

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
    ///
    /// A config with no group at all (no `[[join]]`, no `group_token`) is a
    /// provider with no derived `data_key`: an explicit `shared_secret` is
    /// optional when the implicit account group has a data key from the
    /// token's `akid` claim, otherwise the provider has nothing to accept.
    /// Signed out it is never registered; signed in to an entitlement token
    /// it registers in the implicit account group (`account`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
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
    /// Local root directory to serve files from. A missing or non-directory
    /// path is not a config error: the handler stays mounted and reports the
    /// feature unavailable in status, and requests get a clear 5xx response.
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
    /// Direct provider NodeID for a node-to-node pairing that needs no server
    /// and no group. Mutually exclusive with `group`; requires an explicit
    /// `shared_secret`. The consumer dials this NodeID directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Direct dial hints; only valid together with `node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
    /// Custom relay URL for the direct dial; only valid together with `node_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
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
    /// Direct provider NodeID for a node-to-node pairing; see
    /// [`ConsumeConfig::node_id`]. Mutually exclusive with `group` and
    /// requires an explicit `shared_secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Direct dial hints; only valid together with `node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
    /// Custom relay URL for the direct dial; only valid together with `node_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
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
            .field("node_id", &self.node_id)
            .field("addrs", &self.addrs)
            .field("relay_url", &self.relay_url)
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
            .field("node_id", &self.node_id)
            .field("addrs", &self.addrs)
            .field("relay_url", &self.relay_url)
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

/// Client-side: which control plane to talk to.
///
/// Every field is optional, and an absent `[server]` table means "the official
/// control plane" — the zero-config default. The moment anything here is set
/// to a non-default value the client is in *self-hosted* mode and must not
/// contact the official domain at all (see [`ClientConfig::resolved_server_target`]).
///
/// `deny_unknown_fields` matters here: a typo such as `noed_id` would otherwise
/// silently fall back to official discovery, which is exactly the kind of
/// quiet downgrade this schema exists to prevent.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTargetConfig {
    /// Control-plane Discovery URL (e.g. `"https://mesh.mycorp.com"`).
    ///
    /// Omitted together with `node_id` means "use the official control
    /// plane". `https://` only; `http://127.0.0.1` and `http://[::1]` are
    /// accepted for local integration tests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Explicit server NodeID (64 hex, or 52-char base32; normalised on load).
    ///
    /// Alone it means "self-hosted server without a domain". Together with
    /// `url` it hard-pins the discovered identity: discovery must produce
    /// exactly this NodeID or the client refuses to connect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Optional region preference, used to pick from a multi-server document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional direct `ip:port` hints, injected into the iroh `EndpointAddr`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
    /// Optional custom iroh relay URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
}

impl std::fmt::Debug for ServerTargetConfig {
    // Nothing secret lives here, but the derive would print the whole table in
    // one line; field-by-field keeps `--status` output and bug reports legible.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerTargetConfig")
            .field("url", &self.url)
            .field("node_id", &self.node_id)
            .field("region", &self.region)
            .field("addrs", &self.addrs)
            .field("relay_url", &self.relay_url)
            .finish()
    }
}

/// Which control plane a client config resolved to.
///
/// `Official` is the only mode allowed to contact the official domains;
/// `SelfHosted` must keep zero outbound traffic to them (a hard requirement:
/// self-hosted users are frequently air-gapped or deliberately off-cloud).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerTargetMode {
    /// Default control plane, discovered from the built-in domain.
    Official,
    /// An explicitly configured control plane.
    SelfHosted,
}

impl ServerTargetMode {
    /// Stable lowercase name, as reported by `meshly server status`.
    pub fn as_str(self) -> &'static str {
        match self {
            ServerTargetMode::Official => "official",
            ServerTargetMode::SelfHosted => "self_hosted",
        }
    }
}

impl std::fmt::Display for ServerTargetMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The effective control-plane target, derived from the config once.
///
/// Deriving it in one place is what makes "official vs self-hosted" a single
/// decision instead of an if-chain repeated by the engine, the CLI and the
/// status document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedServerTarget {
    /// `Official` or `SelfHosted`.
    pub mode: ServerTargetMode,
    /// Discovery URL to fetch. `None` means "no HTTP discovery at all" — the
    /// self-hosted, identity-only path.
    pub url: Option<String>,
    /// Pinned NodeID (canonical 64 lowercase hex), if configured.
    pub node_id: Option<String>,
    /// Region preference for multi-server documents.
    pub region: Option<String>,
    /// Direct dial hints.
    pub addrs: Vec<SocketAddr>,
    /// Custom relay URL.
    pub relay_url: Option<String>,
}

impl ResolvedServerTarget {
    /// Whether resolving this target may talk to the network at all.
    ///
    /// False only for the identity-only self-hosted case: with a NodeID and no
    /// URL there is nothing to discover, and a client must not invent a
    /// request (in particular never to the official domain).
    pub fn uses_discovery(&self) -> bool {
        self.url.is_some()
    }
}

/// The `client.toml` schema.
///
/// Only client-authoritative keys exist here: which server and which groups
/// this host belongs to, plus the service tables it publishes and consumes.
/// Server-only sections are absent, so `deny_unknown_fields` turns a
/// copy-pasted `server.toml` into a parse error instead of silently ignored
/// keys. A caller that already holds a `ClientConfig` never has to ask whether
/// it is really the client half of the pair.
#[derive(Clone, Default)]
pub struct ClientConfig {
    /// Common fields shared by both server and client (logging, identity path).
    pub common: CommonConfig,
    /// The server's Iroh NodeID (hex): the control plane this client dials.
    ///
    /// Deprecated in favour of `[server].node_id`; kept so configs written
    /// before the connection rework keep loading. Setting it together with
    /// `[server].node_id` is a validation error, because two identities in one
    /// file is exactly the ambiguity the `[server]` table removes.
    pub server_node_id: Option<String>,
    /// Which control plane to use; absent means the official default.
    pub server: Option<ServerTargetConfig>,
    /// Legacy shared group token.
    ///
    /// Mutually exclusive with `[[join]]`. Kept for configs written before
    /// groups existed; a legacy token must not start with `g1:` so it can
    /// never be confused with a derived `scope_key`.
    pub group_token: Option<String>,
    /// The node groups this client joins.
    pub join: Vec<JoinGroupConfig>,

    /// TCP services to publish to the group (legacy spelling of `[[provide]]
    /// kind = "tcp"`).
    pub expose: Vec<ExposeConfig>,
    /// HTTP static file services to publish (legacy spelling of `[[provide]]`
    /// kind = "static"`).
    pub static_services: Vec<StaticConfig>,
    /// SSH services to publish (legacy spelling of `[[provide]]` kind = "ssh"`).
    pub ssh: Vec<SshExposeConfig>,
    /// Services to consume from peers in the group (canonical `[[consume]]`,
    /// kind = "tcp").
    pub consume: Vec<ConsumeConfig>,
    /// SSH services to consume from peers in the group (legacy spelling of
    /// `[[consume]]` kind = "ssh"`).
    pub ssh_forward: Vec<SshForwardConfig>,
    /// Reconnect tuning.
    pub reconnect: ReconnectConfig,
}

/// Redacting `Debug` for the whole config tree.
///
/// Every nested struct already redacts its own secrets; `group_token` is the
/// one top-level secret that has nowhere else to live, so it is redacted here.
/// A config printed with `{:?}` is exactly what ends up in a bug report.
impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("common", &self.common)
            .field("server_node_id", &self.server_node_id)
            .field("server", &self.server)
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

/// Raw on-disk shape accepted by serde: legacy tables plus the new
/// `[[provide]]` / `[[consume]]` tables, normalized into one canonical config
/// by [`RawClientConfig::into_config`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClientConfig {
    #[serde(default)]
    common: CommonConfig,
    #[serde(default)]
    server_node_id: Option<String>,
    #[serde(default)]
    server: Option<ServerTargetConfig>,
    #[serde(default)]
    group_token: Option<String>,
    #[serde(default, rename = "join")]
    join: Vec<JoinGroupConfig>,
    #[serde(default, rename = "expose")]
    expose: Vec<ExposeConfig>,
    #[serde(default, rename = "static")]
    static_services: Vec<StaticConfig>,
    #[serde(default, rename = "ssh")]
    ssh: Vec<SshExposeConfig>,
    #[serde(default, rename = "provide")]
    provide: Vec<RawProvideConfig>,
    #[serde(default, rename = "consume")]
    consume: Vec<RawConsumeConfig>,
    #[serde(default, rename = "ssh_forward")]
    ssh_forward: Vec<SshForwardConfig>,
    #[serde(default)]
    reconnect: ReconnectConfig,
}

/// One `[[provide]]` entry before its `kind` routes it into the canonical
/// provider table. Every kind-specific field is optional here so a mismatch
/// (e.g. `kind = "tcp"` with `root_dir`) is reported instead of silently
/// dropped.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProvideConfig {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    local_addr: Option<SocketAddr>,
    #[serde(default)]
    root_dir: Option<PathBuf>,
    #[serde(default)]
    allow_directory_listing: Option<bool>,
    #[serde(default)]
    shared_secret: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    keepalive_secs: Option<u64>,
    #[serde(default)]
    user: Option<String>,
}

/// One `[[consume]]` entry (old spelling without `kind` is `kind = "tcp"`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConsumeConfig {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    local_bind: SocketAddr,
    #[serde(default)]
    shared_secret: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    addrs: Vec<SocketAddr>,
    #[serde(default)]
    relay_url: Option<String>,
    #[serde(default)]
    keepalive_secs: Option<u64>,
    #[serde(default)]
    user: Option<String>,
}

const PROVIDE_TCP: &str = "[[provide]] kind=\"tcp\"";
const PROVIDE_STATIC: &str = "[[provide]] kind=\"static\"";
const PROVIDE_SSH: &str = "[[provide]] kind=\"ssh\"";
const CONSUME_TCP: &str = "[[consume]] kind=\"tcp\"";
const CONSUME_SSH: &str = "[[consume]] kind=\"ssh\"";

fn reject_kind_fields(entry: &str, fields: &[(&str, bool)]) -> Result<(), String> {
    let present: Vec<&str> = fields
        .iter()
        .filter(|(_, present)| *present)
        .map(|(name, _)| *name)
        .collect();
    if !present.is_empty() {
        return Err(format!("{entry}: does not accept {}", present.join(", ")));
    }
    Ok(())
}

impl RawClientConfig {
    /// Normalise legacy and canonical service tables into one `ClientConfig`.
    ///
    /// When a config mixes both spellings, all legacy table entries come
    /// first and the canonical `[[provide]]` / `[[consume]]` entries are
    /// appended after them, regardless of their order in the file. This fixes
    /// the registration order and the order reported by the status
    /// `features` array; prefer not to mix the two spellings in one file.
    fn into_config(self) -> Result<ClientConfig, String> {
        let RawClientConfig {
            common,
            server_node_id,
            server,
            group_token,
            join,
            expose,
            static_services,
            ssh,
            provide,
            consume,
            ssh_forward,
            reconnect,
        } = self;

        let legacy_providers: std::collections::HashMap<String, &'static str> = expose
            .iter()
            .map(|e| (e.name.clone(), "expose"))
            .chain(static_services.iter().map(|s| (s.name.clone(), "static")))
            .chain(ssh.iter().map(|s| (s.name.clone(), "ssh")))
            .collect();
        let legacy_ssh_forward_names: std::collections::HashSet<String> =
            ssh_forward.iter().map(|s| s.name.clone()).collect();

        let mut out_expose = expose;
        let mut out_static = static_services;
        let mut out_ssh = ssh;
        for p in provide {
            let kind = match p.kind.as_deref() {
                None | Some("tcp") => "tcp",
                Some("static") => "static",
                Some("ssh") => "ssh",
                Some(other) => {
                    return Err(format!(
                        "[[provide]] {:?}: unknown kind {other:?} (expected \"tcp\", \"static\" or \"ssh\")",
                        p.name
                    ));
                }
            };
            let entry = format!("[[provide]] kind={kind:?} {:?}", p.name);
            if let Some(legacy_table) = legacy_providers.get(&p.name) {
                let legacy_kind = match *legacy_table {
                    "expose" => "tcp",
                    other => other,
                };
                return Err(format!(
                    "service {:?} is declared in both legacy [[{legacy_table}]] (equivalent to \
                     [[provide]] kind={legacy_kind:?}) and new [[provide]] kind={kind:?}; keep \
                     only one entry",
                    p.name
                ));
            }
            match kind {
                "tcp" => {
                    reject_kind_fields(
                        &entry,
                        &[
                            ("root_dir", p.root_dir.is_some()),
                            (
                                "allow_directory_listing",
                                p.allow_directory_listing.is_some(),
                            ),
                            ("keepalive_secs", p.keepalive_secs.is_some()),
                            ("user", p.user.is_some()),
                        ],
                    )?;
                    let local_addr = p
                        .local_addr
                        .ok_or_else(|| format!("{entry}: requires `local_addr`"))?;
                    out_expose.push(ExposeConfig {
                        name: p.name,
                        local_addr,
                        shared_secret: p.shared_secret,
                        groups: p.groups,
                    });
                }
                "static" => {
                    reject_kind_fields(
                        &entry,
                        &[
                            ("local_addr", p.local_addr.is_some()),
                            ("keepalive_secs", p.keepalive_secs.is_some()),
                            ("user", p.user.is_some()),
                        ],
                    )?;
                    let root_dir = p
                        .root_dir
                        .ok_or_else(|| format!("{entry}: requires `root_dir`"))?;
                    out_static.push(StaticConfig {
                        name: p.name,
                        root_dir,
                        allow_directory_listing: p.allow_directory_listing.unwrap_or(false),
                        shared_secret: p.shared_secret,
                        groups: p.groups,
                    });
                }
                "ssh" => {
                    reject_kind_fields(
                        &entry,
                        &[
                            ("root_dir", p.root_dir.is_some()),
                            (
                                "allow_directory_listing",
                                p.allow_directory_listing.is_some(),
                            ),
                        ],
                    )?;
                    let local_addr = p
                        .local_addr
                        .ok_or_else(|| format!("{entry}: requires `local_addr`"))?;
                    out_ssh.push(SshExposeConfig {
                        name: p.name,
                        local_addr,
                        shared_secret: p.shared_secret,
                        groups: p.groups,
                        keepalive_secs: p.keepalive_secs,
                        user: p.user,
                    });
                }
                _ => unreachable!("kind checked above"),
            }
        }

        let mut out_consume = Vec::new();
        let mut out_ssh_forward = ssh_forward;
        for c in consume {
            let kind = match c.kind.as_deref() {
                None | Some("tcp") => "tcp",
                Some("ssh") => "ssh",
                Some(other) => {
                    return Err(format!(
                        "[[consume]] {:?}: unknown kind {other:?} (expected \"tcp\" or \"ssh\")",
                        c.name
                    ));
                }
            };
            let entry = format!("[[consume]] kind={kind:?} {:?}", c.name);
            match kind {
                "tcp" => {
                    reject_kind_fields(
                        &entry,
                        &[
                            ("keepalive_secs", c.keepalive_secs.is_some()),
                            ("user", c.user.is_some()),
                        ],
                    )?;
                    out_consume.push(ConsumeConfig {
                        name: c.name,
                        local_bind: c.local_bind,
                        shared_secret: c.shared_secret,
                        group: c.group,
                        node_id: c.node_id,
                        addrs: c.addrs,
                        relay_url: c.relay_url,
                    });
                }
                "ssh" => {
                    if legacy_ssh_forward_names.contains(&c.name) {
                        return Err(format!(
                            "service {:?} is declared in both legacy [[ssh_forward]] and new \
                             [[consume]] kind=\"ssh\" (legacy [[ssh_forward]] is equivalent to \
                             [[consume]] kind=\"ssh\"); keep only one entry",
                            c.name
                        ));
                    }
                    out_ssh_forward.push(SshForwardConfig {
                        name: c.name,
                        local_bind: c.local_bind,
                        shared_secret: c.shared_secret,
                        group: c.group,
                        node_id: c.node_id,
                        addrs: c.addrs,
                        relay_url: c.relay_url,
                        keepalive_secs: c.keepalive_secs,
                        user: c.user,
                    });
                }
                _ => unreachable!("kind checked above"),
            }
        }

        Ok(ClientConfig {
            common,
            server_node_id,
            server,
            group_token,
            join,
            expose: out_expose,
            static_services: out_static,
            ssh: out_ssh,
            consume: out_consume,
            ssh_forward: out_ssh_forward,
            reconnect,
        })
    }
}

/// Serialisation writes only the canonical `[[provide]]` / `[[consume]]`
/// tables; legacy entries are mapped onto them with their `kind`.
impl Serialize for ClientConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        struct ProvideOnDisk<'a> {
            name: &'a str,
            kind: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            local_addr: Option<SocketAddr>,
            #[serde(skip_serializing_if = "Option::is_none")]
            root_dir: Option<&'a Path>,
            #[serde(skip_serializing_if = "Option::is_none")]
            allow_directory_listing: Option<bool>,
            #[serde(skip_serializing_if = "Option::is_none")]
            shared_secret: Option<&'a str>,
            #[serde(skip_serializing_if = "slice_is_empty")]
            groups: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            keepalive_secs: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            user: Option<&'a str>,
        }

        #[derive(Serialize)]
        struct ConsumeOnDisk<'a> {
            name: &'a str,
            kind: &'static str,
            local_bind: SocketAddr,
            #[serde(skip_serializing_if = "Option::is_none")]
            shared_secret: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            group: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            node_id: Option<&'a str>,
            #[serde(skip_serializing_if = "slice_is_empty")]
            addrs: &'a [SocketAddr],
            #[serde(skip_serializing_if = "Option::is_none")]
            relay_url: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            keepalive_secs: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            user: Option<&'a str>,
        }

        #[derive(Serialize)]
        struct ClientConfigOnDisk<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            server_node_id: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            group_token: Option<&'a str>,
            common: &'a CommonConfig,
            #[serde(skip_serializing_if = "Option::is_none")]
            server: Option<&'a ServerTargetConfig>,
            reconnect: &'a ReconnectConfig,
            #[serde(rename = "join", skip_serializing_if = "slice_is_empty")]
            join: &'a [JoinGroupConfig],
            #[serde(rename = "provide", skip_serializing_if = "Vec::is_empty")]
            provide: Vec<ProvideOnDisk<'a>>,
            #[serde(rename = "consume", skip_serializing_if = "Vec::is_empty")]
            consume: Vec<ConsumeOnDisk<'a>>,
        }

        fn slice_is_empty<T>(slice: &[T]) -> bool {
            slice.is_empty()
        }

        let mut provide = Vec::new();
        for e in &self.expose {
            provide.push(ProvideOnDisk {
                name: &e.name,
                kind: "tcp",
                local_addr: Some(e.local_addr),
                root_dir: None,
                allow_directory_listing: None,
                shared_secret: e.shared_secret.as_deref(),
                groups: &e.groups,
                keepalive_secs: None,
                user: None,
            });
        }
        for s in &self.static_services {
            provide.push(ProvideOnDisk {
                name: &s.name,
                kind: "static",
                local_addr: None,
                root_dir: Some(&s.root_dir),
                allow_directory_listing: Some(s.allow_directory_listing),
                shared_secret: s.shared_secret.as_deref(),
                groups: &s.groups,
                keepalive_secs: None,
                user: None,
            });
        }
        for s in &self.ssh {
            provide.push(ProvideOnDisk {
                name: &s.name,
                kind: "ssh",
                local_addr: Some(s.local_addr),
                root_dir: None,
                allow_directory_listing: None,
                shared_secret: s.shared_secret.as_deref(),
                groups: &s.groups,
                keepalive_secs: s.keepalive_secs,
                user: s.user.as_deref(),
            });
        }

        let mut consume = Vec::new();
        for c in &self.consume {
            consume.push(ConsumeOnDisk {
                name: &c.name,
                kind: "tcp",
                local_bind: c.local_bind,
                shared_secret: c.shared_secret.as_deref(),
                group: c.group.as_deref(),
                node_id: c.node_id.as_deref(),
                addrs: &c.addrs,
                relay_url: c.relay_url.as_deref(),
                keepalive_secs: None,
                user: None,
            });
        }
        for s in &self.ssh_forward {
            consume.push(ConsumeOnDisk {
                name: &s.name,
                kind: "ssh",
                local_bind: s.local_bind,
                shared_secret: s.shared_secret.as_deref(),
                group: s.group.as_deref(),
                node_id: s.node_id.as_deref(),
                addrs: &s.addrs,
                relay_url: s.relay_url.as_deref(),
                keepalive_secs: s.keepalive_secs,
                user: s.user.as_deref(),
            });
        }

        let disk = ClientConfigOnDisk {
            server_node_id: self.server_node_id.as_deref(),
            group_token: self.group_token.as_deref(),
            common: &self.common,
            server: self.server.as_ref(),
            reconnect: &self.reconnect,
            join: &self.join,
            provide,
            consume,
        };
        disk.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ClientConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawClientConfig::deserialize(deserializer)?;
        raw.into_config().map_err(serde::de::Error::custom)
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
            "{table} {name:?}: shared_secret is required when the target group has no \
             data_key (legacy group_token config or direct node_id); \
             set an explicit shared_secret"
        )),
        None => Ok(()),
    }
}

/// Validate a consumer target that names a provider NodeID directly.
///
/// Direct consumers never resolve a group, even in a multi-group config; they
/// carry the full credential (explicit `shared_secret`) themselves and cannot
/// also name a `group`.
fn validate_direct_consumer_target(
    table: &str,
    name: &str,
    group: Option<&str>,
    node_id: &str,
    shared_secret: Option<&str>,
    relay_url: Option<&str>,
) -> Result<(), String> {
    if normalize_node_id(node_id).is_none() {
        return Err(format!(
            "{table} {name:?}: node_id {node_id:?} is not a NodeID"
        ));
    }
    if group.is_some() {
        return Err(format!(
            "{table} {name:?}: `group` and `node_id` are mutually exclusive"
        ));
    }
    if let Some(relay) = relay_url {
        validate_relay_url(relay)
            .map_err(|reason| format!("{table} {name:?}: relay_url: {reason}"))?;
    }
    validate_optional_secret(table, name, shared_secret, true)
}

fn validate_no_dial_hints(
    table: &str,
    name: &str,
    addrs: &[SocketAddr],
    relay_url: Option<&str>,
) -> Result<(), String> {
    if !addrs.is_empty() || relay_url.is_some() {
        return Err(format!(
            "{table} {name:?}: addrs / relay_url dial hints are only valid with `node_id`"
        ));
    }
    Ok(())
}

/// Implementation helpers on `ClientConfig` that turn `groups` / `group` into
/// concrete names, shared by validation (to report errors) and the engine (to
/// route services).
impl ClientConfig {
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
        let names = self.join_names();
        if names.is_empty() {
            // No group at all: direct node-to-node provider, no registration.
            if groups.is_empty() {
                return Ok(names);
            }
            return Err(format!(
                "`groups` references {groups:?}, but this config joins no group \
                 (add [[join]] or a legacy group_token)"
            ));
        }
        if self.join.is_empty() {
            if has_star || groups.is_empty() {
                return Ok(names);
            }
            return Err(format!(
                "`groups` references {groups:?}, but a legacy group_token config has no [[join]] groups"
            ));
        }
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

    fn resolve_consumer_group(&self, group: Option<&str>) -> Result<Option<String>, String> {
        if self.join.is_empty() {
            if self.group_token.is_none() {
                // No group: consumers are not started until a control session
                // exists (login account group or a future [[join]]).
                if group.is_some() {
                    return Err(format!(
                        "`group` is {group:?}, but this config joins no group; `group` must \
                         name a `[[join]]` group (the implicit account group created by \
                         signing in cannot be named here)"
                    ));
                }
                return Ok(None);
            }
            if group.is_some() {
                return Err(format!(
                    "`group` is {group:?}, but a legacy group_token config has no [[join]] groups"
                ));
            }
            return Ok(Some(LEGACY_GROUP_NAME.to_string()));
        }
        let names = self.join_names();
        match group {
            None if names.len() == 1 => Ok(names.into_iter().next()),
            None => Err("`group` is required when the client joins more than one group".into()),
            Some(g) => {
                if names.iter().any(|n| n == g) {
                    Ok(Some(g.to_string()))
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

impl ClientConfig {
    /// Load a `ClientConfig` from a TOML file and validate it.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        Self::load_from_str(&text)
    }

    /// Parse and validate a `ClientConfig` from a TOML string.
    pub fn load_from_str(text: &str) -> Result<Self, ConfigError> {
        let cfg = Self::parse_unvalidated(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse a `ClientConfig` from a TOML string and normalise the raw tables
    /// without running the field-level `validate()` pass.
    ///
    /// This is the lenient profile path: an unknown `kind`, a field that does
    /// not match the `kind`, or the same service declared in both a legacy and
    /// the canonical table is still a [`ConfigError::Validate`] error, while
    /// field-level problems (an invalid service name, a bad logging level, a
    /// missing group reference) are left for [`ClientConfig::validate`].
    pub fn parse_unvalidated(text: &str) -> Result<Self, ConfigError> {
        let raw: RawClientConfig = toml::from_str(text)?;
        raw.into_config().map_err(ConfigError::Validate)
    }

    /// Validate a client config.
    ///
    /// Validation is **field-level only**: an empty config (the shipped
    /// template, every section commented out) is valid and starts the engine,
    /// which then only needs its control plane to be reachable. Startup never
    /// depends on a group, a login, or any service table being filled in.
    ///
    /// Server-only sections never reach here: `deny_unknown_fields` rejects
    /// them at parse time. What is left is the client contract — one group
    /// source, unique service names across every provider table, and sane
    /// per-service options.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let v = |s: String| ConfigError::Validate(s);

        self.validate_sections()?;

        // Logging level sanity.
        match self.common.logging.level.as_str() {
            "trace" | "debug" | "info" | "warn" | "error" => {}
            other => return Err(v(format!("unknown logging.level: {other:?}"))),
        }

        Ok(())
    }

    /// The per-section client rules.
    fn validate_sections(&self) -> Result<(), ConfigError> {
        let v = |s: String| ConfigError::Validate(s);

        self.validate_server_target()?;

        // ---- group identity ---------------------------------------------
        if !self.join.is_empty() && self.group_token.is_some() {
            return Err(v("client config sets both `group_token` and `[[join]]`; \
                 use `[[join]]` (name + password) or the legacy `group_token`, not both"
                .into()));
        }
        if let Some(token) = self.group_token.as_deref() {
            if token.is_empty() {
                return Err(v("group_token is empty".into()));
            }
            if meshly_core_proto::group::has_derived_scope_prefix(token) {
                return Err(v(format!(
                    "legacy group_token {token:?} uses the reserved `g1:` derived-scope \
                     prefix; use [[join]] with name + password for a derived group"
                )));
            }
        }
        let mut seen_join: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (idx, j) in self.join.iter().enumerate() {
            meshly_core_proto::group::validate_group_name(&j.name)
                .map_err(|err| v(format!("join[{idx}]: {err}")))?;
            meshly_core_proto::group::validate_group_password(&j.password)
                .map_err(|err| v(format!("join[{idx}] ({:?}): {err}", j.name)))?;
            if !seen_join.insert(j.name.as_str()) {
                return Err(v(format!(
                    "duplicate join group name {:?}; `groups` / `group` references would be ambiguous",
                    j.name
                )));
            }
        }
        // Only a legacy `group_token` config has no `data_key` at all. A
        // group-less config may now omit `shared_secret`: at runtime the
        // implicit account session derives its `data_key` from the token's
        // `akid` claim, and without one the provider/consumer reports a
        // feature gap instead of failing config validation.
        let credentials = self.group_credentials();
        let secret_required = credentials.iter().any(|c| c.is_legacy());

        // Providers share the `meshly-core/<name>` ALPN namespace with each
        // other, and consumers share their own table namespace. A group
        // consumer (no `node_id`) also may not name a local provider: it would
        // resolve ambiguously. A direct consumer (`node_id`) bypasses group
        // resolution, so it is allowed to share a name with a local provider.
        let mut provider_seen: std::collections::HashMap<&str, &str> =
            std::collections::HashMap::new();
        for (table, name) in self
            .expose
            .iter()
            .map(|e| (PROVIDE_TCP, e.name.as_str()))
            .chain(
                self.static_services
                    .iter()
                    .map(|s| (PROVIDE_STATIC, s.name.as_str())),
            )
            .chain(self.ssh.iter().map(|s| (PROVIDE_SSH, s.name.as_str())))
        {
            if let Some(prev) = provider_seen.insert(name, table) {
                return Err(v(format!(
                    "duplicate provider service name {name:?}: declared in both {prev} and {table}"
                )));
            }
        }

        let mut consumer_seen: std::collections::HashMap<&str, &str> =
            std::collections::HashMap::new();
        for (table, name) in self
            .consume
            .iter()
            .map(|c| (CONSUME_TCP, c.name.as_str()))
            .chain(
                self.ssh_forward
                    .iter()
                    .map(|s| (CONSUME_SSH, s.name.as_str())),
            )
        {
            if let Some(prev) = consumer_seen.insert(name, table) {
                return Err(v(format!(
                    "duplicate consumer service name {name:?}: declared in both {prev} and {table}"
                )));
            }
        }

        for (table, name, node_id) in self
            .consume
            .iter()
            .map(|c| (CONSUME_TCP, c.name.as_str(), c.node_id.as_deref()))
            .chain(
                self.ssh_forward
                    .iter()
                    .map(|s| (CONSUME_SSH, s.name.as_str(), s.node_id.as_deref())),
            )
        {
            if node_id.is_none()
                && let Some(provider_table) = provider_seen.get(name)
            {
                return Err(v(format!(
                    "duplicate service name {name:?}: declared in both {provider_table} \
                     (local provider) and {table} (group consumer); a group consumer \
                     would resolve ambiguously — rename one or set `node_id` for a direct pairing"
                )));
            }
        }

        for e in &self.expose {
            validate_service_name(&e.name)
                .map_err(|err| v(format!("{PROVIDE_TCP} {:?}: {err}", e.name)))?;
            self.resolve_provider_groups(&e.groups)
                .map_err(|err| v(format!("{PROVIDE_TCP} {:?}: {err}", e.name)))?;
            validate_optional_secret(
                PROVIDE_TCP,
                &e.name,
                e.shared_secret.as_deref(),
                secret_required,
            )
            .map_err(v)?;
            // Pre-compute ALPN to fail fast on bad names.
            alpn_for_service(&e.name)
                .map_err(|err| v(format!("{PROVIDE_TCP} {:?}: {err}", e.name)))?;
        }
        for s in &self.static_services {
            validate_service_name(&s.name)
                .map_err(|err| v(format!("{PROVIDE_STATIC} {:?}: {err}", s.name)))?;
            self.resolve_provider_groups(&s.groups)
                .map_err(|err| v(format!("{PROVIDE_STATIC} {:?}: {err}", s.name)))?;
            validate_optional_secret(
                PROVIDE_STATIC,
                &s.name,
                s.shared_secret.as_deref(),
                secret_required,
            )
            .map_err(v)?;
            // `root_dir` existence is a runtime feature gap, not a config
            // error: the engine starts, status reports the feature unavailable
            // and requests receive a 5xx response.
            alpn_for_service(&s.name)
                .map_err(|err| v(format!("{PROVIDE_STATIC} {:?}: {err}", s.name)))?;
        }
        for c in &self.consume {
            validate_service_name(&c.name)
                .map_err(|err| v(format!("{CONSUME_TCP} {:?}: {err}", c.name)))?;
            match c.node_id.as_deref() {
                Some(node_id) => {
                    validate_direct_consumer_target(
                        CONSUME_TCP,
                        &c.name,
                        c.group.as_deref(),
                        node_id,
                        c.shared_secret.as_deref(),
                        c.relay_url.as_deref(),
                    )
                    .map_err(v)?;
                }
                None => {
                    validate_no_dial_hints(CONSUME_TCP, &c.name, &c.addrs, c.relay_url.as_deref())
                        .map_err(v)?;
                    self.resolve_consumer_group(c.group.as_deref())
                        .map_err(|err| v(format!("{CONSUME_TCP} {:?}: {err}", c.name)))?;
                    validate_optional_secret(
                        CONSUME_TCP,
                        &c.name,
                        c.shared_secret.as_deref(),
                        secret_required,
                    )
                    .map_err(v)?;
                }
            }
            alpn_for_service(&c.name)
                .map_err(|err| v(format!("{CONSUME_TCP} {:?}: {err}", c.name)))?;
        }
        for s in &self.ssh {
            self.resolve_provider_groups(&s.groups)
                .map_err(|err| v(format!("{PROVIDE_SSH} {:?}: {err}", s.name)))?;
            validate_ssh_entry(
                PROVIDE_SSH,
                &s.name,
                s.shared_secret.as_deref(),
                s.keepalive_secs,
                s.user.as_deref(),
                secret_required,
            )
            .map_err(v)?;
        }
        for s in &self.ssh_forward {
            match s.node_id.as_deref() {
                Some(node_id) => {
                    validate_direct_consumer_target(
                        CONSUME_SSH,
                        &s.name,
                        s.group.as_deref(),
                        node_id,
                        s.shared_secret.as_deref(),
                        s.relay_url.as_deref(),
                    )
                    .map_err(v)?;
                }
                None => {
                    validate_no_dial_hints(CONSUME_SSH, &s.name, &s.addrs, s.relay_url.as_deref())
                        .map_err(v)?;
                    self.resolve_consumer_group(s.group.as_deref())
                        .map_err(|err| v(format!("{CONSUME_SSH} {:?}: {err}", s.name)))?;
                }
            }
            validate_ssh_entry(
                CONSUME_SSH,
                &s.name,
                s.shared_secret.as_deref(),
                s.keepalive_secs,
                s.user.as_deref(),
                secret_required || s.node_id.is_some(),
            )
            .map_err(v)?;
        }

        // Public HTTP publish is disabled until the public identity is
        // designed per service. `uuid` is intentionally absent from the
        // schema (see docs/public-http.md, "Open issue").
        Ok(())
    }

    /// Validate the control-plane target: the legacy top-level
    /// `server_node_id` and the structured `[server]` table.
    ///
    /// A client config may name *no* server at all — that is the zero-config
    /// official path. What it may not do is contradict itself (two node ids),
    /// carry an unusable URL, or set `addrs` / `relay_url` without saying which
    /// server they apply to.
    ///
    /// Public because a tool that *writes* a config (an import of a
    /// `kind = "server"` invite into a fresh file, `meshly server set`) has no
    /// group to validate yet, and [`ClientConfig::validate`] would refuse the
    /// half-written file. Such a tool checks this instead, so what it saves is
    /// the same thing `run` will later accept.
    pub fn validate_server_target(&self) -> Result<(), ConfigError> {
        let v = |s: String| ConfigError::Validate(s);

        if let Some(node_id) = &self.server_node_id {
            if node_id.trim().is_empty() {
                return Err(v("server_node_id is empty".into()));
            }
            if normalize_node_id(node_id).is_none() {
                return Err(v(format!(
                    "server_node_id {node_id:?} is not a NodeID (expected 64 hex characters; the \
                     base32 form `id --base32` prints is also accepted)"
                )));
            }
        }

        let Some(server) = &self.server else {
            return Ok(());
        };

        if let (Some(legacy), Some(explicit)) = (&self.server_node_id, &server.node_id) {
            return Err(v(format!(
                "client config sets both the top-level `server_node_id` ({legacy:?}) and \
                 `[server].node_id` ({explicit:?}); they are mutually exclusive — keep \
                 `[server].node_id` and delete the top-level key"
            )));
        }

        if let Some(url) = &server.url {
            normalize_server_url(url).map_err(|err| v(format!("[server].url: {err}")))?;
        }
        if let Some(node_id) = &server.node_id
            && normalize_node_id(node_id).is_none()
        {
            return Err(v(format!(
                "[server].node_id {node_id:?} is not a NodeID (expected 64 hex characters; the \
                 base32 form `id --base32` prints is also accepted)"
            )));
        }
        if let Some(region) = &server.region
            && region.trim().is_empty()
        {
            return Err(v("[server].region is present but empty".into()));
        }
        if let Some(relay) = &server.relay_url {
            validate_relay_url(relay)
                .map_err(|reason| v(format!("[server].relay_url: {reason}")))?;
        }

        // `addrs` / `relay_url` alone describe no identity: the client would
        // have nothing to dial. `region` is deliberately *not* in this list —
        // it selects among the servers of the official discovery document, so
        // `[server]` with only `region` is a valid official multi-region
        // config, not a half-written self-hosted one.
        let has_identity = server.url.is_some()
            || server.node_id.is_some()
            // The legacy top-level key is the same identity, spelled the old
            // way; `[server] addrs` next to it must not be rejected.
            || self.server_node_id.is_some();
        let has_dial_hint = !server.addrs.is_empty() || server.relay_url.is_some();
        if !has_identity && has_dial_hint {
            return Err(v(
                "[server] sets addrs / relay_url without `url` or `node_id`; add the \
                 control-plane URL or NodeID they belong to, or remove the section"
                    .into(),
            ));
        }

        Ok(())
    }

    /// The effective control-plane target, derived once from the config.
    ///
    /// The mode rules are deliberate and asymmetric:
    ///
    /// * nothing configured, or exactly the official URL with no pin →
    ///   [`ServerTargetMode::Official`] — including `[server] region = "…"`
    ///   alone, which just picks a region of the official multi-server
    ///   document;
    /// * anything else — any other URL, any NodeID (including the legacy
    ///   top-level one) → [`ServerTargetMode::SelfHosted`], which forbids the client
    ///   from contacting the official domains at all.
    ///
    /// A self-hosted target with a NodeID and no URL resolves to `url: None`:
    /// there is nothing to discover, so no HTTP request is ever made.
    ///
    /// Call this after [`ClientConfig::validate`]. A URL that fails
    /// normalisation is returned trimmed rather than panicking; `validate` is
    /// where it becomes an error.
    pub fn resolved_server_target(&self) -> ResolvedServerTarget {
        let server = self.server.as_ref();

        let legacy_pin = self.server_node_id.as_deref().and_then(normalize_node_id);
        let server_pin = server
            .and_then(|s| s.node_id.as_deref())
            .and_then(normalize_node_id);
        let node_id = legacy_pin.or(server_pin);

        let official = meshly_core_proto::defaults::default_server_url();
        let url = match server.and_then(|s| s.url.as_deref()) {
            Some(raw) => Some(
                normalize_server_url(raw)
                    .unwrap_or_else(|_| raw.trim().trim_end_matches('/').to_string()),
            ),
            // Identity-only self-hosted: no URL, therefore no discovery HTTP.
            None if node_id.is_some() => None,
            None => Some(official.clone()),
        };

        let mode = if node_id.is_none() && url.as_deref() == Some(official.as_str()) {
            ServerTargetMode::Official
        } else {
            ServerTargetMode::SelfHosted
        };

        ResolvedServerTarget {
            mode,
            url,
            node_id,
            region: server.and_then(|s| s.region.clone()),
            addrs: server.map(|s| s.addrs.clone()).unwrap_or_default(),
            relay_url: server.and_then(|s| s.relay_url.clone()),
        }
    }

    /// Names of the groups this client joins, in config order.
    ///
    /// A legacy single-token config reports [`LEGACY_GROUP_NAME`]. A config
    /// that joins no group at all reports an empty list — "no group" is not a
    /// synonym for the legacy group.
    pub fn join_names(&self) -> Vec<String> {
        if !self.join.is_empty() {
            self.join.iter().map(|j| j.name.clone()).collect()
        } else if self.group_token.is_some() {
            vec![LEGACY_GROUP_NAME.to_string()]
        } else {
            Vec::new()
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
    /// Assumes [`ClientConfig::validate`] passed; the resolution rules are
    /// duplicated there to produce a config error instead of a silent empty
    /// list.
    pub fn provider_groups(&self, declared: &[String]) -> Vec<String> {
        let names = self.join_names();
        if names.is_empty() {
            return Vec::new();
        }
        if declared.iter().any(|g| g == "*") {
            return names;
        }
        if declared.is_empty() {
            return if names.len() == 1 {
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
    /// `None` means the entry is not bound to a group yet (a group-less config
    /// whose consumer only starts once a control session exists).
    pub fn consumer_group(&self, declared: Option<&str>) -> Option<String> {
        self.resolve_consumer_group(declared).ok().flatten()
    }

    /// Like [`ClientConfig::consumer_group`], but reports an invalid `group`
    /// instead of collapsing it to `None`.
    ///
    /// The engine uses this so an embedder-constructed, unvalidated config
    /// cannot silently turn a typo into a deferred consumer.
    pub fn try_consumer_group(&self, declared: Option<&str>) -> Result<Option<String>, String> {
        self.resolve_consumer_group(declared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_CLIENT: &str = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
    fn parses_valid_client() {
        let cfg = ClientConfig::load_from_str(GOOD_CLIENT).unwrap();
        assert_eq!(cfg.expose.len(), 1);
        assert_eq!(cfg.consume.len(), 1);
    }

    #[test]
    fn mixed_legacy_and_canonical_tables_place_canonical_entries_last() {
        let mixed = r#"
group_token = "secret"

[[provide]]
kind = "tcp"
name = "canonical-web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"

[[expose]]
name = "legacy-web"
local_addr = "127.0.0.1:8081"
shared_secret = "s"

[[consume]]
kind = "ssh"
name = "canonical-ssh"
local_bind = "127.0.0.1:2200"
shared_secret = "s"

[[ssh_forward]]
name = "legacy-ssh"
local_bind = "127.0.0.1:2201"
shared_secret = "s"
"#;
        let cfg = ClientConfig::load_from_str(mixed).expect("mixed config is valid");
        let exposes: Vec<&str> = cfg.expose.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(exposes, ["legacy-web", "canonical-web"]);
        let forwards: Vec<&str> = cfg.ssh_forward.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(forwards, ["legacy-ssh", "canonical-ssh"]);
    }

    #[test]
    fn rejects_same_name_expose_consume() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("ssh")),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_bad_service_name() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[expose]]
name = "Bad Name!"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn parses_valid_static_entry() {
        // Use this crate's source dir as a guaranteed-existing directory.
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[static]]
name = "files"
root_dir = "{}"
shared_secret = "s"
allow_directory_listing = true
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let cfg = ClientConfig::load_from_str(&cfg_str).unwrap();
        assert_eq!(cfg.static_services.len(), 1);
        assert_eq!(cfg.static_services[0].name, "files");
        assert!(cfg.static_services[0].allow_directory_listing);
    }

    #[test]
    fn static_defaults_allow_listing_to_false() {
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[static]]
name = "files"
root_dir = "{}"
shared_secret = "s"
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let cfg = ClientConfig::load_from_str(&cfg_str).unwrap();
        assert!(!cfg.static_services[0].allow_directory_listing);
    }

    #[test]
    fn accepts_static_with_missing_root_dir_for_runtime_feature_gap() {
        let cfg = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[static]]
name = "files"
root_dir = "/nope/this/does/not/exist/at/all"
shared_secret = "s"
"#;
        let cfg = ClientConfig::load_from_str(cfg)
            .expect("a missing root_dir is a feature gap, not a config error");
        assert_eq!(cfg.static_services.len(), 1);
    }

    #[test]
    fn accepts_static_with_root_dir_pointing_at_file() {
        // Use Cargo.toml as a known file in the workspace.
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[static]]
name = "files"
root_dir = "{}/Cargo.toml"
shared_secret = "s"
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let cfg = ClientConfig::load_from_str(&cfg_str)
            .expect("a non-directory root_dir is a feature gap, not a config error");
        assert_eq!(cfg.static_services.len(), 1);
    }

    #[test]
    fn rejects_same_name_across_static_and_consume() {
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
        let err = ClientConfig::load_from_str(&cfg_str).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn rejects_same_name_across_static_and_expose() {
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
        let err = ClientConfig::load_from_str(&cfg_str).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn roundtrip_example_client_a_toml() {
        let cfg = load_example("client-A.toml").expect("client-A.toml must parse");
        assert_eq!(cfg.expose.len(), 1);
        assert!(cfg.expose[0].shared_secret.is_some());
        let s = toml::to_string(&cfg).unwrap();
        let back: ClientConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.expose.len(), 1);
        assert_eq!(back.expose[0].name, cfg.expose[0].name);
        assert_eq!(back.expose[0].local_addr, cfg.expose[0].local_addr);
        assert_eq!(back.expose[0].shared_secret, cfg.expose[0].shared_secret);
    }

    #[test]
    fn roundtrip_example_client_b_toml() {
        let cfg = load_example("client-B.toml").expect("client-B.toml must parse");
        assert_eq!(cfg.expose.len(), 1);
        assert_eq!(cfg.consume.len(), 1);
        let s = toml::to_string(&cfg).unwrap();
        let back: ClientConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.expose.len(), cfg.expose.len());
        assert_eq!(back.consume.len(), cfg.consume.len());
        assert_eq!(back.expose[0].name, cfg.expose[0].name);
        assert_eq!(back.consume[0].name, cfg.consume[0].name);
        assert_eq!(back.consume[0].local_bind, cfg.consume[0].local_bind);
    }

    #[test]
    fn roundtrip_example_consume_only_toml() {
        let cfg =
            load_example("client-consume-only.toml").expect("client-consume-only.toml must parse");
        assert!(cfg.expose.is_empty());
        assert_eq!(cfg.consume.len(), 1);
        let s = toml::to_string(&cfg).unwrap();
        let back: ClientConfig = toml::from_str(&s).unwrap();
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
        let back: ClientConfig = toml::from_str(&s).unwrap();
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
        let back: ClientConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.static_services.len(), 1);
        assert_eq!(back.static_services[0].name, cfg.static_services[0].name);
        assert!(back.static_services[0].allow_directory_listing);
        assert_eq!(back.static_services[0].root_dir, tmp.path());
    }

    /// Helper: load a `ClientConfig` from the workspace's `examples/` dir
    /// without running validate (some examples have placeholder
    /// `server_node_id` strings that pass serde but aren't valid NodeIDs
    /// at runtime, and the static example references a path that may not
    /// exist on the test host).
    fn load_example(name: &str) -> Result<ClientConfig, ConfigError> {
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
        let cfg: ClientConfig = toml::from_str(&text)?;
        // Don't validate — placeholder server_node_id ("REPLACE_ME_…")
        // and root_dir paths would fail. Round-tripping tests are
        // structural and don't care about validation.
        Ok(cfg)
    }

    // -- rejected client configs -------------------------------------------

    #[test]
    fn a_client_without_a_server_node_id_is_now_ready_for_the_official_plane() {
        // Omitting the control plane is no longer an error: it is the
        // zero-config official path, which resolves to DEFAULT_SERVER_URL.
        let cfg = r#"
group_token = "tok"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#;
        let cfg =
            ClientConfig::load_from_str(cfg).expect("official default needs no server_node_id");
        let target = cfg.resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::Official);
        assert_eq!(
            target.url.as_deref(),
            Some(meshly_core_proto::defaults::DEFAULT_SERVER_URL)
        );
        assert_eq!(target.node_id, None);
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
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("server_node_id")),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn group_less_expose_with_explicit_secret_starts_direct_only() {
        let cfg = ClientConfig::load_from_str(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#,
        )
        .unwrap();
        assert!(cfg.join_names().is_empty());
        assert!(cfg.provider_groups(&cfg.expose[0].groups).is_empty());
    }

    #[test]
    fn group_less_expose_without_secret_loads_for_runtime_check() {
        let cfg = ClientConfig::load_from_str(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
"#,
        )
        .expect("group-less config may omit shared_secret; runtime reports the gap");
        assert!(cfg.expose[0].shared_secret.is_none());
    }

    #[test]
    fn legacy_group_token_still_requires_explicit_secrets() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "legacy"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("shared_secret is required"), "{s}")
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn legacy_group_token_requires_explicit_secrets_on_ssh_forward() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "legacy"

[[ssh_forward]]
name = "shell"
local_bind = "127.0.0.1:0"
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("shared_secret is required"), "{s}");
                assert!(s.contains("legacy group_token"), "{s}");
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn group_less_consumer_cannot_name_the_account_group() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
group = "account"
shared_secret = "s"
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("joins no group"), "{s}");
                assert!(s.contains("account group"), "{s}");
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_duplicate_expose_names() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("ssh"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn consume_referencing_unknown_service_is_allowed() {
        let cfg_str = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[consume]]
name = "remote-only-service"
local_bind = "127.0.0.1:9000"
shared_secret = "s"
"#;
        let cfg =
            ClientConfig::load_from_str(cfg_str).expect("consume of unknown peer svc is valid");
        assert_eq!(cfg.consume.len(), 1);
        assert_eq!(cfg.consume[0].name, "remote-only-service");
    }

    // -- the whole-file contract -------------------------------------------

    /// The shipped template is commented out, so it deserializes to
    /// `ClientConfig::default()` — which is now a valid config: startup only
    /// needs a reachable control plane, not a group or a service.
    #[test]
    fn empty_client_config_is_valid_and_group_less() {
        let cfg: ClientConfig = toml::from_str("").unwrap();
        assert!(cfg.join_names().is_empty());
        cfg.validate().expect("an empty config starts");
    }

    #[test]
    fn rejects_bad_log_level() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[common.logging]
level = "verbose"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("logging.level")),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// The half of the role split that serde enforces: every server-only
    /// section is an unknown field on `ClientConfig`, so a copy-pasted
    /// `server.toml` fails to parse instead of being silently ignored.
    #[test]
    fn server_sections_are_rejected_by_the_client_schema() {
        let base = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"
"#;
        for (key, section) in [
            (
                "group",
                "[[group]]\nname = \"homelab\"\ngroup_token = \"tok\"",
            ),
            ("groups", "[groups]\nallow_adhoc = true"),
            (
                "heartbeat",
                "[heartbeat]\ninterval_secs = 30\ntimeout_secs = 90",
            ),
            ("relay", "[relay]\nbytes_per_sec = 4096"),
            (
                "http",
                "[http]\nbase_domain = \"example.test\"\nlisten = \"127.0.0.1:8080\"",
            ),
            (
                "publish",
                "[[publish]]\nuuid = \"3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70\"",
            ),
            ("policy", "[policy]\ncapabilities = [\"mesh\"]"),
            ("license", "[license]\npath = \"/tmp/license.json\""),
            ("admin", "[admin]\nlocal_listen = \"127.0.0.1:9000\""),
            ("auth", "[auth]\nmode = \"required\""),
        ] {
            let text = format!("{base}\n{section}\n");
            let err = ClientConfig::load_from_str(&text).unwrap_err();
            assert!(
                matches!(err, ConfigError::Parse(_)),
                "[{key}] must not deserialize into ClientConfig, got {err:?}"
            );
            assert!(
                err.to_string().contains(key),
                "the parse error for [{key}] should name the key: {err}"
            );
        }
    }

    #[test]
    fn passwords_and_secrets_are_redacted_from_debug() {
        let cfg = ClientConfig::load_from_str(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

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
    }

    #[test]
    fn client_config_debug_redacts_the_legacy_group_token() {
        let cfg = ClientConfig::load_from_str(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
            "ClientConfig Debug leaked the group_token: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    // -- [[ssh]] / [[ssh_forward]] ---------------------------------------

    const GOOD_SSH: &str = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
        let cfg = ClientConfig::load_from_str(GOOD_SSH).unwrap();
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
        let cfg = ClientConfig::load_from_str(GOOD_SSH).unwrap();
        assert_eq!(cfg.ssh[0].keepalive_secs, None);
        assert_eq!(cfg.ssh[0].user, None);
    }

    #[test]
    fn ssh_forward_allows_ephemeral_port() {
        // Port 0 is the whole point of `[[ssh_forward]]`: let the OS
        // pick so several SSH forwards can coexist.
        let cfg = ClientConfig::load_from_str(GOOD_SSH).unwrap();
        assert_eq!(cfg.ssh_forward[0].local_bind.port(), 0);
    }

    #[test]
    fn ssh_only_config_is_still_a_client_config() {
        // SSH publishes and forwards are client tables like any other: a client
        // that carries nothing but `[[ssh]]` / `[[ssh_forward]]` is a complete
        // config, not an empty one.
        let cfg = ClientConfig::load_from_str(GOOD_SSH).unwrap();
        assert!(cfg.expose.is_empty() && cfg.consume.is_empty());
        assert_eq!(cfg.ssh.len(), 1);
        assert_eq!(cfg.ssh_forward.len(), 1);
    }

    #[test]
    fn rejects_duplicate_ssh_name() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
        let err = ClientConfig::load_from_str(bad).unwrap_err();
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
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(
                    s.contains("duplicate provider service name")
                        && s.contains("[[provide]] kind=\"tcp\"")
                        && s.contains("[[provide]] kind=\"ssh\""),
                    "msg: {s}"
                )
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_ssh_forward_name_colliding_with_consume() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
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
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(
                    s.contains("duplicate consumer service name")
                        && s.contains("[[consume]] kind=\"tcp\"")
                        && s.contains("[[consume]] kind=\"ssh\""),
                    "msg: {s}"
                )
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_ssh_with_empty_shared_secret() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[ssh]]
name = "home"
local_addr = "127.0.0.1:22"
shared_secret = ""
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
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
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[ssh]]
name = "{name}"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#
            );
            let err = ClientConfig::load_from_str(&bad).unwrap_err();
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
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
user = "ubuntu; rm -rf /"
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("whitespace"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_ssh_keepalive_above_maximum() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
keepalive_secs = 86400
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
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
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
keepalive_secs = 0
"#;
        let cfg = ClientConfig::load_from_str(cfg_str).unwrap();
        assert_eq!(cfg.ssh_forward[0].keepalive_secs, Some(0));
    }

    #[test]
    fn roundtrip_example_ssh_toml() {
        let cfg = load_example("client-ssh.toml").expect("client-ssh.toml must parse");
        assert_eq!(cfg.ssh.len(), 1);
        assert_eq!(cfg.ssh_forward.len(), 1);
        let s = toml::to_string(&cfg).unwrap();
        let back: ClientConfig = toml::from_str(&s).unwrap();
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
    }

    // -- public identity: removed until designed per service --------------

    /// `uuid` was removed from the schema: public identity is not a node-level
    /// or ad-hoc label. The parse error is the contract until the per-service
    /// design lands (docs/public-http.md, "Open issue").
    #[test]
    fn uuid_field_is_rejected() {
        let cfg_str = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"
uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70"
"#;
        let err = ClientConfig::load_from_str(cfg_str).unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
        assert!(err.to_string().contains("uuid"), "{err}");
    }

    // -- node groups ------------------------------------------------------

    const MULTI_GROUP_CLIENT: &str = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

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
        let cfg = ClientConfig::load_from_str(MULTI_GROUP_CLIENT).unwrap();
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
        let err = ClientConfig::load_from_str(&bad).unwrap_err();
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
        let err = ClientConfig::load_from_str(&bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("`group`"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn group_references_must_be_declared_and_stars_cannot_mix() {
        for bad_groups in ["groups = [\"nope\"]", "groups = [\"*\", \"home\"]"] {
            let bad = MULTI_GROUP_CLIENT.replace("groups = [\"home\"]", bad_groups);
            let err = ClientConfig::load_from_str(&bad).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validate(_)),
                "{bad_groups} should be rejected"
            );
        }
        let bad = MULTI_GROUP_CLIENT.replace("group = \"work\"", "group = \"nope\"");
        let err = ClientConfig::load_from_str(&bad).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)));
    }

    #[test]
    fn single_group_shortcut_allows_omitting_group_fields() {
        let cfg = ClientConfig::load_from_str(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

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
        let err = ClientConfig::load_from_str(&bad).unwrap_err();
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
        let bad = format!(
            "server_node_id = \"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\"\n{bad}"
        );
        let err = ClientConfig::load_from_str(&bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("g1:"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn legacy_token_still_requires_shared_secrets() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "legacy"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("shared_secret"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn duplicate_join_names_are_rejected() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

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
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("duplicate join"), "msg: {s}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn invalid_join_name_or_password_is_rejected() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

[[join]]
name = ""
password = "pw"

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
"#;
        assert!(matches!(
            ClientConfig::load_from_str(bad),
            Err(ConfigError::Validate(_))
        ));

        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

[[join]]
name = "home"
password = ""

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
"#;
        assert!(matches!(
            ClientConfig::load_from_str(bad),
            Err(ConfigError::Validate(_))
        ));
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
    fn join_only_config_without_server_node_id_is_valid_and_official() {
        let cfg = r#"
[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#;
        // A join-only file is a complete client config; nothing about it needs
        // a control-plane NodeID any more.
        let cfg = ClientConfig::load_from_str(cfg).expect("valid join-only client");
        let target = cfg.resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::Official);
        assert!(target.uses_discovery());
    }

    // -- [server] table ------------------------------------------------------

    #[test]
    fn a_server_table_with_a_url_is_self_hosted_and_pins_nothing() {
        let cfg = ClientConfig::load_from_str(
            r#"
[server]
url = "https://mesh.mycorp.com"
region = "eu"

[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#,
        )
        .expect("valid self-hosted config");
        let target = cfg.resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::SelfHosted);
        assert_eq!(target.url.as_deref(), Some("https://mesh.mycorp.com"));
        assert_eq!(target.node_id, None);
        assert_eq!(target.region.as_deref(), Some("eu"));
        assert_eq!(target.mode.as_str(), "self_hosted");
    }

    #[test]
    fn a_server_table_with_only_a_node_id_never_uses_discovery() {
        let node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
        let cfg = ClientConfig::load_from_str(&format!(
            r#"
[server]
node_id = "{node_id}"
addrs = ["10.0.0.5:11204"]

[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#
        ))
        .expect("valid identity-only config");
        let target = cfg.resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::SelfHosted);
        assert_eq!(target.url, None, "identity-only means zero HTTP discovery");
        assert!(!target.uses_discovery());
        assert_eq!(target.node_id.as_deref(), Some(node_id));
        assert_eq!(target.addrs.len(), 1);
    }

    #[test]
    fn the_legacy_top_level_node_id_is_self_hosted() {
        let cfg = ClientConfig::load_from_str(
            r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
group_token = "tok"

[[expose]]
name = "ssh"
local_addr = "127.0.0.1:22"
shared_secret = "a"
"#,
        )
        .expect("legacy config still loads");
        let target = cfg.resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::SelfHosted);
        assert_eq!(target.url, None);
    }

    #[test]
    fn naming_the_official_url_explicitly_is_still_official() {
        let cfg = ClientConfig::load_from_str(&format!(
            r#"
[server]
url = "{}"

[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#,
            meshly_core_proto::defaults::DEFAULT_SERVER_URL
        ))
        .expect("valid config");
        assert_eq!(
            cfg.resolved_server_target().mode,
            ServerTargetMode::Official
        );
    }

    #[test]
    fn a_region_only_server_table_is_an_official_multi_region_config() {
        // `[server] region = "ap"` picks a region of the *official* document:
        // pasting the old top-level NodeID around is no longer required, and
        // the target stays official (so no zero-outbound self-hosted rule
        // applies).
        let cfg = ClientConfig::load_from_str(
            r#"
[server]
region = "ap"

[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#,
        )
        .expect("a region alone is a valid official selection");

        let target = cfg.resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::Official);
        assert_eq!(target.region.as_deref(), Some("ap"));
        assert_eq!(
            target.url.as_deref(),
            Some(meshly_core_proto::defaults::DEFAULT_SERVER_URL)
        );
        assert_eq!(target.node_id, None);
        assert!(target.uses_discovery());
    }

    #[test]
    fn dial_hints_may_follow_the_legacy_node_id() {
        // The legacy top-level key is still an identity, so `[server] addrs`
        // next to it is a legitimate upgrade path rather than an error.
        let node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
        let cfg = ClientConfig::load_from_str(&format!(
            r#"
server_node_id = "{node_id}"

[server]
addrs = ["10.0.0.5:11204"]

[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#
        ))
        .expect("a dial hint next to the legacy pin is fine");

        let target = cfg.resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::SelfHosted);
        assert_eq!(target.node_id.as_deref(), Some(node_id));
        assert_eq!(target.addrs.len(), 1);
        assert_eq!(target.url, None, "an identity-only target never dials HTTP");
    }

    #[test]
    fn the_two_node_id_spellings_are_mutually_exclusive() {
        let bad = r#"
server_node_id = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

[server]
node_id = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"

[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#;
        let err = ClientConfig::load_from_str(bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => assert!(s.contains("mutually exclusive"), "msg: {s}"),
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn a_server_table_rejects_bad_urls_ids_and_unknown_keys() {
        let body = r#"
[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#;

        for (server, needle) in [
            ("[server]\nurl = \"http://mesh.mycorp.com\"\n", "https"),
            (
                "[server]\nurl = \"https://mesh.mycorp.com/?a=1\"\n",
                "query",
            ),
            ("[server]\nnode_id = \"nope\"\n", "nodeid"),
            (
                "[server]\nrelay_url = \"ftp://relay.mycorp.com\"\n",
                "relay_url",
            ),
            ("[server]\nregion = \" \"\n", "region"),
            ("[server]\naddrs = [\"10.0.0.5:11204\"]\n", "without"),
            ("[server]\nnoed_id = \"x\"\n", "unknown field"),
        ] {
            let text = format!("{server}{body}");
            let err = ClientConfig::load_from_str(&text).unwrap_err();
            let rendered = err.to_string();
            assert!(
                rendered.to_lowercase().contains(needle),
                "expected {needle:?} in {rendered:?} for {server:?}"
            );
        }
    }

    #[test]
    fn a_local_http_server_url_is_accepted_for_integration_tests() {
        let cfg = ClientConfig::load_from_str(
            r#"
[server]
url = "http://127.0.0.1:8443"

[[join]]
name = "home"
password = "client-pw"

[[expose]]
name = "nas"
local_addr = "127.0.0.1:8080"
"#,
        )
        .expect("loopback http is allowed for tests");
        assert_eq!(
            cfg.resolved_server_target().url.as_deref(),
            Some("http://127.0.0.1:8443")
        );
    }
}

#[cfg(test)]
mod direct_consumer_config_tests {
    use super::*;

    const PROVIDER: &str = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";

    fn multi_group(extra: &str) -> String {
        format!(
            r#"
[[join]]
name = "home"
password = "home-password"

[[join]]
name = "office"
password = "office-password"

{extra}
"#
        )
    }

    #[test]
    fn direct_consume_bypasses_multi_group_resolution() {
        let cfg = ClientConfig::load_from_str(&multi_group(&format!(
            r#"
[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
"#
        )))
        .expect("direct consumer is valid in a multi-group config");
        assert_eq!(cfg.consumer_group(cfg.consume[0].group.as_deref()), None);
        assert_eq!(cfg.consume[0].node_id.as_deref(), Some(PROVIDER));
    }

    #[test]
    fn direct_consumer_may_share_a_name_with_a_local_provider() {
        let cfg = ClientConfig::load_from_str(&multi_group(&format!(
            r#"
[[expose]]
name = "db"
local_addr = "127.0.0.1:5432"
groups = ["home"]

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
"#
        )))
        .expect("a direct consumer is independent of the local provider namespace");
        assert_eq!(cfg.expose[0].name, cfg.consume[0].name);
    }

    #[test]
    fn group_consumer_sharing_a_provider_name_is_rejected() {
        let bad = multi_group(
            r#"
[[expose]]
name = "db"
local_addr = "127.0.0.1:5432"
groups = ["home"]

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
group = "home"
"#,
        );
        let err = ClientConfig::load_from_str(&bad).unwrap_err();
        match err {
            ConfigError::Validate(s) => {
                assert!(s.contains("db"), "{s}");
                assert!(s.contains("group consumer"), "{s}");
                assert!(s.contains("local provider"), "{s}");
            }
            other => panic!("expected validate error, got {other:?}"),
        }
    }

    #[test]
    fn provider_and_consumer_duplicates_name_their_namespace() {
        let bad = multi_group(
            r#"
[[expose]]
name = "db"
local_addr = "127.0.0.1:5432"
groups = ["home"]

[[static]]
name = "db"
root_dir = "/tmp"
groups = ["home"]
"#,
        );
        let err = ClientConfig::load_from_str(&bad).unwrap_err();
        assert!(err.to_string().contains("duplicate provider"), "{err}");

        let bad = multi_group(
            r#"
[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
group = "home"

[[ssh_forward]]
name = "db"
local_bind = "127.0.0.1:3308"
group = "home"
"#,
        );
        let err = ClientConfig::load_from_str(&bad).unwrap_err();
        assert!(err.to_string().contains("duplicate consumer"), "{err}");
    }

    #[test]
    fn direct_consume_rejects_group_and_missing_secret() {
        let err = ClientConfig::load_from_str(&multi_group(&format!(
            r#"
[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
group = "home"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
"#
        )))
        .unwrap_err();
        assert!(
            err.to_string().contains("mutually exclusive"),
            "unexpected error: {err}"
        );

        let err = ClientConfig::load_from_str(&multi_group(&format!(
            r#"
[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
node_id = "{PROVIDER}"
"#
        )))
        .unwrap_err();
        assert!(
            err.to_string().contains("shared_secret is required"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn direct_ssh_forward_bypasses_multi_group_resolution() {
        let cfg = ClientConfig::load_from_str(&multi_group(&format!(
            r#"
[[ssh_forward]]
name = "shell"
local_bind = "127.0.0.1:0"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
"#
        )))
        .expect("direct ssh_forward is valid in a multi-group config");
        assert_eq!(cfg.ssh_forward[0].node_id.as_deref(), Some(PROVIDER));

        let err = ClientConfig::load_from_str(&multi_group(&format!(
            r#"
[[ssh_forward]]
name = "shell"
local_bind = "127.0.0.1:0"
group = "home"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
"#
        )))
        .unwrap_err();
        assert!(
            err.to_string().contains("mutually exclusive"),
            "unexpected error: {err}"
        );

        let err = ClientConfig::load_from_str(&multi_group(
            r#"
[[ssh_forward]]
name = "shell"
local_bind = "127.0.0.1:0"
node_id = "not-a-node-id"
shared_secret = "service-secret"
"#,
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("not a NodeID"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn direct_consumer_dial_hints_are_valid_with_node_id() {
        let cfg = ClientConfig::load_from_str(&multi_group(&format!(
            r#"
[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
addrs = ["203.0.113.9:4433"]
relay_url = "https://relay.example.com"

[[ssh_forward]]
name = "shell"
local_bind = "127.0.0.1:0"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
addrs = ["203.0.113.9:4434"]
relay_url = "https://relay.example.com"
"#
        )))
        .expect("dial hints with node_id are valid");
        assert_eq!(
            cfg.consume[0].addrs,
            vec!["203.0.113.9:4433".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            cfg.consume[0].relay_url.as_deref(),
            Some("https://relay.example.com")
        );
        assert_eq!(
            cfg.ssh_forward[0].addrs,
            vec!["203.0.113.9:4434".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            cfg.ssh_forward[0].relay_url.as_deref(),
            Some("https://relay.example.com")
        );
    }

    #[test]
    fn dial_hints_without_node_id_are_rejected() {
        for table in [
            r#"
[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
group = "home"
addrs = ["203.0.113.9:4433"]
"#,
            r#"
[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
group = "home"
relay_url = "https://relay.example.com"
"#,
            r#"
[[ssh_forward]]
name = "shell"
local_bind = "127.0.0.1:0"
group = "home"
addrs = ["203.0.113.9:4433"]
"#,
            r#"
[[ssh_forward]]
name = "shell"
local_bind = "127.0.0.1:0"
group = "home"
relay_url = "https://relay.example.com"
"#,
        ] {
            let err = ClientConfig::load_from_str(&multi_group(table)).unwrap_err();
            assert!(
                err.to_string().contains("only valid with `node_id`"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn a_direct_consumer_rejects_an_invalid_relay_url() {
        for table in [
            format!(
                r#"
[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
relay_url = "ftp://relay.example.com"
"#
            ),
            format!(
                r#"
[[ssh_forward]]
name = "shell"
local_bind = "127.0.0.1:0"
node_id = "{PROVIDER}"
shared_secret = "service-secret"
relay_url = "ftp://relay.example.com"
"#
            ),
        ] {
            let err = ClientConfig::load_from_str(&multi_group(&table)).unwrap_err();
            assert!(
                err.to_string().contains("relay_url"),
                "unexpected error: {err}"
            );
        }
    }

    // -- canonical [[provide]] / [[consume]] ------------------------------

    #[test]
    fn new_provide_and_consume_tables_parse_every_kind() {
        let here = std::env::current_dir().unwrap();
        let cfg_str = format!(
            r#"
server_node_id = "{PROVIDER}"

[[provide]]
kind = "tcp"
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"

[[provide]]
kind = "static"
name = "files"
root_dir = "{}"
allow_directory_listing = true
shared_secret = "s"

[[provide]]
kind = "ssh"
name = "shell"
local_addr = "127.0.0.1:22"
shared_secret = "s"
user = "ubuntu"
keepalive_secs = 15

[[consume]]
kind = "tcp"
name = "remote-web"
local_bind = "127.0.0.1:18080"
shared_secret = "s"

[[consume]]
kind = "ssh"
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
user = "root"
keepalive_secs = 0
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let cfg = ClientConfig::load_from_str(&cfg_str).expect("new tables load");
        assert_eq!(cfg.expose.len(), 1);
        assert_eq!(cfg.expose[0].name, "web");
        assert_eq!(cfg.static_services.len(), 1);
        assert_eq!(cfg.static_services[0].name, "files");
        assert!(cfg.static_services[0].allow_directory_listing);
        assert_eq!(cfg.ssh.len(), 1);
        assert_eq!(cfg.ssh[0].name, "shell");
        assert_eq!(cfg.ssh[0].user.as_deref(), Some("ubuntu"));
        assert_eq!(cfg.consume.len(), 1);
        assert_eq!(cfg.consume[0].name, "remote-web");
        assert_eq!(cfg.ssh_forward.len(), 1);
        assert_eq!(cfg.ssh_forward[0].name, "office");
        assert_eq!(cfg.ssh_forward[0].user.as_deref(), Some("root"));
        assert_eq!(cfg.ssh_forward[0].keepalive_secs, Some(0));
    }

    #[test]
    fn provide_and_consume_kind_defaults_to_tcp() {
        let cfg = ClientConfig::load_from_str(&format!(
            r#"
server_node_id = "{PROVIDER}"

[[provide]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"

[[consume]]
name = "remote-web"
local_bind = "127.0.0.1:18080"
shared_secret = "s"
"#
        ))
        .expect("default kind is tcp");
        assert_eq!(cfg.expose.len(), 1);
        assert!(cfg.static_services.is_empty() && cfg.ssh.is_empty());
        assert_eq!(cfg.consume.len(), 1);
        assert!(cfg.ssh_forward.is_empty());
    }

    #[test]
    fn rejects_unknown_kind_and_kind_field_mismatches() {
        let cases = [
            (
                "[[provide]]\nkind = \"udp\"\nname = \"x\"\nlocal_addr = \"127.0.0.1:80\"\nshared_secret = \"s\"\n",
                "unknown kind",
            ),
            (
                "[[provide]]\nkind = \"tcp\"\nname = \"x\"\nlocal_addr = \"127.0.0.1:80\"\nroot_dir = \"/tmp\"\nshared_secret = \"s\"\n",
                "does not accept",
            ),
            (
                "[[provide]]\nkind = \"tcp\"\nname = \"x\"\nlocal_addr = \"127.0.0.1:80\"\nallow_directory_listing = false\nshared_secret = \"s\"\n",
                "does not accept",
            ),
            (
                "[[provide]]\nkind = \"static\"\nname = \"x\"\nroot_dir = \"/tmp\"\nlocal_addr = \"127.0.0.1:80\"\nshared_secret = \"s\"\n",
                "does not accept",
            ),
            (
                "[[provide]]\nkind = \"ssh\"\nname = \"x\"\nlocal_addr = \"127.0.0.1:22\"\nroot_dir = \"/tmp\"\nshared_secret = \"s\"\n",
                "does not accept",
            ),
            (
                "[[provide]]\nkind = \"tcp\"\nname = \"x\"\nshared_secret = \"s\"\n",
                "requires `local_addr`",
            ),
            (
                "[[provide]]\nkind = \"ssh\"\nname = \"x\"\nshared_secret = \"s\"\n",
                "requires `local_addr`",
            ),
            (
                "[[provide]]\nkind = \"static\"\nname = \"x\"\nshared_secret = \"s\"\n",
                "requires `root_dir`",
            ),
            (
                "[[consume]]\nkind = \"udp\"\nname = \"x\"\nlocal_bind = \"127.0.0.1:0\"\nshared_secret = \"s\"\n",
                "unknown kind",
            ),
            (
                "[[consume]]\nkind = \"tcp\"\nname = \"x\"\nlocal_bind = \"127.0.0.1:0\"\nuser = \"root\"\nshared_secret = \"s\"\n",
                "does not accept",
            ),
            (
                "[[consume]]\nkind = \"tcp\"\nname = \"x\"\nlocal_bind = \"127.0.0.1:0\"\nkeepalive_secs = 5\nshared_secret = \"s\"\n",
                "does not accept",
            ),
        ];
        for (body, expected) in cases {
            let text = format!("server_node_id = \"{PROVIDER}\"\n{body}");
            let err = ClientConfig::load_from_str(&text).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validate(_)),
                "expected a config error for {body:?}, got {err:?}"
            );
            assert!(
                err.to_string().contains(expected),
                "expected {expected:?} in error for {body:?}, got: {err}"
            );
        }
    }

    #[test]
    fn rejects_mixing_legacy_and_new_tables_for_the_same_entry() {
        let provider = format!(
            r#"
server_node_id = "{PROVIDER}"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"

[[provide]]
kind = "tcp"
name = "web"
local_addr = "127.0.0.1:8081"
shared_secret = "s"
"#
        );
        let err = ClientConfig::load_from_str(&provider).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)), "{err:?}");
        assert!(err.to_string().contains("both legacy"), "{err}");

        let ssh_consume = format!(
            r#"
server_node_id = "{PROVIDER}"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"

[[consume]]
kind = "ssh"
name = "office"
local_bind = "127.0.0.1:1"
shared_secret = "s"
"#
        );
        let err = ClientConfig::load_from_str(&ssh_consume).unwrap_err();
        assert!(matches!(err, ConfigError::Validate(_)), "{err:?}");
        assert!(err.to_string().contains("both legacy"), "{err}");
    }

    #[test]
    fn serialization_writes_only_the_canonical_tables() {
        let here = std::env::current_dir().unwrap();
        let legacy = format!(
            r#"
server_node_id = "{PROVIDER}"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"

[[static]]
name = "files"
root_dir = "{}"
shared_secret = "s"

[[ssh]]
name = "shell"
local_addr = "127.0.0.1:22"
shared_secret = "s"
user = "ubuntu"

[[consume]]
name = "remote-web"
local_bind = "127.0.0.1:18080"
shared_secret = "s"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
user = "root"
keepalive_secs = 15
"#,
            here.display().to_string().replace('\\', "\\\\")
        );
        let cfg = ClientConfig::load_from_str(&legacy).expect("legacy config");
        let text = toml::to_string(&cfg).expect("serialize");
        assert!(text.contains("[[provide]]"), "{text}");
        assert!(text.contains("[[consume]]"), "{text}");
        for legacy_table in ["[[expose]]", "[[static]]", "[[ssh]]", "[[ssh_forward]]"] {
            assert!(
                !text.contains(legacy_table),
                "{legacy_table} leaked:\n{text}"
            );
        }
        let back: ClientConfig = toml::from_str(&text).expect("canonical file loads");
        assert_eq!(back.expose.len(), 1);
        assert_eq!(back.expose[0].name, "web");
        assert_eq!(back.static_services.len(), 1);
        assert_eq!(back.static_services[0].name, "files");
        assert_eq!(back.ssh.len(), 1);
        assert_eq!(back.ssh[0].name, "shell");
        assert_eq!(back.ssh[0].user.as_deref(), Some("ubuntu"));
        assert_eq!(back.consume.len(), 1);
        assert_eq!(back.consume[0].name, "remote-web");
        assert_eq!(back.ssh_forward.len(), 1);
        assert_eq!(back.ssh_forward[0].name, "office");
        assert_eq!(back.ssh_forward[0].user.as_deref(), Some("root"));
        assert_eq!(back.ssh_forward[0].keepalive_secs, Some(15));
    }

    #[test]
    fn parse_unvalidated_reports_normalization_failures_as_validate() {
        let cases = [
            (
                "[[provide]]\nkind = \"udp\"\nname = \"x\"\nlocal_addr = \"127.0.0.1:80\"\nshared_secret = \"s\"\n",
                "unknown kind",
            ),
            (
                "[[provide]]\nkind = \"tcp\"\nname = \"x\"\nlocal_addr = \"127.0.0.1:80\"\nroot_dir = \"/tmp\"\nshared_secret = \"s\"\n",
                "does not accept",
            ),
            (
                "[[expose]]\nname = \"web\"\nlocal_addr = \"127.0.0.1:80\"\nshared_secret = \"s\"\n\n[[provide]]\nkind = \"tcp\"\nname = \"web\"\nlocal_addr = \"127.0.0.1:81\"\nshared_secret = \"s\"\n",
                "both legacy",
            ),
        ];
        for (body, expected) in cases {
            let text = format!("server_node_id = \"{PROVIDER}\"\n{body}");
            let err = ClientConfig::parse_unvalidated(&text).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validate(_)),
                "expected a validate error for {body:?}, got {err:?}"
            );
            assert!(
                err.to_string().contains(expected),
                "expected {expected:?} in error for {body:?}, got: {err}"
            );
        }
    }

    #[test]
    fn parse_unvalidated_skips_field_level_validation() {
        let text = format!(
            r#"
server_node_id = "{PROVIDER}"
group_token = "tok"

[[expose]]
name = "Bad Name!"
local_addr = "127.0.0.1:22"
shared_secret = "s"
"#
        );
        assert!(
            ClientConfig::load_from_str(&text).is_err(),
            "the full loader still validates service names"
        );
        let cfg = ClientConfig::parse_unvalidated(&text).expect("normalization alone accepts it");
        assert_eq!(cfg.expose.len(), 1);
        assert_eq!(cfg.expose[0].name, "Bad Name!");
    }
}
