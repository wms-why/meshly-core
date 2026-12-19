//! Shared runtime status: the in-process snapshot and its state file.
//!
//! The control-plane registration task and each `consume` service push
//! state transitions into [`RuntimeStatus`] through an `Arc`. The engine writes
//! a snapshot to the client state file beside the identity key, so `status`
//! and `peers` can observe a running client without booting a second endpoint
//! on the same NodeID.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, RwLock};
use tokio_util::sync::CancellationToken;

use meshly_core_config::config::ClientConfig;
use meshly_core_proto::protocol::PeerInfo;

/// Schema version of the `status` JSON document.
///
/// Bumped only for a breaking change; the document grows additively.
pub const STATUS_SCHEMA: u32 = 1;

/// Schema version of the client state file.
pub const STATE_SCHEMA: u32 = 1;

/// How often a running engine rewrites the state file even without a change.
///
/// A reader treats a file older than [`STATE_MAX_AGE`] as stale.
pub const STATE_WRITE_INTERVAL: Duration = Duration::from_secs(5);

/// How old a state file may be before `status` refuses it.
pub const STATE_MAX_AGE: Duration = Duration::from_secs(15);

/// State of the control-plane session.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlState {
    #[default]
    Unregistered,
    Registering,
    Registered,
    Reconnecting,
}

impl ControlState {
    /// Lowercase spelling used by the `status` document and human output.
    ///
    /// Must match `#[serde(rename_all = "snake_case")]` above; the test below
    /// pins the two together.
    pub fn as_str(self) -> &'static str {
        match self {
            ControlState::Unregistered => "unregistered",
            ControlState::Registering => "registering",
            ControlState::Registered => "registered",
            ControlState::Reconnecting => "reconnecting",
        }
    }
}

/// State of a single `consume` service.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerState {
    #[default]
    Idle,
    /// Not started because there is no control session (a group-less config:
    /// consumers wait for `[[join]]` or a signed-in account session).
    Deferred,
    Dialing,
    Live,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ControlStatus {
    pub state: ControlState,
    pub last_registered_at_ms: Option<i64>,
    pub last_heartbeat_at_ms: Option<i64>,
    pub last_error: Option<String>,
}

/// One online peer in the same group, as reported by the server's
/// `Discover` capability.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PeerStatus {
    /// Canonical 64-char lowercase hex NodeID.
    pub node_id: String,
    pub label: String,
    pub services: Vec<PeerServiceStatus>,
    /// True only for a same-account target that advertised config-edit and
    /// reported editable. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub config_editable: bool,
    /// Target's last reported exposure revision; present only when editable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<u64>,
}

/// One service published by a discovered peer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PeerServiceStatus {
    pub name: String,
    /// `"tcp"` | `"static"` | `"ssh"`.
    pub kind: String,
    /// True when the provider requires its own `shared_secret`; false means
    /// the group `data_key` connects.
    pub requires_service_secret: bool,
}

/// Per-group connection and discovery state.
///
/// One of these exists for every joined group. A failure in group A shows up
/// here for A only; group B keeps its own `ControlStatus`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GroupStatus {
    /// Local name from `[[join]]` (`"default"` for a legacy token, `"account"`
    /// for the implicit signed-in account session).
    pub name: String,
    /// `"derived"` (name + password), `"legacy"` (raw `group_token`) or
    /// `"account"` (automatic account group derived from the entitlement
    /// token's `sub`).
    pub kind: String,
    /// Redacted `scope_key` prefix. The full key is never shown: it names a
    /// group, and `--status` output tends to be pasted into bug reports.
    pub scope_key_prefix: String,
    pub control: ControlStatus,
    /// Online same-group peers from the server's `Discover` snapshot.
    pub peers: Vec<PeerStatus>,
    /// Whether this session has a data-plane key (`data_key`) to authenticate
    /// provider/consumer handshakes: always true for a joined group derived
    /// from `name` + `password`, never for a legacy `group_token`, and for the
    /// implicit account group true only when the entitlement token carried a
    /// usable `akid` claim.
    #[serde(default)]
    pub has_data_key: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConsumerStatus {
    pub state: ConsumerState,
    /// The group this consumer resolves its provider in.
    pub group: Option<String>,
    /// Service kind as declared in the config: `"tcp"` for a plain
    /// `[[consume]]` entry, `"ssh"` for an `[[ssh_forward]]` entry.
    ///
    /// `None` until the config loader describes the entry; a reader
    /// should treat `None` as `"tcp"`, which is what every consumer was
    /// before the kind became explicit.
    pub kind: Option<String>,
    /// `"direct"` or `"relay"`, set on the most recent successful dial.
    pub mode: Option<String>,
    /// Address the local forwarding listener actually bound, recorded
    /// once the bind succeeds.
    ///
    /// This is the only way to discover the port when the config asked
    /// for an ephemeral one (`local_bind = "127.0.0.1:0"`, which the
    /// SSH forwarder encourages), since the config itself does not name
    /// a port.
    pub local_addr: Option<String>,
    pub last_attempt_at_ms: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub last_error: Option<String>,
    pub forwarded_streams: u64,
}

/// Managed-auth sign-in status. Never contains the raw token.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuthStatus {
    pub signed_in: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// How the running engine resolved its control plane.
///
/// Reported verbatim by `meshly-core-client status` (and by the Desktop app's
/// Overview) so a human can tell "official, fetched live" from "self-hosted,
/// identity pinned in the config" without reading logs. Every string is a
/// stable enum name from `meshly_core_config::config` / `proto::discovery`; the fields
/// stay `String` rather than those enums so a status document written by a
/// newer build still deserialises here.
///
/// Empty before startup, which is why `RuntimeSnapshot: Default` still works.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneStatus {
    /// `"official"` or `"self_hosted"`.
    #[serde(default)]
    pub mode: String,
    /// `"live"`, `"cached"` or `"static"`.
    #[serde(default)]
    pub source: String,
    /// `"pinned_by_config"`, `"verified_signature"`, `"tofu_first_use"`,
    /// `"tofu_matched"` or `"tofu_mismatch"`.
    #[serde(default)]
    pub trust: String,
    /// Normalised discovery URL, when the target had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The effective server NodeID (canonical 64 lowercase hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

impl ControlPlaneStatus {
    pub(crate) fn from_resolved(resolved: &crate::discovery::ResolvedControlPlane) -> Self {
        Self {
            mode: resolved.mode.as_str().to_string(),
            source: resolved.source.as_str().to_string(),
            trust: resolved.trust.as_str().to_string(),
            url: resolved.url.clone(),
            node_id: Some(resolved.node_id.clone()),
        }
    }
}

pub struct RuntimeStatus {
    /// Aggregate control state, preserved for embedders that only look at
    /// the top-level field. With several groups it reports `Registered` only
    /// when every group is registered; per-group truth lives in `groups`.
    control: RwLock<ControlStatus>,
    groups: RwLock<BTreeMap<String, GroupStatus>>,
    consumers: RwLock<BTreeMap<String, ConsumerStatus>>,
    auth: RwLock<AuthStatus>,
    /// How the control plane was resolved; written at startup or after a
    /// lazy resolution inside a control loop.
    control_plane: RwLock<ControlPlaneStatus>,
    /// Whether this run requires a control session (joined/legacy group or a
    /// usable login). Decides whether `healthy` follows control reachability.
    control_plane_required: RwLock<bool>,
    /// Signalled (coalesced, one permit) after every actual state change.
    ///
    /// The embeddable engine awaits [`RuntimeStatus::changed`] to push a
    /// snapshot into its event channel, so a UI never has to poll. There is
    /// exactly one permit, so a burst of transitions collapses into one wake-up
    /// and the reader re-reads the whole snapshot anyway.
    changed: Notify,
    /// Broadcast generation counter for internal watchers (the event stream
    /// and the state-file writer). Both must observe every change; a single
    /// `Notify` permit would wake only one of them.
    changes: tokio::sync::watch::Sender<u64>,
}

impl RuntimeStatus {
    /// Pre-populate the consumer map so `--status` can list every
    /// configured service even before the first dial.
    pub fn new(consumer_names: impl IntoIterator<Item = String>) -> Arc<Self> {
        let consumers = consumer_names
            .into_iter()
            .map(|n| (n, ConsumerStatus::default()))
            .collect();
        Arc::new(Self {
            control: RwLock::new(ControlStatus::default()),
            groups: RwLock::new(BTreeMap::new()),
            consumers: RwLock::new(consumers),
            auth: RwLock::new(AuthStatus::default()),
            control_plane: RwLock::new(ControlPlaneStatus::default()),
            control_plane_required: RwLock::new(false),
            changed: Notify::new(),
            changes: tokio::sync::watch::channel(0u64).0,
        })
    }

    /// Resolves after the next state change (or immediately, if one happened
    /// since the last call and nobody awaited it yet).
    ///
    /// This uses a single-permit `Notify`: it is meant for a single waiter.
    /// Multiple independent waiters must use [`Self::subscribe`] instead, or
    /// they will compete for the same permit.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    /// A broadcast receiver that observes every state change, safe to use
    /// from multiple independent waiters.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn touch(&self) {
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
        self.changed.notify_one();
    }

    pub async fn snapshot(&self) -> RuntimeSnapshot {
        RuntimeSnapshot {
            control: self.control.read().await.clone(),
            groups: self.groups.read().await.clone(),
            consumers: self.consumers.read().await.clone(),
            auth: self.auth.read().await.clone(),
            control_plane: self.control_plane.read().await.clone(),
            control_plane_required: *self.control_plane_required.read().await,
        }
    }

    /// Record whether this run requires a control session.
    ///
    /// Set from the startup predicate, and flipped by a runtime login/logout
    /// that establishes or tears down the implicit account session.
    pub async fn set_control_plane_required(&self, required: bool) {
        {
            let mut current = self.control_plane_required.write().await;
            if *current == required {
                return;
            }
            *current = required;
        }
        self.touch();
    }

    /// Record how the control plane was resolved.
    ///
    /// Called once, before the first control attempt, so a status document
    /// always explains itself even if the server is unreachable.
    pub async fn set_control_plane(&self, status: ControlPlaneStatus) {
        {
            let mut current = self.control_plane.write().await;
            if *current == status {
                return;
            }
            *current = status;
        }
        self.touch();
    }

    /// Replace the managed-auth sign-in status (never a raw token).
    pub async fn set_auth(&self, auth: AuthStatus) {
        *self.auth.write().await = auth;
        self.touch();
    }

    /// Attach/replace only the sign-in warning, preserving the decoded
    /// credential metadata written by the control loop.
    pub async fn set_auth_warning(&self, warning: Option<String>) {
        {
            let mut auth = self.auth.write().await;
            if auth.warning == warning {
                return;
            }
            auth.warning = warning;
        }
        self.touch();
    }

    /// Pre-populate one joined group so `--status` lists it before the first
    /// connection attempt.
    pub async fn describe_group(
        &self,
        name: &str,
        kind: &str,
        scope_key_prefix: &str,
        has_data_key: bool,
    ) {
        let mut g = self.groups.write().await;
        let entry = g.entry(name.to_string()).or_default();
        entry.name = name.to_string();
        entry.kind = kind.to_string();
        entry.scope_key_prefix = scope_key_prefix.to_string();
        entry.has_data_key = has_data_key;
        drop(g);
        self.touch();
    }

    /// Remove one group from the status snapshot (used when a hot sign-out
    /// tears down the implicit account session) and refresh the aggregate.
    pub async fn remove_group(&self, name: &str) {
        let aggregate = {
            let mut g = self.groups.write().await;
            g.remove(name);
            aggregate_control(&g)
        };
        *self.control.write().await = aggregate;
        self.touch();
    }

    /// Record a group's control-plane state and refresh the aggregate.
    pub async fn set_group_control_state(
        &self,
        name: &str,
        state: ControlState,
        err: Option<&str>,
    ) {
        let aggregate = {
            let mut g = self.groups.write().await;
            let entry = g.entry(name.to_string()).or_default();
            entry.name = name.to_string();
            entry.control.state = state;
            if let Some(e) = err {
                entry.control.last_error = Some(e.to_string());
            } else {
                entry.control.last_error = None;
            }
            if matches!(state, ControlState::Registered) {
                entry.control.last_registered_at_ms = Some(now_ms());
            }
            aggregate_control(&g)
        };
        *self.control.write().await = aggregate;
        self.touch();
    }

    /// Record a heartbeat for one group.
    pub async fn record_group_heartbeat(&self, name: &str) {
        let aggregate = {
            let mut g = self.groups.write().await;
            let entry = g.entry(name.to_string()).or_default();
            entry.control.last_heartbeat_at_ms = Some(now_ms());
            aggregate_control(&g)
        };
        *self.control.write().await = aggregate;
        self.touch();
    }

    /// Replace one group's discovered peer list.
    pub async fn set_group_peers(&self, name: &str, peers: Vec<PeerStatus>) {
        let mut g = self.groups.write().await;
        g.entry(name.to_string()).or_default().peers = peers;
        drop(g);
        self.touch();
    }

    pub async fn set_control_state(&self, state: ControlState, err: Option<&str>) {
        let mut g = self.control.write().await;
        g.state = state;
        if let Some(e) = err {
            g.last_error = Some(e.to_string());
        } else {
            g.last_error = None;
        }
        if matches!(state, ControlState::Registered) {
            g.last_registered_at_ms = Some(now_ms());
        }
        drop(g);
        self.touch();
    }

    pub async fn record_heartbeat(&self) {
        self.control.write().await.last_heartbeat_at_ms = Some(now_ms());
        self.touch();
    }

    /// Record the group a consumer resolves in, so `--status` can explain
    /// which control session a forwarded service depends on.
    pub async fn set_consumer_group(&self, name: &str, group: &str) {
        let mut g = self.consumers.write().await;
        g.entry(name.to_string()).or_default().group = Some(group.to_string());
        drop(g);
        self.touch();
    }

    /// Clear the recorded group of a consumer that returned to deferred.
    pub async fn clear_consumer_group(&self, name: &str) {
        let mut g = self.consumers.write().await;
        g.entry(name.to_string()).or_default().group = None;
        drop(g);
        self.touch();
    }

    /// Tag a consumer with the kind of service it forwards.
    ///
    /// Called once from the config loader, before any dial, so that a
    /// `--status` dump can distinguish an SSH forward from a plain TCP
    /// consume even while the tunnel is still `Idle`. The entry is
    /// created if it does not exist yet.
    pub async fn describe_consumer(&self, name: &str, kind: &str) {
        let mut g = self.consumers.write().await;
        g.entry(name.to_string()).or_default().kind = Some(kind.to_string());
        drop(g);
        self.touch();
    }

    /// Record the address a consumer's local listener bound to.
    ///
    /// Written after the bind, which is the only moment the real port
    /// is known (an ephemeral bind never appears in the config).
    pub async fn set_consumer_local_addr(&self, name: &str, addr: &str) {
        let mut g = self.consumers.write().await;
        g.entry(name.to_string()).or_default().local_addr = Some(addr.to_string());
        drop(g);
        self.touch();
    }

    pub async fn set_consumer_state(
        &self,
        name: &str,
        state: ConsumerState,
        mode: Option<&str>,
        err: Option<&str>,
    ) {
        let mut g = self.consumers.write().await;
        let entry = g.entry(name.to_string()).or_default();
        entry.state = state;
        entry.mode = mode.map(String::from);
        entry.last_attempt_at_ms = Some(now_ms());
        if matches!(state, ConsumerState::Deferred) {
            // A deferred consumer has no listener; a stale bound address or
            // dial mode would mislead status readers.
            entry.local_addr = None;
            entry.mode = None;
        }
        if let Some(e) = err {
            entry.last_error = Some(e.to_string());
        } else if matches!(state, ConsumerState::Live | ConsumerState::Dialing) {
            entry.last_error = None;
        }
        if matches!(state, ConsumerState::Live) {
            entry.last_success_at_ms = Some(now_ms());
            entry.forwarded_streams = entry.forwarded_streams.saturating_add(1);
        }
        drop(g);
        self.touch();
    }
}

fn default_control_plane_required() -> bool {
    true
}

/// A full status snapshot.
///
/// `Default` is derived so an embedder that constructs one by struct literal
/// can opt out of future fields with `..Default::default()`. Adding a field
/// here is still a source-level break for an exhaustive literal; see
/// `docs/architecture.md` (embedding API).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    pub control: ControlStatus,
    /// How this process resolved its control plane (mode / source / trust).
    /// Default (all empty) until the engine has resolved one.
    #[serde(default)]
    pub control_plane: ControlPlaneStatus,
    /// Whether this run requires a control session. `false` means the engine
    /// started without resolving or probing the control plane, so `healthy`
    /// is true once the endpoint is bound.
    ///
    /// An old state file that predates this field required a control session,
    /// so a missing key deserialises as `true`; `RuntimeSnapshot::default()`
    /// still uses `false` for freshly built snapshots.
    #[serde(default = "default_control_plane_required")]
    pub control_plane_required: bool,
    /// Per-group control state and discovered peers, keyed by local group
    /// name. Empty for a legacy config only after startup; every joined group
    /// is described before its first connection attempt.
    pub groups: BTreeMap<String, GroupStatus>,
    pub consumers: BTreeMap<String, ConsumerStatus>,
    /// Managed-auth sign-in / entitlement status; default `signed_in: false`.
    pub auth: AuthStatus,
}

/// The optional feature table a [`FeatureStatus`] entry belongs to.
///
/// These are the configured features whose activation never decides whether
/// the engine starts (see the startup contract in `docs/architecture.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureKind {
    /// A joined group / legacy-token group / automatic account session.
    Group,
    /// One `[[expose]]` provider.
    Expose,
    /// One `[[static]]` provider.
    Static,
    /// One `[[ssh]]` provider.
    Ssh,
    /// One `[[consume]]` forwarder.
    Consume,
    /// One `[[ssh_forward]]` forwarder.
    SshForward,
}

impl FeatureKind {
    /// Lowercase spelling used by the status document and human output.
    pub fn as_str(self) -> &'static str {
        match self {
            FeatureKind::Group => "group",
            FeatureKind::Expose => "expose",
            FeatureKind::Static => "static",
            FeatureKind::Ssh => "ssh",
            FeatureKind::Consume => "consume",
            FeatureKind::SshForward => "ssh_forward",
        }
    }
}

/// Availability of one configured feature in the running client.
///
/// Availability is diagnostic only: it never decides startup success,
/// `healthy`, or the process exit code. Every configured table entry has one
/// entry here, so a gap in one feature is visible without turning into a
/// global failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureStatus {
    /// Which config table / session kind the entry comes from.
    pub kind: FeatureKind,
    /// Local group name or service name (unique inside the provider tables
    /// and inside the consumer tables; a group consumer may not reuse a local
    /// provider name).
    pub name: String,
    /// Whether the feature can operate in this runtime right now.
    pub available: bool,
    /// Why it is unavailable. Absent when `available` is true; never contains
    /// credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Reason reported when a provider/consumer has neither an explicit
/// `shared_secret` nor an account data key from the token's `akid` claim.
const NO_DATA_KEY_REASON: &str =
    "no shared_secret and no account data key (sign in with an akid token or set shared_secret)";

/// Whether the session named `name` has a data-plane key.
///
/// Joined groups always derive one from `name` + `password`; the implicit
/// account group reports it in `GroupStatus::has_data_key` (true only when the
/// token carried a usable `akid` claim); legacy `group_token` has none.
fn group_has_data_key(cfg: &ClientConfig, snapshot: &RuntimeSnapshot, name: &str) -> bool {
    if cfg.join.iter().any(|j| j.name == name) {
        return true;
    }
    snapshot
        .groups
        .get(name)
        .is_some_and(|group| group.has_data_key)
}

/// Whether a provider table entry has a data-plane secret it can accept.
///
/// An explicit `shared_secret` wins outright. Otherwise at least one target
/// group must have a data key: configured joined groups derive one, and the
/// implicit account group has one only when the token carried `akid`.
fn provider_has_data_key(
    cfg: &ClientConfig,
    snapshot: &RuntimeSnapshot,
    declared: &[String],
    explicit_secret: Option<&str>,
) -> bool {
    if explicit_secret.is_some() {
        return true;
    }
    let mut targets = cfg.provider_groups(declared);
    if targets.is_empty() && snapshot.groups.contains_key("account") {
        targets = vec!["account".to_string()];
    }
    targets
        .iter()
        .any(|name| group_has_data_key(cfg, snapshot, name))
}

/// Derive per-feature availability from the runtime snapshot and config.
///
/// Provider handlers are mounted unconditionally once the engine starts, so a
/// provider is available when it has a data-plane secret (an explicit
/// `shared_secret`, or a target group `data_key` from a joined group or the
/// account token's `akid`). Group features are available only when that
/// group's control session is registered. Consumer features are available,
/// once their local listener is bound, and unavailable while deferred (no
/// control session or no data key) or failed.
pub fn feature_statuses(cfg: &ClientConfig, snapshot: &RuntimeSnapshot) -> Vec<FeatureStatus> {
    let mut out = Vec::new();

    // Groups: configured groups first, then any runtime-only account group.
    let mut seen_groups = BTreeSet::new();
    let mut group_names: Vec<String> = Vec::new();
    for cred in cfg.group_credentials() {
        let name = cred.name().to_string();
        if seen_groups.insert(name.clone()) {
            group_names.push(name);
        }
    }
    for name in snapshot.groups.keys() {
        if seen_groups.insert(name.clone()) {
            group_names.push(name.clone());
        }
    }
    for name in group_names {
        let (available, reason) = match snapshot.groups.get(&name) {
            Some(group) if group.control.state == ControlState::Registered => (true, None),
            Some(group) => (
                false,
                Some(group.control.last_error.clone().unwrap_or_else(
                    || match group.control.state {
                        ControlState::Unregistered => {
                            "not registered with the control plane".to_string()
                        }
                        ControlState::Registering => {
                            "registering with the control plane".to_string()
                        }
                        ControlState::Reconnecting => {
                            "control connection lost; reconnecting".to_string()
                        }
                        ControlState::Registered => unreachable!("handled above"),
                    },
                )),
            ),
            None => (
                false,
                Some("not registered with the control plane".to_string()),
            ),
        };
        out.push(FeatureStatus {
            kind: FeatureKind::Group,
            name,
            available,
            reason,
        });
    }

    // Providers: handlers are mounted up front and are not gated on a session,
    // but a provider with no data-plane secret cannot accept any handshake, so
    // it is reported unavailable with the concrete gap. A static provider
    // whose `root_dir` is missing or not a directory stays mounted but is
    // reported unavailable with the filesystem gap first.
    for e in &cfg.expose {
        let (available, reason) =
            if provider_has_data_key(cfg, snapshot, &e.groups, e.shared_secret.as_deref()) {
                (true, None)
            } else {
                (false, Some(NO_DATA_KEY_REASON.to_string()))
            };
        out.push(FeatureStatus {
            kind: FeatureKind::Expose,
            name: e.name.clone(),
            available,
            reason,
        });
    }
    for s in &cfg.static_services {
        let (available, reason) = if !s.root_dir.exists() {
            (
                false,
                Some(format!("root_dir {} does not exist", s.root_dir.display())),
            )
        } else if !s.root_dir.is_dir() {
            (
                false,
                Some(format!(
                    "root_dir {} is not a directory",
                    s.root_dir.display()
                )),
            )
        } else if !provider_has_data_key(cfg, snapshot, &s.groups, s.shared_secret.as_deref()) {
            (false, Some(NO_DATA_KEY_REASON.to_string()))
        } else {
            (true, None)
        };
        out.push(FeatureStatus {
            kind: FeatureKind::Static,
            name: s.name.clone(),
            available,
            reason,
        });
    }
    for s in &cfg.ssh {
        let (available, reason) =
            if provider_has_data_key(cfg, snapshot, &s.groups, s.shared_secret.as_deref()) {
                (true, None)
            } else {
                (false, Some(NO_DATA_KEY_REASON.to_string()))
            };
        out.push(FeatureStatus {
            kind: FeatureKind::Ssh,
            name: s.name.clone(),
            available,
            reason,
        });
    }

    // Consumers: available once the local listener is bound; deferred/failed
    // entries carry the reason an operator needs to act on.
    for (kind, names) in [
        (
            FeatureKind::Consume,
            cfg.consume
                .iter()
                .map(|c| c.name.clone())
                .collect::<Vec<_>>(),
        ),
        (
            FeatureKind::SshForward,
            cfg.ssh_forward
                .iter()
                .map(|s| s.name.clone())
                .collect::<Vec<_>>(),
        ),
    ] {
        for name in names {
            let status = snapshot.consumers.get(&name);
            let (available, reason) = consumer_availability(status);
            out.push(FeatureStatus {
                kind,
                name,
                available,
                reason,
            });
        }
    }

    out
}

fn consumer_availability(status: Option<&ConsumerStatus>) -> (bool, Option<String>) {
    let Some(status) = status else {
        return (false, Some("not started".to_string()));
    };
    match status.state {
        ConsumerState::Deferred => (
            false,
            Some(
                status
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "no control session (add [[join]] or sign in)".to_string()),
            ),
        ),
        ConsumerState::Failed => (
            false,
            Some(
                status
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "consumer failed".to_string()),
            ),
        ),
        ConsumerState::Live | ConsumerState::Dialing => (true, None),
        ConsumerState::Idle => {
            if status.local_addr.is_some() {
                (true, None)
            } else {
                (false, Some("starting local listener".to_string()))
            }
        }
    }
}

/// Fold per-group states into the embedder-facing aggregate.
fn aggregate_control(groups: &BTreeMap<String, GroupStatus>) -> ControlStatus {
    if groups.is_empty() {
        return ControlStatus::default();
    }
    let states: Vec<ControlState> = groups.values().map(|g| g.control.state).collect();
    let state = if states.iter().all(|s| *s == ControlState::Registered) {
        ControlState::Registered
    } else if states.contains(&ControlState::Registering) {
        ControlState::Registering
    } else if states.contains(&ControlState::Reconnecting) {
        ControlState::Reconnecting
    } else {
        ControlState::Unregistered
    };
    ControlStatus {
        state,
        last_registered_at_ms: groups
            .values()
            .filter_map(|g| g.control.last_registered_at_ms)
            .max(),
        last_heartbeat_at_ms: groups
            .values()
            .filter_map(|g| g.control.last_heartbeat_at_ms)
            .max(),
        last_error: groups.values().find_map(|g| g.control.last_error.clone()),
    }
}

/// Convert a wire `PeerInfo` into the status shape.
pub fn peer_status(peer: &PeerInfo) -> PeerStatus {
    PeerStatus {
        node_id: peer.node_id.clone(),
        label: peer.label.clone(),
        services: peer
            .services
            .iter()
            .map(|s| PeerServiceStatus {
                name: s.name.clone(),
                kind: s.kind.clone(),
                requires_service_secret: s.requires_service_secret,
            })
            .collect(),
        config_editable: peer.config_editable,
        config_revision: if peer.config_editable {
            peer.config_revision
        } else {
            None
        },
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Whether the snapshot counts as connected.
///
/// A config that requires no control session is healthy once its endpoint is
/// bound; per-feature gaps are reported separately by [`feature_statuses`].
/// When a control session is required, health follows the aggregate control
/// session and clears when it is lost/reconnecting.
pub fn is_healthy(snapshot: &RuntimeSnapshot) -> bool {
    !snapshot.control_plane_required || snapshot.control.state == ControlState::Registered
}

/// Exit code for a status document: 0 connected, 78 not reachable.
///
/// Degradation of a feature is reported in the document, never as a failure
/// code (and never as an `Err` from the subcommand).
pub fn exit_code(snapshot: &RuntimeSnapshot) -> ExitCode {
    if is_healthy(snapshot) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(meshly_core_config::config::EXIT_NOT_READY)
    }
}

/// Where a document's observability keys come from: the live probe or the
/// state file.
struct StatusMeta<'a> {
    config_path: &'a str,
    version: &'a str,
    generated_at_ms: i64,
    uptime_ms: u64,
    source: &'a str,
}

/// Build the machine-readable status document.
///
/// Existing keys (`node_id`, `server_node_id`, `groups`, `expose`, `static`,
/// `ssh`, `consume`, `ssh_forward`, `runtime`) keep their shape; the
/// observability keys (including `features`) are additive. The probe path and the state-file path
/// differ only in `version`, `generated_at_ms`, `uptime_ms`, `config_path` and
/// `source`.
fn status_document(
    cfg: &ClientConfig,
    node_id: &str,
    snapshot: &RuntimeSnapshot,
    meta: &StatusMeta<'_>,
) -> serde_json::Value {
    // Configured groups, plus the implicit account group when this run is
    // signed in without one. Passwords and derived keys never appear.
    let mut groups: Vec<serde_json::Value> = cfg
        .group_credentials()
        .iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name(),
                "kind": if c.is_legacy() { "legacy" } else { "derived" },
            })
        })
        .collect();
    for g in snapshot.groups.values().filter(|g| g.kind == "account") {
        groups.push(serde_json::json!({
            "name": g.name,
            "kind": "account",
        }));
    }
    serde_json::json!({
        "schema": STATUS_SCHEMA,
        "version": meta.version,
        "healthy": is_healthy(snapshot),
        "control_plane_required": snapshot.control_plane_required,
        "state": snapshot.control.state.as_str(),
        "generated_at_ms": meta.generated_at_ms,
        "uptime_ms": meta.uptime_ms,
        "config_path": meta.config_path,
        "source": meta.source,
        "node_id": node_id,
        // The *effective* server NodeID: what the engine actually resolved
        // (discovery, pin, or official default), falling back to what this
        // config declares when the snapshot predates the engine's resolution.
        // Keeping the key means old JSON consumers still find it; it is no
        // longer `null` for the official and `[server]` spellings.
        "server_node_id": snapshot
            .control_plane
            .node_id
            .clone()
            .or_else(|| cfg.resolved_server_target().node_id),
        // How the control plane was resolved: mode (official / self_hosted),
        // source (live / cached / static) and the trust verdict. Additive; a
        // config that names no server reports the official default.
        "control_plane": snapshot.control_plane,
        "features": feature_statuses(cfg, snapshot),
        "groups": groups,
        "expose": cfg.expose.iter().map(|e| serde_json::json!({
            "name": e.name,
            "local_addr": e.local_addr.to_string(),
            "groups": cfg.provider_groups(&e.groups),
        })).collect::<Vec<_>>(),
        "static": cfg.static_services.iter().map(|s| serde_json::json!({
            "name": s.name,
            "root_dir": s.root_dir.display().to_string(),
            "allow_directory_listing": s.allow_directory_listing,
            "groups": cfg.provider_groups(&s.groups),
        })).collect::<Vec<_>>(),
        "ssh": cfg.ssh.iter().map(|s| serde_json::json!({
            "name": s.name,
            "local_addr": s.local_addr.to_string(),
            "user": s.user,
            "keepalive_secs": s.keepalive_secs,
            "groups": cfg.provider_groups(&s.groups),
        })).collect::<Vec<_>>(),
        "consume": cfg.consume.iter().map(|c| {
            let runtime_group = snapshot
                .consumers
                .get(&c.name)
                .and_then(|s| s.group.clone());
            let group = if c.node_id.is_some() {
                None
            } else {
                cfg.consumer_group(c.group.as_deref()).or(runtime_group)
            };
            serde_json::json!({
                "name": c.name,
                "local_bind": c.local_bind.to_string(),
                "group": group,
                "node_id": c.node_id,
            })
        }).collect::<Vec<_>>(),
        // `local_bind` is what was *requested*; the port actually bound
        // (which matters when it was 0) lives under
        // `runtime.consumers.<name>.local_addr`.
        "ssh_forward": cfg.ssh_forward.iter().map(|s| {
            let runtime_group = snapshot
                .consumers
                .get(&s.name)
                .and_then(|c| c.group.clone());
            let group = if s.node_id.is_some() {
                None
            } else {
                cfg.consumer_group(s.group.as_deref()).or(runtime_group)
            };
            serde_json::json!({
                "name": s.name,
                "local_bind": s.local_bind.to_string(),
                "user": s.user,
                "keepalive_secs": s.keepalive_secs,
                "group": group,
                "node_id": s.node_id,
            })
        }).collect::<Vec<_>>(),
        "runtime": snapshot,
    })
}

fn print_document(out: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(out).unwrap_or_else(|_| "{}".into())
    );
}

/// Print the probe document (`status --probe`, and the deprecated
/// `run --status`) and return its exit code.
pub fn print_status(
    cfg: &ClientConfig,
    node_id: &str,
    config_path: &Path,
    snapshot: &RuntimeSnapshot,
    uptime_ms: u64,
) -> ExitCode {
    let out = status_document(
        cfg,
        node_id,
        snapshot,
        &StatusMeta {
            config_path: &config_path.display().to_string(),
            version: env!("CARGO_PKG_VERSION"),
            generated_at_ms: now_ms(),
            uptime_ms,
            source: "probe",
        },
    );
    print_document(&out);
    exit_code(snapshot)
}

/// Print the document reconstructed from a state file and return its exit
/// code. `fallback_config_path` is only used when the writer did not know its
/// config path (an embedder calling [`crate::run`]).
pub fn print_state_status(
    cfg: &ClientConfig,
    state: &ClientState,
    fallback_config_path: &Path,
) -> ExitCode {
    let config_path = state
        .config_path
        .clone()
        .unwrap_or_else(|| fallback_config_path.display().to_string());
    let uptime_ms = now_ms()
        .saturating_sub(state.started_at_ms)
        .try_into()
        .unwrap_or(0u64);
    let out = status_document(
        cfg,
        &state.node_id,
        &state.runtime,
        &StatusMeta {
            config_path: &config_path,
            version: &state.version,
            generated_at_ms: state.generated_at_ms,
            uptime_ms,
            source: "state_file",
        },
    );
    print_document(&out);
    exit_code(&state.runtime)
}

/// Print the human status block, or only the control summary line when
/// `quiet`. `group` narrows the per-group lines to one joined group.
///
/// No colour and no terminal-width logic: the output is stable enough to paste
/// into a bug report or grep.
pub fn print_status_human(
    cfg: &ClientConfig,
    node_id: &str,
    version: &str,
    config_path: &Path,
    snapshot: &RuntimeSnapshot,
    group: Option<&str>,
    quiet: bool,
) -> anyhow::Result<()> {
    if let Some(want) = group
        && !snapshot.groups.contains_key(want)
    {
        anyhow::bail!(
            "group {:?} is not joined by this config (joined: {:?})",
            want,
            snapshot.groups.keys().collect::<Vec<_>>()
        );
    }

    let summary = control_summary(cfg, snapshot);
    if quiet {
        println!("{summary}");
        return Ok(());
    }

    println!("meshly-core {version}   node {}", short_node_id(node_id));
    println!("config  {}", config_path.display());
    println!("{summary}");
    for g in snapshot.groups.values() {
        if group.is_some_and(|want| want != g.name) {
            continue;
        }
        println!(
            "group   {}  {}  {} peers",
            g.name,
            g.control.state.as_str(),
            g.peers.len()
        );
    }
    for feature in feature_statuses(cfg, snapshot) {
        if !feature.available {
            match &feature.reason {
                Some(reason) => println!(
                    "feature {} {}  unavailable  {}",
                    feature.kind.as_str(),
                    feature.name,
                    reason
                ),
                None => println!(
                    "feature {} {}  unavailable",
                    feature.kind.as_str(),
                    feature.name
                ),
            }
        }
    }
    let auth = if snapshot.auth.signed_in {
        format!(
            "signed in as {} (plan {})",
            snapshot.auth.user_id.as_deref().unwrap_or("unknown"),
            snapshot.auth.plan.as_deref().unwrap_or("free")
        )
    } else {
        "not signed in".to_string()
    };
    println!("auth    {auth}");
    Ok(())
}

/// One control summary line: state plus the configured/observed counts.
fn control_summary(cfg: &ClientConfig, snapshot: &RuntimeSnapshot) -> String {
    let providers = cfg.expose.len() + cfg.static_services.len() + cfg.ssh.len();
    // Peers are keyed by NodeID, so one node in two groups counts once.
    let peers: std::collections::BTreeSet<&str> = snapshot
        .groups
        .values()
        .flat_map(|g| g.peers.iter().map(|p| p.node_id.as_str()))
        .collect();
    format!(
        "control {}   control_plane_required={} · {} groups · {} consumers · {} providers · {} peers",
        snapshot.control.state.as_str(),
        snapshot.control_plane_required,
        snapshot.groups.len(),
        snapshot.consumers.len(),
        providers,
        peers.len()
    )
}

/// First eight characters of a NodeID, for the one-line header.
fn short_node_id(node_id: &str) -> String {
    if node_id.chars().count() <= 8 {
        return node_id.to_string();
    }
    let head: String = node_id.chars().take(8).collect();
    format!("{head}…")
}

/// Where a reader is told to look when there is no usable state file.
const STATE_REMEDY: &str = "start `meshly-core-client run`, or pass `--probe`";

/// Last written state of a running client engine.
///
/// Written beside the identity key by [`watch_state_file`] on every run,
/// embedders included. It exists so `status` and `peers` can observe a live
/// client without binding a second endpoint on the same NodeID (see
/// `AGENTS.md`, "Server and clients share the default
/// `<config_dir>/meshly/identity.key`").
///
/// Contains only the redacted [`RuntimeSnapshot`]: no `scope_key`, password or
/// `data_key` is ever stored here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientState {
    pub schema: u32,
    pub pid: u32,
    pub started_at_ms: i64,
    pub node_id: String,
    pub version: String,
    /// The config file the engine was started with, when the caller knew it.
    pub config_path: Option<String>,
    pub generated_at_ms: i64,
    pub runtime: RuntimeSnapshot,
}

/// State file path for one identity file: same directory, identity stem plus
/// `-state.json` (`identity.key` becomes `identity-state.json`).
///
/// Different identity files in different directories never share a state
/// file, so two clients on one host do not overwrite each other's status.
pub fn state_file_path_for_identity(identity_file: &Path) -> Result<PathBuf> {
    let parent = identity_file
        .parent()
        .with_context(|| format!("identity path has no parent: {}", identity_file.display()))?;
    let stem = identity_file
        .file_stem()
        .filter(|s| !s.is_empty())
        .with_context(|| {
            format!(
                "identity path has no file stem: {}",
                identity_file.display()
            )
        })?;
    Ok(parent.join(format!("{}-state.json", stem.to_string_lossy())))
}

/// State file path from a config's `identity_path`, or the default identity
/// location when it is unset.
///
/// Read-only: this never generates a key and never adopts a legacy one.
pub fn state_file_path(identity_path: Option<&Path>) -> Result<PathBuf> {
    match identity_path {
        Some(path) => state_file_path_for_identity(path),
        None => state_file_path_for_identity(&meshly_core_proto::default_key_file_path()?),
    }
}

/// Write one state file atomically (`0600`, no half-written JSON).
pub fn write_state(path: &Path, state: &ClientState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state).context("serialize client state")?;
    crate::write_file_atomic(path, &bytes)
        .with_context(|| format!("write client state {}", path.display()))
}

/// Read the state file, refusing a missing, stale or dead-process one.
///
/// There is deliberately no silent fallback to a probe: booting a second
/// endpoint on the same identity can evict the live client's control session
/// (see `AGENTS.md` gotchas), so the operator is told to start `run` or to pass
/// `--probe` explicitly.
pub fn read_state(path: &Path) -> Result<ClientState> {
    read_state_at(path, SystemTime::now(), STATE_MAX_AGE)
}

fn read_state_at(path: &Path, now: SystemTime, max_age: Duration) -> Result<ClientState> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("no client state file at {}; {STATE_REMEDY}", path.display())
        }
        Err(e) => {
            return Err(e).with_context(|| format!("stat client state {}", path.display()));
        }
    };

    let written = meta
        .modified()
        .with_context(|| format!("read mtime of {}", path.display()))?;
    let age = now.duration_since(written).unwrap_or_default();
    if age > max_age {
        bail!(
            "client state file {} is stale (written {:.0}s ago, limit {}s); {STATE_REMEDY}",
            path.display(),
            age.as_secs_f64(),
            max_age.as_secs()
        );
    }

    let bytes =
        std::fs::read(path).with_context(|| format!("read client state {}", path.display()))?;
    let state: ClientState = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse client state {}", path.display()))?;
    if state.schema != STATE_SCHEMA {
        bail!(
            "client state file {} has schema {}, this client understands {}; {STATE_REMEDY}",
            path.display(),
            state.schema,
            STATE_SCHEMA
        );
    }
    if !pid_alive(state.pid) {
        bail!(
            "client state file {} names pid {} which is not running; {STATE_REMEDY}",
            path.display(),
            state.pid
        );
    }
    Ok(state)
}

/// Whether `pid` is a live process.
///
/// Unix probes with `kill -0` (signal 0: permission/liveness check, no signal
/// delivered). Other platforms rely on the mtime staleness check; no extra
/// dependency is worth a Windows-only process API for an advisory file.
#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
        .status()
        // If the probe itself cannot run, assume alive rather than declaring a
        // healthy client dead.
        .map(|status| status.success())
        .unwrap_or(true)
}

#[cfg(not(unix))]
fn pid_alive(_pid: u32) -> bool {
    true
}

/// Rewrite the state file immediately on a snapshot change and every
/// [`STATE_WRITE_INTERVAL`], until `cancel` fires.
///
/// Every engine run writes one, embedded or CLI: there is no config key, because
/// the file always sits beside the identity key. An embedder calling
/// [`crate::run`] therefore leaves a `...-state.json` next to its identity too;
/// that is how `status` observes a process without a second endpoint.
pub(crate) async fn watch_state_file(
    status: Arc<RuntimeStatus>,
    path: PathBuf,
    node_id: String,
    config_path: Option<PathBuf>,
    started_at_ms: i64,
    cancel: CancellationToken,
) {
    let mut ticker = tokio::time::interval(STATE_WRITE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // `interval`'s first tick is immediate; the loop writes before waiting.
    ticker.tick().await;
    let mut changes = status.subscribe();
    loop {
        let state = ClientState {
            schema: STATE_SCHEMA,
            pid: std::process::id(),
            started_at_ms,
            node_id: node_id.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            config_path: config_path.as_deref().map(|p| p.display().to_string()),
            generated_at_ms: now_ms(),
            runtime: status.snapshot().await,
        };
        if let Err(e) = write_state(&path, &state) {
            tracing::warn!(error = %e, "could not write the client state file");
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {}
            _ = changes.changed() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_document_reports_the_effective_server_node_id() {
        let pinned = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
        let discovered = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";
        let meta = StatusMeta {
            config_path: "client.toml",
            version: "test",
            generated_at_ms: 0,
            uptime_ms: 0,
            source: "probe",
        };
        let body = "group_token = \"tok\"\n\n[[expose]]\nname = \"ssh\"\nlocal_addr = \"127.0.0.1:22\"\nshared_secret = \"a\"\n";

        // A legacy config that pins the identity, with a snapshot written by a
        // build that did not record a resolution yet: report the pin.
        let legacy = ClientConfig::load_from_str(&format!("server_node_id = \"{pinned}\"\n{body}"))
            .expect("legacy config");
        let doc = status_document(
            &legacy,
            &"cd".repeat(32),
            &RuntimeSnapshot::default(),
            &meta,
        );
        assert_eq!(doc["server_node_id"], pinned);

        // A resolved snapshot outranks the config: it is what the engine
        // actually dialled (a discovered identity, or the official default).
        let snapshot = RuntimeSnapshot {
            control_plane: ControlPlaneStatus {
                node_id: Some(discovered.to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let doc = status_document(&legacy, &"cd".repeat(32), &snapshot, &meta);
        assert_eq!(doc["server_node_id"], discovered);

        // The zero-config official path has no pin, so the key stays null
        // rather than inventing one: the identity lives in discovery.
        let official = ClientConfig::load_from_str(body).expect("official config");
        let doc = status_document(
            &official,
            &"cd".repeat(32),
            &RuntimeSnapshot::default(),
            &meta,
        );
        assert_eq!(doc["server_node_id"], serde_json::Value::Null);
        assert_eq!(doc["control_plane"]["mode"], "");
    }

    fn sample_state(pid: u32) -> ClientState {
        ClientState {
            schema: STATE_SCHEMA,
            pid,
            started_at_ms: now_ms() - 1_000,
            node_id: "ab".repeat(32),
            version: env!("CARGO_PKG_VERSION").to_string(),
            config_path: Some("/tmp/client.toml".to_string()),
            generated_at_ms: now_ms(),
            runtime: RuntimeSnapshot {
                control: ControlStatus {
                    state: ControlState::Registered,
                    ..Default::default()
                },
                ..Default::default()
            },
        }
    }

    #[test]
    fn old_state_without_control_plane_required_is_treated_as_required() {
        assert!(!RuntimeSnapshot::default().control_plane_required);
        let mut value = serde_json::to_value(sample_state(std::process::id())).unwrap();
        let runtime = value["runtime"].as_object_mut().expect("runtime object");
        assert!(
            runtime.remove("control_plane_required").is_some(),
            "fixture carries the field before we remove it"
        );
        let state: ClientState = serde_json::from_value(value).expect("old state parses");
        assert!(state.runtime.control_plane_required);
    }

    #[test]
    fn state_file_sits_beside_the_identity() {
        let dir = Path::new("meshly");
        assert_eq!(
            state_file_path_for_identity(&dir.join("identity.key")).unwrap(),
            dir.join("identity-state.json")
        );
        // Different identity files must not share one state file.
        assert_ne!(
            state_file_path_for_identity(&dir.join("a.key")).unwrap(),
            state_file_path_for_identity(&dir.join("b.key")).unwrap()
        );
    }

    #[test]
    fn write_state_is_atomic_private_and_readable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity-state.json");
        write_state(&path, &sample_state(std::process::id())).expect("write state");

        // Exactly one file: the temporary in the same directory was renamed.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read state dir")
            .collect();
        assert_eq!(entries.len(), 1, "a temporary file survived the write");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "state file must be 0600");
        }

        let back = read_state(&path).expect("read state");
        assert_eq!(back.node_id, "ab".repeat(32));
        assert_eq!(back.runtime.control.state, ControlState::Registered);
    }

    #[test]
    fn stale_mtime_is_rejected_with_the_remedy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity-state.json");
        write_state(&path, &sample_state(std::process::id())).expect("write state");

        let written = std::fs::metadata(&path).unwrap().modified().expect("mtime");
        let err = read_state_at(
            &path,
            written + STATE_MAX_AGE + Duration::from_secs(1),
            STATE_MAX_AGE,
        )
        .expect_err("a stale state file must be refused");
        let message = format!("{err:#}");
        assert!(message.contains("stale"), "{message}");
        assert!(message.contains("--probe"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn dead_pid_is_rejected() {
        let mut child = std::process::Command::new("true")
            .spawn()
            .expect("spawn a short-lived process");
        let pid = child.id();
        child.wait().expect("reap it");

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity-state.json");
        write_state(&path, &sample_state(pid)).expect("write state");

        let err = read_state(&path).expect_err("a dead pid must be refused");
        let message = format!("{err:#}");
        assert!(message.contains("not running"), "{message}");
        assert!(message.contains("--probe"), "{message}");
    }

    #[test]
    fn live_pid_is_accepted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity-state.json");
        write_state(&path, &sample_state(std::process::id())).expect("write state");
        read_state(&path).expect("this test process is alive");
    }

    #[test]
    fn state_contains_no_credentials() {
        let runtime = RuntimeSnapshot {
            control: ControlStatus {
                state: ControlState::Registered,
                ..Default::default()
            },
            groups: [(
                "home".to_string(),
                GroupStatus {
                    name: "home".to_string(),
                    kind: "derived".to_string(),
                    scope_key_prefix: "g1:abcd1234".to_string(),
                    control: ControlStatus {
                        state: ControlState::Registered,
                        last_error: Some("registration refused".to_string()),
                        ..Default::default()
                    },
                    peers: vec![PeerStatus {
                        node_id: "cd".repeat(32),
                        label: "peer".to_string(),
                        services: vec![PeerServiceStatus {
                            name: "ssh".to_string(),
                            kind: "ssh".to_string(),
                            requires_service_secret: true,
                        }],
                        config_editable: false,
                        config_revision: None,
                    }],
                    has_data_key: true,
                },
            )]
            .into(),
            consumers: [(
                "svc".to_string(),
                ConsumerStatus {
                    state: ConsumerState::Failed,
                    group: Some("home".to_string()),
                    kind: Some("ssh".to_string()),
                    mode: Some("relay".to_string()),
                    last_error: Some("dial failed".to_string()),
                    ..Default::default()
                },
            )]
            .into(),
            ..Default::default()
        };
        let state = ClientState {
            runtime,
            ..sample_state(std::process::id())
        };
        let bytes = serde_json::to_vec(&state).expect("serialize state");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("parse state");

        assert_no_credential_keys(&value);
        // The redacted prefix is allowed; a full key name is not.
        let raw = String::from_utf8(bytes).expect("utf-8");
        assert!(!raw.contains("\"scope_key\""), "{raw}");
        assert!(!raw.contains("\"data_key\""), "{raw}");
        assert!(!raw.contains("\"password\""), "{raw}");
    }

    fn assert_no_credential_keys(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, nested) in map {
                    assert_ne!(key, "scope_key", "state file leaked a scope key");
                    assert_ne!(key, "data_key", "state file leaked a data key");
                    assert_ne!(key, "password", "state file leaked a password");
                    assert_no_credential_keys(nested);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    assert_no_credential_keys(item);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn control_state_lowercase_matches_serialisation() {
        for state in [
            ControlState::Unregistered,
            ControlState::Registering,
            ControlState::Registered,
            ControlState::Reconnecting,
        ] {
            assert_eq!(
                serde_json::to_value(state).unwrap(),
                serde_json::Value::String(state.as_str().to_string())
            );
        }
    }

    #[tokio::test]
    async fn snapshot_includes_preconfigured_consumers() {
        let rt = RuntimeStatus::new(vec!["ssh".to_string(), "web".to_string()]);
        let snap = rt.snapshot().await;
        assert_eq!(snap.control.state, ControlState::Unregistered);
        assert_eq!(snap.consumers.len(), 2);
        assert!(snap.consumers.contains_key("ssh"));
        assert!(snap.consumers.contains_key("web"));
        for s in snap.consumers.values() {
            assert_eq!(s.state, ConsumerState::Idle);
        }
    }

    #[tokio::test]
    async fn control_state_transitions_record_timestamps() {
        let rt = RuntimeStatus::new(std::iter::empty());
        rt.set_control_state(ControlState::Registering, None).await;
        rt.set_control_state(ControlState::Registered, None).await;
        assert!(rt.snapshot().await.control.last_registered_at_ms.is_some());
        rt.record_heartbeat().await;
        assert!(rt.snapshot().await.control.last_heartbeat_at_ms.is_some());
    }

    #[tokio::test]
    async fn consumer_live_increments_counter_and_clears_error() {
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);
        rt.set_consumer_state("svc", ConsumerState::Failed, None, Some("boom"))
            .await;
        rt.set_consumer_state("svc", ConsumerState::Live, Some("direct"), None)
            .await;
        let s = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s.state, ConsumerState::Live);
        assert_eq!(s.mode.as_deref(), Some("direct"));
        assert_eq!(s.forwarded_streams, 1);
        assert!(s.last_error.is_none());
    }

    // -- Phase 0: snapshot transition paths -------------------------------

    #[tokio::test]
    async fn consumer_transitions_idle_to_dialing_to_live_direct() {
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);
        // Start: Idle (default after new()).
        let s0 = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s0.state, ConsumerState::Idle);
        assert!(s0.last_error.is_none());
        assert_eq!(s0.forwarded_streams, 0);

        // Dialing with no mode, no error.
        rt.set_consumer_state("svc", ConsumerState::Dialing, None, None)
            .await;
        let s1 = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s1.state, ConsumerState::Dialing);
        assert!(s1.last_attempt_at_ms.is_some());

        // Live on the direct path.
        rt.set_consumer_state("svc", ConsumerState::Live, Some("direct"), None)
            .await;
        let s2 = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s2.state, ConsumerState::Live);
        assert_eq!(s2.mode.as_deref(), Some("direct"));
        assert!(s2.last_success_at_ms.is_some());
        assert_eq!(s2.forwarded_streams, 1);
    }

    #[tokio::test]
    async fn consumer_transitions_idle_to_dialing_to_live_relay() {
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);
        rt.set_consumer_state("svc", ConsumerState::Dialing, None, None)
            .await;
        rt.set_consumer_state("svc", ConsumerState::Live, Some("relay"), None)
            .await;
        let s = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s.state, ConsumerState::Live);
        assert_eq!(s.mode.as_deref(), Some("relay"));
        assert_eq!(s.forwarded_streams, 1);
        assert!(s.last_error.is_none());
    }

    #[tokio::test]
    async fn consumer_failed_records_last_error_then_back_to_live_clears() {
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);
        rt.set_consumer_state("svc", ConsumerState::Dialing, None, None)
            .await;
        rt.set_consumer_state(
            "svc",
            ConsumerState::Failed,
            None,
            Some("relay dial failed: timeout"),
        )
        .await;

        let s_failed = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s_failed.state, ConsumerState::Failed);
        assert!(
            s_failed
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains("timeout"),
            "last_error should contain 'timeout', got {:?}",
            s_failed.last_error
        );
        // Forwarded streams must NOT have incremented on Failed.
        assert_eq!(s_failed.forwarded_streams, 0);

        // Recovery: back to Live clears the error and increments counter.
        rt.set_consumer_state("svc", ConsumerState::Live, Some("relay"), None)
            .await;
        let s_live = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s_live.state, ConsumerState::Live);
        assert!(
            s_live.last_error.is_none(),
            "transition to Live must clear last_error, got {:?}",
            s_live.last_error
        );
        assert_eq!(s_live.forwarded_streams, 1);
    }

    #[tokio::test]
    async fn consumer_multiple_failed_to_live_cycles_increment() {
        // Each successful Live transition increments the counter;
        // intermediate Failed states do not.
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);

        for i in 0..3 {
            rt.set_consumer_state("svc", ConsumerState::Dialing, None, None)
                .await;
            rt.set_consumer_state(
                "svc",
                ConsumerState::Failed,
                None,
                Some(&format!("err {i}")),
            )
            .await;
            rt.set_consumer_state("svc", ConsumerState::Live, Some("direct"), None)
                .await;
        }

        let s = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s.state, ConsumerState::Live);
        assert_eq!(s.forwarded_streams, 3);
        assert!(s.last_error.is_none());
    }
}

#[cfg(test)]
mod feature_tests {
    use super::*;

    fn group_less_config() -> (tempfile::TempDir, ClientConfig) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().display().to_string().replace('\\', "\\\\");
        let body = format!(
            r#"
[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "service-secret"

[[static]]
name = "files"
root_dir = "{root}"
shared_secret = "service-secret"

[[ssh]]
name = "shell"
local_addr = "127.0.0.1:22"
shared_secret = "service-secret"

[[consume]]
name = "db"
local_bind = "127.0.0.1:3307"
shared_secret = "service-secret"

[[ssh_forward]]
name = "jump"
local_bind = "127.0.0.1:2222"
shared_secret = "service-secret"
"#
        );
        let cfg = ClientConfig::load_from_str(&body).expect("group-less feature config");
        (dir, cfg)
    }

    #[test]
    fn provider_features_are_available_while_deferred_consumers_report_the_reason() {
        let (_dir, cfg) = group_less_config();
        let snapshot = RuntimeSnapshot {
            consumers: [
                (
                    "db".to_string(),
                    ConsumerStatus {
                        state: ConsumerState::Deferred,
                        kind: Some("tcp".into()),
                        last_error: Some(
                            "not started: no control session (add [[join]] or sign in)".into(),
                        ),
                        ..Default::default()
                    },
                ),
                (
                    "jump".to_string(),
                    ConsumerStatus {
                        state: ConsumerState::Idle,
                        kind: Some("ssh".into()),
                        local_addr: Some("127.0.0.1:40000".into()),
                        ..Default::default()
                    },
                ),
            ]
            .into(),
            ..Default::default()
        };

        let features = feature_statuses(&cfg, &snapshot);
        assert_eq!(
            features
                .iter()
                .map(|f| (f.kind, f.name.as_str(), f.available))
                .collect::<Vec<_>>(),
            vec![
                (FeatureKind::Expose, "web", true),
                (FeatureKind::Static, "files", true),
                (FeatureKind::Ssh, "shell", true),
                (FeatureKind::Consume, "db", false),
                (FeatureKind::SshForward, "jump", true),
            ]
        );
        let db = features
            .iter()
            .find(|f| f.kind == FeatureKind::Consume)
            .unwrap();
        assert!(
            db.reason
                .as_deref()
                .unwrap_or("")
                .contains("no control session"),
            "{db:?}"
        );
        assert!(
            features
                .iter()
                .filter(|f| f.available)
                .all(|f| f.reason.is_none())
        );

        // JSON shape: enum kinds are snake_case, reasons are only present on
        // unavailable entries.
        let json = serde_json::to_value(&features).expect("serialize features");
        assert_eq!(json[0]["kind"], "expose");
        assert_eq!(json[3]["kind"], "consume");
        assert_eq!(json[3]["available"], false);
        assert!(json[3].get("reason").is_some());
        assert!(json[0].get("reason").is_none());
        assert_eq!(json[4]["kind"], "ssh_forward");
    }

    #[test]
    fn static_feature_reports_missing_and_non_directory_root_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing-root");
        let not_a_dir = dir.path().join("file-root");
        std::fs::write(&not_a_dir, "not a directory").unwrap();
        let escape = |p: &std::path::Path| p.display().to_string().replace('\\', "\\\\");
        let cfg = ClientConfig::load_from_str(&format!(
            r#"
[[static]]
name = "missing"
root_dir = "{}"
shared_secret = "s"

[[static]]
name = "not-a-dir"
root_dir = "{}"
shared_secret = "s"
"#,
            escape(&missing),
            escape(&not_a_dir)
        ))
        .expect("missing/non-directory root_dir is not a config error");
        let features = feature_statuses(&cfg, &RuntimeSnapshot::default());
        let by_name = |name: &str| {
            features
                .iter()
                .find(|f| f.kind == FeatureKind::Static && f.name == name)
                .unwrap()
        };
        let missing_feature = by_name("missing");
        assert!(!missing_feature.available);
        assert!(
            missing_feature
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("does not exist"),
            "{missing_feature:?}"
        );
        let file_feature = by_name("not-a-dir");
        assert!(!file_feature.available);
        assert!(
            file_feature
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("is not a directory"),
            "{file_feature:?}"
        );
    }

    #[test]
    fn consumer_availability_covers_starting_failed_and_live() {
        assert_eq!(
            consumer_availability(None),
            (false, Some("not started".into()))
        );
        assert_eq!(
            consumer_availability(Some(&ConsumerStatus::default())),
            (false, Some("starting local listener".into()))
        );
        assert_eq!(
            consumer_availability(Some(&ConsumerStatus {
                state: ConsumerState::Failed,
                last_error: Some("bind local 127.0.0.1:80: address in use".into()),
                ..Default::default()
            })),
            (
                false,
                Some("bind local 127.0.0.1:80: address in use".into())
            )
        );
        assert_eq!(
            consumer_availability(Some(&ConsumerStatus {
                state: ConsumerState::Live,
                ..Default::default()
            })),
            (true, None)
        );
        assert_eq!(
            consumer_availability(Some(&ConsumerStatus {
                state: ConsumerState::Dialing,
                ..Default::default()
            })),
            (true, None)
        );
    }

    #[test]
    fn group_features_report_control_state_and_account_group() {
        let cfg = ClientConfig::load_from_str("group_token = \"legacy-test-token\"\n")
            .expect("legacy config");
        let mut snapshot = RuntimeSnapshot {
            control_plane: ControlPlaneStatus {
                node_id: Some("ab".repeat(32)),
                ..Default::default()
            },
            control_plane_required: true,
            ..Default::default()
        };
        fn registered(name: &str, kind: &str) -> GroupStatus {
            GroupStatus {
                name: name.into(),
                kind: kind.into(),
                control: ControlStatus {
                    state: ControlState::Registered,
                    ..Default::default()
                },
                ..Default::default()
            }
        }
        snapshot
            .groups
            .insert("default".into(), registered("default", "legacy"));
        snapshot.groups.insert(
            "broken".into(),
            GroupStatus {
                name: "broken".into(),
                kind: "derived".into(),
                control: ControlStatus {
                    state: ControlState::Reconnecting,
                    last_error: Some("server rejected group".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        snapshot
            .groups
            .insert("account".into(), registered("account", "account"));

        let features = feature_statuses(&cfg, &snapshot);
        let by_name = |name: &str| {
            features
                .iter()
                .find(|f| f.kind == FeatureKind::Group && f.name == name)
                .unwrap()
        };
        assert!(by_name("default").available);
        assert!(!by_name("broken").available);
        assert_eq!(
            by_name("broken").reason.as_deref(),
            Some("server rejected group")
        );
        assert!(by_name("account").available);
        assert!(
            !is_healthy(&snapshot),
            "a reconnecting control group must not stay healthy"
        );
        snapshot.groups.remove("broken");
        snapshot.control = aggregate_control(&snapshot.groups);
        assert!(
            is_healthy(&snapshot),
            "all remaining control sessions are registered"
        );
    }

    #[test]
    fn status_document_exposes_features_without_adding_secret_fields() {
        let (_dir, cfg) = group_less_config();
        let snapshot = RuntimeSnapshot {
            control_plane: ControlPlaneStatus {
                node_id: Some("ab".repeat(32)),
                ..Default::default()
            },
            consumers: [(
                "db".to_string(),
                ConsumerStatus {
                    state: ConsumerState::Deferred,
                    last_error: Some(
                        "not started: no control session (add [[join]] or sign in)".into(),
                    ),
                    ..Default::default()
                },
            )]
            .into(),
            ..Default::default()
        };
        let meta = StatusMeta {
            config_path: "client.toml",
            version: "test",
            generated_at_ms: 0,
            uptime_ms: 0,
            source: "probe",
        };
        let doc = status_document(&cfg, &"cd".repeat(32), &snapshot, &meta);
        let features = doc["features"].as_array().expect("features array");
        assert_eq!(features.len(), 5, "{features:?}");
        let db = features
            .iter()
            .find(|f| f["kind"] == "consume")
            .expect("consume feature");
        assert_eq!(db["name"], "db");
        assert_eq!(db["available"], false);
        assert!(
            db["reason"]
                .as_str()
                .unwrap_or("")
                .contains("no control session"),
            "{db}"
        );
        let web = features
            .iter()
            .find(|f| f["kind"] == "expose")
            .expect("expose feature");
        assert_eq!(web["available"], true);
        assert!(web.get("reason").is_none());
        assert!(!doc.to_string().contains("service-secret"));
    }
}

#[cfg(test)]
mod consumer_target_tests {
    use super::*;

    const PROVIDER: &str = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";

    #[test]
    fn status_entries_report_direct_node_id_and_effective_account_group() {
        let cfg = ClientConfig::load_from_str(&format!(
            r#"
[[consume]]
name = "direct-db"
local_bind = "127.0.0.1:3307"
node_id = "{PROVIDER}"
shared_secret = "service-secret"

[[consume]]
name = "account-db"
local_bind = "127.0.0.1:3308"
shared_secret = "service-secret"

[[ssh_forward]]
name = "account-shell"
local_bind = "127.0.0.1:2222"
shared_secret = "service-secret"
"#
        ))
        .expect("valid config");
        let snapshot = RuntimeSnapshot {
            control_plane: ControlPlaneStatus {
                node_id: Some("ab".repeat(32)),
                ..Default::default()
            },
            groups: [(
                "account".to_string(),
                GroupStatus {
                    name: "account".into(),
                    kind: "account".into(),
                    control: ControlStatus {
                        state: ControlState::Registered,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )]
            .into(),
            consumers: [
                (
                    "direct-db".to_string(),
                    ConsumerStatus {
                        group: Some("direct".into()),
                        state: ConsumerState::Idle,
                        local_addr: Some("127.0.0.1:40000".into()),
                        ..Default::default()
                    },
                ),
                (
                    "account-db".to_string(),
                    ConsumerStatus {
                        group: Some("account".into()),
                        state: ConsumerState::Idle,
                        local_addr: Some("127.0.0.1:40001".into()),
                        ..Default::default()
                    },
                ),
                (
                    "account-shell".to_string(),
                    ConsumerStatus {
                        group: Some("account".into()),
                        state: ConsumerState::Idle,
                        local_addr: Some("127.0.0.1:40002".into()),
                        ..Default::default()
                    },
                ),
            ]
            .into(),
            ..Default::default()
        };
        let meta = StatusMeta {
            config_path: "client.toml",
            version: "test",
            generated_at_ms: 0,
            uptime_ms: 0,
            source: "probe",
        };
        let doc = status_document(&cfg, &"cd".repeat(32), &snapshot, &meta);

        let consume = doc["consume"].as_array().expect("consume array");
        let direct = consume
            .iter()
            .find(|c| c["name"] == "direct-db")
            .expect("direct consume");
        assert_eq!(direct["node_id"], PROVIDER);
        assert!(direct["group"].is_null(), "{direct}");
        let account_db = consume
            .iter()
            .find(|c| c["name"] == "account-db")
            .expect("account consume");
        assert!(account_db["node_id"].is_null(), "{account_db}");
        assert_eq!(account_db["group"], "account");

        let ssh = &doc["ssh_forward"][0];
        assert_eq!(ssh["name"], "account-shell");
        assert!(ssh["node_id"].is_null(), "{ssh}");
        assert_eq!(ssh["group"], "account");
    }

    #[test]
    fn legacy_and_canonical_tables_produce_the_same_status_features() {
        let here = std::env::current_dir().unwrap();
        let dir = here.display().to_string().replace('\\', "\\\\");
        let legacy = format!(
            r#"
group_token = "tok"

[[expose]]
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"

[[static]]
name = "files"
root_dir = "{dir}"
shared_secret = "s"

[[ssh]]
name = "shell"
local_addr = "127.0.0.1:22"
shared_secret = "s"

[[consume]]
name = "remote-web"
local_bind = "127.0.0.1:18080"
shared_secret = "s"

[[ssh_forward]]
name = "office"
local_bind = "127.0.0.1:0"
shared_secret = "s"
"#
        );
        let canonical = format!(
            r#"
group_token = "tok"

[[provide]]
kind = "tcp"
name = "web"
local_addr = "127.0.0.1:8080"
shared_secret = "s"

[[provide]]
kind = "static"
name = "files"
root_dir = "{dir}"
shared_secret = "s"

[[provide]]
kind = "ssh"
name = "shell"
local_addr = "127.0.0.1:22"
shared_secret = "s"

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
"#
        );
        let legacy = ClientConfig::load_from_str(&legacy).expect("legacy config");
        let canonical = ClientConfig::load_from_str(&canonical).expect("canonical config");
        let meta = StatusMeta {
            config_path: "client.toml",
            version: "test",
            generated_at_ms: 0,
            uptime_ms: 0,
            source: "probe",
        };
        let snapshot = RuntimeSnapshot::default();
        let legacy_doc = status_document(&legacy, &"cd".repeat(32), &snapshot, &meta);
        let canonical_doc = status_document(&canonical, &"cd".repeat(32), &snapshot, &meta);
        assert_eq!(legacy_doc["features"], canonical_doc["features"]);
        assert_eq!(legacy_doc["expose"], canonical_doc["expose"]);
        assert_eq!(legacy_doc["static"], canonical_doc["static"]);
        assert_eq!(legacy_doc["ssh"], canonical_doc["ssh"]);
        assert_eq!(legacy_doc["consume"], canonical_doc["consume"]);
        assert_eq!(legacy_doc["ssh_forward"], canonical_doc["ssh_forward"]);
    }

    #[tokio::test]
    async fn subscribe_broadcasts_every_change_to_multiple_waiters() {
        let status = RuntimeStatus::new(Vec::new());
        let mut first = status.subscribe();
        let mut second = status.subscribe();
        status.set_auth_warning(Some("warning".into())).await;
        first
            .changed()
            .await
            .expect("first receiver sees the change");
        second
            .changed()
            .await
            .expect("second receiver sees the change");
        assert_eq!(*first.borrow(), *second.borrow());
    }
}
