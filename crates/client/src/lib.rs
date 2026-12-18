//! meshly-core client engine, as a library.
//!
//! This crate has two consumers:
//!
//! - the `meshly-core-client` binary (`main.rs`), a thin CLI over this library;
//! - GUI clients, which call [`run`] on their own tokio runtime and render
//!   [`ClientEvent`]s instead of polling a `status.json`.
//!
//! Everything the engine does lives here. `main.rs` only parses arguments,
//! installs a tracing subscriber, loads a TOML file and maps errors to exit
//! codes.

pub mod auth;
/// Command-line surface shared with the `meshly-core-client` binary, so
/// `Cli::try_parse_from` is testable without running an engine.
#[cfg(feature = "cli")]
pub mod cli;
/// Config discovery (`client.toml` lookup order) and the `config init` template.
pub mod config;
/// Consumer engine internals, needed by the cross-crate end-to-end suites.
#[doc(hidden)]
pub mod consume;
/// Control-plane sessions, registrations and the per-group control loop,
/// needed by the cross-crate end-to-end suites.
#[doc(hidden)]
pub mod control_client;
/// `meshly server {set,reset,status,trust}`: which control plane to dial, and
/// whether a changed discovery fingerprint is accepted.
#[cfg(feature = "cli")]
pub mod control_plane;
/// Control-plane resolution: discovery fetch, trust gate, `server-cache.json`
/// and the offline fallback.
///
pub mod discovery;
/// Provider handlers, needed by the cross-crate end-to-end suites.
#[doc(hidden)]
pub mod expose;
/// `meshly import`: apply an invite code to `client.toml`.
#[cfg(feature = "cli")]
pub mod import;
pub mod pair;
/// Reading and writing `client.toml` without dropping what it already holds.
#[cfg(feature = "cli")]
pub mod profile;
/// Provider helpers (the shared per-connection stream loop), needed by the
/// cross-crate end-to-end suites.
#[doc(hidden)]
pub mod provider;
/// Lazily resolved control-plane address shared across the engine.
pub mod server_addr;
/// SSH provider handler, needed by the cross-crate end-to-end suites.
#[doc(hidden)]
pub mod ssh;
/// Static-file provider handler, needed by the cross-crate end-to-end suites.
#[doc(hidden)]
pub mod static_http;
pub mod status;
pub use auth::{AuthCredential, StoredAuth, default_auth_path, load_auth_file, save_auth_file};
#[doc(hidden)]
pub use consume::{
    ConsumeSpec, ConsumeState, ReconnectConfig, RelayPolicyError, dial_stream,
    is_non_retryable_relay_error,
};
pub use control_client::{
    CLIENT_CONFIG_EDIT_HANDLER_TIMEOUT, CLIENT_CONFIG_EDIT_TIMEOUT, CLIENT_HEARTBEAT_INTERVAL,
    ConfigEditEndpoint, ConfigEditHandler, ConfigEditStateHandle, GroupControl,
};
#[doc(hidden)]
pub use control_client::{
    Registration, ServiceRegistration, config_edit, config_edit_with_capabilities, discover,
    register_with_server, register_with_server_with_config_edit, send_config_edit_state,
    subscribe_on,
};
pub use discovery::{DiscoveryOptions, ResolutionSource, ResolvedControlPlane};
pub use meshly_core_common::config_edit::{
    CAPABILITY_CONFIG_EDIT, CONFIG_EDIT_MAX_OPS, CONFIG_EDIT_MAX_PAYLOAD_BYTES, ConfigEdit,
    ConfigEditError, ConfigEditErrorKind, ConfigEditRequest, ConfigEditResponse, ConfigEditResult,
    ConfigEditState, validate_payload_envelope,
};
#[cfg(feature = "pair-image")]
pub use pair::decode_image;
pub use pair::{PairError, PairingPayload, decode};
pub use server_addr::ServerAddrCell;
pub use status::{
    ConsumerState, ConsumerStatus, ControlState, ControlStatus, GroupStatus, PeerServiceStatus,
    PeerStatus, RuntimeSnapshot, RuntimeStatus,
};
pub use tokio_util::sync::CancellationToken;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::endpoint::presets;
use iroh::protocol::{Router, RouterBuilder};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tracing::{debug, info, warn};

use meshly_core_common::alpn::alpn_control;
use meshly_core_common::config::{ClientConfig, ResolvedServerTarget, ServerTargetMode};

use control_client::{ControlContext, control_loop};

/// Something the engine wants its embedder to know.
///
/// Cheap to move: a small enum, and [`RuntimeSnapshot`] is a plain owned
/// struct. Events are best-effort — see [`run`] for the backpressure rule.
#[derive(Debug, Clone)]
// A status snapshot is sent once per real change; boxing it would make every
// consumer (and the public embedding API) dereference for no benefit.
#[allow(clippy::large_enum_variant)]
pub enum ClientEvent {
    /// A lifecycle transition. Emitted from the engine task.
    Phase(ClientPhase),
    /// The runtime status changed. Emitted exactly once per actual change,
    /// never on a timer, and deduplicated against the last snapshot sent.
    Status(RuntimeSnapshot),
    /// The outcome of a [`ClientCommand::ConfigEdit`] command, correlated by
    /// `request_id`. Emitted for both server results and local errors.
    ConfigEditResult(ConfigEditResult),
}

/// An outbound command an embedder can send to a running engine through
/// [`run_with_config_edit_commands`].
///
/// Commands are processed off the heartbeat/control loops. A
/// [`ClientCommand::ConfigEdit`] runs in a bounded background task and always
/// answers with [`ClientEvent::ConfigEditResult`], preserving the supplied
/// `request_id`; cancellation aborts pending commands without emitting.
#[derive(Debug, Clone)]
pub enum ClientCommand {
    /// Ask the live control session to forward one exposure config edit to
    /// `target_node_id` and await the server's result. Capability-gated: an
    /// old server or a session without `"config-edit"` produces a typed
    /// `capability_unsupported` result and no frame is sent.
    ///
    /// If no session is live yet the command waits using the runtime's normal
    /// bounded connection wait (bounded overall by the command timeout); a
    /// command that still cannot connect answers with `target_offline`.
    ConfigEdit {
        target_node_id: String,
        request_id: String,
        base_revision: u64,
        payload: serde_json::Value,
    },
    /// Ask every joined group's live control loop to perform one immediate
    /// `Discover` refresh using the same bounded path as its periodic tick.
    /// The updated peers (including `config_editable` / `config_revision`)
    /// surface through the usual [`ClientEvent::Status`] snapshot when they
    /// change.
    RefreshPeers,
}

/// Lifecycle phases of one engine run.
///
/// Ordered: `Starting` → `EndpointBound` → `Registered` (once per successful
/// control-plane registration, so it can repeat after a reconnect) → … →
/// `Stopping` → `Stopped`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientPhase {
    /// The engine task started; nothing is bound yet.
    Starting,
    /// The Iroh endpoint is bound and the service handlers are registered.
    /// Carries the NodeID the endpoint answers on, which is the first moment an
    /// embedder can show it.
    EndpointBound { node_id: String },
    /// The control plane accepted `Hello` and every published service was
    /// registered, so consumers can now resolve this host. Repeats after a
    /// reconnect re-registers.
    Registered,
    /// Cancellation was observed; teardown is in progress.
    Stopping,
    /// Teardown finished; no engine task outlives this event.
    Stopped,
}

/// Run the client engine until `cancel` fires.
///
/// Requirements this satisfies, because embedders depend on them:
///
/// - Runs on the **caller's** tokio runtime. No nested runtime, no
///   `block_on`, no process exit, and no global tracing subscriber.
/// - Takes the config **by value**; nothing is loaded from disk here beyond
///   the identity key named by `config.common.identity_path`.
/// - Writes a state file beside the identity key (`identity-state.json` for
///   `identity.key`) every few seconds while it runs, so `status` and `peers`
///   can observe this process without binding a second endpoint on the same
///   NodeID. There is no config key to turn it off; see
///   [`status::ClientState`] and [`status::read_state`].
/// - Returns promptly once `cancel` fires (or is already cancelled), after
///   aborting and joining every task it spawned and closing the endpoint.
///   Nothing it started is still running when the future resolves.
/// - Never blocks on `events`: snapshots and phases are pushed with
///   `try_send` on the bounded channel, so a slow or absent reader simply
///   loses events. A dropped `Status` event is always recoverable — the next
///   one carries the whole snapshot — but a dropped `Phase` event is not
///   replayed, so an embedder should size the channel generously.
///
/// Errors are only returned for startup failures (bad config, unusable
/// identity, endpoint bind failure). A control-plane or tunnel failure is a
/// runtime condition: it is reported as a `Status` event and retried.
pub async fn run(
    config: ClientConfig,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
) -> Result<()> {
    run_with_auth(config, crate::auth::AuthCredential::None, cancel, events).await
}

/// [`run`] with an explicit managed-auth credential source.
///
/// `AuthCredential::File` is re-read before every control reconnect, so a
/// `login` performed while the engine is running is picked up without a
/// restart. The token itself is never stored in `ClientConfig`.
pub async fn run_with_auth(
    config: ClientConfig,
    auth: crate::auth::AuthCredential,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
) -> Result<()> {
    run_inner(
        config,
        auth,
        cancel,
        events,
        None,
        None,
        None,
        None,
        None,
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// [`run_with_auth`] with an optional config-edit target endpoint.
///
/// When `config_edit` is `Some`, the client advertises `"config-edit"` in
/// `Hello.capabilities`, reports its `ConfigEditState` to a server that
/// advertises the capability, and dispatches forwarded requests to the
/// endpoint's handler. When `None`, the client never advertises the
/// capability and never sends a config-edit frame.
pub async fn run_with_config_edit(
    config: ClientConfig,
    auth: crate::auth::AuthCredential,
    config_edit: Option<std::sync::Arc<ConfigEditEndpoint>>,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
) -> Result<()> {
    run_inner(
        config,
        auth,
        cancel,
        events,
        None,
        None,
        None,
        config_edit,
        None,
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// [`run_with_config_edit`] plus an embedder command channel.
///
/// Commands can trigger an outbound config edit or an immediate peer
/// discovery refresh while the engine keeps running. Config edits execute
/// concurrently off the heartbeat/control loop in bounded tasks, and every
/// command outcome is reported via [`ClientEvent::ConfigEditResult`] with its
/// `request_id` preserved. Existing `run*` entry points are unchanged.
pub async fn run_with_config_edit_commands(
    config: ClientConfig,
    auth: crate::auth::AuthCredential,
    config_edit: Option<std::sync::Arc<ConfigEditEndpoint>>,
    commands: mpsc::UnboundedReceiver<ClientCommand>,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
) -> Result<()> {
    run_inner(
        config,
        auth,
        cancel,
        events,
        None,
        None,
        None,
        config_edit,
        Some(commands),
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// [`run_with_auth`] that also records where the config came from.
///
/// The path is written into the status state file beside the identity key, so
/// `meshly-core-client status` can name the file the running process used. The
/// binary calls this; embedders that load their own TOML may pass `None`
/// ([`run`] / [`run_with_auth`] do), and the state file then carries no config
/// path but is still written.
pub async fn run_with_auth_and_config_path(
    config: ClientConfig,
    config_path: Option<PathBuf>,
    auth: crate::auth::AuthCredential,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
) -> Result<()> {
    run_inner(
        config,
        auth,
        cancel,
        events,
        None,
        config_path,
        None,
        None,
        None,
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// Test-only variant of [`run`] that adds an address lookup to the endpoint.
///
/// The production engine dials the `EndpointAddr` that discovery resolved
/// (identity plus any `addrs` / `relay_url` hints), which otherwise resolves
/// through n0's DNS/pkarr — unreachable from a sandboxed test. Integration
/// tests that run a real `ControlHandler` on the same host need an in-memory
/// lookup for the engine to find it. This is **not** part of the embedding
/// API and exists only so group behaviour can be tested end to end.
#[doc(hidden)]
pub async fn run_with_address_lookup(
    config: ClientConfig,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    lookup: Arc<iroh::address_lookup::memory::MemoryLookup>,
) -> Result<()> {
    run_inner(
        config,
        crate::auth::AuthCredential::None,
        cancel,
        events,
        Some(lookup),
        None,
        None,
        None,
        None,
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// Test-only variant of [`run_with_auth`] with an address lookup, so
/// account-session tests can dial an in-process control plane.
#[doc(hidden)]
pub async fn run_with_auth_and_address_lookup(
    config: ClientConfig,
    auth: crate::auth::AuthCredential,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    lookup: Arc<iroh::address_lookup::memory::MemoryLookup>,
) -> Result<()> {
    run_inner(
        config,
        auth,
        cancel,
        events,
        Some(lookup),
        None,
        None,
        None,
        None,
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// Test-only variant of [`run_with_auth_and_address_lookup`] that also pins
/// the discovery cache file, so a hot-login test can point at an unreachable
/// discovery URL without touching the platform cache.
#[doc(hidden)]
pub async fn run_with_auth_discovery_options_and_address_lookup(
    config: ClientConfig,
    auth: crate::auth::AuthCredential,
    discovery: crate::discovery::DiscoveryOptions,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    lookup: Arc<iroh::address_lookup::memory::MemoryLookup>,
) -> Result<()> {
    run_inner(
        config,
        auth,
        cancel,
        events,
        Some(lookup),
        None,
        Some(discovery),
        None,
        None,
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// Test-only variant of [`run_with_config_edit_commands`] with an explicit
/// auth credential and address lookup (account-session command tests).
#[doc(hidden)]
pub async fn run_with_auth_config_edit_commands_and_address_lookup(
    config: ClientConfig,
    auth: crate::auth::AuthCredential,
    config_edit: Option<std::sync::Arc<ConfigEditEndpoint>>,
    commands: mpsc::UnboundedReceiver<ClientCommand>,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    lookup: Arc<iroh::address_lookup::memory::MemoryLookup>,
) -> Result<()> {
    run_inner(
        config,
        auth,
        cancel,
        events,
        Some(lookup),
        None,
        None,
        config_edit,
        Some(commands),
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// Test-only variant of [`run`] that also pins the discovery cache file.
///
/// The production resolver writes `server-cache.json` under the platform
/// config directory; a test that exercised discovery against that path would
/// read and overwrite a real user's TOFU pins. Everything else is the
/// production path — this only says *where* the cache lives.
#[doc(hidden)]
pub async fn run_with_discovery_options(
    config: ClientConfig,
    discovery: crate::discovery::DiscoveryOptions,
    lookup: Arc<iroh::address_lookup::memory::MemoryLookup>,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
) -> Result<()> {
    run_inner(
        config,
        crate::auth::AuthCredential::None,
        cancel,
        events,
        Some(lookup),
        None,
        Some(discovery),
        None,
        None,
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// Test-only variant of [`run_with_address_lookup`] with an optional
/// config-edit target endpoint.
#[doc(hidden)]
pub async fn run_with_config_edit_and_address_lookup(
    config: ClientConfig,
    config_edit: Option<std::sync::Arc<ConfigEditEndpoint>>,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    lookup: Arc<iroh::address_lookup::memory::MemoryLookup>,
) -> Result<()> {
    run_inner(
        config,
        crate::auth::AuthCredential::None,
        cancel,
        events,
        Some(lookup),
        None,
        None,
        config_edit,
        None,
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// Test-only variant of [`run_with_config_edit_commands`] with an address
/// lookup so the engine can reach an in-process fake server.
#[doc(hidden)]
pub async fn run_with_config_edit_commands_and_address_lookup(
    config: ClientConfig,
    config_edit: Option<std::sync::Arc<ConfigEditEndpoint>>,
    commands: mpsc::UnboundedReceiver<ClientCommand>,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    lookup: Arc<iroh::address_lookup::memory::MemoryLookup>,
) -> Result<()> {
    run_inner(
        config,
        crate::auth::AuthCredential::None,
        cancel,
        events,
        Some(lookup),
        None,
        None,
        config_edit,
        Some(commands),
        CLIENT_CONFIG_EDIT_TIMEOUT,
    )
    .await
}

/// Test-only variant of [`run_with_config_edit_commands_and_address_lookup`]
/// with an explicit command timeout, so timeout/cancellation paths stay fast.
#[doc(hidden)]
pub async fn run_with_config_edit_commands_and_address_lookup_with_timeout(
    config: ClientConfig,
    config_edit: Option<std::sync::Arc<ConfigEditEndpoint>>,
    commands: mpsc::UnboundedReceiver<ClientCommand>,
    command_timeout: Duration,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    lookup: Arc<iroh::address_lookup::memory::MemoryLookup>,
) -> Result<()> {
    run_inner(
        config,
        crate::auth::AuthCredential::None,
        cancel,
        events,
        Some(lookup),
        None,
        None,
        config_edit,
        Some(commands),
        command_timeout,
    )
    .await
}

/// Local name of the implicit account group used for a zero-config
/// (group-less) client that is signed in. The server derives the real
/// `u1:<sha256>` scope from the verified entitlement `sub`; this name only
/// labels local status and routing.
pub const ACCOUNT_GROUP_NAME: &str = "account";

/// Poll interval for a login performed while a group-less engine is already
/// running. `AuthCredential::File` is re-read here so an account session is
/// created on login, torn down when the token disappears, and re-created on a
/// later login, without a restart.
const LOGIN_WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Why a consumer has no local listener yet: no control session exists to
/// resolve its provider in (group-less and signed out).
const NO_CONTROL_SESSION_REASON: &str = "not started: no control session (add [[join]] or sign in)";

/// Why a consumer has no local listener yet: no explicit `shared_secret` and
/// the account session has no data key (the token carried no usable `akid`).
const NO_ACCOUNT_DATA_KEY_REASON: &str = "not started: no shared_secret and no account data key (sign in with an akid token or set shared_secret)";

/// Derive the implicit account group's data-plane key from the token's `akid`
/// claim.
///
/// A missing or malformed `akid` leaves the account group discovery-only
/// (`None`). Never derive this from `sub`: `sub` is public, so anyone who
/// knows it could bypass the control plane and pass a provider's HMAC check.
///
/// The `akid` must stay stable for an account. A token refresh whose `akid`
/// value changes (including gaining or losing it) derives a different key,
/// and because spawned consumers captured the old key at spawn time the
/// refresh restarts the implicit account session so consumers re-spawn with
/// the new key.
fn account_data_key(claims: &meshly_core_common::auth::EntitlementClaims) -> Option<[u8; 32]> {
    let raw = claims.akid.as_deref()?;
    match meshly_core_common::auth::decode_akid(raw) {
        Some(akid) => Some(meshly_core_common::group::derive_account_data_key(&akid)),
        None => {
            warn!(
                sub = %claims.sub,
                "entitlement token has a malformed akid claim; account session has no data_key"
            );
            None
        }
    }
}

/// Which kind of session a [`Session`] represents.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SessionKind {
    Joined,
    Legacy,
    Account,
    Direct,
}

/// One local session: its group name, wire identity, data-plane key and
/// shared control handle.
struct Session {
    /// Local group name (`default` for legacy, `account` for the implicit
    /// account group, `direct` for a direct consumer).
    name: String,
    kind: SessionKind,
    /// `Hello.group_token`; empty for account (the server derives `u1:`)
    /// and direct sessions.
    scope_key: String,
    /// The account subject (`claims.sub`) for an implicit account session;
    /// `None` for every other session kind. Used to tell a token refresh for
    /// the same account from a switch to a different account.
    subject: Option<String>,
    /// The group data-plane key, when the session derives one.
    data_key: Option<[u8; 32]>,
    control: Arc<GroupControl>,
}

/// Everything the `[[join]]` / legacy-token section contributes to a run.
struct Groups {
    /// Joined/legacy sessions in config order, an account session last.
    sessions: Vec<Session>,
    status: Arc<RuntimeStatus>,
}

impl Groups {
    fn session(&self, name: &str) -> Option<&Session> {
        self.sessions.iter().find(|session| session.name == name)
    }

    fn account(&self) -> Option<&Session> {
        self.sessions
            .iter()
            .find(|session| session.kind == SessionKind::Account)
    }

    fn has_account(&self) -> bool {
        self.account().is_some()
    }
}

/// Startup gate: the engine may run only if the control plane answers on the
/// control ALPN. This opens one connection and closes it without sending
/// `Hello`, so it creates no session, consumes no quota and writes no audit
/// entry.
fn server_unreachable(err: impl Into<anyhow::Error>) -> anyhow::Error {
    anyhow::Error::new(ServerUnreachable(err.into()))
}

/// Marker error for "the control plane could not be reached at startup".
///
/// The CLI maps this to exit code 78 (transient, a supervisor retries) and
/// keeps it distinct from a bad config (79, never retried) and a runtime
/// crash (1).
#[derive(Debug, thiserror::Error)]
#[error("control plane unreachable: {0}")]
pub struct ServerUnreachable(#[source] anyhow::Error);

/// Whether `err` (or anything in its context chain) is a startup
/// control-plane reachability failure.
pub fn is_server_unreachable(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|e| e.downcast_ref::<ServerUnreachable>().is_some())
}

fn startup_not_ready(err: impl Into<anyhow::Error>) -> anyhow::Error {
    anyhow::Error::new(StartupNotReady(err.into()))
}

/// Marker error for a transient startup failure that is not control-plane
/// reachability (currently an endpoint bind failure).
///
/// The CLI maps this to exit code 78 like [`ServerUnreachable`], without
/// claiming the control plane was unreachable.
#[derive(Debug, thiserror::Error)]
#[error("startup not ready: {0}")]
pub struct StartupNotReady(#[source] anyhow::Error);

/// Whether `err` (or anything in its context chain) is a transient startup
/// not-ready failure (for example an endpoint bind failure).
pub fn is_startup_not_ready(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|e| e.downcast_ref::<StartupNotReady>().is_some())
}

fn config_invalid(err: impl Into<anyhow::Error>) -> anyhow::Error {
    anyhow::Error::new(ConfigInvalid(err.into()))
}

/// Marker error for "the engine was handed a config that fails validation".
///
/// The CLI maps this to exit code 79, the same non-retryable path used when
/// loading the config file itself fails validation.
#[derive(Debug, thiserror::Error)]
#[error("invalid config: {0}")]
pub struct ConfigInvalid(#[source] anyhow::Error);

/// Whether `err` (or anything in its context chain) is a config validation
/// failure from the engine's own startup check.
pub fn is_config_invalid(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|e| e.downcast_ref::<ConfigInvalid>().is_some())
}

const STARTUP_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

async fn probe_control_plane(endpoint: &Endpoint, server_addr: &EndpointAddr) -> Result<()> {
    let alpn = alpn_control();
    let connect = endpoint.connect(server_addr.clone(), &alpn);
    match tokio::time::timeout(STARTUP_PROBE_TIMEOUT, connect).await {
        Ok(Ok(conn)) => {
            conn.close(0u32.into(), b"startup-probe");
            Ok(())
        }
        Ok(Err(e)) => Err(anyhow::Error::new(e).context("connect to server")),
        Err(_) => Err(anyhow::anyhow!("timed out connecting to server")),
    }
}

/// Derive the group credentials and build the state every group needs.
///
/// One shared handle per joined group: the control loop owns the live session,
/// and that group's consumers subscribe over it. A config with no group is
/// valid: the engine starts (the control plane is the only startup gate),
/// exposes direct-only services and waits.
async fn init_groups(config: &ClientConfig, auth: &crate::auth::AuthCredential) -> Result<Groups> {
    let joined = config.group_credentials();
    let status = RuntimeStatus::new(config.consume.iter().map(|c| c.name.clone()));
    let mut sessions = Vec::with_capacity(joined.len() + 1);

    for cred in &joined {
        let name = cred.name().to_string();
        let scope_key = cred
            .scope_key()
            .map_err(|e| anyhow::anyhow!("derive scope_key for group {name:?}: {e}"))?;
        let control = GroupControl::new(&name, &scope_key);
        let kind = if cred.is_legacy() {
            SessionKind::Legacy
        } else {
            SessionKind::Joined
        };
        let data_key = cred.data_key();
        status
            .describe_group(
                &name,
                if cred.is_legacy() {
                    "legacy"
                } else {
                    "derived"
                },
                &meshly_core_common::group::redact_scope_key(&scope_key),
                data_key.is_some(),
            )
            .await;
        sessions.push(Session {
            name,
            kind,
            scope_key,
            subject: None,
            data_key,
            control,
        });
    }

    // Zero-config sign-in: with no `[[join]]` / `group_token`, a stored
    // entitlement token creates an implicit account session. The server
    // derives the account group (`u1:<sha256(sub)>`) from the verified token
    // and rejects that prefix in `Hello.group_token`, so the wire token is
    // empty; the derived scope is local only (status/debug).
    if joined.is_empty()
        && let Some(token) = auth.resolve()
        && let Ok(claims) = meshly_core_common::auth::decode_unverified_claims(&token)
    {
        let derived_scope = meshly_core_common::group::account_group_scope(&claims.sub);
        let control = GroupControl::new(ACCOUNT_GROUP_NAME, &derived_scope);
        let data_key = account_data_key(&claims);
        status
            .describe_group(
                ACCOUNT_GROUP_NAME,
                "account",
                &meshly_core_common::group::redact_scope_key(&derived_scope),
                data_key.is_some(),
            )
            .await;
        sessions.push(Session {
            name: ACCOUNT_GROUP_NAME.to_string(),
            kind: SessionKind::Account,
            scope_key: String::new(),
            subject: Some(claims.sub),
            data_key,
            control,
        });
    }

    Ok(Groups { sessions, status })
}

/// One mounted provider's refreshable accepted secrets.
struct ProviderSecrets {
    /// Service name, for log lines.
    name: String,
    /// Shared handle the mounted handler reads on every handshake.
    handle: provider::AcceptedSecrets,
    /// Declared `groups` (resolved through [`provider_targets`]).
    groups: Vec<String>,
    /// Explicit `shared_secret`; when set it always wins outright.
    explicit_secret: Option<String>,
}

/// The router plus what each group's control session must register.
struct Providers {
    router: Router,
    /// Services scoped to each group, in config order.
    registrations: HashMap<String, Vec<ServiceRegistration>>,
    /// Handles for recomputing accepted secrets on session changes.
    secrets: Vec<ProviderSecrets>,
}

/// Recomputes every mounted provider's accepted secrets from current sessions.
///
/// Explicit `shared_secret` wins; otherwise the target sessions' `data_key`s
/// are accepted (joined groups always have one; the account session has one
/// only while its token carries a usable `akid`). An empty result keeps the
/// handler mounted but rejects every handshake.
struct ProviderSecretRefresher<'a> {
    config: &'a ClientConfig,
    providers: &'a [ProviderSecrets],
}

impl ProviderSecretRefresher<'_> {
    async fn refresh(&self, groups: &Groups) {
        for provider in self.providers {
            let target = provider_targets(self.config, groups, &provider.groups);
            let secrets = accepted_secrets(provider.explicit_secret.as_deref(), &target, groups);
            debug!(
                service = %provider.name,
                candidates = secrets.len(),
                "provider accepted secrets refreshed"
            );
            provider.handle.replace(secrets).await;
        }
    }
}

/// The group names a provider table entry registers into.
///
/// Config groups come from [`ClientConfig::provider_groups`]. A group-less
/// provider on a signed-in client registers into the automatic account group,
/// so other same-account nodes discover and subscribe to it through the
/// server.
fn provider_targets(config: &ClientConfig, groups: &Groups, declared: &[String]) -> Vec<String> {
    let mut target = config.provider_groups(declared);
    if target.is_empty() && groups.has_account() {
        target = vec![ACCOUNT_GROUP_NAME.to_string()];
    }
    target
}

/// Map every provider table entry onto its target groups.
///
/// Shared by startup registration and the hot-login account path so the
/// expose / static / ssh → `ServiceRegistration` mapping exists once.
fn provider_registrations<F>(
    config: &ClientConfig,
    mut targets: F,
) -> HashMap<String, Vec<ServiceRegistration>>
where
    F: FnMut(&[String]) -> Vec<String>,
{
    let mut registrations: HashMap<String, Vec<ServiceRegistration>> = HashMap::new();
    let mut push = |groups: Vec<String>, name: &str, kind: &str, requires_service_secret: bool| {
        for group in groups {
            registrations
                .entry(group)
                .or_default()
                .push(ServiceRegistration {
                    name: name.to_string(),
                    kind: kind.to_string(),
                    requires_service_secret,
                });
        }
    };
    for e in &config.expose {
        push(
            targets(&e.groups),
            &e.name,
            "tcp",
            e.shared_secret.is_some(),
        );
    }
    for s in &config.static_services {
        push(
            targets(&s.groups),
            &s.name,
            "static",
            s.shared_secret.is_some(),
        );
    }
    for s in &config.ssh {
        push(
            targets(&s.groups),
            &s.name,
            "ssh",
            s.shared_secret.is_some(),
        );
    }
    registrations
}

/// Validate and wire every provider table onto the router.
///
/// `[[expose]]` / `[[static]]` / `[[ssh]]` each get their own
/// `ProtocolHandler` on ALPN `meshly-core/<name>`, plus a
/// `ServiceRegistration` per target group so the control loops register
/// exactly what the router accepts.
async fn register_providers(
    config: &ClientConfig,
    groups: &Groups,
    endpoint: &Endpoint,
    server_node_id: Option<EndpointId>,
) -> Result<Providers> {
    let registrations = provider_registrations(config, |declared| {
        provider_targets(config, groups, declared)
    });

    // Public endpoints: uuid publish was removed together with the `uuid`
    // schema field. The server-side publish protocol is kept for a future
    // per-service public identity (see docs/public-http.md, "Open issue").

    // Build the router with per-service handlers (registered up front).
    // Register a handler for the control ALPN so the server's heartbeats
    // don't get rejected (which would tear down our connection).
    let mut router_builder: RouterBuilder = Router::builder(endpoint.clone())
        .accept(alpn_control(), control_client::ControlResponseHandler);

    let provider = |declared_groups: &[String], explicit_secret: Option<&str>| -> Vec<Vec<u8>> {
        let target = provider_targets(config, groups, declared_groups);
        accepted_secrets(explicit_secret, &target, groups)
    };
    let mut provider_secrets: Vec<ProviderSecrets> = Vec::new();

    for e in &config.expose {
        let handle = provider::AcceptedSecrets::new(provider(&e.groups, e.shared_secret.as_deref()));
        provider_secrets.push(ProviderSecrets {
            name: e.name.clone(),
            handle: handle.clone(),
            groups: e.groups.clone(),
            explicit_secret: e.shared_secret.clone(),
        });
        let spec = Arc::new(expose::ExposeSpec {
            name: e.name.clone(),
            local_addr: e.local_addr,
            accepted_secrets: handle,
            server_node_id,
            public: false,
        });
        let alpn = meshly_core_common::alpn::alpn_for_service(&e.name)?;
        router_builder = router_builder.accept(alpn, expose::ExposeHandler { spec });
        info!(
            service = %e.name,
            local_addr = %e.local_addr,
            groups = ?config.provider_groups(&e.groups),
            "expose handler registered"
        );
    }
    for s in &config.static_services {
        let handle = provider::AcceptedSecrets::new(provider(&s.groups, s.shared_secret.as_deref()));
        provider_secrets.push(ProviderSecrets {
            name: s.name.clone(),
            handle: handle.clone(),
            groups: s.groups.clone(),
            explicit_secret: s.shared_secret.clone(),
        });
        let spec = Arc::new(static_http::StaticSpec {
            name: s.name.clone(),
            root_dir: s.root_dir.clone(),
            allow_directory_listing: s.allow_directory_listing,
            accepted_secrets: handle,
            server_node_id,
            public: false,
        });
        let alpn = meshly_core_common::alpn::alpn_for_service(&s.name)?;
        router_builder = router_builder.accept(alpn, static_http::StaticHandler { spec });
        info!(
            service = %s.name,
            root_dir = %s.root_dir.display(),
            allow_directory_listing = s.allow_directory_listing,
            groups = ?config.provider_groups(&s.groups),
            "static handler registered"
        );
    }
    for s in &config.ssh {
        let handle = provider::AcceptedSecrets::new(provider(&s.groups, s.shared_secret.as_deref()));
        provider_secrets.push(ProviderSecrets {
            name: s.name.clone(),
            handle: handle.clone(),
            groups: s.groups.clone(),
            explicit_secret: s.shared_secret.clone(),
        });
        let spec = Arc::new(ssh::SshSpec {
            name: s.name.clone(),
            local_addr: s.local_addr,
            accepted_secrets: handle,
            user: s.user.clone(),
            server_node_id,
        });
        let alpn = meshly_core_common::alpn::alpn_for_service(&s.name)?;
        router_builder = router_builder.accept(alpn, ssh::SshHandler { spec });
        info!(
            service = %s.name,
            local_addr = %s.local_addr,
            user = s.user.as_deref().unwrap_or("-"),
            groups = ?config.provider_groups(&s.groups),
            "ssh handler registered"
        );
    }

    Ok(Providers {
        router: router_builder.spawn(),
        registrations,
        secrets: provider_secrets,
    })
}

/// The fixed inputs every spawn helper needs, so none of them grows a
/// seven-argument signature.
struct Engine<'a> {
    endpoint: &'a Endpoint,
    /// The control-plane identity plus every dial hint discovery resolved,
    /// shared with the control loops, consumers and background refresh.
    server_addr: Arc<ServerAddrCell>,
    auth: &'a crate::auth::AuthCredential,
    cancel: &'a CancellationToken,
    events: &'a mpsc::Sender<ClientEvent>,
    config_edit: Option<&'a Arc<ConfigEditEndpoint>>,
}

/// Spawn one independent control loop per joined group.
///
/// A revocation, a disconnect, or a bad password in group A must never disturb
/// group B, which is why each group gets its own loop and its own session.
fn spawn_control_loops(
    engine: &Engine<'_>,
    groups: &Groups,
    mut registrations: HashMap<String, Vec<ServiceRegistration>>,
) -> (JoinSet<()>, Option<AbortHandle>) {
    // Control loops live outside the consumer `JoinSet`: they get a bounded
    // grace window on shutdown.
    let mut control_tasks: JoinSet<()> = JoinSet::new();
    for session in &groups.sessions {
        if !matches!(session.kind, SessionKind::Joined | SessionKind::Legacy) {
            continue;
        }
        let name = session.name.clone();
        control_tasks.spawn(control_loop(ControlContext {
            endpoint: engine.endpoint.clone(),
            server_addr: engine.server_addr.clone(),
            control: session.control.clone(),
            registration: Registration {
                scope_key: session.scope_key.clone(),
                client_info: format!("meshly-core-client/{}", env!("CARGO_PKG_VERSION")),
                node_label: node_label_for_this_host(),
                services: registrations.remove(&name).unwrap_or_default(),
            },
            group_name: name,
            status: groups.status.clone(),
            events: engine.events.clone(),
            cancel: engine.cancel.clone(),
            auth: engine.auth.clone(),
            config_edit: engine.config_edit.cloned(),
        }));
    }

    let account_control = if let Some(account) = groups.account() {
        let services = registrations.remove(&account.name).unwrap_or_default();
        Some(spawn_account_control_loop(
            &mut control_tasks,
            engine,
            groups,
            account,
            services,
        ))
    } else {
        None
    };
    (control_tasks, account_control)
}

/// Spawn the control loop for the implicit account session.
///
/// `scope_key` is empty on the wire: the server derives the account group
/// (`u1:<sha256(sub)>`) from the verified entitlement token and rejects a
/// client-supplied `u1:` value in `Hello.group_token`.
fn spawn_account_control_loop(
    control_tasks: &mut JoinSet<()>,
    engine: &Engine<'_>,
    groups: &Groups,
    account: &Session,
    services: Vec<ServiceRegistration>,
) -> AbortHandle {
    control_tasks.spawn(control_loop(ControlContext {
        endpoint: engine.endpoint.clone(),
        server_addr: engine.server_addr.clone(),
        control: account.control.clone(),
        registration: Registration {
            scope_key: account.scope_key.clone(),
            client_info: format!("meshly-core-client/{}", env!("CARGO_PKG_VERSION")),
            node_label: node_label_for_this_host(),
            services,
        },
        group_name: account.name.clone(),
        status: groups.status.clone(),
        events: engine.events.clone(),
        cancel: engine.cancel.clone(),
        auth: engine.auth.clone(),
        config_edit: engine.config_edit.cloned(),
    }))
}

/// One `[[consume]]` / `[[ssh_forward]]` row, normalised.
///
/// Both tables run the *same* consumer machinery and differ only in these
/// knobs; `[[ssh_forward]]` is not a second dial path.
struct ConsumerEntry<'a> {
    /// The config table this row came from, for error messages.
    table: &'static str,
    name: &'a str,
    local_bind: SocketAddr,
    group: Option<&'a str>,
    /// Direct provider NodeID (`[[consume]].node_id` / `[[ssh_forward]].node_id`);
    /// `None` for group consumers.
    node_id: Option<&'a str>,
    shared_secret: Option<&'a str>,
    addrs: &'a [SocketAddr],
    relay_url: Option<&'a str>,
    keepalive_secs: Option<u64>,
    /// `"tcp"` / `"ssh"`, advisory metadata only.
    kind: &'static str,
    ssh_user: Option<String>,
}

/// Build the reconnect policy shared by every consumer task.
fn consumer_reconnect_config(config: &ClientConfig) -> consume::ReconnectConfig {
    // Clamp user-provided backoff to sane lower bounds. Without this a
    // typo like `initial_backoff_ms = 0` would hot-loop the consume
    // task on a missing provider.
    consume::ReconnectConfig {
        initial_backoff_ms: clamp_backoff(
            "reconnect.initial_backoff_ms",
            config.reconnect.initial_backoff_ms,
            10,
        ),
        max_backoff_ms: clamp_backoff(
            "reconnect.max_backoff_ms",
            config.reconnect.max_backoff_ms,
            100,
        ),
        prefer_direct: config.reconnect.prefer_direct,
    }
}

/// Both consumer tables, normalised into one ordered iterator.
fn consumer_entries(config: &ClientConfig) -> impl Iterator<Item = ConsumerEntry<'_>> {
    config
        .consume
        .iter()
        .map(|c| ConsumerEntry {
            table: "consume",
            name: &c.name,
            local_bind: c.local_bind,
            group: c.group.as_deref(),
            node_id: c.node_id.as_deref(),
            shared_secret: c.shared_secret.as_deref(),
            addrs: &c.addrs,
            relay_url: c.relay_url.as_deref(),
            keepalive_secs: None,
            kind: "tcp",
            ssh_user: None,
        })
        .chain(config.ssh_forward.iter().map(|s| ConsumerEntry {
            table: "ssh_forward",
            name: &s.name,
            local_bind: s.local_bind,
            group: s.group.as_deref(),
            node_id: s.node_id.as_deref(),
            shared_secret: s.shared_secret.as_deref(),
            addrs: &s.addrs,
            relay_url: s.relay_url.as_deref(),
            keepalive_secs: s.keepalive_secs,
            kind: "ssh",
            ssh_user: s.user.clone(),
        }))
}

/// Outcome of spawning one consumer entry: either a live task handle (with
/// the local group it bound to) or the fact that it stayed deferred.
enum ConsumerStart {
    Spawned { abort: AbortHandle, group: String },
    Deferred,
}

async fn spawn_consumer_entry(
    entry: ConsumerEntry<'_>,
    config: &ClientConfig,
    engine: &Engine<'_>,
    groups: &Groups,
    reconnect: &consume::ReconnectConfig,
    tasks: &mut JoinSet<()>,
) -> Result<ConsumerStart> {
    let direct_provider = match entry.node_id {
        Some(raw) => Some(meshly_core_common::parse_endpoint_id(raw).with_context(|| {
            format!("{} {:?}: direct node_id {raw:?}", entry.table, entry.name)
        })?),
        None => None,
    };

    groups
        .status
        .describe_consumer(entry.name, entry.kind)
        .await;

    let (control, shared_secret, group_label) = if direct_provider.is_some() {
        // Direct node-to-node pairing needs no server session: an inert
        // control handle is kept only because `ConsumeState` shares one
        // type with group consumers.
        let session = Session {
            name: "direct".to_string(),
            kind: SessionKind::Direct,
            scope_key: String::new(),
            subject: None,
            data_key: None,
            control: GroupControl::new("direct", ""),
        };
        let secret = resolve_consumer_secret(&session, entry.shared_secret)
            .with_context(|| format!("{} {:?}", entry.table, entry.name))?;
        (session.control, secret, session.name)
    } else {
        // A group-less consumer uses the automatic account group when
        // signed in; otherwise there is no control session and it stays
        // deferred (no listener). `try_consumer_group` keeps an invalid
        // `group` in an embedder-built config an error instead of silently
        // turning it into a deferred entry.
        let declared_group = config
            .try_consumer_group(entry.group)
            .map_err(|err| anyhow::anyhow!("{} {:?}: {err}", entry.table, entry.name))?;
        let resolved =
            declared_group.or_else(|| groups.account().map(|account| account.name.clone()));
        let Some(group_name) = resolved else {
            groups
                .status
                .set_consumer_state(
                    entry.name,
                    crate::status::ConsumerState::Deferred,
                    None,
                    Some(NO_CONTROL_SESSION_REASON),
                )
                .await;
            return Ok(ConsumerStart::Deferred);
        };
        let Some(session) = groups.session(&group_name) else {
            if groups.sessions.is_empty() {
                groups
                    .status
                    .set_consumer_state(
                        entry.name,
                        crate::status::ConsumerState::Deferred,
                        None,
                        Some(NO_CONTROL_SESSION_REASON),
                    )
                    .await;
                return Ok(ConsumerStart::Deferred);
            }
            anyhow::bail!(
                "{} {:?}: unknown group {group_name:?}",
                entry.table,
                entry.name
            );
        };
        let secret = match resolve_consumer_secret(session, entry.shared_secret) {
            Ok(secret) => secret,
            // An account session without a data key (token had no `akid`) and
            // no explicit `shared_secret` keeps the consumer deferred with an
            // actionable reason instead of failing engine startup.
            Err(err) if session.kind == SessionKind::Account => {
                groups
                    .status
                    .set_consumer_state(
                        entry.name,
                        crate::status::ConsumerState::Deferred,
                        None,
                        Some(&err.to_string()),
                    )
                    .await;
                return Ok(ConsumerStart::Deferred);
            }
            Err(err) => return Err(err),
        };
        (session.control.clone(), secret, group_name)
    };

    groups
        .status
        .set_consumer_group(entry.name, &group_label)
        .await;

    let state = Arc::new(consume::ConsumeState {
        spec: consume::ConsumeSpec {
            name: entry.name.to_string(),
            local_bind: entry.local_bind,
            shared_secret,
            provider_node_id: direct_provider,
            provider_addrs: entry.addrs.to_vec(),
            provider_relay: entry.relay_url.map(str::to_string),
        },
        server_addr: engine.server_addr.clone(),
        group: control,
        endpoint: engine.endpoint.clone(),
        cached_provider: tokio::sync::Mutex::new(None),
        reconnect: *reconnect,
        status: groups.status.clone(),
        keepalive_secs: entry.keepalive_secs,
        kind: entry.kind,
        ssh_user: entry.ssh_user.clone(),
        cancel: engine.cancel.clone(),
    });
    let name = entry.name.to_string();
    let abort = tasks.spawn(async move {
        if let Err(e) = consume::run(state).await {
            warn!(service = %name, err = %e, "consumer task ended");
        }
    });
    Ok(ConsumerStart::Spawned {
        abort,
        group: group_label,
    })
}

/// Consumers spawned for a run, including which handles belong to the
/// implicit account session so a logout can abort just those tasks.
struct SpawnedConsumers {
    tasks: JoinSet<()>,
    deferred: Vec<String>,
    account_handles: HashMap<String, AbortHandle>,
}

/// Spawn every `[[consume]]` and `[[ssh_forward]]` task.
///
/// The returned names are the entries that stayed deferred for lack of a
/// control session, so a hot login only needs to start those again.
async fn spawn_consumers(
    config: &ClientConfig,
    engine: &Engine<'_>,
    groups: &Groups,
) -> Result<SpawnedConsumers> {
    let reconnect = consumer_reconnect_config(config);
    let mut tasks = JoinSet::new();
    let mut deferred = Vec::new();
    let mut account_handles = HashMap::new();
    for entry in consumer_entries(config) {
        let name = entry.name.to_string();
        match spawn_consumer_entry(entry, config, engine, groups, &reconnect, &mut tasks).await? {
            ConsumerStart::Spawned { abort, group } => {
                if group == ACCOUNT_GROUP_NAME {
                    account_handles.insert(name, abort);
                }
            }
            ConsumerStart::Deferred => deferred.push(name),
        }
    }
    Ok(SpawnedConsumers {
        tasks,
        deferred,
        account_handles,
    })
}

/// Spawn the consumers that were deferred while there was no control session.
async fn spawn_deferred_consumers(
    config: &ClientConfig,
    engine: &Engine<'_>,
    groups: &Groups,
    deferred: &mut Vec<String>,
    tasks: &mut JoinSet<()>,
    account_handles: &mut HashMap<String, AbortHandle>,
) -> Result<()> {
    let reconnect = consumer_reconnect_config(config);
    let mut remaining = deferred.clone();
    for entry in consumer_entries(config) {
        if !remaining.iter().any(|name| name == entry.name) {
            continue;
        }
        let name = entry.name.to_string();
        match spawn_consumer_entry(entry, config, engine, groups, &reconnect, tasks).await? {
            ConsumerStart::Spawned { abort, group } => {
                if group == ACCOUNT_GROUP_NAME {
                    account_handles.insert(name.clone(), abort);
                }
                remaining.retain(|n| n != &name);
            }
            ConsumerStart::Deferred => {}
        }
    }
    *deferred = remaining;
    Ok(())
}

/// Tear down the implicit account session after its token disappears or
/// becomes unparseable.
///
/// Aborts its control loop and account-bound consumer tasks, removes the
/// `account` group from status, and returns those consumers to the deferred
/// list so a later login can start them again. Direct, joined and legacy
/// consumers/control loops are untouched.
async fn teardown_account_session(
    refresher: &ProviderSecretRefresher<'_>,
    groups: &mut Groups,
    account_control: &mut Option<AbortHandle>,
    account_consumers: &mut HashMap<String, AbortHandle>,
    deferred_consumers: &mut Vec<String>,
    command_controls: &mut Vec<Arc<GroupControl>>,
    auth: &crate::auth::AuthCredential,
) {
    if let Some(pos) = groups
        .sessions
        .iter()
        .position(|session| session.kind == SessionKind::Account)
    {
        let session = groups.sessions.remove(pos);
        command_controls.retain(|control| !Arc::ptr_eq(control, &session.control));
        session.control.set_connection(None).await;
    }
    if let Some(handle) = account_control.take() {
        handle.abort();
    }
    groups.status.remove_group(ACCOUNT_GROUP_NAME).await;
    if !groups
        .sessions
        .iter()
        .any(|session| matches!(session.kind, SessionKind::Joined | SessionKind::Legacy))
    {
        groups.status.set_control_plane_required(false).await;
    }
    for (name, handle) in account_consumers.drain() {
        handle.abort();
        groups
            .status
            .set_consumer_state(
                &name,
                crate::status::ConsumerState::Deferred,
                None,
                Some(NO_CONTROL_SESSION_REASON),
            )
            .await;
        groups.status.clear_consumer_group(&name).await;
        if !deferred_consumers.contains(&name) {
            deferred_consumers.push(name);
        }
    }
    // Drop the account `data_key` from every provider's accepted secrets:
    // without the session only an explicit `shared_secret` remains.
    refresher.refresh(groups).await;
    groups
        .status
        .set_auth(crate::status::AuthStatus {
            signed_in: false,
            source: auth.source().map(str::to_string),
            warning: Some("not signed in; managed relay is unavailable".into()),
            ..Default::default()
        })
        .await;
}

/// Tear the engine down in the one order that does not strand a stream.
///
/// Consumers go first (they hold streams on the endpoint), then the control
/// loops get a bounded window to finish in-flight frames, and only then does
/// the router drop the connections.
async fn shutdown_engine(
    tasks: &mut JoinSet<()>,
    control_tasks: &mut JoinSet<()>,
    router: Router,
    endpoint: &Endpoint,
) {
    // Stop listeners and forwarders first: they hold streams on the
    // endpoint, and aborting them closes those streams before the endpoint
    // goes away.
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}

    // Give the control loops a bounded window to finish in-flight frames.
    // Past the deadline we abort them and let `router.shutdown()` close the
    // connections, which makes the server release the session anyway.
    let grace = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(grace);
    loop {
        tokio::select! {
            _ = &mut grace => break,
            joined = control_tasks.join_next() => {
                if joined.is_none() {
                    break;
                }
            }
        }
    }
    control_tasks.abort_all();
    while control_tasks.join_next().await.is_some() {}

    // Shuts down every protocol handler and closes the endpoint.
    if let Err(e) = router.shutdown().await {
        warn!(err = %e, "router shutdown failed");
    }
    endpoint.close().await;
}

/// How the endpoint reaches peers: the public n0 mesh, or an isolated custom
/// relay with none of n0's DNS/pkarr discovery.
///
/// An explicit custom relay (`[server].relay_url`, or one supplied by the
/// control-plane document) is the operator saying "this mesh lives on that
/// relay". Installing `presets::N0` anyway would still publish to and resolve
/// through `iroh.link` and contact n0's production DERP servers, which breaks
/// air-gapped and intranet deployments and leaks metadata. The default path
/// (no custom relay) keeps `presets::N0` unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EndpointNetworkMode {
    PublicN0,
    CustomRelay(iroh::RelayUrl),
}

impl EndpointNetworkMode {
    fn for_relay(relay_url: Option<&str>) -> Result<Self> {
        match relay_url {
            None => Ok(Self::PublicN0),
            Some(raw) => {
                let relay: iroh::RelayUrl = raw
                    .parse()
                    .with_context(|| format!("parse custom relay URL {raw:?}"))?;
                Ok(Self::CustomRelay(relay))
            }
        }
    }

    fn uses_n0_preset(&self) -> bool {
        matches!(self, Self::PublicN0)
    }

    /// The relay mode this network config installs, `None` when the n0
    /// preset's own default mode applies.
    fn relay_mode(&self) -> Option<iroh::RelayMode> {
        match self {
            Self::PublicN0 => None,
            Self::CustomRelay(relay) => {
                Some(iroh::RelayMode::Custom(iroh::RelayMap::from(relay.clone())))
            }
        }
    }

    fn endpoint_builder(&self, secret_key: iroh::SecretKey) -> iroh::endpoint::Builder {
        // `Minimal` sets only the crypto provider: no pkarr publisher/resolver
        // and no n0 DNS lookup. `relay_mode` then installs the single
        // configured relay.
        let builder = if self.uses_n0_preset() {
            Endpoint::builder(presets::N0)
        } else {
            Endpoint::builder(presets::Minimal)
        };
        let builder = match self.relay_mode() {
            Some(mode) => builder.relay_mode(mode),
            None => builder,
        };
        builder.secret_key(secret_key)
    }
}

/// A self-hosted URL target has no relay in the config and discovery did not
/// supply one. Falling back to the public n0 network would break the
/// zero-outbound-traffic invariant for self-hosted deployments.
#[derive(Debug, thiserror::Error)]
#[error(
    "self-hosted [server] target has no relay: a self-hosted target learns its relay from \
     discovery; make discovery reachable or set `[server].relay_url` explicitly (refusing to \
     fall back to the public n0 network)"
)]
struct MissingSelfHostedRelay;

/// Decide which network mode the endpoint installs from the config target and
/// an optional discovery result.
///
/// An operator-configured relay or a discovery-provided relay switches the
/// endpoint to an isolated custom relay; only the official target (or an
/// identity-only self-hosted target) may fall back to the public n0 preset.
/// A self-hosted target with no relay and no discovery result is an error
/// rather than a silent fallback to n0 (the startup path turns a failed
/// self-hosted discovery into `StartupNotReady` before this point).
fn startup_network_mode(
    target: &ResolvedServerTarget,
    resolved: Option<&ResolvedControlPlane>,
) -> Result<EndpointNetworkMode> {
    let relay_url = resolved
        .and_then(|resolved| resolved.relay_url.as_deref())
        .or(target.relay_url.as_deref());
    if target.mode == ServerTargetMode::SelfHosted
        && target.uses_discovery()
        && resolved.is_none()
        && relay_url.is_none()
    {
        return Err(MissingSelfHostedRelay.into());
    }
    EndpointNetworkMode::for_relay(relay_url)
}

#[allow(clippy::too_many_arguments)] // internal seam; public run_* variants stay small
async fn run_inner(
    config: ClientConfig,
    auth: crate::auth::AuthCredential,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    address_lookup: Option<Arc<iroh::address_lookup::memory::MemoryLookup>>,
    config_path: Option<PathBuf>,
    // Embedders and cross-crate tests may point the resolver at a specific
    // cache file / trust roots; `None` uses the platform defaults.
    discovery_options: Option<crate::discovery::DiscoveryOptions>,
    config_edit: Option<Arc<ConfigEditEndpoint>>,
    commands: Option<mpsc::UnboundedReceiver<ClientCommand>>,
    command_timeout: Duration,
) -> Result<()> {
    let started_at_ms = crate::status::now_ms();
    emit(&events, ClientEvent::Phase(ClientPhase::Starting));
    if cancel.is_cancelled() {
        emit(&events, ClientEvent::Phase(ClientPhase::Stopped));
        return Ok(());
    }
    // Embedders may construct a `ClientConfig` directly (all fields are
    // public); validate it here so a bad config becomes a typed startup error
    // before any control-plane work starts.
    config.validate().map_err(config_invalid)?;

    let (secret_key, node_id, identity_file) =
        load_identity_for_client(config.common.identity_path.as_deref())?;
    // Beside the identity key, so `status` finds it from the config alone.
    let state_path = crate::status::state_file_path_for_identity(&identity_file).ok();

    let target = config.resolved_server_target();
    let refresh_options = discovery_options.clone().unwrap_or_default();
    // One startup predicate decides whether a control session is required: a
    // joined/legacy group or a usable login needs one; everything else (pure
    // direct, group-less signed out, deferred consumers) skips the probe.
    let auth_token_at_startup = auth.resolve();
    let needs_control_session =
        !config.join.is_empty() || config.group_token.is_some() || auth_token_at_startup.is_some();

    // Discovery is resolved when a control session needs the server identity,
    // or when a URL target has no configured relay: a self-hosted target's
    // relay can only be learned from the discovery document, and falling back
    // to presets::N0 would leak traffic to the official network. Identity-only
    // targets (`[server].node_id` with no URL) resolve without touching the
    // network at all.
    let must_resolve_discovery =
        needs_control_session || (target.uses_discovery() && target.relay_url.is_none());
    let control_plane = if must_resolve_discovery {
        let resolved = match &discovery_options {
            Some(options) => crate::discovery::resolve_with(&target, options).await,
            None => crate::discovery::resolve(&target).await,
        };
        match resolved {
            Ok(resolved) => Some(resolved),
            Err(e) if needs_control_session => {
                return Err(server_unreachable(e.context("resolve the control plane")));
            }
            Err(e) if target.mode == ServerTargetMode::SelfHosted => {
                return Err(startup_not_ready(e.context(
                    "resolve the control plane for the self-hosted relay: a self-hosted target \
                     learns its relay from discovery; make discovery reachable or set \
                     `[server].relay_url` explicitly",
                )));
            }
            Err(e) => {
                warn!(
                    err = %format!("{e:#}"),
                    "control-plane discovery unreachable; continuing with the configured relay \
                     (public n0 when none is set)"
                );
                None
            }
        }
    } else {
        None
    };
    let server_node_id = match &control_plane {
        Some(resolved) => Some(resolved.endpoint_id()?),
        None => None,
    };
    let server_addr = match &control_plane {
        Some(resolved) => Some(resolved.endpoint_addr()?),
        None => None,
    };
    let server_addr_cell = ServerAddrCell::new(
        target.clone(),
        discovery_options.clone(),
        server_addr.clone(),
    );
    if let Some(resolved) = &control_plane {
        info!(
            mode = resolved.mode.as_str(),
            source = resolved.source.as_str(),
            trust = resolved.trust.as_str(),
            discovery_url = resolved.url.as_deref().unwrap_or("-"),
            server = %resolved.endpoint_id()?.fmt_short(),
            dial_hints = server_addr.as_ref().map(|a| a.addrs.len()).unwrap_or(0),
            "control plane resolved"
        );
    }

    let mut groups = init_groups(&config, &auth).await?;
    groups
        .status
        .set_control_plane_required(needs_control_session)
        .await;
    if let Some(resolved) = &control_plane {
        groups
            .status
            .set_control_plane(crate::status::ControlPlaneStatus::from_resolved(resolved))
            .await;
    }

    let network_mode = startup_network_mode(&target, control_plane.as_ref()).map_err(|e| {
        if e.downcast_ref::<MissingSelfHostedRelay>().is_some() {
            startup_not_ready(e)
        } else {
            e
        }
    })?;
    info!(
        isolated_relay = !network_mode.uses_n0_preset(),
        "endpoint discovery mode configured"
    );
    let mut endpoint_builder = network_mode.endpoint_builder(secret_key);
    let lookup_for_register = address_lookup.clone();
    if let Some(lookup) = address_lookup {
        endpoint_builder = endpoint_builder.address_lookup(lookup);
    }
    if let Some(transport) = ssh_provider_transport_config(&config) {
        endpoint_builder = endpoint_builder.transport_config(transport);
    }
    let endpoint = endpoint_builder
        .bind()
        .await
        .map_err(|e| startup_not_ready(anyhow::Error::new(e).context("bind Iroh endpoint")))?;
    if let Some(lookup) = lookup_for_register {
        // Test seam only (`address_lookup` is `Some` solely in the
        // doc-hidden `run_with_*_address_lookup` entry points): make this
        // engine dialable by peers sharing the in-memory lookup, mirroring
        // `test_support::test_endpoint_in_lookup`.
        lookup.add_endpoint_info(endpoint.addr());
    }

    // The startup gate applies only when a control session is required: can
    // this host reach its control plane? No group, login, expose or consume
    // section is consulted here. A discovery resolution done only to learn a
    // self-hosted relay does not probe.
    if needs_control_session && let Some(server_addr) = &server_addr {
        probe_control_plane(&endpoint, server_addr)
            .await
            .map_err(|e| server_unreachable(e.context("probe the control plane")))?;
    }

    let Providers {
        router,
        registrations,
        secrets: provider_secrets,
    } = register_providers(&config, &groups, &endpoint, server_node_id).await?;
    let secret_refresher = ProviderSecretRefresher {
        config: &config,
        providers: &provider_secrets,
    };

    let server_display = server_node_id
        .map(|id| id.fmt_short().to_string())
        .unwrap_or_else(|| "-".to_string());
    info!(
        node_id = %node_id,
        server = %server_display,
        groups = groups
            .sessions
            .iter()
            .filter(|session| matches!(session.kind, SessionKind::Joined | SessionKind::Legacy))
            .count(),
        exposes = config.expose.len(),
        static_services = config.static_services.len(),
        ssh = config.ssh.len(),
        consumes = config.consume.len(),
        ssh_forwards = config.ssh_forward.len(),
        "meshly-core-client ready"
    );

    emit(
        &events,
        ClientEvent::Phase(ClientPhase::EndpointBound {
            node_id: node_id.clone(),
        }),
    );

    let engine = Engine {
        endpoint: &endpoint,
        server_addr: server_addr_cell.clone(),
        auth: &auth,
        cancel: &cancel,
        events: &events,
        config_edit: config_edit.as_ref(),
    };

    let (mut control_tasks, mut account_control) =
        spawn_control_loops(&engine, &groups, registrations);
    let mut command_controls: Vec<Arc<GroupControl>> = groups
        .sessions
        .iter()
        .map(|session| session.control.clone())
        .collect();
    let SpawnedConsumers {
        mut tasks,
        deferred: mut deferred_consumers,
        mut account_handles,
    } = spawn_consumers(&config, &engine, &groups).await?;

    // One snapshot per actual state change, plus the initial state.
    tasks.spawn(watch_status(
        groups.status.clone(),
        events.clone(),
        cancel.clone(),
    ));

    // A startup that fell back to `server-cache.json` (or any long-running
    // URL target) keeps refreshing discovery on the document TTL in the
    // background instead of pinning the startup snapshot forever. A config
    // that requires no control session never resolves discovery.
    let mut refresh_discovery_started = false;
    if target.url.is_some() && needs_control_session {
        tasks.spawn(refresh_discovery_loop(
            target.clone(),
            refresh_options.clone(),
            groups.status.clone(),
            server_addr_cell.clone(),
            cancel.clone(),
        ));
        refresh_discovery_started = true;
    }

    // The state file is how `status`/`peers` observe this process without
    // booting a second endpoint on the same identity (see AGENTS.md gotchas).
    if let Some(state_path) = state_path {
        tasks.spawn(crate::status::watch_state_file(
            groups.status.clone(),
            state_path,
            node_id.clone(),
            config_path,
            started_at_ms,
            cancel.clone(),
        ));
    }

    // Command channel: config edits run in bounded concurrent tasks so a
    // slow server or handler never blocks the heartbeat/control loop, and
    // cancellation aborts everything still in flight. Peer refresh requests
    // wake each live group loop's discovery arm.
    let command_permits = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT_COMMANDS));
    let mut command_tasks: JoinSet<()> = JoinSet::new();
    let mut commands = commands;
    let mut account_login_tick = tokio::time::interval(LOGIN_WATCH_INTERVAL);
    account_login_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Startup may already have created the account session from the file, so
    // seed the comparison with the token we actually started from.
    let mut last_account_token: Option<String> = auth.resolve();
    let watches_account_login =
        matches!(auth, AuthCredential::File(_)) && config.group_credentials().is_empty();
    loop {
        while command_tasks.try_join_next().is_some() {}
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = account_login_tick.tick(), if watches_account_login => {
                let token = auth.resolve();
                if token != last_account_token {
                    last_account_token = token.clone();
                    let claims = token.as_deref().and_then(|token| {
                        meshly_core_common::auth::decode_unverified_claims(token).ok()
                    });
                    let new_data_key = claims.as_ref().and_then(account_data_key);
                    let same_account_and_key = claims.as_ref().is_some_and(|claims| {
                        groups.account().is_some_and(|session| {
                            session.subject.as_deref() == Some(claims.sub.as_str())
                                && session.data_key == new_data_key
                        })
                    });
                    if same_account_and_key {
                        if let Some(claims) = claims.as_ref() {
                            // A provider with no explicit secret picks up a
                            // rotated account `data_key` for the next handshake.
                            secret_refresher.refresh(&groups).await;
                            crate::control_client::publish_auth_status(
                                &groups.status,
                                &auth,
                                token.as_deref(),
                            )
                            .await;
                            debug!(
                                sub = %claims.sub,
                                "token refreshed, keeping account session"
                            );
                        }
                    } else {
                        if groups.has_account() {
                            teardown_account_session(
                                &secret_refresher,
                                &mut groups,
                                &mut account_control,
                                &mut account_handles,
                                &mut deferred_consumers,
                                &mut command_controls,
                                &auth,
                            )
                            .await;
                        }
                        if let Some(claims) = claims {
                            let scope_key =
                                meshly_core_common::group::account_group_scope(&claims.sub);
                            let control = GroupControl::new(ACCOUNT_GROUP_NAME, &scope_key);
                            let data_key = new_data_key;
                            groups
                                .status
                                .describe_group(
                                    ACCOUNT_GROUP_NAME,
                                    "account",
                                    &meshly_core_common::group::redact_scope_key(&scope_key),
                                    data_key.is_some(),
                                )
                                .await;
                            groups.sessions.push(Session {
                                name: ACCOUNT_GROUP_NAME.to_string(),
                                kind: SessionKind::Account,
                                scope_key: String::new(),
                                subject: Some(claims.sub),
                                data_key,
                                control: control.clone(),
                            });
                            // A provider with no explicit secret picks up the
                            // account `data_key` for the next handshake.
                            secret_refresher.refresh(&groups).await;
                            groups.status.set_control_plane_required(true).await;
                            command_controls.push(control);
                            let mut registrations =
                                provider_registrations(&config, |_: &[String]| {
                                    vec![ACCOUNT_GROUP_NAME.to_string()]
                                });
                            let services = registrations
                                .remove(ACCOUNT_GROUP_NAME)
                                .unwrap_or_default();
                            let account = groups
                                .account()
                                .expect("account session was just added");
                            account_control = Some(spawn_account_control_loop(
                                &mut control_tasks,
                                &engine,
                                &groups,
                                account,
                                services,
                            ));
                            if let Err(e) = spawn_deferred_consumers(
                                &config,
                                &engine,
                                &groups,
                                &mut deferred_consumers,
                                &mut tasks,
                                &mut account_handles,
                            )
                            .await
                            {
                                warn!(err = %e, "failed to start account consumers after login");
                            }
                            // A run that started signed out skipped the startup
                            // refresh loop; once a URL target has a control
                            // session, keep discovery fresh from here on.
                            if target.url.is_some() && !refresh_discovery_started {
                                tasks.spawn(refresh_discovery_loop(
                                    target.clone(),
                                    refresh_options.clone(),
                                    groups.status.clone(),
                                    server_addr_cell.clone(),
                                    cancel.clone(),
                                ));
                                refresh_discovery_started = true;
                            }
                            crate::control_client::publish_auth_status(
                                &groups.status,
                                &auth,
                                token.as_deref(),
                            )
                            .await;
                        } else {
                            crate::control_client::publish_auth_status(
                                &groups.status,
                                &auth,
                                None,
                            )
                            .await;
                        }
                    }
                }
            },
            command = next_command(&mut commands) => match command {
                ClientCommand::RefreshPeers => {
                    for control in &command_controls {
                        control.request_peer_refresh();
                    }
                }
                ClientCommand::ConfigEdit {
                    target_node_id,
                    request_id,
                    base_revision,
                    payload,
                } => match command_permits.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let controls = command_controls.clone();
                        let events = events.clone();
                        command_tasks.spawn(async move {
                            let _permit = permit;
                            let result = run_config_edit_command(
                                &controls,
                                target_node_id,
                                request_id,
                                base_revision,
                                payload,
                                command_timeout,
                            )
                            .await;
                            emit(&events, ClientEvent::ConfigEditResult(result));
                        });
                    }
                    Err(_) => emit(
                        &events,
                        ClientEvent::ConfigEditResult(command_config_edit_error(
                            &request_id,
                            ConfigEditErrorKind::RateLimited,
                            "too many config-edit commands in flight",
                        )),
                    ),
                },
            },
        }
    }
    command_tasks.abort_all();
    while command_tasks.join_next().await.is_some() {}

    emit(&events, ClientEvent::Phase(ClientPhase::Stopping));
    info!("shutting down meshly-core-client");

    shutdown_engine(&mut tasks, &mut control_tasks, router, &endpoint).await;

    emit(&events, ClientEvent::Phase(ClientPhase::Stopped));
    Ok(())
}

/// Maximum config-edit commands allowed in flight at once; further commands
/// get a typed `rate_limited` result instead of spawning unbounded tasks.
const MAX_IN_FLIGHT_COMMANDS: usize = 8;

/// Await the next command, or stay pending forever when no channel was passed
/// or the embedder dropped its sender.
async fn next_command(
    commands: &mut Option<mpsc::UnboundedReceiver<ClientCommand>>,
) -> ClientCommand {
    match commands {
        Some(rx) => match rx.recv().await {
            Some(command) => command,
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

fn command_config_edit_error(
    request_id: &str,
    kind: ConfigEditErrorKind,
    message: &str,
) -> ConfigEditResult {
    ConfigEditResult {
        request_id: request_id.to_string(),
        ok: false,
        new_revision: None,
        error: Some(ConfigEditError::new(kind, message)),
    }
}

/// Prefer a live control session that supports `config-edit`; fall back to
/// any live session (so an old server answers `capability_unsupported`
/// without waiting), then to the first group so the existing bounded
/// connection wait can apply.
async fn select_config_edit_control(controls: &[Arc<GroupControl>]) -> Option<Arc<GroupControl>> {
    let mut fallback = None;
    for control in controls {
        if control.wait_connection(Duration::ZERO).await.is_some() {
            if control.supports(CAPABILITY_CONFIG_EDIT).await {
                return Some(control.clone());
            }
            if fallback.is_none() {
                fallback = Some(control.clone());
            }
        }
    }
    fallback.or_else(|| controls.first().cloned())
}

/// Handle one `ClientCommand::ConfigEdit` with an overall bound; local
/// failures still produce a contract-shaped result carrying `request_id`.
async fn run_config_edit_command(
    controls: &[Arc<GroupControl>],
    target_node_id: String,
    request_id: String,
    base_revision: u64,
    payload: serde_json::Value,
    timeout: Duration,
) -> ConfigEditResult {
    let bounded = async {
        let Some(control) = select_config_edit_control(controls).await else {
            return command_config_edit_error(
                &request_id,
                ConfigEditErrorKind::TargetOffline,
                "no joined group control session",
            );
        };
        control
            .config_edit_result(&target_node_id, &request_id, base_revision, payload)
            .await
    };
    match tokio::time::timeout(timeout, bounded).await {
        Ok(result) => result,
        Err(_) => command_config_edit_error(
            &request_id,
            ConfigEditErrorKind::TargetOffline,
            "config-edit command timed out",
        ),
    }
}

/// Which accepted secrets a provider table entry should trust.
///
/// An explicit `shared_secret` wins outright: the group `data_key` is **not**
/// accepted alongside it, which is what makes a per-service lock meaningful.
/// Otherwise every target group's `data_key` is accepted (joined groups and
/// an account session whose token carried `akid`). An empty result means the
/// handler stays mounted but rejects every handshake.
fn accepted_secrets(
    explicit: Option<&str>,
    target_groups: &[String],
    groups: &Groups,
) -> Vec<Vec<u8>> {
    if let Some(secret) = explicit {
        return vec![secret.as_bytes().to_vec()];
    }
    target_groups
        .iter()
        .filter_map(|name| groups.session(name).and_then(|session| session.data_key))
        .map(|key| key.to_vec())
        .collect()
}

/// The HMAC secret a consumer uses for a service in `session`.
///
/// An explicit `shared_secret` wins; otherwise the session `data_key` is the
/// default. Legacy and direct sessions have no `data_key`; an account session
/// has one only when the token carried a usable `akid` claim.
fn resolve_consumer_secret(session: &Session, explicit: Option<&str>) -> Result<Vec<u8>> {
    if let Some(secret) = explicit {
        return Ok(secret.as_bytes().to_vec());
    }
    if let Some(key) = session.data_key {
        return Ok(key.to_vec());
    }
    let message = match session.kind {
        SessionKind::Legacy => format!(
            "group {:?} has no data_key (legacy group_token); \
             set an explicit shared_secret on the consumer",
            session.name
        ),
        SessionKind::Account => NO_ACCOUNT_DATA_KEY_REASON.to_string(),
        SessionKind::Direct => "direct node_id requires an explicit shared_secret".to_string(),
        SessionKind::Joined => format!(
            "group {:?} has no data_key (joined session); \
             set an explicit shared_secret on the consumer",
            session.name
        ),
    };
    Err(anyhow::anyhow!(message))
}

/// A human-readable label for this node, used in `Discover` results.
fn node_label_for_this_host() -> Option<String> {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect())
}

/// Load (or generate) this host's identity key.
///
/// The tuple is `(secret_key, node_id)` where `node_id` is iroh's canonical
/// string form for the public key (`PublicKey::to_string()`).
pub fn load_identity(identity_path: Option<&Path>) -> Result<(iroh::SecretKey, String)> {
    let (key, node_id, _) = load_identity_for_client(identity_path)?;
    Ok((key, node_id))
}

/// Identity bootstrap helper for the client (same pattern as the server).
fn load_identity_for_client(
    identity_path: Option<&std::path::Path>,
) -> anyhow::Result<(iroh::SecretKey, String, PathBuf)> {
    let (key, paths) = match identity_path {
        Some(p) => meshly_core_common::load_or_generate_at(p)?,
        None => meshly_core_common::load_or_generate()?,
    };
    let node_id = meshly_core_common::canonical_node_id(&key.public());
    tracing::info!(node_id = %node_id, identity = %paths.key_file.display(),
        "client identity ready");
    Ok((key, node_id, paths.key_file))
}

/// This host's NodeID in iroh's canonical string form, which at iroh 1.x is
/// 64-char lowercase hex (`PublicKey`'s `Display`).
///
/// Identical to `meshly-core-client id --quiet --identity <path>` for the same
/// `identity_path`, and it persists the generated key if there was none yet, so
/// a later [`run`] reuses the same identity. For the base32 form see
/// [`node_id_base32`].
pub fn node_id(identity_path: Option<&Path>) -> Result<String> {
    Ok(load_identity(identity_path)?.1)
}

/// This host's NodeID **if and only if** an identity key already exists.
///
/// Read-only commands (`auth status`) must not create or rewrite
/// `identity.key`; when no key exists the caller gets `None`.
pub fn existing_node_id(identity_path: Option<&Path>) -> Option<String> {
    let path = match identity_path {
        // Explicit paths are never created here: `auth status` must stay read-only.
        Some(path) if path.is_file() => path.to_path_buf(),
        Some(_) => return None,
        // No moving here either, so a pre-0.1.4 key still in `meshly-core/` is
        // used as-is rather than adopted.
        None => meshly_core_common::key_file_candidates()
            .ok()?
            .into_iter()
            .find(|path| path.is_file())?,
    };
    load_identity(Some(&path)).ok().map(|(_, id)| id)
}

/// This host's NodeID as lowercase hex.
///
/// Identical to `meshly-core-client id --quiet --identity <path>`, and the same
/// string [`node_id`] returns, because iroh prints public keys as hex.
pub fn node_id_hex(identity_path: Option<&Path>) -> Result<String> {
    Ok(hex::encode(
        load_identity(identity_path)?.0.public().as_bytes(),
    ))
}

/// Encode a public key as unpadded RFC 4648 base32.
///
/// This is the other form iroh's `PublicKey: FromStr` accepts (it upper-cases
/// the input before decoding), and what `meshly-core-client id --base32`
/// prints.
pub fn node_id_to_base32(node_id: &iroh::PublicKey) -> String {
    data_encoding::BASE32_NOPAD.encode(node_id.as_bytes())
}

/// This host's NodeID as unpadded RFC 4648 base32.
///
/// Identical to `meshly-core-client id --base32 --quiet --identity <path>` for
/// the same `identity_path`.
pub fn node_id_base32(identity_path: Option<&Path>) -> Result<String> {
    Ok(node_id_to_base32(&load_identity(identity_path)?.0.public()))
}

/// Write `bytes` to `path` atomically.
///
/// Temp file in the same directory, `sync_all`, `0600` on Unix, then a rename
/// over the target. Shared by `auth.json` and the client state file so there is
/// one recipe for "a small private JSON file that must never be half-written".
pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;

    let dir = path
        .parent()
        .with_context(|| format!("path has no parent directory: {}", path.display()))?;
    std::fs::create_dir_all(dir).with_context(|| format!("create directory {}", dir.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("create temp file in {}", dir.display()))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("persist {}", path.display()))?;
    Ok(())
}

/// Push an event without ever blocking the engine.
pub(crate) fn emit(events: &mpsc::Sender<ClientEvent>, event: ClientEvent) {
    match events.try_send(event) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            debug!("client event channel full; dropping event");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            debug!("client event channel closed; dropping event");
        }
    }
}

/// Forward the runtime status to the embedder once per actual change.
async fn watch_status(
    status: Arc<RuntimeStatus>,
    events: mpsc::Sender<ClientEvent>,
    cancel: CancellationToken,
) {
    let mut changes = status.subscribe();
    let mut last = status.snapshot().await;
    emit(&events, ClientEvent::Status(last.clone()));
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = changes.changed() => {
                let snap = status.snapshot().await;
                if snap != last {
                    last = snap.clone();
                    emit(&events, ClientEvent::Status(snap));
                }
            }
        }
    }
}

/// Split a backoff base into `[half, full]` using `jitter_unit` in `[0, 1]`.
///
/// Applied to every retry in the engine so a fleet of clients that lost the
/// control plane together does not reconnect in lockstep.
pub(crate) fn jittered_delay_ms(base_ms: u64, jitter_unit: f64) -> u64 {
    if base_ms == 0 {
        return 0;
    }
    let half = base_ms / 2;
    let span = base_ms - half;
    let unit = jitter_unit.clamp(0.0, 1.0);
    half + (span as f64 * unit) as u64
}

/// Build the endpoint transport config for the provider side of `[[ssh]]`.
///
/// QUIC keep-alive is a local endpoint/connection property, and iroh accepts
/// incoming connections with the endpoint's transport config. When one or more
/// `[[ssh]]` entries ask for a shorter interval, use the tightest positive one
/// as the endpoint default so the setting is honoured instead of parsed and
/// silently dropped. `None` keeps iroh's built-in default.
fn ssh_provider_keepalive_secs(config: &ClientConfig) -> Option<u64> {
    config
        .ssh
        .iter()
        .filter_map(|s| s.keepalive_secs)
        .filter(|&secs| secs > 0)
        .min()
}

fn ssh_provider_transport_config(
    config: &ClientConfig,
) -> Option<iroh::endpoint::QuicTransportConfig> {
    let secs = ssh_provider_keepalive_secs(config)?;
    let interval = Duration::from_secs(secs);
    let mut builder = iroh::endpoint::QuicTransportConfig::builder();
    builder = builder.keep_alive_interval(interval);
    builder = builder.default_path_keep_alive_interval(interval);
    Some(builder.build())
}

/// One background discovery refresh: re-resolve, then publish the address and
/// status if trust succeeded. Extracted so the loop and its test share the
/// exact update path.
async fn refresh_discovery_once(
    target: &meshly_core_common::config::ResolvedServerTarget,
    options: &crate::discovery::DiscoveryOptions,
    status: &Arc<crate::status::RuntimeStatus>,
    server_addr: &Arc<ServerAddrCell>,
) -> Result<()> {
    let resolved = crate::discovery::resolve_with(target, options).await?;
    let node_id = resolved.node_id.clone();
    let refreshed_addr = resolved.endpoint_addr()?;
    let control_plane = crate::status::ControlPlaneStatus::from_resolved(&resolved);
    server_addr.set(refreshed_addr, Some(control_plane.clone())).await;
    status.set_control_plane(control_plane).await;
    info!(
        source = resolved.source.as_str(),
        trust = resolved.trust.as_str(),
        server = %node_id,
        "background control-plane discovery refreshed"
    );
    Ok(())
}

/// Background discovery refresh on the document TTL.
///
/// A cached startup (and any URL target) re-resolves periodically; a success
/// updates the shared control-plane address and the reported status, while a
/// failure leaves the existing session alone and is logged for follow-up.
async fn refresh_discovery_loop(
    target: meshly_core_common::config::ResolvedServerTarget,
    options: crate::discovery::DiscoveryOptions,
    status: Arc<crate::status::RuntimeStatus>,
    server_addr: Arc<ServerAddrCell>,
    cancel: CancellationToken,
) {
    let period = Duration::from_secs(meshly_core_common::discovery::TTL_MIN_SECS);
    let mut tick = tokio::time::interval(period);
    tick.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = tick.tick() => {
                if let Err(err) =
                    refresh_discovery_once(&target, &options, &status, &server_addr).await
                {
                    warn!(err = %format!("{err:#}"), "background control-plane discovery refresh failed");
                }
            }
        }
    }
}

fn clamp_backoff(field: &'static str, configured: u64, floor: u64) -> u64 {
    if configured < floor {
        warn!(
            field,
            configured, floor, "{field} below sane minimum; clamping to {floor}ms",
        );
        floor
    } else {
        configured
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jittered_delay_stays_inside_half_to_full() {
        assert_eq!(jittered_delay_ms(0, 0.5), 0);
        assert_eq!(jittered_delay_ms(1000, 0.0), 500);
        assert_eq!(jittered_delay_ms(1000, 0.5), 750);
        assert_eq!(jittered_delay_ms(1000, 1.0), 1000);
        assert_eq!(jittered_delay_ms(1000, 2.0), 1000);
        assert_eq!(jittered_delay_ms(1000, -1.0), 500);
    }

    #[test]
    fn ssh_provider_keepalive_uses_the_tightest_positive_setting() {
        let ssh = |keepalive_secs| meshly_core_common::config::SshExposeConfig {
            name: "home".into(),
            local_addr: "127.0.0.1:22".parse().unwrap(),
            shared_secret: Some("s".into()),
            groups: Vec::new(),
            keepalive_secs,
            user: None,
        };
        let mut cfg = ClientConfig::default();
        assert_eq!(ssh_provider_keepalive_secs(&cfg), None);
        assert!(ssh_provider_transport_config(&cfg).is_none());

        cfg.ssh = vec![ssh(None), ssh(Some(0)), ssh(Some(30)), ssh(Some(10))];
        assert_eq!(ssh_provider_keepalive_secs(&cfg), Some(10));
        assert!(
            ssh_provider_transport_config(&cfg).is_some(),
            "a positive [[ssh]].keepalive_secs must reach the endpoint transport config"
        );
    }

    #[tokio::test]
    #[cfg(feature = "discovery")]
    async fn background_discovery_refresh_updates_the_shared_address_and_status() {
        use meshly_core_common::discovery::{
            CacheTrustKind, DISCOVERY_SCHEMA_VERSION, DiscoveryDocument, DiscoveryServerEntry,
            ServerCache, ServerCacheEntry,
        };

        let server_key = iroh::SecretKey::from_bytes(&[21u8; 32]);
        let server_id = meshly_core_common::canonical_node_id(&server_key.public());
        let old_key = iroh::SecretKey::from_bytes(&[22u8; 32]).public();
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join(meshly_core_common::SERVER_CACHE_FILE);
        let url = "http://127.0.0.1:1";
        let document = DiscoveryDocument {
            version: DISCOVERY_SCHEMA_VERSION,
            generated_at: meshly_core_common::discovery::now_unix_secs(),
            ttl_secs: 300,
            default_server_id: "primary".into(),
            servers: vec![DiscoveryServerEntry {
                id: "primary".into(),
                name: None,
                node_id: server_id.clone(),
                region: None,
                public_base_domain: None,
                addrs: vec!["10.0.0.7:11204".parse().unwrap()],
                relay_url: None,
            }],
            signature: None,
        };
        let mut cache = ServerCache::default();
        cache.record(
            url,
            ServerCacheEntry {
                pinned_node_id: server_id.clone(),
                trust_kind: CacheTrustKind::Tofu,
                etag: None,
                fetched_at: meshly_core_common::discovery::now_unix_secs(),
                server_id: Some("primary".into()),
                document,
            },
        );
        cache.save(&cache_path).unwrap();

        let target = ResolvedServerTarget {
            mode: ServerTargetMode::SelfHosted,
            url: Some(url.into()),
            node_id: None,
            region: None,
            addrs: Vec::new(),
            relay_url: None,
        };
        let options = crate::discovery::DiscoveryOptions {
            cache_path: Some(cache_path),
            anchors: Vec::new(),
        };
        let status = crate::status::RuntimeStatus::new(Vec::new());
        let shared = ServerAddrCell::new(target.clone(), None, Some(EndpointAddr::new(old_key)));

        refresh_discovery_once(&target, &options, &status, &shared)
            .await
            .expect("unreachable control plane refreshes from cache");

        assert_eq!(
            shared.current().await.expect("address cached").id,
            server_key.public()
        );
        assert_eq!(
            status.snapshot().await.control_plane.source,
            "cached",
            "status must report the refreshed source"
        );
    }
    #[test]
    fn explicit_relay_uses_an_isolated_custom_relay_mode() {
        let mode = EndpointNetworkMode::for_relay(Some("https://relay.example.com"))
            .expect("parse custom relay");
        assert!(!mode.uses_n0_preset(), "must not install presets::N0");
        assert!(matches!(mode, EndpointNetworkMode::CustomRelay(_)));
        let relay_mode = mode.relay_mode().expect("custom relay mode");
        match relay_mode {
            iroh::RelayMode::Custom(map) => {
                let urls = map.urls::<Vec<iroh::RelayUrl>>();
                assert_eq!(urls.len(), 1);
                assert_eq!(urls[0].as_str(), "https://relay.example.com/");
                assert!(!map.is_empty());
            }
            other => panic!("expected RelayMode::Custom, got {other:?}"),
        }
        // The builder path must actually select Minimal + custom mode.
        let builder = mode.endpoint_builder(iroh::SecretKey::from_bytes(&[9u8; 32]));
        let rendered = format!("{builder:?}");
        assert!(rendered.contains("relay.example.com"), "{rendered}");
        assert!(!rendered.contains("iroh.link"), "{rendered}");
    }

    #[test]
    fn default_endpoint_keeps_the_n0_preset() {
        let mode = EndpointNetworkMode::for_relay(None).expect("default mode");
        assert!(mode.uses_n0_preset(), "default path keeps presets::N0");
        assert!(matches!(mode, EndpointNetworkMode::PublicN0));
        assert!(mode.relay_mode().is_none());
    }

    fn target(
        mode: ServerTargetMode,
        url: Option<&str>,
        relay_url: Option<&str>,
    ) -> ResolvedServerTarget {
        ResolvedServerTarget {
            mode,
            url: url.map(str::to_string),
            node_id: None,
            region: None,
            addrs: Vec::new(),
            relay_url: relay_url.map(str::to_string),
        }
    }

    fn resolved(mode: ServerTargetMode, relay_url: Option<&str>) -> ResolvedControlPlane {
        ResolvedControlPlane {
            mode,
            source: ResolutionSource::Live,
            url: Some("https://mesh.example.com".into()),
            node_id: "ab".repeat(32),
            trust: meshly_core_common::discovery::TrustStatus::TofuFirstUse,
            addrs: Vec::new(),
            relay_url: relay_url.map(str::to_string),
            region: None,
        }
    }

    #[test]
    fn self_hosted_endpoint_uses_the_relay_learned_from_discovery() {
        let target = target(
            ServerTargetMode::SelfHosted,
            Some("https://mesh.example.com"),
            None,
        );
        let resolved = resolved(
            ServerTargetMode::SelfHosted,
            Some("https://relay.example.com"),
        );
        let mode = startup_network_mode(&target, Some(&resolved)).expect("relay from discovery");
        assert!(!mode.uses_n0_preset());
        assert!(matches!(mode, EndpointNetworkMode::CustomRelay(_)));
    }

    #[test]
    fn self_hosted_endpoint_uses_the_configured_relay_without_discovery() {
        let target = target(
            ServerTargetMode::SelfHosted,
            Some("https://mesh.example.com"),
            Some("https://configured-relay.example.com"),
        );
        let mode = startup_network_mode(&target, None).expect("configured relay");
        assert!(!mode.uses_n0_preset());
        assert!(matches!(mode, EndpointNetworkMode::CustomRelay(_)));
    }

    #[test]
    fn self_hosted_endpoint_without_any_relay_is_rejected() {
        let target = target(
            ServerTargetMode::SelfHosted,
            Some("https://mesh.example.com"),
            None,
        );
        let err = startup_network_mode(&target, None)
            .expect_err("self-hosted without a resolved relay must not fall back to n0");
        assert!(
            err.downcast_ref::<MissingSelfHostedRelay>().is_some(),
            "{err:#}"
        );
    }

    #[test]
    fn official_endpoint_without_a_relay_keeps_the_n0_preset() {
        let target = target(
            ServerTargetMode::Official,
            Some("https://mesh.example.com"),
            None,
        );
        let mode = startup_network_mode(&target, None).expect("official default");
        assert!(mode.uses_n0_preset());
        assert!(matches!(mode, EndpointNetworkMode::PublicN0));
    }

    #[test]
    fn identity_only_self_hosted_endpoint_keeps_the_n0_preset() {
        let target = ResolvedServerTarget {
            mode: ServerTargetMode::SelfHosted,
            url: None,
            node_id: Some("ab".repeat(32)),
            region: None,
            addrs: Vec::new(),
            relay_url: None,
        };
        let mode = startup_network_mode(&target, None).expect("identity-only self-hosted");
        assert!(mode.uses_n0_preset());
        assert!(matches!(mode, EndpointNetworkMode::PublicN0));
    }
}
