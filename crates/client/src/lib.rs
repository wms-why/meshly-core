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
/// Config discovery (`client.toml` lookup order) and the `config init` template.
pub mod config;
/// Consumer engine internals, needed by the cross-crate end-to-end suites.
#[doc(hidden)]
pub mod consume;
/// Provider handlers, needed by the cross-crate end-to-end suites.
#[doc(hidden)]
pub mod expose;
pub mod pair;
mod provider;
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
pub use expose::{GroupControl, PublishOutcome, PublishRequest};
#[doc(hidden)]
pub use expose::{Registration, ServiceRegistration, register_with_server};
pub use pair::{PairError, PairingPayload, decode, decode_image};
pub use status::{
    ConsumerState, ConsumerStatus, ControlState, ControlStatus, GroupStatus, PeerServiceStatus,
    PeerStatus, PublisherState, PublisherStatus, RuntimeSnapshot, RuntimeStatus,
};
pub use tokio_util::sync::CancellationToken;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use meshly_core_common::alpn::alpn_control;
use meshly_core_common::auth::decode_unverified_claims;
use meshly_core_common::config::{GroupCredential, RootConfig};
use meshly_core_common::protocol::{CAPABILITY_DISCOVER, Frame};

/// How often the client sends a control-plane heartbeat.
///
/// Should be strictly less than the server's `heartbeat.timeout_secs`
/// (default 90s) so the session never times out. 60s leaves comfortable
/// margin against the default and matches what server.toml ships.
pub const CLIENT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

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
    config: RootConfig,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
) -> Result<()> {
    run_with_auth(config, crate::auth::AuthCredential::None, cancel, events).await
}

/// [`run`] with an explicit managed-auth credential source.
///
/// `AuthCredential::File` is re-read before every control reconnect, so a
/// `login` performed while the engine is running is picked up without a
/// restart. The token itself is never stored in `RootConfig`.
pub async fn run_with_auth(
    config: RootConfig,
    auth: crate::auth::AuthCredential,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
) -> Result<()> {
    run_inner(config, auth, cancel, events, None).await
}

/// Test-only variant of [`run`] that adds an address lookup to the endpoint.
///
/// The production engine dials `EndpointAddr::new(server_id)`, which resolves
/// through n0's DNS/pkarr — unreachable from a sandboxed test. Integration
/// tests that run a real `ControlHandler` on the same host need an in-memory
/// lookup for the engine to find it. This is **not** part of the embedding
/// API and exists only so group behaviour can be tested end to end.
#[doc(hidden)]
pub async fn run_with_address_lookup(
    config: RootConfig,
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
    )
    .await
}

async fn run_inner(
    config: RootConfig,
    auth: crate::auth::AuthCredential,
    cancel: CancellationToken,
    events: mpsc::Sender<ClientEvent>,
    address_lookup: Option<Arc<iroh::address_lookup::memory::MemoryLookup>>,
) -> Result<()> {
    if config.is_server() {
        anyhow::bail!("config defines [[group]] / [groups]; refusing to start as client");
    }

    emit(&events, ClientEvent::Phase(ClientPhase::Starting));

    let (secret_key, node_id) =
        expose::load_identity_for_client(config.common.identity_path.as_deref())?;

    let server_node_id: EndpointId = config
        .server_node_id
        .as_ref()
        .context("client config missing server_node_id")?
        .parse()
        .context("parse server_node_id")?;

    // ---- groups ---------------------------------------------------------
    let credentials = config.group_credentials();
    if credentials.is_empty() {
        anyhow::bail!("client config has neither [[join]] nor a legacy group_token");
    }
    // One shared handle per joined group: the control loop owns the live
    // session, and that group's consumers subscribe over it.
    let mut by_name: HashMap<String, Arc<GroupControl>> = HashMap::new();
    let mut cred_by_name: HashMap<String, GroupCredential> = HashMap::new();
    for cred in &credentials {
        let name = cred.name().to_string();
        let scope_key = cred
            .scope_key()
            .map_err(|e| anyhow::anyhow!("derive scope_key for group {name:?}: {e}"))?;
        let control = GroupControl::new(&name, &scope_key);
        by_name.insert(name.clone(), control);
        cred_by_name.insert(name, cred.clone());
    }

    let status = RuntimeStatus::new(config.consume.iter().map(|c| c.name.clone()));
    for cred in &credentials {
        let name = cred.name().to_string();
        let scope_key = cred
            .scope_key()
            .map_err(|e| anyhow::anyhow!("derive scope_key for group {name:?}: {e}"))?;
        status
            .describe_group(
                &name,
                if cred.is_legacy() {
                    "legacy"
                } else {
                    "derived"
                },
                &meshly_core_common::group::redact_scope_key(&scope_key),
            )
            .await;
    }

    // Public endpoints: every `[[expose]]` / `[[static]]` that carries a
    // `uuid`. The uuid is a request, not a grant — the server decides
    // (v1 has no allow-list, but it still rejects collisions and non-owners).
    //
    // A uuid is globally unique on the server, so a service exposed to
    // several groups publishes through the **first** group only; the public
    // HTTP ingress resolves the uuid to whatever provider registered it
    // there.
    let mut publishes_by_group: HashMap<String, Vec<expose::PublishRequest>> = HashMap::new();
    for (service, uuid, declared_groups) in config
        .expose
        .iter()
        .map(|e| (e.name.clone(), e.uuid.clone(), e.groups.as_slice()))
        .chain(
            config
                .static_services
                .iter()
                .map(|s| (s.name.clone(), s.uuid.clone(), s.groups.as_slice())),
        )
    {
        let Some(uuid) = uuid else { continue };
        status.describe_publisher(&service, &uuid).await;
        let target = config.provider_groups(declared_groups);
        let Some(first) = target.first() else {
            continue;
        };
        publishes_by_group
            .entry(first.clone())
            .or_default()
            .push(expose::PublishRequest {
                service: service.clone(),
                uuid,
            });
    }

    let mut endpoint_builder = Endpoint::builder(presets::N0).secret_key(secret_key);
    if let Some(lookup) = address_lookup {
        endpoint_builder = endpoint_builder.address_lookup(lookup);
    }
    let endpoint = endpoint_builder
        .bind()
        .await
        .context("bind Iroh endpoint")?;

    // What each group's control session should register. Built up front so
    // the router and the control loops agree on the exact same list.
    let mut registrations: HashMap<String, Vec<expose::ServiceRegistration>> = HashMap::new();

    // Build the router with per-service handlers (registered up front).
    let mut router_builder = Router::builder(endpoint.clone());
    // Register a handler for the control ALPN so the server's heartbeats
    // don't get rejected (which would tear down our connection).
    router_builder = router_builder.accept(alpn_control(), expose::ControlResponseHandler);

    let provider = |name: &str,
                    declared_groups: &[String],
                    explicit_secret: Option<&str>,
                    kind: &str,
                    entry: &mut HashMap<String, Vec<expose::ServiceRegistration>>|
     -> Vec<Vec<u8>> {
        let target = config.provider_groups(declared_groups);
        let accepted = accepted_secrets(explicit_secret, &target, &cred_by_name);
        for group in &target {
            entry
                .entry(group.clone())
                .or_default()
                .push(expose::ServiceRegistration {
                    name: name.to_string(),
                    kind: kind.to_string(),
                    requires_service_secret: explicit_secret.is_some(),
                });
        }
        accepted
    };

    for e in &config.expose {
        let accepted = provider(
            &e.name,
            &e.groups,
            e.shared_secret.as_deref(),
            "tcp",
            &mut registrations,
        );
        let spec = Arc::new(expose::ExposeSpec {
            name: e.name.clone(),
            local_addr: e.local_addr,
            accepted_secrets: accepted,
            server_node_id,
            public: e.uuid.is_some(),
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
        let accepted = provider(
            &s.name,
            &s.groups,
            s.shared_secret.as_deref(),
            "static",
            &mut registrations,
        );
        let spec = Arc::new(static_http::StaticSpec {
            name: s.name.clone(),
            root_dir: s.root_dir.clone(),
            allow_directory_listing: s.allow_directory_listing,
            accepted_secrets: accepted,
            server_node_id,
            public: s.uuid.is_some(),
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
        let accepted = provider(
            &s.name,
            &s.groups,
            s.shared_secret.as_deref(),
            "ssh",
            &mut registrations,
        );
        let spec = Arc::new(ssh::SshSpec {
            name: s.name.clone(),
            local_addr: s.local_addr,
            accepted_secrets: accepted,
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
    let router = router_builder.spawn();

    info!(
        node_id = %node_id,
        server = %server_node_id.fmt_short(),
        groups = credentials.len(),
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

    // Every task lives in this set so shutdown is a single abort-and-join.
    let mut tasks: JoinSet<()> = JoinSet::new();
    // Control loops live outside `tasks`: they get a bounded grace window on
    // shutdown so a best-effort `Unpublish` can reach the server.
    let mut control_tasks: JoinSet<()> = JoinSet::new();

    // One independent control loop per joined group. A revocation, a
    // disconnect, or a bad password in group A must never disturb group B.
    for cred in &credentials {
        let name = cred.name().to_string();
        let control = by_name
            .get(&name)
            .cloned()
            .expect("every credential has a control handle");
        control_tasks.spawn(control_loop(ControlContext {
            endpoint: endpoint.clone(),
            server_node_id,
            control,
            registration: expose::Registration {
                scope_key: cred
                    .scope_key()
                    .map_err(|e| anyhow::anyhow!("derive scope_key for group {name:?}: {e}"))?,
                client_info: format!("meshly-core-client/{}", env!("CARGO_PKG_VERSION")),
                node_label: node_label_for_this_host(),
                services: registrations.remove(&name).unwrap_or_default(),
                publishes: publishes_by_group.remove(&name).unwrap_or_default(),
            },
            group_name: name,
            publish_disabled: Arc::new(AtomicBool::new(false)),
            publish_failures: Arc::new(AtomicU32::new(0)),
            status: status.clone(),
            events: events.clone(),
            cancel: cancel.clone(),
            auth: auth.clone(),
        }));
    }

    // Consume services: `[[consume]]` and `[[ssh_forward]]` run the same
    // machinery; they differ only in keep-alive, kind and the SSH hint.
    //
    // Clamp user-provided backoff to sane lower bounds. Without this a
    // typo like `initial_backoff_ms = 0` would hot-loop the consume
    // task on a missing provider.
    let reconnect = consume::ReconnectConfig {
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
    };

    for c in &config.consume {
        let group_name = config
            .consumer_group(c.group.as_deref())
            .ok_or_else(|| anyhow::anyhow!("consume {:?}: no group resolved", c.name))?;
        let control = by_name
            .get(&group_name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("consume {:?}: unknown group {group_name:?}", c.name))?;
        let shared_secret =
            resolve_consumer_secret(&cred_by_name, &group_name, c.shared_secret.as_deref())?;
        status.describe_consumer(&c.name, "tcp").await;
        status.set_consumer_group(&c.name, &group_name).await;
        let state = Arc::new(consume::ConsumeState {
            spec: consume::ConsumeSpec {
                name: c.name.clone(),
                local_bind: c.local_bind,
                shared_secret,
            },
            server_node_id,
            group: control,
            endpoint: endpoint.clone(),
            cached_provider: tokio::sync::Mutex::new(None),
            reconnect,
            status: status.clone(),
            keepalive_secs: None,
            kind: "tcp",
            ssh_user: None,
            cancel: cancel.clone(),
        });
        let name = c.name.clone();
        tasks.spawn(async move {
            if let Err(e) = consume::run(state).await {
                warn!(service = %name, err = %e, "consumer task ended");
            }
        });
    }

    for s in &config.ssh_forward {
        let group_name = config
            .consumer_group(s.group.as_deref())
            .ok_or_else(|| anyhow::anyhow!("ssh_forward {:?}: no group resolved", s.name))?;
        let control = by_name.get(&group_name).cloned().ok_or_else(|| {
            anyhow::anyhow!("ssh_forward {:?}: unknown group {group_name:?}", s.name)
        })?;
        let shared_secret =
            resolve_consumer_secret(&cred_by_name, &group_name, s.shared_secret.as_deref())?;
        status.describe_consumer(&s.name, "ssh").await;
        status.set_consumer_group(&s.name, &group_name).await;
        let state = Arc::new(consume::ConsumeState {
            spec: consume::ConsumeSpec {
                name: s.name.clone(),
                local_bind: s.local_bind,
                shared_secret,
            },
            server_node_id,
            group: control,
            endpoint: endpoint.clone(),
            cached_provider: tokio::sync::Mutex::new(None),
            reconnect,
            status: status.clone(),
            keepalive_secs: s.keepalive_secs,
            kind: "ssh",
            ssh_user: s.user.clone(),
            cancel: cancel.clone(),
        });
        let name = s.name.clone();
        tasks.spawn(async move {
            if let Err(e) = consume::run(state).await {
                warn!(service = %name, err = %e, "ssh forward task ended");
            }
        });
    }

    // One snapshot per actual state change, plus the initial state.
    tasks.spawn(watch_status(status.clone(), events.clone(), cancel.clone()));

    cancel.cancelled().await;
    emit(&events, ClientEvent::Phase(ClientPhase::Stopping));
    info!("shutting down meshly-core-client");

    // Stop listeners and forwarders first: they hold streams on the
    // endpoint, and aborting them closes those streams before the endpoint
    // goes away.
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}

    // Give the control loops a bounded window to withdraw public endpoints
    // (`Unpublish`). Past the deadline we abort them and let
    // `router.shutdown()` close the connections, which makes the server GC
    // the published endpoints anyway.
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

    emit(&events, ClientEvent::Phase(ClientPhase::Stopped));
    Ok(())
}

/// Which accepted secrets a provider table entry should trust.
///
/// An explicit `shared_secret` wins outright: the group `data_key` is **not**
/// accepted alongside it, which is what makes a per-service lock meaningful.
/// Otherwise every target group's `data_key` is accepted.
fn accepted_secrets(
    explicit: Option<&str>,
    target_groups: &[String],
    credentials: &HashMap<String, GroupCredential>,
) -> Vec<Vec<u8>> {
    if let Some(secret) = explicit {
        return vec![secret.as_bytes().to_vec()];
    }
    target_groups
        .iter()
        .filter_map(|name| credentials.get(name).and_then(|c| c.data_key()))
        .map(|key| key.to_vec())
        .collect()
}

/// The HMAC secret a consumer uses for a service in `group_name`.
///
/// An explicit `shared_secret` wins; otherwise the group `data_key` is the
/// default. A legacy token group has no `data_key`, so a missing secret there
/// is a config error (`validate_client` already rejects it).
fn resolve_consumer_secret(
    credentials: &HashMap<String, GroupCredential>,
    group_name: &str,
    explicit: Option<&str>,
) -> Result<Vec<u8>> {
    if let Some(secret) = explicit {
        return Ok(secret.as_bytes().to_vec());
    }
    credentials
        .get(group_name)
        .and_then(|c| c.data_key())
        .map(|key| key.to_vec())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "group {group_name:?} has no data_key (legacy group_token); \
                 set an explicit shared_secret on the consumer"
            )
        })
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
    expose::load_identity_for_client(identity_path)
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
    let path = identity_path
        .map(Path::to_path_buf)
        .or_else(|| dirs::config_dir().map(|base| base.join("meshly-core").join("identity.key")))?;
    if !path.exists() {
        return None;
    }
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

/// Push an event without ever blocking the engine.
fn emit(events: &mpsc::Sender<ClientEvent>, event: ClientEvent) {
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
    let mut last = status.snapshot().await;
    emit(&events, ClientEvent::Status(last.clone()));
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = status.changed() => {
                let snap = status.snapshot().await;
                if snap != last {
                    last = snap.clone();
                    emit(&events, ClientEvent::Status(snap));
                }
            }
        }
    }
}

/// Everything one group's control-plane task needs, so it does not borrow
/// from [`run`].
struct ControlContext {
    endpoint: Endpoint,
    server_node_id: EndpointId,
    /// Shared handle consumers use to reach this group's session.
    control: Arc<GroupControl>,
    registration: expose::Registration,
    group_name: String,
    /// Flipped once publishing is given up for this process: immediately on
    /// an explicit `ControlError` (permanent: not enabled / uuid taken / not
    /// the owner), or after [`MAX_PUBLISH_TRANSPORT_FAILURES`] consecutive
    /// transport failures (an old server closes the session when it sees tag
    /// 0x17, so retrying forever would churn the control connection). A
    /// single transient EOF does not disable it. A restart of the client
    /// retries from zero.
    publish_disabled: Arc<AtomicBool>,
    /// Consecutive rounds in which at least one `Publish` failed at the
    /// transport level. Reset by a round with no failures.
    publish_failures: Arc<AtomicU32>,
    status: Arc<RuntimeStatus>,
    events: mpsc::Sender<ClientEvent>,
    cancel: CancellationToken,
    auth: crate::auth::AuthCredential,
}

/// Register once, then keep one group's session alive; reconnect on failure.
///
/// Every joined group has its own invocation of this loop and its own
/// `Connection`, so a revocation or network failure in one group leaves the
/// others registered and their services reachable.
async fn control_loop(ctx: ControlContext) {
    let mut last_auth_token: Option<String> = None;
    loop {
        if ctx.cancel.is_cancelled() {
            return;
        }
        ctx.control.set_connection(None).await;
        ctx.status
            .set_group_control_state(&ctx.group_name, ControlState::Registering, None)
            .await;

        // Resolve the token per attempt so `AuthCredential::File` picks up a
        // `login` that happened while the loop was reconnecting.
        let auth_token = ctx.auth.resolve();
        if auth_token != last_auth_token {
            // A credential change invalidates an earlier auth refusal;
            // retry Publish so a `login` performed while running recovers.
            ctx.publish_disabled.store(false, Ordering::Relaxed);
            last_auth_token = auth_token.clone();
        }
        update_auth_status(&ctx, auth_token.as_deref()).await;

        // A refused Publish disables publishing for the rest of this
        // process. Group registration is unaffected.
        let mut registration = ctx.registration.clone();
        if ctx.publish_disabled.load(Ordering::Relaxed) {
            registration.publishes.clear();
        }

        let registered = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return,
            r = expose::register_with_server(
                &ctx.endpoint,
                ctx.server_node_id,
                &registration,
                auth_token.as_deref(),
            ) => r,
        };

        match registered {
            Ok(session) => {
                let conn = session.conn.clone();
                // Consumers can only subscribe once the session is live.
                ctx.control.set_connection(Some(conn.clone())).await;
                info!(group = %ctx.group_name, "registered with server");
                if session.authenticated == Some(false) && auth_token.is_some() {
                    warn!(
                        group = %ctx.group_name,
                        "server did not accept the entitlement token; managed relay/publish may be refused"
                    );
                    ctx.status
                        .set_auth_warning(Some(
                            "server rejected the entitlement token; managed relay and public publish are unavailable"
                                .into(),
                        ))
                        .await;
                }

                // Fill the peer snapshot *before* publishing `Registered`, so
                // the first settled status an embedder (or `--status` /
                // `peers`) sees already has discovery data. Bounded so a
                // stalled server cannot delay registration.
                let discovery = session.supports(CAPABILITY_DISCOVER);
                if discovery {
                    let refresh = refresh_peers(&conn, &ctx.group_name, &ctx.status);
                    if tokio::time::timeout(DISCOVER_FIRST_TIMEOUT, refresh)
                        .await
                        .is_err()
                    {
                        debug!(
                            group = %ctx.group_name,
                            "initial group discovery timed out; continuing"
                        );
                    }
                }
                ctx.status
                    .set_group_control_state(&ctx.group_name, ControlState::Registered, None)
                    .await;

                apply_publish_outcomes(&ctx, &session.outcomes).await;
                emit(&ctx.events, ClientEvent::Phase(ClientPhase::Registered));

                let published: Vec<String> = ctx
                    .registration
                    .publishes
                    .iter()
                    .filter(|p| {
                        session
                            .outcomes
                            .iter()
                            .any(|o| o.service == p.service && o.url.is_some())
                    })
                    .map(|p| p.service.clone())
                    .collect();

                if !discovery {
                    debug!(
                        group = %ctx.group_name,
                        "server did not advertise `discover`; skipping group discovery"
                    );
                }
                keep_session(
                    conn,
                    &ctx.group_name,
                    discovery,
                    &ctx.status,
                    &published,
                    &ctx.cancel,
                )
                .await;
                ctx.control.set_connection(None).await;
            }
            Err(e) => {
                warn!(group = %ctx.group_name, err = %e,
                    "register with server failed; retry in 5s");
                let msg = format!("{e:#}");
                ctx.control.set_connection(None).await;
                ctx.status
                    .set_group_control_state(
                        &ctx.group_name,
                        ControlState::Reconnecting,
                        Some(&msg),
                    )
                    .await;
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        }
        if ctx.cancel.is_cancelled() {
            return;
        }
    }
}

/// Publish a sign-in snapshot without ever exposing the token.
async fn update_auth_status(ctx: &ControlContext, token: Option<&str>) {
    let mut auth = crate::status::AuthStatus {
        signed_in: false,
        source: ctx.auth.source().map(str::to_string),
        ..crate::status::AuthStatus::default()
    };
    if let Some(token) = token {
        match decode_unverified_claims(token) {
            Ok(claims) => {
                auth.signed_in = true;
                auth.plan = Some(claims.plan.clone());
                auth.scopes = claims.scopes.clone();
                auth.expires_at = Some(claims.exp);
                auth.user_id = Some(claims.sub.clone());
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if claims.exp <= now {
                    auth.warning =
                        Some("entitlement token expired; run 'meshly-core-client login'".into());
                }
            }
            Err(e) => {
                auth.warning = Some(format!("stored token is not verifiable here: {e}"));
            }
        }
    } else if !matches!(ctx.auth, crate::auth::AuthCredential::None) {
        auth.warning =
            Some("not signed in; managed relay and public publish are unavailable".into());
    }
    ctx.status.set_auth(auth).await;
}

/// Fold one publish round into the status snapshot and the failure budget.
async fn apply_publish_outcomes(ctx: &ControlContext, outcomes: &[PublishOutcome]) {
    let any_error = outcomes.iter().any(|o| o.error.is_some());
    let refused = outcomes.iter().any(|o| o.refused);
    if any_error {
        // A server refusal is permanent; a transport error gets a few
        // reconnect attempts first.
        let failures = if refused {
            ctx.publish_failures.load(Ordering::Relaxed)
        } else {
            ctx.publish_failures.fetch_add(1, Ordering::Relaxed) + 1
        };
        if should_disable_publishing(refused, failures) {
            ctx.publish_disabled.store(true, Ordering::Relaxed);
            warn!(
                group = %ctx.group_name,
                refused,
                consecutive_transport_failures = failures,
                "public publishing disabled for this process; \
                 group features are unaffected. Restart the client to retry publishing."
            );
        }
    } else if !outcomes.is_empty() {
        // A clean round resets the transient-failure budget.
        ctx.publish_failures.store(0, Ordering::Relaxed);
    }
    for outcome in outcomes {
        match (&outcome.url, &outcome.error) {
            (Some(url), _) => {
                ctx.status.set_publisher_url(&outcome.service, url).await;
            }
            (None, Some(err)) => {
                // Degradation, not failure: an old server, or a uuid
                // collision, must not stop the group path.
                warn!(
                    group = %ctx.group_name,
                    service = %outcome.service,
                    uuid_prefix = %&outcome.uuid[..8.min(outcome.uuid.len())],
                    err = %err,
                    "public endpoint unavailable; group access continues"
                );
                ctx.status.set_publisher_error(&outcome.service, err).await;
            }
            (None, None) => {}
        }
    }
}

/// Hold one registered control session open until it dies or we are cancelled.
///
/// Two things must happen concurrently on the same connection: the server
/// pushes heartbeats to us on bi-streams it opens, and we push heartbeats to
/// it. iroh does not auto-drain incoming streams, so the drain loop has to run
/// or the server's writer eventually stalls on flow control.
async fn keep_session(
    conn: iroh::endpoint::Connection,
    group_name: &str,
    discovery: bool,
    status: &Arc<RuntimeStatus>,
    published: &[String],
    cancel: &CancellationToken,
) {
    // The first snapshot was taken by `control_loop` before it reported
    // `Registered`; only the periodic refreshes happen here.

    let mut drain = {
        let conn = conn.clone();
        tokio::spawn(async move {
            loop {
                let (_send, mut recv) = match conn.accept_bi().await {
                    Ok(p) => p,
                    Err(_) => return,
                };
                let _ = Frame::read_from(&mut recv).await;
            }
        })
    };

    let mut discovery_tick = tokio::time::interval(DISCOVER_INTERVAL);
    // The first tick completes immediately; the initial refresh above
    // already covered it.
    discovery_tick.tick().await;

    // An interval, not a fresh `sleep` inside the loop: a `sleep` recreated
    // on every iteration would restart whenever discovery fired and the
    // heartbeat would never make progress.
    let mut heartbeat_tick = tokio::time::interval(CLIENT_HEARTBEAT_INTERVAL);
    heartbeat_tick.tick().await;

    // Set when the `select!` below observed the drain task finish. A
    // `JoinHandle` must not be awaited again after it completed, so the
    // teardown below only awaits the handle it actually aborted.
    let mut drain_finished = false;
    'session: loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break 'session,
            // The server closed the connection (or the drain task ended
            // for any reason). Waiting for the next heartbeat tick would
            // keep reporting a dead session as `Registered` for up to a
            // minute, so leave at once and reconnect.
            _ = &mut drain => {
                debug!(group = %group_name, "control connection closed; will reconnect");
                drain_finished = true;
                break 'session;
            }
            _ = discovery_tick.tick(), if discovery => {
                refresh_peers(&conn, group_name, status).await;
            }
            _ = heartbeat_tick.tick() => {
                let (mut send, _recv) = match conn.open_bi().await {
                    Ok(p) => p,
                    Err(_) => {
                        debug!(group = %group_name, "control connection closed; will reconnect");
                        break 'session;
                    }
                };
                if Frame::Heartbeat.write_to(&mut send).await.is_err() {
                    debug!(group = %group_name, "heartbeat write failed; will reconnect");
                    break 'session;
                }
                let _ = send.shutdown().await;
                status.record_group_heartbeat(group_name).await;
            }
        }
    }

    // Best-effort withdrawal before dropping the connection. The server
    // also GCs published endpoints when the session dies, so this only makes
    // a clean shutdown immediate; a failure is ignored on purpose.
    if cancel.is_cancelled() && !published.is_empty() {
        expose::unpublish_all(&conn, published).await;
    }

    // Nothing may outlive the session: the drain loop holds the connection.
    if !drain_finished {
        drain.abort();
        let _ = drain.await;
    }
}

/// Refresh one group's discovered-peer list into the status snapshot.
async fn refresh_peers(
    conn: &iroh::endpoint::Connection,
    group_name: &str,
    status: &Arc<RuntimeStatus>,
) {
    match expose::discover(conn).await {
        Ok(peers) => {
            let snapshot = peers.iter().map(status::peer_status).collect();
            status.set_group_peers(group_name, snapshot).await;
        }
        // Discovery is best-effort: a hiccup must not tear the session down.
        Err(e) => debug!(group = %group_name, err = %e, "group discovery failed"),
    }
}

/// How often a group's peer snapshot is refreshed while the session is live.
const DISCOVER_INTERVAL: Duration = Duration::from_secs(30);

/// Upper bound on the initial discovery round, so a slow server cannot hold
/// back the `Registered` state (and therefore `--status` / `peers`).
const DISCOVER_FIRST_TIMEOUT: Duration = Duration::from_secs(2);

/// Consecutive transport-level `Publish` failures tolerated before
/// publishing is disabled for the process.
const MAX_PUBLISH_TRANSPORT_FAILURES: u32 = 3;

/// Whether a `Publish` round should stop future attempts.
///
/// `refused` means the server answered with `ControlError`: that will not
/// change until the config or the server does, so stop at once. Transport
/// failures are retried up to the threshold so a blip does not silently
/// kill a live public endpoint.
fn should_disable_publishing(refused: bool, consecutive_transport_failures: u32) -> bool {
    refused || consecutive_transport_failures >= MAX_PUBLISH_TRANSPORT_FAILURES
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
    fn publishing_is_disabled_immediately_on_a_server_refusal() {
        assert!(should_disable_publishing(true, 0));
        assert!(should_disable_publishing(true, 1));
    }

    #[test]
    fn publishing_tolerates_transient_failures_up_to_the_threshold() {
        assert!(!should_disable_publishing(false, 0));
        assert!(!should_disable_publishing(false, 1));
        assert!(!should_disable_publishing(false, 2));
        assert!(should_disable_publishing(false, 3));
    }
}
