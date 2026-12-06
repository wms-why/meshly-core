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

mod consume;
mod expose;
mod handshake;
pub mod pair;
mod ssh;
mod static_http;
pub mod status;

pub use pair::{decode, decode_image, PairError, PairingPayload};
pub use status::{
    ConsumerState, ConsumerStatus, ControlState, ControlStatus, PublisherState, PublisherStatus,
    RuntimeSnapshot, RuntimeStatus,
};
pub use expose::{PublishOutcome, PublishRequest};
pub use tokio_util::sync::CancellationToken;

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
use meshly_core_common::config::RootConfig;
use meshly_core_common::protocol::Frame;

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
    if config.is_server() {
        anyhow::bail!(
            "config defines [[group]]; refusing to start as client"
        );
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

    let status = RuntimeStatus::new(config.consume.iter().map(|c| c.name.clone()));

    // Public endpoints: every `[[expose]]` / `[[static]]` that carries a
    // `uuid`. The uuid is a request, not a grant — the server decides
    // (v1 has no allow-list, but it still rejects collisions and non-owners).
    let publishes: Vec<expose::PublishRequest> = config
        .expose
        .iter()
        .filter_map(|e| {
            e.uuid.as_ref().map(|uuid| expose::PublishRequest {
                service: e.name.clone(),
                uuid: uuid.clone(),
            })
        })
        .chain(config.static_services.iter().filter_map(|s| {
            s.uuid.as_ref().map(|uuid| expose::PublishRequest {
                service: s.name.clone(),
                uuid: uuid.clone(),
            })
        }))
        .collect();
    for p in &publishes {
        status.describe_publisher(&p.service, &p.uuid).await;
    }

    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .bind()
        .await
        .context("bind Iroh endpoint")?;

    // Build the router with per-service handlers (registered up front).
    let mut router_builder = Router::builder(endpoint.clone());
    // Register a handler for the control ALPN so the server's heartbeats
    // don't get rejected (which would tear down our connection).
    router_builder = router_builder.accept(alpn_control(), expose::ControlResponseHandler);
    for e in &config.expose {
        let spec = Arc::new(expose::ExposeSpec {
            name: e.name.clone(),
            local_addr: e.local_addr,
            shared_secret: e.shared_secret.as_bytes().to_vec(),
            server_node_id,
            public: e.uuid.is_some(),
        });
        let alpn = meshly_core_common::alpn::alpn_for_service(&e.name)?;
        router_builder = router_builder.accept(alpn, expose::ExposeHandler { spec });
        info!(service = %e.name, local_addr = %e.local_addr, "expose handler registered");
    }
    for s in &config.static_services {
        let spec = Arc::new(static_http::StaticSpec {
            name: s.name.clone(),
            root_dir: s.root_dir.clone(),
            allow_directory_listing: s.allow_directory_listing,
            shared_secret: s.shared_secret.as_bytes().to_vec(),
            server_node_id,
            public: s.uuid.is_some(),
        });
        let alpn = meshly_core_common::alpn::alpn_for_service(&s.name)?;
        router_builder = router_builder.accept(alpn, static_http::StaticHandler { spec });
        info!(
            service = %s.name,
            root_dir = %s.root_dir.display(),
            allow_directory_listing = s.allow_directory_listing,
            "static handler registered"
        );
    }
    for s in &config.ssh {
        let spec = Arc::new(ssh::SshSpec {
            name: s.name.clone(),
            local_addr: s.local_addr,
            shared_secret: s.shared_secret.as_bytes().to_vec(),
            user: s.user.clone(),
            server_node_id,
        });
        let alpn = meshly_core_common::alpn::alpn_for_service(&s.name)?;
        router_builder = router_builder.accept(alpn, ssh::SshHandler { spec });
        info!(
            service = %s.name,
            local_addr = %s.local_addr,
            user = s.user.as_deref().unwrap_or("-"),
            "ssh handler registered"
        );
    }
    let router = router_builder.spawn();

    info!(
        node_id = %node_id,
        server = %server_node_id.fmt_short(),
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

    // Control plane: register, keep the session alive, reconnect on failure.
    //
    // Deliberately *not* in `tasks`: shutdown gives it a bounded grace so a
    // best-effort `Unpublish` can reach the server before the other tasks are
    // torn down and the endpoint closes.
    let mut control_task = tokio::spawn(control_loop(ControlContext {
        endpoint: endpoint.clone(),
        server_node_id,
        group_token: config.group_token.clone().unwrap_or_default(),
        client_info: format!("meshly-core-client/{}", env!("CARGO_PKG_VERSION")),
        service_names: published_service_names(&config),
        publishes,
        publish_disabled: Arc::new(AtomicBool::new(false)),
        publish_failures: Arc::new(AtomicU32::new(0)),
        status: status.clone(),
        events: events.clone(),
        cancel: cancel.clone(),
    }));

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
        let state = Arc::new(consume::ConsumeState {
            spec: consume::ConsumeSpec {
                name: c.name.clone(),
                local_bind: c.local_bind,
                shared_secret: c.shared_secret.as_bytes().to_vec(),
            },
            server_node_id,
            group_token: config.group_token.clone().unwrap_or_default(),
            endpoint: endpoint.clone(),
            cached_provider: tokio::sync::Mutex::new(None),
            reconnect,
            status: status.clone(),
            keepalive_secs: None,
            kind: "tcp",
            ssh_user: None,
            cancel: cancel.clone(),
        });
        status.describe_consumer(&c.name, "tcp").await;
        tasks.spawn(async move {
            if let Err(e) = consume::run(state).await {
                warn!(err = %e, "consumer task ended");
            }
        });
    }

    for s in &config.ssh_forward {
        let state = Arc::new(consume::ConsumeState {
            spec: consume::ConsumeSpec {
                name: s.name.clone(),
                local_bind: s.local_bind,
                shared_secret: s.shared_secret.as_bytes().to_vec(),
            },
            server_node_id,
            group_token: config.group_token.clone().unwrap_or_default(),
            endpoint: endpoint.clone(),
            cached_provider: tokio::sync::Mutex::new(None),
            reconnect,
            status: status.clone(),
            keepalive_secs: s.keepalive_secs,
            kind: "ssh",
            ssh_user: s.user.clone(),
            cancel: cancel.clone(),
        });
        status.describe_consumer(&s.name, "ssh").await;
        let name = s.name.clone();
        tasks.spawn(async move {
            if let Err(e) = consume::run(state).await {
                warn!(service = %name, err = %e, "ssh forward task ended");
            }
        });
    }

    // One snapshot per actual state change, plus the initial state.
    tasks.spawn(watch_status(
        status.clone(),
        events.clone(),
        cancel.clone(),
    ));

    cancel.cancelled().await;
    emit(&events, ClientEvent::Phase(ClientPhase::Stopping));
    info!("shutting down meshly-core-client");

    // Stop listeners and forwarders first: they hold streams on the
    // endpoint, and aborting them closes those streams before the endpoint
    // goes away.
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}

    // Give the control task a bounded window to withdraw public endpoints
    // (`Unpublish`). It is best-effort: past the deadline we abort it and
    // let `router.shutdown()` close the control connection, which makes the
    // server GC the published endpoints anyway.
    if tokio::time::timeout(Duration::from_secs(2), &mut control_task)
        .await
        .is_err()
    {
        debug!("control task did not finish its best-effort Unpublish in time");
        control_task.abort();
        let _ = control_task.await;
    }

    // Shuts down every protocol handler and closes the endpoint.
    if let Err(e) = router.shutdown().await {
        warn!(err = %e, "router shutdown failed");
    }
    endpoint.close().await;

    emit(&events, ClientEvent::Phase(ClientPhase::Stopped));
    Ok(())
}

/// Load (or generate) this host's identity key.
///
/// The tuple is `(secret_key, node_id)` where `node_id` is iroh's canonical
/// string form for the public key (`PublicKey::to_string()`).
pub fn load_identity(
    identity_path: Option<&Path>,
) -> Result<(iroh::SecretKey, String)> {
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

/// This host's NodeID as lowercase hex.
///
/// Identical to `meshly-core-client id --quiet --identity <path>`, and the same
/// string [`node_id`] returns, because iroh prints public keys as hex.
pub fn node_id_hex(identity_path: Option<&Path>) -> Result<String> {
    Ok(hex::encode(load_identity(identity_path)?.0.public().as_bytes()))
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

/// Everything the control-plane task needs, so it does not borrow from [`run`].
struct ControlContext {
    endpoint: Endpoint,
    server_node_id: EndpointId,
    group_token: String,
    client_info: String,
    service_names: Vec<String>,
    /// Services that asked for a public uuid, in config order. Re-sent on
    /// every control-plane reconnect so the URL survives a blip.
    publishes: Vec<expose::PublishRequest>,
    /// Flipped once publishing is given up for this process: immediately on
    /// an explicit `ControlError` (permanent: not enabled / uuid taken / not
    /// the owner), or after [`MAX_PUBLISH_TRANSPORT_FAILURES`] consecutive
    /// transport failures (an old server closes the session when it sees
    /// tag 0x17, so retrying forever would churn the control connection).
    /// A single transient EOF does not disable it. A restart of the client
    /// retries from zero.
    publish_disabled: Arc<AtomicBool>,
    /// Consecutive rounds in which at least one `Publish` failed at the
    /// transport level. Reset by a round with no failures.
    publish_failures: Arc<AtomicU32>,
    status: Arc<RuntimeStatus>,
    events: mpsc::Sender<ClientEvent>,
    cancel: CancellationToken,
}

/// Register once, then keep the session alive; reconnect with a fixed delay.
async fn control_loop(ctx: ControlContext) {
    loop {
        if ctx.cancel.is_cancelled() {
            return;
        }
        ctx.status
            .set_control_state(ControlState::Registering, None)
            .await;

        // A refused Publish disables publishing for the rest of this
        // process. Group registration is unaffected.
        let publishes: &[expose::PublishRequest] = if ctx.publish_disabled.load(Ordering::Relaxed) {
            &[]
        } else {
            &ctx.publishes
        };

        let registered = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return,
            r = expose::register_with_server(
                &ctx.endpoint,
                ctx.server_node_id,
                &ctx.group_token,
                &ctx.client_info,
                &ctx.service_names,
                publishes,
            ) => r,
        };

        match registered {
            Ok((conn, outcomes)) => {
                info!("registered with server");
                ctx.status
                    .set_control_state(ControlState::Registered, None)
                    .await;
                let any_error = outcomes.iter().any(|o| o.error.is_some());
                let refused = outcomes.iter().any(|o| o.refused);
                if any_error {
                    // A server refusal is permanent; a transport error gets
                    // a few reconnect attempts first.
                    let failures = if refused {
                        ctx.publish_failures.load(Ordering::Relaxed)
                    } else {
                        ctx.publish_failures.fetch_add(1, Ordering::Relaxed) + 1
                    };
                    if should_disable_publishing(refused, failures) {
                        ctx.publish_disabled.store(true, Ordering::Relaxed);
                        warn!(
                            refused,
                            consecutive_transport_failures = failures,
                            "public publishing disabled for this process; \
                             group features are unaffected. Restart the client \
                             to retry publishing."
                        );
                    }
                } else if !outcomes.is_empty() {
                    // A clean round resets the transient-failure budget.
                    ctx.publish_failures.store(0, Ordering::Relaxed);
                }
                for outcome in &outcomes {
                    match (&outcome.url, &outcome.error) {
                        (Some(url), _) => {
                            ctx.status
                                .set_publisher_url(&outcome.service, url)
                                .await;
                        }
                        (None, Some(err)) => {
                            // Degradation, not failure: an old server, or a
                            // uuid collision, must not stop the group path.
                            warn!(
                                service = %outcome.service,
                                uuid_prefix = %&outcome.uuid[..8.min(outcome.uuid.len())],
                                err = %err,
                                "public endpoint unavailable; group access continues"
                            );
                            ctx.status
                                .set_publisher_error(&outcome.service, err)
                                .await;
                        }
                        (None, None) => {}
                    }
                }
                emit(&ctx.events, ClientEvent::Phase(ClientPhase::Registered));
                let published: Vec<String> = ctx
                    .publishes
                    .iter()
                    .filter(|p| {
                        outcomes
                            .iter()
                            .any(|o| o.service == p.service && o.url.is_some())
                    })
                    .map(|p| p.service.clone())
                    .collect();
                keep_session(conn, &ctx.status, &published, &ctx.cancel).await;
            }
            Err(e) => {
                warn!(err = %e, "register with server failed; retry in 5s");
                let msg = format!("{e:#}");
                ctx.status
                    .set_control_state(ControlState::Reconnecting, Some(&msg))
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

/// Hold one registered control session open until it dies or we are cancelled.
///
/// Two things must happen concurrently on the same connection: the server
/// pushes heartbeats to us on bi-streams it opens, and we push heartbeats to
/// it. iroh does not auto-drain incoming streams, so the drain loop has to run
/// or the server's writer eventually stalls on flow control.
async fn keep_session(
    conn: iroh::endpoint::Connection,
    status: &Arc<RuntimeStatus>,
    published: &[String],
    cancel: &CancellationToken,
) {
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
                debug!("control connection closed; will reconnect");
                drain_finished = true;
                break 'session;
            }
            _ = tokio::time::sleep(CLIENT_HEARTBEAT_INTERVAL) => {
                let (mut send, _recv) = match conn.open_bi().await {
                    Ok(p) => p,
                    Err(_) => {
                        debug!("control connection closed; will reconnect");
                        break 'session;
                    }
                };
                if Frame::Heartbeat.write_to(&mut send).await.is_err() {
                    debug!("heartbeat write failed; will reconnect");
                    break 'session;
                }
                let _ = send.shutdown().await;
                status.record_heartbeat().await;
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

/// Every published service, from every provider table, in a stable order.
///
/// The control plane registers names only — the kind is local metadata, so
/// `[[ssh]]` registers exactly like `[[expose]]`.
fn published_service_names(config: &RootConfig) -> Vec<String> {
    config
        .expose
        .iter()
        .map(|e| e.name.clone())
        .chain(config.static_services.iter().map(|s| s.name.clone()))
        .chain(config.ssh.iter().map(|s| s.name.clone()))
        .collect()
}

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
            configured,
            floor,
            "{field} below sane minimum; clamping to {floor}ms",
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
