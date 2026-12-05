//! meshly-core-client entry point.

mod consume;
mod expose;
mod handshake;
mod pair;
mod self_update;
mod ssh;
mod static_http;
mod status;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId};
use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

use meshly_core_common::alpn::alpn_control;
use meshly_core_common::config::RootConfig;
use meshly_core_common::protocol::Frame;
use meshly_core_common::{load_or_generate, load_or_generate_at};

/// How often the client sends a control-plane heartbeat.
///
/// Should be strictly less than the server's `heartbeat.timeout_secs`
/// (default 90s) so the session never times out. 60s leaves comfortable
/// margin against the default and matches what server.toml ships.
const CLIENT_HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Parser, Debug)]
#[command(
    name = "meshly-core-client",
    about = "meshly-core client: expose local + consume remote services",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print the local Iroh NodeID (loads or generates the identity key).
    Id(IdArgs),
    /// Run the client (default if no subcommand is given).
    Run(RunArgs),
    /// Produce or read a pairing QR code for one exposed service.
    Pair(PairArgs),
    /// Update this binary from the published `meshly-core` release.
    ///
    /// Replaces the running executable in place and keeps the previous one as
    /// `<binary>.bak`. Nothing is restarted: restart the client yourself (or let
    /// its supervisor do it) to pick up the new version.
    #[command(alias = "upgrade")]
    Update(self_update::UpdateArgs),
}

#[derive(clap::Args, Debug)]
struct PairArgs {
    #[command(subcommand)]
    action: PairAction,
}

#[derive(Subcommand, Debug)]
enum PairAction {
    /// Emit a pairing QR for one `[[expose]]` / `[[static]]` / `[[ssh]]` service.
    ///
    /// The pairing payload carries the group token and the per-service shared
    /// secret in clear, so treat the output like a password: anyone who
    /// photographs the QR owns the service until the secret is rotated.
    Show(PairShowArgs),
    /// Read a pairing payload from stdin or from an image file.
    Decode(PairDecodeArgs),
}

#[derive(clap::Args, Debug)]
struct PairShowArgs {
    /// Path to the client TOML config holding the service.
    #[arg(short, long, default_value = "client.toml")]
    config: PathBuf,
    /// Service name to pair. Defaults to the only published service.
    #[arg(short, long)]
    service: Option<String>,
    /// Suggested `local_bind` to embed for the consumer. Must be loopback.
    #[arg(long)]
    bind: Option<String>,
    /// Human-readable label embedded in the payload.
    #[arg(long)]
    label: Option<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = PairFormat::Svg)]
    format: PairFormat,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum PairFormat {
    /// Standalone SVG document.
    Svg,
    /// Half-block Unicode, for terminals.
    Ansi,
    /// PNG raster, for callers that need pixels rather than markup.
    Png,
    /// The bare payload string, no QR.
    ///
    /// This prints the group token and the per-service shared secret to
    /// stdout in clear, where they land in shell history and scrollback. Use it
    /// for scripting; use `svg` for anything a person will see.
    Payload,
}

#[derive(clap::Args, Debug)]
struct PairDecodeArgs {
    /// PNG or JPEG image to decode. Omit to read the payload from stdin.
    #[arg(short, long)]
    image: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
struct RunArgs {
    /// Path to TOML config file.
    #[arg(short, long, default_value = "client.toml")]
    config: PathBuf,

    /// Print client status as JSON and exit.
    ///
    /// The client is started normally (endpoint bound, registration
    /// spawned) and we wait up to `--status-timeout` seconds for the
    /// control plane to reach a settled state (Registered or
    /// Reconnecting) before printing and exiting. Exits 0 on
    /// Registered, 1 otherwise.
    #[arg(long)]
    status: bool,

    /// How long `--status` waits for the first control-plane state
    /// change before giving up and printing whatever we have.
    #[arg(long, default_value_t = 10)]
    status_timeout_secs: u64,
}

#[derive(clap::Args, Debug)]
struct IdArgs {
    /// Path to identity key file. If omitted, uses `<config_dir>/meshly-core/identity.key`.
    #[arg(short, long)]
    identity: Option<PathBuf>,

    /// Print NodeID in base32 instead of hex.
    #[arg(long)]
    base32: bool,

    /// Print only the NodeID without labels (useful for piping).
    #[arg(long)]
    quiet: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    match dispatch(Cli::parse()).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("meshly-core-client: error: {e:#}");
            ExitCode::from(1)
        }
    }
}

/// Subcommands return an `ExitCode` because `update --check` reserves 2 for
/// "an update is available", which no `Result<()>` can express.
async fn dispatch(cli: Cli) -> Result<ExitCode> {
    // Dispatch to subcommand, or default to `run` when none is given.
    match cli.command.unwrap_or(Command::Run(RunArgs {
        config: PathBuf::from("client.toml"),
        status: false,
        status_timeout_secs: 10,
    })) {
        Command::Id(args) => {
            run_id(args).await?;
        }
        Command::Run(args) => {
            run_client(args).await?;
        }
        Command::Pair(args) => {
            run_pair(args)?;
        }
        Command::Update(args) => {
            return self_update::run_update(args).await;
        }
    }

    Ok(ExitCode::SUCCESS)
}

/// `meshly-core-client pair show` / `pair decode`.
///
/// These read and write pairing payloads without opening a single socket, so
/// they are the one part of this binary a GUI can drive synchronously.
fn run_pair(args: PairArgs) -> Result<()> {
    match args.action {
        PairAction::Show(args) => run_pair_show(args),
        PairAction::Decode(args) => run_pair_decode(args),
    }
}

/// Build a payload from the config's control-plane fields and one published
/// service, then render it.
fn run_pair_show(args: PairShowArgs) -> Result<()> {
    let cfg = RootConfig::load(&args.config)
        .with_context(|| format!("load config {}", args.config.display()))?;
    if cfg.is_server() {
        anyhow::bail!(
            "config {} defines [[group]]; a pairing payload describes a service this client publishes",
            args.config.display()
        );
    }
    let srv = cfg.server_node_id.clone().ok_or_else(|| {
        anyhow!("config has no `server_node_id`; pairing needs the control-plane server")
    })?;
    let grp = cfg.group_token.clone().ok_or_else(|| {
        anyhow!("config has no `group_token`; pairing needs it to join the group")
    })?;

    // The three provider tables carry the same three facts; pick the one the
    // requested name is declared in, and fail loudly rather than guessing.
    let (svc, sec) = find_published(&cfg, args.service.as_deref())?;

    let payload = pair::PairingPayload::new(srv, grp, svc, sec, args.bind, args.label)
        .context("build pairing payload")?;

    match args.format {
        PairFormat::Svg => println!("{}", payload.to_svg().context("render pairing QR as SVG")?),
        PairFormat::Ansi => println!("{}", payload.to_ansi().context("render pairing QR")?),
        PairFormat::Payload => println!("{}", payload.encode().context("encode pairing payload")?),
        // Binary on stdout: this is the one format a GUI should pipe to a file
        // or an IPC pipe rather than parse.
        PairFormat::Png => {
            use std::io::Write as _;
            let image = payload.to_image().context("render pairing QR as PNG")?;
            let mut png = Vec::new();
            image
                .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
                .context("encode pairing QR as PNG")?;
            std::io::stdout()
                .write_all(&png)
                .context("write pairing QR to stdout")?;
        }
    }
    Ok(())
}

/// Resolve `(service, shared_secret)` from whichever provider table declares it.
fn find_published(cfg: &RootConfig, wanted: Option<&str>) -> Result<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for e in &cfg.expose {
        found.push((e.name.clone(), e.shared_secret.clone()));
    }
    for s in &cfg.static_services {
        found.push((s.name.clone(), s.shared_secret.clone()));
    }
    for s in &cfg.ssh {
        found.push((s.name.clone(), s.shared_secret.clone()));
    }

    match wanted {
        Some(name) => found
            .into_iter()
            .find(|(n, _)| n == name)
            .ok_or_else(|| anyhow!("no published service named {name:?} in this config")),
        None => match found.len() {
            1 => Ok(found.into_iter().next().expect("length checked")),
            0 => anyhow::bail!("config publishes no services, so there is nothing to pair"),
            n => anyhow::bail!(
                "config publishes {n} services ({}); pass --service to choose one",
                found
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        },
    }
}

/// Read a payload from stdin, or one out of an image file.
fn run_pair_decode(args: PairDecodeArgs) -> Result<()> {
    let payload = match &args.image {
        Some(path) => {
            let bytes =
                std::fs::read(path).with_context(|| format!("read image {}", path.display()))?;
            pair::decode_image(&bytes).context("decode QR from image")?
        }
        None => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .context("read pairing payload from stdin")?;
            pair::PairingPayload::decode(&text).context("decode pairing payload")?
        }
    };
    // Print the payload back as JSON so a shell can read one field without
    // re-implementing the codec.
    println!(
        "{}",
        serde_json::to_string_pretty(&payload).context("serialise decoded payload")?
    );
    Ok(())
}

/// `meshly-core-client id [--identity PATH] [--base32] [--quiet]`
///
/// Loads (or generates) the persistent identity key and prints the
/// public NodeID. Replaces the old standalone `meshly-core-id` binary.
async fn run_id(args: IdArgs) -> Result<()> {
    let (key, paths) = match &args.identity {
        Some(p) => load_or_generate_at(p).context("load identity at explicit path")?,
        None => load_or_generate().context("load or generate identity")?,
    };
    let node_id = key.public();
    let s = if args.base32 {
        // iroh PublicKey's Display already returns the canonical z-base-32.
        node_id.to_string()
    } else {
        hex::encode(node_id.as_bytes())
    };
    if args.quiet {
        println!("{s}");
    } else {
        println!("meshly-core node id: {s}");
        println!("identity file: {}", paths.key_file.display());
    }
    Ok(())
}

async fn run_client(cli: RunArgs) -> Result<()> {
    let cfg = RootConfig::load(&cli.config)
        .with_context(|| format!("load config {}", cli.config.display()))?;
    if cfg.is_server() {
        anyhow::bail!(
            "config {} defines [[group]]; refusing to start as client",
            cli.config.display()
        );
    }

    let log_level = cfg.common.logging.level.clone();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&log_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let (secret_key, node_id) =
        expose::load_identity_for_client(cfg.common.identity_path.as_deref())?;

    // Shared runtime status. Constructed before `--status` so the dump
    // can include the default runtime entries; cloned into the
    // registration and consume tasks so live state shows up in later
    // snapshots (e.g. an HTTP status endpoint we may add later).
    let status = status::RuntimeStatus::new(cfg.consume.iter().map(|c| c.name.clone()));

    let server_node_id: EndpointId = cfg
        .server_node_id
        .as_ref()
        .context("client config missing server_node_id")?
        .parse()
        .context("parse server_node_id")?;

    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .bind()
        .await
        .context("bind Iroh endpoint")?;

    // Build router with per-expose handlers (registered up front).
    let mut router_builder = Router::builder(endpoint.clone());
    // Register a handler for the control ALPN so the server's heartbeats
    // don't get rejected (which would tear down our connection).
    router_builder = router_builder.accept(alpn_control(), expose::ControlResponseHandler);
    for e in &cfg.expose {
        let spec = Arc::new(expose::ExposeSpec {
            name: e.name.clone(),
            local_addr: e.local_addr,
            shared_secret: e.shared_secret.as_bytes().to_vec(),
        });
        let alpn = meshly_core_common::alpn::alpn_for_service(&e.name)?;
        router_builder = router_builder.accept(alpn, expose::ExposeHandler { spec });
        info!(service = %e.name, local_addr = %e.local_addr, "expose handler registered");
    }
    for s in &cfg.static_services {
        let spec = Arc::new(static_http::StaticSpec {
            name: s.name.clone(),
            root_dir: s.root_dir.clone(),
            allow_directory_listing: s.allow_directory_listing,
            shared_secret: s.shared_secret.as_bytes().to_vec(),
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
    for s in &cfg.ssh {
        let spec = Arc::new(ssh::SshSpec {
            name: s.name.clone(),
            local_addr: s.local_addr,
            shared_secret: s.shared_secret.as_bytes().to_vec(),
            user: s.user.clone(),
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
    let _router = router_builder.spawn();

    info!(
        node_id = %node_id,
        server = %server_node_id.fmt_short(),
        exposes = cfg.expose.len(),
        static_services = cfg.static_services.len(),
        ssh = cfg.ssh.len(),
        consumes = cfg.consume.len(),
        ssh_forwards = cfg.ssh_forward.len(),
        "meshly-core-client ready"
    );
    eprintln!("meshly-core-client node id: {}", node_id);
    eprintln!("meshly-core-client: ctrl-c to stop");

    // Register with server (control plane). For v1 we do this once; on
    // failure we keep retrying with backoff. The resulting Connection is
    // kept alive for the lifetime of the process.
    let client_info = format!("meshly-core-client/{}", env!("CARGO_PKG_VERSION"));
    let group_token = cfg.group_token.clone().unwrap_or_default();
    // Every published service, from every provider table, in a stable
    // order. The control plane registers names only — the kind is local
    // metadata, so `[[ssh]]` registers exactly like `[[expose]]`.
    let service_names: Vec<String> = cfg
        .expose
        .iter()
        .map(|e| e.name.clone())
        .chain(cfg.static_services.iter().map(|s| s.name.clone()))
        .chain(cfg.ssh.iter().map(|s| s.name.clone()))
        .collect();

    {
        let endpoint = endpoint.clone();
        let status = status.clone();
        let service_names = service_names.clone();
        tokio::spawn(async move {
            loop {
                status
                    .set_control_state(status::ControlState::Registering, None)
                    .await;
                match expose::register_with_server(
                    &endpoint,
                    server_node_id,
                    &group_token,
                    &client_info,
                    &service_names,
                )
                .await
                {
                    Ok(conn) => {
                        info!("registered with server");
                        status
                            .set_control_state(status::ControlState::Registered, None)
                            .await;
                        // Keep the session alive: periodically open a
                        // bi-stream and write a Heartbeat frame. Mirrors
                        // the server's hb_task in server/src/control.rs.
                        // If the conn dies, the writer breaks and the
                        // outer loop reconnects (after dropping the conn,
                        // which signals the server).
                        let conn = conn;
                        // The server pushes periodic Heartbeats to us on
                        // the SAME control connection by calling
                        // `conn.open_bi()` from its heartbeat task. iroh
                        // does not auto-drain those streams, so we must
                        // keep accepting bi-streams here or the server's
                        // heartbeat writer eventually deadlocks on flow
                        // control. Read the incoming frame and let the
                        // stream close naturally (the server shuts its
                        // send side down after writing).
                        let drain_conn = conn.clone();
                        tokio::spawn(async move {
                            loop {
                                let (_send, mut recv) = match drain_conn.accept_bi().await {
                                    Ok(p) => p,
                                    Err(_) => return,
                                };
                                let _ = Frame::read_from(&mut recv).await;
                            }
                        });
                        loop {
                            tokio::time::sleep(CLIENT_HEARTBEAT_INTERVAL).await;
                            let (mut s, _r) = match conn.open_bi().await {
                                Ok(p) => p,
                                Err(_) => {
                                    debug!("control connection closed; will reconnect");
                                    break;
                                }
                            };
                            if Frame::Heartbeat.write_to(&mut s).await.is_err() {
                                debug!("heartbeat write failed; will reconnect");
                                break;
                            }
                            let _ = s.shutdown().await;
                            status.record_heartbeat().await;
                        }
                    }
                    Err(e) => {
                        warn!(err = %e, "register with server failed; retry in 5s");
                        let msg = format!("{e:#}");
                        status
                            .set_control_state(status::ControlState::Reconnecting, Some(&msg))
                            .await;
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                }
            }
        });
    }

    // Spawn a task for each consume service.
    // Clamp user-provided backoff to sane lower bounds. Without this a
    // typo like `initial_backoff_ms = 0` would hot-loop the consume
    // task on a missing provider.
    let reconnect = consume::ReconnectConfig {
        initial_backoff_ms: clamp_backoff(
            "reconnect.initial_backoff_ms",
            cfg.reconnect.initial_backoff_ms,
            10,
        ),
        max_backoff_ms: clamp_backoff(
            "reconnect.max_backoff_ms",
            cfg.reconnect.max_backoff_ms,
            100,
        ),
        prefer_direct: cfg.reconnect.prefer_direct,
    };
    for c in &cfg.consume {
        let state = Arc::new(consume::ConsumeState {
            spec: consume::ConsumeSpec {
                name: c.name.clone(),
                local_bind: c.local_bind,
                shared_secret: c.shared_secret.as_bytes().to_vec(),
            },
            server_node_id,
            group_token: cfg.group_token.clone().unwrap_or_default(),
            endpoint: endpoint.clone(),
            cached_provider: tokio::sync::Mutex::new(None),
            reconnect,
            status: status.clone(),
            keepalive_secs: None,
            kind: "tcp",
            ssh_user: None,
        });
        status.describe_consumer(&c.name, "tcp").await;
        let state2 = state.clone();
        tokio::spawn(async move {
            if let Err(e) = consume::run(state2).await {
                warn!(service = %state.spec.name, err = %e, "consumer task ended");
            }
        });
    }

    // `[[ssh_forward]]` entries run the same consume machinery; the
    // differences are the keep-alive override, the `"ssh"` kind that
    // makes the startup log print a connect hint, and the fact that
    // `local_bind` may name an ephemeral port.
    for s in &cfg.ssh_forward {
        let state = Arc::new(consume::ConsumeState {
            spec: consume::ConsumeSpec {
                name: s.name.clone(),
                local_bind: s.local_bind,
                shared_secret: s.shared_secret.as_bytes().to_vec(),
            },
            server_node_id,
            group_token: cfg.group_token.clone().unwrap_or_default(),
            endpoint: endpoint.clone(),
            cached_provider: tokio::sync::Mutex::new(None),
            reconnect,
            status: status.clone(),
            keepalive_secs: s.keepalive_secs,
            kind: "ssh",
            ssh_user: s.user.clone(),
        });
        status.describe_consumer(&s.name, "ssh").await;
        let name = s.name.clone();
        let state2 = state.clone();
        tokio::spawn(async move {
            if let Err(e) = consume::run(state2).await {
                warn!(service = %name, err = %e, "ssh forward task ended");
            }
        });
    }

    if cli.status {
        let exit = status_query(&cfg, &node_id, &status, cli.status_timeout_secs).await;
        endpoint.close().await;
        return exit;
    }

    tokio::signal::ctrl_c().await.ok();
    info!("ctrl-c received; shutting down");
    Ok(())
}

/// Wait for the first settled control-plane state, dump the runtime
/// snapshot, and return Ok(()) only when the state is `Registered`.
/// Used by `--status`.
async fn status_query(
    cfg: &RootConfig,
    node_id: &str,
    status: &status::RuntimeStatus,
    timeout_secs: u64,
) -> Result<()> {
    let timeout = std::time::Duration::from_secs(timeout_secs);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let snap = status.snapshot().await;
        if matches!(
            snap.control.state,
            status::ControlState::Registered | status::ControlState::Reconnecting
        ) {
            break;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    print_status(cfg, node_id, status).await;
    let snap = status.snapshot().await;
    if matches!(snap.control.state, status::ControlState::Registered) {
        Ok(())
    } else {
        Err(anyhow!(
            "control plane did not reach Registered within {}s (state={:?})",
            timeout_secs,
            snap.control.state
        ))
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

async fn print_status(cfg: &RootConfig, node_id: &str, status: &status::RuntimeStatus) {
    let snapshot = status.snapshot().await;
    let out = serde_json::json!({
        "node_id": node_id,
        "server_node_id": cfg.server_node_id,
        "expose": cfg.expose.iter().map(|e| serde_json::json!({
            "name": e.name,
            "local_addr": e.local_addr.to_string(),
        })).collect::<Vec<_>>(),
        "static": cfg.static_services.iter().map(|s| serde_json::json!({
            "name": s.name,
            "root_dir": s.root_dir.display().to_string(),
            "allow_directory_listing": s.allow_directory_listing,
        })).collect::<Vec<_>>(),
        "ssh": cfg.ssh.iter().map(|s| serde_json::json!({
            "name": s.name,
            "local_addr": s.local_addr.to_string(),
            "user": s.user,
            "keepalive_secs": s.keepalive_secs,
        })).collect::<Vec<_>>(),
        "consume": cfg.consume.iter().map(|c| serde_json::json!({
            "name": c.name,
            "local_bind": c.local_bind.to_string(),
        })).collect::<Vec<_>>(),
        // `local_bind` is what was *requested*; the port actually bound
        // (which matters when it was 0) lives under
        // `runtime.consumers.<name>.local_addr`.
        "ssh_forward": cfg.ssh_forward.iter().map(|s| serde_json::json!({
            "name": s.name,
            "local_bind": s.local_bind.to_string(),
            "user": s.user,
            "keepalive_secs": s.keepalive_secs,
        })).collect::<Vec<_>>(),
        "runtime": snapshot,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
}
