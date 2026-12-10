//! meshly-core-client CLI.
//!
//! A thin shell over the `meshly_core_client` library: argument parsing,
//! tracing setup, config-file loading, exit codes. All engine behaviour lives
//! in the library — do not add any here.

// `self_update` is the one exception: it replaces this executable, so it is
// CLI plumbing rather than engine behaviour.
mod self_update;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use meshly_core_client::{
    ClientEvent, ClientPhase, ControlState, PairingPayload, RuntimeSnapshot, decode, decode_image,
};
use meshly_core_common::config::{ConfigError, EXIT_CONFIG_NOT_READY, ClientConfig};
use tokio::sync::mpsc;
use tracing::info;
use tracing_subscriber::EnvFilter;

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
    /// Print a fresh v4 uuid for a public endpoint (`uuid` in
    /// `[[expose]]` / `[[static]]`). Writes nothing to disk.
    Uuid,
    /// Produce or read a pairing QR code for one exposed service.
    Pair(PairArgs),
    /// Print the peers and services discovered in each joined group.
    ///
    /// Runs the engine briefly (like `--status`), so it needs the same
    /// reachable control plane. Passwords and `data_key`s are never printed.
    Peers(PeersArgs),
    /// Sign in to the managed control plane (browser handoff by default).
    Login(LoginArgs),
    /// Remove the stored credential (`auth.json`).
    Logout(LogoutArgs),
    /// Inspect the stored sign-in state.
    Auth(AuthArgs),
    /// Config file helper: write or locate this host's `client.toml`.
    Config(ConfigArgs),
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
    /// Path to the client TOML config holding the service. Defaults to
    /// `client.toml` next to the binary, then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    config: Option<PathBuf>,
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
struct PeersArgs {
    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Only show this group (default: every joined group).
    #[arg(long)]
    group: Option<String>,

    /// How long to wait for group discovery before printing what we have.
    #[arg(long, default_value_t = 10)]
    timeout_secs: u64,

    /// Print the raw `RuntimeSnapshot` instead of just the peer list.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct RunArgs {
    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    config: Option<PathBuf>,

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
struct LoginArgs {
    /// Use this token instead of the browser handoff.
    #[arg(long)]
    token: Option<String>,
    /// Web control plane base URL.
    #[arg(long, default_value = meshly_core_client::auth::DEFAULT_WEB_URL)]
    web_url: String,
    /// Identity key file; defaults to `<config_dir>/meshly-core/identity.key`.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Credential destination; defaults to `<config_dir>/meshly-core/auth.json`.
    #[arg(long)]
    auth_file: Option<PathBuf>,
    /// Print the URL but do not try to open a browser.
    #[arg(long)]
    no_browser: bool,
    /// Browser handoff timeout.
    #[arg(long, default_value_t = 300)]
    timeout_secs: u64,
}

#[derive(clap::Args, Debug)]
struct LogoutArgs {
    #[arg(long)]
    auth_file: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
struct AuthArgs {
    #[command(subcommand)]
    action: AuthAction,
}

#[derive(clap::Args, Debug)]
struct ConfigArgs {
    #[command(subcommand)]
    action: ConfigAction,
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Write the commented-out config template to the default location.
    ///
    /// Idempotent: an existing file is left alone unless `--force` is given,
    /// so an installer can call this on every upgrade.
    Init(ConfigInitArgs),
    /// Print the config file `run` would use.
    Path,
}

#[derive(clap::Args, Debug)]
struct ConfigInitArgs {
    /// Destination file; defaults to `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    path: Option<PathBuf>,
    /// Overwrite an existing file.
    #[arg(long)]
    force: bool,
}
#[derive(Subcommand, Debug)]
enum AuthAction {
    /// Print sign-in state (never the raw token).
    Status(AuthStatusArgs),
}

#[derive(clap::Args, Debug)]
struct AuthStatusArgs {
    #[arg(long)]
    identity: Option<PathBuf>,
    #[arg(long)]
    auth_file: Option<PathBuf>,
    /// Machine-readable JSON.
    #[arg(long)]
    json: bool,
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
            eprintln!("{}: error: {e:#}", command_name());
            ExitCode::from(1)
        }
    }
}

/// How the binary was invoked: `meshly` when it was reached through the
/// symlink the installer creates, `meshly-core-client` when called directly.
///
/// Diagnostics must name the command the user actually typed — "meshly-core-client:
/// error" under a `meshly` prompt reads like a different program failed.
fn command_name() -> &'static str {
    static NAME: OnceLock<String> = OnceLock::new();
    NAME.get_or_init(|| {
        std::env::args_os()
            .next()
            .and_then(|arg| {
                Path::new(&arg)
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "meshly".to_string())
    })
}

/// Subcommands return an `ExitCode` because `update --check` reserves 2 for
/// "an update is available", which no `Result<()>` can express.
async fn dispatch(cli: Cli) -> Result<ExitCode> {
    // Dispatch to subcommand, or default to `run` when none is given.
    match cli.command.unwrap_or(Command::Run(RunArgs {
        config: None,
        status: false,
        status_timeout_secs: 10,
    })) {
        Command::Id(args) => {
            run_id(args).await?;
        }
        Command::Run(args) => {
            // `run` is the only subcommand that can report "config not ready"
            // as an exit code rather than an error, so the autostart launcher
            // can tell "configure me" apart from "I crashed".
            return run_client(args).await;
        }
        Command::Config(args) => {
            run_config(args)?;
        }
        Command::Pair(args) => {
            run_pair(args)?;
        }
        Command::Peers(args) => {
            run_peers(args).await?;
        }
        Command::Uuid => {
            println!("{}", meshly_core_common::new_public_uuid());
        }
        Command::Login(args) => {
            run_login(args).await?;
        }
        Command::Logout(args) => {
            run_logout(args)?;
        }
        Command::Auth(args) => {
            run_auth_status(args).await?;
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
/// they are the one part of this binary a GUI can drive synchronously. The
/// codec itself lives in the library (`meshly_core_client::pair`).
fn run_pair(args: PairArgs) -> Result<()> {
    match args.action {
        PairAction::Show(args) => run_pair_show(args),
        PairAction::Decode(args) => run_pair_decode(args),
    }
}

/// Build a payload from the config's control-plane fields and one published
/// service, then render it.
fn run_pair_show(args: PairShowArgs) -> Result<()> {
    let cfg = load_client_config_hinted(args.config.as_deref())?;
    let srv = cfg.server_node_id.clone().ok_or_else(|| {
        anyhow!("config has no `server_node_id`; pairing needs the control-plane server")
    })?;
    // Pairing predates `[[join]]`: it embeds one legacy group token plus one
    // explicit service secret. A derived-group service has no `group_token`
    // to embed and may rely on the group data key, so those configs use
    // `--status` / `peers` instead.
    let grp = cfg.group_token.clone().ok_or_else(|| {
        anyhow!(
            "config uses [[join]]; pairing embeds a legacy `group_token`. \
             Use `meshly-core-client peers` to inspect group membership instead"
        )
    })?;

    // The three provider tables carry the same three facts; pick the one the
    // requested name is declared in, and fail loudly rather than guessing.
    let (svc, sec) = find_published(&cfg, args.service.as_deref())?;

    let payload = PairingPayload::new(srv, grp, svc, sec, args.bind, args.label)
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
fn find_published(cfg: &ClientConfig, wanted: Option<&str>) -> Result<(String, String)> {
    let mut found: Vec<(String, Option<String>)> = Vec::new();
    for e in &cfg.expose {
        found.push((e.name.clone(), e.shared_secret.clone()));
    }
    for s in &cfg.static_services {
        found.push((s.name.clone(), s.shared_secret.clone()));
    }
    for s in &cfg.ssh {
        found.push((s.name.clone(), s.shared_secret.clone()));
    }
    // A service without an explicit `shared_secret` authenticates consumers
    // with the group `data_key`, which cannot be embedded in a pairing code.
    let found: Vec<(String, String)> = found
        .into_iter()
        .map(|(name, secret)| {
            secret.map(|s| (name.clone(), s)).ok_or_else(|| {
                anyhow!(
                    "service {name:?} has no explicit shared_secret; it uses the group \
                     data_key and cannot be paired with a QR code"
                )
            })
        })
        .collect::<Result<Vec<_>>>()?;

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
            decode_image(&bytes).context("decode QR from image")?
        }
        None => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .context("read pairing payload from stdin")?;
            decode(&text).context("decode pairing payload")?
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
        Some(p) => {
            meshly_core_common::load_or_generate_at(p).context("load identity at explicit path")?
        }
        None => meshly_core_common::load_or_generate().context("load or generate identity")?,
    };
    let node_id = key.public();
    let s = if args.base32 {
        // Unpadded RFC 4648 base32. iroh's `Display` is hex, so this is a real
        // second form, and `PublicKey: FromStr` parses it back.
        meshly_core_client::node_id_to_base32(&node_id)
    } else {
        meshly_core_common::canonical_node_id(&node_id)
    };
    if args.quiet {
        println!("{s}");
    } else {
        println!("meshly-core node id: {s}");
        println!("identity file: {}", paths.key_file.display());
    }
    Ok(())
}

/// Why the client could not load its config.
enum LoadError {
    /// No `--config`, and none of the search locations exists.
    Missing(anyhow::Error),
    /// The file exists but does not parse or validate.
    Config(ConfigError),
}

impl LoadError {
    /// The config is simply not written yet, so a supervisor should retry
    /// rather than treat it as a crash.
    fn is_not_ready(&self) -> bool {
        match self {
            LoadError::Missing(_) => true,
            LoadError::Config(e) => e.is_not_ready(),
        }
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Missing(e) => write!(f, "{e:#}"),
            LoadError::Config(e) => write!(f, "{e}"),
        }
    }
}

/// Resolve the config path (see `meshly_core_client::config`) and load it.
fn load_client_config(explicit: Option<&std::path::Path>) -> Result<ClientConfig, LoadError> {
    let path = meshly_core_client::config::resolve(explicit).map_err(LoadError::Missing)?;
    ClientConfig::load(&path).map_err(LoadError::Config)
}

/// [`load_client_config`] for the commands that need a *filled in* config
/// (`pair show`, `peers`). A config that is still the shipped template parses
/// fine but publishes nothing, and the validator's bare "defines no …" message
/// does not tell the reader that the fix is uncommenting a section.
fn load_client_config_hinted(explicit: Option<&std::path::Path>) -> Result<ClientConfig> {
    load_client_config(explicit).map_err(|e| match &e {
        LoadError::Config(err) if err.is_not_ready() => anyhow!(
            "{e}\nthis config is still the commented-out template: uncomment the \
             [[expose]] / [[static]] / [[ssh]] section you need, then re-run"
        ),
        _ => anyhow!("{e}"),
    })
}

/// `meshly-core-client config init` / `config path`.
fn run_config(args: ConfigArgs) -> Result<()> {
    match args.action {
        ConfigAction::Path => {
            let path = meshly_core_client::config::resolve(None)?;
            println!("{}", path.display());
            Ok(())
        }
        ConfigAction::Init(args) => {
            let path = match args.path {
                Some(path) => path,
                None => meshly_core_client::config::default_path()
                    .context("could not determine the user config directory")?,
            };
            if meshly_core_client::config::write_template(&path, args.force)? {
                println!("wrote {}", path.display());
                println!("uncomment what you need, then run: {} run", command_name());
            } else {
                println!(
                    "{} already exists; left unchanged (--force overwrites)",
                    path.display()
                );
            }
            Ok(())
        }
    }
}

async fn run_client(cli: RunArgs) -> Result<ExitCode> {
    let cfg = match load_client_config(cli.config.as_deref()) {
        Ok(cfg) => cfg,
        Err(e) if e.is_not_ready() => {
            eprintln!("{}: {e}", command_name());
            eprintln!(
                "{}: no usable config yet (exit {EXIT_CONFIG_NOT_READY}); \
                 an autostart supervisor retries, interactive use: `{} config init`",
                command_name(),
                command_name()
            );
            return Ok(ExitCode::from(EXIT_CONFIG_NOT_READY));
        }
        Err(e) => return Err(anyhow!("{e}")),
    };

    let log_level = cfg.common.logging.level.clone();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&log_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    // Print the NodeID before the engine binds. The engine reads the same
    // identity file again when it starts; this call is what persists a freshly
    // generated key, so both reads see the same identity.
    let node_id = meshly_core_client::node_id(cfg.common.identity_path.as_deref())?;

    // Managed auth: env token wins, else the saved file. Missing auth is
    // never fatal: direct P2P mesh keeps working; only managed relay/publish
    // are gated.
    let auth = match std::env::var(meshly_core_client::auth::AUTH_TOKEN_ENV) {
        Ok(token) if !token.trim().is_empty() => meshly_core_client::AuthCredential::Bearer(token),
        _ => meshly_core_client::AuthCredential::File(meshly_core_client::default_auth_path()?),
    };
    if auth.resolve().is_none() {
        eprintln!(
            "not signed in: direct P2P mesh works; managed relay and public HTTP publish \
             require '{} login'",
            command_name()
        );
    }

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = meshly_core_client::CancellationToken::new();
    let mut engine = tokio::spawn(meshly_core_client::run_with_auth(
        cfg.clone(),
        auth,
        cancel.clone(),
        tx,
    ));

    eprintln!("meshly-core-client node id: {}", node_id);
    eprintln!("{}: ctrl-c to stop", command_name());

    if cli.status {
        let outcome = status_query(&cfg, &node_id, &mut rx, cli.status_timeout_secs).await;
        cancel.cancel();
        let stopped = join_engine(engine.await);
        // A startup failure explains why no status ever arrived; report it
        // rather than the vaguer "no status" error.
        if let (Err(status_err), Err(engine_err)) = (&outcome, &stopped) {
            return Err(anyhow!("{engine_err:#}").context(format!(
                "engine stopped before a status was available ({status_err:#})"
            )));
        }
        return outcome.map(|()| ExitCode::SUCCESS);
    }

    tokio::select! {
        res = &mut engine => {
            // The engine only returns early on a startup error.
            return join_engine(res).map(|()| ExitCode::SUCCESS);
        }
        _ = tokio::signal::ctrl_c() => {
            info!("ctrl-c received; shutting down");
        }
    }

    cancel.cancel();
    join_engine(engine.await).map(|()| ExitCode::SUCCESS)
}

async fn run_login(args: LoginArgs) -> Result<()> {
    let auth_path = match args.auth_file {
        Some(path) => path,
        None => meshly_core_client::default_auth_path()?,
    };
    let node_id = meshly_core_client::node_id(args.identity.as_deref())?;

    let stored = if let Some(token) = args.token {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        meshly_core_client::auth::login_with_token(
            &token,
            &args.web_url,
            &node_id,
            &auth_path,
            now,
        )?
    } else {
        meshly_core_client::auth::login_via_browser(
            &args.web_url,
            &node_id,
            &auth_path,
            !args.no_browser,
            std::time::Duration::from_secs(args.timeout_secs.max(1)),
        )
        .await?
    };
    eprintln!(
        "signed in as {} ({}) · plan {} · token saved to {}",
        stored.email.as_deref().unwrap_or("<unknown>"),
        stored.user_id.as_deref().unwrap_or("<unknown>"),
        stored.plan.as_deref().unwrap_or("free"),
        auth_path.display()
    );
    Ok(())
}

fn run_logout(args: LogoutArgs) -> Result<()> {
    let path = match args.auth_file {
        Some(path) => path,
        None => meshly_core_client::default_auth_path()?,
    };
    let removed = meshly_core_client::auth::remove_auth_file(&path)?;
    if removed {
        eprintln!("signed out; removed {}", path.display());
    } else {
        eprintln!("not signed in ({} does not exist)", path.display());
    }
    Ok(())
}

async fn run_auth_status(args: AuthArgs) -> Result<()> {
    match args.action {
        AuthAction::Status(args) => {
            let path = match args.auth_file {
                Some(path) => path,
                None => meshly_core_client::default_auth_path()?,
            };
            // Read-only: never generate an identity key from `auth status`.
            let local_node = meshly_core_client::existing_node_id(args.identity.as_deref());
            let env_token = std::env::var(meshly_core_client::auth::AUTH_TOKEN_ENV)
                .ok()
                .filter(|t| !t.trim().is_empty());
            let stored = if env_token.is_some() {
                None
            } else {
                meshly_core_client::auth::load_auth_file(&path)?
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            let mut source: Option<&str> = None;
            let mut credential_node_id = None;
            let mut user_id = None;
            let mut email = None;
            let mut name = None;
            let mut plan = None;
            let mut scopes = Vec::new();
            let mut expires_at = None;
            let mut expired = false;
            let mut warning: Option<String> = None;

            if let Some(token) = env_token {
                source = Some("env");
                match meshly_core_common::auth::decode_unverified_claims(&token) {
                    Ok(claims) => {
                        credential_node_id = Some(claims.node.clone());
                        user_id = Some(claims.sub.clone());
                        plan = Some(claims.plan.clone());
                        scopes = claims.scopes.clone();
                        expires_at = Some(claims.exp);
                        expired = claims.exp <= now;
                    }
                    Err(e) => {
                        warning = Some(format!(
                            "{} is not a decodable token: {e}",
                            meshly_core_client::auth::AUTH_TOKEN_ENV
                        ));
                    }
                }
            } else if let Some(s) = &stored {
                source = Some("file");
                credential_node_id = Some(s.node_id.clone());
                user_id = s.user_id.clone();
                email = s.email.clone();
                name = s.name.clone();
                plan = s.plan.clone();
                scopes = s.scopes.clone();
                expires_at = s.expires_at;
                if let Ok(claims) = meshly_core_common::auth::decode_unverified_claims(&s.token) {
                    credential_node_id = Some(claims.node.clone());
                    user_id = Some(claims.sub.clone());
                    plan = Some(claims.plan.clone());
                    scopes = claims.scopes.clone();
                    expires_at = Some(claims.exp);
                }
                expired = expires_at.is_some_and(|exp| exp <= now);
            }

            let signed_in = source.is_some();
            if let (Some(local), Some(cred)) = (&local_node, &credential_node_id)
                && local != cred
            {
                warning = Some("stored credential is bound to a different node".into());
            }
            if expired {
                warning = Some("stored token has expired; run 'meshly-core-client login'".into());
            }

            if args.json {
                let out = serde_json::json!({
                    "signed_in": signed_in,
                    "source": source,
                    "node_id": local_node,
                    "credential_node_id": credential_node_id,
                    "user_id": user_id,
                    "email": email,
                    "name": name,
                    "plan": plan,
                    "scopes": scopes,
                    "expires_at": expires_at,
                    "expired": expired,
                    "warning": warning,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                let state = if expired { "yes (expired)" } else { "yes" };
                println!("signed in: {}", if signed_in { state } else { "no" });
                if let Some(source) = source {
                    println!("source: {source}");
                }
                if let Some(user) = &user_id {
                    println!(
                        "user: {}{}",
                        user,
                        email
                            .as_deref()
                            .map(|e| format!(" <{e}>"))
                            .unwrap_or_default()
                    );
                }
                if let Some(plan) = &plan {
                    println!("plan: {plan}");
                }
                if !scopes.is_empty() {
                    println!("scopes: {}", scopes.join(", "));
                }
                if let Some(node) = &credential_node_id {
                    println!("node: {node}");
                }
                if let Some(w) = warning {
                    println!("warning: {w}");
                }
            }
            Ok(())
        }
    }
}
/// Collapse a `JoinHandle` result into the CLI's `Result`.
fn join_engine(joined: std::result::Result<Result<()>, tokio::task::JoinError>) -> Result<()> {
    match joined {
        Ok(inner) => inner,
        Err(e) => Err(anyhow!("engine task failed: {e}")),
    }
}

/// Wait for the first settled control-plane state, dump the runtime
/// snapshot, and return Ok(()) only when the state is `Registered`.
/// Used by `--status`.
async fn status_query(
    cfg: &ClientConfig,
    node_id: &str,
    events: &mut mpsc::Receiver<ClientEvent>,
    timeout_secs: u64,
) -> Result<()> {
    let snapshot = collect_snapshot(events, timeout_secs).await?;
    print_status(cfg, node_id, &snapshot);
    if matches!(snapshot.control.state, ControlState::Registered) {
        Ok(())
    } else {
        Err(anyhow!(
            "control plane did not reach Registered within {}s (state={:?})",
            timeout_secs,
            snapshot.control.state
        ))
    }
}

/// Wait for the first settled control-plane snapshot, or the timeout.
///
/// "Settled" is the aggregate state: every group `Registered`, or at least
/// one `Reconnecting`. Per-group progress is carried in the snapshot itself.
async fn collect_snapshot(
    events: &mut mpsc::Receiver<ClientEvent>,
    timeout_secs: u64,
) -> Result<RuntimeSnapshot> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut snapshot: Option<RuntimeSnapshot> = None;
    loop {
        let settled = snapshot.as_ref().is_some_and(|s| {
            matches!(
                s.control.state,
                ControlState::Registered | ControlState::Reconnecting
            )
        });
        if settled || Instant::now() >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, events.recv()).await {
            Ok(Some(ClientEvent::Status(snap))) => snapshot = Some(snap),
            Ok(Some(ClientEvent::Phase(ClientPhase::EndpointBound { .. }))) => {}
            // The engine died, or the channel closed: print what we have.
            Ok(Some(ClientEvent::Phase(ClientPhase::Stopped))) | Ok(None) | Err(_) => break,
            Ok(Some(ClientEvent::Phase(_))) => {}
        }
    }
    snapshot.ok_or_else(|| anyhow!("engine produced no status before shutdown"))
}

/// `meshly-core-client peers`: list same-group peers and their services.
async fn run_peers(args: PeersArgs) -> Result<()> {
    let cfg = load_client_config_hinted(args.config.as_deref())?;
    let node_id = meshly_core_client::node_id(cfg.common.identity_path.as_deref())?;
    let server_node_id = cfg.server_node_id.clone();
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = meshly_core_client::CancellationToken::new();
    let engine = tokio::spawn(meshly_core_client::run(cfg, cancel.clone(), tx));
    let snapshot = collect_snapshot(&mut rx, args.timeout_secs).await;
    cancel.cancel();
    let stopped = join_engine(engine.await);
    let snapshot = match (snapshot, stopped) {
        (Ok(snapshot), _) => snapshot,
        (Err(err), Err(engine_err)) => {
            return Err(anyhow!("{engine_err:#}").context(format!(
                "engine stopped before a status was available ({err:#})"
            )));
        }
        (Err(err), Ok(())) => return Err(err),
    };

    let groups: Vec<_> = snapshot
        .groups
        .values()
        .filter(|g| args.group.as_deref().is_none_or(|want| want == g.name))
        .map(|g| {
            serde_json::json!({
                "name": g.name,
                "kind": g.kind,
                "scope_key_prefix": g.scope_key_prefix,
                "state": g.control.state,
                "last_error": g.control.last_error,
                "peers": g.peers,
            })
        })
        .collect();
    if groups.is_empty() {
        anyhow::bail!(
            "group {:?} is not joined by this config (joined: {:?})",
            args.group,
            snapshot.groups.keys().collect::<Vec<_>>()
        );
    }
    let out = if args.json {
        serde_json::json!({ "node_id": node_id, "runtime": snapshot })
    } else {
        serde_json::json!({
            "node_id": node_id,
            "server_node_id": server_node_id,
            "groups": groups,
        })
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}

fn print_status(cfg: &ClientConfig, node_id: &str, snapshot: &RuntimeSnapshot) {
    let out = serde_json::json!({
        "node_id": node_id,
        "server_node_id": cfg.server_node_id,
        // Group names only: passwords and derived keys never appear here.
        // Derived from `group_credentials()` so a legacy token config reports
        // its single `default` group instead of an empty list.
        "groups": cfg.group_credentials().iter().map(|c| serde_json::json!({
            "name": c.name(),
            "kind": if c.is_legacy() { "legacy" } else { "derived" },
        })).collect::<Vec<_>>(),
        "expose": cfg.expose.iter().map(|e| serde_json::json!({
            "name": e.name,
            "local_addr": e.local_addr.to_string(),
            "groups": cfg.provider_groups(&e.groups),
            "uuid": e.uuid,
        })).collect::<Vec<_>>(),
        "static": cfg.static_services.iter().map(|s| serde_json::json!({
            "name": s.name,
            "root_dir": s.root_dir.display().to_string(),
            "allow_directory_listing": s.allow_directory_listing,
            "groups": cfg.provider_groups(&s.groups),
            "uuid": s.uuid,
        })).collect::<Vec<_>>(),
        "ssh": cfg.ssh.iter().map(|s| serde_json::json!({
            "name": s.name,
            "local_addr": s.local_addr.to_string(),
            "user": s.user,
            "keepalive_secs": s.keepalive_secs,
            "groups": cfg.provider_groups(&s.groups),
        })).collect::<Vec<_>>(),
        "consume": cfg.consume.iter().map(|c| serde_json::json!({
            "name": c.name,
            "local_bind": c.local_bind.to_string(),
            "group": cfg.consumer_group(c.group.as_deref()),
        })).collect::<Vec<_>>(),
        // `local_bind` is what was *requested*; the port actually bound
        // (which matters when it was 0) lives under
        // `runtime.consumers.<name>.local_addr`.
        "ssh_forward": cfg.ssh_forward.iter().map(|s| serde_json::json!({
            "name": s.name,
            "local_bind": s.local_bind.to_string(),
            "user": s.user,
            "keepalive_secs": s.keepalive_secs,
            "group": cfg.consumer_group(s.group.as_deref()),
        })).collect::<Vec<_>>(),
        "runtime": snapshot,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
}
