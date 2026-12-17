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
use clap::Parser;
use meshly_core_client::cli::{
    AuthAction, AuthArgs, ChannelChoice, Cli, Command, ConfigAction, ConfigArgs, IdArgs,
    ImportArgs, LoginArgs, LogoutArgs, PairAction, PairArgs, PairDecodeArgs, PairFormat,
    PairShowArgs, PeersArgs, RunArgs, ServerAction, ServerArgs, ServerResetArgs, ServerSetArgs,
    ServerStatusArgs, ServerTrustArgs, StatusArgs,
};
use meshly_core_client::profile::Profile;
use meshly_core_client::{
    ClientEvent, ClientPhase, ControlState, PairingPayload, RuntimeSnapshot, control_plane, decode,
    decode_image, import,
};
use meshly_core_common::config::{ClientConfig, ConfigError, EXIT_CONFIG_INVALID, EXIT_NOT_READY};
use tokio::sync::mpsc;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // clap prints help/version to stdout, usage errors to stderr.
            let _ = e.print();
            return match e.kind() {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {
                    ExitCode::SUCCESS
                }
                // `EX_USAGE` from sysexits.h: a supervisor can tell a bad
                // invocation apart from a runtime failure.
                _ => ExitCode::from(64),
            };
        }
    };
    match dispatch(cli).await {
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
        Command::Import(args) => {
            run_import(args)?;
        }
        Command::Server(args) => {
            run_server(args).await?;
        }
        Command::Peers(args) => {
            run_peers(args).await?;
        }
        Command::Status(args) => {
            return run_status(args).await;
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
            return self_update::run_update(self_update::UpdateArgs {
                check: args.check,
                version: args.version,
                channel: match args.channel {
                    ChannelChoice::Stable => self_update::ChannelChoice::Stable,
                    ChannelChoice::Prerelease => self_update::ChannelChoice::Prerelease,
                },
                dry_run: args.dry_run,
                yes: args.yes,
                force: args.force,
            })
            .await;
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
    // The three provider tables carry the same three facts; pick the one the
    // requested name is declared in, and fail loudly rather than guessing.
    let (svc, sec) = find_published(&cfg, args.service.as_deref())?;

    let payload = if cfg.group_credentials().is_empty() {
        // Group-less config: a direct node-to-node pairing. `srv`/`grp` are
        // replaced by this provider host's own NodeID; the provider's
        // `shared_secret` is mandatory in this mode.
        let provider = meshly_core_client::node_id(cfg.common.identity_path.as_deref())?;
        PairingPayload::new_direct(provider, svc, sec, args.bind, args.label)
            .context("build direct pairing payload")?
    } else {
        // Resolve through the same target logic the engine uses, so a
        // `[server].node_id`, a legacy top-level `server_node_id` and the
        // official default all work. Pairing embeds the *identity*, never a
        // discovered one: a code that changes with DNS would be useless
        // offline.
        let srv = cfg.resolved_server_target().node_id.ok_or_else(|| {
            anyhow!(
                "config names no control-plane NodeID; pairing needs one. Set `[server].node_id` \
                 (or the legacy top-level `server_node_id`) to the value printed by \
                 `meshly-core-server id`"
            )
        })?;
        // Pairing predates `[[join]]`: it embeds one legacy group token plus
        // one explicit service secret. A derived-group service has no
        // `group_token` to embed and may rely on the group data key, so those
        // configs use `--status` / `peers` instead.
        let grp = cfg.group_token.clone().ok_or_else(|| {
            anyhow!(
                "config uses [[join]]; pairing embeds a legacy `group_token`. \
                 Use `meshly-core-client peers` to inspect group membership instead"
            )
        })?;
        PairingPayload::new(srv, grp, svc, sec, args.bind, args.label)
            .context("build pairing payload")?
    };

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
    /// The template could not be written (permissions, read-only path).
    Template(anyhow::Error),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Missing(e) => write!(f, "{e:#}"),
            LoadError::Config(e) => write!(f, "{e}"),
            LoadError::Template(e) => write!(f, "write config template: {e:#}"),
        }
    }
}

/// Resolve the config path (see `meshly_core_client::config`) and load it.
fn load_client_config(explicit: Option<&std::path::Path>) -> Result<ClientConfig, LoadError> {
    load_client_config_with_path(explicit).map(|(cfg, _)| cfg)
}

/// [`load_client_config`] plus the resolved file, which `status` reports.
fn load_client_config_with_path(
    explicit: Option<&std::path::Path>,
) -> Result<(ClientConfig, PathBuf), LoadError> {
    let path = meshly_core_client::config::resolve(explicit).map_err(LoadError::Missing)?;
    let cfg = ClientConfig::load(&path).map_err(LoadError::Config)?;
    Ok((cfg, path))
}

/// Load the client config; with no file present (or a missing explicit path),
/// write the shipped template there first and start with it.
///
/// The template is a valid empty config: startup only needs a reachable
/// control plane, so a freshly written template runs immediately.
fn load_or_init_client_config(
    explicit: Option<&std::path::Path>,
) -> Result<(ClientConfig, PathBuf), LoadError> {
    match load_client_config_with_path(explicit) {
        Ok(loaded) => Ok(loaded),
        Err(LoadError::Missing(_)) => {
            let path = match explicit {
                Some(p) => p.to_path_buf(),
                None => meshly_core_client::config::default_path().ok_or_else(|| {
                    LoadError::Missing(anyhow!("could not determine the user config directory"))
                })?,
            };
            write_template_and_load(&path)
        }
        Err(LoadError::Config(ConfigError::Io { path, source }))
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            write_template_and_load(&path)
        }
        Err(other) => Err(other),
    }
}

fn write_template_and_load(path: &std::path::Path) -> Result<(ClientConfig, PathBuf), LoadError> {
    meshly_core_client::config::write_template(path, false).map_err(LoadError::Template)?;
    let cfg = ClientConfig::load(path).map_err(LoadError::Config)?;
    Ok((cfg, path.to_path_buf()))
}

/// Print the configuration error and return the non-retryable code.
fn config_invalid(e: &LoadError) -> ExitCode {
    eprintln!("{}: invalid config: {e}", command_name());
    ExitCode::from(EXIT_CONFIG_INVALID)
}

/// Map an engine startup failure: invalid config is non-retryable (79),
/// unreachable control plane or endpoint bind failure is transient (78),
/// anything else is a runtime failure (1).
fn engine_exit_code(e: &anyhow::Error) -> ExitCode {
    if meshly_core_client::is_config_invalid(e) {
        eprintln!("{}: invalid config: {e:#}", command_name());
        ExitCode::from(EXIT_CONFIG_INVALID)
    } else if meshly_core_client::is_server_unreachable(e) {
        eprintln!("{}: {e:#}", command_name());
        eprintln!(
            "{}: server unreachable (exit {EXIT_NOT_READY}); a supervisor retries",
            command_name()
        );
        ExitCode::from(EXIT_NOT_READY)
    } else if meshly_core_client::is_startup_not_ready(e) {
        eprintln!("{}: {e:#}", command_name());
        eprintln!(
            "{}: startup not ready (exit {EXIT_NOT_READY}); a supervisor retries",
            command_name()
        );
        ExitCode::from(EXIT_NOT_READY)
    } else {
        eprintln!("{}: error: {e:#}", command_name());
        ExitCode::from(1)
    }
}

/// Install the tracing subscriber for the config's log level.
///
/// Diagnostics go to stderr so stdout stays a data channel: `status --json`
/// (and the deprecated `run --status`) must be parseable on their own.
fn init_tracing(cfg: &ClientConfig) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&cfg.common.logging.level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}

/// Managed auth: env token wins, else the saved file.
///
/// Missing auth is never fatal: direct P2P mesh keeps working; only managed
/// relay/publish are gated.
fn resolve_auth() -> Result<meshly_core_client::AuthCredential> {
    let token = std::env::var(meshly_core_client::auth::AUTH_TOKEN_ENV);
    if let Ok(token) = token
        && !token.trim().is_empty()
    {
        return Ok(meshly_core_client::AuthCredential::Bearer(token));
    }
    Ok(meshly_core_client::AuthCredential::File(
        meshly_core_client::default_auth_path()?,
    ))
}

/// [`load_client_config`] for the commands that need a usable config
/// (`pair show`, `peers`).
fn load_client_config_hinted(explicit: Option<&std::path::Path>) -> Result<ClientConfig> {
    load_client_config(explicit).map_err(|e| anyhow!("{e}"))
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
                println!(
                    "run: {} run (uncomment the sections you need first)",
                    command_name()
                );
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

/// `meshly-core-client import <code|file|->`.
///
/// The codec, the merge rules, the confirmations and the redaction all live in
/// the library ([`meshly_core_client::import`]); this only maps flags.
fn run_import(args: ImportArgs) -> Result<()> {
    let mut profile = Profile::open(args.config.as_deref())?;
    let outcome = import::run(
        &mut profile,
        &import::ImportOptions {
            source: args.source,
            bind: args.bind,
            dry_run: args.dry_run,
            yes: args.yes,
            switch_server: args.switch_server,
        },
    )?;
    print!("{}", outcome.render());
    Ok(())
}

/// `meshly-core-client server {set,reset,status,trust}`.
///
/// One family for one decision: which control plane this client dials, and
/// whether a changed identity is acceptable. `trust` is the only verb that
/// touches the network.
async fn run_server(args: ServerArgs) -> Result<()> {
    match args.action {
        ServerAction::Set(args) => run_server_set(args),
        ServerAction::Reset(args) => run_server_reset(args),
        ServerAction::Status(args) => run_server_status(args),
        ServerAction::Trust(args) => run_server_trust(args).await,
    }
}

fn run_server_set(args: ServerSetArgs) -> Result<()> {
    let mut profile = Profile::open(args.config.as_deref())?;
    let changes = control_plane::set(
        &mut profile,
        &control_plane::SetOptions {
            target: args.target,
            pin: args.pin,
            region: args.region,
            addrs: args.addr,
            relay: args.relay,
        },
    )?;
    println!("wrote {}", profile.path().display());
    for line in changes {
        println!("  {line}");
    }
    println!("next: run `{} run` to connect", command_name());
    Ok(())
}

fn run_server_reset(args: ServerResetArgs) -> Result<()> {
    let mut profile = Profile::open(args.config.as_deref())?;
    let changes = control_plane::reset(&mut profile)?;
    for line in changes {
        println!("{line}");
    }
    println!("config: {}", profile.path().display());
    Ok(())
}

fn run_server_status(args: ServerStatusArgs) -> Result<()> {
    let profile = Profile::open(args.config.as_deref())?;
    let status = control_plane::status(
        &profile,
        &control_plane::StatusOptions {
            cache_path: args.cache,
        },
    )?;
    if args.json {
        // stdout is the data channel: `status --json` must parse on its own.
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        print!("{}", status.render());
    }
    Ok(())
}

async fn run_server_trust(args: ServerTrustArgs) -> Result<()> {
    let profile = Profile::open(args.config.as_deref())?;
    let report = control_plane::trust(
        &profile,
        &control_plane::TrustOptions {
            cache_path: args.cache,
            yes: args.yes,
        },
    )
    .await?;
    print!("{}", report.render());
    Ok(())
}

async fn run_client(cli: RunArgs) -> Result<ExitCode> {
    let (cfg, config_path) = match load_or_init_client_config(cli.config.as_deref()) {
        Ok(loaded) => loaded,
        Err(e) => return Ok(config_invalid(&e)),
    };

    init_tracing(&cfg);

    // Print the NodeID before the engine binds. The engine reads the same
    // identity file again when it starts; this call is what persists a freshly
    // generated key, so both reads see the same identity.
    let node_id = meshly_core_client::node_id(cfg.common.identity_path.as_deref())?;

    let auth = resolve_auth()?;
    if auth.resolve().is_none() {
        eprintln!(
            "not signed in: direct P2P mesh works; managed relay requires '{} login'",
            command_name()
        );
    }

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = meshly_core_client::CancellationToken::new();
    let mut engine = tokio::spawn(meshly_core_client::run_with_auth_and_config_path(
        cfg.clone(),
        Some(config_path.clone()),
        auth,
        cancel.clone(),
        tx,
    ));

    eprintln!("meshly-core-client node id: {}", node_id);
    eprintln!("{}: ctrl-c to stop", command_name());

    if cli.status {
        eprintln!("--status is deprecated; use `meshly-core-client status --json`");
        let started = Instant::now();
        let outcome = status_query(
            &cfg,
            &node_id,
            &config_path,
            &mut rx,
            cli.status_timeout_secs,
            started,
        )
        .await;
        cancel.cancel();
        let stopped = join_engine(engine.await);
        // A startup failure explains why no status ever arrived; report it
        // rather than the vaguer "no status" error.
        if let (Err(status_err), Err(engine_err)) = (&outcome, &stopped) {
            if meshly_core_client::is_server_unreachable(engine_err)
                || meshly_core_client::is_startup_not_ready(engine_err)
                || meshly_core_client::is_config_invalid(engine_err)
            {
                return Ok(engine_exit_code(engine_err));
            }
            return Err(anyhow!("{engine_err:#}").context(format!(
                "engine stopped before a status was available ({status_err:#})"
            )));
        }
        return outcome;
    }

    tokio::select! {
        res = &mut engine => {
            // The engine only returns early on a startup error or shutdown.
            return Ok(match join_engine(res) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => engine_exit_code(&e),
            });
        }
        _ = tokio::signal::ctrl_c() => {
            info!("ctrl-c received; shutting down");
        }
    }

    cancel.cancel();
    Ok(match join_engine(engine.await) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => engine_exit_code(&e),
    })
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

/// Wait for the first settled control-plane state, print the JSON status
/// document, and map the state to an exit code.
///
/// Shared by `status --json` and the deprecated `run --status`.
async fn status_query(
    cfg: &ClientConfig,
    node_id: &str,
    config_path: &Path,
    events: &mut mpsc::Receiver<ClientEvent>,
    timeout_secs: u64,
    started: Instant,
) -> Result<ExitCode> {
    let snapshot = collect_snapshot(events, timeout_secs).await?;
    let uptime_ms = started.elapsed().as_millis() as u64;
    Ok(meshly_core_client::status::print_status(
        cfg,
        node_id,
        config_path,
        &snapshot,
        uptime_ms,
    ))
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
            !s.control_plane_required
                || matches!(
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
            Ok(Some(ClientEvent::ConfigEditResult(_))) => {}
            // The engine died, or the channel closed: print what we have.
            Ok(Some(ClientEvent::Phase(ClientPhase::Stopped))) | Ok(None) | Err(_) => break,
            Ok(Some(ClientEvent::Phase(_))) => {}
        }
    }
    snapshot.ok_or_else(|| anyhow!("engine produced no status before shutdown"))
}

/// `meshly-core-client status`: read the running client's state file (or boot
/// a probe with `--probe`), render the status document, and pick the exit code.
///
/// Degradation is never an `Err` here: the document is a valid observation, so
/// it is printed and the code returned directly.
async fn run_status(args: StatusArgs) -> Result<ExitCode> {
    let (cfg, config_path) = match load_or_init_client_config(args.config.as_deref()) {
        Ok(loaded) => loaded,
        Err(e) => return Ok(config_invalid(&e)),
    };

    // Default: observe the live client through its state file. Booting a
    // second endpoint on the same identity can evict the live session (R-1),
    // so that is opt-in through `--probe`.
    if !args.probe {
        let state_path =
            meshly_core_client::status::state_file_path(cfg.common.identity_path.as_deref())?;
        let state = meshly_core_client::status::read_state(&state_path)?;
        if args.json {
            return Ok(meshly_core_client::status::print_state_status(
                &cfg,
                &state,
                &config_path,
            ));
        }
        let state_config_path = state
            .config_path
            .as_deref()
            .map(Path::new)
            .unwrap_or(config_path.as_path());
        meshly_core_client::status::print_status_human(
            &cfg,
            &state.node_id,
            &state.version,
            state_config_path,
            &state.runtime,
            args.group.as_deref(),
            args.quiet,
        )?;
        return Ok(meshly_core_client::status::exit_code(&state.runtime));
    }

    init_tracing(&cfg);
    let node_id = meshly_core_client::node_id(cfg.common.identity_path.as_deref())?;

    let started = Instant::now();
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = meshly_core_client::CancellationToken::new();
    let engine = tokio::spawn(meshly_core_client::run_with_auth_and_config_path(
        cfg.clone(),
        Some(config_path.clone()),
        resolve_auth()?,
        cancel.clone(),
        tx,
    ));
    let snapshot = collect_snapshot(&mut rx, args.timeout_secs).await;
    cancel.cancel();
    let stopped = join_engine(engine.await);
    let snapshot = match (snapshot, stopped) {
        (Ok(snapshot), _) => snapshot,
        (Err(err), Err(engine_err)) => {
            if meshly_core_client::is_server_unreachable(&engine_err)
                || meshly_core_client::is_startup_not_ready(&engine_err)
                || meshly_core_client::is_config_invalid(&engine_err)
            {
                return Ok(engine_exit_code(&engine_err));
            }
            return Err(anyhow!("{engine_err:#}").context(format!(
                "engine stopped before a status was available ({err:#})"
            )));
        }
        (Err(err), Ok(())) => return Err(err),
    };

    let uptime_ms = started.elapsed().as_millis() as u64;
    if args.json {
        return Ok(meshly_core_client::status::print_status(
            &cfg,
            &node_id,
            &config_path,
            &snapshot,
            uptime_ms,
        ));
    }
    meshly_core_client::status::print_status_human(
        &cfg,
        &node_id,
        env!("CARGO_PKG_VERSION"),
        &config_path,
        &snapshot,
        args.group.as_deref(),
        args.quiet,
    )?;
    Ok(meshly_core_client::status::exit_code(&snapshot))
}

/// `meshly-core-client peers`: list same-group peers and their services.
///
/// Reads the running client's state file by default; `--probe` boots an engine
/// instead (and can disturb the live client, see R-1).
async fn run_peers(args: PeersArgs) -> Result<()> {
    let cfg = load_client_config_hinted(args.config.as_deref())?;
    // The config's *declared* target: `peers` reports what this process was
    // configured to dial (the live resolution is in `snapshot.control_plane`).
    let server_node_id = cfg.resolved_server_target().node_id;

    let (node_id, snapshot) = if args.probe {
        let node_id = meshly_core_client::node_id(cfg.common.identity_path.as_deref())?;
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
        (node_id, snapshot)
    } else {
        let state_path =
            meshly_core_client::status::state_file_path(cfg.common.identity_path.as_deref())?;
        let state = meshly_core_client::status::read_state(&state_path)?;
        (state.node_id, state.runtime)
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
            "control_plane": snapshot.control_plane,
            "groups": groups,
        })
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}
