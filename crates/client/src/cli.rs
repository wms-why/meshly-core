//! Command-line surface for `meshly-core-client`.
//!
//! In its own module so integration tests can exercise parsing with
//! `Cli::try_parse_from` through the library, without starting an engine.
//! `main.rs` keeps dispatch, tracing, config loading and exit codes.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "meshly-core-client",
    about = "meshly-core client: expose local + consume remote services",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Print the local Iroh NodeID (loads or generates the identity key).
    Id(IdArgs),
    /// Run the client (default if no subcommand is given).
    Run(RunArgs),
    /// Produce or read a pairing QR code for one exposed service.
    Pair(PairArgs),
    /// Print the peers and services discovered in each joined group.
    ///
    /// Reads the state file written by a running client. `--probe` boots the
    /// engine briefly instead; that binds a second endpoint on the same
    /// identity and can temporarily disturb the live client. Passwords and
    /// `data_key`s are never printed.
    Peers(PeersArgs),
    /// Print this client's status: control state, groups and overall health.
    ///
    /// Reads the state file written by a running client (`run`). `--probe`
    /// boots the engine briefly instead; that binds a second endpoint on the
    /// same identity and can temporarily disturb the live client. `--json` is
    /// the machine-readable form.
    Status(StatusArgs),
    /// Sign in to the managed control plane (browser handoff by default).
    Login(LoginArgs),
    /// Remove the stored credential (`auth.json`).
    Logout(LogoutArgs),
    /// Inspect the stored sign-in state.
    Auth(AuthArgs),
    /// Config file helper: write or locate this host's `client.toml`.
    Config(ConfigArgs),
    /// Apply an invite code (`meshly2.` / `meshly1.`) to `client.toml`.
    ///
    /// The code may be inline, a text file, a QR image, or `-` for stdin. One
    /// code can carry the server, the group and the service, so this is the
    /// single command a self-hosted operator hands to a user.
    Import(ImportArgs),
    /// Point this client at a control plane, or accept a changed identity.
    Server(ServerArgs),
    /// Update this binary from the published `meshly-core` release.
    ///
    /// Replaces the running executable in place and keeps the previous one as
    /// `<binary>.bak`. Nothing is restarted: restart the client yourself (or let
    /// its supervisor do it) to pick up the new version.
    #[command(alias = "upgrade")]
    Update(UpdateArgs),
}

#[derive(clap::Args, Debug)]
pub struct PairArgs {
    #[command(subcommand)]
    pub action: PairAction,
}

#[derive(Subcommand, Debug)]
pub enum PairAction {
    /// Emit a pairing QR for one `[[expose]]` / `[[static]]` / `[[ssh]]` service.
    ///
    /// A group-less config emits a direct invite carrying this host's NodeID
    /// (plus any `--addr` / `--relay-url` dial hints); a `[[join]]` config emits
    /// a service invite carrying `group` + `password` (use `--group` when the
    /// config joins more than one group). The payload carries credentials in
    /// clear, so treat the output like a password: anyone who photographs the
    /// QR owns the service until the secret is rotated.
    Show(PairShowArgs),
    /// Read a pairing payload from stdin or from an image file.
    Decode(PairDecodeArgs),
}

#[derive(clap::Args, Debug)]
pub struct PairShowArgs {
    /// Path to the client TOML config holding the service. Defaults to
    /// `client.toml` next to the binary, then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Service name to pair. Defaults to the only published service.
    #[arg(short, long)]
    pub service: Option<String>,
    /// Suggested `local_bind` to embed for the consumer. Must be loopback.
    #[arg(long)]
    pub bind: Option<String>,
    /// Human-readable label embedded in the payload.
    #[arg(long)]
    pub label: Option<String>,
    /// Direct dial hint (`ip:port`) for a group-less provider; repeatable.
    #[arg(long = "addr", value_name = "IP:PORT")]
    pub addr: Vec<SocketAddr>,
    /// Custom relay URL for a group-less direct pairing. Defaults to
    /// `[server].relay_url` when the config names one.
    #[arg(long = "relay-url")]
    pub relay_url: Option<String>,
    /// `[[join]]` group to embed when the config joins more than one group.
    #[arg(long)]
    pub group: Option<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = PairFormat::Svg)]
    pub format: PairFormat,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairFormat {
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
pub struct PairDecodeArgs {
    /// PNG or JPEG image to decode. Omit to read the payload from stdin.
    #[arg(short, long)]
    pub image: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
pub struct PeersArgs {
    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Only show this group (default: every joined group).
    #[arg(long)]
    pub group: Option<String>,

    /// How long to wait for group discovery before printing what we have.
    #[arg(long, default_value_t = 10)]
    pub timeout_secs: u64,

    /// Print the raw `RuntimeSnapshot` instead of just the peer list.
    #[arg(long)]
    pub json: bool,

    /// Boot the engine with this identity instead of reading the state file
    /// of a running client.
    ///
    /// A probe binds a second endpoint on the same identity and can evict the
    /// live client's control session until its next heartbeat. Prefer the
    /// default state-file read.
    #[arg(long)]
    pub probe: bool,
}

#[derive(clap::Args, Debug)]
pub struct RunArgs {
    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Print client status as JSON and exit.
    ///
    /// Deprecated: use `status --json`. The client is started normally
    /// (endpoint bound, registration spawned) and we wait up to
    /// `--status-timeout` seconds for the control plane to reach a settled
    /// state (Registered or Reconnecting) before printing and exiting. Exits 0
    /// on Registered, 1 otherwise.
    #[arg(long)]
    pub status: bool,

    /// How long `--status` waits for the first control-plane state
    /// change before giving up and printing whatever we have.
    #[arg(long, default_value_t = 10)]
    pub status_timeout_secs: u64,
}

#[derive(clap::Args, Debug)]
pub struct StatusArgs {
    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Print the machine-readable JSON document instead of the human block.
    #[arg(long, conflicts_with = "quiet")]
    pub json: bool,

    /// How long to wait for the control plane to settle before reporting.
    #[arg(long, default_value_t = 10)]
    pub timeout_secs: u64,

    /// Only show this group (human output).
    #[arg(long)]
    pub group: Option<String>,

    /// Print only the control summary line.
    #[arg(long)]
    pub quiet: bool,

    /// Boot the engine with this identity and observe it, instead of reading
    /// the state file of a running client.
    ///
    /// A probe binds a second endpoint on the same identity and can evict the
    /// live client's control session until its next heartbeat. Prefer the
    /// default state-file read.
    #[arg(long)]
    pub probe: bool,
}

#[derive(clap::Args, Debug)]
pub struct LoginArgs {
    /// Use this token instead of the browser handoff.
    #[arg(long)]
    pub token: Option<String>,
    /// Web control plane base URL.
    ///
    /// Resolved at startup so `MESHLY_DEFAULT_WEB_URL` (and the build-time
    /// equivalent) move the default too, not just a hardcoded string.
    #[arg(long, default_value_t = meshly_core_common::defaults::default_web_url())]
    pub web_url: String,
    /// Identity key file; defaults to `<config_dir>/meshly/identity.key`.
    #[arg(long)]
    pub identity: Option<PathBuf>,
    /// Credential destination; defaults to `<config_dir>/meshly/auth.json`.
    #[arg(long)]
    pub auth_file: Option<PathBuf>,
    /// Print the URL but do not try to open a browser.
    #[arg(long)]
    pub no_browser: bool,
    /// Browser handoff timeout.
    #[arg(long, default_value_t = 300)]
    pub timeout_secs: u64,
}

#[derive(clap::Args, Debug)]
pub struct LogoutArgs {
    #[arg(long)]
    pub auth_file: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub action: AuthAction,
}

#[derive(clap::Args, Debug)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Subcommand, Debug)]
pub enum ConfigAction {
    /// Write the commented-out config template to the default location.
    ///
    /// Idempotent: an existing file is left alone unless `--force` is given,
    /// so an installer can call this on every upgrade.
    Init(ConfigInitArgs),
    /// Print the config file `run` would use.
    Path,
}

#[derive(clap::Args, Debug)]
pub struct ImportArgs {
    /// The invite code, a file holding one (text or QR image), or `-` for stdin.
    pub source: String,

    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Show what would change and write nothing.
    #[arg(long)]
    pub dry_run: bool,

    /// Do not ask before replacing an existing group or service credential.
    /// Required when stdin is not a terminal.
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Replace a *different* self-hosted control plane instead of refusing.
    ///
    /// An invite that names a different server than the config is refused by
    /// default: silently repointing a client would abandon the services it
    /// already consumes.
    #[arg(long)]
    pub switch_server: bool,

    /// `local_bind` for an imported service. Loopback only.
    ///
    /// Overrides whatever the code suggests; defaults to the code's value, then
    /// `127.0.0.1:0` (kernel-assigned port).
    #[arg(long, value_name = "ADDR")]
    pub bind: Option<String>,
}

#[derive(clap::Args, Debug)]
pub struct ServerArgs {
    #[command(subcommand)]
    pub action: ServerAction,
}

#[derive(Subcommand, Debug)]
pub enum ServerAction {
    /// Set the control plane to a URL and/or a NodeID.
    ///
    /// A URL resolves its identity through discovery (or `--pin`); a NodeID
    /// skips discovery HTTP entirely. Replaces the whole `[server]` block, so
    /// pass the hints again to keep them.
    Set(ServerSetArgs),
    /// Drop `[server]` and the legacy `server_node_id`: back to the official
    /// control plane.
    Reset(ServerResetArgs),
    /// Report the control plane this client would use, and why.
    Status(ServerStatusArgs),
    /// Accept a changed discovery fingerprint.
    ///
    /// Shows the pinned and the offered NodeID, then updates
    /// `server-cache.json`. The engine is fail-closed on a changed identity, so
    /// this is the only way past it; a `[server].node_id` pin still outranks it.
    Trust(ServerTrustArgs),
}

#[derive(clap::Args, Debug)]
pub struct ServerSetArgs {
    /// An `https://` URL, or a NodeID (64 hex or 52-char base32).
    pub target: String,

    /// Hard-pin the identity, instead of trusting discovery.
    #[arg(long, value_name = "NODE_ID")]
    pub pin: Option<String>,

    /// Region preference, for a document offering several servers.
    #[arg(long)]
    pub region: Option<String>,

    /// Direct `ip:port` dial hint. Repeatable; replaces the previous list.
    #[arg(long, value_name = "IP:PORT")]
    pub addr: Vec<std::net::SocketAddr>,

    /// Custom iroh relay URL.
    #[arg(long, value_name = "URL")]
    pub relay: Option<String>,

    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
pub struct ServerResetArgs {
    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
pub struct ServerStatusArgs {
    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Where `server-cache.json` lives; defaults to `<config_dir>/meshly/`.
    #[arg(long, value_name = "PATH")]
    pub cache: Option<PathBuf>,

    /// Print the machine-readable JSON document instead of the human block.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args, Debug)]
pub struct ServerTrustArgs {
    /// Path to TOML config file. Defaults to `client.toml` next to the binary,
    /// then `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Where `server-cache.json` lives; defaults to `<config_dir>/meshly/`.
    #[arg(long, value_name = "PATH")]
    pub cache: Option<PathBuf>,

    /// Do not ask before replacing the pinned fingerprint.
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(clap::Args, Debug)]
pub struct ConfigInitArgs {
    /// Destination file; defaults to `<config_dir>/meshly/client.toml`.
    #[arg(short, long)]
    pub path: Option<PathBuf>,
    /// Overwrite an existing file.
    #[arg(long)]
    pub force: bool,
}

#[derive(Subcommand, Debug)]
pub enum AuthAction {
    /// Print sign-in state (never the raw token).
    Status(AuthStatusArgs),
}

#[derive(clap::Args, Debug)]
pub struct AuthStatusArgs {
    #[arg(long)]
    pub identity: Option<PathBuf>,
    #[arg(long)]
    pub auth_file: Option<PathBuf>,
    /// Machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args, Debug)]
pub struct IdArgs {
    /// Path to identity key file. If omitted, uses `<config_dir>/meshly/identity.key`.
    #[arg(short, long)]
    pub identity: Option<PathBuf>,

    /// Print NodeID in base32 instead of hex.
    #[arg(long)]
    pub base32: bool,

    /// Print only the NodeID without labels (useful for piping).
    #[arg(long)]
    pub quiet: bool,
}

/// `update` flags.
///
/// `self_update` is binary-local plumbing today (it replaces this executable),
/// so this mirrors its argument surface for the shared `Command` enum; the
/// binary converts one into the other before calling `run_update`.
#[derive(clap::Args, Debug)]
pub struct UpdateArgs {
    /// Only report whether an update exists; never download or write.
    ///
    /// Exits 2 when an update is available, 0 when already up to date, 1 on
    /// error — which makes it usable directly in `if`/`||` scripts and in
    /// health checks.
    #[arg(long)]
    pub check: bool,

    /// Install this release tag instead of tracking `latest`.
    #[arg(long, value_name = "TAG")]
    pub version: Option<String>,

    /// Which releases to track when `--version` is not given.
    #[arg(long, value_enum, default_value_t = ChannelChoice::Stable)]
    pub channel: ChannelChoice,

    /// Download and verify, but change nothing on disk.
    #[arg(long)]
    pub dry_run: bool,

    /// Install without asking (required when stdin is not a terminal).
    #[arg(long)]
    pub yes: bool,

    /// Install even when the target is not newer (downgrade / reinstall).
    #[arg(long)]
    pub force: bool,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelChoice {
    Stable,
    Prerelease,
}
