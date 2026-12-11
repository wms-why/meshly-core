//! Command-line surface for `meshly-core-server`.
//!
//! In its own module so integration tests can exercise parsing with
//! `Cli::try_parse_from` through the library, without running the server.
//!
//! `ctl`'s target flags and actions live in [`crate::ctl_args`] and are
//! re-exported here, so this file stays a flat list of top-level verbs.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

pub use crate::ctl_args::{CtlAction, CtlArgs, GroupAction, PolicyAction, RevokeKindArg};

/// The automatic `--version` flag is disabled because `--version <TAG>` is also
/// how `--update` selects a release; the manual flag below does both jobs.
#[derive(Parser, Debug)]
#[command(
    name = "meshly-core-server",
    about = "meshly-core server: control plane + data relay",
    disable_version_flag = true
)]
pub struct Cli {
    /// Path to TOML config file.
    ///
    /// `global = true` so `meshly-core-server license status -c other.toml`
    /// works too; the server path expects it before any subcommand.
    #[arg(short, long, default_value = "server.toml", global = true)]
    pub config: PathBuf,

    /// Deprecated alias for `status --offline`; hidden from help.
    #[arg(long, hide = true)]
    pub status: bool,

    /// Print one JSON object describing the available update, then exit.
    ///
    /// Exits 0 when up to date, 2 when an update is available, 1 on error, so a
    /// dashboard or a cron job can read either the JSON or the exit code.
    #[arg(long)]
    pub check_update: bool,

    /// Update this binary from the published `meshly-core` release.
    ///
    /// The previous binary is kept as `<binary>.bak`. The running process is
    /// never restarted.
    #[arg(long)]
    pub update: bool,

    /// Release tag to check/install (with `--check-update` / `--update`).
    ///
    /// Without a value it prints this binary's version and exits, which is what
    /// `meshly-core-server --version` has always done.
    #[arg(
        long,
        short = 'V',
        value_name = "TAG",
        num_args = 0..=1,
        default_missing_value = ""
    )]
    pub version: Option<String>,

    /// Install without asking (required when stdin is not a terminal).
    #[arg(long)]
    pub yes: bool,

    /// Install even when the target is not newer (downgrade / reinstall).
    #[arg(long)]
    pub force: bool,

    /// Download and verify, but change nothing on disk.
    #[arg(long)]
    pub dry_run: bool,

    /// Offline licence management (`license install`, `license status`).
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Verify/install an offline licence, or print its status.
    License {
        #[command(subcommand)]
        action: LicenseAction,
    },

    /// Talk to a running server's admin control plane.
    Ctl(CtlArgs),

    /// Print server status as JSON: live over the admin plane by default.
    ///
    /// `--offline` prints the resolved config instead (what `--status` always
    /// did). Live reads `GET /admin/v1/snapshot` over `[admin].local_socket`,
    /// which needs no signature; `--url` targets a remote binding and then
    /// needs `--signing-key` + `--server-id`.
    Status(StatusArgs),
}

/// Global target flags for `status`.
///
/// The same five flags `ctl` takes; not flattened from [`CtlArgs`] because that
/// type carries `ctl`'s action subcommand. Resolution is shared in `main`, so
/// both verbs reach the same binding.
#[derive(Args, Debug)]
pub struct StatusArgs {
    /// Print the resolved config (the old `--status`) instead of asking a
    /// running server.
    #[arg(long)]
    pub offline: bool,

    /// One line of JSON instead of the pretty-printed document.
    #[arg(long)]
    pub compact: bool,

    /// Local admin Unix socket (default: `[admin].local_socket`).
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Base URL, e.g. `http://127.0.0.1:9444` or the managed HTTPS binding.
    #[arg(long)]
    pub url: Option<String>,

    /// Ed25519 signing key (64 hex chars, or a file containing it); needed
    /// only for the remote `--url` binding.
    #[arg(long)]
    pub signing_key: Option<String>,

    /// Server NodeID (64 hex) the signature is bound to; paired with
    /// `--signing-key`.
    #[arg(long)]
    pub server_id: Option<String>,

    /// PEM CA certificate for an HTTPS `--url`.
    #[arg(long)]
    pub ca_cert: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum LicenseAction {
    /// Verify and install a licence pair (does not start the server).
    ///
    /// Prints pure JSON on stdout, so `| jq` works.
    Install {
        /// Signed licence payload (JSON).
        payload: PathBuf,

        /// Detached minisign signature; defaults to `<payload>.minisig`.
        #[arg(long, alias = "sig")]
        signature: Option<PathBuf>,

        /// Destination; defaults to `[license].path` or the config dir.
        #[arg(long, alias = "license-path")]
        path: Option<PathBuf>,
    },

    /// Print the installed licence as JSON and exit.
    ///
    /// Exits 0 for `none`/`valid`/`expiring_soon`, 1 for `expired`/`invalid`.
    Status {
        /// Licence file to inspect; defaults to `[license].path` or the
        /// config dir.
        #[arg(long, alias = "license-path")]
        path: Option<PathBuf>,
    },
}
