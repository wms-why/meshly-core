//! Command-line surface for `meshly-core-server`.
//!
//! Kept in its own module so the tests can `#[path]`-include it and exercise
//! parsing with `Cli::try_parse_from` without running the server.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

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

    /// Print server status as JSON and exit.
    #[arg(long)]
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
