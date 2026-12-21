//! `meshly-core-client update` — the CLI half of [`meshly_core_update`].
//!
//! All the mechanics (release resolution, verification, atomic replacement) live
//! in the common crate; this module only decides *whether* to install and
//! reports what happened. It never restarts the process: the desktop app and the
//! DSH plugin own the lifetime of this binary, and a self-restart would race
//! their supervisor.

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};

use meshly_core_update as update;
use meshly_core_update::{Binary, Channel, InstallReport, UpdateOptions, UpdatePlan};

/// Version of the binary making the request. Embedded at compile time, so it
/// always describes the code that is actually running.
pub(crate) const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(clap::Args, Debug)]
pub(crate) struct UpdateArgs {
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
pub(crate) enum ChannelChoice {
    Stable,
    Prerelease,
}

impl From<ChannelChoice> for Channel {
    fn from(c: ChannelChoice) -> Self {
        match c {
            ChannelChoice::Stable => Channel::Stable,
            ChannelChoice::Prerelease => Channel::Prerelease,
        }
    }
}

impl UpdateArgs {
    fn options(&self) -> UpdateOptions {
        UpdateOptions {
            base_url: None,
            version: self.version.clone(),
            channel: self.channel.into(),
            dry_run: self.dry_run,
            force: self.force,
        }
    }
}

/// `meshly-core-client update [--check] [--version TAG] [--channel ...]`.
pub(crate) async fn run_update(args: UpdateArgs) -> Result<ExitCode> {
    let opts = args.options();
    let plan = update::check(&opts, Binary::Client, CURRENT_VERSION)
        .await
        .context("resolve the latest meshly-core-client release")?;

    if args.check {
        // The exact two-line contract below is what scripts and the desktop app
        // parse; keep the wording stable.
        println!("current v{}, latest {}", plan.current, plan.target_tag);
        return Ok(if plan.already_up_to_date {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(2)
        });
    }

    print_plan(&plan);

    if plan.already_up_to_date {
        println!(
            "already up to date (running v{}, latest {}); pass --force to reinstall",
            plan.current, plan.target_tag
        );
        return Ok(ExitCode::SUCCESS);
    }

    confirm(&plan, &args)?;

    let target = update::current_exe_path().context("locate the running binary")?;
    let mut progress = Progress::new();
    let installed = {
        let mut tick = |done: u64, total: u64| progress.report(done, total);
        update::download_and_install(&plan, &target, &mut tick).await
    };
    // Close the progress line before any error text can land on it.
    progress.finish();
    let report = installed.context("install the update")?;

    print_report(&report);
    Ok(ExitCode::SUCCESS)
}

fn print_plan(plan: &UpdatePlan) {
    println!("current:  v{}", plan.current);
    println!(
        "target:   {} (meshly-core-client v{})",
        plan.target_tag, plan.target_version
    );
    println!("base url: {}", plan.base_url);
    println!("asset:    {}", plan.asset);
    // Flush so the plan is visible before the prompt (or an error) on stderr.
    let _ = std::io::stdout().flush();
}

fn print_report(report: &InstallReport) {
    println!("checksum:  verified (sha256 {})", report.sha256);
    if report.signature_verified {
        println!("signature: verified (minisign)");
    } else {
        println!(
            "signature: NOT VERIFIED — no minisign public key configured, \
             integrity-only verification"
        );
    }
    if report.dry_run {
        println!("dry run:   nothing was written");
        println!("would install: {}", report.installed_path.display());
        return;
    }
    println!("installed: {}", report.installed_path.display());
    match &report.backup_path {
        Some(path) => println!(
            "backup:    {} (rollback with `cp <backup> <installed>`)",
            path.display()
        ),
        None => println!("backup:    none (no previous binary, or Windows)"),
    }
    println!(
        "restart the process to pick up the new version \
         (the running process still has the old binary)"
    );
}

/// Ask before replacing the binary, and refuse to install silently.
///
/// A piped stdin is not consent: `curl … | sh`-style automation passes `--yes`,
/// and anything else that happens to have no TTY gets told to.
fn confirm(plan: &UpdatePlan, args: &UpdateArgs) -> Result<()> {
    if args.yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "refusing to install {} into a running process without confirmation: \
             stdin is not a terminal. Re-run with --yes to confirm non-interactively",
            plan.target_tag
        );
    }
    print!(
        "replace v{} with {} now? [y/N] ",
        plan.current, plan.target_tag
    );
    std::io::stdout().flush().context("flush prompt")?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("read confirmation from stdin")?;
    let answer = answer.trim().to_ascii_lowercase();
    if answer != "y" && answer != "yes" {
        bail!("aborted by user");
    }
    Ok(())
}

/// Throttled download progress on stderr, so stdout stays parseable by scripts.
struct Progress {
    /// Last reported percentage, or whole MiB when the size is unknown.
    last: u64,
    drew_anything: bool,
}

impl Progress {
    fn new() -> Self {
        Self {
            last: u64::MAX,
            drew_anything: false,
        }
    }

    fn report(&mut self, done: u64, total: u64) {
        let (step, text) = if total == 0 {
            // No Content-Length: report by whole megabyte.
            let mib = done / (1024 * 1024);
            (
                mib,
                format!("downloaded {}", update::format_megabytes(mib * 1024 * 1024)),
            )
        } else {
            // `checked_div` rather than a `/` guarded by `total != 0` above:
            // clippy cannot see through the tuple-returning `if`.
            let percent = done.saturating_mul(100).checked_div(total).unwrap_or(0);
            (
                percent,
                format!(
                    "downloading {percent}% ({}/{})",
                    update::format_megabytes(done),
                    update::format_megabytes(total)
                ),
            )
        };
        if step == self.last || (total == 0 && done != 0 && step == 0) {
            return;
        }
        self.last = step;
        eprint!("\r  {text}");
        let _ = std::io::stderr().flush();
        self.drew_anything = true;
    }

    /// Close the progress line, if one was ever opened.
    fn finish(&mut self) {
        if self.drew_anything {
            eprintln!();
        }
    }
}
