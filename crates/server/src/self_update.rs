//! `meshly-core-server --update` / `--check-update`.
//!
//! Shares the engine in [`meshly_core_update`] with the client, and the
//! same safety rules: nothing is installed without `--yes` (or an interactive
//! confirmation), and the running process is never restarted or re-executed —
//! a server is normally owned by systemd/dsh, which decides when it comes back.

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};

use meshly_core_update as update;
use meshly_core_update::{Binary, Channel, InstallReport, UpdateOptions, UpdatePlan};

/// Version of the binary making the request.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Flags shared by `--check-update` and `--update`.
pub struct UpdateFlags<'a> {
    pub version: Option<&'a str>,
    pub yes: bool,
    pub force: bool,
    pub dry_run: bool,
}

impl UpdateFlags<'_> {
    fn options(&self) -> UpdateOptions {
        UpdateOptions {
            base_url: None,
            version: self.version.map(|v| v.to_string()),
            channel: Channel::Stable,
            dry_run: self.dry_run,
            force: self.force,
        }
    }
}

/// `--check-update`: print one JSON object, exit 2 if an update is available.
///
/// The JSON shape is a contract for dashboards and the desktop app; the exit
/// code is a contract for shell scripts (`if meshly-core-server --check-update`).
pub async fn check_update(flags: UpdateFlags<'_>) -> Result<ExitCode> {
    let plan = update::check(&flags.options(), Binary::Server, CURRENT_VERSION)
        .await
        .context("resolve the latest meshly-core-server release")?;
    let update_available = !plan.already_up_to_date;
    println!(
        "{}",
        serde_json::json!({
            "current": plan.current,
            "latest": plan.target_tag,
            "updateAvailable": update_available,
        })
    );
    Ok(if update_available {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

/// `--update`: same engine and the same confirm rules as the client.
pub async fn run_update(flags: UpdateFlags<'_>) -> Result<ExitCode> {
    let opts = flags.options();
    let plan = update::check(&opts, Binary::Server, CURRENT_VERSION)
        .await
        .context("resolve the latest meshly-core-server release")?;

    println!("current:  v{}", plan.current);
    println!(
        "target:   {} (meshly-core-server v{})",
        plan.target_tag, plan.target_version
    );
    println!("base url: {}", plan.base_url);
    println!("asset:    {}", plan.asset);

    if plan.already_up_to_date {
        println!(
            "already up to date (running v{}, latest {}); pass --force to reinstall",
            plan.current, plan.target_tag
        );
        return Ok(ExitCode::SUCCESS);
    }

    confirm(&plan, &flags)?;

    // Flush so the plan is visible before the prompt (or an error) on stderr.
    let _ = std::io::stdout().flush();

    let target = update::current_exe_path().context("locate the running binary")?;
    let mut drew_progress = false;
    let mut last_percent = u64::MAX;
    let installed = {
        let mut tick = |done: u64, total: u64| {
            if total == 0 {
                return;
            }
            let percent = done.saturating_mul(100) / total;
            if percent == last_percent {
                return;
            }
            last_percent = percent;
            drew_progress = true;
            eprint!(
                "\r  downloading {percent}% ({}/{})",
                update::format_megabytes(done),
                update::format_megabytes(total)
            );
            let _ = std::io::stderr().flush();
        };
        update::download_and_install(&plan, &target, &mut tick).await
    };
    if drew_progress {
        eprintln!();
    }
    let report = installed.context("install the update")?;

    print_report(&report);
    Ok(ExitCode::SUCCESS)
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
        "restart the service (e.g. systemctl restart meshly-core-server) to pick up \
         the new version; the running process still has the old binary"
    );
}

/// Refuse to install without consent. A non-TTY stdin is not consent.
fn confirm(plan: &UpdatePlan, flags: &UpdateFlags<'_>) -> Result<()> {
    if flags.yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "refusing to install {} without confirmation: stdin is not a terminal. \
             Re-run with --yes to confirm non-interactively",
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
