//! meshly-core-server entry point.

mod audit;
mod control;
mod http;
mod policy;
mod ratelimit;
mod registry;
mod relay;
mod self_update;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use iroh::{Endpoint, endpoint::presets, protocol::Router};
use tracing::info;
use tracing_subscriber::EnvFilter;

use meshly_core_common::alpn::{alpn_control, alpn_data};

/// The automatic `--version` flag is disabled because `--version <TAG>` is also
/// how `--update` selects a release; the manual flag below does both jobs.
#[derive(Parser, Debug)]
#[command(
    name = "meshly-core-server",
    about = "meshly-core server: control plane + data relay",
    disable_version_flag = true
)]
struct Cli {
    /// Path to TOML config file.
    #[arg(short, long, default_value = "server.toml")]
    config: PathBuf,

    /// Print server status as JSON and exit.
    #[arg(long)]
    status: bool,

    /// Print one JSON object describing the available update, then exit.
    ///
    /// Exits 0 when up to date, 2 when an update is available, 1 on error, so a
    /// dashboard or a cron job can read either the JSON or the exit code.
    #[arg(long)]
    check_update: bool,

    /// Update this binary from the published `meshly-core` release.
    ///
    /// The previous binary is kept as `<binary>.bak`. The running process is
    /// never restarted.
    #[arg(long)]
    update: bool,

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
    version: Option<String>,

    /// Install without asking (required when stdin is not a terminal).
    #[arg(long)]
    yes: bool,

    /// Install even when the target is not newer (downgrade / reinstall).
    #[arg(long)]
    force: bool,

    /// Download and verify, but change nothing on disk.
    #[arg(long)]
    dry_run: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    match real_main().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("meshly-core-server: error: {e:#}");
            ExitCode::from(1)
        }
    }
}

async fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();

    // `--version` with no value: print the version, as before. Keeping this
    // first also means it works without a config file.
    if let Some(tag) = cli.version.as_deref()
        && tag.trim().is_empty()
    {
        println!("meshly-core-server {}", env!("CARGO_PKG_VERSION"));
        return Ok(ExitCode::SUCCESS);
    }

    // A tag only makes sense as part of `--update`/`--check-update`; saying so
    // beats silently starting the server with an ignored argument.
    if cli.version.is_some() && !(cli.check_update || cli.update) {
        anyhow::bail!(
            "--version <TAG> only applies with --update or --check-update; \
             run `meshly-core-server --version` (no value) to print the version"
        );
    }

    // Update paths must not require a config file: they are the one thing you
    // want to be able to run on a broken install.
    if cli.check_update || cli.update {
        if cli.check_update && cli.update {
            anyhow::bail!("pass either --check-update or --update, not both");
        }
        let flags = self_update::UpdateFlags {
            version: cli.version.as_deref(),
            yes: cli.yes,
            force: cli.force,
            dry_run: cli.dry_run,
        };
        return if cli.check_update {
            self_update::check_update(flags).await
        } else {
            self_update::run_update(flags).await
        };
    }

    // Load config first so we can configure logging + identity in one place.
    let cfg = meshly_core_common::config::RootConfig::load(&cli.config)
        .with_context(|| format!("load config {}", cli.config.display()))?;
    if !cfg.is_server() {
        anyhow::bail!(
            "config {} defines no [[group]] or [groups] section; refusing to start as server",
            cli.config.display()
        );
    }

    // Logging.
    let log_level = &cfg.common.logging.level;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    // Identity.
    let (secret_key, node_id) = registry::load_identity(cfg.common.identity_path.as_deref())?;

    // Server state.
    // Parse [[relay.rate_override]] rows into (EndpointId, u64) so the
    // registry can serve them with O(1) lookup at tunnel-open time.
    // Anything that failed to parse at validate_server should already
    // have been rejected; we silently skip rows that didn't survive
    // serde round-trip for any reason, to avoid crashing startup.
    let rate_overrides: Vec<(iroh::EndpointId, u64)> = cfg
        .relay
        .as_ref()
        .map(|r| {
            r.rate_overrides
                .iter()
                .filter_map(|o| {
                    meshly_core_common::parse_endpoint_id(&o.node_id)
                        .map(|id| (id, o.bytes_per_sec))
                })
                .collect()
        })
        .unwrap_or_default();
    let groups_policy = cfg.groups_policy.clone().unwrap_or_default();
    let state = registry::ServerState::new(&cfg.groups, &groups_policy, &rate_overrides);

    // P2 policy: local `[policy]` when present, Free standalone otherwise.
    let policy_doc = match cfg.policy.as_ref() {
        Some(local) => local.to_policy().context("resolve [policy]")?,
        None => meshly_core_common::policy::Policy::default_free(),
    };
    info!(
        rev = policy_doc.rev,
        capabilities = ?policy_doc.capabilities.short_names(),
        publish_admission = ?policy_doc.publish_admission,
        "policy loaded"
    );
    let policy = policy::PolicyEngine::from_local(policy_doc);
    let audit = audit::AuditLog::new();
    if groups_policy.allow_adhoc {
        info!(
            max_adhoc_groups = groups_policy.max_adhoc_groups,
            "ad-hoc groups ENABLED (max = 0 means unlimited)"
        );
    }

    // Master switch. When off, the relay handler receives `None` and
    // skips rate-handle allocation entirely; relay tasks byte-bridge
    // both directions as fast as QUIC allows.
    let relay_enabled = cfg.relay.as_ref().map(|r| r.enabled).unwrap_or(false);
    let default_reply_bps = if relay_enabled {
        let default_bps = cfg
            .relay
            .as_ref()
            .map(|r| r.bytes_per_sec)
            .unwrap_or(100 * 1024);
        info!(
            relay_enabled = true,
            default_reply_bps = default_bps,
            relay_overrides = rate_overrides.len(),
            "relay: rate limiting ENABLED"
        );
        Some(ratelimit::new_handle(default_bps))
    } else {
        info!("relay: rate limiting DISABLED at master switch");
        None
    };

    if cli.status {
        print_status(
            &state,
            &node_id,
            cfg.http.as_ref(),
            &policy,
            &audit,
            &cfg.publish,
        );
        return Ok(ExitCode::SUCCESS);
    }

    // Bind endpoint.
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .bind()
        .await
        .context("bind Iroh endpoint")?;

    let control_cfg = control::ControlConfig {
        heartbeat_interval: Duration::from_secs(cfg.heartbeat.interval_secs.max(1)),
        heartbeat_timeout: Duration::from_secs(cfg.heartbeat.timeout_secs.max(1)),
        // Without `[http]` the server has no public ingress, so `Publish` is
        // refused (`None`) and the client logs a warning instead of failing.
        // `validate_server` restricts this to http|https, so mapping it to
        // a `'static` str keeps `ControlConfig` cheap to clone.
        public_scheme: match cfg.http.as_ref().map(|h| h.public_url_scheme()) {
            Some("http") => "http",
            _ => "https",
        },
        public_base_domain: cfg
            .http
            .as_ref()
            .map(|h| h.base_domain.to_ascii_lowercase()),
    };

    let router = Router::builder(endpoint.clone())
        .accept(
            alpn_control(),
            control::ControlHandler {
                state: state.clone(),
                config: control_cfg.clone(),
                policy: policy.clone(),
                audit: audit.clone(),
                publish_allowlist: cfg.publish.clone(),
            },
        )
        .accept(
            alpn_data(),
            relay::RelayHandler {
                endpoint: endpoint.clone(),
                state: state.clone(),
                default_reply_bps,
                policy: policy.clone(),
                audit: audit.clone(),
            },
        )
        .spawn();

    info!(
        node_id = %node_id,
        groups = cfg.groups.len(),
        allow_adhoc = groups_policy.allow_adhoc,
        alpn_control = %String::from_utf8_lossy(&alpn_control()),
        alpn_data = %String::from_utf8_lossy(&alpn_data()),
        "meshly-core-server ready"
    );
    eprintln!("meshly-core-server node id: {node_id}");
    eprintln!("meshly-core-server: ctrl-c to stop");

    // Public HTTP ingress. It lives outside the QUIC Router: visitors are
    // plain TCP (optionally TLS) and the ingress dials providers itself.
    let http_task = match cfg.http.clone() {
        Some(hcfg) => {
            let endpoint = endpoint.clone();
            let state = state.clone();
            let policies = cfg.publish.clone();
            let cancel = tokio_util::sync::CancellationToken::new();
            Some((
                cancel.clone(),
                tokio::spawn(async move {
                    if let Err(e) = http::run(endpoint, state, hcfg, policies, policy, cancel).await
                    {
                        tracing::error!(err = %e, "public HTTP ingress stopped with an error");
                    }
                }),
            ))
        }
        None => None,
    };

    // Heartbeat-timeout sweeper task.
    {
        let state = state.clone();
        let timeout = control_cfg.heartbeat_timeout;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(timeout).await;
                let dropped = state.sweep_expired(timeout);
                if dropped > 0 {
                    tracing::warn!(dropped, "heartbeat sweep dropped expired sessions");
                }
            }
        });
    }

    tokio::signal::ctrl_c().await.ok();
    info!("ctrl-c received; shutting down router");
    if let Some((cancel, task)) = http_task {
        cancel.cancel();
        let _ = task.await;
    }
    router.shutdown().await.ok();
    Ok(ExitCode::SUCCESS)
}

fn print_status(
    state: &registry::ServerState,
    node_id: &str,
    http: Option<&meshly_core_common::config::HttpConfig>,
    policy: &policy::PolicyEngine,
    audit: &audit::AuditLog,
    publish_allowlist: &[meshly_core_common::config::PublishPolicyConfig],
) {
    let out = serde_json::json!({
        "node_id": node_id,
        "session_count": state.session_count(),
        "adhoc_groups": state.adhoc_group_count(),
        "groups": state.groups_snapshot().into_iter()
            .map(|g| serde_json::json!({
                "name": g.display_name,
                "scope_key_prefix": g.scope_key_prefix,
                "kind": g.kind,
                "sessions": g.sessions,
                "services": g.services.into_iter()
                    .map(|(name, provider, kind)| serde_json::json!({
                        "service": name,
                        "provider": meshly_core_common::canonical_node_id(&provider),
                        "kind": kind,
                    }))
                    .collect::<Vec<_>>(),
            }))
            .collect::<Vec<_>>(),
        "services": state.dump_services().into_iter()
            .map(|(g, s, p)| serde_json::json!({
                "group": g,
                "service": s,
                "provider": meshly_core_common::canonical_node_id(&p),
            }))
            .collect::<Vec<_>>(),
        // Public endpoints. `uuid_prefix` is the full uuid here: `--status`
        // is an operator command on the server host, unlike the audit log.
        "published": state.published_snapshot().into_iter()
            .map(|e| serde_json::json!({
                "uuid": e.uuid,
                "service": e.service,
                "group": e.group,
                "provider": meshly_core_common::canonical_node_id(&e.provider_id),
                "url": http.map(|h| format!("{}://{}.{}", h.public_url_scheme(), e.uuid, h.base_domain)),
            }))
            .collect::<Vec<_>>(),
        "public_http": http.map(|h| serde_json::json!({
            "listen": h.listen.to_string(),
            "base_domain": h.base_domain,
            "tls": h.tls_enabled(),
        })),
        "relay_streams": state.relay_rates_snapshot().into_iter()
            .map(|(id, bps)| serde_json::json!({
                "stream_id": id,
                "reply_bytes_per_sec": bps,
            }))
            .collect::<Vec<_>>(),
        "relay_rate_overrides": state.relay_rate_overrides_snapshot().into_iter()
            .map(|(id, bps)| serde_json::json!({
                "consumer": meshly_core_common::canonical_node_id(&id),
                "reply_bytes_per_sec": bps,
            }))
            .collect::<Vec<_>>(),
        // P2: the policy in force, denial counters, and the allowlist
        // migration report. `denials` is a delta-free cumulative snapshot;
        // P4 exposes the event cursor via the admin API.
        "policy": policy.current(),
        "denials": audit.denials_snapshot(),
        // Published endpoints whose uuid is not in `[[publish]]`. Non-empty
        // only matters once `admission = "allowlist"`, where these are the
        // endpoints that will stop resolving; it is the migration aid.
        "unlisted_published_uuids": state.unlisted_published(publish_allowlist).into_iter()
            .map(|e| serde_json::json!({
                "uuid": e.uuid,
                "service": e.service,
                "group": e.group,
                "provider": meshly_core_common::canonical_node_id(&e.provider_id),
            }))
            .collect::<Vec<_>>(),
    });
    let s = serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into());
    println!("{s}");
}
