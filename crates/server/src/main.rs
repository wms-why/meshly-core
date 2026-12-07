//! meshly-core-server entry point.

mod audit;
mod cli;
mod control;
mod http;
mod license;
mod policy;
mod ratelimit;
mod registry;
mod relay;
mod self_update;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use iroh::{Endpoint, endpoint::presets, protocol::Router};
use tracing::info;
use tracing_subscriber::EnvFilter;

use cli::{Cli, Command, LicenseAction};
use meshly_core_common::alpn::{alpn_control, alpn_data};
use meshly_core_common::license::LicenseState;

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

    // Licence commands never need a valid `server.toml`, never generate an
    // identity key, and must keep stdout pure JSON: dispatch them before the
    // tracing subscriber (which writes to stdout) is initialized. They also
    // exit non-zero for `expired`/`invalid` so ops scripts can branch on it.
    if let Some(Command::License { action }) = &cli.command {
        return run_license_command(action, &cli.config);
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
    // P3 licence: loaded before the policy engine so the very first decision
    // already sees the effective (base ⊓ licence) policy. A missing, expired
    // or invalid licence is never fatal: the server runs Free standalone.
    let (license_state, license_path) =
        license::load_at_startup(cfg.license.as_ref(), secret_key.public());
    info!(
        path = %license_path.display(),
        state = license_state.state_name(),
        "license loaded"
    );
    let explicit_caps = cfg
        .policy
        .as_ref()
        .is_some_and(|p| p.capabilities.is_some());
    let policy =
        policy::PolicyEngine::new_with_explicit_caps(policy_doc, license_state, explicit_caps);
    info!(
        mode = ?policy.effective_mode(),
        capabilities = ?policy.current().capabilities.short_names(),
        "effective policy resolved"
    );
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
    // Licence expiry monitor: re-classify periodically so the log and
    // `--status` follow the clock. Decisions already derive the effective
    // policy from the licence state, so this cannot revive an expired licence.
    tokio::spawn(license::monitor_license(
        policy.clone(),
        Duration::from_secs(license::LICENSE_MONITOR_INTERVAL_SECS),
    ));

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

/// Load `server.toml` for a licence command, but never require it.
///
/// A default-named `server.toml` that does not exist is simply "no config":
/// `license status --path ...` must work in a bare directory. An explicitly
/// passed `-c` path is always loaded and its errors are fatal.
fn optional_config(path: &Path) -> Result<Option<meshly_core_common::config::RootConfig>> {
    let is_default = path == Path::new("server.toml");
    if is_default && !path.exists() {
        return Ok(None);
    }
    let cfg = meshly_core_common::config::RootConfig::load(path)
        .with_context(|| format!("load config {}", path.display()))?;
    Ok(Some(cfg))
}

fn run_license_command(action: &LicenseAction, config_path: &Path) -> Result<ExitCode> {
    let cfg = optional_config(config_path)?;
    let configured_path = cfg
        .as_ref()
        .and_then(|c| c.license.as_ref())
        .and_then(|l| l.path.clone());
    let identity_path = cfg.as_ref().and_then(|c| c.common.identity_path.as_deref());

    // Read-only: never create/overwrite an identity key from a licence
    // command. Without one, node-bound licences are verified structurally and
    // the binding check runs the next time the server starts.
    let node = license::load_existing_node_id(identity_path);

    let resolve = |override_path: Option<&PathBuf>| -> Result<PathBuf> {
        override_path
            .cloned()
            .or_else(|| configured_path.clone())
            .or_else(|| meshly_core_common::default_license_path().ok())
            .context("no license path: pass --path or set [license].path")
    };

    match action {
        LicenseAction::Install {
            payload,
            signature,
            path,
        } => {
            let dst = resolve(path.as_ref())?;
            let state = license::install_from_cli(payload, signature.as_deref(), &dst, node)
                .with_context(|| format!("install license from {}", payload.display()))?;
            print_json(&serde_json::json!({
                "installed": dst,
                "license": state.snapshot(),
            }));
            Ok(ExitCode::SUCCESS)
        }
        LicenseAction::Status { path } => {
            let dst = resolve(path.as_ref())?;
            let state = license::load_path(&dst, node);
            let snapshot = state.snapshot();
            let unhealthy = matches!(
                state,
                LicenseState::Expired { .. } | LicenseState::Invalid { .. }
            );
            print_json(&serde_json::json!({
                "path": dst,
                "license": snapshot,
            }));
            Ok(if unhealthy {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

/// Print one JSON document to stdout; stdout carries nothing else on these
/// paths (no tracing subscriber is installed).
fn print_json(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
    );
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
        // P3: licence state, effective mode/plan, and why (when) it lapses.
        "license": policy.license_snapshot(),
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
