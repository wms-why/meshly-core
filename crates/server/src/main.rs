//! meshly-core-server entry point.

use meshly_core_server::{
    admin, audit, cli, control, ctl, http, license, policy, pool, registry, relay, self_update,
    status, store,
};

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use iroh::{Endpoint, endpoint::presets, protocol::Router};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use meshly_core_server::cli::{Cli, Command, CtlAction, GroupAction, LicenseAction, PolicyAction};
use meshly_core_common::alpn::{alpn_control, alpn_data};
use meshly_core_common::license::{LicenseState, ServerMode};
use meshly_core_common::policy::Capability;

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
    // `ctl` is likewise pure JSON on stdout and must not require a server
    // config or a tracing subscriber.
    if let Some(Command::Ctl(args)) = &cli.command {
        return run_ctl(args, &cli.config).await;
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
    // Kept separately: `secret_key` moves into the endpoint builder below.
    let server_endpoint_id = secret_key.public();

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

    // Local policy: `[policy]` when present, Free standalone otherwise.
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
    // Offline licence: loaded before the policy engine so the very first decision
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
    policy.set_publish_allowlist(cfg.publish.clone());

    // Managed auth: resolve `[auth]` once. `mode = "off"` (the default) keeps
    // the unauthenticated behaviour, but a configured key still lets Gate 1
    // report `authenticated` for an optional token.
    if let Some(auth) = &cfg.auth {
        let verifying_key = match auth.public_key.as_ref() {
            Some(hex) => Some(
                meshly_core_common::admin::parse_verifying_key_hex(hex)
                    .context("[auth].public_key")?,
            ),
            None => None,
        };
        policy.set_auth_config(policy::ServerAuthConfig {
            mode: auth.mode,
            verifying_key,
            issuer: auth.issuer().to_string(),
            clock_skew_secs: auth.clock_skew(),
        });
        info!(
            mode = ?auth.mode,
            issuer = %auth.issuer(),
            "entitlement auth policy resolved"
        );
    }

    // Remote bundle: restore the last applied one before anything can connect.
    // No TTL
    // and no expiry: the file is authoritative until a newer `rev` arrives.
    // Local admin and the persisted bundle are on by default (Free capability
    // `admin`), even without an `[admin]` section. An explicit section must
    // resolve cleanly; a default one may not (containers without `$HOME`), in
    // which case we log and run without local admin rather than refusing to
    // start.
    let admin_listeners = if let Some(admin_cfg) = cfg.admin.as_ref() {
        let listeners = admin::AdminListeners::resolve(admin_cfg).context("resolve [admin]")?;
        if listeners.remote.is_some()
            && !(policy.effective_mode() == ServerMode::Managed
                && policy.current().allows(Capability::AdminRemote))
        {
            anyhow::bail!(
                "[admin].listen is managed-only: the active license must be \
                 mode = \"managed\" and grant meshly.core.admin-remote"
            );
        }
        Some(listeners)
    } else {
        match admin::AdminListeners::resolve(&meshly_core_common::config::AdminConfig::default()) {
            Ok(listeners) => Some(listeners),
            Err(e) => {
                warn!(err = %e, "no default admin state directory; local admin disabled");
                None
            }
        }
    };
    let policy_store = admin_listeners
        .as_ref()
        .map(|l| Arc::new(store::PolicyStore::new(&l.state_dir)));
    if let Some(store) = &policy_store {
        match store.load() {
            Ok(Some(bundle)) => {
                store::apply_bundle(&state, &policy, &bundle)
                    .map_err(anyhow::Error::msg)
                    .context("apply persisted policy bundle")?;
                info!(
                    rev = bundle.policy.rev,
                    path = %store.path().display(),
                    "managed policy bundle restored from disk"
                );
            }
            Ok(None) => info!(path = %store.path().display(), "no persisted policy bundle"),
            Err(e) => warn!(err = %e, "could not load persisted policy bundle"),
        }
    }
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
        Some(meshly_core_common::tunnel::new_handle(default_bps))
    } else {
        info!("relay: rate limiting DISABLED at master switch");
        None
    };

    if cli.status {
        let out = status::build(&state, &node_id, cfg.http.as_ref(), &policy, &audit);
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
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

    // One server → provider pool, shared by the relay and the public HTTP
    // ingress. Attaching it to the registry is what makes session drop, kick,
    // revocation and heartbeat expiry evict a provider's cached connections.
    let conn_pool = Arc::new(pool::ProviderConnPool::new(endpoint.clone()));
    state.set_conn_pool(conn_pool.clone());
    let conn_pool_sweeper = conn_pool.spawn_sweeper();

    let router = Router::builder(endpoint.clone())
        .accept(
            alpn_control(),
            control::ControlHandler {
                state: state.clone(),
                config: control_cfg.clone(),
                policy: policy.clone(),
                audit: audit.clone(),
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
                pool: conn_pool.clone(),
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

    // Admin control plane (local socket / loopback + managed remote).
    let admin_cancel = tokio_util::sync::CancellationToken::new();
    let admin_tasks = match (&admin_listeners, &policy_store) {
        (Some(listeners), Some(store)) => {
            let server = admin::AdminServer::new(
                server_endpoint_id,
                state.clone(),
                policy.clone(),
                audit.clone(),
                store.clone(),
                cfg.http.clone(),
                listeners.trusted_proxies.clone(),
                listeners.public_key,
            );
            admin::spawn_all(server, listeners, admin_cancel.clone())
        }
        _ => Vec::new(),
    };

    let http_task = match cfg.http.clone() {
        Some(hcfg) => {
            let state = state.clone();
            let pool = conn_pool.clone();
            let policies = cfg.publish.clone();
            let cancel = tokio_util::sync::CancellationToken::new();
            Some((
                cancel.clone(),
                tokio::spawn(async move {
                    if let Err(e) = http::run(state, pool, hcfg, policies, policy, cancel).await {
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
    admin_cancel.cancel();
    for task in admin_tasks {
        let _ = task.await;
    }
    if let Some((cancel, task)) = http_task {
        cancel.cancel();
        let _ = task.await;
    }
    conn_pool_sweeper.abort();
    router.shutdown().await.ok();
    Ok(ExitCode::SUCCESS)
}

/// Load `server.toml` for a licence command, but never require it.
///
/// A default-named `server.toml` that does not exist is simply "no config":
/// `license status --path ...` must work in a bare directory. An explicitly
/// passed `-c` path is always loaded and its errors are fatal.
async fn run_ctl(args: &cli::CtlArgs, config_path: &Path) -> Result<ExitCode> {
    let cfg = optional_config(config_path)?;
    let admin = cfg.as_ref().and_then(|c| c.admin.clone());
    let socket = args
        .socket
        .clone()
        .or_else(|| admin.as_ref().and_then(|a| a.local_socket()))
        // No config at all: the default local socket still exists when the
        // server runs with default admin settings.
        .or_else(|| meshly_core_common::config::AdminConfig::default().local_socket());
    let target = ctl::CtlTarget {
        socket,
        url: args.url.clone(),
        signing_key: args.signing_key.clone(),
        server_id: args.server_id.clone(),
        ca_cert: args.ca_cert.clone(),
    };

    let (method, path, body): (&str, String, Option<Vec<u8>>) = match &args.action {
        CtlAction::Snapshot => ("GET", "/admin/v1/snapshot".into(), None),
        CtlAction::Audit { since } => (
            "GET",
            format!("/admin/v1/audit?since={}", since.unwrap_or(0)),
            None,
        ),
        CtlAction::Policy {
            action: PolicyAction::Apply { file },
        } => (
            "POST",
            "/admin/v1/policy".into(),
            Some(ctl::policy_body(file)?),
        ),
        CtlAction::Group {
            action: GroupAction::Add { scope_key, name },
        } => (
            "POST",
            "/admin/v1/groups".into(),
            Some(ctl::group_body(scope_key, name)),
        ),
        CtlAction::Group {
            action:
                GroupAction::Delete {
                    scope_key,
                    revoke,
                    reason,
                },
        } => {
            let mut query = Vec::new();
            if *revoke {
                query.push("revoke=true".to_string());
            }
            if let Some(reason) = reason {
                query.push(format!("reason={}", ctl::encode_segment(reason)));
            }
            let segment = ctl::encode_segment(scope_key);
            let path = if query.is_empty() {
                format!("/admin/v1/groups/{segment}")
            } else {
                format!("/admin/v1/groups/{segment}?{}", query.join("&"))
            };
            ("DELETE", path, None)
        }
        CtlAction::Kick { node_id, scope_key } => (
            "POST",
            "/admin/v1/command".into(),
            Some(ctl::command_body(
                &meshly_core_common::admin::AdminCommandRequest::Kick {
                    node_id: node_id.clone(),
                    scope_key: scope_key.clone(),
                },
            )),
        ),
        CtlAction::Unpublish { uuid } => (
            "POST",
            "/admin/v1/command".into(),
            Some(ctl::command_body(
                &meshly_core_common::admin::AdminCommandRequest::Unpublish { uuid: uuid.clone() },
            )),
        ),
        CtlAction::RotateGroup {
            old_scope_key,
            new_scope_key,
            display_name,
            reason,
        } => (
            "POST",
            "/admin/v1/command".into(),
            Some(ctl::command_body(
                &meshly_core_common::admin::AdminCommandRequest::RotateGroupToken {
                    old_scope_key: old_scope_key.clone(),
                    new_scope_key: new_scope_key.clone(),
                    display_name: display_name.clone(),
                    reason: reason.clone(),
                },
            )),
        ),
        CtlAction::SetRelayRate {
            stream_id,
            node_id,
            bytes_per_sec,
        } => (
            "POST",
            "/admin/v1/command".into(),
            Some(ctl::command_body(
                &meshly_core_common::admin::AdminCommandRequest::SetRelayRate {
                    stream_id: *stream_id,
                    node_id: node_id.clone(),
                    bytes_per_sec: *bytes_per_sec,
                },
            )),
        ),
        CtlAction::Revoke {
            kind,
            target,
            reason,
        } => (
            "POST",
            "/admin/v1/revocations".into(),
            Some(ctl::revocation_body(
                kind.to_wire(),
                target,
                reason.as_deref(),
            )),
        ),
    };

    let response = ctl::request(&target, method, &path, body.as_deref()).await?;
    println!("{}", response.body);
    Ok(if response.ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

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
