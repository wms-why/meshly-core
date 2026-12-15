//! meshly-core-server entry point.

use meshly_core_server::{
    admin, audit, cli, control, ctl, http, identity, invite, license, policy, pool, registry,
    relay, self_update, status, store,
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

use meshly_core_common::alpn::{alpn_control, alpn_data};
use meshly_core_common::config::{EXIT_CONFIG_NOT_READY, ServerConfig};
use meshly_core_common::license::{LicenseState, ServerMode};
use meshly_core_common::policy::Capability;
use meshly_core_server::cli::{Cli, Command, CtlAction, GroupAction, LicenseAction, PolicyAction};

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
    // Uptime in the status document counts from here, so a live snapshot and
    // the process it describes agree on one start.
    status::note_process_start();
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
    // `status` is the third pure-JSON surface, for the same reason: live mode
    // needs no config, and no tracing subscriber may interleave with the
    // document.
    if let Some(Command::Status(args)) = &cli.command {
        return run_status(args, &cli.config).await;
    }
    // `id` and `invite` print one pasteable line each: an identity or a code.
    // A tracing subscriber on stdout would corrupt both, so they are dispatched
    // here too (and `id` must work with no config at all).
    if let Some(Command::Id(args)) = &cli.command {
        return run_id_command(args, &cli.config);
    }
    if let Some(Command::Invite(args)) = &cli.command {
        return run_invite_command(args, &cli.config);
    }

    // The old top-level flag keeps working for one release. It is the offline
    // document only; anything that needs a running server is `status`.
    if cli.status {
        eprintln!(
            "meshly-core-server: --status is deprecated; \
             use `meshly-core-server status --offline`"
        );
        return run_status_offline(&cli.config, false);
    }

    // Load config first so we can configure logging + identity in one place.
    let cfg = meshly_core_common::config::ServerConfig::load(&cli.config)
        .with_context(|| format!("load config {}", cli.config.display()))?;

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

    // Server state. `groups_policy` is kept for the ad-hoc log line below.
    let groups_policy = cfg.groups_policy.clone().unwrap_or_default();
    let state = resolve_state(&cfg);
    let policy = resolve_policy(&cfg, server_endpoint_id)?;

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
        // Fail closed. A missing file is a cold start, but a file that exists
        // and cannot be parsed is authoritative state we failed to honour:
        // booting with the default (open) policy would silently discard a
        // managed bundle and its restrictions.
        match store::restore_persisted_bundle(store, &state, &policy).with_context(|| {
            format!(
                "restore persisted policy bundle from {}; repair or remove the corrupt file before restarting",
                store.path().display()
            )
        })? {
            Some(rev) => info!(
                rev,
                path = %store.path().display(),
                "managed policy bundle restored from disk"
            ),
            None => info!(path = %store.path().display(), "no persisted policy bundle"),
        }
    }
    info!(
        mode = ?policy.effective_mode(),
        capabilities = ?policy.current().capabilities.short_names(),
        "effective policy resolved"
    );
    let audit = audit::AuditLog::new();
    state.set_audit(audit.clone());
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
            relay_overrides = state.relay_rate_overrides_snapshot().len(),
            "relay: rate limiting ENABLED"
        );
        Some(meshly_core_common::tunnel::new_handle(default_bps))
    } else {
        info!("relay: rate limiting DISABLED at master switch");
        None
    };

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
            let options = http::IngressOptions {
                http: hcfg,
                policies: cfg.publish.clone(),
                policy,
                node_id: server_endpoint_id,
            };
            let cancel = tokio_util::sync::CancellationToken::new();
            Some((
                cancel.clone(),
                tokio::spawn(async move {
                    if let Err(e) = http::run(state, pool, options, cancel).await {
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

    shutdown_signal().await;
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

/// Wait for either Ctrl-C or, on Unix, `SIGTERM`.
///
/// `systemctl stop` / `restart` sends `SIGTERM`, not `SIGINT`; without this
/// branch the process would be killed after the unit's timeout instead of
/// cleaning up the admin socket and shutting the QUIC router down gracefully.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(sig) => sig,
            Err(e) => {
                warn!(err = %e, "could not install SIGTERM handler; waiting for ctrl-c only");
                tokio::signal::ctrl_c().await.ok();
                info!("ctrl-c received; shutting down router");
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("ctrl-c received; shutting down router");
            }
            _ = terminate.recv() => {
                info!("SIGTERM received; shutting down router");
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.ok();
        info!("ctrl-c received; shutting down router");
    }
}

/// Registry state from the resolved config.
///
/// `[[relay.rate_override]]` rows are parsed into `(EndpointId, u64)` so the
/// registry can serve them with O(1) lookup at tunnel-open time. Anything that
/// failed to parse at `validate_server` should already have been rejected;
/// rows that did not survive the serde round-trip for any reason are skipped
/// rather than crashing startup.
///
/// Shared by startup and `status --offline`, so the offline document describes
/// the same state the server would have built.
fn resolve_state(cfg: &ServerConfig) -> Arc<registry::ServerState> {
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
    registry::ServerState::new(&cfg.groups, &groups_policy, &rate_overrides)
}

/// The effective policy engine: local `[policy]` (Free standalone otherwise),
/// the offline licence, `[auth]`, and the publish allowlist.
///
/// Shared by startup and `status --offline`, so the two can never disagree
/// about which capabilities the config grants.
fn resolve_policy(
    cfg: &ServerConfig,
    node_id: iroh::EndpointId,
) -> Result<Arc<policy::PolicyEngine>> {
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
    let (license_state, license_path) = license::load_at_startup(cfg.license.as_ref(), node_id);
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
    Ok(policy)
}

/// `status`: live over the admin plane by default, `--offline` for the
/// resolved-config document (which is all the old `--status` ever printed).
async fn run_status(args: &cli::StatusArgs, config_path: &Path) -> Result<ExitCode> {
    if args.offline {
        return run_status_offline(config_path, args.compact);
    }
    run_status_live(args, config_path).await
}

/// `status` live: `GET /admin/v1/snapshot` over the resolved admin target.
///
/// Exit codes: 0 when the server answered 2xx, 1 when it answered with an error
/// document (a remote `403 not_licensed` is a degraded answer, not an
/// unreachable one), 3 when the control plane could not be reached at all, 64
/// when the remote target was named without its signing flags.
async fn run_status_live(args: &cli::StatusArgs, config_path: &Path) -> Result<ExitCode> {
    // The remote binding only accepts signed requests, so a `--url` read
    // without them would come back 401 and read as a sick server. Refuse it
    // before connecting: this is a usage error, not a degraded answer. The
    // local socket is unauthenticated by design and never reaches this check.
    if args.url.is_some() && (args.signing_key.is_none() || args.server_id.is_none()) {
        eprintln!(
            "meshly-core-server: `status --url` needs --signing-key and --server-id: \
             the remote admin binding only accepts signed requests"
        );
        return Ok(ExitCode::from(64));
    }

    let target = resolve_target(
        args.socket.clone(),
        args.url.clone(),
        args.signing_key.clone(),
        args.server_id.clone(),
        args.ca_cert.clone(),
        config_path,
    )?;
    let response = match ctl::request(&target, "GET", "/admin/v1/snapshot", None).await {
        Ok(response) => response,
        Err(e) => {
            // No silent fallback: an unreachable admin plane is exit 3 and the
            // operator picks between fixing the target and reading the config.
            eprintln!("meshly-core-server: admin control plane unreachable: {e:#}");
            eprintln!(
                "hint: `meshly-core-server status --offline` prints the resolved \
                 config without a running server"
            );
            return Ok(ExitCode::from(3));
        }
    };
    print_body(&response.body, args.compact);
    Ok(if response.ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// `meshly-core-server id`: this server's NodeID, plus its key path.
///
/// No config is required: on a fresh host this is how an operator learns both
/// the identity and the location to paste into `[common].identity_path`.
fn run_id_command(args: &cli::IdArgs, config_path: &Path) -> Result<ExitCode> {
    let key_path = identity::resolve_path(args.identity.as_deref(), config_path)?;
    let (secret_key, key_path) = identity::load(&key_path)?;
    print!(
        "{}",
        identity::format(&secret_key.public(), &key_path, args.base32, args.quiet)
    );
    Ok(ExitCode::SUCCESS)
}

/// `meshly-core-server invite`: one pasteable code, built from this server.
///
/// The heavy lifting (choose fields, enforce the zero-knowledge password rule,
/// encode, render) is in [`meshly_core_server::invite`]; this reads stdin when
/// asked and prints.
fn run_invite_command(args: &cli::InviteArgs, config_path: &Path) -> Result<ExitCode> {
    let cfg = ServerConfig::load(config_path)
        .with_context(|| format!("load config {}", config_path.display()))?;
    // An invite names *this* control plane, so it must carry this server's key,
    // resolved exactly the way `id` and startup resolve it.
    let key_path = identity::resolve_path(None, config_path)?;
    let (secret_key, _) = identity::load(&key_path)?;

    let password = if args.password_stdin {
        Some(read_password_stdin()?)
    } else {
        args.password.clone()
    };
    let request = invite::InviteRequest {
        url: args.url.clone(),
        no_url: args.no_url,
        addrs: args.addrs.clone(),
        relay: args.relay.clone(),
        label: args.label.clone(),
        group: args.group.clone(),
        password,
    };
    let text = invite::compose(&cfg, &secret_key.public(), &request, args.format)?;
    print!("{text}");
    Ok(ExitCode::SUCCESS)
}

/// First line of stdin, without its terminator.
///
/// `--password-stdin` exists so a group password does not appear in `ps` or in
/// shell history; refusing an empty line keeps an accidental empty password
/// from producing an unusable invite code.
fn read_password_stdin() -> Result<String> {
    use std::io::BufRead as _;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("read the group password from stdin")?;
    let line = line.trim_end_matches(['\r', '\n']).to_string();
    if line.is_empty() {
        anyhow::bail!("--password-stdin read an empty line; the group password is required");
    }
    Ok(line)
}

/// `status --offline`: the resolved-config document, built the way startup
/// builds its state and policy, with `pid: null` and `source: "offline"`.
///
/// Exit codes: 78 when there is no usable config yet (the code the client uses
/// for that state), 1 when the licence makes the server unhealthy, else 0.
fn run_status_offline(config_path: &Path, compact: bool) -> Result<ExitCode> {
    let cfg = match ServerConfig::load(config_path) {
        Ok(cfg) => cfg,
        Err(e) if e.is_not_ready() => {
            eprintln!(
                "meshly-core-server: no usable config at {} ({e}); \
                 `status --offline` needs a server.toml",
                config_path.display()
            );
            return Ok(ExitCode::from(EXIT_CONFIG_NOT_READY));
        }
        Err(e) => {
            let err =
                anyhow::Error::new(e).context(format!("load config {}", config_path.display()));
            return Err(err);
        }
    };

    let (secret_key, node_id) = registry::load_identity(cfg.common.identity_path.as_deref())?;
    let state = resolve_state(&cfg);
    let policy = resolve_policy(&cfg, secret_key.public())?;

    // A managed server persists the last applied bundle, and the old `--status`
    // reflected it; `--offline` must show the same policy. A config whose
    // `[admin]` cannot resolve simply has no bundle to restore.
    let admin_cfg = cfg.admin.clone().unwrap_or_default();
    if let Ok(listeners) = admin::AdminListeners::resolve(&admin_cfg)
        && let Ok(Some(bundle)) = store::PolicyStore::new(&listeners.state_dir).load()
    {
        store::apply_bundle(&state, &policy, &bundle)
            .map_err(anyhow::Error::msg)
            .context("apply persisted policy bundle")?;
    }

    let audit = audit::AuditLog::new();
    let healthy = status::healthy(&policy);
    let document = status::build(
        &state,
        &node_id,
        cfg.http.as_ref(),
        &policy,
        &audit,
        &status::RuntimeInfo::offline(),
    );
    print_json_with(&document, compact);
    Ok(if healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// Load `server.toml` for a licence command, but never require it.
///
/// A default-named `server.toml` that does not exist is simply "no config":
/// `license status --path ...` must work in a bare directory. An explicitly
/// passed `-c` path is always loaded and its errors are fatal.
async fn run_ctl(args: &cli::CtlArgs, config_path: &Path) -> Result<ExitCode> {
    let target = resolve_target(
        args.socket.clone(),
        args.url.clone(),
        args.signing_key.clone(),
        args.server_id.clone(),
        args.ca_cert.clone(),
        config_path,
    )?;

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

/// Resolve the admin target flags against the config.
///
/// Explicit `--socket` wins, then `[admin].local_socket`, then the default
/// socket (which exists whenever the server runs with default admin settings).
/// One implementation, so `ctl` and `status` always reach the same binding.
fn resolve_target(
    socket: Option<PathBuf>,
    url: Option<String>,
    signing_key: Option<String>,
    server_id: Option<String>,
    ca_cert: Option<PathBuf>,
    config_path: &Path,
) -> Result<ctl::CtlTarget> {
    let cfg = optional_config(config_path)?;
    let admin = cfg.as_ref().and_then(|c| c.admin.clone());
    let socket = socket
        .or_else(|| admin.as_ref().and_then(|a| a.local_socket()))
        .or_else(|| meshly_core_common::config::AdminConfig::default().local_socket());
    Ok(ctl::CtlTarget {
        socket,
        url,
        signing_key,
        server_id,
        ca_cert,
    })
}

fn optional_config(path: &Path) -> Result<Option<meshly_core_common::config::ServerConfig>> {
    let is_default = path == Path::new("server.toml");
    if is_default && !path.exists() {
        return Ok(None);
    }
    let cfg = meshly_core_common::config::ServerConfig::load(path)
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

/// Print one admin response body.
///
/// `ctl` and `status` without `--compact` pass the body through verbatim, so
/// `| jq` sees exactly what the server sent. `--compact` re-emits JSON as one
/// line and falls back to the verbatim body when it is not JSON (an error
/// page, a proxy response).
fn print_body(body: &str, compact: bool) {
    if !compact {
        println!("{body}");
        return;
    }
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(value) => print_json_with(&value, true),
        Err(_) => println!("{body}"),
    }
}

/// Print one JSON document to stdout; stdout carries nothing else on these
/// paths (no tracing subscriber is installed).
fn print_json(value: &serde_json::Value) {
    print_json_with(value, false);
}

/// As [`print_json`], one line when `compact` is set.
fn print_json_with(value: &serde_json::Value, compact: bool) {
    let text = if compact {
        serde_json::to_string(value)
    } else {
        serde_json::to_string_pretty(value)
    };
    println!("{}", text.unwrap_or_else(|_| "{}".into()));
}
