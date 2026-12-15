//! The `status --offline` / `GET /admin/v1/snapshot` document.
//!
//! One builder for both surfaces: `status --offline` prints it, the admin
//! snapshot adds its own `rev`/`mode`/capability fields on top of the same
//! base. Keeping a single shape is what lets an operator diff the CLI output
//! against what the web control plane sees.
//!
//! `source` is the key that keeps the two honest: `"live"` is a running
//! process answering over the admin plane, `"offline"` is the resolved config
//! of this invocation. Live and offline therefore never disagree about a shape,
//! only about what they can observe.

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use meshly_core_common::admin::BUNDLE_FEATURES;
use meshly_core_common::canonical_node_id;
use meshly_core_common::config::HttpConfig;
use meshly_core_common::license::LicenseState;
use meshly_core_common::policy::Capability;
use serde_json::{Value, json};

use crate::audit::AuditLog;
use crate::policy::PolicyEngine;
use crate::registry::ServerState;

/// Where the document came from, and the process behind a live one.
///
/// Both call sites fill this in: the admin snapshot with the serving process
/// ([`RuntimeInfo::live`]), `status --offline` with nothing
/// ([`RuntimeInfo::offline`]: `pid: null`, `uptime_secs: 0`).
#[derive(Debug, Clone, Copy)]
pub struct RuntimeInfo {
    pub pid: Option<u32>,
    /// Wall-clock start of the serving process, in ms since the Unix epoch.
    pub started_at_ms: Option<u64>,
    /// `"live"` or `"offline"`; a `'static` str because that is the whole set.
    pub source: &'static str,
}

impl RuntimeInfo {
    /// The process that answered an admin request.
    pub fn live() -> Self {
        Self {
            pid: Some(std::process::id()),
            started_at_ms: Some(process_started_at_ms()),
            source: "live",
        }
    }

    /// A resolved config, not a running process.
    pub fn offline() -> Self {
        Self {
            pid: None,
            started_at_ms: None,
            source: "offline",
        }
    }
}

/// Server start, recorded once so every live snapshot reports real uptime.
///
/// `main` calls [`note_process_start`] at startup; an embedder that never does
/// starts counting at its first snapshot instead of reporting a bogus age.
static STARTED_AT_MS: OnceLock<u64> = OnceLock::new();

/// Record this process's start time. Idempotent.
pub fn note_process_start() {
    STARTED_AT_MS.get_or_init(now_ms);
}

fn process_started_at_ms() -> u64 {
    *STARTED_AT_MS.get_or_init(now_ms)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// `true` unless the licence is expired or invalid.
///
/// Free standalone (`none`) and `expiring_soon` are healthy: a missing licence
/// is a supported mode, not a fault. An expired or unverifiable one is.
pub fn healthy(policy: &PolicyEngine) -> bool {
    !matches!(
        policy.license_state(),
        LicenseState::Expired { .. } | LicenseState::Invalid { .. }
    )
}

/// Build the shared status document.
pub fn build(
    state: &ServerState,
    node_id: &str,
    http: Option<&HttpConfig>,
    policy: &PolicyEngine,
    audit: &AuditLog,
    runtime: &RuntimeInfo,
) -> Value {
    let allowlist = policy.publish_allowlist();
    let generated_at_ms = now_ms();
    let uptime_secs = runtime
        .started_at_ms
        .map(|started| generated_at_ms.saturating_sub(started) / 1000)
        .unwrap_or(0);
    json!({
        // Identity of the document, not of the server: everything below the
        // existing keys is unchanged, so a consumer can only ever add fields.
        "schema": 1,
        "version": env!("CARGO_PKG_VERSION"),
        "source": runtime.source,
        "healthy": healthy(policy),
        "generated_at_ms": generated_at_ms,
        "started_at_ms": runtime.started_at_ms,
        "uptime_secs": uptime_secs,
        "pid": runtime.pid,
        "node_id": node_id,
        "session_count": state.session_count(),
        "adhoc_groups": state.adhoc_group_count(),
        "groups": state.groups_snapshot().into_iter()
            .map(|g| json!({
                "name": g.display_name,
                "scope_key_prefix": g.scope_key_prefix,
                "kind": g.kind,
                "sessions": g.sessions,
                "services": g.services.into_iter()
                    .map(|(name, provider, kind)| json!({
                        "service": name,
                        "provider": canonical_node_id(&provider),
                        "kind": kind,
                    }))
                    .collect::<Vec<_>>(),
            }))
            .collect::<Vec<_>>(),
        "services": state.dump_services().into_iter()
            .map(|(g, s, p)| json!({
                "group": g,
                "service": s,
                "provider": canonical_node_id(&p),
            }))
            .collect::<Vec<_>>(),
        // Public endpoints. The uuid is full here: `--status` is an operator
        // command on the server host, unlike the audit log.
        "published": state.published_snapshot().into_iter()
            .map(|e| json!({
                "uuid": e.uuid,
                "service": e.service,
                "group": e.group,
                "provider": canonical_node_id(&e.provider_id),
                "url": http.map(|h| format!("{}://{}.{}", h.public_url_scheme(), e.uuid, h.base_domain)),
            }))
            .collect::<Vec<_>>(),
        "public_http": http.map(|h| json!({
            "listen": h.listen.to_string(),
            "base_domain": h.base_domain,
            "tls": h.tls_enabled(),
            // Control-plane discovery: whether this server answers on the apex
            // domain, and the URL a client would fetch. `false` means a client
            // must be given an explicit `[server].node_id`.
            "discovery": h.discovery,
            "discovery_url": h.discovery_url(),
            // Origin authentication: mTLS first, `trusted_proxy_cidrs` is the
            // fallback. The label names the trust bundle, never its content.
            "require_client_cert": h.require_client_cert,
            "client_ca": h.client_ca_label(),
            "trusted_proxy_cidrs": h.trusted_proxy_cidrs,
        })),
        "relay_streams": state.relay_rates_snapshot().into_iter()
            .map(|(id, bps)| json!({
                "stream_id": id,
                "reply_bytes_per_sec": bps,
            }))
            .collect::<Vec<_>>(),
        "relay_rate_overrides": state.relay_rate_overrides_snapshot().into_iter()
            .map(|(id, bps)| json!({
                "consumer": canonical_node_id(&id),
                "reply_bytes_per_sec": bps,
            }))
            .collect::<Vec<_>>(),
        // The policy in force, denial counters, and the allowlist migration
        // report. `denials` is a cumulative snapshot; the audit events carry
        // the cursor.
        "policy": policy.current(),
        "license": policy.license_snapshot(),
        "auth": {
            "mode": match policy.auth_config().mode {
                meshly_core_common::config::AuthMode::Off => "off",
                meshly_core_common::config::AuthMode::Required => "required",
            },
            "issuer": policy.auth_config().issuer,
            "configured": policy.auth_config().verifying_key.is_some(),
        },
        "denials": audit.denials_snapshot(),
        "revoked_scopes": state.revoked_scopes_snapshot().into_iter()
            .map(|(prefix, reason)| json!({ "scope_key_prefix": prefix, "reason": reason }))
            .collect::<Vec<_>>(),
        "revoked_nodes": state.revoked_nodes_snapshot().into_iter()
            .map(|(node, reason, expires_at)| json!({
                "node_id": canonical_node_id(&node),
                "reason": reason,
                "expires_at": expires_at,
            }))
            .collect::<Vec<_>>(),
        // Published endpoints whose uuid is not in `[[publish]]`. Non-empty
        // only matters once `admission = "allowlist"`, where these will stop
        // resolving; it is the migration aid.
        "unlisted_published_uuids": state.unlisted_published(&allowlist).into_iter()
            .map(|e| json!({
                "uuid": e.uuid,
                "service": e.service,
                "group": e.group,
                "provider": canonical_node_id(&e.provider_id),
            }))
            .collect::<Vec<_>>(),
    })
}

/// The admin snapshot: [`build`] plus the fields the remote control plane
/// needs but `status --offline` does not.
pub fn admin_snapshot(
    state: &ServerState,
    node_id: &str,
    http: Option<&HttpConfig>,
    policy: &PolicyEngine,
    audit: &AuditLog,
) -> Value {
    let mut base = build(state, node_id, http, policy, audit, &RuntimeInfo::live());
    let current = policy.current();
    if let Value::Object(map) = &mut base {
        map.insert("rev".into(), json!(current.rev));
        map.insert("mode".into(), json!(policy.effective_mode()));
        map.insert(
            "supported_capabilities".into(),
            json!(
                Capability::ALL
                    .iter()
                    .map(|c| c.canonical_name())
                    .collect::<Vec<_>>()
            ),
        );
        // Additive bundle fields this server understands; the web control
        // plane gates new fields on this list so an older server never
        // receives an unknown field and 400s every policy push.
        map.insert("bundle_features".into(), json!(BUNDLE_FEATURES));
        map.insert("audit_latest_seq".into(), json!(audit.latest_seq()));
        map.insert("audit_retained".into(), json!(audit.retained()));
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::config::GroupsPolicyConfig;
    use meshly_core_common::license::LicenseState;
    use meshly_core_common::policy::Policy;

    #[test]
    fn admin_snapshot_advertises_bundle_features() {
        let state = ServerState::new(&[], &GroupsPolicyConfig::default(), &[]);
        let policy =
            PolicyEngine::new_with_explicit_caps(Policy::default_free(), LicenseState::None, false);
        let audit = AuditLog::new();
        let snapshot = admin_snapshot(&state, &"0".repeat(64), None, &policy, &audit);
        assert_eq!(
            snapshot["bundle_features"],
            json!(["revoked_jtis", "groups_declarative"])
        );
        assert!(snapshot["supported_capabilities"].is_array());
    }
}
