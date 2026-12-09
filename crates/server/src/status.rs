//! The `--status` / `GET /admin/v1/snapshot` document.
//!
//! One builder for both surfaces: `--status` prints it, the admin snapshot
//! adds its own `rev`/`mode`/capability fields on top of the same base. Keeping
//! a single shape is what lets an operator diff the CLI output against what the
//! web control plane sees.

use meshly_core_common::canonical_node_id;
use meshly_core_common::config::HttpConfig;
use meshly_core_common::policy::Capability;
use serde_json::{Value, json};

use crate::audit::AuditLog;
use crate::policy::PolicyEngine;
use crate::registry::ServerState;

/// Build the shared status document.
pub fn build(
    state: &ServerState,
    node_id: &str,
    http: Option<&HttpConfig>,
    policy: &PolicyEngine,
    audit: &AuditLog,
) -> Value {
    let allowlist = policy.publish_allowlist();
    json!({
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
/// needs but `--status` does not.
pub fn admin_snapshot(
    state: &ServerState,
    node_id: &str,
    http: Option<&HttpConfig>,
    policy: &PolicyEngine,
    audit: &AuditLog,
) -> Value {
    let mut base = build(state, node_id, http, policy, audit);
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
        map.insert("audit_latest_seq".into(), json!(audit.latest_seq()));
        map.insert("audit_retained".into(), json!(audit.retained()));
    }
    base
}
