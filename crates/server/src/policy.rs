//! Policy evaluation for the server.
//!
//! One [`PolicyEngine`] is shared by the three gating points
//! ([`crate::control::ControlHandler`] twice and [`crate::relay::RelayHandler`]
//! once). P2 only loads the local `[policy]` section; P3 (licence) and P4
//! (remote bundle) will swap the document in place, which is why the engine is
//! an `Arc<RwLock<Policy>>` rather than a value threaded through call sites.
//!
//! The engine answers three shapes of question:
//!
//! - [`PolicyEngine::decide`] — may this capability be used, and is the
//!   relevant quota free?
//! - [`PolicyEngine::check_publish_admission`] — is this particular uuid
//!   allowed to be published?
//! - [`PolicyEngine::effective_relay_bps`] /
//!   [`PolicyEngine::effective_publish_max_conns`] — clamp a locally requested
//!   number against the policy ceiling.

use std::sync::{Arc, RwLock};

use iroh::EndpointId;

use meshly_core_common::config::PublishPolicyConfig;
use meshly_core_common::parse_endpoint_id;
use meshly_core_common::policy::{
    Capability, CapabilitySet, Decision, DenyReason, Policy, clamp_u64,
};
use meshly_core_common::protocol::{
    AUTH_ERR_AUTH_REQUIRED, AUTH_ERR_CAPABILITY_DENIED, AUTH_ERR_QUOTA_EXCEEDED,
    CONTROL_ERR_AUTH_REQUIRED, CONTROL_ERR_CAPABILITY_DENIED, CONTROL_ERR_QUOTA_EXCEEDED,
};

/// Read-mostly policy holder.
#[derive(Debug)]
pub struct PolicyEngine {
    policy: RwLock<Policy>,
}

/// The identity a decision is evaluated for.
#[derive(Debug, Clone)]
pub struct SessionCtx {
    /// The session's NodeID; used by P3/P4 for per-principal licences and by
    /// audit callers. P2 gating itself only needs the capability snapshot.
    #[allow(dead_code)]
    pub node_id: EndpointId,
    /// The session's group scope key. Never logged whole.
    #[allow(dead_code)]
    pub scope_key: String,
    /// The capability snapshot handed out when the session was accepted.
    pub caps: CapabilitySet,
}

impl SessionCtx {
    pub fn new(node_id: EndpointId, scope_key: String, caps: CapabilitySet) -> Self {
        Self {
            node_id,
            scope_key,
            caps,
        }
    }
}

/// Current usage, as far as the caller knows it.
///
/// `None` means "not measured/not relevant", which skips that quota check. A
/// caller that can count sessions should pass
/// `Some(state.session_count() as u64)`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UsageCheck {
    pub active_sessions: Option<u64>,
    pub published_endpoints: Option<u64>,
}

impl UsageCheck {
    /// No usage known; only capability checks run.
    pub fn none() -> Self {
        Self::default()
    }
}

impl PolicyEngine {
    /// Build an engine around an already-resolved policy document.
    pub fn from_local(policy: Policy) -> Arc<Self> {
        Arc::new(Self {
            policy: RwLock::new(policy),
        })
    }

    /// Build an engine with the Free standalone policy.
    #[allow(dead_code)] // tests and embedders; the server builds from config
    pub fn default_free() -> Arc<Self> {
        Self::from_local(Policy::default_free())
    }

    /// The policy currently in force (for `--status` and session snapshots).
    pub fn current(&self) -> Policy {
        match self.policy.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Replace the policy document. P3 (licence) and P4 (remote bundle) use
    /// this; P2 does not.
    #[allow(dead_code)] // called by the P3/P4 policy sources
    pub fn replace(&self, policy: Policy) {
        match self.policy.write() {
            Ok(mut guard) => *guard = policy,
            Err(poisoned) => *poisoned.into_inner() = policy,
        }
    }

    /// The capability snapshot a new session should carry.
    ///
    /// `Mesh` is always included: the data plane is never disableable, even
    /// by a policy document that omits it.
    pub fn session_caps(&self) -> CapabilitySet {
        let mut caps = self.current().capabilities;
        caps.insert(Capability::Mesh);
        caps
    }

    /// Evaluate one capability for one session.
    ///
    /// Rules, in order:
    /// 1. a numeric session quota (if measured) can deny anything, including
    ///    `Mesh` — it caps concurrency, not capability;
    /// 2. `Mesh` itself is otherwise always allowed;
    /// 3. every other capability must be in both the policy and the session's
    ///    snapshot (the snapshot is what the client was told at `Hello`);
    /// 4. `Publish` additionally checks `publish_max_endpoints` when the
    ///    caller measured it.
    pub fn decide(&self, ctx: &SessionCtx, cap: Capability, usage: &UsageCheck) -> Decision {
        let policy = self.current();

        if let (Some(count), Some(limit)) = (usage.active_sessions, policy.quotas.max_sessions)
            && count >= limit
        {
            return Decision::Deny(DenyReason::QuotaExceeded);
        }

        if cap != Capability::Mesh && !(policy.capabilities.contains(cap) && ctx.caps.contains(cap))
        {
            return Decision::Deny(DenyReason::PolicyDenied);
        }

        if cap == Capability::Publish
            && let (Some(count), Some(limit)) = (
                usage.published_endpoints,
                policy.quotas.publish_max_endpoints,
            )
            && count >= limit
        {
            return Decision::Deny(DenyReason::QuotaExceeded);
        }

        Decision::Allow
    }

    /// Whether `uuid` may be published by `provider` under the current
    /// admission mode.
    ///
    /// `allowlist` rows are the existing `[[publish]]` table: same rows stay
    /// inert under `open` (limits only) and become the admission key under
    /// `allowlist`. A row without `provider` admits any provider inside its
    /// group.
    pub fn check_publish_admission(
        &self,
        uuid: &str,
        provider: EndpointId,
        allowlist: &[PublishPolicyConfig],
    ) -> Decision {
        use meshly_core_common::policy::PublishAdmission;

        match self.current().publish_admission {
            PublishAdmission::Open => Decision::Allow,
            PublishAdmission::Allowlist => {
                let Some(row) = allowlist.iter().find(|row| row.uuid == uuid) else {
                    return Decision::Deny(DenyReason::PolicyDenied);
                };
                match &row.provider {
                    None => Decision::Allow,
                    Some(raw) => {
                        if parse_endpoint_id(raw) == Some(provider) {
                            Decision::Allow
                        } else {
                            Decision::Deny(DenyReason::PolicyDenied)
                        }
                    }
                }
            }
        }
    }

    /// The reply-bandwidth cap for one relayed tunnel.
    ///
    /// `local_requested` is what the local `[relay]` config/override asked for;
    /// `None` means "unthrottled", and `Some(0)` is the per-consumer
    /// "unlimited" spelling and is normalised to `None` **before** clamping —
    /// so a policy ceiling still applies to an explicitly unlimited override.
    /// The result is `min(local, policy.quotas.relay_bytes_per_sec)` with
    /// `None` = ∞.
    pub fn effective_relay_bps(&self, local_requested: Option<u64>) -> Option<u64> {
        let requested = local_requested.filter(|&bps| bps != 0);
        let quota = self.current().quotas.relay_bytes_per_sec;
        clamp_u64(requested, quota)
    }

    /// Per-uuid concurrency for the public HTTP ingress, clamped to the policy
    /// ceiling. A `local_requested` of 0 is treated as 1 to avoid a semaphore
    /// that admits nothing (the config validators reject 0 anyway).
    ///
    /// The public ingress calls this on every request, so a P3/P4 policy
    /// update applies to the next request without a restart.
    pub fn effective_publish_max_conns(&self, local_requested: u32) -> u32 {
        let requested = if local_requested == 0 {
            1
        } else {
            local_requested
        };
        let ceiling = self.current().quotas.publish_max_conns.unwrap_or(u32::MAX);
        requested.min(ceiling)
    }
}

// ---------------------------------------------------------------------------
// Denial -> wire code mapping
// ---------------------------------------------------------------------------

/// `ControlError.code` for a denial.
pub fn deny_reason_to_control_code(reason: DenyReason) -> u16 {
    match reason {
        DenyReason::NotAuthenticated => CONTROL_ERR_AUTH_REQUIRED,
        DenyReason::NotLicensed | DenyReason::NotEntitled | DenyReason::PolicyDenied => {
            CONTROL_ERR_CAPABILITY_DENIED
        }
        DenyReason::QuotaExceeded => CONTROL_ERR_QUOTA_EXCEEDED,
    }
}

/// `AuthErr.code` for a denial on the data plane.
pub fn deny_reason_to_auth_code(reason: DenyReason) -> u8 {
    match reason {
        DenyReason::NotAuthenticated => AUTH_ERR_AUTH_REQUIRED,
        DenyReason::NotLicensed | DenyReason::NotEntitled | DenyReason::PolicyDenied => {
            AUTH_ERR_CAPABILITY_DENIED
        }
        DenyReason::QuotaExceeded => AUTH_ERR_QUOTA_EXCEEDED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::policy::{PolicySource, PublishAdmission};

    fn id() -> EndpointId {
        iroh::SecretKey::generate().public()
    }

    fn policy_with(f: impl FnOnce(&mut Policy)) -> Policy {
        let mut policy = Policy::default_free();
        f(&mut policy);
        policy
    }

    fn ctx_with(caps: CapabilitySet) -> SessionCtx {
        SessionCtx::new(id(), "g1:test".into(), caps)
    }

    #[test]
    fn default_policy_allows_free_capabilities_and_denies_pro_only_ones() {
        let engine = PolicyEngine::default_free();
        let ctx = ctx_with(engine.session_caps());
        for cap in [
            Capability::Mesh,
            Capability::Relay,
            Capability::Publish,
            Capability::Admin,
        ] {
            assert_eq!(
                engine.decide(&ctx, cap, &UsageCheck::none()),
                Decision::Allow,
                "{cap}"
            );
        }
        for cap in [
            Capability::AdminRemote,
            Capability::Metrics,
            Capability::AuditExport,
        ] {
            assert_eq!(
                engine.decide(&ctx, cap, &UsageCheck::none()),
                Decision::Deny(DenyReason::PolicyDenied),
                "{cap}"
            );
        }
    }

    #[test]
    fn mesh_is_always_allowed_even_if_policy_omits_it() {
        let engine = PolicyEngine::from_local(policy_with(|p| {
            p.capabilities.remove(Capability::Mesh);
            p.capabilities.remove(Capability::Relay);
        }));
        let caps = engine.session_caps();
        assert!(caps.contains(Capability::Mesh), "session caps re-add mesh");
        let ctx = ctx_with(caps);
        assert_eq!(
            engine.decide(&ctx, Capability::Mesh, &UsageCheck::none()),
            Decision::Allow
        );
        assert_eq!(
            engine.decide(&ctx, Capability::Relay, &UsageCheck::none()),
            Decision::Deny(DenyReason::PolicyDenied)
        );
    }

    #[test]
    fn capability_present_in_policy_but_not_in_session_snapshot_is_denied() {
        let engine = PolicyEngine::from_local(policy_with(|p| {
            p.capabilities.insert(Capability::Metrics);
        }));
        // A stale session snapshot that predates the policy update.
        let ctx = ctx_with(CapabilitySet::free_defaults());
        assert_eq!(
            engine.decide(&ctx, Capability::Metrics, &UsageCheck::none()),
            Decision::Deny(DenyReason::PolicyDenied)
        );
        let fresh = ctx_with(engine.session_caps());
        assert_eq!(
            engine.decide(&fresh, Capability::Metrics, &UsageCheck::none()),
            Decision::Allow
        );
    }

    #[test]
    fn session_quota_denies_any_capability_including_mesh() {
        let engine = PolicyEngine::from_local(policy_with(|p| {
            p.quotas.max_sessions = Some(2);
        }));
        let ctx = ctx_with(engine.session_caps());
        let under = UsageCheck {
            active_sessions: Some(1),
            published_endpoints: None,
        };
        let at = UsageCheck {
            active_sessions: Some(2),
            published_endpoints: None,
        };
        assert_eq!(
            engine.decide(&ctx, Capability::Mesh, &under),
            Decision::Allow
        );
        assert_eq!(
            engine.decide(&ctx, Capability::Mesh, &at),
            Decision::Deny(DenyReason::QuotaExceeded)
        );
    }

    #[test]
    fn publish_endpoint_quota_counts_distinct_endpoints() {
        let engine = PolicyEngine::from_local(policy_with(|p| {
            p.quotas.publish_max_endpoints = Some(1);
        }));
        let ctx = ctx_with(engine.session_caps());
        let usage = |n| UsageCheck {
            active_sessions: None,
            published_endpoints: Some(n),
        };
        assert_eq!(
            engine.decide(&ctx, Capability::Publish, &usage(0)),
            Decision::Allow
        );
        assert_eq!(
            engine.decide(&ctx, Capability::Publish, &usage(1)),
            Decision::Deny(DenyReason::QuotaExceeded)
        );
        // The endpoint quota only affects `Publish`.
        assert_eq!(
            engine.decide(&ctx, Capability::Relay, &usage(9)),
            Decision::Allow
        );
    }

    #[test]
    fn open_admission_allows_anything_allowlist_checks_rows() {
        let allowlist = vec![
            PublishPolicyConfig {
                uuid: "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".into(),
                provider: Some(id().to_string()),
                max_conns: 64,
                bytes_per_sec: 0,
                idle_timeout_secs: 120,
            },
            PublishPolicyConfig {
                uuid: "9b1c4d2e-5f3a-4b21-8c7d-1e2f3a4b5c6d".into(),
                provider: None,
                max_conns: 64,
                bytes_per_sec: 0,
                idle_timeout_secs: 120,
            },
        ];
        let provider = id();

        let open = PolicyEngine::default_free();
        assert_eq!(
            open.check_publish_admission("anything", provider, &[]),
            Decision::Allow
        );

        let locked = PolicyEngine::from_local(policy_with(|p| {
            p.publish_admission = PublishAdmission::Allowlist;
        }));
        // Unlisted uuid.
        assert_eq!(
            locked.check_publish_admission("nope", provider, &allowlist),
            Decision::Deny(DenyReason::PolicyDenied)
        );
        // Listed with a different provider.
        assert_eq!(
            locked.check_publish_admission(
                "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70",
                provider,
                &allowlist
            ),
            Decision::Deny(DenyReason::PolicyDenied)
        );
        // Listed with the matching provider.
        if let Some(row) = allowlist.first() {
            let matching = parse_endpoint_id(row.provider.as_deref().unwrap()).unwrap();
            assert_eq!(
                locked.check_publish_admission(&row.uuid, matching, &allowlist),
                Decision::Allow
            );
        }
        // Listed with no provider: any provider in the group.
        assert_eq!(
            locked.check_publish_admission(
                "9b1c4d2e-5f3a-4b21-8c7d-1e2f3a4b5c6d",
                provider,
                &allowlist
            ),
            Decision::Allow
        );
    }

    #[test]
    fn relay_bps_clamps_none_and_zero_as_unlimited() {
        let engine = PolicyEngine::default_free();
        assert_eq!(engine.effective_relay_bps(None), None);
        assert_eq!(engine.effective_relay_bps(Some(0)), None, "0 = unlimited");
        assert_eq!(engine.effective_relay_bps(Some(1000)), Some(1000));

        let capped = PolicyEngine::from_local(policy_with(|p| {
            p.quotas.relay_bytes_per_sec = Some(500);
        }));
        assert_eq!(capped.effective_relay_bps(None), Some(500));
        assert_eq!(
            capped.effective_relay_bps(Some(0)),
            Some(500),
            "a policy ceiling applies even to an explicit unlimited override"
        );
        assert_eq!(capped.effective_relay_bps(Some(1000)), Some(500));
        assert_eq!(capped.effective_relay_bps(Some(100)), Some(100));
    }

    #[test]
    fn publish_max_conns_is_clamped() {
        let engine = PolicyEngine::default_free();
        assert_eq!(engine.effective_publish_max_conns(64), 64);

        let capped = PolicyEngine::from_local(policy_with(|p| {
            p.quotas.publish_max_conns = Some(4);
        }));
        assert_eq!(capped.effective_publish_max_conns(64), 4);
        assert_eq!(capped.effective_publish_max_conns(2), 2);
    }

    #[test]
    fn deny_reasons_map_to_stable_wire_codes() {
        assert_eq!(
            deny_reason_to_control_code(DenyReason::NotAuthenticated),
            CONTROL_ERR_AUTH_REQUIRED
        );
        for reason in [
            DenyReason::NotLicensed,
            DenyReason::NotEntitled,
            DenyReason::PolicyDenied,
        ] {
            assert_eq!(
                deny_reason_to_control_code(reason),
                CONTROL_ERR_CAPABILITY_DENIED
            );
        }
        assert_eq!(
            deny_reason_to_control_code(DenyReason::QuotaExceeded),
            CONTROL_ERR_QUOTA_EXCEEDED
        );
        assert_eq!(
            deny_reason_to_auth_code(DenyReason::NotAuthenticated),
            AUTH_ERR_AUTH_REQUIRED
        );
        for reason in [
            DenyReason::NotLicensed,
            DenyReason::NotEntitled,
            DenyReason::PolicyDenied,
        ] {
            assert_eq!(deny_reason_to_auth_code(reason), AUTH_ERR_CAPABILITY_DENIED);
        }
        assert_eq!(
            deny_reason_to_auth_code(DenyReason::QuotaExceeded),
            AUTH_ERR_QUOTA_EXCEEDED
        );
    }

    #[test]
    fn replace_swaps_the_document() {
        let engine = PolicyEngine::default_free();
        assert!(!engine.current().capabilities.contains(Capability::Metrics));
        engine.replace(policy_with(|p| {
            p.source = PolicySource::License;
            p.rev = 3;
            p.capabilities.insert(Capability::Metrics);
        }));
        let current = engine.current();
        assert_eq!(current.rev, 3);
        assert!(current.capabilities.contains(Capability::Metrics));
    }
}
