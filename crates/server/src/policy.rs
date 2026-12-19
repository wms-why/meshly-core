//! Policy evaluation for the server.
//!
//! One [`PolicyEngine`] is shared by the three gating points
//! ([`crate::control::ControlHandler`] twice and [`crate::relay::RelayHandler`]
//! once). The base document starts as the local `[policy]` section and a
//! licence or a remote bundle swaps it in place, which is why the engine is an
//! `Arc<RwLock<Policy>>` rather than a value threaded through call sites.
//!
//! The engine answers every policy question through
//! [`PolicyEngine::authorize`], which takes an [`Action`] describing the
//! gating point. [`PolicyEngine::effective_relay_bps`] and
//! [`PolicyEngine::effective_publish_max_conns`] clamp locally requested
//! numbers against the policy ceiling.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use iroh::EndpointId;

use meshly_core_common::config::{AuthMode, PublishPolicyConfig};
use meshly_core_common::group::GroupId;
use meshly_core_common::keyset::KeySet;
use meshly_core_common::license::{
    LicenseSnapshot, LicenseState, ServerMode, license_ceiling, licensed_only_capabilities,
};
use meshly_core_common::parse_endpoint_id;
use meshly_core_common::policy::{
    Capability, CapabilitySet, Decision, DenyReason, Policy, PolicySource, QuotaTable, clamp_u64,
};
use meshly_core_common::protocol::{
    AUTH_ERR_AUTH_REQUIRED, AUTH_ERR_CAPABILITY_DENIED, AUTH_ERR_QUOTA_EXCEEDED,
    CONTROL_ERR_AUTH_REQUIRED, CONTROL_ERR_CAPABILITY_DENIED, CONTROL_ERR_QUOTA_EXCEEDED,
};

/// Source of the wall clock, injectable so expiry tests stay deterministic.
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Read-mostly policy holder.
///
/// It keeps the **base** policy (local TOML or a remote bundle), the
/// **licence**, and whether the operator expressed an explicit capability set,
/// and derives the effective policy from all three on every read.
///
/// Expiry is enforced **at read time**: [`PolicyEngine::license_state`]
/// re-classifies a payload-bearing licence against [`PolicyEngine::clock`], so
/// an expired licence stops granting capabilities immediately, not up to a
/// monitor interval later. `refresh_license_at` exists only to keep the stored
/// state fresh for monitor logging.
pub struct PolicyEngine {
    base: RwLock<Policy>,
    license: RwLock<LicenseState>,
    /// The live `[[publish]]` rows. Under `admission = "open"` they are
    /// limits; under `"allowlist"` they are the admission key. Shared so a
    /// remote policy bundle and `--status` see the same rows.
    publish_allowlist: RwLock<Vec<PublishPolicyConfig>>,
    /// `true` when the base capability set is an explicit operator choice,
    /// including an explicit set equal to the Free defaults (which must then
    /// **not** be elevated by a licence).
    explicit_capabilities: AtomicBool,
    clock: ClockFn,
    /// Managed-auth entitlement enforcement. `Off` by default, so an upgrade
    /// never
    /// starts gating relay/publish without an explicit `[auth]` section.
    auth: RwLock<ServerAuthConfig>,
}

/// Runtime `[auth]` policy, resolved at startup.
#[derive(Debug, Clone)]
pub struct ServerAuthConfig {
    pub mode: AuthMode,
    /// Trusted verifying key set, including the optional legacy single key.
    pub key_set: KeySet,
    pub issuer: String,
    pub clock_skew_secs: i64,
}

impl Default for ServerAuthConfig {
    fn default() -> Self {
        Self {
            mode: AuthMode::Off,
            key_set: KeySet::new(),
            issuer: meshly_core_common::auth::DEFAULT_ISSUER.to_string(),
            clock_skew_secs: meshly_core_common::auth::DEFAULT_CLOCK_SKEW_SECS,
        }
    }
}

/// The verified entitlement attached to a control session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuth {
    pub user_id: String,
    pub jti: String,
    pub plan: String,
    pub scopes: CapabilitySet,
    pub expires_at: i64,
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyEngine")
            .field("base", &self.base())
            .field("license", &self.license_state())
            .field(
                "explicit_capabilities",
                &self.explicit_capabilities.load(Ordering::Relaxed),
            )
            .field("clock", &"<fn>")
            .finish()
    }
}

/// One policy question asked by a gating point or caller.
///
/// Callers pass only facts; the engine assembles [`SessionCtx`] and
/// [`UsageCheck`] itself so no caller can change the evaluation order.
pub enum Action<'a> {
    /// Gate 1 admission: `Mesh` with the measured active session count.
    JoinGroup {
        node: EndpointId,
        group_id: &'a GroupId,
        caps: &'a CapabilitySet,
        active_sessions: u64,
    },
    /// Gate 2 admission: whether this uuid/provider pair is allowed by the
    /// engine's current `[[publish]]` allowlist.
    PublishAdmission { uuid: &'a str, provider: EndpointId },
    /// Gate 2 publish capability/quota decision.
    Publish {
        node: EndpointId,
        group_id: &'a GroupId,
        caps: &'a CapabilitySet,
        auth: Option<&'a SessionAuth>,
        token_revoked: bool,
        published_endpoints: Option<u64>,
    },
    /// Gate 3 relay capability decision.
    Relay {
        node: EndpointId,
        group_id: &'a GroupId,
        caps: &'a CapabilitySet,
        auth: Option<&'a SessionAuth>,
        token_revoked: bool,
    },
    /// Admin-plane audit export capability decision.
    AuditExport {
        node: EndpointId,
        caps: &'a CapabilitySet,
    },
    /// Capability check without auth or usage facts.
    ///
    /// This is NOT a gating point: it skips auth, revocation and all usage
    /// measurements. It is for licence/status tests only; files listed as
    /// `authorize-caller` in `scripts/arch-baseline` must never use it.
    Capability {
        node: EndpointId,
        group_id: &'a GroupId,
        caps: &'a CapabilitySet,
        capability: Capability,
    },
}

/// The identity a decision is evaluated for.
#[derive(Debug, Clone)]
struct SessionCtx {
    /// The session's NodeID; used for per-principal licences and by
    /// audit callers. The gating decision itself only needs the capability
    /// snapshot.
    #[allow(dead_code)]
    node_id: EndpointId,
    /// The session's group identity. Never logged whole.
    #[allow(dead_code)]
    group_id: GroupId,
    /// The capability snapshot handed out when the session was accepted.
    caps: CapabilitySet,
    /// Verified entitlement, when the client presented a valid token.
    auth: Option<SessionAuth>,
    /// Whether `auth.jti` is in the server's revocation table. The caller
    /// checks it so this module does not need `ServerState`.
    token_revoked: bool,
}

impl SessionCtx {
    fn new(node_id: EndpointId, group_id: GroupId, caps: CapabilitySet) -> Self {
        Self {
            node_id,
            group_id,
            caps,
            auth: None,
            token_revoked: false,
        }
    }

    /// Attach the session's verified entitlement (Gate 2 / Gate 3).
    fn with_auth(mut self, auth: Option<SessionAuth>, token_revoked: bool) -> Self {
        self.auth = auth;
        self.token_revoked = token_revoked;
        self
    }
}

/// Current usage, as far as the caller knows it.
///
/// `None` means "not measured/not relevant", which skips that quota check. A
/// caller that can count sessions should pass
/// `Some(state.session_count() as u64)`.
#[derive(Debug, Clone, Copy, Default)]
struct UsageCheck {
    active_sessions: Option<u64>,
    published_endpoints: Option<u64>,
}

impl UsageCheck {
    /// No usage known; only capability checks run.
    fn none() -> Self {
        Self::default()
    }
}

impl PolicyEngine {
    /// Build an engine around an already-resolved base policy and no licence.
    pub fn from_local(policy: Policy) -> Arc<Self> {
        Self::new(policy, LicenseState::None)
    }

    /// Build an engine with the Free standalone policy and no licence.
    #[allow(dead_code)] // tests and embedders; the server builds from config
    pub fn default_free() -> Arc<Self> {
        Self::from_local(Policy::default_free())
    }

    /// Build an engine from a base policy plus an already-verified licence.
    ///
    /// Explicitness is inferred for compatibility with call sites that build a
    /// narrowed document by hand: a base capability set that differs from
    /// [`CapabilitySet::free_defaults`] is treated as explicit narrowing. The
    /// server passes the real flag with
    /// [`PolicyEngine::new_with_explicit_caps`], because an operator may
    /// explicitly configure exactly the Free set.
    pub fn new(base_policy: Policy, license: LicenseState) -> Arc<Self> {
        let explicit = base_policy.capabilities != CapabilitySet::free_defaults();
        Self::build(base_policy, license, explicit, default_clock())
    }

    /// Build an engine with an explicit capability choice.
    ///
    /// `explicit = true` means "the base capability set is the operator's
    /// answer, even if it equals the Free defaults": a licence may then only
    /// intersect it, never widen it.
    pub fn new_with_explicit_caps(
        base_policy: Policy,
        license: LicenseState,
        explicit: bool,
    ) -> Arc<Self> {
        Self::build(base_policy, license, explicit, default_clock())
    }

    /// Build an engine with an injected clock (deterministic expiry tests).
    ///
    /// Explicitness is inferred as in [`PolicyEngine::new`].
    #[allow(dead_code)] // tests only; production uses the wall clock
    pub fn with_clock(base_policy: Policy, license: LicenseState, clock: ClockFn) -> Arc<Self> {
        let explicit = base_policy.capabilities != CapabilitySet::free_defaults();
        Self::build(base_policy, license, explicit, clock)
    }

    fn build(
        base_policy: Policy,
        license: LicenseState,
        explicit: bool,
        clock: ClockFn,
    ) -> Arc<Self> {
        Arc::new(Self {
            base: RwLock::new(base_policy),
            license: RwLock::new(license),
            publish_allowlist: RwLock::new(Vec::new()),
            explicit_capabilities: AtomicBool::new(explicit),
            clock,
            auth: RwLock::new(ServerAuthConfig::default()),
        })
    }

    /// Install the runtime `[auth]` policy (startup).
    pub fn set_auth_config(&self, config: ServerAuthConfig) {
        match self.auth.write() {
            Ok(mut guard) => *guard = config,
            Err(poisoned) => *poisoned.into_inner() = config,
        }
    }

    /// The runtime `[auth]` policy.
    pub fn auth_config(&self) -> ServerAuthConfig {
        match self.auth.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Whether managed relay/publish require a token.
    pub fn auth_required(&self) -> bool {
        self.auth_config().mode == AuthMode::Required
    }

    /// Current wall clock (Unix seconds), using the engine's clock.
    pub fn now_secs(&self) -> i64 {
        (self.clock)()
    }

    /// The base policy, before the licence is applied.
    pub fn base(&self) -> Policy {
        match self.base.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The licence state in force **now**.
    ///
    /// A payload-bearing state is re-classified against the engine clock on
    /// every read, so expiry needs no monitor tick: the first read after
    /// `expires_at` already reports `Expired` and grants nothing.
    /// [`LicenseState::None`] and [`LicenseState::Invalid`] carry no payload and
    /// are returned as stored.
    pub fn license_state(&self) -> LicenseState {
        self.stored_license_state().reclassify_at((self.clock)())
    }

    fn stored_license_state(&self) -> LicenseState {
        match self.license.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The live `[[publish]]` rows.
    pub fn publish_allowlist(&self) -> Vec<PublishPolicyConfig> {
        match self.publish_allowlist.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Replace the live `[[publish]]` rows (local config at startup, remote
    /// bundle from the admin API).
    pub fn set_publish_allowlist(&self, rows: Vec<PublishPolicyConfig>) {
        match self.publish_allowlist.write() {
            Ok(mut guard) => *guard = rows,
            Err(poisoned) => *poisoned.into_inner() = rows,
        }
    }

    /// The policy currently in force: base ⊓ licence.
    pub fn current(&self) -> Policy {
        effective_policy(
            &self.base(),
            &self.license_state(),
            self.explicit_capabilities.load(Ordering::Relaxed),
        )
    }

    /// The server mode determined by the active licence.
    ///
    /// `Managed` requires both an active licence and `mode = "managed"` in its
    /// signed payload. Everything else (none, expired, invalid, standalone) is
    /// [`ServerMode::Standalone`].
    pub fn effective_mode(&self) -> ServerMode {
        let license = self.license_state();
        match license.payload() {
            Some(payload) if license.is_active() && payload.mode == ServerMode::Managed => {
                ServerMode::Managed
            }
            _ => ServerMode::Standalone,
        }
    }

    /// Structured licence view for `--status` / `license status`.
    pub fn license_snapshot(&self) -> LicenseSnapshot {
        self.license_state().snapshot()
    }

    /// Replace the licence state (startup, `license install`, admin updates).
    #[allow(dead_code)] // exercised by tests today; the admin path swaps it live
    pub fn set_license(&self, license: LicenseState) {
        match self.license.write() {
            Ok(mut guard) => *guard = license,
            Err(poisoned) => *poisoned.into_inner() = license,
        }
    }

    /// Re-evaluate the loaded licence at `now_secs`.
    ///
    /// Returns `true` when the classification changed (`valid` →
    /// `expiring_soon`, `expiring_soon` → `expired`, ...), which is what the
    /// server's monitor uses to log the downgrade exactly once. The state is
    /// refreshed either way so `days_remaining` keeps counting down.
    pub fn refresh_license_at(&self, now_secs: i64) -> bool {
        let mut guard = match self.license.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let previous = guard.state_name();
        let next = guard.reclassify_at(now_secs);
        let changed = previous != next.state_name();
        *guard = next;
        changed
    }

    /// Replace the **base** policy (remote bundle). The licence is
    /// untouched, and the effective policy is recomputed from both.
    ///
    /// A remote bundle is authoritative, so its capability set becomes
    /// explicit: the licence can intersect it but never widen it.
    #[allow(dead_code)] // used by tests now, by the remote policy source later
    pub fn replace(&self, policy: Policy) {
        match self.base.write() {
            Ok(mut guard) => *guard = policy,
            Err(poisoned) => *poisoned.into_inner() = policy,
        }
        self.explicit_capabilities.store(true, Ordering::Relaxed);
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

    /// Evaluate one policy action at a gating point.
    ///
    /// The engine owns the translation from action to capability, usage and
    /// session context; callers never assemble [`SessionCtx`] or
    /// [`UsageCheck`] themselves.
    pub fn authorize(&self, action: Action<'_>) -> Decision {
        match action {
            Action::JoinGroup {
                node,
                group_id,
                caps,
                active_sessions,
            } => {
                let ctx = SessionCtx::new(node, group_id.clone(), caps.clone());
                let usage = UsageCheck {
                    active_sessions: Some(active_sessions),
                    published_endpoints: None,
                };
                self.decide(&ctx, Capability::Mesh, &usage)
            }
            Action::PublishAdmission { uuid, provider } => {
                let allowlist = self.publish_allowlist();
                self.check_publish_admission(uuid, provider, &allowlist)
            }
            Action::Publish {
                node,
                group_id,
                caps,
                auth,
                token_revoked,
                published_endpoints,
            } => {
                let ctx = SessionCtx::new(node, group_id.clone(), caps.clone())
                    .with_auth(auth.cloned(), token_revoked);
                let usage = UsageCheck {
                    active_sessions: None,
                    published_endpoints,
                };
                self.decide(&ctx, Capability::Publish, &usage)
            }
            Action::Relay {
                node,
                group_id,
                caps,
                auth,
                token_revoked,
            } => {
                let ctx = SessionCtx::new(node, group_id.clone(), caps.clone())
                    .with_auth(auth.cloned(), token_revoked);
                self.decide(&ctx, Capability::Relay, &UsageCheck::none())
            }
            Action::AuditExport { node, caps } => {
                let ctx = SessionCtx::new(node, GroupId::new(""), caps.clone());
                self.decide(&ctx, Capability::AuditExport, &UsageCheck::none())
            }
            Action::Capability {
                node,
                group_id,
                caps,
                capability,
            } => {
                let ctx = SessionCtx::new(node, group_id.clone(), caps.clone());
                self.decide(&ctx, capability, &UsageCheck::none())
            }
        }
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
    fn decide(&self, ctx: &SessionCtx, cap: Capability, usage: &UsageCheck) -> Decision {
        // Licensed-only capabilities are gated by the licence ceiling *before*
        // the local policy: no local document (and no expired licence) can
        // conjure them, and the distinct reason lets a UI say "upgrade" rather
        // than "not allowed".
        if licensed_only_capabilities().contains(&cap)
            && !license_ceiling(&self.license_state()).contains(cap)
        {
            return Decision::Deny(DenyReason::NotLicensed);
        }

        let policy = self.current();

        if let (Some(count), Some(limit)) = (usage.active_sessions, policy.quotas.max_sessions)
            && count >= limit
        {
            return Decision::Deny(DenyReason::QuotaExceeded);
        }

        // Managed auth: relay/publish need a valid, unexpired, unrevoked token
        // whose scopes contain the capability. `Mesh` never enters this block.
        if cap != Capability::Mesh
            && self.auth_required()
            && matches!(cap, Capability::Relay | Capability::Publish)
        {
            let Some(auth) = &ctx.auth else {
                return Decision::Deny(DenyReason::NotAuthenticated);
            };
            let cfg = self.auth_config();
            if ctx.token_revoked
                || self.now_secs() > auth.expires_at.saturating_add(cfg.clock_skew_secs)
            {
                return Decision::Deny(DenyReason::NotAuthenticated);
            }
            if !auth.scopes.contains(cap) {
                return Decision::Deny(DenyReason::NotEntitled);
            }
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
    fn check_publish_admission(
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
    /// The public ingress calls this on every request, so a licence or admin
    /// policy update applies to the next request without a restart.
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

// ---------------------------------------------------------------------------
// Effective policy = base ⊓ licence
// ---------------------------------------------------------------------------

/// The clock a production engine uses.
fn default_clock() -> ClockFn {
    Arc::new(meshly_core_common::license::now_secs)
}

fn effective_capabilities(
    base: &Policy,
    license: &LicenseState,
    explicit_capabilities: bool,
) -> CapabilitySet {
    let ceiling = license_ceiling(license);
    let mut caps = if explicit_capabilities {
        // Explicit choice, even when it equals the Free defaults: the
        // intersection, so neither side alone can grant a capability
        // (`AdminRemote` also needs managed mode, which the ceiling already
        // enforces).
        base.capabilities.intersection(&ceiling)
    } else {
        // No operator opinion: a valid licence elevates without duplicating
        // capability names in TOML.
        ceiling
    };
    // `Mesh` is the data plane and is never disableable.
    caps.insert(Capability::Mesh);
    caps
}

fn effective_quotas(base: &Policy, license: &LicenseState) -> QuotaTable {
    if let Some(payload) = license.payload().filter(|_| license.is_active()) {
        let license_audit = if payload.quotas.audit_retention_days == 0 {
            30
        } else {
            payload.quotas.audit_retention_days
        };
        let ceiling = QuotaTable {
            max_sessions: payload.quotas.max_sessions,
            publish_max_endpoints: payload.quotas.publish_max_endpoints,
            publish_max_conns: payload.quotas.publish_max_conns,
            relay_bytes_per_sec: payload.quotas.relay_bytes_per_sec,
            audit_retention_days: license_audit,
        };
        let mut quotas = base.quotas.clamp_to(&ceiling);
        // `0` means "unset" for audit retention, so a local `0` is replaced by
        // the licence value rather than clamping the licence away.
        quotas.audit_retention_days = if base.quotas.audit_retention_days == 0 {
            license_audit
        } else {
            base.quotas.audit_retention_days.min(license_audit)
        };
        quotas
    } else {
        // No active licence: the Free ceiling, clamped with the local policy
        // so an operator can always be stricter than Free.
        base.quotas.clamp_to(&QuotaTable::free_ceiling())
    }
}

fn effective_policy(base: &Policy, license: &LicenseState, explicit_capabilities: bool) -> Policy {
    let capabilities = effective_capabilities(base, license, explicit_capabilities);
    let quotas = effective_quotas(base, license);
    let elevated = capabilities != base.capabilities || quotas != base.quotas;
    let source = if base.source == PolicySource::Remote {
        PolicySource::Remote
    } else if license.is_active() && elevated {
        PolicySource::License
    } else {
        base.source
    };
    Policy {
        schema_version: base.schema_version,
        rev: base.rev,
        source,
        capabilities,
        quotas,
        publish_admission: base.publish_admission,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    use meshly_core_common::policy::{PolicySource, PublishAdmission};

    /// A clock the test moves by hand; the engine reads it on every access.
    fn clock_at(start: i64) -> (Arc<AtomicI64>, ClockFn) {
        let now = Arc::new(AtomicI64::new(start));
        let reader = now.clone();
        (now, Arc::new(move || reader.load(Ordering::SeqCst)))
    }

    fn id() -> EndpointId {
        iroh::SecretKey::generate().public()
    }

    fn policy_with(f: impl FnOnce(&mut Policy)) -> Policy {
        let mut policy = Policy::default_free();
        f(&mut policy);
        policy
    }

    fn ctx_with(caps: CapabilitySet) -> SessionCtx {
        SessionCtx::new(id(), GroupId::new("g1:test"), caps)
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
                Decision::Deny(DenyReason::NotLicensed),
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
            p.capabilities.insert(Capability::Relay);
        }));
        // A stale session snapshot that predates the policy update.
        let ctx = ctx_with([Capability::Mesh].into_iter().collect());
        assert_eq!(
            engine.decide(&ctx, Capability::Publish, &UsageCheck::none()),
            Decision::Deny(DenyReason::PolicyDenied)
        );
        let fresh = ctx_with(engine.session_caps());
        assert_eq!(
            engine.decide(&fresh, Capability::Publish, &UsageCheck::none()),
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
    fn replace_swaps_the_base_document() {
        let engine = PolicyEngine::default_free();
        assert!(engine.current().capabilities.contains(Capability::Publish));
        engine.replace(policy_with(|p| {
            p.source = PolicySource::Remote;
            p.rev = 3;
            p.capabilities.remove(Capability::Publish);
        }));
        let current = engine.current();
        assert_eq!(current.rev, 3);
        assert_eq!(current.source, PolicySource::Remote);
        assert!(!current.capabilities.contains(Capability::Publish));
    }

    // -- offline licence --------------------------------------------------

    fn license_payload(
        mode: ServerMode,
        capabilities: CapabilitySet,
        quotas: QuotaTable,
    ) -> meshly_core_common::license::LicensePayload {
        meshly_core_common::license::LicensePayload {
            schema_version: meshly_core_common::license::LICENSE_SCHEMA_VERSION,
            license_id: "lic-test".into(),
            subject: "acme".into(),
            plan: "pro".into(),
            mode,
            capabilities,
            quotas,
            issued_at: meshly_core_common::license::now_secs() - 60,
            expires_at: meshly_core_common::license::now_secs() + 365 * 86_400,
            node_ids: Vec::new(),
        }
    }

    fn valid_license(
        mode: ServerMode,
        capabilities: CapabilitySet,
        quotas: QuotaTable,
    ) -> LicenseState {
        let payload = license_payload(mode, capabilities, quotas);
        let remaining_secs = payload.expires_at - meshly_core_common::license::now_secs();
        LicenseState::Valid {
            payload,
            remaining_secs,
        }
    }

    fn pro_caps() -> CapabilitySet {
        [Capability::Metrics, Capability::AuditExport]
            .into_iter()
            .collect()
    }

    #[test]
    fn standalone_license_grants_metrics_and_audit_but_not_remote_admin() {
        let engine = PolicyEngine::from_local(Policy::default_free());
        assert_eq!(engine.effective_mode(), ServerMode::Standalone);
        engine.set_license(valid_license(
            ServerMode::Standalone,
            pro_caps(),
            QuotaTable::default(),
        ));
        assert_eq!(engine.effective_mode(), ServerMode::Standalone);

        let current = engine.current();
        assert_eq!(current.source, PolicySource::License);
        assert!(current.capabilities.contains(Capability::Metrics));
        assert!(current.capabilities.contains(Capability::AuditExport));
        assert!(!current.capabilities.contains(Capability::AdminRemote));
        // A licence with an unset audit retention gets the documented default.
        assert_eq!(current.quotas.audit_retention_days, 30);

        let ctx = ctx_with(engine.session_caps());
        for cap in [Capability::Metrics, Capability::AuditExport] {
            assert_eq!(
                engine.decide(&ctx, cap, &UsageCheck::none()),
                Decision::Allow,
                "{cap}"
            );
        }
        assert_eq!(
            engine.decide(&ctx, Capability::AdminRemote, &UsageCheck::none()),
            Decision::Deny(DenyReason::NotLicensed)
        );
        let snap = engine.license_snapshot();
        assert_eq!(snap.state, "valid");
        assert_eq!(snap.mode, ServerMode::Standalone);
        assert_eq!(snap.plan, "pro");
    }

    #[test]
    fn managed_license_grants_remote_admin() {
        let engine = PolicyEngine::from_local(Policy::default_free());
        engine.set_license(valid_license(
            ServerMode::Managed,
            [Capability::Metrics, Capability::AdminRemote]
                .into_iter()
                .collect(),
            QuotaTable::default(),
        ));
        assert_eq!(engine.effective_mode(), ServerMode::Managed);
        let ctx = ctx_with(engine.session_caps());
        assert_eq!(
            engine.decide(&ctx, Capability::AdminRemote, &UsageCheck::none()),
            Decision::Allow
        );
        assert_eq!(
            engine.decide(&ctx, Capability::Metrics, &UsageCheck::none()),
            Decision::Allow
        );
        assert_eq!(engine.license_snapshot().mode, ServerMode::Managed);
    }

    #[test]
    fn license_never_locks_core_capabilities() {
        let engine = PolicyEngine::from_local(Policy::default_free());
        // A payload that claims nothing still leaves the data plane intact.
        engine.set_license(valid_license(
            ServerMode::Managed,
            CapabilitySet::default(),
            QuotaTable::default(),
        ));
        let current = engine.current();
        for cap in [
            Capability::Mesh,
            Capability::Relay,
            Capability::Publish,
            Capability::Admin,
        ] {
            assert!(current.capabilities.contains(cap), "{cap}");
        }
        let ctx = ctx_with(engine.session_caps());
        assert_eq!(
            engine.decide(&ctx, Capability::Mesh, &UsageCheck::none()),
            Decision::Allow
        );
    }

    #[test]
    fn explicit_local_narrowing_wins_over_an_active_license() {
        let engine = PolicyEngine::from_local(policy_with(|p| {
            p.capabilities = [Capability::Mesh, Capability::Relay].into_iter().collect();
        }));
        engine.set_license(valid_license(
            ServerMode::Managed,
            [
                Capability::Metrics,
                Capability::AuditExport,
                Capability::AdminRemote,
            ]
            .into_iter()
            .collect(),
            QuotaTable::default(),
        ));
        let current = engine.current();
        assert!(!current.capabilities.contains(Capability::Metrics));
        assert!(!current.capabilities.contains(Capability::Publish));
        assert!(current.capabilities.contains(Capability::Mesh));

        // The licence *could* grant metrics, so this is the operator's "no",
        // not an upgrade prompt.
        let ctx = ctx_with(engine.session_caps());
        assert_eq!(
            engine.decide(&ctx, Capability::Metrics, &UsageCheck::none()),
            Decision::Deny(DenyReason::PolicyDenied)
        );
        assert_eq!(
            engine.decide(&ctx, Capability::Publish, &UsageCheck::none()),
            Decision::Deny(DenyReason::PolicyDenied)
        );
    }

    #[test]
    fn license_quotas_clamp_local_limits_both_ways() {
        let engine = PolicyEngine::from_local(policy_with(|p| {
            p.quotas.max_sessions = Some(50);
            p.quotas.publish_max_endpoints = None;
            p.quotas.relay_bytes_per_sec = Some(10_000);
        }));
        let license_quotas = QuotaTable {
            max_sessions: Some(20),
            publish_max_endpoints: Some(5),
            publish_max_conns: Some(4),
            relay_bytes_per_sec: Some(1_000),
            audit_retention_days: 7,
        };
        engine.set_license(valid_license(
            ServerMode::Standalone,
            pro_caps(),
            license_quotas,
        ));
        let current = engine.current();
        assert_eq!(current.quotas.max_sessions, Some(20));
        assert_eq!(current.quotas.publish_max_endpoints, Some(5));
        assert_eq!(current.quotas.publish_max_conns, Some(4));
        // Both sides are ceilings: the stricter (here the licence) wins.
        assert_eq!(current.quotas.relay_bytes_per_sec, Some(1_000));
        assert_eq!(current.quotas.audit_retention_days, 7);
        assert_eq!(engine.effective_publish_max_conns(8), 4);
        assert_eq!(engine.effective_relay_bps(Some(50_000)), Some(1_000));
        assert_eq!(engine.effective_relay_bps(Some(500)), Some(500));
    }

    #[test]
    fn expiry_downgrades_effective_policy_but_keeps_the_snapshot_working() {
        let now = 1_000_000;
        let mut payload = license_payload(
            ServerMode::Managed,
            [Capability::Metrics, Capability::AdminRemote]
                .into_iter()
                .collect(),
            QuotaTable {
                max_sessions: Some(100),
                ..QuotaTable::default()
            },
        );
        payload.expires_at = now + 60;
        let (clock, clock_fn) = clock_at(now);
        let engine = PolicyEngine::with_clock(
            Policy::default_free(),
            LicenseState::Valid {
                payload,
                remaining_secs: 60,
            },
            clock_fn,
        );
        assert_eq!(engine.effective_mode(), ServerMode::Managed);
        assert!(engine.current().capabilities.contains(Capability::Metrics));

        // Inside the warning window: still active.
        clock.store(now, Ordering::SeqCst);
        assert!(engine.refresh_license_at(now));
        assert_eq!(engine.license_snapshot().state, "expiring_soon");
        assert_eq!(engine.effective_mode(), ServerMode::Managed);
        assert!(engine.current().capabilities.contains(Capability::Metrics));

        // Past expiry: the downgrade is reported exactly once, and every read
        // already respects it.
        clock.store(now + 120, Ordering::SeqCst);
        assert!(engine.refresh_license_at(now + 120));
        assert_eq!(engine.license_snapshot().state, "expired");
        assert!(!engine.refresh_license_at(now + 180));
        assert_eq!(engine.effective_mode(), ServerMode::Standalone);
        let current = engine.current();
        assert_eq!(current.source, PolicySource::Local);
        assert!(!current.capabilities.contains(Capability::Metrics));
        assert_eq!(current.quotas.max_sessions, None);
        let ctx = ctx_with([Capability::Mesh].into_iter().collect());
        assert_eq!(
            engine.decide(&ctx, Capability::Metrics, &UsageCheck::none()),
            Decision::Deny(DenyReason::NotLicensed)
        );
        assert_eq!(
            engine.decide(&ctx, Capability::Mesh, &UsageCheck::none()),
            Decision::Allow
        );
    }

    #[test]
    fn expiry_takes_effect_immediately_without_a_monitor_tick() {
        let now = 2_000_000;
        let mut payload = license_payload(
            ServerMode::Managed,
            [Capability::Metrics, Capability::AdminRemote]
                .into_iter()
                .collect(),
            QuotaTable::default(),
        );
        payload.expires_at = now + 10;
        let (clock, clock_fn) = clock_at(now);
        let engine = PolicyEngine::with_clock(
            Policy::default_free(),
            LicenseState::Valid {
                payload,
                remaining_secs: 10,
            },
            clock_fn,
        );
        let ctx = ctx_with(engine.session_caps());
        assert_eq!(engine.effective_mode(), ServerMode::Managed);
        assert_eq!(
            engine.decide(&ctx, Capability::Metrics, &UsageCheck::none()),
            Decision::Allow
        );

        // The clock moves past expiry. No `refresh_license_at`, no monitor:
        // the very next read must already be downgraded.
        clock.store(now + 11, Ordering::SeqCst);
        assert_eq!(engine.effective_mode(), ServerMode::Standalone);
        assert_eq!(engine.license_snapshot().state, "expired");
        assert!(engine.license_snapshot().days_remaining.is_none());
        assert_eq!(
            engine.decide(&ctx, Capability::Metrics, &UsageCheck::none()),
            Decision::Deny(DenyReason::NotLicensed)
        );
        assert_eq!(
            engine.decide(&ctx, Capability::AdminRemote, &UsageCheck::none()),
            Decision::Deny(DenyReason::NotLicensed)
        );
        // Core capabilities are unaffected, and the stale session snapshot
        // still holds them.
        assert_eq!(
            engine.decide(&ctx, Capability::Mesh, &UsageCheck::none()),
            Decision::Allow
        );
    }

    #[test]
    fn explicit_free_capability_set_is_not_elevated_by_a_license() {
        // The operator explicitly configured exactly the Free set to keep
        // metrics/audit-export off *despite* holding a Pro licence.
        let engine = PolicyEngine::new_with_explicit_caps(
            Policy::default_free(),
            valid_license(
                ServerMode::Standalone,
                [Capability::Metrics, Capability::AuditExport]
                    .into_iter()
                    .collect(),
                QuotaTable::default(),
            ),
            true,
        );
        let current = engine.current();
        assert!(!current.capabilities.contains(Capability::Metrics));
        assert!(!current.capabilities.contains(Capability::AuditExport));
        assert!(current.capabilities.contains(Capability::Publish));

        let ctx = ctx_with(engine.session_caps());
        for cap in [Capability::Metrics, Capability::AuditExport] {
            assert_eq!(
                engine.decide(&ctx, cap, &UsageCheck::none()),
                Decision::Deny(DenyReason::PolicyDenied),
                "{cap}"
            );
        }
        // The same document without the explicit flag unlocks them.
        let implicit = PolicyEngine::new(
            Policy::default_free(),
            valid_license(
                ServerMode::Standalone,
                [Capability::Metrics].into_iter().collect(),
                QuotaTable::default(),
            ),
        );
        assert!(
            implicit
                .current()
                .capabilities
                .contains(Capability::Metrics)
        );
    }
}
