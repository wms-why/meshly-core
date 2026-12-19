//! Policy document model, quotas and decisions (absorbed from the old common crate).

use std::fmt;

use meshly_core_proto::policy::CapabilityParseError;
pub use meshly_core_proto::policy::{Capability, CapabilitySet};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Version of the policy document shape. A remote bundle with a different
/// `schema_version` is rejected rather than guessed at.
pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Errors raised while parsing or converting policy data.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error(
        "unknown capability {0:?} (expected one of: {} or the short forms)",
        known_capabilities().join(", ")
    )]
    UnknownCapability(String),
    #[error("unknown publish admission {0:?} (expected \"open\" or \"allowlist\")")]
    UnknownAdmission(String),
    #[error(
        "unsupported policy schema_version {0} (this server understands {POLICY_SCHEMA_VERSION})"
    )]
    UnsupportedSchema(u32),
}

impl From<CapabilityParseError> for PolicyError {
    fn from(err: CapabilityParseError) -> Self {
        Self::UnknownCapability(err.raw().to_string())
    }
}

fn known_capabilities() -> Vec<&'static str> {
    Capability::ALL.iter().map(|c| c.canonical_name()).collect()
}

// ---------------------------------------------------------------------------
// Quotas
// ---------------------------------------------------------------------------

/// Numeric caps. `None` means unlimited (∞) everywhere.
///
/// There is deliberately **no `max_groups`**: groups are unbounded on
/// self-hosted installs (decision 9), and group counts are a web
/// concern, not a data-plane quota.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaTable {
    /// Concurrent control sessions across all groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<u64>,
    /// Distinct published public endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_max_endpoints: Option<u64>,
    /// Concurrent requests per public endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_max_conns: Option<u32>,
    /// Reply bandwidth cap for relayed tunnels, bytes/second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_bytes_per_sec: Option<u64>,
    /// Audit retention in days. `0` = local rolling log only.
    #[serde(default)]
    pub audit_retention_days: u32,
}

impl QuotaTable {
    /// The unlimited ceiling used by Free/Pro standalone installs: every cap
    /// is ∞ and audit retention is 0. A licence or a remote bundle clamps a
    /// requested table against a ceiling without the call sites changing.
    pub fn free_ceiling() -> Self {
        Self::default()
    }

    /// `min(self, ceiling)` with `None` meaning ∞.
    pub fn clamp_to(&self, ceiling: &QuotaTable) -> QuotaTable {
        QuotaTable {
            max_sessions: clamp_u64(self.max_sessions, ceiling.max_sessions),
            publish_max_endpoints: clamp_u64(
                self.publish_max_endpoints,
                ceiling.publish_max_endpoints,
            ),
            publish_max_conns: clamp_u32(self.publish_max_conns, ceiling.publish_max_conns),
            relay_bytes_per_sec: clamp_u64(self.relay_bytes_per_sec, ceiling.relay_bytes_per_sec),
            audit_retention_days: self.audit_retention_days.min(ceiling.audit_retention_days),
        }
    }
}

/// `min(requested, ceiling)` where `None` is ∞.
pub fn clamp_u64(requested: Option<u64>, ceiling: Option<u64>) -> Option<u64> {
    match (requested, ceiling) {
        (Some(r), Some(c)) => Some(r.min(c)),
        (Some(r), None) => Some(r),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

/// `min(requested, ceiling)` where `None` is ∞.
pub fn clamp_u32(requested: Option<u32>, ceiling: Option<u32>) -> Option<u32> {
    match (requested, ceiling) {
        (Some(r), Some(c)) => Some(r.min(c)),
        (Some(r), None) => Some(r),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

// ---------------------------------------------------------------------------
// Admission + policy source + document
// ---------------------------------------------------------------------------

/// How a `Publish` request is admitted.
///
/// `Open` is the v1 behaviour and the default. `Allowlist` is an **explicit
/// opt-in**: only uuids pre-registered in `[[publish]]` (and, when the row
/// names one, that provider) may publish.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishAdmission {
    #[default]
    Open,
    Allowlist,
}

/// Where the currently applied policy came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// A local TOML `[policy]` section.
    #[default]
    Local,
    /// An offline licence file.
    License,
    /// An inbound HTTPS bundle from the web console.
    Remote,
}

/// The whole policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub rev: u64,
    #[serde(default)]
    pub source: PolicySource,
    #[serde(default)]
    pub capabilities: CapabilitySet,
    #[serde(default)]
    pub quotas: QuotaTable,
    #[serde(default)]
    pub publish_admission: PublishAdmission,
}

fn default_schema_version() -> u32 {
    POLICY_SCHEMA_VERSION
}

impl Policy {
    /// The Free standalone policy: mesh/relay/publish/admin, no quotas, open
    /// publish admission.
    pub fn default_free() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            rev: 0,
            source: PolicySource::Local,
            capabilities: CapabilitySet::free_defaults(),
            quotas: QuotaTable::default(),
            publish_admission: PublishAdmission::Open,
        }
    }

    /// Validate the document's shape/version.
    ///
    /// Remote bundles call this before applying a policy: a bundle built
    /// for a newer schema must be rejected, never guessed at. Local `[policy]`
    /// always produces the current schema, so this is cheap there.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::UnsupportedSchema(self.schema_version));
        }
        Ok(())
    }

    /// Whether `cap` is in the policy's capability set. `Mesh` is always
    /// present in an effective policy; callers should still use the engine
    /// (`PolicyEngine::decide`) so the invariant is enforced in one place.
    pub fn allows(&self, cap: Capability) -> bool {
        cap == Capability::Mesh || self.capabilities.contains(cap)
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::default_free()
    }
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

/// Why a decision was a denial. Stable strings so counters and the admin JSON
/// stay greppable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    /// The licence does not cover this server.
    NotLicensed,
    /// The principal is licensed but not entitled to this capability.
    NotEntitled,
    /// A numeric quota is exhausted.
    QuotaExceeded,
    /// The configured policy (local/remote) says no.
    PolicyDenied,
    /// No authenticated session/identity under managed auth.
    NotAuthenticated,
}

impl DenyReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            DenyReason::NotLicensed => "not_licensed",
            DenyReason::NotEntitled => "not_entitled",
            DenyReason::QuotaExceeded => "quota_exceeded",
            DenyReason::PolicyDenied => "policy_denied",
            DenyReason::NotAuthenticated => "not_authenticated",
        }
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The result of one gating evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow)
    }

    /// The denial reason, if any.
    pub fn reason(&self) -> Option<DenyReason> {
        match self {
            Decision::Allow => None,
            Decision::Deny(reason) => Some(*reason),
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotas_clamp_with_none_as_infinity() {
        assert_eq!(clamp_u64(None, None), None);
        assert_eq!(clamp_u64(Some(10), None), Some(10));
        assert_eq!(clamp_u64(None, Some(10)), Some(10));
        assert_eq!(clamp_u64(Some(10), Some(4)), Some(4));
        assert_eq!(clamp_u64(Some(4), Some(10)), Some(4));
        assert_eq!(clamp_u32(Some(64), Some(8)), Some(8));
        assert_eq!(clamp_u32(None, Some(8)), Some(8));
        assert_eq!(clamp_u32(Some(8), None), Some(8));
    }

    #[test]
    fn clamp_to_applies_the_ceiling_per_field() {
        let requested = QuotaTable {
            max_sessions: Some(100),
            publish_max_endpoints: None,
            publish_max_conns: Some(64),
            relay_bytes_per_sec: Some(1_000_000),
            audit_retention_days: 30,
        };
        let ceiling = QuotaTable {
            max_sessions: Some(10),
            publish_max_endpoints: Some(5),
            publish_max_conns: Some(8),
            relay_bytes_per_sec: None,
            audit_retention_days: 7,
        };
        let clamped = requested.clamp_to(&ceiling);
        assert_eq!(clamped.max_sessions, Some(10));
        assert_eq!(clamped.publish_max_endpoints, Some(5));
        assert_eq!(clamped.publish_max_conns, Some(8));
        assert_eq!(clamped.relay_bytes_per_sec, Some(1_000_000));
        assert_eq!(clamped.audit_retention_days, 7);

        // The Free ceiling never raises a self-hosted install's own caps.
        let free = requested.clamp_to(&QuotaTable::free_ceiling());
        assert_eq!(free.max_sessions, Some(100));
        assert_eq!(free.audit_retention_days, 0);
    }

    #[test]
    fn policy_serde_roundtrips_json_and_toml() {
        let policy = Policy {
            schema_version: POLICY_SCHEMA_VERSION,
            rev: 7,
            source: PolicySource::Remote,
            capabilities: [Capability::Mesh, Capability::Relay].into_iter().collect(),
            quotas: QuotaTable {
                max_sessions: Some(50),
                ..QuotaTable::default()
            },
            publish_admission: PublishAdmission::Allowlist,
        };

        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains("meshly.core.mesh"));
        assert!(json.contains("\"allowlist\""));
        let back: Policy = serde_json::from_str(&json).unwrap();
        assert_eq!(back, policy);

        let toml_doc = r#"
[policy]
schema_version = 1
rev = 7
source = "remote"
capabilities = ["meshly.core.mesh", "meshly.core.relay"]
publish_admission = "allowlist"

[policy.quotas]
max_sessions = 50
"#;
        #[derive(Deserialize)]
        struct Wrapper {
            policy: Policy,
        }
        let parsed: Wrapper = toml::from_str(toml_doc).unwrap();
        assert_eq!(parsed.policy, policy);
    }


    #[test]
    fn default_policy_matches_free_standalone() {
        let policy = Policy::default_free();
        assert_eq!(policy, Policy::default());
        assert_eq!(policy.schema_version, POLICY_SCHEMA_VERSION);
        assert_eq!(policy.rev, 0);
        assert_eq!(policy.source, PolicySource::Local);
        assert_eq!(policy.publish_admission, PublishAdmission::Open);
        assert_eq!(policy.quotas, QuotaTable::default());
        assert!(policy.allows(Capability::Mesh));
        assert!(policy.allows(Capability::Publish));
        assert!(!policy.allows(Capability::Metrics));
    }

    #[test]
    fn policy_validate_enforces_the_schema_version() {
        let valid = Policy::default_free();
        assert_eq!(valid.validate(), Ok(()));

        let mut newer = Policy::default_free();
        newer.schema_version = POLICY_SCHEMA_VERSION + 1;
        assert_eq!(
            newer.validate(),
            Err(PolicyError::UnsupportedSchema(POLICY_SCHEMA_VERSION + 1))
        );

        let mut older = Policy::default_free();
        older.schema_version = 0;
        assert!(matches!(
            older.validate(),
            Err(PolicyError::UnsupportedSchema(0))
        ));
    }

    #[test]
    fn deny_reason_strings_are_stable() {
        assert_eq!(DenyReason::NotLicensed.as_str(), "not_licensed");
        assert_eq!(DenyReason::NotEntitled.as_str(), "not_entitled");
        assert_eq!(DenyReason::QuotaExceeded.as_str(), "quota_exceeded");
        assert_eq!(DenyReason::PolicyDenied.as_str(), "policy_denied");
        assert_eq!(DenyReason::NotAuthenticated.as_str(), "not_authenticated");
        assert_eq!(DenyReason::PolicyDenied.to_string(), "policy_denied");
        assert!(Decision::Allow.is_allowed());
        assert_eq!(
            Decision::Deny(DenyReason::QuotaExceeded).reason(),
            Some(DenyReason::QuotaExceeded)
        );
        assert!(!Decision::Deny(DenyReason::PolicyDenied).is_allowed());
    }
}
