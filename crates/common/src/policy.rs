//! Capability catalog, quotas, and the policy document.
//!
//! This module is the single vocabulary for feature gating. The server
//! *evaluates* policy; clients only carry whatever capability snapshot the
//! server handed them, and the web/desktop front ends render it. Adding a new
//! switch starts here, in [`Capability`], and must be enforced at one of the
//! three documented gating points (see `docs/policy-and-licensing.md`).
//!
//! Three distinct things live here, and they are deliberately not the same
//! kind of thing (see `docs/open-core-feature-gating.md` §1):
//!
//! | Concept | Question it answers | Licence may lock it? |
//! | --- | --- | --- |
//! | [`Capability`] | *may this happen at all?* | yes, except the core data plane |
//! | [`QuotaTable`] | *how much may happen?* | mechanism only; Free = ∞ |
//! | [`PublishAdmission`] | *which data is allowed?* | no — it is a security posture |
//!
//! The document itself ([`Policy`]) is plain serde data so the exact same
//! shape can arrive from a local TOML `[policy]` section, an offline licence,
//! or an inbound HTTPS policy bundle from the web console.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Version of the policy document shape. A remote bundle with a different
/// `schema_version` is rejected rather than guessed at.
pub const POLICY_SCHEMA_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

/// One gated capability.
///
/// Wire/wire-adjacent names are canonical (`meshly.core.<name>`); the short
/// form (`<name>`) is accepted as input so hand-written TOML stays readable.
/// Display and serialization always use the canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// Control plane + direct P2P networking. Never disableable.
    Mesh,
    /// Relay fallback (`meshly-core/data`).
    Relay,
    /// Public HTTP publishing (`uuid` + `AuthRelay`).
    Publish,
    /// Local administration (`meshly-core-server admin`, local protocol).
    Admin,
    /// Inbound HTTPS administration (web / remote `ctl`).
    AdminRemote,
    /// Metrics export.
    Metrics,
    /// Audit export.
    AuditExport,
}

impl Capability {
    /// Every supported capability, in catalogue order. A server reports this
    /// set so a peer knows which keys it may send.
    pub const ALL: &'static [Capability] = &[
        Capability::Mesh,
        Capability::Relay,
        Capability::Publish,
        Capability::Admin,
        Capability::AdminRemote,
        Capability::Metrics,
        Capability::AuditExport,
    ];

    /// Canonical name, `meshly.core.<short>`.
    pub fn canonical_name(self) -> &'static str {
        match self {
            Capability::Mesh => "meshly.core.mesh",
            Capability::Relay => "meshly.core.relay",
            Capability::Publish => "meshly.core.publish",
            Capability::Admin => "meshly.core.admin",
            Capability::AdminRemote => "meshly.core.admin-remote",
            Capability::Metrics => "meshly.core.metrics",
            Capability::AuditExport => "meshly.core.audit-export",
        }
    }

    /// Short name, used in hand-written config and logs.
    pub fn short_name(self) -> &'static str {
        match self {
            Capability::Mesh => "mesh",
            Capability::Relay => "relay",
            Capability::Publish => "publish",
            Capability::Admin => "admin",
            Capability::AdminRemote => "admin-remote",
            Capability::Metrics => "metrics",
            Capability::AuditExport => "audit-export",
        }
    }

    /// Parse either the canonical or the short spelling.
    ///
    /// Unknown names are an error rather than a silently ignored key: a typo
    /// in `[policy] capabilities` must fail config validation, not quietly
    /// gate the wrong thing.
    pub fn parse(s: &str) -> Result<Self, PolicyError> {
        let trimmed = s.trim();
        match trimmed {
            "mesh" | "meshly.core.mesh" => Ok(Capability::Mesh),
            "relay" | "meshly.core.relay" => Ok(Capability::Relay),
            "publish" | "meshly.core.publish" => Ok(Capability::Publish),
            "admin" | "meshly.core.admin" => Ok(Capability::Admin),
            "admin-remote" | "meshly.core.admin-remote" => Ok(Capability::AdminRemote),
            "metrics" | "meshly.core.metrics" => Ok(Capability::Metrics),
            "audit-export" | "meshly.core.audit-export" => Ok(Capability::AuditExport),
            other => Err(PolicyError::UnknownCapability(other.to_string())),
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl FromStr for Capability {
    type Err = PolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Capability::parse(s)
    }
}

impl Serialize for Capability {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.canonical_name())
    }
}

impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Capability::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// A deterministic set of capabilities.
///
/// Backed by `BTreeSet` so serialization, `--status` output and policy `rev`
/// comparisons are stable across runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilitySet {
    inner: BTreeSet<Capability>,
}

impl CapabilitySet {
    /// The Free standalone baseline: core data plane plus local admin.
    ///
    /// `admin-remote`, `metrics` and `audit-export` are Pro/managed features
    /// and are therefore off by default.
    pub fn free_defaults() -> Self {
        Self::from([
            Capability::Mesh,
            Capability::Relay,
            Capability::Publish,
            Capability::Admin,
        ])
    }

    /// The empty set (used for defaulted/denied sessions).
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn contains(&self, cap: Capability) -> bool {
        self.inner.contains(&cap)
    }

    pub fn insert(&mut self, cap: Capability) -> bool {
        self.inner.insert(cap)
    }

    pub fn remove(&mut self, cap: Capability) -> bool {
        self.inner.remove(&cap)
    }

    pub fn iter(&self) -> impl Iterator<Item = Capability> + '_ {
        self.inner.iter().copied()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Every capability present in either set.
    pub fn union(&self, other: &CapabilitySet) -> CapabilitySet {
        Self {
            inner: self.inner.union(&other.inner).copied().collect(),
        }
    }

    /// Every capability present in both sets.
    pub fn intersection(&self, other: &CapabilitySet) -> CapabilitySet {
        Self {
            inner: self.inner.intersection(&other.inner).copied().collect(),
        }
    }

    /// Short names, in catalogue order, for logs and `--status`.
    pub fn short_names(&self) -> Vec<&'static str> {
        self.inner.iter().map(|c| c.short_name()).collect()
    }
}

impl FromIterator<Capability> for CapabilitySet {
    fn from_iter<I: IntoIterator<Item = Capability>>(iter: I) -> Self {
        Self {
            inner: iter.into_iter().collect(),
        }
    }
}

impl From<[Capability; 4]> for CapabilitySet {
    fn from(list: [Capability; 4]) -> Self {
        list.into_iter().collect()
    }
}

impl IntoIterator for CapabilitySet {
    type Item = Capability;
    type IntoIter = std::collections::btree_set::IntoIter<Capability>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

impl Serialize for CapabilitySet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(self.inner.len()))?;
        for cap in &self.inner {
            seq.serialize_element(cap)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for CapabilitySet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Vec::<Capability>::deserialize(d)?;
        Ok(raw.into_iter().collect())
    }
}

// ---------------------------------------------------------------------------
// Quotas
// ---------------------------------------------------------------------------

/// Numeric caps. `None` means unlimited (∞) everywhere.
///
/// There is deliberately **no `max_groups`**: groups are unbounded on
/// self-hosted installs (decision 9), and managed group counts are a web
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

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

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

fn known_capabilities() -> Vec<&'static str> {
    Capability::ALL.iter().map(|c| c.canonical_name()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_parses_both_spellings() {
        for cap in Capability::ALL {
            assert_eq!(Capability::parse(cap.canonical_name()).unwrap(), *cap);
            assert_eq!(Capability::parse(cap.short_name()).unwrap(), *cap);
            assert_eq!(cap.to_string(), cap.canonical_name());
        }
        // Whitespace around a TOML value is trimmed.
        assert_eq!(Capability::parse(" mesh ").unwrap(), Capability::Mesh);
        assert_eq!("relay".parse::<Capability>().unwrap(), Capability::Relay);
    }

    #[test]
    fn capability_rejects_unknown_names() {
        for bad in ["", "meshly.core.nope", "relayx", "Mesh", "meshly.core"] {
            assert!(
                matches!(
                    Capability::parse(bad),
                    Err(PolicyError::UnknownCapability(_))
                ),
                "{bad:?} should be rejected"
            );
        }
        assert!(matches!(
            Capability::parse("nope"),
            Err(PolicyError::UnknownCapability(ref s)) if s == "nope"
        ));
    }

    #[test]
    fn free_defaults_are_the_documented_set() {
        let set = CapabilitySet::free_defaults();
        assert_eq!(set.len(), 4);
        assert!(set.contains(Capability::Mesh));
        assert!(set.contains(Capability::Relay));
        assert!(set.contains(Capability::Publish));
        assert!(set.contains(Capability::Admin));
        assert!(!set.contains(Capability::AdminRemote));
        assert!(!set.contains(Capability::Metrics));
        assert!(!set.contains(Capability::AuditExport));
        assert_eq!(set.short_names(), vec!["mesh", "relay", "publish", "admin"]);
    }

    #[test]
    fn capability_set_union_and_intersection() {
        let mut a = CapabilitySet::free_defaults();
        a.remove(Capability::Relay);
        let mut b = CapabilitySet::empty();
        b.insert(Capability::Relay);
        b.insert(Capability::Metrics);
        assert_eq!(b.len(), 2);
        assert!(!a.is_empty());
        assert_eq!(a.union(&b).len(), 5);
        assert!(a.intersection(&b).is_empty());
        b.insert(Capability::Publish);
        assert_eq!(a.intersection(&b).short_names(), vec!["publish"]);
    }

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
    fn capability_set_accepts_short_names_on_deserialize() {
        let set: CapabilitySet =
            serde_json::from_str(r#"["mesh","meshly.core.relay","admin"]"#).unwrap();
        assert_eq!(set.short_names(), vec!["mesh", "relay", "admin"]);
        let err = serde_json::from_str::<CapabilitySet>(r#"["mesh","bogus"]"#).unwrap_err();
        assert!(err.to_string().contains("unknown capability"), "{err}");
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
