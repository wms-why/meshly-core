//! Capability catalog, quotas, and the policy document.
//!
//! This module is the single vocabulary for feature gating. The server
//! *evaluates* policy; clients only carry whatever capability snapshot the
//! server handed them, and the web/desktop front ends render it. Adding a new
//! switch starts here, in [`Capability`], and must be enforced at one of the
//! three documented gating points (see `docs/policy-and-licensing.md`).
//!
//! Three distinct things live here, and they are deliberately not the same
//! kind of thing (see `the policy design notes` §1):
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
    pub fn parse(s: &str) -> Result<Self, CapabilityParseError> {
        let trimmed = s.trim();
        match trimmed {
            "mesh" | "meshly.core.mesh" => Ok(Capability::Mesh),
            "relay" | "meshly.core.relay" => Ok(Capability::Relay),
            "publish" | "meshly.core.publish" => Ok(Capability::Publish),
            "admin" | "meshly.core.admin" => Ok(Capability::Admin),
            "admin-remote" | "meshly.core.admin-remote" => Ok(Capability::AdminRemote),
            "metrics" | "meshly.core.metrics" => Ok(Capability::Metrics),
            "audit-export" | "meshly.core.audit-export" => Ok(Capability::AuditExport),
            other => Err(CapabilityParseError {
                raw: other.to_string(),
            }),
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl FromStr for Capability {
    type Err = CapabilityParseError;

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


/// Error returned when a capability spelling is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityParseError {
    raw: String,
}

impl CapabilityParseError {
    pub fn raw(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for CapabilityParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let known = Capability::ALL
            .iter()
            .map(|c| c.canonical_name())
            .collect::<Vec<_>>()
            .join(", ");
        write!(
            f,
            "unknown capability {:?} (expected one of: {} or the short forms)",
            self.raw, known
        )
    }
}

impl std::error::Error for CapabilityParseError {}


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
            let err = Capability::parse(bad).expect_err("bad capability must be rejected");
            assert!(
                err.to_string().contains("unknown capability"),
                "{bad:?} should be rejected: {err}"
            );
        }
        let err = Capability::parse("nope").unwrap_err();
        assert!(err.to_string().contains("\"nope\""));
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
    fn capability_set_accepts_short_names_on_deserialize() {
        let set: CapabilitySet =
            serde_json::from_str(r#"["mesh","meshly.core.relay","admin"]"#).unwrap();
        assert_eq!(set.short_names(), vec!["mesh", "relay", "admin"]);
        let err = serde_json::from_str::<CapabilitySet>(r#"["mesh","bogus"]"#).unwrap_err();
        assert!(err.to_string().contains("unknown capability"), "{err}");
    }
}
