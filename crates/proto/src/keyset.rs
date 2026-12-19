//! Shared key identifiers (`kid`) and trusted verifying-key sets.
//!
//! The cross-repo contract is `tests/contracts/key-rotation.json`: a `kid` is
//! 1..=32 ASCII bytes matching `^[a-z0-9][a-z0-9._-]{0,31}$`. Entitlement
//! tokens and admin requests both select a verifying key by `kid`; objects
//! without a `kid` are accepted only from an explicitly configured legacy key,
//! never by trying every key in the set.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Shortest accepted key id.
pub const MIN_KEY_ID_LEN: usize = 1;
/// Longest accepted key id, in ASCII bytes.
pub const MAX_KEY_ID_LEN: usize = 32;

/// Why a key id is not valid under the key-rotation contract.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KeyIdError {
    #[error("key id must not be empty")]
    Empty,
    #[error("key id must be at most {MAX_KEY_ID_LEN} characters")]
    TooLong,
    #[error("key id must start with a lowercase ASCII letter or digit")]
    InvalidStart,
    #[error("key id may only contain lowercase ASCII letters, digits, '.', '_' or '-'")]
    InvalidChar,
}

/// A validated key identifier (`kid`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(String);

impl KeyId {
    /// Validate and construct a key id.
    pub fn new(value: &str) -> Result<Self, KeyIdError> {
        let bytes = value.as_bytes();
        if bytes.is_empty() {
            return Err(KeyIdError::Empty);
        }
        if bytes.len() > MAX_KEY_ID_LEN {
            return Err(KeyIdError::TooLong);
        }
        let first = bytes[0];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(KeyIdError::InvalidStart);
        }
        let rest_ok = bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
        if !rest_ok {
            return Err(KeyIdError::InvalidChar);
        }
        Ok(Self(value.to_owned()))
    }

    /// The key id as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for KeyId {
    type Err = KeyIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl AsRef<str> for KeyId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<KeyId> for String {
    fn from(kid: KeyId) -> Self {
        kid.0
    }
}

impl Serialize for KeyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for KeyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(&raw).map_err(serde::de::Error::custom)
    }
}

/// Whether a trusted key is currently signing (`active`) or only still
/// verifying old artifacts (`retiring`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    #[default]
    Active,
    Retiring,
}

/// One key in a [`KeySet`]. `Debug` never prints key bytes.
#[derive(Clone)]
pub struct KeySetEntry {
    pub key: VerifyingKey,
    pub status: KeyStatus,
}

impl fmt::Debug for KeySetEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySetEntry")
            .field("status", &self.status)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Why a key could not be inserted into a [`KeySet`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KeySetError {
    #[error("duplicate key id `{0}`")]
    DuplicateKeyId(KeyId),
}

/// Why a `kid`-selected lookup failed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KeySelectionError {
    #[error("invalid key id: {0}")]
    InvalidKeyId(#[from] KeyIdError),
    #[error("unknown key id `{0}`")]
    UnknownKeyId(KeyId),
    #[error("key id is required when no legacy key is configured")]
    MissingKeyId,
}

/// A trusted verifying-key set with unique `kid`s and an optional explicit
/// legacy key for objects that carry no `kid`.
#[derive(Clone, Default)]
pub struct KeySet {
    entries: BTreeMap<KeyId, KeySetEntry>,
    legacy: Option<VerifyingKey>,
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<_> = self
            .entries
            .iter()
            .map(|(kid, entry)| (kid, entry.status))
            .collect();
        f.debug_struct("KeySet")
            .field("keys", &kids)
            .field("legacy_configured", &self.legacy.is_some())
            .finish()
    }
}

impl KeySet {
    /// An empty key set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one key under `kid`; duplicate ids are rejected.
    pub fn insert(
        &mut self,
        kid: KeyId,
        key: VerifyingKey,
        status: KeyStatus,
    ) -> Result<(), KeySetError> {
        if self.entries.contains_key(&kid) {
            return Err(KeySetError::DuplicateKeyId(kid));
        }
        self.entries.insert(kid, KeySetEntry { key, status });
        Ok(())
    }

    /// Add an active key under `kid`; duplicate ids are rejected.
    pub fn insert_active(&mut self, kid: KeyId, key: VerifyingKey) -> Result<(), KeySetError> {
        self.insert(kid, key, KeyStatus::Active)
    }

    /// Set the explicit key used for legacy objects with no `kid`.
    pub fn set_legacy_key(&mut self, key: VerifyingKey) {
        self.legacy = Some(key);
    }

    /// Builder form of [`KeySet::set_legacy_key`].
    pub fn with_legacy_key(mut self, key: VerifyingKey) -> Self {
        self.set_legacy_key(key);
        self
    }

    /// The explicit legacy key, if configured.
    pub fn legacy_key(&self) -> Option<&VerifyingKey> {
        self.legacy.as_ref()
    }

    /// Whether an explicit legacy key is configured.
    pub fn has_legacy_key(&self) -> bool {
        self.legacy.is_some()
    }

    /// Look up one entry by `kid`.
    pub fn get(&self, kid: &KeyId) -> Option<&KeySetEntry> {
        self.entries.get(kid)
    }

    /// Look up one verifying key by `kid`.
    pub fn lookup(&self, kid: &KeyId) -> Option<&VerifyingKey> {
        self.entries.get(kid).map(|entry| &entry.key)
    }

    /// Resolve the verifying key for an object that may carry a `kid`.
    ///
    /// A present `kid` selects exactly that key (unknown ids fail closed).
    /// An absent `kid` uses only the explicit legacy key, never the set.
    pub fn resolve(&self, kid: Option<&str>) -> Result<&VerifyingKey, KeySelectionError> {
        match kid {
            Some(raw) => {
                let kid = KeyId::new(raw)?;
                self.lookup(&kid)
                    .ok_or(KeySelectionError::UnknownKeyId(kid))
            }
            None => self
                .legacy
                .as_ref()
                .ok_or(KeySelectionError::MissingKeyId),
        }
    }

    /// Number of trusted keys, including the legacy key when configured.
    pub fn len(&self) -> usize {
        self.entries.len() + usize::from(self.legacy.is_some())
    }

    /// Whether no key at all is configured.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.legacy.is_none()
    }

    /// Whether at least one key (set entry or legacy default) is configured.
    pub fn has_any_key(&self) -> bool {
        !self.is_empty()
    }

    /// Iterate over configured `kid`s in deterministic order.
    pub fn kids(&self) -> impl Iterator<Item = &KeyId> {
        self.entries.keys()
    }

    /// Iterate over `(kid, entry)` pairs in deterministic order.
    pub fn entries(&self) -> impl Iterator<Item = (&KeyId, &KeySetEntry)> {
        self.entries.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(byte: u8) -> VerifyingKey {
        SigningKey::from_bytes(&[byte; 32]).verifying_key()
    }

    #[test]
    fn key_id_accepts_the_contract_alphabet_and_lengths() {
        for ok in [
            "a",
            "0",
            "active-2025",
            "retiring.key_1",
            &"a".repeat(MAX_KEY_ID_LEN),
        ] {
            let kid = KeyId::new(ok).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
            assert_eq!(kid.as_str(), ok);
            assert_eq!(ok.parse::<KeyId>().unwrap(), kid);
        }
    }

    #[test]
    fn key_id_rejects_bad_shape() {
        assert_eq!(KeyId::new(""), Err(KeyIdError::Empty));
        assert_eq!(
            KeyId::new(&"a".repeat(MAX_KEY_ID_LEN + 1)),
            Err(KeyIdError::TooLong)
        );
        for bad in ["Upper", "A", "-lead", "_lead", ".lead", "has space", "tab\there"] {
            assert!(KeyId::new(bad).is_err(), "{bad:?}");
        }
        for bad in ["a/b", "a:b", "a+b", "aé", "a\u{7f}", "a\nb"] {
            assert!(KeyId::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn key_id_serde_round_trips_and_rejects_invalid() {
        let kid = KeyId::new("active-1").unwrap();
        let json = serde_json::to_string(&kid).unwrap();
        assert_eq!(json, "\"active-1\"");
        assert_eq!(serde_json::from_str::<KeyId>(&json).unwrap(), kid);
        assert!(serde_json::from_str::<KeyId>("\"UPPER\"").is_err());
        assert!(serde_json::from_str::<KeyId>("\"\"").is_err());
    }

    #[test]
    fn duplicate_kids_are_rejected() {
        let mut set = KeySet::new();
        let kid = KeyId::new("active-1").unwrap();
        set.insert(kid.clone(), key(1), KeyStatus::Active).unwrap();
        assert_eq!(
            set.insert(kid.clone(), key(2), KeyStatus::Retiring),
            Err(KeySetError::DuplicateKeyId(kid))
        );
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn resolve_selects_by_kid_and_never_falls_back_to_the_set() {
        let mut set = KeySet::new();
        let active = KeyId::new("active-1").unwrap();
        let retiring = KeyId::new("retiring-1").unwrap();
        set.insert(active.clone(), key(1), KeyStatus::Active).unwrap();
        set.insert(retiring.clone(), key(2), KeyStatus::Retiring).unwrap();

        assert_eq!(set.resolve(Some("active-1")).unwrap(), &key(1));
        assert_eq!(set.resolve(Some("retiring-1")).unwrap(), &key(2));
        assert_eq!(
            set.resolve(Some("missing")),
            Err(KeySelectionError::UnknownKeyId(
                KeyId::new("missing").unwrap()
            ))
        );
        assert_eq!(
            set.resolve(None),
            Err(KeySelectionError::MissingKeyId),
            "an entry in the set is not a legacy default"
        );
        assert!(matches!(
            set.resolve(Some("UPPER")),
            Err(KeySelectionError::InvalidKeyId(_))
        ));

        let mut with_legacy = set.clone();
        with_legacy.set_legacy_key(key(9));
        assert_eq!(with_legacy.resolve(None).unwrap(), &key(9));
        assert_eq!(
            with_legacy.resolve(Some("missing")),
            Err(KeySelectionError::UnknownKeyId(
                KeyId::new("missing").unwrap()
            ))
        );
        assert_eq!(with_legacy.len(), 3);
        assert!(with_legacy.get(&active).is_some());
        assert_eq!(with_legacy.get(&active).unwrap().status, KeyStatus::Active);
        assert_eq!(with_legacy.get(&retiring).unwrap().status, KeyStatus::Retiring);
    }

    #[test]
    fn debug_reports_kids_and_status_without_key_bytes() {
        let mut set = KeySet::new();
        set.insert(
            KeyId::new("active-1").unwrap(),
            key(7),
            KeyStatus::Active,
        )
        .unwrap();
        set.set_legacy_key(key(8));
        let debug = format!("{set:?}");
        assert!(debug.contains("active-1"));
        assert!(debug.contains("legacy_configured: true"));
        assert!(!debug.contains("VerifyingKey"));
        assert!(!debug.contains(&hex::encode(key(7).to_bytes())));
    }
}
