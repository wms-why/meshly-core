//! Node-group key derivation.
//!
//! A **group** is defined by a `(name, password)` pair. From that pair two
//! domain-separated keys are derived:
//!
//! | Key         | Derived with                  | Who holds it          | Purpose |
//! |-------------|-------------------------------|-----------------------|---------|
//! | `scope_key` | `b"meshly/group-scope-v1"`    | client **and** server | opaque group identifier on the control plane |
//! | `data_key`  | `b"meshly/group-data-v1"`     | client only           | default HMAC secret on the P2P data plane |
//!
//! Both use `HMAC-SHA256` over a length-prefixed canonical encoding of the
//! inputs, so the server never learns the password and a compromised server
//! cannot impersonate a group member. The two keys are derived
//! independently: `scope_key` reveals nothing about `data_key`.
//!
//! ## Canonical input encoding
//!
//! ```text
//! msg = u32_be(utf8_len(name)) || utf8(name)
//!     || u32_be(utf8_len(password)) || utf8(password)
//! ```
//!
//! The length prefixes make the encoding unambiguous even when the inputs
//! contain `:`, `\0`, or any other separator we might otherwise have used
//! (`("a:b", "c")` and `("a", "b:c")` hash to different keys).
//!
//! ## Cross-language parity
//!
//! `meshly-web` derives the same keys with WebCrypto `crypto.subtle`. The
//! pinned vectors in the tests below are the contract: any change to the
//! encoding, the domain strings, or the hex casing breaks both the Rust and
//! the TypeScript implementation, which is the point.
//!
//! ## Legacy `group_token`
//!
//! Before groups existed, clients authenticated with an operator-chosen
//! `group_token`. That key space is still supported, but a derived
//! `scope_key` always starts with [`SCOPE_KEY_PREFIX`] (`"g1:"`) so the two
//! can never be confused: configuration validators reject a legacy
//! `group_token` that starts with that prefix.
//!
//! ## Account groups
//!
//! An authenticated node belongs to the automatic group of its account
//! (`sub`). Its scope key is derived by [`account_group_scope`] under a
//! separate reserved [`ACCOUNT_SCOPE_PREFIX`] (`"u1:"`), so a client-supplied
//! `group_token` can never collide with an account group.

use std::fmt;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Prefix on every derived scope key. Legacy `group_token` values must not
/// start with this, and [`is_derived_scope_key`] enforces the exact shape.
pub const SCOPE_KEY_PREFIX: &str = "g1:";

/// Prefix on every automatic account-group scope key. Reserved: a client
/// `group_token` must never start with this.
pub const ACCOUNT_SCOPE_PREFIX: &str = "u1:";
/// Domain-separation prefix for [`account_group_scope`].
pub const ACCOUNT_SCOPE_DOMAIN: &[u8] = b"meshly-account-group\0";

/// Domain-separation key for [`derive_scope_key`].
pub const SCOPE_DOMAIN: &[u8] = b"meshly/group-scope-v1";
/// Domain-separation key for [`derive_data_key`].
pub const DATA_DOMAIN: &[u8] = b"meshly/group-data-v1";
/// Domain-separation key for [`derive_account_data_key`].
pub const ACCOUNT_DATA_DOMAIN: &[u8] = b"meshly/account-data-v1";
/// Domain-separation prefix for server-minted static [`GroupId`]s.
const GROUP_ID_DOMAIN: &[u8] = b"meshly/group-id-v1\0";

/// Maximum group-name length in UTF-8 bytes.
pub const MAX_NAME_LEN: usize = 64;
/// Maximum group-password length in UTF-8 bytes.
pub const MAX_PASSWORD_LEN: usize = 256;

/// Why a `(name, password)` pair cannot be used to derive group keys.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GroupError {
    #[error("group name is empty (or only whitespace)")]
    EmptyName,
    #[error("group name is {0} bytes; the maximum is {MAX_NAME_LEN}")]
    NameTooLong(usize),
    #[error("group name contains a control character")]
    NameControlChar,
    #[error("group password is empty")]
    EmptyPassword,
    #[error("group password is {0} bytes; the maximum is {MAX_PASSWORD_LEN}")]
    PasswordTooLong(usize),
}

/// Validate a group name: non-empty after trimming, at most
/// [`MAX_NAME_LEN`] UTF-8 bytes, and free of control characters.
///
/// Spaces *inside* a name are allowed (`"home lab"`); leading and trailing
/// whitespace is allowed too, but a name that is only whitespace is rejected
/// because it is indistinguishable from "no name" in the UI.
pub fn validate_group_name(name: &str) -> Result<(), GroupError> {
    if name.trim().is_empty() {
        return Err(GroupError::EmptyName);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(GroupError::NameTooLong(name.len()));
    }
    if name.chars().any(char::is_control) {
        return Err(GroupError::NameControlChar);
    }
    Ok(())
}

/// Validate a group password: non-empty and at most [`MAX_PASSWORD_LEN`]
/// UTF-8 bytes. Any character is allowed — this is an opaque secret, not a
/// display string.
pub fn validate_group_password(password: &str) -> Result<(), GroupError> {
    if password.is_empty() {
        return Err(GroupError::EmptyPassword);
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(GroupError::PasswordTooLong(password.len()));
    }
    Ok(())
}

/// The length-prefixed canonical encoding of `(name, password)`.
///
/// Public so `meshly-web`'s parity tests and future tooling can reproduce
/// the exact bytes. Prefer [`derive_scope_key`] / [`derive_data_key`].
pub fn canonical_message(name: &str, password: &str) -> Result<Vec<u8>, GroupError> {
    validate_group_name(name)?;
    validate_group_password(password)?;
    let mut msg = Vec::with_capacity(8 + name.len() + password.len());
    // Callers validated the lengths, so the `as u32` conversions cannot
    // truncate; the bounds are checked above.
    msg.extend_from_slice(&(name.len() as u32).to_be_bytes());
    msg.extend_from_slice(name.as_bytes());
    msg.extend_from_slice(&(password.len() as u32).to_be_bytes());
    msg.extend_from_slice(password.as_bytes());
    Ok(msg)
}

/// Derive the group's control-plane `scope_key`: `"g1:"` plus 64 lowercase
/// hex characters (67 bytes of ASCII).
///
/// This is what a client sends in `Hello.group_token` and what the server
/// indexes groups by. It identifies a group but cannot be used to
/// authenticate on the data plane.
pub fn derive_scope_key(name: &str, password: &str) -> Result<String, GroupError> {
    let raw = derive(name, password, SCOPE_DOMAIN)?;
    Ok(format!("{SCOPE_KEY_PREFIX}{}", hex::encode(raw)))
}

/// Derive the account group's control-plane scope key from a verified
/// entitlement `sub` (user id): `"u1:"` plus 64 lowercase hex characters.
///
/// The hash is domain-separated (`ACCOUNT_SCOPE_DOMAIN || user_id`) and the
/// `u1:` prefix is reserved, so a client-chosen manual `group_token` can never
/// collide with an account group.
pub fn account_group_scope(user_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ACCOUNT_SCOPE_DOMAIN);
    hasher.update(user_id.as_bytes());
    let raw = hasher.finalize();
    format!("{ACCOUNT_SCOPE_PREFIX}{}", hex::encode(raw))
}

/// Derive the account group's `data_key` from an entitlement token's `akid`
/// claim (32 bytes of random per-account key material).
///
/// Uses its own domain (`ACCOUNT_DATA_DOMAIN`), separate from the group
/// `data_key` derivation, so the two key spaces can never collide. Never
/// derive this from `sub`: `sub` is public and anyone who knows it could
/// otherwise bypass the control plane and pass a provider's HMAC check.
///
/// Never send this to the server and never log it.
pub fn derive_account_data_key(akid: &[u8; 32]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(ACCOUNT_DATA_DOMAIN)
        .expect("HMAC accepts any key length");
    mac.update(akid);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Derive the group's `data_key`: the default HMAC secret every member of
/// the group uses on the P2P data plane.
///
/// Never send this to the server and never log it.
pub fn derive_data_key(name: &str, password: &str) -> Result<[u8; 32], GroupError> {
    derive(name, password, DATA_DOMAIN)
}

fn derive(name: &str, password: &str, domain: &[u8]) -> Result<[u8; 32], GroupError> {
    let msg = canonical_message(name, password)?;
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(domain).expect("HMAC accepts any key length");
    mac.update(&msg);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Whether `s` is exactly a derived scope key: `"g1:"` followed by 64
/// lowercase hex characters.
pub fn is_derived_scope_key(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix(SCOPE_KEY_PREFIX) else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `s` claims the derived-key namespace, valid or not.
///
/// Used to reject legacy configuration that would collide with (or spoof)
/// a derived `scope_key`. Deliberately looser than [`is_derived_scope_key`]:
/// `"g1:not-hex"` still belongs to the reserved namespace.
pub fn has_derived_scope_prefix(s: &str) -> bool {
    s.starts_with(SCOPE_KEY_PREFIX)
}

/// Whether `s` is exactly an account-group scope key: `"u1:"` followed by
/// 64 lowercase hex characters.
pub fn is_account_scope_key(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix(ACCOUNT_SCOPE_PREFIX) else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `s` claims the reserved account-group namespace, valid or not.
pub fn has_account_scope_prefix(s: &str) -> bool {
    s.starts_with(ACCOUNT_SCOPE_PREFIX)
}

/// Redacted substitute for a `scope_key` in a log line or `--status`.
///
/// A derived key (`g1:<64 hex>` or `u1:<64 hex>`) shows only its first 10
/// characters: enough to correlate log lines, far too little to help an
/// attacker. A legacy `group_token` is a shared secret in its own right, so
/// it is redacted completely — never print a prefix of it.
pub fn redact_scope_key(scope_key: &str) -> String {
    if is_derived_scope_key(scope_key) || is_account_scope_key(scope_key) {
        scope_key.chars().take(10).collect()
    } else {
        "<redacted>".to_string()
    }
}

/// The namespace a presented credential claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// Canonical derived credential: `g1:` followed by 64 lowercase hex.
    Derived,
    /// A legacy operator token (anything not claiming a reserved namespace).
    Legacy,
    /// Canonical account-group scope: `u1:` followed by 64 lowercase hex.
    Account,
    /// Claims the reserved `u1:` account namespace but is not canonical.
    ReservedAccount,
}

impl CredentialKind {
    /// Whether this credential claims the reserved account namespace, whether
    /// it is canonical or malformed.
    pub fn is_account_namespace(self) -> bool {
        matches!(self, Self::Account | Self::ReservedAccount)
    }
}

/// The secret a client presents in `Hello.group_token`.
///
/// Its `Debug` and `Display` impls always pass through [`redact_scope_key`], so
/// the raw credential is never logged whole. Call [`Credential::as_str`] only
/// at wire/storage boundaries. Deliberately not serializable: it is a secret,
/// so a response format must never be able to put it on the wire.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Credential(String);

impl Credential {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// The raw credential string. Never log the returned value.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Classify the credential once so call sites do not re-apply the three
    /// namespace predicates by hand.
    pub fn kind(&self) -> CredentialKind {
        if is_derived_scope_key(&self.0) {
            CredentialKind::Derived
        } else if is_account_scope_key(&self.0) {
            CredentialKind::Account
        } else if has_account_scope_prefix(&self.0) {
            CredentialKind::ReservedAccount
        } else {
            CredentialKind::Legacy
        }
    }

    /// The canonical account identity this credential names, when its shape is
    /// a valid account-group scope.
    pub fn account_group_id(&self) -> Option<GroupId> {
        (self.kind() == CredentialKind::Account).then(|| GroupId::new(self.0.clone()))
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&redact_scope_key(&self.0))
    }
}

impl fmt::Display for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&redact_scope_key(&self.0))
    }
}

impl From<&str> for Credential {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for Credential {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// Opaque, non-secret group identity.
///
/// Distinct from the [`Credential`] that opens the group: an account group's
/// id is derived from the verified `sub`, a static entry's id from its config
/// entry, and an ad-hoc group's id is minted by the server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GroupId(String);

impl GroupId {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Derive the account group identity from a verified entitlement `sub`.
    pub fn from_account_subject(subject: &str) -> Self {
        Self(account_group_scope(subject))
    }

    /// Derive a stable opaque identity for a static `[[group]]` entry from
    /// its config-level scope string, without exposing that credential as the
    /// identity value.
    pub fn from_config_entry(config_scope_key: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(GROUP_ID_DOMAIN);
        hasher.update(config_scope_key.as_bytes());
        Self(format!("id:{}", hex::encode(hasher.finalize())))
    }

    /// Whether this identity has the canonical account-group shape.
    pub fn is_account(&self) -> bool {
        is_account_scope_key(&self.0)
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for GroupId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for GroupId {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for GroupId {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for GroupId {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-language vectors. `meshly-web` pins the same strings; do not
    /// regenerate these unless the derivation changes on both sides.
    const VECTORS: &[(&str, &str, &str, &str)] = &[
        (
            "home",
            "my-home-secret",
            "g1:10ef2ca7ae9f07e5dfd1653d2d6257f88dbe39b83e3052246da4c57a23169446",
            "face15f6d75a7c6e38092aba6a2a41ec727301c2bc82aeea6a1f57234267e628",
        ),
        (
            "work",
            "my-work-secret",
            "g1:2212318fe6abce8cbe5224ad4946163e09b994f8ce060d8301e13f6689ffd951",
            "8ec8d836e651189a09558b4aa5f63584db8d76b5c74541562c7c0d69ac863b95",
        ),
        (
            "a:b",
            "c",
            "g1:faa0f8103fa464a541b562f72ec19742b7b428b998622bfdea0a0adfe1c4e028",
            "efac0e113c206137ac475346439bb09560bead7df8b5ef7bece567f286432f90",
        ),
        (
            "a",
            "b:c",
            "g1:b0fd2bd382cc3e382ee92f0a4dc0708b9c8401c4c45a3cff6b84cb409f438eb4",
            "ed970429ae49135beb7d57d1dea1aa2b18cb9c1baad35958599666bbacaaa1c3",
        ),
        (
            "home",
            "different",
            "g1:e0c6493426ee7be823bc2af6af62c4f89171d2cf18cebd27ac9c0c8b1e388793",
            "daab861b3b85f21b579361b5d0f49016356d1f48c6f0da2c4ff714b753221561",
        ),
        (
            "n",
            "pässwörd-🔑",
            "g1:803e1994ca076e5a5809a874806d63cc0b882488d7e19976f9ed10d2233b68e1",
            "63083b079fc7f85743db6efd5c06787b7ef239aadfd549af99c9b80a72bc5467",
        ),
    ];

    #[test]
    fn pinned_vectors_match_the_specification() {
        for (name, password, scope, data) in VECTORS {
            assert_eq!(
                derive_scope_key(name, password).unwrap(),
                *scope,
                "scope_key for ({name:?}, {password:?})"
            );
            assert_eq!(
                hex::encode(derive_data_key(name, password).unwrap()),
                *data,
                "data_key for ({name:?}, {password:?})"
            );
        }
    }

    #[test]
    fn canonical_message_is_length_prefixed_big_endian() {
        let msg = canonical_message("ab", "cd").unwrap();
        assert_eq!(msg, vec![0, 0, 0, 2, b'a', b'b', 0, 0, 0, 2, b'c', b'd']);
    }

    #[test]
    fn separator_collisions_do_not_exist() {
        // The classic naive-encoding collision: `name + ":" + password`.
        assert_ne!(
            derive_scope_key("a:b", "c").unwrap(),
            derive_scope_key("a", "b:c").unwrap()
        );
        assert_ne!(
            derive_data_key("a:b", "c").unwrap(),
            derive_data_key("a", "b:c").unwrap()
        );
        // NUL is rejected outright as a name control character.
        assert_eq!(
            derive_data_key("a\0b", "c"),
            Err(GroupError::NameControlChar)
        );
        // Colon placement still cannot collide.
        assert_ne!(
            derive_data_key("ab", "c").unwrap(),
            derive_data_key("a", "bc").unwrap()
        );
    }

    #[test]
    fn same_name_with_different_passwords_is_fully_isolated() {
        let (a_scope, b_scope) = (
            derive_scope_key("home", "one").unwrap(),
            derive_scope_key("home", "two").unwrap(),
        );
        assert_ne!(a_scope, b_scope);
        assert_ne!(
            derive_data_key("home", "one").unwrap(),
            derive_data_key("home", "two").unwrap()
        );
    }

    #[test]
    fn scope_and_data_keys_are_domain_separated() {
        let scope = derive_scope_key("home", "pw").unwrap();
        let data = hex::encode(derive_data_key("home", "pw").unwrap());
        assert_ne!(scope.trim_start_matches(SCOPE_KEY_PREFIX), data);
    }

    #[test]
    fn derived_scope_key_shape_is_enforced() {
        let s = derive_scope_key("home", "pw").unwrap();
        assert_eq!(s.len(), 67);
        assert!(is_derived_scope_key(&s));
        assert!(has_derived_scope_prefix(&s));

        // Uppercase hex is not canonical.
        let upper = format!("g1:{}", "A".repeat(64));
        assert!(!is_derived_scope_key(&upper));
        assert!(has_derived_scope_prefix(&upper));

        assert!(!is_derived_scope_key("g1:"));
        assert!(!is_derived_scope_key(&format!("g1:{}", "a".repeat(63))));
        assert!(!is_derived_scope_key(&format!("g1:{}", "a".repeat(65))));
        assert!(!is_derived_scope_key(&format!("g1:{}", "g".repeat(64))));
        assert!(!is_derived_scope_key("plain-legacy-token"));
        assert!(!has_derived_scope_prefix("plain-legacy-token"));
        // A legacy token may legitimately contain "g1:" elsewhere.
        assert!(!has_derived_scope_prefix("legacy-g1:token"));
    }

    #[test]
    fn redaction_hides_legacy_tokens_entirely() {
        let derived = derive_scope_key("home", "pw").unwrap();
        let redacted = redact_scope_key(&derived);
        assert_eq!(redacted.len(), 10);
        assert!(is_prefix(&redacted, &derived));

        // A legacy token is a secret: not even a prefix survives.
        let legacy = "super-secret-legacy-token";
        assert_eq!(redact_scope_key(legacy), "<redacted>");
        assert!(!redact_scope_key(legacy).contains("super"));
        // A malformed `g1:` value is treated like a legacy token.
        assert_eq!(redact_scope_key("g1:not-hex"), "<redacted>");
    }

    fn is_prefix(prefix: &str, full: &str) -> bool {
        full.starts_with(prefix)
    }

    #[test]
    fn credentials_classify_namespaces_and_never_log_raw() {
        let derived = derive_scope_key("home", "pw").unwrap();
        let account = account_group_scope("user-1");
        assert_eq!(Credential::new(&derived).kind(), CredentialKind::Derived);
        assert_eq!(Credential::new(&account).kind(), CredentialKind::Account);
        assert_eq!(
            Credential::new("u1:not-hex").kind(),
            CredentialKind::ReservedAccount
        );
        assert_eq!(
            Credential::new("legacy-secret-token").kind(),
            CredentialKind::Legacy
        );
        let credential = Credential::new("legacy-secret-token");
        assert_eq!(format!("{credential}"), "<redacted>");
        assert_eq!(format!("{credential:?}"), "<redacted>");
        assert!(!format!("{credential:?}").contains("legacy-secret-token"));
        let derived_credential = Credential::new(&derived);
        assert_eq!(format!("{derived_credential}"), redact_scope_key(&derived));
        assert!(!format!("{derived_credential:?}").contains(&derived[10..]));
    }

    #[test]
    fn group_ids_are_derived_or_minted_separately_from_credentials() {
        let credential = "super-secret-token";
        let id = GroupId::from_config_entry(credential);
        assert_eq!(id, GroupId::from_config_entry(credential));
        assert_ne!(id.as_str(), credential);
        assert!(!id.as_str().contains(credential));

        let account = GroupId::from_account_subject("user-1");
        assert!(account.is_account());
        assert_eq!(account.as_str(), account_group_scope("user-1"));
        assert_eq!(account, GroupId::new(account_group_scope("user-1")));
    }

    #[test]
    fn rejects_bad_names() {
        assert_eq!(validate_group_name(""), Err(GroupError::EmptyName));
        assert_eq!(validate_group_name("   "), Err(GroupError::EmptyName));
        assert_eq!(validate_group_name("\t\n"), Err(GroupError::EmptyName));
        assert_eq!(
            validate_group_name("home\u{7}"),
            Err(GroupError::NameControlChar)
        );
        assert_eq!(
            validate_group_name(&"a".repeat(MAX_NAME_LEN + 1)),
            Err(GroupError::NameTooLong(MAX_NAME_LEN + 1))
        );
        assert!(validate_group_name(&"a".repeat(MAX_NAME_LEN)).is_ok());
        assert!(validate_group_name("home lab").is_ok());
        assert!(validate_group_name("家").is_ok());
    }

    #[test]
    fn rejects_bad_passwords() {
        assert_eq!(validate_group_password(""), Err(GroupError::EmptyPassword));
        assert_eq!(
            validate_group_password(&"p".repeat(MAX_PASSWORD_LEN + 1)),
            Err(GroupError::PasswordTooLong(MAX_PASSWORD_LEN + 1))
        );
        assert!(validate_group_password(&"p".repeat(MAX_PASSWORD_LEN)).is_ok());
        // Passwords are opaque: spaces and control characters are legal.
        assert!(validate_group_password("a b\tc").is_ok());
    }

    #[test]
    fn derivation_rejects_invalid_inputs() {
        assert_eq!(derive_scope_key("", "pw"), Err(GroupError::EmptyName));
        assert_eq!(derive_data_key("home", ""), Err(GroupError::EmptyPassword));
    }

    #[test]
    fn account_group_scope_is_domain_separated_and_reserved() {
        let scope = account_group_scope("user-1");
        assert_eq!(
            scope,
            "u1:d17874a884195a382f61c62c109dd681457f6037b9c393622ea0d67a0c5981d9"
        );
        assert_eq!(scope.len(), 67);
        assert!(is_account_scope_key(&scope));
        assert!(has_account_scope_prefix(&scope));
        assert!(!is_derived_scope_key(&scope));
        assert!(!has_derived_scope_prefix(&scope));

        // Different users get different scopes; the same user is stable.
        assert_eq!(scope, account_group_scope("user-1"));
        assert_ne!(scope, account_group_scope("user-2"));
        assert_ne!(scope, account_group_scope(""));

        // The account namespace is disjoint from a manual derived key even
        // when the password happens to equal the user id.
        let manual = derive_scope_key("home", "user-1").unwrap();
        assert_ne!(scope, manual);

        // Uppercase hex / wrong length / wrong prefix are not account keys,
        // but a claimed `u1:` prefix still belongs to the reserved namespace.
        assert!(!is_account_scope_key(&format!("u1:{}", "A".repeat(64))));
        assert!(!is_account_scope_key(&format!("u1:{}", "a".repeat(63))));
        assert!(!is_account_scope_key(&format!("g1:{}", "a".repeat(64))));
        assert!(has_account_scope_prefix("u1:not-hex"));
        assert!(!has_account_scope_prefix("plain-legacy-token"));

        // Redaction shows only the namespace prefix, never the full key.
        let redacted = redact_scope_key(&scope);
        assert_eq!(redacted.len(), 10);
        assert!(is_prefix(&redacted, &scope));
        assert!(!redacted.contains(&scope[10..]));
    }

    #[test]
    fn account_data_key_is_deterministic_and_domain_separated() {
        let akid = [0x5Au8; 32];
        let first = derive_account_data_key(&akid);
        assert_eq!(first, derive_account_data_key(&akid));
        // Different akid → different data key.
        assert_ne!(first, derive_account_data_key(&[0x5Bu8; 32]));

        // Domain separation: the same 32 bytes fed through the group `data_key`
        // derivation must not produce the account data key.
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(ACCOUNT_DATA_DOMAIN).unwrap();
        mac.update(&akid);
        let expected = mac.finalize().into_bytes();
        assert_eq!(first.as_slice(), expected.as_slice());
        assert_ne!(first, derive_data_key("account", "akid").unwrap());

        // Pinned vector: cross-language parity for the account data key.
        assert_eq!(
            hex::encode(first),
            "8cad74d79b84b646255d2580a4ac6761c43e12dd5f32bb294d60e53979d4247c"
        );
    }
}
