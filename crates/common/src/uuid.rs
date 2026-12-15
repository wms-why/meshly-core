//! Public (```https://{uuid}.{base_domain}` ``) endpoint identifiers.
//!
//! A **public uuid** is the DNS label under the server's public base
//! domain. It is deliberately stricter than RFC 9562's textual form:
//!
//! - canonical v4 shape, hyphenated `8-4-4-4-12` hex, 36 characters,
//! - **lowercase only** — `A-F` is rejected, so one endpoint can never be
//!   reached through two spellings,
//! - no braces, no `urn:uuid:`, no unhyphenated form.
//!
//! The client validates its configured `uuid` with this, and the server
//! validates it again when the `Publish` frame arrives: the string the
//! server indexes the reverse map with must be byte-identical to the one
//! the DNS label is compared against.

use thiserror::Error;

/// Number of bytes in a UUID (128 bits).
const UUID_LEN: usize = 36;

/// Number of characters kept when a public uuid is redacted for logs and
/// audit events.
pub const REDACTED_PUBLIC_UUID_CHARS: usize = 8;

/// Errors raised by [`validate_public_uuid`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UuidError {
    #[error("public uuid must be 36 chars in 8-4-4-4-12 form, got {0}")]
    BadLength(usize),
    #[error("public uuid must be lowercase hex with '-' at 8/13/18/23: {0:?}")]
    BadShape(String),
    #[error("public uuid has a non-hex character: {0:?}")]
    InvalidChars(String),
    #[error("public uuid must have version 4 (13th hex digit is '4'): {0:?}")]
    WrongVersion(String),
}

/// Validate a public uuid: canonical v4 form, lowercase, hyphenated.
///
/// Accepted: `3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70`.
/// Rejected: uppercase, braces, unhyphenated, wrong length, non-hex.
pub fn validate_public_uuid(uuid: &str) -> Result<(), UuidError> {
    let bytes = uuid.as_bytes();
    if bytes.len() != UUID_LEN {
        return Err(UuidError::BadLength(bytes.len()));
    }
    for (i, b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if *b != b'-' {
                    return Err(UuidError::BadShape(uuid.to_string()));
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return Err(UuidError::BadShape(uuid.to_string()));
                }
                if b.is_ascii_uppercase() {
                    return Err(UuidError::InvalidChars(uuid.to_string()));
                }
            }
        }
    }
    // Version nibble: first hex digit of the third group (index 14). The
    // variant nibble (index 19) is checked too so a v1 uuid cannot be
    // published under the same shape the DNS label implies.
    if bytes[14] != b'4' {
        return Err(UuidError::WrongVersion(uuid.to_string()));
    }
    if !matches!(bytes[19], b'8' | b'9' | b'a' | b'b') {
        return Err(UuidError::WrongVersion(uuid.to_string()));
    }
    Ok(())
}

/// Generate a fresh random v4 uuid in canonical lowercase form.
///
/// Used by `meshly-core-client uuid` and by tests. Purely local: nothing is
/// written anywhere, so the caller decides whether to put it in a config.
pub fn new_public_uuid() -> String {
    let mut bytes = [0u8; 16];
    rand::Rng::fill(&mut rand::rngs::OsRng, &mut bytes[..]);
    // RFC 9562 §4.2 / §4.1: set version 4 and variant 10xx.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Convenience predicate, for match guards.
pub fn is_public_uuid(uuid: &str) -> bool {
    validate_public_uuid(uuid).is_ok()
}

/// Redact a public uuid for logs and audit events.
///
/// The caller may pass an entirely untrusted string (a `Publish.uuid` from a
/// peer), so this must never slice bytes: `.chars().take(..)` counts scalar
/// values, not bytes, and therefore cannot panic on a multi-byte UTF-8
/// character that straddles the byte offset the redaction used to cut at.
pub fn redact_public_uuid(raw: &str) -> String {
    raw.chars().take(REDACTED_PUBLIC_UUID_CHARS).collect()
}

/// Redact every occurrence of `uuid` inside a URL (or any other text).
///
/// One helper for `Debug` impls and log lines so `https://{uuid}.{domain}` can
/// be shown as `https://{prefix}.{domain}` without each call site inventing
/// its own slicing.
pub fn redact_public_uuid_in_url(text: &str, uuid: &str) -> String {
    if uuid.is_empty() {
        return text.to_string();
    }
    text.replace(uuid, &redact_public_uuid(uuid))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";

    #[test]
    fn accepts_canonical_lowercase_v4() {
        assert!(validate_public_uuid(GOOD).is_ok());
        assert!(is_public_uuid(GOOD));
    }

    #[test]
    fn url_redaction_removes_the_full_uuid() {
        let url = format!("https://{GOOD}.mesh.example.com");
        let redacted = redact_public_uuid_in_url(&url, GOOD);
        assert!(!redacted.contains(GOOD), "{redacted}");
        assert_eq!(redacted, "https://3f2a1c9e.mesh.example.com");
        assert_eq!(redact_public_uuid_in_url("https://x", ""), "https://x");
    }

    #[test]
    fn rejects_wrong_length() {
        for s in [
            "",
            "3f2a1c9e7b4d4a109c2e6f8b1d3a5c70",
            "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c7",
            "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c700",
        ] {
            assert!(
                matches!(validate_public_uuid(s), Err(UuidError::BadLength(_))),
                "{s:?} should be a length error"
            );
        }
    }

    #[test]
    fn rejects_uppercase() {
        let upper = GOOD.to_uppercase();
        assert!(matches!(
            validate_public_uuid(&upper),
            Err(UuidError::InvalidChars(_))
        ));
        // Mixed case too — one hex letter is enough.
        assert!(matches!(
            validate_public_uuid("3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5C70"),
            Err(UuidError::InvalidChars(_))
        ));
    }

    #[test]
    fn rejects_braces_urn_and_unhyphenated() {
        for s in [
            "{3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70}",
            "urn:uuid:3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70",
            "3f2a1c9e7b4d4a109c2e6f8b1d3a5c70",
        ] {
            let err = validate_public_uuid(s);
            assert!(
                matches!(err, Err(UuidError::BadLength(_)) | Err(UuidError::BadShape(_))),
                "{s:?} gave {err:?}"
            );
        }
    }

    #[test]
    fn rejects_misplaced_hyphens() {
        assert!(matches!(
            validate_public_uuid("3f2a1c9e7-b4d-4a10-9c2e-6f8b1d3a5c70"),
            Err(UuidError::BadShape(_))
        ));
        assert!(matches!(
            validate_public_uuid("3f2a1c9e_7b4d_4a10_9c2e_6f8b1d3a5c70"),
            Err(UuidError::BadShape(_))
        ));
    }

    #[test]
    fn rejects_non_v4_and_bad_variant() {
        // v1 uuid (version digit 1) — same shape, wrong version.
        assert!(matches!(
            validate_public_uuid("3f2a1c9e-7b4d-1a10-9c2e-6f8b1d3a5c70"),
            Err(UuidError::WrongVersion(_))
        ));
        // Variant nibble 'c' is outside 8..=b.
        assert!(matches!(
            validate_public_uuid("3f2a1c9e-7b4d-4a10-cc2e-6f8b1d3a5c70"),
            Err(UuidError::WrongVersion(_))
        ));
    }

    #[test]
    fn redaction_is_utf8_safe_and_never_slices_bytes() {
        assert_eq!(
            redact_public_uuid(GOOD),
            GOOD.chars().take(8).collect::<String>()
        );
        // Each of these is longer than 8 *bytes* but cannot be cut at byte 8:
        // the old `&value[..8]` panicked on every one of them.
        for raw in ["你好啊", "🚀🔥💥", "ééééé"] {
            let redacted = redact_public_uuid(raw);
            assert_eq!(redacted, raw);
        }
        assert_eq!(
            redact_public_uuid("你好啊-3f2a-4a10"),
            "你好啊-3f2a"
        );
        assert_eq!(redact_public_uuid("你好啊-3f2a-4a10").chars().count(), 8);
        assert_eq!(redact_public_uuid(""), "");
    }

    #[test]
    fn generated_uuids_are_canonical_and_unique() {
        let a = new_public_uuid();
        let b = new_public_uuid();
        assert!(validate_public_uuid(&a).is_ok(), "{a}");
        assert!(validate_public_uuid(&b).is_ok(), "{b}");
        assert_ne!(a, b);
        assert_eq!(a, a.to_lowercase());
    }
}
