//! Admin API wire contract: Ed25519 request signing and the shared v1 types.
//!
//! This module is deliberately free of HTTP and server-only concerns: the
//! `meshly-core-server` admin listener and the `ctl` client both build on it,
//! and `meshly-web` (TypeScript, `@noble/ed25519`) reproduces the canonical
//! message byte-for-byte.
//!
//! ## Canonical signing message
//!
//! ```text
//! {METHOD}\n{PATH_AND_QUERY}\n{TIMESTAMP}\n{NONCE}\n{BODY_SHA256_LOWER_HEX}\n{SERVER_NODE_ID_64_HEX}
//! ```
//!
//! - `METHOD` — uppercase ASCII (`GET`, `POST`, ...).
//! - `PATH_AND_QUERY` — starts with `/` and includes the query string exactly
//!   as sent, e.g. `/admin/v1/audit?since=5`.
//! - `TIMESTAMP` — UTC Unix seconds, decimal, **no** padding or sign.
//! - `NONCE` — 1..=64 bytes of printable ASCII (no whitespace/control
//!   characters). Replay protection is the server's nonce cache, not secrecy.
//! - `BODY_SHA256_LOWER_HEX` — 64-char lowercase hex SHA-256 of the raw
//!   request body; an empty body hashes `b""`.
//! - `SERVER_NODE_ID_64_HEX` — the server's canonical 64-char lowercase hex
//!   NodeID, so a signature captured from one server cannot be replayed at
//!   another.
//!
//! The signature is a 128-char lowercase hex Ed25519 signature, sent as
//! `X-Meshly-Signature`; `X-Meshly-Timestamp` and `X-Meshly-Nonce` carry the
//! other two inputs. `X-Meshly-Key-Id` is the optional key id (`kid`) selecting
//! the trusted key; it is not part of the signed bytes. A request without the
//! header is accepted only by an explicitly configured legacy key. The server
//! accepts `|now - timestamp| <= 300 s` and rejects a nonce it has already
//! seen inside that window.

use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::server_config::PublishPolicyConfig;
use meshly_core_proto::keyset::{KeyId, KeyIdError, KeySelectionError, KeySet};
use crate::policy_model::Policy;

/// Header carrying the request timestamp (decimal Unix seconds).
pub const HEADER_TIMESTAMP: &str = "x-meshly-timestamp";
/// Header carrying the request nonce.
pub const HEADER_NONCE: &str = "x-meshly-nonce";
/// Header carrying the Ed25519 signature (lowercase hex).
pub const HEADER_SIGNATURE: &str = "x-meshly-signature";
/// Optional header carrying the key id selecting a trusted verifying key.
pub const HEADER_KEY_ID: &str = "x-meshly-key-id";

/// Accepted clock skew, and the replay-cache window, in seconds.
pub const ADMIN_REPLAY_WINDOW_SECS: i64 = 300;

/// Longest accepted `X-Meshly-Nonce`.
pub const MAX_NONCE_LEN: usize = 64;

/// Current UTC Unix seconds.
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Errors from signing and verifying admin requests.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AdminAuthError {
    #[error("signature must be 128 hex characters")]
    InvalidSignatureHex,
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("request timestamp is outside the ±{ADMIN_REPLAY_WINDOW_SECS}s window")]
    TimestampOutOfWindow,
    #[error("nonce must be 1..={MAX_NONCE_LEN} printable ASCII bytes without whitespace")]
    InvalidNonce,
    #[error("method must be non-empty uppercase ASCII")]
    InvalidMethod,
    #[error("path must start with '/'")]
    InvalidPath,
    #[error("server node id must be 64 hex characters")]
    InvalidServerNodeId,
    #[error("request key id is invalid: {0}")]
    InvalidKeyId(#[from] KeyIdError),
    #[error("request key id `{0}` is unknown")]
    UnknownKeyId(KeyId),
    #[error("request has no key id and no legacy key is configured")]
    MissingKeyId,
}

// Key parsing lives in the unconditional `auth` module (`server.toml`
// validation needs it without the admin contract, so `admin` depends on
// `server-config` and not the other way round). Re-exported here so
// `crate::admin_contract::parse_*_key_hex` stays the import path.
pub use meshly_core_proto::auth::{Ed25519KeyError, parse_signing_key_hex, parse_verifying_key_hex};

/// Whether a nonce is acceptable: 1..=64 printable ASCII, no whitespace.
pub fn validate_nonce(nonce: &str) -> Result<(), AdminAuthError> {
    let len = nonce.len();
    if !(1..=MAX_NONCE_LEN).contains(&len) {
        return Err(AdminAuthError::InvalidNonce);
    }
    if !nonce.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(AdminAuthError::InvalidNonce);
    }
    Ok(())
}

fn validate_method(method: &str) -> Result<(), AdminAuthError> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(AdminAuthError::InvalidMethod);
    }
    Ok(())
}

fn validate_server_node_id(server_node_id: &str) -> Result<(), AdminAuthError> {
    if server_node_id.len() != 64 || !server_node_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AdminAuthError::InvalidServerNodeId);
    }
    Ok(())
}

/// SHA-256 of `body`, lowercase hex.
pub fn body_sha256_hex(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(body))
}

/// Build the exact bytes both sides sign. See the module docs.
pub fn canonical_signing_message(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
    server_node_id: &str,
) -> Vec<u8> {
    format!(
        "{method}\n{path_and_query}\n{timestamp}\n{nonce}\n{}\n{server_node_id}",
        body_sha256_hex(body)
    )
    .into_bytes()
}

/// Sign one admin request, returning the 128-char lowercase hex signature.
#[allow(clippy::too_many_arguments)]
pub fn sign_request(
    signing_key: &SigningKey,
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
    server_node_id: &str,
) -> String {
    let message = canonical_signing_message(
        method,
        path_and_query,
        timestamp,
        nonce,
        body,
        server_node_id,
    );
    hex::encode(signing_key.sign(&message).to_bytes())
}

/// Verify one legacy single-key admin request signature, including shape
/// checks (method, path, nonce, server id), the ±300 s timestamp window, and
/// strict Ed25519 verification.
///
/// The single key maps to the explicit legacy key; keyed requests go through
/// [`verify_request_signature_with_keys`].
#[allow(clippy::too_many_arguments)]
pub fn verify_request_signature(
    verifying_key: &VerifyingKey,
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
    server_node_id: &str,
    sig_hex: &str,
    now_secs: i64,
) -> Result<(), AdminAuthError> {
    let keys = KeySet::new().with_legacy_key(*verifying_key);
    verify_request_signature_with_keys(
        &keys,
        None,
        method,
        path_and_query,
        timestamp,
        nonce,
        body,
        server_node_id,
        sig_hex,
        now_secs,
    )
}

/// Verify one admin request signature against a trusted key set.
///
/// A present `key_id` selects exactly that trusted key; an absent one uses
/// only the explicit legacy key. The canonical signed message is unchanged.
#[allow(clippy::too_many_arguments)]
pub fn verify_request_signature_with_keys(
    keys: &KeySet,
    key_id: Option<&str>,
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
    server_node_id: &str,
    sig_hex: &str,
    now_secs: i64,
) -> Result<(), AdminAuthError> {
    validate_method(method)?;
    if !path_and_query.starts_with('/') {
        return Err(AdminAuthError::InvalidPath);
    }
    validate_nonce(nonce)?;
    validate_server_node_id(server_node_id)?;
    let verifying_key = match keys.resolve(key_id) {
        Ok(key) => key,
        Err(KeySelectionError::InvalidKeyId(err)) => {
            return Err(AdminAuthError::InvalidKeyId(err));
        }
        Err(KeySelectionError::UnknownKeyId(kid)) => {
            return Err(AdminAuthError::UnknownKeyId(kid));
        }
        Err(KeySelectionError::MissingKeyId) => return Err(AdminAuthError::MissingKeyId),
    };
    if (now_secs - timestamp).abs() > ADMIN_REPLAY_WINDOW_SECS {
        return Err(AdminAuthError::TimestampOutOfWindow);
    }
    let sig_bytes = hex::decode(sig_hex.trim()).map_err(|_| AdminAuthError::InvalidSignatureHex)?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| AdminAuthError::InvalidSignatureHex)?;
    let message = canonical_signing_message(
        method,
        path_and_query,
        timestamp,
        nonce,
        body,
        server_node_id,
    );
    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| AdminAuthError::InvalidSignature)
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// Longest accepted entitlement-token `jti` in a bundle.
pub const MAX_REVOKED_JTI_LEN: usize = 256;
/// Maximum number of `revoked_jtis` entries accepted in one bundle.
pub const MAX_REVOKED_JTIS: usize = 10_000;
/// Furthest future `expires_at` a bundle may declare: ten years.
///
/// A bundle that could pin never-expiring token revocations would let a
/// compromised control plane fill the table permanently; the validator
/// rejects anything beyond `now + this`.
pub const MAX_REVOKED_JTI_HORIZON_SECS: i64 = 10 * 365 * 24 * 60 * 60;
/// Additive bundle fields this server understands, advertised in the admin
/// snapshot as `bundle_features`.
pub const BUNDLE_FEATURES: &[&str] = &["revoked_jtis"];

/// One revoked entitlement token (`jti`) with its expiry time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedJtiEntry {
    /// Token id (`jti` claim) to reject.
    pub jti: String,
    /// UTC Unix seconds at which the token naturally expires. Entries already
    /// expired at apply time are ignored; the record is swept after this clock.
    pub expires_at: u64,
}

/// The whole managed state pushed by the web control plane.
///
/// This is also the `bundle` field inside the on-disk `<state_dir>/state.json`
/// snapshot, so a restart restores exactly what was last applied — with no TTL
/// and no expiry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminPolicyBundle {
    pub policy: Policy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_allowlist: Option<Vec<PublishPolicyConfig>>,
    /// Revoked entitlement-token ids. Omitted in older bundles, which decode
    /// as an empty list.
    #[serde(default)]
    pub revoked_jtis: Vec<RevokedJtiEntry>,
}

/// One imperative admin command (`POST /admin/v1/command`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminCommandRequest {
    /// Close a node's control connection(s). Optionally only in one group.
    Kick {
        node_id: String,
        #[serde(default)]
        scope_key: Option<String>,
    },
    /// Withdraw a public uuid regardless of which node owns it.
    Unpublish { uuid: String },
    /// Update a live relay stream and/or the per-consumer override.
    SetRelayRate {
        #[serde(default)]
        stream_id: Option<u64>,
        #[serde(default)]
        node_id: Option<String>,
        bytes_per_sec: u64,
    },
}

/// What a revocation targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationKind {
    Node,
    Credential,
    Jti,
}

/// `POST /admin/v1/revocations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationRequest {
    pub kind: RevocationKind,
    pub target: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic seed for the cross-language vector below (RFC 8032 test
    /// key #1). Never used in production.
    const TEST_SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    const SERVER_ID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn test_key() -> SigningKey {
        parse_signing_key_hex(TEST_SEED_HEX).unwrap()
    }

    fn pinned_inputs() -> (&'static str, &'static str, i64, &'static str, &'static [u8]) {
        (
            "POST",
            "/admin/v1/policy?dry=0",
            1_700_000_000,
            "pinned-vector-1",
            br#"{"policy":{"schema_version":1},"rev":1}"#,
        )
    }

    #[test]
    fn pinned_cross_language_vector() {
        let (method, path, ts, nonce, body) = pinned_inputs();
        let message = canonical_signing_message(method, path, ts, nonce, body, SERVER_ID);
        assert_eq!(
            String::from_utf8(message).unwrap(),
            format!(
                "POST\n/admin/v1/policy?dry=0\n1700000000\npinned-vector-1\n{}\n{SERVER_ID}",
                body_sha256_hex(body)
            )
        );
        // Pinned hex: `meshly-web` (@noble/ed25519) must reproduce it exactly.
        // Produced by this function from the RFC 8032 seed above; the message
        // is fixed, so the signature is deterministic.
        assert_eq!(
            sign_request(&test_key(), method, path, ts, nonce, body, SERVER_ID),
            "d2e567c78af7ffb207f089a91ebd57eda41e79780335204fb2d5f778bfc6524ea2ec8438431e9f6649f1c8974c088b42314ef76bb2087d811cc81b599047f401"
        );
    }

    #[test]
    fn verify_accepts_a_matching_signature_and_rejects_tampering() {
        let key = test_key();
        let verifying = key.verifying_key();
        let (method, path, ts, nonce, body) = pinned_inputs();
        let sig = sign_request(&key, method, path, ts, nonce, body, SERVER_ID);
        assert_eq!(sig.len(), 128);
        assert_eq!(sig, sig.to_ascii_lowercase());

        verify_request_signature(
            &verifying, method, path, ts, nonce, body, SERVER_ID, &sig, ts,
        )
        .unwrap();

        for (m, p, t, n, b) in [
            ("GET", path, ts, nonce, body),
            (method, "/admin/v1/other", ts, nonce, body),
            (method, path, ts + 1, nonce, body),
            (method, path, ts, "different-nonce", body),
            (method, path, ts, nonce, b"{}" as &[u8]),
        ] {
            assert_eq!(
                verify_request_signature(&verifying, m, p, t, n, b, SERVER_ID, &sig, ts),
                Err(AdminAuthError::InvalidSignature)
            );
        }

        verify_request_signature(
            &verifying,
            method,
            path,
            ts,
            nonce,
            body,
            &"1".repeat(64),
            &sig,
            ts,
        )
        .unwrap_err();
    }

    #[test]
    fn signature_hex_must_be_128_chars() {
        let key = test_key();
        let (method, path, ts, nonce, body) = pinned_inputs();
        let mut sig = sign_request(&key, method, path, ts, nonce, body, SERVER_ID);
        sig.pop();
        assert_eq!(
            verify_request_signature(
                &key.verifying_key(),
                method,
                path,
                ts,
                nonce,
                body,
                SERVER_ID,
                &sig,
                ts
            ),
            Err(AdminAuthError::InvalidSignatureHex)
        );
        assert_eq!(
            verify_request_signature(
                &key.verifying_key(),
                method,
                path,
                ts,
                nonce,
                body,
                SERVER_ID,
                "zz",
                ts
            ),
            Err(AdminAuthError::InvalidSignatureHex)
        );
    }

    #[test]
    fn timestamp_window_is_300_seconds() {
        let key = test_key();
        let verifying = key.verifying_key();
        let (method, path, ts, nonce, body) = pinned_inputs();
        let sig = sign_request(&key, method, path, ts, nonce, body, SERVER_ID);
        for now in [ts - 300, ts + 300] {
            verify_request_signature(
                &verifying, method, path, ts, nonce, body, SERVER_ID, &sig, now,
            )
            .unwrap();
        }
        for now in [ts - 301, ts + 301] {
            assert_eq!(
                verify_request_signature(
                    &verifying, method, path, ts, nonce, body, SERVER_ID, &sig, now
                ),
                Err(AdminAuthError::TimestampOutOfWindow)
            );
        }
    }

    #[test]
    fn nonce_shape_is_enforced() {
        for ok in [
            "a",
            "nonce-123",
            "~!@#$%^&*()_+",
            &"x".repeat(MAX_NONCE_LEN),
        ] {
            assert_eq!(validate_nonce(ok), Ok(()), "{ok:?}");
        }
        for bad in ["", "has space", "tab\there", "new\nline", "\u{7f}", "é"] {
            assert_eq!(validate_nonce(bad), Err(AdminAuthError::InvalidNonce));
        }
        assert_eq!(
            validate_nonce(&"x".repeat(MAX_NONCE_LEN + 1)),
            Err(AdminAuthError::InvalidNonce)
        );
    }

    #[test]
    fn key_and_server_id_parsing_rejects_bad_input() {
        assert!(parse_verifying_key_hex(&format!("{}zz", "0".repeat(62))).is_err());
        assert_eq!(
            parse_verifying_key_hex("abc"),
            Err(Ed25519KeyError::InvalidVerifyingKeyHex)
        );
        assert_eq!(
            parse_signing_key_hex("not-hex"),
            Err(Ed25519KeyError::InvalidSigningKeyHex)
        );
        let key = test_key();
        let (method, path, ts, nonce, body) = pinned_inputs();
        let sig = sign_request(&key, method, path, ts, nonce, body, SERVER_ID);
        assert_eq!(
            verify_request_signature(
                &key.verifying_key(),
                method,
                path,
                ts,
                nonce,
                body,
                "not-a-node",
                &sig,
                ts
            ),
            Err(AdminAuthError::InvalidServerNodeId)
        );
        assert_eq!(
            verify_request_signature(
                &key.verifying_key(),
                "get",
                path,
                ts,
                nonce,
                body,
                SERVER_ID,
                &sig,
                ts
            ),
            Err(AdminAuthError::InvalidMethod)
        );
        assert_eq!(
            verify_request_signature(
                &key.verifying_key(),
                method,
                "admin/v1",
                ts,
                nonce,
                body,
                SERVER_ID,
                &sig,
                ts
            ),
            Err(AdminAuthError::InvalidPath)
        );
    }

    #[test]
    fn bundle_and_command_json_shapes_are_stable() {
        let req: AdminCommandRequest =
            serde_json::from_str(r#"{"action":"kick","node_id":"abc"}"#).unwrap();
        assert_eq!(
            req,
            AdminCommandRequest::Kick {
                node_id: "abc".into(),
                scope_key: None
            }
        );
        let req: RevocationRequest = serde_json::from_str(
            r#"{"kind":"node","target":"abc","reason":"lost","expires_at":123}"#,
        )
        .unwrap();
        assert_eq!(req.kind, RevocationKind::Node);
        assert_eq!(req.expires_at, Some(123));

        let bundle = AdminPolicyBundle {
            policy: Policy::default_free(),
            publish_allowlist: None,
            revoked_jtis: Vec::new(),
        };
        let json = serde_json::to_string(&bundle).unwrap();
        assert!(json.contains("\"policy\""));
        assert!(!json.contains("publish_allowlist"));

        // Older bundles without `revoked_jtis` still decode (empty list).
        let old = r#"{"policy":{"schema_version":1,"rev":1,"capabilities":[]}}"#;
        let decoded: AdminPolicyBundle = serde_json::from_str(old).unwrap();
        assert!(decoded.revoked_jtis.is_empty());
        assert_eq!(BUNDLE_FEATURES, ["revoked_jtis"]);
        let with_jti: AdminPolicyBundle = serde_json::from_str(
            r#"{"policy":{"schema_version":1,"rev":1,"capabilities":[]},"revoked_jtis":[{"jti":"abc","expires_at":123}]}"#,
        )
        .unwrap();
        assert_eq!(
            with_jti.revoked_jtis,
            vec![RevokedJtiEntry {
                jti: "abc".into(),
                expires_at: 123
            }]
        );
    }

    #[test]
    fn legacy_group_fields_are_rejected_by_deny_unknown_fields() {
        for field in [
            r#""groups":[]"#,
            r#""revoked_scopes":[]"#,
            r#""groups_declarative":false"#,
        ] {
            let json =
                format!(r#"{{"policy":{{"schema_version":1,"rev":1,"capabilities":[]}},{field}}}"#);
            let err = serde_json::from_str::<AdminPolicyBundle>(&json).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{field}: {err}");
        }
        assert!(
            serde_json::from_str::<RevocationRequest>(r#"{"kind":"scope","target":"g1:abc"}"#)
                .is_err()
        );
    }

    fn kid(raw: &str) -> KeyId {
        KeyId::new(raw).unwrap()
    }

    fn two_key_set() -> (SigningKey, SigningKey, KeySet) {
        let active = SigningKey::from_bytes(&[9u8; 32]);
        let retiring = SigningKey::from_bytes(&[10u8; 32]);
        let mut keys = KeySet::new();
        keys.insert(
            kid("active-1"),
            active.verifying_key(),
            meshly_core_proto::keyset::KeyStatus::Active,
        )
        .unwrap();
        keys.insert(
            kid("retiring-1"),
            retiring.verifying_key(),
            meshly_core_proto::keyset::KeyStatus::Retiring,
        )
        .unwrap();
        (active, retiring, keys)
    }

    #[test]
    fn keyset_verifies_active_and_retiring_kids() {
        let (active, retiring, keys) = two_key_set();
        let (method, path, ts, nonce, body) = pinned_inputs();
        for (signing, kid_name) in [(&active, "active-1"), (&retiring, "retiring-1")] {
            let sig = sign_request(signing, method, path, ts, nonce, body, SERVER_ID);
            verify_request_signature_with_keys(
                &keys,
                Some(kid_name),
                method,
                path,
                ts,
                nonce,
                body,
                SERVER_ID,
                &sig,
                ts,
            )
            .unwrap_or_else(|e| panic!("{kid_name}: {e}"));
        }
    }

    #[test]
    fn admin_key_selection_fails_closed() {
        let (active, retiring, keys) = two_key_set();
        let (method, path, ts, nonce, body) = pinned_inputs();
        let active_sig = sign_request(&active, method, path, ts, nonce, body, SERVER_ID);

        // Signed by the active key but naming the retiring kid: the signature
        // is checked only against the selected key.
        assert_eq!(
            verify_request_signature_with_keys(
                &keys,
                Some("retiring-1"),
                method,
                path,
                ts,
                nonce,
                body,
                SERVER_ID,
                &active_sig,
                ts,
            ),
            Err(AdminAuthError::InvalidSignature)
        );

        let retiring_sig = sign_request(&retiring, method, path, ts, nonce, body, SERVER_ID);
        // Unknown kid fails closed even though the retiring key would verify.
        assert_eq!(
            verify_request_signature_with_keys(
                &keys,
                Some("ghost"),
                method,
                path,
                ts,
                nonce,
                body,
                SERVER_ID,
                &retiring_sig,
                ts,
            ),
            Err(AdminAuthError::UnknownKeyId(kid("ghost")))
        );
        // Missing kid needs an explicit legacy key, not any key in the set.
        assert_eq!(
            verify_request_signature_with_keys(
                &keys,
                None,
                method,
                path,
                ts,
                nonce,
                body,
                SERVER_ID,
                &active_sig,
                ts,
            ),
            Err(AdminAuthError::MissingKeyId)
        );
        for bad in ["UPPER", "", "has space"] {
            assert!(
                matches!(
                    verify_request_signature_with_keys(
                        &keys,
                        Some(bad),
                        method,
                        path,
                        ts,
                        nonce,
                        body,
                        SERVER_ID,
                        &active_sig,
                        ts,
                    ),
                    Err(AdminAuthError::InvalidKeyId(_))
                ),
                "{bad:?}"
            );
        }

        let mut compatible = keys.clone();
        compatible.set_legacy_key(active.verifying_key());
        verify_request_signature_with_keys(
            &compatible,
            None,
            method,
            path,
            ts,
            nonce,
            body,
            SERVER_ID,
            &active_sig,
            ts,
        )
        .expect("legacy key accepts a request without the key id header");
        assert_eq!(
            verify_request_signature_with_keys(
                &compatible,
                Some("ghost"),
                method,
                path,
                ts,
                nonce,
                body,
                SERVER_ID,
                &active_sig,
                ts,
            ),
            Err(AdminAuthError::UnknownKeyId(kid("ghost")))
        );
    }

    #[test]
    fn admin_tampering_is_still_rejected_with_a_key_id() {
        let (active, _retiring, keys) = two_key_set();
        let (method, path, ts, nonce, body) = pinned_inputs();
        let sig = sign_request(&active, method, path, ts, nonce, body, SERVER_ID);
        verify_request_signature_with_keys(
            &keys,
            Some("active-1"),
            method,
            path,
            ts,
            nonce,
            body,
            SERVER_ID,
            &sig,
            ts,
        )
        .unwrap();
        for (m, p, t, n, b, now) in [
            ("GET", path, ts, nonce, body, ts),
            (method, "/admin/v1/other", ts, nonce, body, ts),
            (method, path, ts + 1, nonce, body, ts),
            (method, path, ts, "different-nonce", body, ts),
            (method, path, ts, nonce, b"{}" as &[u8], ts),
            (method, path, ts, nonce, body, ts + 301),
        ] {
            let err = verify_request_signature_with_keys(
                &keys,
                Some("active-1"),
                m,
                p,
                t,
                n,
                b,
                SERVER_ID,
                &sig,
                now,
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    AdminAuthError::InvalidSignature | AdminAuthError::TimestampOutOfWindow
                ),
                "{err:?}"
            );
        }
    }
}
