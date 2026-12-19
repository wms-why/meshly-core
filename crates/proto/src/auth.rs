//! Offline verification of web-issued entitlement tokens.
//!
//! Contract shared with `meshly-web/src/features/mesh/entitlement-token.ts`:
//! a compact JWS, i.e. three base64url segments
//!
//! ```text
//! base64url_nopad({"alg":"EdDSA","typ":"meshly-entitlement","v":1,"kid":"<id>"})
//!   . base64url_nopad(claimsJson)
//!   . base64url_nopad(ed25519Sig)
//! ```
//!
//! The Ed25519 signature covers the **exact received ASCII**
//! `header_segment.payload_segment`, never a re-serialized payload. Unknown
//! future `scopes` are ignored so the web can add capabilities safely; the
//! token never grants anything by presence alone — the server's
//! [`crate::policy::Capability`] gate still applies.
//!
//! Legacy tokens without a `kid` still verify, but only against an explicitly
//! configured legacy key; `kid`-bearing tokens select exactly one key from a
//! [`crate::keyset::KeySet`] and never fall back to trying other keys.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::canonical_node_id;
use crate::keyset::{KeyId, KeyIdError, KeySelectionError, KeySet};
use crate::policy::{Capability, CapabilitySet};

/// `typ` value that identifies an entitlement token.
pub const ENTITLEMENT_TYP: &str = "meshly-entitlement";
/// Token format version.
pub const ENTITLEMENT_VERSION: u32 = 1;
/// Default issuer: the web origin entitlement tokens are minted at.
///
/// Points at [`crate::defaults::DEFAULT_WEB_URL`] so the domain lives in one
/// place. `server.toml` may still override it per install (`[auth].issuer`),
/// which is what keeps tokens minted under an older domain verifying.
pub const DEFAULT_ISSUER: &str = crate::defaults::DEFAULT_WEB_URL;
/// Default accepted clock skew.
pub const DEFAULT_CLOCK_SKEW_SECS: i64 = 300;

const HEADER_JSON: &str = r#"{"alg":"EdDSA","typ":"meshly-entitlement","v":1}"#;

fn header_json_with_kid(kid: &KeyId) -> String {
    format!(
        r#"{{"alg":"EdDSA","typ":"{ENTITLEMENT_TYP}","v":{ENTITLEMENT_VERSION},"kid":"{}"}}"#,
        kid.as_str()
    )
}

/// The signed claims (mirrors the TypeScript `EntitlementClaims`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementClaims {
    pub iss: String,
    pub sub: String,
    pub jti: String,
    pub node: String,
    pub scopes: Vec<String>,
    pub plan: String,
    pub iat: i64,
    pub exp: i64,
    /// Stable per-account key material (base64url, exactly 32 bytes). Absent on
    /// tokens minted before this claim existed.
    ///
    /// Never derive this from `sub`: anyone who knows `sub` could bypass the
    /// control plane and pass a provider's HMAC check. `akid` is random secret
    /// material carried by the bearer token itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub akid: Option<String>,
}

/// A verified token plus the capabilities its scopes grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEntitlement {
    pub claims: EntitlementClaims,
    pub capabilities: CapabilitySet,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EntitlementError {
    #[error("token is not `header.payload.signature`")]
    MalformedToken,
    #[error("unsupported token header")]
    UnsupportedHeader,
    #[error("invalid claims: {0}")]
    InvalidClaims(String),
    #[error("invalid token signature")]
    InvalidSignature,
    #[error("token is bound to a different node")]
    WrongNode,
    #[error("token has expired")]
    Expired,
    #[error("token is not valid yet")]
    NotYetValid,
    #[error("token issuer is not accepted")]
    WrongIssuer,
    #[error("token key id is invalid: {0}")]
    InvalidKeyId(#[from] KeyIdError),
    #[error("token key id `{0}` is unknown")]
    UnknownKeyId(KeyId),
    #[error("token has no key id and no legacy key is configured")]
    MissingKeyId,
}

#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    typ: String,
    v: u32,
    #[serde(default)]
    kid: Option<String>,
}

fn decode_segment(segment: &str) -> Result<Vec<u8>, EntitlementError> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| EntitlementError::MalformedToken)
}

fn encode_segment(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Sign one legacy token without a `kid` header. Tests/tooling only;
/// production tokens are issued by the web control plane.
pub fn sign_entitlement_token(signing_key: &SigningKey, claims: &EntitlementClaims) -> String {
    sign_with_header(HEADER_JSON, signing_key, claims)
}

/// Sign one token carrying `kid` in the compact JWS header. Tests/tooling
/// only; production tokens are issued by the web control plane.
pub fn sign_entitlement_token_with_kid(
    signing_key: &SigningKey,
    kid: &KeyId,
    claims: &EntitlementClaims,
) -> String {
    sign_with_header(&header_json_with_kid(kid), signing_key, claims)
}

fn sign_with_header(
    header_json: &str,
    signing_key: &SigningKey,
    claims: &EntitlementClaims,
) -> String {
    let header = encode_segment(header_json.as_bytes());
    let payload_json = serde_json::to_vec(claims).expect("claims serialize");
    let payload = encode_segment(&payload_json);
    let signing_input = format!("{header}.{payload}");
    let sig = signing_key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", encode_segment(&sig.to_bytes()))
}

/// Decode the claims **without** verifying the signature.
///
/// Only for local display (`auth status`, `login` pre-checks). Never use this
/// to authorize anything: a caller could fabricate any claim.
pub fn decode_unverified_claims(token: &str) -> Result<EntitlementClaims, EntitlementError> {
    let mut parts = token.split('.');
    let (Some(_header), Some(payload), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(EntitlementError::MalformedToken);
    };
    let bytes = decode_segment(payload)?;
    serde_json::from_slice(&bytes).map_err(|e| EntitlementError::InvalidClaims(e.to_string()))
}

/// Decode an entitlement token's `akid` claim into 32 bytes of account key
/// material.
///
/// The claim is unpadded base64url (the same encoding every JWS segment uses)
/// and must decode to exactly 32 bytes. Anything else — wrong length, padded
/// or non-base64 — is treated as "no akid": session setup must not fail
/// because an issuer sent a malformed optional claim, the caller may log a
/// warning instead.
pub fn decode_akid(akid: &str) -> Option<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD.decode(akid).ok()?;
    bytes.try_into().ok()
}

/// Verify a legacy single-key token (no `kid` header) and turn its scopes into
/// capabilities.
///
/// A token that carries a `kid` is rejected by this entry point because a
/// single key is not a key set; use [`verify_entitlement_token_with_keys`]
/// with the configured legacy key and/or keyed entries.
#[allow(clippy::too_many_arguments)]
pub fn verify_entitlement_token(
    verifying_key: &VerifyingKey,
    token: &str,
    expected_node: &EndpointId,
    expected_issuer: Option<&str>,
    now_secs: i64,
    clock_skew_secs: i64,
) -> Result<VerifiedEntitlement, EntitlementError> {
    let keys = KeySet::new().with_legacy_key(*verifying_key);
    verify_entitlement_token_with_keys(
        &keys,
        token,
        expected_node,
        expected_issuer,
        now_secs,
        clock_skew_secs,
    )
}

/// Verify a token against a trusted key set and turn its scopes into
/// capabilities.
///
/// A header `kid` selects exactly that key (unknown or malformed ids fail
/// closed). A missing `kid` is accepted only when the set carries an explicit
/// legacy key.
#[allow(clippy::too_many_arguments)]
pub fn verify_entitlement_token_with_keys(
    keys: &KeySet,
    token: &str,
    expected_node: &EndpointId,
    expected_issuer: Option<&str>,
    now_secs: i64,
    clock_skew_secs: i64,
) -> Result<VerifiedEntitlement, EntitlementError> {
    let mut parts = token.split('.');
    let (Some(header_seg), Some(payload_seg), Some(sig_seg), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(EntitlementError::MalformedToken);
    };

    // 1. Header shape first: cheap rejection before any crypto.
    let header: Header = serde_json::from_slice(&decode_segment(header_seg)?)
        .map_err(|_| EntitlementError::UnsupportedHeader)?;
    if header.alg != "EdDSA" || header.typ != ENTITLEMENT_TYP || header.v != ENTITLEMENT_VERSION {
        return Err(EntitlementError::UnsupportedHeader);
    }
    let verifying_key = match keys.resolve(header.kid.as_deref()) {
        Ok(key) => key,
        Err(KeySelectionError::InvalidKeyId(err)) => return Err(EntitlementError::InvalidKeyId(err)),
        Err(KeySelectionError::UnknownKeyId(kid)) => return Err(EntitlementError::UnknownKeyId(kid)),
        Err(KeySelectionError::MissingKeyId) => return Err(EntitlementError::MissingKeyId),
    };

    // 2. Signature over the exact received bytes.
    let sig_bytes = decode_segment(sig_seg)?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| EntitlementError::InvalidSignature)?;
    verifying_key
        .verify_strict(format!("{header_seg}.{payload_seg}").as_bytes(), &signature)
        .map_err(|_| EntitlementError::InvalidSignature)?;

    // 3. Claims and their shape.
    let claims: EntitlementClaims = serde_json::from_slice(&decode_segment(payload_seg)?)
        .map_err(|e| EntitlementError::InvalidClaims(e.to_string()))?;
    if claims.iss.trim().is_empty() || claims.sub.trim().is_empty() || claims.jti.trim().is_empty()
    {
        return Err(EntitlementError::InvalidClaims(
            "iss/sub/jti must be non-empty".into(),
        ));
    }
    if claims.exp <= claims.iat {
        return Err(EntitlementError::InvalidClaims(
            "exp must be later than iat".into(),
        ));
    }
    if let Some(issuer) = expected_issuer
        && claims.iss != issuer
    {
        return Err(EntitlementError::WrongIssuer);
    }
    if claims.node != canonical_node_id(expected_node) {
        return Err(EntitlementError::WrongNode);
    }
    if now_secs > claims.exp.saturating_add(clock_skew_secs) {
        return Err(EntitlementError::Expired);
    }
    if claims.iat > now_secs.saturating_add(clock_skew_secs) {
        return Err(EntitlementError::NotYetValid);
    }

    // 4. Recognized scopes -> capabilities; unknown future scopes are ignored.
    let mut capabilities = CapabilitySet::empty();
    for scope in &claims.scopes {
        if let Ok(cap) = Capability::parse(scope) {
            capabilities.insert(cap);
        }
    }
    Ok(VerifiedEntitlement {
        claims,
        capabilities,
    })
}

// ---------------------------------------------------------------------------
// Hex Ed25519 keys
// ---------------------------------------------------------------------------

/// Why a hex-encoded Ed25519 key could not be parsed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Ed25519KeyError {
    #[error("signing key must be 64 hex characters (32-byte Ed25519 seed)")]
    InvalidSigningKeyHex,
    #[error("verifying key must be 64 hex characters (32-byte Ed25519 public key)")]
    InvalidVerifyingKeyHex,
    #[error("invalid Ed25519 key: {0}")]
    InvalidKey(String),
}

// These two live here, not in `admin`, because `server.toml` validation needs
// them without the admin client contract: the feature dependency runs one way
// (`admin` -> `server-config`), so `server-config` may not call into `admin`.
// `admin` re-exports both, so `admin::parse_*_key_hex` is unchanged.

/// Parse a 64-char lowercase-or-uppercase hex Ed25519 verifying key.
pub fn parse_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey, Ed25519KeyError> {
    let bytes = decode_32(hex_str).ok_or(Ed25519KeyError::InvalidVerifyingKeyHex)?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| Ed25519KeyError::InvalidKey(e.to_string()))
}

/// Parse a 64-char hex Ed25519 signing seed.
pub fn parse_signing_key_hex(hex_str: &str) -> Result<SigningKey, Ed25519KeyError> {
    let bytes = decode_32(hex_str).ok_or(Ed25519KeyError::InvalidSigningKeyHex)?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn decode_32(hex_str: &str) -> Option<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    bytes.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const NODE_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn node() -> EndpointId {
        iroh::PublicKey::from_bytes(&[0u8; 32]).unwrap()
    }

    /// Hex Ed25519 keys, decoded here rather than through the admin contract so
    /// these tests also run under `--no-default-features` (no `admin`).
    fn key_bytes(hex_str: &str) -> [u8; 32] {
        hex::decode(hex_str.trim())
            .expect("hex key")
            .try_into()
            .expect("32-byte key")
    }

    fn signing_key(hex_str: &str) -> SigningKey {
        SigningKey::from_bytes(&key_bytes(hex_str))
    }

    fn key() -> VerifyingKey {
        signing_key(SEED).verifying_key()
    }

    fn claims() -> EntitlementClaims {
        EntitlementClaims {
            iss: "https://issuer.example".into(),
            sub: "user-1".into(),
            jti: "11111111-1111-4111-8111-111111111111".into(),
            node: NODE_HEX.into(),
            scopes: vec!["meshly.core.relay".into(), "meshly.core.publish".into()],
            plan: "pro".into(),
            iat: 1_700_000_000,
            exp: 1_700_000_500,
            akid: None,
        }
    }

    fn token() -> String {
        sign_entitlement_token(&signing_key(SEED), &claims())
    }

    #[test]
    fn signed_token_verifies_with_relay_and_publish() {
        let verified = verify_entitlement_token(
            &key(),
            &token(),
            &node(),
            Some("https://issuer.example"),
            1_700_000_100,
            0,
        )
        .expect("signed test token verifies");
        assert_eq!(verified.claims.sub, "user-1");
        assert_eq!(verified.claims.plan, "pro");
        assert_eq!(verified.claims.node, NODE_HEX);
        assert!(verified.capabilities.contains(Capability::Relay));
        assert!(verified.capabilities.contains(Capability::Publish));
        assert!(!verified.capabilities.contains(Capability::Mesh));
    }

    #[test]
    fn round_trips_signing_and_unknown_scopes_are_ignored() {
        let signing = signing_key(SEED);
        let claims = decode_unverified_claims(&token()).unwrap();
        assert_eq!(sign_entitlement_token(&signing, &claims), token());

        let mut future = claims.clone();
        future.scopes.push("meshly.core.future".into());
        let token = sign_entitlement_token(&signing, &future);
        let verified =
            verify_entitlement_token(&key(), &token, &node(), None, claims.iat, 0).unwrap();
        assert!(verified.capabilities.contains(Capability::Relay));
    }

    #[test]
    fn rejects_wrong_key_tampering_node_and_issuer() {
        let other = signing_key(&"11".repeat(32));
        let claims = decode_unverified_claims(&token()).unwrap();

        assert_eq!(
            verify_entitlement_token(&other.verifying_key(), &token(), &node(), None, claims.iat, 0),
            Err(EntitlementError::InvalidSignature)
        );

        let mut tampered = claims.clone();
        tampered.plan = "free".into();
        let forged = sign_entitlement_token(&other, &tampered);
        assert_eq!(
            verify_entitlement_token(&key(), &forged, &node(), None, claims.iat, 0),
            Err(EntitlementError::InvalidSignature)
        );

        let other_node = iroh::SecretKey::generate().public();
        assert_eq!(
            verify_entitlement_token(&key(), &token(), &other_node, None, claims.iat, 0),
            Err(EntitlementError::WrongNode)
        );
        assert_eq!(
            verify_entitlement_token(&key(), &token(), &node(), Some("https://evil"), claims.iat, 0),
            Err(EntitlementError::WrongIssuer)
        );
    }

    #[test]
    fn rejects_expired_and_not_yet_valid() {
        let claims = decode_unverified_claims(&token()).unwrap();
        assert_eq!(
            verify_entitlement_token(&key(), &token(), &node(), None, claims.exp + 1, 0),
            Err(EntitlementError::Expired)
        );
        // Inside the skew grace.
        assert!(
            verify_entitlement_token(&key(), &token(), &node(), None, claims.exp + 300, 300).is_ok()
        );
        assert_eq!(
            verify_entitlement_token(&key(), &token(), &node(), None, claims.iat - 1, 0),
            Err(EntitlementError::NotYetValid)
        );
    }

    #[test]
    fn rejects_malformed_tokens_and_bad_headers() {
        assert_eq!(
            decode_unverified_claims("a.b"),
            Err(EntitlementError::MalformedToken)
        );
        assert_eq!(
            verify_entitlement_token(&key(), "a.b.c", &node(), None, 0, 0),
            Err(EntitlementError::MalformedToken)
        );

        let signing = signing_key(SEED);
        let claims = decode_unverified_claims(&token()).unwrap();
        let token = sign_entitlement_token(&signing, &claims);
        let (_, payload, sig) = {
            let mut p = token.split('.');
            (
                p.next().unwrap().to_string(),
                p.next().unwrap().to_string(),
                p.next().unwrap().to_string(),
            )
        };
        let bad_header = encode_segment(br#"{"alg":"EdDSA","typ":"nope","v":1}"#);
        assert_eq!(
            verify_entitlement_token(
                &key(),
                &format!("{bad_header}.{payload}.{sig}"),
                &node(),
                None,
                claims.iat,
                0
            ),
            Err(EntitlementError::UnsupportedHeader)
        );
        assert_eq!(
            verify_entitlement_token(
                &key(),
                &format!("{bad_header}.{payload}.AAAA"),
                &node(),
                None,
                claims.iat,
                0
            ),
            Err(EntitlementError::UnsupportedHeader)
        );
    }

    #[test]
    fn invalid_claims_are_rejected_after_a_valid_signature() {
        let signing = signing_key(SEED);
        let mut claims = decode_unverified_claims(&token()).unwrap();
        claims.jti = " ".into();
        let token = sign_entitlement_token(&signing, &claims);
        assert!(matches!(
            verify_entitlement_token(&key(), &token, &node(), None, claims.iat, 0),
            Err(EntitlementError::InvalidClaims(_))
        ));

        claims.jti = "j".into();
        claims.exp = claims.iat;
        let token = sign_entitlement_token(&signing, &claims);
        assert!(matches!(
            verify_entitlement_token(&key(), &token, &node(), None, claims.iat, 0),
            Err(EntitlementError::InvalidClaims(_))
        ));
    }

    fn kid(raw: &str) -> KeyId {
        KeyId::new(raw).unwrap()
    }

    fn two_key_set() -> (SigningKey, SigningKey, KeySet) {
        let active = signing_key(SEED);
        let retiring = signing_key(&"22".repeat(32));
        let mut set = KeySet::new();
        set.insert(
            kid("active-1"),
            active.verifying_key(),
            crate::keyset::KeyStatus::Active,
        )
        .unwrap();
        set.insert(
            kid("retiring-1"),
            retiring.verifying_key(),
            crate::keyset::KeyStatus::Retiring,
        )
        .unwrap();
        (active, retiring, set)
    }

    #[test]
    fn key_set_verifies_active_and_retiring_kids() {
        let (active, retiring, set) = two_key_set();
        let claims = decode_unverified_claims(&token()).unwrap();
        for (signing, kid_name) in [(&active, "active-1"), (&retiring, "retiring-1")] {
            let token = sign_entitlement_token_with_kid(signing, &kid(kid_name), &claims);
            let verified = verify_entitlement_token_with_keys(
                &set,
                &token,
                &node(),
                None,
                claims.iat,
                0,
            )
            .unwrap_or_else(|e| panic!("{kid_name}: {e}"));
            assert_eq!(verified.claims.sub, "user-1");
            assert!(verified.capabilities.contains(Capability::Relay));
        }
    }

    #[test]
    fn unknown_kid_fails_closed_even_when_another_key_would_verify() {
        let (active, _retiring, set) = two_key_set();
        let claims = decode_unverified_claims(&token()).unwrap();
        // Signed by the configured active key, but the header names an unknown
        // kid: verification must not try the active key anyway.
        let token = sign_entitlement_token_with_kid(&active, &kid("ghost"), &claims);
        assert_eq!(
            verify_entitlement_token_with_keys(&set, &token, &node(), None, claims.iat, 0),
            Err(EntitlementError::UnknownKeyId(kid("ghost")))
        );
    }

    #[test]
    fn missing_kid_requires_an_explicit_legacy_key() {
        let (active, _retiring, set) = two_key_set();
        let claims = decode_unverified_claims(&token()).unwrap();
        let legacy_token = sign_entitlement_token(&active, &claims);
        assert_eq!(
            verify_entitlement_token_with_keys(&set, &legacy_token, &node(), None, claims.iat, 0),
            Err(EntitlementError::MissingKeyId)
        );

        let mut compatible = set.clone();
        compatible.set_legacy_key(active.verifying_key());
        verify_entitlement_token_with_keys(
            &compatible,
            &legacy_token,
            &node(),
            None,
            claims.iat,
            0,
        )
        .expect("legacy token verifies with the explicit legacy key");

        // An unknown kid still fails closed instead of falling back to legacy.
        let unknown = sign_entitlement_token_with_kid(&active, &kid("ghost"), &claims);
        assert_eq!(
            verify_entitlement_token_with_keys(&compatible, &unknown, &node(), None, claims.iat, 0),
            Err(EntitlementError::UnknownKeyId(kid("ghost")))
        );
    }

    #[test]
    fn malformed_and_uppercase_kids_are_rejected() {
        let (active, _retiring, set) = two_key_set();
        let claims = decode_unverified_claims(&token()).unwrap();
        let long = "a".repeat(crate::keyset::MAX_KEY_ID_LEN + 1);
        for bad in ["UPPER", "", "has space", "tab\there", long.as_str()] {
            let header = format!(
                r#"{{"alg":"EdDSA","typ":"meshly-entitlement","v":1,"kid":{}}}"#,
                serde_json::to_string(bad).unwrap()
            );
            let token = sign_with_header(&header, &active, &claims);
            let err = verify_entitlement_token_with_keys(
                &set,
                &token,
                &node(),
                None,
                claims.iat,
                0,
            )
            .unwrap_err();
            assert!(
                matches!(err, EntitlementError::InvalidKeyId(_)),
                "{bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn tampered_header_kid_breaks_the_signature() {
        let (active, _retiring, set) = two_key_set();
        let claims = decode_unverified_claims(&token()).unwrap();
        let token = sign_entitlement_token_with_kid(&active, &kid("active-1"), &claims);
        let mut parts = token.split('.');
        let _ = parts.next().unwrap();
        let payload = parts.next().unwrap().to_string();
        let sig = parts.next().unwrap().to_string();
        let header = encode_segment(header_json_with_kid(&kid("retiring-1")).as_bytes());
        let tampered = format!("{header}.{payload}.{sig}");
        assert_eq!(
            verify_entitlement_token_with_keys(&set, &tampered, &node(), None, claims.iat, 0),
            Err(EntitlementError::InvalidSignature)
        );
    }

    #[test]
    fn single_key_entry_point_keeps_legacy_acceptance_only() {
        let (active, _retiring, _set) = two_key_set();
        let claims = decode_unverified_claims(&token()).unwrap();
        let legacy = sign_entitlement_token(&active, &claims);
        verify_entitlement_token(&active.verifying_key(), &legacy, &node(), None, claims.iat, 0)
            .expect("single-key callers keep legacy acceptance");
        let keyed = sign_entitlement_token_with_kid(&active, &kid("active-1"), &claims);
        assert_eq!(
            verify_entitlement_token(&active.verifying_key(), &keyed, &node(), None, claims.iat, 0),
            Err(EntitlementError::UnknownKeyId(kid("active-1")))
        );
    }

    #[test]
    fn akid_round_trips_with_and_without_the_claim() {
        let signing = signing_key(SEED);

        // Old tokens have no `akid`: absent on the wire, decoded as `None`.
        let plain = claims();
        assert_eq!(plain.akid, None);
        let token = sign_entitlement_token(&signing, &plain);
        let decoded = decode_unverified_claims(&token).unwrap();
        assert_eq!(decoded.akid, None);
        let payload = token.split('.').nth(1).unwrap();
        let json = URL_SAFE_NO_PAD.decode(payload).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert!(value.get("akid").is_none(), "{value}");

        // New tokens carry `akid` as unpadded base64url of exactly 32 bytes.
        let raw = [0xABu8; 32];
        let mut with_akid = claims();
        with_akid.akid = Some(URL_SAFE_NO_PAD.encode(raw));
        let token = sign_entitlement_token(&signing, &with_akid);
        let decoded = decode_unverified_claims(&token).unwrap();
        assert_eq!(decoded, with_akid);
        assert_eq!(decoded.akid.as_deref().and_then(decode_akid), Some(raw));
        let verified =
            verify_entitlement_token(&key(), &token, &node(), None, claims().iat, 0).unwrap();
        assert_eq!(verified.claims.akid, with_akid.akid);
    }

    #[test]
    fn malformed_or_wrong_length_akid_is_treated_as_absent() {
        // Wrong length (31 / 33 / empty), padded base64url, and non-base64.
        let bad = [
            URL_SAFE_NO_PAD.encode([0u8; 31]),
            URL_SAFE_NO_PAD.encode([0u8; 33]),
            String::new(),
            format!("{}=", URL_SAFE_NO_PAD.encode([0u8; 30])),
            "not*base64".to_string(),
        ];
        for raw in &bad {
            assert_eq!(decode_akid(raw), None, "{raw:?}");
        }

        // A malformed claim does not invalidate the token itself: the session
        // still verifies, and the client simply sees no account data key.
        let signing = signing_key(SEED);
        let mut claims = claims();
        claims.akid = Some("not*base64".into());
        let token = sign_entitlement_token(&signing, &claims);
        let verified =
            verify_entitlement_token(&key(), &token, &node(), None, claims.iat, 0).unwrap();
        assert_eq!(
            verified
                .claims
                .akid
                .as_deref()
                .and_then(decode_akid),
            None
        );
    }
}
