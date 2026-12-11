//! Offline verification of web-issued entitlement tokens.
//!
//! Contract shared with `meshly-web/src/features/mesh/entitlement-token.ts`:
//! a compact JWS, i.e. three base64url segments
//!
//! ```text
//! base64url_nopad({"alg":"EdDSA","typ":"meshly-entitlement","v":1})
//!   . base64url_nopad(claimsJson)
//!   . base64url_nopad(ed25519Sig)
//! ```
//!
//! The Ed25519 signature covers the **exact received ASCII**
//! `header_segment.payload_segment`, never a re-serialized payload. Unknown
//! future `scopes` are ignored so the web can add capabilities safely; the
//! token never grants anything by presence alone — the server's
//! [`crate::policy::Capability`] gate still applies.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::canonical_node_id;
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
}

#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    typ: String,
    v: u32,
}

fn decode_segment(segment: &str) -> Result<Vec<u8>, EntitlementError> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| EntitlementError::MalformedToken)
}

fn encode_segment(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Sign one token. Tests/tooling only; production tokens are issued by the
/// web control plane.
pub fn sign_entitlement_token(signing_key: &SigningKey, claims: &EntitlementClaims) -> String {
    let header = encode_segment(HEADER_JSON.as_bytes());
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

/// Verify a token and turn its scopes into capabilities.
#[allow(clippy::too_many_arguments)]
pub fn verify_entitlement_token(
    verifying_key: &VerifyingKey,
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
    const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const TOKEN: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6Im1lc2hseS1lbnRpdGxlbWVudCIsInYiOjF9.eyJpc3MiOiJodHRwczovL21lc2hseS5saW5rIiwic3ViIjoidXNlci0xIiwianRpIjoiMTExMTExMTEtMTExMS00MTExLTgxMTEtMTExMTExMTExMTExIiwibm9kZSI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCJzY29wZXMiOlsibWVzaGx5LmNvcmUucmVsYXkiLCJtZXNobHkuY29yZS5wdWJsaXNoIl0sInBsYW4iOiJwcm8iLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMH0.dQazmEexQ_ERzhv0H-NAzl5QKJehDAuxM-6Njj0kV3zTZSHP3WMfUAXNs0YiwYpoiGTyUu0hUaYFUIWebJfNAQ";
    const NODE_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn node() -> EndpointId {
        iroh::PublicKey::from_bytes(&[0u8; 32]).unwrap()
    }

    /// Hex Ed25519 keys, decoded here rather than through `crate::admin` so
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

    fn verifying_key(hex_str: &str) -> VerifyingKey {
        VerifyingKey::from_bytes(&key_bytes(hex_str)).expect("valid Ed25519 public key")
    }

    fn key() -> VerifyingKey {
        verifying_key(PUBLIC)
    }

    #[test]
    fn pinned_p5_vector_verifies_with_relay_and_publish() {
        // The vector's `iss` predates the current default domain, so it is
        // passed explicitly: a pinned cross-repo token must keep verifying
        // whatever `DEFAULT_ISSUER` becomes.
        let verified = verify_entitlement_token(
            &key(),
            TOKEN,
            &node(),
            Some("https://meshly.link"),
            1_700_000_100,
            0,
        )
        .expect("pinned token verifies");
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
        let claims = decode_unverified_claims(TOKEN).unwrap();
        assert_eq!(sign_entitlement_token(&signing, &claims), TOKEN);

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
        let claims = decode_unverified_claims(TOKEN).unwrap();

        assert_eq!(
            verify_entitlement_token(&other.verifying_key(), TOKEN, &node(), None, claims.iat, 0),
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
            verify_entitlement_token(&key(), TOKEN, &other_node, None, claims.iat, 0),
            Err(EntitlementError::WrongNode)
        );
        assert_eq!(
            verify_entitlement_token(&key(), TOKEN, &node(), Some("https://evil"), claims.iat, 0),
            Err(EntitlementError::WrongIssuer)
        );
    }

    #[test]
    fn rejects_expired_and_not_yet_valid() {
        let claims = decode_unverified_claims(TOKEN).unwrap();
        assert_eq!(
            verify_entitlement_token(&key(), TOKEN, &node(), None, claims.exp + 1, 0),
            Err(EntitlementError::Expired)
        );
        // Inside the skew grace.
        assert!(
            verify_entitlement_token(&key(), TOKEN, &node(), None, claims.exp + 300, 300).is_ok()
        );
        assert_eq!(
            verify_entitlement_token(&key(), TOKEN, &node(), None, claims.iat - 1, 0),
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
        let claims = decode_unverified_claims(TOKEN).unwrap();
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
        let mut claims = decode_unverified_claims(TOKEN).unwrap();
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
}
