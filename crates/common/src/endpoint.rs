//! EndpointID string parsing.
//!
//! Iroh `EndpointId`s (`PublicKey` aliases) are 32 bytes. Two
//! string forms are accepted across the project:
//!
//! - The canonical form produced by `EndpointId::to_string()`, which at iroh
//!   1.x is 64-char lowercase hex (it used to be z-base32).
//! - Unpadded RFC 4648 base32, what `meshly-core-client id --base32` prints.
//!
//! [`parse_endpoint_id`] accepts both forms and returns `None` on
//! anything else.

use iroh::EndpointId;

/// Parse an EndpointID from either its canonical (hex) form or its unpadded
/// base32 form. Returns `None` for any other shape.
pub fn parse_endpoint_id(s: &str) -> Option<EndpointId> {
    if let Ok(id) = s.parse::<EndpointId>() {
        return Some(id);
    }
    if let Ok(bytes) = hex::decode(s)
        && bytes.len() == 32
    {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        return iroh::PublicKey::from_bytes(&arr).ok();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_round_trip() {
        // The important thing is that the canonical form parses back.
        let arr = [0u8; 32];
        let id = iroh::PublicKey::from_bytes(&arr).unwrap();
        let s = id.to_string();
        assert_eq!(parse_endpoint_id(&s), Some(id));
    }

    #[test]
    fn parses_base32_form() {
        // 32 zero bytes in unpadded RFC 4648 base32.
        let s = "A".repeat(52);
        let id = parse_endpoint_id(&s).expect("base32 form parses");
        assert_eq!(id.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn parses_hex_form() {
        let arr = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];
        let id = iroh::PublicKey::from_bytes(&arr).unwrap();
        let hex_str = hex::encode(arr);
        assert_eq!(parse_endpoint_id(&hex_str), Some(id));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_endpoint_id("not-a-node-id").is_none());
        // wrong length hex
        assert!(parse_endpoint_id(&"ab".repeat(32)).is_none()); // 64 chars but not valid hex bytes
        assert!(parse_endpoint_id("").is_none());
    }
}