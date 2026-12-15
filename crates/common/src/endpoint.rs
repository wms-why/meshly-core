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
//! anything else. Both forms must decode to an actual Ed25519 point, and the
//! base32 form's four trailing padding bits must be zero.

use iroh::EndpointId;

/// Parse an EndpointID from either its canonical (hex) form or its unpadded
/// RFC 4648 base32 form. Returns `None` for any other shape.
pub fn parse_endpoint_id(s: &str) -> Option<EndpointId> {
    let s = s.trim();

    // Canonical 64-char hex, either case. Decode and require a valid Ed25519
    // point explicitly: not every 32-byte string is a decompressible key.
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(s).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        return endpoint_from_bytes(arr);
    }

    // 52-char unpadded RFC 4648 base32, either case. 52 characters carry 260
    // bits for 32 bytes, so the low 4 bits of the final symbol must be zero.
    if s.len() == 52 {
        return endpoint_from_bytes(decode_base32_32(s)?);
    }

    None
}

fn endpoint_from_bytes(arr: [u8; 32]) -> Option<EndpointId> {
    // Reject non-canonical field encodings (y >= 2^255 - 19) before asking
    // the curve implementation to decompress: ed25519-dalek 2.x accepts a
    // non-canonical y by reducing it, but the shared contract fixture (and
    // RFC 8032's strict decoding) rejects it.
    if !has_canonical_y(&arr) {
        return None;
    }
    // `VerifyingKey::from_bytes` performs the Ed25519 point decompression
    // check; iroh's `PublicKey::from_bytes` alone accepted off-curve hex in
    // the shared contract fixture.
    ed25519_dalek::VerifyingKey::from_bytes(&arr).ok()?;
    iroh::PublicKey::from_bytes(&arr).ok()
}

/// Whether the lower 255 bits of an Ed25519 compressed point encode a field
/// element strictly below `p = 2^255 - 19` (little endian).
fn has_canonical_y(bytes: &[u8; 32]) -> bool {
    let mut y = *bytes;
    y[31] &= 0x7f;
    if y[31] < 0x7f {
        return true;
    }
    for byte in y[1..31].iter().rev() {
        if *byte < 0xff {
            return true;
        }
    }
    y[0] < 0xed
}

/// Decode exactly 52 unpadded RFC 4648 base32 symbols into 32 bytes,
/// rejecting non-zero trailing padding bits.
fn decode_base32_32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut out_idx = 0usize;
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for byte in s.bytes() {
        let value = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a'),
            b'2'..=b'7' => u32::from(byte - b'2' + 26),
            _ => return None,
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out[out_idx] = (buffer >> bits) as u8;
            out_idx += 1;
            buffer &= if bits == 0 { 0 } else { (1u32 << bits) - 1 };
        }
    }

    if out_idx != 32 || bits != 4 || buffer != 0 {
        return None;
    }
    Some(out)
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
