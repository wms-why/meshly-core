//! Pairing payloads and the QR codes that carry them.
//!
//! ## Why this lives in the engine
//!
//! Pairing has two ends — the machine offering a service and the machine that
//! wants it — and they are different binaries: `meshly-core-client` runs on the
//! offering host, `meshly-client` (the Tauri shell) and any other consumer
//! want to scan. Putting the codec here means one implementation, one payload
//! version, and one set of validation rules, instead of a QR encoder re-derived
//! per GUI.
//!
//! ## What a payload carries
//!
//! Everything a consumer needs to write a `[[consume]]` entry, and nothing
//! else: the control-plane server, the group token, the service name, and the
//! per-service shared secret. `bind` is a *suggestion* for the consumer's
//! `local_bind` — the consumer may override it, but it must stay on loopback,
//! and this module refuses to emit a payload that suggests otherwise.
//!
//! A pairing payload is a bearer credential: it contains the shared secret in
//! plaintext and there is no exchange behind it. Anyone who photographs the QR
//! code has the service. Rotate the secret to revoke.
//!
//! ## What a payload deliberately does not carry
//!
//! No launch token. Those belong to whichever application is behind the
//! tunnel, they rotate independently of the tunnel, and baking one into a QR
//! code would make every re-pairing necessary after an application restart.
//! Consumers fetch those through the tunnel once it is up.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use meshly_core_common::alpn::validate_service_name;

/// Prefix identifying this format, so a scan of an unrelated QR is rejected
/// with a clear message instead of a confusing JSON error.
pub const PAYLOAD_PREFIX: &str = "meshly1.";

/// The only payload version this build understands.
pub const PAYLOAD_VERSION: u32 = 1;

/// Upper bound on the encoded payload, in bytes.
///
/// A QR code can physically hold ~2.9 KB, but a code that dense is unscannable
/// on a screen. Refusing loudly at 1 KB is better than emitting a QR nobody
/// can photograph.
pub const MAX_PAYLOAD_BYTES: usize = 1024;

/// Error correction level for generated codes.
///
/// `M` survives ~15% damage, which covers a photographed screen at an angle.
/// `L` would produce a smaller code but is too fragile for the one use this
/// has: a person pointing a camera at another screen.
#[cfg(feature = "pair-image")]
const ERROR_CORRECTION: qrcode::EcLevel = qrcode::EcLevel::M;

/// Everything a consumer needs to open a tunnel to one service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPayload {
    /// Format version; always [`PAYLOAD_VERSION`] today.
    pub v: u32,
    /// Control-plane server NodeID (hex or unpadded base32; the engine accepts
    /// either).
    pub srv: String,
    /// Group token shared by every client in the group.
    pub grp: String,
    /// Service name to consume.
    pub svc: String,
    /// Per-service shared secret; must match the provider's `[[expose]]`.
    pub sec: String,
    /// Suggested `local_bind` on the consumer. Loopback only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// Free-text hint for the human scanning, e.g. `"macbook dsh"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Why a payload or a QR code could not be produced or read.
#[derive(Debug, thiserror::Error)]
pub enum PairError {
    #[error("pairing payload is empty")]
    Empty,
    #[error("not a meshly pairing payload (expected a `{PAYLOAD_PREFIX}` prefix)")]
    WrongPrefix,
    #[error("pairing payload is not valid base64url")]
    BadBase64,
    #[error("pairing payload is not valid JSON: {0}")]
    BadJson(#[from] serde_json::Error),
    #[error("unsupported pairing payload version {0}; this build speaks {PAYLOAD_VERSION}")]
    BadVersion(u32),
    #[error("pairing payload has an empty `{0}`")]
    EmptyField(&'static str),
    #[error("pairing payload declares an invalid service name {0:?}")]
    BadService(String),
    #[error("pairing payload declares an invalid server NodeID {0:?}")]
    BadServer(String),
    #[error("pairing payload suggests a non-loopback bind {0:?}; the consumer's Host header must stay on loopback")]
    BadBind(String),
    #[error("pairing payload is {len} bytes, over the {max}-byte scannable limit")]
    TooLarge { len: usize, max: usize },
    #[error("no QR code could be decoded from the image")]
    NoQr,
    #[cfg(feature = "pair-image")]
    #[error(transparent)]
    Qr(#[from] qrcode::types::QrError),
    #[cfg(feature = "pair-image")]
    #[error(transparent)]
    Image(#[from] image::ImageError),
}

impl PairingPayload {
    /// Build and validate a payload.
    ///
    /// Validation happens once, here, so that neither a malformed payload nor a
    /// non-loopback bind can reach a QR code in the first place.
    pub fn new(
        srv: impl Into<String>,
        grp: impl Into<String>,
        svc: impl Into<String>,
        sec: impl Into<String>,
        bind: Option<String>,
        label: Option<String>,
    ) -> Result<Self, PairError> {
        let payload = Self {
            v: PAYLOAD_VERSION,
            srv: srv.into(),
            grp: grp.into(),
            svc: svc.into(),
            sec: sec.into(),
            bind,
            label,
        };
        payload.validate()?;
        Ok(payload)
    }

    /// Re-check every field. Called on construction and again on decode.
    pub fn validate(&self) -> Result<(), PairError> {
        if self.v != PAYLOAD_VERSION {
            return Err(PairError::BadVersion(self.v));
        }
        for (field, value) in [
            ("srv", &self.srv),
            ("grp", &self.grp),
            ("svc", &self.svc),
            ("sec", &self.sec),
        ] {
            if value.trim().is_empty() {
                return Err(PairError::EmptyField(field));
            }
        }
        validate_service_name(&self.svc).map_err(|_| PairError::BadService(self.svc.clone()))?;
        if self.srv.len() < 32 || !self.srv.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(PairError::BadServer(self.srv.clone()));
        }
        if let Some(bind) = &self.bind
            && !is_loopback_bind(bind)
        {
            return Err(PairError::BadBind(bind.clone()));
        }
        Ok(())
    }

    /// Serialise to the single-line string a QR code carries.
    pub fn encode(&self) -> Result<String, PairError> {
        self.validate()?;
        let json = serde_json::to_vec(self)?;
        if json.len() > MAX_PAYLOAD_BYTES {
            return Err(PairError::TooLarge {
                len: json.len(),
                max: MAX_PAYLOAD_BYTES,
            });
        }
        Ok(format!("{PAYLOAD_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    /// Parse a scanned or pasted payload string.
    ///
    /// Tolerates surrounding whitespace and the `meshly-pair:` scheme some
    /// scanners prepend, because those are conveniences the camera adds rather
    /// than anything the codec emitted.
    pub fn decode(text: &str) -> Result<Self, PairError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(PairError::Empty);
        }
        let body = trimmed
            .strip_prefix("meshly-pair:")
            .unwrap_or(trimmed)
            .strip_prefix(PAYLOAD_PREFIX)
            .ok_or(PairError::WrongPrefix)?;
        let json = URL_SAFE_NO_PAD.decode(body).map_err(|_| PairError::BadBase64)?;
        let payload: Self = serde_json::from_slice(&json)?;
        payload.validate()?;
        Ok(payload)
    }

    /// Render this payload as a standalone SVG document.
    ///
    /// SVG rather than PNG because it scales to any display density, carries no
    /// decode dependency on the consumer side, and is small enough to inline in
    /// a web page — which is exactly how the DSH plugin shows it.
    #[cfg(feature = "pair-image")]
    pub fn to_svg(&self) -> Result<String, PairError> {
        let text = self.encode()?;
        let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), ERROR_CORRECTION)?;
        Ok(code
            .render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(256, 256)
            .quiet_zone(true)
            .build())
    }

    /// Render this payload as half-block Unicode, for terminals.
    #[cfg(feature = "pair-image")]
    pub fn to_ansi(&self) -> Result<String, PairError> {
        let text = self.encode()?;
        let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), ERROR_CORRECTION)?;
        Ok(code
            .render::<qrcode::render::unicode::Dense1x2>()
            .quiet_zone(true)
            .build())
    }

    /// Render this payload as a raster image, for callers that cannot use SVG —
    /// a camera preview, a PNG written next to a log, an encode→decode test.
    #[cfg(feature = "pair-image")]
    pub fn to_image(&self) -> Result<image::DynamicImage, PairError> {
        let text = self.encode()?;
        let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), ERROR_CORRECTION)?;
        let buffer: image::ImageBuffer<image::Luma<u8>, Vec<u8>> = code
            .render::<image::Luma<u8>>()
            .quiet_zone(true)
            .min_dimensions(256, 256)
            .build();
        Ok(image::DynamicImage::ImageLuma8(buffer))
    }
}

/// Whether a consumer bind address keeps the Host header on loopback.
///
/// An application behind the tunnel (a browser, most obviously) sends `Host`
/// naming the consumer's own loopback address, and loopback-only services
/// generally refuse anything else. A payload that suggests `0.0.0.0` would
/// push every consumer toward exactly that mistake, so it is refused here as
/// well as in the consumer.
pub fn is_loopback_bind(bind: &str) -> bool {
    let Some((host, port)) = bind.rsplit_once(':') else {
        return false;
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match host {
        "localhost" | "[::1]" => true,
        _ => {
            let octets: Vec<&str> = host.split('.').collect();
            octets.len() == 4
                && octets[0] == "127"
                && octets
                    .iter()
                    .all(|o| !o.is_empty() && o.bytes().all(|b| b.is_ascii_digit()) && o.len() <= 3)
        }
    }
}

/// Decode a pairing payload from a pasted payload string.
///
/// Free-function form of [`PairingPayload::decode`], so an embedder that only
/// ever imports the crate root does not need the type in scope.
pub fn decode(text: &str) -> Result<PairingPayload, PairError> {
    PairingPayload::decode(text)
}

/// Decode a pairing payload out of a PNG or JPEG image.
#[cfg(feature = "pair-image")]
pub fn decode_image(bytes: &[u8]) -> Result<PairingPayload, PairError> {
    let img = image::load_from_memory(bytes)?;
    let luma = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let grids = prepared.detect_grids();
    for grid in &grids {
        if let Ok((_meta, content)) = grid.decode() {
            let text: &str = content.as_str();
            if let Ok(payload) = PairingPayload::decode(text) {
                return Ok(payload);
            }
        }
    }
    Err(PairError::NoQr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PairingPayload {
        PairingPayload::new(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "group-token-value",
            "dsh",
            "per-service-secret",
            Some("127.0.0.1:19093".into()),
            Some("macbook dsh".into()),
        )
        .expect("valid sample")
    }

    #[test]
    fn round_trips() {
        let payload = sample();
        let text = payload.encode().unwrap();
        assert!(text.starts_with(PAYLOAD_PREFIX));
        assert_eq!(PairingPayload::decode(&text).unwrap(), payload);
    }

    #[test]
    fn encoding_is_url_safe_and_single_line() {
        let text = sample().encode().unwrap();
        let body = text.strip_prefix(PAYLOAD_PREFIX).unwrap();
        assert!(!body.contains('+') && !body.contains('/') && !body.contains('='));
        assert!(!body.contains('\n'));
    }

    #[test]
    fn decode_tolerates_scanner_noise() {
        let text = sample().encode().unwrap();
        assert_eq!(PairingPayload::decode(&format!("  {text}\n")).unwrap(), sample());
        assert_eq!(
            PairingPayload::decode(&format!("meshly-pair:{text}")).unwrap(),
            sample()
        );
    }

    #[test]
    fn rejects_unrelated_input() {
        assert!(matches!(PairingPayload::decode(""), Err(PairError::Empty)));
        assert!(matches!(
            PairingPayload::decode("https://example.com"),
            Err(PairError::WrongPrefix)
        ));
        assert!(matches!(
            PairingPayload::decode("meshly1.!!!!"),
            Err(PairError::BadBase64)
        ));
    }

    #[test]
    fn rejects_a_foreign_version() {
        let text = sample().encode().unwrap();
        let body = text.strip_prefix(PAYLOAD_PREFIX).unwrap();
        let mut json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap();
        json["v"] = serde_json::json!(99);
        let forged = format!(
            "{PAYLOAD_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json).unwrap())
        );
        assert!(matches!(
            PairingPayload::decode(&forged),
            Err(PairError::BadVersion(99))
        ));
    }

    #[test]
    fn rejects_an_invalid_service_name() {
        assert!(PairingPayload::new(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "g",
            "Not Valid",
            "s",
            None,
            None
        )
        .is_err());
        assert!(PairingPayload::new(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "g",
            "control",
            "s",
            None,
            None
        )
        .is_err());
    }

    #[test]
    fn rejects_a_non_loopback_bind() {
        for bind in ["0.0.0.0:19093", "192.168.1.5:19093", "example.com:443"] {
            assert!(
                PairingPayload::new(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "g",
                    "dsh",
                    "s",
                    Some(bind.into()),
                    None
                )
                .is_err(),
                "refuses to suggest {bind}"
            );
        }
    }

    #[test]
    fn loopback_detection_covers_the_forms_consumers_use() {
        assert!(is_loopback_bind("127.0.0.1:19093"));
        assert!(is_loopback_bind("127.0.0.53:80"));
        assert!(is_loopback_bind("localhost:19093"));
        assert!(is_loopback_bind("[::1]:19093"));
        assert!(!is_loopback_bind("127.0.0.1"));
        assert!(!is_loopback_bind("127.0.0.1:"));
        assert!(!is_loopback_bind("128.0.0.1:1"));
        assert!(!is_loopback_bind("127.0.0.1:http"));
    }

    #[test]
    fn rejects_an_oversized_payload() {
        let payload = PairingPayload::new(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "g".repeat(MAX_PAYLOAD_BYTES),
            "dsh",
            "s",
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            payload.encode(),
            Err(PairError::TooLarge { .. })
        ));
    }

    #[cfg(feature = "pair-image")]
    #[test]
    fn renders_svg_and_ansi() {
        let payload = sample();
        let svg = payload.to_svg().unwrap();
        assert!(svg.contains("<svg"));
        assert!(payload.to_ansi().unwrap().contains('█'));
    }

    #[cfg(feature = "pair-image")]
    #[test]
    fn decoding_an_image_without_a_qr_fails_cleanly() {
        // A 32x32 white PNG: valid image, no code in it.
        let blank = image::DynamicImage::ImageLuma8(image::GrayImage::from_pixel(
            32,
            32,
            image::Luma([255]),
        ));
        let mut png = Vec::new();
        blank
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        assert!(matches!(decode_image(&png), Err(PairError::NoQr)));
    }

    /// The whole point of the feature: render a code, then read it back the way
    /// a camera would. Anything shorter than this leaves the scan path unproven.
    #[cfg(feature = "pair-image")]
    #[test]
    fn rendered_code_decodes_back_to_the_same_payload() {
        let payload = sample();
        let mut png = Vec::new();
        // `min_dimensions` scales the modules up, so the decoded image has the
        // generous module size a photographed screen would give us.
        payload
            .to_image()
            .expect("render pairing QR to an image")
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        assert_eq!(decode_image(&png).expect("decode our own QR"), payload);
    }

    /// A foreign QR in the image must be rejected, not half-accepted.
    #[cfg(feature = "pair-image")]
    #[test]
    fn a_foreign_code_in_the_image_is_rejected() {
        let foreign = qrcode::QrCode::with_error_correction_level(
            b"https://example.com/not-meshly",
            ERROR_CORRECTION,
        )
        .unwrap();
        let buffer: image::ImageBuffer<image::Luma<u8>, Vec<u8>> = foreign
            .render::<image::Luma<u8>>()
            .quiet_zone(true)
            .min_dimensions(256, 256)
            .build();
        let mut png = Vec::new();
        image::DynamicImage::ImageLuma8(buffer)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        assert!(decode_image(&png).is_err(), "an unrelated QR is not a pairing");
    }
}