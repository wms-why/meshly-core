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
//! ## What changed when the invite format was unified
//!
//! The codec itself now lives in [`meshly_core_common::invite`], because the
//! server issues invite codes too and the Desktop app has to read them. This
//! module keeps [`PairingPayload`] as the *service-shaped* face of that codec:
//! the same six fields the engine and its embedders have always used, encoding
//! to `kind = "service"` and decoding both `meshly2.` and legacy `meshly1.`
//! strings. Validation is delegated, so the loopback-bind rule and the
//! service-name rule cannot drift from the server's.
//!
//! ## What a payload carries
//!
//! Everything a consumer needs to write a `[[consume]]` entry, and nothing
//! else: the control-plane server, the group credential, the service name, and
//! the per-service shared secret. `bind` is a *suggestion* for the consumer's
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

use serde::{Deserialize, Serialize};

use meshly_core_common::invite::{
    self, INVITE_PREFIX_V2, INVITE_SCHEMA_VERSION, InviteError, InvitePayload, ServiceInvite,
};

/// Prefix identifying this format, so a scan of an unrelated QR is rejected
/// with a clear message instead of a confusing JSON error.
pub const PAYLOAD_PREFIX: &str = INVITE_PREFIX_V2;

/// The only payload version this build understands.
pub const PAYLOAD_VERSION: u32 = INVITE_SCHEMA_VERSION;

/// Upper bound on the encoded payload, in bytes.
///
/// A QR code can physically hold ~2.9 KB, but a code that dense is unscannable
/// on a screen. Refusing loudly at 1 KB is better than emitting a QR nobody
/// can photograph. Shared with every other invite kind.
pub const MAX_PAYLOAD_BYTES: usize = invite::MAX_PAYLOAD_BYTES;

/// Whether a consumer bind address keeps the Host header on loopback.
///
/// Re-exported from the invite codec so the rule has one implementation, but
/// kept on this path for callers that only import this module.
pub use meshly_core_common::invite::is_loopback_bind;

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
    /// Legacy group token shared by every client in the group.
    ///
    /// Still the shape a `meshly1.` code carries. New codes issued for a
    /// `[[join]]` group use [`Self::group`] + [`Self::password`] instead.
    /// Empty for a direct node-to-node pairing.
    pub grp: String,
    /// Direct node-to-node pairing: `srv` is the **provider** NodeID and no
    /// control plane or group is used.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct: bool,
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
    BadJson(String),
    #[error("unsupported pairing payload version {0}; this build speaks {PAYLOAD_VERSION}")]
    BadVersion(u32),
    #[error("pairing payload has an empty `{0}`")]
    EmptyField(&'static str),
    #[error("pairing payload declares an invalid service name {0:?}")]
    BadService(String),
    #[error("pairing payload declares an invalid server NodeID {0:?}")]
    BadServer(String),
    #[error(
        "pairing payload suggests a non-loopback bind {0:?}; the consumer's Host header must stay on loopback"
    )]
    BadBind(String),
    #[error("pairing payload is {len} bytes, over the {max}-byte scannable limit")]
    TooLarge { len: usize, max: usize },
    #[error("pairing payload is invalid: {0}")]
    Invalid(String),
    #[error("no QR code could be decoded from the image")]
    NoQr,
    #[cfg(feature = "pair-image")]
    #[error(transparent)]
    Qr(#[from] qrcode::types::QrError),
    #[cfg(feature = "pair-image")]
    #[error(transparent)]
    Image(#[from] image::ImageError),
}

/// Map a shared-codec error onto this module's (older, narrower) error type.
///
/// The variants are kept because callers match on them; the mapping is total so
/// a `group`-shaped problem surfacing here becomes [`PairError::Invalid`]
/// rather than being silently dropped.
fn from_invite_error(err: InviteError) -> PairError {
    match err {
        InviteError::Empty => PairError::Empty,
        InviteError::WrongPrefix => PairError::WrongPrefix,
        InviteError::BadBase64 => PairError::BadBase64,
        InviteError::BadJson(msg) => PairError::BadJson(msg),
        InviteError::UnsupportedVersion(v) => PairError::BadVersion(v),
        InviteError::EmptyField(field) => PairError::EmptyField(field),
        InviteError::BadService(name) => PairError::BadService(name),
        InviteError::BadServer(id) => PairError::BadServer(id),
        InviteError::BadBind(bind) => PairError::BadBind(bind),
        InviteError::TooLarge { len, max } => PairError::TooLarge { len, max },
        other => PairError::Invalid(other.to_string()),
    }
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
            direct: false,
            svc: svc.into(),
            sec: sec.into(),
            bind,
            label,
        };
        payload.validate()?;
        Ok(payload)
    }

    /// Build a direct node-to-node pairing: `provider` is the provider
    /// host's NodeID; no control plane or group is involved.
    pub fn new_direct(
        provider: impl Into<String>,
        svc: impl Into<String>,
        sec: impl Into<String>,
        bind: Option<String>,
        label: Option<String>,
    ) -> Result<Self, PairError> {
        let payload = Self {
            v: PAYLOAD_VERSION,
            srv: provider.into(),
            grp: String::new(),
            direct: true,
            svc: svc.into(),
            sec: sec.into(),
            bind,
            label,
        };
        payload.validate()?;
        Ok(payload)
    }

    /// The invite payload this pairing code stands for.
    fn as_invite(&self) -> InvitePayload {
        InvitePayload::Service(ServiceInvite {
            v: self.v,
            srv: self.srv.clone(),
            direct: self.direct,
            url: None,
            group: None,
            password: None,
            grp: if self.direct {
                None
            } else {
                Some(self.grp.clone())
            },
            svc: self.svc.clone(),
            sec: Some(self.sec.clone()),
            bind: self.bind.clone(),
            label: self.label.clone(),
        })
    }

    /// Re-check every field. Called on construction and again on decode.
    ///
    /// Delegates to the shared codec: the rules (canonical NodeID, loopback
    /// bind, service-name syntax, the version gate) are the invite format's,
    /// not this module's.
    pub fn validate(&self) -> Result<(), PairError> {
        self.as_invite().validate().map_err(from_invite_error)
    }

    /// Serialise to the single-line string a QR code carries.
    pub fn encode(&self) -> Result<String, PairError> {
        invite::encode(&self.as_invite()).map_err(from_invite_error)
    }

    /// Parse a scanned or pasted payload string.
    ///
    /// Accepts both `meshly2.` and the legacy `meshly1.`, and tolerates
    /// surrounding whitespace and the `meshly-pair:` scheme some scanners
    /// prepend, because those are conveniences the camera adds rather than
    /// anything the codec emitted.
    pub fn decode(text: &str) -> Result<Self, PairError> {
        match invite::decode_invite(text).map_err(from_invite_error)? {
            InvitePayload::Service(service) => Self::from_service(service),
            // A `server` or `group` code is a valid invite but not a pairing
            // payload; the caller wants the inviter for those.
            other => Err(PairError::Invalid(format!(
                "invite code is a `{}` invite, not a service pairing code",
                other.kind()
            ))),
        }
    }

    /// Convert the shared service payload back to this module's shape.
    fn from_service(service: ServiceInvite) -> Result<Self, PairError> {
        let Some(sec) = service.sec else {
            return Err(PairError::EmptyField("sec"));
        };
        if service.direct {
            return Ok(Self {
                v: PAYLOAD_VERSION,
                srv: service.srv,
                grp: String::new(),
                direct: true,
                svc: service.svc,
                sec,
                bind: service.bind,
                label: service.label,
            });
        }
        // A `group` + `password` code describes a derived credential, which
        // this legacy-shaped type cannot represent; only `grp` fits.
        let Some(grp) = service.grp else {
            return Err(PairError::Invalid(
                "pairing code uses a `[[join]]` group credential; read it with the invite \
                 importer instead of the pairing payload type"
                    .into(),
            ));
        };
        Ok(Self {
            v: PAYLOAD_VERSION,
            srv: service.srv,
            grp,
            direct: false,
            svc: service.svc,
            sec,
            bind: service.bind,
            label: service.label,
        })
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
    let text = decode_image_text(bytes)?;
    PairingPayload::decode(&text)
}

/// Read the *text* out of the first QR code in a PNG or JPEG image.
///
/// The codec is not the pairing format any more: one QR can carry a
/// `meshly2.` invite for a server, a group or a service, so the caller decides
/// what the string means. [`decode_image`] is the pairing-shaped wrapper.
#[cfg(feature = "pair-image")]
pub fn decode_image_text(bytes: &[u8]) -> Result<String, PairError> {
    let img = image::load_from_memory(bytes)?;
    let luma = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let grids = prepared.detect_grids();
    for grid in &grids {
        if let Ok((_meta, content)) = grid.decode() {
            return Ok(content.as_str().to_string());
        }
    }
    Err(PairError::NoQr)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";

    fn sample() -> PairingPayload {
        PairingPayload::new(
            SERVER,
            "group-token-value",
            "dsh",
            "per-service-secret",
            Some("127.0.0.1:19093".into()),
            Some("macbook dsh".into()),
        )
        .expect("valid sample")
    }

    #[test]
    fn direct_round_trips_without_group() {
        let payload = PairingPayload::new_direct(
            SERVER,
            "dsh",
            "per-service-secret",
            Some("127.0.0.1:19093".into()),
            Some("direct laptop".into()),
        )
        .expect("valid direct payload");
        assert!(payload.direct);
        assert!(payload.grp.is_empty());
        let text = payload.encode().unwrap();
        let decoded = PairingPayload::decode(&text).unwrap();
        assert_eq!(decoded, payload);
        assert!(decoded.direct);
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
        assert_eq!(
            PairingPayload::decode(&format!("  {text}\n")).unwrap(),
            sample()
        );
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
        use base64::Engine as _;
        let text = sample().encode().unwrap();
        let body = text.strip_prefix(PAYLOAD_PREFIX).unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(body)
                .unwrap(),
        )
        .unwrap();
        json["v"] = serde_json::json!(99);
        let forged = format!(
            "{PAYLOAD_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json).unwrap())
        );
        assert!(matches!(
            PairingPayload::decode(&forged),
            Err(PairError::BadVersion(99))
        ));
    }

    #[test]
    fn decodes_a_legacy_meshly1_code() {
        use base64::Engine as _;
        let json = serde_json::json!({
            "v": 1,
            "srv": SERVER,
            "grp": "legacy-token",
            "svc": "dsh",
            "sec": "secret",
            "bind": "127.0.0.1:19093",
        });
        let legacy = format!(
            "meshly1.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json).unwrap())
        );
        let decoded = PairingPayload::decode(&legacy).expect("legacy code decodes");
        assert_eq!(decoded.srv, SERVER);
        assert_eq!(decoded.grp, "legacy-token");
        assert_eq!(decoded.svc, "dsh");
        assert_eq!(decoded.sec, "secret");
        assert_eq!(decoded.v, PAYLOAD_VERSION);
        // Re-encoding emits the current prefix, not the legacy one.
        assert!(decoded.encode().unwrap().starts_with("meshly2."));
    }

    #[test]
    fn a_group_invite_is_not_a_pairing_payload() {
        let invite = meshly_core_common::invite::InvitePayload::Group(
            meshly_core_common::invite::GroupInvite {
                v: INVITE_SCHEMA_VERSION,
                srv: SERVER.into(),
                url: None,
                addrs: Vec::new(),
                relay: None,
                group: "home".into(),
                password: "group-password".into(),
                label: None,
            },
        );
        let text = invite::encode(&invite).unwrap();
        assert!(matches!(
            PairingPayload::decode(&text),
            Err(PairError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_an_invalid_service_name() {
        assert!(PairingPayload::new(SERVER, "g", "Not Valid", "s", None, None).is_err());
        assert!(PairingPayload::new(SERVER, "g", "control", "s", None, None).is_err());
    }

    #[test]
    fn rejects_an_invalid_server_node_id() {
        assert!(matches!(
            PairingPayload::new("not-a-node-id", "g", "dsh", "s", None, None),
            Err(PairError::BadServer(_))
        ));
    }

    #[test]
    fn rejects_a_non_loopback_bind() {
        for bind in ["0.0.0.0:19093", "192.168.1.5:19093", "example.com:443"] {
            assert!(
                PairingPayload::new(SERVER, "g", "dsh", "s", Some(bind.into()), None).is_err(),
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
            SERVER,
            "g".repeat(MAX_PAYLOAD_BYTES),
            "dsh",
            "s",
            None,
            None,
        )
        .unwrap();
        assert!(matches!(payload.encode(), Err(PairError::TooLarge { .. })));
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
        assert!(
            decode_image(&png).is_err(),
            "an unrelated QR is not a pairing"
        );
    }
}
