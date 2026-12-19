//! Remote exposure-config editing wire types (`config-edit`, G4).
//!
//! The normative cross-repository contract lives in
//! `tests/contracts/config-edit.json` and `docs/control-protocol.md` §8.
//! This module owns the frame payload shapes and the structural validation
//! helpers; the server treats the edit `payload` as opaque JSON (object + size
//! only), while the target desktop validates the closed edit schema and the
//! per-table field allowlists.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Capability advertised by a server that relays config edits.
pub const CAPABILITY_CONFIG_EDIT: &str = "config-edit";

/// Maximum compact UTF-8 JSON size of the nested edit `payload`.
pub const CONFIG_EDIT_MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum number of ops in one edit payload.
pub const CONFIG_EDIT_MAX_OPS: usize = 64;
/// Payload schema version accepted by this contract.
pub const CONFIG_EDIT_SCHEMA_VERSION: u32 = 1;
/// Maximum request id length.
pub const CONFIG_EDIT_MAX_REQUEST_ID_LEN: usize = 64;
/// Maximum error message length.
pub const CONFIG_EDIT_MAX_ERROR_MESSAGE_LEN: usize = 256;
/// Maximum forwarded target response wait, in milliseconds.
pub const CONFIG_EDIT_FORWARD_TIMEOUT_MS: u64 = 15_000;
/// Request rate limit per initiator control session.
pub const CONFIG_EDIT_RATE_LIMIT_REQUESTS: usize = 10;
/// Rate-limit window, in seconds.
pub const CONFIG_EDIT_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Contract error kinds carried in `ConfigEditResponse.error.kind` and
/// `ConfigEditResult.error.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigEditErrorKind {
    NotAuthorized,
    TargetOffline,
    CapabilityUnsupported,
    Disabled,
    StaleRevision,
    InvalidPayload,
    InvalidConfig,
    TooLarge,
    PersistFailed,
    RateLimited,
    InternalError,
}

impl ConfigEditErrorKind {
    /// The exact contract spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAuthorized => "not_authorized",
            Self::TargetOffline => "target_offline",
            Self::CapabilityUnsupported => "capability_unsupported",
            Self::Disabled => "disabled",
            Self::StaleRevision => "stale_revision",
            Self::InvalidPayload => "invalid_payload",
            Self::InvalidConfig => "invalid_config",
            Self::TooLarge => "too_large",
            Self::PersistFailed => "persist_failed",
            Self::RateLimited => "rate_limited",
            Self::InternalError => "internal_error",
        }
    }
}

impl std::fmt::Display for ConfigEditErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ConfigEditErrorKind {
    type Err = ConfigEditError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "not_authorized" => Self::NotAuthorized,
            "target_offline" => Self::TargetOffline,
            "capability_unsupported" => Self::CapabilityUnsupported,
            "disabled" => Self::Disabled,
            "stale_revision" => Self::StaleRevision,
            "invalid_payload" => Self::InvalidPayload,
            "invalid_config" => Self::InvalidConfig,
            "too_large" => Self::TooLarge,
            "persist_failed" => Self::PersistFailed,
            "rate_limited" => Self::RateLimited,
            "internal_error" => Self::InternalError,
            _ => return Err(ConfigEditError::kind(ConfigEditErrorKind::InvalidPayload)),
        })
    }
}

/// Error object in a `ConfigEditResponse` / `ConfigEditResult`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEditError {
    pub kind: ConfigEditErrorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
}

impl std::fmt::Debug for ConfigEditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigEditError")
            .field("kind", &self.kind)
            .field("message", &self.message.as_ref().map(|_| "<redacted>"))
            .field("current_revision", &self.current_revision)
            .finish()
    }
}

impl ConfigEditError {
    pub fn new(kind: ConfigEditErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: Some(message.into()),
            current_revision: None,
        }
    }

    pub fn kind(kind: ConfigEditErrorKind) -> Self {
        Self {
            kind,
            message: None,
            current_revision: None,
        }
    }

    pub fn stale_revision(current_revision: u64) -> Self {
        Self {
            kind: ConfigEditErrorKind::StaleRevision,
            message: None,
            current_revision: Some(current_revision),
        }
    }

    pub fn with_current_revision(mut self, current_revision: u64) -> Self {
        self.current_revision = Some(current_revision);
        self
    }

    /// Validate the shared error-object invariants.
    pub fn validate(&self) -> Result<(), ConfigEditError> {
        if let Some(message) = &self.message
            && message.len() > CONFIG_EDIT_MAX_ERROR_MESSAGE_LEN
        {
            return Err(ConfigEditError::kind(ConfigEditErrorKind::InvalidPayload));
        }
        if self.kind == ConfigEditErrorKind::StaleRevision {
            if self.current_revision.is_none() {
                return Err(ConfigEditError::kind(ConfigEditErrorKind::InvalidPayload));
            }
        } else if self.current_revision.is_some() {
            return Err(ConfigEditError::kind(ConfigEditErrorKind::InvalidPayload));
        }
        Ok(())
    }
}

/// `ConfigEdit` (control plane, `0x20`): initiator → server.
///
/// The nested `payload` is deliberately an opaque JSON value here: the server
/// only enforces that it is an object within the payload size limit, while the
/// target desktop validates the closed edit schema.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigEdit {
    pub target_node_id: String,
    pub request_id: String,
    pub base_revision: u64,
    pub payload: Value,
}

impl std::fmt::Debug for ConfigEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigEdit")
            .field("target_node_id", &self.target_node_id)
            .field("request_id", &self.request_id)
            .field("base_revision", &self.base_revision)
            .field("payload", &"<redacted>")
            .finish()
    }
}

/// `ConfigEditRequest` (control plane, `0x21`): server → target.
///
/// `from_node_id` is always set by the server from the initiator connection
/// identity; it is never copied from an initiator-supplied field.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigEditRequest {
    pub from_node_id: String,
    pub request_id: String,
    pub base_revision: u64,
    pub payload: Value,
}

impl std::fmt::Debug for ConfigEditRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigEditRequest")
            .field("from_node_id", &self.from_node_id)
            .field("request_id", &self.request_id)
            .field("base_revision", &self.base_revision)
            .field("payload", &"<redacted>")
            .finish()
    }
}

/// `ConfigEditResponse` (control plane, `0x22`): target → server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEditResponse {
    pub request_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ConfigEditError>,
}

/// `ConfigEditResult` (control plane, `0x23`): server → initiator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEditResult {
    pub request_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ConfigEditError>,
}

/// `ConfigEditState` (control plane, `0x24`): target → server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEditState {
    pub editable: bool,
    pub revision: u64,
}

impl ConfigEdit {
    /// Validate the outer frame fields plus the closed payload envelope.
    pub fn validate(&self) -> Result<(), ConfigEditError> {
        self.validate_outer()?;
        validate_payload_envelope(&self.payload)
    }

    /// The server-side check: request id/target id shape, payload object and
    /// compact size. Ops and payload fields stay opaque to the server.
    pub fn validate_outer(&self) -> Result<(), ConfigEditError> {
        validate_request_id(&self.request_id)?;
        validate_node_id(&self.target_node_id)?;
        validate_payload_object_and_size(&self.payload)
    }
}

impl ConfigEditRequest {
    /// Validate the outer request fields plus the closed payload envelope.
    pub fn validate(&self) -> Result<(), ConfigEditError> {
        self.validate_outer()?;
        validate_payload_envelope(&self.payload)
    }

    pub fn validate_outer(&self) -> Result<(), ConfigEditError> {
        validate_request_id(&self.request_id)?;
        validate_node_id(&self.from_node_id)?;
        validate_payload_object_and_size(&self.payload)
    }
}

impl ConfigEditResponse {
    pub fn validate(&self) -> Result<(), ConfigEditError> {
        validate_response_invariants(&self.request_id, self.ok, self.new_revision, &self.error)
    }
}

impl ConfigEditResult {
    pub fn validate(&self) -> Result<(), ConfigEditError> {
        validate_response_invariants(&self.request_id, self.ok, self.new_revision, &self.error)
    }
}

fn validate_response_invariants(
    request_id: &str,
    ok: bool,
    new_revision: Option<u64>,
    error: &Option<ConfigEditError>,
) -> Result<(), ConfigEditError> {
    validate_request_id(request_id)?;
    if ok {
        if new_revision.is_none() || error.is_some() {
            return Err(ConfigEditError::new(
                ConfigEditErrorKind::InvalidPayload,
                "ok response requires new_revision and no error",
            ));
        }
    } else {
        if new_revision.is_some() || error.is_none() {
            return Err(ConfigEditError::new(
                ConfigEditErrorKind::InvalidPayload,
                "failed response requires error and no new_revision",
            ));
        }
        if let Some(error) = error {
            error.validate()?;
        }
    }
    Ok(())
}

/// Validate `^[A-Za-z0-9_-]{1,64}$`.
pub fn validate_request_id(request_id: &str) -> Result<(), ConfigEditError> {
    let valid = !request_id.is_empty()
        && request_id.len() <= CONFIG_EDIT_MAX_REQUEST_ID_LEN
        && request_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(ConfigEditError::new(
            ConfigEditErrorKind::InvalidPayload,
            "invalid request_id",
        ))
    }
}

/// Validate a canonical 64-character lowercase hexadecimal NodeID.
pub fn validate_node_id(node_id: &str) -> Result<(), ConfigEditError> {
    let valid = node_id.len() == 64
        && node_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(ConfigEditError::new(
            ConfigEditErrorKind::InvalidPayload,
            "invalid canonical node_id",
        ))
    }
}

/// Validate that the payload is a JSON object within the compact size cap.
pub fn validate_payload_object_and_size(payload: &Value) -> Result<(), ConfigEditError> {
    if !payload.is_object() {
        return Err(ConfigEditError::new(
            ConfigEditErrorKind::InvalidPayload,
            "payload must be a JSON object",
        ));
    }
    let size = serde_json::to_vec(payload)
        .map_err(|_| {
            ConfigEditError::new(ConfigEditErrorKind::InvalidPayload, "payload not serializable")
        })?
        .len();
    if size > CONFIG_EDIT_MAX_PAYLOAD_BYTES {
        return Err(ConfigEditError::new(
            ConfigEditErrorKind::TooLarge,
            "payload exceeds maxPayloadBytes",
        ));
    }
    Ok(())
}

/// Validate the closed payload envelope (`schemaVersion == 1`, `ops` 1..=64
/// with structurally valid ops). Per-table row field allowlists remain the
/// target desktop's responsibility.
pub fn validate_payload_envelope(payload: &Value) -> Result<(), ConfigEditError> {
    validate_payload_object_and_size(payload)?;
    let obj = payload
        .as_object()
        .ok_or_else(|| ConfigEditError::new(ConfigEditErrorKind::InvalidPayload, "invalid payload"))?;
    for key in obj.keys() {
        if key != "schemaVersion" && key != "ops" {
            return Err(ConfigEditError::new(
                ConfigEditErrorKind::InvalidPayload,
                "unknown payload field",
            ));
        }
    }
    let schema = obj.get("schemaVersion").and_then(Value::as_u64);
    if schema != Some(CONFIG_EDIT_SCHEMA_VERSION as u64) {
        return Err(ConfigEditError::new(
            ConfigEditErrorKind::InvalidPayload,
            "schemaVersion must be 1",
        ));
    }
    let ops = obj
        .get("ops")
        .and_then(Value::as_array)
        .ok_or_else(|| ConfigEditError::new(ConfigEditErrorKind::InvalidPayload, "ops must be an array"))?;
    if ops.is_empty() {
        return Err(ConfigEditError::new(
            ConfigEditErrorKind::InvalidPayload,
            "ops must contain at least one op",
        ));
    }
    if ops.len() > CONFIG_EDIT_MAX_OPS {
        return Err(ConfigEditError::new(
            ConfigEditErrorKind::TooLarge,
            "too many ops",
        ));
    }
    for op in ops {
        validate_op_shape(op)?;
    }
    Ok(())
}

fn validate_op_shape(op: &Value) -> Result<(), ConfigEditError> {
    let obj = op.as_object().ok_or_else(|| {
        ConfigEditError::new(ConfigEditErrorKind::InvalidPayload, "op must be an object")
    })?;
    let kind = obj.get("op").and_then(Value::as_str).ok_or_else(|| {
        ConfigEditError::new(ConfigEditErrorKind::InvalidPayload, "missing op field")
    })?;
    let table = obj.get("table").and_then(Value::as_str).ok_or_else(|| {
        ConfigEditError::new(ConfigEditErrorKind::InvalidPayload, "missing table field")
    })?;
    if !matches!(table, "expose" | "static" | "ssh") {
        return Err(ConfigEditError::new(
            ConfigEditErrorKind::InvalidPayload,
            "unknown table",
        ));
    }
    match kind {
        "upsert" => {
            if obj.len() != 3
                || obj.keys().any(|k| !matches!(k.as_str(), "op" | "table" | "row"))
                || !obj.get("row").is_some_and(Value::is_object)
            {
                return Err(ConfigEditError::new(
                    ConfigEditErrorKind::InvalidPayload,
                    "invalid upsert op",
                ));
            }
        }
        "delete" => {
            if obj.len() != 3
                || obj.keys().any(|k| !matches!(k.as_str(), "op" | "table" | "name"))
                || !obj.get("name").is_some_and(Value::is_string)
            {
                return Err(ConfigEditError::new(
                    ConfigEditErrorKind::InvalidPayload,
                    "invalid delete op",
                ));
            }
        }
        _ => {
            return Err(ConfigEditError::new(
                ConfigEditErrorKind::InvalidPayload,
                "unknown op kind",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        CONTROL_CONFIG_EDIT, CONTROL_CONFIG_EDIT_REQUEST, CONTROL_CONFIG_EDIT_RESPONSE,
        CONTROL_CONFIG_EDIT_RESULT, CONTROL_CONFIG_EDIT_STATE, Frame,
    };
    use serde_json::json;

    fn payload() -> Value {
        json!({
            "schemaVersion": 1,
            "ops": [{"op": "delete", "table": "ssh", "name": "old-ssh"}]
        })
    }

    #[test]
    fn exact_frame_json_shapes_and_omission() {
        let edit = Frame::ConfigEdit(ConfigEdit {
            target_node_id: "a".repeat(64),
            request_id: "req-1".into(),
            base_revision: 7,
            payload: payload(),
        });
        let value: Value = serde_json::from_slice(&edit.encode_payload().unwrap()).unwrap();
        assert_eq!(
            value,
            json!({
                "target_node_id": "a".repeat(64),
                "request_id": "req-1",
                "base_revision": 7,
                "payload": payload()
            })
        );

        let ok = Frame::ConfigEditResult(ConfigEditResult {
            request_id: "req-1".into(),
            ok: true,
            new_revision: Some(8),
            error: None,
        })
        .encode_payload()
        .unwrap();
        let ok_json: Value = serde_json::from_slice(&ok).unwrap();
        assert_eq!(
            ok_json,
            json!({"request_id": "req-1", "ok": true, "new_revision": 8})
        );
        assert!(!String::from_utf8_lossy(&ok).contains("error"));

        let failed = Frame::ConfigEditResponse(ConfigEditResponse {
            request_id: "req-1".into(),
            ok: false,
            new_revision: None,
            error: Some(ConfigEditError::stale_revision(8)),
        })
        .encode_payload()
        .unwrap();
        let failed_json: Value = serde_json::from_slice(&failed).unwrap();
        assert_eq!(
            failed_json,
            json!({
                "request_id": "req-1",
                "ok": false,
                "error": {"kind": "stale_revision", "current_revision": 8}
            })
        );
        assert!(!String::from_utf8_lossy(&failed).contains("new_revision"));

        let state: Value = serde_json::from_slice(
            &Frame::ConfigEditState(ConfigEditState {
                editable: true,
                revision: 7,
            })
            .encode_payload()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(state, json!({"editable": true, "revision": 7}));
    }

    #[test]
    fn frame_tags_match_contract() {
        assert_eq!(CONTROL_CONFIG_EDIT, 0x20);
        assert_eq!(CONTROL_CONFIG_EDIT_REQUEST, 0x21);
        assert_eq!(CONTROL_CONFIG_EDIT_RESPONSE, 0x22);
        assert_eq!(CONTROL_CONFIG_EDIT_RESULT, 0x23);
        assert_eq!(CONTROL_CONFIG_EDIT_STATE, 0x24);
        assert_eq!(CAPABILITY_CONFIG_EDIT, "config-edit");
    }

    #[test]
    fn request_id_and_node_id_validation() {
        assert!(validate_request_id("a").is_ok());
        assert!(validate_request_id(&"A_-9".repeat(16)).is_ok());
        for bad in ["", "has space", "a/b", "a.b", &"a".repeat(65)] {
            assert!(validate_request_id(bad).is_err(), "{bad:?}");
        }
        assert!(validate_node_id(&"0123456789abcdef".repeat(4)).is_ok());
        for bad in [
            "",
            &"a".repeat(63),
            &"A".repeat(64),
            &format!("g{}", "a".repeat(63)),
        ] {
            assert!(validate_node_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn outer_validation_rejects_bad_ids_payload_shape_and_size() {
        let good = ConfigEdit {
            target_node_id: "a".repeat(64),
            request_id: "req".into(),
            base_revision: 0,
            payload: payload(),
        };
        assert!(good.validate_outer().is_ok());
        let mut bad = good.clone();
        bad.request_id = "bad id".into();
        assert_eq!(
            bad.validate_outer().unwrap_err().kind,
            ConfigEditErrorKind::InvalidPayload
        );
        let mut bad = good.clone();
        bad.target_node_id = "A".repeat(64);
        assert_eq!(
            bad.validate_outer().unwrap_err().kind,
            ConfigEditErrorKind::InvalidPayload
        );
        let mut bad = good.clone();
        bad.payload = json!("not-an-object");
        assert_eq!(
            bad.validate_outer().unwrap_err().kind,
            ConfigEditErrorKind::InvalidPayload
        );
        let mut huge = good.clone();
        huge.payload = json!({"schemaVersion": 1, "ops": [], "pad": "x".repeat(17000)});
        assert_eq!(
            huge.validate_outer().unwrap_err().kind,
            ConfigEditErrorKind::TooLarge
        );
    }

    #[test]
    fn payload_envelope_validation() {
        for bad in [
            json!({"schemaVersion": 2, "ops": [{"op": "delete", "table": "ssh", "name": "a"}]}),
            json!({"schemaVersion": 1, "ops": []}),
            json!({"schemaVersion": 1, "ops": [{"op": "delete", "table": "ssh", "name": "a"}], "extra": true}),
            json!({"schemaVersion": 1, "ops": [{"op": "nope", "table": "ssh", "name": "a"}]}),
            json!({"schemaVersion": 1, "ops": [{"op": "delete", "table": "other", "name": "a"}]}),
            json!({"schemaVersion": 1, "ops": [{"op": "upsert", "table": "ssh", "row": []}]}),
        ] {
            assert_eq!(
                validate_payload_envelope(&bad).unwrap_err().kind,
                ConfigEditErrorKind::InvalidPayload,
                "{bad}"
            );
        }
        let ops: Vec<Value> = (0..65)
            .map(|_| json!({"op": "delete", "table": "ssh", "name": "a"}))
            .collect();
        assert_eq!(
            validate_payload_envelope(&json!({"schemaVersion": 1, "ops": ops}))
                .unwrap_err()
                .kind,
            ConfigEditErrorKind::TooLarge
        );
    }

    #[test]
    fn response_invariants_reject_forbidden_combinations() {
        // ok requires exactly new_revision and no error.
        assert!(
            ConfigEditResponse {
                request_id: "r".into(),
                ok: true,
                new_revision: None,
                error: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            ConfigEditResponse {
                request_id: "r".into(),
                ok: true,
                new_revision: Some(1),
                error: Some(ConfigEditError::kind(ConfigEditErrorKind::InternalError)),
            }
            .validate()
            .is_err()
        );
        // !ok requires exactly an error and no new_revision.
        assert!(
            ConfigEditResult {
                request_id: "r".into(),
                ok: false,
                new_revision: None,
                error: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            ConfigEditResult {
                request_id: "r".into(),
                ok: false,
                new_revision: Some(1),
                error: Some(ConfigEditError::kind(ConfigEditErrorKind::Disabled)),
            }
            .validate()
            .is_err()
        );
        // stale_revision requires current_revision; other kinds forbid it.
        assert!(
            ConfigEditResult {
                request_id: "r".into(),
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::kind(ConfigEditErrorKind::StaleRevision)),
            }
            .validate()
            .is_err()
        );
        assert!(
            ConfigEditResult {
                request_id: "r".into(),
                ok: false,
                new_revision: None,
                error: Some(
                    ConfigEditError::kind(ConfigEditErrorKind::Disabled).with_current_revision(1)
                ),
            }
            .validate()
            .is_err()
        );
        assert!(
            ConfigEditResult {
                request_id: "r".into(),
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::stale_revision(1)),
            }
            .validate()
            .is_ok()
        );
        assert!(
            ConfigEditResult {
                request_id: "r".into(),
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::new(
                    ConfigEditErrorKind::InternalError,
                    "x".repeat(257)
                )),
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn malformed_and_unknown_error_kind_frames_reject() {
        assert!(matches!(
            Frame::decode(CONTROL_CONFIG_EDIT, b"{not json"),
            Err(crate::protocol::FrameError::Io(_))
        ));
        let bad_kind = br#"{"request_id":"r","ok":false,"error":{"kind":"mystery"}}"#;
        assert!(Frame::decode(CONTROL_CONFIG_EDIT_RESULT, bad_kind).is_err());
        // Missing required fields and trailing bytes are rejected as before.
        assert!(Frame::decode(CONTROL_CONFIG_EDIT, br#"{"request_id":"r"}"#).is_err());
        let mut trailing = Frame::ConfigEditState(ConfigEditState {
            editable: true,
            revision: 1,
        })
        .encode_payload()
        .unwrap();
        trailing.push(b'x');
        assert!(Frame::decode(CONTROL_CONFIG_EDIT_STATE, &trailing).is_err());
    }

    #[test]
    fn debug_redacts_payload() {
        let secret = "shared-secret-that-must-not-leak";
        let edit = ConfigEdit {
            target_node_id: "a".repeat(64),
            request_id: "req-1".into(),
            base_revision: 7,
            payload: json!({
                "schemaVersion": 1,
                "ops": [{"op": "upsert", "table": "expose", "row": {"name": secret}}]
            }),
        };
        let req = ConfigEditRequest {
            from_node_id: "b".repeat(64),
            request_id: "req-1".into(),
            base_revision: 7,
            payload: edit.payload.clone(),
        };
        let error = ConfigEditError::new(ConfigEditErrorKind::InvalidPayload, secret);
        for debug in [format!("{edit:?}"), format!("{req:?}"), format!("{error:?}")] {
            assert!(!debug.contains(secret), "Debug leaked payload: {debug}");
        }
    }
}
