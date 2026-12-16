//! Shared cross-repo contract fixtures (`tests/contracts/*.json`).
//!
//! The files are byte-identical copies owned by the umbrella repository.
//! These tests pin the core implementation to every vector so meshly-core,
//! meshly-web and meshly-desktop agree on NodeID spelling and service names.

use std::path::Path;

use meshly_core_common::config_edit::{
    CAPABILITY_CONFIG_EDIT, CONFIG_EDIT_FORWARD_TIMEOUT_MS, CONFIG_EDIT_MAX_OPS,
    CONFIG_EDIT_MAX_PAYLOAD_BYTES, CONFIG_EDIT_MAX_REQUEST_ID_LEN, CONFIG_EDIT_RATE_LIMIT_REQUESTS,
    CONFIG_EDIT_RATE_LIMIT_WINDOW_SECS, CONFIG_EDIT_SCHEMA_VERSION, ConfigEditErrorKind,
};
use meshly_core_common::keyset::{KeyId, MAX_KEY_ID_LEN, MIN_KEY_ID_LEN};
use meshly_core_common::protocol::{
    CONTROL_CONFIG_EDIT, CONTROL_CONFIG_EDIT_REQUEST, CONTROL_CONFIG_EDIT_RESPONSE,
    CONTROL_CONFIG_EDIT_RESULT, CONTROL_CONFIG_EDIT_STATE,
};
use meshly_core_common::{RESERVED_SERVICE_NAMES, normalize_node_id, validate_service_name};
use serde_json::Value;

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/contracts")
        .join(name);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse fixture {}: {e}", path.display()))
}

#[test]
fn node_id_contract_fixture() {
    let doc = fixture("node-ids.json");
    let canonical = doc["canonical_hex"].as_str().expect("canonical_hex");

    assert_eq!(
        normalize_node_id(canonical).as_deref(),
        Some(canonical),
        "canonical_hex"
    );

    for key in [
        "valid_rfc4648_base32",
        "valid_hex_uppercase",
        "valid_base32_lowercase",
        "valid_with_surrounding_whitespace",
    ] {
        let vector = doc[key]
            .as_object()
            .unwrap_or_else(|| panic!("{key} object"));
        let value = vector["value"]
            .as_str()
            .unwrap_or_else(|| panic!("{key}.value"));
        let expected = vector["expected_hex"]
            .as_str()
            .unwrap_or_else(|| panic!("{key}.expected_hex"));
        assert_eq!(
            normalize_node_id(value).as_deref(),
            Some(expected),
            "{key}: {value:?}"
        );
    }

    let zbase = doc["invalid_zbase32_56"]
        .as_str()
        .expect("invalid_zbase32_56");
    assert!(normalize_node_id(zbase).is_none(), "zbase32: {zbase}");

    for (key, expected_rejections) in [
        ("malformed_hex", true),
        ("malformed_base32", true),
        ("invalid_base32_nonzero_padding_bits", true),
        ("invalid_hex_off_curve", true),
    ] {
        let values = doc[key].as_array().unwrap_or_else(|| panic!("{key} array"));
        assert!(!values.is_empty(), "{key} must have vectors");
        for value in values {
            let value = value.as_str().unwrap_or_else(|| panic!("{key} string"));
            assert_eq!(
                normalize_node_id(value).is_some(),
                !expected_rejections,
                "{key} vector {value:?}"
            );
        }
    }
}

#[test]
fn service_name_contract_fixture() {
    let doc = fixture("service-names.json");

    let reserved: Vec<&str> = doc["reserved"]
        .as_array()
        .expect("reserved array")
        .iter()
        .map(|v| v.as_str().expect("reserved string"))
        .collect();
    assert_eq!(
        RESERVED_SERVICE_NAMES, reserved,
        "core reserved list must match the shared fixture"
    );

    for value in doc["valid"].as_array().expect("valid array") {
        let value = value.as_str().expect("valid string");
        assert!(
            validate_service_name(value).is_ok(),
            "expected valid service name {value:?}"
        );
    }

    let mut invalid = Vec::new();
    for row in doc["invalid"].as_array().expect("invalid array") {
        invalid.push(row["value"].as_str().expect("invalid value"));
    }
    for value in invalid {
        assert!(
            validate_service_name(value).is_err(),
            "expected invalid service name {value:?}"
        );
    }
}

#[test]
fn key_rotation_contract_fixture() {
    let doc = fixture("key-rotation.json");
    assert_eq!(doc["schemaVersion"], 1);
    assert_eq!(doc["algorithm"], "Ed25519");
    assert_eq!(doc["kid"]["minLength"], MIN_KEY_ID_LEN);
    assert_eq!(doc["kid"]["maxLength"], MAX_KEY_ID_LEN);
    assert_eq!(doc["kid"]["pattern"], "^[a-z0-9][a-z0-9._-]{0,31}$");
    assert_eq!(doc["entitlementToken"]["container"], "compact-jws");
    assert_eq!(doc["entitlementToken"]["headerField"], "kid");
    assert_eq!(
        doc["entitlementToken"]["legacyWithoutKid"],
        "allowed-only-with-configured-legacy-key"
    );
    assert_eq!(doc["adminRequest"]["header"], "X-Meshly-Key-Id");
    assert_eq!(
        doc["adminRequest"]["legacyWithoutHeader"],
        "allowed-only-with-configured-legacy-key"
    );
    assert_eq!(doc["adminRequest"]["signedMessageUnchanged"], true);
    #[cfg(feature = "admin")]
    assert_eq!(meshly_core_common::admin::HEADER_KEY_ID, "x-meshly-key-id");

    for ok in ["a", "0", "active-2025", "retiring.key_1"] {
        assert!(KeyId::new(ok).is_ok(), "{ok:?}");
    }
    for bad in ["", "UPPER", "has space", "-leading"] {
        assert!(KeyId::new(bad).is_err(), "{bad:?}");
    }
    assert!(KeyId::new(&"a".repeat(MAX_KEY_ID_LEN)).is_ok());
    assert!(KeyId::new(&"a".repeat(MAX_KEY_ID_LEN + 1)).is_err());
}


#[test]
fn config_edit_contract_fixture() {
    let doc = fixture("config-edit.json");
    assert_eq!(doc["schemaVersion"], 1);
    assert_eq!(doc["capability"], CAPABILITY_CONFIG_EDIT);
    assert_eq!(doc["payload"]["fields"]["schemaVersion"]["const"], CONFIG_EDIT_SCHEMA_VERSION);
    assert_eq!(
        doc["transport"]["maxPayloadBytes"].as_u64().unwrap() as usize,
        CONFIG_EDIT_MAX_PAYLOAD_BYTES
    );
    assert_eq!(
        doc["transport"]["requestId"]["maxLength"].as_u64().unwrap() as usize,
        CONFIG_EDIT_MAX_REQUEST_ID_LEN
    );
    assert_eq!(
        doc["ops"]["limits"]["maxOpsPerRequest"].as_u64().unwrap() as usize,
        CONFIG_EDIT_MAX_OPS
    );
    assert_eq!(
        doc["limits"]["serverForwardTimeoutMs"].as_u64().unwrap(),
        CONFIG_EDIT_FORWARD_TIMEOUT_MS
    );
    assert_eq!(
        doc["limits"]["serverRequestRateLimit"]["requests"]
            .as_u64()
            .unwrap() as usize,
        CONFIG_EDIT_RATE_LIMIT_REQUESTS
    );
    assert_eq!(
        doc["limits"]["serverRequestRateLimit"]["windowSeconds"]
            .as_u64()
            .unwrap(),
        CONFIG_EDIT_RATE_LIMIT_WINDOW_SECS
    );

    let frames = doc["frames"].as_object().expect("frames");
    for (name, tag, constant) in [
        ("ConfigEdit", CONTROL_CONFIG_EDIT, "CONTROL_CONFIG_EDIT"),
        (
            "ConfigEditRequest",
            CONTROL_CONFIG_EDIT_REQUEST,
            "CONTROL_CONFIG_EDIT_REQUEST",
        ),
        (
            "ConfigEditResponse",
            CONTROL_CONFIG_EDIT_RESPONSE,
            "CONTROL_CONFIG_EDIT_RESPONSE",
        ),
        (
            "ConfigEditResult",
            CONTROL_CONFIG_EDIT_RESULT,
            "CONTROL_CONFIG_EDIT_RESULT",
        ),
        (
            "ConfigEditState",
            CONTROL_CONFIG_EDIT_STATE,
            "CONTROL_CONFIG_EDIT_STATE",
        ),
    ] {
        assert_eq!(frames[name]["tag"].as_u64().unwrap() as u8, tag, "{name}");
        assert_eq!(frames[name]["constant"], constant, "{name}");
    }

    let errors = doc["errors"].as_object().expect("errors");
    let known: std::collections::BTreeSet<&str> = [
        ConfigEditErrorKind::NotAuthorized,
        ConfigEditErrorKind::TargetOffline,
        ConfigEditErrorKind::CapabilityUnsupported,
        ConfigEditErrorKind::Disabled,
        ConfigEditErrorKind::StaleRevision,
        ConfigEditErrorKind::InvalidPayload,
        ConfigEditErrorKind::InvalidConfig,
        ConfigEditErrorKind::TooLarge,
        ConfigEditErrorKind::PersistFailed,
        ConfigEditErrorKind::RateLimited,
        ConfigEditErrorKind::InternalError,
    ]
    .into_iter()
    .map(ConfigEditErrorKind::as_str)
    .collect();
    let fixture_kinds: std::collections::BTreeSet<&str> =
        errors.keys().map(String::as_str).collect();
    assert_eq!(known, fixture_kinds);
}
