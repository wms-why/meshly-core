//! Shared types and utilities for meshly-core.
//!
//! Modules are intentionally small and focused; both server and client crates
//! depend on this library to avoid duplication of protocol definitions,
//! frame encoding, tunnel bridging logic, and configuration schema.

#[cfg(feature = "admin")]
pub mod admin;
pub mod alpn;
pub mod auth;
pub mod config;
pub mod config_edit;
pub mod defaults;
pub mod discovery;
pub mod endpoint;
pub mod group;
pub mod handshake;
pub mod identity;
pub mod invite;
pub mod io;
pub mod keyset;
#[cfg(feature = "license")]
pub mod license;
pub mod net;
pub mod policy;
pub mod protocol;
pub mod tunnel;
#[cfg(feature = "update")]
pub mod update;
pub mod uuid;

pub use alpn::{
    AlpnError, RESERVED_SERVICE_NAMES, alpn_control, alpn_data, alpn_for_service,
    validate_service_name,
};
pub use config::{
    ClientConfig, CommonConfig, ConsumeConfig, ExposeConfig, LoggingConfig, ReconnectConfig,
    ResolvedServerTarget, ServerTargetConfig, ServerTargetMode,
};
pub use config_edit::{
    CAPABILITY_CONFIG_EDIT, CONFIG_EDIT_MAX_ERROR_MESSAGE_LEN, CONFIG_EDIT_MAX_OPS,
    CONFIG_EDIT_MAX_PAYLOAD_BYTES, CONFIG_EDIT_MAX_REQUEST_ID_LEN, CONFIG_EDIT_SCHEMA_VERSION,
    ConfigEdit, ConfigEditError, ConfigEditErrorKind, ConfigEditRequest, ConfigEditResponse,
    ConfigEditResult, ConfigEditState, validate_node_id as validate_config_edit_node_id,
    validate_payload_envelope, validate_payload_object_and_size,
    validate_request_id as validate_config_edit_request_id,
};
#[cfg(feature = "server-config")]
pub use config::{GroupConfig, ServerConfig};
pub use defaults::{
    DEFAULT_SERVER_URL, DEFAULT_SERVER_URL_ENV, DEFAULT_WEB_URL, DEFAULT_WEB_URL_ENV,
    default_server_url, default_web_url,
};
pub use discovery::{
    CacheTrustKind, DISCOVERY_SCHEMA_VERSION, DiscoveryDocument, DiscoveryError,
    DiscoveryServerEntry, DiscoverySignature, SERVER_CACHE_FILE, ServerCache, ServerCacheEntry,
    ServerSelection, TTL_MAX_SECS, TTL_MIN_SECS, TrustAnchor, TrustRequest, TrustStatus,
    WELL_KNOWN_CONTROL_PATH, decide_trust, discovery_document_url, document_etag, etag_matches,
    normalize_node_id, normalize_server_url, validate_region_tag, validate_server_id,
};
pub use endpoint::parse_endpoint_id;
pub use group::{
    ACCOUNT_SCOPE_PREFIX, GroupError, SCOPE_KEY_PREFIX, account_group_scope, canonical_message,
    derive_data_key, derive_scope_key, has_account_scope_prefix, has_derived_scope_prefix,
    is_account_scope_key, is_derived_scope_key, redact_scope_key, validate_group_name,
    validate_group_password,
};
pub use handshake::{
    HandshakeError, ServeContext, ServerHandshake, any_secret_matches, client_hmac_handshake,
    relay_allowed, relay_open_handshake, server_handshake,
};
pub use identity::{
    CONFIG_DIR_NAME, IdentityPaths, adopt_legacy_file, canonical_node_id, default_key_file,
    default_key_file_path, key_file_candidates, load_or_generate, load_or_generate_at,
};
pub use invite::{
    GroupInvite, INVITE_PREFIX_V1, INVITE_PREFIX_V2, INVITE_SCHEMA_VERSION, InviteError,
    InviteKind, InvitePayload, MAX_PAYLOAD_BYTES, ServerInvite, ServiceInvite, decode_invite,
    encode as encode_invite, is_loopback_bind, looks_like_invite,
};
pub use keyset::{
    KeyId, KeyIdError, KeySelectionError, KeySet, KeySetEntry, KeySetError, KeyStatus,
    MAX_KEY_ID_LEN, MIN_KEY_ID_LEN,
};
#[cfg(feature = "license")]
pub use license::{
    CLOCK_SKEW_SECS, EXPIRY_WARNING_SECS, LICENSE_PUBKEY_ENV, LICENSE_PUBLIC_KEYS,
    LICENSE_PUBLIC_KEY, LICENSE_SCHEMA_VERSION, LicenseError, LicenseKeySet, LicensePayload,
    LicenseSnapshot, LicenseState, ServerMode, default_license_path, default_sig_path,
    install_license, install_license_with_keys, license_ceiling, license_pubkey_b64,
    license_pubkeys_b64, load_license_from_disk, load_license_from_disk_with_keys,
    load_license_with_resolved_keys, now_secs, resolve_license_pubkey, resolve_license_pubkeys,
    verify_license, verify_license_with_key_set,
};
pub use net::{CidrError, IpCidr, parse_ip_cidrs};
pub use policy::{
    Capability, CapabilitySet, Decision, DenyReason, POLICY_SCHEMA_VERSION, Policy, PolicyError,
    PolicySource, PublishAdmission, QuotaTable, clamp_u32, clamp_u64,
};
pub use protocol::{
    AUTH_ERR_AUTH_REQUIRED, AUTH_ERR_BAD_PROOF, AUTH_ERR_CAPABILITY_DENIED, AUTH_ERR_NO_NONCE,
    AUTH_ERR_OK, AUTH_ERR_QUOTA_EXCEEDED, AUTH_ERR_RELAY_DENIED, AUTH_ERR_TIMEOUT, AuthErr,
    AuthNonce, AuthOk, AuthProof, CAPABILITY_DISCOVER, CAPABILITY_MULTI_STREAM,
    CONTROL_CONFIG_EDIT, CONTROL_CONFIG_EDIT_REQUEST, CONTROL_CONFIG_EDIT_RESPONSE,
    CONTROL_CONFIG_EDIT_RESULT, CONTROL_CONFIG_EDIT_STATE, CONTROL_DISCOVER,
    CONTROL_DISCOVER_OK, CONTROL_ERR_ADHOC_DISABLED, CONTROL_ERR_AUTH_REQUIRED,
    CONTROL_ERR_CAPABILITY_DENIED, CONTROL_ERR_HELLO_ALREADY_RECEIVED, CONTROL_ERR_PUBLISH_FAILED,
    CONTROL_ERR_QUOTA_EXCEEDED, CONTROL_ERR_REGISTER_FAILED, CONTROL_ERR_SCOPE_REVOKED,
    CONTROL_ERR_UNKNOWN_GROUP, CONTROL_ERR_UNPUBLISH_FAILED, CONTROL_HELLO, CONTROL_HELLO_OK,
    CONTROL_PUBLISH, CONTROL_PUBLISH_OK, CONTROL_REGISTER, CONTROL_REGISTER_OK, CONTROL_SUBSCRIBE,
    CONTROL_SUBSCRIBE_OK, CONTROL_UNPUBLISH, CONTROL_UNPUBLISH_OK, DATA_AUTH_RELAY, DATA_OPEN,
    Discover, DiscoverOk, Frame, FrameError, Hello, HelloOk, PeerInfo, PeerServiceInfo, Publish,
    PublishOk, Register, RegisterOk, Subscribe, SubscribeOk, Unpublish, UnpublishOk, compute_proof,
};
pub use tunnel::{
    BiStream, BridgeStats, RateLimitHandle, bridge, bridge_split, copy_throttled, new_handle,
};
#[cfg(feature = "update")]
pub use update::{
    Arch, Binary, Channel, DEFAULT_BASE_URL_LATEST, DEFAULT_BASE_URL_VERSION, InstallReport,
    MINISIGN_PUBLIC_KEYS, MINISIGN_PUBLIC_KEY, Os, UpdateKeySet, UpdateOptions, UpdatePlan,
    asset_name, check, configured_public_key, current_asset, current_exe_path,
    download_and_install, expected_sha256, parse_checksums, resolve_update_pubkeys,
    update_pubkeys_b64, verify_signature, verify_signature_with_key_set,
};
pub use uuid::{
    REDACTED_PUBLIC_UUID_CHARS, UuidError, is_public_uuid, new_public_uuid, redact_public_uuid,
    redact_public_uuid_in_url, validate_public_uuid,
};
