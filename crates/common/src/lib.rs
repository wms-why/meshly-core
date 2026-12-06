//! Shared types and utilities for meshly-core.
//!
//! Modules are intentionally small and focused; both server and client crates
//! depend on this library to avoid duplication of protocol definitions,
//! frame encoding, tunnel bridging logic, and configuration schema.

pub mod alpn;
pub mod config;
pub mod endpoint;
pub mod identity;
pub mod net;
pub mod protocol;
pub mod tunnel;
pub mod update;
pub mod uuid;

pub use alpn::{AlpnError, alpn_control, alpn_data, alpn_for_service, validate_service_name};
pub use config::{
    ClientConfig, CommonConfig, ConsumeConfig, ExposeConfig, GroupConfig, LoggingConfig,
    ReconnectConfig, RootConfig, ServerConfig,
};
pub use endpoint::parse_endpoint_id;
pub use identity::{IdentityPaths, load_or_generate, load_or_generate_at};
pub use net::{CidrError, IpCidr, parse_ip_cidrs};
pub use protocol::{
    AUTH_ERR_BAD_PROOF, AUTH_ERR_NO_NONCE, AUTH_ERR_OK, AUTH_ERR_RELAY_DENIED, AUTH_ERR_TIMEOUT,
    AuthErr, AuthNonce, AuthOk, AuthProof, CONTROL_HELLO, CONTROL_HELLO_OK, CONTROL_PUBLISH,
    CONTROL_PUBLISH_OK, CONTROL_REGISTER, CONTROL_REGISTER_OK, CONTROL_SUBSCRIBE,
    CONTROL_SUBSCRIBE_OK, CONTROL_UNPUBLISH, CONTROL_UNPUBLISH_OK, DATA_AUTH_RELAY, DATA_OPEN,
    Frame, FrameError, Hello, HelloOk, Publish, PublishOk, Register, RegisterOk, Subscribe,
    SubscribeOk, Unpublish, UnpublishOk, compute_proof,
};
pub use tunnel::{BiStream, BridgeStats, bridge};
pub use uuid::{UuidError, is_public_uuid, new_public_uuid, validate_public_uuid};
pub use update::{
    Arch, Binary, Channel, DEFAULT_BASE_URL_LATEST, DEFAULT_BASE_URL_VERSION, InstallReport,
    MINISIGN_PUBLIC_KEY, Os, UpdateOptions, UpdatePlan, asset_name, check, current_asset,
    current_exe_path, download_and_install, expected_sha256, parse_checksums,
};
