//! Offline licence: payload, minisign verification, and the runtime state.
//!
//! A licence is a **detached minisign pair** on disk:
//!
//! ```text
//! <config_dir>/meshly-core/license.json          # exact UTF-8 JSON payload
//! <config_dir>/meshly-core/license.json.minisig  # standard minisign signature
//! ```
//!
//! `minisign -S -m license.json` produces the second file. The payload is a
//! [`LicensePayload`]; the signature is checked with
//! [`LICENSE_PUBLIC_KEY`] (or `MESHLY_LICENSE_PUBKEY`), a key that is
//! **independent** of the release-signing key in [`crate::update`]. Rotating
//! one must never rotate the other.
//!
//! ## Fail closed
//!
//! `update.rs` deliberately installs an unsigned release when no key is
//! configured (with a loud warning). A licence does the **opposite**: with no
//! public key at all, every verification fails with
//! [`LicenseError::NoPublicKey`]. A missing key must never mean "trust
//! everything".
//!
//! ## Mode is not a config toggle
//!
//! [`ServerMode`] is derived **only** from a verified, active licence. There
//! is no `mode` key in TOML: an operator cannot type their way into managed
//! mode, and an expired managed licence cannot keep managed behaviour.
//!
//! ## Expiry
//!
//! [`LicenseState`] classifies the licence against a caller-supplied clock, so
//! both the server and tests stay deterministic:
//!
//! - [`LicenseState::Valid`] — more than [`EXPIRY_WARNING_SECS`] left,
//! - [`LicenseState::ExpiringSoon`] — `0 < remaining <= 30 days`,
//! - [`LicenseState::Expired`] — `now >= expires_at`,
//! - [`LicenseState::Invalid`] — anything we could not verify/parse,
//! - [`LicenseState::None`] — no file on disk.
//!
//! The effective policy only needs to *use* these states: a server whose
//! licence expires keeps every established session up and downgrades new
//! sessions to Free standalone (see `crate::server`'s policy engine).

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::endpoint::parse_endpoint_id;
use crate::policy::{Capability, CapabilitySet, QuotaTable};

/// Version of the licence payload shape this build understands.
pub const LICENSE_SCHEMA_VERSION: u32 = 1;

/// A licence starts warning this long before `expires_at` (30 days).
pub const EXPIRY_WARNING_SECS: i64 = 30 * 86_400;

/// Tolerance for a payload whose `issued_at` is slightly in the future.
pub const CLOCK_SKEW_SECS: i64 = 300;

/// Embedded minisign public key for licences.
///
/// **Empty until an offline licence keypair is generated.** This is
/// deliberately *not* [`crate::update::MINISIGN_PUBLIC_KEY`]: the release key
/// signs binaries, the licence key signs entitlements, and neither may
/// authorise the other's documents. Paste the base64 body of `license.pub`
/// here when the key exists.
pub const LICENSE_PUBLIC_KEY: &str = "";

/// Environment override for the licence public key (tests and key rotation).
pub const LICENSE_PUBKEY_ENV: &str = "MESHLY_LICENSE_PUBKEY";

/// How a server is operated.
///
/// Determined **only** by a verified, active licence. There is no TOML switch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerMode {
    /// Self-hosted; the default with no licence.
    #[default]
    Standalone,
    /// Operated through the web control plane (managed groups, remote admin).
    Managed,
}

/// The signed licence payload, stored verbatim as JSON on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicensePayload {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub license_id: String,
    pub subject: String,
    pub plan: String,
    pub mode: ServerMode,
    #[serde(default)]
    pub capabilities: CapabilitySet,
    #[serde(default)]
    pub quotas: QuotaTable,
    /// UTC Unix seconds.
    pub issued_at: i64,
    /// UTC Unix seconds.
    pub expires_at: i64,
    /// Optional node binding (canonical 64-hex or base32). Empty = any node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_ids: Vec<String>,
}

fn default_schema_version() -> u32 {
    LICENSE_SCHEMA_VERSION
}

/// The licence as actually loaded and evaluated at one instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseState {
    /// No licence file installed: Free standalone.
    None,
    Valid {
        payload: LicensePayload,
        remaining_secs: i64,
    },
    ExpiringSoon {
        payload: LicensePayload,
        remaining_secs: i64,
    },
    Expired {
        payload: LicensePayload,
        expired_secs: i64,
    },
    /// Corrupt, untrusted, wrong node, or unverifiable (no public key).
    ///
    /// The server falls back to Free standalone and surfaces `error` in
    /// `--status` / `license status`.
    Invalid { error: String },
}

impl LicenseState {
    /// Short stable name: `"none" | "valid" | "expiring_soon" | "expired" |
    /// "invalid"`.
    pub fn state_name(&self) -> &'static str {
        match self {
            LicenseState::None => "none",
            LicenseState::Valid { .. } => "valid",
            LicenseState::ExpiringSoon { .. } => "expiring_soon",
            LicenseState::Expired { .. } => "expired",
            LicenseState::Invalid { .. } => "invalid",
        }
    }

    /// The payload, for states that have one.
    pub fn payload(&self) -> Option<&LicensePayload> {
        match self {
            LicenseState::None | LicenseState::Invalid { .. } => None,
            LicenseState::Valid { payload, .. }
            | LicenseState::ExpiringSoon { payload, .. }
            | LicenseState::Expired { payload, .. } => Some(payload),
        }
    }

    /// Whether the licence currently grants anything above the core data
    /// plane (`Valid` or `ExpiringSoon`). `Expired`/`Invalid`/`None` do not.
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            LicenseState::Valid { .. } | LicenseState::ExpiringSoon { .. }
        )
    }

    /// Re-classify this state against `now_secs`.
    ///
    /// `None` and `Invalid` are stable. A payload-bearing state is recomputed
    /// from `expires_at`, which is what lets a running server downgrade the
    /// moment a licence expires without restarting.
    pub fn reclassify_at(&self, now_secs: i64) -> LicenseState {
        let payload = match self.payload() {
            Some(payload) => payload.clone(),
            None => return self.clone(),
        };
        classify(payload, now_secs)
    }

    /// Structured view for `--status` and `license status`.
    ///
    /// Under `None`, `Expired` or `Invalid`, the reported `mode` is always
    /// [`ServerMode::Standalone`] and the plan is `"free"`.
    pub fn snapshot(&self) -> LicenseSnapshot {
        let payload = self.payload();
        let active = self.is_active();
        let (mode, plan, days_remaining, warning) = match self {
            LicenseState::None => (ServerMode::Standalone, "free".to_string(), None, None),
            LicenseState::Valid {
                payload,
                remaining_secs,
            } => (
                payload.mode,
                payload.plan.clone(),
                Some(days_remaining(*remaining_secs)),
                None,
            ),
            LicenseState::ExpiringSoon {
                payload,
                remaining_secs,
            } => {
                let days = days_remaining(*remaining_secs);
                (
                    payload.mode,
                    payload.plan.clone(),
                    Some(days),
                    Some(format!("license expires in {days} days")),
                )
            }
            LicenseState::Expired { expired_secs, .. } => (
                ServerMode::Standalone,
                "free".to_string(),
                None,
                Some(format!(
                    "license expired; downgraded to Free standalone (expired {} ago)",
                    humanize_secs(*expired_secs)
                )),
            ),
            LicenseState::Invalid { error } => (
                ServerMode::Standalone,
                "free".to_string(),
                None,
                Some(format!(
                    "license unreadable; running Free standalone: {error}"
                )),
            ),
        };

        let capabilities = if active {
            license_ceiling(self)
        } else {
            CapabilitySet::free_defaults()
        };

        LicenseSnapshot {
            state: self.state_name(),
            mode,
            plan,
            license_id: payload.map(|p| p.license_id.clone()),
            subject: payload.map(|p| p.subject.clone()),
            issued_at: payload.map(|p| p.issued_at),
            expires_at: payload.map(|p| p.expires_at),
            days_remaining,
            warning,
            capabilities,
            node_bound: payload.is_some_and(|p| !p.node_ids.is_empty()),
            error: match self {
                LicenseState::Invalid { error } => Some(error.clone()),
                _ => None,
            },
        }
    }
}

/// JSON view shared by `meshly-core-server --status` and `license status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LicenseSnapshot {
    /// `none | valid | expiring_soon | expired | invalid`.
    pub state: &'static str,
    /// Effective mode. `Standalone` unless a valid/expiring licence says
    /// `managed`.
    pub mode: ServerMode,
    /// `"free"` unless an active licence supplies a plan.
    pub plan: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Whole days remaining, rounded **up** while active (`>= 1` whenever
    /// `remaining_secs > 0`, so a licence with 12 hours left reports `1`, not
    /// `0`); `None` once expired, invalid, or absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    /// The **licence ceiling** capabilities: core data plane always, plus any
    /// licensed-only capability the licence grants. Not the same as the
    /// effective policy (local config may narrow it further).
    pub capabilities: CapabilitySet,
    /// Whether the payload is bound to specific node IDs.
    pub node_bound: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Errors from verifying, parsing, or installing a licence.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LicenseError {
    #[error(
        "no license public key configured (set {LICENSE_PUBKEY_ENV} or bake LICENSE_PUBLIC_KEY); \
         refusing to trust any license"
    )]
    NoPublicKey,
    #[error("invalid license public key: {0}")]
    InvalidPublicKey(String),
    #[error("malformed license signature: {0}")]
    InvalidSignature(String),
    #[error("license signature did not verify")]
    SignatureMismatch,
    #[error("license payload is not valid JSON: {0}")]
    ParseJson(String),
    #[error(
        "unsupported license schema_version {0} (this build understands {LICENSE_SCHEMA_VERSION})"
    )]
    UnsupportedSchema(u32),
    #[error("invalid license field: {0}")]
    InvalidField(String),
    #[error("license is not yet valid (issued_at {issued_at}, now {now})")]
    NotYetValid { issued_at: i64, now: i64 },
    #[error("license is not bound to this server (node_id {node_id})")]
    NodeNotBound { node_id: String },
    #[error("license I/O error: {0}")]
    Io(String),
}

/// The core capabilities are never locked by a licence.
pub fn core_capabilities() -> CapabilitySet {
    CapabilitySet::free_defaults()
}

/// Capabilities that require an active licence (`metrics`, `audit-export`,
/// `admin-remote`).
pub fn licensed_only_capabilities() -> [Capability; 3] {
    [
        Capability::Metrics,
        Capability::AuditExport,
        Capability::AdminRemote,
    ]
}

/// The capability ceiling a licence state allows.
///
/// Core capabilities are always present. Licensed-only ones are added only
/// while the licence is active and grants them; `admin-remote` additionally
/// requires [`ServerMode::Managed`].
pub fn license_ceiling(state: &LicenseState) -> CapabilitySet {
    let mut caps = core_capabilities();
    let Some(payload) = state.payload().filter(|_| state.is_active()) else {
        return caps;
    };
    for cap in licensed_only_capabilities() {
        let mode_allows = cap != Capability::AdminRemote || payload.mode == ServerMode::Managed;
        if mode_allows && payload.capabilities.contains(cap) {
            caps.insert(cap);
        }
    }
    caps
}

/// Current UTC Unix seconds.
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `<license_path>.minisig` (appends, never replaces an extension).
pub fn default_sig_path(license_path: &Path) -> PathBuf {
    let mut os: OsString = license_path.as_os_str().to_os_string();
    os.push(".minisig");
    PathBuf::from(os)
}

/// `<config_dir>/meshly-core/license.json`. Server state keeps its own
/// `meshly-core/` directory; the identity key lives in `meshly/` (see
/// `identity.rs`).
pub fn default_license_path() -> Result<PathBuf, LicenseError> {
    let base = dirs::config_dir()
        .ok_or_else(|| LicenseError::Io("could not determine the user config directory".into()))?;
    Ok(base.join("meshly-core").join("license.json"))
}

/// The public key in force: `MESHLY_LICENSE_PUBKEY` if set, else
/// [`LICENSE_PUBLIC_KEY`]. May be empty (callers then fail closed).
pub fn license_pubkey_b64() -> String {
    let env = std::env::var(LICENSE_PUBKEY_ENV).unwrap_or_default();
    if env.trim().is_empty() {
        LICENSE_PUBLIC_KEY.trim().to_string()
    } else {
        env.trim().to_string()
    }
}

/// The public key in force, failing closed when none is configured.
pub fn resolve_license_pubkey() -> Result<String, LicenseError> {
    let key = license_pubkey_b64();
    if key.is_empty() {
        Err(LicenseError::NoPublicKey)
    } else {
        Ok(key)
    }
}

/// Verify a licence payload against a detached minisign signature and
/// classify it at `now_secs`.
///
/// This is the single verification path; install and load both use it, so the
/// install-time and run-time rules cannot drift.
pub fn verify_license(
    payload_bytes: &[u8],
    sig_text: &str,
    pubkey_b64: &str,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> Result<LicenseState, LicenseError> {
    let key_b64 = pubkey_b64.trim();
    if key_b64.is_empty() {
        return Err(LicenseError::NoPublicKey);
    }
    let public_key = minisign_verify::PublicKey::from_base64(key_b64)
        .map_err(|e| LicenseError::InvalidPublicKey(e.to_string()))?;
    let signature = minisign_verify::Signature::decode(sig_text)
        .map_err(|e| LicenseError::InvalidSignature(e.to_string()))?;
    public_key
        .verify(payload_bytes, &signature, false)
        .map_err(|_| LicenseError::SignatureMismatch)?;

    let payload: LicensePayload = serde_json::from_slice(payload_bytes)
        .map_err(|e| LicenseError::ParseJson(e.to_string()))?;
    validate_payload(&payload, server_node_id, now_secs)?;
    Ok(classify(payload, now_secs))
}

fn validate_payload(
    payload: &LicensePayload,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> Result<(), LicenseError> {
    if payload.schema_version != LICENSE_SCHEMA_VERSION {
        return Err(LicenseError::UnsupportedSchema(payload.schema_version));
    }
    for (field, value) in [
        ("license_id", &payload.license_id),
        ("subject", &payload.subject),
        ("plan", &payload.plan),
    ] {
        if value.trim().is_empty() {
            return Err(LicenseError::InvalidField(format!("{field} is empty")));
        }
    }
    if payload.expires_at <= payload.issued_at {
        return Err(LicenseError::InvalidField(
            "expires_at must be later than issued_at".into(),
        ));
    }
    for node in &payload.node_ids {
        if parse_endpoint_id(node).is_none() {
            return Err(LicenseError::InvalidField(format!(
                "node_ids entry {node:?} is not a NodeID"
            )));
        }
    }
    if now_secs.saturating_add(CLOCK_SKEW_SECS) < payload.issued_at {
        return Err(LicenseError::NotYetValid {
            issued_at: payload.issued_at,
            now: now_secs,
        });
    }
    if !payload.node_ids.is_empty()
        && let Some(server) = server_node_id
        && !payload
            .node_ids
            .iter()
            .any(|id| parse_endpoint_id(id) == Some(server))
    {
        return Err(LicenseError::NodeNotBound {
            node_id: crate::identity::canonical_node_id(&server),
        });
    }
    Ok(())
}

fn classify(payload: LicensePayload, now_secs: i64) -> LicenseState {
    if now_secs >= payload.expires_at {
        LicenseState::Expired {
            expired_secs: now_secs - payload.expires_at,
            payload,
        }
    } else {
        let remaining_secs = payload.expires_at - now_secs;
        if remaining_secs <= EXPIRY_WARNING_SECS {
            LicenseState::ExpiringSoon {
                payload,
                remaining_secs,
            }
        } else {
            LicenseState::Valid {
                payload,
                remaining_secs,
            }
        }
    }
}

/// Whole days remaining, rounded up: `1` second left reports `1`, exactly
/// `86_400` seconds reports `1`, `86_401` reports `2`. Never negative.
///
/// This is the **only** place the rounding rule lives; `snapshot()` and the
/// server's startup/expiry logs both call it so `--status` cannot disagree
/// with the log.
pub fn days_remaining(remaining_secs: i64) -> i64 {
    (remaining_secs.max(0) + 86_399) / 86_400
}

fn humanize_secs(secs: i64) -> String {
    let days = secs / 86_400;
    if days > 0 {
        format!("{days} days")
    } else {
        format!("{secs} seconds")
    }
}

/// Load and verify the licence at `license_path`.
///
/// A missing file is [`LicenseState::None`]; anything else that goes wrong is
/// [`LicenseState::Invalid`] so the server can keep running on Free and show
/// the error instead of refusing to start.
pub fn load_license_from_disk(
    license_path: &Path,
    pubkey_b64: &str,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> LicenseState {
    if !license_path.exists() {
        return LicenseState::None;
    }
    let payload = match std::fs::read(license_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            return LicenseState::Invalid {
                error: format!("read {}: {e}", license_path.display()),
            };
        }
    };
    let sig_path = default_sig_path(license_path);
    let sig = match std::fs::read_to_string(&sig_path) {
        Ok(text) => text,
        Err(e) => {
            return LicenseState::Invalid {
                error: format!("read {}: {e}", sig_path.display()),
            };
        }
    };
    match verify_license(&payload, &sig, pubkey_b64, server_node_id, now_secs) {
        Ok(state) => state,
        Err(e) => LicenseState::Invalid {
            error: e.to_string(),
        },
    }
}

/// Verify and install a licence pair at `dst_payload` (plus
/// `<dst_payload>.minisig`).
///
/// Verification happens **before** anything is written, so a bad file never
/// leaves a half-installed licence behind. An already-expired licence is
/// refused outright: installing it would only downgrade the server.
pub fn install_license(
    src_payload: &Path,
    src_sig: &Path,
    dst_payload: &Path,
    pubkey_b64: &str,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> Result<LicenseState, LicenseError> {
    let payload = std::fs::read(src_payload)
        .map_err(|e| LicenseError::Io(format!("read {}: {e}", src_payload.display())))?;
    let sig = std::fs::read_to_string(src_sig)
        .map_err(|e| LicenseError::Io(format!("read {}: {e}", src_sig.display())))?;
    let state = verify_license(&payload, &sig, pubkey_b64, server_node_id, now_secs)?;
    match &state {
        LicenseState::Expired { .. } => {
            return Err(LicenseError::InvalidField(
                "license is already expired".into(),
            ));
        }
        LicenseState::Valid { .. } | LicenseState::ExpiringSoon { .. } => {
            // Verify node binding and payload rules already happened above.
        }
        LicenseState::None | LicenseState::Invalid { .. } => {
            return Err(LicenseError::InvalidField(
                "license did not verify into a usable state".into(),
            ));
        }
    }

    // Keep exactly one trailing newline: `minisign -V -m license.json` reads
    // the standard signature file happily, and stripping it would be gratuitous
    // drift from whatever the signer produced.
    let sig_text = format!("{}\n", sig.trim());
    atomic_write(dst_payload, &payload)?;
    atomic_write(&default_sig_path(dst_payload), sig_text.as_bytes())?;
    Ok(state)
}

/// Write `bytes` to `path` atomically.
///
/// `NamedTempFile` gives a unique name and `0600` permissions at creation (no
/// world-readable window, and concurrent installs cannot collide), and it
/// removes the temp file if anything fails before `persist`. `persist` is a
/// rename within the same directory.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), LicenseError> {
    let dir = path
        .parent()
        .ok_or_else(|| LicenseError::Io(format!("{} has no parent directory", path.display())))?;
    std::fs::create_dir_all(dir)
        .map_err(|e| LicenseError::Io(format!("create {}: {e}", dir.display())))?;

    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .map_err(|e| LicenseError::Io(format!("create temp file in {}: {e}", dir.display())))?;
    tmp.write_all(bytes)
        .map_err(|e| LicenseError::Io(format!("write {}: {e}", tmp.path().display())))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| LicenseError::Io(format!("sync {}: {e}", tmp.path().display())))?;
    tmp.persist(path)
        .map_err(|e| LicenseError::Io(format!("rename to {}: {}", path.display(), e.error)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;

    /// Throwaway signing key, generated once per process. Never a real key.
    static TEST_KEY: LazyLock<minisign::KeyPair> = LazyLock::new(|| {
        minisign::KeyPair::generate_unencrypted_keypair().expect("generate test key pair")
    });

    fn test_pubkey() -> String {
        TEST_KEY.pk.to_base64()
    }

    fn sign(bytes: &[u8]) -> String {
        minisign::sign(None, &TEST_KEY.sk, bytes, None, None)
            .expect("sign")
            .to_string()
    }

    fn payload(expires_at: i64) -> LicensePayload {
        LicensePayload {
            schema_version: LICENSE_SCHEMA_VERSION,
            license_id: "lic-123".into(),
            subject: "acme".into(),
            plan: "pro".into(),
            mode: ServerMode::Standalone,
            capabilities: [Capability::Metrics, Capability::AuditExport]
                .into_iter()
                .collect(),
            quotas: QuotaTable::default(),
            issued_at: 1_000,
            expires_at,
            node_ids: Vec::new(),
        }
    }

    const NOW: i64 = 2_000;

    fn verify(
        payload: &LicensePayload,
        pubkey: &str,
        node: Option<EndpointId>,
    ) -> Result<LicenseState, LicenseError> {
        let bytes = serde_json::to_vec(payload).unwrap();
        let sig = sign(&bytes);
        verify_license(&bytes, &sig, pubkey, node, NOW)
    }

    #[test]
    fn fail_closed_without_a_public_key() {
        let bytes = serde_json::to_vec(&payload(NOW + 100)).unwrap();
        let sig = sign(&bytes);
        assert_eq!(
            verify_license(&bytes, &sig, "", None, NOW),
            Err(LicenseError::NoPublicKey)
        );
        assert_eq!(
            verify_license(&bytes, &sig, "   ", None, NOW),
            Err(LicenseError::NoPublicKey)
        );
        assert_eq!(
            verify_license(&bytes, sig.as_str(), "not-a-key", None, NOW),
            Err(LicenseError::InvalidPublicKey(
                minisign_verify::PublicKey::from_base64("not-a-key")
                    .unwrap_err()
                    .to_string()
            ))
        );
    }

    // Compares against `common::update`, so it only builds when that feature is
    // on: `license` alone must compile.
    #[cfg(feature = "update")]
    #[test]
    fn a_different_key_does_not_verify() {
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let bytes = serde_json::to_vec(&payload(NOW + 100)).unwrap();
        let sig = sign(&bytes);
        assert_eq!(
            verify_license(&bytes, &sig, &other.pk.to_base64(), None, NOW),
            Err(LicenseError::SignatureMismatch)
        );
        // The release-signing key is a real but unrelated key.
        assert_eq!(
            verify_license(&bytes, &sig, crate::update::MINISIGN_PUBLIC_KEY, None, NOW),
            Err(LicenseError::SignatureMismatch),
            "license verification must never accept the release key"
        );
    }

    #[test]
    fn tampered_payload_and_bad_signature_are_rejected() {
        let bytes = serde_json::to_vec(&payload(NOW + 100)).unwrap();
        let sig = sign(&bytes);
        let mut tampered = bytes.clone();
        tampered[10] ^= 0x01;
        assert_eq!(
            verify_license(&tampered, &sig, &test_pubkey(), None, NOW),
            Err(LicenseError::SignatureMismatch)
        );
        assert!(matches!(
            verify_license(&bytes, "not a signature", &test_pubkey(), None, NOW),
            Err(LicenseError::InvalidSignature(_))
        ));
    }

    #[test]
    fn node_binding_is_enforced_when_present() {
        let server = iroh::SecretKey::generate().public();
        let other = iroh::SecretKey::generate().public();

        let far = NOW + EXPIRY_WARNING_SECS + 100;

        // Empty node_ids: any server.
        assert!(matches!(
            verify(&payload(far), &test_pubkey(), Some(server)),
            Ok(LicenseState::Valid { .. })
        ));

        // Bound to this server: accepted, including the base32 spelling.
        let mut bound = payload(far);
        bound.node_ids = vec![crate::identity::canonical_node_id(&server)];
        assert!(matches!(
            verify(&bound, &test_pubkey(), Some(server)),
            Ok(LicenseState::Valid { .. })
        ));
        // Base32 input is accepted and normalised (32 zero bytes is "A" * 52).
        let zero = iroh::PublicKey::from_bytes(&[0u8; 32]).unwrap();
        let mut base32 = payload(far);
        base32.node_ids = vec!["A".repeat(52)];
        assert!(matches!(
            verify(&base32, &test_pubkey(), Some(zero)),
            Ok(LicenseState::Valid { .. })
        ));

        // Bound to a different server: refused.
        let mut wrong = payload(far);
        wrong.node_ids = vec![crate::identity::canonical_node_id(&other)];
        assert!(matches!(
            verify(&wrong, &test_pubkey(), Some(server)),
            Err(LicenseError::NodeNotBound { .. })
        ));
    }

    #[test]
    fn payload_rules_are_validated() {
        let mut p = payload(NOW + 100);
        p.license_id = " ".into();
        assert!(matches!(
            verify(&p, &test_pubkey(), None),
            Err(LicenseError::InvalidField(_))
        ));

        let mut p = payload(NOW + 100);
        p.expires_at = p.issued_at;
        assert!(matches!(
            verify(&p, &test_pubkey(), None),
            Err(LicenseError::InvalidField(_))
        ));

        let mut p = payload(NOW + 100);
        p.schema_version = 99;
        let bytes = serde_json::to_vec(&p).unwrap();
        let sig = sign(&bytes);
        assert_eq!(
            verify_license(&bytes, &sig, &test_pubkey(), None, NOW),
            Err(LicenseError::UnsupportedSchema(99))
        );

        let mut p = payload(NOW + 100);
        p.node_ids = vec!["not-a-node".into()];
        assert!(matches!(
            verify(&p, &test_pubkey(), None),
            Err(LicenseError::InvalidField(_))
        ));

        // Issued in the future beyond the skew window.
        let mut p = payload(NOW + 10_000);
        p.issued_at = NOW + CLOCK_SKEW_SECS + 1;
        p.expires_at = p.issued_at + 100;
        assert!(matches!(
            verify(&p, &test_pubkey(), None),
            Err(LicenseError::NotYetValid { .. })
        ));
    }

    #[test]
    fn expiry_warning_boundary_is_30_days() {
        let mut p = payload(NOW + EXPIRY_WARNING_SECS + 1);
        p.capabilities = [Capability::Metrics].into_iter().collect();
        let state = verify(&p, &test_pubkey(), None).unwrap();
        assert!(matches!(state, LicenseState::Valid { .. }));
        assert_eq!(state.snapshot().warning, None);

        let p = payload(NOW + EXPIRY_WARNING_SECS);
        assert!(matches!(
            verify(&p, &test_pubkey(), None),
            Ok(LicenseState::ExpiringSoon { .. })
        ));

        let state = verify(&payload(NOW + 15 * 86_400), &test_pubkey(), None).unwrap();
        let snap = state.snapshot();
        assert_eq!(snap.state, "expiring_soon");
        assert_eq!(snap.days_remaining, Some(15));
        assert!(snap.warning.unwrap().contains("expires in 15 days"));

        let state = verify(
            &payload(NOW + EXPIRY_WARNING_SECS + 100),
            &test_pubkey(),
            None,
        )
        .unwrap();
        let snap = state.snapshot();
        assert_eq!(snap.state, "valid");
        assert_eq!(snap.plan, "pro");
        assert_eq!(snap.mode, ServerMode::Standalone);
        assert!(snap.capabilities.contains(Capability::Metrics));
        assert!(!snap.capabilities.contains(Capability::AdminRemote));
    }

    #[test]
    fn expired_and_none_snapshot_as_free_standalone() {
        let expired = verify(
            &payload(NOW + 1),
            &test_pubkey(),
            Some(iroh::SecretKey::generate().public()),
        )
        .expect("valid signature");
        // Re-classify against a later clock, as the server's monitor does.
        let expired = expired.reclassify_at(NOW + 1);
        assert!(matches!(expired, LicenseState::Expired { .. }));
        let snap = expired.snapshot();
        assert_eq!(snap.state, "expired");
        assert_eq!(snap.mode, ServerMode::Standalone);
        assert_eq!(snap.plan, "free");
        assert_eq!(snap.days_remaining, None);
        assert!(
            snap.warning
                .unwrap()
                .contains("downgraded to Free standalone")
        );
        assert!(!snap.capabilities.contains(Capability::Metrics));

        let none = LicenseState::None.snapshot();
        assert_eq!(none.state, "none");
        assert_eq!(none.mode, ServerMode::Standalone);
        assert_eq!(none.plan, "free");
        assert_eq!(none.capabilities, CapabilitySet::free_defaults());
        assert_eq!(none.error, None);

        let invalid = LicenseState::Invalid {
            error: "bad signature".into(),
        }
        .snapshot();
        assert_eq!(invalid.state, "invalid");
        assert_eq!(invalid.mode, ServerMode::Standalone);
        assert_eq!(invalid.plan, "free");
        assert_eq!(invalid.error.as_deref(), Some("bad signature"));
        assert!(!invalid.capabilities.contains(Capability::Metrics));
    }

    #[test]
    fn managed_license_ceiling_adds_remote_admin() {
        let mut p = payload(NOW + 100);
        p.mode = ServerMode::Managed;
        p.capabilities = [
            Capability::Metrics,
            Capability::AuditExport,
            Capability::AdminRemote,
        ]
        .into_iter()
        .collect();
        let state = verify(&p, &test_pubkey(), None).unwrap();
        let ceiling = license_ceiling(&state);
        assert!(ceiling.contains(Capability::AdminRemote));
        assert!(ceiling.contains(Capability::Metrics));
        assert!(ceiling.contains(Capability::Mesh));

        // Standalone never gets admin-remote even if the payload asks for it.
        let mut p = payload(NOW + 100);
        p.capabilities = [Capability::AdminRemote].into_iter().collect();
        let state = verify(&p, &test_pubkey(), None).unwrap();
        assert!(!license_ceiling(&state).contains(Capability::AdminRemote));
    }

    #[test]
    fn days_remaining_rounds_up_and_is_never_negative() {
        assert_eq!(days_remaining(0), 0);
        assert_eq!(days_remaining(1), 1);
        assert_eq!(days_remaining(86_400), 1);
        assert_eq!(days_remaining(86_401), 2);
        assert_eq!(days_remaining(EXPIRY_WARNING_SECS), 30);
        assert_eq!(days_remaining(-1), 0);
        // `snapshot()` uses the same helper, so the two cannot drift.
        let state = LicenseState::ExpiringSoon {
            payload: payload(NOW + 100),
            remaining_secs: 1,
        };
        assert_eq!(state.snapshot().days_remaining, Some(1));
    }

    #[test]
    fn default_paths_are_conventional() {
        let sig = default_sig_path(Path::new("/tmp/license.json"));
        assert_eq!(sig, Path::new("/tmp/license.json.minisig"));
        let default = default_license_path().expect("config dir");
        assert!(default.ends_with(Path::new("meshly-core").join("license.json")));
    }

    #[test]
    fn install_writes_both_files_and_rejects_bad_input() {
        let dir = tempfile::tempdir().unwrap();
        let src_payload = dir.path().join("license.json");
        let src_sig = default_sig_path(&src_payload);
        let bytes = serde_json::to_vec(&payload(NOW + EXPIRY_WARNING_SECS + 100)).unwrap();
        std::fs::write(&src_payload, &bytes).unwrap();
        std::fs::write(&src_sig, sign(&bytes)).unwrap();

        let dst = dir.path().join("installed").join("license.json");
        let state = install_license(&src_payload, &src_sig, &dst, &test_pubkey(), None, NOW)
            .expect("install");
        assert!(matches!(state, LicenseState::Valid { .. }));
        assert_eq!(std::fs::read(&dst).unwrap(), bytes);
        assert!(default_sig_path(&dst).exists());
        let installed_sig = std::fs::read_to_string(default_sig_path(&dst)).unwrap();
        let source_sig = std::fs::read_to_string(&src_sig).unwrap();
        assert_eq!(installed_sig, format!("{}\n", source_sig.trim()));
        assert!(installed_sig.ends_with('\n'));
        assert!(!installed_sig.ends_with("\n\n"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Wrong key: nothing is written.
        let other_dst = dir.path().join("other").join("license.json");
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        assert_eq!(
            install_license(
                &src_payload,
                &src_sig,
                &other_dst,
                &other.pk.to_base64(),
                None,
                NOW
            ),
            Err(LicenseError::SignatureMismatch)
        );
        assert!(!other_dst.exists());

        // No key: fail closed, nothing written.
        let no_key_dst = dir.path().join("nokey").join("license.json");
        assert_eq!(
            install_license(&src_payload, &src_sig, &no_key_dst, "", None, NOW),
            Err(LicenseError::NoPublicKey)
        );
        assert!(!no_key_dst.exists());

        // Expired: refused, nothing written.
        let mut expired = payload(NOW - 10);
        expired.issued_at = NOW - 1_000;
        let expired_bytes = serde_json::to_vec(&expired).unwrap();
        let expired_src = dir.path().join("expired.json");
        std::fs::write(&expired_src, &expired_bytes).unwrap();
        std::fs::write(default_sig_path(&expired_src), sign(&expired_bytes)).unwrap();
        let expired_dst = dir.path().join("expired-dst").join("license.json");
        assert!(matches!(
            install_license(
                &expired_src,
                &default_sig_path(&expired_src),
                &expired_dst,
                &test_pubkey(),
                None,
                NOW
            ),
            Err(LicenseError::InvalidField(_))
        ));
        assert!(!expired_dst.exists());

        // Loading a missing file is `None`; a corrupt one is `Invalid`.
        assert_eq!(
            load_license_from_disk(&dir.path().join("missing.json"), "", None, NOW),
            LicenseState::None
        );
        let corrupt = dir.path().join("corrupt.json");
        std::fs::write(&corrupt, b"{}").unwrap();
        std::fs::write(default_sig_path(&corrupt), b"garbage").unwrap();
        let loaded = load_license_from_disk(&corrupt, &test_pubkey(), None, NOW);
        assert!(matches!(loaded, LicenseState::Invalid { .. }));
    }
}
