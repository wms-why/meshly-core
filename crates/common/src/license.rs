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
//! [`LicensePayload`]; the signature is checked against a trusted key set
//! compiled from [`LICENSE_PUBLIC_KEYS`] or overridden by
//! `MESHLY_LICENSE_PUBKEY` (one key or a comma-separated list). Minisign
//! signatures carry their own 8-byte key id, so verification selects the
//! trusted key with the matching key id and never tries unrelated keys as a
//! fallback. Licence keys are **independent** of the release-signing key in
//! [`crate::update`]; rotating one must never rotate the other.
//!
//! ## Key rotation
//!
//! Compile the incoming key into [`LICENSE_PUBLIC_KEYS`] alongside the current
//! key and ship that release **before** switching the signer. Keep both keys
//! trusted until every licence signed by the old key has expired, then remove
//! the old key in a later release.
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

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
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
/// deliberately *not* [`crate::update::MINISIGN_PUBLIC_KEYS`] /
/// [`crate::update::MINISIGN_PUBLIC_KEY`]: the release key signs binaries, the
/// licence key signs entitlements, and neither may authorise the other's
/// documents. Paste the base64 body of `license.pub` here when the key exists.
pub const LICENSE_PUBLIC_KEY: &str = "";

/// Compiled trusted licence public-key set (current key plus the incoming key
/// during a rotation window).
///
/// The first entry is [`LICENSE_PUBLIC_KEY`] (the legacy/default key). To
/// rotate, append the incoming key's base64 body here in a release **before**
/// switching the signer; keep both until every licence signed by the old key
/// has expired, then remove the old entry. Empty entries in this compiled
/// array are treated as unused slots.
///
/// Key ids are derived from the minisign public keys themselves; duplicate key
/// ids in a set are rejected.
pub const LICENSE_PUBLIC_KEYS: &[&str] = &[
    LICENSE_PUBLIC_KEY,
    // Incoming/retiring licence public key (base64 body) goes here.
];

/// Environment override for the licence public-key set (tests and key
/// rotation): either one base64 minisign public key (legacy behaviour) or a
/// comma-separated list of keys. A non-empty value replaces
/// [`LICENSE_PUBLIC_KEYS`] entirely.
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
    /// Operated through the web control plane (remote admin).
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
    #[error("invalid license public key set: {0}")]
    InvalidKeySet(String),
    #[error("license signed by unknown key id {0}")]
    UnknownKeyId(String),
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

fn hex_key_id(key_id: &[u8; 8]) -> String {
    key_id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn minisign_key_id_from_public_b64(key_b64: &str) -> Result<[u8; 8], LicenseError> {
    let bin = STANDARD
        .decode(key_b64)
        .map_err(|e| LicenseError::InvalidPublicKey(e.to_string()))?;
    if bin.len() != 42 {
        return Err(LicenseError::InvalidPublicKey(
            "invalid minisign public key length".into(),
        ));
    }
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&bin[2..10]);
    Ok(key_id)
}

fn minisign_key_id_from_signature(sig_text: &str) -> Result<[u8; 8], LicenseError> {
    let line = sig_text
        .lines()
        .nth(1)
        .ok_or_else(|| LicenseError::InvalidSignature("missing signature line".into()))?
        .trim();
    let bin = STANDARD
        .decode(line)
        .map_err(|e| LicenseError::InvalidSignature(e.to_string()))?;
    if bin.len() != 74 {
        return Err(LicenseError::InvalidSignature(
            "invalid minisign signature encoding".into(),
        ));
    }
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&bin[2..10]);
    Ok(key_id)
}

/// A trusted set of minisign licence public keys indexed by their 8-byte
/// minisign key id.
///
/// `Debug` only prints key ids, never key material. Verification selects the
/// one key whose id matches the signature's id; an unknown id fails closed.
#[derive(Clone, Default)]
pub struct LicenseKeySet {
    keys: BTreeMap<[u8; 8], minisign_verify::PublicKey>,
}

impl fmt::Debug for LicenseKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<_> = self.keys.keys().map(hex_key_id).collect();
        f.debug_struct("LicenseKeySet")
            .field("key_ids", &ids)
            .finish()
    }
}

impl LicenseKeySet {
    /// An empty key set (verification fails closed with `NoPublicKey`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of trusted keys in the set.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set has no keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Trusted minisign key ids, rendered as lowercase hex.
    pub fn key_ids(&self) -> Vec<String> {
        self.keys.keys().map(hex_key_id).collect()
    }

    fn insert_b64(&mut self, key_b64: &str) -> Result<(), LicenseError> {
        let public_key = minisign_verify::PublicKey::from_base64(key_b64)
            .map_err(|e| LicenseError::InvalidPublicKey(e.to_string()))?;
        let key_id = minisign_key_id_from_public_b64(key_b64)?;
        if self.keys.contains_key(&key_id) {
            return Err(LicenseError::InvalidKeySet(format!(
                "duplicate minisign key id {}",
                hex_key_id(&key_id)
            )));
        }
        self.keys.insert(key_id, public_key);
        Ok(())
    }

    /// Parse a single base64 minisign public key as a one-element set.
    pub fn from_single(key_b64: &str) -> Result<Self, LicenseError> {
        let key = key_b64.trim();
        if key.is_empty() {
            return Err(LicenseError::NoPublicKey);
        }
        let mut set = Self::new();
        set.insert_b64(key)?;
        Ok(set)
    }

    /// Parse a single key or a comma-separated list of keys. Empty entries,
    /// malformed keys, and duplicate key ids all fail closed.
    pub fn parse_list(raw: &str) -> Result<Self, LicenseError> {
        if raw.trim().is_empty() {
            return Err(LicenseError::NoPublicKey);
        }
        let entries: Vec<String> = raw.split(',').map(|part| part.trim().to_string()).collect();
        Self::parse_entries(&entries)
    }

    /// Parse an explicit list of base64 keys. Empty entries, malformed keys,
    /// and duplicate key ids all fail closed.
    pub fn parse_entries(entries: &[String]) -> Result<Self, LicenseError> {
        if entries.is_empty() {
            return Err(LicenseError::NoPublicKey);
        }
        let mut set = Self::new();
        for (idx, entry) in entries.iter().enumerate() {
            let key = entry.trim();
            if key.is_empty() {
                return Err(LicenseError::InvalidKeySet(format!(
                    "empty public key entry at index {idx}"
                )));
            }
            set.insert_b64(key)?;
        }
        Ok(set)
    }

    /// Select a key by the signature's minisign key id and verify the detached
    /// signature. There is no fallback to other keys.
    pub fn verify_signature(
        &self,
        payload_bytes: &[u8],
        sig_text: &str,
    ) -> Result<(), LicenseError> {
        if self.is_empty() {
            return Err(LicenseError::NoPublicKey);
        }
        let signature = minisign_verify::Signature::decode(sig_text)
            .map_err(|e| LicenseError::InvalidSignature(e.to_string()))?;
        let key_id = minisign_key_id_from_signature(sig_text)?;
        let public_key = self
            .keys
            .get(&key_id)
            .ok_or_else(|| LicenseError::UnknownKeyId(hex_key_id(&key_id)))?;
        public_key
            .verify(payload_bytes, &signature, false)
            .map_err(|_| LicenseError::SignatureMismatch)
    }
}

/// Effective trusted key entries from `MESHLY_LICENSE_PUBKEY` (if non-empty)
/// or the compiled [`LICENSE_PUBLIC_KEYS`] set. A non-empty env value replaces
/// the compiled set entirely; malformed entries are preserved so resolution
/// can reject them instead of silently skipping them.
pub fn license_pubkeys_b64() -> Vec<String> {
    if let Ok(env) = std::env::var(LICENSE_PUBKEY_ENV)
        && !env.trim().is_empty()
    {
        return env
            .split(',')
            .map(|part| part.trim().to_string())
            .collect();
    }
    LICENSE_PUBLIC_KEYS
        .iter()
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty())
        .collect()
}

/// Legacy singular view: the first effective key, or empty when none is
/// configured. Use [`license_pubkeys_b64`] / [`resolve_license_pubkeys`] for
/// the full trusted set.
pub fn license_pubkey_b64() -> String {
    license_pubkeys_b64().into_iter().next().unwrap_or_default()
}

/// Effective trusted key set, failing closed when none is configured or the
/// configured list is malformed.
pub fn resolve_license_pubkeys() -> Result<LicenseKeySet, LicenseError> {
    LicenseKeySet::parse_entries(&license_pubkeys_b64())
}

/// Legacy singular resolution: validates the effective set and returns its
/// first key, failing closed when none is configured or the list is malformed.
pub fn resolve_license_pubkey() -> Result<String, LicenseError> {
    let entries = license_pubkeys_b64();
    let _ = LicenseKeySet::parse_entries(&entries)?;
    Ok(entries
        .into_iter()
        .find(|key| !key.is_empty())
        .unwrap_or_default())
}

/// Verify a licence payload against a trusted key set and classify it at
/// `now_secs`.
///
/// This is the single verification path; install and load both use it, so the
/// install-time and run-time rules cannot drift.
pub fn verify_license_with_key_set(
    payload_bytes: &[u8],
    sig_text: &str,
    keys: &LicenseKeySet,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> Result<LicenseState, LicenseError> {
    keys.verify_signature(payload_bytes, sig_text)?;

    let payload: LicensePayload = serde_json::from_slice(payload_bytes)
        .map_err(|e| LicenseError::ParseJson(e.to_string()))?;
    validate_payload(&payload, server_node_id, now_secs)?;
    Ok(classify(payload, now_secs))
}

/// Verify a licence payload against a detached minisign signature and
/// classify it at `now_secs`.
///
/// Single-key compatibility wrapper: wraps `pubkey_b64` in a one-element
/// [`LicenseKeySet`] and delegates to [`verify_license_with_key_set`].
pub fn verify_license(
    payload_bytes: &[u8],
    sig_text: &str,
    pubkey_b64: &str,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> Result<LicenseState, LicenseError> {
    let keys = LicenseKeySet::from_single(pubkey_b64)?;
    verify_license_with_key_set(payload_bytes, sig_text, &keys, server_node_id, now_secs)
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

/// Load and verify the licence at `license_path` against an explicit trusted
/// key set.
///
/// A missing file is [`LicenseState::None`]; anything else that goes wrong is
/// [`LicenseState::Invalid`] so the server can keep running on Free and show
/// the error instead of refusing to start.
pub fn load_license_from_disk_with_keys(
    license_path: &Path,
    keys: &LicenseKeySet,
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
    match verify_license_with_key_set(&payload, &sig, keys, server_node_id, now_secs) {
        Ok(state) => state,
        Err(e) => LicenseState::Invalid {
            error: e.to_string(),
        },
    }
}

/// Load and verify the licence at `license_path` using the effective key set
/// from `MESHLY_LICENSE_PUBKEY` or [`LICENSE_PUBLIC_KEYS`].
pub fn load_license_with_resolved_keys(
    license_path: &Path,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> LicenseState {
    if !license_path.exists() {
        return LicenseState::None;
    }
    let keys = match resolve_license_pubkeys() {
        Ok(keys) => keys,
        Err(e) => {
            return LicenseState::Invalid {
                error: e.to_string(),
            };
        }
    };
    load_license_from_disk_with_keys(license_path, &keys, server_node_id, now_secs)
}

/// Load and verify the licence at `license_path` against a single key or a
/// comma-separated key list.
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
    let keys = match LicenseKeySet::parse_list(pubkey_b64) {
        Ok(keys) => keys,
        Err(e) => {
            return LicenseState::Invalid {
                error: e.to_string(),
            };
        }
    };
    load_license_from_disk_with_keys(license_path, &keys, server_node_id, now_secs)
}

/// Verify and install a licence pair at `dst_payload` (plus
/// `<dst_payload>.minisig`) against an explicit trusted key set.
///
/// Verification happens **before** anything is written, so a bad file never
/// leaves a half-installed licence behind. An already-expired licence is
/// refused outright: installing it would only downgrade the server.
pub fn install_license_with_keys(
    src_payload: &Path,
    src_sig: &Path,
    dst_payload: &Path,
    keys: &LicenseKeySet,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> Result<LicenseState, LicenseError> {
    let payload = std::fs::read(src_payload)
        .map_err(|e| LicenseError::Io(format!("read {}: {e}", src_payload.display())))?;
    let sig = std::fs::read_to_string(src_sig)
        .map_err(|e| LicenseError::Io(format!("read {}: {e}", src_sig.display())))?;
    let state = verify_license_with_key_set(&payload, &sig, keys, server_node_id, now_secs)?;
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

/// Verify and install a licence pair against a single key or a comma-separated
/// key list.
pub fn install_license(
    src_payload: &Path,
    src_sig: &Path,
    dst_payload: &Path,
    pubkey_b64: &str,
    server_node_id: Option<EndpointId>,
    now_secs: i64,
) -> Result<LicenseState, LicenseError> {
    let keys = LicenseKeySet::parse_list(pubkey_b64)?;
    install_license_with_keys(
        src_payload,
        src_sig,
        dst_payload,
        &keys,
        server_node_id,
        now_secs,
    )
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
        sign_with(&TEST_KEY, bytes)
    }

    fn sign_with(key: &minisign::KeyPair, bytes: &[u8]) -> String {
        minisign::sign(None, &key.sk, bytes, None, None)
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
        assert!(matches!(
            verify_license(&bytes, &sig, &other.pk.to_base64(), None, NOW),
            Err(LicenseError::UnknownKeyId(_))
        ));
        // The release-signing key is a real but unrelated key.
        assert!(matches!(
            verify_license(
                &bytes,
                &sig,
                crate::update::MINISIGN_PUBLIC_KEY,
                None,
                NOW
            ),
            Err(LicenseError::UnknownKeyId(_))
        ));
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
        assert!(matches!(
            install_license(
                &src_payload,
                &src_sig,
                &other_dst,
                &other.pk.to_base64(),
                None,
                NOW
            ),
            Err(LicenseError::UnknownKeyId(_))
        ));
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

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct LicenseEnvGuard {
        previous: Option<std::ffi::OsString>,
    }

    impl LicenseEnvGuard {
        fn set(value: Option<&str>) -> Self {
            let previous = std::env::var_os(LICENSE_PUBKEY_ENV);
            // SAFETY: every test that touches the licence env var holds
            // ENV_LOCK, so no other test reads it concurrently.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(LICENSE_PUBKEY_ENV, value),
                    None => std::env::remove_var(LICENSE_PUBKEY_ENV),
                }
            }
            Self { previous }
        }
    }

    impl Drop for LicenseEnvGuard {
        fn drop(&mut self) {
            // SAFETY: same ENV_LOCK contract as `set`.
            unsafe {
                match self.previous.take() {
                    Some(previous) => std::env::set_var(LICENSE_PUBKEY_ENV, previous),
                    None => std::env::remove_var(LICENSE_PUBKEY_ENV),
                }
            }
        }
    }

    #[test]
    fn key_set_selects_by_minisign_key_id_and_accepts_retiring_key() {
        let retiring = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let untrusted = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let bytes = serde_json::to_vec(&payload(NOW + EXPIRY_WARNING_SECS + 100)).unwrap();

        let entries = vec![test_pubkey(), retiring.pk.to_base64()];
        let keys = LicenseKeySet::parse_entries(&entries).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys.key_ids().len(), 2);

        let retiring_sig = sign_with(&retiring, &bytes);
        assert!(matches!(
            verify_license_with_key_set(&bytes, &retiring_sig, &keys, None, NOW).unwrap(),
            LicenseState::Valid { .. }
        ));

        let current_sig = sign(&bytes);
        assert!(matches!(
            verify_license_with_key_set(&bytes, &current_sig, &keys, None, NOW).unwrap(),
            LicenseState::Valid { .. }
        ));

        // A set trusting only the current key rejects the retiring signature
        // with an explicit unknown-key-id error rather than trying another key.
        let only_current = LicenseKeySet::from_single(&test_pubkey()).unwrap();
        assert!(matches!(
            verify_license_with_key_set(&bytes, &retiring_sig, &only_current, None, NOW),
            Err(LicenseError::UnknownKeyId(_))
        ));

        // A signature from an untrusted key is rejected even when two other
        // keys are trusted.
        let untrusted_sig = sign_with(&untrusted, &bytes);
        assert!(matches!(
            verify_license_with_key_set(&bytes, &untrusted_sig, &keys, None, NOW),
            Err(LicenseError::UnknownKeyId(_))
        ));

        // Matching key id but tampered payload is still a signature mismatch.
        let mut tampered = bytes.clone();
        tampered[10] ^= 0x01;
        assert_eq!(
            verify_license_with_key_set(&tampered, &retiring_sig, &keys, None, NOW),
            Err(LicenseError::SignatureMismatch)
        );
    }

    #[test]
    fn key_set_parse_rejects_empty_duplicate_and_malformed_entries() {
        let key = test_pubkey();
        assert!(matches!(
            LicenseKeySet::parse_list(""),
            Err(LicenseError::NoPublicKey)
        ));
        assert!(matches!(
            LicenseKeySet::parse_list("  \n "),
            Err(LicenseError::NoPublicKey)
        ));
        assert!(matches!(
            LicenseKeySet::parse_list("not-a-key"),
            Err(LicenseError::InvalidPublicKey(_))
        ));
        for raw in [
            format!("{key},"),
            format!(",{key}"),
            format!("{key},,{key}"),
            format!("{key},{key}"),
        ] {
            assert!(
                matches!(
                    LicenseKeySet::parse_list(&raw),
                    Err(LicenseError::InvalidKeySet(_))
                ),
                "expected InvalidKeySet for {raw:?}"
            );
        }

        // Same minisign key id with different key bytes is also a duplicate.
        let mut same_id = STANDARD.decode(&key).unwrap();
        *same_id.last_mut().unwrap() ^= 0x01;
        let same_id_b64 = STANDARD.encode(&same_id);
        assert!(matches!(
            LicenseKeySet::parse_list(&format!("{key},{same_id_b64}")),
            Err(LicenseError::InvalidKeySet(_))
        ));
    }

    #[test]
    fn env_key_list_verifies_retiring_key_and_falls_back_when_empty() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let retiring = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let dir = tempfile::tempdir().unwrap();

        let current_bytes = serde_json::to_vec(&payload(NOW + EXPIRY_WARNING_SECS + 100)).unwrap();
        let current_path = dir.path().join("current.json");
        std::fs::write(&current_path, &current_bytes).unwrap();
        std::fs::write(default_sig_path(&current_path), sign(&current_bytes)).unwrap();

        let retiring_path = dir.path().join("retiring.json");
        std::fs::write(&retiring_path, &current_bytes).unwrap();
        std::fs::write(
            default_sig_path(&retiring_path),
            sign_with(&retiring, &current_bytes),
        )
        .unwrap();

        // Unset env uses the compiled set (currently empty) and fails closed.
        {
            let _env = LicenseEnvGuard::set(None);
            assert!(license_pubkeys_b64().is_empty());
            assert_eq!(resolve_license_pubkeys().unwrap_err(), LicenseError::NoPublicKey);
            assert!(matches!(
                load_license_with_resolved_keys(&retiring_path, None, NOW),
                LicenseState::Invalid { .. }
            ));
        }

        // Legacy single-key env still verifies exactly as before.
        {
            let _env = LicenseEnvGuard::set(Some(&test_pubkey()));
            assert_eq!(resolve_license_pubkey().unwrap(), test_pubkey());
            let loaded = load_license_with_resolved_keys(&current_path, None, NOW);
            assert!(matches!(loaded, LicenseState::Valid { .. }), "{loaded:?}");
        }

        // Comma-separated env list trusts both keys and selects the retiring
        // key by the signature's minisign key id end to end.
        {
            let list = format!("{},{}", test_pubkey(), retiring.pk.to_base64());
            let _env = LicenseEnvGuard::set(Some(&list));
            assert_eq!(license_pubkeys_b64().len(), 2);
            assert_eq!(resolve_license_pubkeys().unwrap().len(), 2);
            let loaded = load_license_with_resolved_keys(&retiring_path, None, NOW);
            assert!(matches!(loaded, LicenseState::Valid { .. }), "{loaded:?}");
            let loaded = load_license_from_disk(&retiring_path, &list, None, NOW);
            assert!(matches!(loaded, LicenseState::Valid { .. }), "{loaded:?}");
        }

        // Empty env falls back to compiled behaviour (NoPublicKey today).
        {
            let _env = LicenseEnvGuard::set(Some(""));
            assert!(license_pubkeys_b64().is_empty());
            assert_eq!(resolve_license_pubkeys().unwrap_err(), LicenseError::NoPublicKey);
        }

        // Malformed lists fail closed both at resolution and on load.
        for bad in [
            format!("{},", test_pubkey()),
            format!("{},{}", test_pubkey(), test_pubkey()),
        ] {
            let _env = LicenseEnvGuard::set(Some(&bad));
            assert!(matches!(
                resolve_license_pubkeys(),
                Err(LicenseError::InvalidKeySet(_))
            ));
            assert!(matches!(
                load_license_with_resolved_keys(&retiring_path, None, NOW),
                LicenseState::Invalid { .. }
            ));
        }
    }
}
