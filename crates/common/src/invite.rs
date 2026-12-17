//! The unified invite codec: `meshly2.<base64url(json)>`.
//!
//! One format covers the three things an operator or a peer ever hands to a
//! client:
//!
//! | `kind`    | issued by                    | what importing it does                    |
//! | --------- | ---------------------------- | ----------------------------------------- |
//! | `server`  | `meshly-core-server invite`  | configures the control plane ([`[server]`]) |
//! | `group`   | `meshly-core-server invite`  | control plane + a `[[join]]` group         |
//! | `service` | `meshly-client pair`         | a `[[consume]]` entry for one service      |
//!
//! Importing is *not* this module's job: it decodes, validates and hands back a
//! typed payload. Writing `client.toml` (and refusing to silently replace a
//! different control plane) belongs to the CLI, which has to prompt a human.
//!
//! # Why this lives in `common`
//!
//! `meshly-core-server`, `meshly-core-client` and the Desktop app all have to
//! *produce* or *read* these codes. The `meshly1.` format used to live only in
//! `client::pair`, so the server could not issue one and the Desktop app grew a
//! second reader. There is now exactly one codec here, and `client::pair` is a
//! thin legacy-shaped wrapper over it.
//!
//! # Size
//!
//! [`MAX_PAYLOAD_BYTES`] bounds the *JSON*, before base64. A QR code can hold
//! ~3 KB, but a code that dense is unscannable on a screen, and these codes are
//! meant to be photographed. Refusing loudly is better than emitting a code
//! nobody can read.
//!
//! # Credentials
//!
//! A `group` or `service` code is a bearer credential: the password is in the
//! payload, so whoever photographs the screen has the group. Rotate the
//! password to revoke.

use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::alpn::validate_service_name;
use crate::discovery::{normalize_node_id, normalize_server_url, validate_relay_url};

/// Prefix of the current invite format.
pub const INVITE_PREFIX_V2: &str = "meshly2.";
/// Prefix of the legacy single-purpose pairing format (still decodable).
pub const INVITE_PREFIX_V1: &str = "meshly1.";
/// The only invite schema version this build emits.
pub const INVITE_SCHEMA_VERSION: u32 = 2;
/// Upper bound on the encoded payload, in bytes of JSON.
pub const MAX_PAYLOAD_BYTES: usize = 1024;

/// Scanner convenience prefix some apps prepend; tolerated on input, never
/// emitted.
const SCANNER_SCHEME: &str = "meshly-pair:";

/// Which of the three invite shapes a payload is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteKind {
    /// Self-hosted control-plane access code.
    Server,
    /// Control plane plus a `[[join]]` group credential.
    Group,
    /// One service to consume.
    Service,
}

impl InviteKind {
    /// Stable lowercase name, as it appears in the JSON `kind` field.
    pub fn as_str(self) -> &'static str {
        match self {
            InviteKind::Server => "server",
            InviteKind::Group => "group",
            InviteKind::Service => "service",
        }
    }
}

impl std::fmt::Display for InviteKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One control plane, as an invite describes it.
///
/// `srv` is mandatory in every variant: a code that cannot name the server's
/// identity cannot be used safely, and the whole point of the format is that a
/// human never has to copy 64 hex characters by hand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerInvite {
    /// Schema version; always [`INVITE_SCHEMA_VERSION`].
    pub v: u32,
    /// Control-plane NodeID (64 hex, or 52-char base32 on input).
    pub srv: String,
    /// Discovery URL, when the server has a domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Direct `ip:port` dial hints, for a server without a domain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
    /// Custom iroh relay URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Human-readable hint, e.g. `"Company Homelab"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl ServerInvite {
    /// A minimal code: identity only, no domain.
    pub fn new(srv: impl Into<String>) -> Self {
        Self {
            v: INVITE_SCHEMA_VERSION,
            srv: srv.into(),
            url: None,
            addrs: Vec::new(),
            relay: None,
            label: None,
        }
    }
}

/// A control plane plus one node group to join.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupInvite {
    /// Schema version.
    pub v: u32,
    /// Control-plane NodeID.
    pub srv: String,
    /// Discovery URL, when the server has a domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Direct `ip:port` dial hints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
    /// Custom iroh relay URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Group name for the `[[join]]` entry.
    pub group: String,
    /// Group password; derives `scope_key` and `data_key`.
    pub password: String,
    /// Human-readable hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl std::fmt::Debug for GroupInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupInvite")
            .field("v", &self.v)
            .field("srv", &self.srv)
            .field("url", &self.url)
            .field("addrs", &self.addrs)
            .field("relay", &self.relay)
            .field("group", &self.group)
            .field("password", &"<redacted>")
            .field("label", &self.label)
            .finish()
    }
}

/// One service to consume, with the group credential to reach it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInvite {
    /// Schema version.
    pub v: u32,
    /// Control-plane NodeID, or (when [`Self::direct`] is true) the
    /// **provider** NodeID for a direct node-to-node pairing.
    pub srv: String,
    /// Direct node-to-node pairing: no control plane and no group; `srv` is
    /// the provider's NodeID and `sec` is mandatory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct: bool,
    /// Discovery URL, when the server has a domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Group name, for the derived-credential form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Group password, for the derived-credential form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Legacy `group_token`, mutually exclusive with `group` + `password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grp: Option<String>,
    /// Service name to consume.
    pub svc: String,
    /// Per-service secret. Optional with a derived group, mandatory with a
    /// legacy `grp` (there is no group `data_key` to fall back to).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec: Option<String>,
    /// Suggested consumer `local_bind`; loopback only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// Human-readable hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Advisory service kind: "tcp" | "ssh" | "static". Absent means "tcp".
    ///
    /// Serialised as `service_kind` because `InvitePayload` already uses the
    /// `kind` key as its payload tag (`server` / `group` / `service`).
    #[serde(
        default,
        rename = "service_kind",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<String>,
    /// Direct dial hints for the provider. Only valid when `direct` is true.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
    /// Custom relay URL for the direct dial. Only valid when `direct` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
}

impl std::fmt::Debug for ServiceInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceInvite")
            .field("v", &self.v)
            .field("srv", &self.srv)
            .field("direct", &self.direct)
            .field("url", &self.url)
            .field("group", &self.group)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("grp", &self.grp.as_ref().map(|_| "<redacted>"))
            .field("svc", &self.svc)
            .field("sec", &self.sec.as_ref().map(|_| "<redacted>"))
            .field("bind", &self.bind)
            .field("label", &self.label)
            .field("kind", &self.kind)
            .field("addrs", &self.addrs)
            .field("relay", &self.relay)
            .finish()
    }
}

/// A decoded invite code.
///
/// Serialised with `kind` as the serde tag, so the wire form is flat:
/// `{"kind":"server","v":2,"srv":"…"}`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InvitePayload {
    /// `kind = "server"`.
    Server(ServerInvite),
    /// `kind = "group"`.
    Group(GroupInvite),
    /// `kind = "service"`.
    Service(ServiceInvite),
}

impl std::fmt::Debug for InvitePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvitePayload::Server(p) => f.debug_tuple("Server").field(p).finish(),
            InvitePayload::Group(p) => f.debug_tuple("Group").field(p).finish(),
            InvitePayload::Service(p) => f.debug_tuple("Service").field(p).finish(),
        }
    }
}

impl InvitePayload {
    /// Which shape this payload is.
    pub fn kind(&self) -> InviteKind {
        match self {
            InvitePayload::Server(_) => InviteKind::Server,
            InvitePayload::Group(_) => InviteKind::Group,
            InvitePayload::Service(_) => InviteKind::Service,
        }
    }

    /// Schema version carried in the payload.
    pub fn version(&self) -> u32 {
        match self {
            InvitePayload::Server(p) => p.v,
            InvitePayload::Group(p) => p.v,
            InvitePayload::Service(p) => p.v,
        }
    }

    /// Control-plane NodeID, as written in the payload.
    pub fn server_node_id(&self) -> &str {
        match self {
            InvitePayload::Server(p) => &p.srv,
            InvitePayload::Group(p) => &p.srv,
            InvitePayload::Service(p) => &p.srv,
        }
    }

    /// Discovery URL, when the invite names one.
    pub fn url(&self) -> Option<&str> {
        match self {
            InvitePayload::Server(p) => p.url.as_deref(),
            InvitePayload::Group(p) => p.url.as_deref(),
            InvitePayload::Service(p) => p.url.as_deref(),
        }
    }

    /// Direct dial hints.
    pub fn addrs(&self) -> &[SocketAddr] {
        match self {
            InvitePayload::Server(p) => &p.addrs,
            InvitePayload::Group(p) => &p.addrs,
            InvitePayload::Service(_) => &[],
        }
    }

    /// Custom relay URL, when the invite names one.
    pub fn relay(&self) -> Option<&str> {
        match self {
            InvitePayload::Server(p) => p.relay.as_deref(),
            InvitePayload::Group(p) => p.relay.as_deref(),
            InvitePayload::Service(_) => None,
        }
    }

    /// Human-readable hint.
    pub fn label(&self) -> Option<&str> {
        match self {
            InvitePayload::Server(p) => p.label.as_deref(),
            InvitePayload::Group(p) => p.label.as_deref(),
            InvitePayload::Service(p) => p.label.as_deref(),
        }
    }

    /// Group name, for the two credential-carrying kinds.
    pub fn group(&self) -> Option<&str> {
        match self {
            InvitePayload::Server(_) => None,
            InvitePayload::Group(p) => Some(&p.group),
            InvitePayload::Service(p) => p.group.as_deref(),
        }
    }

    /// Group password, for the two credential-carrying kinds.
    pub fn password(&self) -> Option<&str> {
        match self {
            InvitePayload::Server(_) => None,
            InvitePayload::Group(p) => Some(&p.password),
            InvitePayload::Service(p) => p.password.as_deref(),
        }
    }

    /// Service name, for the `service` kind.
    pub fn service(&self) -> Option<&str> {
        match self {
            InvitePayload::Service(p) => Some(&p.svc),
            _ => None,
        }
    }

    /// Advisory service kind, for the `service` kind only.
    pub fn service_kind(&self) -> Option<&str> {
        match self {
            InvitePayload::Service(p) => p.kind.as_deref(),
            _ => None,
        }
    }

    /// Provider direct dial hints, for the `service` kind only.
    pub fn provider_addrs(&self) -> &[SocketAddr] {
        match self {
            InvitePayload::Service(p) => &p.addrs,
            _ => &[],
        }
    }

    /// Provider custom relay URL, for the `service` kind only.
    pub fn provider_relay(&self) -> Option<&str> {
        match self {
            InvitePayload::Service(p) => p.relay.as_deref(),
            _ => None,
        }
    }

    /// Direct provider NodeID when this is a direct `service` invite.
    pub fn direct_provider(&self) -> Option<&str> {
        match self {
            InvitePayload::Service(p) if p.direct => Some(&p.srv),
            _ => None,
        }
    }

    /// Re-check every field. Called on construction and again on decode.
    pub fn validate(&self) -> Result<(), InviteError> {
        match self {
            InvitePayload::Server(p) => {
                validate_target(p.v, &p.srv, p.url.as_deref(), p.relay.as_deref())
                    .and_then(|()| validate_label(p.label.as_deref()))
            }
            InvitePayload::Group(p) => {
                validate_target(p.v, &p.srv, p.url.as_deref(), p.relay.as_deref())
                    .and_then(|()| validate_label(p.label.as_deref()))
                    .and_then(|()| {
                        crate::group::validate_group_name(&p.group)
                            .map_err(|err| InviteError::BadGroup(err.to_string()))
                    })
                    .and_then(|()| {
                        crate::group::validate_group_password(&p.password)
                            .map_err(|err| InviteError::BadGroup(err.to_string()))
                    })
            }
            InvitePayload::Service(p) => validate_service(p),
        }
    }
}

/// Validation shared by all three kinds: version, identity, endpoints.
fn validate_target(
    v: u32,
    srv: &str,
    url: Option<&str>,
    relay: Option<&str>,
) -> Result<(), InviteError> {
    if v != INVITE_SCHEMA_VERSION {
        return Err(InviteError::UnsupportedVersion(v));
    }
    if srv.trim().is_empty() {
        return Err(InviteError::EmptyField("srv"));
    }
    if normalize_node_id(srv).is_none() {
        return Err(InviteError::BadServer(srv.to_string()));
    }
    if let Some(url) = url {
        normalize_server_url(url).map_err(|_| InviteError::BadUrl(url.to_string()))?;
    }
    if let Some(relay) = relay {
        validate_relay_url(relay).map_err(|_| InviteError::BadRelayUrl(relay.to_string()))?;
    }
    Ok(())
}

fn validate_label(label: Option<&str>) -> Result<(), InviteError> {
    if let Some(label) = label
        && label.trim().is_empty()
    {
        return Err(InviteError::EmptyField("label"));
    }
    Ok(())
}

/// The `service` kind carries two mutually exclusive credential shapes, and
/// getting that wrong silently would leave the consumer unable to
/// authenticate.
fn validate_service(payload: &ServiceInvite) -> Result<(), InviteError> {
    validate_target(payload.v, &payload.srv, payload.url.as_deref(), None)?;
    validate_label(payload.label.as_deref())?;

    if let Some(kind) = payload.kind.as_deref()
        && !matches!(kind, "tcp" | "ssh" | "static")
    {
        return Err(InviteError::BadServiceKind(kind.to_string()));
    }

    if payload.svc.trim().is_empty() {
        return Err(InviteError::EmptyField("svc"));
    }
    validate_service_name(&payload.svc)
        .map_err(|_| InviteError::BadService(payload.svc.clone()))?;

    if payload.direct {
        if payload.url.is_some()
            || payload.group.is_some()
            || payload.password.is_some()
            || payload.grp.is_some()
        {
            return Err(InviteError::DirectConflicts);
        }
        if let Some(relay) = payload.relay.as_deref() {
            validate_relay_url(relay).map_err(|_| InviteError::BadRelayUrl(relay.to_string()))?;
        }
        let has_secret = payload
            .sec
            .as_deref()
            .is_some_and(|sec| !sec.trim().is_empty());
        if !has_secret {
            return Err(InviteError::MissingServiceSecret);
        }
        if let Some(bind) = &payload.bind
            && !is_loopback_bind(bind)
        {
            return Err(InviteError::BadBind(bind.clone()));
        }
        return Ok(());
    }

    if !payload.addrs.is_empty() || payload.relay.is_some() {
        return Err(InviteError::ServiceHintsRequireDirect);
    }

    match (&payload.group, &payload.grp) {
        (Some(_), Some(_)) => return Err(InviteError::ConflictingGroupCredential),
        (None, None) => return Err(InviteError::MissingGroupCredential),
        _ => {}
    }

    if let Some(group) = &payload.group {
        crate::group::validate_group_name(group)
            .map_err(|err| InviteError::BadGroup(err.to_string()))?;
        let password = payload
            .password
            .as_deref()
            .filter(|pw| !pw.trim().is_empty())
            .ok_or(InviteError::EmptyField("password"))?;
        crate::group::validate_group_password(password)
            .map_err(|err| InviteError::BadGroup(err.to_string()))?;
    } else {
        // Legacy `grp`: there is no group `data_key`, so the per-service
        // secret is the only way in and must be present.
        let grp = payload.grp.as_deref().unwrap_or_default();
        if grp.trim().is_empty() {
            return Err(InviteError::EmptyField("grp"));
        }
        if crate::group::has_derived_scope_prefix(grp) {
            return Err(InviteError::BadGroup(
                "a legacy `grp` must not use the reserved `g1:` derived-scope prefix".into(),
            ));
        }
        let has_secret = payload
            .sec
            .as_deref()
            .is_some_and(|sec| !sec.trim().is_empty());
        if !has_secret {
            return Err(InviteError::MissingServiceSecret);
        }
    }

    if let Some(sec) = &payload.sec
        && sec.trim().is_empty()
    {
        return Err(InviteError::EmptyField("sec"));
    }
    if let Some(bind) = &payload.bind
        && !is_loopback_bind(bind)
    {
        return Err(InviteError::BadBind(bind.clone()));
    }
    Ok(())
}

/// Why an invite code could not be produced or read.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum InviteError {
    #[error("invite code is empty")]
    Empty,
    #[error("not a meshly invite code (expected a `{INVITE_PREFIX_V2}` prefix)")]
    WrongPrefix,
    #[error("invite code is not valid base64url")]
    BadBase64,
    #[error("invite code is not valid JSON: {0}")]
    BadJson(String),
    #[error("unsupported invite version {0}; this build speaks {INVITE_SCHEMA_VERSION}")]
    UnsupportedVersion(u32),
    #[error("invite code has an empty `{0}`")]
    EmptyField(&'static str),
    #[error("invite code declares an invalid server NodeID {0:?}")]
    BadServer(String),
    #[error("invite code declares an invalid service name {0:?}")]
    BadService(String),
    #[error("invite code declares an invalid group or password: {0}")]
    BadGroup(String),
    #[error("invite code suggests a non-loopback bind {0:?}")]
    BadBind(String),
    #[error("invite code declares an invalid server URL {0:?} (https, or http on loopback)")]
    BadUrl(String),
    #[error("invite code declares an invalid relay URL {0:?}")]
    BadRelayUrl(String),
    #[error("invite code sets both `group` and the legacy `grp`; they are mutually exclusive")]
    ConflictingGroupCredential,
    #[error("invite code sets neither `group` + `password` nor the legacy `grp`")]
    MissingGroupCredential,
    #[error("a legacy `grp` invite must also carry `sec` (there is no group data_key)")]
    MissingServiceSecret,
    #[error("a direct service invite must not carry a URL or group credential")]
    DirectConflicts,
    #[error("invite code declares an unsupported service kind {0:?} (expected tcp, ssh or static)")]
    BadServiceKind(String),
    #[error("a non-direct service invite must not carry provider dial hints (`addrs` / `relay`)")]
    ServiceHintsRequireDirect,
    #[error("invite code is {len} bytes, over the {max}-byte scannable limit")]
    TooLarge { len: usize, max: usize },
}

impl From<serde_json::Error> for InviteError {
    fn from(err: serde_json::Error) -> Self {
        InviteError::BadJson(err.to_string())
    }
}

/// Whether `text` looks like an invite code at all.
///
/// For a caller that has to decide "is this a code or a file path" before
/// decoding: a CLI argument can be either, and a scanner may have prefixed the
/// string with its own scheme.
pub fn looks_like_invite(text: &str) -> bool {
    let text = text.trim();
    text.starts_with(INVITE_PREFIX_V2)
        || text.starts_with(INVITE_PREFIX_V1)
        || text.starts_with(SCANNER_SCHEME)
}

/// Encode a payload as the single-line string a QR code carries.
pub fn encode(payload: &InvitePayload) -> Result<String, InviteError> {
    payload.validate()?;
    let json = serde_json::to_vec(payload)?;
    if json.len() > MAX_PAYLOAD_BYTES {
        return Err(InviteError::TooLarge {
            len: json.len(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    Ok(format!(
        "{INVITE_PREFIX_V2}{}",
        URL_SAFE_NO_PAD.encode(json)
    ))
}

/// Decode an invite code, accepting both `meshly2.` and the legacy `meshly1.`.
///
/// A `meshly1.` code describes exactly one thing — a service to consume with a
/// legacy group token — so it normalises to [`InvitePayload::Service`] with
/// `grp` set and the current schema version. Callers therefore never need a
/// second code path for old codes.
pub fn decode_invite(raw: &str) -> Result<InvitePayload, InviteError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(InviteError::Empty);
    }
    let body = trimmed.strip_prefix(SCANNER_SCHEME).unwrap_or(trimmed);

    if let Some(encoded) = body.strip_prefix(INVITE_PREFIX_V2) {
        let json = decode_body(encoded)?;
        let payload: InvitePayload = serde_json::from_slice(&json)?;
        payload.validate()?;
        return Ok(payload);
    }
    if let Some(encoded) = body.strip_prefix(INVITE_PREFIX_V1) {
        let json = decode_body(encoded)?;
        let legacy: LegacyPairingPayload = serde_json::from_slice(&json)?;
        if legacy.v != 1 {
            return Err(InviteError::UnsupportedVersion(legacy.v));
        }
        let payload = InvitePayload::Service(legacy.into_service());
        payload.validate()?;
        return Ok(payload);
    }
    Err(InviteError::WrongPrefix)
}

/// Base64url-decode the payload, enforcing the size limit on the JSON.
fn decode_body(encoded: &str) -> Result<Vec<u8>, InviteError> {
    let json = URL_SAFE_NO_PAD
        .decode(encoded.trim())
        .map_err(|_| InviteError::BadBase64)?;
    if json.len() > MAX_PAYLOAD_BYTES {
        return Err(InviteError::TooLarge {
            len: json.len(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    Ok(json)
}

/// The `meshly1.` payload, kept only so the legacy format has one reader.
///
/// Unknown fields are tolerated here (unlike the v2 structs): the format is
/// frozen, and a client that reads an old code must not fail on a field some
/// 0.1.x build happened to add.
#[derive(Clone, Deserialize)]
struct LegacyPairingPayload {
    v: u32,
    srv: String,
    grp: String,
    svc: String,
    sec: String,
    #[serde(default)]
    bind: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

impl LegacyPairingPayload {
    fn into_service(self) -> ServiceInvite {
        ServiceInvite {
            v: INVITE_SCHEMA_VERSION,
            srv: self.srv,
            direct: false,
            url: None,
            group: None,
            password: None,
            grp: Some(self.grp),
            svc: self.svc,
            sec: Some(self.sec),
            bind: self.bind,
            label: self.label,
            kind: None,
            addrs: Vec::new(),
            relay: None,
        }
    }
}

/// Whether a consumer bind address keeps the Host header on loopback.
///
/// An application behind the tunnel (a browser, most obviously) sends `Host`
/// naming the consumer's own loopback address, and loopback-only services
/// generally refuse anything else. A payload suggesting `0.0.0.0` would push
/// every consumer toward exactly that mistake, so it is refused here as well as
/// in the consumer.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn server_hex() -> String {
        crate::identity::canonical_node_id(&iroh::SecretKey::from_bytes(&[11u8; 32]).public())
    }

    fn other_hex() -> String {
        crate::identity::canonical_node_id(&iroh::SecretKey::from_bytes(&[12u8; 32]).public())
    }

    fn server_payload() -> InvitePayload {
        InvitePayload::Server(ServerInvite {
            url: Some("https://mesh.mycorp.com".into()),
            addrs: vec!["1.2.3.4:11204".parse().unwrap()],
            relay: Some("https://relay.mycorp.com".into()),
            label: Some("Company Homelab".into()),
            ..ServerInvite::new(server_hex())
        })
    }

    fn group_payload() -> InvitePayload {
        InvitePayload::Group(GroupInvite {
            v: INVITE_SCHEMA_VERSION,
            srv: server_hex(),
            url: Some("https://mesh.mycorp.com".into()),
            addrs: Vec::new(),
            relay: None,
            group: "home".into(),
            password: "my-group-password".into(),
            label: Some("Home NAS Group".into()),
        })
    }

    fn service_payload() -> InvitePayload {
        InvitePayload::Service(ServiceInvite {
            v: INVITE_SCHEMA_VERSION,
            srv: server_hex(),
            direct: false,
            url: None,
            group: Some("home".into()),
            password: Some("my-group-password".into()),
            grp: None,
            svc: "nas-web".into(),
            sec: Some("optional-per-service-secret".into()),
            bind: Some("127.0.0.1:8080".into()),
            label: Some("MacBook NAS".into()),
            kind: Some("tcp".into()),
            addrs: Vec::new(),
            relay: None,
        })
    }

    fn direct_service_payload() -> InvitePayload {
        InvitePayload::Service(ServiceInvite {
            v: INVITE_SCHEMA_VERSION,
            srv: server_hex(),
            direct: true,
            url: None,
            group: None,
            password: None,
            grp: None,
            svc: "nas-web".into(),
            sec: Some("per-service-secret".into()),
            bind: Some("127.0.0.1:8080".into()),
            label: Some("direct laptop".into()),
            kind: Some("ssh".into()),
            addrs: vec!["203.0.113.9:4433".parse().unwrap()],
            relay: Some("https://relay.example.com".into()),
        })
    }

    fn legacy_service() -> InvitePayload {
        InvitePayload::Service(ServiceInvite {
            v: INVITE_SCHEMA_VERSION,
            srv: server_hex(),
            direct: false,
            url: None,
            group: None,
            password: None,
            grp: Some("legacy-group-token".into()),
            svc: "dsh".into(),
            sec: Some("per-service-secret".into()),
            bind: Some("127.0.0.1:19093".into()),
            label: Some("macbook dsh".into()),
            kind: None,
            addrs: Vec::new(),
            relay: None,
        })
    }

    #[test]
    fn direct_service_requires_secret_and_forbids_group_or_url() {
        let mut p = direct_service_payload();
        assert_eq!(p.direct_provider(), Some(server_hex().as_str()));
        let InvitePayload::Service(ref mut s) = p else {
            unreachable!()
        };
        s.sec = None;
        assert_eq!(p.validate().unwrap_err(), InviteError::MissingServiceSecret);

        let mut p = direct_service_payload();
        let InvitePayload::Service(ref mut s) = p else {
            unreachable!()
        };
        s.grp = Some("legacy-token".into());
        assert_eq!(p.validate().unwrap_err(), InviteError::DirectConflicts);

        let mut p = direct_service_payload();
        let InvitePayload::Service(ref mut s) = p else {
            unreachable!()
        };
        s.url = Some("https://mesh.example.com".into());
        assert_eq!(p.validate().unwrap_err(), InviteError::DirectConflicts);
    }

    #[test]
    fn code_detection_covers_both_prefixes_and_scanner_noise() {
        assert!(looks_like_invite("meshly2.abc"));
        assert!(looks_like_invite("  meshly1.abc\n"));
        assert!(looks_like_invite("meshly-pair:meshly2.abc"));
        assert!(!looks_like_invite("meshly3.abc"));
        assert!(!looks_like_invite("/tmp/invite.txt"));
        assert!(!looks_like_invite(""));
    }

    #[test]
    fn every_kind_round_trips() {
        for payload in [
            server_payload(),
            group_payload(),
            service_payload(),
            direct_service_payload(),
        ] {
            let encoded = encode(&payload).expect("encode");
            assert!(encoded.starts_with(INVITE_PREFIX_V2));
            let decoded = decode_invite(&encoded).expect("decode");
            assert_eq!(decoded, payload);
            assert_eq!(decoded.kind(), payload.kind());
        }
    }

    #[test]
    fn a_minimal_server_code_needs_only_the_identity() {
        let payload = InvitePayload::Server(ServerInvite::new(server_hex()));
        let encoded = encode(&payload).unwrap();
        let decoded = decode_invite(&encoded).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(decoded.url(), None);
        assert!(decoded.addrs().is_empty());
    }

    #[test]
    fn encoding_is_url_safe_and_single_line() {
        let encoded = encode(&service_payload()).unwrap();
        let body = encoded.strip_prefix(INVITE_PREFIX_V2).unwrap();
        assert!(!body.contains('+') && !body.contains('/') && !body.contains('='));
        assert!(!body.contains('\n'));
    }

    #[test]
    fn the_wire_form_is_flat_json_with_a_kind_tag() {
        let encoded = encode(&server_payload()).unwrap();
        let body = encoded.strip_prefix(INVITE_PREFIX_V2).unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap();
        assert_eq!(json["kind"], "server");
        assert_eq!(json["v"], 2);
        assert_eq!(json["srv"], server_hex());
        assert_eq!(json["url"], "https://mesh.mycorp.com");
    }

    #[test]
    fn decode_tolerates_scanner_noise() {
        let encoded = encode(&service_payload()).unwrap();
        assert_eq!(
            decode_invite(&format!("  {encoded}\n")).unwrap(),
            service_payload()
        );
        assert_eq!(
            decode_invite(&format!("{SCANNER_SCHEME}{encoded}")).unwrap(),
            service_payload()
        );
    }

    #[test]
    fn a_legacy_meshly1_code_decodes_as_a_service() {
        // Byte-for-byte what `client::pair` emitted before the unified format.
        let json = serde_json::json!({
            "v": 1,
            "srv": server_hex(),
            "grp": "legacy-group-token",
            "svc": "dsh",
            "sec": "per-service-secret",
            "bind": "127.0.0.1:19093",
            "label": "macbook dsh",
        });
        let encoded = format!(
            "{INVITE_PREFIX_V1}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json).unwrap())
        );
        let decoded = decode_invite(&encoded).expect("legacy code decodes");
        assert_eq!(decoded, legacy_service());
        assert_eq!(decoded.kind(), InviteKind::Service);
        assert_eq!(decoded.version(), INVITE_SCHEMA_VERSION);
    }

    #[test]
    fn a_legacy_code_with_a_foreign_version_is_rejected() {
        let json = serde_json::json!({
            "v": 7,
            "srv": server_hex(),
            "grp": "t",
            "svc": "dsh",
            "sec": "s",
        });
        let encoded = format!(
            "{INVITE_PREFIX_V1}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json).unwrap())
        );
        assert_eq!(
            decode_invite(&encoded),
            Err(InviteError::UnsupportedVersion(7))
        );
    }

    #[test]
    fn rejects_unrelated_and_corrupt_input() {
        assert_eq!(decode_invite(""), Err(InviteError::Empty));
        assert_eq!(decode_invite("   "), Err(InviteError::Empty));
        assert_eq!(
            decode_invite("https://example.com"),
            Err(InviteError::WrongPrefix)
        );
        assert_eq!(decode_invite("meshly2.!!!!"), Err(InviteError::BadBase64));
        assert_eq!(
            decode_invite(&format!(
                "{INVITE_PREFIX_V2}{}",
                URL_SAFE_NO_PAD.encode(b"{}")
            )),
            Err(InviteError::BadJson(
                "missing field `kind` at line 1 column 2".into()
            ))
        );
    }

    #[test]
    fn a_foreign_schema_version_is_rejected() {
        let mut payload = server_payload();
        if let InvitePayload::Server(inner) = &mut payload {
            inner.v = 99;
        }
        assert_eq!(payload.validate(), Err(InviteError::UnsupportedVersion(99)));
    }

    #[test]
    fn a_bad_server_node_id_is_rejected() {
        let mut payload = InvitePayload::Server(ServerInvite::new("not-a-node-id"));
        assert_eq!(
            payload.validate(),
            Err(InviteError::BadServer("not-a-node-id".into()))
        );

        if let InvitePayload::Server(inner) = &mut payload {
            inner.srv = other_hex();
        }
        payload.validate().expect("a real NodeID is fine");
    }

    #[test]
    fn a_plain_http_server_url_is_rejected() {
        let mut payload = server_payload();
        if let InvitePayload::Server(inner) = &mut payload {
            inner.url = Some("http://mesh.mycorp.com".into());
        }
        assert_eq!(
            payload.validate(),
            Err(InviteError::BadUrl("http://mesh.mycorp.com".into()))
        );
    }

    #[test]
    fn a_bad_relay_url_is_rejected() {
        let mut payload = server_payload();
        if let InvitePayload::Server(inner) = &mut payload {
            inner.relay = Some("ftp://relay.mycorp.com".into());
        }
        assert_eq!(
            payload.validate(),
            Err(InviteError::BadRelayUrl("ftp://relay.mycorp.com".into()))
        );
    }

    #[test]
    fn an_invalid_service_name_is_rejected() {
        let mut payload = service_payload();
        if let InvitePayload::Service(inner) = &mut payload {
            inner.svc = "Not Valid".into();
        }
        assert_eq!(
            payload.validate(),
            Err(InviteError::BadService("Not Valid".into()))
        );
    }

    #[test]
    fn a_non_loopback_bind_is_rejected() {
        for bind in ["0.0.0.0:8080", "192.168.1.5:8080", "example.com:443"] {
            let mut payload = service_payload();
            if let InvitePayload::Service(inner) = &mut payload {
                inner.bind = Some(bind.into());
            }
            assert_eq!(
                payload.validate(),
                Err(InviteError::BadBind(bind.into())),
                "refuses to suggest {bind}"
            );
        }
    }

    #[test]
    fn the_two_group_credential_shapes_are_exclusive_and_mandatory() {
        let mut both = service_payload();
        if let InvitePayload::Service(inner) = &mut both {
            inner.grp = Some("legacy-group-token".into());
        }
        assert_eq!(
            both.validate(),
            Err(InviteError::ConflictingGroupCredential)
        );

        let mut neither = service_payload();
        if let InvitePayload::Service(inner) = &mut neither {
            inner.group = None;
            inner.password = None;
        }
        assert_eq!(neither.validate(), Err(InviteError::MissingGroupCredential));

        let mut no_password = service_payload();
        if let InvitePayload::Service(inner) = &mut no_password {
            inner.password = None;
        }
        assert_eq!(
            no_password.validate(),
            Err(InviteError::EmptyField("password"))
        );

        // The derived form does not need `sec`: the group `data_key` applies.
        let mut derived_without_sec = service_payload();
        if let InvitePayload::Service(inner) = &mut derived_without_sec {
            inner.sec = None;
        }
        derived_without_sec.validate().expect("data_key fallback");
    }

    #[test]
    fn a_legacy_group_token_still_needs_a_service_secret() {
        let mut payload = legacy_service();
        if let InvitePayload::Service(inner) = &mut payload {
            inner.sec = None;
        }
        assert_eq!(payload.validate(), Err(InviteError::MissingServiceSecret));

        let mut reserved = legacy_service();
        if let InvitePayload::Service(inner) = &mut reserved {
            inner.grp = Some(format!("{}abc", crate::group::SCOPE_KEY_PREFIX));
        }
        assert!(matches!(reserved.validate(), Err(InviteError::BadGroup(_))));
    }

    #[test]
    fn an_invalid_group_name_or_password_is_rejected() {
        let mut payload = group_payload();
        if let InvitePayload::Group(inner) = &mut payload {
            inner.group = "home\u{7}".into();
        }
        assert!(matches!(payload.validate(), Err(InviteError::BadGroup(_))));

        let mut payload = group_payload();
        if let InvitePayload::Group(inner) = &mut payload {
            inner.group = String::new();
        }
        assert!(matches!(payload.validate(), Err(InviteError::BadGroup(_))));

        let mut payload = group_payload();
        if let InvitePayload::Group(inner) = &mut payload {
            inner.password = String::new();
        }
        assert!(matches!(payload.validate(), Err(InviteError::BadGroup(_))));
    }

    #[test]
    fn rejects_an_oversized_payload() {
        let payload = InvitePayload::Group(GroupInvite {
            v: INVITE_SCHEMA_VERSION,
            srv: server_hex(),
            url: None,
            addrs: Vec::new(),
            relay: None,
            group: "home".into(),
            password: "pw".into(),
            label: Some("x".repeat(2 * MAX_PAYLOAD_BYTES)),
        });
        assert!(matches!(
            encode(&payload),
            Err(InviteError::TooLarge { .. })
        ));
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
    fn accessors_expose_what_an_importer_needs() {
        let payload = group_payload();
        assert_eq!(payload.server_node_id(), server_hex());
        assert_eq!(payload.url(), Some("https://mesh.mycorp.com"));
        assert_eq!(payload.group(), Some("home"));
        assert_eq!(payload.password(), Some("my-group-password"));
        assert_eq!(payload.service(), None);

        let service = service_payload();
        assert_eq!(service.service(), Some("nas-web"));
        assert_eq!(service.relay(), None);
        assert_eq!(service.addrs().len(), 0);
    }

    #[test]
    fn direct_service_carries_kind_and_dial_hints() {
        let payload = direct_service_payload();
        assert_eq!(payload.service_kind(), Some("ssh"));
        assert_eq!(
            payload.provider_addrs(),
            &["203.0.113.9:4433".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(payload.provider_relay(), Some("https://relay.example.com"));
        let encoded = encode(&payload).expect("encode");
        let decoded = decode_invite(&encoded).expect("decode");
        assert_eq!(decoded, payload);
        assert_eq!(decoded.service_kind(), Some("ssh"));
        assert_eq!(decoded.provider_addrs().len(), 1);
        assert_eq!(decoded.provider_relay(), Some("https://relay.example.com"));
    }

    #[test]
    fn an_old_service_code_without_the_new_fields_still_decodes() {
        // Byte-for-byte a code emitted before `kind` / `addrs` / `relay`.
        let json = serde_json::json!({
            "kind": "service",
            "v": INVITE_SCHEMA_VERSION,
            "srv": server_hex(),
            "group": "home",
            "password": "my-group-password",
            "svc": "nas-web",
            "sec": "per-service-secret",
            "bind": "127.0.0.1:8080",
            "label": "MacBook NAS",
        });
        let encoded = format!(
            "{INVITE_PREFIX_V2}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json).unwrap())
        );
        let decoded = decode_invite(&encoded).expect("old code decodes");
        assert_eq!(decoded.service_kind(), None);
        assert!(decoded.provider_addrs().is_empty());
        assert_eq!(decoded.provider_relay(), None);
        assert_eq!(decoded.service(), Some("nas-web"));
    }

    #[test]
    fn service_kind_is_limited_to_the_three_advisory_kinds() {
        let mut payload = service_payload();
        if let InvitePayload::Service(inner) = &mut payload {
            inner.kind = Some("udp".into());
        }
        assert_eq!(
            payload.validate(),
            Err(InviteError::BadServiceKind("udp".into()))
        );
        for kind in ["tcp", "ssh", "static"] {
            let mut payload = service_payload();
            if let InvitePayload::Service(inner) = &mut payload {
                inner.kind = Some(kind.into());
            }
            payload.validate().expect("one of the three kinds is fine");
        }
    }

    #[test]
    fn provider_hints_require_a_direct_service_invite() {
        let mut with_addrs = service_payload();
        if let InvitePayload::Service(inner) = &mut with_addrs {
            inner.addrs = vec!["203.0.113.9:4433".parse().unwrap()];
        }
        assert_eq!(
            with_addrs.validate(),
            Err(InviteError::ServiceHintsRequireDirect)
        );

        let mut with_relay = service_payload();
        if let InvitePayload::Service(inner) = &mut with_relay {
            inner.relay = Some("https://relay.example.com".into());
        }
        assert_eq!(
            with_relay.validate(),
            Err(InviteError::ServiceHintsRequireDirect)
        );

        direct_service_payload()
            .validate()
            .expect("direct invites may carry hints");
    }

    #[test]
    fn a_direct_service_bad_relay_url_is_rejected() {
        let mut payload = direct_service_payload();
        if let InvitePayload::Service(inner) = &mut payload {
            inner.relay = Some("ftp://relay.example.com".into());
        }
        assert_eq!(
            payload.validate(),
            Err(InviteError::BadRelayUrl("ftp://relay.example.com".into()))
        );
    }

    #[test]
    fn invite_debug_never_prints_a_password_or_shared_secret() {
        let group = format!("{:?}", group_payload());
        assert!(group.contains("<redacted>"), "{group}");
        assert!(!group.contains("my-group-password"), "{group}");

        let mut service = service_payload();
        if let InvitePayload::Service(inner) = &mut service {
            inner.grp = Some("legacy-group-token".into());
        }
        let rendered = format!("{service:?}");
        for secret in [
            "my-group-password",
            "optional-per-service-secret",
            "legacy-group-token",
        ] {
            assert!(
                !rendered.contains(secret),
                "Debug leaked {secret:?}: {rendered}"
            );
        }
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }
}
