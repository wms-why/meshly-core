//! Wire protocol frames and HMAC-based authentication.
//!
//! Two channels exist:
//!
//! 1. **Control plane** (`meshly-core/control`, Client → Server): registration,
//!    subscription, heartbeat. Frames here carry identifiers and metadata.
//!
//! 2. **Data plane** (`meshly-core/<svc>` direct or `meshly-core/data` relayed): per-stream
//!    authentication followed by a raw byte pipe. Only the first stream on a
//!    connection needs to prove possession of the shared secret; subsequent
//!    streams on the same connection are considered authenticated by
//!    association.
//!
//! ## Frame format
//!
//! All framed messages use: `[tag: u8][len: u16 LE][payload: len bytes]`.
//!
//! Tags in `0x01..=0x0F` are used by the data plane authentication handshake.
//! Tags in `0x10..=0x1F` are used by the control plane.

use std::io;

use bytes::{BufMut, BytesMut};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

// ---------------------------------------------------------------------------
// Tag constants
// ---------------------------------------------------------------------------

/// Data-plane tag: client hello to trigger provider's `accept_bi`.
pub const DATA_AUTH_HELLO: u8 = 0x06;
/// Data-plane tag: server-issued nonce.
pub const DATA_AUTH_NONCE: u8 = 0x01;
/// Data-plane tag: client-issued HMAC proof.
pub const DATA_AUTH_PROOF: u8 = 0x02;
/// Data-plane tag: authentication accepted.
pub const DATA_AUTH_OK: u8 = 0x03;
/// Data-plane tag: authentication rejected.
pub const DATA_AUTH_ERR: u8 = 0x04;

/// Data-plane tag: open a relayed tunnel with target metadata.
pub const DATA_OPEN: u8 = 0x05;

/// Data-plane tag: a **relayed peer** announces itself to a provider.
///
/// Sent by the server as the first frame on a bi-stream it opens toward a
/// provider that has published a public HTTP endpoint. It replaces
/// `AuthHello` for that path, so the provider's `accept_bi()` completes and
/// the provider knows to check `Connection::remote_id()` against its
/// configured `server_node_id` instead of running the HMAC handshake.
pub const DATA_AUTH_RELAY: u8 = 0x07;

/// Control-plane tag: client hello with group token.
pub const CONTROL_HELLO: u8 = 0x10;
/// Control-plane tag: server hello-ok with session id.
pub const CONTROL_HELLO_OK: u8 = 0x11;
/// Control-plane tag: register a service.
pub const CONTROL_REGISTER: u8 = 0x12;
/// Control-plane tag: registration accepted.
pub const CONTROL_REGISTER_OK: u8 = 0x13;
/// Control-plane tag: subscribe to a remote service.
pub const CONTROL_SUBSCRIBE: u8 = 0x14;
/// Control-plane tag: subscription resolved.
pub const CONTROL_SUBSCRIBE_OK: u8 = 0x15;
/// Control-plane tag: heartbeat (both directions).
pub const CONTROL_HEARTBEAT: u8 = 0x16;
/// Control-plane tag: publish one registered service at a public uuid.
pub const CONTROL_PUBLISH: u8 = 0x17;
/// Control-plane tag: publish accepted, carries the public URL.
pub const CONTROL_PUBLISH_OK: u8 = 0x18;
/// Control-plane tag: revoke one published service.
pub const CONTROL_UNPUBLISH: u8 = 0x19;
/// Control-plane tag: revoke accepted.
pub const CONTROL_UNPUBLISH_OK: u8 = 0x1A;
/// Control-plane tag: ask the server for this group's online peers and
/// their registered services (`Discover {}`).
pub const CONTROL_DISCOVER: u8 = 0x1B;
/// Control-plane tag: the group snapshot answering a `Discover`.
pub const CONTROL_DISCOVER_OK: u8 = 0x1C;
/// Control-plane tag: error.
pub const CONTROL_ERROR: u8 = 0x1F;
/// Control-plane tag: initiator → server remote exposure-config edit.
pub const CONTROL_CONFIG_EDIT: u8 = 0x20;
/// Control-plane tag: server → target forwarded edit request.
pub const CONTROL_CONFIG_EDIT_REQUEST: u8 = 0x21;
/// Control-plane tag: target → server edit response.
pub const CONTROL_CONFIG_EDIT_RESPONSE: u8 = 0x22;
/// Control-plane tag: server → initiator edit result.
pub const CONTROL_CONFIG_EDIT_RESULT: u8 = 0x23;
/// Control-plane tag: target → server editable/revision advertisement.
pub const CONTROL_CONFIG_EDIT_STATE: u8 = 0x24;

// ---------------------------------------------------------------------------
// Auth outcome codes
// ---------------------------------------------------------------------------

/// Authentication accepted.
pub const AUTH_ERR_OK: u8 = 0;
/// Generic bad HMAC proof.
pub const AUTH_ERR_BAD_PROOF: u8 = 1;
/// Nonce missing or already consumed.
pub const AUTH_ERR_NO_NONCE: u8 = 2;
/// Provider timed out waiting for the proof.
pub const AUTH_ERR_TIMEOUT: u8 = 3;
/// Provider is shutting down.
pub const AUTH_ERR_SHUTDOWN: u8 = 4;
/// Service name in the proof does not match the bound ALPN.
pub const AUTH_ERR_WRONG_SERVICE: u8 = 5;
/// A relayed peer tried to use `AuthRelay` on a service that is not
/// public, or from a NodeID that is not the configured server.
pub const AUTH_ERR_RELAY_DENIED: u8 = 6;
/// The caller must authenticate before this capability is available
/// (used when a managed mesh requires entitlement auth).
pub const AUTH_ERR_AUTH_REQUIRED: u8 = 7;
/// The server's policy does not grant the capability this tunnel needs.
pub const AUTH_ERR_CAPABILITY_DENIED: u8 = 8;
/// A policy quota would be exceeded by this tunnel.
pub const AUTH_ERR_QUOTA_EXCEEDED: u8 = 9;

// ---------------------------------------------------------------------------
// Control-plane error codes (`ControlError::code`)
// ---------------------------------------------------------------------------

/// The presented scope key is not a known or allowed group.
pub const CONTROL_ERR_UNKNOWN_GROUP: u16 = 1;
/// A `Hello` was already processed on this session.
pub const CONTROL_ERR_HELLO_ALREADY_RECEIVED: u16 = 2;
/// `Register` failed (bad service name).
pub const CONTROL_ERR_REGISTER_FAILED: u16 = 3;
/// `Publish` / `Unpublish` failed.
pub const CONTROL_ERR_PUBLISH_FAILED: u16 = 4;
/// `Unpublish` failed.
pub const CONTROL_ERR_UNPUBLISH_FAILED: u16 = 5;
/// The presented credentials (a node or token) were revoked. The server
/// refuses the `Hello`/relay while the revocation is active. The constant name
/// is kept for wire compatibility.
pub const CONTROL_ERR_SCOPE_REVOKED: u16 = 9;
/// An ad-hoc group could not be created: `[groups].allow_adhoc` is off, or
/// `[groups].max_adhoc_groups` was reached, or the presented key is not a
/// derived scope key. Distinct from [`CONTROL_ERR_UNKNOWN_GROUP`] so a client
/// can tell "wrong credentials" from "this server will not create groups".
pub const CONTROL_ERR_ADHOC_DISABLED: u16 = 10;
/// The caller must authenticate before this operation is available
/// (used when a managed mesh requires entitlement auth).
pub const CONTROL_ERR_AUTH_REQUIRED: u16 = 6;
/// The server's policy does not grant the capability this frame needs.
pub const CONTROL_ERR_CAPABILITY_DENIED: u16 = 7;
/// A policy quota (sessions, published endpoints, ...) is exhausted.
pub const CONTROL_ERR_QUOTA_EXCEEDED: u16 = 8;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors raised while reading or writing frames.
#[derive(Debug, Error)]
pub enum FrameError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("unexpected EOF reading frame header")]
    ShortHeader,
    #[error("unexpected EOF reading frame payload (wanted {0} bytes, got {1})")]
    ShortPayload(usize, usize),
    #[error("frame length {0} exceeds maximum {1}")]
    TooLong(usize, usize),
    #[error("frame payload has {0} trailing bytes")]
    TrailingBytes(usize),
    #[error("unknown frame tag: {0}")]
    UnknownTag(u8),
    #[error("invalid UTF-8 in frame: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("authentication failed: code={0}, reason={1}")]
    AuthFailed(u8, String),
}

/// Maximum single-frame payload size: 32 KiB. Plenty for our metadata;
/// data plane traffic after auth is raw bytes (no frames).
pub const MAX_FRAME_PAYLOAD: usize = 32 * 1024;

// ---------------------------------------------------------------------------
// Frame structs
// ---------------------------------------------------------------------------

/// AuthNonce (data plane): server → client. 32 random bytes.
#[derive(Debug, Clone)]
pub struct AuthNonce {
    pub nonce: [u8; 32],
}

/// AuthProof (data plane): client → server. 32-byte HMAC-SHA256.
#[derive(Debug, Clone)]
pub struct AuthProof {
    pub mac: [u8; 32],
}

/// AuthOk (data plane): server → client. No payload.
#[derive(Debug, Clone, Copy)]
pub struct AuthOk;

/// AuthErr (data plane): server → client. 1-byte code + UTF-8 reason.
#[derive(Debug, Clone)]
pub struct AuthErr {
    pub code: u8,
    pub reason: String,
}

/// Publish (control plane): client → server. Publishes one already-registered
/// service under a globally unique public uuid.
#[derive(Clone, Serialize, Deserialize)]
pub struct Publish {
    pub service: String,
    pub uuid: String,
}

impl std::fmt::Debug for Publish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Publish")
            .field("service", &self.service)
            .field("uuid", &crate::uuid::redact_public_uuid(&self.uuid))
            .finish()
    }
}

/// PublishOk (control plane): server → client. The `url` is authoritative —
/// the server owns the base domain, so the client never has to derive it.
#[derive(Clone, Serialize, Deserialize)]
pub struct PublishOk {
    pub service: String,
    pub uuid: String,
    pub url: String,
}

impl std::fmt::Debug for PublishOk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishOk")
            .field("service", &self.service)
            .field("uuid", &crate::uuid::redact_public_uuid(&self.uuid))
            .field(
                "url",
                &crate::uuid::redact_public_uuid_in_url(&self.url, &self.uuid),
            )
            .finish()
    }
}

/// Unpublish (control plane): client → server. Withdraws one public endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Unpublish {
    pub service: String,
}

/// UnpublishOk (control plane): server → client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpublishOk {
    pub service: String,
}

/// Hello (control plane): client → server.
///
/// `group_token` carries a derived `scope_key` (`"g1:<64 hex>"`) from a
/// group-aware client, or the legacy operator-chosen token from an old one.
/// The server indexes both in the same hash map, and the `g1:` prefix keeps
/// the namespaces apart. A valid `auth_token` places the session in the
/// automatic account group derived from its verified `sub` (`u1:` namespace),
/// ignoring this field; `u1:` values are reserved and always rejected here.
///
/// `node_label` is an optional human-readable node name (usually the
/// hostname) shown in `Discover` results. Old servers ignore it, and an old
/// client simply omits it.
///
/// `capabilities` is the provider-role feature list (`multi-stream`, and
/// anything later). It is optional and additive: an old server ignores the
/// field (there is no `deny_unknown_fields`), a legacy client omits it, and
/// the empty list is never serialized, so the bytes of a legacy `Hello` are
/// unchanged.
#[derive(Clone, Serialize, Deserialize)]
pub struct Hello {
    pub group_token: String,
    pub client_info: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_label: Option<String>,
    /// Optional managed-auth entitlement token. Never logged (`Debug` below).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    /// Optional provider capabilities; see [`CAPABILITY_MULTI_STREAM`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

/// Manual `Debug` so an entitlement token can never leak into a log line.
impl std::fmt::Debug for Hello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hello")
            .field(
                "group_token",
                &crate::group::redact_scope_key(&self.group_token),
            )
            .field("client_info", &self.client_info)
            .field("node_label", &self.node_label)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

/// HelloOk (control plane): server → client.
///
/// `capabilities` is how the server advertises optional features. A client
/// only sends `Discover` when `"discover"` is present, so talking to an old
/// server degrades to plain `Register` / `Subscribe` instead of tripping an
/// `UnknownTag` disconnect.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloOk {
    pub session_id: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// Managed auth: whether the server accepted the optional entitlement
    /// token. `None`
    /// means an older server that never evaluated one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
}

/// The `HelloOk.capabilities` entry that enables group discovery.
pub const CAPABILITY_DISCOVER: &str = "discover";

/// The `Hello.capabilities` entry a provider advertises when its handlers
/// accept many data streams on one QUIC connection. Without it the server
/// dials a fresh connection per relayed stream, which is what every legacy
/// provider expects.
pub const CAPABILITY_MULTI_STREAM: &str = "multi-stream";

pub use crate::config_edit::{
    CAPABILITY_CONFIG_EDIT, ConfigEdit, ConfigEditError, ConfigEditErrorKind, ConfigEditRequest,
    ConfigEditResponse, ConfigEditResult, ConfigEditState,
};

/// Register (control plane): client → server.
///
/// `kind` (`"tcp"` / `"static"` / `"ssh"`) and `requires_service_secret` are
/// advisory metadata surfaced in `Discover` results. Both are optional so an
/// old client's `{"service": "ssh"}` still deserializes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Register {
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default)]
    pub requires_service_secret: bool,
}

/// One online peer in a `DiscoverOk` snapshot.
///
/// Never contains a `public_uuid`, a password, or any other group's data:
/// it only names NodeIDs that currently hold a control session in the
/// caller's own group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Canonical 64-char lowercase hex NodeID.
    pub node_id: String,
    /// `Hello.node_label`, falling back to `Hello.client_info`.
    pub label: String,
    #[serde(default)]
    pub services: Vec<PeerServiceInfo>,
    /// True only for an eligible authenticated account-group target that
    /// advertised `config-edit` and reported `editable: true`. Omitted when
    /// false so old/uneditable peer bytes stay unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub config_editable: bool,
    /// Target's last reported exposure revision; present only when
    /// `config_editable` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<u64>,
}

/// One service registered by a peer, as reported by `DiscoverOk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerServiceInfo {
    pub name: String,
    /// `"tcp"` | `"static"` | `"ssh"`. Defaults to `"tcp"` for old clients
    /// that registered without a kind.
    pub kind: String,
    /// True when the service has its own `shared_secret`; false means a
    /// same-group peer can connect with the group's `data_key`.
    pub requires_service_secret: bool,
}

/// Discover (control plane): client → server. Empty payload; the group is
/// implied by the session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Discover {}

/// DiscoverOk (control plane): server → client.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoverOk {
    #[serde(default)]
    pub peers: Vec<PeerInfo>,
}

/// RegisterOk (control plane): server → client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterOk {
    pub service: String,
}

/// Subscribe (control plane): client → server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscribe {
    pub service: String,
}

/// SubscribeOk (control plane): server → client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscribeOk {
    pub service: String,
    pub provider_node_id: Option<String>,
    pub relay_required: bool,
}

/// Tagged enum of all frames that can be exchanged.
///
/// Reading from the wire produces a `Frame`; writing a `Frame` serializes
/// it back to the wire.
#[derive(Debug, Clone)]
pub enum Frame {
    /// AuthHello (data plane): client → server, sent immediately after
    /// `open_bi()` to unblock the peer side's `accept_bi()`.
    ///
    /// Quinn's bi-stream handshake only progresses once the caller of
    /// `open_bi()` writes to its `SendStream`; the peer cannot observe
    /// `accept_bi()` returning until that first write lands. The
    /// server-side handshake begins with reading this frame, so the
    /// consumer MUST send `AuthHello` as the very first frame on a
    /// fresh bi-stream before reading anything.
    ///
    /// Carries no payload — it exists solely to push bytes onto the
    /// stream so `accept_bi()` can complete.
    AuthHello,
    AuthNonce(AuthNonce),
    AuthProof(AuthProof),
    AuthOk(AuthOk),
    AuthErr(AuthErr),

    /// AuthRelay (data plane): server → provider, first frame on a relayed
    /// public-HTTP stream. Empty payload; see [`DATA_AUTH_RELAY`].
    AuthRelay,

    /// Data-plane open: targets a remote service when traversing the relay.
    /// The proof is computed over (service_name || nonce) where the nonce is
    /// generated by the relay server upon receiving this frame.
    ///
    /// `consumer_node_id` is the consumer's **own** EndpointID. The
    /// server already knows the peer from `Connection::remote_id()`, but
    /// carrying it in the frame lets the server cross-check identity and
    /// — more importantly — look the consumer up in its per-NodeID
    /// rate-override table. A mismatch is a protocol error.
    DataOpen {
        target_service: String,
        target_provider: String,
        consumer_node_id: String,
        proof: [u8; 32],
    },

    Hello(Hello),
    HelloOk(HelloOk),
    Register(Register),
    RegisterOk(RegisterOk),
    Subscribe(Subscribe),
    SubscribeOk(SubscribeOk),
    Heartbeat,
    ControlError {
        code: u16,
        reason: String,
    },
    /// Publish (control plane): ask the server to expose one registered
    /// service at a public uuid.
    Publish(Publish),
    /// PublishOk: the server accepted and returns the authoritative URL.
    PublishOk(PublishOk),
    /// Unpublish: withdraw one public endpoint (best effort on shutdown).
    Unpublish(Unpublish),
    /// UnpublishOk: the public endpoint is gone.
    UnpublishOk(UnpublishOk),
    /// Discover (control plane): request this group's online peers.
    Discover(Discover),
    /// DiscoverOk (control plane): the group snapshot.
    DiscoverOk(DiscoverOk),
    /// ConfigEdit (control plane): initiator → server.
    ConfigEdit(ConfigEdit),
    /// ConfigEditRequest (control plane): server → target.
    ConfigEditRequest(ConfigEditRequest),
    /// ConfigEditResponse (control plane): target → server.
    ConfigEditResponse(ConfigEditResponse),
    /// ConfigEditResult (control plane): server → initiator.
    ConfigEditResult(ConfigEditResult),
    /// ConfigEditState (control plane): target → server.
    ConfigEditState(ConfigEditState),
}

impl Frame {
    /// Returns the tag byte for this frame.
    pub fn tag(&self) -> u8 {
        match self {
            Frame::AuthHello => DATA_AUTH_HELLO,
            Frame::AuthNonce(_) => DATA_AUTH_NONCE,
            Frame::AuthProof(_) => DATA_AUTH_PROOF,
            Frame::AuthOk(_) => DATA_AUTH_OK,
            Frame::AuthErr(_) => DATA_AUTH_ERR,
            Frame::AuthRelay => DATA_AUTH_RELAY,
            Frame::DataOpen { .. } => DATA_OPEN,
            Frame::Hello(_) => CONTROL_HELLO,
            Frame::HelloOk(_) => CONTROL_HELLO_OK,
            Frame::Register(_) => CONTROL_REGISTER,
            Frame::RegisterOk(_) => CONTROL_REGISTER_OK,
            Frame::Subscribe(_) => CONTROL_SUBSCRIBE,
            Frame::SubscribeOk(_) => CONTROL_SUBSCRIBE_OK,
            Frame::Heartbeat => CONTROL_HEARTBEAT,
            Frame::ControlError { .. } => CONTROL_ERROR,
            Frame::Publish(_) => CONTROL_PUBLISH,
            Frame::PublishOk(_) => CONTROL_PUBLISH_OK,
            Frame::Unpublish(_) => CONTROL_UNPUBLISH,
            Frame::UnpublishOk(_) => CONTROL_UNPUBLISH_OK,
            Frame::Discover(_) => CONTROL_DISCOVER,
            Frame::DiscoverOk(_) => CONTROL_DISCOVER_OK,
            Frame::ConfigEdit(_) => CONTROL_CONFIG_EDIT,
            Frame::ConfigEditRequest(_) => CONTROL_CONFIG_EDIT_REQUEST,
            Frame::ConfigEditResponse(_) => CONTROL_CONFIG_EDIT_RESPONSE,
            Frame::ConfigEditResult(_) => CONTROL_CONFIG_EDIT_RESULT,
            Frame::ConfigEditState(_) => CONTROL_CONFIG_EDIT_STATE,
        }
    }

    /// Serialize this frame's payload (no tag/length prefix).
    pub fn encode_payload(&self) -> Result<Vec<u8>, FrameError> {
        let mut out = BytesMut::new();
        match self {
            Frame::AuthHello => {}
            Frame::AuthRelay => {}
            Frame::AuthNonce(a) => out.put_slice(&a.nonce),
            Frame::AuthProof(p) => out.put_slice(&p.mac),
            Frame::AuthOk(_) => {}
            Frame::AuthErr(e) => {
                out.put_u8(e.code);
                out.put_slice(e.reason.as_bytes());
            }
            Frame::DataOpen {
                target_service,
                target_provider,
                consumer_node_id,
                proof,
            } => {
                let svc = target_service.as_bytes();
                if svc.len() > u16::MAX as usize {
                    return Err(FrameError::TooLong(svc.len(), u16::MAX as usize));
                }
                out.put_u16_le(svc.len() as u16);
                out.put_slice(svc);
                let provider = target_provider.as_bytes();
                if provider.len() > u16::MAX as usize {
                    return Err(FrameError::TooLong(provider.len(), u16::MAX as usize));
                }
                out.put_u16_le(provider.len() as u16);
                out.put_slice(provider);
                let consumer = consumer_node_id.as_bytes();
                if consumer.len() > u16::MAX as usize {
                    return Err(FrameError::TooLong(consumer.len(), u16::MAX as usize));
                }
                out.put_u16_le(consumer.len() as u16);
                out.put_slice(consumer);
                out.put_slice(proof);
            }
            Frame::Hello(h) => write_json(h, &mut out)?,
            Frame::HelloOk(h) => write_json(h, &mut out)?,
            Frame::Register(r) => write_json(r, &mut out)?,
            Frame::RegisterOk(r) => write_json(r, &mut out)?,
            Frame::Subscribe(s) => write_json(s, &mut out)?,
            Frame::SubscribeOk(s) => write_json(s, &mut out)?,
            Frame::Heartbeat => {}
            Frame::ControlError { code, reason } => {
                out.put_u16_le(*code);
                out.put_slice(reason.as_bytes());
            }
            Frame::Publish(p) => write_json(p, &mut out)?,
            Frame::PublishOk(p) => write_json(p, &mut out)?,
            Frame::Unpublish(u) => write_json(u, &mut out)?,
            Frame::UnpublishOk(u) => write_json(u, &mut out)?,
            Frame::Discover(d) => write_json(d, &mut out)?,
            Frame::DiscoverOk(d) => write_json(d, &mut out)?,
            Frame::ConfigEdit(e) => write_json(e, &mut out)?,
            Frame::ConfigEditRequest(e) => write_json(e, &mut out)?,
            Frame::ConfigEditResponse(e) => write_json(e, &mut out)?,
            Frame::ConfigEditResult(e) => write_json(e, &mut out)?,
            Frame::ConfigEditState(e) => write_json(e, &mut out)?,
        }
        if out.len() > MAX_FRAME_PAYLOAD {
            return Err(FrameError::TooLong(out.len(), MAX_FRAME_PAYLOAD));
        }
        Ok(out.to_vec())
    }

    /// Parse a frame from tag + payload bytes.
    ///
    /// Every length field is consumed through [`PayloadCursor`], which uses
    /// checked arithmetic and bounds before slicing. A truncated payload or a
    /// payload with extra trailing bytes returns a [`FrameError`] instead of
    /// panicking or silently ignoring garbage.
    pub fn decode(tag: u8, payload: &[u8]) -> Result<Frame, FrameError> {
        let frame = match tag {
            DATA_AUTH_HELLO => {
                ensure_empty(payload)?;
                Frame::AuthHello
            }
            DATA_AUTH_RELAY => {
                ensure_empty(payload)?;
                Frame::AuthRelay
            }
            DATA_AUTH_NONCE => {
                let mut cur = PayloadCursor::new(payload);
                let nonce = cur.read_array::<32>()?;
                cur.finish()?;
                Frame::AuthNonce(AuthNonce { nonce })
            }
            DATA_AUTH_PROOF => {
                let mut cur = PayloadCursor::new(payload);
                let mac = cur.read_array::<32>()?;
                cur.finish()?;
                Frame::AuthProof(AuthProof { mac })
            }
            DATA_AUTH_OK => {
                ensure_empty(payload)?;
                Frame::AuthOk(AuthOk)
            }
            DATA_AUTH_ERR => {
                let mut cur = PayloadCursor::new(payload);
                let code = cur.read_u8()?;
                let reason = String::from_utf8(cur.read_rest().to_vec())?;
                Frame::AuthErr(AuthErr { code, reason })
            }
            DATA_OPEN => {
                let mut cur = PayloadCursor::new(payload);
                // Layout: [svc_len: u16][svc][prov_len: u16][provider]
                //         [cons_len: u16][consumer][proof: 32].
                let target_service = cur.read_u16_len_string()?;
                let target_provider = cur.read_u16_len_string()?;
                let consumer_node_id = cur.read_u16_len_string()?;
                let proof = cur.read_array::<32>()?;
                cur.finish()?;
                Frame::DataOpen {
                    target_service,
                    target_provider,
                    consumer_node_id,
                    proof,
                }
            }
            CONTROL_HELLO => Frame::Hello(read_json(payload)?),
            CONTROL_HELLO_OK => Frame::HelloOk(read_json(payload)?),
            CONTROL_REGISTER => Frame::Register(read_json(payload)?),
            CONTROL_REGISTER_OK => Frame::RegisterOk(read_json(payload)?),
            CONTROL_SUBSCRIBE => Frame::Subscribe(read_json(payload)?),
            CONTROL_SUBSCRIBE_OK => Frame::SubscribeOk(read_json(payload)?),
            CONTROL_HEARTBEAT => {
                ensure_empty(payload)?;
                Frame::Heartbeat
            }
            CONTROL_PUBLISH => Frame::Publish(read_json(payload)?),
            CONTROL_PUBLISH_OK => Frame::PublishOk(read_json(payload)?),
            CONTROL_UNPUBLISH => Frame::Unpublish(read_json(payload)?),
            CONTROL_UNPUBLISH_OK => Frame::UnpublishOk(read_json(payload)?),
            CONTROL_DISCOVER => Frame::Discover(read_json(payload)?),
            CONTROL_DISCOVER_OK => Frame::DiscoverOk(read_json(payload)?),
            CONTROL_CONFIG_EDIT => Frame::ConfigEdit(read_json(payload)?),
            CONTROL_CONFIG_EDIT_REQUEST => Frame::ConfigEditRequest(read_json(payload)?),
            CONTROL_CONFIG_EDIT_RESPONSE => Frame::ConfigEditResponse(read_json(payload)?),
            CONTROL_CONFIG_EDIT_RESULT => Frame::ConfigEditResult(read_json(payload)?),
            CONTROL_CONFIG_EDIT_STATE => Frame::ConfigEditState(read_json(payload)?),
            CONTROL_ERROR => {
                let mut cur = PayloadCursor::new(payload);
                let code = cur.read_u16_le()?;
                let reason = String::from_utf8(cur.read_rest().to_vec())?;
                Frame::ControlError { code, reason }
            }
            other => return Err(FrameError::UnknownTag(other)),
        };
        Ok(frame)
    }

    /// Write a frame (tag + length + payload) to an async writer.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> Result<(), FrameError> {
        let payload = self.encode_payload()?;
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(FrameError::TooLong(payload.len(), MAX_FRAME_PAYLOAD));
        }
        let mut head = [0u8; 3];
        head[0] = self.tag();
        head[1] = (payload.len() & 0xff) as u8;
        head[2] = ((payload.len() >> 8) & 0xff) as u8;
        w.write_all(&head).await?;
        if !payload.is_empty() {
            w.write_all(&payload).await?;
        }
        Ok(())
    }

    /// Read a frame (tag + length + payload) from an async reader.
    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Frame, FrameError> {
        let mut head = [0u8; 3];
        match r.read_exact(&mut head).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(FrameError::ShortHeader);
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
        let tag = head[0];
        let len = u16::from_le_bytes([head[1], head[2]]) as usize;
        if len > MAX_FRAME_PAYLOAD {
            return Err(FrameError::TooLong(len, MAX_FRAME_PAYLOAD));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            match r.read_exact(&mut payload).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(FrameError::ShortPayload(len, 0));
                }
                Err(e) => return Err(FrameError::Io(e)),
            }
        }
        Self::decode(tag, &payload)
    }
}

// ---------------------------------------------------------------------------
// HMAC proof
// ---------------------------------------------------------------------------

/// Compute `HMAC_SHA256(shared_secret, service_name || nonce)`.
///
/// The shared_secret is the raw byte string configured by the user
/// (typically a UTF-8 passphrase). `service_name` is the ALPN suffix
/// (e.g. `"ssh"`), included so that a proof for one service cannot be
/// replayed against another.
pub fn compute_proof(shared_secret: &[u8], service_name: &str, nonce: &[u8; 32]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(shared_secret).expect("HMAC accepts any key length");
    mac.update(service_name.as_bytes());
    mac.update(nonce);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Verify an HMAC proof in constant time. Returns true if the proof
/// matches the expected value for the given (secret, service, nonce).
pub fn verify_proof(
    shared_secret: &[u8],
    service_name: &str,
    nonce: &[u8; 32],
    proof: &[u8; 32],
) -> bool {
    let expected = compute_proof(shared_secret, service_name, nonce);
    bool::from(expected.ct_eq(proof))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn write_json<T: Serialize>(v: &T, out: &mut BytesMut) -> Result<(), FrameError> {
    let bytes = serde_json::to_vec(v).map_err(|e| {
        FrameError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("json encode: {e}"),
        ))
    })?;
    if bytes.len() > u16::MAX as usize {
        return Err(FrameError::TooLong(bytes.len(), u16::MAX as usize));
    }
    out.put_slice(&bytes);
    Ok(())
}

fn read_json<'a, T: Deserialize<'a>>(cur: &'a [u8]) -> Result<T, FrameError> {
    serde_json::from_slice(cur).map_err(|e| {
        FrameError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("json decode: {e}"),
        ))
    })
}

fn ensure_empty(payload: &[u8]) -> Result<(), FrameError> {
    if payload.is_empty() {
        Ok(())
    } else {
        Err(FrameError::TrailingBytes(payload.len()))
    }
}

/// Bounds-checked read cursor over an untrusted frame payload.
struct PayloadCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PayloadCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], FrameError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(FrameError::TooLong(len, self.remaining()))?;
        if end > self.buf.len() {
            return Err(FrameError::ShortPayload(end, self.buf.len()));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, FrameError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16_le(&mut self) -> Result<u16, FrameError> {
        let slice = self.read_exact(2)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        let slice = self.read_exact(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u16_len_string(&mut self) -> Result<String, FrameError> {
        let len = self.read_u16_le()? as usize;
        let bytes = self.read_exact(len)?;
        Ok(String::from_utf8(bytes.to_vec())?)
    }

    fn read_rest(&mut self) -> &'a [u8] {
        let rest = &self.buf[self.pos..];
        self.pos = self.buf.len();
        rest
    }

    fn finish(self) -> Result<(), FrameError> {
        let left = self.remaining();
        if left == 0 {
            Ok(())
        } else {
            Err(FrameError::TrailingBytes(left))
        }
    }
}

/// Convenience: read a single frame from an in-memory buffer (used in tests).
pub fn decode_from_bytes(buf: &[u8]) -> Result<Frame, FrameError> {
    if buf.len() < 3 {
        return Err(FrameError::ShortHeader);
    }
    let tag = buf[0];
    let len = u16::from_le_bytes([buf[1], buf[2]]) as usize;
    if buf.len() < 3 + len {
        return Err(FrameError::ShortPayload(len, buf.len() - 3));
    }
    Frame::decode(tag, &buf[3..3 + len])
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn hmac_proof_is_deterministic_and_service_bound() {
        let secret = b"correct horse battery staple";
        let nonce = [0xab; 32];
        let a = compute_proof(secret, "ssh", &nonce);
        let b = compute_proof(secret, "ssh", &nonce);
        assert_eq!(a, b);
        let c = compute_proof(secret, "web", &nonce);
        assert_ne!(a, c, "different service should yield different proof");
        assert!(verify_proof(secret, "ssh", &nonce, &a));
        assert!(!verify_proof(secret, "web", &nonce, &a));
    }

    #[test]
    fn proof_rejects_wrong_secret() {
        let nonce = [0u8; 32];
        let good = compute_proof(b"abc", "svc", &nonce);
        assert!(!verify_proof(b"abd", "svc", &nonce, &good));
    }

    #[tokio::test]
    async fn roundtrip_frame_over_async_buf() {
        let (mut a, mut b) = duplex(1024);
        let f = Frame::AuthNonce(AuthNonce { nonce: [7u8; 32] });
        let copy = f.clone();
        let writer = tokio::spawn(async move {
            f.write_to(&mut a).await.unwrap();
        });
        let got = Frame::read_from(&mut b).await.unwrap();
        writer.await.unwrap();
        match got {
            Frame::AuthNonce(n) => assert_eq!(n.nonce, [7u8; 32]),
            other => panic!("unexpected frame: {other:?}"),
        }
        // sanity: original frame matches
        assert_eq!(copy.tag(), DATA_AUTH_NONCE);
    }

    #[test]
    fn hello_debug_redacts_both_secrets() {
        let hello = Hello {
            group_token: "legacy-group-secret-that-must-not-leak".into(),
            client_info: "meshly-core-client/0.1".into(),
            node_label: Some("host-a".into()),
            auth_token: Some("entitlement-token-that-must-not-leak".into()),
            capabilities: vec![CAPABILITY_MULTI_STREAM.to_string()],
        };
        let debug = format!("{hello:?}");
        assert!(!debug.contains("legacy-group-secret-that-must-not-leak"));
        assert!(!debug.contains("entitlement-token-that-must-not-leak"));
        assert!(debug.contains("<redacted>"));
        // Capabilities are operational metadata, safe to log.
        assert!(debug.contains(CAPABILITY_MULTI_STREAM));
    }

    #[test]
    fn legacy_hello_without_capabilities_decodes() {
        // The exact JSON an old client sends. `Hello` has no
        // `deny_unknown_fields`, and a new client omits an empty list, so
        // this is also the encoding a capability-less client produces.
        let legacy = r#"{"group_token":"g1:00","client_info":"client/0.1"}"#;
        let Frame::Hello(hello) = Frame::decode(CONTROL_HELLO, legacy.as_bytes()).unwrap() else {
            panic!("expected a Hello");
        };
        assert!(hello.capabilities.is_empty());
        assert_eq!(hello.node_label, None);
        assert_eq!(hello.auth_token, None);
    }

    #[test]
    fn empty_capabilities_are_not_serialized() {
        // Byte-compatibility: an empty list must vanish so a legacy reader
        // sees exactly the payload it always saw.
        let payload = Frame::Hello(Hello {
            group_token: "t".into(),
            client_info: "c".into(),
            node_label: None,
            auth_token: None,
            capabilities: Vec::new(),
        })
        .encode_payload()
        .unwrap();
        assert!(!String::from_utf8_lossy(&payload).contains("capabilities"));
    }

    #[test]
    fn json_payload_roundtrips() {
        let f = Frame::Hello(Hello {
            group_token: "tkn".into(),
            client_info: "meshly-core-client/0.1".into(),
            node_label: Some("host-a".into()),
            auth_token: None,
            capabilities: Vec::new(),
        });
        let payload = f.encode_payload().unwrap();
        let back = Frame::decode(CONTROL_HELLO, &payload).unwrap();
        match back {
            Frame::Hello(h) => {
                assert_eq!(h.group_token, "tkn");
                assert_eq!(h.client_info, "meshly-core-client/0.1");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[tokio::test]
    async fn rejects_oversize_payload() {
        // Manually craft a frame header that claims the maximum u16 length,
        // which exceeds MAX_FRAME_PAYLOAD (64 KiB). read_from should reject
        // it without consuming any body bytes.
        let len: u16 = u16::MAX;
        let mut buf = vec![DATA_AUTH_NONCE, (len & 0xff) as u8, (len >> 8) as u8];
        buf.extend_from_slice(&[0u8; 8]);
        let err = Frame::read_from(&mut buf.as_slice()).await.unwrap_err();
        assert!(matches!(err, FrameError::TooLong(_, _)));
    }

    // -- HMAC edge cases (Phase 0) ----------------------------------------

    #[test]
    fn hmac_proof_accepts_empty_secret() {
        // HMAC-SHA256 accepts any-length key (zero-padded internally). An
        // empty shared_secret must still produce a stable, verifiable
        // proof, even if it's a poor choice cryptographically.
        let nonce = [0xab; 32];
        let proof = compute_proof(b"", "svc", &nonce);
        assert!(verify_proof(b"", "svc", &nonce, &proof));
        // Empty secret != non-empty secret even with same nonce.
        assert_ne!(proof, compute_proof(b"x", "svc", &nonce));
    }

    #[test]
    fn hmac_proof_accepts_oversized_secret() {
        // HMAC-SHA256 is defined for any key length; a 1024-byte secret
        // (much larger than the SHA-256 block) must still hash correctly
        // and verify against itself.
        let secret = vec![0xa5u8; 1024];
        let nonce = [0x33; 32];
        let proof = compute_proof(&secret, "ssh", &nonce);
        assert!(verify_proof(&secret, "ssh", &nonce, &proof));
        // Different oversized secret must not verify.
        let mut other = secret.clone();
        other[500] ^= 0xff;
        assert!(!verify_proof(&other, "ssh", &nonce, &proof));
    }

    #[test]
    fn hmac_proof_is_service_bound_across_services() {
        // A proof minted for service A must be rejected when presented
        // against service B (cross-service replay attempt).
        let secret = b"shared";
        let nonce = [0x77; 32];
        let proof_for_ssh = compute_proof(secret, "ssh", &nonce);
        // Same secret + nonce + service → accepts.
        assert!(verify_proof(secret, "ssh", &nonce, &proof_for_ssh));
        // Different service under same secret/nonce → rejects.
        assert!(!verify_proof(secret, "web", &nonce, &proof_for_ssh));
        assert!(!verify_proof(secret, "ssH", &nonce, &proof_for_ssh));
    }

    #[test]
    fn hmac_proof_rejects_tampered_nonce() {
        // Verify against the *same* nonce that was used to compute the
        // proof succeeds; flipping even one byte of the nonce on the
        // verify side breaks the HMAC.
        let secret = b"s3cret";
        let original_nonce = [0u8; 32];
        let proof = compute_proof(secret, "svc", &original_nonce);
        let mut tampered_nonce = original_nonce;
        tampered_nonce[7] = 0xff;
        assert!(!verify_proof(secret, "svc", &tampered_nonce, &proof));
    }

    #[test]
    fn hmac_proof_rejects_single_byte_difference() {
        // Constant-time compare sanity: a proof that differs in 1 byte
        // must be rejected — never accepted. Exercise both first and last
        // byte to make sure the compare walks the entire array.
        let secret = b"ss";
        let nonce = [0x42; 32];
        let good = compute_proof(secret, "svc", &nonce);
        assert!(verify_proof(secret, "svc", &nonce, &good));

        let mut flip_first = good;
        flip_first[0] ^= 0x01;
        assert!(!verify_proof(secret, "svc", &nonce, &flip_first));

        let mut flip_last = good;
        flip_last[31] ^= 0x80;
        assert!(!verify_proof(secret, "svc", &nonce, &flip_last));

        // A proof that's all-zeros is never valid for a real secret.
        assert!(!verify_proof(secret, "svc", &nonce, &[0u8; 32]));
    }

    // -- Frame round-trip + error cases (Phase 0) ------------------------

    /// Every Frame variant must survive an encode→write→read→decode cycle.
    #[tokio::test]
    async fn frame_round_trip_all_variants() {
        let cases: Vec<Frame> = vec![
            Frame::AuthHello,
            Frame::AuthNonce(AuthNonce { nonce: [1u8; 32] }),
            Frame::AuthProof(AuthProof { mac: [2u8; 32] }),
            Frame::AuthOk(AuthOk),
            Frame::AuthErr(AuthErr {
                code: AUTH_ERR_BAD_PROOF,
                reason: "bad proof".into(),
            }),
            Frame::AuthRelay,
            Frame::DataOpen {
                target_service: "ssh".into(),
                target_provider: "abcd1234".into(),
                consumer_node_id: "consumer-zbase32-id".into(),
                proof: [3u8; 32],
            },
            Frame::Hello(Hello {
                group_token: "tok".into(),
                client_info: "client/0.1".into(),
                node_label: None,
                auth_token: None,
                capabilities: Vec::new(),
            }),
            Frame::Hello(Hello {
                group_token: "g1:00".into(),
                client_info: "client/0.2".into(),
                node_label: Some("laptop".into()),
                auth_token: None,
                capabilities: vec![CAPABILITY_MULTI_STREAM.to_string()],
            }),
            Frame::HelloOk(HelloOk {
                session_id: 42,
                capabilities: vec![],
                authenticated: None,
            }),
            Frame::HelloOk(HelloOk {
                session_id: 43,
                capabilities: vec![CAPABILITY_DISCOVER.to_string()],
                authenticated: None,
            }),
            Frame::Register(Register {
                service: "ssh".into(),
                kind: None,
                requires_service_secret: false,
            }),
            Frame::Register(Register {
                service: "web".into(),
                kind: Some("static".into()),
                requires_service_secret: true,
            }),
            Frame::RegisterOk(RegisterOk {
                service: "ssh".into(),
            }),
            Frame::Subscribe(Subscribe {
                service: "web".into(),
            }),
            Frame::SubscribeOk(SubscribeOk {
                service: "web".into(),
                provider_node_id: Some("nodeid".into()),
                relay_required: false,
            }),
            Frame::Heartbeat,
            Frame::ControlError {
                code: 7,
                reason: "boom".into(),
            },
            Frame::Publish(Publish {
                service: "web".into(),
                uuid: "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".into(),
            }),
            Frame::PublishOk(PublishOk {
                service: "web".into(),
                uuid: "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".into(),
                url: "https://3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70.example.test".into(),
            }),
            Frame::Unpublish(Unpublish {
                service: "web".into(),
            }),
            Frame::UnpublishOk(UnpublishOk {
                service: "web".into(),
            }),
            Frame::Discover(Discover {}),
            Frame::DiscoverOk(DiscoverOk { peers: vec![] }),
            Frame::DiscoverOk(DiscoverOk {
                peers: vec![PeerInfo {
                    node_id: "a".repeat(64),
                    label: "host-a".into(),
                    services: vec![PeerServiceInfo {
                        name: "ssh".into(),
                        kind: "ssh".into(),
                        requires_service_secret: false,
                    }],
                    config_editable: false,
                    config_revision: None,
                }],
            }),
            Frame::ConfigEdit(ConfigEdit {
                target_node_id: "a".repeat(64),
                request_id: "req-1".into(),
                base_revision: 7,
                payload: serde_json::json!({
                    "schemaVersion": 1,
                    "ops": [{"op": "delete", "table": "ssh", "name": "old-ssh"}]
                }),
            }),
            Frame::ConfigEditRequest(ConfigEditRequest {
                from_node_id: "b".repeat(64),
                request_id: "req-1".into(),
                base_revision: 7,
                payload: serde_json::json!({
                    "schemaVersion": 1,
                    "ops": [{"op": "delete", "table": "ssh", "name": "old-ssh"}]
                }),
            }),
            Frame::ConfigEditResponse(ConfigEditResponse {
                request_id: "req-1".into(),
                ok: true,
                new_revision: Some(8),
                error: None,
            }),
            Frame::ConfigEditResponse(ConfigEditResponse {
                request_id: "req-1".into(),
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::stale_revision(7)),
            }),
            Frame::ConfigEditResult(ConfigEditResult {
                request_id: "req-1".into(),
                ok: true,
                new_revision: Some(8),
                error: None,
            }),
            Frame::ConfigEditResult(ConfigEditResult {
                request_id: "req-1".into(),
                ok: false,
                new_revision: None,
                error: Some(ConfigEditError::new(
                    ConfigEditErrorKind::NotAuthorized,
                    "same-account verification required",
                )),
            }),
            Frame::ConfigEditState(ConfigEditState {
                editable: true,
                revision: 7,
            }),
        ];

        for original in cases {
            let (mut a, mut b) = duplex(64 * 1024);
            let expected_tag = original.tag();
            let writer = {
                let f = original.clone();
                tokio::spawn(async move { f.write_to(&mut a).await })
            };
            let got = Frame::read_from(&mut b)
                .await
                .expect("round-trip must succeed");
            writer.await.unwrap().unwrap();
            assert_eq!(got.tag(), expected_tag, "tag mismatch for {original:?}");
            // Variant must match too (Debug equality is exact for enums).
            assert_eq!(format!("{got:?}"), format!("{original:?}"));
        }
    }

    #[tokio::test]
    async fn frame_round_trip_truncated_payload_rejected() {
        // Manually write a header claiming 5 bytes of payload then send
        // only 3. read_from should surface ShortPayload without
        // attempting to decode.
        let mut buf = vec![DATA_AUTH_PROOF, 5, 0]; // tag, len=5 LE
        buf.extend_from_slice(&[1u8, 2, 3]); // only 3 of 5
        let err = Frame::read_from(&mut buf.as_slice()).await.unwrap_err();
        assert!(matches!(err, FrameError::ShortPayload(5, _)), "got {err:?}");
    }

    #[tokio::test]
    async fn frame_round_trip_oversized_payload_rejected_at_read() {
        // A header that claims exactly MAX_FRAME_PAYLOAD + 1 bytes must
        // be rejected by read_from before any body bytes are consumed.
        let len: usize = MAX_FRAME_PAYLOAD + 1;
        let len_u16 = len as u16; // truncates; that's fine — we just need it to be > MAX.
        let mut buf = vec![
            DATA_AUTH_NONCE,
            (len_u16 & 0xff) as u8,
            (len_u16 >> 8) as u8,
        ];
        buf.extend_from_slice(&[0u8; 16]); // pretend body
        let err = Frame::read_from(&mut buf.as_slice()).await.unwrap_err();
        assert!(matches!(err, FrameError::TooLong(_, _)), "got {err:?}");
    }

    #[tokio::test]
    async fn frame_round_trip_payload_exactly_max_succeeds() {
        // MAX_FRAME_PAYLOAD itself must be accepted (boundary check).
        // Use `AuthErr` which has variable-size payload ([code: u8][reason: bytes])
        // so a 32 KiB body is well-formed. `AuthNonce`/`AuthProof` are
        // 32-byte fixed-size and would ShortPayload at decode.
        let reason = "x".repeat(MAX_FRAME_PAYLOAD - 1); // 1 byte for code
        let payload_len = (1 + reason.len()) as u16;
        let mut buf = vec![
            DATA_AUTH_ERR,
            (payload_len & 0xff) as u8,
            (payload_len >> 8) as u8,
        ];
        buf.push(AUTH_ERR_BAD_PROOF); // code byte
        buf.extend_from_slice(reason.as_bytes());
        let frame = Frame::read_from(&mut buf.as_slice()).await.unwrap();
        match frame {
            Frame::AuthErr(AuthErr { code, reason: r }) => {
                assert_eq!(code, AUTH_ERR_BAD_PROOF);
                assert_eq!(r.len(), MAX_FRAME_PAYLOAD - 1);
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn frame_unknown_tag_rejected() {
        // decode() with a tag outside the known ranges must return
        // UnknownTag. 0xEE is reserved-by-spec and never used.
        let err = Frame::decode(0xEE, &[1, 2, 3]).unwrap_err();
        assert!(matches!(err, FrameError::UnknownTag(0xEE)));
    }

    // -- Backward compatibility with pre-groups peers ---------------------

    /// An old client sends `Hello` with exactly two fields. It must still
    /// decode, with `node_label = None`.
    #[test]
    fn old_hello_without_node_label_decodes() {
        let payload = br#"{"group_token":"legacy-token","client_info":"old/0.0.1"}"#;
        match Frame::decode(CONTROL_HELLO, payload).unwrap() {
            Frame::Hello(h) => {
                assert_eq!(h.group_token, "legacy-token");
                assert_eq!(h.node_label, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// A new client connected to an old server receives a `HelloOk` without
    /// `capabilities`; it must treat that as "no optional features".
    #[test]
    fn old_hello_ok_without_capabilities_decodes() {
        let payload = br#"{"session_id":7}"#;
        match Frame::decode(CONTROL_HELLO_OK, payload).unwrap() {
            Frame::HelloOk(h) => {
                assert_eq!(h.session_id, 7);
                assert!(h.capabilities.is_empty());
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// Optional config-edit fields on `PeerInfo` default to false/None and
    /// are omitted when unset, keeping non-editable peer bytes unchanged.
    #[test]
    fn peer_info_config_edit_fields_are_additive_and_omitted_when_default() {
        let legacy = r#"{"node_id":"a","label":"host","services":[]}"#;
        let peer: PeerInfo = serde_json::from_str(legacy).unwrap();
        assert!(!peer.config_editable);
        assert_eq!(peer.config_revision, None);
        let encoded = serde_json::to_string(&peer).unwrap();
        assert_eq!(encoded, legacy);

        let editable = PeerInfo {
            node_id: "a".repeat(64),
            label: "host".into(),
            services: Vec::new(),
            config_editable: true,
            config_revision: Some(7),
        };
        let value: serde_json::Value = serde_json::to_value(&editable).unwrap();
        assert_eq!(value["config_editable"], true);
        assert_eq!(value["config_revision"], 7);

        let legacy_discover = r#"{"peers":[{"node_id":"n","label":"l","services":[]}]}"#;
        let Frame::DiscoverOk(ok) = Frame::decode(CONTROL_DISCOVER_OK, legacy_discover.as_bytes()).unwrap()
        else {
            panic!("expected DiscoverOk");
        };
        assert!(!ok.peers[0].config_editable);
        assert_eq!(ok.peers[0].config_revision, None);
    }

    /// An old client's `Register` has only `service`.
    #[test]
    fn old_register_without_kind_decodes() {
        let payload = br#"{"service":"ssh"}"#;
        match Frame::decode(CONTROL_REGISTER, payload).unwrap() {
            Frame::Register(r) => {
                assert_eq!(r.service, "ssh");
                assert_eq!(r.kind, None);
                assert!(!r.requires_service_secret);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// Optional fields are omitted from the wire when unset, so a new
    /// client's frames stay byte-compatible with what an old server parses.
    #[test]
    fn new_frames_omit_optional_fields_when_unset() {
        let payload = Frame::Hello(Hello {
            group_token: "t".into(),
            client_info: "c".into(),
            node_label: None,
            auth_token: None,
            capabilities: Vec::new(),
        })
        .encode_payload()
        .unwrap();
        assert!(!String::from_utf8_lossy(&payload).contains("node_label"));

        let payload = Frame::HelloOk(HelloOk {
            session_id: 1,
            capabilities: Vec::new(),
            authenticated: None,
        })
        .encode_payload()
        .unwrap();
        assert!(!String::from_utf8_lossy(&payload).contains("capabilities"));

        let payload = Frame::Register(Register {
            service: "ssh".into(),
            kind: None,
            requires_service_secret: false,
        })
        .encode_payload()
        .unwrap();
        assert!(!String::from_utf8_lossy(&payload).contains("kind"));
        // `requires_service_secret` is `#[serde(default)]` without
        // `skip_serializing_if`, so it is always present. That is
        // deliberate: it is a bool, and old servers ignore unknown fields.
        assert!(String::from_utf8_lossy(&payload).contains("requires_service_secret"));
    }

    /// Unknown fields in an old frame are ignored, and the reverse: a new
    /// frame's extra fields do not confuse a server that never reads them.
    #[test]
    fn control_error_and_tag_constants_cover_the_new_range() {
        assert_eq!(CONTROL_DISCOVER, 0x1B);
        assert_eq!(CONTROL_DISCOVER_OK, 0x1C);
        // The error code range does not collide with the tag range.
        assert_eq!(CONTROL_ERR_SCOPE_REVOKED, 9);
        assert_eq!(CONTROL_ERR_UNKNOWN_GROUP, 1);
    }

    /// `Discover` is a JSON frame with an empty object payload, so an old
    /// server that does not know tag 0x1B answers `UnknownTag` — which the
    /// client never triggers unless `capabilities` says otherwise.
    #[test]
    fn discover_payload_is_an_empty_json_object() {
        let payload = Frame::Discover(Discover {}).encode_payload().unwrap();
        assert_eq!(payload, b"{}");
        let empty = DiscoverOk::default();
        assert!(empty.peers.is_empty());
    }

    #[tokio::test]
    async fn frame_short_header_rejected() {
        // 0 bytes read → ShortHeader. read_from distinguishes this from a
        // genuine EOF-after-partial-header scenario.
        let buf: Vec<u8> = vec![];
        let err = Frame::read_from(&mut buf.as_slice()).await.unwrap_err();
        assert!(matches!(err, FrameError::ShortHeader));
    }

    // -- S0-01: safe binary decoding -------------------------------------

    fn data_open_payload(service: &[u8], provider: &[u8], consumer: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in [service, provider, consumer] {
            out.extend_from_slice(&(part.len() as u16).to_le_bytes());
            out.extend_from_slice(part);
        }
        out.extend_from_slice(&[0xAB; 32]);
        out
    }

    #[test]
    fn data_open_round_trips_through_the_checked_cursor() {
        let payload = data_open_payload(b"ssh", b"provider", b"consumer");
        match Frame::decode(DATA_OPEN, &payload).expect("valid DATA_OPEN") {
            Frame::DataOpen {
                target_service,
                target_provider,
                consumer_node_id,
                proof,
            } => {
                assert_eq!(target_service, "ssh");
                assert_eq!(target_provider, "provider");
                assert_eq!(consumer_node_id, "consumer");
                assert_eq!(proof, [0xAB; 32]);
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn data_open_rejects_malicious_lengths_without_panicking() {
        // `svc_len = 0, prov_len = 65535`: the old decoder trusted the second
        // length and sliced far beyond the four-byte payload.
        let mut crafted = Vec::new();
        crafted.extend_from_slice(&0u16.to_le_bytes());
        crafted.extend_from_slice(&u16::MAX.to_le_bytes());
        let err = Frame::decode(DATA_OPEN, &crafted).unwrap_err();
        assert!(
            matches!(err, FrameError::ShortPayload(_, _)),
            "expected a short-payload error, got {err:?}"
        );

        // A length that claims more service bytes than exist is rejected
        // before any slice is formed.
        let mut crafted = Vec::new();
        crafted.extend_from_slice(&u16::MAX.to_le_bytes());
        crafted.extend_from_slice(b"short");
        let err = Frame::decode(DATA_OPEN, &crafted).unwrap_err();
        assert!(matches!(err, FrameError::ShortPayload(_, _)), "{err:?}");

        // Truncate a valid frame at every byte boundary: none may panic and
        // every prefix before the full payload must be an error.
        let valid = data_open_payload(b"ssh", b"provider", b"consumer");
        for end in 0..valid.len() {
            let err = Frame::decode(DATA_OPEN, &valid[..end]).unwrap_err();
            assert!(
                matches!(
                    err,
                    FrameError::ShortPayload(_, _)
                        | FrameError::Utf8(_)
                        | FrameError::TrailingBytes(_)
                        | FrameError::TooLong(_, _)
                ),
                "prefix {end} gave {err:?}"
            );
        }

        // Trailing garbage after a complete frame is rejected, not ignored.
        let mut with_trailing = valid.clone();
        with_trailing.push(0);
        let err = Frame::decode(DATA_OPEN, &with_trailing).unwrap_err();
        assert!(matches!(err, FrameError::TrailingBytes(1)), "{err:?}");
    }

    #[test]
    fn fixed_payload_tags_reject_trailing_and_truncated_bytes() {
        for tag in [
            DATA_AUTH_HELLO,
            DATA_AUTH_OK,
            DATA_AUTH_RELAY,
            CONTROL_HEARTBEAT,
        ] {
            assert!(Frame::decode(tag, &[]).is_ok(), "tag {tag:#x}");
            let err = Frame::decode(tag, &[1]).unwrap_err();
            assert!(matches!(err, FrameError::TrailingBytes(1)), "{err:?}");
        }
        for tag in [DATA_AUTH_NONCE, DATA_AUTH_PROOF] {
            let err = Frame::decode(tag, &[0u8; 31]).unwrap_err();
            assert!(matches!(err, FrameError::ShortPayload(_, _)), "{err:?}");
            let err = Frame::decode(tag, &[0u8; 33]).unwrap_err();
            assert!(matches!(err, FrameError::TrailingBytes(1)), "{err:?}");
        }
    }

    #[test]
    fn decode_never_panics_for_any_tag_or_boundary_length() {
        let tags: Vec<u8> = (0..=255u8).collect();
        let lengths = [0usize, 1, 2, 3, 4, 5, 31, 32, 33, 63, 64, 255];
        for &tag in &tags {
            for &len in &lengths {
                let mut payload = vec![0u8; len];
                // Deterministic LCG pattern; exercise non-UTF-8 and length
                // fields that are hostile but in-bounds.
                let mut state = (tag as u64) << 32 | len as u64;
                for b in payload.iter_mut() {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (state >> 33) as u8;
                }
                let _ = Frame::decode(tag, &payload);
            }
        }

        // A wider randomized sweep across the known DATA_OPEN layout, with
        // random u16 lengths and random payload bytes.
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..2000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (state as usize) % 96;
            let mut payload = vec![0u8; len];
            for b in payload.iter_mut() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 33) as u8;
            }
            let _ = Frame::decode(DATA_OPEN, &payload);
            let _ = Frame::decode(CONTROL_ERROR, &payload);
            let _ = Frame::decode(DATA_AUTH_ERR, &payload);
        }
    }

    #[test]
    fn publish_frames_redact_the_public_uuid_in_debug() {
        let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let req = Publish {
            service: "web".into(),
            uuid: uuid.into(),
        };
        let ok = PublishOk {
            service: "web".into(),
            uuid: uuid.into(),
            url: format!("https://{uuid}.mesh.example.com"),
        };
        for debug in [format!("{req:?}"), format!("{ok:?}")] {
            assert!(!debug.contains(uuid), "Debug leaked uuid: {debug}");
            assert!(debug.contains("3f2a1c9e"), "{debug}");
        }
    }
}
