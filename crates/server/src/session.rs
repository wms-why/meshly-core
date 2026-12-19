//! One live control session, split into its independent ownership pieces.
//!
//! [`Session`] is a flat composition of [`SessionCore`], [`SessionControl`]
//! and [`ConfigEditSession`]; each holder names the owner it reaches through
//! (`session.core`, `session.control`, `session.config_edit`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use meshly_core_common::policy::CapabilitySet;
use meshly_core_common::protocol::ConfigEditState;
use tokio_util::sync::CancellationToken;

use crate::policy::SessionAuth;

/// One live control session.
#[derive(Debug, Clone)]
pub struct Session {
    pub core: SessionCore,
    pub control: SessionControl,
    pub config_edit: ConfigEditSession,
}

/// Stable session identity, admission snapshot and heartbeat timestamp.
#[derive(Debug, Clone)]
pub struct SessionCore {
    /// Unique monotonic id assigned when this session was installed.
    pub session_id: u64,
    pub last_heartbeat: Instant,
    /// The `Hello.node_label`, or the client's `client_info` when it did not
    /// send one. Never a secret.
    pub node_label: String,
    /// The verified entitlement, when the client presented a valid token.
    /// `None` means unauthenticated: mesh-only under `[auth] required`.
    pub auth: Option<SessionAuth>,
    /// The capability snapshot taken when the session was admitted.
    ///
    /// Gating points check *both* this snapshot and the live policy, so a
    /// policy update cannot retroactively grant a stale session more than it
    /// was told at `Hello`.
    pub caps: CapabilitySet,
    /// Whether the client advertised [`CAPABILITY_MULTI_STREAM`] in `Hello`.
    ///
    /// Legacy clients omit it, which is why this defaults to `false`: their
    /// provider handlers accept one data stream per connection, so the server
    /// must not pool them.
    ///
    /// [`CAPABILITY_MULTI_STREAM`]: meshly_core_common::protocol::CAPABILITY_MULTI_STREAM
    pub supports_multi_stream: bool,
}

/// Transport-level handles owned by a live session.
#[derive(Debug, Clone)]
pub struct SessionControl {
    /// Cancelled by the admin plane (kick / rotation / delete / revocation) to
    /// close this QUIC control connection immediately.
    pub cancel: CancellationToken,
    /// The live control connection, used by the server to open the forwarded
    /// `ConfigEditRequest` bi-stream to this target. Cleared on teardown.
    pub connection: Option<Connection>,
}

/// Per-session remote-config-edit capability, state and rate limiter.
#[derive(Debug, Clone)]
pub struct ConfigEditSession {
    /// Whether this session advertised `"config-edit"` in `Hello` (it can
    /// act as a config-edit target).
    pub supports_config_edit: bool,
    /// Latest `ConfigEditState` reported by this target session. Cleared when
    /// the session ends.
    pub state: Option<ConfigEditState>,
    /// Per-session config-edit request timestamps for the rate limiter.
    config_edit_requests: Arc<Mutex<VecDeque<Instant>>>,
}

impl ConfigEditSession {
    pub(crate) fn allow_config_edit_request(
        &self,
        now: Instant,
        limit: usize,
        window: Duration,
    ) -> bool {
        let Ok(mut requests) = self.config_edit_requests.lock() else {
            return false;
        };
        while let Some(front) = requests.front()
            && now.duration_since(*front) >= window
        {
            requests.pop_front();
        }
        if requests.len() >= limit {
            return false;
        }
        requests.push_back(now);
        true
    }
}

impl Session {
    pub(crate) fn new(
        session_id: u64,
        node_label: String,
        caps: CapabilitySet,
        auth: Option<SessionAuth>,
        supports_multi_stream: bool,
    ) -> Self {
        Self {
            core: SessionCore {
                session_id,
                last_heartbeat: Instant::now(),
                node_label,
                auth,
                caps,
                supports_multi_stream,
            },
            control: SessionControl {
                cancel: CancellationToken::new(),
                connection: None,
            },
            config_edit: ConfigEditSession {
                supports_config_edit: false,
                state: None,
                config_edit_requests: Arc::new(Mutex::new(VecDeque::new())),
            },
        }
    }
}
