//! Shared runtime status for `--status` and future observability.
//!
//! The control-plane registration task and each `consume` service push
//! state transitions into this struct through an `Arc`. A snapshot is
//! taken by `print_status` and (eventually) by an HTTP / IPC endpoint.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::{Notify, RwLock};

/// State of the control-plane session.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlState {
    #[default]
    Unregistered,
    Registering,
    Registered,
    Reconnecting,
}

/// State of a single `consume` service.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerState {
    #[default]
    Idle,
    Dialing,
    Live,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ControlStatus {
    pub state: ControlState,
    pub last_registered_at_ms: Option<i64>,
    pub last_heartbeat_at_ms: Option<i64>,
    pub last_error: Option<String>,
}

/// State of one public (`uuid`) endpoint requested by this client.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PublisherState {
    /// Declared in the config, not yet acknowledged by the server.
    #[default]
    Pending,
    /// `PublishOk` received; `public_url` is live.
    Published,
    /// The server refused (old server, uuid collision, ...). Group access is
    /// unaffected.
    Failed,
}

/// Status of one public endpoint, keyed by service name.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct PublisherStatus {
    pub state: PublisherState,
    /// The uuid from the config. This is the client's own endpoint, so
    /// showing it in `--status` is fine (unlike the server audit log).
    pub uuid: Option<String>,
    /// Authoritative URL from the server's `PublishOk`.
    pub public_url: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ConsumerStatus {
    pub state: ConsumerState,
    /// Service kind as declared in the config: `"tcp"` for a plain
    /// `[[consume]]` entry, `"ssh"` for an `[[ssh_forward]]` entry.
    ///
    /// `None` until the config loader describes the entry; a reader
    /// should treat `None` as `"tcp"`, which is what every consumer was
    /// before the kind became explicit.
    pub kind: Option<String>,
    /// `"direct"` or `"relay"`, set on the most recent successful dial.
    pub mode: Option<String>,
    /// Address the local forwarding listener actually bound, recorded
    /// once the bind succeeds.
    ///
    /// This is the only way to discover the port when the config asked
    /// for an ephemeral one (`local_bind = "127.0.0.1:0"`, which the
    /// SSH forwarder encourages), since the config itself does not name
    /// a port.
    pub local_addr: Option<String>,
    pub last_attempt_at_ms: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub last_error: Option<String>,
    pub forwarded_streams: u64,
}

pub struct RuntimeStatus {
    control: RwLock<ControlStatus>,
    consumers: RwLock<BTreeMap<String, ConsumerStatus>>,
    publishers: RwLock<BTreeMap<String, PublisherStatus>>,
    /// Signalled (coalesced, one permit) after every actual state change.
    ///
    /// The embeddable engine awaits [`RuntimeStatus::changed`] to push a
    /// snapshot into its event channel, so a UI never has to poll. There is
    /// exactly one permit, so a burst of transitions collapses into one wake-up
    /// and the reader re-reads the whole snapshot anyway.
    changed: Notify,
}

impl RuntimeStatus {
    /// Pre-populate the consumer map so `--status` can list every
    /// configured service even before the first dial.
    pub fn new(consumer_names: impl IntoIterator<Item = String>) -> Arc<Self> {
        let consumers = consumer_names
            .into_iter()
            .map(|n| (n, ConsumerStatus::default()))
            .collect();
        Arc::new(Self {
            control: RwLock::new(ControlStatus::default()),
            consumers: RwLock::new(consumers),
            publishers: RwLock::new(BTreeMap::new()),
            changed: Notify::new(),
        })
    }

    /// Resolves after the next state change (or immediately, if one happened
    /// since the last call and nobody awaited it yet).
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    fn touch(&self) {
        self.changed.notify_one();
    }

    pub async fn snapshot(&self) -> RuntimeSnapshot {
        RuntimeSnapshot {
            control: self.control.read().await.clone(),
            consumers: self.consumers.read().await.clone(),
            publishers: self.publishers.read().await.clone(),
        }
    }

    /// Record a service that the config marked with a `uuid`, before the
    /// first `Publish` attempt.
    pub async fn describe_publisher(&self, name: &str, uuid: &str) {
        let mut g = self.publishers.write().await;
        let entry = g.entry(name.to_string()).or_default();
        entry.uuid = Some(uuid.to_string());
        entry.state = PublisherState::Pending;
        entry.last_error = None;
        drop(g);
        self.touch();
    }

    /// The server accepted the publish; `url` is the authoritative public
    /// address. Repeats after a control-plane reconnect with the same URL.
    pub async fn set_publisher_url(&self, name: &str, url: &str) {
        let mut g = self.publishers.write().await;
        let entry = g.entry(name.to_string()).or_default();
        entry.state = PublisherState::Published;
        entry.public_url = Some(url.to_string());
        entry.last_error = None;
        drop(g);
        self.touch();
    }

    /// The server refused (or could not be reached). Non-fatal by design:
    /// the service remains usable through the group.
    pub async fn set_publisher_error(&self, name: &str, err: &str) {
        let mut g = self.publishers.write().await;
        let entry = g.entry(name.to_string()).or_default();
        entry.state = PublisherState::Failed;
        entry.public_url = None;
        entry.last_error = Some(err.to_string());
        drop(g);
        self.touch();
    }

    pub async fn set_control_state(&self, state: ControlState, err: Option<&str>) {
        let mut g = self.control.write().await;
        g.state = state;
        if let Some(e) = err {
            g.last_error = Some(e.to_string());
        } else {
            g.last_error = None;
        }
        if matches!(state, ControlState::Registered) {
            g.last_registered_at_ms = Some(now_ms());
        }
        drop(g);
        self.touch();
    }

    pub async fn record_heartbeat(&self) {
        self.control.write().await.last_heartbeat_at_ms = Some(now_ms());
        self.touch();
    }

    /// Tag a consumer with the kind of service it forwards.
    ///
    /// Called once from the config loader, before any dial, so that a
    /// `--status` dump can distinguish an SSH forward from a plain TCP
    /// consume even while the tunnel is still `Idle`. The entry is
    /// created if it does not exist yet.
    pub async fn describe_consumer(&self, name: &str, kind: &str) {
        let mut g = self.consumers.write().await;
        g.entry(name.to_string()).or_default().kind = Some(kind.to_string());
        drop(g);
        self.touch();
    }

    /// Record the address a consumer's local listener bound to.
    ///
    /// Written after the bind, which is the only moment the real port
    /// is known (an ephemeral bind never appears in the config).
    pub async fn set_consumer_local_addr(&self, name: &str, addr: &str) {
        let mut g = self.consumers.write().await;
        g.entry(name.to_string()).or_default().local_addr = Some(addr.to_string());
        drop(g);
        self.touch();
    }

    pub async fn set_consumer_state(
        &self,
        name: &str,
        state: ConsumerState,
        mode: Option<&str>,
        err: Option<&str>,
    ) {
        let mut g = self.consumers.write().await;
        let entry = g.entry(name.to_string()).or_default();
        entry.state = state;
        entry.mode = mode.map(String::from);
        entry.last_attempt_at_ms = Some(now_ms());
        if let Some(e) = err {
            entry.last_error = Some(e.to_string());
        } else if matches!(state, ConsumerState::Live) {
            entry.last_error = None;
        }
        if matches!(state, ConsumerState::Live) {
            entry.last_success_at_ms = Some(now_ms());
            entry.forwarded_streams = entry.forwarded_streams.saturating_add(1);
        }
        drop(g);
        self.touch();
    }
}

/// A full status snapshot.
///
/// `Default` is derived so an embedder that constructs one by struct literal
/// can opt out of future fields with `..Default::default()`. Adding a field
/// here is still a source-level break for an exhaustive literal; see
/// `AGENTS.md` (embedding API).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RuntimeSnapshot {
    pub control: ControlStatus,
    pub consumers: BTreeMap<String, ConsumerStatus>,
    /// Public (`uuid`) endpoints requested by this client, keyed by service
    /// name. Empty for a client that never set `uuid`.
    pub publishers: BTreeMap<String, PublisherStatus>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_includes_preconfigured_consumers() {
        let rt = RuntimeStatus::new(vec!["ssh".to_string(), "web".to_string()]);
        let snap = rt.snapshot().await;
        assert_eq!(snap.control.state, ControlState::Unregistered);
        assert_eq!(snap.consumers.len(), 2);
        assert!(snap.consumers.contains_key("ssh"));
        assert!(snap.consumers.contains_key("web"));
        for s in snap.consumers.values() {
            assert_eq!(s.state, ConsumerState::Idle);
        }
    }

    #[tokio::test]
    async fn control_state_transitions_record_timestamps() {
        let rt = RuntimeStatus::new(std::iter::empty());
        rt.set_control_state(ControlState::Registering, None).await;
        rt.set_control_state(ControlState::Registered, None).await;
        assert!(rt.snapshot().await.control.last_registered_at_ms.is_some());
        rt.record_heartbeat().await;
        assert!(rt.snapshot().await.control.last_heartbeat_at_ms.is_some());
    }

    #[tokio::test]
    async fn publisher_transitions_are_reported() {
        let rt = RuntimeStatus::new(std::iter::empty());
        rt.describe_publisher("web", "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70")
            .await;
        let p = &rt.snapshot().await.publishers["web"];
        assert_eq!(p.state, PublisherState::Pending);
        assert_eq!(p.uuid.as_deref(), Some("3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70"));
        assert!(p.public_url.is_none());

        rt.set_publisher_url("web", "https://web.example").await;
        let p = &rt.snapshot().await.publishers["web"];
        assert_eq!(p.state, PublisherState::Published);
        assert_eq!(p.public_url.as_deref(), Some("https://web.example"));
        assert!(p.last_error.is_none());

        // A later refusal clears the URL: the endpoint is no longer live.
        rt.set_publisher_error("web", "uuid is already in use").await;
        let p = &rt.snapshot().await.publishers["web"];
        assert_eq!(p.state, PublisherState::Failed);
        assert!(p.public_url.is_none());
        assert!(p.last_error.as_deref().unwrap_or("").contains("uuid"));
    }

    #[tokio::test]
    async fn consumer_live_increments_counter_and_clears_error() {
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);
        rt.set_consumer_state("svc", ConsumerState::Failed, None, Some("boom"))
            .await;
        rt.set_consumer_state("svc", ConsumerState::Live, Some("direct"), None)
            .await;
        let s = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s.state, ConsumerState::Live);
        assert_eq!(s.mode.as_deref(), Some("direct"));
        assert_eq!(s.forwarded_streams, 1);
        assert!(s.last_error.is_none());
    }

    // -- Phase 0: snapshot transition paths -------------------------------

    #[tokio::test]
    async fn consumer_transitions_idle_to_dialing_to_live_direct() {
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);
        // Start: Idle (default after new()).
        let s0 = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s0.state, ConsumerState::Idle);
        assert!(s0.last_error.is_none());
        assert_eq!(s0.forwarded_streams, 0);

        // Dialing with no mode, no error.
        rt.set_consumer_state("svc", ConsumerState::Dialing, None, None)
            .await;
        let s1 = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s1.state, ConsumerState::Dialing);
        assert!(s1.last_attempt_at_ms.is_some());

        // Live on the direct path.
        rt.set_consumer_state("svc", ConsumerState::Live, Some("direct"), None)
            .await;
        let s2 = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s2.state, ConsumerState::Live);
        assert_eq!(s2.mode.as_deref(), Some("direct"));
        assert!(s2.last_success_at_ms.is_some());
        assert_eq!(s2.forwarded_streams, 1);
    }

    #[tokio::test]
    async fn consumer_transitions_idle_to_dialing_to_live_relay() {
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);
        rt.set_consumer_state("svc", ConsumerState::Dialing, None, None)
            .await;
        rt.set_consumer_state("svc", ConsumerState::Live, Some("relay"), None)
            .await;
        let s = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s.state, ConsumerState::Live);
        assert_eq!(s.mode.as_deref(), Some("relay"));
        assert_eq!(s.forwarded_streams, 1);
        assert!(s.last_error.is_none());
    }

    #[tokio::test]
    async fn consumer_failed_records_last_error_then_back_to_live_clears() {
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);
        rt.set_consumer_state("svc", ConsumerState::Dialing, None, None)
            .await;
        rt.set_consumer_state(
            "svc",
            ConsumerState::Failed,
            None,
            Some("relay dial failed: timeout"),
        )
        .await;

        let s_failed = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s_failed.state, ConsumerState::Failed);
        assert!(
            s_failed
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains("timeout"),
            "last_error should contain 'timeout', got {:?}",
            s_failed.last_error
        );
        // Forwarded streams must NOT have incremented on Failed.
        assert_eq!(s_failed.forwarded_streams, 0);

        // Recovery: back to Live clears the error and increments counter.
        rt.set_consumer_state("svc", ConsumerState::Live, Some("relay"), None)
            .await;
        let s_live = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s_live.state, ConsumerState::Live);
        assert!(
            s_live.last_error.is_none(),
            "transition to Live must clear last_error, got {:?}",
            s_live.last_error
        );
        assert_eq!(s_live.forwarded_streams, 1);
    }

    #[tokio::test]
    async fn consumer_multiple_failed_to_live_cycles_increment() {
        // Each successful Live transition increments the counter;
        // intermediate Failed states do not.
        let rt = RuntimeStatus::new(vec!["svc".to_string()]);

        for i in 0..3 {
            rt.set_consumer_state("svc", ConsumerState::Dialing, None, None)
                .await;
            rt.set_consumer_state(
                "svc",
                ConsumerState::Failed,
                None,
                Some(&format!("err {i}")),
            )
            .await;
            rt.set_consumer_state("svc", ConsumerState::Live, Some("direct"), None)
                .await;
        }

        let s = &rt.snapshot().await.consumers["svc"];
        assert_eq!(s.state, ConsumerState::Live);
        assert_eq!(s.forwarded_streams, 3);
        assert!(s.last_error.is_none());
    }
}
