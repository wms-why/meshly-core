//! In-memory audit log and denial counters.
//!
//! Policy denials are recorded here; the retention window comes from the
//! effective policy, and the admin API exposes the log
//! (`GET /admin/v1/audit?since=<cursor>`). The shape is therefore
//! deliberately pull-friendly: every event has a monotonic `seq`, and
//! [`AuditLog::events_since`] answers "everything after this cursor".
//!
//! Hygiene rules, enforced at record time rather than by convention:
//!
//! - a full `scope_key` never appears (it is replaced by
//!   [`meshly_core_common::group::redact_scope_key`]),
//! - a uuid never appears whole (only its first 8 characters),
//! - passwords, `data_key`s and `shared_secret`s have no field here at all.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use meshly_core_common::group::redact_scope_key;
use meshly_core_common::policy::DenyReason;
use meshly_core_common::uuid::redact_public_uuid;

/// Default ring-buffer size. Enough for a busy hour of denials on a small
/// server, and bounded so a hostile client cannot grow memory.
pub const DEFAULT_AUDIT_CAPACITY: usize = 1024;

/// One audit event.
///
/// `kind` is a `&'static str` because the set of kinds is fixed in code, not
/// operator data: `"session_denied"`, `"relay_denied"`, `"publish_denied"`.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    /// Monotonic cursor, starting at 1.
    pub seq: u64,
    pub timestamp_ms: i64,
    pub kind: &'static str,
    pub reason: DenyReason,
    /// Canonical 64-hex NodeID of the caller, when one is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Redacted scope key (10 chars for a derived key, `<redacted>` for a
    /// legacy token).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_key_prefix: Option<String>,
    /// First eight characters of a public uuid
    /// ([`meshly_core_common::uuid::REDACTED_PUBLIC_UUID_CHARS`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid_prefix: Option<String>,
    /// Fixed, non-leaking explanation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What the caller knows when it records a denial.
#[derive(Debug, Clone)]
pub struct DenialEntry<'a> {
    pub kind: &'static str,
    pub reason: DenyReason,
    pub node_id: Option<&'a str>,
    pub scope_key: Option<&'a str>,
    pub uuid: Option<&'a str>,
    pub detail: Option<&'a str>,
}

impl<'a> DenialEntry<'a> {
    pub fn new(kind: &'static str, reason: DenyReason) -> Self {
        Self {
            kind,
            reason,
            node_id: None,
            scope_key: None,
            uuid: None,
            detail: None,
        }
    }

    pub fn node(mut self, node_id: &'a str) -> Self {
        self.node_id = Some(node_id);
        self
    }

    pub fn scope(mut self, scope_key: &'a str) -> Self {
        self.scope_key = Some(scope_key);
        self
    }

    pub fn uuid(mut self, uuid: &'a str) -> Self {
        self.uuid = Some(uuid);
        self
    }

    pub fn detail(mut self, detail: &'a str) -> Self {
        self.detail = Some(detail);
        self
    }
}

/// Denial counters for `--status` / the admin snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DenialsSnapshot {
    pub total: u64,
    pub by_reason: BTreeMap<String, u64>,
    pub by_kind: BTreeMap<String, u64>,
    /// Events currently retained in the ring buffer.
    pub audit_events_buffered: usize,
    /// Highest `seq` handed out (`0` before the first event).
    pub latest_seq: u64,
}

#[derive(Debug, Default)]
struct AuditInner {
    events: VecDeque<AuditEvent>,
    next_seq: u64,
    total_denials: u64,
    by_reason: BTreeMap<String, u64>,
    by_kind: BTreeMap<String, u64>,
}

/// Thread-safe, `Arc`-friendly audit log.
#[derive(Debug)]
pub struct AuditLog {
    capacity: usize,
    inner: Mutex<AuditInner>,
}

impl AuditLog {
    /// Build a log with the default ring capacity.
    pub fn new() -> Arc<Self> {
        Self::with_capacity(DEFAULT_AUDIT_CAPACITY)
    }

    /// Build a log with an explicit ring capacity. `0` is clamped to 1 so the
    /// cursor still advances.
    pub fn with_capacity(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity: capacity.max(1),
            inner: Mutex::new(AuditInner {
                next_seq: 1,
                ..AuditInner::default()
            }),
        })
    }

    /// Record one denial. Redacts scope keys and uuids before storing.
    pub fn record_denial(&self, entry: DenialEntry<'_>) {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            // A panic while holding the log must not disable auditing.
            Err(poisoned) => poisoned.into_inner(),
        };

        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.saturating_add(1);
        let event = AuditEvent {
            seq,
            timestamp_ms: now_ms(),
            kind: entry.kind,
            reason: entry.reason,
            node_id: entry.node_id.map(|id| id.to_string()),
            scope_key_prefix: entry.scope_key.map(redact_scope_key),
            uuid_prefix: entry.uuid.map(redact_public_uuid),
            detail: entry.detail.map(|d| d.to_string()),
        };

        inner.total_denials = inner.total_denials.saturating_add(1);
        *inner
            .by_reason
            .entry(entry.reason.as_str().to_string())
            .or_insert(0) += 1;
        *inner.by_kind.entry(entry.kind.to_string()).or_insert(0) += 1;

        if inner.events.len() >= self.capacity {
            inner.events.pop_front();
        }
        inner.events.push_back(event);
    }

    /// Counters and buffer state for `--status` / the admin snapshot.
    pub fn denials_snapshot(&self) -> DenialsSnapshot {
        let inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        DenialsSnapshot {
            total: inner.total_denials,
            by_reason: inner.by_reason.clone(),
            by_kind: inner.by_kind.clone(),
            audit_events_buffered: inner.events.len(),
            latest_seq: inner.next_seq.saturating_sub(1),
        }
    }

    /// The highest sequence number emitted so far (`0` when none).
    pub fn latest_seq(&self) -> u64 {
        let inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.next_seq.saturating_sub(1)
    }

    /// Number of events currently retained (bounded by capacity).
    pub fn retained(&self) -> usize {
        let inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.events.len()
    }

    /// Every retained event with `seq > cursor`, oldest first.
    ///
    /// This is the `GET /admin/v1/audit?since=<cursor>` primitive. An
    /// unknown/stale cursor simply yields the whole buffer, which is a
    /// superset — safe for a puller that replays by `seq`.
    pub fn events_since(&self, cursor: u64) -> Vec<AuditEvent> {
        let inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner
            .events
            .iter()
            .filter(|event| event.seq > cursor)
            .cloned()
            .collect()
    }
}

impl Default for AuditLog {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_AUDIT_CAPACITY,
            inner: Mutex::new(AuditInner {
                next_seq: 1,
                ..AuditInner::default()
            }),
        }
    }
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

    fn deny(log: &AuditLog, kind: &'static str, reason: DenyReason) {
        log.record_denial(DenialEntry::new(kind, reason));
    }

    #[test]
    fn counts_by_reason_and_kind() {
        let log = AuditLog::new();
        deny(&log, "relay_denied", DenyReason::PolicyDenied);
        deny(&log, "relay_denied", DenyReason::PolicyDenied);
        deny(&log, "publish_denied", DenyReason::QuotaExceeded);

        let snap = log.denials_snapshot();
        assert_eq!(snap.total, 3);
        assert_eq!(snap.by_reason["policy_denied"], 2);
        assert_eq!(snap.by_reason["quota_exceeded"], 1);
        assert_eq!(snap.by_kind["relay_denied"], 2);
        assert_eq!(snap.by_kind["publish_denied"], 1);
        assert_eq!(snap.audit_events_buffered, 3);
        assert_eq!(snap.latest_seq, 3);
    }

    #[test]
    fn seq_starts_at_one_and_events_since_is_incremental() {
        let log = AuditLog::new();
        assert_eq!(log.denials_snapshot().latest_seq, 0);
        assert!(log.events_since(0).is_empty());

        deny(&log, "session_denied", DenyReason::QuotaExceeded);
        deny(&log, "relay_denied", DenyReason::PolicyDenied);

        let all = log.events_since(0);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].seq, 1);
        assert_eq!(all[1].seq, 2);

        let after_first = log.events_since(1);
        assert_eq!(after_first.len(), 1);
        assert_eq!(after_first[0].seq, 2);
        assert!(log.events_since(2).is_empty());
    }

    #[test]
    fn ring_buffer_is_bounded_but_counters_keep_counting() {
        let log = AuditLog::with_capacity(2);
        for _ in 0..5 {
            deny(&log, "relay_denied", DenyReason::PolicyDenied);
        }
        let snap = log.denials_snapshot();
        assert_eq!(snap.total, 5, "counters are cumulative");
        assert_eq!(snap.audit_events_buffered, 2, "buffer is bounded");
        assert_eq!(snap.latest_seq, 5);

        let events = log.events_since(0);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].seq, 4);
        assert_eq!(events[1].seq, 5);
    }

    #[test]
    fn secrets_are_redacted_before_storage() {
        let log = AuditLog::new();
        let derived = meshly_core_common::group::derive_scope_key("home", "pw").unwrap();
        let legacy = "super-secret-legacy-token";
        let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";

        log.record_denial(
            DenialEntry::new("publish_denied", DenyReason::PolicyDenied)
                .scope(&derived)
                .uuid(uuid)
                .node("a".repeat(64).as_str()),
        );
        log.record_denial(
            DenialEntry::new("session_denied", DenyReason::PolicyDenied).scope(legacy),
        );

        let events = log.events_since(0);
        let json = serde_json::to_string(&events).unwrap();
        assert!(!json.contains(&derived), "full scope_key leaked: {json}");
        assert!(!json.contains(uuid), "full uuid leaked: {json}");
        assert!(!json.contains(legacy), "legacy token leaked: {json}");
        assert!(json.contains(&derived.chars().take(10).collect::<String>()));
        assert_eq!(
            events[0].uuid_prefix.as_deref(),
            Some(redact_public_uuid(uuid).as_str())
        );
        assert_eq!(events[1].scope_key_prefix.as_deref(), Some("<redacted>"));
    }

    #[test]
    fn non_ascii_uuid_redaction_cannot_panic() {
        let log = AuditLog::new();
        log.record_denial(
            DenialEntry::new("publish_denied", DenyReason::PolicyDenied).uuid("🚀🔥💥"),
        );
        let events = log.events_since(0);
        assert_eq!(events[0].uuid_prefix.as_deref(), Some("🚀🔥💥"));
    }
}
