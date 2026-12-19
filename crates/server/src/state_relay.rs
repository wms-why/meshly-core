//! ServerState delegation for relay stream rate bookkeeping.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use iroh::EndpointId;
use tokio::sync::OwnedSemaphorePermit;

use crate::registry::ServerState;

impl ServerState {
    /// Try to reserve one relay task slot. `None` means the relay concurrency
    /// cap is full; the caller fails the stream closed.
    pub fn try_acquire_relay_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.relay_meter.try_acquire_relay_slot()
    }

    /// Update a live relay stream and/or the per-consumer override.
    ///
    /// `stream_id` targets one active connection; `node_id` changes the value
    /// future relay connections for that consumer receive. At least one must
    /// be present (the admin handler rejects an empty command).
    pub fn set_relay_rate(
        &self,
        stream_id: Option<u64>,
        node_id: Option<EndpointId>,
        bytes_per_sec: u64,
    ) -> bool {
        let outcome = self
            .relay_meter
            .set_relay_rate(stream_id, node_id, bytes_per_sec);
        if outcome.override_denied {
            self.record_capacity_denial("relay_denied", "relay rate override table full");
        }
        outcome.applied
    }

    /// Per-consumer reply-rate override, if one was configured for
    /// this consumer's NodeID.
    pub fn lookup_relay_rate_override(&self, consumer: EndpointId) -> Option<u64> {
        self.relay_meter.lookup_relay_rate_override(consumer)
    }

    /// Snapshot of every per-consumer rate override, as
    /// `(EndpointId, bytes_per_sec)`. Useful for `--status`.
    pub fn relay_rate_overrides_snapshot(&self) -> Vec<(EndpointId, u64)> {
        self.relay_meter.relay_rate_overrides_snapshot()
    }

    // -------------------------------------------------------------------
    // Relay-stream bookkeeping (the "dynamic per-connection rate" hook)
    // -------------------------------------------------------------------

    /// Allocate a fresh `stream_id` for a new relay task. Ids are
    /// monotonic and never reused within a process lifetime.
    pub fn alloc_stream_id(&self) -> u64 {
        self.relay_meter.alloc_stream_id()
    }

    /// Register a relay task's rate handle under `stream_id`.
    ///
    /// Bounded by [`MAX_RELAY_STREAMS`]; returns `false` when the table is full.
    pub fn register_relay_rate(&self, stream_id: u64, handle: Arc<AtomicU64>) -> bool {
        let registered = self.relay_meter.register_relay_rate(stream_id, handle);
        if !registered {
            self.record_capacity_denial("relay_denied", "relay rate table full");
        }
        registered
    }

    /// Remove a relay's rate handle when the task ends. Idempotent.
    pub fn unregister_relay_rate(&self, stream_id: u64) {
        self.relay_meter.unregister_relay_rate(stream_id);
    }

    /// Dynamically update the reply bandwidth cap of a single relay
    /// connection. Returns `true` if `stream_id` was found and updated.
    #[allow(dead_code)] // exposed for the forthcoming control-plane admin path
    pub fn update_relay_rate(&self, stream_id: u64, bytes_per_sec: u64) -> bool {
        self.relay_meter.update_relay_rate(stream_id, bytes_per_sec)
    }

    /// Snapshot of `(stream_id, current_bps)` for every active relay.
    pub fn relay_rates_snapshot(&self) -> Vec<(u64, u64)> {
        self.relay_meter.relay_rates_snapshot()
    }
}
