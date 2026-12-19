//! Per-connection relay rate bookkeeping and relay concurrency slots.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use iroh::EndpointId;
use meshly_core_common::identity::canonical_node_id;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Declared capacity of active relay streams. The same bound gates the relay
/// task semaphore and the `relay_rates` table.
pub const MAX_RELAY_STREAMS: usize = 1024;

/// Per-consumer reply-rate override table capacity.
pub const MAX_RELAY_RATE_OVERRIDES: usize = 100_000;

/// Outcome of one admin relay-rate update.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayRateOutcome {
    pub applied: bool,
    pub override_denied: bool,
}

/// Owns live relay stream handles, their monotonic id source, the relay task
/// concurrency cap, and the per-consumer reply-rate overrides.
#[derive(Debug)]
pub(crate) struct RelayMeter {
    /// Monotonic counter for relay stream ids. Stable for the lifetime
    /// of the server process; never reused.
    next_stream_id: AtomicU64,
    /// Active relay streams, keyed by `stream_id`. The value is the
    /// `Arc<AtomicU64>` rate handle the writer reads each refill.
    relay_rates: DashMap<u64, Arc<AtomicU64>>,
    /// Bounded concurrency for relay tasks; one permit per live task.
    relay_slots: Arc<Semaphore>,
    /// Per-consumer reply-rate overrides. Starts from `[[relay.rate_override]]`
    /// and is updated live by the admin `set_relay_rate` command.
    relay_rate_overrides: DashMap<EndpointId, u64>,
}

impl RelayMeter {
    pub(crate) fn new(rate_overrides: &[(EndpointId, u64)]) -> Self {
        let overrides = DashMap::with_capacity(rate_overrides.len());
        for (id, bps) in rate_overrides {
            overrides.insert(*id, *bps);
        }
        Self {
            next_stream_id: AtomicU64::new(1),
            relay_rates: DashMap::new(),
            relay_slots: Arc::new(Semaphore::new(MAX_RELAY_STREAMS)),
            relay_rate_overrides: overrides,
        }
    }

    /// Try to reserve one relay task slot. `None` means the relay concurrency
    /// cap is full; the caller fails the stream closed.
    pub(crate) fn try_acquire_relay_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.relay_slots.clone().try_acquire_owned().ok()
    }

    /// Allocate a fresh `stream_id` for a new relay task. Ids are monotonic
    /// and never reused within a process lifetime.
    pub(crate) fn alloc_stream_id(&self) -> u64 {
        self.next_stream_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Register a relay task's rate handle under `stream_id`.
    ///
    /// Bounded by [`MAX_RELAY_STREAMS`]; returns `false` when the table is
    /// full.
    pub(crate) fn register_relay_rate(&self, stream_id: u64, handle: Arc<AtomicU64>) -> bool {
        if !self.relay_rates.contains_key(&stream_id) && self.relay_rates.len() >= MAX_RELAY_STREAMS
        {
            tracing::warn!(
                stream_id,
                "relay rate table at capacity; refusing new stream"
            );
            return false;
        }
        self.relay_rates.insert(stream_id, handle);
        true
    }

    /// Remove a relay's rate handle when the task ends. Idempotent.
    pub(crate) fn unregister_relay_rate(&self, stream_id: u64) {
        self.relay_rates.remove(&stream_id);
    }

    /// Dynamically update the reply bandwidth cap of a single relay
    /// connection. Returns `true` if `stream_id` was found and updated.
    pub(crate) fn update_relay_rate(&self, stream_id: u64, bytes_per_sec: u64) -> bool {
        if let Some(h) = self.relay_rates.get(&stream_id) {
            h.store(bytes_per_sec, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Snapshot of `(stream_id, current_bps)` for every active relay.
    pub(crate) fn relay_rates_snapshot(&self) -> Vec<(u64, u64)> {
        self.relay_rates
            .iter()
            .map(|e| (*e.key(), e.value().load(Ordering::Relaxed)))
            .collect()
    }

    /// Per-consumer reply-rate override, if one was configured for
    /// this consumer's NodeID.
    pub(crate) fn lookup_relay_rate_override(&self, consumer: EndpointId) -> Option<u64> {
        self.relay_rate_overrides.get(&consumer).map(|v| *v)
    }

    /// Snapshot of every per-consumer rate override, as
    /// `(EndpointId, bytes_per_sec)`. Useful for `--status`.
    pub(crate) fn relay_rate_overrides_snapshot(&self) -> Vec<(EndpointId, u64)> {
        self.relay_rate_overrides
            .iter()
            .map(|e| (*e.key(), *e.value()))
            .collect()
    }

    /// Update a live relay stream and/or the per-consumer override.
    pub(crate) fn set_relay_rate(
        &self,
        stream_id: Option<u64>,
        node_id: Option<EndpointId>,
        bytes_per_sec: u64,
    ) -> RelayRateOutcome {
        let mut applied = false;
        let mut override_denied = false;
        if let Some(stream_id) = stream_id {
            applied |= self.update_relay_rate(stream_id, bytes_per_sec);
        }
        if let Some(node_id) = node_id {
            if self.relay_rate_overrides.contains_key(&node_id)
                || self.relay_rate_overrides.len() < MAX_RELAY_RATE_OVERRIDES
            {
                self.relay_rate_overrides.insert(node_id, bytes_per_sec);
                applied = true;
            } else {
                tracing::warn!(
                    node = %canonical_node_id(&node_id),
                    "relay rate override table at capacity; rejecting new override"
                );
                override_denied = true;
            }
        }
        RelayRateOutcome {
            applied,
            override_denied,
        }
    }

    /// Sweep rate handles whose task vanished without unregistering. Returns
    /// the number removed.
    pub(crate) fn sweep_orphans(&self) -> usize {
        let before = self.relay_rates.len();
        self.relay_rates
            .retain(|_, handle| Arc::strong_count(handle) > 1);
        before - self.relay_rates.len()
    }
}
