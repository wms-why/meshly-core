//! Server → provider connection pool.
//!
//! A provider that advertises [`CAPABILITY_MULTI_STREAM`] serves many data
//! streams on one QUIC connection (see `meshly_core_client::provider::accept_streams`),
//! so the relay and the public HTTP ingress share one dial per
//! `(provider, service)` instead of opening a connection per forwarded
//! stream. Legacy providers — no capability in `Hello` — keep the old
//! one-connection-per-stream behaviour, which is what their handlers expect.
//!
//! Design points worth knowing before editing:
//!
//! - **No `DashMap` guard is held across `.await`.** The map stores
//!   `Arc<tokio::sync::Mutex<Option<PoolEntry>>>` so the only lock the async
//!   paths hold is the per-key one, and only while checking/dialing.
//! - **Single-flight per key.** A miss dials while holding the per-key mutex;
//!   concurrent callers for the same key wait and then reuse that connection.
//!   The fast path (a healthy cached connection) only holds the mutex long
//!   enough to clone the [`Connection`] and refresh `last_used`, so a slow
//!   `open_bi()` never serialises unrelated streams.
//! - **A slot is locked before it is published.** [`ProviderConnPool::attach`]
//!   locks a brand-new `Arc<Mutex<Option<PoolEntry>>>` *before* inserting it,
//!   because `sweep()`/`evict_oldest_idle()` treat a lockable empty slot as
//!   garbage. Dialling into a slot that was detached in that window would
//!   break caching and single-flight silently.
//! - **Stale entries are replaced, not trusted.** A cached connection whose
//!   `open_bi()` fails is cleared only if it is still the same connection
//!   (`stable_id`), never clobbering a fresher one dialed by another task.
//! - **Removal re-validates in the same step as the decision.** A sweeper takes
//!   its decision from a snapshot, so the removal itself
//!   ([`ProviderConnPool::remove_stale`]) re-checks under the slot lock while
//!   `DashMap` holds the shard lock. A slot a caller holds, or an entry
//!   refreshed since the snapshot, is left alone: deciding in one pass and
//!   removing in another without that re-check closed connections a caller had
//!   just dialed into, and detached slots that were being filled.
//! - **Only a dead connection is closed.** Removing a healthy entry is a
//!   detach: the handles in flight finish and the last drop closes the QUIC
//!   connection. `close()` is reserved for entries that are already closed or
//!   idle past the TTL, and for forced eviction on revocation/kick.
//! - **Eviction is driven by the registry.** `ServerState` calls
//!   [`ProviderConnPool::evict_provider`] on session drop, kick, revocation and
//!   heartbeat expiry, so no lifecycle path can leave a dead provider cached.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use dashmap::DashMap;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use meshly_core_common::alpn::alpn_for_service;
use meshly_core_common::protocol::CAPABILITY_MULTI_STREAM;

/// How long an idle cached connection is kept before the sweeper drops it.
pub const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(120);

/// Soft cap on cached `(provider, service)` entries.
pub const DEFAULT_MAX_ENTRIES: usize = 4096;

/// How often [`ProviderConnPool::spawn_sweeper`] evicts idle entries.
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// One cached provider connection.
#[derive(Debug)]
struct PoolEntry {
    conn: Connection,
    last_used: Instant,
}

/// A provider connection keyed by the provider NodeID and the service name
/// (the ALPN suffix, `meshly-core/<service>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    provider: EndpointId,
    service: String,
}

/// One bi-stream returned by [`ProviderConnPool::open_bi`].
///
/// `reused` tells the caller whether `conn` came out of the pool. A pooled
/// connection can be half-open — QUIC `open_bi()` is local once stream credits
/// exist, so a dead connection only fails when the first frame is written —
/// and only the caller can detect that. Knowing `reused` is what lets it
/// invalidate the entry and retry once instead of failing a visitor.
#[derive(Debug)]
pub struct PooledStream {
    pub conn: Connection,
    pub send: SendStream,
    pub recv: RecvStream,
    /// True when the stream was opened on a cached pooled connection.
    pub reused: bool,
}

/// Shared server-side provider connection pool.
#[derive(Debug)]
pub struct ProviderConnPool {
    endpoint: Endpoint,
    entries: DashMap<PoolKey, Arc<Mutex<Option<PoolEntry>>>>,
    idle_ttl: Duration,
    max_entries: usize,
    sweep_interval: Duration,
}

impl ProviderConnPool {
    /// Build a pool with [`DEFAULT_IDLE_TTL`], [`DEFAULT_MAX_ENTRIES`] and
    /// [`DEFAULT_SWEEP_INTERVAL`].
    pub fn new(endpoint: Endpoint) -> Self {
        Self::with_limits(
            endpoint,
            DEFAULT_IDLE_TTL,
            DEFAULT_MAX_ENTRIES,
            DEFAULT_SWEEP_INTERVAL,
        )
    }

    /// Build a pool with explicit limits (tests and tuned deployments).
    pub fn with_limits(
        endpoint: Endpoint,
        idle_ttl: Duration,
        max_entries: usize,
        sweep_interval: Duration,
    ) -> Self {
        Self {
            endpoint,
            entries: DashMap::new(),
            idle_ttl,
            max_entries,
            sweep_interval,
        }
    }

    /// The capability a provider must advertise for the pool to cache its
    /// connections. Re-exported here so callers reading a pool's docs find
    /// the string without a second import.
    pub const MULTI_STREAM_CAPABILITY: &'static str = CAPABILITY_MULTI_STREAM;

    /// Open one bi-stream to `provider` for `service`.
    ///
    /// `multi_stream` comes from
    /// [`crate::registry::ServerState::provider_supports_multi_stream`]. When
    /// it is `false` the call dials a fresh connection and never touches the
    /// pool: the provider's handler accepts exactly one stream per connection.
    /// When it is `true` the connection is cached and shared.
    ///
    /// Every dial and every `open_bi()` is bounded by `timeout`.
    pub async fn open_bi(
        &self,
        provider: EndpointId,
        service: &str,
        multi_stream: bool,
        timeout: Duration,
    ) -> anyhow::Result<PooledStream> {
        let alpn = alpn_for_service(service)?;

        if !multi_stream {
            let conn = self.connect(provider, &alpn, timeout).await?;
            let (send, recv) = open_stream(&conn, timeout).await?;
            return Ok(PooledStream {
                conn,
                send,
                recv,
                reused: false,
            });
        }

        let key = PoolKey {
            provider,
            service: service.to_string(),
        };

        loop {
            let Some(mut guard) = self.attach(&key).await else {
                // The pool is at capacity and every slot is in use: serving
                // this stream on its own connection beats blocking on it.
                debug!(
                    provider = %provider.fmt_short(), service,
                    max_entries = self.max_entries,
                    "provider pool full; serving this stream on its own connection"
                );
                let conn = self.connect(provider, &alpn, timeout).await?;
                let (send, recv) = open_stream(&conn, timeout).await?;
                return Ok(PooledStream {
                    conn,
                    send,
                    recv,
                    reused: false,
                });
            };

            // Fast path: reuse a healthy cached connection, holding the per-key
            // mutex only long enough to clone it and refresh `last_used`.
            if let Some(entry) = guard.as_mut() {
                if entry.conn.close_reason().is_none() && entry.last_used.elapsed() < self.idle_ttl
                {
                    entry.last_used = Instant::now();
                    let conn = entry.conn.clone();
                    drop(guard);
                    match open_stream(&conn, timeout).await {
                        Ok((send, recv)) => {
                            return Ok(PooledStream {
                                conn,
                                send,
                                recv,
                                reused: true,
                            });
                        }
                        Err(e) => {
                            debug!(
                                provider = %provider.fmt_short(), service, err = %e,
                                "provider pool: cached connection rejected a stream; redialing"
                            );
                            self.clear_if_same(&key, &conn).await;
                            // Re-attach: the slot we just cleared is gone from
                            // the map, so the next round dials a fresh one.
                            continue;
                        }
                    }
                }
                // Closed or idle past the TTL: forget it and dial below.
                *guard = None;
            }

            // Miss: dial while holding the per-key mutex so concurrent callers
            // for one key wait for a single dial instead of stampeding the
            // provider.
            let conn = self.connect(provider, &alpn, timeout).await?;
            *guard = Some(PoolEntry {
                conn: conn.clone(),
                last_used: Instant::now(),
            });
            drop(guard);
            return match open_stream(&conn, timeout).await {
                Ok((send, recv)) => Ok(PooledStream {
                    conn,
                    send,
                    recv,
                    reused: false,
                }),
                Err(e) => {
                    self.clear_if_same(&key, &conn).await;
                    Err(e)
                }
            };
        }
    }

    /// Forget and close the cached connection for `(provider, service)`.
    ///
    /// Use this when a *reused* pooled connection turns out to be half-open:
    /// the entry is removed only when it still holds `conn` (compared by
    /// `stable_id`), so a fresher connection dialed by a concurrent task is
    /// never dropped. `conn` is closed only when it is really gone
    /// (`close_reason()` is set): a per-stream failure on a healthy shared
    /// connection must not tear down the sibling streams multiplexed on it, so
    /// otherwise the entry is dropped and the handles in flight finish.
    pub async fn invalidate(&self, provider: EndpointId, service: &str, conn: &Connection) {
        let key = PoolKey {
            provider,
            service: service.to_string(),
        };
        if let Some(slot) = self.slot(&key) {
            let mut guard = slot.lock().await;
            let same = guard
                .as_ref()
                .is_some_and(|entry| entry.conn.stable_id() == conn.stable_id());
            if same {
                *guard = None;
                drop(guard);
                self.entries
                    .remove_if(&key, |_, cur| Arc::ptr_eq(cur, &slot));
            }
        }
        debug!(
            provider = %provider.fmt_short(), service,
            "provider pool: invalidating a stale provider connection"
        );
        // Only a connection that is already gone is closed. Closing a healthy
        // one here kills streams nobody asked to drop: a stream-level handshake
        // failure is not evidence that the connection is dead, and the pool
        // entry is detached either way, so the next caller dials fresh.
        if conn.close_reason().is_some() {
            conn.close(0u32.into(), b"stale");
        }
    }

    /// Remove every cached connection belonging to `provider`.
    ///
    /// Idempotent, and safe to call from a synchronous lifecycle path: a slot
    /// that is currently locked by a caller is simply dropped from the map,
    /// and the caller's `Arc` keeps the entry alive until it finishes.
    pub fn evict_provider(&self, provider: EndpointId) {
        let keys: Vec<PoolKey> = self
            .entries
            .iter()
            .filter(|e| e.key().provider == provider)
            .map(|e| e.key().clone())
            .collect();
        if keys.is_empty() {
            return;
        }
        debug!(
            provider = %provider.fmt_short(), entries = keys.len(),
            "provider pool: evicting provider connections"
        );
        for key in keys {
            self.remove_forced(&key, b"evicted");
        }
    }

    /// Drop entries that are empty, closed, or idle past `idle_ttl`.
    ///
    /// The scan below only picks candidates; every removal re-validates under
    /// the slot lock, so a slot a caller locked after this snapshot, or an entry
    /// refreshed after it, survives.
    pub fn sweep(&self) {
        let stale: Vec<PoolKey> = self
            .entries
            .iter()
            .filter_map(|e| {
                let guard = e.value().try_lock().ok()?;
                self.is_stale(guard.as_ref()).then(|| e.key().clone())
            })
            .collect();
        for key in stale {
            self.remove_stale(&key, b"idle");
        }
    }

    /// Number of pooled `(provider, service)` entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the pool holds no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Spawn the periodic sweeper. Keep the handle if shutdown should join it.
    pub fn spawn_sweeper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let pool = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(pool.sweep_interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                pool.sweep();
            }
        })
    }

    // -- internals ------------------------------------------------------

    /// Clone the per-key slot, if one exists. Never holds the map guard.
    fn slot(&self, key: &PoolKey) -> Option<Arc<Mutex<Option<PoolEntry>>>> {
        self.entries.get(key).map(|e| e.value().clone())
    }

    /// Whether `slot` is still the value the map holds for `key`.
    fn is_current(&self, key: &PoolKey, slot: &Arc<Mutex<Option<PoolEntry>>>) -> bool {
        self.slot(key)
            .is_some_and(|current| Arc::ptr_eq(&current, slot))
    }

    /// Attach this call to the keyed slot and return it **locked**.
    ///
    /// A newly created slot is locked *before* it is inserted: `sweep()` and
    /// `evict_oldest_idle()` treat a lockable empty slot as garbage, and they
    /// must never be able to detach the slot a caller is about to fill. A
    /// detached slot would swallow the dialed connection — no caching and no
    /// single-flight, silently.
    ///
    /// Existing slots are locked and then checked against the map, so a slot
    /// evicted while we waited is never written into either.
    ///
    /// `None` means "no slot available": the pool is at capacity with every
    /// slot in use (or the map is churning through evictions), so the caller
    /// should serve this stream on its own connection.
    async fn attach(
        &self,
        key: &PoolKey,
    ) -> Option<tokio::sync::OwnedMutexGuard<Option<PoolEntry>>> {
        /// Re-attach rounds before giving up on the pool for one stream.
        /// Reaching this bound needs concurrent eviction of the same key on
        /// every round, so it only guards against pathological churn.
        const MAX_ATTACH_ROUNDS: usize = 16;

        for _ in 0..MAX_ATTACH_ROUNDS {
            if let Some(slot) = self.slot(key) {
                let guard = slot.clone().lock_owned().await;
                if self.is_current(key, &slot) {
                    return Some(guard);
                }
                // Evicted while we waited for the lock: retry the lookup so we
                // never dial into a slot the map no longer holds.
                drop(guard);
                continue;
            }

            if !self.make_room() {
                return None;
            }

            // Lock the candidate before publishing it: from the moment the
            // map holds this slot, `sweep`/`evict_oldest_idle` cannot take it
            // (their `try_lock` fails) while we dial into it.
            let fresh = Arc::new(Mutex::new(None));
            let fresh_guard = fresh
                .clone()
                .try_lock_owned()
                .expect("a brand-new slot is uncontended");
            let slot = self
                .entries
                .entry(key.clone())
                .or_insert_with(|| fresh.clone())
                .value()
                .clone();
            if Arc::ptr_eq(&slot, &fresh) && self.is_current(key, &slot) {
                return Some(fresh_guard);
            }
            // Another caller published a slot first (or ours was evicted right
            // after insertion): drop our lock and use whatever is there now.
            drop(fresh_guard);
        }
        None
    }

    /// Whether one more entry may be inserted, sweeping and evicting one idle
    /// entry when the pool is at capacity.
    fn make_room(&self) -> bool {
        if self.entries.len() < self.max_entries {
            return true;
        }
        self.sweep();
        if self.entries.len() < self.max_entries {
            return true;
        }
        self.evict_oldest_idle()
    }

    /// Drop exactly one idle-or-oldest entry to free a slot.
    ///
    /// Returns `false` when every entry is locked by an in-flight caller, or
    /// when the removals below lost their race with one.
    fn evict_oldest_idle(&self) -> bool {
        // One snapshot pass. A held slot is invisible here (`try_lock` fails),
        // and every decision is re-validated under the slot lock below, so a
        // caller that locked or refreshed a slot in between keeps it.
        let mut stale: Option<PoolKey> = None;
        let mut oldest: Option<(PoolKey, Instant)> = None;
        for e in self.entries.iter() {
            let Ok(guard) = e.value().try_lock() else {
                continue;
            };
            let is_stale = self.is_stale(guard.as_ref());
            let last_used = guard.as_ref().map(|entry| entry.last_used);
            drop(guard);
            if is_stale {
                stale.get_or_insert_with(|| e.key().clone());
            } else if let Some(last_used) = last_used
                && oldest.as_ref().is_none_or(|(_, t)| last_used < *t)
            {
                oldest = Some((e.key().clone(), last_used));
            }
        }
        if let Some(key) = stale
            && self.remove_stale(&key, b"idle")
        {
            return true;
        }
        let Some((key, _)) = oldest else {
            return false;
        };
        // Capacity eviction of a healthy entry detaches it without closing it:
        // streams are still running on that connection, and closing here killed
        // them. The last handle closes it when it is dropped.
        self.detach(&key)
    }

    /// Whether a slot's contents are garbage: no entry, a closed connection, or
    /// a connection idle past `idle_ttl`.
    fn is_stale(&self, entry: Option<&PoolEntry>) -> bool {
        match entry {
            None => true,
            Some(entry) => {
                entry.conn.close_reason().is_some() || entry.last_used.elapsed() >= self.idle_ttl
            }
        }
    }

    /// Remove `key` when it is still stale, as one atomic step, and close the
    /// connection it held (it is already dead or past its TTL).
    ///
    /// The re-check runs under the slot lock *and* the `DashMap` shard lock, so
    /// a slot a caller holds — dialing into it — is left alone, and an entry
    /// refreshed since the sweeper's snapshot is re-examined instead of trusted.
    /// No map access happens inside the closure: `DashMap` holds the shard lock
    /// for its duration, and touching the map there would deadlock.
    ///
    /// Returns whether the slot was taken out of the map.
    fn remove_stale(&self, key: &PoolKey, reason: &[u8]) -> bool {
        let mut removed: Option<PoolEntry> = None;
        let taken = self.entries.remove_if(key, |_, slot| {
            let Ok(mut guard) = slot.try_lock() else {
                return false;
            };
            if !self.is_stale(guard.as_ref()) {
                return false;
            }
            removed = guard.take();
            true
        });
        if taken.is_none() {
            return false;
        }
        // `close()` runs outside the shard lock: it wakes the connection's
        // tasks, and those must never need the shard we are holding.
        if let Some(entry) = removed {
            entry.conn.close(0u32.into(), reason);
        }
        true
    }

    /// Take `key` out of the map when no caller holds its slot, without closing
    /// the connection: the last handle closes it when it is dropped, and closing
    /// here would cut streams that are legitimately in flight.
    fn detach(&self, key: &PoolKey) -> bool {
        self.entries
            .remove_if(key, |_, slot| {
                let Ok(guard) = slot.try_lock() else {
                    return false;
                };
                drop(guard);
                true
            })
            .is_some()
    }

    /// Take one slot out of the map unconditionally and close its cached
    /// connection when the slot is lockable right now.
    ///
    /// The forced path: the provider's session is gone (drop, kick, revocation,
    /// heartbeat expiry), so the connection must not survive even a caller that
    /// holds its slot. Dropping the `Arc` is enough otherwise — the last
    /// in-flight user closes the connection when it is done.
    fn remove_forced(&self, key: &PoolKey, reason: &[u8]) {
        let Some((_, slot)) = self.entries.remove(key) else {
            return;
        };
        if let Ok(mut guard) = slot.try_lock()
            && let Some(entry) = guard.take()
        {
            entry.conn.close(0u32.into(), reason);
        }
    }

    /// Clear the cached connection for `key` when the slot still holds
    /// `conn`, and drop the now-empty slot from the map.
    ///
    /// Removing the key instead of leaving a lockable `None` behind means a
    /// concurrent `sweep()` cannot detach the slot while a waiter is about to
    /// fill it; waiters re-attach through [`ProviderConnPool::attach`].
    async fn clear_if_same(&self, key: &PoolKey, conn: &Connection) {
        let Some(slot) = self.slot(key) else {
            return;
        };
        let mut guard = slot.lock().await;
        let same = guard
            .as_ref()
            .is_some_and(|entry| entry.conn.stable_id() == conn.stable_id());
        if same {
            *guard = None;
            drop(guard);
            self.entries
                .remove_if(key, |_, cur| Arc::ptr_eq(cur, &slot));
        }
    }

    /// Dial a provider, bounded by `timeout`.
    async fn connect(
        &self,
        provider: EndpointId,
        alpn: &[u8],
        timeout: Duration,
    ) -> anyhow::Result<Connection> {
        match tokio::time::timeout(
            timeout,
            self.endpoint.connect(EndpointAddr::new(provider), alpn),
        )
        .await
        {
            Ok(Ok(conn)) => {
                debug!(provider = %provider.fmt_short(), "provider pool: dialed provider");
                Ok(conn)
            }
            Ok(Err(e)) => Err(anyhow::Error::new(e)).with_context(|| {
                format!("provider pool: connect to {} failed", provider.fmt_short())
            }),
            Err(_) => Err(anyhow::anyhow!(
                "provider pool: connect to {} timed out after {timeout:?}",
                provider.fmt_short()
            )),
        }
    }
}

/// Open one bi-stream on `conn`, bounded by `timeout`.
async fn open_stream(
    conn: &Connection,
    timeout: Duration,
) -> anyhow::Result<(SendStream, RecvStream)> {
    match tokio::time::timeout(timeout, conn.open_bi()).await {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(e)) => Err(anyhow::Error::new(e)).context("provider pool: open_bi failed"),
        Err(_) => {
            // A dead or wedged connection surfaces as `None` in `sweep()` and
            // is redialed by the next caller; warn so it is visible.
            warn!("provider pool: open_bi timed out after {timeout:?}");
            Err(anyhow::anyhow!(
                "provider pool: open_bi timed out after {timeout:?}"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An offline endpoint: the tests below never dial, they only need a pool.
    async fn test_pool(max_entries: usize) -> ProviderConnPool {
        let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(iroh::SecretKey::generate())
            .bind()
            .await
            .expect("bind an offline test endpoint");
        ProviderConnPool::with_limits(
            endpoint,
            Duration::from_secs(60),
            max_entries,
            Duration::from_secs(30),
        )
    }

    fn key(provider: EndpointId, service: &str) -> PoolKey {
        PoolKey {
            provider,
            service: service.into(),
        }
    }

    /// The race this guards: `sweep()` between the insert and the dial used to
    /// see a lockable empty slot and detach it, so the connection dialed next
    /// was stored in an orphan and neither cached nor single-flighted.
    #[tokio::test]
    async fn sweep_never_detaches_a_slot_that_is_being_filled() {
        let pool = test_pool(8).await;
        let key = key(iroh::SecretKey::generate().public(), "web");

        let guard = pool.attach(&key).await.expect("the pool has room");
        let slot = pool.slot(&key).expect("attach publishes the slot");

        // The caller now dials while holding `guard`; a sweeper in that window
        // must not be able to take the slot away.
        pool.sweep();
        assert!(
            pool.is_current(&key, &slot),
            "a slot a caller is filling must survive a sweep"
        );

        // Once the caller is done and the slot is empty, it really is garbage.
        drop(guard);
        pool.sweep();
        assert!(
            !pool.is_current(&key, &slot),
            "an abandoned empty slot is evicted by the sweeper"
        );
    }

    /// Same invariant for the capacity path: `evict_oldest_idle()` must skip a
    /// slot in use instead of removing it, and must free it once released.
    #[tokio::test]
    async fn eviction_skips_a_slot_that_is_being_filled() {
        let pool = test_pool(1).await;
        let first = key(iroh::SecretKey::generate().public(), "web");
        let second = key(iroh::SecretKey::generate().public(), "api");

        let guard = pool.attach(&first).await.expect("the pool has room");
        let slot = pool.slot(&first).expect("attach publishes the slot");

        // The only slot is held by an in-flight caller: no room can be made
        // without detaching it, so the pool reports "serve unpooled".
        assert!(
            pool.attach(&second).await.is_none(),
            "the pool must not evict a slot that is being filled"
        );
        assert!(pool.is_current(&first, &slot));

        // Releasing the empty slot makes room again.
        drop(guard);
        assert!(
            pool.attach(&second).await.is_some(),
            "a released slot is evictable and makes room"
        );
    }

    /// A provider that accepts a connection and holds it open, so a dialed
    /// connection stays healthy for the duration of a test.
    #[derive(Debug)]
    struct HoldConn;

    impl iroh::protocol::ProtocolHandler for HoldConn {
        async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
            conn.closed().await;
            Ok(())
        }

        async fn shutdown(&self) {}
    }

    /// A pool that can really dial a provider: two endpoints on one in-memory
    /// lookup, and a router that accepts `meshly-core/web`. Keep the router
    /// alive for the duration of the test — dropping it cancels the handler.
    async fn pool_with_provider(
        max_entries: usize,
    ) -> (ProviderConnPool, EndpointId, iroh::protocol::Router) {
        use iroh::address_lookup::memory::MemoryLookup;
        use iroh::protocol::Router;
        use meshly_core_test_support::test_endpoint_in_lookup_offline;

        let dir = tempfile::tempdir().expect("tempdir");
        let lookup = Arc::new(MemoryLookup::new());
        let (provider, _) = test_endpoint_in_lookup_offline(dir.path(), lookup.clone())
            .await
            .expect("bind the provider endpoint");
        let router = Router::builder(provider.clone())
            .accept(
                alpn_for_service("web").expect("a valid service name"),
                Arc::new(HoldConn),
            )
            .spawn();
        let (dialer, _) = test_endpoint_in_lookup_offline(dir.path(), lookup)
            .await
            .expect("bind the dialing endpoint");
        let pool = ProviderConnPool::with_limits(
            dialer,
            Duration::from_secs(60),
            max_entries,
            Duration::from_secs(30),
        );
        (pool, provider.id(), router)
    }

    /// The race the phase-1/phase-2 split in `sweep()` and
    /// `evict_oldest_idle()` leaves open: both decide staleness in one pass and
    /// remove in a second, and the second pass never re-checks. A caller that
    /// refreshes the slot in between — the normal case once an entry ages past
    /// the idle TTL — loses a live connection: the entry is dropped from the
    /// map and `close()` kills every stream on it.
    ///
    /// This drives phase 2 directly, which is exactly what both sweepers call
    /// after taking their phase-1 snapshot. It must fail until the removal
    /// re-validates the entry under the slot lock (or the snapshot and the
    /// removal become one atomic step). If a fix splits "forced" removal
    /// (`evict_provider`) from "re-validating" removal, point this at the
    /// sweeper's variant — the invariant belongs to the sweeper, not to the
    /// primitive's name.
    #[tokio::test]
    async fn a_stale_sweep_decision_must_not_evict_a_refreshed_entry() {
        let (pool, provider, _router) = pool_with_provider(8).await;

        let stream = pool
            .open_bi(provider, "web", true, Duration::from_secs(15))
            .await
            .expect("the pool dials the provider");
        let conn = stream.conn.clone();
        let key = key(provider, "web");
        let slot = pool.slot(&key).expect("the dial is cached");

        assert!(
            pool.is_current(&key, &slot),
            "precondition: the dial is cached in the map"
        );
        assert!(
            conn.close_reason().is_none(),
            "precondition: the cached connection is healthy"
        );

        // Phase 2 of a sweep whose phase 1 saw this slot as stale (idle past
        // the TTL, closed, or empty) — before the caller refreshed it.
        pool.remove_stale(&key, b"idle");

        let still_cached = pool.is_current(&key, &slot);
        let closed = conn.close_reason().is_some();
        assert!(
            still_cached && !closed,
            "a sweep decision must not act on a stale snapshot: \
             entry still cached = {still_cached}, connection closed = {closed}"
        );
    }

    /// Capacity eviction frees a slot; it must not close the connection it took
    /// out. `close()` there killed streams that were still in flight on a
    /// healthy connection — the opposite of what a full pool may do.
    #[tokio::test]
    async fn capacity_eviction_must_not_close_a_healthy_connection() {
        let (pool, provider, _router) = pool_with_provider(1).await;

        let stream = pool
            .open_bi(provider, "web", true, Duration::from_secs(15))
            .await
            .expect("the pool dials the provider");
        let conn = stream.conn.clone();
        drop(stream);

        assert!(pool.evict_oldest_idle(), "a healthy entry is evictable");

        let closed = conn.close_reason().is_some();
        assert!(
            !closed,
            "capacity eviction must detach, not close: connection closed = {closed}"
        );
        assert!(pool.is_empty(), "the slot really is free");
    }

    /// `invalidate()` runs on every stream-level handshake failure on a
    /// *reused* connection (see `http::open_relay_tunnel`). Only a connection
    /// that is really dead may be closed: closing a healthy one tears down every
    /// sibling stream multiplexed on it.
    #[tokio::test]
    async fn invalidate_must_not_close_a_healthy_connection() {
        let (pool, provider, _router) = pool_with_provider(8).await;

        let stream = pool
            .open_bi(provider, "web", true, Duration::from_secs(15))
            .await
            .expect("the pool dials the provider");
        let conn = stream.conn.clone();
        let key = key(provider, "web");
        let slot = pool.slot(&key).expect("the dial is cached");

        pool.invalidate(provider, "web", &conn).await;

        let still_cached = pool.is_current(&key, &slot);
        let closed = conn.close_reason().is_some();
        assert!(!still_cached, "the failed entry must leave the pool");
        assert!(
            !closed,
            "a stream-level failure must not close the shared connection: \
             connection closed = {closed}"
        );
    }
}
