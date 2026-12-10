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
    /// never dropped. `conn` itself is always closed — the caller has proven
    /// it unusable, and closing releases the QUIC state now rather than when
    /// the last handle happens to drop.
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
        conn.close(0u32.into(), b"stale");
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
            self.remove_and_close(&key, b"evicted");
        }
    }

    /// Drop entries that are empty, closed, or idle past `idle_ttl`.
    pub fn sweep(&self) {
        let stale: Vec<PoolKey> = self
            .entries
            .iter()
            .filter_map(|e| {
                let guard = e.value().try_lock().ok()?;
                let stale = match guard.as_ref() {
                    None => true,
                    Some(entry) => {
                        entry.conn.close_reason().is_some()
                            || entry.last_used.elapsed() >= self.idle_ttl
                    }
                };
                stale.then(|| e.key().clone())
            })
            .collect();
        for key in stale {
            self.remove_and_close(&key, b"idle");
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
    /// Returns `false` when every entry is locked by an in-flight caller.
    fn evict_oldest_idle(&self) -> bool {
        let mut oldest: Option<(PoolKey, Instant)> = None;
        for e in self.entries.iter() {
            let Ok(guard) = e.value().try_lock() else {
                continue;
            };
            let Some(entry) = guard.as_ref() else {
                let key = e.key().clone();
                drop(guard);
                drop(e);
                self.remove_and_close(&key, b"idle");
                return true;
            };
            if entry.conn.close_reason().is_some() || entry.last_used.elapsed() >= self.idle_ttl {
                let key = e.key().clone();
                drop(guard);
                drop(e);
                self.remove_and_close(&key, b"idle");
                return true;
            }
            if oldest.as_ref().is_none_or(|(_, t)| entry.last_used < *t) {
                oldest = Some((e.key().clone(), entry.last_used));
            }
        }
        let Some((key, _)) = oldest else {
            return false;
        };
        self.remove_and_close(&key, b"capacity");
        true
    }

    /// Take one slot out of the map and close its cached connection when the
    /// slot is lockable right now. Dropping the `Arc` is enough otherwise: the
    /// last in-flight user closes the connection when it is done.
    fn remove_and_close(&self, key: &PoolKey, reason: &[u8]) {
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
}
