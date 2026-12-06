//! In-memory registry of groups, sessions, and services.
//!
//! Concurrency model: one `std::sync::RwLock<ServerStateInner>` guards the
//! group map. Inside each group we use `DashMap` for `sessions` and
//! `services` so that per-group lookups can proceed in parallel without
//! blocking the global lock. The lock is only held for HashMap lookups
//! and DashMap references; once handed out, no global lock is involved.
//!
//! Active relay streams register their rate-limit handles in the
//! `relay_rates` DashMap under a unique `stream_id`. This is the hook
//! future control-plane handlers will use to adjust the bandwidth cap
//! of an individual connection without restarting it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use dashmap::DashMap;
use iroh::{EndpointId, SecretKey};
use meshly_core_common::uuid::validate_public_uuid;

/// Top-level server state.
#[derive(Debug)]
pub struct ServerState {
    inner: RwLock<ServerStateInner>,
    /// Monotonic counter for relay stream ids. Stable for the lifetime
    /// of the server process; never reused.
    next_stream_id: AtomicU64,
    /// Active relay streams, keyed by `stream_id`. The value is the
    /// `Arc<AtomicU64>` rate handle the writer reads each refill.
    relay_rates: DashMap<u64, Arc<AtomicU64>>,
    /// Per-consumer reply-rate overrides from the server config. Looked
    /// up by the consumer's EndpointID when a new relay tunnel opens;
    /// consumers not listed fall back to the global default. `0` in
    /// the value means "unlimited for this consumer".
    relay_rate_overrides: HashMap<EndpointId, u64>,
    /// Public HTTP endpoints, keyed by uuid. **Global**, not per group:
    /// a uuid is a DNS label on one base domain, so two groups must not
    /// be able to claim the same one. Entries are only created through
    /// [`ServerState::publish`] and removed by `drop_session` /
    /// [`ServerState::unpublish`], which is what keeps the reverse map
    /// from outliving the service record it points at.
    published: DashMap<String, PublishedEndpoint>,
}

/// One published public endpoint. `provider_id` is redundant with the
/// group's `ServiceRecord`; keeping it here lets a lookup answer without
/// re-walking groups, and lets `unpublish` verify ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedEndpoint {
    pub uuid: String,
    pub group: String,
    pub service: String,
    pub provider_id: EndpointId,
}

struct ServerStateInner {
    groups: HashMap<String, Arc<Group>>,
}

// Manual Debug impl because the contents are mostly DashMap internals.
impl std::fmt::Debug for ServerStateInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerStateInner")
            .field("groups", &self.groups.keys().collect::<Vec<_>>())
            .finish()
    }
}

#[derive(Debug)]
pub struct Group {
    pub name: String,
    pub token: String,
    pub sessions: DashMap<EndpointId, Session>,
    pub services: DashMap<String, ServiceRecord>,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub last_heartbeat: Instant,
}

#[derive(Debug, Clone)]
pub struct ServiceRecord {
    pub provider_id: EndpointId,
    /// Set while this service is published on a public uuid. Mirrors the
    /// key of [`ServerState::published`] so `drop_session` and re-register
    /// can clean up without scanning the whole map.
    pub public_uuid: Option<String>,
}

impl ServerState {
    /// Build a fresh registry from the configured group definitions
    /// and the per-consumer rate overrides parsed out of the relay
    /// config. `rate_overrides` is a list of
    /// `(EndpointId, bytes_per_sec)`; entries with an unparseable
    /// `node_id` are skipped (the config validator should have caught
    /// those at load time).
    pub fn new(
        groups: &[meshly_core_common::config::GroupConfig],
        rate_overrides: &[(EndpointId, u64)],
    ) -> Arc<Self> {
        let mut map = HashMap::with_capacity(groups.len());
        for g in groups {
            map.insert(
                g.name.clone(),
                Arc::new(Group {
                    name: g.name.clone(),
                    token: g.group_token.clone(),
                    sessions: DashMap::new(),
                    services: DashMap::new(),
                }),
            );
        }
        assert!(
            !map.is_empty(),
            "server must have at least one group configured"
        );
        let mut overrides = HashMap::with_capacity(rate_overrides.len());
        for (id, bps) in rate_overrides {
            overrides.insert(*id, *bps);
        }
        Arc::new(Self {
            inner: RwLock::new(ServerStateInner { groups: map }),
            next_stream_id: AtomicU64::new(1),
            relay_rates: DashMap::new(),
            relay_rate_overrides: overrides,
            published: DashMap::new(),
        })
    }

    /// Look up a group by name. Returns `None` if unknown.
    pub fn group(&self, name: &str) -> Option<Arc<Group>> {
        self.inner.read().ok()?.groups.get(name).cloned()
    }

    /// Authenticate by group_token. In v1 the group_token doubles as the
    /// group identifier (groups are named by their token). Returns the
    /// matching group on success.
    pub fn authenticate(&self, token: &str) -> Option<Arc<Group>> {
        let inner = self.inner.read().ok()?;
        inner.groups.values().find(|g| g.token == token).cloned()
    }

    /// Resolve a service name within a group, returning the provider's
    /// endpoint id (None if the service is not currently registered).
    pub fn lookup_service(&self, group_name: &str, service: &str) -> Option<EndpointId> {
        self.group(group_name)?.services.get(service).map(|r| r.provider_id)
    }

    /// Resolve a public uuid to the endpoint it points at.
    ///
    /// This is the only lookup the HTTP ingress performs: everything else
    /// (service name, provider NodeID) stays internal and is never echoed
    /// to a visitor.
    pub fn lookup_public(&self, uuid: &str) -> Option<PublishedEndpoint> {
        self.published.get(uuid).map(|e| e.clone())
    }

    /// Snapshot of every published endpoint, for `--status`.
    pub fn published_snapshot(&self) -> Vec<PublishedEndpoint> {
        let mut out: Vec<PublishedEndpoint> =
            self.published.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        out
    }

    /// Register a service under a group, cleaning any public endpoint the
    /// previous record had.
    ///
    /// `Group::register_service` only knows the group-local table; the uuid
    /// reverse map lives on `ServerState`, so every production call goes
    /// through here. Re-registering (same provider, or a new one taking the
    /// name over) drops the old public mapping: the client re-publishes after
    /// a reconnect, and a stale uuid must never point at a service whose
    /// record was just replaced.
    pub fn register_service(
        &self,
        group: &Group,
        service: &str,
        provider: EndpointId,
    ) -> Result<Option<EndpointId>, RegisterError> {
        let prev = group.register_service(service, provider)?;
        if let Some(prev) = &prev
            && let Some(uuid) = &prev.public_uuid
        {
            self.published.remove(uuid);
        }
        Ok(prev.map(|r| r.provider_id))
    }

    /// Publish one already-registered service at `uuid`.
    ///
    /// Rules (v1):
    ///
    /// - `uuid` must pass [`validate_public_uuid`];
    /// - the caller must be the provider of `service` in `group` (nobody
    ///   publishes somebody else's service);
    /// - the uuid is globally unique. Re-publishing the *same* triple is
    ///   idempotent (that is what a control-plane reconnect does); a
    ///   different service or provider reusing the uuid is rejected;
    /// - one service can carry at most one uuid.
    ///
    /// No allow-list: v1 accepts any caller that already passed the group
    /// token, as long as it owns the service record.
    pub fn publish(
        &self,
        group_name: &str,
        service: &str,
        provider: EndpointId,
        uuid: &str,
    ) -> Result<PublishedEndpoint, PublishError> {
        validate_public_uuid(uuid).map_err(|_| PublishError::InvalidUuid)?;

        let group = self
            .group(group_name)
            .ok_or(PublishError::ServiceNotRegistered)?;
        let mut record = group
            .services
            .get_mut(service)
            .ok_or(PublishError::ServiceNotRegistered)?;
        if record.provider_id != provider {
            return Err(PublishError::NotOwner);
        }
        if let Some(existing) = &record.public_uuid
            && existing != uuid
        {
            return Err(PublishError::ServiceAlreadyPublished(existing.clone()));
        }

        let entry = PublishedEndpoint {
            uuid: uuid.to_string(),
            group: group_name.to_string(),
            service: service.to_string(),
            provider_id: provider,
        };
        match self.published.entry(uuid.to_string()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(entry.clone());
            }
            dashmap::mapref::entry::Entry::Occupied(o) => {
                let cur = o.get();
                let same = cur.group == group_name
                    && cur.service == service
                    && cur.provider_id == provider;
                if !same {
                    return Err(PublishError::UuidTaken);
                }
            }
        }
        record.public_uuid = Some(uuid.to_string());
        Ok(entry)
    }

    /// Withdraw a public endpoint. Only the provider that published it may
    /// revoke it; an unknown service or one that was never published is a
    /// no-op success so a best-effort `Unpublish` on shutdown never fails
    /// loudly.
    pub fn unpublish(
        &self,
        group_name: &str,
        service: &str,
        provider: EndpointId,
    ) -> Result<(), PublishError> {
        let group = self
            .group(group_name)
            .ok_or(PublishError::ServiceNotRegistered)?;
        let uuid = {
            let mut record = group
                .services
                .get_mut(service)
                .ok_or(PublishError::ServiceNotRegistered)?;
            if record.provider_id != provider {
                return Err(PublishError::NotOwner);
            }
            record.public_uuid.take()
        };
        if let Some(uuid) = uuid {
            // Only remove the reverse entry if it still points at this
            // exact endpoint; a re-publish under the same uuid raced in
            // between is not ours to delete.
            self.published
                .remove_if(&uuid, |_, cur| {
                    cur.group == group_name
                        && cur.service == service
                        && cur.provider_id == provider
                });
        }
        Ok(())
    }

    /// Drop a session and everything it published.
    ///
    /// This is the one place that tears down both halves: the group's
    /// service table and the global uuid reverse map.
    pub fn drop_session(&self, group: &Group, client_id: EndpointId) {
        for (service, uuid) in group.drop_session(client_id) {
            if let Some(uuid) = uuid {
                self.published
                    .remove_if(&uuid, |_, cur| cur.provider_id == client_id);
                tracing::info!(service = %service, uuid_prefix = %&uuid[..8.min(uuid.len())],
                    "garbage-collected public endpoint from dropped session");
            }
        }
    }

    /// List of (group_name, service_name, provider_id) tuples.
    pub fn dump_services(&self) -> Vec<(String, String, EndpointId)> {
        let mut out = Vec::new();
        let inner = match self.inner.read() {
            Ok(i) => i,
            Err(_) => return out,
        };
        for (gname, group) in inner.groups.iter() {
            for entry in group.services.iter() {
                out.push((gname.clone(), entry.key().clone(), entry.value().provider_id));
            }
        }
        out
    }

    /// Number of active sessions across all groups.
    pub fn session_count(&self) -> usize {
        self.inner
            .read()
            .map(|i| i.groups.values().map(|g| g.sessions.len()).sum())
            .unwrap_or(0)
    }

    /// Per-consumer reply-rate override, if one was configured for
    /// this consumer's NodeID. Returns `None` if no override is set;
    /// the caller should fall back to its default.
    ///
    /// The returned `u64` is bytes per second. `0` means unlimited
    /// for this specific consumer.
    pub fn lookup_relay_rate_override(&self, consumer: EndpointId) -> Option<u64> {
        self.relay_rate_overrides.get(&consumer).copied()
    }

    /// Snapshot of every per-consumer rate override, as
    /// `(EndpointId, bytes_per_sec)`. Useful for `--status`.
    pub fn relay_rate_overrides_snapshot(&self) -> Vec<(EndpointId, u64)> {
        self.relay_rate_overrides
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect()
    }

    // -------------------------------------------------------------------
    // Relay-stream bookkeeping (the "dynamic per-connection rate" hook)
    // -------------------------------------------------------------------

    /// Allocate a fresh `stream_id` for a new relay task. Ids are
    /// monotonic and never reused within a process lifetime.
    pub fn alloc_stream_id(&self) -> u64 {
        self.next_stream_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Register a relay task's rate handle under `stream_id`. The
    /// handle is what a future control-plane message will mutate to
    /// adjust this connection's bandwidth cap at runtime.
    pub fn register_relay_rate(&self, stream_id: u64, handle: Arc<AtomicU64>) {
        self.relay_rates.insert(stream_id, handle);
    }

    /// Remove a relay's rate handle when the task ends. Idempotent.
    pub fn unregister_relay_rate(&self, stream_id: u64) {
        self.relay_rates.remove(&stream_id);
    }

    /// Dynamically update the reply bandwidth cap of a single relay
    /// connection. Returns `true` if `stream_id` was found and updated.
    ///
    /// This is the hook future admin / control-plane messages will use.
    /// `0` disables throttling for that connection; any positive value
    /// caps the reply stream at that many bytes per second.
    #[allow(dead_code)] // exposed for the forthcoming control-plane admin path
    pub fn update_relay_rate(&self, stream_id: u64, bytes_per_sec: u64) -> bool {
        if let Some(h) = self.relay_rates.get(&stream_id) {
            h.store(bytes_per_sec, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Snapshot of `(stream_id, current_bps)` for every active relay.
    /// Useful for `--status` style introspection.
    pub fn relay_rates_snapshot(&self) -> Vec<(u64, u64)> {
        self.relay_rates
            .iter()
            .map(|e| (*e.key(), e.value().load(Ordering::Relaxed)))
            .collect()
    }
}

impl Group {
    /// Register a service. If the service was already registered by another
    /// client, returns the previous record so the caller can log the
    /// conflict and clean up any public uuid it carried.
    ///
    /// The name is validated with the same rule set the ALPN and config
    /// use; a client cannot smuggle a name that would not pass
    /// `alpn_for_service` (the old check was only `len <= 32`).
    pub fn register_service(
        &self,
        service: &str,
        provider: EndpointId,
    ) -> Result<Option<ServiceRecord>, RegisterError> {
        meshly_core_common::alpn::validate_service_name(service)
            .map_err(|_| RegisterError::BadName)?;
        let prev = self.services.insert(
            service.to_string(),
            ServiceRecord {
                provider_id: provider,
                public_uuid: None,
            },
        );
        Ok(prev)
    }

    /// Insert or update a session for `client`.
    pub fn touch_session(&self, client_id: EndpointId) {
        let mut entry = self.sessions.entry(client_id).or_insert_with(|| Session {
            last_heartbeat: Instant::now(),
        });
        entry.last_heartbeat = Instant::now();
    }

    /// Drop a session (and any services registered by it).
    ///
    /// Returns every removed `(service, public_uuid)` so
    /// [`ServerState::drop_session`] can clean the uuid reverse map that
    /// lives one level up.
    pub fn drop_session(&self, client_id: EndpointId) -> Vec<(String, Option<String>)> {
        self.sessions.remove(&client_id);
        let to_remove: Vec<(String, Option<String>)> = self
            .services
            .iter()
            .filter(|e| e.value().provider_id == client_id)
            .map(|e| (e.key().clone(), e.value().public_uuid.clone()))
            .collect();
        for (svc, _) in &to_remove {
            self.services.remove(svc);
            tracing::info!(service = %svc, provider = %client_id.fmt_short(),
                "garbage-collected service from dropped session");
        }
        to_remove
    }
}

/// Reasons a service registration can be rejected.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error("invalid service name")]
    BadName,
}

/// Reasons a publish request can be rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublishError {
    #[error("uuid is not a canonical lowercase v4 uuid")]
    InvalidUuid,
    #[error("service is not registered")]
    ServiceNotRegistered,
    #[error("service belongs to a different provider")]
    NotOwner,
    #[error("uuid is already in use")]
    UuidTaken,
    #[error("service is already published at {0}")]
    ServiceAlreadyPublished(String),
}

/// Identity bootstrap helper: load or generate the server's secret key.
pub fn load_identity(identity_path: Option<&std::path::Path>) -> anyhow::Result<(SecretKey, String)> {
    let (key, paths) = match identity_path {
        Some(p) => meshly_core_common::load_or_generate_at(p)?,
        None => meshly_core_common::load_or_generate()?,
    };
    let node_id = key.public().to_string();
    tracing::info!(node_id = %node_id, identity = %paths.key_file.display(),
        "server identity ready");
    Ok((key, node_id))
}