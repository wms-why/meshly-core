//! The global public-endpoint table and its publish critical section.
//!
//! `published` is the single source of truth for which public uuids exist and
//! for the one-uuid-per-service rule; there is no per-service mirror. The
//! publish lock serialises the "count, decide, then insert" step and is never
//! held across an `.await`.

use std::collections::HashSet;

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use iroh::EndpointId;
use meshly_core_common::config::PublishPolicyConfig;
use meshly_core_common::group::GroupId;
use meshly_core_common::policy::DenyReason;

/// One published public endpoint. `provider_id` is redundant with the
/// group's `ServiceRecord`; keeping it here lets a lookup answer without
/// re-walking groups, and lets `unpublish` verify ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedEndpoint {
    pub uuid: String,
    /// Group display name, for logs and `--status` only. Two isolated groups
    /// may legitimately share one (decision G2), so this is never an
    /// identity — use `scope_key` for that.
    pub group: String,
    /// The owning group's opaque identity. The value that `publish` /
    /// `unpublish` / `drop_session` compare, so same-named groups can never
    /// interfere with each other's public endpoints.
    pub group_id: GroupId,
    pub service: String,
    pub provider_id: EndpointId,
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
    /// Policy denied the publish (capability or quota).
    #[error("publish denied by server policy: {0}")]
    PolicyDenied(DenyReason),
}

#[derive(Debug)]
pub(crate) struct PublishTable {
    /// Public HTTP endpoints, keyed by uuid. Global, not per group: a uuid is
    /// a DNS label on one base domain, so two groups must not be able to
    /// claim the same one.
    published: DashMap<String, PublishedEndpoint>,
    /// Serialises the "count published endpoints, decide, then insert" step.
    ///
    /// Without it, two concurrent `Publish` frames can both observe
    /// `published.len() == publish_max_endpoints - 1` and both insert. Never
    /// held across an `.await`.
    publish_lock: std::sync::Mutex<()>,
}

impl PublishTable {
    pub(crate) fn new() -> Self {
        Self {
            published: DashMap::new(),
            publish_lock: std::sync::Mutex::new(()),
        }
    }

    /// Run `f` while holding the publish critical-section lock.
    pub(crate) fn with_lock<R>(&self, f: impl FnOnce(&Self) -> R) -> R {
        // Never held across an `.await`: this is a pure in-memory section.
        let _guard = match self.publish_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(self)
    }

    /// Resolve a public uuid to the endpoint it points at.
    pub(crate) fn lookup(&self, uuid: &str) -> Option<PublishedEndpoint> {
        self.published.get(uuid).map(|e| e.clone())
    }

    /// Snapshot of every published endpoint, sorted by uuid.
    pub(crate) fn snapshot(&self) -> Vec<PublishedEndpoint> {
        let mut out: Vec<PublishedEndpoint> =
            self.published.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        out
    }

    /// Number of distinct published public endpoints.
    pub(crate) fn count(&self) -> usize {
        self.published.len()
    }

    /// Whether this exact publish call is a no-op reconnect re-publish.
    pub(crate) fn is_already_published(
        &self,
        group_id: &GroupId,
        service: &str,
        provider: EndpointId,
        uuid: &str,
    ) -> bool {
        self.published.get(uuid).is_some_and(|cur| {
            cur.group_id == *group_id && cur.service == service && cur.provider_id == provider
        })
    }

    /// Published endpoints whose uuid is absent from `allowlist`, sorted by
    /// uuid.
    pub(crate) fn unlisted(&self, allowlist: &[PublishPolicyConfig]) -> Vec<PublishedEndpoint> {
        let listed: HashSet<&str> = allowlist.iter().map(|row| row.uuid.as_str()).collect();
        let mut out: Vec<PublishedEndpoint> = self
            .published
            .iter()
            .filter(|e| !listed.contains(e.value().uuid.as_str()))
            .map(|e| e.value().clone())
            .collect();
        out.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        out
    }

    /// The public uuid currently attached to `service` in `group_id`, if any.
    pub(crate) fn service_uuid(&self, group_id: &GroupId, service: &str) -> Option<String> {
        self.published
            .iter()
            .find(|e| {
                let cur = e.value();
                cur.group_id == *group_id && cur.service == service
            })
            .map(|e| e.key().clone())
    }

    /// Insert `entry` unless the same triple already occupies its uuid.
    ///
    /// Caller must hold [`PublishTable::with_lock`]. A different service or
    /// provider reusing the uuid is rejected.
    pub(crate) fn insert_entry(
        &self,
        uuid: &str,
        entry: PublishedEndpoint,
    ) -> Result<(), PublishError> {
        match self.published.entry(uuid.to_string()) {
            Entry::Vacant(v) => {
                v.insert(entry);
                Ok(())
            }
            Entry::Occupied(o) => {
                let cur = o.get();
                let same = cur.group_id == entry.group_id
                    && cur.service == entry.service
                    && cur.provider_id == entry.provider_id;
                if same {
                    Ok(())
                } else {
                    Err(PublishError::UuidTaken)
                }
            }
        }
    }

    /// Remove the endpoint for `uuid`, returning the removed entry.
    pub(crate) fn remove_by_uuid(&self, uuid: &str) -> Option<PublishedEndpoint> {
        self.published.remove(uuid).map(|(_, entry)| entry)
    }

    /// Remove the endpoint currently attached to `service` in `group_id`.
    ///
    /// When `provider` is given, only that provider's endpoint is removed.
    pub(crate) fn remove_service(
        &self,
        group_id: &GroupId,
        service: &str,
        provider: Option<EndpointId>,
    ) -> Option<PublishedEndpoint> {
        let uuid = self.published.iter().find_map(|e| {
            let cur = e.value();
            let matches = cur.group_id == *group_id
                && cur.service == service
                && provider.is_none_or(|p| cur.provider_id == p);
            matches.then(|| e.key().clone())
        })?;
        let (_, removed) = self.published.remove_if(&uuid, |_, cur| {
            cur.group_id == *group_id
                && cur.service == service
                && provider.is_none_or(|p| cur.provider_id == p)
        })?;
        Some(removed)
    }
}
