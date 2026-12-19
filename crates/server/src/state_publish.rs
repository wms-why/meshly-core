//! ServerState orchestration for service registration and public endpoints.

use std::sync::Arc;

use iroh::EndpointId;
use meshly_core_common::config::PublishPolicyConfig;
use meshly_core_common::group::GroupId;
use meshly_core_common::policy::Decision;
use meshly_core_common::uuid::{redact_public_uuid, validate_public_uuid};

use crate::publish::{PublishError, PublishTable, PublishedEndpoint};
use crate::registry::{Group, RegisterError, ServerState};

impl ServerState {
    /// Remove the published uuid regardless of which node owns it.
    ///
    /// Returns `false` for an unknown uuid. The owning group is identified by
    /// [`PublishedEndpoint::group_id`], never the display name.
    pub fn unpublish_by_uuid(&self, uuid: &str) -> bool {
        let Some(entry) = self.publishes.remove_by_uuid(uuid) else {
            return false;
        };
        tracing::info!(
            uuid_prefix = %redact_public_uuid(uuid),
            scope_key_prefix = %self.registry.scope_key_prefix_for_group(&entry.group_id),
            "admin unpublished uuid"
        );
        true
    }

    /// Resolve a public uuid to the endpoint it points at.
    pub fn lookup_public(&self, uuid: &str) -> Option<PublishedEndpoint> {
        self.publishes.lookup(uuid)
    }

    /// Snapshot of every published endpoint, for `--status`.
    pub fn published_snapshot(&self) -> Vec<PublishedEndpoint> {
        self.publishes.snapshot()
    }

    /// Register a service under a group, cleaning any public endpoint the
    /// previous record had.
    pub fn register_service(
        &self,
        group: &Group,
        service: &str,
        provider: EndpointId,
        kind: Option<&str>,
        requires_service_secret: bool,
    ) -> Result<Option<EndpointId>, RegisterError> {
        let prev = group.register_service(service, provider, kind, requires_service_secret)?;
        if prev.is_some() {
            self.publishes.remove_service(&group.id, service, None);
        }
        Ok(prev.map(|r| r.provider_id))
    }

    /// Publish one already-registered service at `uuid` without a policy
    /// callback.
    ///
    /// Tooling/tests only. The gated server path is
    /// [`ServerState::publish_checked`], which evaluates the policy while
    /// holding the publish lock.
    #[allow(dead_code)]
    pub fn publish(
        &self,
        group_key: &str,
        service: &str,
        provider: EndpointId,
        uuid: &str,
    ) -> Result<PublishedEndpoint, PublishError> {
        self.publish_checked(group_key, service, provider, uuid, |_, _| Decision::Allow)
    }

    /// Publish with an atomic policy check.
    ///
    /// `decide(already_published, published_count)` runs under the publish
    /// lock, together with the insert, so two
    /// concurrent `Publish` frames can never both pass a
    /// `publish_max_endpoints` check and overshoot the cap. The callback sees
    /// the *exact* current count and whether this call is an idempotent
    /// re-publish, so the quota can exempt reconnects.
    ///
    /// Rules:
    ///
    /// - `uuid` must pass [`validate_public_uuid`];
    /// - the caller must be the provider of `service` in `group`
    ///   (nobody publishes somebody else's service);
    /// - the uuid is globally unique. Re-publishing the *same* triple is
    ///   idempotent (that is what a control-plane reconnect does); a
    ///   different service or provider reusing the uuid is rejected;
    /// - one service can carry at most one uuid.
    pub fn publish_checked<F>(
        &self,
        group_key: &str,
        service: &str,
        provider: EndpointId,
        uuid: &str,
        decide: F,
    ) -> Result<PublishedEndpoint, PublishError>
    where
        F: FnOnce(bool, u64) -> Decision,
    {
        let group_id = self
            .registry
            .resolve_group_id(group_key)
            .unwrap_or_else(|| GroupId::new(group_key));
        self.publishes.with_lock(|published| {
            let already_published =
                published.is_already_published(&group_id, service, provider, uuid);
            let published_count = published.count() as u64;
            if let Decision::Deny(reason) = decide(already_published, published_count) {
                return Err(PublishError::PolicyDenied(reason));
            }

            self.publish_unlocked(published, &group_id, service, provider, uuid)
        })
    }

    /// The actual insert, called only with the publish lock held.
    fn publish_unlocked(
        &self,
        published: &PublishTable,
        group_id: &GroupId,
        service: &str,
        provider: EndpointId,
        uuid: &str,
    ) -> Result<PublishedEndpoint, PublishError> {
        validate_public_uuid(uuid).map_err(|_| PublishError::InvalidUuid)?;

        let group = self
            .registry
            .group_by_id(group_id)
            .ok_or(PublishError::ServiceNotRegistered)?;
        let record = group
            .services
            .get(service)
            .ok_or(PublishError::ServiceNotRegistered)?;
        if record.provider_id != provider {
            return Err(PublishError::NotOwner);
        }
        drop(record);
        if let Some(existing) = published.service_uuid(&group.id, service)
            && existing != uuid
        {
            return Err(PublishError::ServiceAlreadyPublished(existing));
        }

        let entry = PublishedEndpoint {
            uuid: uuid.to_string(),
            group: group.display_name(),
            group_id: group.id.clone(),
            service: service.to_string(),
            provider_id: provider,
        };
        published.insert_entry(uuid, entry.clone())?;
        Ok(entry)
    }

    /// Withdraw a public endpoint. Only the provider that published it may
    /// revoke it; an unknown service or one that was never published is a
    /// no-op success so a best-effort `Unpublish` on shutdown never fails
    /// loudly.
    pub fn unpublish(
        &self,
        group_key: &str,
        service: &str,
        provider: EndpointId,
    ) -> Result<(), PublishError> {
        let group_id = self
            .registry
            .resolve_group_id(group_key)
            .ok_or(PublishError::ServiceNotRegistered)?;
        let group = self
            .registry
            .group_by_id(&group_id)
            .ok_or(PublishError::ServiceNotRegistered)?;
        let record = group
            .services
            .get(service)
            .ok_or(PublishError::ServiceNotRegistered)?;
        if record.provider_id != provider {
            return Err(PublishError::NotOwner);
        }
        drop(record);
        // Only remove the entry if it still points at this exact endpoint;
        // a re-publish under the same uuid raced in between is not ours to
        // delete. Compare the group identity, not the display name: two
        // isolated groups may share a name.
        self.publishes
            .remove_service(&group.id, service, Some(provider));
        Ok(())
    }

    /// Drop a session and everything it published.
    ///
    /// This is the one place that tears down both halves: the group's
    /// service table and the global uuid reverse map. If the group was
    /// ad-hoc and this was its last session, the group itself is reclaimed
    /// under the same write lock that `accept_session` uses.
    pub fn drop_session(&self, group: &Arc<Group>, client_id: EndpointId, session_id: u64) {
        // Compare-and-remove: if a reconnect installed a newer session for
        // this `(group, EndpointId)`, leave the new session, its services and
        // its published endpoints untouched.
        for service in self.registry.remove_session(group, client_id, session_id) {
            if let Some(entry) = self
                .publishes
                .remove_service(&group.id, &service, Some(client_id))
            {
                tracing::info!(service = %service, uuid_prefix = %redact_public_uuid(&entry.uuid),
                    "garbage-collected public endpoint from dropped session");
            }
        }

        // A provider that is now offline must not keep pooled tunnels: its next
        // reconnect dials fresh anyway, and a stale connection would make every
        // relayed stream wait out a dial timeout. This also covers heartbeat
        // expiry, which funnels through here.
        self.evict_pool_if_offline(client_id);

        self.registry.reclaim_group_if_empty(group);
    }

    /// Number of distinct published public endpoints.
    ///
    /// Gated publishing reads the count inside
    /// [`ServerState::publish_checked`] instead (under the publish lock);
    /// this is for tooling and tests.
    #[allow(dead_code)]
    pub fn published_count(&self) -> usize {
        self.publishes.count()
    }

    /// Whether this exact publish call is a no-op reconnect re-publish.
    ///
    /// A reconnect re-sends `Publish` for endpoints that are already live;
    /// those must not count against `publish_max_endpoints` again, otherwise a
    /// server at the cap would refuse every reconnect.
    pub fn is_already_published(
        &self,
        scope_key: &str,
        service: &str,
        provider: EndpointId,
        uuid: &str,
    ) -> bool {
        let group_id = self
            .registry
            .resolve_group_id(scope_key)
            .unwrap_or_else(|| GroupId::new(scope_key));
        self.publishes
            .is_already_published(&group_id, service, provider, uuid)
    }

    /// Published endpoints whose uuid is absent from `allowlist`, sorted by
    /// uuid. `--status` reports these so an operator flipping
    /// `admission = "allowlist"` can see exactly what will drop.
    pub fn unlisted_published(&self, allowlist: &[PublishPolicyConfig]) -> Vec<PublishedEndpoint> {
        self.publishes.unlisted(allowlist)
    }
}
