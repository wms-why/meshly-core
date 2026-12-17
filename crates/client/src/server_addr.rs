//! Lazily resolved control-plane address shared by the control loops, the
//! consumers and the background discovery refresh.

use std::sync::Arc;

use anyhow::Result;
use iroh::EndpointAddr;
use meshly_core_common::config::ResolvedServerTarget;
use tokio::sync::RwLock;

use crate::discovery::DiscoveryOptions;
use crate::status::ControlPlaneStatus;

/// A shared cell holding the control plane's identity plus its dial hints.
///
/// The startup path resolves discovery once and seeds the cell, while later
/// users (control loops, relay dials) can ask for the current address and run
/// resolution on demand when the cell is still empty. A failed resolution is
/// never cached, so the next attempt retries discovery.
pub struct ServerAddrCell {
    target: ResolvedServerTarget,
    options: Option<DiscoveryOptions>,
    current: RwLock<Option<EndpointAddr>>,
    resolved_control_plane: RwLock<Option<ControlPlaneStatus>>,
}

impl ServerAddrCell {
    pub fn new(
        target: ResolvedServerTarget,
        options: Option<DiscoveryOptions>,
        initial: Option<EndpointAddr>,
    ) -> Arc<Self> {
        Arc::new(Self {
            target,
            options,
            current: RwLock::new(initial),
            resolved_control_plane: RwLock::new(None),
        })
    }

    /// The currently cached address, without running discovery.
    pub async fn current(&self) -> Option<EndpointAddr> {
        self.current.read().await.clone()
    }

    /// The control-plane metadata from the most recent successful resolution.
    pub async fn resolved_control_plane(&self) -> Option<ControlPlaneStatus> {
        self.resolved_control_plane.read().await.clone()
    }

    /// Return the cached address, or resolve discovery and cache the result.
    ///
    /// Resolution failures are returned to the caller and leave the cell
    /// empty so a later attempt tries again.
    pub async fn resolve(&self) -> Result<EndpointAddr> {
        if let Some(addr) = self.current().await {
            return Ok(addr);
        }
        let resolved = match &self.options {
            Some(options) => crate::discovery::resolve_with(&self.target, options).await?,
            None => crate::discovery::resolve(&self.target).await?,
        };
        let addr = resolved.endpoint_addr()?;
        let metadata = ControlPlaneStatus::from_resolved(&resolved);
        *self.current.write().await = Some(addr.clone());
        *self.resolved_control_plane.write().await = Some(metadata);
        Ok(addr)
    }

    /// Replace the cached address and its control-plane metadata, e.g. from a
    /// background discovery refresh.
    pub async fn set(&self, addr: EndpointAddr, control_plane: Option<ControlPlaneStatus>) {
        *self.current.write().await = Some(addr);
        *self.resolved_control_plane.write().await = control_plane;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::config::ServerTargetMode;

    fn static_target(node_id: Option<String>) -> ResolvedServerTarget {
        ResolvedServerTarget {
            mode: ServerTargetMode::SelfHosted,
            url: None,
            node_id,
            region: None,
            addrs: Vec::new(),
            relay_url: None,
        }
    }

    #[tokio::test]
    async fn set_replaces_current_address() {
        let old = iroh::SecretKey::from_bytes(&[1u8; 32]).public();
        let new = iroh::SecretKey::from_bytes(&[2u8; 32]).public();
        let cell = ServerAddrCell::new(
            static_target(Some(meshly_core_common::canonical_node_id(&old))),
            None,
            Some(EndpointAddr::new(old)),
        );
        assert_eq!(cell.current().await.expect("initial address").id, old);
        cell.set(EndpointAddr::new(new), None).await;
        assert_eq!(cell.current().await.expect("updated address").id, new);
    }

    #[tokio::test]
    async fn resolve_populates_empty_cell_static() {
        let id = iroh::SecretKey::from_bytes(&[3u8; 32]).public();
        let cell = ServerAddrCell::new(
            static_target(Some(meshly_core_common::canonical_node_id(&id))),
            None,
            None,
        );
        let resolved = cell.resolve().await.expect("static target resolves");
        assert_eq!(resolved.id, id);
        assert_eq!(cell.current().await.expect("cached").id, id);
        let control_plane = cell
            .resolved_control_plane()
            .await
            .expect("resolution cached its control-plane metadata");
        assert_eq!(
            control_plane.node_id.as_deref(),
            Some(meshly_core_common::canonical_node_id(&id).as_str())
        );
        assert_eq!(control_plane.mode, "self_hosted");
        assert_eq!(control_plane.source, "static");
        assert_eq!(control_plane.trust, "pinned_by_config");
    }

    #[tokio::test]
    async fn failed_resolve_is_not_cached() {
        let cell = ServerAddrCell::new(static_target(None), None, None);
        assert!(cell.resolve().await.is_err());
        assert!(cell.current().await.is_none());
        assert!(cell.resolved_control_plane().await.is_none());
    }
}
