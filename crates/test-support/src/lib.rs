//! Shared test infrastructure for meshly-core integration tests.
//!
//! Every helper here binds an endpoint with an explicit `identity_path` inside a
//! `tempfile::tempdir()`. Never call `meshly_core_common::load_or_generate()`
//! (the no-arg variant) from a test: that touches the developer's real
//! `<config_dir>/meshly-core/identity.key`.
//!
//! The `identity_path` argument is documentation — the endpoint uses an
//! in-memory `SecretKey` — but passing a path inside a tempdir is the canonical
//! signal that the test is not touching the developer's real identity. It is
//! reserved for future identity-persistence tests.

use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::protocol::{ProtocolHandler, Router};
use iroh::{Endpoint, SecretKey};

/// Bind a fresh endpoint with a new in-memory `SecretKey`.
pub async fn test_endpoint(identity_path: &Path) -> Result<(Endpoint, SecretKey)> {
    let _ = identity_path;
    let key = SecretKey::generate();
    let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(key.clone())
        .bind()
        .await?;
    Ok((endpoint, key))
}

/// Spin up a provider endpoint with a Router accepting `alpn` and `handler`.
///
/// The caller must keep `router` alive for the duration of the test; dropping
/// it cancels the handler.
///
/// `handler` is a concrete `Arc<T>` (where `T: ProtocolHandler`) rather than
/// `Arc<dyn ProtocolHandler>` because `ProtocolHandler` is not dyn-compatible
/// in iroh 1.0 (its methods return `impl Future<...>`). The blanket impl
/// `ProtocolHandler for Arc<T>` in iroh means `Arc<T>: Into<Box<dyn
/// DynProtocolHandler>>`, which is what `RouterBuilder::accept` requires.
pub async fn test_provider<T>(
    identity_path: &Path,
    alpn: Vec<u8>,
    handler: Arc<T>,
) -> Result<(Endpoint, Router)>
where
    T: ProtocolHandler + 'static,
{
    let (ep, _key) = test_endpoint(identity_path).await?;
    let router = Router::builder(ep.clone()).accept(alpn, handler).spawn();
    Ok((ep, router))
}

// ---------------------------------------------------------------------------
// Control-plane helpers
// ---------------------------------------------------------------------------
//
// `test_endpoint` binds with the default address lookup (pkarr + DNS). Tests
// that resolve a remote `EndpointId` through those discovery services need
// network access and therefore fail in a sandboxed CI runner. Control-plane
// tests register a handler and connect to it from another endpoint using only
// the public key (`EndpointAddr::new`), so they need a non-network lookup: the
// helpers below share one in-memory `MemoryLookup` between every endpoint and
// register each bound endpoint in it.

/// Build an endpoint that uses a shared in-memory `MemoryLookup` for peer
/// discovery. The endpoint's `EndpointAddr` is registered in the lookup, so
/// other endpoints sharing it can find this one by `EndpointId` alone.
pub async fn test_endpoint_in_lookup(
    identity_path: &Path,
    lookup: Arc<MemoryLookup>,
) -> Result<(Endpoint, SecretKey)> {
    let _ = identity_path;
    let key = SecretKey::generate();
    let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
        .address_lookup(lookup.clone())
        .secret_key(key.clone())
        .bind()
        .await?;
    lookup.add_endpoint_info(endpoint.addr());
    Ok((endpoint, key))
}

/// Same, but with none of n0's discovery services.
///
/// `presets::N0` publishes to and resolves from n0's DNS (pkarr), so
/// `Endpoint::connect` to an `EndpointId` the `MemoryLookup` cannot resolve
/// still succeeds once the peer has published itself — no relay required. A
/// test that asserts "this dial must fail because the local lookup has no
/// addresses for it" is then only as reliable as that DNS round-trip: it passed
/// locally, where the lookup was slow or blocked, and failed on CI. `Minimal`
/// installs only the crypto provider, so an unknown id really has no route and
/// a known one is reached through the supplied lookup alone.
pub async fn test_endpoint_in_lookup_offline(
    identity_path: &Path,
    lookup: Arc<MemoryLookup>,
) -> Result<(Endpoint, SecretKey)> {
    let _ = identity_path;
    let key = SecretKey::generate();
    let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .address_lookup(lookup.clone())
        .secret_key(key.clone())
        .bind()
        .await?;
    lookup.add_endpoint_info(endpoint.addr());
    Ok((endpoint, key))
}

/// Spin up a provider endpoint using a shared `MemoryLookup`.
pub async fn test_provider_in_lookup<T>(
    identity_path: &Path,
    alpn: Vec<u8>,
    handler: Arc<T>,
    lookup: Arc<MemoryLookup>,
) -> Result<(Endpoint, Router)>
where
    T: ProtocolHandler + 'static,
{
    let (ep, _key) = test_endpoint_in_lookup(identity_path, lookup).await?;
    let router = Router::builder(ep.clone()).accept(alpn, handler).spawn();
    Ok((ep, router))
}
