//! Node-group data-plane multi-key tests.
//!
//! A provider accepts either one explicit `shared_secret` **or** the
//! `data_key` of every group it is exposed to — never both. These tests drive
//! the real `ExposeHandler` + `handshake::server_handshake` over a live QUIC
//! connection, so the constant-time multi-secret path is exercised end to
//! end.

mod common;

#[path = "../src/expose.rs"]
mod expose;
#[path = "../src/handshake.rs"]
mod handshake;

use std::net::SocketAddr;
use std::sync::Arc;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId};
use tempfile::tempdir;

use meshly_core_common::alpn::alpn_for_service;
use meshly_core_common::group::derive_data_key;
use meshly_core_common::protocol::{
    AUTH_ERR_BAD_PROOF, AUTH_ERR_OK, AuthErr, AuthNonce, AuthOk, AuthProof, Frame, compute_proof,
};

use crate::expose::{ExposeHandler, ExposeSpec};

const SERVICE: &str = "nas";

/// Start a provider with the given accepted secrets, returning its endpoint,
/// router and the shared lookup the consumer must use.
async fn spawn_provider(accepted_secrets: Vec<Vec<u8>>) -> (Endpoint, Router, Arc<MemoryLookup>) {
    let lookup = Arc::new(MemoryLookup::new());
    let (endpoint, router) = spawn_provider_in(accepted_secrets, lookup.clone()).await;
    (endpoint, router, lookup)
}

/// Same, but on an existing lookup (so several providers share one namespace).
async fn spawn_provider_in(
    accepted_secrets: Vec<Vec<u8>>,
    lookup: Arc<MemoryLookup>,
) -> (Endpoint, Router) {
    let backend: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handler = Arc::new(ExposeHandler {
        spec: Arc::new(ExposeSpec {
            name: SERVICE.to_string(),
            local_addr: backend,
            accepted_secrets,
            server_node_id: iroh::SecretKey::generate().public(),
            public: false,
        }),
    });
    let dir = tempdir().unwrap();
    let (endpoint, router) = common::test_provider_in_lookup(
        dir.path(),
        alpn_for_service(SERVICE).unwrap(),
        handler,
        lookup,
    )
    .await
    .unwrap();
    (endpoint, router)
}

async fn make_consumer(lookup: Arc<MemoryLookup>) -> Endpoint {
    let dir = tempdir().unwrap();
    common::test_endpoint_in_lookup(dir.path(), lookup)
        .await
        .unwrap()
        .0
}

/// Dial the provider and complete the HMAC exchange with `proof_secret`.
///
/// Returns `Ok(())` on `AuthOk`, or the provider's `AuthErr`.
async fn dial_with(
    consumer: &Endpoint,
    provider: EndpointId,
    service: &str,
    proof_secret: &[u8],
) -> Result<(), AuthErr> {
    let conn = consumer
        .connect(
            iroh::EndpointAddr::new(provider),
            &alpn_for_service(service).unwrap(),
        )
        .await
        .expect("dial provider");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
    Frame::AuthHello
        .write_to(&mut send)
        .await
        .expect("write auth hello");
    let nonce = match Frame::read_from(&mut recv).await.expect("read nonce") {
        Frame::AuthNonce(AuthNonce { nonce }) => nonce,
        Frame::AuthErr(err) => return Err(err),
        other => panic!("unexpected frame before nonce: {other:?}"),
    };
    let proof = compute_proof(proof_secret, service, &nonce);
    Frame::AuthProof(AuthProof { mac: proof })
        .write_to(&mut send)
        .await
        .expect("write proof");
    match Frame::read_from(&mut recv).await {
        Ok(Frame::AuthOk(AuthOk)) => Ok(()),
        Ok(Frame::AuthErr(err)) => Err(err),
        // The provider writes `AuthErr` and then drops the connection; QUIC
        // may deliver the close before the bytes, so a lost connection after
        // a proof is an auth rejection too. That is exactly how the
        // production `is_auth_error` classifier treats it.
        Err(_) => Err(AuthErr {
            code: AUTH_ERR_BAD_PROOF,
            reason: "connection lost after proof".into(),
        }),
        Ok(other) => panic!("unexpected frame after proof: {other:?}"),
    }
}

#[tokio::test]
async fn group_data_keys_are_accepted_without_an_explicit_secret() {
    let home_key = derive_data_key("home", "home-pw").unwrap();
    let work_key = derive_data_key("work", "work-pw").unwrap();
    assert_ne!(home_key, work_key);

    // The provider is exposed to both groups, so it accepts both data keys.
    let (provider, router, lookup) =
        spawn_provider(vec![home_key.to_vec(), work_key.to_vec()]).await;
    let consumer = make_consumer(lookup).await;

    for key in [&home_key, &work_key] {
        dial_with(&consumer, provider.id(), SERVICE, key)
            .await
            .unwrap_or_else(|err| panic!("group data_key must be accepted: {err:?}"));
    }

    router.shutdown().await.ok();
}

#[tokio::test]
async fn an_unrelated_group_data_key_is_rejected() {
    let home_key = derive_data_key("home", "home-pw").unwrap();
    let outsider_key = derive_data_key("other", "other-pw").unwrap();

    let (provider, router, lookup) = spawn_provider(vec![home_key.to_vec()]).await;
    let consumer = make_consumer(lookup).await;

    let err = dial_with(&consumer, provider.id(), SERVICE, &outsider_key)
        .await
        .expect_err("a non-member group key must be rejected");
    assert_eq!(err.code, AUTH_ERR_BAD_PROOF);

    router.shutdown().await.ok();
}

#[tokio::test]
async fn an_explicit_shared_secret_rejects_the_group_data_key() {
    let group_key = derive_data_key("home", "home-pw").unwrap();
    let explicit = b"per-service-lock".to_vec();

    // Configuration says this service has its own secret. The handshake
    // accepted-list must therefore contain *only* the explicit secret.
    let (provider, router, lookup) = spawn_provider(vec![explicit.clone()]).await;
    let consumer = make_consumer(lookup).await;

    dial_with(&consumer, provider.id(), SERVICE, &explicit)
        .await
        .expect("the explicit secret must be accepted");

    let err = dial_with(&consumer, provider.id(), SERVICE, &group_key)
        .await
        .expect_err("the group data_key must NOT be accepted once a service secret is set");
    assert_eq!(err.code, AUTH_ERR_BAD_PROOF);

    router.shutdown().await.ok();
}

#[tokio::test]
async fn an_empty_accept_list_rejects_everything() {
    let key = derive_data_key("home", "home-pw").unwrap();
    let (provider, router, lookup) = spawn_provider(Vec::new()).await;
    let consumer = make_consumer(lookup).await;

    let err = dial_with(&consumer, provider.id(), SERVICE, &key)
        .await
        .expect_err("no accepted secrets means no peer can connect");
    assert_eq!(err.code, AUTH_ERR_BAD_PROOF);

    router.shutdown().await.ok();
}

/// Two providers using the same service name but different group keys stay
/// isolated: the key that opens one does not open the other.
#[tokio::test]
async fn same_service_name_in_two_groups_is_isolated_by_data_key() {
    let home_key = derive_data_key("home", "home-pw").unwrap();
    let work_key = derive_data_key("work", "work-pw").unwrap();

    // One lookup so each consumer can reach either provider; isolation must
    // come from the data keys, not from the inability to dial.
    let lookup = Arc::new(MemoryLookup::new());
    let (home_provider, home_router) =
        spawn_provider_in(vec![home_key.to_vec()], lookup.clone()).await;
    let (work_provider, work_router) =
        spawn_provider_in(vec![work_key.to_vec()], lookup.clone()).await;

    let home_consumer = make_consumer(lookup.clone()).await;
    let work_consumer = make_consumer(lookup).await;

    dial_with(&home_consumer, home_provider.id(), SERVICE, &home_key)
        .await
        .expect("home consumer opens home provider");
    dial_with(&work_consumer, work_provider.id(), SERVICE, &work_key)
        .await
        .expect("work consumer opens work provider");

    let err = dial_with(&work_consumer, home_provider.id(), SERVICE, &work_key)
        .await
        .expect_err("the work key must not open the home provider");
    assert_eq!(err.code, AUTH_ERR_BAD_PROOF);
    assert_eq!(AUTH_ERR_OK, 0);

    home_router.shutdown().await.ok();
    work_router.shutdown().await.ok();
}
