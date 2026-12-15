//! Admin control plane integration tests.
//!
//! They drive `meshly_core_server` directly — the same modules the binary
//! links — so nothing here duplicates production code.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use ed25519_dalek::SigningKey;
use iroh::{EndpointId, SecretKey};
use meshly_core_common::admin::{
    AdminCommandRequest, AdminPolicyBundle, ManagedGroupSpec, RevocationKind, RevocationRequest,
    RevokedJtiEntry, sign_request,
};
use meshly_core_common::config::{
    AdminConfig, GroupConfig, GroupsPolicyConfig, PublishPolicyConfig,
};
use meshly_core_common::license::{
    LICENSE_SCHEMA_VERSION, LicensePayload, LicenseState, ServerMode,
};
use meshly_core_common::policy::{
    Capability, CapabilitySet, Policy, PolicySource, PublishAdmission, QuotaTable,
};
use meshly_core_common::protocol::CONTROL_ERR_SCOPE_REVOKED;
use meshly_core_server::{admin, audit, ctl, registry, store};
use serde_json::Value;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use meshly_core_server::admin::AdminServer;
use meshly_core_server::policy::{ClockFn, PolicyEngine, SessionAuth};
use meshly_core_server::registry::{GroupKind, ServerState};
use meshly_core_server::store::PolicyStore;

const SCOPE_A: &str = "g1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SCOPE_B: &str = "g1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const UUID: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

fn free_engine() -> Arc<PolicyEngine> {
    PolicyEngine::new_with_explicit_caps(Policy::default_free(), LicenseState::None, false)
}

fn license_payload(mode: ServerMode, caps: CapabilitySet) -> LicensePayload {
    let now = meshly_core_common::license::now_secs();
    LicensePayload {
        schema_version: LICENSE_SCHEMA_VERSION,
        license_id: "lic-admin".into(),
        subject: "acme".into(),
        plan: "pro".into(),
        mode,
        capabilities: caps,
        quotas: QuotaTable::default(),
        issued_at: now - 60,
        expires_at: now + 86_400,
        node_ids: Vec::new(),
    }
}

fn pro_license() -> LicenseState {
    let payload = license_payload(
        ServerMode::Standalone,
        [Capability::Metrics, Capability::AuditExport]
            .into_iter()
            .collect(),
    );
    let remaining_secs = payload.expires_at - meshly_core_common::license::now_secs();
    LicenseState::Valid {
        payload,
        remaining_secs,
    }
}

fn managed_license_with_clock(now: Arc<AtomicI64>) -> (LicenseState, ClockFn) {
    let clock_now = now.clone();
    let clock: ClockFn = Arc::new(move || clock_now.load(Ordering::SeqCst));
    let base = now.load(Ordering::SeqCst);
    let mut payload = license_payload(
        ServerMode::Managed,
        [
            Capability::Metrics,
            Capability::AuditExport,
            Capability::AdminRemote,
        ]
        .into_iter()
        .collect(),
    );
    payload.issued_at = base - 60;
    payload.expires_at = base + 60;
    let remaining_secs = 60;
    (
        LicenseState::Valid {
            payload,
            remaining_secs,
        },
        clock,
    )
}

fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn test_state() -> Arc<ServerState> {
    ServerState::new(
        &[GroupConfig {
            name: "static".into(),
            password: None,
            group_token: Some("static-token".into()),
        }],
        &GroupsPolicyConfig::default(),
        &[],
    )
}

fn test_store(dir: &Path) -> Arc<PolicyStore> {
    Arc::new(PolicyStore::new(&dir.join("state")))
}

fn server(
    state: Arc<ServerState>,
    policy: Arc<PolicyEngine>,
    audit: Arc<audit::AuditLog>,
    store: Arc<PolicyStore>,
) -> Arc<AdminServer> {
    AdminServer::new(
        SecretKey::generate().public(),
        state,
        policy,
        audit,
        store,
        None,
        Vec::new(),
        None,
    )
}

/// Start a plain-HTTP admin listener and return its address + shutdown.
async fn start_http(server: Arc<AdminServer>) -> (std::net::SocketAddr, CancellationToken) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        let _ = server.serve_loopback(addr, c).await;
    });
    // The bind happens inside the task; wait until it accepts.
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    (addr, cancel)
}

async fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> (u16, Value) {
    let body = body.unwrap_or_default();
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    read_response(&mut stream).await
}

async fn read_response<S>(stream: &mut S) -> (u16, Value)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..pos]);
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = String::from_utf8_lossy(&raw[pos + 4..]);
    let value = serde_json::from_str(body.trim()).unwrap_or(Value::Null);
    (status, value)
}

fn policy_bundle(rev: u64) -> AdminPolicyBundle {
    let mut policy = Policy::default_free();
    policy.rev = rev;
    policy.capabilities.insert(Capability::Metrics);
    policy.publish_admission = PublishAdmission::Allowlist;
    AdminPolicyBundle {
        policy,
        publish_allowlist: Some(vec![PublishPolicyConfig {
            uuid: UUID.into(),
            provider: None,
            max_conns: 8,
            bytes_per_sec: 0,
            idle_timeout_secs: 30,
        }]),
        groups: Some(vec![ManagedGroupSpec {
            scope_key: SCOPE_A.into(),
            display_name: "home".into(),
        }]),
        revoked_scopes: None,
        revoked_jtis: Vec::new(),
        groups_declarative: false,
    }
}

async fn seed_session(
    state: &Arc<ServerState>,
    policy: &Arc<PolicyEngine>,
    scope: &str,
    node: EndpointId,
) -> Arc<registry::Group> {
    state
        .upsert_managed_group(scope, "home")
        .expect("managed group");
    let group = state
        .accept_session(scope, node, "node".into(), policy.session_caps(), policy)
        .expect("session accepted");
    state
        .register_service(&group, "ssh", node, Some("tcp"), false)
        .unwrap();
    group
}

// ---------------------------------------------------------------------
// 1. Policy apply: monotonic rev, live effects, atomic persistence
// ---------------------------------------------------------------------

#[tokio::test]
async fn policy_apply_is_monotonic_persistent_and_live() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let store = test_store(dir.path());
    let audit = audit::AuditLog::new();
    let (addr, cancel) =
        start_http(server(state.clone(), policy.clone(), audit, store.clone())).await;

    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&policy_bundle(1)).unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rev"], 1);

    // Live effects: policy document, allowlist, managed group.
    assert_eq!(policy.current().rev, 1);
    assert_eq!(policy.current().source, PolicySource::Remote);
    assert_eq!(policy.publish_allowlist().len(), 1);
    let group = state.group_by_scope_key(SCOPE_A).expect("group created");
    assert_eq!(group.kind(), GroupKind::Managed);

    // Atomic persistence.
    let stored = store.load().unwrap().expect("policy.json written");
    assert_eq!(stored.policy.rev, 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(store.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    for stale in [1, 0] {
        let (status, body) = http(
            addr,
            "POST",
            "/admin/v1/policy",
            Some(&serde_json::to_vec(&policy_bundle(stale)).unwrap()),
        )
        .await;
        assert_eq!(status, 409, "rev {stale}: {body}");
        assert_eq!(body["error"], "stale_rev");
        assert_eq!(body["current_rev"], 1);
        assert_eq!(body["received_rev"], stale);
    }

    // A restart simulation: a fresh engine/registry loads the same file with
    // no TTL and no connection required.
    let restored_policy = free_engine();
    let restored_state = test_state();
    let bundle = store.load().unwrap().unwrap();
    store::apply_bundle(&restored_state, &restored_policy, &bundle).unwrap();
    assert_eq!(restored_policy.current().rev, 1);
    assert!(restored_state.group_by_scope_key(SCOPE_A).is_some());
    assert_eq!(restored_policy.publish_allowlist().len(), 1);

    cancel.cancel();
}

// ---------------------------------------------------------------------
// 2. Snapshot + audit gating and pagination
// ---------------------------------------------------------------------

#[tokio::test]
async fn snapshot_works_on_free_but_audit_export_requires_a_license() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let audit = audit::AuditLog::new();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit.clone(),
        test_store(dir.path()),
    ))
    .await;

    let (status, body) = http(addr, "GET", "/admin/v1/snapshot", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rev"], 0);
    assert_eq!(body["mode"], "standalone");
    assert_eq!(body["supported_capabilities"].as_array().unwrap().len(), 7);

    for i in 0..2 {
        audit.record_denial(
            audit::DenialEntry::new(
                "publish_denied",
                meshly_core_common::policy::DenyReason::PolicyDenied,
            )
            .node(&format!("{i:064x}")),
        );
    }
    let (status, body) = http(addr, "GET", "/admin/v1/audit?since=0", None).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "not_licensed");

    // A Pro license unlocks export, and the cursor paginates events.
    policy.set_license(pro_license());
    let (status, body) = http(addr, "GET", "/admin/v1/audit?since=0", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["events"].as_array().unwrap().len(), 2);
    assert_eq!(body["latest_seq"], 2);
    let first = body["events"][0]["seq"].as_u64().unwrap();
    let (status, body) = http(addr, "GET", &format!("/admin/v1/audit?since={first}"), None).await;
    assert_eq!(status, 200);
    assert_eq!(body["events"].as_array().unwrap().len(), 1);
    assert_eq!(body["events"][0]["seq"], 2);

    cancel.cancel();
}

// ---------------------------------------------------------------------
// 3. Dynamic groups: delete cleanup + revocation + reconnect refusal
// ---------------------------------------------------------------------

#[tokio::test]
async fn deleting_a_managed_group_kicks_cleans_and_blocks_reconnect() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let audit = audit::AuditLog::new();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit,
        test_store(dir.path()),
    ))
    .await;

    let node = SecretKey::generate().public();
    let group = seed_session(&state, &policy, SCOPE_A, node).await;
    let token = group.session_cancel(node).unwrap();
    state
        .publish(SCOPE_A, "ssh", node, UUID)
        .expect("published");
    assert_eq!(state.session_count(), 1);
    assert!(state.lookup_public(UUID).is_some());

    let (status, body) = http(
        addr,
        "DELETE",
        &format!("/admin/v1/groups/{SCOPE_A}?revoke=true&reason=rotated"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["deleted"], true);

    assert!(token.is_cancelled(), "live session cancelled");
    assert_eq!(state.session_count(), 0);
    assert!(state.group_by_scope_key(SCOPE_A).is_none());
    assert!(state.lookup_public(UUID).is_none(), "no dangling uuid");

    // Reconnect is refused, even with ad-hoc groups enabled elsewhere.
    let err = state
        .accept_session(SCOPE_A, node, "node".into(), policy.session_caps(), &policy)
        .unwrap_err();
    assert_eq!(err.code, CONTROL_ERR_SCOPE_REVOKED);
    assert!(err.reason.contains("rotated"));

    // Deleting an unknown / static group is a 404, never a static delete.
    let (status, _) = http(addr, "DELETE", "/admin/v1/groups/static-token", None).await;
    assert_eq!(status, 404);
    assert!(state.group_by_scope_key("static-token").is_some());

    cancel.cancel();
}

#[tokio::test]
async fn invalid_bundle_is_a_400_and_changes_nothing() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let store = test_store(dir.path());
    let (addr, cancel) = start_http(server(
        state,
        policy.clone(),
        audit::AuditLog::new(),
        store.clone(),
    ))
    .await;

    // Valid policy/rev, but an invalid managed-group scope key.
    let mut bundle = policy_bundle(9);
    bundle.groups = Some(vec![ManagedGroupSpec {
        scope_key: "not-a-derived-key".into(),
        display_name: "broken".into(),
    }]);
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&bundle).unwrap()),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    // Neither rev nor the allowlist advanced, and nothing was persisted.
    assert_eq!(policy.current().rev, 0);
    assert!(policy.publish_allowlist().is_empty());
    assert!(store.load().unwrap().is_none());

    // An invalid allowlist row is also a pure 400.
    let mut bundle = policy_bundle(9);
    bundle.groups = None;
    bundle.publish_allowlist = Some(vec![PublishPolicyConfig {
        uuid: "not-a-uuid".into(),
        provider: None,
        max_conns: 8,
        bytes_per_sec: 0,
        idle_timeout_secs: 30,
    }]);
    let (status, _) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&bundle).unwrap()),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(policy.current().rev, 0);
    assert!(store.load().unwrap().is_none());

    cancel.cancel();
}

#[tokio::test]
async fn concurrent_policy_apply_never_persists_a_stale_rev() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let store = test_store(dir.path());
    let (addr, cancel) = start_http(server(
        state,
        policy.clone(),
        audit::AuditLog::new(),
        store.clone(),
    ))
    .await;

    let two = serde_json::to_vec(&policy_bundle(2)).unwrap();
    let three = serde_json::to_vec(&policy_bundle(3)).unwrap();
    let (a, b) = tokio::join!(
        http(addr, "POST", "/admin/v1/policy", Some(&two)),
        http(addr, "POST", "/admin/v1/policy", Some(&three)),
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    // One applies, the other is either stale (if it lost the race to a higher
    // rev) or applies after it. Never two conflicting non-409s out of order.
    assert!(statuses.contains(&200), "{statuses:?}");
    assert_eq!(policy.current().rev, 3);
    assert_eq!(store.load().unwrap().unwrap().policy.rev, 3);

    cancel.cancel();
}

#[tokio::test]
async fn oversized_admin_body_is_413() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state,
        policy,
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;

    let body = vec![b' '; meshly_core_server::admin::MAX_ADMIN_BODY_BYTES + 1];
    let (status, _) = http(addr, "POST", "/admin/v1/policy", Some(&body)).await;
    assert_eq!(status, 413);
    cancel.cancel();
}

#[tokio::test]
async fn group_delete_percent_decodes_the_reason() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy,
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;
    state.upsert_managed_group(SCOPE_A, "home").unwrap();

    let (status, body) = http(
        addr,
        "DELETE",
        &format!("/admin/v1/groups/{SCOPE_A}?revoke=true&reason=password%20rotated"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let revoked = state.revoked_scopes_snapshot();
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].1, "password rotated");
    cancel.cancel();
}

#[tokio::test]
async fn upserting_a_group_twice_updates_in_place() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy,
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;

    let body = serde_json::to_vec(&meshly_core_common::admin::UpsertGroupRequest {
        scope_key: SCOPE_A.into(),
        display_name: "home".into(),
    })
    .unwrap();
    let (status, _) = http(addr, "POST", "/admin/v1/groups", Some(&body)).await;
    assert_eq!(status, 200);
    let (status, _) = http(addr, "POST", "/admin/v1/groups", Some(&body)).await;
    assert_eq!(status, 200);

    // A static scope may not be overwritten.
    let body = serde_json::to_vec(&meshly_core_common::admin::UpsertGroupRequest {
        scope_key: "static-token".into(),
        display_name: "nope".into(),
    })
    .unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/groups", Some(&body)).await;
    assert_eq!(status, 400, "{value}");
    assert_eq!(
        state.group_by_scope_key("static-token").unwrap().kind(),
        GroupKind::Static
    );

    cancel.cancel();
}

// ---------------------------------------------------------------------
// 4. Commands: kick / unpublish / rotate / relay rate
// ---------------------------------------------------------------------

#[tokio::test]
async fn commands_kick_unpublish_rotate_and_set_rate() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;

    // kick
    let node = SecretKey::generate().public();
    let group = seed_session(&state, &policy, SCOPE_A, node).await;
    let token = group.session_cancel(node).unwrap();
    let body = serde_json::to_vec(&AdminCommandRequest::Kick {
        node_id: meshly_core_common::canonical_node_id(&node),
        scope_key: Some(SCOPE_A.into()),
    })
    .unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/command", Some(&body)).await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["kicked"], 1);
    assert!(token.is_cancelled());

    // unpublish
    let node2 = SecretKey::generate().public();
    seed_session(&state, &policy, SCOPE_A, node2).await;
    state.publish(SCOPE_A, "ssh", node2, UUID).unwrap();
    let body = serde_json::to_vec(&AdminCommandRequest::Unpublish { uuid: UUID.into() }).unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/command", Some(&body)).await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["removed"], true);
    assert!(state.lookup_public(UUID).is_none());
    let g = state.group_by_scope_key(SCOPE_A).unwrap();
    assert!(g.services.get("ssh").unwrap().public_uuid.is_none());

    // rotate-group-token: old revoked/kicked, new managed
    let old_token = g.session_cancel(node2).unwrap();
    let body = serde_json::to_vec(&AdminCommandRequest::RotateGroupToken {
        old_scope_key: SCOPE_A.into(),
        new_scope_key: SCOPE_B.into(),
        display_name: Some("home2".into()),
        reason: Some("rotated".into()),
    })
    .unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/command", Some(&body)).await;
    assert_eq!(status, 200, "{value}");
    assert!(old_token.is_cancelled());
    assert!(state.is_scope_revoked(SCOPE_A));
    assert!(state.group_by_scope_key(SCOPE_A).is_none());
    assert_eq!(
        state.group_by_scope_key(SCOPE_B).unwrap().kind(),
        GroupKind::Managed
    );

    // set-relay-rate: live stream + future override
    let stream_id = state.alloc_stream_id();
    let rate = Arc::new(std::sync::atomic::AtomicU64::new(1));
    state.register_relay_rate(stream_id, rate.clone());
    let body = serde_json::to_vec(&AdminCommandRequest::SetRelayRate {
        stream_id: Some(stream_id),
        node_id: Some(meshly_core_common::canonical_node_id(&node2)),
        bytes_per_sec: 4096,
    })
    .unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/command", Some(&body)).await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(rate.load(Ordering::Relaxed), 4096);
    assert_eq!(state.lookup_relay_rate_override(node2), Some(4096));

    // No target is a 400.
    let body = serde_json::to_vec(&AdminCommandRequest::SetRelayRate {
        stream_id: None,
        node_id: None,
        bytes_per_sec: 1,
    })
    .unwrap();
    let (status, _) = http(addr, "POST", "/admin/v1/command", Some(&body)).await;
    assert_eq!(status, 400);

    cancel.cancel();
}

#[tokio::test]
async fn failed_rotate_still_persists_the_old_scope_revocation() {
    let dir = tempdir().unwrap();
    let old_scope = meshly_core_common::group::derive_scope_key("static-old", "pw-old").unwrap();
    let new_scope = meshly_core_common::group::derive_scope_key("static-new", "pw-new").unwrap();
    let state = ServerState::new(
        &[
            GroupConfig {
                name: "static-old".into(),
                password: Some("pw-old".into()),
                group_token: None,
            },
            GroupConfig {
                name: "static-new".into(),
                password: Some("pw-new".into()),
                group_token: None,
            },
        ],
        &GroupsPolicyConfig::default(),
        &[],
    );
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;

    let body = serde_json::to_vec(&AdminCommandRequest::RotateGroupToken {
        old_scope_key: old_scope.clone(),
        new_scope_key: new_scope.clone(),
        display_name: Some("renamed".into()),
        reason: Some("rotation failed".into()),
    })
    .unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/command", Some(&body)).await;
    assert_eq!(
        status, 400,
        "state-side collision must reject the rotate: {value}"
    );

    // The old static group still uses the old scope, but the durable
    // revocation was already written before the state-side failure.
    assert!(state.group_by_scope_key(&old_scope).is_some());
    let revocations =
        meshly_core_server::revocations::RevocationStore::new(&dir.path().join("state"));
    let now = meshly_core_common::admin::now_secs();
    let loaded = revocations.load(now).unwrap();
    assert!(
        loaded
            .iter()
            .any(|e| e.kind == RevocationKind::Scope && e.target == old_scope),
        "durable store must contain the old scope after failed rotate: {loaded:?}"
    );
    cancel.cancel();
}

// ---------------------------------------------------------------------
// 5. Revocations: scope / token / node
// ---------------------------------------------------------------------

#[tokio::test]
async fn revocations_reject_scope_token_and_node() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;

    let node = SecretKey::generate().public();
    state.upsert_managed_group(SCOPE_A, "home").unwrap();
    state
        .accept_session(SCOPE_A, node, "n".into(), policy.session_caps(), &policy)
        .unwrap();

    let revoke = |kind, target: &str| {
        serde_json::to_vec(&RevocationRequest {
            kind,
            target: target.to_string(),
            reason: Some("test".into()),
            expires_at: None,
        })
        .unwrap()
    };

    // node: kicks the live node and refuses reconnect
    let body = revoke(
        RevocationKind::Node,
        &meshly_core_common::canonical_node_id(&node),
    );
    let (status, value) = http(addr, "POST", "/admin/v1/revocations", Some(&body)).await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["kicked"], 1);
    let err = state
        .accept_session(SCOPE_A, node, "n".into(), policy.session_caps(), &policy)
        .unwrap_err();
    assert_eq!(err.code, CONTROL_ERR_SCOPE_REVOKED);
    assert_eq!(err.reason, "node revoked");

    // token
    let body = revoke(RevocationKind::Token, "legacy-token");
    let (status, _) = http(addr, "POST", "/admin/v1/revocations", Some(&body)).await;
    assert_eq!(status, 200);
    let other = SecretKey::generate().public();
    let err = state
        .accept_session(
            "legacy-token",
            other,
            "n".into(),
            policy.session_caps(),
            &policy,
        )
        .unwrap_err();
    assert_eq!(err.code, CONTROL_ERR_SCOPE_REVOKED);
    assert!(err.reason.contains("token revoked"));

    // scope
    let body = revoke(RevocationKind::Scope, SCOPE_B);
    let (status, _) = http(addr, "POST", "/admin/v1/revocations", Some(&body)).await;
    assert_eq!(status, 200);
    assert!(state.is_scope_revoked(SCOPE_B));

    // expired node revocation is lifted by the clock
    let node2 = SecretKey::generate().public();
    state.revoke_node(node2, "temporary", Some(1));
    assert!(!state.is_node_revoked(node2));

    cancel.cancel();
}

// ---------------------------------------------------------------------
// 5b. Declarative bundle reconciliation, revoked_jtis, token kick
// ---------------------------------------------------------------------

fn auth_session(jti: &str, scopes: CapabilitySet, expires_at: i64) -> SessionAuth {
    SessionAuth {
        user_id: "user-1".into(),
        jti: jti.into(),
        plan: "pro".into(),
        scopes,
        expires_at,
    }
}

#[tokio::test]
async fn policy_bundle_prunes_omitted_managed_groups_but_keeps_static_and_adhoc() {
    let dir = tempdir().unwrap();
    let state = ServerState::new(
        &[GroupConfig {
            name: "static".into(),
            password: None,
            group_token: Some("static-token".into()),
        }],
        &GroupsPolicyConfig {
            allow_adhoc: true,
            max_adhoc_groups: 0,
        },
        &[],
    );
    let policy = free_engine();

    let node_a = SecretKey::generate().public();
    let node_b = SecretKey::generate().public();
    let group_a = seed_session(&state, &policy, SCOPE_A, node_a).await;
    let group_b = seed_session(&state, &policy, SCOPE_B, node_b).await;
    let token_b = group_b.session_cancel(node_b).unwrap();
    state.publish(SCOPE_B, "ssh", node_b, UUID).unwrap();

    // An ad-hoc group exists only because a Hello created it.
    const SCOPE_ADHOC: &str = "g1:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let adhoc_node = SecretKey::generate().public();
    state
        .accept_session(
            SCOPE_ADHOC,
            adhoc_node,
            "adhoc".into(),
            policy.session_caps(),
            &policy,
        )
        .unwrap();
    assert_eq!(
        state.group_by_scope_key(SCOPE_ADHOC).unwrap().kind(),
        GroupKind::Adhoc
    );

    let mut first = policy_bundle(1);
    first.groups = Some(vec![
        ManagedGroupSpec {
            scope_key: SCOPE_A.into(),
            display_name: "home".into(),
        },
        ManagedGroupSpec {
            scope_key: SCOPE_B.into(),
            display_name: "work".into(),
        },
    ]);
    store::apply_bundle(&state, &policy, &first).unwrap();
    assert!(state.group_by_scope_key(SCOPE_A).is_some());
    assert!(state.group_by_scope_key(SCOPE_B).is_some());

    // Newer bundle omits SCOPE_B and opts into declarative pruning: it must
    // be torn down, while static and ad-hoc groups survive.
    let mut second = policy_bundle(2);
    second.groups_declarative = true;
    second.groups = Some(vec![ManagedGroupSpec {
        scope_key: SCOPE_A.into(),
        display_name: "home".into(),
    }]);
    let report = store::apply_bundle(&state, &policy, &second).unwrap();
    assert_eq!(
        report.pruned_group_prefixes,
        vec![meshly_core_common::redact_scope_key(SCOPE_B)]
    );

    assert!(token_b.is_cancelled(), "omitted group session cancelled");
    assert!(state.group_by_scope_key(SCOPE_B).is_none());
    assert!(
        state.lookup_public(UUID).is_none(),
        "omitted group uuid dropped"
    );
    assert!(state.group_by_scope_key(SCOPE_A).is_some());
    assert_eq!(
        state.group_by_scope_key("static-token").unwrap().kind(),
        GroupKind::Static
    );
    assert_eq!(
        state.group_by_scope_key(SCOPE_ADHOC).unwrap().kind(),
        GroupKind::Adhoc
    );
    assert!(group_a.session_cancel(node_a).is_some());
    let _ = dir;
}

#[tokio::test]
async fn revoked_jtis_persist_restart_kick_and_unpublish() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let store = test_store(dir.path());
    let now = meshly_core_common::admin::now_secs();

    let node = SecretKey::generate().public();
    state.upsert_managed_group(SCOPE_A, "home").unwrap();
    let lease = state
        .accept_session_with_auth(
            SCOPE_A,
            node,
            "node".into(),
            policy.session_caps(),
            Some(auth_session("jti-live", policy.session_caps(), now + 3600)),
            false,
            &policy,
        )
        .unwrap();
    let token = lease.cancel.clone();
    state
        .register_service(&lease.group, "ssh", node, Some("tcp"), false)
        .unwrap();
    state.publish(SCOPE_A, "ssh", node, UUID).unwrap();

    let mut bundle = policy_bundle(1);
    bundle.revoked_jtis = vec![
        RevokedJtiEntry {
            jti: "jti-live".into(),
            expires_at: (now + 3600) as u64,
        },
        RevokedJtiEntry {
            jti: "jti-already-expired".into(),
            expires_at: 1,
        },
    ];
    store.save(&bundle).unwrap();

    // Startup restore records the live jti but skips the already-expired one.
    let restored_state = test_state();
    let restored_policy = free_engine();
    assert_eq!(
        store::restore_persisted_bundle(&store, &restored_state, &restored_policy).unwrap(),
        Some(1)
    );
    assert!(restored_state.is_token_revoked("jti-live"));
    assert!(!restored_state.is_token_revoked("jti-already-expired"));

    // Applying live records the jti, kicks the session and unpublishes.
    store::apply_bundle(&state, &policy, &bundle).unwrap();
    assert!(token.is_cancelled(), "matching jti session cancelled");
    assert_eq!(state.session_count(), 0);
    assert!(state.lookup_public(UUID).is_none());
    assert!(state.is_token_revoked("jti-live"));
}

#[tokio::test]
async fn token_revocation_kicks_only_the_matching_jti_and_unpublishes() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;
    let now = meshly_core_common::admin::now_secs();

    let node = SecretKey::generate().public();
    let other = SecretKey::generate().public();
    state.upsert_managed_group(SCOPE_A, "home").unwrap();
    let lease = state
        .accept_session_with_auth(
            SCOPE_A,
            node,
            "node".into(),
            policy.session_caps(),
            Some(auth_session(
                "jti-target",
                policy.session_caps(),
                now + 3600,
            )),
            false,
            &policy,
        )
        .unwrap();
    let token = lease.cancel.clone();
    state
        .register_service(&lease.group, "ssh", node, Some("tcp"), false)
        .unwrap();
    state.publish(SCOPE_A, "ssh", node, UUID).unwrap();
    state
        .accept_session_with_auth(
            SCOPE_A,
            other,
            "other".into(),
            policy.session_caps(),
            Some(auth_session("jti-other", policy.session_caps(), now + 3600)),
            false,
            &policy,
        )
        .unwrap();

    let body = serde_json::to_vec(&RevocationRequest {
        kind: RevocationKind::Token,
        target: "jti-target".into(),
        reason: Some("test".into()),
        expires_at: None,
    })
    .unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/revocations", Some(&body)).await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["kicked"], 1);
    assert!(token.is_cancelled());
    assert!(state.lookup_public(UUID).is_none());
    assert_eq!(state.session_count(), 1, "unrelated jti stays connected");
    assert!(state.is_token_revoked("jti-target"));
    cancel.cancel();
}

#[tokio::test]
async fn bundle_without_declarative_flag_never_prunes_omitted_managed_groups() {
    let dir = tempdir().unwrap();
    let state = ServerState::new(
        &[GroupConfig {
            name: "static".into(),
            password: None,
            group_token: Some("static-token".into()),
        }],
        &GroupsPolicyConfig::default(),
        &[],
    );
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;

    let node_a = SecretKey::generate().public();
    let node_b = SecretKey::generate().public();
    seed_session(&state, &policy, SCOPE_A, node_a).await;
    let group_b = seed_session(&state, &policy, SCOPE_B, node_b).await;
    let token_b = group_b.session_cancel(node_b).unwrap();

    let mut first = policy_bundle(1);
    first.groups = Some(vec![
        ManagedGroupSpec {
            scope_key: SCOPE_A.into(),
            display_name: "home".into(),
        },
        ManagedGroupSpec {
            scope_key: SCOPE_B.into(),
            display_name: "work".into(),
        },
    ]);
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&first).unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pruned_group_prefixes"], serde_json::json!([]));

    // Merge-only default: omitting SCOPE_B must not delete it.
    let mut second = policy_bundle(2);
    second.groups = Some(vec![ManagedGroupSpec {
        scope_key: SCOPE_A.into(),
        display_name: "home".into(),
    }]);
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&second).unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pruned_group_prefixes"], serde_json::json!([]));
    assert!(state.group_by_scope_key(SCOPE_B).is_some());
    assert!(!token_b.is_cancelled(), "omitted group session stays alive");
    assert!(state.group_by_scope_key(SCOPE_A).is_some());
    cancel.cancel();
}

#[tokio::test]
async fn declarative_prune_reports_prefixes_is_idempotent_and_keeps_static() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;
    state.upsert_managed_group(SCOPE_A, "home").unwrap();
    state.upsert_managed_group(SCOPE_B, "work").unwrap();

    let mut first = policy_bundle(1);
    first.groups = Some(vec![
        ManagedGroupSpec {
            scope_key: SCOPE_A.into(),
            display_name: "home".into(),
        },
        ManagedGroupSpec {
            scope_key: SCOPE_B.into(),
            display_name: "work".into(),
        },
    ]);
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&first).unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pruned_group_prefixes"], serde_json::json!([]));

    let mut second = policy_bundle(2);
    second.groups_declarative = true;
    second.groups = Some(vec![ManagedGroupSpec {
        scope_key: SCOPE_A.into(),
        display_name: "home".into(),
    }]);
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&second).unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["pruned_group_prefixes"],
        serde_json::json!([meshly_core_common::redact_scope_key(SCOPE_B)])
    );
    assert!(state.group_by_scope_key(SCOPE_B).is_none());
    assert!(state.group_by_scope_key(SCOPE_A).is_some());
    assert_eq!(
        state.group_by_scope_key("static-token").unwrap().kind(),
        GroupKind::Static
    );

    // Re-applying the same declarative bundle is idempotent.
    let mut third = second.clone();
    third.policy.rev = 3;
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&third).unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pruned_group_prefixes"], serde_json::json!([]));
    assert!(state.group_by_scope_key(SCOPE_A).is_some());
    assert_eq!(
        state.group_by_scope_key("static-token").unwrap().kind(),
        GroupKind::Static
    );
    cancel.cancel();
}

#[tokio::test]
async fn declarative_prune_with_empty_groups_is_400_and_deletes_nothing() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let store = test_store(dir.path());
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        store.clone(),
    ))
    .await;
    let node = SecretKey::generate().public();
    let group = seed_session(&state, &policy, SCOPE_A, node).await;
    let token = group.session_cancel(node).unwrap();

    let mut bundle = policy_bundle(1);
    bundle.groups_declarative = true;
    bundle.groups = Some(Vec::new());
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&bundle).unwrap()),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(policy.current().rev, 0);
    assert!(state.group_by_scope_key(SCOPE_A).is_some());
    assert!(!token.is_cancelled());
    assert!(store.load().unwrap().is_none());
    cancel.cancel();
}

#[tokio::test]
async fn imperative_revocations_persist_across_restart() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;
    let node = SecretKey::generate().public();
    let node_hex = meshly_core_common::canonical_node_id(&node);

    for (kind, target) in [
        (RevocationKind::Token, "jti-durable".to_string()),
        (RevocationKind::Scope, SCOPE_B.to_string()),
        (RevocationKind::Node, node_hex),
    ] {
        let body = serde_json::to_vec(&RevocationRequest {
            kind,
            target,
            reason: Some("durable".into()),
            expires_at: None,
        })
        .unwrap();
        let (status, value) = http(addr, "POST", "/admin/v1/revocations", Some(&body)).await;
        assert_eq!(status, 200, "{value}");
    }

    let restored_state = test_state();
    let restored_policy = free_engine();
    let restored_store = test_store(dir.path());
    assert_eq!(
        store::restore_persisted_bundle(&restored_store, &restored_state, &restored_policy)
            .unwrap(),
        None
    );
    assert!(restored_state.is_token_revoked("jti-durable"));
    assert!(restored_state.is_scope_revoked(SCOPE_B));
    assert!(restored_state.is_node_revoked(node));
    cancel.cancel();
}

#[tokio::test]
async fn bundle_omitting_previously_revoked_jti_does_not_unrevoke_after_restart() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;
    let now = meshly_core_common::admin::now_secs();

    let mut first = policy_bundle(1);
    first.revoked_jtis = vec![RevokedJtiEntry {
        jti: "jti-keep".into(),
        expires_at: (now + 3600) as u64,
    }];
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&first).unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // A later bundle replaces policy.json but omits the jti.
    let mut second = policy_bundle(2);
    second.revoked_jtis = Vec::new();
    let (status, body) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&second).unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let persisted = test_store(dir.path()).load().unwrap().unwrap();
    assert_eq!(persisted.policy.rev, 2);
    assert!(persisted.revoked_jtis.is_empty());

    let restored_state = test_state();
    let restored_policy = free_engine();
    assert_eq!(
        store::restore_persisted_bundle(&test_store(dir.path()), &restored_state, &restored_policy)
            .unwrap(),
        Some(2)
    );
    assert!(
        restored_state.is_token_revoked("jti-keep"),
        "omitting a jti from a new bundle must not un-revoke it"
    );
    cancel.cancel();
}

#[tokio::test]
async fn corrupt_revocations_file_refuses_startup() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(state_dir.join("revocations.json"), b"{ not json").unwrap();

    let state = test_state();
    let policy = free_engine();
    let err = store::restore_persisted_bundle(&PolicyStore::new(&state_dir), &state, &policy)
        .expect_err("corrupt revocations file must abort startup");
    let text = format!("{err:#}");
    assert!(
        text.contains("parse") || text.contains("repair or remove"),
        "recovery guidance missing: {text}"
    );
    assert!(text.contains("revocations"), "{text}");
}

#[tokio::test]
async fn expired_revocations_are_swept_and_not_resurrected() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let now = meshly_core_common::admin::now_secs();
    let raw = serde_json::json!({
        "entries": [
            {"kind": "token", "target": "jti-expired", "reason": "old", "expires_at": 1, "revoked_at": 1},
            {"kind": "token", "target": "jti-active", "reason": "live", "expires_at": now + 3600, "revoked_at": now}
        ]
    });
    std::fs::write(
        state_dir.join("revocations.json"),
        serde_json::to_vec(&raw).unwrap(),
    )
    .unwrap();

    let restored_state = test_state();
    let restored_policy = free_engine();
    assert_eq!(
        store::restore_persisted_bundle(
            &PolicyStore::new(&state_dir),
            &restored_state,
            &restored_policy
        )
        .unwrap(),
        None
    );
    assert!(!restored_state.is_token_revoked("jti-expired"));
    assert!(restored_state.is_token_revoked("jti-active"));
    let file = std::fs::read_to_string(state_dir.join("revocations.json")).unwrap();
    assert!(!file.contains("jti-expired"), "{file}");
    assert!(file.contains("jti-active"), "{file}");

    // A second restore cannot resurrect the swept entry.
    let second_state = test_state();
    let second_policy = free_engine();
    store::restore_persisted_bundle(&PolicyStore::new(&state_dir), &second_state, &second_policy)
        .unwrap();
    assert!(!second_state.is_token_revoked("jti-expired"));
    assert!(second_state.is_token_revoked("jti-active"));
}

#[tokio::test]
async fn failed_revocation_write_leaves_live_state_unchanged() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    // Making the revocations path a directory forces read/write failure.
    std::fs::create_dir_all(state_dir.join("revocations.json")).unwrap();
    let state = test_state();
    let policy = free_engine();
    let store = test_store(dir.path());
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        store.clone(),
    ))
    .await;

    let body = serde_json::to_vec(&RevocationRequest {
        kind: RevocationKind::Token,
        target: "jti-blocked".into(),
        reason: Some("test".into()),
        expires_at: None,
    })
    .unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/revocations", Some(&body)).await;
    assert_eq!(status, 500, "{value}");
    assert!(!state.is_token_revoked("jti-blocked"));

    let now = meshly_core_common::admin::now_secs();
    let mut bundle = policy_bundle(1);
    bundle.revoked_jtis = vec![RevokedJtiEntry {
        jti: "jti-bundle-blocked".into(),
        expires_at: (now + 3600) as u64,
    }];
    let (status, value) = http(
        addr,
        "POST",
        "/admin/v1/policy",
        Some(&serde_json::to_vec(&bundle).unwrap()),
    )
    .await;
    assert_eq!(status, 500, "{value}");
    assert_eq!(policy.current().rev, 0);
    assert!(store.load().unwrap().is_none());
    assert!(!state.is_token_revoked("jti-bundle-blocked"));
    cancel.cancel();
}

#[tokio::test]
async fn bundle_with_many_revoked_jtis_kicks_matching_sessions_in_one_pass() {
    let state = test_state();
    let policy = free_engine();
    let now = meshly_core_common::admin::now_secs();
    state.upsert_managed_group(SCOPE_A, "home").unwrap();

    let mut matching = Vec::new();
    for i in 0..3 {
        let node = SecretKey::generate().public();
        let lease = state
            .accept_session_with_auth(
                SCOPE_A,
                node,
                format!("node-{i}"),
                policy.session_caps(),
                Some(auth_session(
                    &format!("jti-{i}"),
                    policy.session_caps(),
                    now + 3600,
                )),
                false,
                &policy,
            )
            .unwrap();
        matching.push(lease.cancel);
    }
    let survivor_node = SecretKey::generate().public();
    let survivor = state
        .accept_session_with_auth(
            SCOPE_A,
            survivor_node,
            "survivor".into(),
            policy.session_caps(),
            Some(auth_session(
                "jti-survivor",
                policy.session_caps(),
                now + 3600,
            )),
            false,
            &policy,
        )
        .unwrap()
        .cancel;
    assert_eq!(state.session_count(), 4);

    let mut bundle = policy_bundle(1);
    bundle.groups = None;
    bundle.revoked_jtis = (0..5_000)
        .map(|i| RevokedJtiEntry {
            jti: format!("jti-{i}"),
            expires_at: (now + 3600) as u64,
        })
        .collect();
    store::apply_bundle(&state, &policy, &bundle).unwrap();

    for token in &matching {
        assert!(token.is_cancelled(), "matching jti session cancelled");
    }
    assert!(!survivor.is_cancelled(), "unrelated session survives");
    assert_eq!(state.session_count(), 1);
    assert!(state.is_token_revoked("jti-0"));
    assert!(state.is_token_revoked("jti-4999"));
}

#[tokio::test]
async fn token_revocation_target_matching_scope_and_jti_counts_once() {
    let dir = tempdir().unwrap();
    let state = test_state();
    let policy = free_engine();
    let (addr, cancel) = start_http(server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    ))
    .await;
    let now = meshly_core_common::admin::now_secs();
    state.upsert_managed_group(SCOPE_A, "home").unwrap();
    let node = SecretKey::generate().public();
    let token = state
        .accept_session_with_auth(
            SCOPE_A,
            node,
            "node".into(),
            policy.session_caps(),
            Some(auth_session(SCOPE_A, policy.session_caps(), now + 3600)),
            false,
            &policy,
        )
        .unwrap()
        .cancel;

    let body = serde_json::to_vec(&RevocationRequest {
        kind: RevocationKind::Token,
        target: SCOPE_A.into(),
        reason: Some("test".into()),
        expires_at: None,
    })
    .unwrap();
    let (status, value) = http(addr, "POST", "/admin/v1/revocations", Some(&body)).await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["kicked"], 1);
    assert!(token.is_cancelled());
    assert_eq!(state.session_count(), 0);
    cancel.cancel();
}

// ---------------------------------------------------------------------
// 6. Remote binding: managed-only, signatures, replay, expiry
// ---------------------------------------------------------------------

struct RemoteFixture {
    addr: std::net::SocketAddr,
    cert: PathBuf,
    key: SigningKey,
    node_id: EndpointId,
    cancel: CancellationToken,
}

fn self_signed(dir: &Path) -> (PathBuf, PathBuf) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = dir.join("admin.crt");
    let key = dir.join("admin.key");
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();
    (cert, key)
}

async fn remote_fixture(dir: &Path, expires: bool) -> RemoteFixture {
    let (cert, keyfile) = self_signed(dir);
    let key = test_signing_key();
    let node_id = SecretKey::generate().public();
    let now = Arc::new(AtomicI64::new(meshly_core_common::license::now_secs()));
    let (license, clock) = managed_license_with_clock(now.clone());
    let policy = PolicyEngine::with_clock(Policy::default_free(), license, clock);
    let state = test_state();
    let store = test_store(dir);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let listeners = admin::AdminListeners::resolve(&AdminConfig {
        state_dir: Some(dir.join("state")),
        local_enabled: Some(false),
        listen: Some(addr),
        tls_cert: Some(cert.clone()),
        tls_key: Some(keyfile),
        public_key: Some(hex::encode(key.verifying_key().to_bytes())),
        ..AdminConfig::default()
    })
    .unwrap();
    let server = AdminServer::new(
        node_id,
        state,
        policy,
        audit::AuditLog::new(),
        store,
        None,
        Vec::new(),
        listeners.public_key,
    );
    let cancel = CancellationToken::new();
    let tls = listeners.tls.clone().unwrap();
    let c = cancel.clone();
    tokio::spawn(async move {
        let _ = server.serve_remote(addr, tls, c).await;
    });
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    if expires {
        // Immediately past expiry: the next read downgrades.
        now.fetch_add(120, Ordering::SeqCst);
    }
    RemoteFixture {
        addr,
        cert,
        key,
        node_id,
        cancel,
    }
}

fn ctl_target(f: &RemoteFixture) -> ctl::CtlTarget {
    ctl::CtlTarget {
        socket: None,
        url: Some(format!("https://localhost:{}", f.addr.port())),
        signing_key: Some(hex::encode(f.key.to_bytes())),
        server_id: Some(meshly_core_common::canonical_node_id(&f.node_id)),
        ca_cert: Some(f.cert.clone()),
    }
}

#[tokio::test]
async fn remote_admin_requires_managed_mode_and_a_valid_signature() {
    let dir = tempdir().unwrap();
    let fixture = remote_fixture(dir.path(), false).await;

    // Unsigned request: 401.
    let unsigned = ctl::CtlTarget {
        signing_key: None,
        ..ctl_target(&fixture)
    };
    let response = ctl::request(&unsigned, "GET", "/admin/v1/snapshot", None)
        .await
        .unwrap();
    assert_eq!(response.status, 401, "{}", response.body);
    assert!(response.body.contains("missing_timestamp"));

    // Signed: 200.
    let response = ctl::request(&ctl_target(&fixture), "GET", "/admin/v1/snapshot", None)
        .await
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.body);
    let value: Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(value["mode"], "managed");

    // Signed for the wrong server: 401.
    let wrong = ctl::CtlTarget {
        server_id: Some("0".repeat(64)),
        ..ctl_target(&fixture)
    };
    let response = ctl::request(&wrong, "GET", "/admin/v1/snapshot", None)
        .await
        .unwrap();
    assert_eq!(response.status, 401);

    fixture.cancel.cancel();
}

#[tokio::test]
async fn remote_admin_rejects_replayed_nonces_and_expired_licenses() {
    let dir = tempdir().unwrap();
    let fixture = remote_fixture(dir.path(), false).await;
    let timestamp = meshly_core_common::admin::now_secs();
    let nonce = "fixed-nonce-1";
    let sig = sign_request(
        &fixture.key,
        "GET",
        "/admin/v1/snapshot",
        timestamp,
        nonce,
        b"",
        &meshly_core_common::canonical_node_id(&fixture.node_id),
    );
    let raw = send_signed(
        &fixture,
        "GET",
        "/admin/v1/snapshot",
        timestamp,
        nonce,
        &sig,
        b"",
    )
    .await;
    assert_eq!(raw.0, 200, "{}", raw.1);
    let raw = send_signed(
        &fixture,
        "GET",
        "/admin/v1/snapshot",
        timestamp,
        nonce,
        &sig,
        b"",
    )
    .await;
    assert_eq!(raw.0, 401, "{}", raw.1);
    assert!(raw.1.contains("replayed_nonce"));
    fixture.cancel.cancel();

    // Managed license expires: the remote binding answers 403 immediately.
    let dir2 = tempdir().unwrap();
    let expired = remote_fixture(dir2.path(), true).await;
    let response = ctl::request(&ctl_target(&expired), "GET", "/admin/v1/snapshot", None)
        .await
        .unwrap();
    assert_eq!(response.status, 403, "{}", response.body);
    assert!(response.body.contains("not_licensed"));
    expired.cancel.cancel();
}

/// Raw signed HTTPS request so the test can pin the nonce.
async fn send_signed(
    f: &RemoteFixture,
    method: &str,
    path: &str,
    timestamp: i64,
    nonce: &str,
    sig: &str,
    body: &[u8],
) -> (u16, String) {
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read(&f.cert).unwrap();
    for cert in rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice())) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = tokio::net::TcpStream::connect(f.addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, stream).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nx-meshly-timestamp: {timestamp}\r\nx-meshly-nonce: {nonce}\r\nx-meshly-signature: {sig}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(request.as_bytes()).await.unwrap();
    tls.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.unwrap();
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..pos]);
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (
        status,
        String::from_utf8_lossy(&raw[pos + 4..]).into_owned(),
    )
}

// ---------------------------------------------------------------------
// 7. The real `ctl` binary over a Unix socket
// ---------------------------------------------------------------------

async fn run_binary(args: Vec<String>, cwd: PathBuf) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_meshly-core-server"))
            .args(args)
            .current_dir(cwd)
            .output()
            .expect("run meshly-core-server")
    })
    .await
    .expect("join binary task")
}

#[tokio::test]
#[cfg(unix)]
async fn ctl_binary_talks_to_a_unix_socket_and_prints_json() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    let state = test_state();
    let policy = free_engine();
    let server = server(
        state.clone(),
        policy.clone(),
        audit::AuditLog::new(),
        test_store(dir.path()),
    );
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    let socket_for_task = socket.clone();
    tokio::spawn(async move {
        let _ = server.spawn_local_socket(socket_for_task, c).await;
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    let out = run_binary(
        vec![
            "ctl".into(),
            "--socket".into(),
            socket.to_string_lossy().into_owned(),
            "snapshot".into(),
        ],
        dir.path().to_path_buf(),
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    assert!(value["node_id"].is_string());
    assert_eq!(value["mode"], "standalone");

    // group add succeeds, then a missing delete surfaces as exit code 1.
    let out = run_binary(
        vec![
            "ctl".into(),
            "--socket".into(),
            socket.to_string_lossy().into_owned(),
            "group".into(),
            "add".into(),
            "--scope-key".into(),
            SCOPE_A.into(),
            "--name".into(),
            "home".into(),
        ],
        dir.path().to_path_buf(),
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(state.group_by_scope_key(SCOPE_A).is_some());

    let out = run_binary(
        vec![
            "ctl".into(),
            "--socket".into(),
            socket.to_string_lossy().into_owned(),
            "group".into(),
            "delete".into(),
            SCOPE_B.into(),
        ],
        dir.path().to_path_buf(),
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["error"], "managed group not found");

    cancel.cancel();
}

// ---------------------------------------------------------------------
// 8. Managed-only startup refusal
// ---------------------------------------------------------------------

#[tokio::test]
async fn ctl_binary_reaches_the_managed_https_binding() {
    let dir = tempdir().unwrap();
    let fixture = remote_fixture(dir.path(), false).await;
    let out = run_binary(
        vec![
            "ctl".into(),
            "--url".into(),
            format!("https://localhost:{}", fixture.addr.port()),
            "--signing-key".into(),
            hex::encode(fixture.key.to_bytes()),
            "--server-id".into(),
            meshly_core_common::canonical_node_id(&fixture.node_id),
            "--ca-cert".into(),
            fixture.cert.to_string_lossy().into_owned(),
            "snapshot".into(),
        ],
        dir.path().to_path_buf(),
    )
    .await;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
    assert_eq!(value["mode"], "managed");
    fixture.cancel.cancel();
}

#[test]
fn standalone_server_refuses_a_remote_admin_listener() {
    let dir = tempdir().unwrap();
    let (cert, key) = self_signed(dir.path());
    let public_key = hex::encode(test_signing_key().verifying_key().to_bytes());
    let config = dir.path().join("server.toml");
    std::fs::write(
        &config,
        format!(
            r#"
[common]
identity_path = "{}"

[[group]]
name = "home"
group_token = "t"

[admin]
listen = "127.0.0.1:19443"
tls_cert = "{}"
tls_key = "{}"
public_key = "{public_key}"
"#,
            dir.path().join("identity.key").display(),
            cert.display(),
            key.display(),
        ),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_meshly-core-server"))
        .arg("--config")
        .arg(&config)
        .env("MESHLY_LICENSE_PUBKEY", "")
        .output()
        .expect("run server");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("managed-only"), "{stderr}");
}
