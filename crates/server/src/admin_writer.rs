//! Single writer task for every admin mutation.
//!
//! The HTTP handlers validate and translate requests into [`AdminCommand`]
//! values; this task owns all mutation of `ServerState`, `PolicyEngine` and the
//! durable snapshot store. Commands are processed one at a time, so
//! persist-before-apply ordering and add-only revocation unions can never
//! interleave across concurrent admin requests.

use std::collections::HashSet;
use std::sync::Arc;

use iroh::EndpointId;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::admin_contract::{AdminPolicyBundle, RevocationKind};
use crate::policy::PolicyEngine;
use crate::registry::ServerState;
use crate::revocations::{
    self, CAP_WARN_PERCENT, MAX_REVOCATION_ENTRIES, StoredRevocation,
};
use crate::store::{self, StateSnapshot, StateStore, STATE_SCHEMA_VERSION};

/// One mutation accepted by the admin writer.
#[derive(Debug)]
pub enum AdminCommand {
    ApplyPolicy {
        bundle: AdminPolicyBundle,
    },
    Kick {
        node: EndpointId,
        scope_key: Option<String>,
    },
    Unpublish {
        uuid: String,
    },
    SetRelayRate {
        stream_id: Option<u64>,
        node: Option<EndpointId>,
        bytes_per_sec: u64,
    },
    Revoke {
        entry: StoredRevocation,
        kind: RevocationKind,
        node: Option<EndpointId>,
        target: String,
        reason: String,
        expires_at: i64,
    },
}

/// The fields each successful admin response needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminOutcome {
    Applied { rev: u64 },
    Kicked { kicked: usize },
    Unpublished { removed: bool },
    RelayRate { applied: bool },
    Revoked { kicked: usize },
}

/// Fixed, non-sensitive error codes a failed mutation maps to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    BadRequest(String),
    NotFound(&'static str),
    StaleRev { current_rev: u64, received_rev: u64 },
    PersistFailed,
    RevocationStoreFull,
    ApplyFailed,
    ShuttingDown,
}

struct AdminRequest {
    command: AdminCommand,
    reply: oneshot::Sender<Result<AdminOutcome, AdminError>>,
}

pub(crate) struct AdminWriter {
    tx: mpsc::Sender<AdminRequest>,
    shutdown: CancellationToken,
}

impl AdminWriter {
    /// Spawn the writer task. It ends when the last sender drops or when the
    /// shutdown token is cancelled; no lock is ever held across an await.
    pub(crate) fn spawn(
        state: Arc<ServerState>,
        policy: Arc<PolicyEngine>,
        store: Arc<StateStore>,
        shutdown: CancellationToken,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<AdminRequest>(64);
        let task_shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = task_shutdown.cancelled() => break,
                    req = rx.recv() => {
                        let Some(req) = req else { break };
                        let outcome = apply(&state, &policy, &store, req.command);
                        let _ = req.reply.send(outcome);
                    }
                }
            }
        });
        Self { tx, shutdown }
    }

    pub(crate) async fn send(
        &self,
        command: AdminCommand,
    ) -> Result<AdminOutcome, AdminError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(AdminRequest {
                command,
                reply: reply_tx,
            })
            .await
            .map_err(|_| AdminError::ShuttingDown)?;
        reply_rx.await.map_err(|_| AdminError::ShuttingDown)?
    }

    pub(crate) fn shutdown(&self) {
        self.shutdown.cancel();
    }
}

fn apply(
    state: &ServerState,
    policy: &PolicyEngine,
    store: &StateStore,
    command: AdminCommand,
) -> Result<AdminOutcome, AdminError> {
    match command {
        AdminCommand::ApplyPolicy { bundle } => apply_policy(state, policy, store, bundle),
        AdminCommand::Kick { node, scope_key } => {
            if let Some(scope) = &scope_key
                && state.group_by_scope_key(scope).is_none()
            {
                return Err(AdminError::NotFound("unknown scope_key"));
            }
            let kicked = state.kick_node(node, scope_key.as_deref());
            Ok(AdminOutcome::Kicked { kicked })
        }
        AdminCommand::Unpublish { uuid } => {
            let removed = state.unpublish_by_uuid(&uuid);
            Ok(AdminOutcome::Unpublished { removed })
        }
        AdminCommand::SetRelayRate {
            stream_id,
            node,
            bytes_per_sec,
        } => {
            let applied = state.set_relay_rate(stream_id, node, bytes_per_sec);
            Ok(AdminOutcome::RelayRate { applied })
        }
        AdminCommand::Revoke {
            entry,
            kind,
            node,
            target,
            reason,
            expires_at,
        } => {
            let now = entry.revoked_at;
            // Persist before applying: a failed write leaves live state
            // unchanged instead of pretending the revocation is active.
            let existing = match store.load_or_migrate(state, now) {
                Ok(snapshot) => snapshot,
                Err(e) => {
                    warn!(err = %e, "admin: revocation persistence failed; live state unchanged");
                    return Err(revocation_persist_error(&e));
                }
            };
            let existed = existing.is_some();
            let mut snapshot = existing.unwrap_or_else(StateSnapshot::empty);
            let added_active = entry.active(now);
            let merged = match merge_revocations(
                snapshot.revocations,
                std::slice::from_ref(&entry),
                now,
            ) {
                Ok(merged) => merged,
                Err(e) => {
                    warn!(err = %e, "admin: revocation persistence failed; live state unchanged");
                    return Err(revocation_persist_error(&e));
                }
            };
            if existed || added_active {
                snapshot.schema_version = STATE_SCHEMA_VERSION;
                snapshot.revocations = merged;
                if let Err(e) = store.save(&snapshot) {
                    warn!(err = %e, "admin: revocation persistence failed; live state unchanged");
                    return Err(AdminError::PersistFailed);
                }
                warn_if_past_cap(snapshot.revocations.len());
            }
            match kind {
                RevocationKind::Credential => {
                    state.revoke_token(&target, &reason, expires_at);
                    // The opening credential is the group's scope key; kick
                    // every live session whose group uses that credential.
                    let no_jtis = HashSet::new();
                    let mut scopes = HashSet::new();
                    scopes.insert(target.as_str());
                    let kicked = state.kick_tokens_and_scopes(&no_jtis, &scopes);
                    Ok(AdminOutcome::Revoked { kicked })
                }
                RevocationKind::Jti => {
                    state.revoke_token(&target, &reason, expires_at);
                    // A jti targets verified sessions whose auth.jti matches;
                    // group credentials are handled by the credential kind.
                    let mut jtis = HashSet::new();
                    jtis.insert(target.as_str());
                    let no_scopes = HashSet::new();
                    let kicked = state.kick_tokens_and_scopes(&jtis, &no_scopes);
                    Ok(AdminOutcome::Revoked { kicked })
                }
                RevocationKind::Node => {
                    let Some(node) = node else {
                        return Err(AdminError::BadRequest("invalid node_id".into()));
                    };
                    state.revoke_node(node, &reason, expires_at);
                    let kicked = state.kick_node(node, None);
                    Ok(AdminOutcome::Revoked { kicked })
                }
            }
        }
    }
}

fn apply_policy(
    state: &ServerState,
    policy: &PolicyEngine,
    store: &StateStore,
    bundle: AdminPolicyBundle,
) -> Result<AdminOutcome, AdminError> {
    // Validate everything (policy, allowlist rows, revoked_jtis) before
    // touching the engine or the disk, so a bad bundle is a pure 400.
    store::validate_bundle(state, &bundle).map_err(AdminError::BadRequest)?;

    let current_rev = policy.current().rev;
    if bundle.policy.rev <= current_rev {
        return Err(AdminError::StaleRev {
            current_rev,
            received_rev: bundle.policy.rev,
        });
    }
    let rev = bundle.policy.rev;
    let now = crate::admin_contract::now_secs();

    // Build the next snapshot by unioning the bundle's revocations into the
    // existing durable table (add-only): a bundle that omits an earlier
    // revocation must not erase it, and a failed write leaves live state
    // untouched.
    let existing = match store.load_or_migrate(state, now) {
        Ok(snapshot) => snapshot,
        Err(e) => {
            warn!(err = %e, "admin: revocation persistence failed; live state unchanged");
            return Err(revocation_persist_error(&e));
        }
    };
    let existing_revocations = existing.map(|s| s.revocations).unwrap_or_default();
    let additions = match revocations::entries_from_bundle(&bundle, now) {
        Ok(entries) => entries,
        Err(e) => {
            warn!(err = %e, "admin: revocation persistence failed; live state unchanged");
            return Err(revocation_persist_error(&e));
        }
    };
    let merged = match merge_revocations(existing_revocations, &additions, now) {
        Ok(merged) => merged,
        Err(e) => {
            warn!(err = %e, "admin: revocation persistence failed; live state unchanged");
            return Err(revocation_persist_error(&e));
        }
    };

    let snapshot = StateSnapshot {
        schema_version: STATE_SCHEMA_VERSION,
        bundle: Some(bundle.clone()),
        revocations: merged,
    };
    // Persist first: if the disk write fails, live state is untouched and
    // memory cannot diverge from the file that survives a restart.
    if let Err(e) = store.save(&snapshot) {
        warn!(err = %e, "admin: policy bundle persistence failed; live state unchanged");
        return Err(AdminError::PersistFailed);
    }
    warn_if_past_cap(snapshot.revocations.len());
    if let Err(e) = store::apply_bundle(state, policy, &bundle) {
        // Validation passed and the file is written, so this is a bug or a lock
        // failure; make it loud but do not pretend it applied.
        warn!(err = %e, "admin: validated bundle failed to apply");
        return Err(AdminError::ApplyFailed);
    }
    info!(rev, "admin: policy bundle persisted and applied");
    Ok(AdminOutcome::Applied { rev })
}

fn merge_revocations(
    existing: Vec<StoredRevocation>,
    additions: &[StoredRevocation],
    now: i64,
) -> Result<Vec<StoredRevocation>, anyhow::Error> {
    revocations::merge_additions(existing, additions, now, MAX_REVOCATION_ENTRIES).map_err(|e| {
        error!(cap = MAX_REVOCATION_ENTRIES, err = %e, "revocation store write refused");
        e
    })
}

fn warn_if_past_cap(entries: usize) {
    let cap = MAX_REVOCATION_ENTRIES;
    if entries > cap.saturating_mul(CAP_WARN_PERCENT) / 100 {
        warn!(
            entries,
            cap,
            "revocation store is past {CAP_WARN_PERCENT}% of its cap; writes will be refused once full"
        );
    }
}

/// Map a durable-store write failure to a fixed API error.
fn revocation_persist_error(e: &anyhow::Error) -> AdminError {
    let text = format!("{e:#}");
    if text.contains("maximum") || text.contains("exceed") {
        AdminError::RevocationStoreFull
    } else {
        AdminError::PersistFailed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_contract::RevokedJtiEntry;
    use crate::policy_model::Policy;
    use crate::server_config::GroupsPolicyConfig;

    #[tokio::test]
    async fn concurrent_apply_and_revocations_are_serialised() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::new(&[], &GroupsPolicyConfig::default(), &[]);
        let policy = PolicyEngine::default_free();
        let store = Arc::new(StateStore::new(dir.path()));
        let writer = AdminWriter::spawn(
            state.clone(),
            policy.clone(),
            store.clone(),
            CancellationToken::new(),
        );

        let now = crate::admin_contract::now_secs();
        let bundle = AdminPolicyBundle {
            policy: Policy {
                rev: 2,
                ..Policy::default_free()
            },
            publish_allowlist: None,
            revoked_jtis: vec![RevokedJtiEntry {
                jti: "jti-bundle".into(),
                expires_at: (now + 3600) as u64,
            }],
        };
        let apply = writer.send(AdminCommand::ApplyPolicy { bundle });
        let revokes: Vec<_> = (0..8)
            .map(|i| {
                let target = format!("jti-admin-{i}");
                let entry = StoredRevocation {
                    kind: RevocationKind::Jti,
                    target: target.clone(),
                    reason: "for test".into(),
                    expires_at: now + 3600,
                    revoked_at: now,
                };
                writer.send(AdminCommand::Revoke {
                    entry,
                    kind: RevocationKind::Jti,
                    node: None,
                    target,
                    reason: "for test".into(),
                    expires_at: now + 3600,
                })
            })
            .collect();

        let (apply_result, revoke_results) =
            tokio::join!(apply, futures::future::join_all(revokes));
        assert_eq!(apply_result.unwrap(), AdminOutcome::Applied { rev: 2 });
        for result in revoke_results {
            assert!(matches!(result.unwrap(), AdminOutcome::Revoked { .. }));
        }

        assert_eq!(policy.current().rev, 2);
        let snapshot = store.load().unwrap().unwrap();
        assert_eq!(snapshot.schema_version, STATE_SCHEMA_VERSION);
        assert_eq!(snapshot.bundle.unwrap().policy.rev, 2);
        let stored = snapshot.revocations;
        assert!(stored.iter().any(|entry| entry.target == "jti-bundle"));
        for i in 0..8 {
            let target = format!("jti-admin-{i}");
            assert!(
                stored.iter().any(|entry| entry.target == target),
                "revocation {i} must survive the concurrent policy apply"
            );
            assert!(state.is_token_revoked(&target));
        }
    }
}
