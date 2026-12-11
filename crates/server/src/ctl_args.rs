//! `ctl`'s target flags and actions.
//!
//! Split from [`crate::cli`] only to keep that file a flat list of top-level
//! verbs; the flags are re-exported there, so `cli::CtlArgs` still resolves.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use meshly_core_common::admin::RevocationKind;

/// Global target/signing flags for `ctl`.
#[derive(Args, Debug)]
pub struct CtlArgs {
    /// Local admin Unix socket (default: `[admin].local_socket`).
    #[arg(long, global = true)]
    pub socket: Option<PathBuf>,

    /// Base URL, e.g. `http://127.0.0.1:9444` or the managed HTTPS binding.
    #[arg(long, global = true)]
    pub url: Option<String>,

    /// Ed25519 signing key (64 hex chars, or a file containing it).
    #[arg(long, global = true)]
    pub signing_key: Option<String>,

    /// Server NodeID (64 hex) the signature is bound to.
    #[arg(long, global = true)]
    pub server_id: Option<String>,

    /// PEM CA certificate for an HTTPS `--url`.
    #[arg(long, global = true)]
    pub ca_cert: Option<PathBuf>,

    #[command(subcommand)]
    pub action: CtlAction,
}

#[derive(Subcommand, Debug)]
pub enum CtlAction {
    /// Print the server snapshot (the `status --offline` document plus rev/mode).
    Snapshot,

    /// Print audit events with `seq > since`.
    Audit {
        #[arg(long)]
        since: Option<u64>,
    },

    /// Policy bundle operations.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },

    /// Managed group operations.
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },

    /// Close a node's control session(s).
    Kick {
        node_id: String,
        #[arg(long)]
        scope_key: Option<String>,
    },

    /// Withdraw a public uuid.
    Unpublish { uuid: String },

    /// Revoke the old scope and create the new one.
    RotateGroup {
        #[arg(long)]
        old_scope_key: String,
        #[arg(long)]
        new_scope_key: String,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },

    /// Set a relay stream and/or per-consumer reply rate.
    SetRelayRate {
        #[arg(long)]
        stream_id: Option<u64>,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        bytes_per_sec: u64,
    },

    /// Record a scope/token/node revocation.
    Revoke {
        #[arg(long, value_enum)]
        kind: RevokeKindArg,
        #[arg(long)]
        target: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum PolicyAction {
    /// Apply a `policy.json` bundle (monotonic `rev` enforced by the server).
    Apply { file: PathBuf },
}

#[derive(Subcommand, Debug)]
pub enum GroupAction {
    /// Create or update a managed group.
    Add {
        #[arg(long)]
        scope_key: String,
        #[arg(long)]
        name: String,
    },
    /// Delete a managed group (and optionally revoke its scope).
    Delete {
        scope_key: String,
        #[arg(long)]
        revoke: bool,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum RevokeKindArg {
    Scope,
    Token,
    Node,
}

impl RevokeKindArg {
    pub fn to_wire(self) -> RevocationKind {
        match self {
            RevokeKindArg::Scope => RevocationKind::Scope,
            RevokeKindArg::Token => RevocationKind::Token,
            RevokeKindArg::Node => RevocationKind::Node,
        }
    }
}
