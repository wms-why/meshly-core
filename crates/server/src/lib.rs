//! meshly-core-server: control plane registry plus data plane relay.
//!
//! Every module is `pub` so integration tests under `crates/e2e/tests` and
//! `crates/server/tests` can construct the production handlers directly.
//! The binary (`main.rs`) is a thin CLI over this library and declares no
//! modules of its own, so no file is compiled twice.

pub mod admin;
pub mod admin_contract;
pub mod admin_writer;
pub mod audit;
pub mod cli;
mod clock;
pub mod control;
pub mod ctl;
pub mod ctl_args;
pub mod discovery;
pub mod http;
pub mod identity;
pub mod invite;
pub mod license;
pub mod license_file;
pub mod net;
pub mod policy;
pub mod policy_model;
pub mod pool;
pub mod publish;
pub mod registry;
pub mod registry_core;
pub mod relay;
pub mod relay_meter;
pub mod revocations;
pub mod self_update;
pub mod server_config;
pub mod session;
mod state_publish;
mod state_relay;
mod state_revocations;
pub mod status;
pub mod store;
pub mod tls;
