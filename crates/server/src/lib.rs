//! meshly-core-server: control plane registry plus data plane relay.
//!
//! Every module is `pub` so integration tests under `crates/e2e/tests` and
//! `crates/server/tests` can construct the production handlers directly.
//! The binary (`main.rs`) is a thin CLI over this library and declares no
//! modules of its own, so no file is compiled twice.

pub mod admin;
pub mod audit;
pub mod cli;
pub mod control;
pub mod ctl;
pub mod ctl_args;
pub mod discovery;
pub mod http;
pub mod identity;
pub mod invite;
pub mod license;
pub mod policy;
pub mod pool;
pub mod registry;
pub mod relay;
pub mod revocations;
pub mod self_update;
pub mod status;
pub mod store;
pub mod tls;
