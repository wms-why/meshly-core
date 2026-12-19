//! Configuration schema and validation.
//!
//! Shared config base plus the client schema: [`ClientConfig`] for
//! `client.toml`. The server schema lives in `meshly-core-server`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod client;

pub use client::{
    ClientConfig, ConsumeConfig, ExposeConfig, JoinGroupConfig, ReconnectConfig,
    ResolvedServerTarget, ServerTargetConfig, ServerTargetMode, SshExposeConfig, SshForwardConfig,
    StaticConfig,
};

/// Common fields (logging, identity).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommonConfig {
    /// Path to the persisted Iroh identity key. If `None`, the default
    /// location `<config_dir>/meshly/identity.key` is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_path: Option<PathBuf>,
    #[serde(default)]
    pub logging: LoggingConfig,
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// One of trace, debug, info, warn, error. Defaults to "info".
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

fn default_log_level() -> String {
    "info".into()
}

/// Placeholder printed instead of any secret in `Debug` output.
pub const REDACTED: &str = "<redacted>";

/// Local name reported for a legacy `group_token` config, which has no group
/// name of its own.
pub const LEGACY_GROUP_NAME: &str = "default";

/// One group this client joins, as handed to the engine.
///
/// Derived groups carry the password so the engine can compute the `data_key`
/// at startup; the `Debug` impl below keeps it out of logs.
#[derive(Clone, PartialEq, Eq)]
pub enum GroupCredential {
    /// A `[[join]]` entry: `scope_key` and `data_key` are derived from
    /// `(name, password)`.
    Derived { name: String, password: String },
    /// A legacy top-level `group_token`: it is its own `scope_key` and there
    /// is no group `data_key`, so every service needs an explicit secret.
    Legacy { token: String },
}

impl std::fmt::Debug for GroupCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroupCredential::Derived { name, .. } => f
                .debug_struct("GroupCredential::Derived")
                .field("name", name)
                .field("password", &REDACTED)
                .finish(),
            GroupCredential::Legacy { .. } => f
                .debug_struct("GroupCredential::Legacy")
                .field("token", &REDACTED)
                .finish(),
        }
    }
}

impl GroupCredential {
    /// Local group name (the reference used by `groups` / `group`).
    pub fn name(&self) -> &str {
        match self {
            GroupCredential::Derived { name, .. } => name,
            GroupCredential::Legacy { .. } => LEGACY_GROUP_NAME,
        }
    }

    /// The identifier presented in `Hello.group_token`.
    pub fn scope_key(&self) -> Result<String, meshly_core_proto::group::GroupError> {
        match self {
            GroupCredential::Derived { name, password } => {
                meshly_core_proto::group::derive_scope_key(name, password)
            }
            GroupCredential::Legacy { token } => Ok(token.clone()),
        }
    }

    /// The group data-plane key, absent for legacy token groups.
    pub fn data_key(&self) -> Option<[u8; 32]> {
        match self {
            GroupCredential::Derived { name, password } => {
                meshly_core_proto::group::derive_data_key(name, password).ok()
            }
            GroupCredential::Legacy { .. } => None,
        }
    }

    /// Whether this came from a legacy `group_token`.
    pub fn is_legacy(&self) -> bool {
        matches!(self, GroupCredential::Legacy { .. })
    }
}

/// Configuration errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("read config file {path:?}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parse TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("validation: {0}")]
    Validate(String),
}

/// Exit code for a transient startup failure a supervisor should retry:
/// the client could not reach its control plane (discovery, dial, or bind).
/// The same value `sysexits.h` gives `EX_TEMPFAIL`; 78 never means "the config
/// is wrong".
pub const EXIT_NOT_READY: u8 = 78;

/// Exit code for a configuration that can never become usable by retrying:
/// TOML parse errors, unknown fields, failed field validation. The same value
/// `sysexits.h` gives `EX_CONFIG`; a supervisor must not retry it.
pub const EXIT_CONFIG_INVALID: u8 = 79;
#[cfg(test)]
mod tests;
