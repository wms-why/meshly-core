//! Configuration schema and validation.
//!
//! One TOML file per process, one Rust type per role: [`ServerConfig`] for
//! `server.toml` and [`ClientConfig`] for `client.toml`. The split is enforced
//! by serde, not by a runtime guess — both types carry
//! `#[serde(deny_unknown_fields)]`, so a file that mixes the two roles fails to
//! parse instead of being classified by which sections happen to be present.
//! The TOML surface is unchanged: every key and default is one the flattened
//! schema accepted, so existing config files keep loading.
//!
//! [`client`] holds the provider and consumer tables, [`server`] the group
//! registry plus the policy/licence/admin/ingress plane, and this module the
//! pieces they share. Everything public is re-exported here, so
//! `meshly_core_common::config::<Type>` stays the one import path.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod client;
#[cfg(feature = "server-config")]
pub mod server;

pub use client::{
    ClientConfig, ConsumeConfig, ExposeConfig, JoinGroupConfig, ReconnectConfig,
    ResolvedServerTarget, ServerTargetMode, ServerTargetConfig, SshExposeConfig, SshForwardConfig,
    StaticConfig,
};
#[cfg(feature = "server-config")]
pub use server::{
    AdminConfig, AuthConfig, AuthMode, GroupConfig, GroupsPolicyConfig, HeartbeatConfig,
    HttpConfig, LicenseConfig, PolicyConfig, PublishPolicyConfig, PublishPolicySection, QuotaConfig,
    RelayConfig, RelayRateOverride, ServerConfig, VerifyingKeyConfig,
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
pub(crate) const REDACTED: &str = "<redacted>";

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
    pub fn scope_key(&self) -> Result<String, crate::group::GroupError> {
        match self {
            GroupCredential::Derived { name, password } => {
                crate::group::derive_scope_key(name, password)
            }
            GroupCredential::Legacy { token } => Ok(token.clone()),
        }
    }

    /// The group data-plane key, absent for legacy token groups.
    pub fn data_key(&self) -> Option<[u8; 32]> {
        match self {
            GroupCredential::Derived { name, password } => {
                crate::group::derive_data_key(name, password).ok()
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

impl ConfigError {
    /// The config is not *wrong*, just not filled in yet: the file is missing,
    /// or it is the shipped template with every section commented out.
    ///
    /// The client maps this to [`EXIT_CONFIG_NOT_READY`], the code its
    /// autostart supervisor retries on, instead of treating it as a failure.
    pub fn is_not_ready(&self) -> bool {
        match self {
            // Autostart may start before `config init` ran, and the packaged
            // template is the first config many installs ever see.
            ConfigError::Io { .. } => true,
            ConfigError::Validate(msg) => msg.starts_with("config defines no "),
            ConfigError::Parse(_) => false,
        }
    }
}

/// Exit code for "the config is not usable yet"; the same value `sysexits.h`
/// gives `EX_CONFIG`. Supervisors (the generated autostart launcher) retry on
/// it instead of giving up, so a not-yet-written config never looks like a
/// crash.
pub const EXIT_CONFIG_NOT_READY: u8 = 78;
#[cfg(test)]
mod tests;
