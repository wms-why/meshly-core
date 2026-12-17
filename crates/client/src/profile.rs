//! The client profile on disk: `client.toml` as a managed object.
//!
//! `run` only ever *reads* this file; `meshly import` and `meshly server …`
//! rewrite it. Everything that writes shares three rules:
//!
//! 1. **Never silently start over.** A file that exists but does not parse is
//!    an error, not an empty profile: an operator's `[[expose]]` / `[[join]]`
//!    entries live there.
//! 2. **Never save something `run` cannot load.** A profile is validated
//!    before it is written, with one documented exception: a *server-only*
//!    profile (importing a `kind = "server"` invite into a fresh file, or
//!    `meshly server set`) has no group yet, so only the control-plane target
//!    is checked. Refusing that would make the zero-configuration path
//!    impossible.
//! 3. **Never widen the file's permissions.** `client.toml` carries group
//!    passwords and per-service secrets, so it is written atomically with
//!    `0600` (see [`crate::write_file_atomic`]).
//!
//! # Serialisation order
//!
//! Rewriting the file means serialising a [`ClientConfig`], and TOML cannot
//! express a bare key *after* a table: `[common]` would swallow anything that
//! followed it. `ClientConfig`'s own field order puts `server_node_id` after
//! `common`, so a naive `toml::to_string(config)` is invalid. [`to_toml`]
//! writes an explicit mirror with scalars first, then tables, then arrays of
//! tables — which is valid for every shape the schema allows.
//!
//! Comments are not preserved: once an import has touched the file, it belongs
//! to the tooling. That is why `config init` and `import` are separate: the
//! template documents the schema, the imported file is data.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use meshly_core_common::config::{
    ClientConfig, CommonConfig, ConsumeConfig, ExposeConfig, JoinGroupConfig, ReconnectConfig,
    ServerTargetConfig, SshExposeConfig, SshForwardConfig, StaticConfig,
};

/// A `client.toml` under edit: where it is, what it holds, and whether it
/// existed before.
#[derive(Debug)]
pub struct Profile {
    path: PathBuf,
    config: ClientConfig,
    existed: bool,
}

impl Profile {
    /// The file a command should edit.
    ///
    /// `--config` wins; otherwise the file `run` would pick (beside the binary,
    /// then the user config dir); otherwise the user config dir's default name,
    /// even though it does not exist yet — that is where `import` should create
    /// it.
    pub fn resolve_path(explicit: Option<&Path>) -> Result<PathBuf> {
        if let Some(path) = explicit {
            return Ok(path.to_path_buf());
        }
        if let Ok(path) = crate::config::resolve(None) {
            return Ok(path);
        }
        crate::config::default_path().context(
            "could not determine the user config directory; pass --config <path> to say where \
             client.toml goes",
        )
    }

    /// Open the profile a command should edit.
    pub fn open(explicit: Option<&Path>) -> Result<Self> {
        let path = Self::resolve_path(explicit)?;
        Self::load_or_default(&path)
    }

    /// Load `path`, or start from an empty profile when it does not exist.
    ///
    /// Parsing (not validating) is deliberate: the shipped template is a
    /// valid-but-empty config, and so is a file mid-setup. Validation happens
    /// in [`Profile::save`].
    pub fn load_or_default(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    path: path.to_path_buf(),
                    config: ClientConfig::default(),
                    existed: false,
                });
            }
            Err(err) => {
                return Err(err).with_context(|| format!("read config {}", path.display()));
            }
        };
        let config: ClientConfig = toml::from_str(&text).with_context(|| {
            format!(
                "parse config {} (it is not rewritten on a parse error)",
                path.display()
            )
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            config,
            existed: true,
        })
    }

    /// Where a save would go.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The config as loaded (or empty).
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// The config to mutate before [`Profile::save`].
    pub fn config_mut(&mut self) -> &mut ClientConfig {
        &mut self.config
    }

    /// Whether the file already existed (even if it held only the template).
    pub fn existed(&self) -> bool {
        self.existed
    }

    /// Whether anything is configured beyond the (possibly commented) template.
    pub fn is_empty(&self) -> bool {
        is_empty_config(&self.config)
    }

    /// Validate and write the profile.
    pub fn save(&self) -> Result<()> {
        self.save_atomic().with_context(|| {
            format!(
                "save config {} (the previous file is untouched)",
                self.path.display()
            )
        })
    }

    fn save_atomic(&self) -> Result<()> {
        validate_for_write(&self.config)?;
        let text = to_toml(&self.config)?;
        crate::write_file_atomic(&self.path, text.as_bytes())
    }
}

/// Whether a config has nothing configured yet (a fresh file or the template).
pub fn is_empty_config(config: &ClientConfig) -> bool {
    config.group_token.is_none()
        && config.join.is_empty()
        && config.expose.is_empty()
        && config.static_services.is_empty()
        && config.ssh.is_empty()
        && config.consume.is_empty()
        && config.ssh_forward.is_empty()
}

/// Whether a config names the group memberships a member needs.
pub fn has_group(config: &ClientConfig) -> bool {
    config.group_token.is_some() || !config.join.is_empty()
}

/// Ask before replacing something a client already depends on.
///
/// `--yes` answers it; a non-interactive stdin is refused rather than assumed,
/// because a supervisor script that silently rotated a secret would break every
/// consumer of it. Only *replacements* ask: adding a group or a service never
/// destroys anything.
pub fn confirm(yes: bool, what: &str) -> Result<()> {
    use std::io::IsTerminal;
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "{what}; re-run with --yes to confirm (nothing was written). \
             Adding a new group or service never asks -- only replacing one does"
        );
    }
    eprint!("{what}. Continue? [y/N] ");
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("read the confirmation from stdin")?;
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(()),
        _ => bail!("aborted; nothing was written"),
    }
}

/// Validate a profile before writing it.
///
/// A config with a group goes through the full validator (the same one `run`
/// uses). A **server-only** config goes through
/// [`ClientConfig::validate_server_target`] alone: `import meshly2.…` of a
/// `server` code, `server set` and `server reset` all legitimately leave a file
/// with no `[[join]]` and no service, and the next step for the operator is to
/// add one.
pub fn validate_for_write(config: &ClientConfig) -> Result<()> {
    config
        .validate_server_target()
        .map_err(|err| anyhow::anyhow!("{err}"))
        .context("the control-plane target is not usable")?;
    // Group-less configs are valid configs now, so every write goes through
    // the same validator `run` uses.
    config
        .validate()
        .map_err(|err| anyhow::anyhow!("{err}"))
        .context("the resulting config would not load")?;
    Ok(())
}

/// Serialise a config as TOML, in an order TOML accepts.
///
/// See the module docs for why this is a mirror rather than
/// `toml::to_string(config)`.
pub fn to_toml(config: &ClientConfig) -> Result<String> {
    // Scalars first.
    let disk = OnDisk {
        server_node_id: config.server_node_id.as_deref(),
        group_token: config.group_token.as_deref(),
        // Then tables.
        common: &config.common,
        server: config.server.as_ref(),
        reconnect: &config.reconnect,
        // Then arrays of tables.
        join: &config.join,
        expose: &config.expose,
        static_services: &config.static_services,
        ssh: &config.ssh,
        consume: &config.consume,
        ssh_forward: &config.ssh_forward,
    };
    toml::to_string_pretty(&disk).context("serialize client.toml")
}

/// The on-disk ordering of [`ClientConfig`]. Field order *is* the TOML order;
/// see [`to_toml`].
#[derive(Serialize)]
struct OnDisk<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    server_node_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_token: Option<&'a str>,
    common: &'a CommonConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<&'a ServerTargetConfig>,
    reconnect: &'a ReconnectConfig,
    #[serde(rename = "join", skip_serializing_if = "Vec::is_empty")]
    join: &'a Vec<JoinGroupConfig>,
    #[serde(rename = "expose", skip_serializing_if = "Vec::is_empty")]
    expose: &'a Vec<ExposeConfig>,
    #[serde(rename = "static", skip_serializing_if = "Vec::is_empty")]
    static_services: &'a Vec<StaticConfig>,
    #[serde(rename = "ssh", skip_serializing_if = "Vec::is_empty")]
    ssh: &'a Vec<SshExposeConfig>,
    #[serde(rename = "consume", skip_serializing_if = "Vec::is_empty")]
    consume: &'a Vec<ConsumeConfig>,
    #[serde(rename = "ssh_forward", skip_serializing_if = "Vec::is_empty")]
    ssh_forward: &'a Vec<SshForwardConfig>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::config::{ServerTargetConfig as Target, ServerTargetMode};

    fn sample() -> ClientConfig {
        ClientConfig {
            server: Some(Target {
                url: Some("https://mesh.example.com".into()),
                node_id: Some(
                    "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c".into(),
                ),
                region: Some("eu".into()),
                addrs: vec!["203.0.113.7:11204".parse().unwrap()],
                relay_url: Some("https://relay.example.com".into()),
            }),
            join: vec![JoinGroupConfig {
                name: "home".into(),
                password: "home-password".into(),
            }],
            consume: vec![ConsumeConfig {
                name: "nas-web".into(),
                local_bind: "127.0.0.1:19093".parse().unwrap(),
                shared_secret: Some("service-secret".into()),
                group: Some("home".into()),
                node_id: None,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn the_serialised_file_loads_back_unchanged() {
        let config = sample();
        let text = to_toml(&config).expect("serialize");

        // The real loader (parse + full validation) must accept it: this is the
        // invariant every writer depends on.
        let reloaded = ClientConfig::load_from_str(&text).expect("the written file loads");
        assert_eq!(reloaded.server, config.server);
        assert_eq!(reloaded.join.len(), 1);
        assert_eq!(reloaded.join[0].name, "home");
        assert_eq!(reloaded.join[0].password, "home-password");
        assert_eq!(reloaded.consume.len(), 1);
        assert_eq!(reloaded.consume[0].name, "nas-web");
        assert_eq!(reloaded.consume[0].local_bind, config.consume[0].local_bind);
        assert_eq!(
            reloaded.consume[0].shared_secret.as_deref(),
            Some("service-secret")
        );
        assert_eq!(reloaded.consume[0].group.as_deref(), Some("home"));
    }

    #[test]
    fn every_scalar_lands_before_the_first_table() {
        // The regression this mirror exists for: `[common]` must not swallow
        // the keys that follow it.
        let mut config = sample();
        config.group_token = None;
        config.server_node_id =
            Some("8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394".into());
        let text = to_toml(&config).expect("serialize");

        let first_table = text.find('[').expect("some table");
        let node_id_key = text.find("server_node_id").expect("the key is written");
        assert!(
            node_id_key < first_table,
            "a bare key after a table header is invalid TOML:\n{text}"
        );
        // And the pair is rejected downstream, as the schema says.
        assert!(ClientConfig::load_from_str(&text).is_err());
    }

    #[test]
    fn a_server_only_profile_is_a_valid_file_for_the_tooling() {
        let config = ClientConfig {
            server: Some(Target {
                url: Some("http://127.0.0.1:8443".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        // `run` would refuse it (no group yet), but writing it is the point of
        // importing a `server` invite into a fresh file.
        validate_for_write(&config).expect("a server-only profile may be written");
        assert!(!has_group(&config));
        assert!(is_empty_config(&config), "no group and no services");

        let text = to_toml(&config).unwrap();
        assert!(text.contains("[server]"), "{text}");

        // The tooling re-reads it leniently, so a later `import` of a group code
        // merges into the server the operator just set.
        let reloaded: ClientConfig = toml::from_str(&text).expect("parses");
        let target = reloaded.resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::SelfHosted);
        assert_eq!(target.url.as_deref(), Some("http://127.0.0.1:8443"));

        // `run` accepts a group-less config: startup only requires a
        // reachable control plane.
        ClientConfig::load_from_str(&text).expect("run must accept a group-less profile");
    }

    #[test]
    fn a_broken_profile_is_not_silently_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        std::fs::write(&path, "this is not toml").unwrap();
        let err = match Profile::load_or_default(&path) {
            Ok(_) => panic!("a broken config must not be silently replaced"),
            Err(err) => err,
        };
        assert!(format!("{err:#}").contains("not rewritten on a parse error"));
    }

    #[test]
    fn a_missing_profile_starts_empty_and_saves_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        let profile = Profile::load_or_default(&path).unwrap();
        assert!(!profile.existed());
        assert!(profile.is_empty());
        assert_eq!(profile.path(), path);

        let mut profile = profile;
        profile.config_mut().server = Some(Target {
            node_id: Some(
                "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c".into(),
            ),
            ..Default::default()
        });
        profile.save().expect("save");
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "client.toml carries secrets");
        }
    }

    #[test]
    fn the_template_reads_as_an_empty_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        std::fs::write(&path, crate::config::TEMPLATE).unwrap();
        let profile = Profile::load_or_default(&path).unwrap();
        assert!(profile.existed(), "the template file exists");
        assert!(profile.is_empty(), "but nothing is configured");
    }

    #[test]
    fn the_path_is_explicit_then_existing_then_default() {
        let dir = tempfile::tempdir().unwrap();
        let explicit = dir.path().join("explicit.toml");
        assert_eq!(
            Profile::resolve_path(Some(&explicit)).unwrap(),
            explicit,
            "--config always wins, even when the file does not exist"
        );

        // Without --config there is always *a* destination, existing or not.
        let resolved = Profile::resolve_path(None).expect("a default destination");
        assert!(
            resolved.ends_with("client.toml"),
            "{resolved:?} must be a client.toml path"
        );
    }

    #[test]
    fn saving_refuses_a_profile_run_would_not_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        let mut profile = Profile::load_or_default(&path).unwrap();
        // A group whose password is empty fails the full validator.
        profile.config_mut().join = vec![JoinGroupConfig {
            name: "home".into(),
            password: String::new(),
        }];
        let err = profile.save().expect_err("must refuse");
        assert!(format!("{err:#}").contains("would not load"), "{err:#}");
        assert!(!path.exists(), "nothing is written on a validation failure");
    }
}
