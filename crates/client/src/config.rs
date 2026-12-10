//! Where the client finds its TOML config, and the shipped template.
//!
//! `-c/--config` always wins. Without it there are exactly two candidates, in
//! this order:
//!
//! 1. `client.toml` **next to the binary** — a config that travels with the
//!    executable (tarball, USB stick, container image, `/opt/meshly`).
//! 2. `<config_dir>/meshly/client.toml` — the user-level config that
//!    `meshly config init` writes and the installer prepares.
//!
//! Nothing else is guessed. In particular the current directory is *not* a
//! candidate: a config that happens to be in `$PWD` is only used when the
//! caller names it with `-c`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// The fully commented template written by `meshly config init`.
pub const TEMPLATE: &str = include_str!("../assets/client.toml");

/// Name of the config file looked for in every candidate directory.
pub const FILE_NAME: &str = "client.toml";

/// Directory holding the user-level config: `<config_dir>/meshly`.
pub fn config_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|base| base.join(meshly_core_common::CONFIG_DIR_NAME))
}

/// `<config_dir>/meshly/client.toml`, the second candidate.
pub fn default_path() -> Option<PathBuf> {
    config_dir().map(|dir| dir.join(FILE_NAME))
}

/// Directory of the running executable, the first candidate.
pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
}

/// Search order for a config the caller did not name, most specific first.
pub fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = exe_dir() {
        out.push(dir.join(FILE_NAME));
    }
    if let Some(path) = default_path() {
        out.push(path);
    }
    out
}

/// Resolution rule, with the environment passed in so it stays testable.
///
/// An explicit path is returned untouched — a typo must surface as "read
/// config <path>" from the loader, not as a silent fallback to a default.
pub fn pick(explicit: Option<&Path>, candidates: &[PathBuf]) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    for path in candidates {
        if path.is_file() {
            return Ok(path.clone());
        }
    }
    let mut msg = String::from("no client config found; looked for:");
    for path in candidates {
        msg.push_str("\n  ");
        msg.push_str(&path.display().to_string());
    }
    msg.push_str("\ncreate one with `meshly config init`, or pass --config <path>");
    bail!("{msg}")
}

/// Resolve the config path from the real environment.
pub fn resolve(explicit: Option<&Path>) -> Result<PathBuf> {
    pick(explicit, &candidates())
}

/// Write [`TEMPLATE`] to `path`, creating the directory.
///
/// Returns `false` (and touches nothing) when the file already exists and
/// `force` is not set, so the installer and `meshly config init` can both run
/// on every start without ever overwriting a config someone edited.
pub fn write_template(path: &Path, force: bool) -> Result<bool> {
    if path.exists() && !force {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create config dir {}", dir.display()))?;
    }
    std::fs::write(path, TEMPLATE).with_context(|| format!("write config {}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_path_always_wins() {
        let explicit = PathBuf::from("/tmp/explicit.toml");
        let candidates = vec![PathBuf::from("/tmp/one.toml")];
        assert_eq!(
            pick(Some(&explicit), &candidates).unwrap(),
            PathBuf::from("/tmp/explicit.toml")
        );
    }

    #[test]
    fn explicit_path_is_not_validated_here() {
        // A missing explicit path must reach the loader so the error names it.
        let explicit = PathBuf::from("/nonexistent/client.toml");
        assert!(pick(Some(&explicit), &[]).is_ok());
    }

    #[test]
    fn first_existing_candidate_wins() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a.toml");
        let second = dir.path().join("b.toml");
        std::fs::write(&second, "").unwrap();
        assert_eq!(
            pick(None, &[first.clone(), second.clone()]).unwrap(),
            second
        );
        std::fs::write(&first, "").unwrap();
        assert_eq!(pick(None, &[first.clone(), second]).unwrap(), first);
    }

    #[test]
    fn missing_candidates_name_every_location() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("exe/client.toml");
        let b = dir.path().join("config/meshly/client.toml");
        let err = pick(None, &[a.clone(), b.clone()]).unwrap_err().to_string();
        assert!(err.contains(&a.display().to_string()), "{err}");
        assert!(err.contains(&b.display().to_string()), "{err}");
        assert!(err.contains("meshly config init"), "{err}");
    }

    #[test]
    fn template_is_a_commented_out_file() {
        // Every non-empty line is a comment: the file must never be a working
        // config, or `meshly run` would start with defaults nobody chose.
        for line in TEMPLATE.lines() {
            let line = line.trim();
            assert!(
                line.is_empty() || line.starts_with('#'),
                "active config line in the template: {line:?}"
            );
        }
    }

    /// The shipped `assets/client.toml` (that is what `TEMPLATE` includes) is
    /// an all-commented file: it must deserialize into a `ClientConfig`, and
    /// `validate()` must report it as not-ready rather than broken. That code
    /// path is what makes `meshly-core-client run` exit
    /// `EXIT_CONFIG_NOT_READY` instead of looking like a crash.
    #[test]
    fn template_parses_as_an_empty_client_config() {
        let cfg: meshly_core_common::config::ClientConfig = toml::from_str(TEMPLATE).unwrap();
        assert!(cfg.server_node_id.is_none());
        assert!(cfg.group_token.is_none());
        assert!(cfg.join.is_empty());
        let err = cfg.validate().unwrap_err();
        assert!(err.is_not_ready(), "{err}");
        assert!(matches!(
            err,
            meshly_core_common::config::ConfigError::Validate(_)
        ));
    }

    #[test]
    fn write_template_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/meshly/client.toml");
        assert!(write_template(&path, false).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), TEMPLATE);
        assert!(!write_template(&path, false).unwrap());
        std::fs::write(&path, "edited").unwrap();
        assert!(write_template(&path, true).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), TEMPLATE);
    }
}
