//! `meshly-core-server id`: the identity behind this server, as text.
//!
//! `main.rs` prints what `format` returns and nothing else, which is what
//! makes the output testable and pasteable: an operator runs
//! `meshly-core-server id --quiet` on the server host and puts the value in a
//! client's `[server].node_id`.
//!
//! # Why this is a library module
//!
//! The old template told people to run `meshly-core-server id`, a command that
//! did not exist. The fix is not a `println!` in `main.rs`: the identity path
//! resolution (flag → `server.toml` → default location) and the exact output
//! shape are behaviour, so they live here where a test can assert them.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use iroh::EndpointId;

use meshly_core_common::config::ServerConfig;

/// Resolve the key file `id` should read.
///
/// Precedence, most explicit first:
///
/// 1. `--identity <path>`;
/// 2. `[common].identity_path` from `-c/--config`, when that file exists;
/// 3. the default `<config_dir>/meshly/identity.key`.
///
/// A *missing* config is not an error: on a fresh host `config init` has not
/// run yet, and `id` is exactly how an operator learns which key path to write
/// into the config.
pub fn resolve_path(explicit: Option<&Path>, config_path: &Path) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    if config_path.is_file() {
        let cfg = ServerConfig::load(config_path)
            .with_context(|| format!("load config {}", config_path.display()))?;
        if let Some(path) = cfg.common.identity_path {
            return Ok(path);
        }
    }
    meshly_core_common::default_key_file_path().context("locate the default identity key")
}

/// Load the identity at `path`, generating it when absent.
///
/// Generating is deliberate: `id` on a fresh host is the canonical way to
/// create the key before `server.toml` mentions it, and the same key is what
/// the server will use at startup.
pub fn load(path: &Path) -> Result<(iroh::SecretKey, PathBuf)> {
    let (key, paths) = meshly_core_common::load_or_generate_at(path)
        .with_context(|| format!("load or generate identity {}", path.display()))?;
    Ok((key, paths.key_file))
}

/// Canonical 64-character lowercase hex NodeID.
pub fn node_id_hex(id: &EndpointId) -> String {
    meshly_core_common::canonical_node_id(id)
}

/// Unpadded RFC 4648 base32, the encoding `meshly-core-client id --base32`
/// prints and `meshly_core_common::parse_endpoint_id` accepts on input.
pub fn node_id_base32(id: &EndpointId) -> String {
    data_encoding::BASE32_NOPAD.encode(id.as_bytes())
}

/// The `id` report.
///
/// `--quiet` is the script surface: the bare NodeID and a newline, nothing
/// else, so `$(meshly-core-server id --quiet)` is the identity. Without it the
/// key file is printed too, because "which key is this server actually using"
/// is the other question `id` exists to answer.
pub fn format(node_id: &EndpointId, key_path: &Path, base32: bool, quiet: bool) -> String {
    let text = if base32 {
        node_id_base32(node_id)
    } else {
        node_id_hex(node_id)
    };
    if quiet {
        return format!("{text}\n");
    }
    format!("node_id: {text}\nkey: {}\n", key_path.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    #[test]
    fn quiet_output_is_only_the_node_id() {
        let id = node_id(1);
        let text = format(&id, Path::new("/etc/meshly/identity.key"), false, true);
        assert_eq!(text, format!("{}\n", node_id_hex(&id)));
        assert_eq!(text.trim(), node_id_hex(&id));
        // 64 lowercase hex characters, nothing else.
        assert_eq!(text.trim().len(), 64);
        assert!(text.trim().bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn the_report_names_the_key_file() {
        let id = node_id(2);
        let text = format(&id, Path::new("/etc/meshly/server.key"), false, false);
        assert!(text.contains(&node_id_hex(&id)), "{text}");
        assert!(text.contains("/etc/meshly/server.key"), "{text}");
        assert!(!text.contains('\r'), "{text}");
    }

    #[test]
    fn base32_is_the_unpadded_rfc4648_form() {
        let id = node_id(3);
        let base32 = node_id_base32(&id);
        assert_eq!(base32.len(), 52, "32 bytes encode as 52 base32 chars");
        assert!(!base32.contains('='), "no padding");
        assert!(
            base32
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
            "{base32}"
        );

        // The engine accepts both spellings and they are the same identity.
        assert_eq!(
            meshly_core_common::discovery::normalize_node_id(&base32).as_deref(),
            Some(node_id_hex(&id).as_str())
        );
        // And so does the generic EndpointID parser.
        assert_eq!(
            meshly_core_common::parse_endpoint_id(&base32),
            Some(id)
        );

        let quiet = format(&id, Path::new("/tmp/k"), true, true);
        assert_eq!(quiet, format!("{base32}\n"));
    }

    #[test]
    fn an_explicit_identity_path_wins_over_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("server.toml");
        std::fs::write(
            &config,
            "[common]\nidentity_path = \"/from/config.key\"\n\n[[group]]\nname = \"g\"\ngroup_token = \"t\"\n",
        )
        .unwrap();

        let explicit = dir.path().join("explicit.key");
        assert_eq!(
            resolve_path(Some(&explicit), &config).unwrap(),
            explicit,
            "--identity outranks the config"
        );
        assert_eq!(
            resolve_path(None, &config).unwrap(),
            PathBuf::from("/from/config.key")
        );
    }

    #[test]
    fn a_missing_config_falls_back_to_the_default_location() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.toml");
        let resolved = resolve_path(None, &missing).expect("a fresh host still has an id");
        assert!(resolved.ends_with("meshly/identity.key"), "{resolved:?}");
    }

    #[test]
    fn a_broken_config_is_reported_rather_than_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("server.toml");
        std::fs::write(&config, "[[group]]\nname = \"g\"\n").unwrap();
        let err = resolve_path(None, &config).expect_err("invalid config must not be skipped");
        assert!(format!("{err:#}").contains("server.toml"), "{err:#}");
    }

    #[test]
    fn load_generates_then_reuses_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.key");
        let (first, key_path) = load(&path).expect("generate");
        assert_eq!(key_path, path);
        assert!(path.exists());
        let (second, _) = load(&path).expect("reload");
        assert_eq!(first.public(), second.public(), "the key is stable");
    }
}
