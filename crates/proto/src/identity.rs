//! Iroh `SecretKey` persistence and load/generate.
//!
//! The identity (a.k.a. the Iroh NodeID private key) is the long-lived secret
//! that gives a meshly-core node its stable public address. It must be persisted
//! between runs so that other peers can keep addressing the same node.
//!
//! Storage location:
//! - Linux:   `$XDG_CONFIG_HOME/meshly/identity.key` (default `~/.config/meshly/identity.key`)
//! - macOS:   `$HOME/Library/Application Support/meshly/identity.key`
//! - Windows: `%APPDATA%\meshly\identity.key`
//!
//! `config_dir` comes from [`config_dir`]: `MESHLY_CONFIG_DIR` when set, else
//! the `dirs` crate — on Windows that is the known Roaming AppData folder (not
//! the `APPDATA` environment variable), so tests must isolate themselves with
//! `MESHLY_CONFIG_DIR` rather than `HOME`.
//!
//! Installs from before 0.1.4 kept it in `<config_dir>/meshly-core/`; see
//! [`adopt_legacy_file`] for how an existing key is carried over instead of
//! replaced (the key *is* the NodeID, so losing it silently re-identifies the
//! host to every peer and group).
//!
//! On Unix, the file is written with mode 0o600. On Windows, ACLs are not
//! modified; rely on the user's profile directory ACL instead.
//!
//! The on-disk format is the 32-byte raw secret key returned by
//! `iroh::SecretKey::to_bytes`. We write it directly (no JSON, no PEM) and
//! read it back identically. If you need to migrate, treat the file as
//! opaque and rotate by deleting it.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use iroh::{EndpointId, SecretKey};

/// Canonical string form of a NodeID: 64 lowercase hex characters.
///
/// This is the one encoding every component emits (`--status`, `DiscoverOk`,
/// `SubscribeOk`, pairing payloads). Base32 is accepted on input via
/// [`crate::parse_endpoint_id`], but never produced.
pub fn canonical_node_id(id: &EndpointId) -> String {
    hex::encode(id.as_bytes())
}

/// Decode a `SecretKey` from the 32-byte on-disk representation.
fn decode_key(bytes: &[u8]) -> Result<SecretKey> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        anyhow::anyhow!("identity key must be exactly 32 bytes, got {}", bytes.len())
    })?;
    Ok(SecretKey::from_bytes(&arr))
}

/// Directory under `<config_dir>` for everything the client owns: the config
/// file, the identity key and the login token.
pub const CONFIG_DIR_NAME: &str = "meshly";

/// Environment variable overriding the platform config directory.
///
/// The value replaces what `dirs::config_dir()` returns (the directory that
/// *contains* `meshly/`), and is honoured on every platform. Tests point it at
/// a temp directory: `HOME` / `XDG_CONFIG_HOME` alone do not isolate them on
/// Windows, where `dirs` queries the known-folder API instead.
pub const CONFIG_DIR_ENV: &str = "MESHLY_CONFIG_DIR";

/// The user config directory, honouring [`CONFIG_DIR_ENV`].
///
/// Every path this workspace resolves under `<config_dir>` — identity key,
/// state file, auth token, discovery cache, client config, server state and
/// licence — goes through here, so the override covers all of them.
pub fn config_dir() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(CONFIG_DIR_ENV) {
        let trimmed = value.to_string_lossy();
        let trimmed = trimmed.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::config_dir()
}

/// Where 0.1.3 and earlier kept the identity key and the login token.
///
/// Only ever read (and moved away from), never written: see
/// [`adopt_legacy_file`].
const LEGACY_CONFIG_DIR_NAME: &str = "meshly-core";

/// `<config_dir>/meshly/identity.key`, where `config_dir` comes from
/// [`config_dir`]. Does not touch the filesystem; [`default_key_file`] adds the
/// legacy-file adoption.
pub fn default_key_file_path() -> Result<PathBuf> {
    Ok(config_base()?.join(CONFIG_DIR_NAME).join("identity.key"))
}

/// [`default_key_file_path`], carrying a pre-0.1.4 key in
/// `<config_dir>/meshly-core/` over to it first.
pub fn default_key_file() -> Result<PathBuf> {
    Ok(adopt_legacy_file(&config_base()?, "identity.key"))
}

/// The identity key locations the default (no `--identity`) case can use,
/// most specific first, without moving or creating anything.
///
/// Read-only callers (`auth status`, `license status`) go through this: they
/// must not bootstrap a key, and a pre-0.1.4 key still sitting in
/// `meshly-core/` is a perfectly good answer.
pub fn key_file_candidates() -> Result<Vec<PathBuf>> {
    let base = config_base()?;
    Ok(vec![
        base.join(CONFIG_DIR_NAME).join("identity.key"),
        base.join(LEGACY_CONFIG_DIR_NAME).join("identity.key"),
    ])
}

/// `<base>/meshly/<file>`, carrying a pre-0.1.4 `<base>/meshly-core/<file>`
/// over to it when the new location does not have one yet.
///
/// The key *is* the NodeID, so starting to look in a new directory without
/// carrying the old file across would mint a fresh identity and silently break
/// every pair, group and peer that knows the old one. The legacy file is moved
/// (never over an existing new one) and a pointer is left behind for binaries
/// that still look there; if the move fails its own path is returned so the
/// caller keeps the same key either way.
///
/// An explicit `--identity` / `--auth-file` path never goes through here.
pub fn adopt_legacy_file(base: &Path, file_name: &str) -> PathBuf {
    let new = base.join(CONFIG_DIR_NAME).join(file_name);
    if new.exists() {
        return new;
    }
    let legacy = base.join(LEGACY_CONFIG_DIR_NAME).join(file_name);
    if !legacy.exists() {
        return new;
    }
    if let Some(dir) = new.parent()
        && std::fs::create_dir_all(dir).is_ok()
    {
        restrict_dir(dir);
        if std::fs::rename(&legacy, &new).is_ok() {
            restrict_file(&new);
            leave_legacy_pointer(&legacy, &new);
            tracing::info!(
                from = %legacy.display(), to = %new.display(),
                "moved identity-era state out of the legacy meshly-core directory"
            );
            return new;
        }
    }
    legacy
}

/// Keep a binary from before the move pointing at the same key. Without this a
/// 0.1.3 client that starts after the move finds `<config_dir>/meshly-core/`
/// empty and quietly mints a second identity — a different NodeID than the one
/// every peer and pairing knows, with no error anywhere.
fn leave_legacy_pointer(legacy: &Path, new: &Path) {
    #[cfg(unix)]
    if std::os::unix::fs::symlink(new, legacy).is_ok() {
        return;
    }
    // Windows without developer mode cannot create symlinks; an identical copy
    // keeps both binaries on one identity, which is what matters here.
    if std::fs::copy(new, legacy).is_ok() {
        restrict_file(legacy);
    }
}

fn config_base() -> Result<PathBuf> {
    config_dir().ok_or_else(|| anyhow::anyhow!("could not determine user config directory"))
}

/// Paths used by identity persistence.
///
/// Returned from [`load_or_generate`] / [`load_or_generate_at`] so callers
/// can log where the file lives (useful for diagnostics and the
/// `meshly-core-client id` subcommand).
#[derive(Debug, Clone)]
pub struct IdentityPaths {
    /// Directory containing the identity key file.
    pub dir: PathBuf,
    /// Full path to the identity key file.
    pub key_file: PathBuf,
}

/// Load an existing `SecretKey` from disk, or generate a fresh one and
/// persist it. Returns the key plus the resolved paths.
///
/// The default location is `<config_dir>/meshly/identity.key`; a key left in
/// `<config_dir>/meshly-core/` by 0.1.3 or earlier is moved there first, so an
/// upgrade never re-identifies the host (see [`adopt_legacy_file`]). On Unix we
/// ensure the directory has mode 0o700 and the file has mode 0o600.
pub fn load_or_generate() -> Result<(SecretKey, IdentityPaths)> {
    load_or_generate_at(&default_key_file()?)
}

/// Variant of [`load_or_generate`] that takes an explicit file path.
/// The parent directory is created if it does not exist.
pub fn load_or_generate_at(key_file: &Path) -> Result<(SecretKey, IdentityPaths)> {
    let dir = key_file
        .parent()
        .ok_or_else(|| anyhow::anyhow!("identity key path has no parent: {}", key_file.display()))?
        .to_path_buf();
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("create identity dir {}", dir.display()))?;
    restrict_dir(&dir);

    let paths = IdentityPaths {
        dir: dir.clone(),
        key_file: key_file.to_path_buf(),
    };

    if key_file.exists() {
        let mut f = std::fs::File::open(key_file)
            .with_context(|| format!("open identity key {}", key_file.display()))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .with_context(|| format!("read identity key {}", key_file.display()))?;
        let key = decode_key(&buf)?;
        restrict_file(key_file);
        Ok((key, paths))
    } else {
        let key = SecretKey::generate();
        let bytes = key.to_bytes();
        // Create the temporary file with owner-only permissions *before* the
        // secret is written, then sync and atomically persist. The old recipe
        // created it with the process umask (typically 0644) and only chmod-ed
        // after the rename, leaving a readable window (and a fixed `.tmp`
        // name an attacker could pre-plant as a symlink).
        let mut tmp = tempfile::Builder::new()
            .prefix(".identity.key.")
            .suffix(".tmp")
            .tempfile_in(&dir)
            .with_context(|| format!("create tmp identity key in {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("restrict tmp identity key in {}", dir.display()))?;
        }
        tmp.write_all(&bytes)
            .with_context(|| format!("write tmp identity key in {}", dir.display()))?;
        tmp.as_file()
            .sync_all()
            .with_context(|| format!("sync tmp identity key in {}", dir.display()))?;
        tmp.persist(key_file)
            .map_err(|e| e.error)
            .with_context(|| format!("persist identity key {}", key_file.display()))?;
        restrict_file(key_file);
        Ok((key, paths))
    }
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) {
    // No-op on non-Unix; rely on OS-level profile ACLs.
}

#[cfg(unix)]
fn restrict_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) {
    // No-op on non-Unix.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_node_id_is_lowercase_hex() {
        let arr = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];
        let id = iroh::PublicKey::from_bytes(&arr).unwrap();
        let s = canonical_node_id(&id);
        assert_eq!(s, hex::encode(arr));
        assert_eq!(s.len(), 64);
        assert!(
            s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        // iroh 1.x `Display` already agrees with us; this is the invariant
        // that keeps server and web from exchanging two spellings.
        assert_eq!(s, id.to_string());
    }

    #[test]
    fn roundtrip_key_at_tmp_path() {
        let tmp = std::env::temp_dir().join(format!(
            "meshly-core-test-{}-{:x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let key_file = tmp.join("identity.key");
        let (k1, paths) = load_or_generate_at(&key_file).unwrap();
        assert!(paths.key_file.exists());

        let (k2, _) = load_or_generate_at(&key_file).unwrap();
        assert_eq!(k1.public(), k2.public(), "key should persist across reads");

        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn different_paths_yield_different_keys() {
        let tmp = std::env::temp_dir().join(format!(
            "meshly-core-test-{}-{:x}",
            std::process::id(),
            rand::random::<u64>() ^ 0xdeadbeef
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let (k1, _) = load_or_generate_at(&tmp.join("a.key")).unwrap();
        let (k2, _) = load_or_generate_at(&tmp.join("b.key")).unwrap();
        assert_ne!(k1.public(), k2.public());

        std::fs::remove_dir_all(&tmp).ok();
    }

    // -- Phase 0: targeted idempotency + permission tests -----------------

    /// `load_or_generate_at` must be idempotent: two calls on the same
    /// path return the *same* SecretKey (not just the same public key).
    /// The second call must not generate a new key over the existing one.
    #[test]
    fn load_or_generate_at_is_idempotent() {
        let tmp = std::env::temp_dir().join(format!(
            "meshly-core-idem-{}-{:x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let key_file = tmp.join("identity.key");
        let (k1, _) = load_or_generate_at(&key_file).unwrap();
        let bytes_after_first = std::fs::read(&key_file).unwrap();

        // Second call must reuse the on-disk key, not overwrite.
        let (k2, paths2) = load_or_generate_at(&key_file).unwrap();
        let bytes_after_second = std::fs::read(&key_file).unwrap();

        assert_eq!(
            k1.to_bytes(),
            k2.to_bytes(),
            "SecretKey bytes must be identical across calls"
        );
        assert_eq!(
            bytes_after_first, bytes_after_second,
            "file bytes must not be rewritten on second load"
        );
        assert_eq!(paths2.key_file, key_file);

        std::fs::remove_dir_all(&tmp).ok();
    }

    /// When the identity file does not exist, a new key must be generated
    /// and persisted. Use a fresh subdirectory under tempdir so the test
    /// cannot collide with another test or the developer's real key.
    #[test]
    fn load_or_generate_at_creates_new_key_when_missing() {
        let tmp = std::env::temp_dir().join(format!(
            "meshly-core-newkey-{}-{:x}",
            std::process::id(),
            rand::random::<u64>() ^ 0xc0ffee
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let key_file = tmp.join("fresh.identity.key");
        assert!(!key_file.exists(), "precondition: file must not exist");

        let (key, paths) = load_or_generate_at(&key_file).unwrap();
        assert!(key_file.exists(), "file must be created");
        assert_eq!(paths.key_file, key_file);

        // The on-disk content must be 32 bytes (the raw SecretKey bytes).
        let bytes = std::fs::read(&key_file).unwrap();
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes, key.to_bytes());

        std::fs::remove_dir_all(&tmp).ok();
    }

    /// On Unix, the freshly created identity file must be readable and
    /// writable by the owner only (mode 0o600). This is a security
    /// requirement — the private key must not be world-readable.
    #[cfg(unix)]
    #[test]
    fn load_or_generate_at_chmods_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!(
            "meshly-core-perms-{}-{:x}",
            std::process::id(),
            rand::random::<u64>() ^ 0xface
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let key_file = tmp.join("perms.identity.key");
        let (_, _) = load_or_generate_at(&key_file).unwrap();

        let meta = std::fs::metadata(&key_file).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected mode 0o600, got {mode:o} ({mode})");

        std::fs::remove_dir_all(&tmp).ok();
    }

    /// The identity key must never be written through a predictable temp
    /// path: a pre-planted `.identity.key.tmp` symlink used to redirect the
    /// secret (or be overwritten). `NamedTempFile` picks a fresh random name
    /// and persists directly onto the target.
    #[cfg(unix)]
    #[test]
    fn generating_a_key_ignores_a_pre_planted_temp_path() {
        let tmp = std::env::temp_dir().join(format!(
            "meshly-core-symlink-{}-{:x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let key_file = tmp.join("identity.key");
        let victim = tmp.join("victim");
        std::fs::write(&victim, b"do-not-overwrite").unwrap();
        std::os::unix::fs::symlink(&victim, tmp.join(".identity.key.tmp")).unwrap();

        load_or_generate_at(&key_file).unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"do-not-overwrite");
        assert!(key_file.exists());
        std::fs::remove_dir_all(&tmp).ok();
    }

    // -- `<config_dir>/meshly` move (0.1.4) -------------------------------

    fn temp_base(tag: &str) -> PathBuf {
        let tmp = std::env::temp_dir().join(format!(
            "meshly-core-{tag}-{}-{:x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        tmp
    }

    /// A pre-0.1.4 key is moved into `meshly/`, not shadowed by a fresh key:
    /// the file *is* the NodeID, so a split here would break every pair. A
    /// pointer stays behind so a 0.1.3 binary starting later still finds it.
    #[test]
    fn adopt_legacy_file_moves_an_existing_identity() {
        let base = temp_base("adopt");
        let legacy = base.join("meshly-core").join("identity.key");
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, [7u8; 32]).unwrap();

        let adopted = adopt_legacy_file(&base, "identity.key");

        assert_eq!(adopted, base.join("meshly").join("identity.key"));
        assert_eq!(std::fs::read(&adopted).unwrap(), [7u8; 32]);
        assert_eq!(
            std::fs::read(&legacy).unwrap(),
            [7u8; 32],
            "the legacy path must still resolve to the same key"
        );
        assert!(
            !std::fs::symlink_metadata(&legacy).unwrap().is_dir(),
            "the legacy path is a link/copy, not a directory"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn adopt_legacy_file_prefers_the_new_location() {
        let base = temp_base("prefer");
        let new = base.join("meshly").join("auth.json");
        let legacy = base.join("meshly-core").join("auth.json");
        std::fs::create_dir_all(new.parent().unwrap()).unwrap();
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&new, b"new").unwrap();
        std::fs::write(&legacy, b"legacy").unwrap();

        assert_eq!(adopt_legacy_file(&base, "auth.json"), new);
        assert_eq!(std::fs::read(&legacy).unwrap(), b"legacy");

        std::fs::remove_dir_all(&base).ok();
    }

    /// Nothing on disk: the new path is handed back and *nothing* is created —
    /// `auth status` and `peers` go through this path and must stay read-only.
    #[test]
    fn adopt_legacy_file_creates_nothing() {
        let base = temp_base("noop");
        let path = adopt_legacy_file(&base, "identity.key");

        assert_eq!(path, base.join("meshly").join("identity.key"));
        assert!(!base.join("meshly").exists());

        std::fs::remove_dir_all(&base).ok();
    }
}
