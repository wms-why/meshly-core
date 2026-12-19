//! End-to-end tests for the self-update engine.
//!
//! Everything runs against a hand-rolled HTTP server on `127.0.0.1:0` — no test
//! touches the real network, and the "release" is a real tar.gz assembled here.
//! That keeps the interesting failures (checksum mismatch, missing signature,
//! read-only install directory) testable without mocking the code under test.

// `ENV_LOCK` is deliberately held across awaits: it serialises the tests in this
// file, and the `#[tokio::test]` runtime is single-threaded, so no task can be
// blocked forever behind it. Clippy's warning is about the general case, not
// this one.
#![allow(clippy::await_holding_lock)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use meshly_core_update as update;
use meshly_core_update::{Binary, Channel, PUBKEY_ENV, UpdateOptions};

/// Env vars are process-global and several tests here set `MESHLY_UPDATE_PUBKEY`
/// or `MESHLY_API_BASE_URL`. Serialising this file's tests is far cheaper than
/// making the engine's whole configuration injectable just for tests.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> std::sync::MutexGuard<'static, ()> {
    let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Every test starts from a known configuration unless it says otherwise.
    //
    // The public key is pinned to a throwaway test key, not cleared: the crate
    // now embeds the production key, and clearing the override would make every
    // test demand a signature from a key no test can hold. `MESHLY_UPDATE_PUBKEY`
    // is the documented escape hatch, and using it here also keeps the tests
    // honest about the real precedence rule (env beats the embedded key).
    // SAFETY: the guard above means no other test in this file touches these
    // variables concurrently.
    unsafe {
        std::env::set_var(PUBKEY_ENV, test_public_key());
        std::env::remove_var(update::API_BASE_URL_ENV);
        std::env::remove_var(update::BASE_URL_ENV);
        std::env::remove_var(update::VERSION_ENV);
    }
    guard
}

/// Throwaway signing key for the tests, generated once per process.
///
/// Generated rather than committed so no test can accidentally depend on the
/// production key, and so a leaked test key is never a release key.
static TEST_KEY: LazyLock<minisign::KeyPair> = LazyLock::new(|| {
    minisign::KeyPair::generate_unencrypted_keypair()
        .expect("generate the throwaway test minisign key pair")
});

fn test_public_key() -> String {
    TEST_KEY.pk.to_base64()
}

/// Sign a manifest exactly as `release.yml` signs it: prehashed, with a trusted
/// comment, and no password on the key.
fn sign_manifest(manifest: &str) -> String {
    sign_manifest_with(&TEST_KEY, manifest)
}

fn sign_manifest_with(key: &minisign::KeyPair, manifest: &str) -> String {
    minisign::sign(None, &key.sk, manifest.as_bytes(), None, None)
        .expect("sign the test manifest")
        .to_string()
}

/// Public key used by the signature tests: a real, parseable minisign key that
/// is **not** [`TEST_KEY`], so a signature made with the test key cannot verify.
const TEST_PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

/// A structurally valid minisign signature that verifies against a different
/// key/message — exactly what a tampered `checksums.txt` would look like.
const TEST_SIGNATURE: &str = "untrusted comment: signature from minisign secret key\n\
RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n\
trusted comment: timestamp:1633700835\tfile:test\tprehashed\n\
wLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==";

// ---------------------------------------------------------------------------
// A tiny HTTP/1.1 server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            headers: vec![("Content-Type".into(), "application/octet-stream".into())],
            body,
        }
    }

    fn text(body: impl Into<String>) -> Self {
        Self::ok(body.into().into_bytes())
    }

    fn redirect(location: impl Into<String>) -> Self {
        Self {
            status: 302,
            headers: vec![("Location".into(), location.into())],
            body: Vec::new(),
        }
    }
}

/// Bind a loopback listener, let the test build routes from the known address,
/// then serve them until the test ends.
async fn serve(build: impl FnOnce(SocketAddr) -> HashMap<String, Reply>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let routes = Arc::new(build(addr));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut request = Vec::new();
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            request.extend_from_slice(&buf[..n]);
                            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let head = String::from_utf8_lossy(&request);
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let reply = routes.get(&target).cloned().unwrap_or(Reply {
                    status: 404,
                    headers: vec![("Content-Type".into(), "text/plain".into())],
                    body: format!("no route for {target}").into_bytes(),
                });
                let mut out = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status,
                    match reply.status {
                        200 => "OK",
                        302 => "Found",
                        _ => "Not Found",
                    },
                    reply.body.len()
                );
                for (name, value) in &reply.headers {
                    out.push_str(&format!("{name}: {value}\r\n"));
                }
                out.push_str("\r\n");
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.write_all(&reply.body).await;
                let _ = stream.flush().await;
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Building a fake release
// ---------------------------------------------------------------------------

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// A `.tar.gz` with one member, laid out the way the release workflow builds it
/// (`tar -czf <archive> -C dist <binary>`).
#[cfg(windows)]
fn release_archive(member: &str, payload: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file(member, options).expect("start zip member");
        writer.write_all(payload).expect("write zip member");
        writer.finish().expect("finish zip");
    }
    cursor.into_inner()
}

#[cfg(not(windows))]
fn release_archive(member: &str, payload: &[u8]) -> Vec<u8> {
    tar_gz(member, payload)
}

#[cfg(not(windows))]
fn tar_gz(member: &str, payload: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    {
        let mut builder = tar::Builder::new(&mut gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o755);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, member, payload)
            .expect("append tar member");
        builder.finish().expect("finish tar");
    }
    gz.finish().expect("finish gzip")
}

/// One release: an archive for this platform plus the manifest that describes it.
struct Release {
    tag: String,
    asset: String,
    archive: Vec<u8>,
    checksums: String,
    /// minisign signature over [`Self::checksums`], as `checksums.txt.minisig`.
    signature: String,
}

impl Release {
    fn new(tag: &str, binary_bytes: &[u8]) -> Self {
        let asset = update::current_asset(Binary::Client).expect("supported test platform");
        let member = Binary::Client.member_name();
        let archive = release_archive(&member, binary_bytes);
        let checksums = format!("{}  {}\n", sha256(&archive), asset);
        let signature = sign_manifest(&checksums);
        Self {
            tag: tag.to_string(),
            asset,
            archive,
            checksums,
            signature,
        }
    }

    /// URL path prefix for a pinned tag, matching GitHub's layout.
    fn path(&self) -> String {
        format!("/releases/download/{}", self.tag)
    }

    /// Manifest plus signature only: no archive. Used by tests that assert
    /// `check` never downloads the archive.
    fn manifest_routes(&self) -> HashMap<String, Reply> {
        let mut routes = HashMap::new();
        routes.insert(
            format!("{}/checksums.txt", self.path()),
            Reply::text(self.checksums.clone()),
        );
        routes.insert(
            format!("{}/checksums.txt.minisig", self.path()),
            Reply::text(self.signature.clone()),
        );
        routes
    }

    fn routes(&self) -> HashMap<String, Reply> {
        let mut routes = self.manifest_routes();
        routes.insert(
            format!("{}/{}", self.path(), self.asset),
            Reply::ok(self.archive.clone()),
        );
        routes
    }
}

/// Install the plan into a throwaway directory holding `OLD-BINARY-BYTES`.
fn install_dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("meshly-core-client");
    std::fs::write(&target, b"OLD-BINARY-BYTES").expect("write old binary");
    (dir, target)
}

async fn check_pinned(
    addr: SocketAddr,
    tag: &str,
    opts: UpdateOptions,
) -> Result<update::UpdatePlan> {
    let opts = UpdateOptions {
        base_url: Some(format!("http://{addr}/releases/download/{tag}")),
        ..opts
    };
    update::check(&opts, Binary::Client, "0.1.0").await
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn happy_path_installs_through_a_symlink_and_keeps_a_backup() {
    let _env = env_guard();
    let release = Release::new("v9.9.9", b"NEW-BINARY-BYTES");
    let routes = release.routes();
    let addr = serve(|_| routes).await;

    let plan = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .expect("check should resolve the local release");
    assert_eq!(plan.target_tag, "v9.9.9");
    assert_eq!(plan.asset, release.asset);
    assert!(!plan.already_up_to_date);

    let (dir, target) = install_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755))
            .expect("chmod old binary");
        std::os::unix::fs::symlink("meshly-core-client", dir.path().join("meshly"))
            .expect("create the `meshly` symlink the installer makes");
    }

    // Install *through the symlink*, the way `meshly update` does when invoked
    // as `meshly`.
    let invoked = dir.path().join("meshly");
    let invoked = if invoked.exists() {
        invoked
    } else {
        target.clone()
    };

    let mut progress = |_: u64, _: u64| {};
    let report = update::download_and_install(&plan, &invoked, &mut progress)
        .await
        .expect("install should succeed");

    assert_eq!(
        std::fs::read(&target).expect("read installed"),
        b"NEW-BINARY-BYTES"
    );
    #[cfg(unix)]
    {
        let backup = report.backup_path.clone().expect("a backup must be kept");
        assert_eq!(
            std::fs::read(&backup).expect("read backup"),
            b"OLD-BINARY-BYTES"
        );
        // `dir.path()` may itself run through a symlink (macOS `/var` ->
        // `/private/var`); the engine works on the canonical path.
        assert_eq!(backup, target.canonicalize().unwrap().with_extension("bak"));
    }
    // Windows swaps the running executable through `.old`, which it cannot
    // promise to keep; no backup path is reported there.
    #[cfg(not(unix))]
    assert!(report.backup_path.is_none());
    assert_eq!(report.bytes, release.archive.len() as u64);
    assert_eq!(report.sha256, sha256(&release.archive));
    assert!(report.checksum_verified);
    assert!(
        report.signature_verified,
        "the test key is configured, so the signature must be checked"
    );
    assert!(!report.dry_run);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&target)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755, "installed binary must be executable");
        // The real file was replaced and the link still points at it.
        assert_eq!(
            std::fs::read_link(dir.path().join("meshly")).expect("readlink"),
            std::path::Path::new("meshly-core-client")
        );
        assert_eq!(
            report.installed_path,
            target.canonicalize().expect("canonicalize target")
        );
    }
    // Nothing left behind for the next run to trip over.
    assert!(!dir.path().join("meshly-core-client.new").exists());
}

#[tokio::test]
async fn checksum_mismatch_refuses_to_install() {
    let _env = env_guard();
    let release = Release::new("v9.9.9", b"NEW-BINARY-BYTES");
    let mut routes = release.routes();
    // Same archive, manifest with a hash that cannot match.
    routes.insert(
        format!("{}/checksums.txt", release.path()),
        Reply::text(format!("{}  {}\n", "0".repeat(64), release.asset)),
    );
    let addr = serve(|_| routes).await;

    let plan = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .expect("check only reads the manifest");
    let (dir, target) = install_dir();
    let mut progress = |_: u64, _: u64| {};
    let err = update::download_and_install(&plan, &target, &mut progress)
        .await
        .expect_err("a checksum mismatch must not install");
    let msg = format!("{err:#}");
    assert!(msg.contains("checksum mismatch"), "{msg}");
    assert_eq!(std::fs::read(&target).unwrap(), b"OLD-BINARY-BYTES");
    assert!(!dir.path().join("meshly-core-client.bak").exists());
    assert!(!dir.path().join("meshly-core-client.new").exists());
}

#[tokio::test]
async fn missing_asset_is_a_clear_404() {
    let _env = env_guard();
    let release = Release::new("v9.9.9", b"NEW");
    let mut routes = release.routes();
    routes.remove(&format!("{}/{}", release.path(), release.asset));
    let addr = serve(|_| routes).await;

    let plan = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .unwrap();
    let (dir, target) = install_dir();
    let mut progress = |_: u64, _: u64| {};
    let err = update::download_and_install(&plan, &target, &mut progress)
        .await
        .expect_err("a missing asset must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("404"), "{msg}");
    assert!(msg.contains(&release.asset), "{msg}");
    assert_eq!(std::fs::read(&target).unwrap(), b"OLD-BINARY-BYTES");
    assert!(!dir.path().join("meshly-core-client.bak").exists());
}

#[tokio::test]
async fn unknown_tag_is_an_error() {
    let _env = env_guard();
    let addr = serve(|_| HashMap::new()).await;
    let err = check_pinned(addr, "v0.0.1", UpdateOptions::new())
        .await
        .expect_err("an unpublished tag must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("404"), "{msg}");
    assert!(msg.contains("v0.0.1"), "{msg}");
}

#[tokio::test]
async fn check_is_up_to_date_and_never_downloads_the_archive() {
    let _env = env_guard();
    // The release's own version, so nothing should be newer.
    let release = Release::new("v0.1.0", b"NEW");
    // Only the manifest and its signature: if `check` downloaded the archive
    // this would 404.
    let routes = release.manifest_routes();
    let addr = serve(|_| routes).await;

    let plan = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .unwrap();
    assert!(plan.already_up_to_date, "same version is not an update");
    assert_eq!(plan.current, "0.1.0");
    assert_eq!(plan.target_version.to_string(), "0.1.0");

    // `--force` turns the same version back into an installable target.
    let forced = check_pinned(
        addr,
        &release.tag,
        UpdateOptions {
            force: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!forced.already_up_to_date);

    // A newer tag is an update, an older tag is not (downgrades need --force).
    let newer = Release::new("v0.2.0", b"NEW");
    let newer_routes = newer.routes();
    let newer_addr = serve(|_| newer_routes).await;
    assert!(
        !check_pinned(newer_addr, &newer.tag, UpdateOptions::new())
            .await
            .unwrap()
            .already_up_to_date
    );
    let older = Release::new("v0.0.9", b"OLD");
    let older_routes = older.routes();
    let older_addr = serve(|_| older_routes).await;
    assert!(
        check_pinned(older_addr, &older.tag, UpdateOptions::new())
            .await
            .unwrap()
            .already_up_to_date,
        "an older release is never installed without --force"
    );
}

#[tokio::test]
async fn invalid_signature_refuses_to_install() {
    let _env = env_guard();
    // SAFETY: serialised by ENV_LOCK.
    unsafe { std::env::set_var(PUBKEY_ENV, TEST_PUBKEY) };

    let release = Release::new("v9.9.9", b"NEW");
    let mut routes = release.routes();
    routes.insert(
        format!("{}/checksums.txt.minisig", release.path()),
        Reply::text(TEST_SIGNATURE),
    );
    let addr = serve(|_| routes).await;

    let plan = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .expect("check fetches the signature but does not judge it");
    assert!(plan.signature_required());

    let (dir, target) = install_dir();
    let mut progress = |_: u64, _: u64| {};
    let err = update::download_and_install(&plan, &target, &mut progress)
        .await
        .expect_err("a bad signature must refuse the install");
    let msg = format!("{err:#}");
    assert!(msg.contains("signature did not verify"), "{msg}");
    assert_eq!(std::fs::read(&target).unwrap(), b"OLD-BINARY-BYTES");
    assert!(!dir.path().join("meshly-core-client.bak").exists());
}

#[tokio::test]
async fn retiring_key_in_env_key_list_verifies_and_installs() {
    let _env = env_guard();
    let retiring = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let release = Release::new("v9.9.9", b"NEW-FROM-RETIRING-KEY");
    let mut routes = release.routes();
    routes.insert(
        format!("{}/checksums.txt.minisig", release.path()),
        Reply::text(sign_manifest_with(&retiring, &release.checksums)),
    );
    let addr = serve(|_| routes).await;

    // Trust both the current test key and the retiring key.
    // SAFETY: serialised by ENV_LOCK.
    unsafe {
        std::env::set_var(
            PUBKEY_ENV,
            format!("{},{}", test_public_key(), retiring.pk.to_base64()),
        );
    }

    let plan = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .expect("check resolves the release plan");
    assert!(plan.signature_required());

    let (dir, target) = install_dir();
    let mut progress = |_: u64, _: u64| {};
    let report = update::download_and_install(&plan, &target, &mut progress)
        .await
        .expect("a signature from the retiring trusted key must verify");
    assert!(report.signature_verified);
    assert_eq!(std::fs::read(&target).unwrap(), b"NEW-FROM-RETIRING-KEY");
    drop(dir);
}

#[tokio::test]
async fn untrusted_signature_key_id_refuses_to_install() {
    let _env = env_guard();
    let untrusted = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let release = Release::new("v9.9.9", b"NEW");
    let mut routes = release.routes();
    routes.insert(
        format!("{}/checksums.txt.minisig", release.path()),
        Reply::text(sign_manifest_with(&untrusted, &release.checksums)),
    );
    let addr = serve(|_| routes).await;

    // env_guard only trusts TEST_KEY, so the untrusted signature's key id is
    // unknown even though the manifest itself is well formed.
    let plan = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .expect("check fetches the signature but does not judge it");
    let (dir, target) = install_dir();
    let mut progress = |_: u64, _: u64| {};
    let err = update::download_and_install(&plan, &target, &mut progress)
        .await
        .expect_err("an untrusted signing key must refuse the install");
    let msg = format!("{err:#}");
    assert!(msg.contains("unknown minisign key id"), "{msg}");
    assert_eq!(std::fs::read(&target).unwrap(), b"OLD-BINARY-BYTES");
    assert!(!dir.path().join("meshly-core-client.bak").exists());
    assert!(!dir.path().join("meshly-core-client.new").exists());
}

#[tokio::test]
async fn malformed_env_key_lists_are_rejected() {
    let _env = env_guard();
    let release = Release::new("v9.9.9", b"NEW");
    let routes = release.routes();
    let addr = serve(|_| routes).await;
    let key = test_public_key();

    for (bad, expected) in [
        (format!("{key},"), "empty public key entry"),
        (format!(",{key}"), "empty public key entry"),
        (format!("{key},{key}"), "duplicate minisign key id"),
        ("not-a-key".to_string(), "invalid minisign public key"),
    ] {
        // SAFETY: serialised by ENV_LOCK.
        unsafe { std::env::set_var(PUBKEY_ENV, &bad) };
        let err = check_pinned(addr, &release.tag, UpdateOptions::new())
            .await
            .expect_err("a malformed env key list must fail closed");
        let msg = format!("{err:#}");
        assert!(msg.contains(expected), "{bad:?}: {msg}");
    }
}

#[test]
fn empty_env_falls_back_to_the_compiled_key_set() {
    let _env = env_guard();
    let compiled: Vec<String> = update::MINISIGN_PUBLIC_KEYS
        .iter()
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty())
        .collect();
    assert!(
        !compiled.is_empty(),
        "the release build must embed a trusted key"
    );
    // SAFETY: serialised by ENV_LOCK.
    unsafe { std::env::set_var(PUBKEY_ENV, "   ") };
    assert_eq!(update::update_pubkeys_b64(), compiled);
    assert_eq!(
        update::configured_public_key().as_deref(),
        Some(update::MINISIGN_PUBLIC_KEY.trim())
    );
    assert_eq!(
        update::resolve_update_pubkeys()
            .unwrap()
            .expect("compiled key set must be configured")
            .len(),
        compiled.len()
    );
}

#[tokio::test]
async fn missing_signature_with_a_configured_key_refuses() {
    let _env = env_guard();
    // SAFETY: serialised by ENV_LOCK.
    unsafe { std::env::set_var(PUBKEY_ENV, TEST_PUBKEY) };

    let release = Release::new("v9.9.9", b"NEW");
    // No `checksums.txt.minisig` route: the release is unsigned.
    let mut routes = release.routes();
    routes.remove(&format!("{}/checksums.txt.minisig", release.path()));
    let addr = serve(|_| routes).await;

    let err = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .expect_err("a configured key makes the signature mandatory");
    let msg = format!("{err:#}");
    assert!(msg.contains("minisign"), "{msg}");
    assert!(msg.contains("signature"), "{msg}");
}

#[tokio::test]
async fn read_only_install_dir_gives_an_actionable_error() {
    let _env = env_guard();
    let release = Release::new("v9.9.9", b"NEW");
    let routes = release.routes();
    let addr = serve(|_| routes).await;

    let plan = check_pinned(addr, &release.tag, UpdateOptions::new())
        .await
        .unwrap();

    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("meshly-core-client");
    std::fs::write(&target, b"OLD-BINARY-BYTES").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555))
            .expect("chmod install dir read-only");
        // Root ignores the mode bits; the assertion below cannot hold there.
        let probe = dir.path().join(".probe");
        if std::fs::File::create(&probe).is_ok() {
            let _ = std::fs::remove_file(&probe);
            eprintln!("skipping read-only assertion: running as root");
            let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
            return;
        }

        let mut progress = |_: u64, _: u64| {};
        let err = update::download_and_install(&plan, &target, &mut progress)
            .await
            .expect_err("a read-only install dir must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("cannot write to"), "{msg}");
        assert!(msg.contains("MESHLY_INSTALL_DIR"), "{msg}");
        assert!(msg.contains("sudo"), "{msg}");

        // Leave the tempdir removable.
        let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
        assert_eq!(std::fs::read(&target).unwrap(), b"OLD-BINARY-BYTES");
    }
    #[cfg(not(unix))]
    {
        // Windows ACLs make this test meaningless without extra privileges.
        let _ = (plan, target);
    }
}

#[tokio::test]
async fn latest_tag_is_discovered_by_following_the_redirect() {
    let _env = env_guard();
    let release = Release::new("v2.0.0", b"NEW");
    let mut routes = release.routes();
    // GitHub's `latest/download` is a redirect to the tag's own directory.
    let redirect_target = format!("{}/checksums.txt", release.path());
    routes.insert(
        "/latest/download/checksums.txt".to_string(),
        Reply::redirect(redirect_target.clone()),
    );
    // The signature is fetched from the same base URL as the manifest, so it
    // needs its own redirect.
    routes.insert(
        "/latest/download/checksums.txt.minisig".to_string(),
        Reply::redirect(format!("{}/checksums.txt.minisig", release.path())),
    );
    routes.insert(
        format!("/latest/download/{}", release.asset),
        Reply::redirect(format!("{}/{}", release.path(), release.asset)),
    );
    let addr = serve(|_| routes).await;

    // No --version, no MESHLY_VERSION: this is the `latest` path.
    let opts = UpdateOptions::new().with_base_url(format!("http://{addr}/latest/download"));
    let plan = update::check(&opts, Binary::Client, "0.1.0")
        .await
        .expect("the redirect must reveal the tag");
    assert_eq!(plan.target_tag, "v2.0.0");
    assert_eq!(plan.base_url, format!("http://{addr}/latest/download"));
    assert!(!plan.already_up_to_date);

    // The asset download follows its own redirect.
    let (dir, target) = install_dir();
    let mut progress = |_: u64, _: u64| {};
    let report = update::download_and_install(&plan, &target, &mut progress)
        .await
        .expect("install through the latest/ redirect");
    assert_eq!(std::fs::read(&target).unwrap(), b"NEW");
    #[cfg(unix)]
    assert!(report.backup_path.is_some());
    #[cfg(not(unix))]
    assert!(report.backup_path.is_none());
    drop(dir);
}

#[tokio::test]
async fn latest_url_without_a_tag_segment_is_an_error() {
    let _env = env_guard();
    // A server that answers 200 and never redirects: there is no tag to find.
    let mut routes = HashMap::new();
    routes.insert(
        "/latest/download/checksums.txt".to_string(),
        Reply::text(""),
    );
    let addr = serve(|_| routes).await;
    let err = update::check(
        &UpdateOptions::new().with_base_url(format!("http://{addr}/latest/download")),
        Binary::Client,
        "0.1.0",
    )
    .await
    .expect_err("no redirect, no tag");
    let msg = format!("{err:#}");
    assert!(msg.contains("no `/releases/download/<tag>/`"), "{msg}");
}

#[tokio::test]
async fn prerelease_discovery_reads_the_releases_api() {
    let _env = env_guard();
    let mut routes = HashMap::new();
    routes.insert(
        "/repos/wms-why/meshly-core/releases?per_page=20".to_string(),
        Reply::text(
            r#"[
                {"tag_name":"v0.3.0","prerelease":false},
                {"tag_name":"v0.4.0-rc.1","prerelease":true},
                {"tag_name":"v0.4.0-beta.2","prerelease":true}
            ]"#,
        ),
    );
    let addr = serve(|_| routes).await;
    // SAFETY: serialised by ENV_LOCK.
    unsafe { std::env::set_var(update::API_BASE_URL_ENV, format!("http://{addr}")) };

    let client = update::discovery_client(env!("CARGO_PKG_VERSION")).expect("client");
    // Newest first: the API's own ordering decides, and `-rc.1` beats `-beta.2`.
    assert_eq!(
        update::resolve_prerelease_tag(&client).await.unwrap(),
        "v0.4.0-rc.1"
    );
    assert_eq!(Channel::parse("prerelease").unwrap(), Channel::Prerelease);
}

#[tokio::test]
async fn dry_run_verifies_without_touching_the_filesystem() {
    let _env = env_guard();
    let release = Release::new("v9.9.9", b"NEW");
    let routes = release.routes();
    let addr = serve(|_| routes).await;

    let plan = check_pinned(
        addr,
        &release.tag,
        UpdateOptions {
            dry_run: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("meshly-core-client");
    std::fs::write(&target, b"OLD-BINARY-BYTES").unwrap();

    let mut progress = |_: u64, _: u64| {};
    let report = update::download_and_install(&plan, &target, &mut progress)
        .await
        .unwrap();
    assert!(report.dry_run);
    assert!(report.checksum_verified);
    assert!(report.backup_path.is_none());
    assert_eq!(report.installed_path, target.canonicalize().unwrap());
    assert_eq!(std::fs::read(&target).unwrap(), b"OLD-BINARY-BYTES");
    assert!(!dir.path().join("meshly-core-client.bak").exists());
    assert!(!dir.path().join("meshly-core-client.new").exists());
}
