use super::*;
use std::sync::Mutex;

/// Env vars are process-global; tests that touch them must not overlap.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn format_megabytes_uses_one_decimal() {
    assert_eq!(format_megabytes(0), "0.0 MB");
    assert_eq!(format_megabytes(1024 * 1024), "1.0 MB");
    assert_eq!(format_megabytes(3_079_242), "2.9 MB");
    assert_eq!(format_megabytes(8_322_165), "7.9 MB");
}

#[test]
fn embedded_public_key_parses_or_is_empty() {
    // A typo here would make every release uninstallable (a malformed key is
    // an error, not a warning), and it is not visible until a real update
    // runs — the one code path no test can exercise against the real key.
    let key = MINISIGN_PUBLIC_KEY.trim();
    if key.is_empty() {
        return;
    }
    minisign_verify::PublicKey::from_base64(key)
        .expect("MINISIGN_PUBLIC_KEY must be the base64 body of a minisign public key");
}

#[test]
fn embedded_public_key_set_parses_and_has_unique_key_ids() {
    let entries: Vec<String> = MINISIGN_PUBLIC_KEYS
        .iter()
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty())
        .collect();
    if entries.is_empty() {
        return;
    }
    let set = UpdateKeySet::parse_entries(&entries)
        .expect("MINISIGN_PUBLIC_KEYS must be valid minisign public keys with unique ids");
    assert_eq!(set.len(), entries.len());
}

fn sign_with(key: &minisign::KeyPair, bytes: &[u8]) -> String {
    minisign::sign(None, &key.sk, bytes, None, None)
        .expect("sign")
        .to_string()
}

#[test]
fn key_set_selects_by_minisign_key_id_and_rejects_unknown() {
    let current = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let retiring = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let untrusted = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let manifest = b"abc123  meshly-core-client-linux-x86_64.tar.gz\n";

    let entries = vec![current.pk.to_base64(), retiring.pk.to_base64()];
    let keys = UpdateKeySet::parse_entries(&entries).unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys.key_ids().len(), 2);

    let current_sig = sign_with(&current, manifest);
    let retiring_sig = sign_with(&retiring, manifest);
    verify_signature_with_key_set(manifest, &current_sig, &keys).unwrap();
    verify_signature_with_key_set(manifest, &retiring_sig, &keys).unwrap();

    // Trusting only the current key rejects the retiring signature with an
    // explicit unknown-key-id error instead of trying unrelated keys.
    let only_current = UpdateKeySet::from_single(&current.pk.to_base64()).unwrap();
    let err = verify_signature_with_key_set(manifest, &retiring_sig, &only_current)
        .expect_err("a key id not in the trusted set must fail closed");
    let msg = format!("{err:#}");
    assert!(msg.contains("unknown minisign key id"), "{msg}");

    // A signature from an untrusted key is rejected even with two trusted keys.
    let untrusted_sig = sign_with(&untrusted, manifest);
    let err = verify_signature_with_key_set(manifest, &untrusted_sig, &keys)
        .expect_err("an untrusted signing key must be rejected");
    let msg = format!("{err:#}");
    assert!(msg.contains("unknown minisign key id"), "{msg}");

    // Matching key id but tampered manifest is still a verification failure.
    let mut tampered = manifest.to_vec();
    tampered[0] ^= 0x01;
    let err = verify_signature_with_key_set(&tampered, &retiring_sig, &keys)
        .expect_err("a tampered manifest must not verify");
    let msg = format!("{err:#}");
    assert!(msg.contains("did not verify"), "{msg}");
}

#[test]
fn key_set_rejects_empty_duplicate_and_malformed_entries() {
    let key = minisign::KeyPair::generate_unencrypted_keypair()
        .unwrap()
        .pk
        .to_base64();
    for blank in ["", "  \n "] {
        let err =
            UpdateKeySet::parse_list(blank).expect_err("an empty key list must fail closed");
        assert!(
            format!("{err:#}").contains("no minisign public key configured"),
            "{err:#}"
        );
    }
    let err = UpdateKeySet::parse_list("not-a-key").expect_err("malformed key must fail");
    assert!(
        format!("{err:#}").contains("invalid minisign public key"),
        "{err:#}"
    );
    let err = UpdateKeySet::parse_entries(&[]).expect_err("no entries must fail closed");
    assert!(
        format!("{err:#}").contains("no minisign public key configured"),
        "{err:#}"
    );

    for raw in [
        format!("{key},"),
        format!(",{key}"),
        format!("{key},,{key}"),
        format!("{key},{key}"),
    ] {
        let err = UpdateKeySet::parse_list(&raw)
            .expect_err("empty or duplicate entry must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("empty public key entry") || msg.contains("duplicate minisign key id"),
            "unexpected rejection for {raw:?}: {msg}"
        );
    }

    // Same minisign key id with different key bytes is also a duplicate.
    let mut same_id = STANDARD.decode(&key).unwrap();
    *same_id.last_mut().unwrap() ^= 0x01;
    let same_id_b64 = STANDARD.encode(&same_id);
    let err = UpdateKeySet::parse_list(&format!("{key},{same_id_b64}"))
        .expect_err("duplicate key id must fail closed");
    assert!(
        format!("{err:#}").contains("duplicate minisign key id"),
        "{err:#}"
    );
}

struct PubkeyEnvGuard {
    previous: Option<std::ffi::OsString>,
}

impl PubkeyEnvGuard {
    fn set(value: Option<&str>) -> Self {
        let previous = std::env::var_os(PUBKEY_ENV);
        // SAFETY: every test that touches this env var holds ENV_LOCK.
        unsafe {
            match value {
                Some(value) => std::env::set_var(PUBKEY_ENV, value),
                None => std::env::remove_var(PUBKEY_ENV),
            }
        }
        Self { previous }
    }
}

impl Drop for PubkeyEnvGuard {
    fn drop(&mut self) {
        // SAFETY: same ENV_LOCK contract as `set`.
        unsafe {
            match self.previous.take() {
                Some(previous) => std::env::set_var(PUBKEY_ENV, previous),
                None => std::env::remove_var(PUBKEY_ENV),
            }
        }
    }
}

#[test]
fn env_key_list_verifies_retiring_key_and_falls_back_when_empty() {
    let _guard = env_guard();
    let current = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let retiring = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let manifest = b"abc123  meshly-core-client-linux-x86_64.tar.gz\n";
    let retiring_sig = sign_with(&retiring, manifest);
    let compiled: Vec<String> = MINISIGN_PUBLIC_KEYS
        .iter()
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty())
        .collect();
    assert!(
        !compiled.is_empty(),
        "the release build must embed a trusted key"
    );

    // Unset env uses the compiled key set.
    {
        let _env = PubkeyEnvGuard::set(None);
        assert_eq!(update_pubkeys_b64(), compiled);
        let keys = resolve_update_pubkeys()
            .unwrap()
            .expect("compiled release key set must be configured");
        assert_eq!(keys.len(), compiled.len());
        assert_eq!(
            configured_public_key().as_deref(),
            Some(compiled[0].as_str())
        );
    }

    // Legacy single-key env still verifies exactly as before.
    {
        let single = current.pk.to_base64();
        let _env = PubkeyEnvGuard::set(Some(&single));
        let keys = resolve_update_pubkeys().unwrap().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(configured_public_key().as_deref(), Some(single.as_str()));
        verify_signature_with_key_set(manifest, &sign_with(&current, manifest), &keys).unwrap();
    }

    // Comma-separated env list trusts both keys and selects the retiring
    // key by the signature's minisign key id.
    {
        let list = format!("{},{}", current.pk.to_base64(), retiring.pk.to_base64());
        let _env = PubkeyEnvGuard::set(Some(&list));
        let keys = resolve_update_pubkeys().unwrap().unwrap();
        assert_eq!(keys.len(), 2);
        verify_signature_with_key_set(manifest, &retiring_sig, &keys).unwrap();
    }

    // Empty env falls back to the compiled set (not to an empty key set).
    {
        let _env = PubkeyEnvGuard::set(Some("   "));
        assert_eq!(update_pubkeys_b64(), compiled);
        let keys = resolve_update_pubkeys().unwrap().unwrap();
        assert_eq!(keys.len(), compiled.len());
    }

    // Malformed/duplicate/empty-entry env lists fail closed at resolution.
    for bad in [
        format!("{},", current.pk.to_base64()),
        format!("{},{}", current.pk.to_base64(), current.pk.to_base64()),
        "not-a-key".to_string(),
    ] {
        let _env = PubkeyEnvGuard::set(Some(&bad));
        let err =
            resolve_update_pubkeys().expect_err("a malformed env key list must fail closed");
        assert!(
            !format!("{err:#}").is_empty(),
            "error must describe the bad key set"
        );
    }
}

#[test]
fn empty_key_set_or_blank_key_fails_closed() {
    let key = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let manifest = b"manifest";
    let sig = sign_with(&key, manifest);
    let err = UpdateKeySet::new()
        .verify_signature(manifest, &sig)
        .expect_err("an empty key set must fail closed");
    assert!(
        format!("{err:#}").contains("no minisign public key configured"),
        "{err:#}"
    );
    let err =
        verify_signature(manifest, &sig, "   ").expect_err("a blank key must fail closed");
    assert!(
        format!("{err:#}").contains("no minisign public key configured"),
        "{err:#}"
    );
}

#[test]
fn checksums_parse_plain_sha256sum_output() {
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let text = format!("{a}  meshly-core-client-linux-x86_64.tar.gz\n{b}  checksums.txt\n");
    let map = parse_checksums(&text);
    assert_eq!(map.len(), 2);
    assert_eq!(map["checksums.txt"], b);
    assert_eq!(map["meshly-core-client-linux-x86_64.tar.gz"], a);
}

#[test]
fn checksums_parse_star_prefix_crlf_and_comments() {
    let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let text = format!(
        "# generated by sha256sum\r\n\r\n{hash} *meshly-core-client-windows-x86_64.zip\r\n"
    );
    let map = parse_checksums(&text);
    assert_eq!(map.len(), 1);
    assert_eq!(map["meshly-core-client-windows-x86_64.zip"], hash);
}

#[test]
fn checksums_uppercase_hash_is_lowercased() {
    let hash = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    let map = parse_checksums(&format!("{hash}  archive.tar.gz\n"));
    assert_eq!(map["archive.tar.gz"], hash.to_ascii_lowercase());
}

#[test]
fn checksums_ignore_garbage_lines() {
    let map = parse_checksums("not a hash  file.gz\n-----BEGIN x-----\n");
    assert!(map.is_empty());
}

#[test]
fn expected_sha256_missing_entry_names_the_archive() {
    let err = expected_sha256(
        &format!("{}  other.tar.gz\n", "c".repeat(64)),
        "wanted.tar.gz",
    )
    .expect_err("missing entry must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("wanted.tar.gz"), "{msg}");
    assert!(msg.contains("other.tar.gz"), "{msg}");
}

#[test]
fn asset_names_match_the_release_contract() {
    use Arch::{Aarch64, X86_64};
    use Os::{Linux, Macos, Windows};

    assert_eq!(
        asset_name(Binary::Client, Linux, X86_64).unwrap(),
        "meshly-core-client-linux-x86_64.tar.gz"
    );
    assert_eq!(
        asset_name(Binary::Client, Linux, Aarch64).unwrap(),
        "meshly-core-client-linux-aarch64.tar.gz"
    );
    assert_eq!(
        asset_name(Binary::Client, Macos, X86_64).unwrap(),
        "meshly-core-client-macos-x86_64.tar.gz"
    );
    assert_eq!(
        asset_name(Binary::Client, Macos, Aarch64).unwrap(),
        "meshly-core-client-macos-aarch64.tar.gz"
    );
    assert_eq!(
        asset_name(Binary::Client, Windows, X86_64).unwrap(),
        "meshly-core-client-windows-x86_64.zip"
    );
    assert_eq!(
        asset_name(Binary::Server, Linux, X86_64).unwrap(),
        "meshly-core-server-linux-x86_64.tar.gz"
    );
    assert_eq!(
        asset_name(Binary::Server, Linux, Aarch64).unwrap(),
        "meshly-core-server-linux-aarch64.tar.gz"
    );
    // No server build for macOS or Windows.
    assert!(asset_name(Binary::Server, Macos, Aarch64).is_none());
    assert!(asset_name(Binary::Server, Windows, X86_64).is_none());
}

#[test]
fn current_asset_is_one_of_the_published_names() {
    // Whatever this test host is, if it is supported the name must begin
    // with the product name and end with a known archive suffix.
    let asset = current_asset(Binary::Client).unwrap();
    assert!(asset.starts_with("meshly-core-client-"), "{asset}");
    assert!(
        asset.ends_with(".tar.gz") || asset.ends_with(".zip"),
        "{asset}"
    );
}

#[test]
fn tag_from_release_url_handles_absolute_and_relative() {
    assert_eq!(
        tag_from_release_url(
            "https://github.com/wms-why/meshly-core/releases/download/v0.2.0/checksums.txt"
        )
        .as_deref(),
        Some("v0.2.0")
    );
    assert_eq!(
        tag_from_release_url("/wms-why/meshly-core/releases/download/v0.2.0/checksums.txt")
            .as_deref(),
        Some("v0.2.0")
    );
    assert_eq!(
        tag_from_release_url(
            "https://github.com/wms-why/meshly-core/releases/download/v0.3.0-rc.1"
        )
        .as_deref(),
        Some("v0.3.0-rc.1")
    );
}

#[test]
fn tag_from_release_url_rejects_latest_and_unrelated_urls() {
    assert!(
        tag_from_release_url(
            "https://github.com/wms-why/meshly-core/releases/latest/download/checksums.txt"
        )
        .is_none()
    );
    assert!(tag_from_release_url("https://example.com/checksums.txt").is_none());
    assert!(
        tag_from_release_url("https://github.com/wms-why/meshly-core/releases/download/")
            .is_none()
    );
}

#[test]
fn tags_parse_with_and_without_v_prefix() {
    assert_eq!(parse_tag_version("v0.2.0").unwrap(), Version::new(0, 2, 0));
    assert_eq!(parse_tag_version("0.2.0").unwrap(), Version::new(0, 2, 0));
    assert_eq!(
        parse_tag_version("v0.3.0-rc.1").unwrap(),
        Version::parse("0.3.0-rc.1").unwrap()
    );
    let err = parse_tag_version("release-2").expect_err("garbage tag must fail");
    assert!(format!("{err:#}").contains("release-2"));
}

#[test]
fn semver_ordering_includes_prereleases() {
    let stable = parse_tag_version("v0.2.0").unwrap();
    let rc = parse_tag_version("v0.2.0-rc.1").unwrap();
    let older = parse_tag_version("v0.1.9").unwrap();
    assert!(rc < stable, "a prerelease sorts before its release");
    assert!(stable > rc);
    assert!(older < rc);
    // `already_up_to_date` semantics: same version is not an update.
    assert!(Version::parse("0.2.0").unwrap() >= stable);
    assert!(Version::parse("0.1.0").unwrap() < stable);
}

#[test]
fn member_paths_with_traversal_or_absolute_paths_are_rejected() {
    assert!(validate_member_path(Path::new("meshly-core-client")).is_ok());
    assert!(validate_member_path(Path::new("./sub/meshly-core-client")).is_ok());
    assert!(validate_member_path(Path::new("../evil")).is_err());
    assert!(validate_member_path(Path::new("sub/../../evil")).is_err());
    assert!(validate_member_path(Path::new("/etc/passwd")).is_err());
}

#[test]
fn channel_parses_the_documented_spellings() {
    assert_eq!(Channel::parse("stable").unwrap(), Channel::Stable);
    assert_eq!(Channel::parse("PRERELEASE").unwrap(), Channel::Prerelease);
    assert!(Channel::parse("nightly").is_err());
}

#[test]
fn binary_member_name_matches_platform() {
    let plan = UpdatePlan {
        current: "0.1.0".into(),
        target_tag: "v0.2.0".into(),
        target_version: Version::new(0, 2, 0),
        asset: "meshly-core-client-linux-x86_64.tar.gz".into(),
        base_url: "https://example.com".into(),
        already_up_to_date: false,
        dry_run: false,
        manifest: String::new(),
        signature: None,
        public_keys: None,
    };
    let member = plan.binary_member().unwrap();
    if cfg!(windows) {
        assert_eq!(member, "meshly-core-client.exe");
    } else {
        assert_eq!(member, "meshly-core-client");
    }
    assert_eq!(
        plan.asset_url(),
        "https://example.com/meshly-core-client-linux-x86_64.tar.gz"
    );
}

#[test]
fn base_url_precedence_follows_the_installer() {
    let _guard = env_guard();
    // SAFETY: guarded by ENV_LOCK; no other test reads these vars concurrently.
    unsafe {
        env::remove_var(BASE_URL_ENV);
        env::remove_var(VERSION_ENV);
    }

    let opts = UpdateOptions::new();
    assert_eq!(
        resolve_base_url_local(&opts).unwrap(),
        (DEFAULT_BASE_URL_LATEST.to_string(), None)
    );
    // The prerelease channel is the one case that needs the network.
    assert!(
        resolve_base_url_local(&UpdateOptions {
            channel: Channel::Prerelease,
            ..Default::default()
        })
        .is_none()
    );

    unsafe { env::set_var(VERSION_ENV, "v0.2.0") };
    assert_eq!(
        resolve_base_url_local(&opts).unwrap(),
        (
            format!("{DEFAULT_BASE_URL_VERSION}/v0.2.0"),
            Some("v0.2.0".into())
        )
    );

    // MESHLY_BASE_URL beats MESHLY_VERSION, exactly like install.sh.
    unsafe { env::set_var(BASE_URL_ENV, "http://127.0.0.1:1/latest/download") };
    assert_eq!(
        resolve_base_url_local(&opts).unwrap(),
        ("http://127.0.0.1:1/latest/download".to_string(), None)
    );

    // A pinned base URL carries its own tag.
    unsafe { env::set_var(BASE_URL_ENV, "http://127.0.0.1:1/releases/download/v0.9.0") };
    assert_eq!(
        resolve_base_url_local(&opts).unwrap(),
        (
            "http://127.0.0.1:1/releases/download/v0.9.0".to_string(),
            Some("v0.9.0".into())
        )
    );

    // An explicit --version outranks both env vars, and replaces the tag a
    // pinned base URL already carries instead of nesting a second one.
    let opts = UpdateOptions::new().with_version("v1.0.0");
    assert_eq!(
        resolve_base_url_local(&opts).unwrap(),
        (
            "http://127.0.0.1:1/releases/download/v1.0.0".to_string(),
            Some("v1.0.0".into())
        )
    );

    unsafe {
        env::remove_var(BASE_URL_ENV);
        env::remove_var(VERSION_ENV);
    }
}

#[tokio::test]
async fn update_options_builders_are_chainable() {
    let opts = UpdateOptions::new()
        .with_version("v0.2.0")
        .with_base_url("http://127.0.0.1:8080");
    assert_eq!(opts.version.as_deref(), Some("v0.2.0"));
    assert_eq!(opts.base_url.as_deref(), Some("http://127.0.0.1:8080"));
    assert!(!opts.force);
    assert!(!opts.dry_run);
}

#[test]
fn unauthenticated_warning_names_the_downgrade() {
    let warning = unauthenticated_warning();
    assert!(warning.contains(PUBKEY_ENV), "{warning}");
    assert!(warning.contains("not authenticated"), "{warning}");
}

#[test]
fn invalid_signature_is_rejected() {
    // A structurally valid minisign signature for a *different* key.
    let sig = "untrusted comment: signature from minisign secret key\n\
               RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n\
               trusted comment: timestamp:1633700835\tfile:test\tprehashed\n\
               wLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==";
    let err = verify_signature(
        b"0123456789abcdef0123456789abcdef  archive.tar.gz\n",
        sig,
        "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
    )
    .expect_err("a signature over other bytes must not verify");
    assert!(format!("{err:#}").contains("did not verify"));
}

#[test]
fn malformed_signature_is_rejected() {
    let err = verify_signature(
        b"anything",
        "not a signature",
        "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
    )
    .expect_err("malformed signature must fail");
    assert!(format!("{err:#}").contains("malformed"));
}
