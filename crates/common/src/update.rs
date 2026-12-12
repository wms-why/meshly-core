//! Self-update engine: resolve a release, verify it, atomically replace the
//! running binary.
//!
//! This module is the library half of `meshly-core-client update` and
//! `meshly-core-server --update`. It deliberately knows nothing about CLIs,
//! prompts, or exit codes — the binaries decide *whether* to install, this
//! module decides *how*.
//!
//! # The release contract
//!
//! `meshly-core` carries **two** version lines, and the update engine only
//! ever deals with the **release line**:
//!
//! - The **release line** is the version of the two published binaries —
//!   `meshly-core-client` and `meshly-core-server`. It is what a `v*` tag
//!   names, what `--version` prints, and what this engine compares the
//!   running binary against. Both binary crates declare it explicitly, so
//!   `env!("CARGO_PKG_VERSION")` inside them *is* the release line.
//! - The **library line** is the version of the crates an embedder links
//!   against (`meshly-core-common` and friends). It moves on its own
//!   schedule and is deliberately *not* what a release tag names.
//!
//! So the User-Agent below carries the caller's release line, and the
//! comparison in [`check`] is release-line to release-line. See
//! `docs/self-update.md` for the rules and the release gate that enforces
//! them.
//!
//! `.github/workflows/release.yml` publishes, for every `v*` tag:
//!
//! ```text
//! meshly-core-client-linux-x86_64.tar.gz
//! meshly-core-client-linux-aarch64.tar.gz
//! meshly-core-client-macos-x86_64.tar.gz
//! meshly-core-client-macos-aarch64.tar.gz
//! meshly-core-client-windows-x86_64.zip
//! meshly-core-server-linux-x86_64.tar.gz
//! meshly-core-server-linux-aarch64.tar.gz
//! checksums.txt            # "<sha256>  <filename>" per line
//! checksums.txt.minisig    # optional, minisign signature over checksums.txt
//! ```
//!
//! The same names are duplicated in
//! `meshly-web/src/features/install/install-script.ts` (the `curl | sh`
//! installer). `asset_name` must stay byte-for-byte in sync with it: change one,
//! change both.
//!
//! # Tag discovery
//!
//! `releases/latest/download/checksums.txt` is resolved by *following the
//! redirect* to `releases/download/<tag>/checksums.txt` and parsing `<tag>` out
//! of the final URL. The GitHub API is deliberately not used for the stable
//! channel: unauthenticated API calls are capped at 60/hour, and a CLI that
//! refuses to update after a few dozen checks is worse than useless. The
//! redirect has no such limit and matches the installer's `latest` semantics
//! exactly.
//!
//! Prereleases are the exception: `releases/latest` excludes them, so
//! `Channel::Prerelease` does use `GET /repos/<repo>/releases` (rate limited;
//! pin a tag with `--version` if you hit the limit).
//!
//! # Threat model (read this before trusting an update)
//!
//! Two different properties are in play:
//!
//! * **Integrity** — the archive is the one the manifest describes (sha256).
//!   This also protects against truncated downloads and broken caches.
//! * **Authenticity** — the manifest itself came from the project.
//!
//! sha256 alone gives you *nothing* against an attacker who can serve the
//! manifest: they serve a matching `checksums.txt` next to a matching archive.
//! Authenticity comes from the minisign signature over `checksums.txt`, checked
//! against [`MINISIGN_PUBLIC_KEY`] (or `MESHLY_UPDATE_PUBKEY`).
//!
//! * A public key is configured ⇒ a signature **must** be present and must
//!   verify, or nothing is installed.
//! * No public key is configured (an unattended key rotation, a source build
//!   with the const cleared, a self-hosted fork) ⇒ we proceed on checksum alone
//!   but print a loud warning naming the downgrade. Silence here would train
//!   users to ignore the one message that matters.
//!
//! # Env overrides (identical to the web installer's)
//!
//! | Variable            | Meaning                                              |
//! | ------------------- | ---------------------------------------------------- |
//! | `MESHLY_BASE_URL`   | release base URL (local testing / mirrors)           |
//! | `MESHLY_VERSION`    | pin a tag instead of tracking `latest`               |
//! | `MESHLY_UPDATE_PUBKEY` | override the embedded minisign public key         |
//!
//! These names are *deliberately* the same as the installer's so one env set
//! drives both paths. `MESHLY_BASE_URL` wins over `MESHLY_VERSION`, exactly as
//! in `install.sh`.
//!
//! # What this module never does
//!
//! It never exits, never re-execs, and never restarts anything. The binary that
//! called it is usually owned by a supervisor (systemd, the desktop app, the
//! DSH plugin) which decides when the process comes back. Printing "restart to
//! take effect" is the caller's job.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use semver::Version;

/// GitHub repository that publishes the releases.
pub const REPO: &str = "wms-why/meshly-core";

/// Base URL for the assets of whatever release GitHub currently calls "latest".
pub const DEFAULT_BASE_URL_LATEST: &str =
    "https://github.com/wms-why/meshly-core/releases/latest/download";

/// Base URL for a pinned release: append `/<tag>`.
pub const DEFAULT_BASE_URL_VERSION: &str =
    "https://github.com/wms-why/meshly-core/releases/download";

/// Manifest listing every asset's sha256.
pub const CHECKSUMS_FILE: &str = "checksums.txt";

/// minisign signature over [`CHECKSUMS_FILE`].
pub const CHECKSUMS_SIGNATURE_FILE: &str = "checksums.txt.minisig";

/// Override for [`MINISIGN_PUBLIC_KEY`]. Tests and self-hosted builds use it;
/// see the module docs for why an unset key is a security downgrade.
pub const PUBKEY_ENV: &str = "MESHLY_UPDATE_PUBKEY";

/// Release base URL override — same name and meaning as the web installer's.
pub const BASE_URL_ENV: &str = "MESHLY_BASE_URL";

/// Pinned-tag override — same name and meaning as the web installer's.
pub const VERSION_ENV: &str = "MESHLY_VERSION";

/// Base URL of the GitHub API, overridable so tests can serve it locally.
pub const API_BASE_URL: &str = "https://api.github.com";

/// Override for [`API_BASE_URL`]; only ever set by tests.
pub const API_BASE_URL_ENV: &str = "MESHLY_API_BASE_URL";

/// Embedded minisign public key used to authenticate `checksums.txt`.
///
/// This is the project key (base64 body of `minisign.pub`, key id `AAD8F832863AE039`).
/// A configured key makes the signature **mandatory**: a release that publishes
/// no `checksums.txt.minisig`, or one that does not verify, is refused.
///
/// Empty means "no key baked into this build" — the updater then verifies the
/// sha256 only and says so loudly. That is the correct state for a fork that
/// has not set up signing; **never** empty it in a release build to make an
/// unsigned release installable.
///
/// Rotation (the old key keeps verifying releases published before the change
/// only if you keep it; there is no key list, so publish the new key first):
///
/// ```text
/// minisign -G -E -W -p minisign.pub -s minisign.key   # -E: ed25519, not SLH-DSA
/// # commit the base64 body of minisign.pub here, and add the whole of
/// # minisign.key as the MINISIGN_PRIVATE_KEY repository secret
/// # (MINISIGN_PASSWORD too, if the key is encrypted).
/// ```
pub const MINISIGN_PUBLIC_KEY: &str = "RWQ54DqGMvjYqtCom35wUxz7iQ3Kcfiru38C7JFKuQ7kG3lNcpJFibWj";

/// How many redirect hops tag discovery will follow before giving up.
const MAX_REDIRECT_HOPS: usize = 10;

/// Connect timeout. A hung TCP handshake must not hang `meshly update` forever:
/// a supervisor or a cron job may be waiting on it.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Whole-request timeout, including reading a streamed archive body. Generous
/// because release archives are tens of MiB and CI links can be slow, but still
/// bounded so a stalled download eventually fails instead of hanging.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// File mode for the installed binary on unix.
#[cfg(unix)]
const EXEC_MODE: u32 = 0o755;

/// Which product this is an update for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary {
    Client,
    Server,
}

impl Binary {
    /// Both binaries, in the order the release publishes them.
    pub const ALL: [Binary; 2] = [Binary::Client, Binary::Server];

    /// Stable product name, used in archive names and error messages.
    pub fn name(self) -> &'static str {
        match self {
            Binary::Client => "meshly-core-client",
            Binary::Server => "meshly-core-server",
        }
    }

    /// File name of the binary *inside* the archive (`.exe` on Windows).
    pub fn member_name(self) -> String {
        #[cfg(windows)]
        {
            format!("{}.exe", self.name())
        }
        #[cfg(not(windows))]
        {
            self.name().to_string()
        }
    }
}

impl std::fmt::Display for Binary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Operating system, limited to the platforms the release publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    Linux,
    Macos,
    Windows,
}

impl Os {
    /// The token used in archive names (`linux`, `macos`, `windows`).
    pub fn as_str(self) -> &'static str {
        match self {
            Os::Linux => "linux",
            Os::Macos => "macos",
            Os::Windows => "windows",
        }
    }

    /// This process's OS, or `None` if the release does not build for it.
    pub fn current() -> Option<Os> {
        match env::consts::OS {
            "linux" => Some(Os::Linux),
            "macos" => Some(Os::Macos),
            "windows" => Some(Os::Windows),
            _ => None,
        }
    }

    /// Human-readable name for error messages, even when unsupported.
    fn host_name() -> &'static str {
        env::consts::OS
    }
}

/// CPU architecture, limited to the platforms the release publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    /// The token used in archive names (`x86_64`, `aarch64`).
    pub fn as_str(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }

    /// This process's architecture, or `None` if unsupported.
    pub fn current() -> Option<Arch> {
        match env::consts::ARCH {
            "x86_64" => Some(Arch::X86_64),
            "aarch64" => Some(Arch::Aarch64),
            _ => None,
        }
    }

    fn host_name() -> &'static str {
        env::consts::ARCH
    }
}

/// Release archive name for a (binary, os, arch) triple, or `None` when the
/// release does not publish one.
///
/// Mirrors `ARCHIVES` in `meshly-web/src/features/install/install-script.ts`.
pub fn asset_name(binary: Binary, os: Os, arch: Arch) -> Option<String> {
    let ext = match os {
        Os::Windows => "zip",
        Os::Linux | Os::Macos => "tar.gz",
    };
    match (binary, os) {
        // The client ships for every supported platform.
        (Binary::Client, _) => Some(format!(
            "{}-{}-{}.{ext}",
            binary.name(),
            os.as_str(),
            arch.as_str()
        )),
        // The server only ships for Linux, where it is meant to run.
        (Binary::Server, Os::Linux) => Some(format!(
            "{}-{}-{}.{ext}",
            binary.name(),
            os.as_str(),
            arch.as_str()
        )),
        (Binary::Server, Os::Macos | Os::Windows) => None,
    }
}

/// Archive name for this process's platform.
pub fn current_asset(binary: Binary) -> Result<String> {
    let os = Os::current();
    let arch = Arch::current();
    let platform = format!(
        "{}-{}",
        os.map(Os::as_str).unwrap_or_else(Os::host_name),
        arch.map(Arch::as_str).unwrap_or_else(Arch::host_name),
    );
    match (os, arch) {
        (Some(os), Some(arch)) => asset_name(binary, os, arch).ok_or_else(|| {
            anyhow!("no {binary} build for {platform}: the release does not publish that platform")
        }),
        // Either the OS or the CPU is outside the release matrix.
        _ => bail!("no {binary} build for {platform}"),
    }
}

/// Parse a `checksums.txt` manifest into `filename -> sha256`.
///
/// Tolerant by design — the manifest is produced by `sha256sum` in CI but may
/// also be hand-edited or checked out with CRLF endings:
///
/// * `sha256sum -b` writes `<hash> *<filename>`; the `*` is stripped.
/// * CRLF line endings are accepted (`str::lines` drops the trailing `\r`).
/// * Blank lines and `#` comments are ignored.
/// * Lines whose first field is not a 64-hex-digit hash are skipped rather
///   than aborting the parse, so a stray header cannot brick updates.
///
/// A missing entry is *not* an error here; see [`expected_sha256`].
pub fn parse_checksums(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(hash), Some(name)) = (fields.next(), fields.next()) else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let name = name.strip_prefix('*').unwrap_or(name);
        out.insert(name.to_string(), hash.to_ascii_lowercase());
    }
    out
}

/// Expected sha256 for one archive, or an error naming what the manifest does
/// contain (a wrong base URL otherwise surfaces as a baffling 404 later).
pub fn expected_sha256(manifest: &str, archive: &str) -> Result<String> {
    let entries = parse_checksums(manifest);
    match entries.get(archive) {
        Some(hash) => Ok(hash.clone()),
        None => bail!(
            "checksums manifest has no entry for {archive} (it lists: {})",
            if entries.is_empty() {
                "nothing".to_string()
            } else {
                entries.keys().cloned().collect::<Vec<_>>().join(", ")
            }
        ),
    }
}

/// Extract the release tag from a `.../releases/download/<tag>/<asset>` URL.
///
/// Returns `None` for `.../releases/latest/download/...`, for URLs without the
/// marker, and for an empty tag segment.
pub fn tag_from_release_url(url: &str) -> Option<String> {
    const MARKER: &str = "/releases/download/";
    let rest = &url[url.find(MARKER)? + MARKER.len()..];
    let tag = rest.split(['/', '?', '#']).next()?;
    if tag.is_empty() || tag == "latest" {
        None
    } else {
        Some(tag.to_string())
    }
}

/// Parse a release tag (`v0.2.0` or `0.2.0`) as a semver version.
pub fn parse_tag_version(tag: &str) -> Result<Version> {
    let trimmed = tag.trim();
    let bare = trimmed.strip_prefix('v').unwrap_or(trimmed);
    Version::parse(bare).map_err(|e| anyhow!("release tag {tag:?} is not a semver version: {e}"))
}

/// The minisign public key in force: `MESHLY_UPDATE_PUBKEY` if set and
/// non-empty, else [`MINISIGN_PUBLIC_KEY`] if this build embeds one.
pub fn configured_public_key() -> Option<String> {
    let from_env = env::var(PUBKEY_ENV).ok().filter(|s| !s.trim().is_empty());
    from_env.or_else(|| {
        let embedded = MINISIGN_PUBLIC_KEY.trim();
        (!embedded.is_empty()).then(|| embedded.to_string())
    })
}

/// Warning to print when no public key is configured, i.e. when only the
/// sha256 is checked and the release is not authenticated.
pub fn unauthenticated_warning() -> String {
    format!(
        "WARNING: no minisign public key configured (set {PUBKEY_ENV}); \
         only the sha256 in {CHECKSUMS_FILE} is verified. That proves the archive \
         matches the manifest, NOT that the manifest came from meshly-core: an \
         attacker who can serve the release can serve a matching manifest. \
         Integrity-only verification is in effect; the release is not authenticated."
    )
}

/// Which releases to track.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Channel {
    /// Whatever GitHub labels `latest` — never a prerelease.
    #[default]
    Stable,
    /// Newest release GitHub flags `prerelease: true` (`-rc`, `-beta`, ...).
    ///
    /// Uses the GitHub API, which is rate limited to 60 requests/hour
    /// unauthenticated. Pin a tag with `--version` if that is a problem.
    Prerelease,
}

impl Channel {
    /// Parse the value of `--channel`.
    pub fn parse(s: &str) -> Result<Channel> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stable" | "latest" => Ok(Channel::Stable),
            "prerelease" | "pre" | "beta" | "rc" => Ok(Channel::Prerelease),
            other => bail!("unknown channel {other:?}; expected `stable` or `prerelease`"),
        }
    }
}

/// Everything the caller can decide about an update.
#[derive(Clone, Debug, Default)]
pub struct UpdateOptions {
    /// Explicit base URL. Wins over the env vars.
    pub base_url: Option<String>,
    /// Explicit release tag (`--version`). Wins over everything else.
    pub version: Option<String>,
    /// Which releases to track when no tag is pinned.
    pub channel: Channel,
    /// Resolve, download and verify, but do not write anything.
    pub dry_run: bool,
    /// Install even when the target is not newer than what is running.
    pub force: bool,
}

impl UpdateOptions {
    /// Stable-channel defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin a release tag.
    pub fn with_version(mut self, tag: impl Into<String>) -> Self {
        self.version = Some(tag.into());
        self
    }

    /// Point at a different release host (mirrors, tests).
    pub fn with_base_url(mut self, base: impl Into<String>) -> Self {
        self.base_url = Some(base.into());
        self
    }
}

/// A resolved update: what would be downloaded, and from where.
#[derive(Clone, Debug)]
pub struct UpdatePlan {
    /// Version of the binary that asked for the update.
    pub current: String,
    /// Tag of the release we would install, e.g. `v0.2.0`.
    pub target_tag: String,
    /// Parsed form of `target_tag`.
    pub target_version: Version,
    /// Release archive name for this platform.
    pub asset: String,
    /// Base URL the asset and manifest are fetched from.
    pub base_url: String,
    /// `current >= target_version`, unless `force` was set.
    pub already_up_to_date: bool,
    /// No filesystem writes will happen.
    pub dry_run: bool,
    /// Raw `checksums.txt` text, kept so the install step verifies against the
    /// exact manifest the check step saw.
    manifest: String,
    /// Raw `checksums.txt.minisig` text, when a public key is configured.
    signature: Option<String>,
    /// Public key in force, if any.
    public_key: Option<String>,
}

impl UpdatePlan {
    /// Absolute URL of the archive to install.
    pub fn asset_url(&self) -> String {
        format!("{}/{}", self.base_url.trim_end_matches('/'), self.asset)
    }

    /// Expected sha256 of [`Self::asset`].
    pub fn expected_sha256(&self) -> Result<String> {
        expected_sha256(&self.manifest, &self.asset)
    }

    /// True when a signature will be checked.
    pub fn signature_required(&self) -> bool {
        self.public_key.is_some()
    }
}

/// Result of a successful (or dry-run) install.
#[derive(Clone, Debug)]
pub struct InstallReport {
    /// The real file that was (or would be) replaced. Symlinks are resolved, so
    /// a `meshly` -> `meshly-core-client` link keeps working.
    pub installed_path: PathBuf,
    /// Previous binary, kept for rollback. `None` on Windows (where the old
    /// `.exe` is renamed to `<target>.old` and deleted) and on dry runs.
    pub backup_path: Option<PathBuf>,
    /// Archive size in bytes.
    pub bytes: u64,
    /// sha256 of the downloaded archive.
    pub sha256: String,
    /// Whether the sha256 matched the manifest. Always `true` on success; kept
    /// in the report so callers can print the result unconditionally.
    pub checksum_verified: bool,
    /// Whether a minisign signature was verified.
    pub signature_verified: bool,
    /// Nothing was written.
    pub dry_run: bool,
}

/// Make sure a rustls crypto provider is installed in this process.
///
/// reqwest is built with `rustls-no-provider` (see the workspace `Cargo.toml`):
/// it will **panic** building a client if no provider is installed, and installing
/// two different ones is an error. iroh also builds `ring`, so this only ever
/// installs the provider that is already in the binary — but a process that only
/// runs `meshly-core-client update` never creates an endpoint, so it has to be
/// done here rather than lazily by iroh.
fn ensure_crypto_provider() -> Result<()> {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return Ok(());
    }
    // An `Err` means another thread won the race, which is equally fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        bail!("no rustls crypto provider could be installed; the update engine cannot speak HTTPS");
    }
    Ok(())
}

/// HTTP client that follows redirects — used for asset and manifest downloads.
///
/// GitHub serves release assets through a redirect to `objects.githubusercontent.com`,
/// so following is mandatory here.
///
/// `release_version` is the **release line** of the binary that is asking for
/// the update (the calling crate's `env!("CARGO_PKG_VERSION")`), not this
/// crate's own library-line version: the User-Agent tells a release server
/// which build is knocking.
pub fn http_client(release_version: &str) -> Result<reqwest::Client> {
    ensure_crypto_provider()?;
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECT_HOPS))
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent(user_agent(release_version))
        .build()
        .context("build HTTP client")
}

/// HTTP client that does **not** follow redirects — used for tag discovery,
/// where the `Location` header *is* the answer.
///
/// `release_version` is the release line of the calling binary — see
/// [`http_client`].
pub fn discovery_client(release_version: &str) -> Result<reqwest::Client> {
    ensure_crypto_provider()?;
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent(user_agent(release_version))
        .build()
        .context("build HTTP client")
}

fn user_agent(release_version: &str) -> String {
    format!("meshly-core-updater/{release_version}")
}

fn env_nonempty(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Resolve `<base>/checksums.txt`'s tag by following the `latest` redirect.
///
/// `client` must not follow redirects itself (see [`discovery_client`]);
/// otherwise the final URL points at the asset CDN and the tag is gone.
///
/// Deliberately not the GitHub API: see the module docs.
pub async fn resolve_latest_tag(client: &reqwest::Client, base_latest: &str) -> Result<String> {
    let started = format!("{}/{CHECKSUMS_FILE}", base_latest.trim_end_matches('/'));
    let mut url = started.clone();
    for _ in 0..MAX_REDIRECT_HOPS {
        let resp = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url} to resolve the latest release tag"))?;
        let status = resp.status();
        if status.is_redirection() {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .with_context(|| format!("{url} redirected without a usable Location header"))?;
            // Resolve relative Locations against the URL we asked for.
            let next = reqwest::Url::parse(&url)
                .context("parse release URL")?
                .join(location)
                .with_context(|| format!("resolve redirect target {location:?}"))?
                .to_string();
            if let Some(tag) = tag_from_release_url(&next) {
                return Ok(tag);
            }
            url = next;
            continue;
        }
        if !status.is_success() {
            bail!(
                "GET {url} failed: HTTP {status} (cannot resolve the latest release tag from {started})"
            );
        }
        // No redirect at all: the base may already be a pinned
        // `.../releases/download/<tag>` URL.
        if let Some(tag) = tag_from_release_url(&url) {
            return Ok(tag);
        }
        bail!(
            "could not determine the latest release tag: the final URL {url} has no \
             `/releases/download/<tag>/` segment; pin one with --version"
        );
    }
    bail!("too many redirects while resolving the latest release tag from {started}")
}

/// Newest prerelease tag, via the GitHub API.
///
/// Only used by [`Channel::Prerelease`]: `releases/latest` never points at a
/// prerelease, so there is no redirect to follow.
pub async fn resolve_prerelease_tag(client: &reqwest::Client) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Release {
        tag_name: String,
        #[serde(default)]
        prerelease: bool,
    }

    let api = env_nonempty(API_BASE_URL_ENV).unwrap_or_else(|| API_BASE_URL.to_string());
    let url = format!(
        "{}/repos/{REPO}/releases?per_page=20",
        api.trim_end_matches('/')
    );
    let resp = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .with_context(|| format!("GET {url} to find a prerelease"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!(
            "GitHub API returned {status} for {url}; the unauthenticated API is limited to \
             60 requests/hour. Pin a tag with --version, or retry later"
        );
    }
    let body = resp
        .text()
        .await
        .with_context(|| format!("read body of {url}"))?;
    let releases: Vec<Release> =
        serde_json::from_str(&body).with_context(|| format!("parse GitHub releases from {url}"))?;
    releases
        .into_iter()
        .find(|r| r.prerelease)
        .map(|r| r.tag_name)
        .ok_or_else(|| anyhow!("no prerelease found for {REPO}"))
}

/// Append `tag` to `base`, replacing a tag the base already carries.
///
/// Without the replace, `--version v1.0.0` against a base copied from a pinned
/// release URL (`…/releases/download/v0.9.0`) would produce a nonsense
/// `…/download/v0.9.0/v1.0.0` and a confusing 404.
fn base_with_tag(base: &str, tag: &str) -> String {
    let base = base.trim_end_matches('/');
    match tag_from_release_url(base) {
        Some(existing) => {
            let stripped = base.trim_end_matches(existing.as_str());
            format!("{}/{tag}", stripped.trim_end_matches('/'))
        }
        None => format!("{base}/{tag}"),
    }
}

/// Resolve the base URL (and pinned tag) without touching the network.
///
/// `None` means "the caller has to discover a tag": only
/// [`Channel::Prerelease`] needs that.
fn resolve_base_url_local(opts: &UpdateOptions) -> Option<(String, Option<String>)> {
    // `--version` is the most explicit thing a caller can say, so it wins over
    // both env vars and the channel.
    if let Some(tag) = opts
        .version
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let root = opts
            .base_url
            .clone()
            .or_else(|| env_nonempty(BASE_URL_ENV))
            .unwrap_or_else(|| DEFAULT_BASE_URL_VERSION.to_string());
        return Some((base_with_tag(&root, tag), Some(tag.to_string())));
    }

    // Then the explicit base URL, then the env vars — same precedence as the
    // web installer (`MESHLY_BASE_URL` beats `MESHLY_VERSION`).
    let explicit = opts.base_url.clone().or_else(|| env_nonempty(BASE_URL_ENV));
    if let Some(base) = explicit {
        let base = base.trim_end_matches('/').to_string();
        let pinned = tag_from_release_url(&base);
        return Some((base, pinned));
    }

    if let Some(tag) = env_nonempty(VERSION_ENV) {
        return Some((base_with_tag(DEFAULT_BASE_URL_VERSION, &tag), Some(tag)));
    }

    match opts.channel {
        Channel::Stable => Some((DEFAULT_BASE_URL_LATEST.to_string(), None)),
        // Prereleases are not reachable by redirect: `releases/latest` never
        // points at one, so the caller has to ask the API.
        Channel::Prerelease => None,
    }
}

/// Where to download from, and which tag if it is already pinned.
///
/// `release_version` is the release line of the calling binary; it only
/// reaches the User-Agent of the discovery client.
async fn resolve_base_url(
    opts: &UpdateOptions,
    release_version: &str,
) -> Result<(String, Option<String>)> {
    if let Some(resolved) = resolve_base_url_local(opts) {
        return Ok(resolved);
    }
    debug_assert_eq!(opts.channel, Channel::Prerelease);
    let client = discovery_client(release_version)?;
    let tag = resolve_prerelease_tag(&client).await?;
    Ok((base_with_tag(DEFAULT_BASE_URL_VERSION, &tag), Some(tag)))
}

async fn fetch_text(client: &reqwest::Client, url: &str, what: &str) -> Result<String> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url} ({what})"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "{url} (the {what}) returned 404 Not Found — does that release exist and publish it?"
        );
    }
    if !status.is_success() {
        bail!("GET {url} (the {what}) failed: HTTP {status}");
    }
    resp.text()
        .await
        .with_context(|| format!("read the {what} from {url}"))
}

/// Resolve the target release and download only its manifest.
///
/// `current_version` is the calling crate's `env!("CARGO_PKG_VERSION")`: the
/// engine cannot know which binary is asking. For the client and the server
/// that is the **release line** — the version a release tag names — so it is
/// also the baseline the target release is compared against. Unparsable tags
/// are errors rather than guesses, because the wrong answer here means either a
/// pointless reinstall or a missed security update.
pub async fn check(
    opts: &UpdateOptions,
    binary: Binary,
    current_version: &str,
) -> Result<UpdatePlan> {
    let asset = current_asset(binary)?;
    let (base_url, pinned) = resolve_base_url(opts, current_version).await?;

    let tag = match pinned {
        Some(tag) => tag,
        None => {
            let client = discovery_client(current_version)?;
            resolve_latest_tag(&client, &base_url).await?
        }
    };

    let client = http_client(current_version)?;
    let manifest = fetch_text(
        &client,
        &format!("{base_url}/{CHECKSUMS_FILE}"),
        "checksums manifest",
    )
    .await?;
    // Fail now, with a message naming the base URL, rather than at download
    // time with a 404 or a "missing entry" surprise.
    expected_sha256(&manifest, &asset)
        .with_context(|| format!("{base_url}/{CHECKSUMS_FILE} does not describe this platform"))?;

    let public_key = configured_public_key();
    let signature = match &public_key {
        Some(_) => Some(
            fetch_text(
                &client,
                &format!("{base_url}/{CHECKSUMS_SIGNATURE_FILE}"),
                "minisign signature",
            )
            .await
            .with_context(|| {
                format!(
                    "a minisign public key is configured, so {CHECKSUMS_SIGNATURE_FILE} is required"
                )
            })?,
        ),
        None => {
            eprintln!("{}", unauthenticated_warning());
            None
        }
    };

    let target_version = parse_tag_version(&tag)?;
    let current = Version::parse(current_version.trim())
        .with_context(|| format!("running version {current_version:?} is not semver"))?;
    let already_up_to_date = !opts.force && current >= target_version;

    Ok(UpdatePlan {
        current: current_version.trim().to_string(),
        target_tag: tag,
        target_version,
        asset,
        base_url,
        already_up_to_date,
        dry_run: opts.dry_run,
        manifest,
        signature,
        public_key,
    })
}

/// Verify a minisign signature over `manifest` with a base64 public key.
pub fn verify_signature(manifest: &[u8], signature: &str, public_key_b64: &str) -> Result<()> {
    let key = minisign_verify::PublicKey::from_base64(public_key_b64.trim()).map_err(|e| {
        anyhow!("invalid minisign public key ({PUBKEY_ENV} / MINISIGN_PUBLIC_KEY): {e}")
    })?;
    let sig = minisign_verify::Signature::decode(signature)
        .map_err(|e| anyhow!("malformed {CHECKSUMS_SIGNATURE_FILE}: {e}"))?;
    key.verify(manifest, &sig, false)
        .map_err(|e| anyhow!("{CHECKSUMS_FILE} signature did not verify: {e}"))
}

/// Reject archive members that would escape the extraction directory.
///
/// We only ever read one named member, but a release archive with `..` or an
/// absolute path in it is hostile; refuse the whole thing instead of quietly
/// installing from it.
pub fn validate_member_path(path: &Path) -> Result<()> {
    for component in path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir => bail!(
                "refusing archive entry with a `..` component: {}",
                path.display()
            ),
            Component::RootDir | Component::Prefix(_) => bail!(
                "refusing archive entry with an absolute path: {}",
                path.display()
            ),
        }
    }
    Ok(())
}

/// Path of the process that is actually running.
pub fn current_exe_path() -> Result<PathBuf> {
    let exe = env::current_exe().context("locate the running executable")?;
    // `current_exe` is already canonical on most platforms, but macOS and
    // several Linux setups hand back the path *through* a symlink; the install
    // step must replace the real file, not re-create the link.
    Ok(fs::canonicalize(&exe).unwrap_or(exe))
}

/// Resolve a path to the real file it names, so replacing it keeps symlinks
/// (e.g. `meshly` -> `meshly-core-client`) working.
pub fn resolve_install_target(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut file =
        fs::File::open(path).with_context(|| format!("open {} to hash it", path.display()))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).with_context(|| format!("hash {}", path.display()))?;
    Ok(hex::encode(hasher.finalize()))
}

/// Turn an fs error into something a user can act on.
fn write_error(dir: &Path, err: io::Error) -> anyhow::Error {
    if err.kind() == io::ErrorKind::PermissionDenied {
        anyhow!(
            "cannot write to {}: re-run with sudo, or reinstall with MESHLY_INSTALL_DIR \
             pointing somewhere writable ({err})",
            dir.display()
        )
    } else {
        anyhow!("cannot write to {}: {err}", dir.display())
    }
}

async fn download_to(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<u64> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("{url} returned 404 Not Found — that release does not publish this asset");
    }
    if !status.is_success() {
        bail!("GET {url} failed: HTTP {status}");
    }
    let total = resp.content_length().unwrap_or(0);
    let mut file = fs::File::create(dest)
        .map_err(|e| write_error(dest.parent().unwrap_or(Path::new(".")), e))?;
    let mut written = 0u64;
    progress(0, total);
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("read download body of {url}"))?
    {
        file.write_all(&chunk)
            .with_context(|| format!("write {}", dest.display()))?;
        written += chunk.len() as u64;
        progress(written, total);
    }
    file.sync_all()
        .with_context(|| format!("flush {}", dest.display()))?;
    Ok(written)
}

/// Copy the expected member of `archive` into `out`, reading nothing else.
fn extract_archive_member(
    archive: &Path,
    asset: &str,
    member: &str,
    out: &mut dyn Write,
) -> Result<()> {
    if asset.ends_with(".zip") {
        extract_zip_member(archive, member, out)
    } else {
        extract_tar_gz_member(archive, member, out)
    }
}

fn extract_tar_gz_member(archive: &Path, member: &str, out: &mut dyn Write) -> Result<()> {
    let file =
        fs::File::open(archive).with_context(|| format!("open archive {}", archive.display()))?;
    let decoder = flate2::read::GzDecoder::new(io::BufReader::new(file));
    let mut tar = tar::Archive::new(decoder);
    for entry in tar
        .entries()
        .with_context(|| format!("read tar archive {}", archive.display()))?
    {
        let mut entry = entry.context("read tar entry")?;
        let path = entry.path().context("read tar entry path")?.into_owned();
        // Validate every entry we walk past, not just the one we take: an
        // archive containing `../x` is not one we want to install from.
        validate_member_path(&path)?;
        if path.file_name().and_then(|n| n.to_str()) == Some(member) {
            io::copy(&mut entry, out).with_context(|| format!("extract {member}"))?;
            return Ok(());
        }
    }
    bail!("archive {} does not contain {member}", archive.display())
}

#[cfg(windows)]
fn extract_zip_member(archive: &Path, member: &str, out: &mut dyn Write) -> Result<()> {
    let file =
        fs::File::open(archive).with_context(|| format!("open archive {}", archive.display()))?;
    let mut zip = zip::ZipArchive::new(file)
        .with_context(|| format!("read zip archive {}", archive.display()))?;
    let mut names = Vec::with_capacity(zip.len());
    for name in zip.file_names() {
        // `file_names` yields `ZipResult<Cow<str>>`: a name the archive cannot
        // decode is a broken (or hostile) archive, not something to skip past.
        let name = name
            .with_context(|| format!("read an entry name of {}", archive.display()))?;
        // A Windows path with `..\` would not be caught by `Path` parsing on
        // unix, so reject backslashes outright: release archives are flat.
        if name.contains('\\') {
            bail!("refusing archive entry with a backslash in its name: {name}");
        }
        validate_member_path(Path::new(name.as_ref()))?;
        names.push(name.into_owned());
    }
    let chosen = names
        .iter()
        .find(|n| Path::new(n).file_name().and_then(|f| f.to_str()) == Some(member))
        .cloned()
        .ok_or_else(|| anyhow!("archive {} does not contain {member}", archive.display()))?;
    let mut entry = zip
        .by_name(&chosen)
        .with_context(|| format!("extract {chosen}"))?;
    io::copy(&mut entry, out).with_context(|| format!("extract {chosen}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn extract_zip_member(archive: &Path, member: &str, _out: &mut dyn Write) -> Result<()> {
    bail!(
        "archive {} is a .zip, which only Windows builds can extract (looking for {member}); \
         this platform expects .tar.gz",
        archive.display()
    )
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(EXEC_MODE))
        .with_context(|| format!("chmod {EXEC_MODE:o} {}", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

/// Swap `staged` into place, keeping the previous binary for rollback.
#[cfg(not(windows))]
fn install_staged(staged: &Path, target: &Path) -> Result<Option<PathBuf>> {
    let name = target
        .file_name()
        .ok_or_else(|| anyhow!("install target {} has no file name", target.display()))?;
    let dir = target.parent().unwrap_or(Path::new("."));
    let backup = dir.join(format!("{}.bak", name.to_string_lossy()));

    if target.exists() {
        // Overwrite an older backup: only the immediately previous binary is
        // worth keeping, and stale `.bak` files are how rollback instructions
        // silently restore a version from months ago.
        match fs::remove_file(&backup) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(write_error(dir, e)),
        }
        // Keep the old binary aside *without* unlinking it from `target`, so the
        // swap below is a single atomic `rename(2)` and there is never a moment
        // where no binary exists at the install path (a supervisor restarting in
        // that window would fail to exec). A hard link is free and preserves the
        // old inode; filesystems that refuse it get a copy.
        match fs::hard_link(target, &backup) {
            Ok(()) => {}
            Err(_) => {
                fs::copy(target, &backup).map_err(|e| {
                    write_error(dir, e).context(format!("back up {}", target.display()))
                })?;
            }
        }
        if let Err(e) = fs::rename(staged, target) {
            // The target is untouched (rename failed), so just drop the backup.
            let _ = fs::remove_file(&backup);
            return Err(write_error(dir, e).context(format!("install {}", target.display())));
        }
        Ok(Some(backup))
    } else {
        fs::rename(staged, target)
            .map_err(|e| write_error(dir, e).context(format!("install {}", target.display())))?;
        Ok(None)
    }
}

/// Windows cannot rename over a running `.exe`, but it *can* rename the running
/// file out of the way. Same dance as `rustup` and every other self-updater.
#[cfg(windows)]
fn install_staged(staged: &Path, target: &Path) -> Result<Option<PathBuf>> {
    let name = target
        .file_name()
        .ok_or_else(|| anyhow!("install target {} has no file name", target.display()))?;
    let dir = target.parent().unwrap_or(Path::new("."));
    let old = dir.join(format!("{}.old", name.to_string_lossy()));

    match fs::remove_file(&old) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {} // best effort: a locked .old from a previous run is fine
    }
    if target.exists() {
        fs::rename(target, &old).map_err(|e| {
            write_error(dir, e).context(format!("move the running {}", target.display()))
        })?;
        if let Err(e) = fs::rename(staged, target) {
            let _ = fs::rename(&old, target);
            return Err(write_error(dir, e).context(format!("install {}", target.display())));
        }
        // A running executable cannot be deleted on Windows; the next update
        // removes it. Never fail the install over this.
        let _ = fs::remove_file(&old);
        Ok(None)
    } else {
        fs::rename(staged, target)
            .map_err(|e| write_error(dir, e).context(format!("install {}", target.display())))?;
        Ok(None)
    }
}

/// Download, verify and atomically install the planned release.
///
/// Order matters and is not negotiable: sha256, then signature, then extract,
/// then replace. Nothing on disk is touched until both verifications pass.
///
/// `target_path` is the binary to replace — normally [`current_exe_path`], not
/// whatever `meshly` happens to resolve to on `PATH`. Symlinks are resolved
/// first so a `meshly` -> `meshly-core-client` link survives the swap.
///
/// `progress(downloaded, total)` is called during the archive download; `total`
/// is 0 when the server sends no `Content-Length`.
pub async fn download_and_install(
    plan: &UpdatePlan,
    target_path: &Path,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<InstallReport> {
    // `plan.current` is the release line of the running binary — the version
    // the User-Agent advertises.
    let client = http_client(&plan.current)?;
    let url = plan.asset_url();

    // Stage in the system temp dir: `--dry-run` then needs no write access to
    // the install directory at all, and a failed download cannot leave a
    // half-written file next to the binary we are about to replace.
    let tmp = tempfile::Builder::new()
        .prefix("meshly-update-")
        .tempdir()
        .context("create a temporary directory for the download")?;
    let archive = tmp.path().join(&plan.asset);
    let bytes = download_to(&client, &url, &archive, progress).await?;

    let expected = plan.expected_sha256()?;
    let actual = sha256_file(&archive)?;
    if actual != expected {
        bail!(
            "checksum mismatch for {}: expected {expected}, got {actual}; nothing was installed",
            plan.asset
        );
    }

    let signature_verified = match (&plan.public_key, &plan.signature) {
        (Some(key), Some(sig)) => {
            verify_signature(plan.manifest.as_bytes(), sig, key)?;
            true
        }
        // `check` refuses to build a plan with a key but no signature; treat it
        // as a refusal here too rather than silently downgrading.
        (Some(_), None) => bail!(
            "a minisign public key is configured but {CHECKSUMS_SIGNATURE_FILE} was not \
             downloaded; refusing to install an unauthenticated release"
        ),
        (None, _) => false,
    };

    let target = resolve_install_target(target_path);
    let report =
        |installed_path: PathBuf, backup_path: Option<PathBuf>, dry_run: bool| InstallReport {
            installed_path,
            backup_path,
            bytes,
            sha256: actual.clone(),
            checksum_verified: true,
            signature_verified,
            dry_run,
        };

    if plan.dry_run {
        return Ok(report(target, None, true));
    }

    let dir = target.parent().unwrap_or(Path::new(".")).to_path_buf();
    let file_name = target
        .file_name()
        .ok_or_else(|| anyhow!("install target {} has no file name", target.display()))?
        .to_string_lossy()
        .to_string();
    let staged = dir.join(format!("{file_name}.new"));

    // Create the new file first: this is where a read-only directory fails, and
    // a clear "cannot write to …" beats a mystery error from a rename later.
    let install_result = (|| -> Result<Option<PathBuf>> {
        {
            let mut out = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&staged)
                .map_err(|e| {
                    write_error(&dir, e).context(format!("create {}", staged.display()))
                })?;
            extract_archive_member(&archive, &plan.asset, &plan.binary_member()?, &mut out)?;
            // An empty member means the archive does not hold what the release
            // contract says it does; installing a zero-byte binary would leave
            // the user with a command that cannot exec.
            if out.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
                bail!(
                    "{} contained an empty {}; refusing to install it",
                    plan.asset,
                    plan.binary_member()?
                );
            }
            out.sync_all()
                .with_context(|| format!("flush {}", staged.display()))?;
        }
        set_executable(&staged)?;
        install_staged(&staged, &target)
    })();

    match install_result {
        Ok(backup) => Ok(report(target, backup, false)),
        Err(e) => {
            // Never leave a `.new` file behind for the next run to trip over.
            let _ = fs::remove_file(&staged);
            Err(e)
        }
    }
}

impl UpdatePlan {
    /// File name expected inside the archive, derived from the asset name.
    ///
    /// The asset encodes the product (`meshly-core-client-…`), and the member is
    /// the product name plus `.exe` on Windows.
    fn binary_member(&self) -> Result<String> {
        let binary = Binary::ALL
            .into_iter()
            .find(|b| self.asset.starts_with(b.name()))
            .ok_or_else(|| anyhow!("cannot tell which binary {} contains", self.asset))?;
        Ok(binary.member_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Env vars are process-global; tests that touch them must not overlap.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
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
            public_key: None,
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
}
