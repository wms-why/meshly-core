//! `meshly server {set,reset,status,trust}`: which control plane this client
//! dials.
//!
//! One command family for one decision (`the connection architecture notes` §7.2):
//!
//! | verb | effect |
//! | --- | --- |
//! | `set` | point `[server]` at a URL and/or a NodeID, with optional hints |
//! | `reset` | drop `[server]` entirely: back to the official default |
//! | `status` | report mode, effective URL, pin, cache entry and live resolution |
//! | `trust` | accept a *changed* fingerprint, after showing both |
//!
//! Nothing here talks to the network except `trust`, which fetches the document
//! the operator is about to trust. That asymmetry is the point: moving a client
//! to a different server is a local config decision, while accepting a new
//! identity is the one step that must be deliberate, and `trust` is the only
//! verb that can do it.
//!
//! # Why `trust` is not "just re-resolve"
//!
//! The engine is fail-closed: a document whose NodeID differs from the cached
//! pin is refused (`TofuMismatch`), on purpose. `trust` deliberately skips that
//! verdict — the operator has to *see* the change to evaluate it — and then
//! writes the pin by hand. It never runs implicitly, and a config that pins a
//! `node_id` explicitly outranks it: that is what `set --pin` is for.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use meshly_core_common::config::{ClientConfig, ServerTargetConfig};
use meshly_core_common::discovery::{
    CacheTrustKind, ServerCache, ServerCacheEntry, normalize_node_id, normalize_server_url,
    now_unix_secs,
};

use crate::profile::Profile;

// ---------------------------------------------------------------------------
// server set
// ---------------------------------------------------------------------------

/// `meshly server set <target>`.
#[derive(Debug, Clone, Default)]
pub struct SetOptions {
    /// An `https://`/`http://` URL, or a NodeID (64 hex or 52-char base32).
    pub target: String,
    /// Hard-pin the discovered identity (URL targets only).
    pub pin: Option<String>,
    /// Region preference, for a multi-server document.
    pub region: Option<String>,
    /// Direct `ip:port` dial hints.
    pub addrs: Vec<SocketAddr>,
    /// Custom relay URL.
    pub relay: Option<String>,
}

/// Replace the `[server]` block and save.
///
/// A URL target resolves its NodeID by discovery unless `--pin` says otherwise;
/// a NodeID target never touches HTTP. Hints are part of the block, so a `set`
/// without them clears them — say what you mean rather than inheriting a stale
/// `--addr` from an earlier invocation.
pub fn set(profile: &mut Profile, options: &SetOptions) -> Result<Vec<String>> {
    let target = options.target.trim();
    if target.is_empty() {
        bail!("a target is required: an https:// URL or a NodeID");
    }

    let (url, node_id) = if target.starts_with("https://") || target.starts_with("http://") {
        let url = normalize_server_url(target)
            .map_err(|err| anyhow::anyhow!("{err}"))
            .context("the URL is not usable as a control plane")?;
        let node_id = match options.pin.as_deref() {
            Some(pin) => Some(
                normalize_node_id(pin)
                    .with_context(|| format!("--pin {pin:?} is not a NodeID (64 hex)"))?,
            ),
            None => None,
        };
        (Some(url), node_id)
    } else {
        if options.pin.is_some() {
            bail!(
                "--pin only applies to a URL target; pass the NodeID as the target itself \
                 (`meshly server set <node-id>`)"
            );
        }
        let node_id = normalize_node_id(target).with_context(|| {
            format!("{target:?} is neither an https:// URL nor a NodeID (64 hex or 52-char base32)")
        })?;
        (None, Some(node_id))
    };

    let mut changes = Vec::new();
    let config = profile.config_mut();
    // `[server].node_id` and the legacy top-level key are mutually exclusive.
    if config.server_node_id.take().is_some() {
        changes.push("removed the legacy top-level `server_node_id`".to_string());
    }
    config.server = Some(ServerTargetConfig {
        url: url.clone(),
        node_id: node_id.clone(),
        region: options.region.clone(),
        addrs: options.addrs.clone(),
        relay_url: options.relay.clone(),
    });

    match (&url, &node_id) {
        (Some(url), Some(id)) => changes.push(format!("[server] url = {url} (pinned to {id})")),
        (Some(url), None) => changes.push(format!("[server] url = {url} (identity by discovery)")),
        (None, Some(id)) => changes.push(format!("[server] node_id = {id} (no discovery HTTP)")),
        (None, None) => unreachable!("set always writes a URL or a NodeID"),
    }
    if let Some(region) = &options.region {
        changes.push(format!("[server] region = {region}"));
    }
    if !options.addrs.is_empty() {
        let list: Vec<String> = options.addrs.iter().map(|a| a.to_string()).collect();
        changes.push(format!("[server] addrs = {}", list.join(", ")));
    }
    if let Some(relay) = &options.relay {
        changes.push(format!("[server] relay_url = {relay}"));
    }

    profile.save()?;
    Ok(changes)
}

// ---------------------------------------------------------------------------
// server reset
// ---------------------------------------------------------------------------

/// Drop `[server]` (and the legacy top-level pin): back to the official default.
pub fn reset(profile: &mut Profile) -> Result<Vec<String>> {
    let had_server = profile.config().server.is_some();
    let had_legacy = profile.config().server_node_id.is_some();
    if !had_server && !had_legacy {
        return Ok(vec![
            "nothing to reset: this config already uses the official control plane".to_string(),
        ]);
    }
    profile.config_mut().server = None;
    profile.config_mut().server_node_id = None;
    profile.save()?;
    Ok(vec![
        "removed [server]: the client uses the official control plane again".to_string(),
    ])
}

// ---------------------------------------------------------------------------
// server status
// ---------------------------------------------------------------------------

/// `meshly server status` options.
#[derive(Debug, Clone, Default)]
pub struct StatusOptions {
    /// Where `server-cache.json` lives; `None` uses the platform default.
    pub cache_path: Option<PathBuf>,
}

/// What `meshly server status` reports.
#[derive(Debug, Serialize)]
pub struct Status {
    /// The profile this was read from.
    pub config_path: String,
    /// `official` or `self_hosted`.
    pub mode: &'static str,
    /// The URL the client would fetch a document from, if any.
    pub url: Option<String>,
    /// The `node_id` this config pins, if any.
    pub declared_node_id: Option<String>,
    /// The cached resolution for `url`, when one exists.
    pub cache: Option<CacheStatus>,
    /// Why the cache could not be read, when it could not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_error: Option<String>,
    /// What a *running* client resolved, from its state file.
    pub runtime: Option<RuntimeStatus>,
}

/// One cached resolution.
#[derive(Debug, Serialize)]
pub struct CacheStatus {
    pub url: String,
    /// The pinned fingerprint, canonical hex.
    pub cached_node_id: Option<String>,
    /// How it was established (`tofu`, `signature`, `pinned`).
    pub trust_kind: Option<CacheTrustKind>,
    /// Unix seconds of the fetch that produced it.
    pub fetched_at: Option<i64>,
    /// HTTP `ETag` the next fetch would revalidate with.
    pub etag: Option<String>,
    /// `servers[].id` that was selected.
    pub server_id: Option<String>,
}

/// What the running engine resolved (from its state file).
#[derive(Debug, Serialize)]
pub struct RuntimeStatus {
    pub mode: String,
    /// `live`, `cached` or `static`.
    pub source: String,
    /// `pinned_by_config`, `verified_signature`, `tofu_first_use`,
    /// `tofu_matched`.
    pub trust: String,
    pub node_id: Option<String>,
    pub url: Option<String>,
}

impl Status {
    /// The human block: one line per fact, no secrets (there are none here).
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("config: {}\n", self.config_path));
        out.push_str(&format!("mode: {}\n", self.mode));
        match &self.url {
            Some(url) => out.push_str(&format!("url: {url}\n")),
            None => out.push_str("url: (none; identity-only self-hosted)\n"),
        }
        match &self.declared_node_id {
            Some(id) => out.push_str(&format!("pinned in config: {id}\n")),
            None => out.push_str("pinned in config: (no; identity comes from discovery)\n"),
        }
        match (&self.cache, &self.cache_error) {
            (Some(cache), _) => {
                out.push_str("cache:\n");
                out.push_str(&format!(
                    "  node_id: {}\n",
                    cache.cached_node_id.as_deref().unwrap_or("(none)")
                ));
                if let Some(kind) = cache.trust_kind {
                    out.push_str(&format!("  trust_kind: {}\n", cache_trust_kind(kind)));
                }
                if let Some(fetched_at) = cache.fetched_at {
                    out.push_str(&format!("  fetched_at: {fetched_at}\n"));
                }
                if let Some(etag) = &cache.etag {
                    out.push_str(&format!("  etag: {etag}\n"));
                }
            }
            (None, Some(err)) => out.push_str(&format!("cache: unreadable ({err})\n")),
            (None, None) => out.push_str("cache: (no entry for this URL yet)\n"),
        }
        match &self.runtime {
            Some(runtime) => {
                out.push_str("running client:\n");
                out.push_str(&format!(
                    "  resolved: {} ({})\n",
                    runtime.source, runtime.trust
                ));
                if let Some(id) = &runtime.node_id {
                    out.push_str(&format!("  node_id: {id}\n"));
                }
            }
            None => out.push_str("running client: (no state file; it is not running)\n"),
        }
        out
    }
}

/// Stable name for a cache trust kind, matching the JSON spelling.
fn cache_trust_kind(kind: CacheTrustKind) -> &'static str {
    match kind {
        CacheTrustKind::Tofu => "tofu",
        CacheTrustKind::Signature => "signature",
        CacheTrustKind::Pinned => "pinned",
    }
}

/// Read the config, its cache and (if any) the running client's state.
pub fn status(profile: &Profile, options: &StatusOptions) -> Result<Status> {
    let target = profile.config().resolved_server_target();
    let (cache, cache_error) = read_cache(options.cache_path.as_deref(), target.url.as_deref());
    Ok(Status {
        config_path: profile.path().display().to_string(),
        mode: target.mode.as_str(),
        url: target.url.clone(),
        declared_node_id: target.node_id.clone(),
        cache,
        cache_error,
        runtime: runtime_status(profile.config()),
    })
}

fn read_cache(
    cache_path: Option<&std::path::Path>,
    url: Option<&str>,
) -> (Option<CacheStatus>, Option<String>) {
    let default_path = || ServerCache::default_path().ok();
    let path = match cache_path {
        Some(path) => path.to_path_buf(),
        None => match default_path() {
            Some(path) => path,
            None => return (None, Some("no platform config directory".to_string())),
        },
    };
    let cache = match ServerCache::load(&path) {
        Ok(cache) => cache,
        // A corrupt cache is reported, not hidden: it is exactly the state that
        // makes the next start refuse to connect.
        Err(err) => return (None, Some(format!("{err}"))),
    };
    let Some(url) = url else {
        return (None, None);
    };
    match cache.entry(url) {
        Some(entry) => (
            Some(CacheStatus {
                url: url.to_string(),
                cached_node_id: Some(entry.pinned_node_id.clone()),
                trust_kind: Some(entry.trust_kind),
                fetched_at: Some(entry.fetched_at),
                etag: entry.etag.clone(),
                server_id: entry.server_id.clone(),
            }),
            None,
        ),
        None => (None, None),
    }
}

fn runtime_status(config: &ClientConfig) -> Option<RuntimeStatus> {
    let path = crate::status::state_file_path(config.common.identity_path.as_deref()).ok()?;
    let state = crate::status::read_state(&path).ok()?;
    let plane = state.runtime.control_plane;
    // A state file written before the control plane was reported carries empty
    // strings; report nothing rather than a row of blanks.
    if plane.mode.is_empty() {
        return None;
    }
    Some(RuntimeStatus {
        mode: plane.mode,
        source: plane.source,
        trust: plane.trust,
        node_id: plane.node_id,
        url: plane.url,
    })
}

// ---------------------------------------------------------------------------
// server trust
// ---------------------------------------------------------------------------

/// `meshly server trust` options.
#[derive(Debug, Clone, Default)]
pub struct TrustOptions {
    /// Where `server-cache.json` lives; `None` uses the platform default.
    pub cache_path: Option<PathBuf>,
    /// `--yes`: accept the change without an interactive confirmation.
    pub yes: bool,
}

/// The outcome of `meshly server trust`.
#[derive(Debug)]
pub struct TrustReport {
    /// The discovery URL that was fetched.
    pub url: String,
    /// The fingerprint that was pinned before, if any.
    pub previous: Option<String>,
    /// The fingerprint the server offers now.
    pub current: String,
    /// Whether the two differ.
    pub changed: bool,
    /// Whether the cache was written.
    pub wrote: bool,
    /// What the operator should know (nothing secret).
    pub message: String,
}

impl TrustReport {
    /// Human report: both fingerprints in full, because "which 64 hex
    /// characters" is the entire question.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("server: {}\n", self.url));
        out.push_str(&format!(
            "previous: {}\n",
            self.previous.as_deref().unwrap_or("(nothing cached)")
        ));
        out.push_str(&format!("current:  {}\n", self.current));
        out.push_str(&format!("{}\n", self.message));
        out
    }
}

/// Fetch the document at the configured URL and pin what it offers.
///
/// Refuses to override an explicit `[server].node_id` pin: that is a config
/// decision, and `trust` edits the cache, not the config.
pub async fn trust(profile: &Profile, options: &TrustOptions) -> Result<TrustReport> {
    let target = profile.config().resolved_server_target();
    let Some(url) = target.url.clone() else {
        bail!(
            "this config has no [server].url: an identity-only client is *defined* by its pinned \
             NodeID, so there is no document to fetch. Change it with `meshly server set <url>`"
        );
    };

    let (document, etag) = crate::discovery::fetch_document(&url).await?;
    let selection = document
        .resolve_server(target.region.as_deref())
        .map_err(|err| anyhow::anyhow!("{err}"))
        .context("the document the server now serves is not usable")?;

    // An explicit pin is the operator's decision and outranks the cache.
    if let Some(pinned) = target.node_id.as_deref()
        && pinned != selection.node_id
    {
        bail!(
            "this config pins node_id {pinned}, but {url} now offers {}.\n\
             A config pin outranks the cache, so `trust` will not touch it: change the pin with \
             `meshly server set {url} --pin {}` once you have verified the new identity",
            selection.node_id,
            selection.node_id
        );
    }

    let cache_path = match &options.cache_path {
        Some(path) => path.clone(),
        None => ServerCache::default_path()
            .context("could not determine where server-cache.json lives")?,
    };
    let mut cache =
        ServerCache::load(&cache_path).with_context(|| format!("load {}", cache_path.display()))?;
    let previous = cache
        .entry(&url)
        .map(|entry| entry.pinned_node_id.clone())
        .filter(|id| !id.is_empty());

    let unchanged = previous.as_deref() == Some(selection.node_id.as_str());
    if unchanged {
        return Ok(TrustReport {
            url,
            previous,
            current: selection.node_id,
            changed: false,
            wrote: false,
            message: "the pinned fingerprint has not changed; nothing to update".to_string(),
        });
    }

    crate::profile::confirm(
        options.yes,
        &format!(
            "replace the pinned NodeID for {url} ({}) with {}",
            previous.as_deref().unwrap_or("nothing cached"),
            selection.node_id
        ),
    )?;

    // Write the whole entry, not just the pin: the fresh document is what a
    // later offline start will actually dial, so it has to match the pin.
    //
    // The fingerprint is now trust-on-first-use *by definition*: an operator
    // compared two hex strings and typed `y`. Inheriting the previous kind
    // would keep calling a human override `signature` (nothing verified the new
    // key) or `pinned` (the config does not pin it) — and a later reader of
    // `server status` would believe evidence that never existed.
    cache.record(
        &url,
        ServerCacheEntry {
            pinned_node_id: selection.node_id.clone(),
            trust_kind: CacheTrustKind::Tofu,
            etag,
            fetched_at: now_unix_secs(),
            server_id: Some(selection.id),
            document,
        },
    );
    cache
        .save(&cache_path)
        .with_context(|| format!("save {}", cache_path.display()))?;

    Ok(TrustReport {
        url,
        previous,
        current: selection.node_id,
        changed: true,
        wrote: true,
        message: format!(
            "pinned the new fingerprint in {}; restart the client (`meshly run`) to reconnect",
            cache_path.display()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::config::ServerTargetMode;
    use meshly_core_common::discovery::{DiscoveryDocument, DiscoveryServerEntry};

    const SERVER: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";

    fn profile() -> (tempfile::TempDir, Profile) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        let profile = Profile::load_or_default(&path).unwrap();
        (dir, profile)
    }

    fn set_url(url: &str) -> SetOptions {
        SetOptions {
            target: url.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn set_accepts_a_url_a_node_id_and_both() {
        let (_dir, mut profile) = profile();

        set(&mut profile, &set_url("https://mesh.example.com")).expect("url");
        let target = profile.config().resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::SelfHosted);
        assert_eq!(target.url.as_deref(), Some("https://mesh.example.com"));
        assert_eq!(target.node_id, None, "a URL alone pins nothing");

        set(&mut profile, &set_url("https://mesh.example.com/")).expect("url, trailing slash");
        assert_eq!(
            profile.config().resolved_server_target().url.as_deref(),
            Some("https://mesh.example.com"),
            "the URL is normalised"
        );

        set(&mut profile, &set_url(SERVER)).expect("node id");
        let target = profile.config().resolved_server_target();
        assert_eq!(target.node_id.as_deref(), Some(SERVER));
        assert_eq!(target.url, None, "identity-only never dials HTTP");
        assert!(!target.uses_discovery());

        let mut pinned = set_url("https://mesh.example.com");
        pinned.pin = Some(SERVER.into());
        set(&mut profile, &pinned).expect("url + pin");
        let target = profile.config().resolved_server_target();
        assert_eq!(target.url.as_deref(), Some("https://mesh.example.com"));
        assert_eq!(target.node_id.as_deref(), Some(SERVER));
    }

    #[test]
    fn set_clears_the_legacy_key_and_writes_hints() {
        let (_dir, mut profile) = profile();
        profile.config_mut().server_node_id = Some(SERVER.into());

        let mut options = set_url("https://mesh.example.com");
        options.region = Some("eu".into());
        options.addrs = vec!["203.0.113.7:11204".parse().unwrap()];
        options.relay = Some("https://relay.example.com".into());
        let changes = set(&mut profile, &options).expect("set");

        assert_eq!(profile.config().server_node_id, None);
        let target = profile.config().resolved_server_target();
        assert_eq!(target.region.as_deref(), Some("eu"));
        assert_eq!(target.addrs.len(), 1);
        assert_eq!(
            target.relay_url.as_deref(),
            Some("https://relay.example.com")
        );
        assert!(
            changes.iter().any(|line| line.contains("legacy")),
            "{changes:?}"
        );

        // The file is written, and reloads with the same target.
        let reloaded = Profile::load_or_default(profile.path()).expect("reload");
        let target = reloaded.config().resolved_server_target();
        assert_eq!(target.url.as_deref(), Some("https://mesh.example.com"));
        assert_eq!(target.region.as_deref(), Some("eu"));
    }

    #[test]
    fn set_rejects_an_unusable_target() {
        let (_dir, mut profile) = profile();
        assert!(set(&mut profile, &set_url("ftp://mesh.example.com")).is_err());
        assert!(set(&mut profile, &set_url("not-a-node-id")).is_err());

        let mut options = set_url(SERVER);
        options.pin = Some(SERVER.into());
        let err = set(&mut profile, &options).expect_err("--pin needs a URL");
        assert!(format!("{err:#}").contains("--pin only applies"), "{err:#}");
    }

    #[test]
    fn reset_returns_to_the_official_default() {
        let (_dir, mut profile) = profile();
        set(&mut profile, &set_url("https://mesh.example.com")).unwrap();
        // A file can carry both spellings, and `reset` has to clear both.
        profile.config_mut().server_node_id = Some(SERVER.into());

        let changes = reset(&mut profile).expect("reset");
        assert!(changes[0].contains("official"), "{changes:?}");
        assert!(profile.config().server.is_none());
        assert_eq!(profile.config().server_node_id, None);
        assert_eq!(
            profile.config().resolved_server_target().mode,
            ServerTargetMode::Official
        );

        // A second reset is a no-op, not an error.
        let changes = reset(&mut profile).expect("reset again");
        assert!(changes[0].contains("nothing to reset"), "{changes:?}");
    }

    #[test]
    fn status_reports_mode_url_pin_and_cache() {
        let (dir, mut profile) = profile();
        set(&mut profile, &set_url("https://mesh.example.com")).unwrap();
        let cache_path = dir.path().join("server-cache.json");
        let options = StatusOptions {
            cache_path: Some(cache_path.clone()),
        };

        // No cache yet.
        let report = status(&profile, &options).expect("status");
        assert_eq!(report.mode, "self_hosted");
        assert_eq!(report.url.as_deref(), Some("https://mesh.example.com"));
        assert!(report.cache.is_none());
        assert!(report.render().contains("no entry for this URL"));
        assert!(report.runtime.is_none());

        // With an entry.
        let mut cache = ServerCache::default();
        cache.record(
            "https://mesh.example.com",
            ServerCacheEntry {
                pinned_node_id: SERVER.to_string(),
                trust_kind: CacheTrustKind::Tofu,
                etag: Some("\"abc\"".into()),
                fetched_at: 1_796_990_400,
                server_id: Some("primary".into()),
                document: DiscoveryDocument {
                    version: 1,
                    generated_at: 1_796_990_400,
                    ttl_secs: 300,
                    default_server_id: "primary".into(),
                    servers: vec![DiscoveryServerEntry {
                        id: "primary".into(),
                        name: None,
                        node_id: SERVER.into(),
                        region: None,
                        public_base_domain: None,
                        addrs: Vec::new(),
                        relay_url: None,
                    }],
                    signature: None,
                },
            },
        );
        cache.save(&cache_path).unwrap();

        let report = status(&profile, &options).expect("status");
        let cache = report.cache.as_ref().expect("cache entry");
        assert_eq!(cache.cached_node_id.as_deref(), Some(SERVER));
        assert_eq!(cache.trust_kind, Some(CacheTrustKind::Tofu));
        assert_eq!(cache.etag.as_deref(), Some("\"abc\""));
        let rendered = report.render();
        assert!(rendered.contains("node_id: 8a88"), "{rendered}");
        assert!(rendered.contains("trust_kind: tofu"), "{rendered}");

        // The JSON form carries the same facts.
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["mode"], "self_hosted");
        assert_eq!(json["cache"]["cached_node_id"], SERVER);
    }

    #[test]
    fn status_reports_a_corrupt_cache_instead_of_failing() {
        let (dir, profile) = profile();
        let cache_path = dir.path().join("server-cache.json");
        std::fs::write(&cache_path, b"{ nope").unwrap();
        let report = status(
            &profile,
            &StatusOptions {
                cache_path: Some(cache_path),
            },
        )
        .expect("status still works");
        assert!(report.cache.is_none());
        assert!(report.cache_error.is_some());
        assert!(report.render().contains("unreadable"));
    }

    #[test]
    fn status_of_an_empty_profile_is_official() {
        let (_dir, profile) = profile();
        let report = status(&profile, &StatusOptions::default()).expect("status");
        assert_eq!(report.mode, "official");
        assert_eq!(
            report.url.as_deref(),
            Some(meshly_core_common::DEFAULT_SERVER_URL)
        );
        assert_eq!(report.declared_node_id, None);
    }

    #[tokio::test]
    async fn trust_refuses_an_identity_only_config() {
        let (_dir, mut profile) = profile();
        set(&mut profile, &set_url(SERVER)).unwrap();
        let err = trust(&profile, &TrustOptions::default())
            .await
            .expect_err("no URL, nothing to fetch");
        assert!(format!("{err:#}").contains("no [server].url"), "{err:#}");
    }
}
