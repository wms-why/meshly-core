//! Client-side managed auth: local credential storage, `login`/`logout`, and
//! browser loopback handoff.
//!
//! Secrets never enter TOML. The token lives in `<config_dir>/meshly/auth.json`
//! (`0600`, atomic write) or in `MESHLY_AUTH_TOKEN`. `AuthCredential::File` is
//! re-read on every control reconnect, so running `login` while the engine is
//! already connected hot-recovers without a restart.

use std::io::Write as _;
use std::path::{Path, PathBuf};
#[cfg(feature = "cli")]
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
#[cfg(feature = "cli")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "cli")]
use tracing::info;

use meshly_core_common::auth::{EntitlementClaims, decode_unverified_claims};

/// Override token env var. `main` checks it before falling back to the file.
pub const AUTH_TOKEN_ENV: &str = "MESHLY_AUTH_TOKEN";
/// Default web control plane.
pub const DEFAULT_WEB_URL: &str = "https://meshly.example";

/// Where a control loop should get its token from.
#[derive(Clone)]
pub enum AuthCredential {
    /// No token (mesh-only).
    None,
    /// A token passed explicitly (env or CLI).
    Bearer(String),
    /// Re-read this file on every reconnect.
    File(PathBuf),
}

impl std::fmt::Debug for AuthCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthCredential::None => f.write_str("AuthCredential::None"),
            AuthCredential::Bearer(_) => f.write_str("AuthCredential::Bearer(<redacted>)"),
            AuthCredential::File(path) => {
                f.debug_tuple("AuthCredential::File").field(path).finish()
            }
        }
    }
}

impl AuthCredential {
    /// Resolve the current token. `File` re-reads on every call.
    pub fn resolve(&self) -> Option<String> {
        match self {
            AuthCredential::None => None,
            AuthCredential::Bearer(token) => non_empty(token),
            AuthCredential::File(path) => load_auth_file(path)
                .ok()
                .flatten()
                .map(|a| a.token)
                .and_then(|t| non_empty(&t)),
        }
    }

    /// Human-readable source label for `RuntimeSnapshot.auth.source`.
    pub fn source(&self) -> Option<&'static str> {
        match self {
            AuthCredential::None => None,
            AuthCredential::Bearer(_) => Some("env"),
            AuthCredential::File(_) => Some("file"),
        }
    }
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// The persisted credential + display metadata.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredAuth {
    pub token: String,
    pub web_url: String,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl std::fmt::Debug for StoredAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredAuth")
            .field("token", &"<redacted>")
            .field("web_url", &self.web_url)
            .field("node_id", &self.node_id)
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("name", &self.name)
            .field("plan", &self.plan)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl StoredAuth {
    fn from_claims(token: &str, web_url: &str, claims: &EntitlementClaims) -> Self {
        Self {
            token: token.to_string(),
            web_url: web_url.to_string(),
            node_id: claims.node.clone(),
            user_id: Some(claims.sub.clone()),
            email: None,
            name: None,
            plan: Some(claims.plan.clone()),
            scopes: claims.scopes.clone(),
            expires_at: Some(claims.exp),
        }
    }
}

/// `<config_dir>/meshly/auth.json`, next to `identity.key`.
///
/// A token stored in `<config_dir>/meshly-core/auth.json` by 0.1.3 or earlier is
/// adopted (moved) rather than ignored, so an upgrade does not silently sign the
/// user out.
pub fn default_auth_path() -> Result<PathBuf> {
    let base = dirs::config_dir().context("could not determine the user config directory")?;
    Ok(meshly_core_common::adopt_legacy_file(&base, "auth.json"))
}

/// Atomically write `auth.json` with `0600` permissions.
pub fn save_auth_file(path: &Path, auth: &StoredAuth) -> Result<()> {
    let dir = path
        .parent()
        .context("auth file path has no parent directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("create auth dir {}", dir.display()))?;
    let bytes = serde_json::to_vec_pretty(auth).context("serialize auth file")?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("create temp file in {}", dir.display()))?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("persist auth file {}", path.display()))?;
    Ok(())
}

/// Load `auth.json`, or `None` when it does not exist.
pub fn load_auth_file(path: &Path) -> Result<Option<StoredAuth>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let auth =
        serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    Ok(Some(auth))
}

/// Remove `auth.json`; `true` when a file was deleted.
pub fn remove_auth_file(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

/// Validate and store a token obtained out-of-band (`login --token`).
pub fn login_with_token(
    token: &str,
    web_url: &str,
    expected_node_id: &str,
    auth_path: &Path,
    now_secs: i64,
) -> Result<StoredAuth> {
    let token = token.trim();
    if token.is_empty() {
        bail!("empty token");
    }
    let claims = decode_unverified_claims(token)
        .context("decode entitlement token (is this really a meshly token?)")?;
    if claims.node != expected_node_id {
        bail!(
            "token is bound to node {} but this device is {}",
            claims.node,
            expected_node_id
        );
    }
    if claims.exp <= now_secs {
        bail!("token expired at {}", claims.exp);
    }
    let stored = StoredAuth::from_claims(token, web_url.trim_end_matches('/'), &claims);
    save_auth_file(auth_path, &stored)?;
    Ok(stored)
}

// ---------------------------------------------------------------------------
// Handoff + minting (the `login` half of the CLI: HTTPS + loopback listener)
// ---------------------------------------------------------------------------

#[cfg(feature = "cli")]
#[derive(Debug, Deserialize)]
struct MintResponse {
    token: String,
    #[serde(rename = "expiresAt")]
    expires_at: Option<i64>,
    #[serde(rename = "nodeId")]
    node_id: Option<String>,
    plan: Option<String>,
    scopes: Option<Vec<String>>,
    user: Option<MintUser>,
}

#[cfg(feature = "cli")]
#[derive(Debug, Deserialize)]
struct MintUser {
    id: Option<String>,
    email: Option<String>,
    name: Option<String>,
}

#[cfg(feature = "cli")]
fn http_client() -> Result<reqwest::Client> {
    // Match the rest of the tree: ring only, never aws-lc-rs.
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("build HTTP client")
}

/// Exchange a handoff token for the session cookie, then mint an entitlement
/// token bound to `node_id`.
///
/// Split out from the loopback flow so integration tests can drive it against
/// a local mock server.
#[cfg(feature = "cli")]
pub async fn exchange_handoff_for_token(
    base_url: &str,
    handoff_token: &str,
    node_id: &str,
) -> Result<StoredAuth> {
    let base = base_url.trim_end_matches('/');
    let client = http_client()?;
    let response = client
        .post(format!("{base}/api/auth/handoff/exchange"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({ "token": handoff_token }).to_string())
        .send()
        .await
        .context("exchange handoff token")?;
    if !response.status().is_success() {
        bail!("handoff exchange failed: HTTP {}", response.status());
    }
    let cookies: Vec<String> = response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next().map(str::to_string))
        .collect();
    if cookies.is_empty() {
        bail!("handoff exchange returned no session cookie");
    }

    let mint = client
        .post(format!("{base}/api/mesh/token"))
        .header(reqwest::header::COOKIE, cookies.join("; "))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({ "nodeId": node_id }).to_string())
        .send()
        .await
        .context("mint entitlement token")?;
    if !mint.status().is_success() {
        bail!("token minting failed: HTTP {}", mint.status());
    }
    let bytes = mint.bytes().await.context("read mint response")?;
    let body: MintResponse = serde_json::from_slice(&bytes).context("parse mint response")?;
    let claims = decode_unverified_claims(&body.token).context("decode minted token")?;
    if claims.node != node_id {
        bail!(
            "minted token is bound to node {} but this device is {}",
            claims.node,
            node_id
        );
    }
    let mut stored = StoredAuth::from_claims(&body.token, base, &claims);
    if let Some(exp) = body.expires_at {
        stored.expires_at = Some(exp);
    }
    if let Some(plan) = body.plan {
        stored.plan = Some(plan);
    }
    if let Some(scopes) = body.scopes {
        stored.scopes = scopes;
    }
    if let Some(user) = body.user {
        stored.user_id = user.id.or(stored.user_id);
        stored.email = user.email;
        stored.name = user.name;
    }
    if let Some(node) = body.node_id {
        stored.node_id = node;
    }
    Ok(stored)
}

/// Run the browser loopback handoff and save the resulting credential.
#[cfg(feature = "cli")]
pub async fn login_via_browser(
    web_url: &str,
    node_id: &str,
    auth_path: &Path,
    open_browser: bool,
    timeout: Duration,
) -> Result<StoredAuth> {
    let base = web_url.trim_end_matches('/').to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind loopback handoff listener")?;
    let addr = listener.local_addr()?;
    // The web login page recognises `meshly-cli` and, after sign-in, routes
    // through /auth/handoff/start to the loopback port.
    // CSRF nonce for the loopback callback. The web route echoes it, so a
    // stray local request cannot inject a token even if it guesses the port.
    let state = format!("{:032x}", rand::random::<u128>());
    let port = addr.port();
    let url = format!("{base}/login?client=meshly-cli&callback_port={port}&state={state}");
    eprintln!("Open this URL to sign in:\n  {url}");
    if open_browser {
        open_system_browser(&url);
    }

    let handoff = tokio::time::timeout(timeout, wait_for_handoff(listener, &state))
        .await
        .map_err(|_| anyhow::anyhow!("sign-in timed out after {}s", timeout.as_secs()))??;
    let stored = exchange_handoff_for_token(&base, &handoff, node_id).await?;
    save_auth_file(auth_path, &stored)?;
    info!(node_id = %stored.node_id, "signed in; credential saved");
    Ok(stored)
}

#[cfg(feature = "cli")]
const MAX_STRAY_CALLBACKS: usize = 32;

#[cfg(feature = "cli")]
async fn wait_for_handoff(
    listener: tokio::net::TcpListener,
    expected_state: &str,
) -> Result<String> {
    let mut strays = 0usize;
    loop {
        if strays >= MAX_STRAY_CALLBACKS {
            bail!("too many invalid callback requests on the sign-in port");
        }
        let (mut stream, _) = listener.accept().await?;
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).await?;
        let request = String::from_utf8_lossy(&buf[..n]);
        let Some(line) = request.lines().next() else {
            strays += 1;
            continue;
        };
        let path = line.split_whitespace().nth(1).unwrap_or("");
        let (route, query) = path.split_once('?').unwrap_or((path, ""));
        if route != "/auth/callback" {
            strays += 1;
            respond(&mut stream, 404, "Not found").await;
            continue;
        }
        let params = parse_query(query);
        if params.get("state").map(String::as_str) != Some(expected_state) {
            strays += 1;
            respond(&mut stream, 400, "Invalid state").await;
            continue;
        }
        let Some(token) = params.get("token") else {
            strays += 1;
            respond(&mut stream, 400, "Missing token").await;
            continue;
        };
        respond(
            &mut stream,
            200,
            "Signed in to meshly. You can close this tab and return to the terminal.",
        )
        .await;
        return Ok(token.clone());
    }
}

#[cfg(feature = "cli")]
async fn respond(stream: &mut tokio::net::TcpStream, status: u16, body: &str) {
    let reason = if status == 200 { "OK" } else { "Error" };
    let html = format!("<!doctype html><meta charset=utf-8><title>meshly</title><p>{body}");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[cfg(feature = "cli")]
fn parse_query(query: &str) -> std::collections::HashMap<String, String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (urldecode(k), urldecode(v)))
        .collect()
}

#[cfg(feature = "cli")]
fn urldecode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(v) = u8::from_str_radix(&value[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(feature = "cli")]
fn open_system_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let cmd = ("open", vec![url]);
    #[cfg(target_os = "windows")]
    let cmd = ("cmd", vec!["/C", "start", "", url]);
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = ("xdg-open", vec![url]);

    let (program, args) = cmd;
    let _ = std::process::Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

#[cfg(all(test, feature = "cli"))]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    async fn call(addr: std::net::SocketAddr, target: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    #[tokio::test]
    async fn handoff_rejects_missing_or_wrong_state_and_accepts_the_match() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = "0123456789abcdef0123456789abcdef";
        let server = tokio::spawn(async move { wait_for_handoff(listener, state).await });

        let wrong = call(addr, "/auth/callback?state=deadbeef&token=stolen").await;
        assert!(wrong.starts_with("HTTP/1.1 400"), "wrong state: {wrong}");
        let missing = call(addr, "/auth/callback?token=stolen").await;
        assert!(
            missing.starts_with("HTTP/1.1 400"),
            "missing state: {missing}"
        );

        let good = call(
            addr,
            "/auth/callback?state=0123456789abcdef0123456789abcdef&token=real-token",
        )
        .await;
        assert!(good.starts_with("HTTP/1.1 200"), "matching state: {good}");
        assert_eq!(server.await.unwrap().unwrap(), "real-token");
    }
}
