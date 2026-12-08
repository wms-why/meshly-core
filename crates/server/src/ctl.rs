//! The reference admin client (`meshly-core-server ctl`).
//!
//! Talks HTTP/1.1 to the local Unix socket (default), a loopback TCP address
//! (`--url http://127.0.0.1:PORT`), or the managed remote HTTPS binding
//! (`--url https://...` + `--signing-key` + `--server-id` + `--ca-cert`).
//!
//! No JSON is synthesized here beyond the request body: the response body is
//! printed verbatim, so `ctl ... | jq` sees exactly what the server sent.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use meshly_core_common::admin::{
    AdminCommandRequest, AdminPolicyBundle, RevocationKind, RevocationRequest, UpsertGroupRequest,
    sign_request,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Connection and signing options shared by every subcommand.
#[derive(Debug, Clone, Default)]
pub struct CtlTarget {
    pub socket: Option<PathBuf>,
    pub url: Option<String>,
    pub signing_key: Option<String>,
    pub server_id: Option<String>,
    pub ca_cert: Option<PathBuf>,
}

/// One admin response.
#[derive(Debug)]
pub struct CtlResponse {
    pub status: u16,
    pub body: String,
}

impl CtlResponse {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Send one request. `body` is serialized JSON on POST/DELETE, `None` for GET.
pub async fn request(
    target: &CtlTarget,
    method: &str,
    path_and_query: &str,
    body: Option<&[u8]>,
) -> Result<CtlResponse> {
    let body = body.unwrap_or_default();
    let mut headers = Vec::new();
    headers.push(format!("{method} {path_and_query} HTTP/1.1"));
    headers.push(format!("host: {}", host_for(target)));
    headers.push("content-type: application/json".into());
    headers.push(format!("content-length: {}", body.len()));
    headers.push("connection: close".into());
    if let Some(response) = sign_headers(target, method, path_and_query, body)? {
        headers.extend(response);
    }
    let mut request = headers.join("\r\n").into_bytes();
    request.extend_from_slice(b"\r\n\r\n");
    request.extend_from_slice(body);

    let raw = match (&target.url, &target.socket) {
        (Some(url), _) if url.starts_with("https://") => send_tls(target, url, &request).await?,
        (Some(url), _) if url.starts_with("http://") => send_tcp(url, &request).await?,
        (Some(url), _) => bail!("unsupported --url scheme (use http:// or https://): {url}"),
        (None, Some(socket)) => send_unix(socket, &request).await?,
        (None, None) => bail!("no admin target: pass --socket or --url"),
    };
    parse_response(&raw)
}

fn sign_headers(
    target: &CtlTarget,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Result<Option<Vec<String>>> {
    let Some(key) = &target.signing_key else {
        return Ok(None);
    };
    let Some(server_id) = &target.server_id else {
        bail!("--signing-key requires --server-id");
    };
    let key_hex = read_secret(key)?;
    let signing_key = meshly_core_common::admin::parse_signing_key_hex(&key_hex)
        .context("parse --signing-key")?;
    let timestamp = meshly_core_common::admin::now_secs();
    let nonce = format!("{:032x}", rand::random::<u128>());
    let signature = sign_request(
        &signing_key,
        method,
        path_and_query,
        timestamp,
        &nonce,
        body,
        server_id,
    );
    Ok(Some(vec![
        format!(
            "{}: {timestamp}",
            meshly_core_common::admin::HEADER_TIMESTAMP
        ),
        format!("{}: {nonce}", meshly_core_common::admin::HEADER_NONCE),
        format!(
            "{}: {signature}",
            meshly_core_common::admin::HEADER_SIGNATURE
        ),
    ]))
}

/// `--signing-key` accepts the hex itself or a path to a file containing it.
fn read_secret(value: &str) -> Result<String> {
    let candidate = PathBuf::from(value);
    if candidate.is_file() {
        let text = std::fs::read_to_string(&candidate)
            .with_context(|| format!("read signing key {}", candidate.display()))?;
        let first = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .unwrap_or("");
        return Ok(first.to_string());
    }
    Ok(value.trim().to_string())
}

fn host_for(target: &CtlTarget) -> String {
    match &target.url {
        Some(url) => url
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("localhost")
            .to_string(),
        None => "localhost".into(),
    }
}

#[cfg(unix)]
async fn send_unix(socket: &PathBuf, request: &[u8]) -> Result<Vec<u8>> {
    let mut stream = tokio::net::UnixStream::connect(socket)
        .await
        .with_context(|| format!("connect admin socket {}", socket.display()))?;
    stream.write_all(request).await?;
    read_all(&mut stream).await
}

#[cfg(not(unix))]
async fn send_unix(_socket: &PathBuf, _request: &[u8]) -> Result<Vec<u8>> {
    bail!("unix sockets are not supported on this platform; use --url")
}

async fn send_tcp(url: &str, request: &[u8]) -> Result<Vec<u8>> {
    let authority = authority(url, 80);
    let mut stream = tokio::net::TcpStream::connect(&authority)
        .await
        .with_context(|| format!("connect {authority}"))?;
    stream.write_all(request).await?;
    read_all(&mut stream).await
}

async fn send_tls(target: &CtlTarget, url: &str, request: &[u8]) -> Result<Vec<u8>> {
    let ca = target
        .ca_cert
        .as_ref()
        .context("https --url requires --ca-cert (no system trust store is used)")?;
    let mut roots = rustls::RootCertStore::empty();
    let bytes = std::fs::read(ca).with_context(|| format!("read CA {}", ca.display()))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut std::io::BufReader::new(bytes.as_slice()))
        .collect::<std::result::Result<_, _>>()
        .context("parse CA PEM")?;
    for cert in certs {
        roots.add(cert).context("add CA certificate")?;
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));

    let (host, port) = tls_host_port(url, 443);
    let target = authority(url, 443);
    let stream = tokio::net::TcpStream::connect(&target)
        .await
        .with_context(|| format!("connect {host}:{port}"))?;
    let server_name =
        rustls::pki_types::ServerName::try_from(host.clone()).context("invalid TLS server name")?;
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .context("TLS handshake")?;
    tls.write_all(request).await?;
    read_all(&mut tls).await
}

/// Connect target `host:port`, adding `default_port` when the URL omits it.
///
/// Bracketed IPv6 (`[::1]:8443`, `[::1]`) is preserved, so the colon inside the
/// address is never mistaken for the port separator.
pub(crate) fn authority(url: &str, default_port: u16) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(rest) = authority.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((host, "")) => format!("[{host}]:{default_port}"),
            Some((host, after)) => match after.strip_prefix(':') {
                Some(port) if !port.is_empty() => format!("[{host}]:{port}"),
                _ => format!("[{host}]:{default_port}"),
            },
            None => authority.to_string(),
        };
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            format!("{host}:{port}")
        }
        _ => format!("{authority}:{default_port}"),
    }
}

/// `(server_name, port)` for a URL, with the IPv6 brackets removed because
/// `rustls::pki_types::ServerName` expects a bare address.
fn tls_host_port(url: &str, default_port: u16) -> (String, u16) {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
        return (authority.to_string(), default_port);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => match port.parse::<u16>() {
            Ok(port) => (host.to_string(), port),
            Err(_) => (authority.to_string(), default_port),
        },
        _ => (authority.to_string(), default_port),
    }
}

async fn read_all<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        // Stop as soon as the declared body is complete.
        if let Some((head, body)) = split_response(&raw)
            && let Some(len) = content_length(head)
            && body.len() >= len
        {
            break;
        }
    }
    Ok(raw)
}

fn split_response(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((&raw[..pos], &raw[pos + 4..]))
}

fn content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    text.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.eq_ignore_ascii_case("content-length"))
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        // No content-length means "read to EOF" (we send `connection: close`).
        .or(Some(usize::MAX))
}

fn parse_response(raw: &[u8]) -> Result<CtlResponse> {
    let (head, body) =
        split_response(raw).context("malformed HTTP response (no header terminator)")?;
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .context("malformed HTTP status line")?;
    let chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(n, v)| {
            n.eq_ignore_ascii_case("transfer-encoding")
                && v.trim().to_ascii_lowercase().contains("chunked")
        })
    });
    let body_text = if chunked {
        decode_chunked(body)
    } else {
        String::from_utf8_lossy(body).into_owned()
    };
    Ok(CtlResponse {
        status,
        body: body_text.trim().to_string(),
    })
}

fn decode_chunked(body: &[u8]) -> String {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&rest[..pos]);
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        rest = &rest[pos + 2..];
        if size == 0 || rest.len() < size {
            out.extend_from_slice(&rest[..rest.len().min(size)]);
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = if rest.len() >= size + 2 {
            &rest[size + 2..]
        } else {
            &[]
        };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Build request bodies for the CLI subcommands.
pub fn policy_body(file: &std::path::Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(file).with_context(|| format!("read {}", file.display()))?;
    // Validate early so a typo is a local error, not a remote 400.
    let bundle: AdminPolicyBundle =
        serde_json::from_slice(&bytes).context("policy file is not a valid bundle")?;
    bundle.policy.validate().context("policy file")?;
    Ok(bytes)
}

pub fn group_body(scope_key: &str, display_name: &str) -> Vec<u8> {
    serde_json::to_vec(&UpsertGroupRequest {
        scope_key: scope_key.to_string(),
        display_name: display_name.to_string(),
    })
    .unwrap_or_default()
}

pub fn command_body(command: &AdminCommandRequest) -> Vec<u8> {
    serde_json::to_vec(command).unwrap_or_default()
}

pub fn revocation_body(kind: RevocationKind, target: &str, reason: Option<&str>) -> Vec<u8> {
    serde_json::to_vec(&RevocationRequest {
        kind,
        target: target.to_string(),
        reason: reason.map(str::to_string),
        expires_at: None,
    })
    .unwrap_or_default()
}

/// Percent-encode a path segment (scope keys use `:` which is legal, but URL
/// builders often encode it).
pub fn encode_segment(input: &str) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_adds_the_scheme_default_port() {
        assert_eq!(authority("https://example.com", 443), "example.com:443");
        assert_eq!(authority("https://example.com/", 443), "example.com:443");
        assert_eq!(authority("http://127.0.0.1", 80), "127.0.0.1:80");
        assert_eq!(
            authority("https://example.com:8443", 443),
            "example.com:8443"
        );
        assert_eq!(authority("https://[::1]", 443), "[::1]:443");
        assert_eq!(authority("https://[::1]:8443", 443), "[::1]:8443");
        assert_eq!(
            authority("https://[2001:db8::1]/x", 443),
            "[2001:db8::1]:443"
        );
        assert_eq!(
            tls_host_port("https://[::1]:8443", 443),
            ("::1".into(), 8443)
        );
        assert_eq!(tls_host_port("https://[::1]", 443), ("::1".into(), 443));
        assert_eq!(
            tls_host_port("https://admin.example.com", 443),
            ("admin.example.com".into(), 443)
        );
    }

    #[test]
    fn signing_key_path_of_64_chars_is_still_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("k");
        std::fs::write(&file, format!("{}\n", "ab".repeat(32))).unwrap();
        assert_eq!(
            read_secret(file.to_str().unwrap()).unwrap(),
            "ab".repeat(32)
        );
        assert_eq!(read_secret(&"cd".repeat(32)).unwrap(), "cd".repeat(32));
    }
}
