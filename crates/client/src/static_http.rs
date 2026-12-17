//! Static-mode: serve files from a local directory over HTTP/1.1.
//!
//! Flow on each incoming P2P stream:
//!
//! 1. Run the same HMAC handshake as `expose` (AuthNonce / AuthProof / AuthOk).
//! 2. Loop: read one HTTP/1.1 request, resolve the path under `root_dir`,
//!    serve a file or directory listing, write the response, and keep the
//!    stream open for additional requests.
//!
//! Security notes:
//!
//! - Path traversal is blocked by canonicalising the resolved path and
//!   requiring it to be lexically inside `root_dir`. On any failure we
//!   return 400/403 and stop serving it.
//! - Symlinks that point outside `root_dir` are rejected by the same check
//!   after canonicalisation.
//! - We deliberately serve only GET / HEAD. Anything else returns 405.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tracing::{debug, info, warn};

use meshly_core_common::handshake::{ServeContext, ServerHandshake, server_handshake};

use crate::provider::AcceptedSecrets;

/// Description of one HTTP static service.
#[derive(Debug, Clone)]
pub struct StaticSpec {
    pub name: String,
    pub root_dir: PathBuf,
    pub allow_directory_listing: bool,
    /// Secrets a peer may prove; see [`meshly_core_common::handshake::ServeContext`].
    pub accepted_secrets: AcceptedSecrets,
    /// NodeID of the server this client is configured with; the only peer
    /// allowed to use the relay (`AuthRelay`) path.
    pub server_node_id: Option<iroh::EndpointId>,
    /// Whether the config gave this service a `uuid`.
    pub public: bool,
}

/// Per-service ProtocolHandler that serves HTTP/1.1 from `spec.root_dir`.
#[derive(Debug, Clone)]
pub struct StaticHandler {
    pub spec: Arc<StaticSpec>,
}

impl ProtocolHandler for StaticHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        match self.handle(conn).await {
            Ok(()) => Ok(()),
            Err(e) => {
                warn!(service = %self.spec.name, err = %e, "static: session ended with error");
                let boxed: Box<dyn std::error::Error + Send + Sync> = e.into();
                Err(AcceptError::from_boxed(boxed))
            }
        }
    }
}

impl StaticHandler {
    async fn handle(&self, conn: Connection) -> Result<()> {
        info!(service = %self.spec.name, remote = %conn.remote_id().fmt_short(),
            "static: incoming connection");

        // A pooled server→provider connection carries several visitors, so
        // each bi-stream runs its own handshake and its own HTTP loop.
        let spec = self.spec.clone();
        let service = self.spec.name.clone();
        crate::provider::accept_streams(conn, &service, move |conn, send, recv| {
            let spec = spec.clone();
            async move { serve_stream(spec, conn, send, recv).await }
        })
        .await
    }
}

/// Authenticate and serve HTTP/1.1 on exactly one bi-stream.
async fn serve_stream(
    spec: Arc<StaticSpec>,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
) -> Result<()> {
    // 1. Run the shared handshake. This accepts both the HMAC path (group
    //    consumers) and, when the service is public, the server relay path
    //    (`AuthRelay`) — the latter is what makes https://{uuid}.{domain}
    //    work without a shared secret.
    let accepted_secrets = spec.accepted_secrets.snapshot().await;
    let ctx = ServeContext {
        service: &spec.name,
        accepted_secrets: &accepted_secrets,
        server_node_id: spec.server_node_id,
        public: spec.public,
    };
    let (recv, mut send) = match server_handshake(&ctx, conn.remote_id(), send, recv).await {
        ServerHandshake::Authenticated { recv, send } => (recv, send),
        ServerHandshake::Rejected(why) => {
            debug!(service = %spec.name, why, "static: handshake rejected");
            return Ok(());
        }
    };
    debug!(service = %spec.name, "static: auth ok");

    // 2. Serve HTTP requests on this bi-stream until the peer closes.
    //    HTTP/1.1 keeps the connection open by default; we loop serving
    //    requests until EOF.
    // Wrap the recv half in a BufReader so the per-byte parser
    // amortises syscalls: each `fill_buf` returns whatever is
    // already buffered, and `consume` advances without losing data.
    let mut recv = BufReader::new(recv);
    loop {
        match serve_one(&spec, &mut send, &mut recv).await {
            Ok(true) => continue, // served successfully, keep going
            Ok(false) => break,   // peer closed; stop
            Err(e) => {
                warn!(service = %spec.name, err = %e,
                    "static: serve_one failed; closing stream");
                break;
            }
        }
    }

    let _ = send.shutdown().await;
    info!(service = %spec.name, "static: stream closed");
    Ok(())
}

/// Result of `serve_one`:
/// - `Ok(true)`  — request handled; loop wants another
/// - `Ok(false)` — peer closed cleanly (EOF reading request)
/// - `Err(_)`    — protocol / IO error; loop closes
async fn serve_one<W, R>(spec: &StaticSpec, send: &mut W, recv: &mut R) -> Result<bool>
where
    W: AsyncWriteExt + Unpin,
    R: AsyncBufReadExt + Unpin,
{
    serve_one_with_idle_timeout(spec, send, recv, KEEP_ALIVE_IDLE_TIMEOUT).await
}

async fn serve_one_with_idle_timeout<W, R>(
    spec: &StaticSpec,
    send: &mut W,
    recv: &mut R,
    idle_timeout: Duration,
) -> Result<bool>
where
    W: AsyncWriteExt + Unpin,
    R: AsyncBufReadExt + Unpin,
{
    // HTTP/1.1 keep-alive means an idle stream holds a provider permit. Bound
    // the wait so an abandoned connection releases `MAX_STREAMS_PER_CONN`
    // promptly instead of sitting there until the peer eventually disappears.
    let req = match tokio::time::timeout(idle_timeout, read_request(recv)).await {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return Ok(false), // EOF
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            debug!(service = %spec.name, "static: keep-alive idle timeout");
            return Ok(false);
        }
    };
    debug!(service = %spec.name, method = %req.method, path = %req.path,
        "static: request");

    let mut response = match build_response(spec, &req).await {
        Ok(r) => r,
        Err(status) => error_response(status, &req.method, req.keep_alive),
    };
    write_response(send, &mut response).await?;
    Ok(req.keep_alive)
}

// ---------------------------------------------------------------------------
// HTTP parsing (minimal HTTP/1.1, just enough for serving files)
// ---------------------------------------------------------------------------

const MAX_REQUEST_LINE: usize = 8 * 1024;
const MAX_HEADERS: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 0; // we don't accept request bodies (GET/HEAD only)

/// A peer that stops sending headers mid-request must not pin the stream.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle time between keep-alive requests.
const KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounded copy size for streaming a static file to the QUIC send stream.
const FILE_COPY_CHUNK: usize = 16 * 1024;

#[derive(Debug)]
struct Request {
    method: String,
    path: String,
    /// Whether to keep the connection open after this response. The
    /// rules: HTTP/1.1 defaults to keep-alive (peer can opt out with
    /// `Connection: close`); HTTP/1.0 defaults to close (peer can opt
    /// in with `Connection: keep-alive`).
    keep_alive: bool,
}

async fn read_request<R: AsyncBufReadExt + Unpin>(recv: &mut R) -> Result<Option<Request>> {
    // Request line: "METHOD SP PATH SP HTTP/x.y CRLF". Read up to the
    // first `\n` with a hard size cap so a malicious peer cannot make us
    // buffer an unbounded amount before we error out.
    let line_buf = match read_until_limited(recv, b'\n', MAX_REQUEST_LINE).await? {
        Some(b) => b,
        None => return Ok(None),
    };
    let request_line = std::str::from_utf8(&line_buf)
        .with_context(|| "static: non-UTF-8 request line")?
        .trim_end_matches(['\r', '\n']);
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("static: empty request line"))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| anyhow!("static: missing path in request line"))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| anyhow!("static: missing HTTP version"))?;
    if !version.starts_with("HTTP/") {
        return Err(anyhow!("static: bad HTTP version: {version:?}"));
    }

    // Headers: read until \r\n\r\n (we tolerate \n\n too).
    // Headers: read up to the `\r\n\r\n` terminator (we also accept the
    // bare `\n\n` form). Bounded so a runaway client gets a clean error
    // instead of an OOM.
    let header_buf = read_headers_limited(recv, MAX_HEADERS).await?;

    let header_str =
        std::str::from_utf8(&header_buf).with_context(|| "static: non-UTF-8 headers")?;
    let mut content_length: usize = 0;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    for line in header_str.split(['\n']) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v
                    .parse()
                    .with_context(|| format!("static: bad Content-Length {v:?}"))?;
            } else if k.eq_ignore_ascii_case("connection") {
                // Connection is a comma-separated list of tokens; we care
                // about `close` and `keep-alive`.
                for tok in v.split(',') {
                    let tok = tok.trim();
                    if tok.eq_ignore_ascii_case("close") {
                        connection_close = true;
                    } else if tok.eq_ignore_ascii_case("keep-alive") {
                        connection_keep_alive = true;
                    }
                }
            }
        }
    }

    if content_length > MAX_BODY_BYTES {
        return Err(anyhow!(
            "static: request body {content_length} > limit {MAX_BODY_BYTES}"
        ));
    }
    if content_length > 0 {
        // We're GET/HEAD only; drain the body anyway so the stream stays in
        // sync with the peer's frame counter.
        let mut drain = vec![0u8; content_length.min(8192)];
        let mut remaining = content_length;
        while remaining > 0 {
            let take = remaining.min(drain.len());
            recv.read_exact(&mut drain[..take]).await?;
            remaining -= take;
        }
    }

    // HTTP/1.1 defaults to keep-alive (peer can opt out with `Connection: close`).
    // HTTP/1.0 defaults to close (peer must opt in with `Connection: keep-alive`).
    let keep_alive = match version {
        "HTTP/1.1" => !connection_close,
        "HTTP/1.0" => connection_keep_alive,
        _ => false,
    };

    Ok(Some(Request {
        method,
        path,
        keep_alive,
    }))
}

/// Read bytes from `recv` until `delim` is found or `max` bytes are
/// accumulated. Returns `Ok(None)` on clean EOF before any data.
async fn read_until_limited<R: AsyncBufReadExt + Unpin>(
    recv: &mut R,
    delim: u8,
    max: usize,
) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let chunk = recv.fill_buf().await?;
        if chunk.is_empty() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(anyhow!("static: peer closed mid-line"))
            };
        }
        match chunk.iter().position(|&b| b == delim) {
            Some(pos) => {
                let take = pos + 1;
                if buf.len() + take > max {
                    return Err(anyhow!("static: line exceeded {max} bytes"));
                }
                buf.extend_from_slice(&chunk[..take]);
                recv.consume(take);
                return Ok(Some(buf));
            }
            None => {
                if buf.len() + chunk.len() > max {
                    return Err(anyhow!("static: line exceeded {max} bytes"));
                }
                let len = chunk.len();
                buf.extend_from_slice(chunk);
                recv.consume(len);
            }
        }
    }
}

/// Read HTTP headers (up to and including `\r\n\r\n` or `\n\n`) with a
/// hard size cap and an explicit timeout. Returns an explicit error if the cap
/// is hit so we never buffer unbounded data.
async fn read_headers_limited<R: AsyncBufReadExt + Unpin>(
    recv: &mut R,
    max: usize,
) -> Result<Vec<u8>> {
    read_headers_limited_with_timeout(recv, max, HEADER_READ_TIMEOUT).await
}

async fn read_headers_limited_with_timeout<R: AsyncBufReadExt + Unpin>(
    recv: &mut R,
    max: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    match tokio::time::timeout(timeout, read_headers_limited_inner(recv, max)).await {
        Ok(result) => result,
        Err(_) => Err(anyhow!("static: header read timed out")),
    }
}

async fn read_headers_limited_inner<R: AsyncBufReadExt + Unpin>(
    recv: &mut R,
    max: usize,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let chunk = recv.fill_buf().await?;
        if chunk.is_empty() {
            return Err(anyhow!("static: peer closed mid-headers"));
        }

        // Search the accumulated buffer, not just this chunk: `\r\n\r\n`
        // may straddle two QUIC reads. Only append bytes that fit under the
        // cap (the terminator itself is still included when it ends at `max`).
        let old_len = buf.len();
        let allowed = max.saturating_sub(old_len);
        let copy_len = chunk.len().min(allowed);
        buf.extend_from_slice(&chunk[..copy_len]);

        if let Some(end) = find_header_terminator(&buf) {
            // `end` indexes the last byte of the terminator we just copied.
            let consumed_from_chunk = (end + 1).saturating_sub(old_len);
            buf.truncate(end + 1);
            // Anything after the terminator stays in `recv` untouched: the
            // body or a pipelined next request must not be swallowed.
            recv.consume(consumed_from_chunk);
            return Ok(buf);
        }

        if copy_len < chunk.len() {
            // We hit the cap without a terminator; the remainder is ignored
            // because the connection is about to close with a 400/431 error.
            return Err(anyhow!("static: headers exceeded {max} bytes"));
        }

        recv.consume(copy_len);
    }
}

/// Return the index of the LAST byte of the first header-terminator
/// (`\r\n\r\n` or bare `\n\n`) in `buf`, or `None` if absent.
fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    for i in 0..buf.len() {
        // `\r\n\r\n`
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some(i + 3);
        }
        // `\n\n`
        if i + 1 < buf.len() && buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 1);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Response building
// ---------------------------------------------------------------------------

enum ResponseBody {
    /// In-memory error document or directory listing; already complete.
    Bytes(Vec<u8>),
    /// A file already opened before the response headers were written, with
    /// the exact advertised length captured from that same handle.
    File { file: tokio::fs::File, len: u64 },
    /// HEAD: headers only, no body and no file open.
    Empty,
}

struct Response {
    status: u16,
    status_text: &'static str,
    headers: Vec<(String, String)>,
    body: ResponseBody,
}

fn error_response(status: u16, method: &str, keep_alive: bool) -> Response {
    let body_text = match status {
        400 => "400 Bad Request",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        500 => "500 Internal Server Error",
        _ => "Error",
    };
    let advertised_len = body_text.len() + 1;
    let body = if method == "HEAD" {
        ResponseBody::Empty
    } else {
        ResponseBody::Bytes(format!("{body_text}\n").into_bytes())
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    Response {
        status,
        status_text: match status {
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            500 => "Internal Server Error",
            _ => "Error",
        },
        headers: vec![
            ("Content-Type".into(), "text/plain; charset=utf-8".into()),
            ("Content-Length".into(), advertised_len.to_string()),
            ("Connection".into(), conn.into()),
        ],
        body,
    }
}

async fn build_response(spec: &StaticSpec, req: &Request) -> Result<Response, u16> {
    if req.method != "GET" && req.method != "HEAD" {
        return Err(405);
    }

    let conn = if req.keep_alive {
        "keep-alive"
    } else {
        "close"
    };

    // Strip query string and fragment from the path before mapping to disk.
    let raw_path = req.path.split('?').next().unwrap_or(&req.path);
    let raw_path = raw_path.split('#').next().unwrap_or(raw_path);
    let url_decoded = percent_decode(raw_path).map_err(|_| 400u16)?;

    // Canonicalise: resolve relative to root_dir, then check the resulting
    // path is lexically inside root_dir. Blocks ../ escapes and absolute
    // paths. Filesystem work is async so a slow disk cannot block the runtime.
    let root_canon = tokio::fs::canonicalize(&spec.root_dir)
        .await
        .map_err(|_| 500u16)?;
    let joined = if url_decoded.starts_with('/') || url_decoded.is_empty() {
        root_canon.join(url_decoded.trim_start_matches('/'))
    } else {
        // Bare relative paths are treated as if prefixed with `/`.
        root_canon.join(&url_decoded)
    };

    // For directory paths without a trailing slash, we still want to look at
    // the directory itself. For files we look at the file.
    let target = tokio::fs::canonicalize(&joined).await.map_err(|_| 404u16)?;
    if !target.starts_with(&root_canon) {
        return Err(403);
    }

    let meta = tokio::fs::metadata(&target).await.map_err(|_| 404u16)?;
    if meta.is_dir() {
        if !spec.allow_directory_listing {
            return Err(403);
        }
        let body = render_directory_listing(&root_canon, &target)
            .await
            .map_err(|_| 500u16)?;
        let advertised_len = body.len();
        Ok(Response {
            status: 200,
            status_text: "OK",
            headers: vec![
                ("Content-Type".into(), "text/html; charset=utf-8".into()),
                ("Content-Length".into(), advertised_len.to_string()),
                ("Connection".into(), conn.into()),
            ],
            body: if req.method == "HEAD" {
                ResponseBody::Empty
            } else {
                ResponseBody::Bytes(body)
            },
        })
    } else if req.method == "HEAD" {
        // HEAD must advertise the size without opening or reading the file.
        let advertised_len = meta.len();
        Ok(Response {
            status: 200,
            status_text: "OK",
            headers: vec![
                ("Content-Type".into(), guess_content_type(&target).into()),
                ("Content-Length".into(), advertised_len.to_string()),
                ("Connection".into(), conn.into()),
            ],
            body: ResponseBody::Empty,
        })
    } else {
        // Open before writing any header. A file that vanishes or becomes
        // unreadable between canonicalisation and here must produce 403/404,
        // not a 200 followed by a broken body. The length comes from the open
        // handle, so the advertised Content-Length and the bytes streamed come
        // from the same inode state.
        let file = tokio::fs::File::open(&target).await.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => 404u16,
            std::io::ErrorKind::PermissionDenied => 403u16,
            _ => 500u16,
        })?;
        let advertised_len = file.metadata().await.map_err(|_| 500u16)?.len();
        Ok(Response {
            status: 200,
            status_text: "OK",
            headers: vec![
                ("Content-Type".into(), guess_content_type(&target).into()),
                ("Content-Length".into(), advertised_len.to_string()),
                ("Connection".into(), conn.into()),
            ],
            body: ResponseBody::File {
                file,
                len: advertised_len,
            },
        })
    }
}

async fn write_response<W: AsyncWriteExt + Unpin>(send: &mut W, r: &mut Response) -> Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", r.status, r.status_text);
    for (k, v) in &r.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    send.write_all(head.as_bytes()).await?;
    match &mut r.body {
        ResponseBody::Bytes(body) => send.write_all(body).await?,
        ResponseBody::File { file, len } => {
            stream_exact(send, file, *len).await?;
        }
        ResponseBody::Empty => {}
    }
    send.flush().await?;
    Ok(())
}

/// Stream exactly `len` bytes. Ignore growth past the advertised length (so a
/// growing file cannot corrupt the next response on a keep-alive connection),
/// but fail if the file shrinks: fewer bytes than `Content-Length` would leave
/// the peer's framing desynchronised, so the caller must drop the connection.
async fn stream_exact<W: AsyncWriteExt + Unpin>(
    send: &mut W,
    file: &mut tokio::fs::File,
    len: u64,
) -> Result<()> {
    let mut remaining = len;
    let mut buf = vec![0u8; FILE_COPY_CHUNK];
    while remaining > 0 {
        let want = FILE_COPY_CHUNK.min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(anyhow!(
                "static: file truncated while streaming: advertised {len} bytes, {remaining} missing"
            ));
        }
        send.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn percent_decode(s: &str) -> Result<String, ()> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = (bytes[i + 1] as char).to_digit(16).ok_or(())?;
                let lo = (bytes[i + 2] as char).to_digit(16).ok_or(())?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn guess_content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("txt") | Some("md") => "text/plain; charset=utf-8",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

async fn render_directory_listing(root: &Path, dir: &Path) -> std::io::Result<Vec<u8>> {
    let root = root.to_path_buf();
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || render_directory_listing_blocking(&root, &dir))
        .await
        .map_err(|e| std::io::Error::other(format!("directory listing task: {e}")))?
}

fn render_directory_listing_blocking(root: &Path, dir: &Path) -> std::io::Result<Vec<u8>> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);

        // Absolute, percent-encoded URL path from the served root. Encoding
        // `#`, `?`, `%` and spaces is what makes those names clickable; the
        // leading `/` makes nested directories independent of the current
        // document URL.
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let encoded = percent_encode_path(rel);
        let href = if is_dir {
            format!("/{encoded}/")
        } else {
            format!("/{encoded}")
        };
        entries.push((name, is_dir, size, href));
    }
    entries.sort_by(|a, b| {
        // Directories first, then case-insensitive name.
        b.1.cmp(&a.1)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });

    let rel_dir = dir.strip_prefix(root).unwrap_or(dir);
    let title = if rel_dir.as_os_str().is_empty() {
        "/".to_string()
    } else {
        format!("/{}", rel_dir.to_string_lossy())
    };
    let title_html = html_escape(&title);
    let parent_href = if rel_dir.as_os_str().is_empty() {
        None
    } else {
        let parent = rel_dir.parent().unwrap_or(Path::new(""));
        let encoded = percent_encode_path(parent);
        Some(if encoded.is_empty() {
            "/".to_string()
        } else {
            format!("/{encoded}/")
        })
    };

    let mut html = String::with_capacity(1024);
    html.push_str("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">");
    html.push_str(&format!("<title>Index of {title_html}</title>"));
    html.push_str("<style>");
    html.push_str("body{font-family:system-ui,sans-serif;margin:1.5em;max-width:60em}");
    html.push_str("table{border-collapse:collapse;width:100%}");
    html.push_str("th,td{padding:0.3em 0.6em;text-align:left;border-bottom:1px solid #eee}");
    html.push_str("a{text-decoration:none;color:#04c}a:hover{text-decoration:underline}");
    html.push_str(".size{text-align:right;font-variant-numeric:tabular-nums;color:#888}");
    html.push_str("</style></head><body>");
    html.push_str(&format!("<h1>Index of {title_html}</h1>"));
    html.push_str(
        "<table><thead><tr><th>Name</th><th class=\"size\">Size</th></tr></thead><tbody>",
    );

    if let Some(parent_href) = parent_href {
        html.push_str(&format!(
            "<tr><td><a href=\"{}\">../</a></td><td class=\"size\">—</td></tr>",
            html_escape(&parent_href)
        ));
    }
    for (name, is_dir, size, href) in &entries {
        let display_name = if *is_dir {
            format!("{name}/")
        } else {
            name.clone()
        };
        let size_str = if *is_dir {
            "—".to_string()
        } else if *size < 1024 {
            format!("{size} B")
        } else if *size < 1024 * 1024 {
            format!("{:.1} KB", *size as f64 / 1024.0)
        } else {
            format!("{:.1} MB", *size as f64 / 1024.0 / 1024.0)
        };
        html.push_str(&format!(
            "<tr><td><a href=\"{}\">{}</a></td><td class=\"size\">{}</td></tr>",
            html_escape(href),
            html_escape(&display_name),
            size_str,
        ));
    }
    html.push_str("</tbody></table></body></html>");
    Ok(html.into_bytes())
}

/// Percent-encode a path as `/`-separated URL path segments.
fn percent_encode_path(path: &Path) -> String {
    let mut out = String::new();
    for component in path.components() {
        if let Component::Normal(part) = component {
            if !out.is_empty() {
                out.push('/');
            }
            for &byte in part.to_string_lossy().as_bytes() {
                match byte {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                        out.push(byte as char)
                    }
                    _ => {
                        out.push('%');
                        out.push(hex_digit(byte >> 4));
                        out.push(hex_digit(byte & 0x0f));
                    }
                }
            }
        }
    }
    out
}

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'A' + (nibble - 10)) as char,
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn percent_decode_roundtrip() {
        assert_eq!(percent_decode("hello").unwrap(), "hello");
        assert_eq!(percent_decode("hello%20world").unwrap(), "hello world");
        assert_eq!(percent_decode("a%2Bb").unwrap(), "a+b");
        assert_eq!(percent_decode("%E4%B8%AD%E6%96%87").unwrap(), "中文");
        assert!(percent_decode("%").is_err());
        assert!(percent_decode("%2").is_err());
    }

    #[test]
    fn guess_content_type_for_known_extensions() {
        assert_eq!(
            guess_content_type(Path::new("a.html")),
            "text/html; charset=utf-8"
        );
        assert_eq!(guess_content_type(Path::new("a.png")), "image/png");
        assert_eq!(
            guess_content_type(Path::new("a.bin")),
            "application/octet-stream"
        );
    }

    #[test]
    fn html_escapes_special_chars() {
        assert_eq!(html_escape("<a>&\"'"), "&lt;a&gt;&amp;&quot;&#39;");
    }

    /// Drive `serve_one` end-to-end over a duplex pipe and assert the
    /// HTTP response is well-formed and matches expectations.
    #[tokio::test]
    async fn serve_one_handles_get_request() {
        // Build a tempdir with one file + one subdir.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "hi there").unwrap();
        std::fs::create_dir(dir.path().join("subdir")).unwrap();
        std::fs::write(dir.path().join("subdir/inside.txt"), "deep").unwrap();

        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: true,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let req = Request {
            method: "GET".into(),
            path: "/hello.txt".into(),
            keep_alive: false,
        };

        let (a, mut b) = duplex(4096);
        // `a` is the server side; the server reads from `a_recv` and
        // writes to `a_send`. `b` is the client side.
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);
        let spec_clone = spec.clone();
        let req_clone = req;
        let server = tokio::spawn(async move {
            let result = serve_one(&spec_clone, &mut a_send, &mut a_recv).await;
            let _ = a_send.shutdown().await;
            result
        });

        // Client side: write a minimal HTTP/1.1 request and read the response.
        let req_bytes = format!(
            "{} {} HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n",
            req_clone.method, req_clone.path
        );
        b.write_all(req_bytes.as_bytes()).await.unwrap();
        let _ = b.shutdown().await;

        let mut response = Vec::new();
        b.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response).into_owned();

        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "got: {text}");
        assert!(text.contains("Content-Type: text/plain"));
        assert!(text.contains("hi there"));

        let _ = server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn serve_one_blocks_path_traversal() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ok.txt"), "ok").unwrap();
        // Place a sibling file outside the root that we should not be able
        // to fetch.
        let outside_dir = tempfile::tempdir().unwrap();
        std::fs::write(outside_dir.path().join("secret.txt"), "nope").unwrap();

        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let req = Request {
            method: "GET".into(),
            path: format!(
                "/../{}",
                outside_dir.path().file_name().unwrap().to_string_lossy()
            ),
            keep_alive: false,
        };

        let (a, mut b) = duplex(4096);
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);
        let spec_clone = spec;
        let req_clone = req;
        let server = tokio::spawn(async move {
            let r = serve_one(&spec_clone, &mut a_send, &mut a_recv).await;
            let _ = a_send.shutdown().await;
            r
        });

        let req_bytes = format!(
            "{} {} HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n",
            req_clone.method, req_clone.path
        );
        b.write_all(req_bytes.as_bytes()).await.unwrap();
        let _ = b.shutdown().await;

        let mut response = Vec::new();
        b.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response).into_owned();
        // We don't assert a specific code here — the resolver may collapse
        // the traversal into either 404 (path doesn't exist) or 403 (escapes
        // root). Either way the file content must not be served.
        assert!(!text.contains("nope"), "traversal leaked content: {text}");
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_one_rejects_post_with_405() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let req = Request {
            method: "POST".into(),
            path: "/a.txt".into(),
            keep_alive: false,
        };

        let (a, mut b) = duplex(4096);
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);
        let spec_clone = spec;
        let req_clone = req;
        let server = tokio::spawn(async move {
            let r = serve_one(&spec_clone, &mut a_send, &mut a_recv).await;
            let _ = a_send.shutdown().await;
            r
        });

        let req_bytes = format!(
            "{} {} HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n",
            req_clone.method, req_clone.path
        );
        b.write_all(req_bytes.as_bytes()).await.unwrap();
        let _ = b.shutdown().await;

        let mut response = Vec::new();
        b.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response).into_owned();
        assert!(text.starts_with("HTTP/1.1 405"), "got: {text}");
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_one_omits_body_for_head() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "BODY-CONTENT").unwrap();
        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let req = Request {
            method: "HEAD".into(),
            path: "/hello.txt".into(),
            keep_alive: false,
        };

        let (a, mut b) = duplex(4096);
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);
        let spec_clone = spec;
        let req_clone = req;
        let server = tokio::spawn(async move {
            let r = serve_one(&spec_clone, &mut a_send, &mut a_recv).await;
            let _ = a_send.shutdown().await;
            r
        });

        let req_bytes = format!(
            "{} {} HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n",
            req_clone.method, req_clone.path
        );
        b.write_all(req_bytes.as_bytes()).await.unwrap();
        let _ = b.shutdown().await;

        let mut response = Vec::new();
        b.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"));
        assert!(text.contains("Content-Length: 12"));
        assert!(!text.contains("BODY-CONTENT"));
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_one_blocks_directory_listing_when_disabled() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("only.txt"), "x").unwrap();

        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let req = Request {
            method: "GET".into(),
            path: "/".into(),
            keep_alive: false,
        };

        let (a, mut b) = duplex(4096);
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);
        let spec_clone = spec;
        let req_clone = req;
        let server = tokio::spawn(async move {
            let r = serve_one(&spec_clone, &mut a_send, &mut a_recv).await;
            let _ = a_send.shutdown().await;
            r
        });

        let req_bytes = format!(
            "{} {} HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n",
            req_clone.method, req_clone.path
        );
        b.write_all(req_bytes.as_bytes()).await.unwrap();
        let _ = b.shutdown().await;

        let mut response = Vec::new();
        b.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response).into_owned();
        assert!(text.starts_with("HTTP/1.1 403"));
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_one_renders_directory_listing_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        std::fs::write(dir.path().join("b.txt"), "y").unwrap();

        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: true,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let req = Request {
            method: "GET".into(),
            path: "/".into(),
            keep_alive: false,
        };

        let (a, mut b) = duplex(4096);
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);
        let spec_clone = spec;
        let req_clone = req;
        let server = tokio::spawn(async move {
            let r = serve_one(&spec_clone, &mut a_send, &mut a_recv).await;
            let _ = a_send.shutdown().await;
            r
        });

        let req_bytes = format!(
            "{} {} HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n",
            req_clone.method, req_clone.path
        );
        b.write_all(req_bytes.as_bytes()).await.unwrap();
        let _ = b.shutdown().await;

        let mut response = Vec::new();
        b.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"));
        assert!(text.contains("text/html"));
        assert!(text.contains("a.txt"));
        assert!(text.contains("b.txt"));
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn read_request_parses_connection_keep_alive_for_http11() {
        let (_a, b) = duplex(4096);
        let (_a_recv, mut a_send) = tokio::io::split(_a);
        let writer = tokio::spawn(async move {
            a_send
                .write_all(b"GET /foo HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
                .await
                .unwrap();
            let _ = a_send.shutdown().await;
        });

        let req = read_request(&mut BufReader::new(b))
            .await
            .unwrap()
            .expect("got request");
        writer.await.unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/foo");
        assert!(req.keep_alive, "HTTP/1.1 default is keep-alive");
    }

    #[tokio::test]
    async fn read_request_parses_connection_close_for_http11() {
        let (_a, b) = duplex(4096);
        let (_a_recv, mut a_send) = tokio::io::split(_a);
        let writer = tokio::spawn(async move {
            a_send
                .write_all(b"GET /foo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let _ = a_send.shutdown().await;
        });

        let req = read_request(&mut BufReader::new(b))
            .await
            .unwrap()
            .expect("got request");
        writer.await.unwrap();
        assert!(!req.keep_alive);
    }

    #[tokio::test]
    async fn read_request_defaults_http10_to_close() {
        let (_a, b) = duplex(4096);
        let (_a_recv, mut a_send) = tokio::io::split(_a);
        let writer = tokio::spawn(async move {
            a_send
                .write_all(b"GET /foo HTTP/1.0\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            let _ = a_send.shutdown().await;
        });

        let req = read_request(&mut BufReader::new(b))
            .await
            .unwrap()
            .expect("got request");
        writer.await.unwrap();
        assert!(!req.keep_alive, "HTTP/1.0 default is close");
    }

    #[tokio::test]
    async fn read_request_opts_in_http10_with_keep_alive() {
        let (_a, b) = duplex(4096);
        let (_a_recv, mut a_send) = tokio::io::split(_a);
        let writer = tokio::spawn(async move {
            a_send
                .write_all(b"GET /foo HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
                .await
                .unwrap();
            let _ = a_send.shutdown().await;
        });

        let req = read_request(&mut BufReader::new(b))
            .await
            .unwrap()
            .expect("got request");
        writer.await.unwrap();
        assert!(req.keep_alive);
    }

    #[tokio::test]
    async fn serve_one_echoes_keep_alive_in_response_header() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "BODY").unwrap();
        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let req = Request {
            method: "GET".into(),
            path: "/hello.txt".into(),
            keep_alive: true,
        };

        let (a, mut b) = duplex(4096);
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);
        let server = tokio::spawn(async move {
            let r = serve_one(&spec, &mut a_send, &mut a_recv).await;
            let _ = a_send.shutdown().await;
            r
        });

        let req_bytes = format!(
            "{} {} HTTP/1.1\r\nHost: example\r\n\r\n",
            req.method, req.path
        );
        b.write_all(req_bytes.as_bytes()).await.unwrap();
        let _ = b.shutdown().await;

        let mut response = Vec::new();
        b.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response).into_owned();
        assert!(text.contains("Connection: keep-alive"));
        assert!(text.starts_with("HTTP/1.1 200"));
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn read_until_limited_rejects_runaway_line() {
        // Feed 9 KiB of non-newline bytes and confirm the helper bails
        // out instead of buffering forever.
        let (_client, mut server) = tokio::io::duplex(16 * 1024);
        let payload = vec![b'X'; 9 * 1024];
        let value = payload.clone();
        let writer = tokio::spawn(async move {
            server.write_all(&value).await.unwrap();
        });
        let err = read_until_limited(&mut BufReader::new(_client), b'\n', 8 * 1024)
            .await
            .unwrap_err();
        writer.abort();
        assert!(format!("{err:#}").contains("line exceeded"));
    }

    #[tokio::test]
    async fn read_headers_limited_rejects_runaway_headers() {
        let (_client, mut server) = tokio::io::duplex(16 * 1024);
        let mut payload = Vec::new();
        // 16 KiB of headers with no terminator.
        for _ in 0..(16 * 1024 / 5) {
            payload.extend_from_slice(b"X: y\r\n");
        }
        let n = payload.len();
        assert!(n > 8 * 1024);
        let writer = tokio::spawn(async move {
            server.write_all(&payload).await.unwrap();
        });
        let err = read_headers_limited(&mut BufReader::new(_client), 8 * 1024)
            .await
            .unwrap_err();
        writer.abort();
        assert!(format!("{err:#}").contains("headers exceeded"));
    }

    // -- S0-09: parsing, streaming, timeouts, listing hardenng ------------

    #[tokio::test]
    async fn read_request_handles_byte_by_byte_and_split_terminator() {
        let (mut client, server) = duplex(1024);
        let mut recv = BufReader::new(server);
        let request = b"GET /foo HTTP/1.1\r\nHost: example\r\nX-Test: yes\r\n\r\n";
        let writer = tokio::spawn(async move {
            // One byte per write: every possible `\r\n\r\n` boundary is split.
            for byte in request.iter().copied() {
                client.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });

        let req = read_request(&mut recv)
            .await
            .unwrap()
            .expect("complete request");
        writer.await.unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/foo");
        assert!(req.keep_alive);
    }

    #[tokio::test]
    async fn read_request_preserves_pipelined_and_body_bytes() {
        let (mut client, server) = duplex(4096);
        let mut recv = BufReader::new(server);
        client
            .write_all(b"GET /one HTTP/1.1\r\nHost: x\r\n\r\nGET /two HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();

        let first = read_request(&mut recv).await.unwrap().unwrap();
        let second = read_request(&mut recv).await.unwrap().unwrap();
        assert_eq!(first.path, "/one");
        assert_eq!(second.path, "/two");
    }

    #[tokio::test]
    async fn header_read_timeout_is_enforced() {
        // The peer stays alive but never sends a header terminator.
        let (_client, server) = duplex(64);
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            read_headers_limited_with_timeout(
                &mut BufReader::new(server),
                1024,
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("helper must return, not hang")
        .unwrap_err();
        assert!(format!("{err:#}").contains("timed out"));
    }

    #[tokio::test]
    async fn idle_keep_alive_wait_closes_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let (a, mut client) = duplex(4096);
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);

        client
            .write_all(b"GET /a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let first =
            serve_one_with_idle_timeout(&spec, &mut a_send, &mut a_recv, Duration::from_millis(50))
                .await
                .unwrap();
        assert!(
            first,
            "first request is served and keeps the connection alive"
        );

        let start = std::time::Instant::now();
        let second =
            serve_one_with_idle_timeout(&spec, &mut a_send, &mut a_recv, Duration::from_millis(50))
                .await
                .unwrap();
        assert!(!second, "an idle keep-alive connection closes");
        assert!(start.elapsed() >= Duration::from_millis(40));
        let _ = client.shutdown().await;
    }

    #[tokio::test]
    async fn serve_one_streams_a_multi_chunk_file() {
        let dir = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.path().join("big.bin"), &payload).unwrap();
        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let (a, mut client) = duplex(4096);
        let (a_recv, mut a_send) = tokio::io::split(a);
        let mut a_recv = BufReader::new(a_recv);
        let server = tokio::spawn(async move {
            let r = serve_one(&spec, &mut a_send, &mut a_recv).await;
            let _ = a_send.shutdown().await;
            r
        });

        client
            .write_all(b"GET /big.bin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let split = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header terminator")
            + 4;
        assert_eq!(
            &response[split..],
            &payload[..],
            "streamed file body differs"
        );
        // `Connection: close` is honoured, so the loop reports "do not keep
        // serving this stream" rather than an error.
        assert!(!server.await.unwrap().unwrap());
    }

    async fn capture_response(resp: Response) -> (Result<()>, Vec<u8>) {
        let (mut server, mut client) = duplex(4096);
        let task = tokio::spawn(async move {
            let mut resp = resp;
            let result = write_response(&mut server, &mut resp).await;
            let _ = server.shutdown().await;
            result
        });
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.unwrap();
        (task.await.unwrap(), bytes)
    }

    #[tokio::test]
    async fn file_response_is_capped_at_the_advertised_content_length() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grows.txt");
        std::fs::write(&path, b"0123456789").unwrap();
        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };

        let resp = build_response(
            &spec,
            &Request {
                method: "GET".into(),
                path: "/grows.txt".into(),
                keep_alive: true,
            },
        )
        .await
        .unwrap();
        let ResponseBody::File { len, .. } = &resp.body else {
            panic!("GET regular file must be opened in build_response");
        };
        assert_eq!(*len, 10);

        // Grow the same inode after build_response captured the length. The
        // response must still stop at Content-Length, not leak the extra bytes
        // into the next keep-alive response.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"EXTRA")
            .unwrap();

        let (result, bytes) = capture_response(resp).await;
        result.expect("a grown file is capped, not an error");
        let split = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header terminator")
            + 4;
        assert!(
            String::from_utf8_lossy(&bytes[..split]).contains("Content-Length: 10")
        );
        assert_eq!(&bytes[split..], b"0123456789");
    }

    #[tokio::test]
    async fn file_truncated_during_streaming_is_a_clean_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shrinks.txt");
        std::fs::write(&path, b"0123456789").unwrap();
        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };

        let resp = build_response(
            &spec,
            &Request {
                method: "GET".into(),
                path: "/shrinks.txt".into(),
                keep_alive: true,
            },
        )
        .await
        .unwrap();
        assert!(matches!(resp.body, ResponseBody::File { len: 10, .. }));

        // Truncate the same inode after the headers' length was captured.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(4)
            .unwrap();

        let (result, bytes) = capture_response(resp).await;
        let err = result.expect_err("short body must fail the response task");
        assert!(
            format!("{err:#}").contains("truncated while streaming"),
            "unexpected error: {err:#}"
        );
        let split = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header terminator")
            + 4;
        assert_eq!(&bytes[split..], b"0123", "only available bytes were sent");
    }

    #[tokio::test]
    async fn directory_listing_escapes_title_and_h1_and_absolutizes_hrefs() {
        let dir = tempfile::tempdir().unwrap();
        // Windows forbids `<`, `>`, `?`, `*`, `:` in file names; keep an ampersand/space case
        // there so the HTML-escape and href-encoding assertions still run on every platform.
        let (evil, escaped_evil, special, special_href) = if cfg!(windows) {
            (
                "img src=x & onerror=alert(1)",
                "img src=x &amp; onerror=alert(1)",
                "a b#%.txt",
                "a%20b%23%25.txt",
            )
        } else {
            (
                "<img src=x onerror=alert(1)>",
                "&lt;img src=x onerror=alert(1)&gt;",
                "a b#?%.txt",
                "a%20b%23%3F%25.txt",
            )
        };
        let sub = dir.path().join("sub dir");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join(special), "x").unwrap();
        std::fs::create_dir(sub.join("nested dir")).unwrap();
        let evil_dir = dir.path().join(evil);
        std::fs::create_dir(&evil_dir).unwrap();

        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().to_path_buf(),
            allow_directory_listing: true,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };

        let evil_path = format!("/{}/", percent_encode_path(Path::new(evil)));
        let resp = build_response(
            &spec,
            &Request {
                method: "GET".into(),
                path: evil_path,
                keep_alive: false,
            },
        )
        .await
        .unwrap();
        let ResponseBody::Bytes(body) = resp.body else {
            panic!("listing must be an in-memory body");
        };
        let html = String::from_utf8(body).unwrap();
        assert!(html.contains(&format!("<title>Index of /{escaped_evil}</title>")));
        assert!(html.contains(&format!("<h1>Index of /{escaped_evil}</h1>")));
        assert!(!html.contains(evil), "raw name leaked without escaping");

        let resp = build_response(
            &spec,
            &Request {
                method: "GET".into(),
                path: "/sub%20dir/".into(),
                keep_alive: false,
            },
        )
        .await
        .unwrap();
        let ResponseBody::Bytes(body) = resp.body else {
            panic!("listing must be an in-memory body");
        };
        let html = String::from_utf8(body).unwrap();
        assert!(
            html.contains(&format!("href=\"/sub%20dir/{special_href}\"")),
            "special filename href missing or not encoded: {html}"
        );
        assert!(html.contains("href=\"/sub%20dir/nested%20dir/\""));
        assert!(html.contains("href=\"/\""), "parent link must be absolute");
    }

    #[tokio::test]
    async fn missing_root_dir_returns_500_instead_of_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let spec = StaticSpec {
            name: "files".into(),
            root_dir: dir.path().join("missing-root"),
            allow_directory_listing: false,
            accepted_secrets: vec![b"unused".to_vec()].into(),
            server_node_id: Some(iroh::SecretKey::generate().public()),
            public: false,
        };
        let status = match build_response(
            &spec,
            &Request {
                method: "GET".into(),
                path: "/".into(),
                keep_alive: false,
            },
        )
        .await
        {
            Ok(_) => panic!("missing root_dir must be a 5xx response, not a 200"),
            Err(status) => status,
        };
        assert_eq!(status, 500);
    }
}
