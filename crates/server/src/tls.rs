//! Shared TLS loader for the public HTTP ingress and the managed admin
//! listener.
//!
//! Both use the same `rustls` + `ring` stack iroh already builds, and pin the
//! provider explicitly so the release matrix never grows a second C/CMake TLS
//! implementation (`aws-lc-rs`).

use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};

/// Load a PEM certificate chain plus private key into a server config.
///
/// ALPN is left for the caller: HTTP/1.1 for both listeners today, but the
/// ingress and the admin plane are separate ports and may diverge.
pub fn load_tls(cert_path: &Path, key_path: &Path) -> Result<Arc<rustls::ServerConfig>> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let cert_bytes = std::fs::read(cert_path)
        .with_context(|| format!("read TLS cert {}", cert_path.display()))?;
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(cert_bytes.as_slice()))
            .collect::<std::result::Result<_, _>>()
            .context("parse TLS certificate chain (PEM)")?;
    if certs.is_empty() {
        anyhow::bail!("TLS cert {} contains no certificates", cert_path.display());
    }

    let key_bytes =
        std::fs::read(key_path).with_context(|| format!("read TLS key {}", key_path.display()))?;
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut BufReader::new(key_bytes.as_slice()))
            .context("parse TLS private key (PEM)")?
            .ok_or_else(|| anyhow::anyhow!("TLS key {} contains no key", key_path.display()))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build rustls server config")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}
