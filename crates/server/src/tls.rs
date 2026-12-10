//! Shared TLS loader for the public HTTP ingress and the managed admin
//! listener.
//!
//! Both use the same `rustls` + `ring` stack iroh already builds, and pin the
//! provider explicitly so the release matrix never grows a second C/CMake TLS
//! implementation (`aws-lc-rs`).
//!
//! # Client certificates (origin authentication)
//!
//! The public ingress can demand a client certificate on every connection
//! (Cloudflare's **Authenticated Origin Pulls**). That is how a listener that
//! terminates the public TLS itself proves a connection really came from
//! Cloudflare. A listener behind its own reverse proxy does not do that: it
//! trusts the peer address instead via `[http].trusted_proxy_cidrs`, which is
//! the two independent trust sources `http::is_trusted_proxy` implements. The
//! admin listener never asks for a client certificate — its callers are the
//! operator's own tooling.
//!
//! The trust anchor defaults to the Cloudflare Origin Pull CA, inlined as the
//! asset at `assets/cloudflare-origin-pull-ca.pem` (`include_str!`, the same
//! "baked-in public key" pattern `common::update::MINISIGN_PUBLIC_KEY` uses).
//! **Only the CA certificate is inlined — never a private key.**

use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;

/// PEM of the Cloudflare Origin Pull CA (`origin-pull.cloudflare.net`), the
/// issuer of the client certificate Cloudflare presents to a proxied origin.
///
/// Fingerprint (SHA-256) at the time of writing:
/// `9A:1A:C2:B4:BE:15:F9:F2:7E:EE:20:A7:34:CB:A4:E9:89:8F:61:00:1B:3B:D7:C8:4B:69:B5:6A:3E:25:A2:B9`,
/// valid until 2029-11-01. Rotate by replacing the asset, not by disabling
/// verification.
pub const CLOUDFLARE_ORIGIN_PULL_CA_PEM: &str =
    include_str!("../assets/cloudflare-origin-pull-ca.pem");

/// Load a PEM certificate chain plus private key into a server config that
/// does **not** request a client certificate.
///
/// This is the admin listener's loader, and it is what the ingress uses when
/// `[http].require_client_cert = false`. ALPN is left for the caller:
/// HTTP/1.1 for both listeners today, but the ingress and the admin plane are
/// separate ports and may diverge.
pub fn load_tls(cert_path: &Path, key_path: &Path) -> Result<Arc<rustls::ServerConfig>> {
    server_config(cert_path, key_path, None)
}

/// Same as [`load_tls`], but **require** a client certificate that chains to
/// one of `roots`.
///
/// A connection without a certificate, or with one that does not verify
/// against `roots`, fails during the TLS handshake — there is no
/// "unauthenticated but allowed" mode and no exemption for loopback or a
/// particular source address.
pub fn load_tls_with_client_auth(
    cert_path: &Path,
    key_path: &Path,
    roots: RootCertStore,
) -> Result<Arc<rustls::ServerConfig>> {
    server_config(cert_path, key_path, Some(roots))
}

fn server_config(
    cert_path: &Path,
    key_path: &Path,
    client_roots: Option<RootCertStore>,
) -> Result<Arc<rustls::ServerConfig>> {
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

    // Pin `ring`; never let a feature unification bring in `aws-lc-rs`.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?;
    let builder = match client_roots {
        // `builder(..)` (not `dangerous()`): the standard webpki verifier
        // accepts a real CA like Cloudflare's Origin Pull CA. If a future CA
        // stops satisfying webpki (EKU / basic constraints), the failure is
        // loud here at startup rather than silently downgraded.
        Some(roots) => {
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .context("build TLS client certificate verifier (client CA rejected)")?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder
        .with_single_cert(certs, key)
        .context("build rustls server config")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Trust roots for client certificates: the built-in Cloudflare Origin Pull
/// CA.
pub fn builtin_client_roots() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(
        rustls_pemfile::certs(&mut BufReader::new(
            CLOUDFLARE_ORIGIN_PULL_CA_PEM.as_bytes(),
        ))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse the built-in Cloudflare Origin Pull CA (PEM)")?,
    );
    if added == 0 || ignored > 0 {
        anyhow::bail!(
            "built-in Cloudflare Origin Pull CA: {added} usable certificate(s), {ignored} rejected"
        );
    }
    Ok(roots)
}

/// Trust roots for client certificates: an operator-supplied PEM bundle
/// (`[http].client_ca_pem`).
pub fn load_client_roots(path: &Path) -> Result<RootCertStore> {
    let bytes =
        std::fs::read(path).with_context(|| format!("read client CA bundle {}", path.display()))?;
    let certs = rustls_pemfile::certs(&mut BufReader::new(bytes.as_slice()))
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parse client CA bundle {} (PEM)", path.display()))?;
    if certs.is_empty() {
        anyhow::bail!(
            "client CA bundle {} contains no certificates",
            path.display()
        );
    }
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        anyhow::bail!(
            "client CA bundle {}: no usable certificate ({ignored} rejected)",
            path.display()
        );
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_ca_parses_to_at_least_one_certificate() {
        let roots = builtin_client_roots().expect("built-in Cloudflare CA must parse");
        assert!(
            !roots.is_empty(),
            "expected at least one trust anchor, got {}",
            roots.len()
        );
    }

    /// The direct `WebPkiClientVerifier` (not `dangerous()`) must accept the
    /// Cloudflare Origin Pull CA. If this ever fails, the ingress would need
    /// the hand-rolled fallback described in `docs/public-http.md`.
    #[test]
    fn webpki_client_verifier_accepts_the_builtin_ca() {
        let roots = builtin_client_roots().unwrap();
        // The loader always pins `ring`; only one provider feature is on, so
        // pass it explicitly rather than installing a process-global default.
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .expect("webpki must accept the Cloudflare Origin Pull CA");
        // Mandatory client auth: no "optional" downgrade.
        assert!(verifier.offer_client_auth(), "client auth must be offered");
        assert!(
            verifier.client_auth_mandatory(),
            "a client certificate must be required, not merely requested"
        );
        assert!(
            !verifier.supported_verify_schemes().is_empty(),
            "the verifier must accept at least one signature scheme"
        );
    }

    #[test]
    fn client_ca_bundle_must_contain_a_certificate() {
        let dir = std::env::temp_dir().join(format!("meshly-tls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, b"# no certificates here\n").unwrap();
        let err = load_client_roots(&empty).unwrap_err().to_string();
        assert!(err.contains("no certificates"), "{err}");
        assert!(load_client_roots(&dir.join("missing.pem")).is_err());
        // The built-in bundle is a valid operator bundle too.
        let good = dir.join("cloudflare.pem");
        std::fs::write(&good, CLOUDFLARE_ORIGIN_PULL_CA_PEM).unwrap();
        assert_eq!(load_client_roots(&good).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- a real handshake over a socket: cert required ---------------------

    struct TestPki {
        /// Kept alive so the PEM files exist for the handshake.
        _dir: tempfile::TempDir,
        server_cert: std::path::PathBuf,
        server_key: std::path::PathBuf,
        /// The CA as a PEM file, i.e. exactly what `[http].client_ca_pem` is.
        ca_pem_path: std::path::PathBuf,
        ca_der: CertificateDer<'static>,
        client_cert: CertificateDer<'static>,
        client_key: PrivateKeyDer<'static>,
    }

    fn test_pki() -> TestPki {
        use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};

        let dir = tempfile::tempdir().unwrap();
        // A throwaway CA, plus a server and a client certificate under it.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "meshly test origin CA");
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let server_key = KeyPair::generate().unwrap();
        let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server = server_params.signed_by(&server_key, &ca, &ca_key).unwrap();

        let client_key = KeyPair::generate().unwrap();
        let mut client_params = CertificateParams::new(vec!["edge.example".to_string()]).unwrap();
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client = client_params.signed_by(&client_key, &ca, &ca_key).unwrap();

        let server_cert = dir.path().join("server.crt");
        let server_key_path = dir.path().join("server.key");
        let ca_pem_path = dir.path().join("ca.pem");
        std::fs::write(&server_cert, server.pem()).unwrap();
        std::fs::write(&server_key_path, server_key.serialize_pem()).unwrap();
        std::fs::write(&ca_pem_path, ca.pem()).unwrap();

        TestPki {
            _dir: dir,
            server_cert,
            server_key: server_key_path,
            ca_pem_path,
            ca_der: ca.der().clone(),
            client_cert: client.der().clone(),
            client_key: PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
        }
    }

    fn client_config(pki: &TestPki, with_cert: bool) -> Arc<rustls::ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca_der.clone()).unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let builder = if with_cert {
            builder
                .with_client_auth_cert(vec![pki.client_cert.clone()], pki.client_key.clone_key())
                .unwrap()
        } else {
            builder.with_no_client_auth()
        };
        let mut cfg = builder;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    /// One handshake against `load_tls_with_client_auth`: the server side and
    /// the client side result.
    async fn handshake(
        server_cfg: Arc<rustls::ServerConfig>,
        client_cfg: Arc<rustls::ClientConfig>,
    ) -> (Result<(), String>, Result<(), String>) {
        use tokio_rustls::TlsAcceptor;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(server_cfg)
                .accept(tcp)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio_rustls::TlsConnector::from(client_cfg).connect(name, tcp),
        )
        .await
        .expect("client handshake timed out")
        .map(|_| ())
        .map_err(|e| e.to_string());
        let server = tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("server handshake timed out")
            .expect("server task panicked");
        (server, client)
    }

    #[tokio::test]
    async fn a_client_certificate_from_the_ca_is_accepted() {
        let pki = test_pki();
        let roots = load_client_roots(&pki.ca_pem_path).unwrap();
        let server = load_tls_with_client_auth(&pki.server_cert, &pki.server_key, roots).unwrap();
        let (server_res, client_res) = handshake(server, client_config(&pki, true)).await;
        assert!(
            server_res.is_ok(),
            "server rejected a valid client certificate: {server_res:?}"
        );
        assert!(
            client_res.is_ok(),
            "client rejected the server certificate: {client_res:?}"
        );
    }

    /// The whole point of `require_client_cert`: a connection that presents no
    /// certificate never becomes an HTTP connection. Assert on the **server**,
    /// which is the refusing side (a TLS 1.3 client can believe its handshake
    /// finished before it reads the alert).
    #[tokio::test]
    async fn a_client_without_a_certificate_is_refused() {
        let pki = test_pki();
        let roots = load_client_roots(&pki.ca_pem_path).unwrap();
        let server = load_tls_with_client_auth(&pki.server_cert, &pki.server_key, roots).unwrap();
        let (server_res, _client_res) = handshake(server, client_config(&pki, false)).await;
        assert!(
            server_res.is_err(),
            "a connection without a client certificate was accepted"
        );
    }
}
