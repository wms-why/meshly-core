//! The control-plane discovery document this server publishes.
//!
//! `GET /.well-known/meshly-control.json` on the bare base domain returns it;
//! `crates/server/src/http.rs` owns the routing, this module owns the bytes.
//!
//! # Two modes
//!
//! * **Generated** (the default, no `[http].discovery_payload_path`): one
//!   `servers[]` entry describing *this* process — its NodeID, region and dial
//!   hints — assembled from `[http]` at startup and then cached in memory. No
//!   disk I/O and no allocation on the request path.
//! * **Hosted** (`[http].discovery_payload_path`): an externally produced v1
//!   document, validated once and then served **byte for byte**. Re-serialising
//!   it would change the canonical bytes an Ed25519 signature covers, so the
//!   raw file is what goes on the wire. The server never holds the signing key,
//!   which is what keeps "who may sign a control-plane document" a decision
//!   made offline with the key holder.
//!
//! # Why the ETag is over the bytes
//!
//! [`document_etag`] hashes exactly what is served, so a client's
//! `If-None-Match` revalidation is stable across restarts even when the
//! document is `generated_at`-stamped: a hosted payload that has not changed
//! keeps the same tag forever, and a regenerated document only changes tag when
//! a field actually changed.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
use iroh::EndpointId;

use meshly_core_common::canonical_node_id;
use meshly_core_common::config::HttpConfig;
use meshly_core_common::discovery::{
    DISCOVERY_SCHEMA_VERSION, DiscoveryDocument, DiscoveryServerEntry, document_etag, now_unix_secs,
};

/// Refresh interval published in the document and in `Cache-Control`.
///
/// Five minutes: short enough that a server NodeID change (a legitimate
/// reinstall) is noticed within one coffee break, long enough that a fleet of
/// clients is not polling the control plane in a tight loop.
pub const DISCOVERY_TTL_SECS: u64 = 300;

/// Where the served document came from, for the startup log and `--status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoverySource {
    /// Assembled from `[http]` at startup.
    Generated,
    /// Read verbatim from this path.
    Hosted(PathBuf),
}

impl DiscoverySource {
    /// `"generated"` or `"hosted"`: the word an operator greps for.
    pub fn label(&self) -> &'static str {
        match self {
            DiscoverySource::Generated => "generated",
            DiscoverySource::Hosted(_) => "hosted",
        }
    }
}

/// The served document and its `ETag`, built once at startup.
///
/// Shared behind an `Arc` so the HTTP handler clones a pointer, not a body.
#[derive(Debug)]
pub struct DiscoveryPayload {
    body: Bytes,
    etag: String,
    source: DiscoverySource,
}

impl DiscoveryPayload {
    /// Build from `[http]`: hosted payload when configured, else generated.
    ///
    /// Fails rather than serving something a client would reject: a hosted
    /// payload that is not a v1 document, or a generated one whose fields do
    /// not satisfy the schema, must stop the listener from starting.
    pub fn build(http: &HttpConfig, node_id: &EndpointId) -> Result<Self> {
        match &http.discovery_payload_path {
            Some(path) => {
                let bytes = std::fs::read(path)
                    .with_context(|| format!("read discovery payload {}", path.display()))?;
                // Validate now, serve the same bytes later: a re-encode would
                // invalidate any external signature over them.
                DiscoveryDocument::from_slice(&bytes).with_context(|| {
                    format!("validate discovery payload {}", path.display())
                })?;
                Ok(Self {
                    etag: document_etag(&bytes),
                    body: Bytes::from(bytes),
                    source: DiscoverySource::Hosted(path.clone()),
                })
            }
            None => {
                let document = generated_document(http, node_id)?;
                let bytes = serde_json::to_vec(&document)
                    .context("serialize the generated discovery document")?;
                Ok(Self {
                    etag: document_etag(&bytes),
                    body: Bytes::from(bytes),
                    source: DiscoverySource::Generated,
                })
            }
        }
    }

    /// The exact response body.
    pub fn body(&self) -> &Bytes {
        &self.body
    }

    /// The `ETag` header value, already quoted.
    pub fn etag(&self) -> &str {
        &self.etag
    }

    /// Where these bytes came from.
    pub fn source(&self) -> &DiscoverySource {
        &self.source
    }
}

/// The v1 document a default-mode server publishes.
///
/// One entry: this process. `default_server_id` points at it, so a client with
/// no `[server].region` takes it without guessing.
pub fn generated_document(http: &HttpConfig, node_id: &EndpointId) -> Result<DiscoveryDocument> {
    let document = DiscoveryDocument {
        version: DISCOVERY_SCHEMA_VERSION,
        generated_at: now_unix_secs(),
        ttl_secs: DISCOVERY_TTL_SECS,
        default_server_id: http.server_id().to_string(),
        servers: vec![DiscoveryServerEntry {
            id: http.server_id().to_string(),
            name: Some(http.server_name().to_string()),
            node_id: canonical_node_id(node_id),
            region: http.region.clone(),
            public_base_domain: Some(http.base_domain.clone()),
            addrs: http.public_addrs.clone(),
            relay_url: http.relay_url.clone(),
        }],
        signature: None,
    };
    // A config parsed from TOML has already been validated; a config assembled
    // in code (an embedder, a test) has not. Refusing here is the difference
    // between "the server does not start" and "every client refuses the
    // document with a confusing error".
    document
        .validate()
        .context("the generated discovery document is not valid")?;
    Ok(document)
}

/// Build a payload unconditionally, for callers that already checked
/// `[http].discovery`.
pub fn payload_for(http: &HttpConfig, node_id: &EndpointId) -> Result<Arc<DiscoveryPayload>> {
    Ok(Arc::new(DiscoveryPayload::build(http, node_id)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn http() -> HttpConfig {
        HttpConfig {
            base_domain: "mesh.example.com".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            tls_cert: None,
            tls_key: None,
            public_scheme: None,
            trusted_proxy_cidrs: Vec::new(),
            max_request_secs: None,
            require_client_cert: false,
            client_ca_pem: None,
            discovery: true,
            server_id: None,
            server_name: None,
            region: None,
            public_addrs: Vec::new(),
            relay_url: None,
            discovery_payload_path: None,
        }
    }

    #[test]
    fn the_generated_document_describes_this_server() {
        let node_id = node(1);
        let mut cfg = http();
        cfg.region = Some("eu".into());
        cfg.server_name = Some("EU Primary".into());
        cfg.public_addrs = vec!["203.0.113.7:11204".parse().unwrap()];
        cfg.relay_url = Some("https://relay.example.com".into());

        let payload = payload_for(&cfg, &node_id).expect("build the payload");
        assert_eq!(payload.source(), &DiscoverySource::Generated);
        assert_eq!(payload.source().label(), "generated");
        assert!(payload.etag().starts_with('"') && payload.etag().ends_with('"'));

        let doc = DiscoveryDocument::from_slice(payload.body()).expect("valid v1 document");
        assert_eq!(doc.version, DISCOVERY_SCHEMA_VERSION);
        assert_eq!(doc.ttl_secs, DISCOVERY_TTL_SECS);
        assert_eq!(doc.default_server_id, "primary");
        assert_eq!(doc.servers.len(), 1);
        let entry = &doc.servers[0];
        assert_eq!(entry.id, "primary");
        assert_eq!(entry.name.as_deref(), Some("EU Primary"));
        assert_eq!(entry.node_id, canonical_node_id(&node_id));
        assert_eq!(entry.region.as_deref(), Some("eu"));
        assert_eq!(entry.public_base_domain.as_deref(), Some("mesh.example.com"));
        assert_eq!(entry.addrs, cfg.public_addrs);
        assert_eq!(entry.relay_url, cfg.relay_url);
        assert_eq!(doc.signature, None);

        // The selection a client makes with no region is this server.
        let selection = doc.resolve_server(None).expect("select the default");
        assert_eq!(selection.node_id, canonical_node_id(&node_id));
        assert_eq!(selection.addrs, cfg.public_addrs);
    }

    #[test]
    fn a_generated_document_is_stable_within_one_process() {
        // Same `[http]`, same NodeID: only `generated_at` may differ, and the
        // ETag must be over the actual bytes either way.
        let node_id = node(2);
        let cfg = http();
        let first = payload_for(&cfg, &node_id).unwrap();
        let second = payload_for(&cfg, &node_id).unwrap();
        assert_eq!(first.body(), second.body());
        assert_eq!(first.etag(), second.etag());
    }

    #[test]
    fn a_hosted_payload_is_served_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("discovery.json");
        let node_id = node(3);
        // Deliberately non-canonical whitespace and key order: re-serialising
        // would change these bytes, and a signature covers them.
        let raw = format!(
            "{{ \"servers\": [ {{ \"id\": \"a\", \"node_id\": \"{}\" }} ],\n  \
             \"default_server_id\": \"a\", \"version\": 1, \"generated_at\": 7 }}",
            canonical_node_id(&node_id)
        );
        std::fs::write(&path, &raw).unwrap();

        let mut cfg = http();
        cfg.discovery_payload_path = Some(path.clone());
        let payload = payload_for(&cfg, &node_id).unwrap();
        assert_eq!(payload.source(), &DiscoverySource::Hosted(path.clone()));
        assert_eq!(payload.source().label(), "hosted");
        assert_eq!(
            payload.body().as_ref(),
            raw.as_bytes(),
            "the hosted file must be served byte for byte"
        );
        assert_eq!(payload.etag(), document_etag(raw.as_bytes()));
    }

    #[test]
    fn a_broken_hosted_payload_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("discovery.json");
        let mut cfg = http();
        cfg.discovery_payload_path = Some(path.clone());

        // Missing file.
        assert!(payload_for(&cfg, &node(4)).is_err());
        // Not JSON.
        std::fs::write(&path, b"{").unwrap();
        assert!(payload_for(&cfg, &node(4)).is_err());
        // Valid JSON, unsupported version.
        std::fs::write(
            &path,
            br#"{"version":2,"generated_at":1,"default_server_id":"a","servers":[]}"#,
        )
        .unwrap();
        assert!(payload_for(&cfg, &node(4)).is_err());
    }

    #[test]
    fn a_hand_built_config_cannot_publish_an_invalid_document() {
        // `server_id` with a capital violates the schema; the config validator
        // catches it on the TOML path, and this catches the in-code path.
        let mut cfg = http();
        cfg.server_id = Some("Primary".into());
        let err = payload_for(&cfg, &node(5)).expect_err("reject an invalid id");
        assert!(format!("{err:#}").contains("not valid"), "{err:#}");
    }
}
