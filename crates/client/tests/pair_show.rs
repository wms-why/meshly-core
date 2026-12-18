//! `pair show` payload construction, exercised at the library level so it
//! needs no process or QR renderer.

use meshly_core_client::pair::invite_for_published_service;
use meshly_core_common::config::ClientConfig;
use meshly_core_common::invite::{InviteKind, decode_invite, encode};

const SERVER: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";

#[test]
fn pair_show_builds_group_password_invite_for_join_config() {
    let cfg = ClientConfig::load_from_str(&format!(
        r#"
[server]
node_id = "{SERVER}"

[[join]]
name = "home"
password = "home-password"

[[expose]]
name = "nas-web"
local_addr = "127.0.0.1:8080"
shared_secret = "svc-secret"
"#
    ))
    .expect("valid join config");

    let payload = invite_for_published_service(
        &cfg,
        None,
        Some("127.0.0.1:18080".into()),
        Some("lab".into()),
        None,
        Vec::new(),
        None,
    )
    .expect("pair show builds a service invite");

    assert_eq!(payload.kind(), InviteKind::Service);
    assert_eq!(payload.service(), Some("nas-web"));
    assert_eq!(payload.group(), Some("home"));
    assert_eq!(payload.password(), Some("home-password"));
    assert_eq!(payload.service_kind(), Some("tcp"));
    assert_eq!(payload.server_node_id(), SERVER);
    assert_eq!(payload.label(), Some("lab"));

    // The emitted code decodes back to the same group + password invite.
    let text = encode(&payload).expect("encode");
    let decoded = decode_invite(&text).expect("decode");
    assert_eq!(decoded, payload);
}

#[test]
fn pair_show_requires_group_when_multiple_joins_are_configured() {
    let cfg = ClientConfig::load_from_str(&format!(
        r#"
[server]
node_id = "{SERVER}"

[[join]]
name = "home"
password = "home-password"

[[join]]
name = "office"
password = "office-password"

[[ssh]]
name = "shell"
local_addr = "127.0.0.1:22"
shared_secret = "svc-secret"
groups = ["*"]
"#
    ))
    .expect("valid multi-join config");

    let err = invite_for_published_service(&cfg, None, None, None, None, Vec::new(), None)
        .expect_err("multiple joins require --group");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("--group"), "{rendered}");
    assert!(rendered.contains("home"), "{rendered}");
    assert!(rendered.contains("office"), "{rendered}");

    let payload =
        invite_for_published_service(&cfg, None, None, None, Some("office"), Vec::new(), None)
            .expect("selected join");
    assert_eq!(payload.group(), Some("office"));
    assert_eq!(payload.password(), Some("office-password"));
    assert_eq!(payload.service_kind(), Some("ssh"));
}

#[test]
fn pair_show_carries_discovery_url_for_join_and_legacy_configs() {
    let join_cfg = ClientConfig::load_from_str(&format!(
        r#"
[server]
url = "https://mesh.example.com"
node_id = "{SERVER}"

[[join]]
name = "home"
password = "home-password"

[[provide]]
kind = "tcp"
name = "nas-web"
local_addr = "127.0.0.1:8080"
shared_secret = "svc-secret"
"#
    ))
    .expect("valid join config with url");
    let join = invite_for_published_service(&join_cfg, None, None, None, None, Vec::new(), None)
        .expect("join invite");
    assert_eq!(join.url(), Some("https://mesh.example.com"));
    assert_eq!(decode_invite(&encode(&join).unwrap()).unwrap(), join);

    let legacy_cfg = ClientConfig::load_from_str(&format!(
        r#"
group_token = "tok"

[server]
url = "https://mesh.example.com"
node_id = "{SERVER}"

[[provide]]
kind = "tcp"
name = "nas-web"
local_addr = "127.0.0.1:8080"
shared_secret = "svc-secret"
"#
    ))
    .expect("valid legacy config with url");
    let legacy =
        invite_for_published_service(&legacy_cfg, None, None, None, None, Vec::new(), None)
            .expect("legacy invite");
    assert!(legacy.direct_provider().is_none());
    assert_eq!(legacy.url(), Some("https://mesh.example.com"));
    assert_eq!(decode_invite(&encode(&legacy).unwrap()).unwrap(), legacy);
}

#[test]
fn pair_show_direct_invite_never_carries_a_discovery_url() {
    let cfg = ClientConfig::load_from_str(&format!(
        r#"
[server]
url = "https://mesh.example.com"
node_id = "{SERVER}"

[[provide]]
kind = "tcp"
name = "nas-web"
local_addr = "127.0.0.1:8080"
shared_secret = "svc-secret"
"#
    ))
    .expect("valid group-less config with url");
    let payload = invite_for_published_service(&cfg, None, None, None, None, Vec::new(), None)
        .expect("direct invite");
    assert!(payload.direct_provider().is_some());
    assert_eq!(payload.url(), None);
}

#[test]
fn pair_show_reports_an_oversized_payload_actionably() {
    let cfg = ClientConfig::load_from_str(&format!(
        r#"
[server]
node_id = "{SERVER}"

[[join]]
name = "home"
password = "home-password"

[[expose]]
name = "nas-web"
local_addr = "127.0.0.1:8080"
shared_secret = "{}"
"#,
        "x".repeat(2048)
    ))
    .expect("valid join config with a long secret");

    let err = invite_for_published_service(&cfg, None, None, None, None, Vec::new(), None)
        .expect_err("oversized invite must be rejected");
    let rendered = format!("{err:#}");
    assert!(rendered.contains("1024"), "{rendered}");
    assert!(rendered.contains("shared_secret"), "{rendered}");
    assert!(rendered.contains("addrs"), "{rendered}");
}
