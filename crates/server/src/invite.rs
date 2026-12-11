//! `meshly-core-server invite`: build and render `meshly2.` invite codes.
//!
//! One command covers the three things an operator hands to a client
//! (`the connection architecture notes` §5):
//!
//! * no `--group` → `kind = "server"`: "connect to this control plane";
//! * `--group <name>` → `kind = "group"`: the same, plus a `[[join]]` group.
//!
//! The codec, the schema and every validation rule live in
//! [`meshly_core_common::invite`]; this module only decides *what* to put in the
//! payload and *how* to print it. `main.rs` prints the resulting string and
//! nothing else, which is what makes the output assertable in a test.
//!
//! # Zero knowledge about group passwords
//!
//! A running server keeps only the derived `scope_key` for a group it learned
//! at runtime, and a group configured with `group_token` never had a password
//! at all. There is no way back from either to a password, so a `group` invite
//! is only ever built from:
//!
//! * the plaintext `password` of a static `[[group]]` in `server.toml`, or
//! * a password the operator supplies (`--password-stdin` / `--password`).
//!
//! Anything else is a clear error, never a guess and never a `scope_key`
//! dressed up as a password.

use std::net::SocketAddr;

use anyhow::{Context, Result, bail};
use iroh::EndpointId;

use meshly_core_common::canonical_node_id;
use meshly_core_common::config::ServerConfig;
use meshly_core_common::invite::{
    self, GroupInvite, INVITE_SCHEMA_VERSION, InvitePayload, ServerInvite,
};

/// What the operator asked for on the command line. Defaults are "derive
/// everything from `server.toml`".
#[derive(Debug, Clone, Default)]
pub struct InviteRequest {
    /// Explicit `--url`: the control plane's Discovery URL.
    pub url: Option<String>,
    /// `--no-url`: never derive a URL, produce an identity-only code.
    pub no_url: bool,
    /// Explicit `--addr` hints (repeatable). Empty inherits
    /// `[http].public_addrs`.
    pub addrs: Vec<SocketAddr>,
    /// Explicit `--relay`. `None` inherits `[http].relay_url`.
    pub relay: Option<String>,
    /// `--label`: a human-readable hint shown by the importing client.
    pub label: Option<String>,
    /// `--group`: emit a `kind = "group"` code for this group.
    pub group: Option<String>,
    /// A password supplied out of band (`--password` / `--password-stdin`).
    pub password: Option<String>,
}

/// How to print the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum InviteFormat {
    /// The bare `meshly2.…` string.
    Uri,
    /// One copy-pasteable command: `meshly import meshly2.…`.
    Cmd,
    /// An ANSI QR code for the terminal.
    Qr,
    /// A standalone SVG document.
    Svg,
}

/// Error-correction level for generated codes.
///
/// `M` (~15% damage tolerance) is what the client's pairing QR uses: the level
/// you can photograph off a screen at an angle.
const ERROR_CORRECTION: qrcode::EcLevel = qrcode::EcLevel::M;

/// Build, render and newline-terminate the code for one invocation.
pub fn compose(
    cfg: &ServerConfig,
    node_id: &EndpointId,
    request: &InviteRequest,
    format: InviteFormat,
) -> Result<String> {
    let payload = build(cfg, node_id, request)?;
    render(&payload, format)
}

/// Assemble the payload from the request and the server config.
///
/// Every field is still validated by [`invite::encode`]; this only chooses
/// values, so a bad URL or relay fails with the codec's message rather than a
/// second set of rules.
pub fn build(
    cfg: &ServerConfig,
    node_id: &EndpointId,
    request: &InviteRequest,
) -> Result<InvitePayload> {
    if request.url.is_some() && request.no_url {
        bail!("--url and --no-url are mutually exclusive");
    }
    if request.group.is_none() && request.password.is_some() {
        bail!("--password / --password-stdin only apply together with --group");
    }

    let http = cfg.http.as_ref();
    let url = if request.no_url {
        None
    } else if let Some(url) = &request.url {
        Some(url.trim().trim_end_matches('/').to_string())
    } else {
        // The document is what makes `[server] url = …` work, so a server that
        // publishes one can hand out the matching URL without the operator
        // repeating the domain. `https` is deliberate: that is what a client
        // outside this host must reach, whatever the loopback hop speaks.
        http.filter(|h| h.discovery)
            .map(|h| format!("https://{}", h.base_domain))
    };
    let addrs = if request.addrs.is_empty() {
        http.map(|h| h.public_addrs.clone()).unwrap_or_default()
    } else {
        request.addrs.clone()
    };
    let relay = request
        .relay
        .clone()
        .or_else(|| http.and_then(|h| h.relay_url.clone()));
    let srv = canonical_node_id(node_id);

    let payload = match &request.group {
        None => InvitePayload::Server(ServerInvite {
            v: INVITE_SCHEMA_VERSION,
            srv,
            url,
            addrs,
            relay,
            label: request.label.clone(),
        }),
        Some(group) => {
            let password = resolve_group_password(cfg, group, request.password.clone())?;
            InvitePayload::Group(GroupInvite {
                v: INVITE_SCHEMA_VERSION,
                srv,
                url,
                addrs,
                relay,
                group: group.clone(),
                password,
                label: request.label.clone(),
            })
        }
    };
    // The codec owns the rules (canonical NodeID, https-only URL, group
    // name/password shape); checking here means a caller of `build` alone gets
    // the same answer as one that renders, instead of an unusable payload.
    payload
        .validate()
        .context("the invite code would not be accepted by a client")?;
    Ok(payload)
}

/// The plaintext password for `group`, from the request or the static config.
///
/// Never from a derived `scope_key`: see the module docs. The error says which
/// of the two acceptable sources is missing.
fn resolve_group_password(
    cfg: &ServerConfig,
    group: &str,
    explicit: Option<String>,
) -> Result<String> {
    if let Some(password) = explicit {
        return Ok(password);
    }
    let entry = cfg.groups.iter().find(|g| g.name == group).ok_or_else(|| {
        anyhow::anyhow!(
            "group {group:?} is not a static [[group]] in server.toml; add it there, or pass the \
             password with --password-stdin"
        )
    })?;
    entry.password.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "group {group:?} has no plaintext `password` in server.toml (it is configured with \
             `group_token`, or exists only at runtime), so an invite code cannot be built from \
             it; pass --password-stdin with the group password"
        )
    })
}

/// Render an already built payload.
pub fn render(payload: &InvitePayload, format: InviteFormat) -> Result<String> {
    // One encode call, so validation cannot be skipped by a format that happens
    // not to need the string.
    let uri = invite::encode(payload).context("encode the invite code")?;
    let text = match format {
        InviteFormat::Uri => uri,
        InviteFormat::Cmd => format!("meshly import {uri}"),
        InviteFormat::Qr => qr_ansi(&uri)?,
        InviteFormat::Svg => qr_svg(&uri)?,
    };
    Ok(format!("{text}\n"))
}

fn qr_code(text: &str) -> Result<qrcode::QrCode> {
    qrcode::QrCode::with_error_correction_level(text.as_bytes(), ERROR_CORRECTION)
        .context("render the invite as a QR code")
}

/// Half-block Unicode, for a terminal (and for a phone pointed at the screen).
fn qr_ansi(text: &str) -> Result<String> {
    Ok(qr_code(text)?
        .render::<qrcode::render::unicode::Dense1x2>()
        .quiet_zone(true)
        .build())
}

/// A standalone SVG document, for a ticket, a README or a web page.
fn qr_svg(text: &str) -> Result<String> {
    Ok(qr_code(text)?
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(256, 256)
        .quiet_zone(true)
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::config::ServerConfig;
    use meshly_core_common::invite::decode_invite;

    const CONFIG: &str = r#"
[common.logging]
level = "info"

[[group]]
name = "home"
password = "home-password"

[[group]]
name = "legacy"
group_token = "legacy-token"

[http]
base_domain = "mesh.example.com"
listen = "127.0.0.1:8443"
region = "eu"
public_addrs = ["203.0.113.7:11204"]
relay_url = "https://relay.example.com"
"#;

    fn cfg() -> ServerConfig {
        ServerConfig::load_from_str(CONFIG).expect("test config")
    }

    fn node_id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn hex(seed: u8) -> String {
        canonical_node_id(&node_id(seed))
    }

    #[test]
    fn a_server_code_carries_identity_url_and_hints() {
        let payload = build(&cfg(), &node_id(1), &InviteRequest::default()).expect("build");
        let InvitePayload::Server(server) = &payload else {
            panic!("expected a server code, got {payload:?}");
        };
        assert_eq!(server.srv, hex(1));
        assert_eq!(server.url.as_deref(), Some("https://mesh.example.com"));
        assert_eq!(server.addrs.len(), 1, "inherits [http].public_addrs");
        assert_eq!(server.relay.as_deref(), Some("https://relay.example.com"));
        assert_eq!(server.label, None);
        payload.validate().expect("the codec accepts it");
    }

    #[test]
    fn url_and_hint_overrides_win() {
        let request = InviteRequest {
            url: Some("https://other.example.com/".into()),
            addrs: vec!["198.51.100.9:11204".parse().unwrap()],
            relay: Some("https://relay2.example.com".into()),
            label: Some("Company Homelab".into()),
            ..Default::default()
        };
        let payload = build(&cfg(), &node_id(2), &request).expect("build");
        assert_eq!(payload.url(), Some("https://other.example.com"));
        assert_eq!(payload.addrs(), request.addrs.as_slice());
        assert_eq!(payload.relay(), Some("https://relay2.example.com"));
        assert_eq!(payload.label(), Some("Company Homelab"));
    }

    #[test]
    fn no_url_produces_an_identity_only_code() {
        let request = InviteRequest {
            no_url: true,
            ..Default::default()
        };
        let payload = build(&cfg(), &node_id(3), &request).expect("build");
        assert_eq!(payload.url(), None);
        let uri = render(&payload, InviteFormat::Uri).unwrap();
        let decoded = decode_invite(uri.trim()).expect("round-trips");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn a_server_without_http_gets_no_url() {
        let mut cfg = cfg();
        cfg.http = None;
        let payload = build(&cfg, &node_id(4), &InviteRequest::default()).expect("build");
        assert_eq!(payload.url(), None);
        assert!(payload.addrs().is_empty());
        assert_eq!(payload.relay(), None);
    }

    #[test]
    fn discovery_off_does_not_hand_out_a_url() {
        let mut cfg = cfg();
        cfg.http.as_mut().unwrap().discovery = false;
        let payload = build(&cfg, &node_id(5), &InviteRequest::default()).expect("build");
        assert_eq!(payload.url(), None);
    }

    #[test]
    fn a_group_code_uses_the_plaintext_password() {
        let request = InviteRequest {
            group: Some("home".into()),
            ..Default::default()
        };
        let payload = build(&cfg(), &node_id(6), &request).expect("build");
        assert_eq!(payload.group(), Some("home"));
        assert_eq!(payload.password(), Some("home-password"));
        // Group password never shows up in Debug output of the *request*; the
        // payload is the credential by construction.
        assert_eq!(payload.server_node_id(), hex(6));
    }

    #[test]
    fn an_explicit_password_is_used_for_a_group_without_one() {
        let request = InviteRequest {
            group: Some("legacy".into()),
            password: Some("operator-supplied".into()),
            ..Default::default()
        };
        let payload = build(&cfg(), &node_id(7), &request).expect("build");
        assert_eq!(payload.password(), Some("operator-supplied"));
    }

    #[test]
    fn zero_knowledge_is_enforced_with_a_clear_error() {
        // `legacy` is configured with `group_token`: there is no password to
        // recover, and guessing one would produce a code that cannot join.
        let request = InviteRequest {
            group: Some("legacy".into()),
            ..Default::default()
        };
        let err = build(&cfg(), &node_id(8), &request).expect_err("no plaintext password");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("group_token"), "{rendered}");
        assert!(rendered.contains("--password-stdin"), "{rendered}");

        // An unknown group is a different, equally clear error.
        let request = InviteRequest {
            group: Some("nope".into()),
            ..Default::default()
        };
        let err = build(&cfg(), &node_id(8), &request).expect_err("unknown group");
        assert!(format!("{err:#}").contains("not a static [[group]]"), "{err:#}");
    }

    #[test]
    fn contradictory_flags_are_rejected() {
        let request = InviteRequest {
            url: Some("https://mesh.example.com".into()),
            no_url: true,
            ..Default::default()
        };
        assert!(build(&cfg(), &node_id(9), &request).is_err());

        let request = InviteRequest {
            password: Some("orphan".into()),
            ..Default::default()
        };
        assert!(build(&cfg(), &node_id(9), &request).is_err());
    }

    #[test]
    fn every_format_renders_the_same_code() {
        let payload = build(&cfg(), &node_id(10), &InviteRequest::default()).unwrap();

        let uri = render(&payload, InviteFormat::Uri).unwrap();
        assert!(uri.starts_with("meshly2."), "{uri}");
        assert!(uri.ends_with('\n'));
        let code = uri.trim();

        let cmd = render(&payload, InviteFormat::Cmd).unwrap();
        assert_eq!(cmd, format!("meshly import {code}\n"));
        // The command's argument is the code, byte for byte.
        assert_eq!(cmd.trim().strip_prefix("meshly import "), Some(code));

        let qr = render(&payload, InviteFormat::Qr).unwrap();
        assert!(qr.contains('█'), "ANSI QR uses half blocks");

        let svg = render(&payload, InviteFormat::Svg).unwrap();
        assert!(svg.contains("<svg"), "{svg}");
        assert!(svg.contains("</svg>"));

        // Everything decodes back to the same payload.
        for text in [uri, cmd.replace("meshly import ", ""), svg] {
            // The SVG itself is not a code; only the payload strings are.
            if text.contains("meshly2.") {
                let decoded = decode_invite(text.trim()).expect("round-trips");
                assert_eq!(decoded, payload);
            }
        }
    }

    #[test]
    fn compose_is_the_whole_cli_output() {
        let text = compose(
            &cfg(),
            &node_id(11),
            &InviteRequest::default(),
            InviteFormat::Cmd,
        )
        .expect("compose");
        assert!(text.starts_with("meshly import meshly2."), "{text}");
        assert_eq!(text.lines().count(), 1, "one line, no prose");
        let decoded = decode_invite(text.trim().trim_start_matches("meshly import "))
            .expect("decode the printed command");
        assert_eq!(decoded.server_node_id(), hex(11));
    }
}
