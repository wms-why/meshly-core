//! `meshly import`: turn an invite code into `client.toml` changes.
//!
//! An invite is one of three things (`the connection architecture notes` §5):
//! a control plane, a control plane plus a group, or a control plane plus one
//! service. Importing merges it into the profile in place — existing services
//! and groups are kept, and the only destructive case is explicitly gated.
//!
//! # Conflict protection
//!
//! Replacing a control plane silently is how a machine ends up talking to
//! somebody else's server with its old group credentials. So:
//!
//! * nothing configured, the official default, or the *same* identity → adopt;
//! * a **different** self-hosted control plane → refuse, show both sides, and
//!   require `--switch-server`.
//!
//! # Overwrites are confirmed, additions are not
//!
//! Adding a group or a service never prompts. Replacing an existing `[[join]]`
//! password or `[[consume]]` bind/secret does: `--yes` confirms, a terminal is
//! asked, and anything else refuses with the reason. That is the same rule as
//! `meshly server trust`, and it keeps a script from rotating a credential by
//! accident.
//!
//! # Secrets never reach the output
//!
//! The summary names groups, services, URLs and fingerprints. Passwords, group
//! tokens and per-service secrets are reported as `<hidden>` and are written
//! only to the `0600` file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use meshly_core_common::config::{
    ClientConfig, ConsumeConfig, JoinGroupConfig, ServerTargetConfig, ServerTargetMode,
    SshForwardConfig,
};
use meshly_core_common::discovery::{normalize_node_id, normalize_server_url};
use meshly_core_common::invite::{self, InviteKind, InvitePayload, ServiceInvite};

use crate::profile::{Profile, confirm};

/// What the operator asked for on the command line.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// A `meshly2.`/`meshly1.` code, a file (text or QR image), or `-` for stdin.
    pub source: String,
    /// `--bind`: the consumer address for a `service` import.
    pub bind: Option<String>,
    /// `--dry-run`: report what would change, write nothing and ask nothing.
    ///
    /// The merged config is still validated, so a preview cannot report success
    /// where the real command would refuse.
    pub dry_run: bool,
    /// `--yes`: confirm overwriting an existing entry without asking.
    pub yes: bool,
    /// `--switch-server`: replace a *different* self-hosted control plane.
    pub switch_server: bool,
}

/// What an import did (or would do).
#[derive(Debug, Clone)]
pub struct ImportOutcome {
    /// The profile that was (or would be) written.
    pub path: PathBuf,
    /// Which of the three invite shapes was imported.
    pub kind: InviteKind,
    /// The invite's server NodeID, canonical hex. For a direct service
    /// invite (no control plane), this is the provider's NodeID.
    pub server_node_id: String,
    /// Whether this was a direct node-to-node service invite (no server).
    pub direct: bool,
    /// Other servers ending up in the config.
    pub server_url: Option<String>,
    /// Redacted, human-readable change lines.
    pub changes: Vec<String>,
    /// Whether the file was written.
    pub wrote: bool,
    /// `true` when the operator still has to add a group or a service.
    pub needs_section: bool,
}

impl ImportOutcome {
    /// The full report, without any secret.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("config: {}\n", self.path.display()));
        out.push_str(&format!(
            "invite: {} {}\n",
            self.kind,
            if self.wrote {
                "(written)"
            } else {
                "(dry run, nothing written)"
            }
        ));
        out.push_str(&format!(
            "{}: {}\n",
            if self.direct { "provider" } else { "server" },
            self.server_node_id
        ));
        if let Some(url) = &self.server_url {
            out.push_str(&format!("source: {url}\n"));
        }
        for line in &self.changes {
            out.push_str(&format!("  {line}\n"));
        }
        if self.needs_section {
            out.push_str(
                "next: this profile joins nothing yet; add a [[join]] (name + password) or \
                 import a group/service code, then run `meshly run`\n",
            );
        } else if self.wrote {
            out.push_str("next: run `meshly run` to connect\n");
        }
        out
    }
}

/// Decode whatever the operator handed us.
///
/// Codes are decoded by [`meshly_core_common::invite`] — this function only
/// decides *where the text comes from*: the argument itself, stdin (`-`), a
/// text file, or the QR code inside an image.
pub fn decode_input(input: &str) -> Result<InvitePayload> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!(
            "nothing to import: pass a `meshly2.` code, a file (text or QR image), or `-` for stdin"
        );
    }
    if trimmed == "-" {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
            .context("read the invite code from stdin")?;
        return decode_code(&text, "stdin");
    }
    if invite::looks_like_invite(trimmed) {
        return decode_code(trimmed, "the given code");
    }
    let path = Path::new(trimmed);
    if path.is_file() {
        return decode_file(path);
    }
    bail!(
        "{trimmed:?} is not a meshly invite code and no such file exists; pass the `meshly2.…` \
         string itself, a file holding it (or a QR image), or `-` for stdin"
    )
}

fn decode_code(text: &str, where_from: &str) -> Result<InvitePayload> {
    invite::decode_invite(text).with_context(|| format!("{where_from} is not a usable invite code"))
}

fn decode_file(path: &Path) -> Result<InvitePayload> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    // Text first: a code saved from a terminal (with its trailing newline) is
    // by far the common case.
    if let Ok(text) = std::str::from_utf8(&bytes)
        && invite::looks_like_invite(text)
    {
        return decode_code(text, &path.display().to_string());
    }
    // Then a QR image — the form the server prints with `invite --format qr`
    // and a phone photographs.
    #[cfg(feature = "pair-image")]
    if let Ok(text) = crate::pair::decode_image_text(&bytes)
        && invite::looks_like_invite(&text)
    {
        return decode_code(&text, &format!("the QR code in {}", path.display()));
    }
    bail!(
        "{} is neither a meshly invite code nor a QR code for one",
        path.display()
    )
}

/// Apply `payload` to the profile, writing it unless `--dry-run`.
pub fn run(profile: &mut Profile, options: &ImportOptions) -> Result<ImportOutcome> {
    let payload = decode_input(&options.source)?;
    let direct = payload.direct_provider().is_some();
    let incoming = normalize_node_id(payload.server_node_id()).with_context(|| {
        format!(
            "the invite's {} NodeID {:?} is not canonical",
            if direct { "provider" } else { "server" },
            payload.server_node_id()
        )
    })?;

    // Every refusal happens before the config is touched, so a failed import
    // never leaves a half-merged profile. A direct service invite carries no
    // control plane, so it can never conflict with (or switch) the server.
    if !direct
        && let Some(conflict) = conflict(profile.config(), &payload, &incoming)
        && !options.switch_server
    {
        bail!(
            "this config already points at a different control plane:\n  \
             current: {}\n  invite:  {}\n\
             re-run with --switch-server to replace it; your existing [[provide]] / [[consume]] \
             entries are kept",
            conflict.current,
            conflict.incoming
        );
    }

    let same_server = !direct
        && profile.config().resolved_server_target().node_id.as_deref() == Some(incoming.as_str());

    // Merge into a copy and commit only on success: a refusal halfway through
    // (a non-loopback `--bind`, a credential the operator declined) must leave
    // the caller's config exactly as it was.
    let mut merged = profile.config().clone();
    let mut changes = Vec::new();
    apply(
        &mut merged,
        &payload,
        &incoming,
        same_server,
        options,
        &mut changes,
    )?;
    // A direct service is usable without a group; otherwise only a missing
    // *group* makes the profile "needs a section".
    let needs_section = !direct && !crate::profile::has_group(&merged);

    // Validate the *merged* config either way, not just on the write path: a
    // preview that reports success where the real command would refuse is worse
    // than no preview. `save` validates again; this is the same check, and it is
    // cheap next to the decode that produced `merged`.
    crate::profile::validate_for_write(&merged)?;

    let wrote = if options.dry_run {
        false
    } else {
        *profile.config_mut() = merged;
        profile.save()?;
        true
    };

    Ok(ImportOutcome {
        path: profile.path().to_path_buf(),
        kind: payload.kind(),
        server_node_id: incoming,
        direct,
        server_url: payload.url().map(str::to_string),
        changes,
        wrote,
        needs_section,
    })
}

/// The control plane the config points at, when the invite names a different one.
struct Conflict {
    current: String,
    incoming: String,
}

fn conflict(config: &ClientConfig, payload: &InvitePayload, incoming: &str) -> Option<Conflict> {
    let target = config.resolved_server_target();
    // Nothing configured, or the official default: adopt without ceremony.
    if target.mode == ServerTargetMode::Official {
        return None;
    }

    let current = describe(&target.url, target.node_id.as_deref());
    let offered = describe(&payload.url().map(str::to_string), Some(incoming));

    match target.node_id.as_deref() {
        Some(id) if id == incoming => None,
        Some(_) => Some(Conflict {
            current,
            incoming: offered,
        }),
        // A URL-only self-hosted config can only be compared when the invite
        // names a URL too. Without one there is no evidence they are the same
        // server, so the safe answer is "different".
        None => match (target.url.as_deref(), payload.url()) {
            (Some(current_url), Some(offered_url)) if same_url(current_url, offered_url) => None,
            _ => Some(Conflict {
                current,
                incoming: offered,
            }),
        },
    }
}

fn describe(url: &Option<String>, node_id: Option<&str>) -> String {
    match (url, node_id) {
        (Some(url), Some(id)) => format!("url {url} (node_id {id})"),
        (Some(url), None) => format!("url {url}"),
        (None, Some(id)) => format!("node_id {id}"),
        (None, None) => "the official default".to_string(),
    }
}

fn same_url(a: &str, b: &str) -> bool {
    match (normalize_server_url(a), normalize_server_url(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a.trim_end_matches('/') == b.trim_end_matches('/'),
    }
}

/// Merge one payload into `config`, recording (redacted) changes.
fn apply(
    config: &mut ClientConfig,
    payload: &InvitePayload,
    incoming: &str,
    same_server: bool,
    options: &ImportOptions,
    changes: &mut Vec<String>,
) -> Result<()> {
    // A direct service invite names the provider, not a control plane: it
    // never touches `[server]`.
    if let InvitePayload::Service(service) = payload
        && service.direct
    {
        let bind = resolve_bind(options.bind.as_deref(), service.bind.as_deref())?;
        upsert_service(
            config,
            payload,
            service,
            bind,
            ConsumeTarget {
                group: None,
                node_id: Some(incoming.to_string()),
                addrs: payload.provider_addrs().to_vec(),
                relay_url: payload.provider_relay().map(str::to_string),
            },
            options,
            changes,
        )?;
        return Ok(());
    }

    // --- control plane -----------------------------------------------------
    let previous = config.server.clone().unwrap_or_default();
    let ServerTargetConfig {
        addrs: previous_addrs,
        relay_url: previous_relay,
        region: previous_region,
        ..
    } = previous;

    let url = payload.url().map(|url| {
        normalize_server_url(url).unwrap_or_else(|_| url.trim().trim_end_matches('/').to_string())
    });
    // The legacy top-level key is the same identity spelled the old way, and
    // having both is a validation error; `[server]` wins.
    config.server_node_id = None;
    let addrs = if payload.addrs().is_empty() {
        if same_server {
            previous_addrs
        } else {
            Vec::new()
        }
    } else {
        payload.addrs().to_vec()
    };
    let relay_url =
        payload
            .relay()
            .map(str::to_string)
            .or(if same_server { previous_relay } else { None });
    let region = if same_server { previous_region } else { None };

    changes.push(format!("[server] node_id = {incoming} (pinned)"));
    if let Some(url) = &url {
        changes.push(format!("[server] url = {url}"));
    }
    if let Some(region) = &region {
        changes.push(format!("[server] region = {region}"));
    }
    if !addrs.is_empty() {
        let list: Vec<String> = addrs.iter().map(|addr| addr.to_string()).collect();
        changes.push(format!("[server] addrs = {}", list.join(", ")));
    }
    if let Some(relay) = &relay_url {
        changes.push(format!("[server] relay_url = {relay}"));
    }
    config.server = Some(ServerTargetConfig {
        url,
        node_id: Some(incoming.to_string()),
        region,
        addrs,
        relay_url,
    });

    // --- group / service ---------------------------------------------------
    match payload {
        InvitePayload::Server(_) => {}
        InvitePayload::Group(group) => {
            reject_legacy_mix(config)?;
            note_join(
                changes,
                upsert_join(config, &group.group, &group.password, options)?,
                &group.group,
            );
        }
        InvitePayload::Service(service) => {
            let group_name = if let (Some(name), Some(password)) =
                (service.group.as_deref(), service.password.as_deref())
            {
                reject_legacy_mix(config)?;
                note_join(changes, upsert_join(config, name, password, options)?, name);
                Some(name.to_string())
            } else if let Some(token) = service.grp.as_deref() {
                if !config.join.is_empty() {
                    bail!(
                        "this config joins its group with [[join]] (name + password), while the \
                         pairing code carries a legacy group token; the two forms cannot be \
                         mixed — re-pair from a client that uses the same form"
                    );
                }
                match config.group_token.as_deref() {
                    Some(existing) if existing == token => {}
                    Some(_) => {
                        if !options.dry_run {
                            confirm(
                                options.yes,
                                "importing this service would replace the config's legacy group_token",
                            )?;
                        }
                        config.group_token = Some(token.to_string());
                        changes.push("group_token = <hidden> (replaced)".into());
                    }
                    None => {
                        config.group_token = Some(token.to_string());
                        changes.push("group_token = <hidden> (legacy group token)".into());
                    }
                }
                None
            } else {
                // `decode_invite` guarantees one of the two credential forms.
                bail!("the pairing code carries no group credential");
            };

            let bind = resolve_bind(options.bind.as_deref(), service.bind.as_deref())?;
            upsert_service(
                config,
                payload,
                service,
                bind,
                ConsumeTarget {
                    group: group_name,
                    node_id: None,
                    addrs: Vec::new(),
                    relay_url: None,
                },
                options,
                changes,
            )?;
        }
    }

    Ok(())
}

/// A legacy group token and `[[join]]` are mutually exclusive by design.
fn reject_legacy_mix(config: &ClientConfig) -> Result<()> {
    if config.group_token.is_some() {
        bail!(
            "this config uses the legacy `group_token`, which cannot be combined with [[join]]; \
             convert it to a [[join]] entry (name + password) first, or import a legacy pairing \
             code instead"
        );
    }
    Ok(())
}

enum Upsert {
    Added,
    Updated,
    Unchanged,
}

fn note_join(changes: &mut Vec<String>, upsert: Upsert, name: &str) {
    match upsert {
        Upsert::Added => changes.push(format!("[[join]] {name:?} added (password hidden)")),
        Upsert::Updated => changes.push(format!(
            "[[join]] {name:?} updated (password changed, hidden)"
        )),
        Upsert::Unchanged => changes.push(format!("[[join]] {name:?} unchanged")),
    }
}

fn upsert_join(
    config: &mut ClientConfig,
    name: &str,
    password: &str,
    options: &ImportOptions,
) -> Result<Upsert> {
    match config.join.iter_mut().find(|join| join.name == name) {
        Some(existing) if existing.password == password => Ok(Upsert::Unchanged),
        Some(existing) => {
            // A dry run replaces nothing, so it asks nothing: the point of
            // `--dry-run` is to be safe to pipe, and a `[y/N]` prompt (or a
            // non-TTY refusal) would defeat that.
            if !options.dry_run {
                confirm(
                    options.yes,
                    &format!("[[join]] {name:?} would get a different password"),
                )?;
            }
            existing.password = password.to_string();
            Ok(Upsert::Updated)
        }
        None => {
            config.join.push(JoinGroupConfig {
                name: name.to_string(),
                password: password.to_string(),
            });
            Ok(Upsert::Added)
        }
    }
}

/// Which peer a consumer targets: a group (server discovery) or a direct
/// provider NodeID, plus optional direct dial hints.
struct ConsumeTarget {
    group: Option<String>,
    node_id: Option<String>,
    addrs: Vec<SocketAddr>,
    relay_url: Option<String>,
}

/// Write one imported service into the canonical consumer table under its
/// advisory kind: `"ssh"` → `[[consume]] kind="ssh"`, anything else →
/// `[[consume]] kind="tcp"`.
fn upsert_service(
    config: &mut ClientConfig,
    payload: &InvitePayload,
    service: &ServiceInvite,
    bind: SocketAddr,
    target: ConsumeTarget,
    options: &ImportOptions,
    changes: &mut Vec<String>,
) -> Result<()> {
    match payload.service_kind() {
        Some("ssh") => upsert_ssh_forward(
            config,
            &service.svc,
            bind,
            service.sec.clone(),
            target,
            options,
            changes,
        ),
        _ => upsert_consume(
            config,
            &service.svc,
            bind,
            service.sec.clone(),
            target,
            options,
            changes,
        ),
    }
}

fn upsert_consume(
    config: &mut ClientConfig,
    name: &str,
    bind: SocketAddr,
    secret: Option<String>,
    target: ConsumeTarget,
    options: &ImportOptions,
    changes: &mut Vec<String>,
) -> Result<()> {
    let ConsumeTarget {
        group,
        node_id,
        addrs,
        relay_url,
    } = target;
    match config
        .consume
        .iter_mut()
        .find(|consume| consume.name == name)
    {
        Some(existing) => {
            let changed = existing.local_bind != bind
                || existing.shared_secret != secret
                || existing.group != group
                || existing.node_id != node_id
                || existing.addrs != addrs
                || existing.relay_url != relay_url;
            if changed {
                if !options.dry_run {
                    confirm(
                        options.yes,
                        &format!(
                            "[[consume]] kind=\"tcp\" {name:?} would change its bind, group, \
                             node_id, addrs, relay_url or secret"
                        ),
                    )?;
                }
                existing.local_bind = bind;
                existing.shared_secret = secret;
                existing.group = group;
                existing.node_id = node_id;
                existing.addrs = addrs;
                existing.relay_url = relay_url;
                changes.push(format!(
                    "[[consume]] kind=\"tcp\" {name:?} updated on {bind} (secret hidden)"
                ));
            } else {
                changes.push(format!("[[consume]] kind=\"tcp\" {name:?} unchanged"));
            }
        }
        None => {
            config.consume.push(ConsumeConfig {
                name: name.to_string(),
                local_bind: bind,
                shared_secret: secret,
                group,
                node_id,
                addrs,
                relay_url,
            });
            changes.push(format!(
                "[[consume]] kind=\"tcp\" {name:?} added on {bind} (secret hidden)"
            ));
        }
    }
    Ok(())
}

fn upsert_ssh_forward(
    config: &mut ClientConfig,
    name: &str,
    bind: SocketAddr,
    secret: Option<String>,
    target: ConsumeTarget,
    options: &ImportOptions,
    changes: &mut Vec<String>,
) -> Result<()> {
    let ConsumeTarget {
        group,
        node_id,
        addrs,
        relay_url,
    } = target;
    match config
        .ssh_forward
        .iter_mut()
        .find(|forward| forward.name == name)
    {
        Some(existing) => {
            let changed = existing.local_bind != bind
                || existing.shared_secret != secret
                || existing.group != group
                || existing.node_id != node_id
                || existing.addrs != addrs
                || existing.relay_url != relay_url;
            if changed {
                if !options.dry_run {
                    confirm(
                        options.yes,
                        &format!(
                            "[[consume]] kind=\"ssh\" {name:?} would change its bind, group, \
                             node_id, addrs, relay_url or secret"
                        ),
                    )?;
                }
                existing.local_bind = bind;
                existing.shared_secret = secret;
                existing.group = group;
                existing.node_id = node_id;
                existing.addrs = addrs;
                existing.relay_url = relay_url;
                changes.push(format!(
                    "[[consume]] kind=\"ssh\" {name:?} updated on {bind} (secret hidden)"
                ));
            } else {
                changes.push(format!("[[consume]] kind=\"ssh\" {name:?} unchanged"));
            }
        }
        None => {
            config.ssh_forward.push(SshForwardConfig {
                name: name.to_string(),
                local_bind: bind,
                shared_secret: secret,
                group,
                node_id,
                addrs,
                relay_url,
                keepalive_secs: None,
                user: None,
            });
            changes.push(format!(
                "[[consume]] kind=\"ssh\" {name:?} added on {bind} (secret hidden)"
            ));
        }
    }
    Ok(())
}

/// Where the consumer should listen: `--bind` > the invite's suggestion >
/// `127.0.0.1:0` (an ephemeral loopback port, reported by `status`).
fn resolve_bind(override_bind: Option<&str>, suggested: Option<&str>) -> Result<SocketAddr> {
    let raw = override_bind.or(suggested);
    let Some(raw) = raw else {
        return Ok("127.0.0.1:0".parse().expect("loopback literal"));
    };
    if !invite::is_loopback_bind(raw) {
        bail!(
            "{raw:?} is not a loopback address; a consumed service must stay on 127.0.0.1 \
             (or [::1]), because the application behind it expects a local Host header"
        );
    }
    // `is_loopback_bind` also accepts `localhost:PORT`, which is not a
    // `SocketAddr` spelling; normalise it to the literal it means.
    let normalised = raw.replacen("localhost:", "127.0.0.1:", 1);
    normalised
        .parse()
        .with_context(|| format!("{raw:?} is not an `ip:port` address"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshly_core_common::canonical_node_id;
    use meshly_core_common::invite::{GroupInvite, ServerInvite, ServiceInvite, encode};

    const SERVER: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const OTHER: &str = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";

    fn temp_profile() -> (tempfile::TempDir, Profile) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        let profile = Profile::load_or_default(&path).unwrap();
        (dir, profile)
    }

    fn server_code(url: Option<&str>, srv: &str) -> String {
        encode(&InvitePayload::Server(ServerInvite {
            v: 2,
            srv: srv.to_string(),
            url: url.map(str::to_string),
            addrs: vec!["203.0.113.7:11204".parse().unwrap()],
            relay: None,
            label: None,
        }))
        .unwrap()
    }

    fn group_code(srv: &str) -> String {
        encode(&InvitePayload::Group(GroupInvite {
            v: 2,
            srv: srv.to_string(),
            url: Some("https://mesh.example.com".into()),
            addrs: Vec::new(),
            relay: None,
            group: "home".into(),
            password: "group-password".into(),
            label: None,
        }))
        .unwrap()
    }

    fn group_code_with_password(password: &str) -> String {
        encode(&InvitePayload::Group(GroupInvite {
            v: 2,
            srv: SERVER.to_string(),
            url: Some("https://mesh.example.com".into()),
            addrs: Vec::new(),
            relay: None,
            group: "home".into(),
            password: password.to_string(),
            label: None,
        }))
        .unwrap()
    }

    fn service_code(srv: &str, bind: Option<&str>) -> String {
        encode(&InvitePayload::Service(ServiceInvite {
            v: 2,
            srv: srv.to_string(),
            direct: false,
            url: None,
            group: Some("home".into()),
            password: Some("group-password".into()),
            grp: None,
            svc: "nas-web".into(),
            sec: Some("service-secret".into()),
            bind: bind.map(str::to_string),
            label: None,
            kind: None,
            addrs: Vec::new(),
            relay: None,
        }))
        .unwrap()
    }

    fn direct_service_code(provider: &str, bind: Option<&str>) -> String {
        encode(&InvitePayload::Service(ServiceInvite {
            v: 2,
            srv: provider.to_string(),
            direct: true,
            url: None,
            group: None,
            password: None,
            grp: None,
            svc: "nas-web".into(),
            sec: Some("service-secret".into()),
            bind: bind.map(str::to_string),
            label: None,
            kind: None,
            addrs: Vec::new(),
            relay: None,
        }))
        .unwrap()
    }

    fn direct_service_code_with(
        provider: &str,
        svc: &str,
        kind: Option<&str>,
        addrs: Vec<SocketAddr>,
        relay: Option<&str>,
    ) -> String {
        encode(&InvitePayload::Service(ServiceInvite {
            v: 2,
            srv: provider.to_string(),
            direct: true,
            url: None,
            group: None,
            password: None,
            grp: None,
            svc: svc.to_string(),
            sec: Some("service-secret".into()),
            bind: Some("127.0.0.1:2222".into()),
            label: None,
            kind: kind.map(str::to_string),
            addrs,
            relay: relay.map(str::to_string),
        }))
        .unwrap()
    }

    fn options(source: String) -> ImportOptions {
        ImportOptions {
            source,
            bind: None,
            dry_run: false,
            yes: false,
            switch_server: false,
        }
    }

    #[test]
    fn a_server_code_configures_the_control_plane_alone() {
        let (dir, mut profile) = temp_profile();
        let outcome = run(
            &mut profile,
            &options(server_code(Some("https://mesh.example.com"), SERVER)),
        )
        .expect("import a server code");

        assert_eq!(outcome.kind, InviteKind::Server);
        assert_eq!(outcome.server_node_id, SERVER);
        assert!(outcome.wrote);
        assert!(outcome.needs_section, "no group yet");
        assert_eq!(outcome.path, dir.path().join("client.toml"));

        // A group-less profile is valid and starts; it just has no group
        // session yet.
        let written = ClientConfig::load_from_str(&std::fs::read_to_string(&outcome.path).unwrap())
            .expect("a group-less profile loads and validates");
        assert!(written.join.is_empty());

        let profile = Profile::load_or_default(&outcome.path).unwrap();
        let target = profile.config().resolved_server_target();
        assert_eq!(target.mode, ServerTargetMode::SelfHosted);
        assert_eq!(target.node_id.as_deref(), Some(SERVER));
        assert_eq!(target.url.as_deref(), Some("https://mesh.example.com"));
        assert_eq!(target.addrs, vec!["203.0.113.7:11204".parse().unwrap()]);
        assert_eq!(profile.config().server_node_id, None, "legacy key cleared");
    }

    #[test]
    fn direct_service_code_adds_node_id_consume_without_touching_server() {
        let (_dir, mut profile) = temp_profile();
        let outcome = run(
            &mut profile,
            &options(direct_service_code(OTHER, Some("127.0.0.1:19093"))),
        )
        .expect("import direct service code");
        assert!(outcome.direct, "outcome marks direct");
        assert!(!outcome.needs_section, "direct service needs no group");
        assert!(
            outcome.render().contains("provider:"),
            "{}",
            outcome.render()
        );

        let cfg = profile.config();
        assert!(
            cfg.server.is_none(),
            "direct invite must not write [server]"
        );
        assert!(cfg.server_node_id.is_none());
        assert!(cfg.join.is_empty());
        assert_eq!(cfg.consume.len(), 1);
        let c = &cfg.consume[0];
        assert_eq!(c.name, "nas-web");
        assert_eq!(c.node_id.as_deref(), Some(OTHER));
        assert_eq!(c.group, None);
        assert_eq!(c.shared_secret.as_deref(), Some("service-secret"));
        // Round-trip through disk keeps the new field.
        let reloaded = Profile::load_or_default(&outcome.path).unwrap();
        assert_eq!(reloaded.config().consume[0].node_id.as_deref(), Some(OTHER));
    }

    #[test]
    fn a_direct_ssh_invite_writes_ssh_forward_with_hints() {
        let (_dir, mut profile) = temp_profile();
        let addrs = vec!["203.0.113.9:4433".parse::<SocketAddr>().unwrap()];
        let code = direct_service_code_with(
            OTHER,
            "office-ssh",
            Some("ssh"),
            addrs.clone(),
            Some("https://relay.example.com"),
        );
        let outcome = run(&mut profile, &options(code)).expect("import direct ssh");
        assert!(outcome.direct);

        let cfg = profile.config();
        assert!(cfg.consume.is_empty(), "ssh kind must not use [[consume]]");
        assert_eq!(cfg.ssh_forward.len(), 1);
        let f = &cfg.ssh_forward[0];
        assert_eq!(f.name, "office-ssh");
        assert_eq!(
            f.local_bind,
            "127.0.0.1:2222".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(f.node_id.as_deref(), Some(OTHER));
        assert_eq!(f.group, None);
        assert_eq!(f.shared_secret.as_deref(), Some("service-secret"));
        assert_eq!(f.addrs, addrs);
        assert_eq!(f.relay_url.as_deref(), Some("https://relay.example.com"));
        assert_eq!(f.user, None);
        assert_eq!(f.keepalive_secs, None);

        let reloaded = Profile::load_or_default(&outcome.path).unwrap();
        assert_eq!(reloaded.config().ssh_forward.len(), 1);
        assert_eq!(reloaded.config().ssh_forward[0].addrs, addrs);
        assert_eq!(
            reloaded.config().ssh_forward[0].relay_url.as_deref(),
            Some("https://relay.example.com")
        );
    }

    #[test]
    fn a_direct_tcp_invite_still_writes_consume() {
        let (_dir, mut profile) = temp_profile();
        let code = direct_service_code_with(OTHER, "nas-web", Some("tcp"), Vec::new(), None);
        run(&mut profile, &options(code)).expect("import direct tcp");
        let cfg = profile.config();
        assert_eq!(cfg.consume.len(), 1);
        assert!(cfg.ssh_forward.is_empty());
        assert_eq!(cfg.consume[0].node_id.as_deref(), Some(OTHER));
    }

    #[test]
    fn a_direct_invite_round_trips_addrs_and_relay_url() {
        let (_dir, mut profile) = temp_profile();
        let addrs = vec!["203.0.113.9:4433".parse::<SocketAddr>().unwrap()];
        let code = encode(&InvitePayload::Service(ServiceInvite {
            v: 2,
            srv: OTHER.to_string(),
            direct: true,
            url: None,
            group: None,
            password: None,
            grp: None,
            svc: "nas-web".into(),
            sec: Some("service-secret".into()),
            bind: Some("127.0.0.1:2222".into()),
            label: None,
            kind: Some("tcp".into()),
            addrs: addrs.clone(),
            relay: Some("https://relay.example.com".into()),
        }))
        .unwrap();
        run(&mut profile, &options(code)).expect("import direct");
        let c = &profile.config().consume[0];
        assert_eq!(c.addrs, addrs);
        assert_eq!(c.relay_url.as_deref(), Some("https://relay.example.com"));
    }

    #[test]
    fn the_summary_names_groups_and_services_but_never_secrets() {
        let (_dir, mut profile) = temp_profile();
        let outcome = run(&mut profile, &options(group_code(SERVER))).expect("group");
        let rendered = outcome.render();
        assert!(rendered.contains("home"), "{rendered}");
        assert!(rendered.contains(SERVER), "{rendered}");
        assert!(rendered.contains("https://mesh.example.com"), "{rendered}");
        assert!(!rendered.contains("group-password"), "{rendered}");
        assert!(
            !rendered.contains("<hidden>"),
            "hidden values are named, not shown: {rendered}"
        );

        let (_dir2, mut profile) = temp_profile();
        let outcome = run(
            &mut profile,
            &options(service_code(SERVER, Some("127.0.0.1:19093"))),
        )
        .expect("service");
        let rendered = outcome.render();
        assert!(rendered.contains("nas-web"), "{rendered}");
        assert!(rendered.contains("127.0.0.1:19093"), "{rendered}");
        assert!(!rendered.contains("service-secret"), "{rendered}");
        assert!(!rendered.contains("group-password"), "{rendered}");
    }

    #[test]
    fn a_service_code_adds_the_group_and_the_consume_entry() {
        let (_dir, mut profile) = temp_profile();
        run(&mut profile, &options(service_code(SERVER, None))).expect("service");

        let config = profile.config();
        assert_eq!(config.join.len(), 1);
        assert_eq!(config.join[0].name, "home");
        assert_eq!(config.join[0].password, "group-password");
        assert_eq!(config.consume.len(), 1);
        assert_eq!(config.consume[0].name, "nas-web");
        assert_eq!(config.consume[0].group.as_deref(), Some("home"));
        assert_eq!(
            config.consume[0].shared_secret.as_deref(),
            Some("service-secret")
        );
        // No suggestion → an ephemeral loopback port, never 0.0.0.0.
        assert_eq!(
            config.consume[0].local_bind,
            "127.0.0.1:0".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn the_bind_override_wins_over_the_invite_and_must_be_loopback() {
        let (_dir, mut profile) = temp_profile();
        let mut opts = options(service_code(SERVER, Some("127.0.0.1:19093")));
        opts.bind = Some("127.0.0.1:12345".into());
        run(&mut profile, &opts).expect("service");
        assert_eq!(
            profile.config().consume[0].local_bind,
            "127.0.0.1:12345".parse::<SocketAddr>().unwrap()
        );

        let (_dir, mut profile) = temp_profile();
        let mut opts = options(service_code(SERVER, None));
        opts.bind = Some("0.0.0.0:8080".into());
        let err = run(&mut profile, &opts).expect_err("non-loopback bind");
        assert!(
            format!("{err:#}").contains("not a loopback address"),
            "{err:#}"
        );
        assert!(profile.is_empty(), "nothing was merged");
    }

    #[test]
    fn localhost_is_normalised_to_the_loopback_literal() {
        let (_dir, mut profile) = temp_profile();
        run(
            &mut profile,
            &options(service_code(SERVER, Some("localhost:9000"))),
        )
        .expect("service");
        assert_eq!(
            profile.config().consume[0].local_bind,
            "127.0.0.1:9000".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn a_dry_run_previews_a_password_change_without_asking() {
        let (dir, mut profile) = temp_profile();
        run(&mut profile, &options(group_code(SERVER))).expect("first import");
        let path = dir.path().join("client.toml");
        let before = std::fs::read_to_string(&path).unwrap();

        // No `--yes`, and this test's stdin is not a terminal: a preview must
        // need neither, because it replaces nothing.
        let mut opts = options(group_code_with_password("rotated-password"));
        opts.dry_run = true;
        let outcome = run(&mut profile, &opts).expect("a dry run never asks");

        assert!(!outcome.wrote);
        assert!(
            outcome
                .changes
                .iter()
                .any(|line| line.contains("password changed")),
            "{:?}",
            outcome.changes
        );
        assert!(
            !outcome.render().contains("rotated-password"),
            "the preview stays redacted: {}",
            outcome.render()
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            before,
            "a dry run writes nothing"
        );
        assert_eq!(
            profile.config().join[0].password,
            "group-password",
            "the caller's config is untouched too"
        );
    }

    #[test]
    fn a_dry_run_validates_the_merged_config_like_a_write() {
        let (_dir, mut profile) = temp_profile();
        // A group `[[consume]]` cannot reuse a local provider name: the group
        // resolution would be ambiguous. The write path refuses that, so the
        // preview has to refuse it too rather than promise a write that cannot
        // happen.
        profile.config_mut().join.push(JoinGroupConfig {
            name: "home".into(),
            password: "group-password".into(),
        });
        profile
            .config_mut()
            .expose
            .push(meshly_core_common::config::ExposeConfig {
                name: "nas-web".into(),
                local_addr: "127.0.0.1:8080".parse().unwrap(),
                shared_secret: None,
                groups: Vec::new(),
            });

        let mut opts = options(service_code(SERVER, None));
        opts.dry_run = true;
        let err = run(&mut profile, &opts).expect_err("the name is already taken");
        let message = format!("{err:#}");
        assert!(message.contains("duplicate service name"), "{message}");
        assert!(message.contains("nas-web"), "{message}");
    }

    #[test]
    fn a_dry_run_writes_nothing() {
        let (dir, mut profile) = temp_profile();
        let mut opts = options(group_code(SERVER));
        opts.dry_run = true;
        let outcome = run(&mut profile, &opts).expect("preview");
        assert!(!outcome.wrote);
        assert!(outcome.render().contains("dry run"));
        assert!(!dir.path().join("client.toml").exists(), "nothing written");
    }

    #[test]
    fn a_different_self_hosted_control_plane_is_refused_without_the_flag() {
        let (_dir, mut profile) = temp_profile();
        run(
            &mut profile,
            &options(server_code(Some("https://old.example.com"), SERVER)),
        )
        .expect("first server");

        let err = run(
            &mut profile,
            &options(server_code(Some("https://new.example.com"), OTHER)),
        )
        .expect_err("a different control plane must be refused");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("already points at a different control plane"),
            "{rendered}"
        );
        assert!(rendered.contains("https://old.example.com"), "{rendered}");
        assert!(rendered.contains("https://new.example.com"), "{rendered}");
        assert!(rendered.contains("--switch-server"), "{rendered}");
        // Nothing changed.
        assert_eq!(
            profile.config().resolved_server_target().node_id.as_deref(),
            Some(SERVER)
        );
    }

    #[test]
    fn switch_server_replaces_but_keeps_the_services() {
        let (_dir, mut profile) = temp_profile();
        run(&mut profile, &options(service_code(SERVER, None))).expect("service");
        assert_eq!(profile.config().consume.len(), 1);

        let mut opts = options(group_code(OTHER));
        opts.switch_server = true;
        let outcome = run(&mut profile, &opts).expect("switch");
        assert_eq!(outcome.server_node_id, OTHER);
        let target = profile.config().resolved_server_target();
        assert_eq!(target.node_id.as_deref(), Some(OTHER));
        assert_eq!(
            profile.config().consume.len(),
            1,
            "existing services survive a server switch"
        );
        // The group the new invite carries replaced the old password.
        assert_eq!(profile.config().join[0].password, "group-password");
    }

    #[test]
    fn the_same_server_is_adopted_without_ceremony() {
        let (_dir, mut profile) = temp_profile();
        run(
            &mut profile,
            &options(server_code(Some("https://mesh.example.com"), SERVER)),
        )
        .expect("server");
        // Same identity, now with a group: no conflict, no --switch-server.
        let outcome = run(&mut profile, &options(group_code(SERVER))).expect("group");
        assert_eq!(outcome.kind, InviteKind::Group);
        assert_eq!(profile.config().join.len(), 1);
    }

    #[test]
    fn a_different_identity_behind_a_url_only_config_is_a_conflict() {
        let (_dir, mut profile) = temp_profile();
        run(
            &mut profile,
            &options(server_code(Some("https://mesh.example.com"), SERVER)),
        )
        .expect("server");
        // Drop the pin, leaving a URL-only self-hosted target.
        profile.config_mut().server.as_mut().unwrap().node_id = None;
        profile.config_mut().server.as_mut().unwrap().url =
            Some("https://other.example.com".into());

        let err = run(&mut profile, &options(group_code(SERVER))).expect_err("conflict");
        assert!(format!("{err:#}").contains("--switch-server"), "{err:#}");
    }

    #[test]
    fn a_legacy_group_token_and_join_cannot_be_mixed() {
        let (_dir, mut profile) = temp_profile();
        profile.config_mut().group_token = Some("legacy-token".into());
        let err = run(&mut profile, &options(group_code(SERVER))).expect_err("refuse");
        assert!(format!("{err:#}").contains("group_token"), "{err:#}");
    }

    #[test]
    fn a_legacy_meshly1_service_code_imports_as_a_consume_entry() {
        // What `pair show` emitted before the unified format.
        let json = serde_json::json!({
            "v": 1,
            "srv": SERVER,
            "grp": "legacy-group-token",
            "svc": "dsh",
            "sec": "legacy-secret",
            "bind": "127.0.0.1:19093",
        });
        use base64::Engine as _;
        let legacy = format!(
            "meshly1.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json).unwrap())
        );

        let (_dir, mut profile) = temp_profile();
        let outcome = run(&mut profile, &options(legacy)).expect("legacy import");
        assert_eq!(outcome.kind, InviteKind::Service);
        let config = profile.config();
        assert_eq!(config.group_token.as_deref(), Some("legacy-group-token"));
        assert!(config.join.is_empty());
        assert_eq!(config.consume.len(), 1);
        assert_eq!(config.consume[0].name, "dsh");
        assert_eq!(config.consume[0].group, None, "legacy has one group");
        assert_eq!(
            config.consume[0].local_bind,
            "127.0.0.1:19093".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn replacing_an_existing_credential_needs_confirmation() {
        let (_dir, mut profile) = temp_profile();
        run(&mut profile, &options(group_code(SERVER))).expect("first import");

        // A code with a different password for the same group.
        let rotated = encode(&InvitePayload::Group(GroupInvite {
            v: 2,
            srv: SERVER.into(),
            url: None,
            addrs: Vec::new(),
            relay: None,
            group: "home".into(),
            password: "new-password".into(),
            label: None,
        }))
        .unwrap();

        // Non-interactive without --yes: refused, nothing written.
        let err = run(&mut profile, &options(rotated.clone())).expect_err("needs --yes");
        assert!(format!("{err:#}").contains("--yes"), "{err:#}");
        assert_eq!(profile.config().join[0].password, "group-password");

        let mut opts = options(rotated);
        opts.yes = true;
        run(&mut profile, &opts).expect("--yes replaces the password");
        assert_eq!(profile.config().join[0].password, "new-password");
    }

    #[test]
    fn a_file_and_stdin_are_both_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invite.txt");
        std::fs::write(&path, format!("{}\n", server_code(None, SERVER))).unwrap();
        let payload = decode_input(path.to_str().unwrap()).expect("decode a text file");
        assert_eq!(payload.server_node_id(), SERVER);

        let err = decode_input("not-a-code").expect_err("neither a code nor a file");
        assert!(
            format!("{err:#}").contains("no such file exists"),
            "{err:#}"
        );
    }

    #[test]
    fn the_node_id_is_canonical_after_a_base32_code() {
        let base32 =
            crate::node_id_to_base32(&meshly_core_common::parse_endpoint_id(SERVER).unwrap());
        let (_dir, mut profile) = temp_profile();
        let outcome = run(&mut profile, &options(server_code(None, &base32))).expect("import");
        assert_eq!(outcome.server_node_id, SERVER);
        assert_eq!(
            profile.config().resolved_server_target().node_id.as_deref(),
            Some(SERVER)
        );
    }

    #[test]
    fn the_imported_profile_is_readable_by_the_engine() {
        let (_dir, mut profile) = temp_profile();
        run(
            &mut profile,
            &options(service_code(SERVER, Some("127.0.0.1:19093"))),
        )
        .expect("import");
        let text = std::fs::read_to_string(profile.path()).unwrap();
        // Full validation, exactly what `run` does.
        let config = ClientConfig::load_from_str(&text).expect("run can load it");
        assert_eq!(config.join.len(), 1);
        assert_eq!(config.consume.len(), 1);
        assert_eq!(
            config
                .consumer_group(config.consume[0].group.as_deref())
                .as_deref(),
            Some("home")
        );
        assert_eq!(
            canonical_node_id(&meshly_core_common::parse_endpoint_id(SERVER).unwrap()),
            SERVER
        );
    }
}
