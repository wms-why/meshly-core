//! Managed-auth client CLI: token login, status, logout, and handoff exchange.
//!
//! These tests never touch the user's real `auth.json`: every command is
//! given an explicit `--auth-file` under a `tempdir`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use ed25519_dalek::SigningKey;
use tempfile::tempdir;

use meshly_core_common::auth::{EntitlementClaims, sign_entitlement_token};

const ISSUER: &str = "https://meshly.example";
const JTI: &str = "11111111-1111-4111-8111-111111111111";

fn signing_key() -> SigningKey {
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    SigningKey::from_bytes(&seed)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Generate (or read) the identity at `path` and return its canonical hex id.
fn node_id(path: &Path) -> String {
    meshly_core_client::node_id(Some(path)).expect("identity")
}

fn token_for(node: &str, exp: i64) -> String {
    sign_entitlement_token(
        &signing_key(),
        &EntitlementClaims {
            iss: ISSUER.into(),
            sub: "user-1".into(),
            jti: JTI.into(),
            node: node.into(),
            scopes: vec!["meshly.core.relay".into(), "meshly.core.publish".into()],
            plan: "pro".into(),
            iat: now(),
            exp,
            akid: None,
        },
    )
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_meshly-core-client"))
}

struct Fixture {
    _dir: tempfile::TempDir,
    identity: PathBuf,
    auth_file: PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempdir().unwrap();
    let identity = dir.path().join("identity.key");
    let auth_file = dir.path().join("meshly-core").join("auth.json");
    Fixture {
        _dir: dir,
        identity,
        auth_file,
    }
}

#[test]
fn login_with_token_status_and_logout_round_trip() {
    let f = fixture();
    let node = node_id(&f.identity);
    let token = token_for(&node, now() + 3600);

    let out = cli()
        .args(["login", "--token", &token])
        .arg("--identity")
        .arg(&f.identity)
        .arg("--auth-file")
        .arg(&f.auth_file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The raw token is written only to the 0600 file, never to stdout/stderr.
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&token));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&token));

    let stored = meshly_core_client::load_auth_file(&f.auth_file)
        .unwrap()
        .expect("auth file written");
    assert_eq!(stored.token, token);
    assert_eq!(stored.node_id, node);
    assert_eq!(stored.plan.as_deref(), Some("pro"));
    assert_eq!(stored.user_id.as_deref(), Some("user-1"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&f.auth_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "auth file must be 0600");
    }

    let out = cli()
        .args(["auth", "status", "--json"])
        .arg("--identity")
        .arg(&f.identity)
        .arg("--auth-file")
        .arg(&f.auth_file)
        .output()
        .unwrap();
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["signed_in"], true);
    assert_eq!(json["plan"], "pro");
    assert_eq!(json["credential_node_id"], node);
    assert_eq!(json["warning"], serde_json::Value::Null);
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&token));

    let out = cli()
        .args(["logout"])
        .arg("--auth-file")
        .arg(&f.auth_file)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!f.auth_file.exists());

    let out = cli()
        .args(["auth", "status", "--json"])
        .arg("--identity")
        .arg(&f.identity)
        .arg("--auth-file")
        .arg(&f.auth_file)
        .output()
        .unwrap();
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["signed_in"], false);
}

#[test]
fn login_rejects_a_token_bound_to_another_node() {
    let f = fixture();
    let other = f._dir.path().join("other.key");
    let other_node = node_id(&other);
    let token = token_for(&other_node, now() + 3600);

    let out = cli()
        .args(["login", "--token", &token])
        .arg("--identity")
        .arg(&f.identity)
        .arg("--auth-file")
        .arg(&f.auth_file)
        .output()
        .unwrap();
    assert!(!out.status.success(), "mismatched node must be rejected");
    assert!(!f.auth_file.exists(), "nothing is stored on failure");
}

#[test]
fn login_rejects_an_expired_token() {
    let f = fixture();
    let node = node_id(&f.identity);
    let token = token_for(&node, now() - 60);

    let out = cli()
        .args(["login", "--token", &token])
        .arg("--identity")
        .arg(&f.identity)
        .arg("--auth-file")
        .arg(&f.auth_file)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!f.auth_file.exists());
}

#[test]
fn status_warns_when_the_credential_is_bound_to_a_different_node() {
    let f = fixture();
    node_id(&f.identity); // local identity exists, and differs from `other`
    let other = f._dir.path().join("other.key");
    let other_node = node_id(&other);
    let token = token_for(&other_node, now() + 3600);
    meshly_core_client::save_auth_file(
        &f.auth_file,
        &meshly_core_client::StoredAuth {
            token,
            web_url: ISSUER.into(),
            node_id: other_node,
            user_id: None,
            email: None,
            name: None,
            plan: Some("pro".into()),
            scopes: vec![],
            expires_at: Some(now() + 3600),
        },
    )
    .unwrap();

    let out = cli()
        .args(["auth", "status", "--json"])
        .arg("--identity")
        .arg(&f.identity)
        .arg("--auth-file")
        .arg(&f.auth_file)
        .output()
        .unwrap();
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["signed_in"], true);
    assert!(json["warning"].as_str().unwrap().contains("different node"));
}

#[tokio::test]
async fn exchange_handoff_mints_and_stores_a_token() {
    let f = fixture();
    let node = node_id(&f.identity);
    let token = token_for(&node, now() + 3600);
    let body = format!(
        "{{\"token\":\"{token}\",\"expiresAt\":{},\"nodeId\":\"{node}\",\"plan\":\"pro\",\"scopes\":[\"meshly.core.relay\"],\"user\":{{\"id\":\"user-1\",\"email\":\"u@example.com\"}}}}",
        now() + 3600
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]);
            let response = if request.starts_with("POST /api/auth/handoff/exchange") {
                "HTTP/1.1 200 OK\r\nSet-Cookie: meshly_session=abc; Path=/; HttpOnly\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
            } else if request.starts_with("POST /api/mesh/token") {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            stream.write_all(response.as_bytes()).unwrap();
        }
    });

    let stored = meshly_core_client::auth::exchange_handoff_for_token(
        &format!("http://{addr}"),
        "handoff-token",
        &node,
    )
    .await
    .expect("exchange");
    server.join().unwrap();

    assert_eq!(stored.token, token);
    assert_eq!(stored.node_id, node);
    assert_eq!(stored.plan.as_deref(), Some("pro"));
    assert_eq!(stored.email.as_deref(), Some("u@example.com"));
    assert_eq!(stored.scopes, vec!["meshly.core.relay".to_string()]);
}

#[test]
fn status_honours_the_env_token_and_never_prints_it() {
    let f = fixture();
    let node = node_id(&f.identity);
    let token = token_for(&node, now() + 3600);

    let out = cli()
        .args(["auth", "status", "--json"])
        .arg("--identity")
        .arg(&f.identity)
        .arg("--auth-file")
        .arg(&f.auth_file)
        .env("MESHLY_AUTH_TOKEN", &token)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains(&token), "raw token leaked into stdout");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["signed_in"], true);
    assert_eq!(json["source"], "env");
    assert_eq!(json["plan"], "pro");
    assert_eq!(json["credential_node_id"], node);
    assert_eq!(json["scopes"][0], "meshly.core.relay");
    assert_eq!(json["expired"], false);
}

#[test]
fn status_does_not_create_an_identity_key() {
    let dir = tempdir().unwrap();
    let identity = dir.path().join("missing").join("identity.key");
    let auth_file = dir.path().join("auth.json");

    let out = cli()
        .args(["auth", "status", "--json"])
        .arg("--identity")
        .arg(&identity)
        .arg("--auth-file")
        .arg(&auth_file)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!identity.exists(), "auth status must be read-only");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["signed_in"], false);
    assert_eq!(json["node_id"], serde_json::Value::Null);
}

#[test]
fn status_reports_expired_stored_tokens() {
    let f = fixture();
    let node = node_id(&f.identity);
    let token = token_for(&node, now() - 60);
    meshly_core_client::save_auth_file(
        &f.auth_file,
        &meshly_core_client::StoredAuth {
            token,
            web_url: ISSUER.into(),
            node_id: node,
            user_id: None,
            email: None,
            name: None,
            plan: Some("pro".into()),
            scopes: vec![],
            expires_at: Some(now() - 60),
        },
    )
    .unwrap();

    let out = cli()
        .args(["auth", "status", "--json"])
        .arg("--identity")
        .arg(&f.identity)
        .arg("--auth-file")
        .arg(&f.auth_file)
        .output()
        .unwrap();
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["expired"], true);
    assert!(
        json["warning"]
            .as_str()
            .is_some_and(|w| w.contains("expired"))
    );
}
