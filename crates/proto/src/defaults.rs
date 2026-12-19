//! The one place the default remote endpoints are written down.
//!
//! Two independent defaults exist, and conflating them is what the connection
//! architecture exists to undo:
//!
//! * [`DEFAULT_SERVER_URL`] — the **control plane**: a `meshly-core-server`
//!   serving `GET /.well-known/meshly-control.json`. Discovery, QUIC and the
//!   relay all hang off it. It never involves a web Worker.
//! * [`DEFAULT_WEB_URL`] — the **web app**: browser sign-in handoff,
//!   entitlement tokens, cloud device/group lists. Entirely optional, and
//!   never needed to join a mesh.
//!
//! The public constants are inert `.invalid` placeholders. Production origins
//! are never committed: they are supplied through the environment at build
//! time (release builds inject them from repository secrets) or at run time
//! by the operator. Tests may spell placeholder URLs; what is forbidden is
//! *business logic* duplicating a default.
//!
//! # Overrides
//!
//! Resolution order, most specific first:
//!
//! 1. the process environment (`MESHLY_DEFAULT_SERVER_URL` /
//!    `MESHLY_DEFAULT_WEB_URL`),
//! 2. the same variable at **build** time (`option_env!`), for a distro, a
//!    fork, or the official release pipeline,
//! 3. the placeholder constant below.
//!
//! [`default_server_url`] / [`default_web_url`] return the resolved value;
//! the constants stay the unmodified placeholders so a caller can tell "the
//! default was overridden" apart from "the default is what I expected".

/// Placeholder control-plane origin, used when no build/runtime override is set.
pub const DEFAULT_SERVER_URL: &str = "https://meshly-server.invalid";

/// Placeholder web (account console / sign-in) origin.
pub const DEFAULT_WEB_URL: &str = "https://meshly.invalid";

/// Environment variable overriding [`DEFAULT_SERVER_URL`] at runtime or build
/// time.
pub const DEFAULT_SERVER_URL_ENV: &str = "MESHLY_DEFAULT_SERVER_URL";

/// Environment variable overriding [`DEFAULT_WEB_URL`] at runtime or build
/// time.
pub const DEFAULT_WEB_URL_ENV: &str = "MESHLY_DEFAULT_WEB_URL";

const COMPILED_SERVER_URL: Option<&str> = option_env!("MESHLY_DEFAULT_SERVER_URL");
const COMPILED_WEB_URL: Option<&str> = option_env!("MESHLY_DEFAULT_WEB_URL");

/// The control-plane origin to use by default, honouring overrides.
pub fn default_server_url() -> String {
    resolve(
        DEFAULT_SERVER_URL,
        std::env::var(DEFAULT_SERVER_URL_ENV).ok().as_deref(),
        COMPILED_SERVER_URL,
    )
}

/// The web origin to use by default, honouring overrides.
pub fn default_web_url() -> String {
    resolve(
        DEFAULT_WEB_URL,
        std::env::var(DEFAULT_WEB_URL_ENV).ok().as_deref(),
        COMPILED_WEB_URL,
    )
}

/// Trim, drop empty values and trailing slashes so `https://x/` and
/// `https://x` compare equal.
fn tidy(value: &str) -> Option<String> {
    let trimmed = value.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Pick the winner of the three-level override chain.
///
/// Split out from the getters so the precedence is testable without mutating
/// process-wide environment variables, which tests must not do.
fn resolve(builtin: &str, runtime: Option<&str>, compiled: Option<&str>) -> String {
    runtime
        .and_then(tidy)
        .or_else(|| compiled.and_then(tidy))
        .unwrap_or_else(|| builtin.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_constants_are_inert_placeholders() {
        assert_eq!(DEFAULT_SERVER_URL, "https://meshly-server.invalid");
        assert_eq!(DEFAULT_WEB_URL, "https://meshly.invalid");
        // The two defaults are deliberately different hosts: the control plane
        // must keep working when the web app is down.
        assert_ne!(DEFAULT_SERVER_URL, DEFAULT_WEB_URL);
        assert!(DEFAULT_SERVER_URL.ends_with(".invalid"));
        assert!(DEFAULT_WEB_URL.ends_with(".invalid"));
    }

    #[test]
    fn runtime_override_wins_over_build_time_override() {
        assert_eq!(
            resolve(
                "https://builtin",
                Some("https://runtime"),
                Some("https://build")
            ),
            "https://runtime"
        );
    }

    #[test]
    fn build_time_override_wins_over_the_constant() {
        assert_eq!(
            resolve("https://builtin", None, Some("https://build")),
            "https://build"
        );
    }

    #[test]
    fn empty_overrides_fall_through() {
        assert_eq!(
            resolve("https://builtin", Some("  "), None),
            "https://builtin"
        );
        assert_eq!(
            resolve("https://builtin", None, Some("")),
            "https://builtin"
        );
    }

    #[test]
    fn overrides_are_trimmed_of_whitespace_and_trailing_slashes() {
        assert_eq!(
            resolve("https://builtin", Some(" https://example.com/ "), None),
            "https://example.com"
        );
    }

    /// The getters must never panic and must produce a usable origin.
    #[test]
    fn getters_resolve_to_something() {
        assert!(default_server_url().starts_with("https://"));
        assert!(default_web_url().starts_with("https://"));
    }
}
