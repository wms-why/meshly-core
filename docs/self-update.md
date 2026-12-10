# Self-update

`crates/common/src/update.rs` is the whole engine; the CLIs are thin wrappers
(`meshly-core-client update` / `upgrade`, `meshly-core-server --update`,
`--check-update`). What follows is the contract, in the order things break if
you get it wrong.

## Release artifacts

- **Archive names are a shared contract.** `asset_name()` mirrors
  `meshly-web/src/features/install/install-script.ts` (`ARCHIVES`, plus
  `checksums.txt` = `<sha256>  <filename>`). Change both together, in the same
  change, or the installer and the updater disagree about what a release
  contains. The engine only ever extracts the member named
  `meshly-core-client` / `-server`; entries with `..` or absolute paths are
  refused.
- **`release.yml` refuses tags that disagree with `[workspace.package].version`**
  (the `tag-check` job). `releases/latest` + semver comparison both assume the
  tag and the built version are the same string; a prerelease tag
  (`v0.2.0-rc.1`) means the version in `Cargo.toml` must carry the same suffix.
- **The `.zip` extractor only exists under `#[cfg(windows)]`.** Nothing on
  Linux/macOS type-checks it, so an error there waits until the Windows release
  job runs (this is how v0.1.1 shipped a red Windows build: `zip` 9's
  `file_names()` yields `ZipResult<Cow<'_, str>>`, not `&str`). `ci.yml`
  `cargo check`s the Windows and macOS targets on every push — keep those jobs,
  and check a `cfg(windows)` edit by hand before pushing a tag.

## Channels and tag discovery

- **Stable tag discovery is a redirect, not the API.**
  `releases/latest/download` redirects to `releases/download/<tag>/…`;
  `resolve_latest_tag` follows the `Location` headers by hand (the client that
  does the discovery must not follow redirects itself, or the tag is gone).
- The GitHub API is used **only** for `--channel prerelease`, because
  `releases/latest` never points at a prerelease; it is rate limited to
  60 req/h, which is why it is not on the stable path.

## Verification

- **minisign signs `checksums.txt`, not the archives.** One signature
  authenticates every hash. `MINISIGN_PUBLIC_KEY` in `update.rs` holds the
  project key (id `AAD8F832863AE039`, ed25519), so releases are authenticated,
  not merely integrity-checked; the private half lives only in the
  `MINISIGN_PRIVATE_KEY` repository secret.
- `MESHLY_UPDATE_PUBKEY` overrides the baked-in key — the tests depend on that,
  because they cannot hold the production secret key and generate a throwaway
  one instead.
- A key present ⇒ a signature is **mandatory**; with no key configured the
  updater installs on the sha256 alone and prints a loud warning. Never make
  that warning quiet, and never empty the constant to make an unsigned release
  installable.
- Key rotation has no key *list*: publish the new key in a release, wait for
  clients to reach it, then rotate the secret.
- The licence key (`LICENSE_PUBLIC_KEY` / `MESHLY_LICENSE_PUBKEY`) is a
  **different** key and cannot authorise a release; see
  [`policy-and-licensing.md`](policy-and-licensing.md).

## Process behaviour

- **`update` must not exit or restart the process.** systemd, the desktop app,
  and the DSH plugin own these processes; a self-restart races its supervisor.
  Print "restart to take effect" and return. Do not add `exec`.
- **Never escalate privileges.** A read-only install directory is an error
  telling the user to re-run with sudo or set `MESHLY_INSTALL_DIR`, never a
  password prompt.

## CLI

`meshly-core-server` has **no subcommands** and therefore no subcommand-scoped
`--version`. Its `--version` takes an *optional* `TAG`: bare it prints the
version (as before), `--update --version v0.2.0` selects a release. That is why
`disable_version_flag = true` is set on its `Cli`.

```text
meshly-core-client update            # install the latest stable release (alias: upgrade)
meshly-core-client update --channel prerelease
meshly-core-client update --version v0.2.0   # pin a tag instead of tracking latest
meshly-core-client update --check            # report only, install nothing
meshly-core-client update --dry-run --yes    # download + verify, change nothing
meshly-core-server --check-update            # JSON: current/latest/updateAvailable
meshly-core-server --update [--version <tag>]
```

`--check` / `--check-update` exit `0` when up to date, `2` when an update is
available, `1` on error, so they compose in shell conditionals. Without `--yes`
the installer prompts, and it refuses to run when stdin is not a terminal.

## Testing

`std::env::set_var` is unsafe in edition 2024 and env is process-global: tests
that touch `MESHLY_*` serialise on a mutex (see `crates/client/tests/update.rs`),
and the integration suite never reaches the network — it serves a real archive
from `127.0.0.1:0`.
