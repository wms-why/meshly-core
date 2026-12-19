# Self-update

`crates/update/src/lib.rs` is the whole engine; the CLIs are thin wrappers
(`meshly-core-client update` / `upgrade`, `meshly-core-server --update`,
`--check-update`). What follows is the contract, in the order things break if
you get it wrong.

## Two version lines

`meshly-core` versions two different things, and the updater only ever deals
with one of them.

- The **release line** is the version of the two published binaries,
  `meshly-core-client` and `meshly-core-server`. It is what a release tag
  names (`v0.1.6`), what `--version` prints, and what this engine compares the
  running binary against. Both binary crates declare it explicitly in their
  `Cargo.toml`, so `env!("CARGO_PKG_VERSION")` inside them *is* the release
  line.
- The **library line** is `[workspace.package].version` — the version of the
  crates an embedder links against (`meshly-core-proto`, `meshly-core-config`, `meshly-core-update` and the internal test
  crates inherit it).

The two lines move independently: a library change does not force a release,
and a release does not look like a library break. `crates/e2e/tests/
version_policy.rs` enforces the split and the "one release line for both
binaries" rule.

## Release artifacts

- **Archive names are a shared contract.** `asset_name()` mirrors
  `meshly-web/src/features/install/install-script.ts` (`ARCHIVES`, plus
  `checksums.txt` = `<sha256>  <filename>`). Change both together, in the same
  change, or the installer and the updater disagree about what a release
  contains. The engine only ever extracts the member named
  `meshly-core-client` / `-server`; entries with `..` or absolute paths are
  refused.
- **`release.yml` refuses tags that disagree with the release line** (the
  `tag-check` job). It reads the version of `crates/client` and
  `crates/server` — which must be the same number, since one tag publishes
  both binaries — and refuses the release if the tag is anything else.
  `releases/latest` + semver comparison both assume the tag and the built
  version are the same string; a prerelease tag (`v0.1.6-rc.1`) means the
  version in those two manifests must carry the same suffix. The **library**
  line (`[workspace.package].version`) is deliberately *not* consulted: it is
  not what a tag names.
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
  project release key (id `AAD8F832863AE039`, ed25519), and
  `MINISIGN_PUBLIC_KEYS` is the compiled trusted-key set whose first entry is
  `MINISIGN_PUBLIC_KEY` (the legacy/default key). So releases are authenticated,
  not merely integrity-checked; the private half lives only in the
  `MINISIGN_PRIVATE_KEY` repository secret.
- `MESHLY_UPDATE_PUBKEY` overrides the compiled key set — the tests depend on
  that, because they cannot hold the production secret key and generate a
  throwaway one instead. The value accepts either one base64 minisign public key
  (legacy single-key behaviour) or a comma-separated list of keys. A non-empty
  value replaces the compiled set; an empty value falls back to it. Every key is
  validated: empty entries, malformed keys and duplicate minisign key ids fail
  closed before any signature is trusted.
- **Key selection is by the signature's minisign key id.** Verification picks
  the one trusted key whose 8-byte minisign key id matches the signature and
  rejects an unknown id with an explicit error; it never tries unrelated keys as
  a fallback. The signed artifact format is unchanged (`checksums.txt` plus a
  detached `checksums.txt.minisig`).
- A key present ⇒ a signature is **mandatory**; with no key configured (for
  example a fork that cleared both `MINISIGN_PUBLIC_KEY` and
  `MINISIGN_PUBLIC_KEYS`) the updater installs on the sha256 alone and prints a
  loud warning. Never make that warning quiet, and never empty the constants to
  make an unsigned release installable.
- **Rotation sequence.** First ship a release whose compiled set trusts both the
  current and the next release public key (append the incoming key's base64 body
  to `MINISIGN_PUBLIC_KEYS`, or configure both comma-separated in
  `MESHLY_UPDATE_PUBKEY`). Then switch signing to the next key. Wait past the
  artifact validity window for the old key, and only then remove the old key in
  a later release.
- The release key set is independent of the offline licence keys
  (`LICENSE_PUBLIC_KEY` / `LICENSE_PUBLIC_KEYS`, overridden by the single key or
  comma-separated key list in `MESHLY_LICENSE_PUBKEY`) and of the desktop
  updater key: none may authorise another's documents; see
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
version (as before), `--update --version v0.1.6` selects a release. That is why
`disable_version_flag = true` is set on its `Cli`.

```text
meshly-core-client update            # install the latest stable release (alias: upgrade)
meshly-core-client update --channel prerelease
meshly-core-client update --version v0.1.6   # pin a tag instead of tracking latest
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
