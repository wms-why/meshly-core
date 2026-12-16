# Remote exposure-config edit — desktop target architecture (G4)

This note describes how an incoming `ConfigEditRequest` reaches a running
desktop target and is applied without violating crate boundaries or the
"UI thread never blocks" rule. The wire contract is normative in
`docs/control-protocol.md` §8 and `tests/contracts/config-edit.json`; this file
records the target-side design constraints those workers must follow.

## 1. Crate boundaries

| Crate | Owns | Does not |
| --- | --- | --- |
| `meshly-core-common` | frame tags, structs, payload schema constants, validation helpers (`validate_service_name`, `validate_public_uuid`) | disk, keychain, desktop types |
| `meshly-core-client` | control session, `HelloOk` capability, `Discover` peer fields, incoming server-opened bi-stream dispatch, outbound `ConfigEdit`/`ConfigEditState`, handler callback | config files, store keys, UI |
| `meshly-desktop/engine` | the only desktop crate that names `meshly-core`; translates the core callback into engine events, tracks pending request responders, exposes validate-only and apply hooks | never touches `crates/store`, never reads `settings.json` or keychain |
| `meshly-desktop/store` | the only crate that touches disk or keychain: settings document, `config-edit` settings, revision, audit ring, atomic save, CSPRNG secrets | never names `meshly-core` or protocol frames |
| `meshly-desktop/app` | UI thread, the in-memory `Store`, the opt-in switch, devicelist edit affordance, orchestration of prepare/validate/commit/apply, response construction | never blocks on IO/keychain/filesystem |

`meshly-web` stays read-only for manual-group reporting (G6) and takes no part
in config editing. `meshly-core-server` never stores or parses the edit payload.

## 2. Core client hook (`meshly-core-client`)

The client library gains an optional embedder hook, e.g. a
`ConfigEditEndpoint` / `ConfigEditHandler` passed through a new `run_*` variant
(the existing `run` keeps "no target handler" as its default):

- `state() -> ConfigEditState` (local `editable` + `revision`) is called after
  `HelloOk` when the server advertises `"config-edit"`; the control loop sends
  `ConfigEditState` on a target-opened bi-stream. The embedder can push a new
  state (switch toggled, revision changed) through a watch channel owned by the
  control task, which sends another `ConfigEditState` immediately.
- `handle(request: ConfigEditRequest) -> ConfigEditResponse` is invoked when a
  server-opened bi-stream carries `ConfigEditRequest`. Today `keep_session`
  drains server-opened bi-streams and discards every frame; that drain loop
  must decode the frame and dispatch `ConfigEditRequest` to the handler instead
  of dropping it. The response is written on the same bi-stream's send half and
  the stream is shut down. Heartbeat frames on server-opened streams keep the
  existing drain behavior. The handler call is bounded by a timeout shorter
  than the server's 15 s forward timeout (e.g. 12 s); a timeout or panic is
  answered with `internal_error` and never crashes the control task.
- The client MUST NOT advertise `"config-edit"` in `Hello.capabilities` when no
  handler is installed, and MUST NOT send any new frame unless `HelloOk`
  advertises `"config-edit"`.
- Outbound API: `config_edit(conn, target_node_id, request_id, base_revision,
  payload) -> ConfigEditResult` opens a bi-stream, sends `ConfigEdit`, reads
  `ConfigEditResult`. `discover(conn)` returns peers with the new optional
  `config_editable` / `config_revision` fields surfaced in `PeerStatus` /
  `PeerServiceStatus` (or a sibling field) so the desktop app can render the
  edit affordance without naming meshly-core types.

Only the `engine` crate converts these types into owned desktop types; `app`
never sees a meshly-core struct or frame.

## 3. Engine ↔ app handshake

The core callback runs on the engine's tokio runtime. The engine keeps a map
`request_id -> oneshot::Sender<ConfigEditResponse>` and emits
`EngineEvent::ConfigEditRequest(DesktopConfigEditRequest)` (owned data: request
id, actor NodeID, base revision, parsed ops) to the app through the existing
event queue + waker. The app's `poll` handles it without blocking and later
calls `Engine::respond_config_edit(request_id, response)`, which resolves the
oneshot; the core callback then returns the response to the control task.
Requests carry a timeout so a closed/dropped app window cannot hang the control
session.

The engine also needs two additions that the current `apply_services` lacks:

- **validate-only**: build and validate the candidate three exposed tables
  (plus the rest of the current config: consume/ssh_forward, groups, server)
  without cancelling the running `run` task, returning `Ok(prepared)` or the
  validation error. This mirrors the pre-check `apply_services` already runs
  before teardown.
- **activate prepared**: after the store commit succeeds, activate the already
  validated configuration. If activation fails unexpectedly, return an error
  so the app can roll back the store and keep the old engine running.

`Engine::set_config_edit_state(editable, revision)` pushes the target's local
state into the core client watch channel.

## 4. Target pipeline (app + store)

The target serializes remote edits: at most one `PendingRemoteEdit` exists on
the UI thread at a time. The pipeline is:

1. **Receive** `EngineEvent::ConfigEditRequest`. If the local opt-in switch
   (`config-edit.allow_same_account_edits`) is off, answer `disabled`
   immediately (the server fast path should already have done this; target
   re-checks). If another remote edit is pending, answer `disabled` or
   `internal_error` (serialized, no queue) — never interleave.
2. **Check revision** against the in-memory `Store`'s persisted
   `config-edit.revision`; mismatch -> `stale_revision` with `current_revision`,
   nothing else runs.
3. **Prepare** a candidate: clone the current `Store` snapshot (rows, revision,
   settings), send a `StoreIo::prepare_config_edit` job to the store worker.
   The worker (off the UI thread) parses/validates the closed payload, applies
   ops to a working copy of the three tables, rejects forbidden/unknown fields
   with `invalid_payload`, enforces op/row limits (`too_large`), validates row
   fields and whole-table uniqueness, checks static `root_dir` on the local
   filesystem, generates `shared_secret` for added rows, preserves existing
   `shared_secret`/`uuid`/legacy `groups`, and returns a prepared candidate
   (`PreparedEdit { token, new_store, new_secrets, summary }`) without writing
   anything. `uuid` for an added row is `null`; no public uuid is generated.
4. **Validate in engine**: send the candidate exposed rows (and existing
   consume/ssh_forward) to the engine validate-only path. Any runtime rejection
   (port/address/config error) becomes `invalid_config`; the prepared candidate
   is discarded.
5. **Commit** through `StoreIo::commit_config_edit(token)`: the worker re-checks
   that the live store revision still equals `base_revision` (a concurrent
   local edit fails with `stale_revision`), writes newly generated secrets to
   the keychain first, then atomically writes the settings document (existing
   temp file + fsync + rename + parent-dir fsync, `0600`) containing the new
   three tables, `config-edit.revision = base_revision + 1`, and the new
   `config-edit-audit` entry. On any failure it removes newly written secrets
   and returns `persist_failed` with nothing changed. After a successful write,
   deleted-row keychain entries are removed best effort.
6. **Activate** the prevalidated configuration on the engine. If activation
   fails, restore the previous document and keychain state from the prepared
   snapshot and keep the old engine; answer `persist_failed` (nothing kept).
7. **Publish state**: swap the committed `Store` into the app, call
   `Engine::set_config_edit_state(true, new_revision)` (which causes a
   `ConfigEditState` frame; the server also learns it from the response),
   refresh the UI, and answer `ok: true, new_revision`.
8. **Audit** is part of step 5's atomic document write, so an applied edit and
   its audit entry cannot diverge.

Local UI edits to the three exposure tables bump the same persistent revision
inside their own `Store::save` document write. If a local edit commits while a
remote `PendingRemoteEdit` is between step 3 and step 5, step 5's revision
re-check rejects the remote edit with `stale_revision`; no merge and no
last-write-wins. Unrelated settings changes never bump the exposure revision.

## 5. Secrets and public uuids

- The payload has no `shared_secret`, `uuid`, `groups`, tokens or keys; the
  target never returns them in a response, error, log or audit entry.
- On update, the existing keychain secret reference
  (`secret_reference(SecretScope::Expose/Static/Ssh, "", name)`) and the
  existing public `uuid` are preserved untouched.
- On add, the store generates a fresh 32-lowercase-hex `shared_secret` with the
  local CSPRNG (existing `generate_secret`) and sets `uuid = None`. A remote
  edit therefore cannot publish a new public endpoint; public publishing stays
  a local action.
- On delete, the document row is removed atomically; the keychain secret is
  deleted after commit (best effort cleanup, never a request failure).
- `Error.message` and logs are sanitized; `Debug` implementations redact
  payload/secret/uuid. Static folder validation errors report only a generic
  reason, never directory contents or other filesystem secrets.

## 6. Static path validation

`root_dir` is a target-local path string. Validation runs on the store worker
(which owns filesystem checks):

- UTF-8, 1..=4096 bytes, absolute, lexically normalized with no `.`/`..`
  components, no NUL or control characters.
- Resolves (canonicalize) to an existing directory; non-existent, file, or
  unreadable targets are `invalid_config`.
- MUST NOT equal, be inside, or be an ancestor of the desktop config directory
  (`settings.json` location) or the meshly-core identity/state directory
  (`identity.key`), including via symlink resolution. This prevents a remote
  edit from serving a directory that exposes those files.
- Beyond that the path is the target's own exposure choice: exposure remains a
  local capability governed by the target's opt-in switch, not by groups (G1).

## 7. UI and state

- A local Preferences toggle "Allow same-account devices to edit my exposure
  config" writes `config-edit.allow_same_account_edits` (default off) and
  immediately pushes `ConfigEditState` (off -> `editable: false`; the server
  stops advertising it, and any in-flight request is rejected by the server or
  target with `disabled`).
- The devices list only shows an edit entry when: the local session is
  authenticated (`HelloOk.authenticated == Some(true)`), the server advertised
  `"config-edit"`, and the peer's `Discover` entry has `config_editable ==
  true`. Manual-group and unauthenticated peers never show it; the server
  advertises editable only for authenticated account-group sessions anyway.
- The initiator UI edits a copy of the three exposure tables, sends one
  `ConfigEdit` batch with the peer's `config_revision` as `base_revision`, and
  maps error kinds to user-visible messages: `stale_revision` refreshes the
  peer snapshot and lets the user reapply (never auto-overwrites), `target_offline`
  says the device is offline and that nothing was queued, `disabled` explains
  the target's switch is off, the rest show a validation/denial reason.
- The target UI may surface the local audit ring (`config-edit-audit`) as a
  read-only history of applied remote edits.

## 8. Risks future workers must keep

1. **Server old-version behavior**: an old server closes the control session on
   an unknown tag (`UnknownTag`). Any new client path that sends a config-edit
   frame before checking `HelloOk.capabilities` breaks connectivity.
2. **Revision is only protective if every local mutation bumps it**; skipping
   the bump for a local UI edit reintroduces silent overwrite.
3. **Keychain and document are not one atomic operation**; the specified order
   (write new secrets -> atomic document -> best-effort delete old secrets) and
   rollback on write failure are what preserve "nothing persisted on failure".
4. **Validation-before-persist needs an engine validate-only hook**; calling
   current `apply_services` before persisting would tear down the running
   engine on a rejected remote edit.
5. **Server does not parse payload semantics**, so size/schema/op/row limits
   must be enforced at the target even if the server check is bypassed or
   loose.
6. **Static path exposure is powerful**: forbid config/identity directories and
   symlink escapes; the target opt-in switch (default off) and audit log are
   the consent/bounding mechanisms.
7. **Lost responses are ambiguous**: after apply, a dropped response looks like
   `target_offline`; retrying with the old revision returns `stale_revision`,
   which is the intended reconciliation path.
