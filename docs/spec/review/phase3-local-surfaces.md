# Phase 3 security review B: local attack surfaces on the desktop

Reviewer B, 2026-11-15, worktree at `78eb9af` (`phase3-desktop`). Scope: the Secret Service and
`KeyringBridge`, the ssh-agent and `SshBridge`, hotkey fill and `pvault-picker`, `pvault-nm-host`,
the CLI and desktop secret handling, the unit and install scripts, and the dependencies and
`deny.toml` exceptions added this phase. I read the code, not the summaries. Attackers considered:
another local uid; a same-uid process (a remote coding agent on the desktop, C3); a malicious D-Bus client; a
malicious ssh server or forwarded agent; a page or extension over native messaging; a hostile
window in the Wayland session.

**What "same-uid" can and can't do here.** A same-uid process can connect to the IPC socket, the
agent socket and the session bus. It can ptrace the user's other processes, except the daemon
itself, which is `PR_SET_DUMPABLE=0`. It can rewrite `~/.local/bin`, `~/.config/systemd/user`,
`~/.ssh/known_hosts` and `~/.config/pvault`. It can signal and restart the daemon, create Wayland
windows and layer surfaces, and talk to Hyprland's IPC sockets. It **cannot** produce a YubiKey
touch, and it can't learn the master password or the FIDO2 PIN unless the owner types one into
something it controls. A control is meaningful against same-uid code only if it forces one of
those two things. Most of the findings below are places where it doesn't.

Proof tests (they assert the **current** behaviour; a fix should invert or delete them):

- `crates/pvault-daemon/tests/review_p3b_ipc.rs`: `p3b_same_uid_ipc_client_reveals_without_approval_and_defeats_locking` (P3B-1, P3B-2, P3B-3)
- `crates/pvault-daemon/tests/review_p3b_secret_service.rs`: `p3b4_…`, `p3b5_…`, `p3b11_…`, `p3b12_…`
- `crates/pvault-daemon/tests/review_p3b_agent_fill.rs`: `p3b7_…`, `p3b9_…`

All of them pass on the server (`dbus-daemon` 1.16.2, kernel 6.12, `ptrace_scope` 0). Run them with
`cargo test -p pvault-daemon --test review_p3b_ipc --test review_p3b_secret_service --test review_p3b_agent_fill`.

## Findings

| Id | Sev | Where | What | Attack | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| P3B-1 | **critical** | `crates/pvault-daemon/src/backend/mod.rs:519-536`, `backend/vault.rs:382-410` (`reveal`, `otp`, `gate`) | `RevealField`, `CopyField` and `Otp` hand the value to **any** same-uid IPC client with no TM-R40 approval. Only D24 "sensitive" items ask anything (the MP), and that prompt goes back to the requesting connection. This breaks TM-R23 ("must not reveal … without a TM-R40 approval owned by the daemon … covers AI agents"), and the CLI's own docs claim the opposite (`pvault-cli/src/lib.rs:15`). | While the vault is unlocked, a remote coding agent runs `pvault get --reveal <item>` (or speaks the IPC directly) for every item. It gets every login password, every TOTP **seed** (`field: "otp"` returns the `otpauth://` URI), secure notes, notes and custom fields. No touch, and no prompt the owner could see. This makes the Secret Service and ssh-agent touches moot for everything outside the Keyring vault and ssh keys. | `review_p3b_ipc.rs`, section P3B-1: a `Cli`-kind client with no desktop UI connected reveals the password, copy value, notes and TOTP seed; `approvals == 0`, and no `Prompt` event at all. | Gate every value-returning request (`RevealField`, `CopyField`, `Otp`) behind `approve_with_touch`, with a prompt naming item, field and requester (peer pid → exe via `SO_PEERCRED`, advisory). The "owner's own click" exception in TM-R40 can't key on `ClientKind`, which is self-declared (P3B-3). So either touch on every reveal, including from the desktop (simplest, matches the letter of TM-R40), or a short per-item "recently approved" window. Decide this with the owner: it's the biggest UX trade-off of the phase. |
| P3B-2 | **high** | `daemon.rs:651-667` (`SetSettings`), `backend/mod.rs:418-459` (`enable_quick`), `pvault-native/src/ipc/proto.rs:767` (`is_activity`) | Any same-uid client can, with no re-auth: (a) set `on_screen_lock=false`, `on_suspend=false`, `idle_minutes=1440` (TM-R47/D22 off); (b) **set its own quick-unlock PIN** (`EnableQuickUnlock` only needs the session to have been MP-unlocked); (c) hold off the idle lock forever with any request (everything but `Status`/`AnswerPrompt` counts as activity). | The agent turns off screen-lock locking, sets quick unlock to a PIN it knows, and keeps pinging. The owner locks or walks away. The agent `QuickUnlock`s with its PIN and reads everything (P3B-1). So locking is no protection against a process that was present once while the vault was unlocked. | `review_p3b_ipc.rs`, section P3B-2: settings changed; owner `Lock` → `Locked`; rogue `QuickUnlock` with its own PIN → `Unlocked`, then reveals; no touch. | `EnableQuickUnlock` and `SetSettings` that weaken locking need the touch (`DisableQuickUnlock` and the self sign-out through `SignOutThisDevice` or `RevokeDevice` of this device are a DoS only, but take no factor either), or the MP typed again, and should be routed only to an approved UI. Persist settings with the same gate (the TODO). Count only requests from the desktop UI or picker as activity, or none (use logind idle). |
| P3B-3 | **medium** | `pvault-native/src/ipc/server.rs:27` (`client` = "what the client said it is"), `daemon.rs:316-323` (`answer`), `backend/ceremony.rs:180-240` (`approve_with_touch`, `PIN_TRIES`) | `ClientKind` is self-declared, so any process can be a `Desktop`. It then receives every Secret Service, ssh and fill approval prompt, including the **security-key PIN prompt** inside an approval, and may answer it. Each approval accepts 3 wrong PINs, and approvals can be triggered at will (any bus client, any agent client), with no global limit or cool-down. | The impostor answers every `SecurityKeyPin` prompt with a wrong PIN, triggering approvals repeatedly. 3 wrong PINs → the FIDO2 key blocks PIN use until it is re-plugged. 8 in total → the PIN is blocked for good, and only a FIDO reset (which destroys every credential on the key) brings it back. The owner then needs the second key or the recovery kit. Approval-fatigue spam comes for free. | `review_p3b_ipc.rs`, section P3B-3: one Secret Service `CreateItem` → 3 wrong PINs reached the key (`CountingKeys.wrong_pins == 3`). | Treat a wrong PIN as "stop": no retry inside an approval; ask the PIN once per unlock, kept in the daemon (UV token) rather than per approval. Refuse to send a PIN when `attempts_left ≤ 3`. Rate-limit approvals per requester and globally. Don't route PIN prompts to self-declared clients; at minimum, show in the PIN prompt which approval it belongs to. |
| P3B-4 | **high** | `secret_service/caller.rs:239-330` (`inspect`, `identify`), `secret_service/service.rs:131-185` (`app_key`, `is_approved`, `approve`); runbook `docs/linux-keyring-switch.md:125,164-170` | A "yes" is remembered **until lock** for `(exe path, exe SHA-256)`, and any process can wear that identity: (1) **run the approved binary itself**; the runbook's own test step approves `secret-tool`, after which `secret-tool lookup <anything>` from any script returns every Keyring item with no touch; (2) `LD_PRELOAD`/ptrace into it; (3) connect to the bus from a child that then `exec`s the approved binary, or hand a connected socket over (the bus records the *connecting* pid; the pidfd check proves the pid wasn't reused, not that the code on the connection is that exe). The docs say "the touch is the boundary", but after the first approval there is no touch. | Edge/Chromium is approved at the first unlock every day. A remote coding agent then reads "Chromium Safe Storage" (all browser cookies and passwords) and every other Keyring item without any prompt, by `LD_PRELOAD`ing Edge, or more simply through any approved generic tool. | `review_p3b_secret_service.rs::p3b4_borrowed_bus_socket_is_approved_as_the_other_exe_and_inherited`: the test binary takes a `/usr/bin/sleep` child's bus socket (`pidfd_getfd`) and is approved as `/usr/bin/sleep`, `UntilLock`. A second such connection reads another app's secret with no new approval; the test binary as itself is refused. | Owner decision (see C-2). Options: never remember for generic tools (`secret-tool`, `gdbus`, `busctl`, `dbus-send`, shells: a deny-list of "proxy" binaries) or for exes with `LD_*`/`DYLD_*` in `/proc/<pid>/environ`; bind remembered approvals to the attributes approved (e.g. Chromium's own `application` value), not the whole collection; shorten "until lock" to minutes. Fix the runbook so it doesn't teach approving `secret-tool` for the whole unlock, and correct "the touch is the boundary". |
| P3B-5 | **medium** | `bridge.rs:329-359` (prompt text), `secret_service/service.rs:151-185`, `collection.rs:72-103`, `item.rs:62-100` | One approval opens **the whole Keyring vault for read, write, overwrite (`CreateItem replace=true` on another app's attributes) and delete**, for that app until lock. The prompt shows only `Secret: change: <new label>` or the requested labels, with no word about scope, and "Write" approvals look harmless. | A tool asks to store "My tool token". The owner touches. The tool reads Chromium Safe Storage, or *replaces* it with a key it knows (Chromium then encrypts new cookies and passwords to it), or deletes items. | `review_p3b_secret_service.rs::p3b5_a_write_approval_for_one_new_item_opens_every_item`: one `Write` approval for "My tool token" → `GetSecrets` of Chromium's item, overwrite via `replace`, then `Delete`; 1 approval in total. | Scope approvals to what was shown: per item (or per attribute set) and per access kind; ask again for `replace` or `Delete` of an item the app didn't create. Otherwise the prompt must say "all N keyring items, read/change/delete, until the vault locks". |
| P3B-6 | **medium** | `fill/hyprland.rs` (whole), `fill/mod.rs:383-415` (`type_into`) | TM-R46's "re-check the active window" checks Hyprland's `activewindow`, which (1) **ignores layer-shell surfaces**: the picker relies on exactly this (`pvault-picker/src/app.rs:1-3`), and a layer surface with `keyboard_interactivity: exclusive` gets the keystrokes while `activewindow` still names the target; (2) is read from `$XDG_RUNTIME_DIR/hypr/<sig>/.socket.sock`, which a same-uid process can rename and replace with a proxy that answers `activewindow` as it likes. | The owner presses the hotkey in Edge, picks the bank login and touches. During `settle` or typing, the agent maps an overlay layer surface with exclusive keyboard focus (no Hyprland permission gates layer-shell). The password is typed into the agent's surface, and every re-check passes. Same result with a fake IPC socket. The touch was real, and it named the right target. | Reproduction only (needs a live Hyprland): `hyprctl activewindow` while any `zwlr_layer_surface_v1` with exclusive interactivity (e.g. the picker, or `fuzzel`) has focus still names the window below. | Before typing, also require that no layer surface holds keyboard focus (`j/layers`; compare against the picker's own namespace) and keep that check per key. Pin the socket by `fstat` dev/inode at daemon start and refuse a changed one (it still only catches a swap after start). State in `docs/linux-fill.md` that the re-check guards against accidents (notifications), not against same-uid code; the touch protects *which value* is typed, not *where it lands*. |
| P3B-7 | **medium** | `fill/mod.rs:409-414`, `fill/vkbd.rs:168-183` | The target is re-checked **once per keymap chunk**, and a value with ≤200 distinct characters is one chunk. So it's checked once before the first key and never while a username⇥password types (each key does a Wayland roundtrip plus 2 ms, tens to hundreds of ms in all). DC-20 names `hyprctl dispatch focuswindow` as the threat. | The agent watches `.socket2.sock` (e.g. `openlayer>>`/`activewindow>>` around the picker) and calls `hyprctl dispatch focuswindow` on its own window as typing starts. Everything after the first key lands in the agent's window. | `review_p3b_agent_fill.rs::p3b7_a_password_is_typed_after_a_single_focus_check` (username⇥password = 1 chunk = 1 check). | Re-check before every key press (one IPC round trip each), and subscribe to `socket2` events to abort on any focus or layer change. Type the password last, after the username, with a check in between. |
| P3B-8 | low | `fill/mod.rs:126-141,309-325`, `backend/fill.rs:64-76`, `backend/mod.rs:467-475` | Fill approvals name the target by its **self-declared window class** (`app_id`), not its pid's exe. Any client can `FillBegin`/`FillCommit` any item into any window it focuses. Approvals from the three modules aren't serialised, so concurrent CTAP requests can race for one touch. | The agent focuses its own window (class `microsoft-edge`), sends `FillBegin` + `FillCommit{bank, Password}` right after the owner pressed the real hotkey. The prompt reads "type the password of “Bank” into microsoft-edge". The owner touches; the agent's window receives the password. | Reasoning plus the existing `fill/tests.rs` (class comes from the compositor reply). | Show the target pid's exe (from `/proc`, advisory) and the requesting IPC peer in the prompt. One global approval queue across Secret Service, ssh and fill, with one CTAP request at a time and the prompt that's waiting for the touch shown alone. |
| P3B-9 | low | `ssh_agent/mod.rs:191-193` (`Purpose::text`), `text.rs` | The login prompt puts the requester's user name inside quotes. `clean()` strips controls and bidi but not `"`, wide spaces or look-alike text, so 64 characters are enough to write a fake destination before the real one. | A same-uid process logs in to github.com as the owner with user `git" to my-pi.lan (host key SHA256:…)␣␣␣·`. The prompt starts "log in as "git" to my-pi.lan (host key …)". The real destination follows further along the line, after the injected text. | `review_p3b_agent_fill.rs::p3b9_login_prompt_user_can_spell_a_fake_destination` | Show the user name in its own field (as the desktop prompt does for key and client), escape quotes, collapse whitespace, and put the destination first. |
| P3B-10 | low | `ssh_agent/known_hosts.rs:24-75` | Destination names come from `~/.ssh/known_hosts`, which same-uid code can edit. It can give GitHub's host key the name `my-pi.lan`. | Together with P3B-9 or alone, a GitHub login reads as a login to a harmless host. | Reasoning. | Show names from `/etc/ssh/ssh_known_hosts` separately; warn when a key has names in both files that differ, or when the user file changed since the daemon started. Accept it as advisory and say so in `docs/linux-ssh-agent.md`. |
| P3B-11 | low | `secret_service/mod.rs:258-270` (`watch_store`), `bridge.rs:79-82` (`Lagged` → `set(current)`) | Approvals are cleared only when `watch_store` *sees* `unlocked` flip. A lock and unlock that arrive as one coalesced `watch` update (two quick sends, or the bridge's `Lagged` path re-reading the current state) look like a generation bump, so every approval outlives the lock. The ssh side is safe, because its epoch value changes. | Unlikely in practice: it needs a lock and unlock between two runs of the watcher task, or a flood of 256+ events. Violates "remembered until the vault locks" (TM-R21). | `review_p3b_secret_service.rs::p3b11_lock_and_unlock_seen_as_one_update_keep_approvals` (5/5 runs). | Carry an unlock epoch in `StoreState` (as `LockWatch` already does for ssh) and clear approvals whenever it changes. |
| P3B-12 | low | `secret_service/caller.rs:66-88` (`display_name`), `:149-166` (`script_from_cmdline`) | The Secret Service prompt's app name isn't cleaned (unlike the ssh agent's `text::clean`). An exe file name or an interpreter's script argument can carry newlines and bidi controls, so the first line looks like a trusted app and the real path sits many lines down. | An exe named `msedge [app-microsoft‐edge.service]\n\n\n…` in `~/.cache`. | `review_p3b_secret_service.rs::p3b12_approval_app_name_keeps_newlines_and_bidi` | Run `display_name` (exe, script, unit, Flatpak id) through `ssh_agent::text::clean`, and show the full exe path as its own field. |
| P3B-13 | low | `secret_service/index.rs:37-46` | The on-disk `keyring-index` hashes `(name, value)` pairs with a **global, unsalted** domain string, and lists real vault item ids. One precomputed table of common pairs (`xdg:schema`, `application: chrome`, usernames, hosts) works on every install. It also reveals the number of keyring items and their server-side ids. | Someone holding a disk image or backup of `~/.local/share/pvault` confirms which apps and accounts have keyring items. | Reasoning. | Mix in a random per-install salt kept next to the index (D20 metadata either way, but no cross-install tables), and use random local ids in the index instead of vault item ids. |
| P3B-14 | low | `pvault-cli/src/format.rs:77`, `fill/hyprland.rs:151`, `pvault-cli/src/commands.rs:389,443` | `clean()` in the CLI and for window titles/classes replaces controls but keeps bidi/format characters (U+202E, U+2066…). `get --reveal`/`otp` write the raw value to a TTY, so a value from an imported CSV (or, later, a shared vault) can carry terminal escapes (OSC 52 sets the clipboard on many terminals). | A hostile CSV row whose password holds `ESC ]52;c;…` → `pvault get --reveal` rewrites the clipboard. | Reasoning. | Reuse one shared `clean()` (controls + bidi + format). When stdout is a TTY, refuse or escape control bytes in `--reveal` output (print as `\xNN` with a warning). |
| P3B-15 | info | `crates/pvault-daemon/src/main.rs:134`, `backend/mod.rs:81` | Production has no CTAP backend (`NoSecurityKeys`), so every D46 approval and step-up fails closed. Fill, Secret Service access and ssh signing can't be approved on the desktop yet. P3B-1/P3B-2 are **not** affected: they need no approval. | — | — | Track it, and don't enable the Secret Service switch before CTAP lands. |
| P3B-16 | info | `ssh_agent/mod.rs:703-778`, `listen.rs` | No read timeout per connection, and a 64-connection cap; `identities` waits 30 s while locked. A same-uid process can hold all slots, so ssh and IPC stall (local DoS). | — | — | Add a per-connection idle timeout, plus a per-peer-pid cap. |
| P3B-17 | info | `deny.toml` (`RUSTSEC-2026-0192`) | The reason says "pvault-desktop only, system fonts only", but `ttf-parser` is also in `pvault-picker` (`cargo tree -i ttf-parser`), and fontconfig reads `~/.local/share/fonts`, which same-uid code can write. Harmless here (same-uid has easier paths), but the justification is inaccurate. | — | `cargo tree -e normal -i ttf-parser` | Fix the reason text. |
| P3B-18 | info | `secret_service/keyring_import.rs`, `daemon.rs:675` | `KeyringImport` (any IPC client, no approval) copies from whoever owns `org.freedesktop.secrets` and **updates** existing items' secrets when label and attributes match. Before the switch, a same-uid process that kills gnome-keyring and takes the name decides what lands in the Keyring vault. | Plant a known "Chrome Safe Storage" key before the switch. | Reasoning. | Gate the import with the touch, and only create items (report changed ones instead of overwriting them). |
| P3B-19 | info | `pvault-picker/src/app.rs:420-445` (`Retarget`) | After `FillTargetChanged`, the picker calls `FillBegin` again, which records whatever window is active *now*, possibly the one that just stole focus. | The owner retries without noticing that "Type into: …" changed. | Reasoning. | After a target change, close the picker (or require a fresh hotkey press) instead of re-targeting silently. |

## Resolutions (2026-11-15)

The proof tests in `crates/pvault-daemon/tests/review_p3b_secret_service.rs` and
`review_p3b_agent_fill.rs` are inverted: they now assert the fixed behaviour.

- **P3B-4 — fixed.** No approval is remembered per app. A yes belongs to one D-Bus connection,
  ends when it closes, calls `Lock`, or the lock epoch moves. The exe stays a display hint
  (`secret_service/service.rs` `Grants`, `caller.rs`). Runbook no longer approves `secret-tool` for
  the unlock and says plainly what a touch gives away. C-2 decided: per connection.
- **P3B-5 — fixed.** Approvals are scoped to the access kind (read / replace / create / delete) and
  the items shown; a create's yes lets that connection change only the created item. `Unlock` is
  read-only; `replace` of another item and `Delete` ask their own approval. The prompt says the
  scope and "this connection only" (`bridge::secret_access_text`).
- **P3B-6 — fixed (accidents only).** Fill refuses to type while a top/overlay layer surface mapped
  since the hotkey (other than the picker's namespace) or any foreign overlay layer exists
  (Hyprland 0.57's `j/layers` has no keyboard-interactivity field), checks it before every chunk,
  and aborts on socket2 `openlayer`. The Hyprland socket path is validated (private dirs, our
  socket, no symlink) and pinned by inode. Same-uid code can still fake the socket before start:
  documented in `docs/linux-fill.md` (the touch is the boundary).
- **P3B-7 — fixed.** `activewindow` is checked before every key press, and socket2
  `activewindowv2`/`openlayer`/`focusedmon` during typing abort at the next key.
- **P3B-8 — fixed.** The prompt names the target by title, class, pid and exe (hints, quoted).
  `bridge::approval_gate` serialises every module approval (Secret Service, ssh, fill, keyring
  import); a lock while one waits drops it.
- **P3B-9 — fixed.** Login prompts lead with the host key fingerprint; the user name comes last,
  quoted with `"`/`\` escaped and whitespace collapsed (`ssh_agent::text::quote`).
- **P3B-10 — fixed (advisory).** Names are shown as "~/.ssh/known_hosts says …" and "system
  known_hosts says …", with a note when they disagree; docs say the fingerprint is the
  trustworthy part.
- **P3B-11 — fixed.** `StoreState::epoch` moves on every lock-state change (and on lost bridge
  events); approvals record it and are checked against it on every use.
- **P3B-12 — fixed.** Every caller string in the prompt is cleaned (control, bidi, format) and the
  full exe path is shown; weak identities are flagged "unverified".
- **P3B-13 — fixed.** HMAC-SHA-256 with a random per-install key (`keyring-index.key`, 0600); D-Bus
  item ids are keyed public ids, so the index holds no vault item ids. A v1 index is ignored.
- **P3B-16 — fixed.** Agent connections: 5 min idle timeout, 10 s per message body, 64 total and
  8 per peer pid. Documented as a remaining local DoS.
- **P3B-17 — fixed.** `deny.toml` reason names both iced crates and the user font dir.
- **P3B-18 — fixed.** `KeyringImport` checks the name owner's exe is `gnome-keyring-daemon`
  (hint), reads from that unique name only, needs a touch naming the source, and never overwrites
  an existing item (a differing secret is counted in `conflicts` and its label listed in
  `conflict_labels`, shown by the CLI; fix-ipc).
- **P3B-1 — fixed (fix-ipc).** The *owner connection* is the IPC connection that unlocked with
  the master password or PIN (or created the account), until lock or until it closes; another
  connection becomes the owner only by typing the master password. Every other connection needs a
  YubiKey touch per release (`RevealField` incl. `history:N`/`attachment:<id>`, `CopyField`, `Otp`,
  `RevealHistoryPassword`, `SaveAttachment`, `RegenerateRecoveryKit`) through `approve_with_touch`
  behind `approval_gate`; the prompt (`ApproveRelease`) names the value, item and requester (pid,
  exe: hints) and goes to the requester and the owner. No CTAP backend = refused. The rule table
  is in `crates/pvault-daemon/src/daemon.rs`. Proof test `review_p3b_ipc.rs` inverted.
- **P3B-2 — fixed (fix-ipc).** `SetSettings` that loosens any lock setting, `EnableQuickUnlock` and
  `DisableQuickUnlock` need the master password typed again (`ConfirmMasterPassword`, to the
  requesting connection: a same-uid process doesn't know it). Only the owner connection's
  requests count as activity; `ReportActivity` from others is a no-op.
  **Persistence (the TODO, 2026-11-17):** the lock policy set in Settings is saved to
  `~/.local/share/pvault/lock-policy` (atomic, 0600) as `v2 <g> <values> <tag>`, the tag an
  HMAC-SHA-256 under the `KEK` over the generation and the values (`backend::lock_policy_mac`).
  Every save bumps `g`, and `g` is recorded in a daemon-internal secure note in the Keyring vault
  ("pvault: lock settings, device …", `quick_anchor::Record::LockPolicy`, hidden from and refused
  to every IPC client like D63's and D64's) and in RAM. **The record is written first, then the
  file** (review 7: a crash between them leaves the record ahead, which fails closed); if the
  record can't be written the old file is deleted and the new policy lasts only for this run. The
  next generation counts only a file whose tag verifies (an unverified one can't freeze it at the
  top). The record lives in the account's "Keyring" vault, which the daemon creates if it's
  missing (as D63 does; vaults are account-wide and synced, so a device that never ran the Secret
  Service, Windows included, uses the existing one). With the first unlock after a start the
  file is read with the new vault before the session counts as unlocked and applied in the same
  step; an unlock cancelled, or one where the tag can't be computed, leaves it to the next unlock.
  It is applied only if the tag verifies **and** `g` isn't below the record or the RAM floor; a
  missing or unparseable record fails closed; a vault that can't be read now decides nothing
  (the next unlock retries). Otherwise the start-up policy applies (logged; the file is deleted), so an
  older copy written back (a looser policy the owner later tightened) or a deleted or damaged file
  never gives anything looser than the start-up policy. **The start-up policy is only ever tighter
  than D22**: `config.toml`'s `[lock]` values looser than the D22 defaults are logged and ignored
  (`daemon::startup_lock_policy`, both the Linux and the Windows daemon), so loosening is only
  possible in Settings with the master password (TM-R47). An MP change on this device re-saves
  the file under the new `KEK` if it verified; one elsewhere makes it stale (start-up policy).
- **P3B-3 — fixed (fix-ipc).** Prompts go only to the requesting connection and/or the owner
  connection; `Desktop` means the owner connection if it is a desktop, else the approval fails at
  once ("unlock in pvault-desktop"). PIN budget in `backend/ceremony.rs`: at most one wrong PIN per
  ceremony or approval, retries shown, and at ≤ 3 retries a `PinRetriesLow` "I understand" prompt
  before any PIN (`SecurityKeys::pin_retries`, CTAP `getPinRetries`, for the CTAP backend to fill).
- **P3B-14 — fixed (fix-ipc).** One cleaner, `pvault_native::ipc::text::clean` (control, bidi,
  format), used by the CLI and the desktop prompts. `get --reveal` and `otp` on a terminal escape
  control/bidi/format characters (`\xNN`, with a note); piped output is raw (documented in the CLI
  docs).
- **P3B-16 — fixed for the IPC socket too (fix-ipc).** A connection idle for 5 min with nothing
  running is closed (`ConnConfig::idle_timeout`); `IpcClient` sends a `Status` keepalive every
  2 min. The 64-connection cap is documented in `pvault_native::ipc`.
- **P3B-19 — fixed.** After `FillTargetChanged` the picker says so and closes; a retry that finds a
  different window also closes.

## Concerns for the owner

C-1. **Same-uid code owns the client, not just the IPC.** The binaries live in `~/.local/bin`
and the unit in `~/.config/systemd/user` (`scripts/install-desktop-remote.sh`). A remote coding agent running as
alice can do any of these:

- replace `pvault-daemon` or `pvault-desktop`
- add a drop-in `Environment=LD_PRELOAD=…`, or run `systemctl --user set-environment`
- `kill -9` the daemon: `Restart=on-failure` restarts it, locked
- draw a fake unlock or PIN dialog

At the next unlock it then has the MP, with no touch involved. TM-R40's factor only bounds what
**well-behaved** same-uid code can get, and threat-model C3's "TM-R21–R23 and TM-R40 make every
reveal need your fingerprint or YubiKey" is not achievable on the desktop while agents run as alice
(and today it doesn't hold even for well-behaved code, see P3B-1). A root-owned install
(`/usr/local/bin`, `/etc/systemd/user`) closes binary replacement only: user units in
`~/.config/systemd/user` still override, and environment injection stays possible. The real fix is
C3's own suggestion: **run the remote-agent daemon on the desktop as another uid** (as the server already does with `claude`).
Until then, treat every unlocked hour on the desktop as readable by the agents.

C-2. **"Remember until lock" plus a spoofable identity (TM-R21 as written) means the Secret
Service is touch-free after the first approval of any widely used app** (P3B-4). Please decide:
keep it (and say plainly in the docs that the first touch per app per unlock is the only one), or
remember only per connection, or remember per attribute set for a few minutes.

C-3. **ssh "once per unlock" (`per_session`)**: after one approval, any same-uid process can make
any signature with that key until lock: any host, any SSHSIG namespace, and forwarded too if the key
allows it. The prompt says "covers this key until the vault locks", which is accurate but easy to
underrate. Consider binding the cached approval to the purpose class and destination (host key or
namespace), and never letting it cover forwarded requests.

C-4. **Fill `OncePerUnlock`** (optional, not the default) has the same shape: one touch, then
any client can type any item into any window it focuses (P3B-8) until lock.

C-5. **Printing the recovery kit through a browser** (`kit_print.rs`) puts the kit into Edge's
renderer, its session-restore and history (file URL), and within reach of any extension granted
"access to file URLs". Consider recommending a private window and no extensions for this step, or
printing without a browser (`lp` on the generated page, or a PDF built in-process and sent to
the printer).

C-6. **Hyprland `keyboard` permissions match by device name** (documented in `docs/linux-fill.md`):
any binary named `pvault-daemon` gets a virtual keyboard. Together with P3B-6 and P3B-7, the
"type into the focused window" path is safe against accidents but not against same-uid code. The
touch protects which value is typed, not where it ends up.

C-7. **The deny exceptions** for the iced/winit/wgpu generations are scoped per `crate@version`
with reasons, which is good practice. But `winit-*` `0.31.0-beta.2` and `ssh-key =0.7.0-rc.12`
are pre-releases on security-relevant paths: ssh-key parses attacker-supplied host keys and
signatures in `session-bind`, and decrypts stored keys. Pin them, as done, and re-review them at
each bump.

## Checked and found fine

- **Other local uids.** `$XDG_RUNTIME_DIR/pvault` is checked or created 0700 and owned by us. The
  IPC and agent sockets are 0600, with `SO_PEERCRED` uid checks on both. There is a single-instance
  `flock`, and a stale socket is removed only if it is our own socket (`listen.rs`,
  `AgentSocket::bind_at`). The Secret Service refuses callers of another uid (`caller_by_name`).
- **Secret Service mechanics.**
  - Sessions are bound to the sender; `GetSecret`/`GetSecrets`/`SetSecret` check session ownership.
    Prompts can be driven only by their owner, at most 16 open per connection.
  - Only `plain` sessions (justified). No unsolicited unlock prompt (TM-R21).
    *(2026-11-16: DH sessions added after libsecret ≥ 0.21.8's sync fallback crashed gvfsd-smb; see threat-model §13, D8.)*
  - Item ids are charset-checked before they become object paths. The collection can't be deleted,
    aliases are fixed, attribute and content-type limits are enforced in the bridge.
  - D-Bus errors carry no secret text.
  - Pidfd use is correct: the pid is read from `fdinfo` before and after the `/proc` reads. Exe
    hashing reads the opened `/proc/<pid>/exe` file, not the path.
  - The gnome-keyring import refuses to read from itself (`source_is_us`). Its dry run fetches no
    secrets.
- **ssh-agent protocol.**
  - Strict parsing: `finish()` on every message, 256 KiB frame cap, zero length refused.
  - Add, remove and lock are refused; RSA and `sk-*` are not served; the private key must match the
    item's public blob.
  - `session-bind`: host-key signature verified; OpenSSH's "no bind after an auth bind", conflict
    and 16-bind rules; session id ≤ 128 bytes. Userauth must match the *last* bind (and its host key
    for hostbound requests).
  - Forwarded connections are refused unless the key allows them. Unrecognised data is refused by
    default.
  - The epoch is re-checked after the approval and before caching. The cache is wiped on every
    lock-state change; keys are `ssh_key::PrivateKey` (zeroize on drop); each-use keys are dropped
    right after signing.
  - Requester text is cleaned of controls and bidi (except P3B-9).
- **Fill.**
  - The value never crosses IPC to the picker.
  - Control characters are refused and Enter is never pressed. Each value gets its own keymap with
    no modifiers, and xkbcommon's `U<hex>` names can't map to function keysyms (`< 0x20` and C1 give
    NoSymbol).
  - The keymap memfd is sealed and wiped after the compositor has compiled it.
  - The target is one use with a TTL. The approval comes before the reveal. Typing is serialised.
  - The picker searches by name only (url-matching §7.5).
- **Native-messaging host.**
  - Framing: native byte order, 64 KiB in / 1 MiB out caps.
  - Handshake: `hello` with a protocol version comes first.
  - Origin allowlist: strict `chrome-extension://<32 a-p>/`; an empty or missing file allows
    nothing.
  - Requests: only `status` and `lock`; the Phase 4 requests answer `not_implemented`.
  - Events: prompts and item events are not forwarded. A dead daemon reads as "unavailable", and the
    liveness `Status` is not counted as activity.
  - What it can do: a page can't reach it, and the extension can only read the lock state or lock.
- **CLI.**
  - No secrets in argv or the environment (MP, PINs and token come from the TTY or stdin, and the
    parser test checks flag names).
  - `get` copies instead of printing on a TTY. Vault text goes through `clean()`.
  - `wl-copy --sensitive` gets the value on stdin.
  - The detached clearer gets only a salted hash, runs in its own process group, and clears only if
    the clipboard is unchanged. The prompt helpers never answer approval prompts.
- **Desktop.**
  - Clipboard: data-control with the sensitivity hint, clear-if-unchanged, value wiped on drop.
  - Recovery kit file: `O_EXCL`, 0600, random name in the runtime tmpfs, HTML-escaped, no external
    resources, shredded by the button.
  - Prompts: touch-only prompts can't be approved by a click or Enter; the PIN field is wiped after
    sending.
- **Daemon hardening and install.**
  - The daemon is non-dumpable, with `RLIMIT_CORE=0`, umask 077, and refuses to run as root.
  - The unit has `NoNewPrivileges`, `LimitCORE=0`, `UMask`, and `TSS2_LOG` silenced (more
    sandboxing such as `MemoryDenyWriteExecute`, `LockPersonality`, `RestrictNamespaces` and
    `SystemCallFilter=@system-service` would be cheap; low value against same-uid, C-1).
  - The install script uses no sudo, renames atomically, compares checksums, validates the
    extension id, and writes the manifest 0644 with an exact origin.
  - The dev server's temp dir is 0700 and its token file 0600, never printed.
- **Dependencies.** `tss-esapi` is only in the `tpm` feature, and `deny.toml` checks that tree via
  `features`. `wl-clipboard-rs` is used through the in-process data-control API, not a child with
  argv. The licence exceptions are per crate with reasons.
