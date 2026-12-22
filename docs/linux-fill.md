# Linux: "fill the app that asks" and the native-messaging host

Phase 3 (PLAN §4 Linux). Two small pieces next to the daemon:

| Piece | What | Code |
|---|---|---|
| Hotkey fill | A key opens a picker; you search an item by name; the daemon types the username, password, username ⇥ password or TOTP code into the window you were in. | `crates/pvault-picker` (UI), `crates/pvault-daemon/src/fill/` (target check, keymap, virtual keyboard) |
| Native-messaging host | The browser extension (Phase 4) talks to the daemon through it. Protocol 1 (Phase 3): handshake, status, lock, lock events. Protocol 2 (D65): pairing and the paired extension's requests, relayed to the daemon. | `crates/pvault-nm-host`, `crates/pvault-daemon/src/nm/` |

Owner test steps: `crates/pvault-picker/TESTING.md`.

## Hotkey fill

### Flow

1. Hyprland runs `pvault-picker` on the hotkey.
2. The picker connects to the daemon (`ClientKind::Picker`) and sends `FillBegin`. The daemon asks
   Hyprland for the active window (`j/activewindow` on its IPC socket) and records it: address,
   pid, class, title (TM-R46). The picker shows "Type into: *class* — *title*".
3. The picker lists items (`ListItems`, no secrets) and you search **by name**: title first, then
   username, then URL text. The window title never selects or filters anything (url-matching §7.5).
4. On a pick (Enter = username ⇥ password if both exist, else password, else username, else the
   code; or Ctrl+B / Ctrl+P / Ctrl+U / Ctrl+T) the picker drops its keyboard grab and sends
   `FillCommit { fill_id, item, what }`.
5. The daemon (`FillService::commit`):
   - takes the recorded target (one use, 2 min) and the layer surfaces mapped at `FillBegin`;
   - asks for the approval: by default a **YubiKey touch for every fill** (below), one approval at
     a time daemon-wide (`bridge::approval_gate`, shared with the Secret Service and the
     ssh-agent). A lock while it waits or runs cancels the fill;
   - gets the value(s) from the vault (D24 re-auth for sensitive items happens here);
   - waits until the recorded window is the active one again (up to 1.5 s), then types with
     these checks (P3B-6, P3B-7), aborting with `FillTargetChanged` on any of them:
     - before **every key press**: `j/activewindow` must still name the target (one IPC round trip,
       well under the 2 ms key delay's order);
     - before each keymap chunk, also `j/layers`: no layer surface on the `top`/`overlay` level that
       wasn't mapped at `FillBegin` (other than the picker's namespace `pvault-picker`), and no
       foreign layer on the `overlay` level at all. A layer surface can hold the keyboard
       (exclusive interactivity) while `activewindow` still names the window below, and Hyprland
       0.57's IPC doesn't say which layer has the keyboard (`layers` gives address, geometry,
       namespace and pid; checked in `src/ipc/s1/Commands.cpp`), so any such layer blocks. Close
       the notification or launcher and press the hotkey again. (The daemon's own approval prompt
       is a window, not a layer: one that opens while a fill types takes the focus, so the
       `activewindow` checks stop the fill);
     - Hyprland's event socket (`.socket2.sock`) is watched while typing: `activewindowv2` naming
       another window, `openlayer` or `focusedmon` stops typing at the next key;
   - types through its own `zwp_virtual_keyboard_v1` with a keymap made for the value. Never Enter.
6. The picker exits. If the target changed it says so and closes (press the hotkey again in the
   right window); it never re-targets silently (P3B-19). On another error (a refused touch) it
   takes a fresh target, but closes if that is a different window.

"Copy password" (Ctrl+C) is the fallback for fields that refuse synthetic keys: it uses
`CopyField` like `pvault get`, puts the value on the clipboard with `wl-copy --sensitive`, and a
detached `pvault-picker __clear-clipboard 30` clears it after 30 s if it still holds the value
(TM-R24; the code is `pvault_native::clipboard`).

### Decisions (measured, 2026-11-15)

**Who types: the daemon, not the picker.** The value never crosses IPC to the picker, so a fill is
not a reveal to a calling process (TM-R23), and one binary (`pvault-daemon`) needs Hyprland's
keyboard permission. The daemon also does the last focus check right before the keys go out, in
the same process. Cost: the daemon opens a Wayland connection per fill, so it needs
`WAYLAND_DISPLAY` and `HYPRLAND_INSTANCE_SIGNATURE`. The desktop's `autostart.lua` runs `systemctl --user
import-environment`, which puts them in the user manager's environment; the daemon reads them from
there at each fill request (`session_env.rs`, 2026-11-17), so it doesn't matter that it started
before the session (linger): fill starts at the first request that finds them.

**Approval: a YubiKey touch for every fill (default).** Any same-uid process can send `FillBegin`
+ `FillCommit` itself, and it can make its own window the active one first (`hyprctl dispatch
focuswindow`), so without a factor a script could have any password typed into a window it reads.
That is exactly TM-R40's case ("something other than the owner's own click"), and the daemon can't
tell the picker from a script (DC-19). `FillPolicy::approval` can be `OncePerUnlock` (the first fill
after each unlock, like D46's per-ssh-key option) if every-fill touches are too much; that leaves a
window between the first touch and the next lock. The daemon shows it as a
`TouchSecurityKey { purpose }` prompt; the picker displays it. The purpose names the target by more
than its class (P3B-8): `type the password of "Example" into the window "~/notes — kitty" of
"kitty" (pid 4242, /usr/bin/kitty); class and title are the window's own claim`. The exe comes from
`/proc/<pid>/exe` at `FillBegin`. All of it is a hint: a same-uid process can name its window
anything and run any binary. Where the policy allows it (option 11 = `touch_or_biometric`, not the
default), a fingerprint approves the fill like the touch does (D114, `docs/spec/fingerprint.md`).

**Typing: in-process `zwp_virtual_keyboard_v1`, not `wtype`.** `wayland-client` 0.31.15 +
`wayland-protocols-misc` 0.3.12 (pure Rust, no libwayland, ~250 lines). Every distinct character
gets its own keycode bound to its `U<hex>` keysym in a keymap uploaded through a sealed memfd (wiped
after the compositor has read it), so Polish letters, dead keys and the user's layout don't matter.
The keymap doesn't spell the value (audit run 1, N4): the compositor may send it to every Wayland
client, so each keymap binds Tab and all of printable ASCII in a fixed order and adds only the
value's non-ASCII characters, sorted by code point (a client seeing it learns at most which
non-ASCII characters occur). At most 200 keys per keymap (keycodes stay < 256 for Xwayland
clients); a value with more than 104 distinct non-ASCII characters is typed in chunks. Control characters are refused (copy instead). `wtype` 0.4 (on the desktop) would also have
worked safely through stdin (`wtype -` reads the text from stdin; argv would expose it), but it is
a second process holding the value, and its keyboard would need its own permission rule.

**UI: `iced_layershell` 0.19.1, a layer-shell overlay, not a window.** It is built on iced 0.14
(same as `pvault-desktop`), maintained (waycrate, 0.19.1 released 2026-07-12). A layer surface is
not a Hyprland window, so the app that asked **stays the active window while the picker is open**:
the daemon's "is the target still active" check holds the whole time, there are no window rules to
write, and the picker can't end up behind a fullscreen app. With a plain iced window the picker
would become the active window, and on close Hyprland would refocus whatever its focus history
says. Costs, measured:
- `layershellev` uses `smithay-client-toolkit` 0.20 with its `xkbcommon` feature, whose build script
  asks **pkg-config** for **libxkbcommon**. Build hosts need `pkg-config libxkbcommon-dev` (the server
  and CI don't have them yet). The release binary ends up not linking it (`ldd`: only libc, libm,
  libgcc_s; xkbcommon is loaded with `dlopen` at run time, and the desktop has it).
- `iced_exdevtools` 0.19.1 (a hard dependency) doesn't compile against `winit-core`
  0.31.0-beta.3/.4 (an exhaustive match on a type they made `#[non_exhaustive]`), so
  `winit-core`/`winit-common` are pinned `=0.31.0-beta.2` in the root `Cargo.toml`.
- Four more `deny.toml` duplicate skips (darling 0.20 as a proc-macro, smol_str 0.3).

### Hyprland setup on the desktop (owner)

Hyprland 0.57 uses the Lua config. The dotfiles are in `~/git/dotfiles/config/hypr/` (symlinked to
`~/.config/hypr`). Permission rules are read once: **restart Hyprland** after adding them.

**Hotkey.** `SUPER + P` and `SUPER + SHIFT + P` are taken (pseudo, Google Photos). In
`bindings.lua`, with the launchers:

```lua
hl.bind("SUPER + CTRL + P",          hl.dsp.exec_cmd("pvault-picker"),                              { description = "Password Vault: fill" })
```

**Permissions** (D46, TM-R40; Hyprland source checked at v0.57.2). In `hyprland.lua`, add
`enforce_permissions` to the existing `ecosystem` table and the rules after it:

```lua
hl.config({
    ecosystem = {
        no_update_news = true,
        enforce_permissions = true,
    },
})

-- Virtual keyboards: only pvault-daemon may create one (hotkey fill). Hyprland names a
-- zwp_virtual_keyboard_v1 device "hl-virtual-keyboard-<exe file name>" (misc:name_vk_after_proc,
-- default on) and matches `binary` against that name (full match, first rule wins).
hl.permission({ binary = "hl-virtual-keyboard-pvault-daemon(-[0-9]+)?", type = "keyboard", mode = "allow" })
hl.permission({ binary = "hl-virtual-keyboard-.*",                       type = "keyboard", mode = "deny" })
-- ydotool goes through /dev/uinput and shows up as an ordinary keyboard named this.
hl.permission({ binary = "ydotoold-virtual-device(-[0-9]+)?",            type = "keyboard", mode = "deny" })

-- Screen capture and plugins: named binaries only (TM-R40). screencopy defaults to "ask".
hl.permission({ binary = "/usr/bin/grim",                                    type = "screencopy", mode = "allow" })
hl.permission({ binary = "/usr/bin/hyprpicker",                              type = "screencopy", mode = "allow" })
hl.permission({ binary = "/usr/(lib|libexec|lib64)/xdg-desktop-portal-hyprland", type = "screencopy", mode = "allow" })
hl.permission({ binary = ".*",                                               type = "plugin",     mode = "deny" })
```

Notes:
- The `keyboard` rule matches the **device name**, not the binary path, so any executable *named*
  `pvault-daemon` passes it. A same-uid process could copy one there; the YubiKey approval, not this
  rule, is the boundary (TM-R40). Installing the daemon root-owned (`/usr/local/bin`) does not change
  that, since the rule only sees the file name.
- Real keyboards (USB, Sunshine's uinput devices for Moonlight) are not affected: the deny rules
  only match the two virtual-keyboard names above. Keyboards default to **allow** in Hyprland.
- A denied virtual keyboard fails silently (its keys are dropped). If the fill "does nothing",
  check the rule and `hyprctl devices` (the device shows up while a fill types).
- `wtype` stops working once `hl-virtual-keyboard-.*` is denied (its device is
  `hl-virtual-keyboard-wtype`). Nothing in the dotfiles uses it today.

### Limits

- **What the checks protect, and what they don't.** They catch accidents: a notification, a
  focus-stealing window, a launcher opening while keys go out. They don't stop same-uid code (a
  remote coding agent on the desktop). Such code can run a fake Hyprland and point the daemon's environment at
  it before the daemon starts, or switch focus between a check and the next key. The daemon checks
  the IPC socket path before every use (`hypr/` and `hypr/<sig>/` must be real directories of ours,
  not group/world-writable; the socket must be our socket, not a symlink, and the same inode as at
  daemon start), which catches late swaps only. **The YubiKey touch protects which value is typed;
  the prompt names where, as a hint** (TM-R40, review C-6).

- Hyprland only (the target check uses Hyprland's IPC). On another compositor `FillService` isn't
  created and `FillBegin` answers `Unsupported`.
- D24 sensitive items need the master password again; the picker can't ask for it. The prompt goes
  to every connected UI, so it works if `pvault-desktop` is open; otherwise the fill times out.
- The picker never asks for the master password: when the vault is locked it says so and you open
  Password Vault (TM-R21: no unsolicited unlock prompts, nothing worth faking).
- Apps that check modifier state for upper-case letters may misread a symbol (the keymap presses
  no Shift). None known; use "Copy password" if one shows up.

### Wiring for the orchestrator (daemon side)

`pvault_daemon::fill::FillService` is ready; the backend needs three arms and two small adapters:

```rust
// once, at start: Err(_) = not under Hyprland → answer fill requests with Unsupported
let fill = FillService::hyprland(FillPolicy::default()).ok();
// in handle_unlocked:
Request::FillBegin => Ok(Reply::FillTarget(fill?.begin().await?)),
Request::FillCommit { fill_id, item, what } => {
    fill?.commit(fill_id, &item, what, &VaultValues { vault, prompts }, &TouchApprover { prompts }).await?;
    Ok(Reply::Ok)
}
Request::FillCancel { fill_id } => { fill?.cancel(fill_id); Ok(Reply::Ok) }
// on every lock: fill.on_lock();
```

`VaultValues` implements `FillValues` with the backend's `get_item`, `reveal` (D24 gate) and `otp`.
`TouchApprover` implements `FillApprover` with the backend's CTAP user-presence ceremony, shown as
`PromptKind::TouchSecurityKey { purpose: req.purpose() }`. `FillService::commit` already holds
`bridge::approval_gate()` around the approver: the approver must **not** take it again (it is not
re-entrant).

## Native-messaging host

Protocol, limits and the security note are in `crates/pvault-nm-host/src/lib.rs`. In short:
- Chrome framing (u32 length in native byte order + UTF-8 JSON). Host → browser ≤ 1 MiB (the
  browser's hard limit); browser → host capped at 64 KiB by us; a bad length ends the connection,
  malformed JSON gets an error reply (eight in a row end it).
- First message `hello` with `protocol: 1` or `2`; any other version gets `version_mismatch` and the
  host exits.
- Protocol 1: `status`, `lock`. Pushed events: `locked` (with the daemon's reason; TM-R47),
  `unlocked`, `state`, `daemon_unavailable` (the daemon stopped answering a 5 s liveness check). The
  old Phase 4 request names answer `not_implemented`.
- Protocol 2 (D65): below.
- The origin the browser passes (`chrome-extension://<id>/`) must be in
  `~/.config/pvault/native-messaging.toml` (`allowed_extension_ids = ["…"]`). Empty by default:
  nothing is allowed until the extension's pinned ID exists. **This is not authentication** (DC-6):
  protocol 2's pairing is (TM-R42 as amended by D65).

### Protocol 2: the extension paired with the daemon (D65)

The host relays every message after the `hello` unchanged to the daemon as one IPC `NmMessage` and the
daemon's JSON answer back (at most 8 in flight, else `busy`; an answer over 1 MiB becomes
`too_large`). It holds no keys and reads only `type`, `id` and a `pair_pending`'s `pairing_id`. The
extension and the daemon authenticate each other end to end (keys and signed strings: crypto §8.5;
threat model: TM-R42, §15). The table in `crates/pvault-nm-host/src/lib.rs` is the reference; this is
the same protocol.

**Envelope.** Every request has a string `type` and an `id` (a non-negative integer or a string),
echoed in the answer. A success answer is `{"type":"result","id","result":<value>}` unless the table
says otherwise; `result` has the JSON shape of the WASM `VaultSession` call of the same name
(`extension/src/offscreen/wasm-api.ts`). An error is
`{"type":"error","id","code":"<snake_case>","message":"…"}`, with `details.reason` for
`pair_refused`. Events have no `id`: `{"type":"event","event":"…",…}`. Binary fields are base64url
without padding.

| Request | Fields | Answer | Errors |
|---|---|---|---|
| `hello` (first) | `protocol: 2` | `{"type":"welcome","protocol":2,"host_version","state","daemon_key"}` (65 B; `null`, with `state` `daemon_unavailable`, when no daemon runs) | `version_mismatch` (a daemon that speaks only protocol 1; the extension falls back to protocol 1 and says "update the desktop app"), `hello_required`, `origin_not_allowed` |
| `pair_begin` | `ext_key` (65 B), `label` (exactly `<browser> on <system>`, browser ∈ Edge, Chrome, Chromium, Brave, goon (D98), system ∈ Linux, Windows, macOS, ChromeOS; review D65D-1), `commit` (32 B, `SHA-256("pvault/v1/nm-pair-commit" ‖ 0x00 ‖ ext_nonce)`, pairing v2.1) | `{"type":"pair_pending","pairing_id" (16 B),"daemon_nonce" (32 B)}` (no prompt yet), then **later, same `id`**: `{"type":"paired","pairing_id","daemon_sig" (64 B)}` (v2.2: provisional, nothing stored until `pair_confirm`) | `locked`, `busy` (another pairing waits), `bad_request` (a missing `commit`; any other `label`, which also counts toward the pairing limit and is logged without its text), `pair_refused` at once with `details.reason` `cooldown` and `details.retry_after_s` (pairing limit: a `pair_begin` that finds 3 failed pairings in the last minute, from any connection, starts a 5-minute cool-down; a successful pairing clears it; the extension says "Too many pairing attempts; try again in N min"); later `pair_refused` with `details.reason` ∈ `denied`, `wrong_code`, `no_touch`, `timeout`, `locked`, `bad_reveal` |
| `pair_reveal` (v2.1, once, after `pair_pending`) | `pairing_id`, `ext_nonce` (32 B) | `{"type":"ok"}`; the daemon then raises its pairing prompt, and the extension shows the code | `pair_refused` (`bad_reveal`: the nonce doesn't open `commit`; the pending `pair_begin` gets the same), `unknown_pairing` (another pairing or connection), `bad_request` (a second reveal) |
| `pair_confirm` (v2.2, once, after `paired`) | `pairing_id` | `{"type":"ok"}` once the pairing is stored; the daemon's prompt closes, and only now does the extension pin the daemon key | `pair_refused` (`denied`: the owner cancelled the code-2 prompt; `timeout`: 2 minutes after `paired`; `locked`), `bad_request` (before `paired`, or a second answer), `unknown_pairing` (another pairing or connection) |
| `pair_abort` (v2.2) | `pairing_id` | `{"type":"ok"}`: the pairing is discarded unstored and the prompt closes; counts toward the pairing limit (before `paired` it abandons the pairing like a closed connection) | `unknown_pairing` |
| `auth_begin` | `pairing_id`, `ext_nonce` (32 B) | `{"type":"auth_challenge","daemon_nonce" (32 B),"daemon_sig" (64 B)}` | `not_paired` (unknown or removed), `bad_request` (already authenticated), `not_authenticated` (connection closed after a failure) |
| `auth_finish` | `ext_sig` (64 B) | `{"type":"authenticated","state"}` | `auth_failed` (the daemon closes the connection; the host then reports `daemon_unavailable`), `not_authenticated` (no pending `auth_begin`), `not_paired` |
| `status` | — | `{"type":"status","state","theme"}`; `theme` (`"graphite"`, `"signal"` or `"kreatura"`, always present) = the account's UI theme: the vault's while unlocked, else the daemon's cache of the last synced one | |
| `unlock_request` | — | `{"type":"ok"}`; the daemon opens its unlock prompt (D61), the unlock comes as the `unlocked` event | |
| `lock` | — | `{"type":"ok"}` (locks the daemon) | |
| `open_app` | — | `{"type":"ok"}`; the daemon opens or focuses the vault window through the tray's launcher (focus the running window, else start `pvault-desktop`), locked or unlocked; nothing else comes back | `busy` (another `open_app` on this connection less than 2 s ago; nothing launched), `unsupported` (a daemon without its tray launcher, e.g. `PVAULT_TRAY=off`) |
| `match` | `url`, `top_url` (optional) | `result` = `matchWeb` | |
| `search` | `query` (optional; empty lists every login) | `result` = `search` (metadata only) | |
| `fill_values` | `vault_id`, `item_id`, `url`, `top_url`, `allow_sibling` | `result` = `{username, password}`: exactly what the standalone `fillValues` allows (the core matcher and the item's own rules; a sibling only with `allow_sibling`, logged as `fill-sibling`; the D49 frame rules) | `no_match`, `copy_only` (D49), `not_fill_eligible`, `unknown_item`, `reauth_required` |
| `copy_value` | `vault_id`, `item_id`, `field` (`username`, `password`, `totp`), `url`, `top_url` | `result` = the value (a string) | `origin_mismatch` (logged), `not_a_login`, `bad_field`, `no_totp`, `reauth_required` |
| `totp` | `vault_id`, `item_id`, `url`, `top_url` | `result` = `{code, period, remaining_s}` | `origin_mismatch`, `not_a_login`, `no_totp`, `reauth_required` |
| `find_for_save` | `url`, `username`, `password` | `result` = `{action:"same"}`, `{action:"update",vault_id,item_id,sensitive}` or `{action:"new"}` | |
| `save_login` | `url`, `username`, `password`, `title` (or null: the host), `vault_id` (or null: the only writable vault) | `result` = `{vault_id, item_id}` (one `host` URL entry for the page's origin) | `bad_url`, `not_writable`, `no_writable_vault`, `vault_choice_required` |
| `update_password` | `vault_id`, `item_id`, `url`, `password` | `{"type":"ok"}` (old password into the history) | `no_match` (a sibling counts as no match), `not_a_login`, `unknown_item`, `reauth_required`, `conflict` |
| `writable_vaults` | — | `result` = `[{vault_id, name}]` (role `owner` or `write`) | |
| `allow_frame_origin` | `vault_id`, `item_id`, `frame_url`, `top_url` | `{"type":"ok"}` (adds `{frame origin, registrable domain of top}`, D49; nothing when already allowed; a D24 sensitive item asks for the `MP` first) | `no_match` (the item must be a match for the frame by its own rules; logged), `not_cross_origin`, `not_fill_eligible`, `unknown_item`, `reauth_required` |
| `passkey_create_preflight`, `passkey_get_candidates` | `options_json`, `frame_url`, `top_url`, `ancestor_origins` | `result` = the WASM JSON (metadata only) | the `passkey_*` check codes |
| `passkey_create_prepare` | as above, `vault_id` (or null), `request_id` (`uv` ignored) | `result` = `null` (kept per connection until commit or discard) | `passkey_*`, `passkey_excluded`, `vault_choice_required`, `reauth_required` |
| `passkey_create_commit`, `passkey_create_discard` | `request_id` | `result` = `{credential, vault_id, item_id}` (a repeat answers the same) / `null` | `no_request` |
| `passkey_get` | `options_json`, `vault_id`, `item_id`, `credential_id`, `frame_url`, `top_url`, `ancestor_origins` (`uv` ignored) | `result` = `AuthenticationResponseJSON` as a string | `no_match`, `unknown_item`, `passkey_*`, `reauth_required` |
| `rotation_*` (Phase 6) | see `PHASE6-IPC.md` §3 | the WASM `VaultSession` JSON of the same name, or `{"type":"ok"}` | see `PHASE6-IPC.md` §3 |
| `rotation_set_generator_policy` (Phase 6) | `vault_id`, `item_id`, `policy` (the `GeneratorPolicyView` map or `null`) | `{"type":"ok"}`: the item's generator override (side-panel preset), see `PHASE6-IPC.md` §3 | `bad_request` (a map core refuses), `not_started_here` (the attempt wasn't started on this connection) |
| `set_theme` | `theme` (`"graphite"`, `"signal"` or `"kreatura"`) | `{"type":"set_theme","changed"}`: the account theme (data-model §2.9) committed like the window's `SetTheme` (online, D3); `changed: false` when the vault already held it. A display preference: no touch, no user verification | `unknown_value` (another id), `bad_request` (no `theme`), `locked`, `network` / `server` (not saved) |
| `set_item_icon` (item icons, data-model §17) | `vault_id`, `item_id`, `page_url` (the tab's top-level page), `png` (base64url of the raw `_favicon` PNG, at most 32 KiB decoded; the core re-encodes it to 64×64) | `result` = `{written}`: the core's host rule (`https` page whose host equals the host of one of the item's `web` entries), item checks (a login, not trashed or archived, a writable vault, a reader that may edit it) and PNG checks, then committed (online). `written: false` = nothing to write (the stored icon is younger than 30 days, or the same bytes). Ignored while locked, never prompts (D24 items too), at most one write per item per minute and 20 per 10 minutes per connection (`pvault_core::icon::IconRateLimiter`, checked before the PNG is decoded, so another attempt on the same item within the minute is `icon_rate_limited` whatever it carries; only writes that go out are counted) | `icon_too_large` (checked on the base64 length before decoding, and again after), `icon_not_png`, `icon_dimensions`, `icon_animated`, `icon_undecodable`, `icon_transparent`, `icon_stored_too_large`, `icon_not_https`, `icon_host_mismatch`, `icon_not_a_login`, `icon_item_trashed`, `icon_item_archived`, `icon_not_writable`, `icon_rate_limited`, `read_only_item`, `unknown_item` (also an item that isn't in `vault_id`), `bad_request` (a missing field, bad base64url), `locked`, `network` / `server` / `conflict` (not saved). Refusals are logged as `nm: set_item_icon refused <code> ("<label>", <pairing id>)`: the code only, never a host or URL |
| `item_icons` (item icons) | `items`: `[{vault_id, item_id}]`, at most 40 (50 before 2026-11-19, when icons were 32×32: a full answer of 64×64 icons stays under the browser's 1 MiB limit) | `result` = `{icons: [{vault_id, item_id, width, height, rgba}]}`, `rgba` = base64url of `width`×`height` 8-bit RGBA (rows top to bottom, straight alpha) at the icon's stored size: 64×64 (16384 B), or 32×32 (4096 B) for a legacy icon written before 2026-11-19 (draw it at the tile's size in device pixels with smooth scaling), only for items with a valid stored website icon (others, unknown ones and the daemon's own records are left out). Decoded by the core and kept in the daemon's RAM cache (by item id and icon hash, dropped on lock). Metadata for lists, like `search`; never for in-page UI or any prompt | `bad_request` (more than 40, or a malformed list), `locked` |
| `rotation_pending_open` (Phase 6) | — | `result` = `{vault_id, item_id, url}` or `null`: the target of the desktop's "Open" (`RotationOpen`), taken once (a second call is `null`; a lock clears it). `url` = the recorded plan step's https page (on the item's own site, or its learned change URL), else `https://<item's first host>/`, else `null`. The extension opens it in a new tab: **navigation only, it never authorises a fill** (M2). Nothing secret. | |

- Before `authenticated`, every request from `status` down answers `not_authenticated`;
  while the daemon is locked, everything but `status`, `unlock_request`, `lock` and `open_app`
  answers `locked`.
- Errors any request can get: `bad_request`, `unsupported` (unknown `type`), `daemon_unavailable`,
  `busy`, `too_large`, and the daemon's own codes in snake case (`cancelled`, `timeout`, `conflict`,
  `unknown_item`, `internal`, …).
- D24 sensitive items: the daemon asks for the `MP` in its own prompt (overlay, else the vault window)
  before a value, a password update or a frame allowance; refused → `reauth_required`. No YubiKey
  touch per value. Every master-password and verification prompt of a paired request names who asks
  in its purpose text: `…, for the browser "<label>" on <page origin>`.
- **Pairing v2.1** (commit then reveal, review D65A-1): the extension commits to a fresh `ext_nonce`
  in `pair_begin`, reveals it with `pair_reveal` after `pair_pending`, and shows the code (now over
  both nonces, crypto §8.5) only then; "Only continue if the Password Vault window asked you for this
  code." The extension checks `paired`'s `daemon_sig` with the `daemon_key` from `welcome` (unsigned
  or wrong: refuse, pin nothing, alert).
- **Pairing v2.2** (both directions confirmed, review D65C-3): `paired` is provisional. The daemon's
  prompt switches to the stage `PairStage::ShowCode` and shows **code 2** (crypto §8.5: the same fields
  under the label `pvault/v1/nm-pair-d2e`): "Type this code in your browser: XXXXXX", with Cancel only.
  The setup page asks for it ("Type the code shown in the Password Vault window. If no window appeared,
  stop: something else is answering.") and compares it with its own computation (constant time, the
  daemon's look-alike rules: ASCII only, spaces and hyphens dropped, upper case, `O`→`0`, `I`/`L`→`1`,
  any other character no match; review D65D-3). A match sends `pair_confirm`; a mismatch (one try) or
  Cancel sends `pair_abort` and pins nothing. 2 minutes without either after `paired`, or the owner's
  Cancel on the prompt, abandon the pairing; every abandon counts toward the pairing limit. Once
  `pair_confirm` is sent the extension never sends `pair_abort` (review D65D-2): its timer and a
  cancel from another setup tab wait for the daemon's answer. A pairing the daemon stored but the
  extension didn't pin (cancelled while confirming, or left on the "key changed" screen) shows in
  Settings → Paired browsers; remove it there.
- The pairing prompt shows the browser's label only from the fixed set above (review D65D-1): a
  label is never free text, so it can't pass for a code or an instruction.
- A removal (Settings → Paired browsers) cancels the connection's requests in flight at once: their
  prompts close, and no value goes out after it (each reply is checked against the pairing first).
- Passkeys (concern C2, D66): **every** create and assertion asks for a user verification in the
  daemon's prompt (`PromptKind::VerifyUser`): the **quick-unlock PIN**, checked by unsealing the
  quick-unlock record through the TPM (counted like an unlock's PIN, D60; the fifth wrong PIN in a row
  deletes the record and the prompt then asks for the `MP`), or the `MP` when no record is usable. UV
  = 1 only after it, refused → `reauth_required`; a key touch is never UV. On an account with a
  security key, where option 11 is `touch_or_biometric`, a fingerprint through `fprintd` counts too
  (D114, `docs/spec/fingerprint.md` §3). A D24 sensitive login's
  passkey asks for the `MP` instead (never the PIN or a fingerprint). The checks and
  the authenticator are `pvault_core`'s, through the daemon's `Passkey*` IPC requests
  (`backend/passkeys.rs`); the daemon's own records (D63/D64) are never offered or used.
- Events: `locked` (`reason`), `unlocked`, `state` (`state`), `pairing_removed` (the daemon closes the
  connection right after; the event carries no daemon proof, so the extension forgets nothing on it:
  it locks and asks the owner to pair again or forget, review D65C-2), `daemon_unavailable` (the next
  daemon connection is unauthenticated: the extension authenticates again).
- `pair_wait {pairing_id}` is the host's own follow-up to `pair_pending` (it collects the decision);
  the extension never sends it, and the host refuses it from the extension.
- Daemon log: `nm: icon set item=<id> by "<label>" (<pairing id, 8 hex>)` for every icon written,
  `nm: open_app from "<label>" (<pairing id, 8 hex>)` for every window opened,
  `nm: served <kind> item=<id> to "<label>" (<pairing id, 8 hex>)` for every value,
  `nm: refused <code> item=<id> origin=<scheme://host[:port]> …` for every refusal (the origin only:
  no path, query or fragment, which can hold reset or OAuth tokens); never a value.
- The daemon key file is written atomically (a 0600 temporary file, fsynced, linked into place). A
  damaged one is logged, moved aside (`nm-daemon.key.corrupt-<ms>`) and replaced: paired browsers
  then see a daemon key that isn't the one they pinned, and the owner pairs them again.

### Manifest

Template: `crates/pvault-nm-host/dist/native-messaging-host.json` (host name: the profile's `PVAULT_APP_ID`;
`allowed_origins` takes exact `chrome-extension://<id>/` strings, wildcards are not allowed).
Locations on Linux (Microsoft docs, checked 2026-11-15):

| Browser | Per user | System-wide (root) |
|---|---|---|
| Edge | `~/.config/microsoft-edge/NativeMessagingHosts/` | `/etc/opt/edge/native-messaging-hosts/` |
| Chrome | `~/.config/google-chrome/NativeMessagingHosts/` | `/etc/opt/chrome/native-messaging-hosts/` |

TM-R42 wants the manifest system-wide and root-owned. The install script runs as alice with no
sudo, so it installs the per-user manifest (Edge only; the desktop also has Chrome). A same-uid process
can rewrite a per-user manifest, and which location wins when both exist was not verified (Chromium
source not checked). Phase 4 should install it system-wide with a root script and set the Edge
policy `NativeMessagingUserLevelHosts = false`, so user-level manifests are ignored.
