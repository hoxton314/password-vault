# Paste: client behaviour (D72)

Status: **spec, 2026-11-22** (from internal development note and the owner's answers recorded as D72 in
`docs/PLAN.md`). Research: `docs/spec/research/lan-paste.md`. Authoritative elsewhere: crypto.md §23
(keys, record, matching vault secrets), api.md §18 (routes, WebSocket), data-model.md §18 (body,
tables, limits, backups), threat-model.md TM-R55 and §16. This file says what each client does.

## 1. Rules that don't change

- All paste crypto, the body codec, the Secret matching and the list rules are in `pvault-core`
  (`paste` module, §11); clients never reimplement them.
- Pastes are per user (D72 P2): only the account's own devices read them.
- Pastes are RAM only on every device and dropped on lock (D3). A file reaches disk only by an explicit
  "Save as…".
- Nothing is sent or put on the clipboard automatically unless the device's owner turned on clipboard
  sync (§7) or auto-copy (§5.3) for that device.
- Every copy of a paste is marked sensitive (TM-R24); Secret copies are cleared after 30 s (D22) if the
  clipboard still holds them.
- Notifications are opt-in and never show content (§5.2).

## 2. Concepts

| Term | Meaning |
|---|---|
| Paste | Text, or one file (images are files with an image MIME type), with a sender device, an optional target device, a lifetime and two flags |
| **Secret** | In the encrypted body. Masked everywhere until revealed by a click, never previewed, never in notifications, copied with the 30 s clear. Default for a new Secret paste: one-time, 10 min (D72 P5) |
| **One-time** | Deleted by the server when the first device takes it (api §18.4); listed as "One-time paste from X" with Reveal / Take. Taking it on one device makes it disappear on the others |
| **Target** | "Send to <device>": every device lists it, only the target notifies and may auto-copy (§5) |
| **Lifetime** | Default **7 days** (D72 P8). Choices: 10 min, 1 h, 1 day, 7 days, 30 days, **never**. Changeable later ("Keep forever", "Expire in 1 h"). **Never** and "Keep forever" only when the server's `paste.max_lifetime` is `never` (D90; `GET /v1/meta` `paste_max_lifetime_s` = `null`); choices longer than a finite cap aren't offered either. A device default or sync lifetime saved as "never" falls back to the longest offered choice while the cap is finite |
| **Pinned** | Sorted to the top of every list (D72 P8); independent of lifetime |

Defaults per device (§9): lifetime 7 days, target "all my devices", Secret off, one-time off. Turning
Secret on in a composer switches one-time on and the lifetime to 10 min; the user may change both.

## 3. Delivery

- An **unlocked** client keeps one WebSocket (`/v1/ws`, api §18.5) while it is running (Linux daemon),
  open (web viewer tab, extension offscreen document while unlocked), or in the foreground (Android,
  D72 P11). On `paste` with a higher `seq` it calls `GET /v1/pastes`, then fetches the records it doesn't
  hold yet (`GET /v1/pastes/{id}`; one-time pastes are only taken on a user action or by auto-copy).
- **Reconnect** with back-off 1 s → 30 s (jitter ±20 %), and at once after each token refresh for the
  web viewer; bearer clients send `auth` with the new token on the open socket instead.
- On close `4403` the client treats the session as gone (its normal sign-in path); on `4401` it
  refreshes and reconnects.
- **Fallback:** if the socket can't be used (the extension's IP verdict can't be obtained for
  WebSocket handshakes, api §18.6; a proxy refuses the upgrade), poll `GET /v1/pastes` every **15 s**
  while unlocked and in use.
- **Vault nudges:** on `{"t":"vault"}` a client that syncs vaults runs its normal sync (debounced
  2 s). The existing polls (daemon 2 min, viewer 5 min) stay as the guarantee.
- **After an unlock** a client lists pastes once; what arrived while it was locked shows in the list
  (never as notifications and never auto-copied, §5). Whether a later arrival counts as live is the
  rule of §5.3, not the server's word.

## 4. Sending

| Client | Entry points |
|---|---|
| Linux CLI | `pvault paste send [TEXT\|-] [--file PATH] [--clipboard] [--to DEVICE] [--expire 10m\|1h\|1d\|7d\|30d\|never] [--once] [--secret] [--pin] [--title T]` (`-` = stdin). `--clipboard` reads the clipboard (text, else an image) through the daemon |
| Linux hotkey (D72 P12) | The owner binds `pvault paste send --clipboard` in Hyprland (documented in `docs/linux-paste.md`); the daemon shows a small confirmation toast ("Sent to all devices", no content) |
| Tray panel | "Send clipboard" with target and lifetime pickers |
| Desktop window | Paste view composer: text box, file picker and drag-and-drop, target, lifetime, Secret, one-time, pin, title |
| Extension | Popup "Paste" tab composer (text, file picker), and context menus "Send selection to my devices", "Send link to my devices", "Send this page to my devices" (`source: "page"`, `page_url`); no image fetching from pages |
| Web viewer | Composer like the desktop's (text, files, images, drag-and-drop, paste); Ctrl+V outside a text field fills the composer (it doesn't send by itself) |
| Android | Share target (text, links, images, files) → a send sheet (target, lifetime, Secret); quick-settings tile "Send clipboard" (opens a translucent activity to read the clipboard, as Android 10+ requires); in-app composer |

Targets and sender names come from the account's device list: native apps use their device list; the
extension, the web viewer and a paired extension use `GET /v1/paste-devices` (api §18.5a) or the
daemon's `paste_devices` (orchestrator 2026-11-23, D72 P6).

Common rules: a file above the server's `max_file_bytes` (from `GET /v1/meta` `paste_max_file_bytes`)
is refused before encryption; the sender's own new paste appears in its list at once; send failures
show an error with no content.

**Auto-Secret on send** (D72 P5): before sealing a text paste the client calls the core's
`matches_vault_secret` (crypto §23.7) and turns Secret on if it matches (one-time and 10 min only if
the user didn't choose a lifetime). The composer shows "Marked Secret: it matches a vault entry" so the
user knows why. A paired extension asks the daemon.

**Who gets the match (D105 (c), audit run 2).** The match answers "does this text equal a masked vault
value", so a client runs it only for a caller that could read those values without a further factor.
The Linux daemon runs it for the owner connection, the trusted tray panel and the paired extension;
for any other connection (a plain shell `pvault paste send` while the vault was unlocked in the app)
it does **not** run: the paste is sent as the caller marked it, and neither the reply (`auto_secret`)
nor the paste's Secret, one-time or lifetime depend on vault contents. That caller passes `--secret`
itself (the CLI help says so). Without this, a same-uid process that never typed a factor could test
candidate values against the vault at the server's paste rate, with no touch (the class
`ImportPlan` gates with a touch).

## 5. Receiving

### 5.1 Lists

Every client shows the live pastes: pinned first, then newest first; sender device name ("this device"
for its own), relative time, lifetime left, kind (text / image / file with size), badges for Secret,
one-time, pinned and "to <device>". Text shows the first lines (Secret: `••••••`); images show a
preview (§10); files show name and size. A client-side filter (case and accents don't matter, D123) matches text, titles and file names of
the decrypted list. Actions: Copy, Reveal (Secret), Take (one-time), Save as… (files), Open link
(an `http(s)` text or `page_url`, on click only), Pin / Unpin, Change lifetime, Delete, and on native
apps "Save to vault" (text → a new `secure_note` with the title and text; Secret pastes keep the
`sensitive` flag, D24).

### 5.2 Notifications (opt-in, D72 P4)

Off by default; a per-device setting. When on, a paste from **another** device that is untargeted or
targeted at this device raises a system notification:

- "Paste from <device> · text, 1.2 KB", "· image, 340 KB", "· file, 2.1 MB", "Secret paste from
  <device>", "One-time paste from <device>".
- Actions: **Copy** (text and images; for one-time pastes Copy takes it) and **Open** (the client's
  paste list). Never the content, a file name, a title, a URL or a preview.
- Not for pastes that arrived while locked, not for own pastes, not for pastes targeted elsewhere.
  Only for a paste that is **live** by the rule of §5.3 (D105 (b)); any other paste is listed only.
- Linux: freedesktop notifications from the daemon; Android: while the app is in the foreground only
  (P11); the web viewer: the Notification API if the user allowed it, only while the tab is open;
  the extension: `chrome.notifications`.

### 5.3 Auto-copy on receive (opt-in, per device, D72 P4)

Off by default. When on, a paste that arrives **live** (through a nudge while unlocked; never on
catch-up) is put on the clipboard if it is text or an image, from another device, and untargeted or
targeted at this device. Never files. A one-time paste is auto-applied only if it is **targeted at
this device** (it is then taken); untargeted one-time pastes stay in the list. When several arrive at
once, only the newest is applied. Secret ones get the 30 s clear; the copy is always marked sensitive.
The applied content goes into the clipboard-sync loop guard (§7.4).

**Live (D105 (b), audit run 2; crypto §23.5 check 4).** The server decides what a list holds and when,
so "arrived through a nudge" alone is not enough: a server could withhold a paste across a lock, or
serve again one that was deleted, taken or expired, and nudge. A paste is notified (§5.2) or
auto-copied only if **all** of these hold; otherwise it is listed only:

1. the list that showed it was started for a `paste` nudge and is not this unlock's first list;
2. it was in no earlier list of this unlock;
3. its `client_created_at` (the sender's clock, bound in the record's AD, crypto §23.3) is
   - not before the start of this unlock minus **30 s**,
   - not before the device clock's now minus **120 s**, and
   - not after now plus 30 s.

The rule is one function of the core (`pvault_core::paste::is_live_arrival`, with the constants
`LIVE_UNLOCK_TOLERANCE_MS` and `LIVE_WINDOW_MS`); the Linux daemon and the extension (WASM
`pasteIsLive`) call it and don't restate it. For a one-time paste not yet taken the header's
`client_created_at` decides, and the take verifies it against the AD before anything is copied.
Any other paste counts only once the device has **opened** it (the open verifies the AD): a paste
that is not one-time and could not be opened (a failed fetch, for example) has a creation time only
the server vouches for, so it is listed only, and it stays so when a later list opens it (rule 2).
A device whose clock is more than the tolerance away from the sender's gets the paste in the list
without a notification or copy.

Platforms: Linux daemon (`wl-copy --sensitive`, existing clipboard module), Android (foreground only,
`EXTRA_IS_SENSITIVE`), standalone extension (offscreen document, existing copy-and-clear path), web
viewer (only while the tab has focus, the browser's rule). A paired extension doesn't auto-copy: the
daemon on the same computer does.

## 6. Secret

- Set by the sender (composer switch, `--secret`), or automatically: clipboard sync's rules (§7.3) and
  the vault match (crypto §23.7, §4).
- Display: masked; Reveal shows it until the view changes or 30 s pass. Copy clears after 30 s.
- Never previewed: no text lines, no image preview (an image paste marked Secret shows "Secret image",
  revealed on click), never in notifications, never on the tray panel's list beyond "Secret paste".
- The picker types a Secret paste only after the same touch that typing a password needs (TM-R40 gate).
- **Limits, said in the UI's help text:** the vault match is exact (after trimming); a password the
  vault doesn't hold, or a password inside a longer text, isn't detected, so it is sent as a normal
  paste unless the user marks it.

## 7. Clipboard sync (Linux daemon; opt-in, D72 P4)

Sending the local clipboard automatically. Windows follows with Phase 9; Android and browsers can't
read the clipboard in the background, so they don't offer it.

### 7.1 Settings

Per device, off by default: **Send my clipboard to my devices** (on/off), lifetime for synced pastes
(default the device default, 7 days), include images (default on, up to 25 MiB per image, never other
files), target (default all devices). Turning it on shows what it means ("everything you copy on this
computer while the vault is unlocked is sent, encrypted, to your devices and kept for 7 days").
A tray menu item and `pvault paste sync on|off|pause 1h` pause it.

### 7.2 Watching

- Only while the vault is **unlocked**: the daemon starts `wl-paste --watch` (from `/usr/bin` or `/bin`,
  as the clipboard module does) at unlock and stops it at lock. Changes while locked are never queued
  or sent later.
- On each change (debounced 150 ms): read the offered MIME types; take `image/png` if images are on and
  offered, else text (`text/plain;charset=utf-8`, then `text/plain`, `UTF8_STRING`). Empty or
  whitespace-only text is ignored. At most **30 sends per minute** (more are dropped with a log line,
  no content).

### 7.3 What is sent as Secret (2 min, not one-time: orchestrator 2026-11-22, D72)

A synced paste is Secret when any of these holds:

1. it is the daemon's own last copy (any copy the vault made: password, OTP code, card value, a paste
   it copied), by the clipboard module's fingerprint;
2. the offer carries `x-kde-passwordManagerHint` with value `secret` (Password Vault's own copies, and
   other password managers that set it), or `CLIPBOARD_STATE=sensitive` is reported by `wl-paste`;
3. its text matches a vault secret (crypto §23.7).

Rules 1–2 also apply to a **manual** send of the clipboard (`pvault paste send --clipboard`, the
hotkey, the tray's "Send clipboard"), in addition to the vault match of §4 (orchestrator 2026-11-22,
D72).

Synced Secret pastes are **not** one-time and live **2 minutes**, so every device with auto-copy gets
them (a one-time synced paste could only reach one device). They are masked and cleared on the
receivers like every Secret paste.

**What a caller that isn't trusted learns (D106, audit run 2 review).** Rules 1 and 3 compare a
clipboard value with the daemon's last copy and with the vault, and a process of the same user can put
any value on the clipboard. For a connection that is not the owner connection, the trusted tray panel
or the paired extension (§4 "Who gets the match"):

- a **manual** send of the clipboard applies rule 2 only (the hint is on the clipboard for everyone to
  read); rule 1 is not applied and, as with the vault match, the caller says Secret itself;
- **this device's clipboard-sync pastes are not shown**: `PasteList` leaves them out and every request
  that names one answers `not_found`. This holds whether or not they are Secret, because the Secret
  flag, the missing preview, the 2-minute lifetime and the touch a read asks for would each give the
  marking away. A paste sent by this device that the daemon has not opened (its source is unknown) is
  kept back the same way unless it is one-time. Such a caller already could read this device's
  clipboard when the value was copied.

Nothing changes for the receivers, for pastes from other devices, or for the caller's own sends.

### 7.4 Loop guard

The daemon keeps, in RAM, the SHA-256 of the last 16 values it put on the clipboard (auto-copy, Copy
actions) or sent. A clipboard change whose hash is in that ring is not sent. Hashes are dropped on lock.
Auto-copy writes are additionally followed by a 2 s quiet period in which no change is sent.

## 8. Clients

### 8.1 Linux daemon

Owns the socket, the decrypted list, notifications, auto-copy, clipboard sync and every server call for
the CLI, the window, the tray panel, the picker and a paired extension. New IPC requests (names
indicative; `crates/pvault-native/src/ipc/proto.rs`): `PasteList` (summaries: id, sender, times,
flags, kind, size, title, a text preview of at most 200 characters, `None` for Secret), `PasteGet`
(the full text of one paste, for the window and CLI; Secret only with `reveal: true`), `PastePreview`
(an RGBA thumbnail ≤ 256 × 256 of an image paste, §10; never for the tray panel), `PasteType` (the daemon types a paste through hotkey fill; Secret needs the touch), `PasteSend`
(text, or a file path the **daemon** reads with a size check, or `from_clipboard`), `PasteCopy` (the
daemon copies; the value never crosses IPC), `PasteTake`, `PasteSaveFile` (target path chosen in the
window's save dialog; the daemon writes it), `PastePin`, `PasteSetExpiry`, `PasteDelete`,
`PasteSaveToVault`, `PasteSettings` get/set, `PasteSyncPause`. Events: `PastesChanged`.

### 8.2 CLI

`pvault paste send …` (§4), `ls [--all]`, `show ID` (text to stdout; Secret needs `--reveal`), `copy ID`,
`take ID`, `save ID PATH`, `pin|unpin ID`, `keep ID` (never expire), `expire ID 1h`, `rm ID…`,
`sync on|off|pause DURATION`. Output never includes Secret content unless `--reveal`. Under a finite
`paste.max_lifetime` (§2, D90) `keep ID`, `--expire never` and an `--expire` longer than the cap are
refused before anything is sent, with the choices the server allows (usage error); the daemon
refuses them too (`PasteSend`, `PasteSetExpiry`, `SetPasteSettings`), and its list and settings
views carry `max_lifetime_s` for the pickers.

### 8.3 Tray panel and picker

- Tray panel (TM-R54 allow-list gains `PasteList`, `PasteCopy`, `PasteTake`, `PasteSend` with
  `from_clipboard` only): a "Pastes" tab next to "Logins" (Ctrl+1 / Ctrl+2) with the newest 5
  (Secret masked) and Copy; "Send clipboard". Copies follow the panel's touch gate (`factor_typed`
  or a TM-R40 touch), like item copies.
- Picker (D72 P12): an entry "Type the latest paste" (and pastes as search results) that types the
  text into the focused window through the existing typing path; Secret needs the touch.

### 8.4 Desktop window

A "Paste" view in the sidebar: composer on top, list below (§5.1), image previews from RAM, file
"Save as…" through the portal dialog, settings (§9). The window talks only to the daemon.

### 8.5 Extension, paired (Linux, D65)

New native-messaging protocol-2 requests, served by the daemon with the D65 thin-client rules:
`paste_list` (as `PasteList`), `paste_get {paste_id}` (one paste's text on an explicit click; Secret
only with `reveal`), `paste_send {text | page_url, target?, lifetime, secret, once, title?}`,
`paste_take`, `paste_pin`, `paste_expiry`, `paste_delete`; files are sent and saved through the desktop
app (the popup shows "Open in the desktop app" for them). The popup refreshes on the daemon's
`pastes_changed` event while open. Copy from the popup uses the extension's existing copy-and-clear
path with the one value the daemon returned.

### 8.6 Extension, standalone

The WASM core does everything (crypto, records, matching); the offscreen document holds the socket
(§3, api §18.6) and the list; the popup shows it and sends. Files up to the server limit, kept in the
offscreen document's memory.

### 8.7 Web viewer

A "Paste" page next to the item list: composer, list, previews, downloads ("Save as" = the browser
download of a `blob:` URL revoked right after), pin, lifetime, delete, the vault match on send. The
socket lives as long as the page; the page keeps no paste in any storage (no service worker, data-model
§7). It may write only pastes and the paste-root grant (api §18.1).

### 8.8 Android

Paste screen (list, composer), share target, quick-settings tile, foreground socket, in-app snackbar
and (opt-in) notification while in the foreground, auto-copy while in the foreground. Previews decoded
with the platform decoder within the §10 caps. Files saved through the Storage Access Framework
("Save as…") or shared onward through the share sheet on an explicit action.

### 8.9 Later

iOS (when the iOS app is installable): share extension + Paste screen, as Android. Windows desktop
(Phase 9): the daemon parts, clipboard sync with the Windows clipboard listener and
`ExcludeClipboardContentFromMonitorProcessing` for Secret copies.

## 9. Settings (per device, non-secret, data-model §18.5)

| Setting | Default |
|---|---|
| Notifications for pastes | off |
| Auto-copy received pastes | off |
| Clipboard sync (Linux) | off; lifetime 7 days; images on; target all |
| Default lifetime | 7 days |
| Default target | all my devices |

## 10. Rendering and file safety

- Text is shown as plain text (TM-R6), never as HTML or Markdown; no syntax highlighting. Long text is
  collapsed after 20 lines.
- Links: an `http`/`https` URL (whole text, or `page_url`) gets an "Open" button; nothing is fetched or
  opened without a click; other schemes are not linked.
- Image previews only for `image/png`, `image/jpeg`, `image/gif` (first frame, no animation),
  `image/webp`, decided by sniffing the bytes (not the MIME field); anything else, SVG included, is a
  file (orchestrator 2026-11-22, D72):
  - **Linux:** decoded **in the daemon only** (pure-Rust decoders: `png`, `zune-jpeg`, `gif`,
    `image-webp`, pinned, `cargo deny` clean), with hard caps checked before any allocation: input ≤ the
    paste file limit, dimensions from the header ≤ 8192 × 8192 and ≤ 64 Mpx, a decoder memory limit as
    for item icons. The window gets an RGBA thumbnail ≤ 256 × 256 (the core scaler's limit) through `PastePreview` (§8.1); the
    tray panel never does. A Secret image is decoded only after reveal (same touch rule as `PasteGet`).
  - **Other clients:** the platform decoder (browser `<img>` from a `blob:` URL, Android `ImageDecoder`)
    within the same size caps. **Web viewer:** a canvas thumbnail (≤ 256 px) drawn from
    `createImageBitmap` of the sniffed bytes, the bitmap closed after drawing, because the viewer CSP
    has `img-src 'self'` (api §1.10) (orchestrator 2026-11-25, D72; owner to confirm).
  - Previews live in RAM and are dropped with the list.
- Saving: the name is reduced to its last path component, leading dots and control characters removed,
  empty → `paste-<date>`; the user's save dialog decides the folder. Never opened automatically.

## 11. Core API (`pvault-core::paste`, exported to WASM, UniFFI and the daemon)

- Root: `paste_root_status()`, `ensure_paste_root()` (fetch + verify, or create, crypto §23.2),
  `reset_paste_root()`; rotation hook used by `rotate_keys`.
- Sending: `prepare_paste(PasteDraft) -> PreparedPaste` (seals record and blob; applies auto-Secret when
  asked), `upload_paste(&PreparedPaste)` (create, parts, complete; resumable).
- Reading: `list_pastes() -> PasteList` (headers merged with the RAM cache of opened records, sorted),
  `open_paste(id) -> PastePlain`, `take_paste(id)`, `download_paste_file(id) -> SecretBytes`.
- Changing: `set_paste_pinned`, `set_paste_expiry`, `delete_paste`, `paste_to_note(id)` (builds the
  `secure_note` edit).
- Matching: `matches_vault_secret(&str) -> bool` (crypto §23.7).
- Liveness: `is_live_arrival(&LiveArrival) -> bool` (§5.3 "Live"; WASM `pasteIsLive`).
- Socket protocol helpers (shared by every platform's socket code): `ws_auth_message(token)`,
  `parse_ws_message(&str) -> WsEvent` (`Ready{seq,…}`, `Paste{seq}`, `Vault`, unknown ignored).
- Everything secret in zeroizing types; `Debug` prints ids and sizes only.

## 12. Tests

- Core: seal/open vectors (fixed keys and nonces, published in `crates/pvault-core/tests/vectors/`),
  AD tamper cases (sender, time, flag, target, epoch), grant signature cases (planted grant, wrong
  epoch, low-order point), body codec rules, the vault-match field list, list ordering.
- Server: every route's checks and errors, limits, GC, one-time races (two concurrent takes → one 200,
  one 404), WebSocket (origin, auth timeout, re-auth after refresh, `4401` at TTL, `4403` on revoke and
  on a node removed from `clients.conf`, nudges carry only `seq`).
- Clients: Linux clipboard sync (Secret rules, loop guard, nothing while locked), notifications without
  content, auto-copy rules; extension and web unit/e2e tests for the composer, list, Secret masking and
  the socket fallback; Android unit tests for the share target and the auto-copy rule.

## 13. Decisions beyond D72

Agreed by the orchestrator on 2026-11-22 (recorded as "orchestrator 2026-11-22, D72" where they appear):
the per-account signed paste-root key (crypto §23.1–23.2); `expires_at` and `pinned` as mutable
server metadata (crypto §23.3); the WebSocket's auth, origin check, limits and vault nudge (api §18.5);
synced Secret pastes not one-time with a 2 min lifetime (§7.3); the vault-secret match set (HMAC tags
under a per-unlock key, crypto §23.7); the limits (data-model §18.3); pastes in backups (data-model
§18.4); the client rules of §5.3, §7 and §8; audit rows (api §18.8). Dependency: `tokio-tungstenite`
0.30 (default features off, `handshake`) for the server upgrade and the daemon client; axum's `ws`
feature is not used (it fails `cargo deny` bans).

## 14. Phase 2 review fixes (Linux, 2026-11-22)

Rules added by the phase 2 security review (fixed in commit `a78ede3`; the orchestrator to confirm the
ones that go beyond the text above):

| § | Rule |
|---|---|
| §9 | The paste settings file is `v2 <generation> <tag> <body>`: HMAC under the `KEK`, the generation anchored in a per-device record in the Keyring vault (as the D64 lock-policy file), plus a RAM floor. A replayed, edited or unanchored file reads as the defaults (everything off). If the record can't be written, the change holds for this run only and the file is deleted. |
| §9 | Every **loosening** needs the owner connection or the master password: turning clipboard sync or auto-copy on, resuming a pause, turning synced images on, a longer synced lifetime. Tightening is open to any connection. The tray's "Resume clipboard sync…" opens the window's Paste view (the tray can't ask for the master password). |
| §5.2 | A notification's **Copy** of a Secret or one-time paste needs a factor typed this lock period, else the TM-R40 touch (the tray panel's gate). Plain pastes copy on a click. |
| §5.1, §8.1 | A one-time paste is taken only after the approval of the action that takes it (copy, save); typing (`PasteType`) checks the fill target first and never takes a one-time paste. "Save to vault" of a Secret paste from a non-owner connection needs the touch. |
| §8.3 | The tray panel gets the newest **5** summaries; the panel and the picker never get the title, file name, page URL or preview of a Secret paste. |
| §8.1 | "Send a file" reads it in the daemon through one descriptor (`O_NONBLOCK`, regular file by `fstat`, not on proc/sys/debug/cgroup filesystems by `fstatfs`, size checked on that descriptor). |
| §10 | Previews: one decode at a time per daemon, skipped after a lock; JPEG memory budgeted from the frame header before decoding (192 MiB budget); GIF first frame at its own size, never the logical screen; previews only up to 16 Mpx (a larger image is still a saveable file). |
| §3 | The client drops a socket with no frame for **90 s** (the server pings every 30 s) and reconnects; an immediate reconnect still waits ≥ 1 s, and the back-off resets only after a socket lived 60 s. A failed list leaves `Unavailable`, retried with back-off 1–30 s, and any `ready` lists again. |
| §7.2 | After reading the clipboard the daemon re-lists the offer: changed content → not sent (sync) or `Conflict` (manual send); a hint that appeared → Secret. |
| §8.3 | Picker: "Type the latest paste" is on Ctrl+L; pastes as picker search results are not built (follow-up). |

## 15. Phase 3 review fixes (extension, 2026-11-23)

| § | Rule |
|---|---|
| §3 | A sync started by a `vault` nudge never blocks reads or a lock: it runs outside the background's serial queue, reads wait for it like other tracked calls, and every consequence (persist, lock, alert) applies only if the unlock it started under is still the current one. A failed nudge sync locks and alerts only for the verification class (rollback, fork, signature, envelope, key errors); session-ended codes lock without an alert; anything else is ignored. A socket close `4403` from an earlier unlock does nothing. |
| §5.3 | "Live" is decided per paste: only pastes first seen in a list started for a nudge whose `seq` is above the last completed list. A one-time paste targeted at this device that turns out to be a file is kept as taken (Save as) and never copied (its kind is sealed until taken). |
| §6 | In the extension and the web viewer a Secret paste's title and file name are masked until reveal, like its content. |
| §8.6 | Paste files move in 8 MiB steps (upload parts, `Range` downloads) so the vault session is free between steps; image previews load on their own up to 8 MiB, larger ones on a click; thumbnails are kept (RAM) for the unlock period, Secret ones are not. GIF previews check both the first frame and the logical screen against the caps. |
| §5.2 | The extension asks for the `notifications` permission (optional) only when the user turns notifications on. |
| §5.2, §5.3 | (D105 (b), audit run 2, 2026-12-15) "Live" also needs the sender-bound creation time inside this unlock and the 120 s window, by the core's rule (§5.3 "Live"); the extension calls the WASM `pasteIsLive` with the summary's `client_created_at` for both notifications and auto-copy. |
