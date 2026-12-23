# Design implementation (Linux, 2026-11-16; v3 2026-11-18)

The owner's Claude Design artifact "Password Vault · system C v2" is implemented in
the Linux UIs on branch `phase3-design`. This note lists where the build differs from the design and what's
left for later phases. The per-widget list of what iced can't draw is `crates/pvault-ui/DEVIATIONS.md`.

## What's where

| Design board | Code |
|---|---|
| 02 Tokens, 03 Components + icon set | `crates/pvault-ui` (tokens, Space Grotesk + Fira Code, 45 icons + the key mark drawn with iced `canvas`, widget builders). Desktop and picker both use it. |
| 01 Mark, 01b Platform icons | `crates/pvault-desktop/assets/icons/` (app icon = the iOS tile, tray locked/unlocked/unreachable), `crates/pvault-daemon/src/tray/icons.rs` (same paths rasterised at run time), `design/mark/` |
| 04 Prompt family | `crates/pvault-desktop/src/prompt.rs` |
| 04b Keyring overlay | `crates/pvault-picker/src/overlay/` (a floating dialog window, see below) |
| 05 Unlock | `crates/pvault-desktop/src/screens/unlock.rs` |
| 06 Items | `app.rs` (sidebar, status footer, toasts), `screens/items/{mod,list,detail}.rs` |
| 07 Quick picker | `crates/pvault-picker/src/app.rs` |
| 07b Tray quick-use panel (left click) | `crates/pvault-picker/src/panel/` (UI, `--tray-panel`), `crates/pvault-daemon/src/panel.rs` (launch, placement, the daemon's clipboard); docs/linux-tray.md |
| not drawn (board 10 "next") | welcome, sign-up, enrol, recovery, restore, devices, keys, settings, editor, generator, import, fork: built from the component sheet to match 05/06 |
| printable kit (brief only) | `crates/pvault-desktop/src/kit_print.rs` (white A4; digits bold + underlined so they survive greyscale) |
| CSS tokens for later phases | `design/tokens.css` |

## Owner decisions taken here (overrule any)

- **Narrow windows:** the design draws only 1280 × 800. Below 1100 px the sidebar becomes a 56 px icon rail
  (tooltips carry label + shortcut); at about 900 px the list narrows from 340 to 280 px.
- **Shortcuts:** the existing ones stay and are what the key hints show (copy password/username/code =
  Ctrl+Shift+C/U/O, Settings = Ctrl+5). The design's Ctrl+C/B/T/O, Ctrl+, and Ctrl+R-reveal don't exist and
  aren't shown. Added: Ctrl+K (search, alias of Ctrl+F), Ctrl+R (retry on the connect and unlock-unreachable
  views), Ctrl+M (unlock: switch PIN / master password).
- **Small additions the design required:** "Discard your changes?" when cancelling an edited item; a separate
  Source step in import; the window loads the security-key list on unlock for the sidebar count.
- **One confirmation anatomy:** discard edits, delete forever and remove attachment are now dialogs with
  Esc/Enter chips, like revoke and sign-out (before: inline banners).
- **The approval prompt is a floating dialog window** (owner request, 2026-11-16), not the design's layer
  overlay over the asking app: a normal, draggable, fixed-size window (app id `<app id>.prompt`, the app id being the profile's `PVAULT_APP_ID`) that
  Hyprland floats and centres on the active monitor. The layer overlay sometimes opened on the wrong monitor
  and couldn't be moved. The dialog fills the window with square corners and no shadow (the compositor draws
  the border); its header strip is the drag handle.
- **Batched keyring approvals (D62, 2026-11-17):** one keyring prompt can cover several kinds of
  access and up to 8 items. The prompt window and the window's fallback dialog show each kind of
  access on its own wrapping line in the Access row, the scope ("for the asking connections only,
  …") muted under it, and "Updated: more requests joined" in accent once the daemon changed the
  prompt in place. The title's verb covers the batch ("wants to read and delete secrets"). Both
  UIs send `PromptShown` with the exact content on screen (the front prompt only, once per
  content; the prompt window only once it is open), so the touch covers what joined.
- **Keyring until reboot (D63, 2026-11-17):** Settings has a "Keyring" section: the switch (its
  detail says what stays open, what closes it, and that any program running as you can pose as a
  remembered app; disabled while the daemon reports no value) and the remembered apps (name,
  program in mono, "N items: a, b +K more", first approved / last used, Remove; "No apps remembered
  yet."; a note that they aren't used while the switch is off). While the keyring is kept open, the
  window's unlock screen and the tray panel's locked view say "Vault locked · keyring open" with a
  Lock button. The approval prompt shows "this app is remembered …" (or "can't be remembered: …")
  as its muted scope line. The daemon's record note ("pvault: remembered keyring apps, device …")
  is left out of the window's and the picker's item lists, only in the Keyring vault and only
  with the daemon's exact title (a note planted elsewhere can't hide). The tray panel may not
  list vaults (TM-R54), so it shows the note like any other.
- **Quick-unlock PIN with the master password (2026-11-17):** when quick unlock is on but has no
  record for this boot, the unlock screen, the floating unlock prompt and the tray panel add an
  optional "Quick-unlock PIN (no master password until reboot)" field under the master password
  (Tab moves there). Skipped, Settings and the panel say "Quick unlock is off until you enter your
  PIN" with "Set PIN for this boot". The status bar's master-password countdown says "…, or at the
  next restart".
- **PIN after a restart (D64, 2026-11-17):** Settings → Quick unlock has a "Require the master
  password after a restart" toggle (on by default) with the theft warning under it, and the
  TPM + PIN row says "PIN works after restarts" or "PIN works until restart". With it off, the
  status bar's countdown drops "or at the next restart" and the PIN field under the master
  password says "(no master password until it's due)".
- **One pane frame:** every right-hand pane (detail, editor, generator, import, fork, devices, keys, settings,
  recovery, restore) has 24/32 px padding, 20 px between blocks and an 880 px max width (L-Items has no cap;
  the brief's 520 px form column was too narrow for the editor's URL rows).

## iced can't draw it (summary; details in `crates/pvault-ui/DEVIATIONS.md`)

- Focus ring: iced 0.14 tracks focus on text inputs only, so the focused input gets a 2 px accent border; buttons,
  rows, toggles, segments, tabs and menu items have no keyboard-focus state.
- No letter-spacing, no text ellipsis (text is clipped; `ellipsize` cuts by characters where "…" is needed), no
  per-side borders, no outline offset, no motion (durations exist only as tokens), no dashed borders.
- Ligatures: secrets and other mono text use basic shaping (no ligatures); a visible mono text *input* can still
  ligate.
- Icons are vector paths on iced `canvas`: iced's `svg` feature fails `cargo deny` (resvg pulls an unmaintained
  crate and duplicates).
- The picker is a layer-shell overlay, a rectangular surface: its rounded corners show the `stage` colour and
  the e2 shadow is cut at the surface edge. The approval prompt is a window and has square corners.
- Scrollbars: iced's float over the content by default, so a list's right-aligned counts sat under
  the track. The sidebar, item list, picker list and tray panel use an embedded scrollbar (4 px
  gap; the content narrows only while the bar shows). The design draws no scrollbars.
- Spinners turn at the app's tick rate (1 s in the window and overlay, 120 ms in the picker).
- The sky avatar hue on its tile is 6.88:1, not the design's ≥ 7:1.

## Not built: the app has no data or request for it

Window:
- Unlock: device name next to the username; "last answer N min ago"; the PIN-attempts count (the daemon reports
  none, so the banner states the rule, 5 wrong PINs in a row); "Forgot it? Recover the account" while locked
  (routing always goes to Unlock; recovery stays on Welcome).
- Item detail: passkey row and "imported from Edge" in the meta line; sort menu. ("Open website" is
  built since D123.)
- Editor: password history, strength hint for item passwords; attachments are added/removed from the item view.
- Generator: PIN mode and history.
- Import: progress bar (busy state only).
- Fork: only this device's head fingerprints (no server-side fingerprint, no "trust the server" request), so no
  side-by-side view and no trust action.
- Restore: the design's master-password field (`RestoreAcknowledge` takes none; the daemon's own prompt asks).
- Settings: on/off for the background modules and a hotkey-fill row (no IPC); server connection status.
- Reconnecting banner while unlocked: the IPC has no server-reachability state.

Prompts, picker and approval overlay:
- Key model/firmware in context lines (only the fingerprint prompt has the model); "Touch received" (the daemon
  sends no such event; the working state is used for answers the UI itself sent); Once / Until-lock as a choice
  (the protocol fixes the scope, shown as a static Scope line); first-approval step rows; "add key · step 3 of 3".
- Keyring overlay: "Used for", verified package, process user, "last time 2 days ago"; the CLI command line in the
  CLI release prompt.
- Picker: TOTP code + ring on the selected row (the picker never receives values); search-match highlighting
  (search returns no ranges).
- Daemon features in the keyring board, not in the daemon: burst merging (one touch for several requests from one
  program), package verification, "Deny and block until lock", store-request read-back, the receipt toast, the
  locked-vault unlock variant of the overlay.

Tray panel (board 07b), what differs from the design:
- No PIN mode in the generator (the generator has none), no "No look-alikes" toggle (no option for
  it), no generator-history note (there is no history).
- RECENT is "most recently changed" (`updated_ms`): the vault keeps no last-used time.
- Website: Ctrl+O copies it (the app has no open-URL path).
- One-time codes are shown only while copies need no touch (the PIN or master password was typed
  since the last lock); otherwise the rows show bullets and a "touch" chip, and copying a code asks
  for the touch. A strip "Copies ask for a key touch · Confirm it's you" sits under the search then
  (not in the design), leading to a Confirm view built like the locked view.
- Sensitive items: the password row says "Password · asks again"; the master password is asked in
  a strip at the bottom of the panel (the design doesn't draw it).
- "Server unreachable" (4b) is a danger box inside the locked view, above the disabled field, with
  "Try again" (enables the field for one attempt: while locked nothing else asks the server).
- Back is an arrow glyph (the icon set has no left chevron); the selected row's actions use the
  Identity (username), Copy (password, accent) and ChevronRight (peek) icons.
- The clipboard bar says "<what> copied · clears in N s" (the design: "Clipboard clears in N s").
- Flush under the bar, not 6 px below it: under Hyprland's follow-mouse the pointer crossing the
  gap focused the window beneath, which closed the panel (docs/linux-tray.md, "Closing").
- The surface is rectangular like the picker's: the rounded corners show the stage colour, no
  shadow. Its height follows the view (layer-shell `SizeChange`); lists scroll when they don't fit.
- Header text and row titles are clipped or ellipsized to fit 360 px, and links that could run
  long sit on their own line or at the row's end (iced overlaps text rather than wrapping a row).

Tray:
- Request / recovery / "N matches" states (no `TrayIcon` variant); `-symbolic` recolourable tray SVGs; the
  small-cut PNG ladder for 16–32 px launcher sizes (only the scalable app icon ships).

## Design v3 (2026-11-18): boards 10, 11, 12, 13 and the in-app part of 18

Branch `design-v3-desktop`. Built from `L-Setup`, `L-Setup-Compact`, `L-Kit` (10), `L-ItemTypes`
(11), `L-Settings` (12), `L-Prompts2` (13) and `W-Windows` (18, in-app states only; the tray menu,
notifications and the Windows add-key dialog belong to `pvault-winsvc`). New shared blocks live in
`crates/pvault-ui/src/v3_{setup,items,settings,prompts}.rs`.

| Board | Code |
|---|---|
| 10 Setup + compact | `screens/{welcome,signup,enrol,recovery,restore}.rs`, `screens/items/fork.rs`; one top bar (mark, steps, host), head, 520 px column (820/760 for kit and integrity), Back (Esc) left / primary (Enter) right; compact sizes below 1180 × 720 (1024 × 640 scrolls). Enrol has a done state (Set up quick unlock → Settings, Open my vault). |
| 10 Kit | `kit_print.rs`: the board's A4 layout with a real QR (printed page only), digits bold + underlined, kit generation + key epoch kept; footer "Kit generation N · printed …". |
| 11 Items | `screens/items/*`: password history as its own pane (Back/Esc), the New… menu (type icons, L N C I S, arrows + Enter, Import from another app…), pane empty states, letter jumps (Ctrl+↓/↑) and a count footer from 200 rows, Delete forever…/Restore in the trashed item's header, "Saved · <title>" toast. |
| 12 Settings | `screens/{settings,devices,keys,paired}.rs`: devices and keys as tables (Remove disabled at 2 keys), one Lock card with the loosening note, quick unlock as a switch + PIN dialog (+ "Set PIN for this boot" strip), D64 toggle, keyring + remembered apps card, paired browsers, server + services with state dots. |
| 12 Lock | `screens/unlock.rs`: "Vault locked" + reason line, keyring-open strip with Lock keyring, "Required after a restart" / "Due: …", the optional quick-unlock PIN. |
| 13 Prompts | `prompt.rs` (window modal) and `pvault-picker/src/overlay/` (prompt window): context line in the header strip; keyring batches as one row per item (+N more), counted titles and touch lines, the daemon's scope as a muted line, "joined just now" rows + banner when more join (D62); pairing type-code / touch / show-code; verify-it's-you with wrong-PIN tries and the PIN-limit state; "Confirm to …" for master-password confirmations. |
| 18 Windows (in-app) | quick-unlock PIN minimum 6 under `cfg!(windows)`, Settings differences (Keyring row "Credential Manager · not offered", only ssh-agent under services, D64 greyed), the approval modal's "Key PIN, then touch · Windows asks" with Deny only. `pvault-desktop --open <screen>` (`open.rs`) for the tray's Settings item. |

**Decisions taken in v3 (overrule any):** the prompt window keeps its 480 px frame and header strip
(the drag handle, and where the unverified-program warning lives); sign-up keeps "Abort sign-up"
rather than Back on steps 2–5 and keeps the master password masked; the sign-up kit step shows no
QR on screen (crypto §7.2: only the printed kit has one); "Settings · keyring empty, switch off"
follows the daemon (remembered apps aren't used while the switch is off); Settings on Windows
follows Phase 9 (quick unlock exists there; only D64 is "not available on Windows yet"); number
inputs + Save stay for the lock policy (the board's dropdowns would hide the bounds); screen lock and
suspend stay two toggles (two policy fields); the fingerprint-aborted callout shows on any cancel
(the daemon reports a cancelled PIN, touch and fingerprint "no" the same way).

**Built after the coordinator's decisions (2026-11-18):** the loosening confirmation lists what
loosens (`PromptKind::ConfirmMasterPassword.changes`, `SettingChange { label, from, to }`, filled by
the daemon for `SetSettings`: lock fields, D63 on, D64 "survives restarts" on; shown in the window's
prompt, the prompt window never gets this prompt); the window's pairing prompt says "Pairing timed
out" / "Pairing cancelled" when it ends without success (local, as far as the window knows; never
"refused"), and the Paired browsers section shows the cool-down; Welcome keys 1/2/3; Ctrl+Z restores
a trashed item, Ctrl+I opens Import; Ctrl+N in Security keys focuses the add form's label; "Start
with Windows" in Settings (`GetAutostart` / `SetAutostart`, shown only when the daemon supports it).

**D64 fix (owner bug 2026-11-18, not from a board):** turning "Require the master password after a
restart" off opens a PIN step in Settings (current PIN, once, optional; only when this boot has a
record to check it against), so the restart record is sealed at once; while it is on but not sealed
the status line says "PIN works after restarts from the next master-password unlock" with a "Seal
now…" action. After a PIN unlock the master password typed there logs in to the server for real
(crypto §20 D64 row). A failed seal shows its error and Settings reloads.

**Decided: keep the spec (not built):** scope radio buttons on batched approvals (the daemon fixes
the scope; it's a static line); "Block for 1 h" and a refused-pairing card (no event); "Done" on
pairing code 2 (the daemon closes it); "Forgot it?" in the unlock prompt; the on-screen QR at
sign-up (crypto §7.2); "It was me" on the recovery banner; "I compared: trust the server" on fork
(raised as OPEN-6); "Reconnecting · edits disabled"; SSH "private key never shown" (today's reveal
and copy stay; raised with the owner); per-module on/off toggles ("Empty trash…" is built since D123). The sign-up
master password stays masked and steps 2–5 keep "Abort sign-up".

**Not built (no data or request):** PIN tries left and the current prompt stage on the sign-up page;
recovery start time (progress bar, "Started …", the date in the banner); the security-key model in
Enrol · done and key firmware; the server's fork fingerprint; the list of changes lost in a restore;
the device name on a sign-up kit; server reachability for the setup top bar; passkey row and QR
scan in the login editor; trash days left / retention (`trash_retention_days` isn't on the IPC);
rotation ordering and reuse/leak data (Phase 6); SSH "used for" / last used; keyring "stored by" /
collection / remembered-for on the item; generator PIN mode, separator, word list and history;
import progress; the conflict's device and time; device app version; PIN length; server latency and
version; the ssh-agent socket path and key count; the hotkey-fill row; the "Windows' own ssh-agent is
running" warning; lock time on the lock screen; remembered-app names on the lock screen (needs an
unlock); idle minutes in the lock reason; the sidebar's device count; the reason the master password
is needed in the unlock prompt (restart / sensitive item); the browser label and username in the
verify prompt; the row's host and "show all" in batches (the daemon names at most 8 items). Not on
Windows: the quick picker, hotkeys and the ssh-agent in-app parts that need them.

**iced can't:** the ★ favourite mark (no star glyph); letter-spacing and grouping on a pairing code
while it is typed (inserting the space moves the cursor); highlighting one group inside the kit
self-test input (the error line names the group instead).

## The window in daily use (D123, 2026-12-23)

- **Unsaved changes.** Anything that would replace the item editor with changes in it (another item,
  New, Generator, Import, Compare, a sidebar entry, Ctrl+1–5, Esc, closing the window) asks "Save
  changes?": **Save**, **Discard**, **Keep editing**, then goes on with what was asked. Nothing
  changed: no question. A failed save keeps the editor open with its text. A lock still drops the
  text at once.
- **Activity.** Keys and scrolling count like clicks (reported at most every 30 s).
- **Websites of an item.** One row each: **Open** (http and https only, on a click or Ctrl+Shift+W
  for the first one) and **Copy address**.
- **Several items.** Ctrl+click, Shift+click and Ctrl+A mark items; the bar says "n selected" and
  offers Move to trash, Add tag, Remove tag, and in the trash Restore and Delete forever (one
  question that names the count). They run one after another as the ordinary single requests, with
  progress and **Stop**; one that fails doesn't stop the rest, and the bar lists what failed and why.
  Moving to the trash has **Undo** (Ctrl+Z).
- **Trash and archive.** **Empty trash…** (one question); "Deleted for good after n days" is the
  vault's real number (`VaultSummary.trash_retention_days`). An archived item has **Unarchive**; one
  that was archived because its account was closed comes back only to be rotated.
- **Search.** Accents and Ł don't matter in the list, the picker, one-time codes and pastes, and Ł
  sorts with L. Nothing found with a filter on: the list says what was searched and offers **Search
  all items**.
- **Files.** Attachments and the import use the system's file dialog; the typed path stays.
- **Locked, server away.** The unlock screen names the rescue copy's date and `pvault rescue` when
  the copy exists on this computer.
- **RSA ssh keys.** The item and the editor say that they aren't offered to ssh yet.
- **Words.** No internal numbers or codes in any text; `crates/pvault-desktop/tests/plain_words.rs`
  checks the numbers.

## Left for later phases

- **Extension (Phase 4) and web viewer:** boards 08 (popup) and 09 (web) are an earlier pass marked "restyle"
  in the artifact: restyle them to C v2 first. Use `design/tokens.css` for the values, `design/mark/` for the
  mark, and the 45-icon path data in `crates/pvault-ui/src/icons.rs` (same 20-unit grid). Fonts: the same
  OFL files in `crates/pvault-ui/fonts/`.
- Rotation queue, vault health, iOS and Android: board 11 "later"; the token names carry over.

## 15.1 /ceremony (S-Ceremony 1280 + S-Ceremony-Phone 390), 2026-11-18

`web/ceremony` restyled to the board as one responsive page (the phone board is the same component
at 390 px). A visual restyle only: behaviour, every security text and every existing test are as
before (one e2e assertion widened, below). The orchestrator approved the state mapping.

**Built from the board**
- Header: key mark (the **small cut**, `design/mark/key-small.svg`, which the mark's own note says
  is for 22 px and below; the board used the master path) + "password vault" wordmark + the page's
  real host (`location.host`, set by the script). Footer: "Served by your own Password Vault server."
- System C v2 tokens (`web/shared/tokens.css`, a copy of `design/tokens.css`) and the self-hosted
  fonts (`web/shared/fonts.css`: Space Grotesk 400/500/700, Fira Code Medium for every mono text,
  ligatures off) from `crates/pvault-ui/fonts`; `build.mjs` hashes them into `assets/fonts/` with
  the OFL texts. The board's Google Fonts link is not used (CSP `font-src 'self'`).
- Title block: mono eyebrow (per kind: enrol a device / confirm it's you / add a security key;
  "ceremony · stopped" in danger or attention colour when the ceremony can't go on) + h1 + lead.
- Facts card (surface, 100 px label column) with the fingerprint as a stacked block in 24 px Fira
  Code; on an enrolment its label reads "Device fingerprint · compare with the app" (the suffix is
  CSS `::after`, the `dt` text stays "Device fingerprint").
- Registration result card on `--sunken` (model + key fingerprint), primary "Back to the app".
- The enrolment compare line keeps `role="status"` (it was an info box before). Message boxes with the board's icons: danger (410, 422, the registration "don't confirm" stops),
  attention (retryable or start-again: cancel/timeout, 404, broken link, network), safe ("Done.
  Returning to the app…" with the spinner; "already answered"), progress (loading / waiting for the
  key / checking). The spinner stops under `prefers-reduced-motion`.
- Primary button with the key icon; secondary (outline) "Back to the app" after an assertion.
- e2e `design.test.ts`: every reachable state at 1280×800 and 390×844 (screenshots with
  `PVAULT_E2E_SHOTS=<dir>`), checking fonts loaded, no CSP/TT violation, no inline style, no
  horizontal overflow, the real host in the header, no "10 min".

**Deviations**
- Board titles/leads that make claims the page can't know are not used: "Pixel 9 is enrolled",
  "Unlock it in the app…", "Nothing was changed / Your vault is as it was…", "Key added. Check it in
  the app.". Headings stay the page's own (`describe()`); an assertion's success heading is the
  neutral **"Key check done"** (approved).
- Board placeholder host/device/model/fingerprint/"fw 5.7.1" are never shown; real values only.
- "links last 10 minutes" / footer "expires 10 min": wrong (ceremony TTL is 5 min), not shown; the
  card's "Valid until" row shows the real expiry.
- "Error · refused" keeps the "Use security key" button (422 leaves the ceremony open, §4.5); only
  the board's visual is used. Error states have no "Back to the app to start again" link (the page
  offers no way back from a stopped ceremony; the app stops without the callback, P78G-1/2).
- Error boxes show the page's existing single sentence, no bold title line of the board's.
- Texts kept (security wording, or asserted by tests) instead of the board's: the enrolment line
  "Check that this fingerprint is the one the app shows. If it isn't, or you didn't just start this
  in the app, stop and close this page." (board: "They must match exactly. If they don't, close
  this page and don't touch your key."); the hint under the button (board: "Your browser asks for
  the key's PIN and a touch…"); the registration hint (board: "Go back to the app. It shows the same
  model…"); labels "Security key" / "Key fingerprint" (board: "Registered key"); the fingerprint
  label "Device fingerprint" (test asserts it; the board's suffix is added by CSS).
- The fingerprint's "secret-digit" colouring of `0` is not applied (a fingerprint is plain hex).
- Dark only (System C has no light palette); the page used to follow the OS light/dark setting.

**Not built**
- "Enrol · browser dialog": drawn by the browser; the page underneath shows its progress line.
- "Error · wrong device": the server sends no such signal.

## 15.2 Web viewer (S-Web 1440 + S-Web-Phone 390), 2026-11-18

`web/viewer`: the Phase 5 viewer at `/`, one responsive page (≤ 760 px = the phone board's
`narrow`). Every state of the boards' `state` enum is built: Sign-in, Sign-in · security key, List,
Item view, Session expired. Behaviour: `web/viewer/README.md`.

**Built from the board**
- Header: key mark (small cut, as `/ceremony`) + "password vault" wordmark; signed in: the teal dot
  + "Read-only · signs out in N min" (live idle countdown) + outline "Sign out".
- Sign-in column (400 px): mono eyebrow "web viewer · look up and copy", "Sign in", the board's lead
  "Your security key is asked every time here, even on a browser you've used before.", Username and
  Master password (sunken, mono, accent focus ring) and the primary "Continue with security key".
  "Sign-in · security key": the board's dialog is the browser's own; the page shows "Waiting for your
  security key…" under the disabled form. "Session expired": the attention box under the button with
  the bold first sentence.
- List pane: search box with the magnifier and "Search N items", the "3 results for “for”" line,
  rows with the coloured letter tile (the board's five hues, picked from the title), title and mono
  sub-line ("user · host"), the selected row on `--selection`.
- Item view: big tile, title, mono host; the fields card (120 px label column, mono values, masked
  values as a fixed dot run with 0.16em spacing, the TOTP at 22 px) with an outline "Copy" per row;
  the "Manage in the desktop app" box with the pencil icon, exactly the board's text.
- Narrow (390): the list, or the item with "← Results" (accent link) in place of the list.
- e2e `design.test.ts` renders every state (plus the page's own extra states) at 1440×900 and
  390×844; screenshots with `PVAULT_E2E_SHOTS=<dir>`.

**Deviations**
- Idle lock **15 min** (owner, D22), not the board's 10: "Signed out after 15 minutes without
  activity." (board: "Signed out after 10 minutes."), and the countdown starts at 15.
- **TM-R7 line** added under the lead (security review V7 wording): "This page runs whatever code your
  server sends it. The desktop app and the browser extension don't depend on that."
- **Recovery banner** (owner): a danger box above the panes while the sync reports a pending or
  claimed recovery: "A recovery of this account is pending. If you didn't start it, cancel it in the
  desktop app." No cancel action.
- **Fingerprint step** (api.md §4.4, not on the board): a first enrolment (or setting the browser up
  again) shows "This browser's device fingerprint" in the `/ceremony` style and waits for "Touch your
  security key". A cancelled prompt offers "Try again" / "Start over".
- **Forget this browser** (owner, 2026-11-18; not on the board): a quiet link under the list, with an
  in-page confirmation and a danger button.
- Nothing is opened until an item is chosen: on the wide layout the detail pane says "Choose an item
  to see it." (the board's List state shows an item open; opening one automatically would show a
  login's live code without being asked).
- The board's rows are links (`<a href="#">`); here they're buttons (no navigation).
- Extra rows the board doesn't show: every field the item has (notes, custom fields, card/identity
  fields …, all hidden ones masked with Copy), "Website" rows for a login's URLs; hints for a
  sensitive item, attachments ("open them in the desktop app") and an item saved by a newer version.
- The username field is read-only (prefilled) once this browser is enrolled (its state belongs to one
  account). Choice made, owner to confirm.
- **An item saved by a newer version** (data-model §1.2 rule 3) is listed and shown, but gives no
  value: its Copy buttons (and the one-time code) answer "This item was saved by a newer version. Open
  it in the desktop app.", and the same line is the item's hint (security review W6, as the
  extension's fill refuses it). Choice made, owner to confirm.
- The clipboard note says "Copied. The clipboard is cleared after 30 seconds, when this page has
  focus." (security review V1: a page can only clear it while focused; it clears at the next focus,
  and at lock, sign-out and forget).
- Board placeholders (alice, Forge, git.example.com, 412 items, "vault.tail.example.net") are never
  shown; real values only. The board's Google Fonts link isn't used (self-hosted, CSP).

**Not built**
- Cancelling a pending recovery from the viewer (needs a YubiKey step-up, §4.12/D34): deferred.
- Attachments (download), password history, HOTP codes (only TOTP is shown), reveal of a hidden value
  (Copy only, by design).
- Revoking other devices: a browser that re-enrols after its storage was lost leaves its old `web`
  device in the desktop app's device list for the owner to revoke there (the viewer can't, §4.16).

## Mobile · Android (board 17)

Design v3 board **17 M-Android** (+ L-Icons "Android", C-Tokens) in `apps/android/` (2026-11-18). Dark
only (D25). Font sizes are `sp`, so they follow the system font scale. Touch targets are ≥ 48 dp, and the
text pairs are WCAG AA (`DesignV3Test.textContrast`).

| Board state | Code |
|---|---|
| tokens, fonts | `ui/Theme.kt`: `Tokens` = `design/tokens.css` 1:1 (unit-tested against the file); `BoardTokens` = the board's own literals (link `#B3A5FF`, banner borders, letter-tile hues); Material 3 colour scheme, type scale and shapes mapped from them. `res/font/` = the six OFL files of `crates/pvault-ui/fonts` (byte-identical, tested), licences in `assets/licenses/`. Shared pieces in `ui/Design.kt` (icons from `icons.rs` paths, key mark, glyphs, pill buttons, groups, banners, stepper) |
| Set autofill service | `ui/SetupScreens.kt` `AutofillSetupScreen`: from Settings → Autofill service, and **once after enrolment** when we aren't the service (`StateStore.autofillPromptPending`, orchestrator 2026-11-18). "Open settings" = the system picker |
| Enrol · fingerprint | `EnrolScreen` step 2/3 (this phone's fingerprint, "Continue in browser"); step 1/3 = the account form |
| Enrol · back from browser | enrolment: step 3/3 with "Server: key check passed" once the verdict is Ready, **no extra tap** (the server's fingerprint is compared in code, as before). The board's "It matches / It didn't. Stop." design is the **key-registration** check (`Prompts.keyCheck`, api §4.5 "Who answered a registration"; P78G-2 stops unchanged), orchestrator 2026-11-18 |
| Locked · fingerprint | `UnlockScreen` (the sheet is Android's BiometricPrompt) |
| Tailscale not connected | `TailscaleScreen` over any screen when an action fails with `tailscale_not_connected` (`UiRunner.offline`): "Open Tailscale" (launch intent, only if installed), "Try again now" (reruns that action once per tap; no automatic retry, orchestrator) |
| Vault list, 2,000+ items | `ItemsScreen`: search pill (Sync + Lock in it), chips All / Logins / Cards / Rotate N / Trash, letter tiles, FAB; from 100 rows on, letter headers "K · 214" + fast-scroll rail. `ListSections` sorts by the locale's collation (Ł after L in Polish) off the main thread; LazyColumn with stable keys + content types. Performance: `DesignV3Test.twoThousandRowsBuildQuickly` (2,500 rows sorted + sectioned in 39 ms on the JVM here; the test fails above 500 ms). Not measured on a device (no emulator here) |
| Item detail | `ItemDetailScreen`: header tile + host, field group with show/copy, OTP with countdown ring, passkey rows, website cards, history/trash as rows |
| Generator | `GeneratorScreen`: Random / Passphrase segments, sunken value, length slider, digits/symbols switches |
| Settings, Settings · devices and keys | `SettingsScreen`; `DevicesAndKeysScreen` (devices with Revoke, keys "N of 2 minimum", Rename / Sign out / Remove in each row's ⋯ menu, "+ Add a security key") |
| Autofill · keyboard chips / dropdown | `PvaultAutofillService` + `Rows` (`autofill/Suggestions.kt`), `res/layout/autofill_dataset.xml` |
| Autofill · unlock to fill | `AutofillAuthActivity.FillOne` |
| Pin this app's signer? | `Prompts.pinSigner` (autofill and passkey pins) |
| Passkey · Credential Manager | `PvaultCredentialProviderService`: our mark (`ic_key_mark_disc`) on the rows and the create entry |
| Item editor | `ItemEditScreen` |
| Item editor · "Scan one-time code QR" | the row under "+ Add website" (logins) opens `ui/QrScanScreen.kt` over the editor (no board screen for the scanner itself: the editor's tokens, a 16 dp sunken preview with an accent frame) |
| Home screen icon | `res/drawable/ic_launcher_{background,foreground,monochrome}.xml`, generated from `design/mark/*.svg` by `apps/android/scripts/gen-icons.sh` (`--check` compares; `DesignV3Test.launcherIconIsTheMark` checks the paths) |

**Deviations (with reason)**
- **Inline chips:** only the content is ours: start icon, title (the username, as on the board), and the
  description. Android takes the chip's shape, background, text colours and font from the **IME's** style
  (`InlineSuggestionUi.newStyleBuilder` is the IME's API, carried in the `InlinePresentationSpec`), so the
  dark `#1C2029` chip appears only on keyboards with a dark style. The IME may also re-tint our icon.
- **Dropdown:** each row is our RemoteViews layout (raised background, mark or lock icon, Space Grotesk title,
  Fira Code sub-line). Android draws the popup around the rows (its border, shadow, selection highlight), and
  we can't style it. Sensitive rows say "username · fingerprint to fill" (D24); the picker row is "Search
  Password Vault" (chip: "More…").
- **Credential Manager sheet and the biometric sheet** are Android's. We set only the row icon, title and
  sub-line.
- **Unlock to fill:** the D24 prompt still opens by itself. If it's cancelled, the screen stays with "Use
  fingerprint" (the same gated fill, with the direct-fill check re-run) and Cancel. There's no separate
  "Use master password" button: it remains the prompt's negative button (orchestrator 2026-11-18). The card
  shows "signer pinned" (a direct fill is always a pinned-app match), with no pin date ("pinned 3 Nov":
  not stored).
- **Pin signer:** shows the claimed installer **and** the initiator, the P78B-9 warning, and the **full**
  digest(s). The board's green "Google Play" check and its truncated "4A:9F:…:6E" digest are left out: the
  install record proves nothing, and a shortened digest can't be checked.
- **Tailscale screen copy:** it names `vault.example.com` and says nothing was sent. It drops the board's
  "Nothing is stored on this phone" (the device state and the D20 index are) and "Autofill shows 'Vault
  unreachable'" (it doesn't). After a master-password unlock or an enrolment fails this way, there's no "Try
  again now": the typed password isn't kept for a rerun (security review), so the user types it again.
- **Generator:** the board marks "≈ 150 bits" safe with a check. The core gives no verdict for generated
  values, so the number is shown on its own. Digits/symbols switches kept (existing options).
- **List:** the board's "Connected" dot is replaced by the Sync and Lock buttons (the app has no live
  connection state, and Lock must stay one tap away). Trash is a fifth chip. Section headers and the rail
  appear from 100 rows (the board shows a 9-row list without them and a 2,418-row list with them).
- **Lock in background "after 1 min"** is a fixed value (D22, `LockPolicy`), so the row isn't tappable.
- **Settings · Account** has "Devices and keys" and "Master password, recovery kit" rows without counts (the
  counts would cost two requests per visit).
- **Detail:** a copy button on plain fields (username), as the board shows; the value was already visible
  and selectable. History, trash and delete stay as rows under the item.
- **Popups:** the row menus (⋯) are Compose `DropdownMenu` popups. They inherit `FLAG_SECURE`, but
  `hardenView` isn't applied to them (same as the existing menus). Every destructive action they open asks
  in a hardened dialog first.

**One-time code QR scan** (branch `mobile-qr-scan`, 2026-11-18, PLAN §4 "QR scan on mobile"): platform
Camera2 + **ZXing core 3.5.4** (Apache-2.0; CameraX would have added ~20 artifacts, ML Kit / Play services
are out). `CAMERA` is asked only when the scanner opens, after a rationale ("Nothing is saved or sent");
denied → "Allow camera" again; blocked → steps + "Open app settings". Every state offers "Type the
otpauth:// link instead" (closes the scanner, focuses the editor's one-time-code field; a kept stored code
is left alone, its Replace button types a new one). The decoded text goes through the core's otpauth
parser (`totpFromUri`; `OtpQr.classify`): a TOTP or HOTP URI fills the field (as the save accepts both,
coordinator 2026-11-18; **HOTP codes still aren't shown** in the detail), and saving stays the editor's
Save. Anything else (a URL, `otpauth-migration://`, Steam `encoder=`, a bare setup key) gets a reason,
never the content. The decoded text is never logged, copied, notified or drawn; no frame is stored (one
reused Y buffer, zeroed after each decode); the camera, its reader and thread are released on the first
usable code, on leaving the screen and on `ON_STOP`. `FLAG_SECURE` and the D22 lock are unchanged (the
lock replaces the vault screens, which closes the camera). Tests: `OtpQrTest` (a ZXing-encoded QR in a
synthetic frame decodes back; accept/reject table through the real core; permission states; stream size and
preview aspect; the editor row; the camera only in the editor). **Device check needed**: preview
orientation (portrait, landscape, a landscape-first tablet), focus on a small QR, deny / "don't ask again"
/ allow from Settings, backgrounding while scanning.

**Not built**
- "Apps you fill" list with Remove (Settings): a new view and remove flow (orchestrator: not built).
- Generator "PIN": the core generator has no letters-off mode (orchestrator: not built).
- "Connected" status dot; Play Store 512 PNG (no store listing).
- Device and key counts in Settings (see above). Pin dates (not stored).

**How the screens were checked:** no emulator here (alice isn't in group `kvm`), and adding Compose
previews or Paparazzi/Roborazzi would mean new dependencies plus a new gradle verification-metadata, so
nothing was rendered. Checks were compile + lint + the `DesignV3Test` logic tests, plus a read-only security
review of the diff. **Owner check on the phone needed** for layout at real sizes and font scales, the
themed icon, and the chip/dropdown look under Gboard.

## Mobile · iOS (boards 16)

Design v3 (2026-11-18) boards **16 M-iPhone** (21 `screen` states) and **M-iPad** (split view), plus the
iOS app icon of **L-Icons**, in `apps/ios/` (uncommitted branch work of the mobile design agent).

**Theme (shared by the app and the AutoFill extension, `apps/ios/VaultKit/Design/`).** `PVTheme.swift` maps
`design/tokens.css` 1:1 (`PV.tokenHex`; `DesignTests.testTokensMatchTokensCss` compares them with the file)
plus the boards' few extra values (card radius 8, danger/attention borders, the six tile hues). The fonts
are `crates/pvault-ui/fonts/` as VaultKit resources (no copy in `apps/ios`), registered once per process
with `CTFontManagerRegisterFontsForURL` (mapped, not copied: the extension's footprint stays small; no
image assets). Text follows Dynamic Type (`relativeTo:`); Fira Code is built with ligatures and
contextual alternates **off** (as `pvault-ui/src/fonts.rs`), digits and symbols of secrets coloured
(`PVSecretText`). `PVPath.swift` reads the mark and icon path data (the Swift twin of `pvault-ui/src/path.rs`,
arcs → cubics); `PVComponents.swift` has the buttons, cards, the switch, segmented control, tiles, toast,
countdown ring, banners. Dark only (D25); 44 pt targets.

| Board state | Code |
|---|---|
| Welcome | `OnboardingView` (live Tailscale line from the route check; recovery and sign-up kept as links) |
| Turn on AutoFill | `AutoFillSetupView`: once after any setup, and from Settings. State = `ASCredentialIdentityStore.state().isEnabled` (rechecked every 2 s), "Open Settings" = `ASSettingsHelper.openCredentialProviderAppSettings()` |
| Set up · account / key (NFC) | `EnrolView` steps 1 / 2 (step 2 = this device's fingerprint, TM-R53, then the native key prompt; fallback switch kept) |
| Set up · fingerprint | `AnsweredKeyCard`, used where the data exists: the key that answered a key **add** (native: "That's my key" / "It isn't. Remove it"; handoff: "It matches: add it" / "It doesn't match. Stop.", api §4.5) |
| Locked · Face ID | `UnlockView` (Face ID first, "Use master password"; status line + "master password due" from the quick-unlock record's `not_after`) |
| Tailscale not connected | `TailscaleView` + `Connection` (route check every 5 s, nothing sent); replaces the unlock screen; a sheet from the status line while unlocked |
| Vault list (+ recovery) | `VaultListView`, `ItemRow`, `RecoveryBanner` (countdown to `not_before`, cancel = step-up) |
| Item detail | `ItemDetailView` (tap to show, copy buttons, OTP ring, passkey rows, website match mode, rotation banner, copy toast with the clipboard's 30 s expiry) |
| Item editor | `ItemEditorView` (system C over the grouped form); "Scan one-time code QR" under the login's one-time-code field |
| Scan QR | `QRScanView` + `OtpScan.swift` (app only, not the AutoFill extension). AVFoundation `AVCaptureMetadataOutput` with `.qr` only (no video/photo output, no frames kept). Camera asked only when the scanner opens (`NSCameraUsageDescription`); denied → how to allow it in Settings + "Open Settings", restricted / no camera → explanation; every state keeps the typing path. The decoded string is a secret: never logged or announced, goes straight into the editor's one-time-code SecureField and is saved only by Save; the session stops and is emptied after one accepted code or when the screen closes, stops when the app leaves the foreground (the preview is replaced by a plain field then, so no snapshot shows it). The core decides (`totpFromUri`): accepted = exactly what the editor's save accepts (`otpauth://totp` and `otpauth://hotp`); refused with a message naming the kind, never the content: not a one-time-code QR (web link, text), authenticator export (`otpauth-migration://`), Steam Guard (`encoder=`), unreadable `otpauth://` |
| Generator | `GeneratorView` (desktop's verdict thresholds; separator choice from the core) |
| Settings, · Devices, · Security keys | `SettingsView` (the old Account tab merged in: three tabs as on the board), `DevicesView`, `SecurityKeysView` |
| AutoFill sheet, Passkey sheet, Save passkey sheet | `AutoFill/CredentialProviderViewController.swift` (`ExtensionRootView`, `RegisterPasskeyView`); the iOS-drawn sheets are the system's |
| Privacy cover | `PrivacyCover`, shown in its own window (`PrivacyCoverWindow`, level `.alert + 1`, never key) while the app is inactive / in the background or a D22 lock is finishing, so it also hides presented sheets and full-screen covers (an overlay on the root view didn't); `PrivacyCoverTests` composites the windows over the scanner, editor and detail sheets |
| Restored from backup | `RestoreView`, shown full screen when a sync is refused with `rollback` while a restore is pending (`VaultSession.restorePending`); "Stop and check on a computer" leaves a banner |
| M-iPad split view | `SplitMainView` (regular width): sidebar with type filters + counts (+ Needs rotation), list column, detail (label column layout) |
| L-Icons iOS icon | `PasswordVault/Assets.xcassets/AppIcon.appiconset`, generated by `apps/ios/scripts/make-app-icon.sh` (Swift + CoreGraphics with the app's own path reader; 1024 default / dark / tinted + every "All Sizes" size, small cut below 64 px) |

Every state is rendered once at the board's size by `Tests/DesignTests.swift` (`ScreenRenderTests`;
`TEST_RUNNER_PVAULT_SNAPSHOTS=<dir>` writes PNGs).

**Deviations (with reason).**
- Restore acknowledgement keeps the spec's typed `RESTORE` + `restore` step-up; the master password is asked
  only when this unlock was Face ID (an `mp` session is required). The board shows only an MP field
  (orchestrator, 2026-11-18). Facts shown: restored change, account / vault changes lost (`RestoreInfo`).
- The board's enrolment "Is this the key in your hand?" step isn't in enrolment: an enrolment assertion
  finishes in one FFI call and reports no answering key; the screen is used for key-add results instead
  (orchestrator).
- Sibling row: "Fill once here" (the board: "Also use here") opens the url-matching §8 confirmation that
  names both hosts; a copy-only sibling offers "Copy password".
- Scan QR: the board's "Type the setup key instead" reads **"Type the otpauth:// link instead"**: it closes the
  scanner and focuses the editor's one-time-code field. The core takes only an `otpauth://` URI, and the app
  doesn't turn a bare setup key into one (OTP logic stays in core; orchestrator, 2026-11-18). A scanned HOTP
  URI fills the field like a typed one (the editor's save accepts it); HOTP codes still aren't displayed
  (as on Linux). The board's "CAMERA" placeholder label isn't drawn over the live image.
- Tailscale screen: the 5 s local route re-check stays (orchestrator): it sends nothing and re-runs no
  action, unlike an auto-retry.
- The editor stays a grouped form (custom fields, delete-swipes, pickers) restyled with the theme, not a
  pixel copy of the board's cards.
- The lock button moved into the list's "More" menu (with Sync and Trash) and Settings → Account; the
  board has none. Rename (devices, keys) and removal (keys, attachments) moved from swipes to "…" / context
  menus; key removal is disabled at the D18 minimum of two (the server refuses it anyway).
- Status line says "Connected" when both pinned addresses route over the tunnel (the library's own check),
  "Server unreachable" after a failed request; there is no server ping.
- Generator: no "good for a master password" phrase; the desktop's verdict words instead.
- App icon: below 64 px the small cut (the board's ladder: 58 / 40 px small, 80 px and up master);
  dark / tinted are 1024 only (iOS scales them).
- Board sample data (vault.tail.example.net, counts, names) is replaced by real values; the server shown is
  `vault.example.com`.

**Not built.**
- Generator "PIN" mode: no PIN generator in the core (orchestrator).
- AutoFill sheet "Search all items": not in the extension's behaviour; filling any login on any page would
  widen what a page can get (orchestrator).
- "Key PIN · 8 tries left" on the key step: iOS's native prompt owns the PIN and retries; no data.
- "Open Tailscale": no verified URL scheme for the Tailscale app.
- Devices count "5": built from `devices()` (non-revoked); the device's model ("iPhone 16 · iOS 26") isn't in
  `DeviceInfo` (platform only).

## 18 W-Windows (Windows crates, 2026-11-18)

Only what `pvault-winsvc` / `pvault-win` draw: the notification-area icon, its menu and the
notification. The in-app screens of board 18 are the desktop session's (`pvault-desktop`).

Built:
- **Tray icon = the key mark in the Linux tray's three states** (locked: grey outline; unlocked:
  solid white; server unreachable: grey outline + red square). Same model and pixels as Linux:
  `pvault-daemon`'s `tray::model::view` and `tray::icons::render` (now compiled on Windows too),
  turned into an `HICON` (32-bpp top-down DIB + AND mask, `CreateIconIndirect`) in
  `pvault-win/src/icon.rs`. Rendered at `SM_CXSMICON` for the current DPI (`GetSystemMetricsForDpi`;
  16/20/24/32 px at 100–200 %), so the
  heavier small cut is used at ≤ 22 px as on Linux; re-rendered on `TaskbarCreated`,
  `WM_DPICHANGED` and `WM_DISPLAYCHANGE`.
- Kept in step with the session like the Linux tray: `pvault-winsvc/src/tray.rs` follows the
  daemon's `StateChanged` / `Locked` / `Unlocked` events and the server reachability. For that the
  Windows transport is now wrapped in `tray::reach::Tracked` and the daemon gets
  `set_reachability`, exactly as `pvault-daemon`'s `main.rs` does (so `SessionStatus::
  server_reachable` is filled on Windows too).
- **Menu** (native `TrackPopupMenu`, pure model in `pvault-win/src/tray.rs`): status line
  (disabled, the model's real wording: "Unlocked", "Locked · server unreachable", …), separator,
  **Open Password Vault** (default item, bold; also the left click and double click), **Lock now**
  (greyed unless the vault can lock; a greyed item can't return a command), separator, **Quit**.
  Lock is the same `daemon.lock(LockReason::User)` as before.
- Tooltip "Password Vault · <status line>" (no item names, username or secrets).
- **Settings** (after Lock now's separator, before Quit, as on the board): starts
  `pvault-desktop --open settings` next to the daemon (fixed arguments; the desktop's `--open`
  from `design-v3-desktop` 82d05ab opens on Settings or switches the running window to it; a
  desktop without `--open` ignores the argument and just opens).
- The squatted-pipe warning notification uses the key mark (locked) as its icon instead of the
  stock shield. `PVAULT_TRAY=off` still hides the icon and the notification.

- **"Start with Windows" backend** (the toggle itself is the desktop session's): IPC
  `Request::GetAutostart` (any connection) / `Request::SetAutostart { on }` (owner connection
  only) → `Reply::Autostart { supported, on }`; client helpers `IpcClient::get_autostart()` /
  `set_autostart(on)` → `AutostartState { supported, on }`. `pvault-winsvc` serves it over the
  same HKCU `Run` value as `--install` (`autostart.rs`): "on" means the value starts this
  executable; turning it on rewrites a value left by another copy. Linux and older daemons:
  `supported: false` (the helper maps an older daemon's `Unsupported` to that), Set refused with
  `Unsupported`. Hide or disable the toggle when `supported` is false.

Deviations:
- Status line says "Unlocked", not the board's "Unlocked · connected" (the model has no
  "connected" wording; "server unreachable" is added when it fails, as on Linux).
- Native Windows menu, not the board's System C colours: no coloured status dot, no Space Grotesk,
  Windows' own light/dark menu theme. Owner-drawn menus were optional; dark menus through
  undocumented uxtheme ordinals are not used.
- The notification keeps Windows' warning glyph (`NIIF_WARNING`) for its body; the key mark is the
  notification's own icon.

Not built:
- "Quick picker" and the Win+Shift+P / Win+Shift+L shortcuts: there is no picker and no global
  hotkey on Windows (Phase 9 has none).
- An `.ico` resource for the executables (Explorer / taskbar-button icon) and the window's own icon:
  packaging and `pvault-desktop`, not these crates.

Review (fresh, read-only, 2026-11-18; 09d542b, 94375ff, ac2c774): no Critical/High/Medium. Accepted
as is, both inside the same-user boundary (TM-R40), where a process can write the HKCU `Run` value or
end the daemon itself:
- DV3W-1 (Low): `SetAutostart`'s owner check runs before the registry write on a blocking thread,
  so a lock landing in between doesn't cancel that one write.
- DV3W-2 (Low): the hidden session window is top-level (it needs the end-session broadcasts), so a
  same-user process can post it messages: Open, a re-render, or Close/end-session, which lock and
  stop the daemon (and at end of session drop quick unlock). All fail safe; menu commands need a
  real click. Filtering posted end-session messages (`InSendMessageEx`) was not done: a wrong
  filter would skip the real lock at sign-out.
Proof test `dv3w_autostart_owner_changes_and_client_kinds` (pvault-daemon) is kept.

Owner checks on Windows (also: GDI object count stays flat over many lock/unlock cycles; a second Settings click focuses the one window):
- The icon at 100 %, 125 %, 150 %, 200 % scaling (crisp, small cut ≤ 22 px), on a light and a dark
  taskbar (the unlocked white key on a light taskbar is the design's choice and may be faint).
- Lock / unlock in the window: the icon and tooltip follow within a second; with Tailscale down,
  after a sync attempt, the red square and "· server unreachable" appear.
- Right click: menu order, Open bold, Lock now greyed while locked, Settings opens the window on
  Settings (also when it is already open); left click / double click open
  or focus the window; restarting explorer.exe brings the icon back in the current state;
  changing the display scale re-renders it.
- The squatted-pipe notification (P9A-2 test) shows the key mark.

## Extension (board 14)

Boards E-Popup, E-Setup, E-InPage (System C v2, design v3, 2026-11-18). Board 08 C-Popup is superseded.
Each screen agent adds its own sub-section below (popup / setup / in-page).

### Foundation

- **Sources, never copied by hand.** `extension/build.mjs` copies, on every build, into `dist/<cfg>/c2/`:
  `design/tokens.css` → `c2/tokens.css`; the six TTFs from `crates/pvault-ui/fonts/` (Space Grotesk
  400/500/700, Fira Code 400/500/600, unmodified) with `OFL-SpaceGrotesk.txt` / `OFL-FiraCode.txt` →
  `c2/fonts/`; `design/mark/key-master.svg` → `c2/mark.svg`, `key-small.svg` → `c2/mark-small.svg`.
  Fixed file lists and plain byte copies, so the prod build stays byte-identical (TM-R43); a missing
  source fails the build. Nothing comes from Google Fonts or a CDN. TTF is shipped as is (no woff2 tool
  is a dependency; about 1.2 MB in the package, loaded only by pages that use the weights).
- **`extension/static/c2/base.css`**: `@font-face` (relative URLs), base elements, and the shared `c-*`
  component classes, all from the tokens, dark only (D25). The class list is at the top of the file.
  Values the boards use that `design/tokens.css` doesn't carry are defined there in one block and
  marked: space (XS…3XL), elevation e1/e2, motion, avatar hues `id_1…id_6` and their tiles (two tiles
  not on any board are mixed at 15 % on `bg`), banner edges, the recommended-card fill, the key-hint
  chip on accent, link hover, the disabled primary. Candidates for `design/tokens.css`.
- **`extension/static/ui.css`** now imports `c2/base.css` and keeps the pre-v3 class names working on
  the C v2 tokens (old `--space-*`, `--radius*`, `--font-*` are aliases), so every screen keeps working
  until its agent moves it to the `c-*` classes.
- **Mark.** Extension pages: `.c-mark` (a CSS mask of `c2/mark.svg`, takes `currentColor`; `.c-mark.sm`
  = small cut). DOM-built SVG (outline mark for the locked state, the content script's shadow DOM):
  `markSvg()` / `MARK_MASTER_D` / `MARK_SMALL_D` in `extension/src/shared/mark.ts`; `build.mjs` fails if
  those strings drift from `design/mark/`.
- **Fonts in page-embedded UI: no font WAR.** Every in-page surface with text (inline suggestions, save
  bar, passkey bubble) is an extension page in an iframe; it loads `ui.css` / `c2/base.css` and the fonts
  from its own `chrome-extension://` origin, which needs no `web_accessible_resources` entry and gives the
  page nothing to probe. The only thing drawn straight in the content script's shadow DOM is the field
  icon, which has no text: it uses the mark via `markSvg()`. So the manifest is unchanged, and the
  existing CSP (no `style-src` directive; `require-trusted-types-for 'script'`) allows the stylesheets
  and fonts as they are.
- Check: `extension/e2e/design.test.ts` (dist copies byte-identical to the sources; popup, setup and
  save-bar pages compute `font-family` Space Grotesk / Fira Code with both faces loaded and the token
  background `#0F1115`, no failed requests).

### Setup tab

Board E-Setup → `extension/static/pages/setup.html` (header: small-cut mark, "password vault", "Set up
this browser"; centred 720 px column), `static/pages/setup.css` (layout only; components are the `c-*`
classes), `src/pages/setup-ui.ts` (eyebrow / title / lead head, banners, done list, one timer per
screen), `src/pages/setup.ts` (standalone enrolment), `src/pages/pairing.ts` (pairing). Responsive: the
choice cards stack below about 620 px; under 560 px the gutters drop to 16 px and the title and code shrink.

- **Built from the board, each state on the real flow:** Choose (two cards; "RECOMMENDED" only when the
  native host answers protocol 2 with the desktop app running, as before; a v2 host without it running
  shows both cards plain) · Pair code 1 · Pair enter code 2 · Paired · Error wrong code · Error refused ·
  Error cool-down · Error desktop app missing · Standalone account · Standalone security key ·
  Standalone done · Error browser can't run key step.
- **Countdown on code 1** = the extension's own pairing timer, `PAIR_DECISION_MS` (3 min,
  `src/shared/nm-protocol.ts`) used by `PairingAttempt` in `src/background/native-session.ts`. The page
  counts it from the moment it sends `pair.begin`, which is before the worker starts the timer, so it never
  shows more time than the worker allows. It is not the desktop app's prompt timer.
- **Code 2**: typed, never only compared on screen; the hint counts the characters the code check will
  read ("4 of 6 characters", spaces and hyphens ignored); look-alikes (O/0, I/L/1) are forgiven by the
  existing `normaliseCode` in the worker. The amber warning is crypto §8.5 step 5's sentence word for word ("Type the code
  shown in the Password Vault window. If no window appeared, stop: something else is answering.", review
  DV3-3) and stays on screen, also after a wrong code.
- **Lead decisions applied:** (1) one wrong code 2 abandons the pairing: "Doesn't match. Pairing stopped;
  start again.", the typed code stays read-only so the slip is visible, the Pair button is gone;
  (2) no Alt+Shift+L line in the done list; (3) "desktop app missing" is the plain `no_desktop_app` text,
  no install command or URL.
- **Cool-down**: the existing text (`pairCooldownText`, whole minutes) plus a disabled "Try again in
  M:SS" counting down `retry_after_s` (+1 s margin); it turns into "Start pairing again" when it reaches 0 (before: the
  button came back after the whole minutes rounded up).
- **Security key step**: the board's dashed "drawn by the browser" box is only a dashed hint line
  ("Waiting for your browser's security key dialog…") while `navigator.credentials.get` runs, never a
  drawn dialog. The device fingerprint stays on this step (it is what other devices list).
- **States the board doesn't draw, kept and restyled:** re-enrol ("Set up this browser again", P4B-1),
  desktop app too old (attention banner over the account form), desktop app not running and every other
  pairing refusal (same error screen: danger tone for denied / unverified / mismatch / bad reveal,
  attention for the rest), "daemon key changed" warning with Cancel (primary) / "Use the new desktop app",
  pairing again after "not recognised" and switching from standalone (no "Choose another way": there is
  no first-run choice to return to), already paired, already set up, cancel on code 1 and code 2.
- **`#pair` on first run**: the popup's "Use the desktop app on this computer" card opens
  `pages/setup.html#pair`; when the browser isn't set up and the desktop app answers (protocol 2, running
  or not), the tab starts the pairing at once instead of showing the choice again, with the first-run
  choice as its way back (Cancel / "Choose another way"). A host that is missing or too old still gets the
  standalone form, as before.
- **Deviations:** the pairing error screens use the board's "Pairing didn't finish" with the lead cut to
  "Nothing was changed on this browser." (pairing never touches the server, and after a sent
  `pair_confirm` the desktop app may already have stored the pairing, D65D-2); the SecurityError screen says "Setup didn't finish" / "Nothing
  was set up on this browser." (the board reuses the pairing title there). Refusal texts are the existing
  `errorText` strings, not the board's sample copy. Code 1 keeps the existing "Only continue if the
  Password Vault window asked you for this code." instead of the board's "No window opened? … It isn't
  installed" link (a shown code means the desktop app answered). The standalone done line reads
  "Enrolled as “<name>” · listed with your devices on your other devices". "Close this tab" calls
  `window.close()` (the extension opened the tab).
- **Not built:** the desktop host name in "Paired with Password Vault on <host>" (the extension doesn't
  know it; the line says "on this computer · <label>"); the Alt+Shift+L shortcut (decision 2); the board's
  "2 tries left" (decision 1); the install command / download URL (decision 3).
- Check: `extension/e2e/setup.test.ts` (one test per state: eyebrow, title, role texts, the timer format,
  RECOMMENDED only on v2, no Alt+Shift+L, no install text) and the security assertions in
  `e2e/paired.test.ts`. Screenshots at 1280 × 800 and 390 × 844 go to `$PVAULT_E2E_SHOTS` (default
  `$PVAULT_TARGET_ROOT/p4-cache/dv3-shots/setup/` on the server), outside the repo.

### In-page (board E-InPage)

Restyle only: every gate stays as it was (one-time token + `runtime.Port`, `textContent` only,
IntersectionObserver v2 visibility and arming on trusted input, 500 ms inline/save bar, 600 ms passkey
bubble, re-arm on any change of place or size, closes on lock, no vault facts in the page before a click).
"Always our surface": raised `#1C2029`, `border_strong`, `r_md`, the e1 shadow, Space Grotesk / Fira Code
from the extension's own origin, the same on light and dark sites.

**Built from the board**
- **Field icon** (`content/fill-inline.ts`): 26 px raised square, `border_strong`, the key mark
  (`markSvg()`, small cut, 15 px) in `text`; no text, no state classes, so it is identical whatever the
  lock or match state (P4A-3; the e2e test compares the pixels; amended owner 2026-11-19, D68 F2: a
  correction may make the icon differ locked vs unlocked on that field; accepted, form-fill.md §10). Drawn in the closed shadow root, where
  the extension's CSS can't be loaded: the few token values it needs are in
  `content/in-page-style.ts`, unit-tested against `design/tokens.css` and `c2/base.css`
  (`test/unit/inpage-style.test.ts`).
- **Suggestion dropdown** (`inline/index.ts`, `static/inline.css`, iframe 340 × 212, fixed; narrower
  only in a narrow window, see "Narrow windows" below): header = mark
  + the frame host in mono; rows = avatar tile (first letter, hue `id_1…id_6` from the title), title, mono
  username; hover = `selection`. Plain matches only (decision 7).
- **One-time code** (decision 12): the row reads "Fill code · <title>", never the digits. **Countdown
  ring** (lead-approved addition): a 20 px ring at the row's end, no digits and no text (`aria-hidden`).
  The worker adds `period` / `remaining_s` (numbers only) to the OTP offer in `inline.context`
  (`background/fill.ts`) from TOTP results it already got for that item in this unlock (a code filled
  in a page, or the popup's quick view via `vault.totp`); only those two numbers are kept, and the cache
  is dropped on lock. No code is fetched just to draw the ring, so the first offer for an item in a
  session has no ring. The iframe counts down and wraps locally once a second (`shared/totp-ring.ts`;
  TOTP periods are epoch-aligned, as in the core's `otp::totp_seconds_remaining`), so no further request
  is made; the code itself is fetched only by the user's click, as before.
- **"Save login?"** (`notify/index.ts`, `static/notify.css`): a 340 × 172 bubble at the top right (was a
  full-width 64 px bar; narrower only in a narrow window, below), fixed size (`NOTIFY_W/H` in `notify/protocol.ts`, set before the bar knows what
  it shows). Site / User in mono, Password as a fixed mask (the bar never has the password or its length),
  Save / Not now.
- **"Update password?"**: "<user> · <host> · the old one stays in history", Update / Not now. A sensitive
  item (D24) keeps its "update it from the toolbar button" text with Not now only (P4A-2).
- **"Sign in with a passkey?" / "Save a passkey?"** (`passkey/bubble.ts`, `static/passkey-bubble.css`,
  340 × 280, was 360 × 236; still refused below that size + margins, `bubble-fit.ts`): title with the
  mark, then the RP ID in mono **on a line of its own, never clamped or cut** (a long one wraps; review
  DV3-1), then for "Save a passkey?" the page-chosen user name · the login it joins (clamped to two
  lines, always after the RP ID), "Asked by <origin> (inside <top>)" kept, the account list, one primary button
  ("Verify" / "Verify and save" standalone; "Verify" / "Save passkey" paired), then the caption. Paired
  sign-in caption = decision 13 verbatim; standalone = the board's "This browser is set up on its own, so
  a Password Vault window opens for your master password. It's never asked inside this page."
- **Passkey window** (`pages/passkey.ts`, `static/pages/passkey.css`): C v2 classes (title with mark,
  mono RP ID, `c-input secret` for the MP, full-width primary); same controls and arming. The RP ID
  already has its own unclamped line ("For <rp>") before the account line, so DV3-1 needed no change here.
- **Narrow windows** (review DV3-4): the suggestion iframe and the save bubble are never wider than the
  viewport less 12 px on each side, measured without a classic scrollbar
  (`document.documentElement.clientWidth`, not `100vw`); their height stays fixed. Where even that is
  below 240 px wide (a viewport under 264 px), or the viewport is shorter than the surface, **the
  surface isn't shown** (fail closed): the field icon then opens nothing and the save bubble doesn't
  appear; the toolbar popup still lists the matches and keeps the pending save. A window resized while
  the iframe is open closes it (as any move does, P4A-1); the save bubble follows the new width (or
  hides) and its visibility clock starts again. Checked at 360 px and 250 px in `inpage-design.test.ts`.
- **On screen, at its own size** (owner 2026-12-11, internal development note): the save bubble and the
  passkey bubble sit 12 px inside the top right of the part of the page that is on screen (the visual
  viewport, so a pinch-zoomed page doesn't push them past the window's edge), placed with `left`/`top`
  from `in-page-style.ts` `visibleView` / `cornerBox`, and their host undoes a page's own
  `html { zoom }`. They follow pinch and zoom changes (a move: the clock starts again).
  `e2e/fit.test.ts`.
- **Cross-origin frame** (decision 11): nothing in the page; the same icon, and the dropdown says there is
  nothing to fill (the popup's copy-only banner covers it).

**Deviations**
- Cancel and "Use another device" stay in the passkey bubble (as quiet buttons under the caption): the
  board shows only the primary button, but dropping them would change what the bubble can do.
- Paired "Save passkey?" keeps "Save passkey" and the caption "Confirm in the desktop app (PIN or master
  password)." (the board shows only the standalone save; decision 13 is about sign-in).
- No "Enter" key hint and no pre-selected row in the dropdown: the iframe has no arrow-key selection, so
  a hint would promise a key that doesn't exist.
- The update bubble's title has no item title ("Update password for Forge?" on the board): the bar's
  pending-save view carries no title.

**Not built**
- "Never here" (decision 8), "Save as new" (decision 9), the sensitive row and the "1 login for … Review"
  row in the dropdown (decision 7), the cross-origin "Copy only" badge and text (decision 11).
- **In-page sign-up generator** (decision 10): **not built** (project lead, 2026-11-18). It would be a
  new page-embedded surface that generates and shows a fresh secret, which DC-7 doesn't cover (DC-7
  covers our iframe offering and filling vault matches). The popup's generator with "Fill new password"
  covers the need.
- Rotation helper (Phase 6 owner).

- Page-chosen text that can be long (the username in the update/sensitive bubble, the passkey bubble's
  user name · login line) is clamped to two lines, so the buttons always stay inside the fixed box. The
  passkey bubble's RP ID is not page-chosen text and is never clamped (DV3-1).

**Checks**: `extension/e2e/inpage-design.test.ts` (icon pixel-identical matching / not matching /
locked on light and dark sites; dropdown on both; OTP row text and no digits; the OTP ring counting down
with the code in neither the iframe nor the page; the 360 px and 250 px windows; Save and Update
bubbles' text and exact button sets; cross-origin frame says nothing), unit `test/unit/dv3-fixes.test.ts`
(ring maths, width cap) and the ring's context keys in `test/unit/fill.test.ts`, plus the DV3-1 layout
test in `passkey.test.ts` (a 64-character spoofing user name leaves the RP ID fully inside the bubble), title / button / caption assertions in
`passkey.test.ts` (standalone) and `paired.test.ts` (decision 13). Screenshots: `PVAULT_SHOTS=<dir>`
(not in the repo).

### Popup

Board E-Popup (380 × 600), every Tweaks state that maps to real behaviour. Code: `extension/src/popup/`
(`index.ts` shell + screens, `matches.ts` home rows, `item.ts` quick view, `generator.ts`, `save.ts`,
`paired.ts`, `copy-status.ts`, `status.ts` chip, `ui.ts` building blocks), `extension/static/popup.css`
(layout only, on `c2/base.css`; the popup no longer loads `ui.css`).

**Built from the board**
- Header: key mark (solid when unlocked, outline otherwise), "THIS TAB" + the active tab's host in mono
  ("No web page" for others), status chip as shape + colour + word (`Connected` circle, `Locked` / `Not
  set up` circle, `No session` triangle, `Unreachable` square), Lock icon button when unlocked. Footer
  only when unlocked, as on the board.
- Not set up: "Set up this browser" with two cards. "Use the desktop app on this computer"
  (RECOMMENDED) appears only when the desktop app answers native messaging (D65 first run, the same
  rule the setup tab uses); "Set up on its own" always. Both open the setup tab.
- Paired · locked: "Locked", the D65 reason text, "Unlock in Password Vault" + Enter (focused, so Enter
  works), "Opens the desktop prompt. Nothing is typed here.", status line, Unpair.
- Paired · unlocked: "Matches · n" per frame, the selected row carries Fill + Enter (↑/↓ move, mouse
  hover selects, Enter on the row fills, → or a click opens the quick view), the dashed sibling row "1
  login for <host> · Review" opening the existing sibling list (Fill once… behind its sheet), search
  with the "/" hint ("/" focuses it), results below with the same row pattern.
- Item quick view: Back, avatar, title, host; "Fill this page" + Enter; Username / Password (masked) /
  One-time code rows with Alt+U / Alt+P / Alt+T (decision 4). The code refreshes when its period
  wraps; a failed refresh (vault locked meanwhile, desktop app gone, any error) replaces the code at once
  with "Code unavailable" and stops the loop: one retry a second later, then nothing until the popup is
  opened again (review DV3-2, `popup/code-refresh.ts`); status bar (role=status) "Password copied
  · clears in N s" with the emptying ring and "Clear now" (new `clipboard.clear` page request → the
  offscreen document's existing `clipboardClear`, the P4A-5 no-network path).
- Generator: Random / Passphrase segmented control (aria-pressed), the coloured secret well, Length or
  Words with the binding's `entropyBits` ("≈ N bits"), slider, Again / Copy / Fill new password (the
  existing `generate.*`, `generated.copy`, `generated.fill` paths). Opened by the footer or Alt+G.
- Standalone · locked: "Locked", "This browser, set up on its own", the MP field (extension page, DC-7
  allows it), Unlock + Enter.
- Re-enrol required, Desktop app not reachable, Server unreachable: the board's problem layout (shape +
  title, text, bullets, one button). Server unreachable names the build's API host
  (`BUILD.apiBase`); desktop not reachable says "Start Password Vault, or on Linux run: systemctl
  --user start pvault-daemon.service" (decision 14) and its "Try again" is the existing
  unlock-in-the-desktop-app retry.
- Cross-origin frame · copy only: banner "Login form is in a frame from <host>" with "Allow filling in
  <host>…" → the existing D49 sheet (for the selected copy-only match of that frame); the selected
  copy-only row's action is "Copy password".
- Footer "Open desktop app" (decision 6, paired only): page request `desktop.open` (popup only in
  `senders.ts`) → `PairedMode.openApp()` → `NativeSession.openApp()` → native v2 `{"type":"open_app",
  "id":N}`. `ok` → "Password Vault is opening on this computer."; `busy` is ignored (the first request
  is already opening it); `unsupported` → "Open Password Vault yourself."; others → the usual error text.
- Keys: Esc closes the open sheet, then goes back from the quick view or generator.

**Kept, restyled with the same components (not drawn on the board)**: D24 MP re-prompt sheet for
sensitive items (paired: "Confirm in the desktop app…"), TM-R25 manual-fill warning sheet, pending save
+ vault picker + sensitive-update MP, not-recognised pairing (Pair again / Forget), the D65B-3 latch
text, the IP-mismatch alert (danger banner + Dismiss), pairing cool-down texts, the D65 paired status
line, "Lock follows the Linux session", Switch to the desktop app, Unpair.

**Deviations**
- Standalone locked shows "This browser, set up on its own" without the username: the locked StateView
  carries no username (adding one would change a shared wire shape).
- Re-enrol text says what our `reenrol_required` means ("device key is from an older version or was
  removed") instead of the board's "revoked or replaced". Bullets: "Your items are safe on the server.",
  "Set it up again, or pair it with the desktop app."
- Desktop not reachable drops the board's "Get it from your server's download page" bullet (decision
  3: no install pointers; the server has no download page).
- Server unreachable: second bullet "Is the server running?" (no "at home").
- Generator has a Back button and its copy status bar (not drawn); the one-time code value is shown only
  for non-sensitive items (D24: a sensitive item's code needs the MP or the desktop prompt first), masked
  otherwise. Avatar hue is derived from the item id (display only).
- Several siblings with different stored hosts read "N logins for other subdomains".

**Not built**: "Recent" list (no last-used data in the vault); generator PIN mode (decision 5);
Alt+Shift+L (decision 2); the item count in the search placeholder (no count without a search).

**Checks**: `e2e/popup-v3.test.ts` (not set up, home + Enter fill + "/", siblings, quick view with
Alt+U/P/T + Clear now + Esc, generator + Alt+G, standalone locked, server unreachable via the e2e
proxy's new `setApiDown`), `e2e/paired.test.ts` (first-run recommended card, paired home + `open_app`
ok/unsupported/busy against the fake daemon, paired locked, desktop not reachable), `fill.test.ts`
(cross-origin banner), `vault.test.ts` (re-enrol); unit `test/unit/popup-v3.test.ts`, plus `open_app`
in `native-session.test.ts`, the allowlist in `senders.test.ts`, the parsers in `messages.test.ts`.
Screenshots (outside the repo, with `PVAULT_SHOTS_DIR`): `p4-cache/dv3-shots/popup/`.

## Board 19 R-Rotation (Phase 6, logic built 2026-11-18; screens handed to the desktop and extension sessions)

Handoff: `docs/PHASE6-UI-HANDOFF.md`; interfaces `docs/PHASE6-IPC.md`.

- **Deviation (owner answer Q4, 2026-11-18):** the board's desktop step 3 "Fill" button and step 4
  "Submit on the site" are not built as drawn. Fill + submit is one atomic click in the extension's side
  panel (rotation-agent M1, DC-7); the desktop shows step 3 as a status line pointing there, and never
  triggers a fill.
- **Merged card (owner answer Q5):** "Leaked" = imported (plain file) + breached (HIBP), kept separate in
  core and IPC and shown as a split inside the list.
- Thresholds from the owner (Q1–Q3): weak < 60 bits, old ≥ 3 years, missing 2FA = the site is in the
  vendored 2fa.directory list (TOTP or security key) and the item has no code or passkey.
- Not on the board but in the spec (handoff lists them): unconfirmed banner, sub-task checklist, D37
  reminder, waiting / needs-you sections, triage, learned-URL warning, discovery summary.
- Typing a password by hand (§2.5, owner Q8): desktop window or extension side panel only, never in
  the page; breach hit refused; no floor, strength + weak warning shown.
- Not built: HTML `pattern`, the "stored card" tie-breaker.
- Extension rotation side panel and standalone Up next: no board, follows 19. (Lead decisions Q1/Q2,
  2026-11-18; `extension/src/sidepanel/`: the card with title, `username · host`, the category badge
  and the four steps, the current one highlighted; Up next rows "#n", title, host · first why, Start.)

## Phase 6 UI: rotation queue and vault health (board 19 R-Rotation, 2026-11-18)

Built on `phase6-ui-desktop` from the Phase 6 handoff (`docs/PHASE6-UI-HANDOFF.md`, desktop section)
over the existing owner-only IPC (`docs/PHASE6-IPC.md`). Sidebar: a **HEALTH** group with **Rotation
queue** (count = ready + waiting + needs you without "Never ask again", asked for on unlock and on every
change (D123); until the first answer the old "needs rotation" count) and **Vault health** ("5 lists"). `View::NeedsRotation` in the items list is
no longer in the sidebar.

| Board state | Status |
|---|---|
| Queue · open the page | Built: step 1 subtitle = first plan URL, **Open** (Enter) → `RotationOpen`; no paired browser connected → "No paired browser is connected. Open your browser, or copy the link." + Copy link (URL only). |
| Queue · extension filled | Partly (owner answer Q4): step 3 is a status line, "Fill it in your browser" with one sentence of what to do (D123); no Fill button. The desktop never fills. |
| Queue · confirm outcome | Built: Rotated R / Skip S (day, week, month, never) / Account closed C (closed, abandoned + §3.1 note) / Site broken B / "The site refused it", and the "both passwords are kept" line. D24 items: the daemon's own MP prompt. |
| Queue · 20 done today | Built; the sentence comes only from the data (see below). |
| Health · overview | Built: header with the check state, five cards (Leaked = leaked or breached, each item once, owner Q5 and D123), "Fix in this order" + **Start with leaked** (Enter), plus the rotation progress and discovery summary from a read-only `RotationQueue` (spec §3.2, coordinator 2026-11-18). |
| Health · reused | Built: one card per reuse group, **Rotate these {n}**, the "compared on this computer only" note. |

Also built (handoff, not on the board): Generate with its errors (network → retry, nothing saved;
policy codes → two presets via `SetGeneratorPolicy`, then regenerate; conflict → refresh; page rules
ignored / invalid override notes); **Type a password instead** (masked field, strength estimate, weak
warning, a breach hit refused with no override); sub-task checklist; D37 reminder after Rotated on a
pinned item; hint when an item with the same password was rotated; Up next; unconfirmed banners ("The new password was never
submitted" for Abandon); Waiting / Never ask again / Needs you; **Open item** on
every row; "Change several at once" (multi-select ≤ 500 → `RotationBulk`, per-item
pin, category override, learned URL with the `other_host` warning); daily goal editor (from the
ring, 1–500); empty state; discovery footer. Health: leaked / weak / old / missing-2FA / reused lists
with "Add to rotation queue" per row and per list (`HealthAddToQueue`), abandoned items last and
dimmed, `in_queue` tagged, `breach_unchecked` noted; "Check now" only when the check failed (as the
spec offers, coordinator 2026-11-18).

**Choices made, owner to confirm:**
- "Done for today" goes to Items.
- Preset labels: "Letters and digits only" (A-Z, a-z, 0-9 required) and "At most 16 characters"
  (max length 16, core's default sets).
- Health's old and missing-2FA lists add with `manual`.
- Category labels are core's (`Category::label`, e.g. "email"), not the board's "email account".
- The 20-done sentence claims "The accounts you put first, mail, sign-in providers and banking are rotated"
  only when no tier ≤ 2 entry is left; the board's "both identity providers" has no data behind it.
- The discovery footer follows the handoff text (remembered, public list, the site, by hand, usual time);
  the heuristics count is left out.
- **Board deviation (review L2, core's rules):** once the new password was submitted (step 4,
  `submitted`/`verifying`), core refuses Skip, Account closed, Site broken and Abandon
  (`unresolved_candidate`), so step 4 offers only **Rotated** (R) and **The site refused it**, with a
  caption (for an unconfirmed item: New one works / Old one still works). Skip (S) and Account
  closed (C) show before the submit wherever core accepts them, Site broken (B) while an attempt is in
  progress; the "never submitted" Abandon only when core would accept it. Any Skip / Account closed
  on an item with a saved candidate says "The new password was never submitted".
- A typed password is kept after a network error, a note or a cancelled re-auth (so Retry works) and
  dropped on success, Esc, a breach refusal, a card change and leaving the screen; it belongs to the
  item it was typed for (a reload that changes the card drops it).
- Health: "not checked yet" when there's no check; list titles "Weak passwords · N items" etc.; the
  `breach_unchecked` note "{n} items not checked against breach lists. Sensitive items are always
  left out of the check."; empty lists "No items in this list."; a zero card is drawn quiet; whole
  list and group adds skip queued and abandoned items (abandoned ones can be added per row); "Rotate
  these {n}" stays on the screen; rows without a revision get no add button.

**Not built / iced can't:** menus are drawn inline, not as anchored overlays; no keyboard focus ring
on buttons (existing deviation; the screens draw their own focus); the board's CSS grid is a
five-column row with a minimum card height. Windows: local midnight falls back to UTC (no TZif file);
it needs the system offset from `pvault-win`.
- Extension "New (unconfirmed)" row (popup and in-page dropdown): **fill-only, never copied** (lead
  decision 4, 2026-11-18, review P6E-6; rotation-agent M4). Its quick view has no password copy row and
  says "The new (unconfirmed) password is only filled, never copied."; in a copy-only (D49) frame only
  the Current row is offered, so the candidate is never offered for copying there either.

## Theming (desktop: Linux and Windows window, picker, tray panel, prompt overlay), 2026-11-18

The account theme (data-model §2.9 `vault_settings.theme`, `pvault_core::theme::Theme`) switches
**colour tokens only**: layout, wording and icons are the same in both themes.

- **Boards used:** `C-Tokens` / `T-C-Tokens` (values: `design/themes.json`; `pvault-ui`'s
  `color::Palette::{GRAPHITE, SIGNAL}`, checked equal to the JSON by a test), and each `X` against its
  `T-X` board for where Signal's rules apply: `T-L-Items`, `T-L-ItemTypes`, `T-R-Rotation` (busy
  screens: cream `selection_busy`), `T-L-Settings`, `T-L-Components`, `T-L-TrayPeek`, `T-L-Keyring`,
  `T-L-Prompts`, `T-L-Prompts2`, `T-C-Picker`, `T-W-Windows` (orange `selection`, dark text on it).
- **One switch:** `pvault_ui::color::set_theme` (process-wide); screens call the token functions
  (`color::text()`, …), never hex. Graphite resolves to exactly the old constants (the split tokens
  `selection_busy`, `on_selection_muted`, `on_highlight` equal the ones they split from; the
  `on_selection_or` guard and `accent_text` are identities on graphite; tests check both).
- **Signal rules applied:** text and icons on a selection fill use `on_selection` /
  `on_selection_muted` / `selection_icon`, and meaning colours on it fall back to `on_selection`
  when under 4.5:1 (`color::on_selection_or`); busy screens (items, rotation queue, health; set per
  frame with `color::set_busy`, dialogs over them are not busy) select in `selection_busy`; the
  picker's search text is `on_highlight`; the one caption that used the accent as text ("Updated:
  more requests joined") uses `accent_text` (Signal's accent is non-text, `T-C-Tokens`).
- **Where the theme comes from:** the daemon's `SessionStatus.theme` (the vault's while unlocked,
  else its cache file `theme` in the data dir), parsed with `Theme::parse`. The window follows
  every status / `StateChanged`; the picker reads it at start, the tray panel and the prompt overlay
  follow `StateChanged` (prompts follow the theme too).
- **Settings → Appearance → Theme** (Graphite / Signal segmented control): a section of its own at
  the end, because `L-Settings` has no slot for it. A choice re-themes the window at once and sends
  `SetTheme`; if it isn't saved (offline, D3) the window goes back and says "Couldn't save the
  theme". On Windows the same daemon code serves it, so the row works there too.
- **Contrast:** every text token clears 4.5:1 on the surfaces it sits on in both themes
  (`pvault-ui` tokens tests); the prompt anatomy (dialog, working state, footer, every button state,
  banners, touch panel, secret fields) is resolved with both token sets in `style`'s tests, and every
  prompt view (desktop `prompt.rs`, the picker's overlay: unlock, keyring approval, pairing, touch,
  master password, D66 verification) is built under both.

- **Signal on a selection fill:** destructive and attention colours (a "Delete" menu item, the
  "Needs rotation" count, meaning-tone tags and ghost buttons in a focused health row) become
  `on_selection` while hovered or selected; the wording and the glyph shapes stay, so the meaning
  still reads. Graphite keeps its colours there.
- **Links inside a banner or notice** (`ui::banner_link`, `style::link_on`: the health banner's
  "Dismiss", the tray panel's "Try again"): `accent_hover` where it clears 4.5:1 on the fill, else
  `link_hover` (Signal: `accent_hover` is 4.4:1 on its attention / danger / safe fills). Choice,
  owner to confirm. `danger` text on `safe_bg` (4.48 in Signal) is not a pairing any screen draws.
- **`stage`** is only the backdrop around the picker's and the tray panel's rounded corners (the
  overlay's own surface), not a page colour; Signal's orange `stage` shows only there.
- **The paired extension's `set_theme`** (NM) has no rate limit of its own: every flip is a server
  commit (vault_settings), like a change in the window.
- **The daemon side:** the cache file is read at most 32 bytes, never through a symlink and only
  from a regular file (`pvault_daemon::theme_cache`); it is deleted, and the theme reset to
  graphite, when this device signs out. Reading the vault's theme and replacing the daemon's is
  serialized, so an older read can't overwrite a newer `SetTheme`.

Not built: a pixel snapshot of the prompts (iced 0.14 has no headless renderer in this workspace;
the tests resolve the styles and build the views instead); the tray icon itself (not drawn from tokens).

## Item icons (desktop: Linux and Windows window, picker, tray panel), 2026-11-19

A login's stored website icon (data-model §2.4 `icon`, §17) and, on Linux, a keyring item's local
app icon, shown **only in lists and the item view header**; everything else keeps the letter avatar.

- **Where it shows:** the window's item list (`list_row_with_icon`, 24 px) and the item view header
  (detail, its loading state and the password-history page, 40 px); the picker's result rows
  (26 px); the tray panel's code rows and recent / search rows (20 px) and its peek header (28 px).
  The title and the mono `username · host` line stay next to it everywhere.
- **Where it never shows (letter kept):** the prompt overlay and the window's prompt modal
  (approvals, keyring requests, D24 re-auth, verify-user, pairing), unlock / PIN / confirm views,
  the fill confirmation, rotation (board 19 rows and the rotation ring), the health list, the import
  preview, the editor header, the passkey sheets. `pvault_ui::item_icon::item_tile` is the only
  builder that draws an icon and its docs say so.
- **Tile:** same size and corner radius as the letter tile, on `raised`; the icon fills a 32 px
  square in the 40 px header tile and the tile less a 2 px margin in list tiles (`inner_px`).
  **Drawn at its size in physical pixels** (icons-sharp, 2026-11-19, after the owner found the 32 px
  icons pixelated on the desktop's 4K HiDPI screens): each app keeps `pvault_ui::item_icon::set_scale_factor`
  current from its window (desktop: `window::latest` at boot, `Opened` / `Resized` / `Focused` →
  `window::scale_factor`, `Rescaled`; picker and tray panel, layer-shell windows: `window::latest`
  at boot, `Opened` / `Resized` → `window::scale_factor`, which iced_layershell answers with the
  compositor's fractional scale and a scale change arrives as a resize). The tile asks its
  `IconImage` for `n = round(inner × scale)` pixels, made by the core's `icon::resample` (area filter
  down, bilinear up, never nearest neighbour) and cached per size (2 sizes per icon: list tile and header; at most 64 MiB of scaled copies per process, oldest made dropped first), and draws each
  pixel as a `1 / scale` logical rectangle (horizontal runs of one colour merged, and merged down identical rows) on a cached iced
  `canvas`, the first pixel snapped to the physical pixel grid from the canvas bounds (the cache is keyed on icon, size, scale and sub-pixel phase only; scrolling never invalidates it). A 64 px
  stored icon in the 40 px header at 2× is drawn 1:1. iced's `image` widget was not used: its
  `image-without-codecs` feature still pulls the `image` crate and `kamadak-exif` (BSD-2-Clause, not
  in the `cargo deny` licence list), and clients never parse a PNG (the daemon sends pixels the core
  decoded).
- **Data path:** `ItemSummary.icon` carries a key (hex SHA-256 of the stored icon, or `app:…` for a
  keyring item that names an app); the window, picker and panel ask `Request::ItemIcons` (batches of
  40, each icon with its `width` / `height`, allowed for the tray panel too) and keep the pixels in RAM under (item, key)
  (`pvault_ui::item_icon::IconStore`, 2,000 at most); a changed or removed key is never drawn. The
  daemon keeps decoded pixels in RAM in the unlocked vault (`backend::icons`, 2,000 at most, by item
  id and icon hash) and app lookups per app (misses too). **Nothing is written to disk**; all of it
  goes at lock and sign-out (the window's items screen and the panel drop theirs at lock, the picker
  exits).
- **Linux app icons** (`pvault-daemon/src/app_icons.rs`, not built on Windows): `application`,
  `xdg:schema` prefixes and the `"<App> Safe Storage"` / `"<App> Keys"` labels → `.desktop` entries
  (desktop id, `StartupWMClass`, `Name`, `Exec` basename; then a `Name` ending in the name as a word)
  → `Icon=` → the GTK icon theme, then `hicolor`, the largest PNG first (256, 128, 96, 64, 48,
  32 px, then `scalable/apps/*.png`), then `pixmaps`. PNG only (an
  SVG-only app keeps its letter), every file bounded (icons ≤ 256 KiB, `.desktop` files read up to
  64 KiB; a scan looks at ≤ 20,000 directory entries, ≤ 64 subdirectories, ≤ 4,000 `.desktop`
  files), files opened non-blocking and read only if the handle is a regular file (a FIFO can't
  hang it), bytes through the core's bounded local decoder `icon::decode_local_png` (≤ 256×256,
  decoder memory ≤ 1 MiB, no APNG; never the stored-icon normaliser), kept in RAM at their own size
  up to 128 px (larger ones area-downscaled). The index is built once per
  unlock (kept even if empty or cut short) and only one lookup runs at a time: requests meanwhile
  get no app icons rather than another blocking thread.
- **Editor:** a login with a stored icon gets a "Website icon" card ("Saved from the site when you
  filled or saved this login in the browser.") with **Remove icon**, which sends `RemoveItemIcon` at
  once (its own edit, not the form's Save); afterwards "Removed. Lists show the letter again until the
  browser saves a new one." No upload.

## Theming (extension, web), 2026-11-18

Two account themes (data-model §2.9, `design/themes.json`): graphite (system C v2, default) and Signal
(boards `T-*`). Token swap only: same layout, wording and icons.

- **Tokens**: `web/shared/gen-themes-css.mjs` writes `web/shared/themes.css` and
  `extension/static/c2/themes.css` from themes.json (graphite on `:root`, signal on
  `:root[data-theme="signal"]`), imported after tokens.css; unit tests in the extension, viewer and
  ceremony fail if either is stale. Graphite values equal the old tokens, so graphite looks as before.
- **Selection rule** (diffing C vs T boards): busy screens (popup rows, copied row, generator mode,
  viewer list) use `selection_busy` (cream in Signal), in-page and components use `selection`
  (orange); text on it is `on_selection`, subtitles `on_selection_muted`, icons/masked values
  `selection_icon`. Three aliases in `c2/base.css` keep graphite pixel-identical: `--sel-focus` (focus rings over a selection fill: graphite `accent`, Signal `on_selection`, ≥ 3:1 on orange and cream), `--sel-text` (graphite
  `text`, Signal `on_selection`) and `--sel-safe` (graphite `safe`, Signal `on_selection`, the "copied"
  label on cream). Remaining hard-coded colours (banner edges, `#FFFFFF` on selection, web SVG icon
  fills) became tokens; only the avatar tiles stay fixed (themes.json "shared").
- **Extension**: `theme.js` on every page applies the cached `pv_theme` (a classic script in `<head>` with a synchronous `localStorage` copy, so no graphite flash); the worker refreshes it from
  the vault (standalone `VaultSession.theme()`, paired NM `status.theme`) and passes it to content
  scripts (field icon, iframe frames). Settings → Theme (Graphite / Signal) sits in the popup's home
  meta block: no board has a slot for it. Details: `extension/README.md` "Theme".
- **Viewer**: follows `WebSession.theme()`, caches it in its IndexedDB (`theme`) for the sign-in page;
  no picker, a line under the list says "Theme: Signal. Change it in the desktop or phone app." A theme change from a sync only sets the attribute and that line (no re-render, so an open re-auth field stays).
- **/ceremony**: reads that cached key read-only (exactly "signal" → Signal, "kreatura" → Kreatura, else graphite), never from
  the URL; CSP unchanged (only an attribute is set).
- **Contrast**: tests check text tokens ≥ 4.5:1 on their surfaces in both themes, every rule that sets a
  token text on a token background, and (e2e `extension/e2e/theme.test.ts`) the computed colours of the
  unlock form, the save bar and the inline suggestions in both themes. Exempt: disabled controls and
  the `.c-kbd` key-hint chip, which is 4.49:1 in Signal (`text_muted` on `border`, the board's own value).
- **Not built**: the passkey bubble's frame border (drawn by the passkey content script, owned by the
  passkey session) stays graphite; the Signal lilac avatar letter on the boards (`#ECE8FF`) isn't in
  themes.json, so tiles keep `#C4B5FF`.

## Theming (iOS, Android), 2026-11-18

The account theme (data-model §2.9 `vault_settings.theme`, FFI `ThemeId`) switches **colour tokens
only**: layout, wording and icons are the same in both themes. Boards: `M-iPhone` / `M-iPad` /
`M-Android` against `T-M-iPhone` / `T-M-iPad` / `T-M-Android`, values from `design/themes.json`.

- **One switch per app.** iOS: `PVPalette.{graphite, signal}` + `PVThemeState.shared` (`@Observable`);
  every `PV.*` colour is computed from it, so a SwiftUI body that reads one re-renders on a change,
  and `PVAppearance.refresh()` re-applies the UIKit tab/navigation bar appearance to bars already on
  screen. Android: `ThemePalette.{Graphite, Signal}` + `AppTheme` (Compose state); `Tokens`,
  `BoardTokens` and the Material scheme read it. Screens still use token names, never hex. Graphite
  resolves to exactly the old values (tests).
- **Signal rules from the boards:** selection fills are orange with `on_selection` text and
  `selection_icon` icons (iPhone generator segment and AutoFill sheet, Android list chips, generator
  segment, bottom-bar indicator); the iPad sidebar and list column are busy screens and select in
  `selection_busy` (cream); meaning colours drawn on a selection fall back to `on_selection` under
  4.5:1 (`PV.onSelectionOr`, `ThemePalette.onSelectionOr`); `accent` is never used as text (the
  `accentText` helper gives `accent_hover` in Signal); the security-key step's active row is
  `touch_panel`.
- **Where the theme comes from:** after every unlock and sync the app reads `VaultClient.theme()`
  (iOS: in `refreshStatus`, which unlocks, syncs and account operations run; Android: after unlock and
  after every `VaultSession.call`), shows it and caches `theme_cache_value` as a non-secret
  preference (iOS: app-group `UserDefaults` key `theme`; Android: `SharedPreferences` `pvault_prefs`
  / `theme`). Before an unlock (lock screen, onboarding, the iOS AutoFill extension, the Android
  autofill and passkey activities and the autofill dropdown rows) the app shows
  `theme_from_cache(cached)`: the cache is untrusted, anything unknown is graphite; no cache =
  graphite. "Forget this device" clears it.
- **Settings → Appearance → Theme** (Graphite / Signal segmented control, "Saved on your account:
  your other devices follow"): a section of its own before About, because the mobile Settings boards
  have no slot. A choice re-themes at once and calls `setTheme` (persisting the device state as after
  any commit); on failure the previous theme comes back and the app says "Couldn't save the theme".
- **Contrast and screens:** both apps test every text token ≥ 4.5:1 on its surfaces in both themes,
  palettes equal to themes.json, and the cache parsing. iOS renders unlock, onboarding, the key-answer
  approval, the master-password re-auth sheet, a sensitive item and Settings in both themes and checks
  a live re-theme. Android's JVM tests have no Compose host, so they resolve the colour roles those
  screens draw with (`Roles`, `Tokens`, the dropdown colours) under both palettes instead.
- **Meaning in Signal rests on glyph, border and wording, not hue** (rule 02): the danger, attention
  and safe banner fills are all blue-violet (`#473F94`, `#434680`, `#244991`), and `danger`
  (`#FF9EC1`) is close to `secret_symbol` (`#FFB8E2`). Every banner and warning keeps its glyph
  (square ×, triangle !, circle ✓), its own border token and its wording in both themes, and the
  danger buttons keep their outline and text; nothing on mobile signals danger by colour alone.
- **Later fixes (review):** a theme read that finishes after the session moved on (lock, another
  client, "forget this device", a save started) is dropped (Android `session/ThemeSync.kt`, iOS
  `refreshTheme`); after a saved choice the app re-reads `theme()` and shows / caches that, so a device
  whose edit lost the merge (first written wins, data-model §2.9) shows the account's theme; Android
  re-applies the window background and bar colours on a live change (`PvaultTheme`; the bar colours
  only matter on Android 14, edge-to-edge 15+ shows Compose's `bg` there).
- **Not built / unchanged:** app icons and the iOS privacy cover (the icon's field, `#262145` in both;
  the `T-*` boards show a new icon tile `#3A1FFF` that themes.json doesn't have); the Signal boards'
  Android nav-bar pill colour (`#3A1FFF`, not a token: the indicator uses `selection`); letter tiles
  (the boards' Signal lilac letter `#ECE8FF` isn't in themes.json); system-drawn UI (Face ID / biometric
  prompts, the Android autofill popup frame, inline keyboard chips, iOS alerts).

## Item icons (extension, web), 2026-11-19

(icons-sharp, 2026-11-19, branch `icons-sharp-ext`: stored icons are 64×64, or legacy 32×32. The
extension captures `_favicon` at `size=64` (32 only when that gives nothing), ≤ 32 KiB, and asks at
most 40 icons per request. Every icon canvas, popup and viewer, keeps the tile's classes (its CSS
size) and gets a backing store of that size × `devicePixelRatio` (rounded); the RGBA goes onto a
scratch canvas at its stored size and is drawn scaled with `imageSmoothingEnabled = true`,
`imageSmoothingQuality = "high"`, and drawn again when `devicePixelRatio` changes (a `matchMedia`
resolution listener: another screen, zoom). No `image-rendering: pixelated` or nearest-neighbour
path; unit tests scan the sources and stylesheets for one.)

Data-model §17, ICONS brief. No board draws item icons; the tile keeps its size and place, and the icon
replaces only the letter. The title and the mono host stay next to it everywhere.

| Surface | Shows | Notes |
|---|---|---|
| Extension popup, search result rows | stored icon → letter | Rows whose `icon` key is non-null. Letter first, swapped for a `<canvas>` (CSS 26 px, backing store 26 × `devicePixelRatio`, `canvas.c-av.c-av-icon`, transparent ground) once visible. RGBA (64×64, or 32×32 legacy) from `vault.itemIcons` (≤ 40 per request), page-memory cache by key, dropped on lock. |
| Extension popup, item quick view header | stored icon → letter | 28 px. From a search row: its key. From a match row (no key in the match list): asked by id, not cached. Letter instead (coordinator decision): while a confirmation sheet is open in the view (Fill once, the not-saved-for-this-site warning, the D24 prompt), for an item that doesn't match the page (sibling, search result "Not saved for …"), and in the "New (unconfirmed)" view (rotation fill). |
| Extension popup, match rows / siblings | letter | The match list (`matches_json`) carries no icon key because it also feeds the in-page UI. Open question for the owner (see the extension handoff). |
| Extension in-page dropdown, save bar, save/update panel, passkey bubble + window, pairing tab, setup/unlock, re-auth sheets, rotation side panel (card + Up next) | letter | Security surfaces; a source-scan unit test fails if any of them imports or draws icons. |
| Web viewer list rows + item header (S-Web) | stored icon → letter | `WebSession.itemIcon`, cached by key in the session's memory, `canvas.tile-icon` in the 28/44 px tile, backing store × `devicePixelRatio`, smooth scaling. Read-only (D38): never writes. |
| /ceremony | letter / none | No icons. |

- Capture (extension only, the one writer): after a fill or save on the top frame of an https page,
  the browser's own `_favicon` (`size=64`, `size=32` fallback, 32 KiB cap, never the browser's default
  icon at the same size) goes to the core
  (standalone `setItemIcon`) or the desktop app (paired `set_item_icon`). Details:
  `extension/README.md` "Item icons".
- **Choices made, owner to confirm:** the icon canvas has a transparent ground (no tile colour behind
  a favicon with transparency); popup match rows keep letters (no key in the match list); the side
  panel's Up next list keeps letters (rotation surface); no "Remove icon" in the extension (no edit
  screen there).

## Item icons (iOS, Android), 2026-11-19

(icons-sharp, 2026-11-19: `icon_decode` / `item_icon` now give 64×64, or 32×32 for a legacy icon;
the apps accept exactly those two shapes and draw them at the tile's size in device pixels with
smooth scaling, branch `icons-sharp-mobile`.)

A login's stored website icon (data-model §2.4 `icon`, §17), **display only**: the phones never
capture favicons (no browser favicon cache to read, and no network fetch is allowed), so nothing on
mobile calls `set_item_icon` / `item_icon_wanted`.

- **Where it shows:** the vault list (iPhone `ItemRow` 32 pt, iPad items column through the same row,
  Android `ItemsScreen` row 40 dp, sectioned and plain) and the item view header (iPhone 52 pt / iPad
  60 pt, Android 56 dp). The title and the mono subtitle / host line stay next to it.
- **Where it never shows (letter kept):** iOS AutoFill extension (password, one-time-code and passkey
  sheets, its unlock and D24 re-auth), Android autofill (auth activity, inline suggestions, datasets)
  and passkey activities, unlock, enrolment / restore, D24 re-auth and prompts, account (devices, keys,
  pairing), settings, the editor header, history, generator. On iOS the icon code is in the **app
  target only** (`PasswordVault/ItemIcons.swift`), so the extension can't compile a call to it;
  `ItemIconTests` (iOS) and `ItemIconTest` (Android) check the sources of those surfaces.
- **Tile:** same size and shape as the letter tile, on `raised`: iOS a rounded square (radius `md`
  under 40 pt, `card` above), icon 24 pt in the 32 pt row tile and 32 pt (1:1) in the header; Android
  a circle, icon at 60 % (24 dp in 40 dp, inside the inscribed square so corners aren't cut).
- **Sharp on dense screens** (icons-sharp, 2026-11-19): the image keeps its stored size (64 px, or
  32 px legacy) and the platform scales it to the icon's size in device pixels (iOS points ×
  `displayScale`, e.g. 72 px for the 24 pt row icon at 3×; Android dp × density), with its
  high-quality filter: iOS `Image(decorative:).resizable().interpolation(.high)` over a
  `shouldInterpolate` `CGImage`; Android `Image(…, filterQuality = FilterQuality.High)` over a
  `Bitmap` with `setHasMipMap(true)` (bilinear, mipmapped when it shrinks, e.g. 24 px at mdpi).
  Never nearest neighbour (`.none` / `FilterQuality.None`); both test suites scan the sources for it.
- **Pixels:** core RGBA is straight alpha. iOS premultiplies once (`IconRaster`, `premultipliedLast`
  `CGImage`, sRGB); Android repacks to non-premultiplied ARGB ints for
  `Bitmap.createBitmap(int[], …, ARGB_8888)`, which premultiplies itself (`IconPixels`). Only the
  core's shapes are drawn: square 64×64 or 32×32 with `w·h·4` bytes; any other size, a non-square
  image or a wrong length is no icon (letter).
- **Cache:** RAM only, keyed by the summary's `iconKey` (logins with the same favicon share one
  image), misses remembered, 1,000 entries at most: 16 KiB per 64×64 image, so ≤ 16,000 KiB (within
  16 MiB; tested as `maxTotalBytes` / `MAX_TOTAL_BYTES`). Fetched once per key with `itemIcon(itemId)`
  off the main thread (Android: `Dispatchers.Default`, not through `VaultSession.call`, so a row
  never persists state or locks the session; iOS: a detached task), concurrent requests share one
  fetch. Cleared at lock (iOS `lockGeneration` in `RootView`; Android `lock()`, `forgetDevice()` and
  each unlock); a fetch running across a lock is dropped. A fetch error that is a lost session or a
  verification failure locks (and alerts) as any other call does (iOS
  `VaultSession.backgroundCallFailed`, Android `VaultSession.itemIcon`); other errors are only the
  letter tile. Remove icon drops the old key from the cache. Never on disk, in the app group, the
  identity store, the D20 index or a dataset.
- **Editor:** a login with a stored icon gets a "Website icon" section ("Saved from the site when you
  filled or saved this login in the browser.") with **Remove icon**, sent at once as its own edit
  (`removeItemIcon`, the editor's merge base keeps it on a later Save), then "Removed. Lists show the
  letter again until the browser saves a new one." Same wording as the desktop. No upload.
- **Not built:** capturing icons on the phones (by design); a pixel snapshot comparison (renders are
  built in the iOS tests, Android isn't drawn on the JVM).
