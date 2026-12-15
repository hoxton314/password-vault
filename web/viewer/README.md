# Web viewer (`/`)

The Phase 5 web app at `https://vault.example.com/` (D38: quick lookup, read and copy; D43:
master password + YubiKey at **every** sign-in), with a **Paste** page (D72 P6, paste phase 4: the
paste store's one write exception, never items). Vanilla TypeScript (D10), no framework, no runtime
dependency; every crypto, verification and vault step is `pvault-core` compiled to WASM
(`crates/pvault-wasm/src/web/`: `WebEnrolment`, `WebLogin`, `WebSession`). Served by `pvault-server`
from `outbound.static_dir` (`GET /` → `index.html`, `GET /assets/*`) under the CSP of api.md §1.10.

## What it does

- **Sign-in.** The first sign-in on a browser profile is an **enrolment** as a `web` device (api.md
  §4.4): a fresh non-extractable WebCrypto key (Ed25519, else P-256), pre-login + Argon2id +
  `enrol/begin`, then the page shows **this browser's device fingerprint** and waits for "Touch your
  security key" before the YubiKey assertion. Later sign-ins use the `login` ceremony (§4.3): the
  key is asked at once. The device name is derived from the browser ("Chrome on Linux", from
  `navigator.userAgentData` or the UA string). A stored device belongs to one account: its username
  is shown read-only.
- **Master password** (crypto §11): read once into a `Uint8Array` (`TextEncoder`), the input cleared
  at once, passed to WASM, which zeroes it; the page zeroes its copy too. Never kept in JS.
- **`reenrol_required`** (the device was revoked, or the key in IndexedDB isn't the registered one):
  "Set up this browser again: enter your master password and touch your key." The master password is
  asked again and the page enrols again, carrying the stored device state over. A browser whose
  storage was cleared simply enrols again. Either way **the old `web` device stays in the desktop
  app's device list** for the owner to revoke there: the viewer can't revoke other devices (§4.16).
- **Viewing** (read only, D38): search (title, subtitle, hosts), every item type the core lists
  (login, secure note, card, identity, SSH key, keyring secret, unknown) as the WASM field list.
  Non-secret values (username, cardholder, website, SSH public key, keyring attributes …) are shown;
  every hidden value is a fixed run of dots with **Copy only, no reveal**. A login's TOTP shows the
  live code with its seconds left. No edit, create or delete anywhere; "Manage in the desktop app"
  says so. Errors that need a native client (`native_reanchor_required`, restore/rollback states)
  say "Open Password Vault on your computer."
- **Sensitive items** (D24): Copy of a hidden value asks for the master password again in a small
  field under the row (`WebSession.reauthenticate`, one use within 60 s; the third wrong one ends the
  session). This is the viewer's own page, not UI embedded in another site.
- **Copy** uses `navigator.clipboard.writeText`. **Clipboard clear after 30 s (D22) is best
  effort**: the page keeps a record of its newest copy (the value's SHA-256 and the time, never the
  value) until it has cleared the clipboard or knows the clipboard holds something else (where the
  page may read it without a prompt). After 30 s, and again whenever the page gets focus back or
  becomes visible, it writes an empty string if the page has focus; a page can't write the clipboard
  without focus, so the note says "Copied. The clipboard is cleared after 30 seconds, when this page
  has focus." Lock, sign-out and Forget clear it at once (with focus). A closed tab or a reload can't
  clear it at all.
- **Session.** The session is the HttpOnly `__Host-pvault` cookie (api.md §1.5): the page's `send`
  is a same-origin `fetch` with `credentials: "same-origin"` and **never** an `Authorization`
  header. The transport also enforces the allowlist itself (`allowedCall` in `src/logic.ts`: the
  reads, this browser's sign-in / enrolment, the ceremony answer, session refresh and end, a device
  revoke only while "Forget this browser" runs, and the paste routes of api.md §18.3–18.5a,
  `allowedPasteCall` in `src/paste-logic.ts`); anything else never leaves the page. `ensureFresh()` every minute keeps the 5-minute token alive; a sync every 5 minutes
  (choice made, owner to confirm) refreshes the list and the recovery state.
- **Idle lock (D22): 15 minutes** without pointer, keyboard or focus activity. The header counts down
  "Read-only · signs out in N min". On idle: `lock()` (keys dropped in WASM, `session/end
  {lock}`; if a sync or refresh is running, the page waits up to 3 s for it, since that call sends
  `session/end` when it finishes), then **reload** (crypto §11: lock = discard the realm). Every
  action (open, copy, re-auth) checks the idle and 12-hour limits itself before touching WASM, so a
  click that runs before an overdue timer can't copy after the limit. The sign-in then shows "Signed out
  after 15 minutes without activity." The 12-hour end of a web session (§4.7) says "Your 12-hour web
  session ended. Sign in again."; any session error (401, revoked, …) "Your session ended". Hiding
  the tab doesn't lock: D22's lock on screen lock or suspend isn't visible to a page. **Leaving the
  page** (`pagehide`: closing the tab, navigating away, going into the back/forward cache) locks: the
  keys are dropped in WASM and `session/end {lock}` goes out as a `keepalive` request; a page restored
  from the back/forward cache (`pageshow` with `persisted`) reloads.
- **Cookie only, also in WASM**: a session object that carries a token is refused at sign-in and at
  every refresh (`unexpected_token`) and the session is ended. An enrolment or sign-in that is
  abandoned (Start over, an error, a new sign-in screen, leaving the page) or whose ceremony expired
  drops its keys in WASM (`cancel()`); `finish` refuses an expired ceremony itself. An item saved by
  a newer version gives no value ("This item was saved by a newer version. Open it in the desktop
  app.").
- **Recovery pending** (§4.12, from the sync report): a warning banner "A recovery of this account is
  pending. If you didn't start it, cancel it in the desktop app." There is no cancel action here yet
  (deferred).
- **Sign out** (header): `WebSession.signOut()` (`session/end {logout}`; the device stays enrolled),
  then reload.
- **Forget this browser** (small link under the list): a confirmation ("This browser will need to be
  set up again (master password + security key)"), then `WebSession.forgetDevice()` (self-revoke,
  `POST /v1/devices/{own id}/revoke`, §4.10, no step-up), then the IndexedDB database is deleted and
  the page reloads. If the revoke fails (offline), the local data is deleted anyway and the sign-in
  says the old device stays in the desktop app's device list until it is revoked there. Other open
  viewer tabs let go of the database when it is deleted and reload (their device is revoked); if one
  still blocks the deletion for 5 s, the page says to close the other tabs (the deletion completes
  then).

## Paste (D72, docs/spec/paste.md §8.7)

A **Paste** page next to the items ("Items | Paste" tabs; `src/paste.ts`, rules in
`src/paste-logic.ts`, socket in `src/paste-socket.ts`). Every crypto, record and matching step is
the core's (`WebSession` paste API).

- **Composer** (§4): text box, file picker, drag-and-drop, a file pasted into the text box, and
  Ctrl+V outside a text field fills the composer (never sends); title, "Send to" (all my devices or
  one device from `pasteDevices`, api §18.5a), lifetime (10 min … never), Secret, one-time, pin.
  Secret on switches one-time on and 10 min (D72 P5). Text is checked against the vault before
  sealing (`auto_secret`, crypto §23.7): "Marked Secret: it matches a vault entry". A file above the
  server's `paste_max_file_bytes` is refused before encryption. Uploads go in steps (8 MiB parts).
- **List** (§5.1): pinned first, then newest; sender ("this device" or its name), age, kind and size,
  lifetime left, badges (Pinned, Secret, One-time, to <device>); text as plain text (never HTML),
  collapsed after 20 lines; a client-side filter. Actions: Copy, Reveal, Take (one-time), Save as…,
  Open (an `http(s)` link, on click only, a plain `<a target=_blank rel="noopener noreferrer">`),
  Pin / Unpin, Lifetime ("Keep forever", "Expire in …"), Delete (confirmed). No "Save to vault"
  (native apps only).
- **Secret** (§6, §15): masked (`••••••`), its title and file name too; the core never hands a
  Secret paste's title or file name to the page, so they stay masked after a reveal as well (as in
  the extension). Reveal shows the text for 30 s, until Hide, or until the page switches to Items.
  A one-time paste is taken by Reveal, Copy or Take. Copies of Secret pastes use the page's 30 s
  clipboard clear; plain pastes are copied without a clear.
- **Image previews** (§10): a `<canvas>` thumbnail of at most 256 px from `createImageBitmap` (the
  CSP has `img-src 'self'`, so no `blob:` image), after the type is sniffed from the bytes (PNG,
  JPEG, GIF first frame, WebP; SVG and anything else is a file) and the header's sizes are within
  the caps (≤ 8192 a side, ≤ 16 Mpx; a GIF's frame and logical screen). Images up to 8 MiB preview on
  their own, larger ones on a click, a Secret one only after Reveal (and only while revealed). One
  decode at a time; the bitmap is closed and the bytes zeroed.
- **Save as** (§8.7, §10): the file in 8 MiB `Range` steps, then a download of a `blob:` URL
  (`application/octet-stream`, the name reduced to its last component without leading dots or
  control/format characters), revoked right after. Never opened.
- **Delivery** (§3, §14): one WebSocket `wss://<own host>/v1/ws` from sign-in until lock (the cookie
  authenticates the upgrade; the page never holds a token). A `paste` nudge with a higher `seq`
  lists again; `ready` after a (re)connect catches up; `vault` syncs the items after 2 s. **After each
  token refresh the socket reconnects** (api §18.5: a cookie can't be re-presented on an open socket).
  `4403` ends the session, `4401` refreshes and reconnects, other closes back off 1 s → 30 s (±20 %);
  no frame for 90 s drops the socket. While no socket is live the list is polled every 15 s. The
  5-minute vault sync stays as it was.
- **Notifications and auto-copy** (§5.2, §5.3, both off by default, per browser, kept in IndexedDB
  `paste_settings`): notifications use
  the Notification API while the tab is open (permission asked when turned on; sender and kind only,
  never content); a click brings the Paste page up. Auto-copy puts a **live** text paste from another
  device on the clipboard while the tab has focus (never on the first list, never files; a one-time
  paste only when targeted here, which takes it).
- **RAM only**: summaries, revealed text and downloads live in the page and the WASM session and are
  dropped at lock, sign-out and when leaving the page. No paste is written to any storage.

## What it keeps

IndexedDB `pvault-viewer` (data-model §7): the non-extractable `CryptoKey` (`active`, and `pending`
during an enrolment) and `{username, state}` (the WASM device state: account record + verifier state,
no key material, no token), and `paste_settings` (D72, paste.md §9: `{notifications, autoCopy, defaultLifetime}`, read back strictly:
anything malformed is the defaults, everything off; never a paste; deleted with the database by
Forget, kept across sign-out like the other keys), and `theme` (the account's UI theme, data-model §2.9: read from the
session after each sign-in and sync, read back through `themeFromCache` for the sign-in page; /ceremony
reads that one key too, read-only). `sessionStorage` holds only the reason code of the last lock/reload
(`idle`, `absolute`, `session`, …), read once by the sign-in. An enrolment commits exactly the key it
registered (not whatever another tab put in `pending` meanwhile), after the state; if storing fails
after the server finished, that new session is locked at once. No localStorage, no cookies from JS, no
Cache Storage, no service worker.

## Look

Design boards 15.2 S-Web (1440) / S-Web-Phone (390), one responsive page (≤ 760 px: the list, or the
item with "← Results"), dark only, in the account's theme (graphite or signal: `<html data-theme>`
over `web/shared/themes.css`; the viewer can't change it and says "Change it in the desktop or phone
app." under the list). System C v2 tokens and the self-hosted fonts from `web/shared`
(shared with `/ceremony`). Built from the board, deviations and what wasn't built:
`docs/DESIGN-IMPLEMENTATION.md`, "15.2 Web viewer".

## Build

Node 20 and the repo's Rust toolchain (with `wasm32-unknown-unknown`).

```sh
cd web/viewer
./build-wasm.sh                                # → wasm/ (cargo build -p pvault-wasm for wasm32 with
                                               #   --no-default-features --features web: none of the
                                               #   extension's classes, D38; + wasm-bindgen --target web;
                                               #   remapped paths, no wasm-opt; check-classes.sh checks it)
npm ci --ignore-scripts --no-audit --no-fund   # on the server: npm_config_cache=$PVAULT_TARGET_ROOT/<name>-cache/npm
npm run build                                  # → dist/index.html + dist/assets/viewer.<hash>.{js,css}
                                               #   + pvault_wasm_bg.<hash>.wasm + fonts/<Name>.<hash>.ttf + OFL texts
```

`build.mjs` bundles the page and the wasm-bindgen glue into one ES module; the WASM is a hashed asset
the page fetches with `integrity` (SRI) and instantiates under `'wasm-unsafe-eval'`. Reproducible:
the same sources, WASM and versions give byte-identical files (CI builds twice in two directories and
compares; `build-wasm.sh` uses the same path remapping as `extension/build.sh`). The HTML has SRI
(sha384) for the JS and CSS. The build refuses HTML sinks, `eval`/`Function`, string timers, absolute
URLs (the SVG namespace aside), `localStorage`, `document.cookie`, Cache Storage, service workers, an
`Authorization` header, inline styles (`.style`, `"style"`), more than the one paste socket (exactly one
`new WebSocket(\`wss://${location.host}/v1/ws\`)`, no absolute `ws://`/`wss://` URL) or the one "Save
as" object URL (exactly one `createObjectURL`, paired with its `revokeObjectURL`; review I3 rules
narrowed for D72, not dropped: `scripts/bundle-checks.mjs`, with tests in
`scripts/bundle-checks.test.mjs` that each narrowed rule still fails the build), any `sessionStorage` use beyond the
reason helpers, and any `url()` in the CSS other than its own hashed fonts. No `bundle-manifest.json`
(the owner's signed file, TM-R7). The font hashing is shared with `/ceremony`
(`web/shared/build-helpers.mjs`).

## Test

```sh
npm run lint        # tsc: page, unit tests, e2e
npm run test:unit   # node:test on src/logic.ts: error texts, idle timer, clipboard rule, list/view
                    # state, item/TOTP/sync parsing, options/credential JSON, device name, path rules

export CARGO_TARGET_DIR=$PVAULT_TARGET_ROOT/<name>
cargo build --locked -p pvault-native --features transport --example web-harness
npm run test:e2e    # or PVAULT_E2E_BUILD_HARNESS=1; PVAULT_E2E_SHOTS=<dir> also saves screenshots
```

The e2e harness (`crates/pvault-native/examples/web-harness.rs`, test only: fake gate, synthetic
account with two synthetic YubiKeys and seeded items of every kind) serves the built page and the API
over plain HTTP on loopback. Playwright answers every `https://vault.example.com` request from it
with the real status, headers and body, forwarding the request's `cookie` and the answer's
`set-cookie`; Chromium stores `__Host-pvault` from the fulfilled answer by itself (asserted:
`Secure`, `HttpOnly`, `SameSite=Strict`, not readable from `document.cookie`). Any other origin is
blocked. `e2e/viewer.test.ts` covers: the first sign-in (enrolment, fingerprint before the touch) and
a second after reload (login ceremony, no enrolment), the exact CSP and headers, IndexedDB contents
(non-extractable key, no pending key left, no localStorage / Cache Storage / service worker), a wrong
master password at enrolment and at sign-in, a cancelled key prompt and "Try again", search, the item
view of every seeded type and copy of every hidden value, the live TOTP (checked against the seed),
that no hidden value is ever in the DOM, the sensitive re-auth (wrong, then right, one use), the
30-second clipboard clear (and that a later foreign clipboard value is left alone), the idle lock
(countdown, activity reset, `session/end`, cookie gone, banner once), the 12-hour end and a 401 (with
Playwright's clock), the recovery banner (the sync answer's `account.recovery` patched in the route:
the harness can't start a recovery), storage cleared → a new enrolment, a replaced key → "Set up this
browser again" → re-enrolment, Sign out, Forget this browser (self-revoke of exactly its own device,
then the wipe, with a second viewer tab open that lets go and reloads; offline: wiped anyway), and the 390 layout (list → item → "← Results"). Every test
checks that each request is in the read-only allowlist (plus the revoke of its own device for Forget),
same-origin, without an `Authorization` header, and that no CSP / Trusted Types violation occurred.
`e2e/paste.test.ts` (D72) runs two browsers enrolled as two `web` devices (one synthetic YubiKey
each): sending text and a file, receiving them through the socket (nudges carry only `seq`), Secret
masking of content and title, reveal, one-time take (gone on the other device), Hide and the view
change, the Secret copy note, the vault match on send, copy, pin (sorted first on both), "Keep
forever", delete, "Save as" (the download's name and bytes), Ctrl+V into the composer without a
send, no paste in any storage, canvas thumbnails (size, no SVG decode, a Secret image only after
Reveal and gone with it), the settings (IndexedDB, kept across a sign-in; notifications refused by
the browser turn back off; auto-copy of a live paste with focus), the socket under the real CSP, the socket's reconnect after a token refresh (Playwright's clock; the
page closes the old socket itself and the new one delivers), and the 15 s polling fallback with the
socket refused. The socket is bridged to the harness by `support.ts` (Playwright's WebSocket route
plus Node's WebSocket client, `--experimental-websocket` on Node 20, set by `run.mjs`).
`e2e/design.test.ts` renders every board state at 1440×900 and 390×844 (fonts loaded, no inline
style, no horizontal overflow). The revoke ends the device's sessions on the server but doesn't expire
the cookie in the browser (only `session/end` and a 401 do, §4.7); the dead cookie is ignored by the
next sign-in.

`cargo test -p pvault-server --test misc_static serves_the_built_viewer_page` serves the built
`dist/` through the real static routes (CSP, asset paths, SRI, the WASM's type and SRI, fonts); it
skips when `dist/` is missing unless `PVAULT_VIEWER_DIST_REQUIRED=1` (CI). CI:
`.github/workflows/viewer.yml`.

## Deploy

The page is baked into the server image (`deploy/Containerfile`: a `wasm` stage builds the WASM core
with the same script, the `web` stage builds the viewer and `/ceremony` into `/usr/share/pvault/web`).
After the change is merged, the owner redeploys on the server:

```sh
sudo bash deploy/setup.sh
```

Then `https://vault.example.com/` serves it (from a listed vault-client node).
