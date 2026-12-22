# extension

Password Vault browser extension: Manifest V3, Edge first (Chromium ≥ 122), TypeScript without a
framework (D10), the vault core as WebAssembly (`crates/pvault-wasm`). Phase 4. Design:
`docs/PLAN.md` §4 "Edge extension"; spec: `docs/spec/api.md` §2 and §4, `crypto.md` §11,
`threat-model.md` TM-R19, TM-R25–R27, TM-R42 (and §15, D65), TM-R45, TM-R47.

## Build

Node 20 and npm. On the server, keep the npm cache and browsers off the root disk:

```sh
export npm_config_cache=$PVAULT_TARGET_ROOT/p4-cache/npm
export PLAYWRIGHT_BROWSERS_PATH=$PVAULT_TARGET_ROOT/p4-cache/ms-playwright
cd extension
npm ci --ignore-scripts   # no package install scripts; esbuild finds its platform package itself
./build.sh dev            # WASM (cargo + wasm-bindgen, exact version from Cargo.lock) + TS → dist/dev/
./build.sh prod           # → dist/prod/
./build.sh --no-wasm dev  # TS only; dist/dev/wasm/ is left as it is
```

- `prod`: API `https://<host>`, expected server IPs `<IPv4>` and `<IPv6>`, host permission for that
  host only, from the deployment profile (`deploy/profile.env` or `PVAULT_PROFILE`;
  docs/SELF-HOSTING.md). Without a profile `build.sh prod` refuses, unless `--allow-placeholder`
  (CI test builds: pinned to `vault.example.com`, reaching no server). The native-messaging host
  name is the profile's `PVAULT_APP_ID`.
- `dev`: API from `PVAULT_API_BASE` (default `http://127.0.0.1:18443`, loopback only), expected IPs
  `127.0.0.1` / `::1`, also keeps the profile host's permission (needed to claim the RP
  ID), named "Password Vault (dev)", and carries the e2e hooks (`__pvaultDebug` in the worker).
- Each build has its own pinned ID (review P4B-8), derived from its public key: prod from
  `extension-pub.b64` (the only ID the server's `extension_origin`, the native host and the Edge policy
  name), dev from `extension-dev-pub.b64`, so a dev build can never enrol on the real server. The two
  files are read from the directory named by the deployment profile's `PVAULT_EXTENSION_KEYS`, default
  `keys/` here (docs/SELF-HOSTING.md §3). Nothing names an ID: `build.mjs`, the e2e runner and
  `deploy/setup.sh` all derive it from the key file (first 32 hex digits of SHA-256 of the DER key,
  written a–p), and `node scripts/lib/extension-keys.mjs [prod|dev]` prints it. `build.mjs` refuses a
  missing or malformed key and a dev key equal to the prod key. No private key is in the repo (the
  dev one is a throwaway, not needed for unpacked loading).
- Output is reproducible: no timestamps or source maps; two builds of the same tree are byte-identical.
  The WASM build remaps `$CARGO_HOME`, the toolchain, the repo and the target dir
  (`--remap-path-prefix`, set only for that cargo call; build.sh fails if a local path is left in the
  module) and never runs wasm-opt, so builds by other users or in other directories match (TM-R43;
  CI builds the second copy at another path with another `CARGO_HOME`).
- The prod build fails if any prod `.js` (wasm glue included) carries a dev hook, a page-visible
  `data-pvault-*` marker or a loopback address (P4A-4).

## Load unpacked

`edge://extensions` (or `chrome://extensions`) → Developer mode → Load unpacked → `extension/dist/dev`.
The ID must read what `node scripts/lib/extension-keys.mjs dev` prints. The dev build talks to a local server only, and
the real server refuses its origin.

## Check and test

```sh
npm run lint        # tsc --noEmit (src, unit tests, e2e) + the platform-boundary check
npm run test:unit   # node:test over compiled TS (build/test/), no browser
npm run test:e2e    # Playwright: headless Chromium with dist/dev loaded (builds dev first)
```

`test:e2e` (`e2e/run.mjs`) picks a free port for the API, rebuilds `dist/dev` for it, and runs every
`e2e/*.test.ts` one file at a time. It needs the WASM in `dist/dev/wasm/` and the real-server harness:

```sh
cargo build -p pvault-native --example ext-harness --features transport --locked
PVAULT_EXT_HARNESS=$CARGO_TARGET_DIR/debug/examples/ext-harness \
PVAULT_WASM_PREBUILT=<dir with pvault_wasm.js + pvault_wasm_bg.wasm> npm run test:e2e
```

| Variable | Effect |
|---|---|
| `PVAULT_CHROMIUM=/usr/bin/chromium` | Use this browser (CI: Debian's). Otherwise Playwright's Chromium is downloaded (full browser, new headless; the headless shell can't load extensions) into `PLAYWRIGHT_BROWSERS_PATH`. |
| `PVAULT_EXT_HARNESS` | The `ext-harness` binary (default `$CARGO_TARGET_DIR` or `../target`, `debug/examples/ext-harness`). |
| `PVAULT_WASM_PREBUILT` | Copy the WASM from this dir instead of keeping `dist/dev/wasm` as is (`build.sh` reads it too). `PVAULT_E2E_WASM=1` builds it with cargo. |
| `PVAULT_E2E_FILES="vault.test.js …"` | Run only these files (compiled names). |
| `PVAULT_E2E_API_PORT` | Fixed API port instead of a free one. |
| `PVAULT_HEADED=1` | Show the browser. |

What the files cover:

- `design.test.ts`: the C v2 assets in `dist/dev/c2/` (tokens, fonts, licences, mark) match their
  sources, and extension pages render in Space Grotesk / Fira Code on the token background.
- `smoke.test.ts`: pinned ID, popup "Set up" state, content-script form scan, `webRequest` sees the
  offscreen document's fetches with the server IP (fake API, no harness).
- `vault.test.ts`: the RP-ID claim (`navigator.credentials.get` from `chrome-extension://` with RP ID
  `vault.example.com` works through the host permission, another RP ID is a `SecurityError`);
  enrolment in the setup tab with a CDP virtual authenticator; the popup's matches per site; lock wipes
  `storage.session` and the offscreen document (TM-R19); wrong and right MP; a browser restart on the
  same profile.
- `guards.test.ts`: the server-IP check (a dev variant expecting only `10.0.0.1`: unlock stops after
  `GET /v1/meta`, no AuthKey sent, alert shown and dismissable); the native-messaging lock follow with a
  fake native host (named by the profile's app id) (protocol 1 only: it answers `hello{2}` with `version_mismatch`).
- `icons.test.ts`: item icons (data-model §17) with the real WASM and Chromium's own `_favicon`: a popup
  fill stores the page's favicon (pixel-checked in the search row and the item header), a second fill
  writes nothing, a page without a favicon (= the default icon) stores nothing, match rows and the
  inline dropdown stay letters. `paired.test.ts` checks the paired `set_item_icon` / `item_icons` path.
- `paired.test.ts`: D65 paired mode against `fake-daemon.ts` (`startVault({nativeDaemon})`); see "Paired
  with the desktop app". The fake answers like the real daemon (`copy_value` = the bare string; with
  `running = false`, `welcome {daemon_key: null, state: "daemon_unavailable"}`). The 15-minute idle lock isn't e2e-tested: `chrome.idle` can't be driven in
  headless Chromium.

Helpers for new tests are in `e2e/flows.ts`: `startVault({seed?, hosts?, routes?, nativeHost?,
expectedIps?})` starts the harness (behind a recording proxy, `v.apiRequests`), synthetic sites
(`*.example.test` over http and https, `--host-resolver-rules`) and the browser on a kept profile, and
gives `enrol()`, `unlock(mp?)`, `lock()`, `openPopup(sitePage?)`, `openSetup()`, `openSite(scheme, host,
path?)`, `addAuthenticator(page)`, `view()`, `waitForState()`, `waitForWiped()`, `sessionStorage()`,
`offscreenCount()`, `restart({expectedIps?})`, `close()`. The default seed (`defaultSeed`) writes rules
with the sites' real ports (`.test` hosts are port-strict, url-matching.md §2).

The dev build differs from prod only at build time: the API base, loopback expected IPs (or
`PVAULT_EXPECTED_IPS`, dev only), the `vault.example.com` + loopback host permissions, the `tabs`
permission (a popup opened as a tab by the tests reads the site tab's URL; the real popup gets it from
the toolbar click's `activeTab` grant) and the `__pvaultDebug` hooks. `PVAULT_DIST_DIR` (dev only)
builds into another directory.

CI: `.github/workflows/extension.yml` (lint + unit; dev + prod builds, prod built twice from clean and
compared, TM-R43; e2e with Debian's Chromium).

## Layout and rules

| Path | What |
|---|---|
| `src/platform/` | The **only** code that touches `chrome.*` (D15). `scripts/check-platform.mjs` (lint + unit test) fails on any other use. |
| `src/shared/` | Message protocol + validators (`messages.ts`), WASM output shapes (`vault-types.ts`), port RPC, WebAuthn JSON, config, DOM helpers. |
| `src/background/` | Service worker: router + sender checks (`senders.ts`), session state machine (`session.ts`), server-IP check (`ip-check.ts`), native-messaging lock follow (`native-lock.ts`), inline tokens, offscreen lifecycle, lock timers, badge. |
| `src/offscreen/` | Offscreen document: the WASM (`wasm-api.ts` is the contract), the one `VaultSession`, the transport, clipboard + 30 s clear. |
| `src/content/`, `src/inline/` | Content script (login-form detection) and inline suggestion iframe: stubs with the protocol wired. |
| `src/popup/`, `src/pages/` | Toolbar popup (unlock, matches, search, copy, lock) and the setup tab (enrolment). |

- Keys live only in the offscreen document's WASM instance; `chrome.storage.session` holds UI state
  only (`pv_session`: state, username, since). Lock = `storage.session.clear()` + close the offscreen
  document (TM-R19).
- Every message is validated (`src/shared/messages.ts`) and every sender checked from browser-set
  fields (`src/background/senders.ts`). Content scripts only ever ask about their own frame.
- DOM is built with `createElement`/`textContent`; extension pages run under
  `require-trusted-types-for 'script'; trusted-types 'none'`.

## Theme (data-model §2.9)

The account's UI theme, `graphite` (default) or `signal` (`design/themes.json`), is drawn on every
extension page by one attribute, `<html data-theme>`, over `static/c2/themes.css` (generated from
themes.json by `node web/shared/gen-themes-css.mjs`; `--check` compares). Only colour tokens change.

- Every page (popup, setup, side panel, passkey window, and the in-page iframes inline / notify /
  passkey bubble) loads `theme.js` (`src/theme/boot.ts`) as a classic script in `<head>`: it applies
  the cached `pv_theme` from `chrome.storage.local` (parsed like `themeFromCache`: anything but the two
  ids is graphite) and follows later changes, so locked and set-up screens use the last known theme.
  Before the first paint it applies a synchronous copy in the extension origin's `localStorage` (same
  parse; chrome.storage stays the source and corrects it), so a page doesn't flash graphite.
- `pv_theme` is removed when the owner forgets a pairing and no standalone device is left.
- Focus rings drawn over a selection fill use `--sel-focus` (graphite `accent`, Signal `on_selection`),
  so they stay ≥ 3:1 on Signal's orange and cream.
- The worker writes `pv_theme` from the vault: standalone after an unlock/enrolment and when the
  popup opens (`VaultSession.theme()`, no network); paired from the daemon's `status` (`theme`, a missing
  field = graphite) after authentication, on every daemon lock/unlock and when the popup opens.
- Content scripts never read storage: the worker sends `theme` with its `content.fillState` and
  `content.saveBarOpen` answers, and the content script draws the field icon and the iframe frames in it
  (`src/content/in-page-style.ts`). The passkey bubble's frame (`src/content/passkey-bubble.ts`, its own
  bundle) stays graphite for now; its content follows the theme.
- Settings → Theme is a row on the unlocked popup's home, under "Signed in as" / the paired line
  (`src/popup/theme.ts`). The choice shows at once and is saved on the account (`theme.set` → standalone
  `VaultSession.setTheme`, an ordinary commit; paired the native kind `set_theme`
  `{type:"set_theme", id, theme}` → `{type:"set_theme", id, changed}`, vault unlocked, error
  `unknown_value`). A failed save goes back and says "Couldn't save the theme".

## Paired with the desktop app (Linux, D65)

On Linux, when the desktop app (`pvault-daemon`) runs on the same computer, the extension can **pair**
with it instead of being set up on its own (owner decision D65; TM-R42 as amended, threat-model §15).
Paired, it is a thin client: no vault keys, no KEK, no master-password field. The daemon matches and
answers with only what a fill or the popup needs, one item's values per request; the extension is
unlocked exactly while the desktop app is, and fills need no YubiKey touch. Protocol: native messaging
v2, `crates/pvault-nm-host/src/lib.rs` and `docs/linux-fill.md` ("Protocol 2"); keys and signed strings:
`docs/spec/crypto.md` §8.5.

**Pair.** Needs the v2 native host and daemon installed (`scripts/install-desktop-remote.sh` with
`PVAULT_EXTENSION_ID` set to the prod ID, `PVAULT_EXTENSION_ID=$(node scripts/lib/extension-keys.mjs prod)`)
and the desktop app unlocked.

1. First run: the setup tab asks the host `hello{2}`. If the desktop app answers, it offers **"Use the
   desktop app on this computer"** first and "Set up without the desktop app" (username + MP + YubiKey)
   second. An already enrolled browser gets **"Switch to the desktop app"** in the popup.
2. The setup tab shows a **6-character code**. The desktop app's pairing prompt names the browser
   ("Edge on Linux": always `<browser> on <system>` from Edge, Chrome, Chromium, Brave (and goon, a browser that pairs
   without this extension, D98) and Linux, Windows, macOS, ChromeOS; the desktop app refuses any other label, review D65D-1); type the code there (three tries), then touch a YubiKey. The pairing is refused on
   Deny, a third wrong code, no touch, two minutes, or a lock. Pairing v2.1 (commit-then-reveal): the
   extension commits to a nonce in `pair_begin`, reveals it after `pair_pending` and only then shows the
   code; `paired` must be signed by the desktop app's key. **Only continue if the Password Vault window
   asked you for the code** (the setup page says so).
3. Pairing v2.2 (review D65C-3): after the touch the desktop app's prompt shows a **second code**
   ("Type this code in your browser: …"); the setup tab asks for it ("Type the code shown in the Password
   Vault window. If no window appeared, stop: something else is answering."). The extension compares it
   with its own computation (`pairingCode2`, constant time, `O`/`I`/`L` and case forgiven, spaces and
   hyphens ignored, any other character, e.g. a non-ASCII letter, never matches) and sends
   `pair_confirm`; only after the desktop app's `ok` (it stores the pairing then) does it pin the desktop
   app's key. A wrong code (one try) or Cancel sends `pair_abort` and pins nothing; the desktop app's
   prompt closes. So a program answering for the desktop app can't complete a pairing without showing you
   the right code in a window you take for Password Vault's. Once **Pair** was pressed, the extension
   waits for the desktop app's answer (review D65D-2): Start in another setup tab begins only after it,
   and ends the first attempt unpinned. The desktop app may have stored that pairing (or one you
   confirmed but then left on the "key changed" warning); it then shows in **Settings → Paired browsers**
   without ever being used: remove it there.
4. Done: the browser is unlocked with the desktop app. A switched browser wipes its standalone session but
   keeps its own device state, so unpairing goes back to it; if you won't go back, revoke that device in
   the desktop app's device list (not automated).

**Unpair.** Both sides are separate:
- In the extension: popup → **Unpair this browser**. This deletes the pairing key and record here only;
  the daemon isn't told.
- In the desktop app: **Settings → Paired browsers → Remove**. Live connections lose their rights at once;
  the extension gets `pairing_removed` (or `not_paired` at its next connection). Neither carries a proof
  from the desktop app (anything answering for it could send them; reviews D65B-2, D65C-2), so neither
  forgets anything: the extension locks and the popup asks "Pair again?" / "Forget this pairing", and
  pairing again with a different desktop-app key shows a warning before it is accepted.
Do both. (The desktop list and the pairing prompt's rendering are being built separately: see
internal development note.)

**How it behaves.**
- Unlock: the popup's **Unlock in the desktop app** asks the daemon for its unlock prompt (D61); the
  popup follows when the desktop app unlocks. Lock: the popup's Lock locks the desktop app too (if the
  desktop app doesn't confirm, the browser stays locked until **Unlock in the desktop app**); the
  desktop app's lock (idle, screen lock, suspend, D22/TM-R47) locks the extension. The extension's own
  idle lock doesn't run paired. Losing the connection locks it.
- Fill, inline suggestions, save and update prompts and TOTP fill work as standalone, with values from the
  daemon. The generator and the clipboard (30 s clear) stay in the extension.
- Copy and TOTP from the popup are only for logins that match the active tab (the daemon refuses others
  with `origin_mismatch`).
- D24 sensitive items: the desktop app asks for the MP in its own prompt; the extension shows "confirm in
  the desktop app".

**Not available paired.**
- Manual fill or copy of a login that doesn't match the page: "Open the desktop app".

**Frame allowances and passkeys paired.** "Allow this frame" goes to the daemon (`allow_frame_origin`,
the same rules as standalone). Passkeys are made and used by the daemon with the core's passkey code;
every create and every sign-in asks for the quick-unlock PIN in the desktop app's prompt (the master
password when there is no usable PIN, and always for a sensitive login; D66), and only then is the user
verified (UV). On Linux a fingerprint through `fprintd` counts too where the desktop app's build allows
it (D114, `docs/spec/fingerprint.md`). In the browser the in-page bubble shows the account(s) and "Sign in" / "Save
passkey"; after the click it says "Confirm in the desktop app" and waits (the passkey window, where it is
the fallback, does the same). The extension sends `uv: true` with `passkey_get` / `passkey_create_prepare`
(C2); the daemon ignores the field and verifies every use anyway. A refused prompt (`reauth_required`,
shown as "Not confirmed in the desktop app") leaves the request open to try again or cancel.

**Desktop app not running.** With the v2 host installed but no daemon, the host answers `hello{2}` with
`welcome {daemon_key: null, state: "daemon_unavailable"}` and keeps the port open. The extension drops
that port and retries with the backoff (popup: "Paired with the desktop app (…) · start the desktop app";
"Unlock in the desktop app" retries at once and says "Start the desktop app" if it is still down). The
setup tab still offers pairing; a pairing then fails at once with "Start the desktop app, then try
again" (`desktop_not_running`) instead of waiting out its 3 minutes.

**Code.**
- `src/background/ext-key.ts`: the pairing key `E`, a non-extractable WebCrypto ECDSA P-256 key in IndexedDB
  (the only IndexedDB user), `pending:<attempt>` until `paired`, then `active`; pending keys left behind are
  swept at worker start and when an attempt ends unpinned (review D65D-2). `chrome.storage.local` `pv_pairing` =
  `{pairingId, daemonKey, label}` (ids and the daemon's public key). Nothing of this, and no value, goes to
  `storage.session`.
- `src/shared/nm-protocol.ts`: byte strings, the code, validators for what the host sends.
- `src/background/native-session.ts`: `PairingAttempt` (pairing on a connection of its own), `NativeSession`
  (per connection: `hello{2}` → `auth_begin` → `daemon_sig` checked against the pinned key **before
  anything else is sent**; a mismatch drops the connection, raises `daemon_key_mismatch` and stops retrying
  until the owner clicks "Unlock in the desktop app" → `auth_finish`), `probe`.
- `src/background/paired-mode.ts`, `paired-vault.ts`: the worker's `vault()` maps each vault RPC onto a v2
  request and reads the answer with the WASM-output parsers, so fill, save and passkey code don't know the
  mode. The offscreen save stash asks the worker (`paired.vault`, four methods).
- `src/pages/pairing.ts` (setup tab), `src/popup/paired.ts` (popup).

**Tests.**
- Unit: `test/unit/nm-protocol.test.ts` (vectors in `test/unit/fixtures/nm-vectors.json`, made by
  `scripts/gen-nm-vectors.mjs` with Node crypto from synthetic throwaway keys; the daemon's tests carry the
  same values, read from this file), `native-session.test.ts` (with the review C regression tests),
  `paired-vault.test.ts`.
- e2e: `e2e/paired.test.ts` against **a fake daemon** (`e2e/fake-daemon.ts`, real P-256 keys and signature
  checks behind the fake host): first-run choice and every pairing refusal (a wrong code 2 too), paired
  fill, origin scoping on
  copy, lock follow and "Unlock in the desktop app", the popup's Lock, a daemon signature by another key,
  `pairing_removed`, switching from standalone and back, the desktop app not running (`daemon_key: null`:
  "Start the desktop app", retried, then authenticated), a paired passkey sign-in through the bubble. The
  fake answers like the real daemon (`copy_value` = the bare string).
- Against **the real daemon**: `crates/pvault-daemon/tests/nm_paired.rs` (a fake native-messaging peer on
  the daemon's IPC socket, a real in-process server): pairing (code 2, `pair_confirm`/`pair_abort`, the
  confirmation timeout) and its refusals, authentication refusals
  (unpaired key, bad signature, replayed `auth_finish`), paired requests, origin scoping, D24, lock follow,
  removal. There is no test of the real extension against the real daemon yet.

## Passkeys (PLAN §4 "Passkeys (D5b)", TM-R26, DC-7)

The extension answers `navigator.credentials.create/get` (`publicKey`) on https pages from the vault.

- `src/passkey/main-world.ts` (`passkey-main.js`, MAIN world, `document_start`, all https frames): wraps
  `CredentialsContainer.prototype.create/get`, serialises the options once (`serialize.ts`), and talks to
  `src/content/passkey.ts` (`passkey-content.js`, isolated, `document_start`) over a `MessageChannel` port
  handed over once (`event.source` checked, no data in `window.postMessage`). Shapes: `src/passkey/protocol.ts`.
- The worker (`src/background/passkey.ts`) takes the frame and top URLs from the sender and the ancestor
  origins from the isolated script, and decides native vs ours from vault-independent facts only (review
  P4C-1): no device set up, a frame cross-origin anywhere in its chain without a `publickey-credentials-*`
  delegation, a fenced frame, an RP ID not under the frame's host, no ES256, a security-key-only request →
  the browser's own WebAuthn. **The vault server's own origin** (the build's API base, `serverOrigin` in
  `src/shared/server-origin.ts`; prod https://vault.example.com) is never intercepted (owner report and lead
  decision, 2026-11-18): there the shim wraps nothing and the isolated script hands over no port, so the
  web viewer's "Continue with security key" (D5a) reaches the key; the worker also answers "native" for a
  request from that origin or for its host as the RP ID (the vault never serves or stores passkeys for its
  own server). Test: `e2e/passkey-server.test.ts`. Requests from a tab that isn't the focused window's active tab are refused,
  one open request per tab, three cancels in 60 s refuse the tab for 60 s (P4C-2).
- **In-page bubble** ("Use passkey?" / "Save passkey?", internal development note "Other surfaces"; DC-7): the worker
  asks the calling frame's content script (`passkey.bubbleShow` with a one-time token) to insert
  `passkey-bubble.html` (web-accessible, `use_dynamic_url`, https pages only) in a closed shadow root,
  340 × 280 px (`BUBBLE_W`, `BUBBLE_H` in `src/passkey/bubble-fit.ts`) at the top right of that frame (`src/content/passkey-bubble.ts`). The bubble
  (`src/passkey/bubble.ts`) gets its context only from the worker over the `pvault-passkey-bubble` port
  after redeeming the token (same tab, posted in by the calling frame's origin, once); textContent only.
  Its buttons arm after 600 ms fully visible in one place (IntersectionObserver v2, re-armed on every move
  the content script reports, trusted clicks only; Cancel always works). The vault is consulted only when
  the bubble asks for its view; locked, "no passkey for this site" and the accounts are shown there, in
  an extension-origin frame of fixed size, so the page learns nothing about the vault before a click. A
  lock ends the request and closes the bubble; the outcome removes it.
- **User verification on every use (TM-R26, C2).** Standalone: the bubble shows the account(s) and
  **Verify…**, which opens the passkey window `pages/passkey.html` (`windows.create`, extension origin,
  not page-embedded) on the picked account; the owner types the MP there (never in the page, DC-7) and
  confirms. The WASM makes or signs nothing without the MP (`uv_required`), whatever the RP's
  `userVerification`, and sets UV = 1 after it; the third wrong MP locks (P4C-3). Only an excluded create
  (the vault already holds the credential) has a plain OK in the bubble: it makes nothing and gives
  `InvalidStateError`. Paired: see "Frame allowances and passkeys paired" above.
- **The window is the fallback** where no bubble can be shown. Measured (Chromium, `e2e/passkey.test.ts`):
  - a frame smaller than the bubble plus margins (384 × 260 px; e.g. a delegated 300 × 200 iframe):
    window at once (the bubble could never be fully visible, so it could never arm);
  - a page that hides its root (`html { display: none }`) or any document where the inserted host isn't
    laid out at full size: window at once;
  - a hidden document or no document element: window at once (requests from background tabs are refused
    before that anyway);
  - **COEP `require-corp`** pages: the bubble's iframe is blocked (it carries no CORP header), it never
    checks in, and the window opens after 3 s (`BUBBLE_CONNECT_MS`);
  - page CSP `frame-src 'none'` does **not** block the bubble (extension frames bypass page CSP): bubble.
  CSP-`sandbox`ed and sandboxed-iframe documents (opaque origins) and fenced frames never reach the flow
  (the browser answers), so they need no fallback. The window then does everything itself: the MP
  (standalone), "Confirm in the desktop app" (paired), its buttons armed after 600 ms focused (P4C-2).
- A create is prepared, re-checked and only then committed (P4C-4). "Use another device" → the browser.
  Cancel, closing the window, removing the bubble, a lock or 5 minutes → `NotAllowedError`; an excluded
  credential → `InvalidStateError`.
- The RP ID check, `clientDataJSON` and the authenticator are `pvault_core::passkey`; storing and choosing
  passkeys are `pvault_core::client` (`passkey_create_prepare` / `_commit`, `passkey_assert_from`, shared with
  iOS/Android).
- `conditional` (autofill UI) and `silent` mediation are not handled yet: they go to the browser.
- Tests: `test/unit/passkey.test.ts`, `test/unit/passkey-bubble.test.ts` (token and context checks, no vault
  call before the bubble asks, Verify → window, no confirm without it, paired confirm, fallbacks, lock,
  the arming gate, the measured refusals), `test/unit/review-p4c.test.ts`; `e2e/passkey.test.ts` (create +
  get through the bubble with Verify → MP, verified by the site's WebCrypto with UV set; no get without the
  MP; the bubble unarmed at first, under a top-layer overlay, faded, and after a move; P4C-1 with the
  bubble; lock; the measured fallback cases; another RP ID and an undelegated cross-origin frame never
  reach the vault; a delegated frame gets the bubble inside it), `e2e/review-p4c.test.ts` (P4C-1..3 on
  the window, forced with the dev hook `__pvaultDebug.passkeyUi("window")`), `e2e/paired.test.ts` (paired
  passkey through the bubble against the fake daemon, `uv: true`, a refused desktop prompt).


## Rotation (Phase 6)

Contract: `docs/PHASE6-IPC.md` §3–§6, `docs/PHASE6-UI-HANDOFF.md` "Extension".

### Ordinary autofill and standalone HIBP (rot-autofill)

- **Match rows** (matches and siblings) carry `rotation: {in_progress, unconfirmed}`, parsed in
  `src/shared/vault-types.ts` (absent = not rotating; malformed = `bad_wasm_output` /
  `bad_daemon_output`). The rules are pure, in `src/shared/rotation-autofill.ts`.
- **`which`**: the vault RPC `fillValues {vaultId, itemId, url, topUrl, allowSibling, which?}` takes an
  optional `"current" | "candidate"` (absent = current), passed to the WASM `fillValues(…, which)` or the
  daemon's `fill_values {…, which}` only when given; `no_candidate` without a candidate. The side
  panel's "Verify" uses the same call.
- **"Update password?"** is suppressed for an item `in_progress` (rotation-agent §2.6): the save stash
  (`src/offscreen/save-stash.ts`) treats such an `update` decision like `same`, so there is no bar and
  no pending update in the popup. A new login is unaffected.
- **Unconfirmed**: the popup lists the item twice, "Current" and "New (unconfirmed)"; the second fills
  (`tab.fillFrame … which: "candidate"`, mode `match` only). The in-page dropdown shows the same two rows
  for a plain match (DC-7 gates unchanged); `inline.fill` carries `which: "candidate"`. D24 items keep
  their re-auth. The candidate is never shown and **never copied** (lead decision 4, review P6E-6;
  rotation-agent M4): the "New (unconfirmed)" row's quick view has no password copy and says so, and a
  copy-only frame (D49) keeps a single (Current) row.
- **Standalone HIBP pacing** (`src/offscreen/hibp-pacer.ts`): after each unlock the offscreen document
  calls `hibpCheckStep()` at once, then after each answer's `next_after_ms` (an offscreen timer, at
  least 1 s; 60 s after a non-retryable error), one step at a time; stopped by a lock / session end.
  While a step is in flight the WASM answers synchronous calls with `busy`, so the offscreen handlers
  wait for the step first, at most `HIBP_WAIT_MS` (5 s), then answer `busy` (review P6E-7: a stuck
  request never hangs them). The lock path never waits: a lock aborts the API requests in flight
  (`transport.abortAll`) before it locks the session, so the WASM drops the keys at once; the worker
  still closes the offscreen document after. Nothing is logged. Paired mode has no session there, so nothing runs.
- Tests: `test/unit/rotation-autofill.test.ts`; `e2e/rotation-autofill.test.ts` (paired flags via the
  fake daemon; standalone pacing against the harness, with the e2e proxy answering
  `/v1/hibp/ranges` itself so no run reaches the real HIBP).

Spec: `docs/PHASE6-UI-HANDOFF.md` ("Extension"), `docs/PHASE6-IPC.md` §3–§6, `docs/spec/rotation-agent.md`
§2.4–§2.9 and §10. The extension types the new password into the change form; everything else about the
queue lives in the desktop app.

### Side panel (rot-panel)

- **Permissions:** `sidePanel` and `contextMenus` (lead decision Q1; threat-model §14 row). No
  `side_panel.default_path`: the panel (`sidepanel.html`) is enabled per tab, only for a tab whose page
  has a rotation (`rotation_current`), which also gets the "↻" badge. It opens from a user gesture only:
  the popup's **Continue rotating <title>** (top of the home screen) or the toolbar action's context
  menu **Open rotation panel**.
- **Where the rotation comes from:** `rotation_current {url, top_url}` for the active tab on tab
  activation, navigation and every panel refresh. Paired, the daemon's `rotation_open` event makes the
  worker ask `rotation_pending_open` and open that URL in a new tab (navigation only). The card stays in
  a tab after a navigation away (so the Open steps still work), but Generate, Fill and Verify need the
  page itself to match ("Open <host> in this tab to continue").
- **The card** (board 19, extension side): title, `username · host`, the category badge, four steps
  with the current one highlighted. 1 *Open the change-password page*: each plan step's **Open**
  navigates the tab (https only), **This is the page** records `rotation_record_discovery {found_by,
  locating_ms}` (time since the first Open), and steps 3–5 offer **Remember this page**
  (`rotation_learn_url` with the tab's URL; `other_host` → the warning). Both are refused
  (`page_changed`) when the tab has moved on: "This is the page" carries the URL the panel showed it
  for, and "Remember this page" stores only the page "This is the page" confirmed. 2 *Generate*: starts a pending
  item (`rotation_start`), asks the tab's frames for their change form (`rotation.probe` →
  `content.rotationForm`, sent by the frame so the worker has its `documentId`), sends its
  `passwordrules` / `minlength` / `maxlength` (never `pattern`) and shows length and bits only.
  `network` → Retry; a policy code (`below_floor`, `unsatisfiable`, …) → the presets ("Letters and
  digits only", "At most 16 characters": `rotation_set_generator_policy` with the GeneratorPolicyView
  map, `src/shared/rotation-presets.ts`: PHASE6-IPC §3's `{"required": [A–Z, a–z, 0–9]}` and
  `{"max_length": 16}`; accepted for an attempt started on this connection or the desktop's open
  target, else `not_started_here`; then generate again) and **Type a password instead** (masked,
  in the panel only, sent as UTF-8 bytes and zeroed; the weak warning and the breach refusal verbatim).
  3 *Fill and submit*: one click (M1) → `rotation_fill_values` for the change form's frame URL →
  one `rotation.fill` to that `documentId` (content `src/content/rotation.ts`): origin re-check, only
  visible, enabled `input[type=password]` passing the overlay check (all or nothing), current → old field,
  candidate → new + confirm, a type change clears (M5), `requestSubmit`, clear (M6). Review fix round
  (lead decisions 1–3): before anything is written the form must submit to the document's own origin
  (`formaction`, else `action`) and into the same browsing context (`formtarget`, else `target`, else
  `<base target>`: empty, `_self`, or `_top` / `_parent` when top-level) (else `submit_elsewhere`: "This form sends your password to another site;
  change it by hand") through a real submit control of the fields' own form (else `no_submit`: "Submit
  button not found: change it by hand"). After the writes the panel says only what is known:
  `form_invalid` (the form's own validation stopped it, not sent) or `submit_unseen` (the page took the
  submit event first: maybe sent). A type change after the fill or during the submit
  (`type_changed` / `type_changed_submit`) sets the candidate aside: `rotation_outcome abandon` with
  `reason: "type_changed"` (to history), a new `rotation_start`, so the next Generate makes a fresh one; then `rotation_submitted`,
  retried with backoff until ok (stopped by a lock), and a *suggestion* from the result page
  (navigation away, an error near the form, success text). 4 *Confirm it worked*: Rotated / The site
  refused it / Site broken, Skip (day/week/month/never), Account closed (closed/abandoned), Stop and
  keep the old password before the submit; an unconfirmed item gets the banner, New one works / Old one
  still works, and "The new password was never submitted" for stop / skip / closed. **Verify** after the
  submit: `rotation_set_sub_step verifying`, then `fill_values … which: "candidate"` into the login form.
- **D24 (rule 6):** paired, the panel shows "Confirm in the desktop app (PIN or master password)" while a
  fill / typed save / outcome waits, and "Not confirmed in the desktop app." on refusal; standalone, a
  `reauth_required` asks for the master password in the panel (`vault.reauth`) and runs the request again,
  except a typed password (review P6E-1): its bytes are wiped once posted and never kept for a retry, so
  after the master password the panel asks the owner to type it again.
- **Standalone Up next (Q2 b):** `rotationQueue(local midnight)`, the next five `ready` entries ("#n",
  title, host · first why). **Start** → `rotationStart`, then the tab goes to `https://<entry host>/`
  (the host from the queue the worker read).
- **Code:** `src/background/rotation.ts` (worker), `rotation-paired.ts` (NM v2 kinds),
  `src/offscreen/rotation-host.ts` (WASM), `src/content/rotation.ts` + `rotation-form.ts` (the task, the
  change-form field rules), `src/sidepanel/`, `src/popup/rotation.ts`, `src/platform/rotation.ts`,
  `src/shared/rotation-types.ts` (every JSON shape, parsed in both modes).
- **Tests:** `e2e/review-p6e.test.ts` (the review's proofs, now regression tests for P6E-1..5); unit `test/unit/rotation.test.ts` (parsers, field selection, documentId binding, origin,
  submitted retries, lock, presets, paired mapping, the WASM glue zeroing a typed password); e2e
  `e2e/rotation.test.ts` against `e2e/fake-rotation.ts` (the fake daemon's rotation kinds) for the whole
  card, and the real WASM for the standalone panel and Up next (the harness can't seed an item into
  rotation). Measured: headless Chromium doesn't complete an extension's `tabs.update` to a
  `/.well-known/change-password` URL in the test setup (Chromium's own handling of that path), so the
  well-known Open is unit-tested only.

## Item icons (data-model §17)

A login can carry a 64×64 icon (32×32 for one stored before icons-sharp, 2026-11-19) inside its
encrypted overview (synced, never seen by the server). The extension is the only writer, and lists are
the only place it is drawn.

- **Permission: `favicon`** (added 2026-11-19). It only exposes the browser's existing favicon cache at
  `chrome-extension://<id>/_favicon/?pageUrl=…&size=64` (and `size=32`, the fallback). It adds **no host permission** and makes no
  network request; Chrome shows no extra install warning for it. `_favicon/*` is deliberately **not** in
  `web_accessible_resources`, so pages can't probe which sites the browser knows; it is read only from
  the service worker (`src/platform/index.ts` `fetchFavicon`). `test/unit/item-icon.test.ts` pins the
  permission list and the WAR list. ⚠ Edge doesn't document `_favicon`; checking it in a real Edge is an
  owner step. If Edge doesn't serve it, no icons appear (there is no fallback that touches the network).
- **Capture** (`src/background/icon-capture.ts`): after a fill the extension delivered of an item
  saved for the page (popup or inline `match` fills, `fill.ts` `afterFill`; never "Fill once" for a
  sibling or a TM-R25 manual fill) or a save/update it committed (`save.ts` `afterSave`, the stash's
  `icon` target), and only for the **top frame of an https page**:
  - standalone: `VaultSession.iconWanted` (host rule, writable, no icon or one older than 30 days)
    first, and `_favicon` is read only if it says yes; paired: no pre-check, the daemon decides;
  - `_favicon` is asked at `size=64`; `size=32` only if that request fails or gives nothing usable
    (error, non-2xx, empty, over the cap);
  - the answer is capped at 32 KiB (header and stream) and compared byte for byte with `_favicon` of
    `https://pvault-default.invalid/` **at the same size** (the browser's default icon, read once per
    size per worker): equal, or no default to compare with, = nothing stored (an answer equal to the
    64 px default is not retried at 32);
  - then standalone `VaultSession.setItemIcon` (the core re-checks everything, re-encodes the PNG and
    rate-limits: 1 per item per minute, 20 per 10 minutes) and the new device state is persisted;
    paired the NM kind `set_item_icon {vault_id, item_id, page_url, png}` (png base64url without
    padding, like every protocol-2 binary field, ≤ 32 KiB) → result `{written}`; `item_icons` (≤ 40
    items) answers result `{icons: [{vault_id, item_id, width, height, rgba}]}` (width == height, 64
    or 32 for a legacy icon; rgba base64url of width × height × 4 bytes, checked before use), errors in
    the usual `error` envelope.
  - A legacy 32×32 icon counts as stale (core), so the next matching fill replaces it with a 64 px one
    (standalone: `iconWanted` says yes; paired: the daemon decides).
  - Fire-and-forget: failures never affect the fill or save and are not logged (no hosts, no URLs).
    The standalone write is an async WASM call, during which the session answers synchronous calls
    with `busy`; the offscreen handlers wait for it like for an HIBP step (`iconWriteSettled`, ≤ 5 s),
    so the next page's match (e.g. the TOTP offer after a login fill) isn't lost to it.
    Never `tab.favIconUrl`, never the page's `<link rel=icon>`, nothing sent to the page.
- **Display** (`src/popup/icons.ts`, `src/shared/item-icon.ts`): the popup's **search result rows**
  (rows whose `icon` key is non-null; not a result "Not saved for <host>", whose row offers the "Fill
  anyway?" warning) and the **item quick view header**. The letter tile is drawn
  first and swapped for a `<canvas>` (`ImageData`; no blob:/data: URLs, no CSP change) once the row is
  visible. The canvas keeps the tile's classes (CSS 26 / 28 px) and its backing store is that size ×
  `devicePixelRatio`; the stored 64×64 (or 32×32) pixels go onto an off-DOM canvas and are drawn
  scaled with `imageSmoothingEnabled = true`, `imageSmoothingQuality = "high"` (`paintIcon` in
  `src/shared/item-icon.ts`), and drawn again when `devicePixelRatio` changes (`matchMedia`
  resolution listener: another monitor, zoom). Never `image-rendering: pixelated` or nearest
  neighbour (a unit test scans `src/` and `static/` for it). The header shows the letter instead while a confirmation sheet is open in the view ("Fill
  once", the warning before filling a login not saved for the page, the D24 master-password prompt;
  any content in the view's sheet slot) and for an item that doesn't match the page in this fill
  context (a sibling, a search result "Not saved for <host>"), and for the "New (unconfirmed)" view
  (`headerShowsIcon` in `src/popup/item.ts`). Pixels come from `vault.itemIcons` (≤ 40 per request; standalone `VaultSession.itemIcon`,
  paired NM `item_icons`) and are kept in the popup's memory by icon key, dropped on lock (a
  generation counter drops answers that arrive after the lock). The title
  and mono host stay next to the icon.
- **Letters only** (security surfaces, ICONS brief): the popup's match rows (the match list carries no
  icon key), the in-page inline dropdown, the save bar and save/update panel, passkey bubble and
  window, pairing, the rotation side panel and the "New (unconfirmed)" quick view, approvals/sheets,
  unlock and re-auth. A source-scan test (`item-icon.test.ts`) fails if any of those files starts to
  draw or fetch icons.
- **Remove icon:** not in the extension (remove-only lives in the desktop editor; the popup has no edit
  screen). `VaultSession.removeItemIcon` is typed in `wasm-api.ts` but unused.

## Paste (D72)

Spec: `docs/spec/paste.md` §4–§6, §8.5, §8.6, §9, §10; `api.md` §18.5–§18.6; `crypto.md` §23.5.

- **Popup "Paste" tab** (`src/popup/paste.ts`, next to "Logins"): composer (text, or a file when standalone;
  "To all my devices" or one device by name from `paste-devices` (api §18.5a; paired: the desktop app's
  `paste_devices`), lifetime, Secret (switches one-time on and 10 min), one-time, pin, title), the list
  (pinned first; sender, age, lifetime left, kind/size, badges; Secret masked `••••••` until Reveal, 30 s;
  one-time pastes "One-time paste from …" with Take; Copy, Show all, Open link (http/https, a click), Save as…,
  Pin, Lifetime, Delete), and the device's settings. It lists again when the worker bumps `pv_paste_seq`
  (storage.session, a counter only). The pure rules are in `src/shared/paste.ts`.
- **Paired** (`src/background/paste.ts`): the desktop app's `paste_list`, `paste_get` (reveal), `paste_send`
  (+ `paste_pin` for the composer's pin), `paste_take`, `paste_pin`, `paste_expiry`, `paste_delete`; refreshes on
  `pastes_changed`. Files show "Open in the desktop app"; notifications and auto-copy are the desktop app's.
- **Standalone** (`src/offscreen/paste-host.ts`, `paste-socket.ts`): the WASM core does everything (pvault-wasm
  `client/pastes.rs`). After an unlock: root (rollback = the alert, no lock; needs-reset = a banner with
  Reset), first list (never notifies or copies), then `wss://…/v1/ws?n=<nonce>`: the worker maps the handshake
  to the nonce in `webRequest` and the token goes only after an `ok` verdict. Close 4403 locks
  (`session_ended`), 4401 refreshes and reconnects, others back off 1 s → 30 s ±20 % (≥ 1 s, reset after 60 s
  alive); no frame for 90 s drops the socket, and the server's `{"t":"alive"}` with every ping (api §18.5)
  keeps a quiet one up. Chromium reports a WebSocket handshake to `webRequest` only with a host permission
  for the socket's origin: prod has `wss://vault.example.com/*` (api §18.6), dev the dev API's ws origin.
  Without a verdict (`unseen`) the extension polls `GET /v1/pastes` every 15 s while unlocked; the e2e
  variant `PVAULT_WS_PERMISSION=0` leaves the permission out to cover that.
- Notifications (`chrome.notifications`, opt-in; `notifications` is an optional permission asked for when the
  owner turns them on): sender and kind only, Copy and Open. Auto-copy (opt-in): live
  nudges only, text only (the offscreen copy path writes text), a one-time paste only when sent to this browser.
  Secret copies get the 30 s clear; other paste copies are not cleared.
- Files up to the server limit: the popup hands the offscreen document a `blob:` URL of its own; uploads and
  downloads go in 8 MiB steps (`uploadPasteStep`, `pasteFileStep`), so a fill or a match runs between them.
  "Save as" is a `blob:` URL the offscreen document makes and revokes (on request, after 30 s, on lock).
  Previews: sniffed by the bytes (PNG/JPEG/GIF/WebP, no SVG), the header's sizes (a GIF's first frame and
  logical screen) ≤ 8192 a side and 16 Mpx, decoded by the browser in the offscreen document (first frame)
  into a still PNG thumbnail, kept for the unlock period; images up to 8 MiB preview on their own, larger ones
  on a click. Secret images only after Reveal (their thumbnails aren't kept); a Secret paste's title and file
  name are masked too.
- A socket `vault` nudge runs the vault's sync outside the worker's operation chain (`vault-nudge.ts`): a lock
  never waits for it; only a verification failure alerts and locks, a gone session locks, anything else waits
  for the next nudge. Reads that meet the sync (or a paste step) wait for it, and the worker retries a `busy`
  once.
- Context menus "Send selection / link / this page to my devices" (device defaults; ✓ or ! on the tab's badge;
  locked: opens the popup).
- Sender and target names come from the same device list ("another device" when unknown).
- Manifest: optional `notifications`; host permission `wss://vault.example.com/*` next to the https one; CSP
  `connect-src 'self' blob: <api> <api as ws(s)>`.
- Tests: `test/unit/paste-*.test.ts`, `ip-check.test.ts` (WebSocket handshakes); `e2e/paste.test.ts` (against the
  harness with its own device as the other client, `/__harness/paste/*`; live, incl. 100 s on `alive` frames,
  and polling in the variant without the ws permission), `e2e/paired.test.ts` (paired paste against the fake daemon).
