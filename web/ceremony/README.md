# /ceremony page

The WebAuthn handoff page of api.md §4.5: Android opens `https://vault.example.com/ceremony#id=<id>`
in an Auth Tab / Custom Tab (and iOS in its fallback sheet), the page runs the YubiKey step in the
browser, and the app finishes the flow itself. Vanilla TypeScript (D10), no framework, no runtime
dependency. Served by `pvault-server` from `outbound.static_dir` (`GET /ceremony` → `ceremony.html`,
`GET /assets/*`) under the CSP of api.md §1.10.

## What it does

1. Reads the ceremony id from the URL **fragment** only (`#id=`, 22 base64url characters = 16 bytes).
   Missing or malformed → "link broken", and nothing is sent. Then `history.replaceState` drops the
   fragment from the address bar and the history entry (the id stays in memory for the POST and the
   callback), so a reload shows "no longer valid, start again in the app".
2. `GET /v1/ceremonies/{id}` and shows what is asked: the kind (or the step-up purpose), the device
   name, its platform, the **device fingerprint** (compare with the app for an enrolment), and until
   when the request is valid.
3. On **"Use security key"**: `navigator.credentials.create` (`signup_register`, `key_add`) or `get`
   (`enrol`, `stepup`, `login`) with the server's `options`, through
   `PublicKeyCredential.parse{Creation,Request}OptionsFromJSON` (or the page's own equivalent on an
   older browser). Everything in the options (`userVerification: "required"`, `hints:
   ["security-key"]`, attestation, extensions) is used as the server sent it.
4. `POST /v1/ceremonies/{id} {credential}` with the credential's `toJSON()` form.
5. Result:
   - **Registration**: shows `registered.credential_fingerprint` + `model` from **its own** POST answer,
     only when `registered.credential_id` equals the id of the credential its own `create()` returned,
     and waits for **"Back to the app"** (the app then shows the same two values for the user to
     compare: "Who answered a registration", TM-R53). Otherwise, and for any final error on its own
     POST (`410` above all), it says "Don't confirm a key in the app for this request; start again"
     and offers no way back. A registration that is **already satisfied when the page loads** shows no
     key at all ("already answered by a security key. Don't confirm any key in the app"): the page
     can't know whose key it was (review P78G-1/2). The Android app stops a registration whose page
     visit ended without the `ceremony-done` callback, so these views and a closed tab all end there.
   - **Assertion**: goes to `pvault-auth://ceremony-done?id=<id>` at once (same button as fallback).
   - Refused (`422 webauthn_failed`): the reason in words, and the button stays (the ceremony is still
     open). `410` expired/used, `404` unknown, `400` malformed: "start again in the app". Cancel or a
     timeout in the browser prompt: try again.

`afterSuccess()` in `src/logic.ts` holds the redirect rule, `ownRegistration()` the "own key" check.
Server-provided text (device name, platform, model, fingerprints) is `unicode-bidi`-isolated in
`ceremony.css`, so bidi controls in a name can't reorder the other rows (P78G-3).

**Sign-up through the handoff registers one key only** (review P78G-4, no change): the `POST` answer
of a `signup_register` ceremony carries `next` (the second registration ceremony) and
`registered_count`, but only the page sees that answer, and `GET` doesn't return `next`, so an app
can't continue to the second key. The page ignores `next` (shows, stores and forwards none of it). No
client signs up through the handoff (D41: one sign-up, then creation is closed), so the spec stays as is;
a client that wants it needs a spec change first. Headers: `Pvault-Client: web/<workspace
version>` on every request, `Pvault-Csrf: 1` on the POST. No `innerHTML` or other HTML sink (Trusted
Types), no inline script or style, no storage but one read-only IndexedDB read of the account theme the viewer cached on this origin (`src/theme.ts`; a missing database is never created; never from the URL), no cookies (`credentials: "omit"`), no logging, nothing
from another origin, no master password, no secret anywhere. The callback carries only the id, which is
not a bearer credential (§4.5).

## Look

Design board 15.1 S-Ceremony (1280) / S-Ceremony-Phone (390), one responsive page, dark only:
System C v2 tokens from `web/shared/tokens.css` (a copy of `design/tokens.css`) and the self-hosted
Space Grotesk + Fira Code from `crates/pvault-ui/fonts` (`web/shared/fonts.css`; SIL OFL 1.1, the
licence texts are published next to the fonts). Header = key mark, wordmark and the page's own host;
footer = "Served by your own Password Vault server.". Icons are SVG elements made with
`createElementNS`; styling is classes only (no `style` attribute, no `element.style`: CSP
`style-src 'self'`). What was built from the board, the deviations and what wasn't built:
`docs/DESIGN-IMPLEMENTATION.md`, "15.1 /ceremony".

## Build

Node 20. Everything pinned in `package-lock.json`.

```sh
cd web/ceremony
npm ci --ignore-scripts --no-audit --no-fund   # on the server: npm_config_cache=$PVAULT_TARGET_ROOT/<name>-cache/npm
npm run build                                  # → dist/ceremony.html + dist/assets/ceremony.<hash>.{js,css}
                                               #   + dist/assets/fonts/<Name>.<hash>.ttf + OFL texts
```

`build.mjs` is reproducible: the same sources and versions give byte-identical files (CI builds twice
in two directories and compares; the image build gives the same bytes too). Asset names carry the first
16 hex of the file's SHA-256, and the HTML has SRI (sha384) for both. The fonts are hashed the same
way and named by relative `url(fonts/…)` from the stylesheet, so the CSS hash (and its SRI) covers
them. The build refuses HTML sinks, `eval`, storage (except that one `indexedDB.open`, with no write, delete or new store), cookies, inline styles (`.style`, `"style"`)
and absolute URLs in the bundle (the SVG namespace name is the one allowed), and any `url()` in the
CSS other than its own hashed fonts. The font hashing and SRI helpers are shared with the viewer
(`web/shared/build-helpers.mjs`). This page's build has no `index.html` (the viewer, `web/viewer`, is
`/`; the image merges both) and no `bundle-manifest.json` (the owner's signed file, TM-R7).

`deploy/Containerfile` builds it in a `web` stage (`node:20-bookworm` pinned by digest, `npm ci
--ignore-scripts`) together with the viewer, and copies both to `/usr/share/pvault/web`, the server's
default `static_dir`.

## Test

```sh
npm run lint        # tsc: page, unit tests, e2e
npm run test:unit   # node:test on src/logic.ts: fragment, base64url, options/credential JSON, callback, texts

# e2e: a real pvault-server serving the built page + headless Chromium with a CDP virtual authenticator
export CARGO_TARGET_DIR=$PVAULT_TARGET_ROOT/<name>/target
cargo build --locked -p pvault-native --features transport --example ceremony-harness
npm run test:e2e    # or PVAULT_E2E_BUILD_HARNESS=1 npm run test:e2e
```

The e2e harness (`crates/pvault-native/examples/ceremony-harness.rs`, test only: fake gate, synthetic
account) signs up a Linux device with two synthetic YubiKeys, starts `enrol/begin` for an Android
device with `pvault-core`, and serves the server over plain HTTP on loopback. Playwright answers every
`https://vault.example.com` request from that server with its real status, headers and body, so the
page runs at the real web origin under the real CSP; any other origin is blocked. The tests check: the
enrolment handoff end to end (page → `POST` → callback → `status` satisfied → `enrol_finish_handoff`
ok), the exact CSP and other headers, the js+css pair plus only hashed fonts under `/assets/`, no CSP / Trusted Types violation, only same-origin requests with
the right headers and no query strings, a step-up's automatic return, a registration the server
refuses (the virtual authenticator isn't a YubiKey) and the registration success view (POST answer
replaced), expired / unknown / malformed ids, a cancelled prompt, and the page's own JSON conversion.
Chromium's virtual authenticator refuses `enforceCredentialProtectionPolicy`, so the registration test
relaxes that flag in the GET answer (the server requests credProtect but doesn't verify it, api.md §2).
On the server the Phase 4 Playwright Chromium (`p4-cache/ms-playwright`) is used read-only; CI uses
Debian's Chromium (`PVAULT_CHROMIUM`).

`e2e/design.test.ts` renders every reachable state (design 15.1) at 1280×800 and 390×844 and checks
the fonts loaded (`document.fonts`), no CSP / Trusted Types violation, no inline style, no
horizontal overflow and the real host in the header; `PVAULT_E2E_SHOTS=<dir> npm run test:e2e` also
writes a screenshot per state and size there.

`cargo test -p pvault-server --test misc_static` also serves the built `dist/` through the real
static routes (CSP, asset paths, SRI, no inline script/style); it skips when `dist/` is missing unless
`PVAULT_CEREMONY_DIST_REQUIRED=1` (CI). CI: `.github/workflows/ceremony.yml`.

## Deploy

The page is baked into the server image. After the change is merged, the owner redeploys on the server:

```sh
sudo bash deploy/setup.sh
```

Then `https://vault.example.com/ceremony#id=…` serves it (from a listed vault-client node).
