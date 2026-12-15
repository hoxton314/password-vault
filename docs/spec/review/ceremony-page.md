# Review: the `/ceremony` WebAuthn handoff page (reviewer F, 2026-11-17)

Scope: `git diff d604820..1c57fd1` (`web/ceremony/`, `deploy/Containerfile` web stage,
`.github/workflows/ceremony.yml`, `crates/pvault-server/tests/misc_static.rs`, the test-only harness
in `crates/pvault-native/{tests/support,examples}`, api.md §16 row), read against api.md §1.4, §1.5,
§1.9, §1.10, §2, §4.4, §4.5, §4.9, §4.11, threat-model TM-R6/R7/R12/R53 and the server's
`routes/signup_webauthn/ceremony.rs` + `routes/misc/statics.rs`.

Proofs: `web/ceremony/e2e/review-p78g.test.ts` (uncommitted, skipped by default; run with
`P78G_RUN=1 npm run test:e2e`). Both tests fail today against the real server + page (output below).
The existing suite passes (unit 12/12, e2e 7/7, lint clean, two builds byte-identical).

## Findings

### P78G-1 — High: a registration already satisfied on page load shows the answering key as the one to confirm

- **Where:** `web/ceremony/src/main.ts` `ready()`, the `c.satisfied` branch (`registeredFacts(c.registered)`
  + "Back to the app"), fed by `GET /v1/ceremonies/{id}` → `registered`.
- **Problem:** api.md §4.5 "Who answered a registration" (handoff) says the page shows
  `credential_fingerprint` + `model` **from its own `POST` response**, or the error if its POST was
  refused. The page also shows them from the `GET` when the ceremony is already satisfied at load,
  with a neutral "This request was already answered." It cannot know who answered.
- **Scenario (TM-R53):** a stranger past the gate learns the id and answers the `key_add` /
  `signup_register` ceremony with their own YubiKey. The owner then (re)loads the handoff page
  (Custom Tab reload, reopening the link, or opening it late). The page shows the stranger's model and
  key fingerprint and a "Back to the app" button. The app GETs the ceremony, shows the same two values,
  and they match, so the owner confirms and `security-keys/finish` adds the stranger's key. The one
  normative client control against TM-R53 is turned into a confirmation of the attack; the accepted
  residual was "the owner skips the comparison", not "the comparison passes".
- **Proof:** `P78G-1` (GET answer = the server's real one with `satisfied: true` and a stranger's
  `registered`): page text is `This request was already answered. / Security key YubiKey 5 NFC / Key
  fingerprint dead beef 0bad f00d / Back to the app`; no warning.
- **Fix:** for a registration that is satisfied on load, don't render `registered` at all. Show an
  error: "This request was already answered, maybe not by your key. Don't confirm any key in the app;
  start again there." (and no "Back to the app", or one under that warning). Only facts from this
  page's own successful `POST` are shown; additionally require `registered.credential_id` to equal the
  page's own `credential.id` (rawId), else the same "don't confirm" error (cheap defence in depth,
  matches the §4.5 rule for clients that ran WebAuthn themselves). A legitimate reload after the
  owner's own success then costs one restart, which is the right trade.
- **Resolution (2026-11-17, fixed):** a registration satisfied on load shows only "This request was
  already answered by a security key. Don't confirm any key in the app; start again there.": no
  fingerprint, no model, no "Back to the app". After its own `POST` the page shows `registered` only
  if `registered.credential_id` equals the base64url of its own `create()` credential's `rawId`
  (`ownRegistration()` in `logic.ts`); otherwise the same "don't confirm" stop. Proof un-skipped (now
  part of `npm run test:e2e`, passes); `ceremony.test.ts` covers a mismatching `POST` answer too.

### P78G-2 — Medium: a refused or lost registration POST says "Nothing was confirmed" instead of "don't confirm in the app"

- **Where:** `main.ts` `answer()`, final `ApiFailure` branch (`"Nothing was confirmed. You can close this
  page."`), and the non-final network branch that retries.
- **Problem:** for a registration, `410 ceremony_expired` on the page's own POST is exactly the TM-R53
  signal ("a 410 on its own POST means stop", §4.5). The page says "expired or already answered. Start
  again in the app. Nothing was confirmed." with no instruction about the app. On return (closing the
  tab; there is no button) the Android app GETs the ceremony, finds it satisfied with the stranger's
  key and asks the user to confirm it "matches the page", which showed nothing. "Nothing was
  confirmed" is also false in the lost-response case: a POST that reached the server but whose answer
  was lost shows "Could not reach Password Vault", the retry gets 410, and the user's own key was in
  fact registered.
- **Proof:** `P78G-2` (POST answered `410 ceremony_expired` after a real `create()`): text is `This
  request has expired or was already answered. Start again in the app. / Nothing was confirmed. You
  can close this page.`
- **Fix:** for `key_add` / `signup_register`, any final POST error says "Don't confirm a security key
  in the app for this request; start again there." Drop "Nothing was confirmed" (say "This page didn't
  register a key"). App side (not in this diff, owner note): a registration whose handoff returned
  without the `ceremony-done` callback should stop rather than show `ConfirmKey`.
- **Resolution (2026-11-17, fixed):** for `key_add` / `signup_register` any final error on the page's
  own `POST` adds "Don't confirm a key in the app for this request; start again." and "This page
  didn't register a key" ("Nothing was confirmed" is gone; assertions say "You can close this page").
  App side (Android): `Handoff.openAndWait` now reports whether the visit ended with this ceremony's
  exact `pvault-auth://ceremony-done?id=<id>` (Auth Tab `RESULT_OK` URI or the return activity), and
  `CeremonyChecks.verdict(..., viaCallback)` turns a satisfied registration without it into `Stop`
  with the same words, never `ConfirmKey` (JVM test `ReviewP78GTest`). The page's success view tells
  the user to return with the button. Proof un-skipped, passes. iOS fallback: not changed here.
- **Resolution, iOS (2026-11-17, fixed):** `HandoffFlow.verdict` (`apps/ios/PasswordVault/Ceremonies.swift`)
  throws `SecurityKeyError.stopped` with the same words (`HandoffFlow.dontConfirm`, shown as is) for a
  satisfied `key_add` / `signup_register` whose sheet came back closed instead of through this
  ceremony's exact `pvault-auth://ceremony-done?id=<id>` (any other callback already stops before the
  `GET`), so Account → Security keys never offers "It matches". Assertions keep P78A-9 (a closed sheet
  → ceremony `GET`). Tests in `apps/ios/Tests/CeremonyFallbackTests.swift`; README "Ceremony fallback"
  and owner device check 2 updated.

### P78G-3 — Low: Unicode format characters in device names are rendered unisolated

- **Where:** `main.ts` `header()` → `row(dl, "Device", c.deviceName)`; server name checks use
  `char::is_control` (Cc only: `routes/auth/devices.rs`, `signup_webauthn/wire.rs`,
  `recovery/handlers.rs`), so U+202E / U+2066–2069 / zero-width characters pass.
- **Problem / scenario:** a device name chosen by whoever created the ceremony (an MP holder starting
  an `enrol`) can visually reorder or hide parts of its own row ("Pixel 9" that reads as something
  else). It cannot reach the fingerprint row (separate block, `textContent` only), so the fingerprint
  check still holds; this is presentation only.
- **Fix:** `.facts dd { unicode-bidi: isolate; }` in `ceremony.css`; optionally reject `Cf` in names
  server-side (spec change: owner).
- **Resolution (2026-11-17, fixed):** `.facts dd` is `unicode-bidi: isolate` (`plaintext` where
  supported), `.facts dd.fp` is `direction: ltr; unicode-bidi: isolate`. e2e test: a device name with
  U+202E / U+2066 stays in its own row, the rows keep their DOM order and the fingerprint row's text is
  unchanged and left to right. Server-side `Cf` rejection: not done (spec change, owner).

### P78G-4 — Low (functional, not security): `signup_register` over the handoff drops `next`

- **Where:** `main.ts` `done()` ignores the POST answer's `next` / `registered_count` (api.md §3).
- **Problem:** the next sign-up registration ceremony is returned only to the page, and the app has no
  other way to learn it (`GET` doesn't return it), so a handoff sign-up can't register the second key.
  No Android sign-up uses the handoff today; it matters if one ever does. Not a leak: nothing of `next`
  is shown, stored or put in the callback.
- **Fix:** decide in the spec how a handoff sign-up gets `next` (e.g. the app re-polls a sign-up
  endpoint) before any client uses it; until then, leave the page as is.
- **Resolution (2026-11-17, no code, by decision):** documented in `web/ceremony/README.md`: a sign-up
  through the handoff can't register the second key (`next` reaches only the page), no client uses
  it (D41: one sign-up, then creation is closed), and the spec stays as is until a client needs it.

## Checked and holds

- **Id handling:** read from the fragment only, `URLSearchParams`, exactly one `id`, 22 chars, canonical
  base64url, 16 bytes; malformed → no request at all (e2e). Not in a query, storage, cookie, log or
  console. `Referer`: `<meta name="referrer" content="no-referrer">`, the `Referrer-Policy` header and
  `referrerPolicy: "no-referrer"` on fetch. Server access log uses the route template (§1.9); the
  passwords vhost has no Caddy `log` directive. `hashchange` forces a reload, so an old ceremony can't
  answer or redirect for a new id.
- **Requests:** same-origin `fetch` only, `credentials: "omit"` (the future `__Host-pvault` cookie is
  never sent), `cache: "no-store"`, `redirect: "error"`, `Pvault-Client: web/<version>` on both,
  `Pvault-Csrf: 1` on the POST (e2e asserts all of it).
- **CSP / Trusted Types:** the e2e runs under the server's real header (byte-equal to §1.10) and sees no
  violation. DOM is `createElement` + `textContent`; only constant `className`s and one constant
  `setAttribute("role")`; no style from server data (no CSS injection path); `location.href` gets a
  validated `pvault-auth://` URL (not a TT sink). Built bundle grep: no `innerHTML`, `eval`, `Function`,
  storage, `console`, absolute URLs; CSS has no `url()`/`@import`.
- **RP id / options:** `options` go to `parse*OptionsFromJSON` (or the polyfill, which only decodes
  `challenge`, `user.id` and descriptor ids and spreads the rest) unmodified; the page never builds or
  changes `rpId`, `userVerification`, `hints`, attestation or extensions. The browser binds the RP id
  to the origin; UV is verified by the server (`uv_missing`), so the page needn't re-check it (a
  malicious server is TM-R12's case, not the page's).
- **Kinds:** create for `key_add`/`signup_register`, get for `enrol`/`stepup`/`login`; titles and
  texts differ per kind and per step-up purpose (unknown purpose → generic text); the enrolment shows
  the device fingerprint with the "compare with the app / stop" warning. A kind/options mismatch could
  only come from the server.
- **"Who answered" on success:** facts come from the POST answer's `registered`
  (`credential_fingerprint` + `model`, the right fields), shown before any return; missing
  `registered` → "don't confirm it in the app"; refusals (`422`) show the reason and keep the button.
- **Callback:** exactly `pvault-auth://ceremony-done?id=<id>`, id re-validated in `callbackUrl`, no
  other parameter, no server-supplied URL is ever navigated to (no open redirect). Registrations never
  auto-redirect (e2e waits 500 ms), assertions do. A Custom Tab whose scheme another app claims learns
  only an already-used id, which is not a bearer credential.
- **Supply chain:** 4 dev dependencies, exact versions, 31 lockfile entries all from
  `registry.npmjs.org` with sha512 `integrity`; `npm ci --ignore-scripts` everywhere (esbuild's binary
  comes from its integrity-checked optional platform package); no runtime dependency, no CDN; SRI
  sha384 on the JS and CSS; build reproducible (verified: two builds byte-identical); the node image
  is pinned by digest, the same in the Containerfile and CI; CI uses no secrets and no Actions cache.
- **Containerfile:** the `web` stage copies only `Cargo.toml`, the lockfile, `build.mjs` and `src/`;
  only `/out/web/` (three files, created by root in the build stage, so not writable by the runtime uid) reaches the runtime image at
  `/usr/share/pvault/web`, which runs `--read-only` as `pvault`; nothing writable, no `index.html`, no
  `bundle-manifest.json`.
- **Test-only harness:** `ceremony-harness` is an `[[example]]` that `#[path]`-includes
  `tests/support`, and uses `pvault-server`'s `test-support` only through `[dev-dependencies]`; the
  image builds just `-p pvault-server -p pvault-whois -p pvault-admin` and refuses a `test-support`
  feature edge; `ci.yml` checks the same. `dev_server.rs` gains an optional `static_dir`, nothing in
  non-test code is relaxed. The e2e's `enforceCredentialProtectionPolicy` relaxation lives in the test's
  route override only.

## Owner notes

- P78G-1 and P78G-2 are page text/flow changes plus one comparison; no spec or wire change. P78G-2's
  app half (stop on a registration handoff that returned without the callback) belongs to
  `apps/android` (and the iOS fallback).
- The URL with the fragment lands in the browser's history (a Custom Tab shares Chrome's history, which
  Chrome Sync can upload). Single use + 5 min TTL make this minor; `history.replaceState` to drop the
  fragment after reading it would also make a reload land on "link broken", which suits P78G-1's fix.
- When the owner-signed `bundle-manifest.json` exists (TM-R7), it must list `ceremony.html` and both
  hashed assets.
- Not run here: `cargo test -p pvault-server --test misc_static serves_the_built_ceremony_page` (needs a
  server test build; CI runs it with `PVAULT_CEREMONY_DIST_REQUIRED=1`). The e2e covered the same
  headers against the real server.
- **Resolution (2026-11-17):** `history.replaceState` now drops the fragment right after the page reads
  the id (best effort: Chrome may already have recorded the first URL in its history); a reload shows
  "This link is no longer valid, or is incomplete or broken. Start again in the app." (e2e test).
