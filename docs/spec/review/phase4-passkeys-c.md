# Phase 4 passkey review C: the extension's passkey provider

Reviewer C, 2026-11-17, worktree at `31c8723` (detached). Scope: `crates/pvault-core/src/passkey/`,
`crates/pvault-core/src/client/passkeys.rs`, `crates/pvault-wasm/src/client/{session/passkey.rs,
js/passkey.rs,e2e_passkey.rs}`, and in `extension/`: `src/passkey/**`, `src/content/passkey.ts`,
`src/background/passkey.ts` (+ its hook-up in `background/index.ts` and `senders.ts`),
`src/offscreen/passkey-host.ts`, `src/pages/passkey.ts`, `static/pages/passkey.html`,
`src/platform/windows.ts`, the manifest's content-script entries. Requirements read: TM-R26, TM-R27,
D5b, D24, data-model §2.4 rules, the §2.4 implementation-feedback row, crypto.md, WebAuthn L3, api.md §5.5
(merge). I read the code, not the hand-off notes or commit messages.

Proof tests (each one **passes**, and a pass shows that the weakness is real; data is synthetic):

- `extension/e2e/review-p4c.test.ts` (P4C-1, P4C-2, P4C-3), real server + Chromium:
  `PVAULT_E2E_FILES="review-p4c.test.js" npm run test:e2e` (env as in `extension/README.md`).
- `extension/test/unit/review-p4c.test.ts` (P4C-4): `npm run test:unit`.
- `crates/pvault-wasm/src/client/review_p4c.rs` (P4C-5), hooked into `client/e2e.rs`:
  `cargo test -p pvault-wasm --all-features p4c_5`.

## Findings

| Id | Sev | Where | What | Why it matters (attack) | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| P4C-1 | **medium** | `extension/src/background/passkey.ts:182` (locked → `NATIVE`), `:203` (`g.ids.length === 0` → `NATIVE`), `extension/src/passkey/main-world.ts:68,91` (`native()` re-runs the browser's call on the page's **original** options object) | The extension answers "native" at once when the vault is locked or holds no passkey that matches the RP ID and `allowCredentials`, and opens its window otherwise. The page can tell the two apart with no user action: on "native" the shim calls the browser's `get`/`create` with the page's own object, so the page's getters run a second time; on "window" nothing re-reads it. The page then aborts (`AbortSignal`), and the worker closes the window it just opened. The module docs and TM-R26's implementation row say the native path "reveals nothing about the vault"; it reveals exactly that. WebAuthn L3 §14.5 (credential-ID privacy) forbids revealing which credentials exist before the user consents. | Any https page learns (1) the extension is installed and the vault unlocked or locked, and (2) whether the vault holds a passkey for its own RP ID. Worse, with `allowCredentials` it tests up to 256 credential ids per call, so a site can tell **which of its accounts** this browser holds (deanonymising a logged-out or private-mode visitor). The only visible trace is a window that flashes for a moment. | `review-p4c.test.ts` "P4C-1": an unknown id reads the getter twice, the stored id once (with `AbortError`), with no click. After `lock()` the stored id reads twice. | Make the outcome independent of vault contents until the user acts. When unlocked, always open the window (with "No passkey for this site here, use another device" when nothing matches) and go native only on the user's choice; when locked, either do the same ("Unlock / use another device") or always go native, but never decide on candidates. Also hand `native()` a copy that the page can't observe (build a fresh options object from the serialised JSON, not the original), so no getter channel remains. |
| P4C-2 | **medium** | `extension/src/pages/passkey.ts:107` (the primary button gets focus at once), `extension/src/platform/windows.ts:13` (`focused: true`), `extension/src/content/passkey.ts` / `background/passkey.ts` (no focus, visibility or user-activation check on the calling document), `background/passkey.ts:225` (a newer request in the tab replaces the old window) | The confirm window opens focused with "Sign in" / "Save passkey" focused and active at once, so a single Enter or Space, with no click and no delay, is the "user presence". Nothing checks that the calling document has focus or is visible (Chromium's own WebAuthn refuses an unfocused page with `NotAllowedError`). The page can also re-request in a loop: each request closes the old window and opens a new focused one. | Keyjacking: a page (or a hidden/background tab, or a delegated cross-origin frame) times a request while the owner is typing, for example in a chat box or a "type the word" form. The window takes focus and the next Enter/Space signs an assertion (UV = 0) for the page's RP ID, which may be a parent domain. That covers a user-content subdomain or a taken-over subdomain asserting for `example.com` with a challenge it fetched from `example.com`: account takeover wherever the RP accepts UV = 0 ("preferred", the default). Create works the same way (vault pollution). TM-R26's "user verification prompt per use" would have prevented it, see concern C1. | `review-p4c.test.ts` "P4C-2": the window's `activeElement` is `pk-confirm`, and `keyboard.press("Enter")` right after it renders returns the credential to the page. Headless Chromium reports every tab focused, so the background-tab half is code reading (no `hasFocus`/`visibilityState`/`userActivation` use anywhere in the passkey path). | Don't focus the primary button; focus the window body or "Cancel". Arm the confirm button only after a short delay (≈ 500 ms–1 s after the window is visible and focused, re-armed on every refocus, as browsers do for permission prompts). Refuse (native/`NotAllowedError`) when the calling document isn't focused and visible: check `document.hasFocus()`/`visibilityState` in the isolated content script, or better, the tab's `active`/window `focused` state in the worker. Rate-limit requests per tab (e.g. one window per tab per few seconds after a cancel). |
| P4C-3 | low | `extension/src/background/passkey.ts:306` (`fail`: `reauth_locked` → `NotAllowedError`, no lock), `PasskeyDeps` has no lock hook; contrast `fill.ts:357` / `save.ts:229` | The third wrong MP in the passkey window doesn't lock the vault, unlike fill and save (P4B-6: "the third wrong MP locks"). The session keeps `reauth_failures = 3`, so every later UV/D24 use (passkeys, sensitive fills) is `reauth_locked` until the owner locks by hand; the window text says so. | Someone at an unlocked, unattended device gets three MP guesses (same budget as elsewhere), but the vault stays open afterwards for everything that doesn't need the MP: non-sensitive passkeys, fills and copies. The policy says it should lock. | `review-p4c.test.ts` "P4C-3": three wrong MPs, the page gets `NotAllowedError`, the state stays `unlocked`. | Give `PasskeyDeps` a `lockNow` and call it on `reauth_locked` (in `fail`), as `fill.ts` and `save.ts` do. |
| P4C-4 | low | `extension/src/background/passkey.ts:273` (`abortDocument`), `:225` (replacement), `onLock`, timeout, versus `confirmCreate` `:316` (the WASM call isn't cancelled and the pending isn't marked busy) | Once the owner confirms a create, `passkeyCreate` runs to its commit even if the request ends meanwhile (the page's abort, a newer request in the tab, the 5-min timeout, a lock arriving after the commit). The page gets `AbortError`/`NotAllowedError`, and the vault keeps a credential the RP never registered. A second `passkey.answer` for the same token while the first is running (a double submit, or a retry after a slow `transport` error) makes a second credential. | Orphaned passkeys accumulate in logins. With "same account" placement (`passkey_account`), later creates for that account add to the same login, and the get window lists credentials the RP rejects. The page can trigger it deliberately (abort right after the click). No secret leaks. | `test/unit/review-p4c.test.ts`: abort during the confirmed create → `AbortError` for the page, and the vault call completed; two confirms → two `passkeyCreate` calls. | Mark the pending request "committing" on the first confirm and refuse further answers and aborts; once committing, deliver the credential (the browser lets a resolved credential win over a late abort) or, if the page is gone, remove the credential again (an item edit). |
| P4C-5 | low | `crates/pvault-core/src/client/passkeys.rs:316` (`passkey_assert` takes the **first** login with the credential id), `crates/pvault-wasm/src/client/session/passkey.rs:280` (`no_match` when it isn't the one picked) | Two logins can hold the same credential id: a merge conflict copy (api §5.5 makes the local version a new item with the same `passkeys`), a duplicated or imported item, or a co-writer in a shared vault. The window lists both, and picking the one that isn't first fails with `no_match` (`NotAllowedError`). On mobile, `passkey_assert(credential_id)` silently uses whichever comes first. | A shared-vault co-writer can plant a login with your credential id and their own key in an earlier vault: your sign-ins fail (extension) or sign with their key (mobile; the RP rejects it). It's denial of service, not impersonation. A plain sync conflict on a passkey login breaks one of the two copies by itself. | `client::e2e::review_p4c::p4c_5_duplicate_credential_id_shadows_a_candidate`: the same parts in two logins, two candidates, and exactly one `passkey_get` fails with `no_match`. | Make `passkey_assert` take `(vault_id, item_id)` and assert from that login (the session already knows it). For credential-id-only callers (mobile), prefer the owner's own vaults and refuse an ambiguous id rather than taking the first. Optionally have conflict copies drop `passkeys` (keep them on the merged item only). |
| P4C-6 | low | `crates/pvault-core/src/passkey/mod.rs:192` (`cross_origin` = frame vs top only), `extension/src/background/passkey.ts:190` (delegation is required only then) | `crossOrigin` and the delegation requirement compare the frame with the top page only. WebAuthn (and the browser's permissions policy) look at the whole ancestor chain: a frame same-origin with the top but nested inside a cross-origin frame (A → B → A) is `crossOrigin: true` and needs delegation at every level. Fenced frames (where WebAuthn is off) are treated the same way. | B (an ad or widget frame) can embed a page of A that calls `get`/`create` on load and have it answered without A delegating to B. The clientDataJSON says `crossOrigin: false`, which misleads RPs that use it for framing decisions. Practical impact is small: the inner page is A's own code. | Code reading (the worker gets only `sender.url` and `sender.tab.url`). | In the worker, walk the frame chain with `webNavigation.getAllFrames` (`parentFrameId`) and treat the request as cross-origin if any ancestor isn't same-origin. Require delegation for that case, and refuse fenced frames (`sender.documentLifecycle` / `frameType`). |

## Concerns for the owner (decisions or spec choices that look risky; not findings)

- **C1. UV policy vs TM-R26.** TM-R26 says "User verification prompt per use". The implementation
  (and its "owner to confirm" row) asks for the MP only when the RP requires UV or the login is
  sensitive, otherwise one click (UP, UV = 0). That's honest about the flags, but it makes the click the
  whole defence, and P4C-2 shows the click can be stolen. If you keep click-only, fix P4C-2 first. A
  cheaper per-use verification than the MP (a PIN, OS biometrics through `chrome.webAuthenticationProxy`
  in the future) would restore TM-R26 as written.
- **C2. Page-controlled text in extension UI and in the vault.** `user.name` (≤ 1024 bytes, any code
  points including bidi controls) is shown as "Account: …" in the confirm window, and `rp.name` becomes
  the new login's **title** (shown in the popup and the item list). The RP ID line comes from the checked
  RP ID, so the security decision is right, but a page can title its login "PayPal" or put RTL tricks in
  the account line. Consider stripping controls and bidi characters, capping the length, and titling
  new logins with the RP ID (keep `rp.name` as a note).
- **C3. The shim lives in the page's realm** (accepted residual in TM-R26's row). A page can disable or
  replace it for itself. Also, if a page script runs before the handover message is dispatched, it can post the marker with its own port first,
  and then the shim adopts the page's port; that only spoils the page's own requests (the worker still
  takes the origin from the browser). Fine as long as nothing ever trusts data coming back over the port.
- **C4. Shared vaults and passkeys.** Co-writers of a shared vault can read passkey private keys and
  plant passkey logins for any RP ID (P4C-5 is one consequence). That's inherent in sharing, but worth
  stating in the sharing UI: sharing a login with a passkey shares the account.
- **C5. The MP crosses the worker as a JS string** (window → worker → offscreen) and can't be wiped
  there. That's the same as the other MP paths (P4B-era), not new, but the passkey window adds one
  more place.

## What I checked and found sound

- **RP ID check** (`check_rp_id`): A-label normalisation via the WHATWG parser, ports, schemes, paths,
  `@`, trailing dots and IP literals refused, PSL (ICANN + private, e.g. `github.io`) applied to the RP
  ID, suffix test on a label boundary, the **frame's** host used, never the top's. Unicode RP IDs end up
  as A-labels, and the confirm window shows that form.
- **Caller from browser data**: `sender.url` / `sender.tab.url` only; `classifySender` drops
  opaque-origin senders (`sender.origin` ≠ URL origin, so CSP-`sandbox`ed and sandboxed-iframe documents
  never reach the flow), non-active document lifecycles (prerender, bfcache), and non-http(s) URLs.
  Content scripts match `https://*/*` only, with no `match_about_blank`/`match_origin_as_fallback`, so
  `about:blank`, `data:`, `blob:` and `srcdoc` frames get the browser's own WebAuthn. https is required
  of the frame and the top. A subframe without a top URL goes native.
- **clientDataJSON**: L3 member order and CCDToString escaping; `origin`, `crossOrigin`, `topOrigin`
  only from `Caller`; the challenge is the only page value. `topOrigin` only when cross-origin.
- **Options**: serialised once at entry in the MAIN world (each member read once), sent as JSON, parsed
  strictly in Rust with size bounds (64 KiB, challenge ≤ 1024, user id 1–64, ≤ 256 descriptors),
  re-parsed and re-checked at every step (preflight, create, candidates, get), never trusted from the
  window. Extension inputs other than `credProps` are dropped.
- **Messaging**: MessageChannel handed over at `document_start` in a data-less message, `event.source
  === window`, capture listener registered before page scripts, `stopImmediatePropagation`; strict
  shapes on every hop (`hasExactly`, bounded strings); the worker takes no URL from any message; the
  confirm window is a non-web-accessible extension page whose messages are accepted only from the tab
  `windows.create` returned, with a per-request random token; the popup and content scripts can't send
  `passkey.answer`.
- **Binding a confirmation to its request**: the window answers by token; `passkeyGet` re-derives the
  candidates from the stored options and the browser URLs and requires the picked `(vault, item,
  credential)` triple to be among them; `get_assertion` refuses a reference whose RP ID or credential id
  doesn't match the secret. A credential of one RP or item can't be used for another.
- **UV**: UV = 1 only after `verify_mp` checked the MP in the same call (device key blob opened with the
  re-derived KEK), sharing the 3-try counter; `required` without MP is refused; D24 sensitive logins need
  the MP for get and for adding a passkey.
- **Lock during a request**: `onLock` finishes every pending request; WASM calls after a lock fail
  `locked` → `NotAllowedError`; the window closes. (Commit-after-lock is P4C-4.)
- **Authenticator encoding**: `authenticatorData` = rpIdHash ‖ flags ‖ counter 0 ‖ (AAGUID 0 ‖ u16 BE
  length ‖ credId ‖ COSE_Key); flags UP, UV only when verified, BE = BS = 1, AT on registration only;
  COSE EC2 key in CTAP canonical order (1, 3, -1, -2, -3), attestation object `{fmt:"none", attStmt:{},
  authData}` in canonical order; assertion = ECDSA P-256/SHA-256 (RustCrypto `p256`, RFC 6979) over
  `authData ‖ SHA-256(clientDataJSON)`, DER. Verified independently by webauthn-rs (`e2e_passkey.rs`)
  and by WebCrypto in the browser e2e. Only maintained primitives (`p256`, `sha2`, `ciborium`); no
  home-made constructions.
- **Key material**: keys from the OS RNG; PKCS#8 handled as `SecretDocument` → `SecretBytes`;
  `SigningKey` zeroizes on drop; private keys never leave WASM; the window and content script see only
  public metadata and the response JSON.
- **Data model**: `PasskeyRef`/`PasskeySecret` written in pairs, `passkeys_consistent` (same id set, no
  duplicates within a login) checked before use and before adding; archived/trashed/newer-reader logins
  never offered; sign count 0 and no write on assertion. api §5.5: `passkeys` / `passkey_secrets`
  merge per element by `credential_id` (three-way, so a deletion on one side survives).
- **Native fallback when locked**: nothing about the vault goes to the page beyond what P4C-1 describes;
  `conditional`/`silent` mediation is left to the browser.

## Resolution: P4C-1..P4C-6, C1–C5 (fix-passkeys, 2026-11-17)

The proof tests are now regression tests that assert the fixed behaviour (same test names; the browser
test `review-p4c.test.ts`, the unit test `test/unit/review-p4c.test.ts`, the binding test
`client::e2e::review_p4c`). Core changes are additive (listed at the end).

| Id | Status | What changed |
|---|---|---|
| P4C-1 | **Fixed** | The shim reads the options **once** into a frozen snapshot (`serialize.ts` `snapshotCreation` / `snapshotRequest`: every WebAuthn L3 member read once, strings converted once, buffers copied, `extensions` deep-copied); the JSON for the extension **and the browser's own call on the native fallback** use it, never the page's object (WebAuthn calls with `publicKey`, `mediation`, `signal`; other top-level members of a mixed request are dropped). The worker decides native vs window only from vault-independent facts: a device is set up, the frame chain and its delegation, a cheap look at the options (`precheck`: RP ID = frame host or a parent domain, ES256 offered, not `cross-platform`). The vault is consulted only when the open window asks for its view; locked ("unlock from the toolbar", the window continues after the unlock), no matching passkey ("no passkey for this site") and the core's own refusals (PSL, sizes) are shown there, and only the owner's "Use another device", Cancel, the page's abort, a lock or the timeout end it. Test "P4C-1": an unknown id, a stored id and the locked vault each open the window, read the getter once and end `AbortError`. **Residual:** a page can tell that the extension is installed (the shim is a non-native function) and set up (our window opens; with no device the browser answers); with the vault's contents and lock state hidden, that is what remains. Cost: every WebAuthn request that passes the cheap checks (e.g. security-key 2FA sign-ins with `allowCredentials`) now shows our window first, and the owner picks "Use another device" |
| P4C-2 | **Fixed** | The window focuses its heading, never a button; "Sign in"/"Save passkey" and "Use another device" are disabled until the window has been focused and visible for 600 ms without a break (re-armed after every blur, `ui-guard.ts` `Arming`), and answer only to trusted events; Cancel always works. The worker refuses (NotAllowedError, like Chromium's own WebAuthn) a request unless the calling tab is the active tab of a focused, not minimised window (`tabs.get` + `windows.get`, no new permission); one open request per tab (a second from the same document is refused, one from a new document in the tab replaces it); a third cancelled request (cancel, window closed, abort, timeout, replaced) within 60 s refuses that tab for 60 s. While our window has focus the page's tab isn't in a focused window, so a page can't loop re-requests either. Measured: headless Chromium reports a background tab as not active, so the browser test checks both halves; the unit test covers `inForeground` and the cooldown. **UV (C1):** UV = 1 only with the `MP` typed in the window; a click is UP only (UV = 0). TM-R26's "user verification prompt per use" is read as "UV only when verified": stays an owner decision |
| P4C-3 | **Fixed** | `PasskeyDeps.lockNow`; `fail` calls it on `reauth_locked` (as fill/save). Tests "P4C-3" (browser: state `locked` after the third wrong MP) and the unit test |
| P4C-4 | **Fixed** | Create = `passkeyCreatePrepare(…, requestId)` (checks, MP, key, item edit; nothing written) → the worker re-checks that the request is still live (not aborted, replaced, timed out, locked) → `passkeyCreateCommit(requestId)`. A request that ends before the commit discards the prepared passkey (`passkeyCreateDiscard`). A second confirm while one runs gets the same promise (worker) and prepare/commit are idempotent per request id (WASM: a repeated commit answers the same JSON). Tests: unit "the page's abort during the confirmed create…" (no commit, discarded), "two confirms…" (one prepare, one commit); binding `p4c_4_create_is_committed_once_and_only_on_commit`. **Residual:** an abort that arrives while the commit request itself is in flight (between the re-check and the server's answer) still leaves the passkey in the vault; the page has its AbortError. Removing it again would be a second write racing a sync; left as is |
| P4C-5 | **Fixed** | New `Client::passkey_assert_from(Some((vault, item)), …)` signs with exactly that login's passkey; with `None` a credential id held by several logins is refused (`passkey_ambiguous`) instead of taking the first. The extension passes the owner's pick; the window lists each login. `passkey_assert` keeps its first-match behaviour (additive rule) and its docs point mobile callers to `passkey_assert_from`. Test `p4c_5_duplicate_credential_id_shadows_a_candidate` (a second login with the same id and **another key**: each pick signs with its own key; `None` → `passkey_ambiguous`) |
| P4C-6 | **Fixed** | The isolated script sends `location.ancestorOrigins` (read in the isolated world; no `webNavigation` permission needed, and it is the browser's own list for this document; a masked `"null"` entry counts as cross-origin). The worker requires it to end at the browser's top origin (else native) and treats the request as cross-origin if **any** ancestor isn't same-origin with the frame; delegation is then required (the frame's own `permissionsPolicy.allowsFeature` already reflects every level). The core's new `Caller::from_frame_chain` sets `crossOrigin` over the whole chain (`topOrigin` = the top page's). Fenced frames (`window.fence` non-null) go native. Tests: `passkey::tests::caller_cross_origin_over_the_frame_chain`, `p4c_6_cross_origin_over_the_ancestor_chain`, unit "P4C-6" (`frameChain`, `readAncestorOrigins`, `isFencedFrame`); the existing delegated-iframe browser test runs through the real `ancestorOrigins` |
| C1 | **Superseded (2026-11-17, owner via the lead: TM-R26 "UV prompt per use" as written)** | Every passkey create and assertion now verifies the user: the MP in the extension window (standalone) or the daemon's ConfirmMasterPassword prompt (paired, D65); UV = 1 only after it. Was: click = UP, MP = UV only when required. Commits on branch `d65-extension-pairing` (C2) |
| C2 | **Fixed** (display, title) | The window shows page-controlled text (`user.name`, item titles, vault names) with textContent only, without control, bidi or zero-width characters, cut to 64 characters (`displayText`); the RP ID shown is the core's A-label form (or the URL parser's for the locked view). New passkey logins are titled with the **RP ID**, not `rp.name`. The stored username stays `user.name` (it is the RP's account name) |
| C3 | Accepted | Unchanged: nothing from the port is trusted; the worker takes origins from the browser |
| C4 | Accepted | Inherent in sharing; P4C-5's fix means a planted duplicate no longer breaks or replaces the owner's own login |
| C5 | Accepted | Same as the other MP paths |

**Core API changes (additive, for a separate `core:` commit):** `passkey::Caller::from_frame_chain(frame_url,
top_url, ancestor_origins)` (`from_urls` = no ancestors); `passkey::PasskeyError::Ambiguous`
(`passkey_ambiguous`); `client::PasskeyPrepared` + `Client::passkey_create_prepare(req)` +
`Client::passkey_create_commit(prepared)` (`passkey_create` = both, unchanged behaviour);
`Client::passkey_assert_from(from, rp_id, credential_id, allow, client_data_hash, uv, reauth)`.

**Binding changes (`pvault-wasm`):** `passkeyCreatePreflight`, `passkeyGetCandidates`, `passkeyGet` take
`ancestorOrigins: string[]` after `topUrl`; `passkeyCreate` is replaced by `passkeyCreatePrepare(optionsJson,
frameUrl, topUrl, ancestorOrigins, mp, vaultId, requestId)` (sync), `passkeyCreateCommit(requestId)` (async)
and `passkeyCreateDiscard(requestId)`.
