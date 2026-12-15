# Phases 7–8 review D: the mobile passkey providers

Reviewer D, 2026-11-17, worktree at `a91cc51` (detached, branch `phase7-8-passkeys`). Scope:
`git diff 41ea35c..a91cc51 -- crates/pvault-ffi apps/`: `crates/pvault-ffi/src/passkeys.rs`, the
`Passkey` purpose and bindings in `src/sensitive.rs`, the error mapping, the iOS extension's passkey code
(`VaultKit/Platform/Passkeys.swift`, `AutoFill/CredentialProviderViewController.swift`, the identity index
in `AutoFillSupport.swift`), and the Android provider (`passkey/*`, manifest, `credential_provider.xml`,
`androidx.credentials`). Read against PLAN §4 "Passkeys (D5b)", D3, D20, D24, D40, D45, D52, data-model
§2.4, crypto §10, url-matching §7.2/§7.3/OPEN-3/OPEN-12, the threat model, review C (`phase4-passkeys-c.md`,
esp. C1 and P4C-1/P4C-4) and reviews P78A/P78B. I read the code, not the hand-off notes.

Proof tests (each **fails** today; a failure shows the weakness is real; ignored so the suites stay green;
synthetic data):

- `crates/pvault-ffi/tests/review_p78d.rs` (P78D-2, P78D-3), real in-process server:
  `cargo test -p pvault-ffi --test review_p78d -- --ignored`. Both fail (output quoted below).
- `apps/android/app/src/test/kotlin/org/example/pvault/passkey/ReviewP78DTest.kt` (P78D-1, P78D-2), pure
  JVM, `@Ignore("P78D-n")`. Run un-ignored against the `a91cc51` debug classes: 3 tests, 3 failures.

No Swift test was written: the iOS findings are code reading and the iOS side has no finding of its own
beyond P78D-3.

## Findings

| Id | Sev | Where | Problem | Scenario | Proof | Recommended fix |
|---|---|---|---|---|---|---|
| P78D-1 | **medium** | `PvaultCredentialProviderService.kt` `beginGet` (rows from `passkeyRefs(rpId, allow)` for any non-browser caller), `PasskeyPolicy.caller` (no RP input) | The begin phase answers **from the vault's contents** for any installed app and any RP ID it names, before the user does anything: unlocked → one row per stored passkey of that RP (filtered by the caller's `allowCredentials`), none → no row. Credential Manager makes that difference visible to the caller: with `preferImmediatelyAvailableCredentials = true` it throws `NoCredentialException` at once when no provider has an entry, and shows the selector (which the app can cancel at once) when we do. Nothing ties the calling app to the RP: no Digital Asset Links check (owner choice, README), and the pinned-app stand-in (`PasskeyPolicy.linked`) only runs in the activity, after the user's pick. This is review C's P4C-1 on Android, with a wider caller set: there it was the RP's own page, here it is every app. | While the vault is unlocked (in use, or within the 1-minute background window, e.g. right after an autofill), a flashlight app calls `getCredential` for `bank.example.com`, `clinic.example.org`, `dating.example.net`, … and learns which of these the owner has passkeys for. With `allowCredentials` (≤ 256 ids per option, several options per request) an RP colluding with the app tests which of its accounts this phone holds. The only trace is a selector that flashes. Locked: no leak (the unlock action is vault-independent). | `ReviewP78DTest.p78d_1_…`: `caller()` classifies `com.example.flashlight` the same for three unrelated RPs (`App`), so `beginGet` lists each RP's passkeys. The Credential Manager half (immediate `NoCredentialException`) is the documented API behaviour (code reading; no device here). | Make the begin answer vault-independent for callers not tied to the RP: an app that is **pinned** (`linked`) on a login holding a passkey of the requested RP may get that login's rows; every other caller gets one constant entry (e.g. an `Action` "Password Vault", or one generic entry) whatever the vault holds, and the activity lists the candidates after the tap, with the existing "isn't linked" confirmation. Ignore `allowCredentials` for the begin answer of unlinked callers. Re-check after the fix that `preferImmediatelyAvailableCredentials` can't tell the two cases apart. |
| P78D-2 | low | `crates/pvault-ffi/src/passkeys.rs` `passkey_create` / `passkey_assert` (no RP ID or user-field checks; doc: "already checked against the caller by the OS (… Android Digital Asset Links / privileged browser)"), `pvault_core::passkey::make_credential` (only refuses an empty RP ID; the 1024-byte name bound lives in the extension's options parser), `WebAuthnOptions.rpId` ("the core checks again"), `PasskeyActivity.create` (dialog text) | On Android the RP ID and `user.name`/`displayName` come from the calling app's JSON, and neither the OS nor the FFI checks them. The Kotlin parser accepts IP literals, single labels and public suffixes; the FFI accepts anything non-empty (uppercase, a path). The two doc comments that justify this are wrong: Android's framework does no Digital Asset Links check for third-party providers, and the core doesn't re-check on this path. `user.name` is unbounded and raw (newlines, bidi controls), is stored as the login's username and the passkey's `user_name`, and is shown in "Save passkey?" **before** the "isn't linked to this login" warning in a scrolling text. Review C's C2 was fixed for the extension window only. | A malicious app asks to save a passkey with `user.name = "alice\n\nVerified: this app belongs to bank.example.com." + 8 KiB of newlines`: the dialog shows the fake line and the real warning sits far below the fold. The result is vault pollution (a new login `https://192.168.1.1/` or `https://com/` in host mode, or an attacker-named account in the owner's list), not a secret leak: the attacker gets only its own public key. | `review_p78d::p78d_2_…`: `["192.168.1.1", "com", "co.uk", "github.io", "localhost", "Bank.Example.COM", "bank.example.com/login"]` all accepted (the IP one stored as a login), and an 8 KiB `user.name` with newlines and U+202E stored and listed verbatim. `ReviewP78DTest.p78d_2_…`: `rpId()` accepts `192.168.1.1, 10.0.0.1, localhost, com, co.uk, github.io`; `create()` keeps the 8247-char name raw. | Validate in the FFI, once for both apps: RP ID = an A-label domain that is registrable or under a registrable domain (reuse the `check_rp_id` normalisation and PSL test without the caller part; refuse IP literals, single labels, public suffixes, anything with `/`, `:`, upper case), on create and on assert; bound `user.name`/`displayName` (1024 bytes as the extension) and strip controls, bidi and zero-width characters for display (`displayText` equivalent). Put the warning first in the Android create dialog and cap the account line. Fix the two doc comments (Android: "checked by the app's parser and the FFI; no association check"). |
| P78D-3 | low | `passkeys.rs` `passkey_create` (prepare + commit in one call), `runtime.rs` (dropped futures run on, P78A-7), `PasskeyActivity.create` (coroutine cancelled on back / destroy), `CredentialProviderViewController.swift` `registerPasskey` (Cancel during `.working`; no in-flight guard on "Save passkey") | A create whose caller is gone still commits. Android: backing out or the activity being destroyed during the commit cancels the coroutine; UniFFI drops the future, the Rust task commits anyway, and the RP gets a cancellation. iOS: the toolbar Cancel ends the request while the `passkeyCreate` task runs on; a fast double tap on "Save passkey" runs two creates (no busy flag before the first `await`; when no proof is due, neither call prompts). Review C's P4C-4 on mobile: the extension got prepare/commit with a liveness check, the FFI exposes only the one-shot call. | Orphaned passkeys the RP never registered accumulate in logins; with "same account" placement later creates for that account go next to them and the selectors list credentials the RP rejects. No secret leaks. | `review_p78d::p78d_3_…`: the create future is polled once and dropped; 3 s later the vault holds 1 passkey for that RP. The iOS double tap is code reading. | Expose `passkey_create_prepare` / `passkey_create_commit` (the core already has them) or give `passkey_create` a cancellation token checked between prepare and commit; on Android, run the commit outside `lifecycleScope` only once the activity is committed to answering (or discard on cancel); on iOS set a busy flag synchronously in the button action and ignore Cancel once committing (deliver the credential). Accept the same residual as P4C-4 (abort while the commit request is in flight). |

## Accepted residuals and owner notes (not findings)

- **No Digital Asset Links check (Android, README choice).** Google's provider guide says to check the
  calling app's asset links for native callers (create flow, step 6). Judged against what an unrelated app
  can obtain: an assertion whose `clientDataJSON` carries **its own** `android:apk-key-hash` origin and
  package name, built by us (the request's hash is ignored), so an RP that checks the origin, as WebAuthn
  requires, rejects it. What it does get: the account's user handle and credential id after the owner
  confirms the "isn't linked" prompt, a working assertion against RPs that don't check Android origins (or
  accept any `android:apk-key-hash:`), and the begin-phase oracle (P78D-1, which is the part to fix). A
  package-name squat (an attacker app using the RP app's package name when that app isn't installed) only
  helps against RPs that check `androidPackageName` and not the key hash. Acceptable with P78D-1 fixed; the
  pinned-app path is the right long-term trust anchor. iOS is unaffected: the OS binds the RP ID to the
  caller's associated domains (or the browser's origin).
- **UV (review C1) holds on both platforms.** The FFI sets UV only when the call consumes a
  `Passkey` grant for that login or binding, made by a gate-key signature (iOS: fresh `LAContext` per
  proof, reuse 0, `.biometryCurrentSet`; Android: `BIOMETRIC_STRONG` `CryptoObject` signature with
  confirmation) or the master password. The extension's Face ID unlock and Android's quick unlock / device
  key window are never reused as proof; a `Fill`/`Reveal` grant doesn't count; bindings are single-use,
  random, 5 min, cleared on lock. The iOS no-UI path answers only `discouraged` + non-sensitive (UV = 0, UP
  from the user's tap on the identity). One difference to note: iOS uses the **passcode** as UV on a device
  without biometrics (`.userPresence`, crypto §8.1), Android never the PIN (MP instead, P78B-5).
- **Proofs are bound to (login, `Passkey`), not to the ceremony.** A grant made for "Sign in to X" is spent
  by the next passkey call on that login within 30 s, whatever its RP, hash or operation (create vs
  assert). Both apps call immediately after the prompt and handle one request at a time, so this is
  defence in depth only; cheap hardening: include the `clientDataHash` (and the operation) in the
  challenge message and require it at consumption.
- **iOS excluded credential.** `passkey_excluded` is answered right after unlock, before any tap in our
  sheet; the system's own "save a passkey" sheet tap is the consent WebAuthn §6.3.2 step 3 asks for, and
  only the RP's own ids for its own RP ID can be tested. Acceptable.
- **The extension writes without persisting `DeviceState` (P78A-3).** A passkey created in the extension
  advances the vault head the app hasn't recorded, so an X5 server can later serve the pre-create head and
  the app won't notice that the passkey vanished. That is indistinguishable from a freeze attack the app
  can't detect anyway; accepted. Nothing in `DeviceState` is a per-device counter that the unpersisted
  commit could make the app reuse.
- **Pin after an unlinked passkey use** (Android `offerPin`) extends the trust to password autofill for
  that login, same as the autofill flow's DC-33 prompt. The prompt text should say so.
- **Checked and found sound:** the picked login is the one used (iOS identity `recordIdentifier` + credential
  id re-matched against current refs; Android ticket payload `(vault, item, credential)`; FFI
  `passkey_assert_from(Some(..))`); the credential must be that login's, for that RP and in
  `allowCredentials`; D24: sensitive logins need the proof for assert and for adding a passkey, are never
  in the iOS identity store, and their proof is the UV one; identity store = D45 fields only, behind the
  D40 switch, emptied when off, refreshed from the core's list (not trashed/archived); Android keeps no
  passkey index (D3); PendingIntents per the provider guide (explicit, mutable, not one-shot, unique via
  `setIdentifier`), nonce-only extras, tickets bound to package + RP ID, activity not exported,
  `FLAG_SECURE`; browsers (origin populated) refused while the privileged list is empty (OPEN-12);
  `clientDataJSON` for apps (type, challenge re-encoded from the decoded bytes, origin, `crossOrigin:false`,
  `androidPackageName`, CCDToString escaping) hashed by us, the caller's hash ignored; `rp.name` never read
  or used as a title; no secrets in logs, error texts or response JSON.

## Resolutions (fix agent, 2026-11-17, on `7ff1421`)

- **P78D-1 — Resolution:** fixed in the Android provider. `beginGet` now answers through the pure
  `PasskeyPolicy.beginAnswer`: every caller gets one constant `AuthenticationAction` "Password Vault"
  whether the vault is locked, unlocked, empty or holds passkeys of the named RP (`allowCredentials`
  plays no part); its activity unlocks if needed and lists the RP's passkeys only after the user's tap
  (`listForUser`), with the existing "isn't linked" confirmation on the pick. Only an app **pinned**
  (signer, core matcher `fillCandidates`, `PasskeyPolicy.linkedItems`) on a login holding a passkey
  of the RP also gets that login's rows (`pinnedEntries`). Refused callers / not enrolled / no option
  still get nothing (vault-independent). Since the answer never depends on the vault for an unpinned
  caller, `preferImmediatelyAvailableCredentials` sees the same thing in every state (not checked on a
  device). Tests: `ReviewP78DTest.p78d_1_*` (un-ignored; constant answer across locked / empty /
  passkeys / other RPs / pinned elsewhere, pinned rows only for pinned logins, nothing-cases).
- **P78D-2 — Resolution:** fixed in the FFI for both apps. `passkey_create`, `passkey_create_prepare`
  and `passkey_assert` refuse an RP ID that isn't a lower-case A-label domain registrable or under a
  registrable domain (`check_rp` = label rules + the core's `check_rp_id` with the RP ID as its own
  caller, exact match required: no IP literal, single label, public suffix, upper case, path, port,
  trailing dot) with `InvalidInput { code: "passkey_rp_id_invalid" }`; the pure export
  `passkey_check_rp_id` is the same check, which the Android parser (`WebAuthnOptions.rpId`) now runs.
  `user.name` / `displayName` / title are stored cleaned by `passkey_display_text` (controls and line
  breaks → one space, bidi / zero-width / format characters dropped via `pvault_native`'s `is_format`,
  ≤ 256 chars); Android's parser cleans with it and "Save passkey?" shows the "isn't linked" warning
  **first**, then the cleaned names; iOS shows the cleaned `userName`. Both doc comments fixed
  (Android: no association check, only the parser and the FFI). Tests: `review_p78d::p78d_2_*` (the
  proof test un-ignored + check/cleaner cases + assert refusal), `ReviewP78DTest.p78d_2_*`.
- **P78D-3 — Resolution:** fixed. The FFI exposes the core's split: `passkey_create_prepare` (all
  checks, proof consumed, key + edit made, nothing written; one slot in `Inner`, 30 s, dropped by
  `lock`/`forget_local` and by the next prepare) → `passkey_create_commit(id)` / `passkey_create_discard(id)`
  (`passkey_not_prepared` otherwise). The one-shot `passkey_create` keeps a drop flag (as P78A-7's
  guard): if its future is dropped before the commit starts, the prepared passkey is discarded. Android
  uses the one-shot call (Kotlin coroutine cancellation drops the future), with Back cancelling the flow
  job and no create started from a finishing activity. iOS (Swift doesn't cancel UniFFI futures) uses
  prepare → cancel-flag check → commit, with a synchronous busy flag on "Save passkey" (one create per
  tap burst) and Cancel ignored once the commit runs (the credential is delivered). Residual as P4C-4:
  a cancel during the commit request. Tests: `review_p78d::p78d_3_abandoned_create_still_commits`
  (un-ignored, passes), `p78d_3_prepare_commit_and_discard`.
- **Owner notes done:** passkey proofs are bound to the ceremony: `passkey_challenge(item, clientDataHash)`
  puts the hash in the signed message, the grant carries it, and `passkey_create`/`passkey_assert`
  count a grant only for the same hash (a mismatched one is used up with UV = 0);
  `sensitive_challenge(_, Passkey)` is refused. Both apps compute the hash before the prompt
  (Android `Gates.provePasskey`, iOS `SensitiveGate.prove(…, clientDataHash:)`). Android's pin prompt
  after an unlinked passkey use says that pinning also enables password autofill for that login.
  Tests: `sensitive::tests::a_passkey_proof_counts_only_for_its_client_data_hash`,
  `review_p78d::passkey_proof_is_bound_to_the_client_data_hash`. The other owner notes stay as they are.
