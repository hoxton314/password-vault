# Phases 7–8 review A: the FFI layer and the iOS app

Reviewer A, 2026-11-17, worktree at `2b503fb` (`phase7-8-mobile`). Scope: `crates/pvault-ffi/` (all of it),
the shared-code commits `ff81856` (`HttpsTransport::production_unbound`) and `04e1e71` (core handoff
paths), and `apps/ios/` (VaultKit platform layer, AutoFill extension, ceremonies, lock policy, clipboard,
logging, entitlements, `project.yml` / xcconfigs, the weekly re-install script). I read the code, not the
hand-off notes. All test data is synthetic.

Proofs:

- `crates/pvault-ffi/tests/review_p78a.rs`: 2 tests that assert what the spec asks for. Both **fail** on
  this commit and are `#[ignore = "P78A-n …"]` (plus one control test that passes). Run them with
  `cargo test -p pvault-ffi --test review_p78a -- --include-ignored`.
- `apps/ios/Tests/ReviewP78ATests.swift`: 1 XCTest in the same style, skipped unless
  `PVAULT_REVIEW_FINDINGS=1` is set (the Swift stand-in for `#[ignore]`). It was **not** built on the Mac
  (that needs the full Rust + Xcode build). Instead I compiled the real `IdentityIndex` code (lines 27–69
  of `AutoFillSupport.swift`, extracted unchanged) with stub FFI records using `swiftc` on the Mac, with the
  same inputs. All 7 hosts that should be refused were registered (output quoted under P78A-2).

## Findings

| Id | Sev | Where | What | Why it matters (attack) | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| P78A-1 | **medium** | FFI: `client_items.rs:488` (`reveal_field`), `:500` (`otp_code`), `:533` (`update_item`), `:669` (`read_attachment`), `:759` (`fill_credential`); iOS: `ItemEditorView.swift:124` (Sensitive toggle), `AutoFill/CredentialProviderViewController.swift:250` (`copyPassword`), `:214` (`unlockedInThisRequest`), `ItemDetailView.swift:11,157` (`gatePassed`) | D24 is enforced only at Swift call sites. The library returns the secrets of a `sensitive` item, and lets the flag be cleared, with no re-auth proof of any kind. TM-R37 says the gate **must** be implemented once, in `pvault-core` / the daemon, not per UI. CR-26 makes the platform the enforcement point *for the proof*, but here there is no gate below the UI at all, so each Swift (and Kotlin) call site has to remember it. Several don't: **(a)** Edit → untick "Sensitive" → Save is accepted with no prompt, and the item is then revealed, copied and filled freely. This is P3A-5 again (the daemon fixed it with `Vault::gate`). **(b)** The extension's `copyPassword` (the row action for `copy_only` matches) calls `fillCredential` with no gate. It's latent today: on iOS `copy_only` only appears once `ios_folds_idna_deviations` is set after the DC-17 measurement. **(c)** One proof covers more than one use: `Revealed.gatePassed` stays set for as long as the detail view is open, and the extension skips the gate when the quick unlock of the same request used Face ID. That Face ID was a `DeviceUnlockKey` operation, not the separate per-use key crypto §10 names, and it has no `SPEC-DEVIATION` note. | The D24 threat model: someone holding the owner's unlocked, unattended phone. Two taps (Edit, toggle, Save) remove the protection from any item, and then Reveal works without Face ID. | `review_p78a::p78a_1_sensitive_item_needs_a_reauth_proof` (ignored): with no proof, `reveal_field`, `fill_credential` and an `update_item` that clears `sensitive` all succeed (`reveal ok = true, fill ok = true, sensitive cleared = true`). (a) and (b) are code reading. | Put the gate in the library. `VaultClient` keeps a short-lived grant per item (e.g. `grant_sensitive(item_id)`, called by the app right after `SensitiveGate.confirm` or a successful `verify_master_password`, valid for one call or a few seconds). `reveal_field`, `otp_code`, `fill_credential`, `read_attachment`, `password_history` values and an `update_item` that clears `sensitive` fail with `reauth_required` without one. The grant is still the platform's word (CR-26), but a forgotten call site then fails closed. Gate the editor's toggle in the app too. Either prompt again in the extension after the unlock, or record the one-prompt choice as a `SPEC-DEVIATION`. |
| P78A-2 | **medium** | `VaultKit/Platform/AutoFillSupport.swift:32-69` (`IdentityIndex.eligible`, `passwordIdentities`) | The §7.3 QuickType gate reads "non-unique host" as "a host more than one item names". The spec defines it (url-matching §2) as a name that means different machines on different networks: private IPv4 incl. `100.64/10`, single-label hosts, `.local` / `.lan` / `.internal` / `.home.arpa` and non-PSL TLDs. None of those is refused. The gate also registers every identity as a `.domain` service identifier, which has **no port**. So `host+port` entries, and `host` entries on port-strict hosts (DC-15), are offered on every port of the host. The existing test `testIdentityStoreGate` asserts the port-dropping (`port.example.com:8443` → `port.example.com`). The README's D40 device test doesn't cover any of these cases, so the owner's test would pass and they would be turned on. Smaller point: `refresh` returns early when the provider is disabled in iOS Settings, so turning our setting **off** then doesn't remove the stored identities. | Once the owner enables QuickType after the D40 test, the router login saved for `https://192.168.1.1` is suggested above the keyboard on a café's `192.168.1.1`, and `https://192.0.2.64:8096` (a media server) on a fake page at `192.0.2.64:9999`, which is the spec's own DC-15 example. One tap fills the password with no picker and no reason shown. That is exactly what §8 says these flags must prevent ("picker only"). | `ReviewP78ATests.testQuickTypeNeverRegistersNonUniqueOrPortBoundHosts` (skipped). The extracted-code run on the Mac printed `REGISTERED router -> .domain "192.168.1.1"`, `cgnat -> "100.64.0.10"`, `nas -> "nas.local"`, `single -> "router"`, `lan -> "printer.lan"`, `jf -> "192.0.2.64"`, `hp -> "shop.example.com"`. | Decide eligibility in the library, where the matcher already classifies hosts. Have `credential_identities` (or a new `quicktype_identities`) return only `host`-mode https entries whose host is unique (§2), not port-strict, and not sensitive, with the host exactly as the matcher normalises it. Drop `host+port` (or register `.URL` identifiers only if the D40 test shows iOS compares ports). Add the non-unique and port cases to the README's D40 list. Always clear the store when the setting is off, whatever the provider state. |
| P78A-3 | **medium** | `VaultSession.swift:215-226` (`persistState`), `CredentialProviderViewController.swift:112` (one `VaultSession` per extension process, loaded once), `:229`; `client.rs:305` (`take_device_state_update`) | The app and the AutoFill extension each hold their own `VaultClient` with its own in-memory `DeviceState`, and each writes the whole blob to the shared keychain item (`device-state`), last writer wins. The extension loads the state once per process (`static let shared`) and never re-reads it. So it can write back an older `verifier` (HWMs, epoch keys, `last_restore`), `remembered_kdf` and `events_after` over newer values the app persisted in the meantime. It can also delete a valid quick-unlock record: its stale context (old epoch / `KdfParams` hash) makes the open fail with `decrypt_failed`, which `VaultSession.quickUnlock` answers by deleting the record. | X5 (server/root), against D31 rollback protection. The extension process loads `HWM = n`. The owner then edits items in the app (`n+5`, persisted). On the extension's next quick unlock the server serves it head `n+2`, which is valid from the extension's point of view, and the extension persists `n+2`. From then on the server can roll the app back to `n+2`, silently dropping three commits, because the app's floor was overwritten. The same write restores an older `remembered_kdf` after an MP change or KDF upgrade, which lowers the crypto §2.3 floor. Under an honest server nothing regresses (every sync moves forward), so this is X5-only. | Code reading (needs a malicious server to show). | Make state writes monotonic. Add a core `DeviceState::merge(newer_on_disk)` (max HWM per chain, the higher epoch with its keys, the newer `remembered_kdf`, max `events_after`), or let the app compare-and-swap: re-read the keychain item before each write and merge if it changed. The extension should reload the stored state at the start of every request while locked (`VaultSession.reload()` when the bytes differ). Don't delete the quick-unlock record on `decrypt_failed` when the stored state changed since this process loaded it. |
| P78A-4 | **medium** | `apps/ios/project.yml` (no `CODE_SIGN_INJECT_BASE_ENTITLEMENTS` / `get-task-allow`), `PasswordVault/PasswordVault.entitlements`, `scripts/weekly/rebuild-install.sh:76`, `SettingsView.swift:57-61` | TM-R49 (owner, Phase 7) says: "The iOS build installed on the owner's phone **must** be signed without the `get-task-allow` entitlement, checked with `codesign -d --entitlements` in CI and again on the owner's rebuild", and "the app shows its build hash". Nothing in the project removes the entitlement. Development signing injects it by default (`CODE_SIGN_INJECT_BASE_ENTITLEMENTS = YES`; development profiles grant it); confirm with `codesign -d --entitlements` on the first device build. The weekly script prints only `TeamIdentifier`/`Authority` and never checks the entitlements. Settings shows the marketing version and `libraryVersion()`, not the commit (`build-info.txt` has it but it isn't embedded). | X20/C6: a paired Mac (the Mac as `alice`, including coworker CI jobs, X3) can attach a debugger to the **genuine** installed app and read `KEK` and the vault keys from its memory after the next Face ID unlock, with no re-install the owner could notice. The re-signing path of X3(c) is accepted; debugger attach is what TM-R49 was written to close. | Code reading (`grep -rn 'get-task-allow\|INJECT_BASE' apps/ios` finds nothing). | Set `CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO` for Release, or put `<key>get-task-allow</key><false/>` in both entitlements files. In the weekly script, run `codesign -d --entitlements :- "$APP"` (and on the `.appex`) and `fail` if `get-task-allow` is true, and do the same in CI. Embed `commit` from `build-info.txt` in Info.plist and show it in Settings → About. If the spike shows a development profile refuses `false`, record that against TM-R49. |
| P78A-5 | low | `PasswordVaultApp.swift:45-52` (`.active`: `covered = false`, then `willEnterForeground`), `Policies.swift:49-58`, `VaultSession.swift:206-212` (`lock`: `await client.lock()` before `phase`/`lockGeneration` change) | On return from more than 60 s in the background, the privacy cover comes off at once, and the lock runs as an unstructured `Task`. `VaultSession.lock` first awaits `VaultClient.lock()`, which ends the server session (up to 5 s). Only after that does it bump `lockGeneration` and set `phase = .locked`. Until then the unlocked UI is visible and live, including passwords still sitting in an open `ItemDetailView`'s `Revealed` state. (The library drops the keys before its network call, so this is a UI-only exposure.) | The owner reveals a password and switches apps. Someone picks the phone up two minutes later and opens the app. On cellular with the Tailscale VPN down, the `session/end` connect hangs, so the item list and the revealed password stay on screen for up to 5 s after the D22 deadline. | Code reading. | In `VaultSession.lock`, set `phase = .locked` and bump `lockGeneration` (and invalidate the context) first, then await `client.lock()`. In `AppModel`, keep `covered = true` when `willEnterForeground()` returns true. |
| P78A-6 | low | `VaultSession.swift:85-100` (`reload`), `:182-184` (`quickUnlock` deletes the record on any `.needMasterPassword`/`.reenrol`) | `reload()` treats **any** error as "the device key is gone": the state can't be decoded (an app downgrade, a future `DeviceState` version), `info.config()` rejects the version string, `Endpoint.production()` fails, or the keychain returns a transient `OSStatus`. In each case the app calls `wipeLocal()`, which deletes the device state, the quick-unlock record and **all three Secure Enclave keys**, and doesn't revoke the device on the server. Similarly, a `Locked("locked")` that comes from a concurrent lock maps to `.needMasterPassword`, and that deletes a valid quick-unlock record. | Availability. A bad build or a transient keychain error forces a full re-enrolment (MP + YubiKey) and leaves an orphaned, still-enrolled device in the device list. | Code reading. | Wipe only on `PlatformKeyError.invalidated` / `KeyError.Invalidated` / `device_key_mismatch`. For any other error, show "can't load, try again" and keep everything. Delete the quick-unlock record only on `QuickUnlock` errors and on `mp_required`. |
| P78A-7 | low | `runtime.rs:28-37` (`run`: `spawn` + await the `JoinHandle`), `client.rs:226-243` (`op`), `VaultSession.swift:207` (`guard phase == .unlocked`) | If the caller drops an FFI future (a cancelled Kotlin coroutine; UniFFI forwards that cancellation, Swift doesn't), only the `JoinHandle` goes away. An `unlock_with_password` / `quick_unlock` that was running still completes, and the client ends up unlocked with `KEK` and the vault keys in RAM while the caller saw an error. On iOS, the related gap is that `VaultSession.lock()` is a no-op while an unlock is in flight (`phase` is still `.locked`). The background timer's lock is lost, and the unlock completes in the background. | Keys stay in RAM while the app shows "locked" (crypto §11, D22). An app that never called `lock` after a "failed" unlock keeps them until the process dies. | `review_p78a::p78a_7_cancelled_unlock_leaves_the_client_locked` (ignored): the unlock future is dropped after 50 ms, and 5 s later `status().unlocked == true`. | Have `op` hold a drop guard. If the outer future is dropped before the task finishes, bump `lock_gen` for unlock-type ops (or make the task call `forget()` when its result can't be delivered). In `VaultSession.lock`, always call `client.lock()` (it's cheap when locked) and keep a `lockRequested` flag that an in-flight unlock checks before it sets `phase = .unlocked`. |
| P78A-8 | low | `client.rs:78-89` (`remember_base`, 32 entries), `client_items.rs:458` (`item()` stores `edit_base`) | Viewing an item (`item()`, which the extension also calls for its D24 check) stores the item's `EditBase` (the whole decrypted `ItemPlain`: password, notes, OTP seed, for sensitive items too) in `Inner::bases`, up to 32 items, until lock. It's kept "in case the user edits", even when no editor is ever opened. crypto §10 says the core does not keep details of sensitive items decrypted after use, and §11 says to minimise plaintext residency. | A memory read (crash dump, debugger per P78A-4, jailbreak) while unlocked yields the plaintext of every item opened in this unlock, not only the ones revealed. | Code reading. | Store the base only when an editor opens (`begin_edit(item_id) -> revision`), drop it on save or cancel, and never keep one for a sensitive item without a P78A-1 grant. Or keep just the revision and re-derive the base from the verified ciphertext at save time when it is unchanged. |
| P78A-9 | low | `Ceremonies.swift:30-37` (`handoff`: only `url.host` checked), `types.rs:65` (`handoff_url` passed through), `AccountView.swift:223-236`, `Ceremonies.swift:69-71` | The fallback opens whatever `handoff_url` the server sent if its host is right. The scheme (`http` passes), path and fragment id aren't checked, and the callback isn't matched to the ceremony id. It is also unusable as written: no `/ceremony` page exists in the repo yet (Phase 5), and the page must redirect to `pvault-auth://ceremony-done`. If the user closes the sheet instead, that is `canceledLogin` → `SecurityKeyError.cancelled`, and the handoff finish is never reached. For a key add, the sheet is already gone when the app asks the user to "compare with the page", so the TM-R53 comparison can't really happen. | Low, because only the server chooses the URL (X5 already serves the page). An `http://` URL would put the ceremony page on the open network, outside TLS. The broken fallback is a correctness gap that matters once the B-1 spike says the fallback is needed. | Code reading. | Build the URL in the library from the ceremony id (`https://vault.example.com/ceremony#id=<ceremony_id>`), ignore `handoff_url`, and check `id=` on the callback. Have the page show `credential_fingerprint` + `model` and require a tap before it redirects. Treat "closed by the user" as "check `ceremonyStatus`" rather than cancel. |
| P78A-10 | low | `SecureEnclaveKeys.swift:101-105` (`userAuthFlag`) | The access control is `.biometryCurrentSet` only when `canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` is true right now. During a biometry **lockout** (too many failed Face ID attempts, or other transient states) that call fails, so a key created at that moment (enrolment, re-enrolment, the first quick-unlock seal, the sensitive-gate key) gets `.userPresence`, which accepts the **passcode**, for its whole life. crypto §8.1 allows `.userPresence` only on a device with no biometrics enrolled. | Someone who has seen the passcode (shoulder surfing) can quick-unlock or pass the D24 gate on such a device without the owner's face, which D42 is meant to prevent. | Code reading. | Choose `.userPresence` only when the error is `LAError.biometryNotEnrolled` (or `biometryType == .none`). On lockout, refuse to create the key ("try again after unlocking with your passcode"). |
| P78A-11 | low | `CredentialProviderViewController.swift:326` (sibling dialog), `:186-193` (flags dropped), `:197` (`.single` path) | Extension deviations from url-matching §8. The sibling confirmation says "Fill a login saved for another site?" but doesn't name the two full hosts the spec requires. Hit flags other than `copy_only` (`non_unique_host`, `insecure_page`, `app_unpinned`) are dropped, so the reason is never shown and such matches fill like plain ones. A QuickType request (`.single(recordId)` and `provideCredentialWithoutUserInteraction`) fills the stored item without re-checking it against the identity's own service identifier, so a stale identity keeps filling an item whose URLs were edited elsewhere until the app syncs and refreshes the index. | Lower friction for the cases the spec singles out (sibling and non-unique-host fills), and stale identities. | Code reading. | Show both hosts in the sibling sheet, and show the flags' reasons in the list. In the QuickType paths, run `fillCandidates(context: .iosService(isUrl: false, identifier: identity.serviceIdentifier.identifier))`, and fill only if the record is a flag-free match. Otherwise answer `userInteractionRequired`. |

## Resolutions (fix agent, 2026-11-17, uncommitted on `phase7-8-mobile` after `01b7837`)

- **P78A-1 — Resolution:** the D24 gate now lives in the FFI (`crates/pvault-ffi/src/sensitive.rs`).
  `revealField` (all but `username`), `otpCode`, `readAttachment`, `fillCredential`, and an
  `updateItem` that clears `sensitive` fail with `reauth_required` unless the app answered a
  single-use challenge bound to (device, item, purpose `Reveal` / `Fill` / `Unprotect`) with a
  signature by the registered biometric-bound **sensitive-gate key** (`setSensitiveGateKey`) or with
  the master password (`answerSensitiveChallengeWithPassword`, constant-time KEK compare). One proof =
  one call (30 s); lock / unlock drop all proofs. No edit base or other plaintext of a sensitive item is
  kept after a call. iOS: `SensitiveGate.prove` (fresh `LAContext` per proof) at every call site
  (detail, copy, OTP, history, attachment, the editor's "Sensitive" switch-off, the extension's fill and
  copy rows); the extension no longer skips the prompt after its unlock (one Face ID = one use). Tests:
  `review_p78a::p78a_1_sensitive_item_needs_a_reauth_proof` (un-ignored) and
  `p78a_1_proofs_are_single_use_and_bound_to_item_purpose_and_key` (replay, wrong item, wrong purpose,
  wrong key, unregistered key, MP fallback right/wrong, Unprotect, lock); `sensitive::tests`; Swift
  `testSensitiveGateSignsAfterThePrompt`. Device check needed: Face ID prompts once per action on the
  iPhone (gate key `.biometryCurrentSet`).
- **P78A-2 — Resolution:** the eligibility rule is the core's: `iosQuicktypeIdentities` (FFI
  `src/quicktype.rs`, core normaliser + `classify` + PSL): `https` `host`-mode entries only, no IP
  literal, no port-strict or non-unique host (`.local`, `.lan`, `.internal`, `.home.arpa`,
  single-label, non-PSL TLD), a registrable domain, one item per host, never sensitive, and no `ss` /
  `xn--` host while iOS may fold IDNA deviations. `IdentityIndex` registers its output and always
  empties the store when the setting is off, whatever the provider state. Tests: `quicktype::tests`
  (the review's 7 hosts + 14 more), `ReviewP78ATests.testQuickTypeNeverRegistersNonUniqueOrPortBoundHosts`
  (un-skipped), `testIdentityStoreGate` (now expects `host+port` refused). README "f" lists the new
  device cases. Device check needed: the D40 test itself.
- **P78A-3 — Resolution:** the app is the only writer of `DeviceState` (`VaultSession.isExtension`:
  `persistState`, `sealQuickUnlockIfWanted` and `wipeLocal` do nothing in the extension). The
  extension calls `refreshFromStore()` at the start of every request and rebuilds its client while
  locked when the stored bytes changed; a quick-unlock record is not deleted when the stored state
  changed under the process (it reloads instead). README "DeviceState: one writer". Code reading
  only (needs a malicious server to show).
- **P78A-4 — Resolution:** Release sets `CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO` (`project.yml`); the
  weekly script reads `codesign -d --entitlements` of the app and every `.appex` and refuses to install
  with `get-task-allow = true`, and checks `PvaultBuildCommit`; `build-rust.sh` writes
  `Rust/BuildInfo.xcconfig` (commit, `-dirty`), the app shows it in Settings → About → Build; `ios.yml`
  checks the Release setting and the entitlements files. Device check needed: a development profile
  signs and installs a build without `get-task-allow` (Phase 7 spike).
- **P78A-5 — Resolution:** `VaultSession.lock()` invalidates the context, bumps `lockGeneration` and
  sets `.locked` before awaiting `client.lock()`; `AppModel` keeps the privacy cover up when the
  foreground check locks and until that lock has finished (`lockNow`). Code reading + simulator build.
- **P78A-6 — Resolution:** `reload()` wipes only on `isDefinitelyGone` (device key missing /
  invalidated, `device_key_mismatch`); anything else is the new `.loadFailed` phase ("Try again",
  nothing deleted). The quick-unlock record is deleted only on `recordIsDead` (`QuickUnlock` errors,
  `mp_required`, `key_invalidated`), not on `locked`, cancel, `key_not_authenticated` or network errors.
  The FFI gained `KeyError.NotAuthenticated` (`key_not_authenticated`). Tests: Swift `WipeRuleTests`.
- **P78A-7 — Resolution:** unlock-type calls run through `VaultClient::op_unlock`: a drop guard
  cancels the task and wipes what that unlock left unless a newer unlock took over (ticket). `lock()`
  during an unlock wins (as before, now tested). iOS: `lock()` always calls the library, and unlocks
  check `lockGeneration` before opening the UI. Test:
  `review_p78a::p78a_7_cancelled_unlock_leaves_the_client_locked` (un-ignored; also lock-wins).
- **P78A-8 — Resolution:** `item()` keeps nothing; `beginEdit(id)` keeps the base of an open editor
  (max 4, never for a sensitive item), dropped on save, `endEdit` and lock. iOS's editor uses them.
  Test: `review_p78a::p78a_8_edit_bases_only_for_open_editors`.
- **P78A-9 — Resolution:** the fallback is disabled (`Ceremonies.fallbackAvailable = false`, Settings
  switch greyed out with a note); when enabled it opens only `https://vault.example.com/ceremony#id=<id>`
  (scheme, host, port, user, path, query, fragment checked) and accepts only the callback with that
  id. The fingerprint-comparison problem is described in the iOS README ("Ceremony fallback"); the
  rest (page shows fingerprint + tap, closed sheet → `ceremonyStatus`) is Phase 5.
- **P78A-9 — Resolution (2026-11-17, after the `/ceremony` page, branch `ceremony-page`):** the fallback is
  enabled (`fallbackAvailable = true`) behind the user's Settings switch, also offered on the enrol
  screen (default off, D29). The app opens only `https://vault.example.com/ceremony#id=<id>`, built
  from a strictly checked id, and only if `handoff_url` says exactly that; it accepts only
  `pvault-auth://ceremony-done?id=<id>` with nothing else. A closed sheet leads to a ceremony `GET`, not
  "cancelled"; it must be satisfied and of the same kind, an enrolment must carry this device's
  fingerprint and a registration must name a key. For a key add the page shows `credential_fingerprint`
  + `model` and waits for "Back to the app"; the app shows the same values from its own `GET` and
  finishes only on the user's confirmation. Sign-up registrations stay native (no FFI handoff finish).
  Tests: `apps/ios/Tests/CeremonyFallbackTests.swift`. Device check pending (README "Ceremony
  fallback"). The sheet still uses the system resolver and TLS (N2).
- **P78A-10 — Resolution:** `userAuthFlag()` returns `.userPresence` only for `biometryNotEnrolled` or
  no biometric hardware; a lockout / temporarily unavailable biometry throws `biometryUnavailable`
  ("unlock with the passcode, then try again") and no key is created. Test: Swift
  `testPasscodeCapableKeysOnlyWithoutBiometrics`. Device check needed: enrol during a real Face ID
  lockout.
- **P78A-11 — Resolution:** the sibling sheet says "This login is for <stored host>. You are on <page
  host>." ("Fill once"); every match flag's reason is shown on the row; QuickType fills (with and
  without UI) re-run `fillCandidates` on the identity's own service identifier and fill only a
  flag-free match of that record (`ServiceMatch.stillMatches`), else `userInteractionRequired` / the
  list. Test: `testMatchFlagReasonsAndHosts`; device check needed for the sheet text.

## Post-handoff spec fixes (2026-11-17, branch `mobile-spec-fixes`)

- **C3 (security), api.md §2 check (3) — Resolution:** nothing checked the VPN on mobile, so with
  Tailscale off the pinned `100.64.0.10` (CGNAT space) could go to a carrier's network. Now
  `Endpoint.production` requires the app's `RouteCheck` (no default) and asks it before every request;
  "no" fails with `tailscale_not_connected` before anything is sent. iOS `TailnetRouteCheck` (per-destination
  `NWConnection` path, satisfied + `.other`; why not `NWPathMonitor` / `getifaddrs`: api.md §16),
  Android `VpnRouteCheck` (`TRANSPORT_VPN` on the active network). Tests: FFI `transport::tests`
  (refused with nothing reaching the inner transport, asked on every request),
  `flows::route_check_and_reseal_at_every_mp_entry` (against a server), Kotlin/Swift smoke
  `productionRefusesWithoutTheVpn`, Android `SpecFixC3C4Test`, iOS `RouteCheckTests`. Device check
  needed: Tailscale on/off/app excluded, Wi-Fi and cellular.
- **C4, crypto §8.3 — Resolution:** `enterMasterPassword` (and the MP change on iOS until the next
  unlock) didn't reseal. Now every MP entry seals inside the FFI call with the app's wrapper and
  returns `QuickUnlockSeal`, which the apps apply (the old record is replaced or deleted). Setup flows
  don't seal (no boot marker; interim, crypto §22). Tests: the flow test above (later `not_after` after
  `enterMasterPassword`, a different record; after the MP change the old record no longer opens and the
  new one does), Android `SpecFixC3C4Test`, iOS `QuickUnlockSealTests`.

## Accepted residuals and notes for the owner (not findings)

- **N1. On mobile, the TM-R34 pin is the address alone** (`production_unbound`, by design: the apps can't bind
  an interface). With the Tailscale VPN **off**, packets to `100.64.0.10` follow the default route. On
  cellular that is the carrier's network, and carriers use `100.64.0.0/10` for CGNAT. Web PKI is then the only
  protection, so the Cloudflare-token attacker of threat-model §4.2 who also sits on that path gets
  `AuthKey`s and relayed ceremonies, which is what TM-R34 exists to stop. Keep Tailscale "always on" /
  on-demand on the phone. Possible hardening later: refuse to connect unless `NWPathMonitor` shows the
  path's interface is a VPN tunnel (`utun*`). **Superseded by C3** (post-handoff spec fixes above): both apps now refuse every
  request unless the VPN check passes.
- **N2. The ceremony fallback (`ASWebAuthenticationSession`) uses the system resolver and TLS**, not the pin,
  so it has the same exposure as N1 even with Tailscale on (public DNS for `vault.example.com`). It is only
  for the case where the B-1 spike fails.
- **N3. The weekly re-install builds the unverified tip of `origin/master`** as `alice`, the same user as the
  instance-wide `macos` runner (X3(c), C5, accepted until TM-R44's separate user exists). Cheap hardening:
  build only a signed tag (`git verify-tag` against the owner's key) and refuse if `~/pvault-dev/weekly` or
  `~/.cargo/bin` were modified since the last run.
- **N4. Keys stay in RAM while iOS keeps the process suspended.** The app can't run a 60 s timer in the
  background, so D22 is enforced on resume. The extension locks only at its next request (`expireIfStale`),
  so between requests its keys live as long as iOS keeps the process. Consider locking the extension at the
  end of every completed request, accepting one Face ID per QuickType fill.
- **N5. A QuickType fill within the extension's unlock window** (60 s by default, up to 15 min by setting)
  needs no user verification. That is the extension's stand-in for D22 and acceptable, but it means "phone
  handed over within a minute of a fill" = fills without Face ID.
- **N6. Secrets cross as Swift `String`s and unwiped `RustBuffer` copies** (documented in the FFI README).
  `LocalKeyWrapper.wrap` receives the 32 B `LocalWrapKey` as `Data`, and the Swift side doesn't overwrite
  its copy, which the trait doc asks for.
- **N7. The recovery kit is typed into a `TextField`** (autocorrection off) and shown in a `Text`.
  Screenshots and third-party keyboards can see it. Consider `.privacySensitive()` and a secure field.
- **N8. `enrol_finish_handoff` accepts a ceremony whose `fingerprint` is absent** (`04e1e71`,
  `setup.rs`): only a *different* fingerprint is refused. The server binds the ceremony to `sign_pk` (CR-11),
  so this is defence in depth only. Requiring `Some(f) == enrolment.fingerprint` would be stricter.
- **N9. "Sign out and forget this device" wipes locally even if `signOut()` failed** (offline). The device
  then stays enrolled on the server with its key deleted. Tell the user to revoke it from another device.

## Checked and found fine

- **No dev transport in a device build.** `Endpoint::dev_unix_socket` and `AnyTransport::Unix` are
  `#[cfg(feature = "dev-server")]`. The crate's self dev-dependency with that feature isn't unified into
  `--lib` builds (resolver 3). `build-rust.sh --dev-server` implies `--sim-only` (no device slice to link). The
  VaultKit pre-build script refuses a `dev_server=1` framework outside `iphonesimulator`. The weekly script
  checks `dev_server=0`. The Swift side is `#if PVAULT_DEV_SERVER && DEBUG && targetEnvironment(simulator)`.
- **No simulator entitlements or software keys on a device.** `Simulator.entitlements` is linked only via
  `OTHER_LDFLAGS[sdk=iphonesimulator*]`. `KeyBacking.softwareDebugSimulator` and the prompt-less paths
  depend on `#if DEBUG && targetEnvironment(simulator)`. Without an enclave the app refuses to run
  (`UnsupportedView`).
- **TM-R34 in the library** (`ff81856`): there is only `Endpoint.production()`, no way to name another
  origin. The pinned resolver answers only `vault.example.com` with the compiled-in addresses (no DNS).
  `https_only`, Web PKI roots, SNI / certificate / `Host` fixed, an authority re-check per request, no
  redirects followed. The only difference from Linux is the missing interface bind (N1).
- **Key and signature normalisation.** SEC1 and SPKI keys are parsed by `p256` (curve OID checked, the identity
  point refused) and re-encoded as 65 B uncompressed. DER and P1363 signatures are parsed strictly, normalised
  to low-S and **verified against the key before anything is sent**, so a wrong alias or a malformed
  signature fails as `bad_signature`. The key is also compared with the state's `sign_pk` at
  `VaultClient.new` (`device_key_mismatch`).
- **Local unlock record.** Boot id and `not_after` are checked before the prompt (`checkLocalUnlock`) and again in
  `open`. The AD binds account, device, epoch, `SHA-256(KdfParams)`, boot id and `not_after`, so the iOS ECIES
  wrap ignoring `aad` is fine. An empty wrap is refused. Re-sealing is refused from `unlock` and setup sessions
  (`mp_entry_required`, covered by `flows.rs`). The boot id comes from `kern.bootsessionuuid`. The keys have
  the spec's protection classes (`WhenPasscodeSetThisDeviceOnly` for the unlock key, `WhenUnlocked…` for
  the others) and `.privateKeyUsage` + biometric ACL. The ECIES algorithm is the one the spec names.
- **Handoff paths** (`04e1e71`). `enrol_finish_handoff` needs `satisfied` and a matching fingerprint (but see
  N8). `finish_key_add_handoff` needs `satisfied`, the user-confirmed `credential_fingerprint` and the
  finished key equal to the registered one. Native registrations go through `ceremony::register`, which
  compares the POST answer and a fresh GET with the client's own credential id (TM-R53).
- **LAContext handling.** One evaluated context per unlock, `interactionNotAllowed` after evaluation (a
  library thread never prompts), invalidated on lock or a failed quick unlock. The D24 gate uses a fresh
  context with `touchIDAuthenticationAllowableReuseDuration = 0` and a separate enclave key. A passcode-only
  context can't use a `.biometryCurrentSet` key.
- **Extension limits.** `unlockWithPassword` / `setupSession` are `@available(iOSApplicationExtension,
  unavailable)` (no Argon2id; `verifyMasterPassword` only in the DEBUG `MeasureView`).
  `provideCredentialWithoutUserInteraction` fills only a non-sensitive password item while already unlocked,
  otherwise it answers `userInteractionRequired`. Passkeys answer "not supported" (`ProvidesPasskeys: false`).
- **WebAuthn on iOS.** The RP ID is checked to be `vault.example.com` before any prompt, `userVerification =
  .required` (D52), and assertions and registrations are passed through as `toJSON()` forms.
- **D3 / logging.** Only keychain items, all `ThisDeviceOnly` in the shared access group: device state,
  quick-unlock record, recovery ids. Settings live in app-group defaults. No file writes. Attachments are
  decrypted in memory only. The privacy cover is up while the app is inactive. `Log` calls carry codes and counts only.
  FFI error `detail`s and `KeyError` texts carry no values (the copied item model's messages name fields,
  not contents). The clipboard is `localOnly` with a 30 s expiry.
- **Concurrency in the library.** Every `VaultClient` call is serialised on one mutex. `lock()` bumps the
  generation first, so a call waiting for the mutex fails `locked` instead of running after the wipe, and it
  drops this crate's secrets before the network `session/end`.
