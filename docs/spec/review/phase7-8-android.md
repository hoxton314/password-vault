# Phase 7–8 security review B: the Android app

Reviewer B, 2026-11-17, worktree at `2b503fb` (`phase7-8-mobile`). Scope: everything under
`apps/android/` (manifest, AutofillService and its auth activity, Keystore keys, session and D22
lock, ceremonies, clipboard, UI, Gradle / CI supply chain) and how it calls `crates/pvault-ffi`
(reviewer A covers the FFI internals). I read the code, not the summaries. Spec read: threat model,
crypto §8.1/§8.3/§10/§11, api.md §4.5 (handoff, "Who answered a registration") and §4.6,
url-matching §5 "Android apps", §7.2, §8, OPEN-12, PLAN decisions D3, D6, D7, D20, D22, D24, D42, D49.

Attackers considered: another app on the phone (including one that is the target of a fill, an
impostor with a look-alike or identical package name, one with an overlay or accessibility
permission); web content inside a third-party app's WebView (DC-9 / AutoSpill); someone holding the
owner's phone while the vault is unlocked (the D24 threat); a hostile pull request against the CI job.
No device or emulator was available (no KVM), so device-only behaviour is given as reproduction steps.

Proof tests: `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BReviewTest.kt`
(uncommitted). Failing tests are `@Ignore("finding P78B-n")`; un-ignore them with the fix. Run:
`./gradlew --no-daemon --max-workers=4 :app:testDebugUnitTest` (with the ignores the suite is green;
without them the two P78B tests fail as described below, the control test passes).

## Findings

| ID | Severity | Location | One line |
|---|---|---|---|
| P78B-1 | **medium** | `ui/ItemScreens.kt:268`, `:310-319`, `:408` | Editing a sensitive item can untick D24's "sensitive" without re-auth (the Android twin of P3A-5). |
| P78B-2 | low | `autofill/AutofillAuthActivity.kt:74-75`, `:122-130`, `:151`, `:220-241`, `:277-279` | The fill sink trusts its intent: mutable, reusable PendingIntent held by the filled app; no re-match or copy-only check at fill time; copy-only fails open. |
| P78B-3 | low | `session/Ceremonies.kt:93-107`, `session/VaultSession.kt:299` | A handoff that fails to open or is cancelled leaves `Handoff.waiting` true for the process lifetime, so D22's 1-minute lock becomes 5 minutes. |
| P78B-4 | low | `autofill/FieldClassifier.kt:90-93`, `autofill/PvaultAutofillService.kt:45-53` | Fields under a WebView are filled in an app context when focus is outside the WebView and no node reports a web domain. |
| P78B-5 | low | `ui/Gates.kt:94-115`, `platform/LocalUnlockKeys.kt:152`, `platform/Biometrics.kt:58` | The D24 gate accepts the phone's screen-lock PIN (and passive face) on a fingerprint phone; D24 says biometrics or the master password. |
| P78B-6 | low | `autofill/AutofillAuthActivity.kt:243-264`, `:180`; `ui/MainActivity.kt` | No overlay / tapjacking protection on the "Pin this app?" and "Fill into …?" confirmations, whose beneficiary is the app being filled. |
| P78B-7 | low (latent) | `autofill/AutofillAuthActivity.kt:169-174` | Siblings fill on one tap with no two-host confirmation (url-matching §8). Unreachable while the trusted-browser list is empty; must be fixed before OPEN-12 adds a browser. |
| P78B-8 | low | `ui/ItemScreens.kt:402`, `:347-352`; `ui/Components.kt` (`SecretValue`) | Notes (and other non-concealed secret fields) are typed with the default keyboard; revealed values are readable by any accessibility service. |
| P78B-9 | info | `platform/AppSigners.kt:33` | The DC-33 installer warning uses `installingPackageName`, which `adb install -i com.android.vending` sets to anything. |

---

### P78B-1 (medium): D24's flag can be cleared without re-auth

**Location.** `ui/ItemScreens.kt:268` (`ItemEditScreen` has no `Gates` parameter), `:408` (the
"Sensitive" checkbox), `:310-319` (`Drafts.draft(…, sensitive)` → `updateItem`). `ItemDetailScreen`
offers "Edit" for every item (`:168`) with no gate.

**Problem.** crypto §10 makes the platform layer the real enforcement point for D24 on mobile (CR-26):
`revealField` / `fillCredential` / `otpCode` take no proof, the app must gate them. The app gates
reveal, copy, OTP, history and fill, but not the edit that turns the flag off. The update keeps every
concealed value (`keep = true`), so after it the item is an ordinary item on every device.

**Scenario.** The D24 threat exactly: someone holds the owner's unlocked phone (or picks it up within
the 1-minute background window). Item → Edit → untick "Sensitive" → Save → Show password. Three taps,
no biometric. The change also syncs, so the item stops being sensitive on the desktop and in the extension.

**Proof.** Code reading (Compose UI, not reachable from a JVM test). On a device: mark a login
sensitive, lock and unlock, open it, Edit, untick Sensitive, Save, Show: the password appears with no
prompt. The daemon had the same bug (P3A-5) and fixed it in `Vault::gate_update`.

**Fix.** In the save handler, when the stored item is sensitive and the draft has `sensitive = false`
(or, simpler, for any update of a sensitive item), run `gates.sensitive()` first and abort if it
fails. Pass `gates` into `ItemEditScreen`. Consider the same for `offerPin`'s `updateItem` on a
sensitive item (it runs right after a gated fill, so it's fine today).

**Resolution (2026-11-17, fixed; since P78A-1 enforced by the FFI).** The library itself refuses an `updateItem` that clears `sensitive` on a sensitive item (`reauth_required`) until the app answers a single-use `Unprotect` challenge (crates/pvault-ffi README "D24"). `ItemEditScreen` runs that proof (`SensitiveGate.prove`, implemented by `Gates` through `session/SensitiveProof.kt`: one strong-biometric prompt signing the challenge with the sensitive-gate key, or the master password) when the save turns the flag off on a stored sensitive item (`Drafts.weakensSensitive`), and saves nothing if it fails; a `reauth_required` from an item marked sensitive elsewhere meanwhile triggers one proof and one retry. `offerPin` keeps `sensitive = null` (keeps the flag). Tests: `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b1_unmarkingASensitiveItemNeedsTheGate`, `review/D24ProofTest.kt` (the proof on a real client through the host library, `gatedRunsOneProofPerCall`); the library side is `crates/pvault-ffi/tests/review_p78a.rs`. Device check needed: mark a login sensitive, Edit, untick, Save → the fingerprint prompt (or the master password) appears; cancel it → the item is still sensitive.

### P78B-2 (low): the fill sink trusts its own PendingIntent

**Location.** `AutofillAuthActivity.kt:277-279` (`FLAG_MUTABLE or FLAG_CANCEL_CURRENT`, no
`FLAG_ONE_SHOT`), `:74-75` (target and item id read from extras), `:122-130` (`FillOne`: gate, fetch,
return, no matching), `:151` (`copyOnly` derived from the async `candidates`, `null` → `false`).
`fillCredential` takes only an item id (`crates/pvault-ffi/src/client_items.rs:759`), so the activity
is the only place that ties a credential to the requesting app.

**Problem.** Three things that each look harmless:

1. The autofill framework hands the dataset's authentication `IntentSender` to the **filled app's
   process** (`AutofillManager.authenticate` → `Activity.autofillClientAuthenticate` →
   `startIntentSenderForResult`, which is why the activity appears in that app's task). The app can keep
   it and send it again later, as often as it likes, until the next fill request with the same request
   code cancels it (request codes are reused: `slot` 1.. and `slot + 100`).
2. The PendingIntent is mutable. `Intent.fillIn` never overrides extras the creator set, but it adds
   missing ones. The "pick" intent has no `pvault.item`, so a sender can add one and turn the picker
   into `FillOne` for an item id of its choice.
3. `FillOne` never re-checks: no `fillCandidates` for the target, no `copy_only` / `app_unpinned` /
   `web_content_in_app` check, no "isn't saved for this app" confirmation. In the picker, `copyOnly` is
   `false` while `candidates` is loading or if `fillCandidates` failed, so search-result "Fill" is
   offered for web content in that window.

**Scenario.** (a) Replay: a malicious app that the owner once filled (its own pinned login) re-sends
the IntentSender at a moment it chooses. If the vault is unlocked (in use, or within 1 minute of the
last use, including an autofill unlock elsewhere), it silently gets the credential and a fresh TOTP
code in `onActivityResult`; if locked, our biometric prompt "Unlock Password Vault" pops up over its UI
on its schedule (`Locked` auto-starts quick unlock). (b) Injection: an app shown as web content
(copy-only) or with no match at all adds `pvault.item=<id>` to the always-present "Search…" dataset's
intent and gets that item filled without the copy-only rule or the confirmation. This needs a valid
item id (128-bit random, not exposed to other apps), so (b) is defence in depth today; (a) only yields
credentials already matched to that app. Hence low.

**Proof.** Code reading; device-only. Repro for (a): a test app with a login form and a pinned item in
the vault; override `startIntentSenderForResult`/hook the `IntentSender` it receives in its own
process (it is in-process), fill once, then send the saved `IntentSender` again 30 s later with the
vault unlocked: the result Intent carries a `Dataset` with the password. Repro for (b): same, but
`sendIntent` the "Search…" dataset's sender with a fill-in `Intent().putExtra("pvault.item", <id>)`.

**Fix.** Bind each dataset to one request: put a random nonce in the intent, keep `nonce →
(package, itemId or pick, expiry ~2 min)` in memory, remove it on first use, and refuse unknown or
used nonces (or `FLAG_ONE_SHOT` plus the nonce). Compare `EXTRA_ASSIST_STRUCTURE`'s
`activityComponent.packageName` (system-sanitised) with the stored package. In `FillOne`, run
`fillCandidates` for the target and fill only if the item is an unflagged (or `possibly_framed`,
non-sensitive) match; otherwise fall back to the picker. Compute `copyOnly` from the target itself
(`webDomain != null || inWebview`) as well as from the outcome, so it fails closed, and don't show
search results until `candidates` has loaded.

**Resolution (2026-11-17, fixed).** Datasets' intents now carry only a 128-bit nonce (`FillTickets`): package, web domain, fields and the offered item (or "pick") stay in memory, issued per request (`newRequest` retires the package's older rows), expire after 2 min and are redeemed once; a redeem with another package (the result recipient `callingActivity` and the assist structure's `activityComponent`, whichever the framework supplies) or another web domain (re-classified from the auth intent's assist structure) is refused and still spends the nonce. PendingIntents are `FLAG_MUTABLE` (the framework must fill in `EXTRA_ASSIST_STRUCTURE`; immutable isn't possible for dataset authentication) + **`FLAG_ONE_SHOT`**, with the nonce as `Intent.identifier`, so no two datasets share a PendingIntent and the request-code reuse is gone. `FillOne` re-runs `fillCandidates` and fills only if `FillPolicy.directFillAllowed` (unflagged, or `possibly_framed` non-sensitive, no warning, not web content); otherwise it opens the picker. The picker's copy-only is `FillPolicy.copyOnly`: web content from the target itself, `web_content_in_app`, and also while matches are loading or failed (search results get no Fill button then). Tests: `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b2_*` (6). Device check needed: (1) a normal fill still works from both inline chips and the dropdown (confirms the framework sends the one-shot sender once and supplies the structure); (2) re-sending a used IntentSender from a test app fails; (3) a cancelled fill: tapping the same chip again does nothing, refocusing the field gives working rows.

### P78B-3 (low): a failed or abandoned handoff keeps the 5-minute lock exception

**Location.** `session/Ceremonies.kt:93-107` (`pending = d` before `open(...)`; only `returned()`
completes it), `session/VaultSession.kt:299` (`lockPolicy.onBackground(now, Handoff.waiting)`),
`session/LockPolicy.kt:196-201`.

**Problem.** If `open()` throws (no Custom Tabs / Auth Tab browser: `ActivityNotFoundException`) or the
coroutine awaiting `d` is cancelled (MainActivity's `lifecycleScope` ends: the task is swiped away,
the activity is destroyed while the tab is open), `pending` stays an active `CompletableDeferred`
forever. `Handoff.waiting` is then true for the rest of the process, and every later trip to the
background gets `HANDOFF_LIMIT_MS` (5 min) instead of D22's 1 minute.

**Scenario.** The owner starts a step-up, swipes the app away while the browser tab is open (process
stays cached), later unlocks through autofill and puts the phone down: the vault stays unlocked 5
minutes instead of 1. Phones with no browser that handles the Custom Tab hit it on the first step-up.

**Proof.** `Phase78BReviewTest.handoffIsNotWaitingAfterTheOpenerFails` (ignored, P78B-3): after a throw
in the open path `Handoff.waiting` is still true and `LockPolicy().onBackground(0, Handoff.waiting)`
returns 300 000 ms instead of 60 000. (On the JVM the throw comes from the `android.net.Uri` stub at
the same line as a failing `open()`.) The cancellation path is code reading.

**Fix.** `try { open(...); d.await() } finally { if (pending === d) pending = null; d.complete(Unit) }`.
Better, tie the exception to the activity: clear it in `MainActivity.onDestroy`, and cap it at the
ceremony's own `expires_at`.

**Resolution (2026-11-17, fixed).** `Handoff.openAndWait` clears `pending` in a `finally` (opener throws, coroutine cancelled) and stops waiting after the ceremony lifetime (`withTimeoutOrNull`, 5 min); `MainActivity.onDestroy` ends any wait. `opener` now takes the URL string (parsed in `MainActivity`). Tests: `Phase78BReviewTest.handoffIsNotWaitingAfterTheOpenerFails` (un-ignored) and `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b3_cancelledHandoffIsNotWaiting`, `p78b3_timedOutHandoffIsNotWaiting`, `p78b3_returnedHandoffIsNotWaiting`.

### P78B-4 (low): fields inside a WebView are filled in an app context

**Location.** `autofill/FieldClassifier.kt:90-93` (`inWebview` from the focused node's ancestor chain
only), `autofill/PvaultAutofillService.kt:45-53` (every classified field in every window becomes a
target).

**Problem.** url-matching §7.2 (DC-9) blocks the app's own entries when the focused node or an ancestor
is a WebView or has a web domain. The classifier follows that, and any node with a domain makes the
whole request `web_content_in_app` (good, fails safe). But when no node reports a domain (a WebView
showing `loadDataWithBaseURL(null, …)`, `about:blank`, `data:`, or a WebView-like renderer whose class
name doesn't end in `.WebView`) and focus is on a native field, the context is a plain app context and
the dataset's targets still include the password `<input>` inside the WebView.

**Scenario.** An app with its own native login and an embedded third-party HTML component (ad, help
widget, OAuth fragment) without a reported domain. The owner fills the app's pinned login; the password
is also written into the WebView's input, where the page's script reads it (AutoSpill).

**Proof.** `Phase78BReviewTest.webviewFieldsAreNotTargetsOfAnAppFill` (ignored, P78B-4): classify →
`inWebview = false`, the core matcher offers the pinned app item directly, and node 3 (the WebView's
password input) is in `cls.passwords`. Control `focusInsideTheWebviewIsWebContent` passes. Whether
Chromium's WebView exposes virtual children while focus is outside it varies by version; check on a
device with a test app before closing.

**Fix.** In an app context, drop every field that has a WebView (or a node with a web domain) among its
ancestors, or treat the request as `in_webview` when any target field is under one (fail safe).

**Resolution (2026-11-17, fixed).** `FieldClassifier` treats a node as web content when it or an ancestor is a WebView, reports a web domain, or is HTML (`htmlTag`, which only WebViews/browsers set, so WebView-like renderers with other class names are covered too). In an app context (focus not in web content) every web-content field is dropped from the targets, also for the "nearest preceding field is the username" heuristic, so the app's credential is never written into the page; the native fields still fill. Chosen over "make the whole request `in_webview`" because it is as safe for the WebView field and keeps the app's own login working. Tests: `Phase78BReviewTest.webviewFieldsAreNotTargetsOfAnAppFill` (un-ignored), control `focusInsideTheWebviewIsWebContent`, `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b4_htmlFieldsWithoutAWebviewClassAreWebContent`. Device check needed: a test app with a native login plus a `loadDataWithBaseURL(null, …)` WebView holding a password input; fill the native login → the WebView input stays empty.

### P78B-5 (low): the D24 gate accepts the screen-lock PIN

**Location.** `ui/Gates.kt:94-115` (`allowCredential = true`), `platform/LocalUnlockKeys.kt:152`
(`SensitiveGateKey`: `AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL`), `platform/Biometrics.kt:58`
(`setConfirmationRequired(false)`).

**Problem.** D24: "reveal or fill asks for biometrics (or the master password) again". On a phone
enrolled in BIOMETRIC mode, the gate also accepts the phone's PIN/pattern, which is much weaker
(often known to a partner or family member, or shoulder-surfed, and shown on screen while typed). With
a Class 3 face sensor, `setConfirmationRequired(false)` makes the gate pass without an explicit
gesture.

**Scenario.** Someone who knows the phone PIN finds the vault unlocked (or within a minute of use),
opens a sensitive item, chooses "Use PIN" in the prompt and sees the password. Quick unlock itself is
fingerprint-only, so this only matters inside an unlocked session, which is D24's case.

**Proof.** Code reading. Device: BIOMETRIC-mode phone, sensitive item, Show → the prompt offers
"Use PIN" and the PIN passes.

**Fix.** For `authMode == BIOMETRIC`, create the gate key with `AUTH_BIOMETRIC_STRONG` only and call
`authenticate` without `allowCredential`; keep the master-password fallback for lockout / no
biometrics (it already exists). Use `setConfirmationRequired(true)` for the D24 prompt. Keep PIN only
for DEVICE_CREDENTIAL-mode phones (there's nothing better there) and say so in the UI.

**Resolution (2026-11-17, fixed; since P78A-1 the gate is the FFI proof flow).** D24 is a single-use proof the library checks: `sensitiveChallenge(item, purpose)` → one `BiometricPrompt` with a `CryptoObject(Signature)` over the **sensitive-gate key** → `answerSensitiveChallenge`, or `answerSensitiveChallengeWithPassword` as the fallback; then exactly one reveal / OTP / attachment / fill / unprotect on that item. The key is a Keystore EC P-256 signing key `pvault.sensitive-gate.ec` (`PURPOSE_SIGN`, `DIGEST_SHA256`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`: one prompt = one signature, `setInvalidatedByBiometricEnrollment(true)`, StrongBox if present), registered with `setSensitiveGateKey` before each unlock; both earlier HMAC keys (`pvault.sensitive-gate`, BIOMETRIC|CREDENTIAL, and `pvault.sensitive-gate.bio`) are deleted on upgrade, never used. The prompt allows `BIOMETRIC_STRONG` only, `setConfirmationRequired(true)`, and its negative button is "Use master password", which (like lockout, no biometrics, or a key the library refuses) falls through to the master password. DEVICE_CREDENTIAL-mode phones register no key and go straight to the master password: the screen-lock PIN never passes D24. Tests: `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b5_d24GateIsStrongBiometricsWithConfirmationOrTheMasterPassword`, `review/D24ProofTest.kt`. Device check needed: BIOMETRIC-mode phone, sensitive item, Show → the prompt has no "Use PIN", needs a confirm tap with face, "Use master password" works; Copy and Show code each prompt again.

### P78B-6 (low): no overlay protection on the confirmations an impostor wants answered

**Location.** `AutofillAuthActivity.kt:243-264` (`offerPin`), `:180` (manual-search "Fill into …?"),
`MainActivity` / `AutofillAuthActivity` windows (no `setHideOverlayWindows`, no
`filterTouchesWhenObscured`).

**Problem.** The pin prompt is the TOFU step of url-matching §5 rule 4 (DC-33), and the app that
benefits from "Pin" is the app being filled, which runs right under our activity (same task) and may
hold `SYSTEM_ALERT_WINDOW`. Android 12+ blocks touches through untrusted overlays only at opacity
≥ 0.8; a partial or low-alpha overlay can relabel "Not now"/"Pin" or hide the installer warning.

**Scenario.** A sideloaded impostor with the real app's package name (no pinned rule yet) draws a
translucent overlay over the warning text and the buttons; the owner taps what looks like "Not now".
The impostor's signer is pinned, and later fills go to it directly.

**Proof.** Code reading; device repro with any overlay test app over the pin dialog.

**Fix.** Declare `android.permission.HIDE_OVERLAY_WINDOWS` and call
`window.setHideOverlayWindows(true)` in both activities (API 31+, minSdk is 34). Show the app's label
next to the package on both confirmations.

**Resolution (2026-11-17, fixed).** `HIDE_OVERLAY_WINDOWS` is declared; `SecureWindow.harden` calls `setHideOverlayWindows(true)` on both activities and on every `Prompts` dialog window (`HardenDialogWindow`), and sets `filterTouchesWhenObscured` on each window's root view, so every button including "Pin", "Not now" and "Fill" drops touches that land under another window. Both confirmations name the app as `"label" (package)`. Test: `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b6_manifestDeclaresHideOverlayWindows` (the window calls are device-only). Device check needed: an overlay test app (`SYSTEM_ALERT_WINDOW`, translucent) over the pin dialog → the overlay disappears while the dialog shows.

### P78B-7 (low, latent): siblings fill on one tap

**Location.** `AutofillAuthActivity.kt:169-174`.

**Problem.** url-matching §8: a sibling is used only after the user opens the row, picks the item and
confirms a sheet naming both full hosts. The picker shows "This login is for <host>" and a direct Fill
button. Siblings only come from `Web` contexts, which on Android need a trusted browser, and that list
is empty (OPEN-12), so this can't happen today.

**Scenario.** After OPEN-12 lists a browser: on `drive.example.com` the picker offers
`git.example.com`'s login with one tap (the D7 example).

**Fix.** Before filling a sibling, confirm with both hosts named ("This login is for git.example.com.
The page is drive.example.com."). Track it as a precondition for OPEN-12.

**Resolution (2026-11-17, fixed).** A sibling's Fill first shows `FillPolicy.siblingConfirmation` ("This login is for <stored host>. The page is <page host>."); with no page host it is refused. Siblings are also copy-only today through `FillPolicy.copyOnly` (any web domain on Android is web content until OPEN-12 lists a browser; the code notes that `webContent` must then become "web content in a non-browser app"). Test: `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b7_siblingConfirmationNamesBothHosts`.

### P78B-8 (low): secrets typed with the default keyboard; revealed values open to accessibility

**Location.** `ui/ItemScreens.kt:402` (notes field, `KeyboardOptions.Default`), `:347-352`
(non-concealed rows use the default keyboard), `ui/Components.kt` `SecretValue` (plain `Text`).

**Problem.** Notes are a D3 secret. A keyboard with personalised learning (Gboard by default) learns
words typed into non-password fields and may sync them. Revealed passwords and TOTP codes are exposed
through the accessibility tree; `FLAG_SECURE` doesn't cover that, and Android 14 offers
`accessibilityDataSensitive` to hide them from services that aren't accessibility tools.

**Scenario.** Banking-trojan-style malware with an accessibility grant scrapes every revealed
password; the keyboard suggests fragments of secure notes in other apps.

**Fix.** Set `window.decorView.accessibilityDataSensitive = View.ACCESSIBILITY_DATA_SENSITIVE_YES`
(API 34) on both activities. For notes and every field of a secret kind, turn off autocorrect and
request no personalised learning (`IME_FLAG_NO_PERSONALIZED_LEARNING`; Compose needs an `EditText`
interop or a `PlatformImeOptions` workaround). Also set
`importantForAutofill = NO_EXCLUDE_DESCENDANTS` on the root so a different autofill service (Google's)
never offers to save the master password typed here.

**Resolution (2026-11-17, fixed).** Every text field in both activities goes through `HardenedTextInput` (Compose `InterceptPlatformTextInput`), which adds `IME_FLAG_NO_PERSONALIZED_LEARNING`; secret fields (concealed rows, notes, master-password fields, secret `Prompts` inputs) are wrapped again with no suggestions (`TYPE_TEXT_FLAG_NO_SUGGESTIONS`, autocorrect/autocomplete off). Both activities' and the dialogs' root views are `ACCESSIBILITY_DATA_SENSITIVE_YES` (Compose has no per-node switch, so the whole window, which covers every revealed value; accessibility tools such as TalkBack still work) and `IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`. Test: `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b8_keyboardNeverLearnsAndSecretsGetNoSuggestions`. Device check needed: Gboard in a note shows no suggestions; a non-tool accessibility service sees no node text in the app.

### P78B-9 (info): the installer shown in the pin prompt can be faked over adb

**Location.** `platform/AppSigners.kt:33`.

**Problem.** `InstallSourceInfo.installingPackageName` is whatever the installing session claimed;
`adb install -i com.android.vending app.apk` (or `pm install -i`) makes a sideloaded APK look like a
Play install, which suppresses the DC-33 warning. `initiatingPackageName` (who actually started the
install: `com.android.shell` here) can't be set that way.

**Fix.** Show and check `initiatingPackageName` as well (warn when either is unexpected), and
`originatingPackageName` when present.

**Resolution (2026-11-17, fixed).** `AppIdentity` also carries `initiatingPackageName`, `originatingPackageName` and the label; `AppSigners.pinPrompt` shows "Installer claimed" and "Install started by", warns when either isn't Google Play (or is unknown), and says the install record is not proof the app is genuine (the certificate is what gets pinned). Test: `apps/android/app/src/test/kotlin/org/example/pvault/review/Phase78BFixTest.kt` `p78b9_pinPromptChecksAndShowsTheInitiator`.

---

## Accepted residuals and notes for the owner (not findings)

- **Time-bound device key and phone unlock.** Keystore auth tokens are per user, not per app: unlocking
  the phone with a fingerprint (or any app's strong-biometric prompt) opens `DeviceSignKP`'s 900 s
  window, so `Gates.deviceKey` often skips its prompt. Everything the device key alone can reach still
  needs `KEK` (per-use biometric key) or a YubiKey step-up, so this is what `T` means in practice, not a
  hole. Worth one line in the README's T choice.
- **What the filled app receives.** Autofill gives the values to the app's process by design; inline
  chips give the site + username (D20) to the keyboard app. Both are inherent to the platform.
- **Memory after lock.** Revealed values leave composition on lock, but `String`s from `revealField`,
  `fillCredential`, the typed MP and the `Dataset` stay in the Java heap until GC and can't be wiped
  (crypto §11 has no Android/JVM rule; the iOS/Kotlin side should get one sentence there).
- **Restore pending.** `AutofillAuthActivity` treats `Unlocked(restorePending = true)` as unlocked. The
  core keeps the vault closed after the `rollback` verification error, so item calls fail; harmless
  today, but showing "open the app to acknowledge the restore" would be clearer.
- **Revoked device keeps its index.** On `device_revoked` the app only locks; `identities.bin` (site +
  username) stays and the service keeps offering rows until "Forget this phone".
- **Debug builds.** CI builds only the debug APK, which is `debuggable` (`run-as` reads
  `noBackupFilesDir`, a debugger can read the unlocked heap). Install only the signed release build
  on the owner's phone (README step 1 already says so).
- **Supply chain.** The committed `gradle-wrapper.jar` (SHA-256 `3b8a2577…68e98`) is byte-identical to
  the one inside the checksum-pinned Gradle 9.8.2 distribution, verified here. CI doesn't re-check it
  on PRs (a PR can change build scripts anyway, and the job has no secrets). `verification-metadata.xml`
  is trust-on-first-generation SHA-256 with signatures off; fine with the lockfile review habit.
  JDK / cmdline-tools / NDK are SHA-256 pinned, the container image and checkout action by digest, no
  Actions cache.
- **`dev-server` can't reach an app build.** `pvault-ffi` has `default = []`; `build-rust.sh` builds
  `cargo ndk … -p pvault-ffi --lib` without features and the bindings come from a featureless host
  build, so `Endpoint.devUnixSocket` doesn't exist in the app. Verified.
- **Ceremony return scheme.** `CeremonyReturnActivity` is exported: any foreground app can fire
  `pvault-auth://ceremony-done`, which only makes the app re-ask the server (a "Not confirmed yet"
  prompt at worst). Another app claiming the scheme (Custom Tab fallback only; Auth Tab delivers to the
  launcher) learns a ceremony id that is already satisfied, so it can't answer it (api.md §4.5).
- **Key security level** isn't checked (`KeyInfo.securityLevel`); a phone without TEE-backed Keystore
  would get software keys silently. Not a realistic target phone; a one-line check could warn.
- **PendingIntent request codes** are reused across fill requests with `FLAG_CANCEL_CURRENT`, so an
  older dropdown's rows stop working after a newer request. Safe (no cross-request extras), only a
  usability glitch; P78B-2's nonce fix removes it.
- `QUERY_ALL_PACKAGES` is needed for signer checks (README). Compatibility mode is off (no
  `compatibility-package` in `autofill_service.xml`), as DC-29 requires.

## Checked and fine

- Manifest: `AutofillAuthActivity` not exported; the autofill service requires
  `BIND_AUTOFILL_SERVICE`, the credential provider `BIND_CREDENTIAL_PROVIDER_SERVICE` and is disabled
  and inert. `allowBackup=false`, `fullBackupContent=false`, data-extraction rules exclude everything;
  state lives in `noBackupFilesDir`.
- No `Dataset` carries a value before the user picks (`Field.Builder().build()` + authentication);
  inline/dropdown rows show only site + username (D20); `app_unpinned`, `copy_only`, siblings and the
  DC-9 warning go to the picker; our own package is never filled. `activityComponent` is overwritten
  by system_server if an app forges it, so the package name is trustworthy; signers come from
  `PackageManager`, never from the structure. Any reported web domain from a non-browser makes the core
  return `web_content_in_app` (empty OPEN-12 list fails safe).
- Keystore parameters match crypto §8.1/§8.3: device key EC P-256 sign/SHA-256, StrongBox→TEE,
  time-bound `AUTH_BIOMETRIC_STRONG`, invalidated on enrolment; `LocalUnlockKey` AES-256-GCM per-use
  strong biometric, invalidated on enrolment, `setUnlockedDeviceRequired`, used only through
  `CryptoObject`, IV checked; boot id from `BOOT_COUNT`.
- `FLAG_SECURE` and `setRecentsScreenshotEnabled(false)` on both windows (Compose dialogs inherit
  `FLAG_SECURE`); clipboard marked `EXTRA_IS_SENSITIVE` and cleared after 30 s (fails towards
  clearing); no `Log` calls in the app; R8 strips `Log.v/d`; FFI errors carry codes, not secrets.
- Ceremonies: only `https://vault.example.com/ceremony#id=…` is opened, ephemeral Auth Tab / Custom
  Tab; enrolment compares this phone's key fingerprint before opening the page and again after; key
  add shows `credential_fingerprint` + `model` and passes the confirmed fingerprint to
  `finishKeyAddHandoff`; every account-changing operation goes through `stepUp`.
