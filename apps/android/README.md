# apps/android: Password Vault for Android (Phase 8)

Kotlin + Jetpack Compose (Material 3, dark only, D25), the core through UniFFI (`crates/pvault-ffi`).
All crypto, matching and vault logic is in `pvault-core`; this app is UI and platform integration.

- applicationId = the deployment profile's `PVAULT_APP_ID` (default `org.example.pvault`; no store
  listing; docs/SELF-HOSTING.md). Changing it later means uninstalling and enrolling the phone again.
  The Kotlin package / Gradle `namespace` stays `org.example.pvault`.
- The server's host name comes from the same profile into `BuildConfig` (`PVAULT_SERVER_HOST`) and
  into the Rust core. The pinned addresses (optional, api.md §21.3) and `PVAULT_ROUTE_CHECK` are
  compiled into the core only; the app reads them from the library (`pinnedAddresses()`,
  `routeCheck()`). Without addresses the build uses DNS + Web PKI and the route check is `none`
  (`VpnRouteCheck` is never asked); `vpn:<iface>` runs the same VPN-route check as `tailscale`
  (Android can't see interface names). The addresses below are the placeholders.
- Keyless mode (IP-6, only in builds whose profile allows it): Settings → Approvals and changes
  (approve with the typed code, deny, cancel delayed changes, this phone's approval key) and a banner
  on the vault list. See internal development note.
- `minSdk 34` (Android 14: the Credential Manager provider APIs, `java.lang.ref.Cleaner` for the
  bindings), `targetSdk 36`, `compileSdk 37`. ABIs: `arm64-v8a`, `x86_64`.
- Connects only to `https://vault.example.com` at `100.64.0.10` / `fd7a:115c:a1e0::a`
  (TM-R34, `Endpoint.production(VpnRouteCheck)`); DNS is never used, so **Tailscale must be on**.
  Before every request the library asks `platform/VpnRouteCheck.kt` whether the active network has
  `TRANSPORT_VPN` **and** its routes send both `100.64.0.10` and `fd7a:115c:a1e0::a` into
  that VPN (api.md §2 check (3), P78E-2: a DNS-only or split VPN that doesn't route them reads "no";
  another full-tunnel VPN reads "yes", the documented residual); if not, nothing is sent and the app
  says "Tailscale isn't connected" (also when this app is excluded in Tailscale's split-tunnelling
  settings). Every MP entry hands its new quick-unlock record to `QuickUnlockStoreSink`, also when
  the sync after the login fails (P78E-3). The app has no
  dev-server transport (the `dev-server` cargo feature is never enabled for it).

## What is in it

| Area | Where | Notes |
|---|---|---|
| Device key (crypto §8.1) | `platform/DeviceKeys.kt` | Keystore EC P-256, `PURPOSE_SIGN`, SHA-256, StrongBox if present else TEE, time-bound user auth **T = 900 s** after a strong-biometric prompt, invalidated by a biometric enrolment change. No biometrics enrolled: `AUTH_DEVICE_CREDENTIAL` (and no quick unlock). |
| Quick unlock (crypto §8.3) | `platform/LocalUnlockKeys.kt` | Keystore AES-256-GCM, per-use `AUTH_BIOMETRIC_STRONG`, `setUnlockedDeviceRequired`, invalidated by enrolment change; used through `BiometricPrompt.CryptoObject`; wrap = `IV ‖ ct ‖ tag`, AAD = the library's AD. Boot id = `Settings.Global.BOOT_COUNT` via `androidBootId`. |
| D24 gate | `platform/SensitiveGateKeys.kt`, `session/SensitiveProof.kt`, `ui/Gates.prove` | The **FFI's single-use proof** (review P78A-1, crates/pvault-ffi README "D24"): the library refuses every secret of a sensitive item (reveal incl. history, OTP code, attachment, fill incl. autofill, and an update that clears the flag) with `reauth_required` until the app answers a fresh challenge for that item and purpose (`Reveal` / `Fill` / `Unprotect`). The answer is a signature by the **sensitive-gate key** (Keystore EC P-256 `pvault.sensitive-gate.ec`, `PURPOSE_SIGN`, SHA-256, per-use `AUTH_BIOMETRIC_STRONG`, invalidated by an enrolment change, StrongBox if present; registered with `setSensitiveGateKey` before each unlock) made in one `BiometricPrompt` with `CryptoObject(Signature)` and an explicit confirmation tap, or the master password (`answerSensitiveChallengeWithPassword`) from the prompt's "Use master password", on lockout, or with no usable key. One prompt = one use; a copy is its own use. Never the screen-lock PIN (P78B-5): DEVICE_CREDENTIAL phones use the master password. The earlier HMAC keys are deleted on upgrade. A policy implemented once in the library, not encryption (crypto §10, CR-26). |
| On-device data (D3) | `platform/StateStore.kt` | `noBackupFilesDir/pvault/`: `DeviceState` bytes, the wrapped quick-unlock record, the enrolment record (key alias, name), the D20 index (title + username + URL rule, no secret), the core's `KEK`-tagged trusted key set (`trusted-keys.bin`, opaque, through `platform/TrustedSetFile.kt`, the FFI `TrustedSetStore`; D95). `allowBackup=false`; the data-extraction rules exclude everything. |
| Session, D22 | `session/VaultSession.kt`, `LockPolicy.kt` | Lock after 1 min in the background (5 min while the WebAuthn page is open in the browser, the ceremony's TTL), token keep-alive every minute in the foreground, lock on a lost session or a verification failure. |
| WebAuthn handoff (api.md §4.5) | `session/Ceremonies.kt`, `ui/Gates.kt`, `ui/MainActivity.kt` | Auth Tab (Custom Tab fallback, ephemeral) on `handoff_url`; only `https://vault.example.com/ceremony#id=…` is ever opened. Return via `pvault-auth://ceremony-done` or the tab closing, then `ceremonyStatus`. Enrolment: the ceremony's device fingerprint must equal this phone's. Registrations: the user confirms `credential_fingerprint` + `model` against the page before `finishKeyAddHandoff`. |
| App | `ui/*` | Enrol this phone (username + MP + YubiKey), unlock (MP; fingerprint after the first MP unlock), items + search + trash, detail for every type (reveal on demand, copy, TOTP), create (forms from the library's `itemTemplate`) / edit (kept fields are never revealed; the editor holds a `beginEdit` merge base, dropped by `endEdit` on leaving) / trash / restore / delete, password history, generator, devices (rename, remove with step-up, sign out), security keys (add, remove with step-up, rename), MP change, MP age policy, kit regeneration (after a fingerprint unlock these, and key add/remove, first ask for the master password and upgrade the session in place with `enterMasterPassword`), recovery cancel, restore acknowledgement, head fingerprints, settings. `FLAG_SECURE` on every window, no recents thumbnail, clipboard marked `EXTRA_IS_SENSITIVE` and cleared after 30 s. |
| One-time code QR | `ui/QrScanScreen.kt`, `platform/QrCamera.kt`, `session/OtpQr.kt` | Editor → "Scan one-time code QR" (logins). `CAMERA` asked only there (not required: `uses-feature … required=false`); platform Camera2 + ZXing core (no ML Kit / Play services). The core's otpauth parser decides (TOTP and HOTP, as the save); the decoded URI is a secret: never logged/copied/shown, no frame stored, camera released on the first usable code, on leaving and in the background. |
| Autofill | `autofill/*` | `AutofillService` with inline suggestions (androidx.autofill `InlineSuggestionUi`) and a dropdown fallback. Fields classified from `AssistStructure` (hints, HTML attributes, input type, words). Matching by package + signing certificates (plus `webDomain`/`webScheme` and `in_webview` from the focused node's ancestors) through the **core matcher**. Suggestions come from the D20 index, so they show while locked; every dataset is **authenticated** and holds no value: `AutofillAuthActivity` unlocks (fingerprint), runs the D24 proof (`Fill`) for a sensitive item, calls `fillCredential` and returns the values. Only unflagged matches are offered inline (plus `possibly_framed` for non-sensitive items); flagged ones, siblings, search and copy are in the picker. After filling an `app_unpinned` match the app offers to pin the signer, showing the digest and the installer (DC-33). |
| Passkeys (D5b) | `passkey/*` | A Credential Manager provider (androidx.credentials 1.6.0 provider API) over the FFI's passkey calls; see **Passkeys** below. Login detail lists a login's passkeys (RP ID, user name, created; no key material). |

Not in Phase 8, on purpose: sign-up (closed on the server after the first account, D41, and the handoff
has no sign-up path; sign up on the Linux desktop app), recovery start/claim (Linux desktop), CSV
import, attachments (listed, not opened or added), the autofill **save** flow, passkeys for browsers
(the trusted-browser list is empty, url-matching OPEN-12).

## Build and test

Toolchain on the server: `source $PVAULT_TARGET_ROOT/mob-cache/env.sh` (Temurin 21, Android SDK
platforms 36 + 37, build-tools 36.0.0, NDK r28c, cargo-ndk 4.1.2, Rust Android targets).

```sh
cd apps/android
export CARGO_TARGET_DIR=$PVAULT_TARGET_ROOT/<you>/target   # optional, default <repo>/target
./gradlew --no-daemon --max-workers=4 :app:testDebugUnitTest      # JVM unit tests
./gradlew --no-daemon --max-workers=4 :app:assembleDebug          # app/build/outputs/apk/debug/app-debug.apk
./gradlew --no-daemon --max-workers=4 :app:lintDebug              # app/build/reports/lint-results-debug.html
./gradlew --no-daemon --max-workers=4 :app:assembleRelease        # unsigned unless signing is configured
```

Gradle runs `scripts/build-rust.sh`: `cargoNdk` (`cargo ndk -t arm64-v8a -t x86_64 --platform 34 build
--release -p pvault-ffi --lib` into `build/rust/jniLibs`) and `uniffiBindings` (the Kotlin bindings via
`crates/pvault-ffi/scripts/gen-kotlin.sh` into `build/generated/uniffi/kotlin`, plus the host
`libpvault_ffi.so` for the unit tests). Nothing generated is committed.

The unit tests run on the JVM: field classification on synthetic `AssistStructure`-like trees, the
locked-state suggestions through the real core matcher (host `.so` via JNA), ceremony checks, the lock
timer, the clipboard rule, the state store, the AES-GCM wrap format with a JDK key, Keystore error
mapping, boot ids, drafts, error texts, a `SetupSession` driven by a JCA key, and D24's proof flow on a real `VaultClient` (a locked client of a synthetic fresh device, JDK keys as device and gate keys: register, challenge → sign → answer, single use, replay, wrong / missing key, master-password fallback; `review/D24ProofTest.kt`). Passkeys (`passkey/PasskeyProviderTest.kt`): the options parser, caller classification (apps' `apk-key-hash` origin, browsers refused), `clientDataJSON`, the UV → proof table, selector rows, row/request binding, error mapping, the response JSON through the host `.so`, and a locked client refusing to sign. That a proven call succeeds exactly once needs an unlocked vault, so it is tested in `crates/pvault-ffi/tests/review_p78a.rs`. Flows against a dev
server are covered by `crates/pvault-ffi/scripts/kotlin-smoke.sh` (the app's bindings have no
dev-server transport). There is no emulator on the server (no KVM), so everything on a device is an owner
step below.

Dependencies are pinned in `gradle/libs.versions.toml`, and Gradle verifies each artifact against
`gradle/verification-metadata.xml` (SHA-256, written from the first download over HTTPS from Google
Maven / Maven Central). After changing a dependency, regenerate it with
`./gradlew --write-verification-metadata sha256 :app:assembleDebug :app:assembleRelease :app:testDebugUnitTest :app:lintDebug`
and review the diff. CI: `.github/workflows/android.yml` (tests, debug APK, lint; no cache, every
download SHA-256 pinned).

## Owner steps

### 1. Release signing (owner, D14)

No release key exists anywhere in the repo or on the server. Generate it yourself, once, and keep it off the
server (for example as an attachment in another password manager and on an offline USB stick). Losing it
means uninstalling and enrolling the phone again to install a newer build.

```sh
keytool -genkeypair -v -storetype PKCS12 -keystore ~/pvault-android-release.p12 \
    -alias pvault -keyalg RSA -keysize 4096 -validity 10000 \
    -dname "CN=Password Vault Android, O=alice"
```

Either let Gradle sign, with values from outside the repo (`$GRADLE_USER_HOME/gradle.properties` on the
build machine, usually `~/.gradle/gradle.properties`, or environment variables):

```properties
PVAULT_RELEASE_STORE_FILE=/home/you/pvault-android-release.p12
PVAULT_RELEASE_STORE_PASSWORD=...
PVAULT_RELEASE_KEY_ALIAS=pvault
PVAULT_RELEASE_KEY_PASSWORD=...
```

then `./gradlew :app:assembleRelease` gives `app/build/outputs/apk/release/app-release.apk`. Or build
unsigned and sign by hand with the SDK's `apksigner`:

```sh
$ANDROID_HOME/build-tools/36.0.0/apksigner sign --ks ~/pvault-android-release.p12 --ks-key-alias pvault \
    --out password-vault-0.8.0.apk app/build/outputs/apk/release/app-release-unsigned.apk
$ANDROID_HOME/build-tools/36.0.0/apksigner verify --print-certs password-vault-0.8.0.apk   # note the cert SHA-256
sha256sum password-vault-0.8.0.apk
```

Publish it as a GitHub release asset (web UI: the repository → Releases → Draft a new release; attach the
APK and put the APK SHA-256 and the signing-cert SHA-256 in the notes), or with the `gh` CLI:

```sh
gh release create android-v0.8.0 password-vault-0.8.0.apk --title "Android 0.8.0" \
    --notes "APK sha256: … Cert sha256: …"
```

### 2. Install and set up the phone (owner)

1. Tailscale on the phone, logged in. The phone must be a vault client: on the server,
   `sudo bash deploy/setup.sh --add-client <the phone's tailscale name>` (repo `deploy/`, D47), unless it
   is already in `/etc/password-vault/clients.conf`.
2. Install: `adb install -r password-vault-0.8.0.apk` (USB debugging), or open the APK from the GitHub
   release in the phone's browser and allow "install unknown apps" for that browser once.
3. Enrol a fingerprint before enrolling the phone. Otherwise the keys fall back to the screen lock and
   there is no fingerprint unlock (enrol the phone again after adding a fingerprint).
4. Open the app → **Enrol this phone**: username, phone name, master password → compare the fingerprint →
   the page opens in the browser → tap the YubiKey (NFC) or plug it in (USB-C) → back in the app →
   fingerprint prompt → enrolled. Then lock and unlock once with the master password: that turns on
   fingerprint unlock.
5. Autofill: Settings → Passwords, passkeys & accounts → **Preferred service** → Password Vault (or the
   app's Settings → "Choose autofill service…"). For keyboard chips, use a keyboard with inline
   suggestions (Gboard).
6. Passkeys: Settings → Passwords, passkeys & accounts → turn on **Password Vault** under the
   additional providers (or make it the preferred service, which covers autofill too).

### 3. OPEN B-2 test checklist (owner, about 30 min, client-platforms B-2)

On the phone, with Tailscale on and the app enrolled:

- [ ] **Auth Tab + NFC YubiKey**: Security keys → Add → the step-up page opens in an Auth Tab → tap the
  YubiKey to the phone → back in the app the server reports it. Register the new key the same way and
  check the fingerprint + model dialog against the page. Note the Chrome version.
- [ ] **Auth Tab + USB-C YubiKey**: the same with the key plugged in.
- [ ] **Custom Tab fallback**: make Firefox the default browser and repeat one step-up. The page opens in
  a Custom Tab, returns via `pvault-auth://ceremony-done` (or closing the tab), and the step-up counts.
- [ ] **Credential Manager with a tailnet-only `assetlinks.json`** (expected to **fail**), only if you
  want to settle it: temporarily serve `https://vault.example.com/.well-known/assetlinks.json` with the
  app's signing-cert SHA-256 (`apksigner verify --print-certs`), build a debug variant that calls
  `CredentialManager.getCredential` with a `GetPublicKeyCredentialOption` for RP `vault.example.com`,
  and note the error. Expected: the Digital Asset Links check is made by Google's servers, which can't
  reach the tailnet. Record the result under B-2 in `docs/spec/research/client-platforms.md`.
- [ ] **Autofill**: an app with a saved, pinned `android_app` entry shows an inline chip; tapping it asks
  for the fingerprint (when locked) and fills. An unpinned entry shows only in the picker, and after the
  fill the app offers to pin it, showing the installer. A browser login page gets no direct match (the
  trusted-browser list is empty, url-matching OPEN-12) and the picker says "copy only".
- [ ] **VPN route check (api.md §2 check (3), P78E-2)**: Tailscale on without an exit node → the app
  syncs; Tailscale on **with** an exit node → still syncs; Tailscale off → "Tailscale isn't connected";
  Tailscale off and a DNS-only VPN on (e.g. a DNS blocker app) → still "Tailscale isn't connected", on
  Wi-Fi and on cellular; this app excluded in Tailscale's app settings → refused.
- [ ] **Quick unlock after a failed sync (P78E-3)**: unlock with the master password and turn Tailscale
  off right as it says "Unlocking…": the unlock fails, but after turning Tailscale on again the next
  fingerprint unlock works (the record was replaced at the login).
- [ ] **D22**: background the app for over a minute and it is locked on return; copy a password and the
  clipboard is empty 30 s later.
- [ ] **D24**: mark a login sensitive. Show the password → one fingerprint prompt with a confirm tap and
  no "Use PIN"; Copy → another prompt; Show code → another; after 30 s the code hides instead of
  refreshing. "Use master password" works, cancelling shows nothing. Edit → untick Sensitive → Save asks
  again (cancel = still sensitive). Autofill a sensitive login → one prompt per fill. Add a fingerprint in
  the phone's settings: the next sensitive reveal falls back to the master password, and after the next
  unlock (or re-enrolment, since the device key is invalidated too) the fingerprint works again.
- [ ] **Master password after a fingerprint unlock**: unlock with the fingerprint, then Account → Change
  master password (or regenerate the kit) asks for the current master password first and continues
  without locking.
- [ ] **Reboot** the phone: fingerprint unlock is not offered (boot id); the master password works.

- [ ] **Passkeys** (see "Passkeys" below for what to expect): create and sign in with a test app, the
  locked path, a sensitive login, a browser getting nothing.

Record the phone, Android version and Chrome version you used.

## Passkeys (Credential Manager, Android 14+)

`passkey/PvaultCredentialProviderService.kt` (begin phase), `passkey/PasskeyActivity.kt` (the picked
row), `passkey/PasskeyPolicy.kt` + `WebAuthnOptions.kt` + `Json.kt` + `PasskeyTickets.kt` (pure rules,
unit-tested). All keys, signing and the WebAuthn checks are in the core (crates/pvault-ffi README
"Passkeys"); the app passes the request in and returns the response JSON the library builds.

- **Sign in** (review P78D-1): the selector first shows one constant "Password Vault" action, the
  same whether the vault is locked or unlocked and whatever it holds, so an app learns nothing about
  the vault from the answer. Tapping it unlocks if needed (quick unlock) and then lists the RP's
  passkeys (`passkeyRefs(rpId, allowCredentials)`, metadata only). An app **pinned** on a login holding
  a passkey of the RP also gets that login's row directly. No passkey index is stored on the phone.
  Picking a row re-reads that passkey, runs the proof if needed, calls `passkeyAssert` with **that**
  login, and returns `passkeyAssertionResponseJson`.
- **Create**: one "Password Vault" row. After unlocking, the app asks where to save it: the login that
  already holds this account's passkey (`passkeyAccount`) or a new login (titled with the RP ID) in a
  vault you can write to; the "isn't linked" warning comes first, then the account (cleaned by
  `passkeyDisplayText`). `passkeyCreate` commits before the response goes back; Back or the activity
  going away before the commit starts stores nothing (review P78D-3). The RP ID must be a registrable
  domain (or a name under one): `passkeyCheckRpId`, run again by the library (P78D-2).
- **User verification (D24 / C1)**: the library sets UV only when the call consumes a fresh
  `SensitivePurpose.PASSKEY` proof. The app proves when the RP says `required` (fingerprint, or the master
  password without strong biometrics), when it says `preferred` and strong biometrics are set up, and
  always for a sensitive login; `discouraged` gets UV = 0. One prompt = one passkey call, bound to that
  request's `clientDataHash` (`passkeyChallenge`, via `Gates.provePasskey`). A new login is proven
  through `passkeyNewLoginBinding()`.
- **Callers.** Apps: `clientDataJSON` is built here with `origin = android:apk-key-hash:<base64url
  SHA-256 of the caller's signing certificate>` and `androidPackageName` (the RP's server checks that
  origin against its app list). Google's guide also asks providers to check the app against the RP's
  Digital Asset Links file; that is a request to the RP's site, which this app never makes (it only
  talks to the vault, TM-R34). Instead: if the login has an `android_app` entry for the app **pinned**
  to its certificate, it is used without asking; otherwise the app shows the package and asks you to
  confirm it is the site's own app, then offers to pin it (same prompt as autofill, DC-33, which says
  that pinning also enables password autofill for that login).
  **Browsers** (a request carrying an `origin`, i.e. on behalf of a web page) get **no rows**: the
  privileged allowlist passed to `CallingAppInfo.getOrigin` is empty, like the trusted-browser list
  for password fill (url-matching OPEN-12). Passkeys on websites therefore work only where a browser
  isn't involved, until that list is filled.
- **Binding** (review P78B-2 pattern): rows' PendingIntents are explicit, mutable (Credential Manager
  adds the request) and not one-shot (as the API requires), and carry only a nonce. The activity
  accepts the request only for the package and RP ID the row was made for; tickets live 5 min in
  memory and are removed once used. The activity is not exported, `FLAG_SECURE`, overlays hidden.
- Errors go back as WebAuthn errors (`InvalidStateError` for an excluded credential, `NotSupportedError`
  for no ES256, `NotAllowedError` for a failed proof, cancellation when you back out); messages come
  from error codes only.

Owner device test (with Tailscale on, the app enrolled, the provider enabled in step 6):

- [ ] **Create in an app**: in a test app that uses Credential Manager (for example the
  `credential-manager` sample from github.com/android/identity-samples built against a test RP you
  control, or any app whose RP accepts your account), sign up with a passkey → the sheet offers
  Password Vault → unlock if asked → "Save passkey?" names the app and warns it isn't linked →
  choose "Save as a new login" → a fingerprint prompt when the RP asks for UV → the app reports
  success. In Password Vault the new login (titled with the RP ID) lists the passkey. Accept "Link
  this app?" and check the login now has the app pinned.
- [ ] **Sign in in that app**: the sheet lists the passkey by user name → pick it → no confirmation
  this time (pinned) → fingerprint if the RP asks → signed in. Lock the vault and repeat: the sheet
  shows "Unlock Password Vault" first.
- [ ] **Sensitive login**: mark it sensitive; sign in again → one fingerprint prompt every time, even
  if the RP says `discouraged`. Cancel the prompt → the app gets "cancelled".
- [ ] **Browser**: open a passkey demo site (e.g. webauthn.io) in Chrome and sign in with a passkey →
  Password Vault offers nothing (expected, OPEN-12).
- [ ] Note any app whose RP rejects the assertion (origin not accepted) with the app and RP.

## Theme (graphite / Signal)

The account theme (data-model §2.9) is a token swap: `ui/Theme.kt` holds both palettes
(`design/themes.json`) behind `AppTheme`; Settings → Appearance → Theme saves it on the account
(online only; "Couldn't save the theme" and back on failure). The session caches the vault's value in
`SharedPreferences` (`pvault_prefs` / `theme`, non-secret) after unlock and calls; screens before an
unlock, the autofill / passkey activities and the dropdown rows read it through `themeFromCache`
(`session/ThemeCache.kt`, unknown → graphite). The biometric prompt, the autofill popup frame and the
keyboard's inline chips are drawn by the system / IME; the launcher icon doesn't change. Details:
`docs/DESIGN-IMPLEMENTATION.md` "Theming (iOS, Android)".

## Item icons (display only)

A login's stored website icon (data-model §17) shows in the vault list and the item view header
(`ui/ItemIcon.kt` `ItemTile`), else the letter tile. The app never captures one (no browser favicon
cache, no network). Pixels come from the core (`itemIcon`, straight-alpha RGBA) and live only in
`VaultSession.icons` (RAM, cleared at lock): never in `SharedPreferences`, the D20 index or a
dataset. The autofill and passkey activities, unlock, D24 re-auth and prompts keep `LetterTile`
(`ItemIconTest`). The editor has **Remove icon** for a login that has one.

## Choices to confirm (owner)

- `T = 900 s` for the device key's time-bound window (crypto §8.1 OPEN). One prompt per unlock covers
  the login and about three token refreshes; in longer foreground use, a refresh asks for the fingerprint
  once more (cancel = lock). The app relies on a `BiometricPrompt` with a `CryptoObject` also opening
  time-bound keys (one prompt for quick unlock); on a phone whose Keystore doesn't, it asks a second time.
- Lock after 1 minute in the background, except 5 minutes while the security-key page is open in the
  browser (the ceremony's TTL), so a slow touch doesn't lock the vault under a step-up.
- Without enrolled biometrics the keys use the screen-lock credential, and quick unlock is off.
- `QUERY_ALL_PACKAGES` to read the signing certificates of the app being filled (sideloaded app, no Play
  policy).
- Passkeys: `androidx.credentials:credentials:1.6.0` was added (the provider entries are Slices in the
  library's own format; it pulls in androidx.biometric 1.1.0 + fragment/appcompat, about 16 new
  verified artifacts). No Digital Asset Links check: unpinned apps are confirmed by you and can be
  pinned; browsers get nothing while the trusted list is empty. `preferred` UV proves only with strong
  biometrics (no master-password prompt just for "preferred"). A new passkey's login is titled with the
  RP ID (never `rp.name`).
- D24, one prompt = one use (as on iOS): copying a value already shown on a sensitive item asks again,
  and a sensitive item's TOTP code hides when its period ends instead of refreshing.
- Every master-password entry makes a new quick-unlock record (crypto §8.3): the unlock, the master
  password typed again after a fingerprint unlock (`enterMasterPassword`) and the MP change. One
  fingerprint prompt before each authenticates the encrypt `Cipher` (and opens the device key's
  window); the library seals inside the call and the app stores or deletes what it returns
  (`session/QuickUnlockRecord.kt`). Enrolment doesn't seal (no boot marker; the next MP unlock does).
