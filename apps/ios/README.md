# apps/ios

The iOS / iPadOS app and its AutoFill credential provider (Phase 7, PLAN §4 "iOS / iPadOS", D29,
D38, D40, D45, D55). Swift + SwiftUI; every bit of crypto, matching and vault logic is
`pvault-core`, reached through `crates/pvault-ffi` (UniFFI). This directory is UI and platform
integration only.

> **Experimental, and partly never compiled.** The iOS app is experimental. Its changes after the
> second security audit (the recovery head view, the confirmed forget dialogs and the key-gone screen)
> were written without access to a Mac: they have not been compiled or run.

## Personal Team deployment from Linux

For a Mac with the hoxc-apple desktop setup, run `apps/ios/scripts/push.sh <ssh-host>`
from the repository root. Append `iphone` or `ipad` to limit the installation and subsequent
renewals to that device. The default targets both. The Mac needs its unlocked desktop, the
paired devices on the local network, Xcode signed into the Personal Team, Rust with both
arm64 iOS targets, and XcodeGen in `~/pvault-dev/tools/xcodegen/bin`.

The push sends tracked working-tree files for iOS and Rust (stage new sources first) and
the deployment profile (`PVAULT_PROFILE` or `deploy/profile.env`) over SSH. Use a trusted Mac.
The LaunchAgent `dev.pvault.personal` reads TEAM and DEVICES via the existing hoxc-apple
scripts. It builds Release, verifies the signature and revision, and installs over the existing
personal build. Every hour it checks for pending devices or profiles with under two days left.
It reuses the last pushed snapshot. Push again to deploy code changes. See
`~/pvault-dev/push/{agent,build,iphone,ipad}.log` on the Mac. Exit 3 means pending.
To stop renewals, run on the Mac

```sh
launchctl bootout gui/$(id -u)/dev.pvault.personal
mv ~/Library/LaunchAgents/dev.pvault.personal.plist ~/pvault-dev/push/
```

The generated Personal Team project uses a separate bundle ID ending in `.personal`,
the app's private keychain and standard defaults. It omits AutoFill, passkey provision,
App Groups and Associated Domains. Enrol an existing account. Security-key challenges use
the server's browser ceremony page, which must be reachable over trusted HTTPS. Creating
an account requires another client. Moving to the full app requires fresh enrolment.
If iOS cannot find the key during enrolment, expand **Use key on a computer**.
Keep the app open. Type the displayed URL into a private window on a trusted computer
that can reach the same server. Check the host and compare the entire device fingerprint
before using the key. The page never needs the master password. After successful verification
select **Check approval** on iOS. The request expires after five minutes. This option is
limited to enrolment and requires the original device to complete the request.

Generate this variant only in its dedicated snapshot because XcodeGen writes the same
project and Info.plist paths as the full app. The remaining instructions cover the full app.


## Layout

| Path | What |
|---|---|
| `project.yml` | XcodeGen spec (the `.xcodeproj` is generated, gitignored) |
| `Config/Base.xcconfig` | bundle prefix, app group, keychain group, iOS 17.0; includes the gitignored `Config/Local.xcconfig` (Team ID) |
| `Config/Simulator.entitlements` | embedded only in **unsigned simulator** builds, so the keychain works there |
| `scripts/build-rust.sh` | builds pvault-ffi for `aarch64-apple-ios` + `-sim`, generates the Swift bindings, assembles `Rust/PvaultFFI.xcframework` |
| `scripts/dev-e2e.sh` | from the server: simulator end-to-end tests against a throwaway local server |
| `scripts/weekly/` | D55 weekly rebuild + install (script + LaunchAgent plist; **not installed**) |
| `scripts/make-app-icon.sh` | regenerates `PasswordVault/Assets.xcassets/AppIcon.appiconset` (L-Icons board) from the mark's path data (Mac, no network; PNGs committed) |
| `VaultKit/` | framework shared by app and extension: generated bindings + platform layer |
| `PasswordVault/` | the app (setup + management, D38) |
| `AutoFill/` | the credential provider extension |
| `Tests/` | XCTest, hosted by the app, run in the simulator |

**Design (system C, design v3 boards 16 M-iPhone / M-iPad; `VaultKit/Design/`)**: tokens 1:1 with
`design/tokens.css`, Space Grotesk + Fira Code from `crates/pvault-ui/fonts/` (VaultKit resources,
registered once per process, Fira Code without ligatures; Kreatura uses IBM Plex Mono and Amatic SC
titles from the same folder, square corners and cut-paper cream fills, see `PVType` / `PVCutPaper`),
the mark and icon paths, and the shared components; the app and the AutoFill extension both use it. iPhone = three tabs (Vault, Generator,
Settings); regular width (iPad) = split view (sidebar with type filters + counts, list, detail). What is
built from which board state, deviations and "not built": `docs/DESIGN-IMPLEMENTATION.md`, "Mobile · iOS".

**Platform layer (`VaultKit/`)**

- `SecureEnclaveKeys.swift`: three Secure Enclave P-256 keys in the shared keychain group, all
  `.privateKeyUsage` + `.biometryCurrentSet` (`.userPresence` only when the device has no biometrics
  at all; during a Face ID lockout no key is created, the user retries after a passcode unlock,
  review P78A-10):
  `device-sign` (`DeviceSignKP`, crypto §8.1, `WhenUnlockedThisDeviceOnly`), `local-unlock`
  (`DeviceUnlockKey`, §8.3, `WhenPasscodeSetThisDeviceOnly`, ECIES
  `.eciesEncryptionCofactorVariableIVX963SHA256AESGCM`) and `sensitive-gate` (the D24 re-auth key,
  §10, separate from the unlock key; registered with the client by `setSensitiveGateKey`, and
  `SensitiveGate.prove` signs the FFI's single-use challenge under a fresh `LAContext`: **one Face
  ID per reveal / copy / fill / attachment / "Sensitive" switch-off**, with the master password as
  the app's fallback). `UnlockContext` = one `LAContext` per unlock, evaluated once,
  passed with `kSecUseAuthenticationContext`, set to `interactionNotAllowed` (callbacks never
  prompt from a library thread), invalidated on lock. Boot id: `kern.bootsessionuuid` → `iosBootId`.
  **Simulator:** Apple-silicon simulators report `SecureEnclave.isAvailable` but can't make
  biometric enclave keys, so a DEBUG simulator build uses a software `SecKey` stand-in
  (`KeyBacking.softwareDebugSimulator`); device and release builds can't select it.
- `Keychain.swift`: `DeviceState`, the quick-unlock record and a pending recovery, as keychain
  items, `ThisDeviceOnly` (D3: nothing secret on disk; not in backups).
- `WebAuthn.swift`: the native security-key prompt (`ASAuthorizationSecurityKeyPublicKeyCredentialProvider`,
  UV required, D52), options JSON in, `toJSON()` credential JSON out. The "who answered a
  registration" check (api.md §4.5) runs in the FFI (`signupRegisterKey`, `finishKeyAdd`); the app
  shows `model` + credential fingerprint after every registration and the device fingerprint before
  enrolment (TM-R53).
- `Policies.swift`: D22 lock timer (1 min in the background, adjustable), clipboard (30 s
  `expirationDate`, `localOnly`), shared settings (QuickType off by default, D40).
- `AutoFillSupport.swift`: service identifier → matcher context, the QuickType re-check, the
  QuickType identity gate (decided by the core: `iosQuicktypeIdentities`, url-matching §7.3 + DC-15),
  the flag reasons, the memory probe.
- `Passkeys.swift`: the passkey provider's platform side (section "Passkeys"): the UV → D24 proof
  decision, iOS requests → FFI requests, FFI results → `ASPasskey*Credential`, error mapping,
  passkey identities for the store.
- `VaultSession.swift`: the client's lifecycle (reload, unlock, quick unlock, seal, lock, sync,
  forget) and the error → reaction table. `unlockWithPassword`, `enterMasterPassword` and
  `setupSession` are `@available(iOSApplicationExtension, unavailable)`: the extension can't run
  Argon2id by mistake. **The app is the only writer of `DeviceState`** (P78A-3, below). A stored
  device that can't be loaded is never wiped by the app itself: when its device key is definitely
  gone (deleted, invalidated by a biometric change, or not the state's key) the app shows "This
  iPhone's key is no longer usable" and offers the confirmed "Forget this iPhone" (D106); any other
  error shows "Try again" (P78A-6). Either way everything is kept until the user confirms. The quick-unlock record is deleted only when it can never work (its own
  checks, `mp_required`, its key invalidated). `lock()` locks the UI first, then the library, then
  the server session, and always wins over an unlock in flight (P78A-5, P78A-7). Every
  master-password entry (`unlockWithPassword`, `enterMasterPassword`, `changeMasterPassword`) makes a
  new quick-unlock record inside the library call (crypto §8.3) and hands it to
  `QuickUnlockStoreSink`, which stores or deletes it, also when the sync after the login fails
  (P78E-3); setup flows (`adopt`) seal nothing (no boot marker) and delete any old record.
- `TailnetRoute.swift`: api.md §2 check (3). The library asks `TailnetRouteCheck.shared` before every
  request; each time it opens a **new** UDP `NWConnection` to each pinned address, `100.64.0.10:443`
  and `[fd7a:115c:a1e0::a]:443` (nothing is ever sent on them), reads their first paths
  concurrently (≤ 0.5 s in all; a few ms measured) and cancels them, and answers yes only if both
  paths are satisfied and go over the VPN tunnel (`usesInterfaceType(.other)`): the transport may
  use either family, so the same rule as Android.
  Fresh per request (P78E-1): a long-lived connection keeps the interface it became ready on, so
  turning Tailscale on later, or a suspension, would leave a stale answer.
  Otherwise the request isn't sent and the app says "Tailscale isn't connected". Why not
  `NWPathMonitor`: Tailscale is a split tunnel, so the device-wide path stays on Wi-Fi / cellular
  (api.md §16).

## Build and test (Mac)

```sh
source ~/pvault-dev/env.sh                       # Rust 1.100 + iOS targets, XcodeGen, IPHONEOS_DEPLOYMENT_TARGET=17.0
apps/ios/scripts/build-rust.sh [--sim-only]      # Rust/PvaultFFI.xcframework + Rust/Generated/PvaultFFI.swift
cd apps/ios && xcodegen generate
xcodebuild -project PasswordVault.xcodeproj -scheme PasswordVault \
  -destination 'platform=iOS Simulator,name=iPhone 16' \
  -derivedDataPath ~/pvault-dev/DerivedData CODE_SIGNING_ALLOWED=NO test
```

109 unit tests (`PrivacyCoverTests`: the D22 cover window over presented sheets; `QRScanTests`: the scanner's accept/refuse decisions through the core and its permission states; `DesignTests`: tokens vs `design/tokens.css`, fonts, no ligatures, path reader, screen
helpers, one render of every board state on iPhone and iPad sizes, with
`TEST_RUNNER_PVAULT_SNAPSHOTS=<dir>` writing PNGs; and the earlier ones: keychain, software key through the FFI, ECIES wrap, sensitive gate, boot id, WebAuthn
JSON, lock timer, clipboard, settings defaults, matcher wiring, QuickType gate, error reactions,
memory probe, recovery record, item templates, and 16 passkey tests: the UV decision table, request
and response mapping, error mapping, the identity-store gate). From the server, `CARGO_TARGET_DIR=… apps/ios/scripts/dev-e2e.sh` adds 3
end-to-end tests against a throwaway `pvault-server` (dev transport over a forwarded unix socket;
meta, a refused setup token, and Argon2id at real cost in-process with memory numbers). Sign-up and
enrolment aren't driven end to end here: they need attested YubiKey answers, which only the Rust
test authenticator produces (`cargo test -p pvault-ffi` covers those flows). CI:
`.github/workflows/ios.yml` (`macos` runner, no signing, no cache).

## Needs a paid Apple Developer team

Associated domains (`webcredentials:…?mode=developer`, D29), the AutoFill credential provider
capability, app groups and the shared keychain access group all need capabilities on an App ID in a
**paid** team; a free Personal Team can't provision them. Development profiles from a paid team last
a year; D55 re-installs weekly anyway.

## Owner steps

### a. Team ID, bundle ids, development profile (owner)

1. developer.apple.com → Identifiers: register App IDs `<app id>` (capabilities: Associated
   Domains, AutoFill Credential Provider, App Groups) and `<app id>.autofill` (AutoFill
   Credential Provider, App Groups). App group `group.<app id>` on both. Keychain sharing
   needs no portal step (it uses the team prefix). `<app id>` is `PVAULT_APP_ID` of the
   deployment profile (docs/SELF-HOSTING.md); `scripts/build-rust.sh` writes it, with the server
   pin, to `Rust/Profile.xcconfig` as `PVAULT_BUNDLE_PREFIX`; everything else derives from it.
2. On the Mac: `apps/ios/Config/Local.xcconfig` (gitignored):
   ```
   DEVELOPMENT_TEAM = <TEAMID>
   ```
3. Xcode → Settings → Accounts: the owner's Apple ID. Register the iPhone (Window → Devices and
   Simulators, or the portal). `-allowProvisioningUpdates` then creates the development profiles with
   the entitlements in `PasswordVault/PasswordVault.entitlements` and `AutoFill/AutoFill.entitlements`.
   No TestFlight (D29).

### b. Server: AASA app id, client allowlist (owner, root on the server)

The server serves `/.well-known/apple-app-site-association` from `[apple] team_id, bundle_id` in
`/etc/password-vault/server.toml` (api.md §4.5a). `deploy/setup.sh --apple TEAM BUNDLE` writes that
section, and later runs without `--apple` keep it (done by the owner on 2026-11-17 with Team ID
`9D4ZFS65U8`). To set or change it:
```sh
sudo bash deploy/setup.sh --apple <TEAMID> <app id>
curl -s https://vault.example.com/.well-known/apple-app-site-association   # from a listed device
#   {"webcredentials":{"apps":["<TEAMID>.<app id>"]}}
```
The iPhone must be a vault client (gate 1 + 2): `sudo bash deploy/setup.sh --add-client <iphone tailscale name>`
if it isn't in `clients.conf` yet.

### c. iPhone settings (owner)

Settings → Privacy & Security → **Developer Mode** on (restart). After the first install: Settings →
Developer → **Associated Domains Development** on (lets `?mode=developer` fetch the AASA from the
server itself). Tailscale VPN on. Settings → General → AutoFill & Passwords → enable Password Vault.

### d. First device build + install (owner, on the Mac)

```sh
source ~/pvault-dev/env.sh
apps/ios/scripts/build-rust.sh                       # device + simulator slices
cd apps/ios && xcodegen generate
xcodebuild -project PasswordVault.xcodeproj -scheme PasswordVault -configuration Debug \
  -destination 'generic/platform=iOS' -derivedDataPath ~/pvault-dev/DerivedData-device \
  -allowProvisioningUpdates build
xcrun devicectl list devices                         # the iPhone's identifier
xcrun devicectl device install app --device <ID> \
  ~/pvault-dev/DerivedData-device/Build/Products/Debug-iphoneos/PasswordVault.app
```
The login keychain may ask to allow `codesign` to use the key ("Always Allow" for unattended weekly
runs). Debug includes the extension's memory-measurement button (g); use `-configuration Release`
otherwise. Then in the app: **Set up this device** (username, MP, YubiKey).

### e. `?mode=developer` WebAuthn spike — OPEN B-1 (owner, on the iPhone)

1. AASA fetched over the tailnet: Settings → Developer → Associated Domains diagnostics, enter
   `vault.example.com`: the app id validates. (Server side: the AASA request in the server log.)
2. Enrolment's YubiKey step on the native prompt works over **NFC** and over **USB-C/Lightning**
   with each of D18's YubiKeys (PIN set: iOS needs it). Also a step-up (Account → Devices → revoke a
   test device, or Settings → MP age "Save") and a key add (Account → Security keys).
3. The AutoFill extension is enabled, the sheet offers and fills a login (Safari, a login page whose
   host is saved in the vault).
4. Keychain sharing + app group work: the extension unlocks with Face ID after the app did one MP
   unlock (same device key, same record).
5. Re-install over the existing app (d again): still enrolled, quick unlock still works.
6. With Tailscale on, the AASA fetch works; turn iCloud Private Relay on and repeat 1–2.
7. Route check (P78E-1): open the app with Tailscale **off** → "Tailscale isn't connected"; turn
   Tailscale on and retry **without killing the app** → it syncs; turn it off → refused again. The same
   in the AutoFill extension (open the sheet with Tailscale off, then on). Also after the app was
   suspended in the background for a few minutes with Tailscale toggled meanwhile.

**If 1 or 2 fails:** record the outcome in client-platforms.md OPEN B-1, turn on Settings → "Use the
browser sheet for YubiKey steps" and run the fallback checks in "Ceremony fallback" (the server must
be redeployed with the `/ceremony` page first).

### f. D40 QuickType test (owner, on the iPhone)

QuickType registration is **off** until this passes (Settings → "Suggest logins above the keyboard").
With test items (synthetic passwords) for: `https://git.example.com`, `https://example.com`,
`https://alice.github.io`, `https://fass.example` (and if possible `https://faß.example`), turn the
setting on, then open in Safari: `drive.example.com`, `login.example.com`, `bob.github.io`,
`http://git.example.com`, `faß.example` / `fass.example`. **Pass** = the QuickType bar suggests a
login only on its exact host (never on the sibling, parent, other tenant, `http`, or the other IDN
form). The core decides what is registered (`iosQuicktypeIdentities`, review P78A-2): only `https`
`host`-mode entries on public hostnames that one item names, never D24 items, never IP literals
(`192.168.1.1`, `100.64.0.10`, `192.0.2.64:8096`), `.local` / `.lan` / `.internal` /
`.home.arpa` / single-label hosts (`nas.local`, `router`, `printer.lan`), `host+port` entries
(`shop.example.com:8443`) or `domain` / `prefix` / `regex` entries, and, until the §7.4 measurement,
no host with `ss` or an `xn--` label. Also check: with such items saved, none of
`https://192.168.1.1`, `https://nas.local`, `https://router`, `https://shop.example.com:9999` shows a
QuickType suggestion (they go through the sheet), and turning the setting **off** removes every
suggestion even while Password Vault is disabled in iOS Settings. If anything matches more broadly: turn the setting off (D40) and
note the case in url-matching §7.3; the AutoFill sheet still works. Also record what iOS hands over
for `ß` / `ς` / ZWJ hosts (url-matching §7.4, `folds_idna_deviations`).

### g. Extension memory measurement (owner, Debug build on the iPhone)

In any login field: AutoFill sheet → Password Vault → (Face ID) → **DEBUG** section → enter the MP →
"Run Argon2id here". It runs `verifyMasterPassword` (Argon2id at the account's real parameters,
64 MiB, t = 3; local, no network) **inside the extension process** and shows footprint
before/peak/after and `os_proc_available_memory`. Note the numbers in client-platforms A1. Simulator
reference (app process, `dev-e2e.sh`, 2026-11-17): footprint 28 MiB → peak 92 MiB (+64), 0.54 s;
`os_proc_available_memory` is 0 there (no limit enforced). The extension never runs Argon2id in
normal use whatever the result (quick unlock only).

### h. D55 weekly rebuild + install (owner)

`scripts/weekly/rebuild-install.sh` (fetch → build-rust → xcodegen → Release build with
`-allowProvisioningUpdates` → **entitlements check** → `devicectl device install` over Wi-Fi → Pushover →
delete build output) and `scripts/weekly/weekly.plist.in` (LaunchAgent template, Sunday 03:30,
`Nice` 10; installed as `<app id>.weekly.plist`, the app id being `PVAULT_APP_ID` of the profile).

TM-R49 (review P78A-4): Release sets `CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO` (`project.yml`), so
Xcode doesn't add `get-task-allow`. The script reads `codesign -d --entitlements` of the app and every
`.appex` and **refuses to install** if any has `get-task-allow = true`, and checks that the app's
`PvaultBuildCommit` (shown in Settings → About → Build) is the commit it built. CI (`ios.yml`) checks
the Release setting and the entitlements files. **Device check:** whether a development profile signs
and installs a build without `get-task-allow` is the Phase 7 spike item; if `devicectl` refuses it,
record that against TM-R49 rather than turning the injection back on. (Debug device builds, step d,
keep `get-task-allow`: use them only for the spike, never as the installed app.)
```sh
mkdir -p ~/pvault-dev/weekly && cp apps/ios/scripts/weekly/rebuild-install.sh ~/pvault-dev/weekly/
cat > ~/pvault-dev/weekly/config <<'EOF'
REPO_URL=https://git.example.com/alice/password-vault.git
BRANCH=master
DEVICE=<iPhone identifier>
TEAM_ID=<TEAMID>
EOF
~/pvault-dev/weekly/rebuild-install.sh --dry-run && ~/pvault-dev/weekly/rebuild-install.sh
APP_ID=org.example.pvault   # PVAULT_APP_ID of your deployment profile
sed "s/@APP_ID@/$APP_ID/g" apps/ios/scripts/weekly/weekly.plist.in > ~/Library/LaunchAgents/$APP_ID.weekly.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/$APP_ID.weekly.plist
```
The iPhone must stay network-paired (Xcode → Devices → "Connect via network").

## Passkeys

iOS 17+ (`ProvidesPasskeys = true`). The keys, signatures, the UV flag and every check are the
core's (`passkeyCreatePrepare` + `passkeyCreateCommit` / `passkeyAssert`, crates/pvault-ffi README
"Passkeys"; a Cancel before the commit discards the prepared passkey, "Save passkey" runs once per
tap burst, review P78D-3; proofs are bound to the request's `clientDataHash`); the extension maps
requests and results (`VaultKit/Platform/Passkeys.swift`, `AutoFill/CredentialProviderViewController.swift`).

**What works (simulator-tested at the mapping level; the flows themselves are covered end to end by
`cargo test -p pvault-ffi --test passkeys`):**

- **Sign in, from the sheet** (`prepareCredentialList(for:requestParameters:)`): this RP's passkeys
  (`passkeyRefs`, filtered by `allowCredentials`) above the matching passwords; the user picks the
  login. A picked password fills as before.
- **Sign in, from an identity iOS offered** (`prepareInterfaceToProvideCredential`): the identity's
  login (`recordIdentifier` = item id) and credential id must still be current (`passkeyRefs`),
  else `credentialIdentityNotFound`. Only that login signs (P4C-5).
- **Without UI** (`provideCredentialWithoutUserInteraction`): only when this process is still
  unlocked, the login isn't sensitive and the RP said `discouraged` (no proof due). Everything else
  answers `userInteractionRequired` (conservative: a `preferred` RP gets Face ID in the UI rather
  than a silent UV = 0 assertion).
- **Create** (`prepareInterface(forPasskeyRegistration:)`): an RP that doesn't accept ES256 is
  refused before any prompt; an `excludeCredentials` hit (iOS 18+ hands them over) ends with
  `matchedExcludedCredential`. The screen offers the login that already holds this account's
  passkey (`passkeyAccount`) or a new login (optional title, default the RP ID; never `rp.name`, P4C
  C2), with a vault picker when more than one vault is writable. The core commits before iOS gets
  the credential. This is the extension's only write to the server; it still never persists the
  device state (P78A-3), the app's next sync catches up.
- **UV / D24 (review C1)**: one Face ID with the sensitive-gate key = one `SensitivePurpose.passkey`
  proof = one call; the FFI sets UV only when the call consumed it, so the app can't claim UV the
  user didn't give. `PasskeyUV.plan`:

  | RP asks | login | proof possible | done |
  |---|---|---|---|
  | `required` | any | yes / no | Face ID / stop ("needs Face ID") |
  | any | sensitive | yes / no | Face ID / stop |
  | `preferred` | normal | yes / no | Face ID / UV = 0 |
  | `discouraged` | normal | any | UV = 0 |

  "Proof possible" = the gate key exists and its prompt can run now (a Face ID lockout is "no").
  The extension has no master-password fallback (no Argon2id there): when a proof is due and Face
  ID isn't available, the request stops with "unlock the iPhone with its passcode and try again, or
  open Password Vault". A new login is proven through `passkeyNewLoginBinding()`. A locked
  extension asks Face ID twice for a proven sign-in (quick unlock, then the proof): the unlock's
  `LAContext` is never reused as a proof.
- **Responses**: `ASPasskeyAssertionCredential` takes the FFI's DER signature as is (WebAuthn ES256
  assertion signatures are DER); `ASPasskeyRegistrationCredential` takes the `"none"` attestation
  object.
- **Errors**: `passkey_excluded` → `matchedExcludedCredential` (iOS 18+, `failed` before);
  `passkey_no_credential` / `not_found` → `credentialIdentityNotFound`; other passkey refusals →
  `failed`; Face ID cancelled, network, `uv_required` / `reauth_required` / `challenge_expired` →
  the error screen with "Try again" (a new proof); in the no-UI path → `userInteractionRequired`.
- **Identity store** (D45): after every sync, master-password unlock and create, `ASPasskeyCredentialIdentity`s
  (rp id, user name, credential id, user handle, record id = item id; no key material) from
  `allPasskeyRefs()`, **behind the same QuickType setting as passwords** (D40, default off), never
  for sensitive logins (url-matching §7.3 "never register D24 items"). Turning the setting off or
  signing out empties the store.
- **App**: login detail lists its passkeys (RP ID, user name, display name, created). **Removing one
  passkey isn't possible**: neither the FFI nor `ItemDraft` has a passkey removal (an ordinary edit
  keeps them); trashing the login stops all of them. Trashed/archived logins show none
  (`allPasskeyRefs` skips them).

**Choice for the owner (D40 vs passkeys):** D40's concern is iOS matching a *password* identity more
broadly than D7's exact host. Passkey identities are offered by iOS under WebAuthn's RP ID rule
(url-matching §7.3: "needs no extra matcher rule"), so that concern doesn't apply to them, and a
separate "suggest passkeys" switch would be reasonable. Kept conservative: one switch for both,
default off, until the owner decides.

**Owner device test** (Debug or Release device build, step d; Settings → General → AutoFill &
Passwords → Password Vault on, and "Passkeys" allowed for it):
1. Safari → https://webauthn.io → username `pv-test-<n>`, **Register** → choose Password Vault in
   the save sheet → the confirm screen names `webauthn.io` → Save → Face ID (webauthn.io asks
   `preferred`). The site shows success; the app shows the new login with the passkey under
   Passkeys. Repeat with webauthn.io's advanced settings: UV `required` (Face ID always),
   `discouraged` (no Face ID); and "Register" again with the same name → refused as excluded
   (iOS 18).
2. **Authenticate** on webauthn.io with QuickType **off**: does Safari's passkey sheet offer
   Password Vault (directly or via "Other options" / the key icon)? Record the answer: if it
   doesn't, passkey sign-in needs the setting on, which strengthens the case for a passkey-only
   switch.
3. Turn QuickType **on** (Settings in the app), sync, reload webauthn.io → the passkey appears in
   the QuickType bar / passkey sheet as `pv-test-<n>`; sign in with it (Face ID for `preferred`).
   Mark the login sensitive in the app → its passkey disappears from QuickType after a sync, and
   signing in from the sheet always asks Face ID.
4. Face ID locked out (fail it 5 times, then cancel): a `required` sign-in stops with the "needs
   Face ID" message, nothing is signed.
5. A second RP if available (e.g. github.com passkey enrolment) to see a real site's options
   (`excludeCredentials`, algorithms).

## Ceremony fallback (browser sheet, off by default)

The api.md §4.5 "iOS fallback" (client-platforms B1, review P78A-9): YubiKey steps open the server's
`/ceremony` page (`web/ceremony/`) in an ephemeral `ASWebAuthenticationSession`, the page runs WebAuthn
in Safari and posts the answer itself, and the app finishes through the handoff calls. It is built
(`Ceremonies.fallbackAvailable = true`) but used only when the user turns on Settings → "Use the
browser sheet for YubiKey steps" (`VaultSettings.ceremonyFallback`, default **off**): the native
prompt stays primary (D29). Code: `PasswordVault/Ceremonies.swift` (`HandoffFlow`, `WebSessionRunner`).

- **What it opens.** Only `https://vault.example.com/ceremony#id=<id>`, built from the ceremony
  id (22 base64url characters, canonical); the server's `handoff_url` must say exactly that (scheme,
  host, no port or user, path, no query, fragment), else nothing is opened.
- **What it accepts.** The page's return is exactly `pvault-auth://ceremony-done?id=<id>`
  (`web/ceremony/src/logic.ts` `callbackUrl`): same id, no port, user, path, other query items or
  fragment. Any other callback stops before the status check. The app's own `onOpenURL` ignores
  the scheme (a stray link finishes nothing).
- **How it returns.** Assertions (`enrol`, `stepup`) redirect at once. Registrations (`key_add`) show
  `registered.credential_fingerprint` + `model` and wait for "Back to the app". Either way the app
  `GET`s the ceremony; not satisfied after a close → cancelled. For an assertion **closing the sheet
  is not "cancelled"**: satisfied → continue. For a registration, a satisfied ceremony counts only
  if the sheet came back through this ceremony's exact callback (review P78G-2, as Android's
  `CeremonyChecks.verdict(…, viaCallback)`): a closed sheet stops with "Don't confirm a key in the
  app for this request; start again." and never offers "It matches", because the page then showed no
  key to compare (it refused its own answer, or the request was already answered when it loaded).
  The fresh `GET` must be of the ceremony's kind, an enrolment must show this device's fingerprint
  (as Android), and a registration must name the key that answered.
- **Who answered a registration** (api.md §4.5, TM-R53). After a key add through the page, Account →
  Security keys shows "Confirm the key that answered" with `model` and the credential fingerprint
  from the app's own `GET`; the user compares them with what the page showed. "It matches" calls
  `finishKeyAddHandoff` with that fingerprint (the core compares it again: `registration_mismatch`);
  "It doesn't match" finishes nothing (the ceremony expires unconsumed).
- **Sign-up stays native.** `signupRegisterKey` takes the credential JSON and the FFI has no handoff
  finish for `signup_register`; sign-up is closed on the real server anyway (D41).
- The sheet uses the system resolver and TLS, not the TM-R34 pin (review N2); the page itself is
  reachable only from a listed vault-client node (the Caddy gate).

Tests (`Tests/CeremonyFallbackTests.swift`, no `ASWebAuthenticationSession`: a stub presenter):
callback and page-URL forms, the id check, the switch (available, default off), the flow (callback,
foreign callback, closed sheet with and without an answer for assertions, closed sheet + satisfied
key add → the "don't confirm" stop, callback + satisfied key add → the key to confirm, kind,
enrolment binding, registration without `registered`), and `Ceremonies.registration` with the
switch on.

**Owner device checks** (after `sudo bash deploy/setup.sh` puts the page on the server; Settings →
switch on; YubiKey 5 NFC and over USB-C/Lightning):
1. A step-up (Settings → MP age "Save"): the sheet opens the page, it shows "Confirm with your
   security key", tap "Use security key", touch + PIN → the sheet closes by itself, the change saves.
2. A key add (Account → Security keys): step-up as in 1, then the registration page; after the touch
   it shows the model + fingerprint and waits. Tap "Back to the app" → the app shows the same two
   values → "It matches" → the key is listed. Repeat closing the sheet with its close button instead
   of "Back to the app" after the touch: the app must stop with "Don't confirm a key in the app for
   this request; start again." and offer no confirmation (P78G-2); the key is not listed.
3. Close the sheet before touching the key → "cancelled", nothing changes.
4. Enrolment through the sheet: on "Confirm this device" turn on "Use the browser sheet instead"
   (the same setting; Settings is only reachable after enrolment), "Use YubiKey" → the page shows
   "Add a new device" with the same device fingerprint as the app → touch → back in the app,
   enrolled. (On an enrolled phone: Account → forget this device first; the setting survives.)
5. Does Safari in the sheet offer NFC and the wired key, and does it ask for the PIN (`userVerification:
   required`)? Record it in client-platforms B1.

## DeviceState: one writer (review P78A-3)

Only the app writes `DeviceState` to the keychain. The AutoFill extension reads the stored bytes at
the start of every request while it is locked and rebuilds its client when they changed, never writes
them back, and never wipes. That keeps the app's rollback floor (HWMs, epoch keys, `remembered_kdf`,
`events_after`) from being overwritten by an older copy. The extension only reads and fills (no
commits), so nothing it learns needs persisting. It may delete the quick-unlock record, only when the
record can never work and only if the stored state hasn't changed under it (a record sealed for a
newer state is the extension's staleness, not the record's).

## Theme (graphite / Signal)

The account theme (data-model §2.9) is a token swap: `VaultKit/Design/PVTheme.swift` holds both
palettes (`design/themes.json`) behind `PVThemeState`; Settings → Appearance → Theme saves it on the
account (online only; "Couldn't save the theme" and back on failure). The app caches the vault's
value in the app group (`theme`, non-secret) after each unlock / sync; the lock screen, onboarding
and the AutoFill extension read it through `themeFromCache` (unknown → graphite). Face ID prompts and
alerts are drawn by iOS and don't follow it; the app icon and privacy cover don't either. Details:
`docs/DESIGN-IMPLEMENTATION.md` "Theming (iOS, Android)".

## Item icons (display only)

A login's stored website icon (data-model §17) shows in the vault list (iPhone and the iPad items
column) and the item view header (`PasswordVault/ItemIcons.swift` `ItemTile`), else `PVTile`. The app
never captures one (no browser favicon cache, no network). The code is in the **app target only**:
the AutoFill extension (password, one-time-code and passkey sheets, its unlock and D24 re-auth) keeps
the letter tile and can't draw an icon. Pixels come from the core (`itemIcon`, straight alpha,
premultiplied once into a `CGImage`) and live only in `ItemIconCache` (RAM, cleared at every lock):
never in the app group, the keychain or the identity store. The editor has **Remove icon** for a
login that has one.

## Known limits

- Attachments open in memory only (images and text previewed; nothing is written to disk, D3).
- The kit screens can't block screenshots on iOS; they say not to take one.
- After a Face ID unlock, operations that need the MP of this unlock (MP change, kit commit, key
  add/remove) fail with `mp_entry_required`; Account → "Enter master password" upgrades the session
  with it (`enterMasterPassword`, no lock; a typo changes nothing).
- D24 in the extension has no master-password fallback (no Argon2id there): a sensitive item needs
  Face ID, or the app.
