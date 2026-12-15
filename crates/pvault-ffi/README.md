# pvault-ffi

UniFFI bindings over `pvault-core` for the **iOS (Swift)** and **Android (Kotlin)** apps (Phases 7–8).
All crypto, matching and vault logic stays in `pvault-core`; this crate is the glue: the pinned HTTPS
transport, the platform-key callbacks, the client flows as objects, and plain records for the UI.

- UniFFI **0.32.2**, proc-macro style (no UDL). Bindings are **generated, never committed**
  (library mode, this crate's own `uniffi-bindgen` bin behind the `bindgen` feature).
- `crate-type = ["lib", "cdylib", "staticlib"]`: Android loads `libpvault_ffi.so` through JNA, iOS links
  `libpvault_ffi.a` from an XCFramework.
- Kotlin package `org.example.pvault.ffi`; Swift module `PvaultFFI` (C module `pvault_ffiFFI`). See
  `uniffi.toml`.

## API overview

Every network call is `async` (Swift `async throws`, Kotlin `suspend`). Errors are one type,
`PvaultError` (Swift enum / Kotlin `PvaultException` sealed class); every variant has a stable snake_case
`code` and an English `detail` for logs. Neither ever holds a secret.

| Variant | Typical codes | What the app does |
|---|---|---|
| `Network` | `transport_connect`, `transport_timeout`; `tailscale_not_connected` (the app's `RouteCheck` said no: nothing was sent) | "Can't reach the vault (is Tailscale on?)"; `tailscale_not_connected`: "Tailscale isn't connected" |
| `Server` | The server's code (api.md §1.7) + `status`, `reason`, `retry_after_s` | per code; `mp_required` (+ `reason`) after quick unlock: delete the record, ask for the MP |
| `Locked` | `locked`, `not_signed_in`, `mp_entry_required`; `reauth_required`, `no_challenge`, `challenge_expired` (D24, below); `uv_required` (passkeys, below) | unlock / ask for the MP; D24 / passkeys: run a proof |
| `WrongCredentials` | `wrong_master_password`, `kit_self_test_failed` | "wrong" message |
| `DeviceKey` | `key_cancelled`, `key_not_authenticated`, `key_invalidated`, `device_key_mismatch`, `bad_signature`, `gate_key_missing`, `gate_key_mismatch` | invalidated / mismatch: enrol again; not authenticated: authenticate and retry (never delete anything for it) |
| `Ceremony` | `registration_mismatch`, `not_enough_keys`, `bad_credential_json` | stop the flow (api.md §4.5) |
| `QuickUnlock` | `stale_boot_id`, `expired`, `decrypt_failed`, `malformed` | delete the record, ask for the MP |
| `Verification` | core codes: `rollback`, `fork…`, `claim_invalid`, `protocol` | lock and alert (sync), or show the restore flow |
| `Conflict` | `conflict`, `conflict_retries_exhausted`, `read_only_item` | reopen the item |
| `InvalidInput` | `bad_request`, `not_found`, `weak_master_password`, `bad_id`, `unsupported`; passkey refusals (below): `passkey_rp_id_invalid`, `passkey_not_prepared`, `passkey_abandoned`, `passkey_excluded`, `passkey_no_credential`, `passkey_unsupported_algorithm`, `passkey_inconsistent`, `passkey_bad_options`, `passkey_bad_key`, `not_a_login`, `not_writable`, `no_writable_vault`, `vault_choice_required` | fix the input; passkeys: the platform's WebAuthn error |
| `Internal` | `internal` | bug report |

**Objects**

- `Endpoint.production(routeCheck)` – `https://vault.example.com` at the compiled-in tailnet addresses
  (TM-R34, below); `routeCheck` (implemented by the app) is asked before every request (api.md §2
  check (3), below). `Endpoint.devUnixSocket(path, peer)` and `devUnixSocketRouteChecked(path, peer,
  routeCheck)` exist only in builds with the `dev-server` feature.
- `SetupSession(endpoint, info, deviceName, key, deviceId?)` – a device without an account:
  - sign-up (api.md §3): `signupBegin(setupToken, username)` → for each key run
    `ceremony.optionsJson` in the native prompt → `signupRegisterKey(credentialJson)` (checks **this** key
    answered) → `canFinish` after two → `signupPrepare(mp)` (D56 check, Argon2id; returns the printed kit)
    → `signupFinish(typedKit, vaultName, nicknames)` → `VaultClient`.
  - enrolment (§4.4): `enrolBegin(username, mp)` → `EnrolStatus { ceremony, fingerprint }` → iOS
    `enrolFinish(credentialJson)`; Android opens `ceremony.handoffUrl`, then `ceremonyStatus(ceremony)`
    (shows `fingerprint`), then `enrolFinishHandoff()`.
  - recovery (§4.12): `recoveryStart(username, typedKit, gen)` (persist the result **and** `deviceId()`),
    24 h later a session with that `deviceId`: `recoveryClaim(...)` → `recoveryPrepare(username, newMp)`
    (returns the new printed kit) → `recoveryFinish(typedNewKit)`; then add two keys.
- `VaultClient(endpoint, info, deviceState, key)` – an enrolled device:
  - state: `deviceState()`, `takeDeviceStateUpdate()` (persist whenever it returns bytes), `status()`,
    `meta()`.
  - unlock: `unlockWithPassword(mp, bootId, wrapper?, sink)`, `quickUnlock(stored, bootId, wrapper)`,
    `enterMasterPassword(mp, bootId, wrapper?, sink)` (after a quick unlock: a full MP login **without
    locking**, so `mp_entry_required` operations work; a wrong MP leaves the unlock as it was),
    `sealLocalUnlock(bootId, wrapper)` (turning quick unlock on in Settings while the MP is entered).
    **Every MP entry reseals** (crypto §8.3, below): `unlockWithPassword`, `enterMasterPassword` and
    `changeMasterPassword(newMp, bootId, wrapper?, sink)` take the `LocalKeyWrapper` (null = quick
    unlock off) and the app's `QuickUnlockSink`. The library calls `sink.applySeal(seal)` exactly once
    **as soon as the entry took effect** (the server accepted the login / change), whether the call
    then succeeds or fails (a sync refused after the login, `rollback` while `restore_pending`;
    review P78E-3), so no error path can skip it: `Replace(record, notAfterMs)` → store it in place of
    the old record (if storing fails, delete); `Delete(reason)` → delete the stored record. It runs
    on a library thread during the call. A call that fails before the entry (wrong MP, no network)
    doesn't call it; `quickUnlock` never does. Setup flows (sign-up,
    enrolment, recovery finish) send no boot marker, so they seal nothing: delete any old record
    there; quick unlock starts at the next MP unlock.
    `verifyMasterPassword(mp)` (before a risky action; grants nothing for D24), `keepAlive()`, `sync()`,
    `lock()`.
  - D24 (below): `setSensitiveGateKey(publicKey)`, `sensitiveChallenge(itemId, purpose)`,
    `answerSensitiveChallenge(itemId, purpose, signature)`,
    `answerSensitiveChallengeWithPassword(itemId, purpose, mp)`.
  - items: `vaults()`, `createVault`, `items(filter)` (summaries, no secrets), `item(id)` (fields,
    concealed values left out; keeps nothing decrypted), `revealField(id, fieldId)`, `otpCode(id)`,
    `createItem(vaultId, draft)`, `beginEdit(id)` → revision / `endEdit(id)` (an open editor's merge
    base, P78A-8), `updateItem(id, baseRevision, draft)`, `trashItem`, `restoreItem`, `deleteItem`,
    `passwordHistory(id)` (reveal `history:<n>`), `addAttachment`, `readAttachment`,
    `removeAttachment`.
  - fill: `fillCandidates(context)` (web URL, Android package + signers, iOS service identifier),
    `fillCredential(id)`, `credentialIdentities()` (site/app + username + `sensitive` for
    `ASCredentialIdentityStore` / inline suggestions, D20/D45; no `last_used`: the core's login
    overview has no per-item last-use time).
  - passkeys (below): `allPasskeyRefs()`, `passkeyRefs(rpId, allowCredentials)`,
    `passkeyAccount(rpId, userHandle)`, `passkeyNewLoginBinding()`, `passkeyChallenge(itemId,
    clientDataHash)`, `passkeyCreate(request)`, `passkeyCreatePrepare(request)` /
    `passkeyCreateCommit(id)` / `passkeyCreateDiscard(id)`, `passkeyAssert(request)`; pure
    `passkeyCheckRpId(rpId)`, `passkeyDisplayText(text)`.
  - import: `importPlan(vaultId, csvBytes, format)`, `importResolve(planId, choices)`,
    `importApply(planId, skip)`.
  - account: `devices`, `renameDevice`, `revokeDevice`, `signOut`; `securityKeys`, `beginKeyAdd`,
    `finishKeyAdd` (iOS) / `finishKeyAddHandoff(ceremony, confirmedFingerprint, nickname)` (Android),
    `removeSecurityKey`, `renameSecurityKey`; `beginStepup(purpose, target)`, `answerCeremony`,
    `ceremonyStatus`; `changeMasterPassword`, `prepareKitRegen`/`commitKitRegen`, `setMpMaxAge`,
    `prepareRestore`/`acknowledgeRestore`, `cancelRecovery`, `headFingerprints`.
- Item records follow the Linux desktop exactly (`items/model.rs` is the daemon's mapping): field ids
  `username`, `password`, `otp`, `notes`, `number`, `cf:<id>`, `history:<n>`, …; drafts list the whole item,
  `keep = true` keeps a stored value without revealing it.

**Pure functions**: `generatePassword(options)`, `generatePassphrase(words, separator)`,
`masterPasswordStrength(mp, userInputs)` (D56), `totpFromUri(uri, unixTime)`, `matchItems(items, context,
noSiblingHosts)`, `keyFingerprint(publicKey)`, `checkLocalUnlock(stored, bootId, nowMs)`,
`iosBootId(kern.bootsessionuuid)`, `androidBootId(BOOT_COUNT)`, `itemKinds()`, `itemTemplate(kind)`
(a new item's form fields, the desktop's), `iosQuicktypeIdentities(identities, foldsIdnaDeviations)`
(what iOS may register for QuickType, url-matching §7.3 + DC-15, below), `deviceIdBytes(deviceId)`
(the `Revoke` step-up target), `passkeyRegistrationResponseJson(clientDataJson, created, credProps)`,
`passkeyAssertionResponseJson(clientDataJson, assertion)` (WebAuthn L3 response JSON, e.g. for Android
Credential Manager), `libraryVersion()`.

## D24: sensitive items need a single-use proof (crypto §10, TM-R37)

The gate is implemented once, here, not at each call site (review P78A-1). Every call that returns a
secret of an item flagged `sensitive` fails with `Locked { code: "reauth_required" }` until the app
has answered a fresh challenge for that item and purpose:

| `SensitivePurpose` | Allows exactly one |
|---|---|
| `Reveal` | `revealField` (any field but `username`, incl. `history:<n>`, `notes`), `otpCode`, `readAttachment` |
| `Fill` | `fillCredential` |
| `Unprotect` | `updateItem` with `sensitive = false` on an item that is sensitive now |
| `Passkey` | `passkeyAssert` / `passkeyCreate` on that login, or on a new-login binding (next section): UV = 1 + the D24 re-auth. Its challenge comes from `passkeyChallenge(itemId, clientDataHash)` (bound to that ceremony); `sensitiveChallenge(_, .passkey)` is refused |

1. Once per client: `setSensitiveGateKey(publicKey)`, the **sensitive-gate key**: a P-256 hardware key,
   separate from the device and unlock keys, that signs only after a biometric check **for each
   use**. iOS: Secure Enclave, `.privateKeyUsage | .biometryCurrentSet`, signed under a fresh `LAContext`
   (`touchIDAuthenticationAllowableReuseDuration = 0`). Android: Keystore EC P-256,
   `setUserAuthenticationRequired(true)` + `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`
   (per-use: a `BiometricPrompt` with a `CryptoObject(Signature)` each time),
   `setInvalidatedByBiometricEnrollment(true)`. Same key again = no-op; another key = `gate_key_mismatch`
   (make a new client).
2. `sensitiveChallenge(itemId, purpose)` → the bytes to sign: a domain tag, this device's id, the item
   id, the purpose and a 32 B random nonce. One pending challenge per (item, purpose), 2 minutes.
3. Either `answerSensitiveChallenge(itemId, purpose, signature)` (ECDSA P-256 / SHA-256 of the message:
   iOS `.ecdsaSignatureMessageX962SHA256`, Android `SHA256withECDSA`; DER or 64 B) or
   `answerSensitiveChallengeWithPassword(itemId, purpose, mp)` (Argon2id with the remembered record,
   `KEK` compared in constant time with this unlock's; the app only, never the iOS extension). The
   challenge is used up whether the answer is right or wrong.
4. A right answer leaves one grant for (item, purpose), valid 30 s; the next matching call consumes it.
   Another call needs another proof: **one biometric prompt = one use**. Lock and every unlock drop all
   challenges and grants.

The library keeps no details of a sensitive item decrypted after the call (no edit base, no cache), and
returns only the one value asked for. Honest scope (CR-26): the proof comes from the platform, so this
is a policy implemented once, not a boundary against code running in the app.

## Passkeys (D5b, data-model §2.4; review P4C C1 / P4C-5)

The keys stay in the core; the providers pass platform data in and get the WebAuthn parts back.

- **Index / candidates** (metadata only, D45): `allPasskeyRefs()` → `[PasskeyIdentity]` (`vaultId`,
  `itemId`, `title`, `sensitive`, `credentialId`, `rpId`, `userHandle`, `userName`, `displayName?`,
  `createdAtMs`) of every login offered for passkeys (not trashed or archived). iOS: replace the
  `ASPasskeyCredentialIdentity`s with it after each sync (`recordIdentifier = itemId`), clear on
  sign-out. `passkeyRefs(rpId, allowCredentials)` = the candidates for one request (empty allow list =
  all). `passkeyAccount(rpId, userHandle)` = the writable login already holding that account's passkey
  (suggest it as the create target).
- **What the library checks (review P78D-2)**: iOS binds the RP ID to the caller (associated domains
  / the browser's origin); **Android does not** for a third-party provider (no Digital Asset Links
  check: the RP ID and the user fields are the calling app's JSON). So create and assert check the RP
  ID here, for both apps: a lower-case A-label domain that is registrable or under a registrable
  domain (the core's `check_rp_id` rules and PSL), never an IP literal, a single label (`localhost`), a
  public suffix (`com`, `co.uk`, `github.io`), upper case, a path or a port: `passkey_rp_id_invalid`
  (`passkeyCheckRpId` runs the same check for an early refusal). `userName`, `displayName` and `title`
  are stored cleaned by `passkeyDisplayText`: controls and line breaks become one space, bidi /
  zero-width / format characters are dropped, at most 256 characters. Show RP-supplied text through it.
- **Create**: `passkeyCreate(PasskeyCreateRequest { rpId, userHandle, userName, displayName?,
  clientDataHash (32 B), algorithms, excludeCredentials, userVerification, target, title? })` →
  `PasskeyCreated { vaultId, itemId, credentialId, attestationObject, authenticatorData,
  publicKeySpki, publicKeyAlgorithm = -7, userVerified }`. `target` = `Item { vaultId, itemId }` (added
  next to its passkeys) or `NewLogin { vaultId?, binding? }` (titled with the RP ID unless the user typed
  a `title`; never pass `rp.name`, P4C C2). The platform UI (iOS
  `prepareInterface(forPasskeyRegistration:)`, Android's create activity) runs first; the passkey is
  **committed before the result returns**, so the RP never receives a credential the vault doesn't hold.
  **A cancelled create commits nothing (review P78D-3)**, in two forms:
  - `passkeyCreatePrepare(request)` → an id: every check, the proof consumed, the key made, **nothing
    written**; then `passkeyCreateCommit(id)` → `PasskeyCreated`, or `passkeyCreateDiscard(id)`. One
    prepared passkey at a time (a new prepare discards the old), 30 s at most, dropped by every lock
    (`passkey_not_prepared` afterwards). It holds the new private key, so commit or discard at once.
    **iOS uses this form**: Swift doesn't cancel a running UniFFI future, so the extension checks its
    own cancel flag between the two calls.
  - `passkeyCreate(request)` = both in one call; if its future is dropped before the commit starts (a
    cancelled Kotlin coroutine: the activity went away) the prepared passkey is discarded
    (`passkey_abandoned` internally; the caller is gone).
  Residual (as P4C-4): a cancel while the commit request is in flight leaves the passkey in the login
  unused; once the commit runs, deliver its result.
- **Assert**: `passkeyAssert(PasskeyAssertRequest { vaultId, itemId, rpId, credentialId,
  allowCredentials, clientDataHash, userVerification })` with the identity **the user picked** →
  `PasskeyAssertion { vaultId, itemId, credentialId, userHandle, authenticatorData, signature (DER),
  userVerified }`. Only that login's passkey signs (`passkey_assert_from`), never another login holding
  the same id; anything else is `passkey_no_credential`. Nothing is written (sign count stays 0).
- **The UV rule, enforced here** (not in the apps): `userVerified`/the UV flag is `true` only when the
  call **consumed** a fresh `SensitivePurpose.Passkey` grant (gate-key signature or master password,
  D24 machinery above) for that login: assert = the picked `itemId`; create into a login = its
  `itemId`; create of a new login = a `passkeyNewLoginBinding()` id (single use, 5 min; prove it like an
  item: `passkeyChallenge(binding, clientDataHash)` + an answer; `challenge_expired` when unknown, used or
  old). The same consumed proof is the D24 re-auth of a sensitive login. Without one: UV = 0 (user
  presence only); `userVerification = Required` is refused with `uv_required` before anything is made
  or signed; a sensitive login is refused with `reauth_required`. A `Fill` proof doesn't count. Each
  proof is used by exactly one passkey call, whatever its outcome, and **counts only for its ceremony**:
  `passkeyChallenge(itemId, clientDataHash)` puts the request's 32 B hash in the signed message, and a
  call with another hash uses the grant up with UV = 0 (so compute the hash before the prompt; Android
  apps: from the `clientDataJSON` the app builds). So: on `Required`, or a sensitive
  login, prove first; on `Preferred`, prove when the platform shows its biometric prompt anyway.
- **Response JSON**: `passkeyRegistrationResponseJson` / `passkeyAssertionResponseJson` build
  WebAuthn L3 `RegistrationResponseJSON` / `AuthenticationResponseJSON` from the results and the
  `clientDataJSON` the app built (Android apps: from `CallingAppInfo`; a privileged browser that gave
  only the hash: pass `""`). iOS needs none: `ASPasskeyRegistrationCredential` /
  `ASPasskeyAssertionCredential` take the parts.

## QuickType on iOS (url-matching §7.3, DC-15)

`iosQuicktypeIdentities(credentialIdentities(), foldsIdnaDeviations)` keeps only `https` `host`-mode
entries (an empty mode is `host`) of non-sensitive logins with a user name, on a domain name that is not
port-strict or non-unique (no IP literal, loopback, single-label host, `.local` / `.lan` / `.internal` /
`.home.arpa`, TLD outside the PSL), that has a registrable domain, and that no other item names (in any
entry). With `foldsIdnaDeviations` (until the DC-17 measurement) hosts with `ss` or an `xn--` label are
left out too. A `.domain` identity has no scheme and no port, so `host+port`, `domain`, `prefix` and
`regex` entries never qualify. The result's `domain` is the host as the core normalises it.

## Platform keys (implemented by the app)

- `DeviceKey` – the device's P-256 `DeviceSignKP` (crypto §8.1): `publicKey()` returns 65 B SEC1
  (iOS `SecKeyCopyExternalRepresentation`) or SPKI DER (Android `getEncoded()`); `sign(message)` returns
  the platform's DER signature (iOS `.ecdsaSignatureMessageX962SHA256`, Android `SHA256withECDSA`).
  The library converts to P1363, **normalises to low-S** and verifies against the public key before
  sending. Evaluate biometrics **before** the flow (iOS: one `LAContext` per unlock; Android: a
  time-bound key): `sign` is called synchronously on a library worker thread. Throw
  `KeyError.Cancelled` / `Invalidated` / `Failed(detail)`.
- `LocalKeyWrapper` – quick unlock (crypto §8.3): `wrap(key, aad)` / `unwrap(wrapped, aad)` of the 32 B
  `LocalWrapKey`. iOS: Secure Enclave ECIES (`aad` unused). Android: Keystore AES-256-GCM with
  `aad` as the AAD and the IV kept in the wrap; authenticate the `Cipher` with `BiometricPrompt`
  first (`checkLocalUnlock` returns `platformWrap`, so the app can read the IV before the prompt).

Boot ids: iOS `iosBootId(sysctl kern.bootsessionuuid)`; Android `androidBootId(Settings.Global.BOOT_COUNT)`
(12 zero bytes + the count big-endian).

## How secrets cross the boundary

- **Into the library** as `String`/bytes only where unavoidable: master passwords, the setup token, typed
  kits, item drafts, attachment content, CSV exports. The library moves them into zeroizing memory at once
  (`SecretString`, `SecretBytes`, `Zeroizing`). The platform's own copies (Swift `String`, JVM `String`,
  `ByteArray`) are the app's to minimise: keep them in local variables, overwrite `ByteArray`s, never log.
- **Out of the library** only on request, one value at a time: `revealField`, `otpCode`, `fillCredential`,
  `readAttachment`, the generator, `prepareKitRegen` / `signupPrepare` / `recoveryPrepare` (printed kits).
  For a D24-sensitive item each of the first four needs its own single-use proof (above).
- **Inside the library** only what the current call needs: `item()` keeps nothing decrypted; an open
  editor's merge base (`beginEdit`, at most 4, never for a sensitive item) is dropped on save,
  `endEdit` and lock.
  Show, copy (clipboard marked sensitive, cleared after 30 s, D22) or fill, then drop. **Never log a
  secret, never put one in a crash report, analytics, a notification or a screenshot-able cache.**
- Lists and details never contain secrets (`ItemSummary`, `ItemDetail` with concealed fields left out).
- **On lock** (`lock()`, D22: 1 minute in the background on mobile) the library drops every key and
  decrypted record; the app must drop every revealed value it still holds and clear UI state that shows
  one. Persisted on device (D3): only `deviceState()` bytes (non-secret, plus a key blob wrapped by
  `KEK`), the quick-unlock record (`sealLocalUnlock`), and the D20/D45 identity index.
- **Residual (like P3A-8 for hyper's buffers):** UniFFI copies every `String` / bytes value through a
  `RustBuffer` in each direction and frees it without wiping, and the core's zeroizing types can't reach
  those copies. Keep secret calls few (reveal one field when the user asks, not a whole item).
- `deviceState` and the quick-unlock record are opaque bytes: store them as they are (Keychain / app-private
  storage), never parse them.

## Threading and async

- The library runs its own tokio runtime (2 workers + a blocking pool for Argon2id). Async exports spawn
  there and are polled from Swift / Kotlin, so any dispatcher / actor may call them.
- A `VaultClient` serialises its calls (one mutex). `lock()` cancels a running call at its next await
  point and then wipes; a `lock()` during an unlock always wins. A *foreign* cancellation (Swift
  `Task.cancel`, coroutine cancel) does **not** stop a request already sent; it completes and its
  result is applied, **except for an unlock** (`unlockWithPassword`, `quickUnlock`,
  `enterMasterPassword`): if its caller goes away, the library cancels it and wipes whatever it left
  (no keys in RAM behind the app's back, P78A-7), unless a newer unlock has started since.
- Callbacks (`DeviceKey.sign`, `LocalKeyWrapper.*`) run synchronously on a library thread: don't hop to
  the main thread inside them and don't call back into the library from them.
- Argon2id takes about a second (64 MiB): never call `unlockWithPassword`, `enrolBegin`, `signupPrepare`
  … from the iOS AutoFill extension (memory limit, PLAN §4); it uses `quickUnlock`.

## TM-R34 on mobile

`Endpoint.production(routeCheck)` uses pvault-native's `HttpsTransport::production_unbound`: DNS is never
consulted (the name resolves only to `100.64.0.10` / `fd7a:115c:a1e0::a`), SNI, certificate and
`Host` are `vault.example.com` (Web PKI, compiled-in roots), no redirects, no cookies. Unlike Linux it
binds no interface (no `SO_BINDTODEVICE` on iOS, no fixed VPN interface name on either): the Tailscale VPN
routes `100.64.0.0/10`. With the VPN off, `100.64.0.10` is CGNAT space a mobile carrier may route, so
**check (3) of api.md §2** is the app's `RouteCheck.vpnActive()`, called synchronously on a library
thread **before every request** (not only every connection: a pooled connection is reused without a
new connect). `false` fails the call with `Network` / `tailscale_not_connected` before any byte is
sent. There is no default: a production endpoint can't be made without a check. It runs on one of
the library's tokio worker threads and blocks it while it runs, so it must send nothing and answer
in bounded time. iOS: a **fresh** per-destination path evaluation on every check, nothing cached: a
**new** UDP `NWConnection` (never sent on) to each pinned address, `100.64.0.10:443` and
`[fd7a:115c:a1e0::a]:443`, evaluated concurrently; true only if both paths are satisfied
and `usesInterfaceType(.other)` (the VPN tunnel). A few milliseconds, bounded at 0.5 s; fresh per
check because a long-lived flow's path goes stale (P78E-1). Android: reads the current
`ConnectivityManager` state: the active network's `NetworkCapabilities` has `TRANSPORT_VPN` and its
`LinkProperties` route both pinned addresses into it (P78E-2). Both platforms require both
addresses: the transport may use either family on any connection. Residual (api.md §16, P78E-4, accepted): the socket isn't bound to the VPN, so a VPN
dropping between the check and `connect()` can let one request out; socket binding is an open owner
item.

## Generating bindings

```sh
export CARGO_TARGET_DIR=$PVAULT_TARGET_ROOT/<you>/target
crates/pvault-ffi/scripts/gen-kotlin.sh <out-dir> [--dev-server] [--release]   # prints the .so it used
crates/pvault-ffi/scripts/gen-swift.sh  <out-dir> [--dev-server] [--release] [--target <triple>]
```

Native libraries: Android `cargo ndk -t arm64-v8a -t x86_64 --platform 34 build --release -p pvault-ffi
--lib` (cargo-ndk and the NDK from `mob-cache/env.sh`); iOS `IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo
build --release --target aarch64-apple-ios[-sim] -p pvault-ffi --lib` on the Mac (`RUSTUP_TOOLCHAIN=1.100.0`),
then an XCFramework from the `.a` files. The deployment target is required: without it rustc links for
iOS 10.0 (no `___chkstk_darwin`, the cdylib fails to link) while `cc` builds aws-lc for the SDK's 27.0.
No cmake or nasm is needed (aws-lc-sys 0.47 uses its `cc` builder for iOS and Android). Release app builds never enable `dev-server`.

## Tests

- `cargo test -p pvault-ffi`: unit tests plus `tests/flows.rs`, the flows end to end through the FFI
  layer against an in-process `pvault-server` (dev transport, synthetic YubiKeys, a software P-256 key
  behind `DeviceKey`): sign-up (two-key rule, who answered), MP unlock, sync, items (create, edit with
  `keep`, reveal, history, attachments, trash), fill, quick unlock (seal, boot check, open), lock, an
  Android enrolment and key add through the handoff path.
- `tests/review_p78a.rs`: review A's findings (P78A-1 D24 gate, P78A-7 abandoned / locked unlock,
  P78A-8 edit bases) plus the D24 proof rules (single use, replay, wrong item / purpose / key,
  unregistered key, master-password fallback, lock drops grants).
- `tests/passkeys.rs`: create → identities → assert (signature checked with `p256` over
  `authData ‖ clientDataHash` with the returned SPKI), the UV flag only with a consumed proof, `uv_required`
  without one, proof replay, `Fill` proofs not counting, new-login bindings (unproven, reused, forged),
  sensitive logins (create and assert, gate key and MP), the exclude list, the picked login only (other
  login, unknown item / vault, allow list), trashed logins, a second passkey in a login. `src/quicktype.rs` has the QuickType
  gate's cases (incl. the review's 7 hosts); `src/sensitive.rs` the gate's state machine.
- `scripts/kotlin-smoke.sh` (the server, `source mob-cache/env.sh`): the generated Kotlin on the JVM via JNA
  (Gradle wrapper 9.8.2, SHA-256 pinned): pure functions, a JDK EC key as `DeviceKey`, async calls through
  a throwaway dev server.
- `scripts/mac-smoke.sh` (from the server): copies the tree to the Mac, forwards a dev server's socket,
  runs `scripts/swift-smoke.sh` there (SwiftPM, CryptoKit key as `DeviceKey`) and builds
  `aarch64-apple-ios-sim`.
