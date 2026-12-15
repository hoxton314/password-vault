# Research: client platforms (Argon2id limits, native WebAuthn for a tailnet-only RP)

Phase 0, wave 1. Desk research only (no Rust toolchain on the server, no devices tested). Inputs for
`crypto.md` (KDF parameters) and `api.md` (enrolment flows, WebAuthn origins). Decisions referenced:
D3, D5, D6, D14, D16, D19, D22, and after the review D29, D30, D38, D42, D43, D46, D47, D51. Shared
names as in [README](../README.md).

Confidence labels used below: **[doc]** = vendor or standards documentation, **[measured]** = a
published benchmark with stated hardware, **[report]** = vendor forum, issue tracker or community
report, **[estimate]** = my extrapolation, to be replaced by the Phase 1 harness (A4).

## Summary of recommendations

| Topic | Recommendation |
|---|---|
| Argon2id v1 | **m = 64 MiB (65536 KiB), t = 3, p = 1**, 32-byte output, RustCrypto `argon2` 0.6. Confirm with the harness (A4) before Phase 1 freezes test vectors. |
| Floor | Clients **must** refuse to derive with parameters weaker than a compiled-in floor and weaker than the last parameters they saw for that account. v1 floor = v1 parameters. If measurements force a cut, never below m = 32 MiB, t = 3. |
| iOS AutoFill extension | **Never runs Argon2id** (crypto.md): it unlocks biometrically via `DeviceUnlockKey` (D6), and when the master password is needed it shows "Open Password Vault to unlock". |
| WASM | Run Argon2 in a dedicated Web Worker that is terminated after each derivation (linear memory never shrinks). No dependence on threads or SIMD. |
| YubiKey, web | Plain WebAuthn, RP ID `vault.example.com`. |
| YubiKey, extension | Works natively: Chrome ≥ 122 lets an extension page claim the RP ID of a host it has permission for. Server must accept origin `chrome-extension://<pinned id>`. Verify on Edge early. |
| YubiKey, iOS | **Native `ASAuthorization` security-key prompt** (D29): development-signed builds installed from the Mac, Developer Mode on the owner's iPhone, associated domain `webcredentials:vault.example.com?mode=developer`, so the **device** fetches `apple-app-site-association` from our server over the tailnet. Verified in the Phase 7 spike. **Fallback** only if that fails: `ASWebAuthenticationSession` sheet with a server-bound handoff (B1). No TestFlight. |
| YubiKey, Android | **Auth Tab** (Chrome ≥ 137) / Custom Tab against a server page, same server-bound handoff as the iOS fallback. Fallback: raw CTAP2 with `yubikit-android` (Apache-2.0). |
| YubiKey, Linux daemon/CLI | Pure-Rust `authenticator` (Mozilla, MPL-2.0) or `ctap-hid-fido2` (MIT); `libfido2` (BSD-2-Clause) via `fido2-rs` as the fallback. All GPL-3.0-compatible. |
| YubiKey, macOS / Windows desktop | Future work (Phase 9, D38, D51); see B6. |
| Public association host | Not needed: with `?mode=developer` the iPhone fetches the file from the tailnet host itself, and Android uses Auth Tab. If it is ever needed: split-horizon DNS, a static host serving only the two association files. It exposes team/bundle IDs and the APK signing-cert fingerprint, nothing else. |

---

## Part A — Argon2id parameters

### A0. Baselines

- **RFC 9106 §4** gives two recommended options: "FIRST RECOMMENDED" m = 2 GiB, t = 1, p = 4, and
  "SECOND RECOMMENDED" (memory-constrained) m = 64 MiB, t = 3, p = 4, salt 128 bits, tag 256 bits
  [doc]. Its general procedure: pick the maximum time and memory the slowest use case can afford, then
  raise t until the time budget is used.
- **OWASP Password Storage Cheat Sheet** (server-side password storage) lists five *minimum* Argon2id
  configurations it calls equivalent: m=47104 KiB/t=1, **m=19456 KiB/t=2**, m=12288/t=3, m=9216/t=4,
  m=7168/t=5, all p=1 [doc]. These are minimums for a server hashing many logins; a client-side KDF
  protecting a whole vault against offline attack should be well above them.
- **Bitwarden** defaults to Argon2id m=64 MiB, t=3, p=4 and warns iOS users above 64 MiB that AutoFill
  may fail [doc]. That is the same order as the PLAN's starting point.

Relevant to the floor: the 2026 ETH Zurich/USI study "Zero Knowledge (About) Encryption" showed that
a **malicious server can downgrade KDF parameters** at login in deployed password managers, which makes
the auth value it receives cheap to brute-force [report: press coverage of the paper]. Our design sends
`AuthKey` (derived from `MK`) to the server, so the same attack applies unless clients enforce a floor.

### A1. Memory ceilings of the slowest targets

| Target | Ceiling | Evidence | Consequence |
|---|---|---|---|
| **iOS AutoFill credential provider extension** | **≈120 MB for the whole process** (code, Swift UI, UniFFI core, vault data, KDF). Not documented by Apple; enforced by jetsam, varies by OS/device. | KeePassium support article: "only about 120 MB" [report]. Bitwarden help: warning dialog on every AutoFill when Argon2 memory > 64 MiB; users fixed crashes by going 256 → 64 MiB [doc + report]. KeePassium recommends ≤ 32 MB for its databases [report]. | 64 MiB of Argon2 blocks would leave ≈ 50 MB for everything else. So the extension never runs Argon2id (A3.4, crypto.md); this ceiling doesn't constrain the parameters. |
| iOS main app | Hundreds of MB to GB (device-dependent). | `os_proc_available_memory()` (iOS 13+) returns "the current memory limit minus the memory footprint of your app" [doc]. | No constraint at 64 MiB. |
| **Android AutofillService / Credential provider** | Runs in the app's own process. Rust allocations are *native* heap, which the per-app Java heap limit (`ActivityManager.getMemoryClass()`) does not cover; the practical limit is the low-memory killer under pressure. | Android docs describe memory class as the Java heap budget [doc]. No reports found of Bitwarden/KeePassDX Android autofill crashing at 64 MiB [absence of evidence]. | 64 MiB is fine on any device that can run Android 14 (needed for the Credential Manager provider anyway). Measure on the cheapest test phone. |
| **WASM in a mobile browser** | wasm32 linear memory max is 4 GiB by spec. iOS Safari in practice: allocations up to ≈1.9 GB reported, but WebKit bug 269777 "Only ~300 MB of RAM is reliably available to WebAssembly pages" (iOS 17); failures after repeated reloads; `shared: true` memory fails earlier [report]. | | 64 MiB is safe. Two rules: (1) linear memory **cannot shrink**, so run Argon2 in a Worker with its own module instance and terminate it afterwards; (2) don't use shared memory / threads. Terminating the worker also drops the 64 MiB of KDF state instead of leaving it in the page's heap. |
| **Chrome/Edge MV3 extension service worker** | No documented per-worker memory cap. The real limits are lifetime: the worker is terminated after ~30 s idle, all globals are lost; WASM needs `'wasm-unsafe-eval'` in the extension CSP. | Chrome extension docs and Chromium forum threads [doc/report]. | Argon2 at 64 MiB is fine in the worker, but better in the unlock page (popup or offscreen document) so a long derivation never races the idle timer. Separate consequence for D3: the session can't live in service-worker globals. Keys stay in the **offscreen document's WASM** and are never serialised; `chrome.storage.session` (in memory, cleared on browser exit, not readable by content scripts) holds **only the session token**, and counts as RAM for D3 (D30). Details in crypto.md §11. |

### A2. Expected timings (RustCrypto `argon2`, single lane)

Anchors **[measured]**, from the `argon2-rust` 1.1.0 README, which benchmarks RustCrypto `argon2`
alongside its own crate (self-reported medians):

| Host | RustCrypto `argon2`, 64 MiB, t=1, p=1 | 64 MiB, t=3, p=4 (lanes computed sequentially) |
|---|---|---|
| Intel Sapphire Rapids (GCE c3, x86-64) | 57.0 ms | 133.7 ms |
| Apple M5 Max (aarch64) | 22.4 ms | 65.0 ms |

Other measured context: the C reference on M5 Max does 64 MiB/t=3/p=1 in 68.9 ms; on EPYC Genoa
103.5 ms. RustCrypto has runtime-dispatched **AVX2** on x86 (PR #440, 2023) and **no NEON or simd128
kernel**, so on ARM and in WASM it runs its portable code. RustCrypto computes lanes sequentially
unless the `parallel` (rayon) feature is on, so p > 1 does not speed it up.

WASM anchors **[measured]**: argon2-browser (C → Emscripten, 2020 Intel MacBook, 1 MiB × 100 passes):
Chrome WASM 225 ms, Chrome WASM+SIMD 119 ms, Safari WASM 174 ms, native -O3 42 ms, native SSE 15 ms.
`argon2-rust` reports its simd128 backend at 1.5–1.6× over scalar under wasmtime.

Work scales roughly with m × t (MiB-passes): 64/3 = 192, 32/3 = 96, 19/2 = 38. Ranges below scale the
anchors by that; everything except the two anchor rows is **[estimate]**.

| Target (RustCrypto `argon2`, p = 1) | 64 MiB, t=3 | 32 MiB, t=3 | 19 MiB, t=2 |
|---|---|---|---|
| Apple silicon Mac, native | ~65–70 ms (anchor) | ~35 ms | ~15 ms |
| Recent iPhone (A16–A19), native | 80–200 ms | 40–100 ms | 15–40 ms |
| x86 desktop/server, native (AVX2) | 120–200 ms (anchor ≈170) | 60–100 ms | 25–40 ms |
| Mid-range Android (Cortex-A78 class), native | 200–500 ms | 100–250 ms | 40–100 ms |
| Low-end Android (Cortex-A55), native | 0.6–1.2 s | 0.3–0.6 s | 0.1–0.25 s |
| Desktop Edge/Chrome, WASM scalar | 0.3–0.9 s | 0.15–0.45 s | 60–180 ms |
| iPhone Safari, WASM scalar | 0.25–0.9 s | 0.12–0.45 s | 50–180 ms |
| Mid-range Android Chrome, WASM scalar | 0.5–2.5 s | 0.25–1.2 s | 0.1–0.5 s |
| Any of the WASM rows with `+simd128` | ≈ same (≤ 1.2× from autovectorisation; RustCrypto has no simd128 kernel) | | |
| … with a hand-written simd128 kernel | 1.5–1.9× faster | | |

Reading: 64 MiB/t=3 stays under ~1 s everywhere except low-end Android and the worst case of a
mid-range phone browser, which only matter for the web viewer on a phone (the native apps will be used
there; the web app is a quick-lookup viewer only, D38).
That is acceptable for an unlock that happens at most once per restart or 14 days (D6, D22).

Not recommended: switching to `argon2-rust` or another crate for speed. It is new and single-author;
"maintained, well-known crates" (PLAN §3) points to RustCrypto. Revisit only if the harness shows the
web app is unusable on the owner's actual phone.

### A3. Recommendation

1. **Parameters v1: Argon2id, m = 65536 KiB, t = 3, p = 1**, 16-byte random salt per account (or the
   salt construction `crypto.md` chooses), 32-byte tag, version 0x13. Same parameters on every client:
   they all derive the same `MK`.
   - **p = 1**, not Bitwarden's 4: the web client has no threads without cross-origin isolation plus
     `SharedArrayBuffer`, and RustCrypto computes lanes sequentially anyway. p = 4 costs the web client
     the same time and gives no extra resistance per guess. Revisit only if every client gets threads.
2. **Parameters are per account and versioned** (stored by the server, returned before login) so they
   can be raised later. They can only go **up**.
3. **Floor (normative for `crypto.md`)**:
   - Each client **must** have a compiled-in floor and **must** refuse to derive (and so refuse to send
     `AuthKey`) if the server offers m, t below it or a different algorithm/version. v1 floor = v1
     parameters (64 MiB, t = 3, p = 1).
   - Each client **should** remember the last parameters it used for the account (non-secret metadata,
     allowed by D20) and refuse anything weaker, so a later release with a lower floor still can't be
     downgraded by the server.
   - If the harness forces a lower v1, the floor must never go below m = 32 MiB, t = 3 (96 MiB-passes,
     2.5× the work of OWASP's 19 MiB/t=2 minimum).
   - A parameter *increase* is done by the client after a successful unlock: derive the new `MK`, re-wrap
     `UserKP`, change `AuthKey` — `crypto.md`/`api.md` own that flow.
4. **iOS AutoFill extension: never runs Argon2id** (normative in `crypto.md`, which is authoritative).
   The extension reads the `DeviceUnlockKey`-wrapped `KEK` from the shared keychain access group and
   unwraps it with the Secure Enclave key after Face ID (D6). No Argon2, no `MP`. When the master
   password is required (restart, 14 days, biometrics changed), the extension shows "Open Password Vault
   to unlock" and does nothing else; the user switches apps (an AutoFill extension can't open its
   container app programmatically). The floor is therefore never lowered for the extension's ≈120 MB
   limit. The extension should never hold the full decrypted vault: only the matched items.
5. **Android**: same biometric-first design (Keystore key with `setUserAuthenticationRequired`), but
   Argon2 in the autofill/credential-provider process is allowed. Device keys are bound to biometrics
   wherever the platform allows (D42); on the Linux desktop the equivalent is a fingerprint or YubiKey
   touch for approvals (D46).
6. **Web and extension**: Argon2 runs in a dedicated Worker (web) or the unlock page (extension), in a
   fresh WASM instance that is discarded after `MK` is derived. The core exposes a KDF-only entry point
   so that worker doesn't load the whole vault code.

### A4. Measurement harness (Phase 1)

Goal: replace every **[estimate]** above with numbers and fix v1 before test vectors are frozen. The
native iOS and Android apps don't exist until Phases 7 and 8 (D51), so the **v1 freeze in Phase 1 is
gated only by what Phase 1 can run**: the CI runners, Safari/JavaScriptCore on the Mac, and the
owner's phone browser.

- **Code**: one function in `pvault-core`, `kdf_bench(params, runs) -> [{ms, peak_bytes}]`, behind a
  `bench` feature, exported through wasm-bindgen (and later UniFFI). Fixed synthetic password and salt
  (never a real one). It uses the same code path as the real KDF.
- **Grid**: (m, t) ∈ {(64 MiB, 3), (64, 2), (48, 3), (32, 3), (32, 4), (19, 2)}, p = 1; 1 warm-up + 5 runs;
  report median and max; WASM built twice, with and without `+simd128`.
- **Phase 1 gate** (decides v1):
  - `docker` runner on the server (CI, every core change, job artifact, regression alarm at +25 %): native
    x86-64 `cargo bench` (criterion), and WASM under Node 20 (V8, same engine as Edge). The server is a
    Ryzen APU, a reasonable "desktop" proxy.
  - `macos` runner on the Mac (M1, same CI cadence): native aarch64 (a proxy for Apple-silicon
    phones), and Safari WASM through `safaridriver` running a static bench page (JavaScriptCore numbers
    without a phone).
  - The owner's phone browser(s), manually: a static `/bench` page (served like the dev web viewer, over
    the tailnet) in Safari iOS and, if available, Chrome Android; plus Edge desktop.
  - **Acceptance** for v1: native ≤ 1 s median on the CI hosts; desktop browser ≤ 1 s; ≤ 2.5 s median in
    the owner's phone browser.
- **Later device runs (Phases 7 and 8)**: a hidden diagnostics screen in the iOS app (recording
  `os_proc_available_memory()` and peak `phys_footprint`) and in the Android app (recording
  `Debug.getNativeHeapAllocatedSize()`, on the cheapest Android 14+ phone available), then once per major
  OS release. These may only **raise** the floor or the default (through the `KdfParams` upgrade flow),
  never lower them; v1 is already frozen by then. The iOS AutoFill extension isn't measured: it never runs
  Argon2id.
- Results are committed as `docs/spec/research/kdf-measurements.json` (device, OS, build, params,
  median, max, peak memory).

---

## Part B — WebAuthn / YubiKey for native apps with a tailnet-only RP

Context: RP ID `vault.example.com`, public DNS A record → `100.64.0.10` (tailnet), not reachable
from the internet, Caddy allowlist of the listed vault-client devices (D16, D23, D47).

Where YubiKey ceremonies happen (D38, D42, D43): **native apps** do sign-up, YubiKey enrolment, device
enrolment and the step-ups for revoking devices, cancelling recovery and changing keys. The **extension**
uses the YubiKey for its own enrolment. The **web viewer** asks for the YubiKey at every sign-in.

### B1. iOS / iPadOS

**Primary plan (D29): native security-key prompt in a development-signed build.**

Facts **[doc]** (Apple associated-domains and entitlement docs; passkeys.dev iOS reference):

- `ASAuthorizationSecurityKeyPublicKeyCredentialProvider` (and the platform passkey provider) only
  accept an RP ID that is in the app's `webcredentials:` associated domains.
- Normally the device does not fetch `apple-app-site-association` (AASA) itself: since iOS 14 "apps
  request `apple-app-site-association` files from an Apple-managed content delivery network (CDN)".
  Apple's CDN cannot reach a tailnet IP, so in the normal mode the association never validates.
- The alternate mode `?mode=developer` bypasses the CDN: the **device** fetches AASA directly from the
  domain, "only devices in developer mode can access the domain", and "only apps that you sign with a
  development profile can use developer mode". A TestFlight build is distribution-signed and can't use it
  (Apple forum thread 659863 [report]); that is why D29 drops TestFlight for iOS.

So the iOS app is built and installed like this:

| Item | Setting |
|---|---|
| Signing | **Apple Development** certificate + a **development provisioning profile** that lists the owner's iPhone (and iPad, if used) by UDID and includes the associated-domains, keychain-sharing, app-group and AutoFill credential-provider entitlements for the app and its extension. Built on the Mac (`macos` runner). |
| Install | From the Mac onto the registered device (Xcode or `xcrun devicectl device install app`). The phone stays network-paired. A **weekly job on the Mac rebuilds and re-signs** the app with a current development profile (Xcode automatic signing renews the profile) and installs it over the existing app **over Wi-Fi** (D55). Re-installing the same signed build would not help: the expiry is in the embedded profile. Not TestFlight, not the App Store. |
| Entitlement | `com.apple.developer.associated-domains` = `webcredentials:vault.example.com?mode=developer`. |
| Device | **Developer Mode** on (Settings → Privacy & Security → Developer Mode, iOS 16+). The iOS Developer settings may also need associated-domains development enabled; the spike confirms which switch is needed. |
| Server | Caddy (or the server) serves `https://vault.example.com/.well-known/apple-app-site-association` as `application/json`, no redirect, with `webcredentials.apps = ["<TeamID>.<bundle id>"]`. It sits behind the normal gate: the phone is in `clients.conf` (D47), so its fetch over the tailnet is admitted. Nothing is published outside the tailnet. |
| Origin | The native API reports the RP's `https://vault.example.com` origin, so the server's origin allowlist needs no iOS-specific entry. |

Conditions and costs:

- **Profile expiry.** A development provisioning profile (paid Apple Developer Program) is valid for a
  year, as is the Apple Development certificate. The expiry is in the profile embedded at signing time,
  so only a **rebuild and re-sign** with a renewed profile extends it; re-installing an old build does
  not. D55's weekly job does exactly that (rebuild, re-sign with automatic signing, install over Wi-Fi).
  The certificate itself still needs a yearly renewal in the developer account. When it expires the app no longer launches, and its AutoFill
  extension stops working, until it is re-installed. The vault data on the device survives a re-install
  over the existing app (same bundle id and team), but a **delete** of the app clears its keychain items,
  and then the device has to be enrolled again. The runbook should put the expiry date in a reminder
  (e.g. Pushover a month ahead from a check on the Mac).
- **Developer Mode stays on** on the owner's iPhone. It allows running development-signed apps and
  shows a warning at boot; it does not by itself disable other iOS protections. If it is turned off,
  the app stops launching until it is turned on again.
- **AASA caching.** The device fetches the file when the app is installed or updated and caches it. A
  changed AASA needs a re-install to be picked up quickly.
- **Re-install only from the Mac** (owner C2: both CI runners stay instance-wide; revisit at
  Phase 7). The development certificate's private key sits in the login keychain of the Mac that runs CI
  jobs from any repo; see Concern 1.

**Phase 7 spike (OPEN B-1)** must verify, on the owner's iPhone, with a development-signed build:

1. The device fetches AASA from the tailnet host with `?mode=developer` (check with the Developer
   settings' associated-domains diagnostics) and the association validates.
2. `ASAuthorizationSecurityKeyPublicKeyCredentialProvider` registration and assertion with each of D18's
   YubiKeys over NFC, and over USB-C or Lightning as the phone allows, for RP ID `vault.example.com`.
   iOS requires a FIDO2 PIN on the key before registration [doc: passkeys.dev].
3. The **AutoFill credential provider extension** (passwords and passkeys for other sites, D5b, D40, D45)
   is enabled in Settings, offers QuickType suggestions and fills, in a development-signed build.
4. Keychain sharing and the app group between app and extension, and the Secure Enclave
   biometric-bound device key (D6, D42), all work in that build.
5. Re-installing a rebuilt app over the existing one keeps the keychain items and enrolment.
6. Tailscale on the phone carries the AASA fetch (the system daemon's traffic uses the VPN route like
   any other), and iCloud Private Relay does not interfere.

If step 1 or 2 fails, the fallback below is used for the YubiKey step only; everything else stays
development-signed.

**Fallback: browser sheet** (only if `?mode=developer` fails in the spike, D29).

- `ASWebAuthenticationSession` on iOS runs in a Safari-backed system web view: "All Web Platform
  features that are available in Safari, including WebAuthn, are available" in it [doc: passkeys.dev].
  The page's origin is the real `https://vault.example.com`, so WebAuthn origin and RP ID checks are
  ordinary web checks; **no association file is involved**.
- Safari supports external security keys over **NFC** (iOS 13.3+), **Lightning** (5Ci) and **USB-C**
  (iPhone 15+, iPads) [doc: Yubico compatibility table], with the same PIN requirement.
- Network: the system web view uses the device's network stack, so the Tailscale VPN route applies.
- **Ephemeral session** (`prefersEphemeralWebBrowserSession = true`): no cookies needed, and it skips
  the "wants to use … to sign in" consent alert.
- **Callback**: a **custom scheme** (`pvault-auth://…`), delivered only to the app that started the
  session. Not the iOS 17.4 `https` callback: it needs associated domains.
- **Server-bound handoff, so the callback carries nothing secret** (the same design serves Android).
  `api.md` §4.5 is authoritative; in short:
  1. The app starts a ceremony (enrolment, step-up or key add) and gets a **ceremony id** (single use,
     128-bit, TTL 5 min, not a bearer credential) and a `handoff_url`.
  2. The sheet opens `https://vault.example.com/ceremony#id=<id>`. The id is in the URL **fragment**,
     so it never reaches Caddy or server logs or a `Referer`. The page runs the WebAuthn step with the
     YubiKey and **posts the result straight to the server**, which verifies it and marks the ceremony.
  3. The page redirects to `pvault-auth://ceremony-done?id=<id>`. The app then finishes, e.g. enrolment
     with a signature from `DeviceSignKP` over the server's challenge.
  A hijacked or forged callback only tells the app to try to finish, which fails unless the YubiKey
  step really happened for *that* device key or session (D42 step-ups use the same flow).
- Residual: the sheet loads JavaScript from the server (the web trust weakness of PLAN §3), limited to
  the WebAuthn ceremony; `MP` is typed in the native app.

Rejected: `?mode=managed` (needs an MDM for one phone) and a public association host (see the end of B5).
A **credential provider extension** serving other sites needs no associated domain of its own; only our
own sign-in as an RP depends on the above.

**Raw CTAP from the app** (fallback, not recommended on iOS): `yubikit-swift` (Apache-2.0, iOS 16+,
actively released; 1.3.0 added a high-level WebAuthn client) talks CTAP2 over NFC and Lightning. Over
**USB-C on iPhone it's uncertain**: apps get USB-C YubiKeys only through the CCID smart-card interface
(`com.apple.security.smartcard` entitlement), and a yubikit-ios issue (2023) reported FIDO2 in apps
working only over NFC on iPhone 15 [report]. NFC alone is acceptable as a fallback.

### B2. Android

**Credential Manager / FIDO2 API — not usable for our own RP.**

- Passkeys and security-key assertions for an RP ID through Credential Manager need Digital Asset Links:
  "Using Digital Asset Links is required for passkeys" and "Update your host to permit Google to
  retrieve your Digital Asset Links file" **[doc]**. Historically Play services' FIDO2 API checked the
  association through Google's Digital Asset Links service; Chrome moved *its* TWA verification
  on-device in 2018, but I found nothing saying Play services did the same for credentials [report].
  Treat the fetch as **Google-side**: a tailnet-only `assetlinks.json` will fail. (OPEN B-2: a 30-minute
  test settles it.)
- Passing an explicit web origin to Credential Manager is reserved for privileged callers (browsers
  allowlisted by the provider, or holders of the platform's set-origin permission). An ordinary app
  can't claim `https://vault.example.com` this way [doc, moderate confidence].

**Custom Tab / Auth Tab — the plan works.**

- Chrome is a privileged browser: in a Custom Tab, WebAuthn runs against the page's real origin with no
  Digital Asset Links involved. Chrome on Android supports security keys over **NFC and USB** (via Play
  services FIDO) [doc/report].
- Return path: **Auth Tab** (`androidx.browser.auth.AuthTabIntent`), available in Chrome; "From Chrome
  137, Auth Tab can directly replace existing Custom Tabs authentication integrations". With a custom
  redirect scheme, the result URI comes back through an activity-result callback to the launching app,
  not through intent resolution [doc]. Check support with `CustomTabsClient.isAuthTabSupported()`; on
  other browsers it falls back to a Custom Tab, where the custom-scheme intent could be claimed by any
  app. The server-bound handoff in B1 (fallback) makes that harmless.
- Do not use an `https` App Link as the redirect: verifying it needs `assetlinks.json` fetched by Google.

**Raw CTAP2 with `yubikit-android`** (Apache-2.0, actively maintained, Ctap2Session implements CTAP 2.1,
NFC and USB) is a viable fallback if Custom Tabs ever misbehave:

- The OS does no RP-ID/origin binding; the app builds `clientDataJSON` itself (`ClientDataProvider`) and
  sends `rpIdHash` for `vault.example.com`. The authenticator signs whatever RP ID hash it gets.
- **Is that acceptable to the server?** Yes, if the server's allowed-origins list includes the value the
  app sends. The server checks `rpIdHash` and the signature, flags, sign count, and challenge, as for any
  client. Origin checking exists to stop a *phishing website* from relaying a ceremony; our native app
  is code the owner signed and installed, so it is a trusted WebAuthn client by definition. Recommend a
  distinct, platform-specific origin, e.g. `android:apk-key-hash:<base64url sha256 of our signing cert>`
  (the format Android itself uses for app origins), so the audit log shows which client did the
  ceremony and the origin can be revoked by removing it from the allowlist. Not a home-made construction:
  it is the standard WebAuthn client role, implemented by Yubico's library.
- Cost: our app must handle PIN entry, NFC/USB UX and errors itself, which the browser does for free.

### B3. Linux daemon and CLI

| Library | Language | Licence | Maturity | Notes |
|---|---|---|---|---|
| `libfido2` (Yubico) | C | BSD-2-Clause | Very mature: OpenSSH `sk-` keys, systemd-cryptenroll, pam-u2f. Depends on OpenSSL (Apache-2.0), libcbor, zlib. | Rust bindings `fido2-rs` / `libfido2-sys` (MIT) are small and young (≈7k / 15k downloads). Adds a C build dependency in CI. |
| `authenticator` (Mozilla authenticator-rs) | Rust | MPL-2.0 | Firefox's own CTAP1/CTAP2 stack; 0.5.0 (Oct 2025), 2.4 M downloads. | Has a WebAuthn-client-level API (you pass origin and RP ID). Uses its own HID code; no C deps beyond what Firefox needs. |
| `ctap-hid-fido2` | Rust | MIT | Single maintainer, active (3.6.1, Nov 2026), 400k downloads. | CTAP2.1 over HID via `hidapi`; lower-level. |
| `webauthn-authenticator-rs` (Kanidm) | Rust | MPL-2.0 | Same project as `webauthn-rs`; USB, NFC (PC/SC), caBLE. | Good fit if the server uses `webauthn-rs`; documented as less stable than its server half. |

Licences: BSD-2, MIT, Apache-2.0 and MPL-2.0 are all compatible with GPL-3.0-or-later (MPL-2.0 via its
secondary-licence clause, unless a file is marked "Incompatible With Secondary Licenses", which these
aren't). **Recommendation**: `authenticator` (pure Rust, the Firefox codebase) for the daemon and CLI,
with `libfido2` via `fido2-rs` as the fallback if it misbehaves on the owner's keys. Device access needs
the standard udev `uaccess` rule for FIDO HID devices (shipped by systemd/libfido2 on Arch); the CLI
should fall back to asking the daemon rather than needing its own access.

The daemon sends `clientDataJSON` with the same platform-origin approach as raw CTAP on Android (B2);
e.g. origin `https://linux.pvault.invalid` in the server allowlist (api.md §2, CR-21). It is a
**label**, not a security check: any process that can reach the YubiKey over HID could claim any origin.
An `https://…invalid` URL is kept, though not for the reason first given here: `webauthn-rs` 0.6.2
compares whole origins for equality first, so an opaque origin such as `pvault:linux` does match when it
is configured exactly (research/webauthn-spike.md §2.1, corrected at the Phase 2 merge). The
`https://…invalid` form stays because it is already in the spec and the deploy config, parses like the
other origins, and the reserved `.invalid` TLD can never name a real site.

### B4. Extension (MV3, Edge first)

- By default a `chrome-extension://<id>` page can't use RP ID `vault.example.com`: the RP ID must be
  a registrable suffix of the caller's origin.
- **But since Chrome 122**, "Extension pages can claim any RP ID that origins they have host
  permissions for can claim" [doc: Chromium announcement on public-webauthn, Dec 2023; MDN "Use the
  WebAuthn API in web extensions"]. Firefox 150 does the same. The extension declares
  `"host_permissions": ["https://vault.example.com/*"]` (it needs that anyway to talk to the API),
  and its unlock/enrolment page calls `navigator.credentials.get({ publicKey: { rpId:
  "vault.example.com", … } })`.
- `clientDataJSON.origin` is then `chrome-extension://<id>`. The server must accept exactly that origin.
  D14 pins the extension ID (manifest `key`), so it is a stable allowlist entry. Firefox uses a
  deterministic `moz-extension://<hash of id>` origin, so D15 just adds one more entry.
- Caveats: run it in a full tab or the unlock page, not the popup (MDN notes popups close when the
  credential prompt appears, at least in Firefox). **Edge is not named** in either source; Edge on
  Windows routes WebAuthn through Windows' `webauthn.dll`, which takes the RP ID from the browser, so it
  should work, but test it (OPEN B-4).
- Not applicable: `remoteDesktopClientOverride` is gated to Chrome Remote Desktop by enterprise policy.
  **Related Origin Requests** (`/.well-known/webauthn`, Chrome 128+) lets *web* origins listed by the RP
  use its RP ID; it doesn't add anything once host permissions work, and would need the extension origin
  in that file.
- Fallback if Edge refuses: open a web-viewer tab for the WebAuthn step, same server-bound handoff as the
  B1 fallback.

### B5. Per-platform recommendation and fallbacks

| Platform | Primary | Fallback | Needs public association files? |
|---|---|---|---|
| Extension | `navigator.credentials` with host-permission RP ID claim | Web-app tab + server-bound handoff | No |
| Web viewer | Plain WebAuthn at every sign-in (D43) | — | No |
| iOS / iPadOS | Native `ASAuthorization` security-key API, development-signed build, `webcredentials:…?mode=developer` (D29) | `ASWebAuthenticationSession` sheet + server-bound handoff; then raw CTAP via `yubikit-swift` (NFC, Lightning; USB-C uncertain) | No (AASA served on the tailnet host, fetched by the device) |
| Android | Auth Tab / Custom Tab + server-bound handoff | Raw CTAP via `yubikit-android` (NFC, USB) | No |
| Linux desktop (daemon, CLI, iced window; Phase 3) | Raw CTAP, `authenticator` crate | `libfido2` | No |
| macOS / Windows desktop (Phase 9) | Future work, see B6 | — | — |

**Server-side consequences for `api.md`** (Phase 2 uses `webauthn-rs`, MPL-2.0, or equivalent):

- RP ID `vault.example.com`; allowed origins = an explicit list: `https://vault.example.com`,
  `chrome-extension://<pinned id>`, plus one entry per raw-CTAP client actually shipped
  (`https://linux.pvault.invalid`, api.md §2; an Android raw-CTAP fallback would add
  `android:apk-key-hash:…`, which api.md §2 doesn't list because Android uses the Custom Tab at
  `https://vault.example.com`). The native iOS API reports `https://vault.example.com`,
  so iOS adds no entry. No wildcard, no "any port".
- Record the origin of each ceremony in the audit log.
- Ceremony ids for the handoff (Android, iOS fallback, extension fallback): as `api.md` §4.5 (fragment
  `/ceremony#id=<id>`, single use, 5 min, result consumed only by the starting device or session).
- UV is **required** (`userVerification: "required"`, D52): the YubiKey's PIN at every enrolment, step-up
  and web sign-in. iOS forces a PIN to exist anyway; D18's keys need PINs set before enrolment.

**If both the native iOS path and the browser sheet fail** (last resort, not planned): serve the
association files from a public host.

- They must be served at the RP ID's own host (`https://vault.example.com/.well-known/…`), so this
  means **split-horizon DNS**: public DNS for `vault.example.com` points to a static host (e.g. a
  Cloudflare Worker/Pages route, as already used for example.org) that serves only
  `apple-app-site-association` and `assetlinks.json` and 404s everything else; the owner's devices
  resolve the name to `100.64.0.10` through the LAN DNS resolver local DNS over the tailnet.
- **What it exposes**: that the hostname exists (already public in DNS and Certificate Transparency
  logs), the Apple Team ID + bundle IDs, and the Android package name + signing-certificate SHA-256
  fingerprint. All of these are public identifiers by design; no vault data, no API.
- **What it costs**: (1) whoever controls that static host (or the Cloudflare account) controls which apps
  may assert for our RP ID; they could add their own app, which would still need the owner's physical
  YubiKey touch on a device the owner uses. (2) Split-horizon fragility: a device that isn't using the
  tailnet DNS reaches the public host and gets 404s (fails closed, but confusing). (3) It needs a public
  TLS certificate for the name on the public host; the server cert is unaffected. It does **not** put
  the service on the WAN, so D16 still holds.
- Alternative without split-horizon: RP ID `example.com` with the association files on the apex. That
  changes D5's RP ID and lets *every* `*.example.com` origin (including the Git host, which the coworkers use)
  request assertions for the vault's RP ID. Not recommended.

### B6. macOS and Windows desktop (future work, Phase 9)

Not designed now (D38, D51). What each will need, briefly:

- **macOS.** A non-sandboxed Rust app can talk CTAP2 over HID directly (`authenticator` and `libfido2`
  both support macOS), with an origin label `https://macos.pvault.invalid`, as in B3. A sandboxed or native-API build
  would use `ASAuthorization` and hit the same associated-domains question as iOS (the D29 developer
  mode, or a Developer ID build with its own answer). Biometric binding (D42): a Secure Enclave key gated
  by Touch ID through the keychain access control, which needs a code-signed app with keychain
  entitlements. Both are signed on the Mac.
- **Windows.** Since Windows 10 1903, ordinary processes cannot open FIDO HID devices; WebAuthn goes
  through `webauthn.dll` (`WebAuthNAuthenticatorMakeCredential` / `GetAssertion`), which takes the RP ID
  and client data from the caller, so a native app can use `vault.example.com` with its own platform
  origin label (`https://windows.pvault.invalid`, as in B3). Biometric binding: a TPM-backed key gated by Windows Hello
  (`KeyCredentialManager` or NCrypt with a Hello UI policy).
- Each adds one origin to the server's allowlist (Concern 5). Settle both in a Phase 9 spike.
- **Windows, decided (Phase 9, 2026-11-17).** Security keys go through `webauthn.dll` from the per-user
  pvault-winsvc process (`crates/pvault-win/src/webauthn/`, loaded at run time from System32, WebAuthn
  API version ≥ 2 for the credProtect extension, else refused cleanly). Origin label
  `https://windows.pvault.invalid`; UV required (Windows' dialog asks the PIN, which never reaches our
  process, so the daemon asks none); credProtect 3 required through `bRequireCredProtect` and checked in
  the returned authData; attestation direct for D58; approval touches (crypto §8.4) pass the
  `approval-touch` preimage as raw client data bytes. Details and the one SPEC-DEVIATION (approval key
  made on whichever key the second dialog sees): api.md §15, last row. Windows Hello binding is not
  built. **Needs the owner's YubiKeys on Windows:** registration with each YubiKey (credProtect 3 and
  the AAGUID accepted by the server), sign-in/enrolment assertion, a step-up, approval with and without
  an approval key, wrong PIN, cancel, two keys plugged in, and whether `webauthn.dll` accepts the
  non-JSON approval client data and the `pvault-approval.invalid` RP id.

---

## OPEN items

- **OPEN A-1** Final Argon2id parameters. Options: 64/3/1 (recommended), 32/3/1 if the owner's phone
  browser fails acceptance. Settled by the A4 Phase 1 gate before test vectors are frozen; Phase 7/8
  device runs may only raise it.
- ~~OPEN A-2~~ Master-password unlock inside the iOS AutoFill extension: closed. The extension never
  runs Argon2id; it sends the user to the app (crypto.md).
- **OPEN A-3** p = 1 vs p = 4. Recommended p = 1 unless the web client gets threads (would need COOP/COEP
  and `SharedArrayBuffer`, which the vanilla-TS web app could do later).
- **OPEN B-1** Phase 7 spike, at the start of the iOS phase (D29, D51): a development-signed test app on
  the owner's iPhone with `webcredentials:vault.example.com?mode=developer` and Developer Mode on.
  Verify the six points in B1 (AASA fetched over the tailnet, native security-key registration and
  assertion with both YubiKeys, the AutoFill credential-provider extension, keychain/app group and the
  biometric device key, re-install keeps state, Private Relay). If the native path fails, test the
  browser-sheet fallback in the same spike. QuickType identity matching (D40) is tested in the same phase.
- **OPEN B-2** Android (Phase 8): confirm whether Credential Manager can validate a tailnet-only `assetlinks.json`
  (expected no), and that Auth Tab + NFC/USB YubiKey works against the tailnet page.
- ~~OPEN B-3~~ Linux (Phase 3): **closed 2026-11-15: libfido2 through `fido2-rs` 0.6.0** (orchestrator
  decision after the spike, `spikes/ctap-spike/README.md`). Both libraries registered and asserted with
  the owner's two YubiKey 5 NFC (fw 5.4.3 and 5.2.7, PIN set, no built-in UV), and webauthn-rs verified
  every answer as the server does (UV, credProtect 3 returned, origin label). libfido2 won on: no second
  generation of RustCrypto crates and no unmaintained `serde_cbor` (authenticator-rs adds ~25 duplicates),
  raw `authData` kept as signed, a device list and `getPinRetries`, error codes that tell wrong device /
  no touch / unplug apart (`NO_CREDENTIALS`, `ACTION_TIMEOUT`, `RX`). Costs: a C library (libfido2 +
  OpenSSL) at run time, bindgen/libclang at build time, a non-wiped `CString` copy of the PIN inside
  fido2-rs, no timeout setter, no touch-to-select API (emulated, `crates/pvault-native/src/ctap/`).
  credProtect-3 credentials refuse a touch-only assertion, so D46 approvals use a separate local
  credProtect-2 approval key per security key (crypto.md §8.4).
- **OPEN B-4** Edge (Phase 4): verify the Chrome-122 host-permission RP ID claim works in Edge on Windows and on
  Linux, with the pinned extension ID.
- ~~OPEN B-5~~ UV policy: decided, `required` (D52).

## Concerns for the owner

1. **The iOS development certificate lives on the CI Mac.** D29 signs the iOS app with an Apple
   Development identity on the Mac, whose runner is instance-wide (owner C2, accepted risk, revisit
   at Phase 7). A CI job from any repo runs as `alice` there and could use that identity to sign a
   modified build with the same bundle id. Installed over the real app, it inherits the stored device
   key and wrapped `KEK`, and one Face ID releases them (threat-model X3(c), TM-R44). Installing needs the
   phone: by cable, or over the network if the phone stays **paired for wireless install** with that
   Mac, which a job could then do by itself. **Owner decision (D55):** accepted. The owner trusts the Mac
   mini and the people who can run CI on it (the owner and two collaborators), and keeps the phone network-paired
   for a weekly automatic rebuild, re-sign and install over Wi-Fi. The install must go over the existing
   app, never delete-and-install.
2. **The yearly re-install is a hard dependency.** If the development profile or certificate lapses,
   the iOS app and its AutoFill extension stop launching until re-installed from the Mac. Other
   devices and the extension keep working, so it is an outage on one device, not data loss, as long as
   the app is re-installed over itself rather than deleted. D55's weekly job removes this as long as it
   **rebuilds and re-signs** (a re-install of the same build doesn't extend the profile) and runs; it
   should alert when it fails, and the yearly certificate renewal still needs a reminder.
3. **KDF downgrade by a malicious server is a real, recently demonstrated attack** on deployed password
   managers. The parameter floor in A3 is not optional; `crypto.md` should make it normative and the
   security review should test it.
4. **iOS AutoFill memory (~120 MB) is undocumented** and can change with any iOS release. The extension
   never runs Argon2id, so after a restart, 14 days or a biometrics change, AutoFill says "Open Password
   Vault to unlock" and you unlock in the app first.
5. **Each raw-CTAP client widens the server's origin allowlist.** Keep it to clients that actually ship
   (Linux now; macOS/Windows in Phase 9). The native iOS path and the Android Auth Tab add none.

## Sources

- RFC 9106, Argon2 Memory-Hard Function: https://www.rfc-editor.org/rfc/rfc9106
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- Bitwarden, KDF algorithms (defaults, iOS AutoFill warning): https://bitwarden.com/help/kdf-algorithms/
- Bitwarden community, "Important PSA for iOS and Argon2 users": https://community.bitwarden.com/t/important-psa-for-ios-and-argon2-users/51034
- KeePassium, AutoFill memory limits: https://support.keepassium.com/kb/autofill-memory/
- Apple, `os_proc_available_memory`: https://developer.apple.com/documentation/os/os_proc_available_memory
- WebKit bug 269777 (WASM memory on iOS): https://bugs.webkit.org/show_bug.cgi?id=269777
- argon2-rust 1.1.0 README (benchmarks incl. RustCrypto `argon2`): https://docs.rs/crate/argon2-rust/1.1.0
- argon2-browser README (WASM vs native, SIMD): https://cdn.jsdelivr.net/npm/argon2-browser@1.18.0/README.md
- RustCrypto `argon2` (0.6.0, AVX2 PR #440): https://lib.rs/crates/argon2 , https://github.com/RustCrypto/password-hashes/pull/440
- ETH Zurich/USI "Zero Knowledge (About) Encryption" coverage: https://thehackernews.com/2026/02/study-uncovers-25-password-recovery.html
- Apple, Supporting associated domains: https://developer.apple.com/documentation/xcode/supporting-associated-domains
- Apple, Associated Domains Entitlement (alternate modes): https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.associated-domains
- Apple Developer Forums 659863 (non-public domains, TestFlight): https://developer.apple.com/forums/thread/659863
- passkeys.dev iOS reference (ASWebAuthenticationSession, UV on security keys): https://passkeys.dev/docs/reference/ios
- Yubico security key compatibility on iOS: https://developers.yubico.com/WebAuthn/Supporting_FIDO2_Security_Keys_on_iOS_or_iPadOS/Security_Key_Compatibility.html
- yubikit-swift: https://github.com/Yubico/yubikit-swift ; yubikit-android: https://github.com/Yubico/yubikit-android
- Android Credential Manager prerequisites (Digital Asset Links): https://developer.android.com/identity/credential-manager/prerequisites
- Chromium thread on DAL for private web apps: https://groups.google.com/a/chromium.org/g/chromium-dev/c/Ki3TZIGfmTY
- Chrome Auth Tab: https://developer.chrome.com/docs/android/custom-tabs/guide-auth-tab
- Chrome extensions claiming RP IDs (M122): https://lists.w3.org/Archives/Public/public-webauthn/2023Dec/0078.html
- MDN, Use the WebAuthn API in web extensions: https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Use_the_web_authn_api
- Chrome, Related Origin Requests (Chrome 129 post): https://developer.chrome.com/blog/passkeys-updates-chrome-129
- Chrome extensions storage API (`storage.session`): https://developer.chrome.com/docs/extensions/reference/api/storage
- crates.io metadata (licences/versions checked 2026-11-12): `authenticator`, `ctap-hid-fido2`, `fido2-rs`, `libfido2-sys`, `webauthn-rs`, `webauthn-authenticator-rs`, `argon2`; libfido2 LICENSE: https://github.com/Yubico/libfido2

## Owner decisions applied (2026-11-12)

- **D29** — iOS YubiKey step is now the native `ASAuthorization` security-key prompt in a
  development-signed build (Mac mini, Developer Mode, `webcredentials:…?mode=developer`, device fetches
  AASA over the tailnet). Added build/install table, profile-expiry and re-install conditions, and the
  Phase 7 spike checklist (B1, OPEN B-1). The Safari sheet is kept only as the fallback. TestFlight
  removed for iOS. Summary, B5 table and concerns updated; the old "native not usable" concern removed.
- **D30** — `chrome.storage.session` counts as RAM for D3 (A1 table); the old concern 5 removed.
- **D38** — web app described as the quick-lookup viewer; native apps do enrolment and step-ups (Part B
  intro); new B6 with future macOS/Windows WebAuthn and biometric needs.
- **D42 / D43 / D46** — biometric-bound device keys and Linux approvals noted (A3.5); web viewer YubiKey at
  every sign-in in the B5 table.
- **D47** — gate wording: the listed vault-client devices; the phone must be in `clients.conf` for the
  AASA fetch.
- **D51** — phase numbers: Linux desktop Phase 3 (B-3), extension Phase 4 (B-4), iOS Phase 7 (B-1),
  Android Phase 8 (B-2), macOS/Windows Phase 9 (B6). Argon2 harness stays Phase 1.
- **D52** — UV `required` (B-5 closed).
- **D55** — the phone stays network-paired; the Mac re-installs weekly over Wi-Fi; Concern 1 accepted.
- **Spec review fixes (2026-11-12):** OPEN A-2 closed and A3.4/A4 rewritten to match crypto.md (the iOS
  extension never runs Argon2id; the Phase 1 freeze is gated by CI, Safari/JSC on the Mac and the
  owner's phone browser; Phase 7/8 app runs may only raise); `storage.session` holds the token only,
  keys in the offscreen document (A1); raw-CTAP origins are `https://{linux,macos,windows}.pvault.invalid`
  labels (B3, B5, B6; api.md §2, CR-21); the fallback handoff follows api.md §4.5 ceremony ids; D55's
  weekly job rebuilds and re-signs, since re-installing the same build doesn't extend the profile.

## Phase 3 implementation feedback (2026-11-15)

| Item | Change | Code |
|---|---|---|
| OPEN B-3 | Closed: libfido2 via `fido2-rs` (see the item above). Daemon feature `ctap`; the desktop needs `libfido2` installed, the server `libfido2-dev` + `libclang-dev` to build | `crates/pvault-native/src/ctap/`, `crates/pvault-daemon/src/backend/ctap.rs` |
| OPEN B-3 | Two keys plugged in: a PIN must never reach the wrong key, and fido2-rs lacks `fido_dev_get_touch_begin`. Emulated without unsafe code: a user-presence request for `pvault-select.invalid` with a random credential id on every key; the first "no credentials" answer slower than 250 ms is the touched key. If every key answers at once, the user is told to leave one plugged in. Untouched keys keep blinking until their own timeout. Approvals instead probe silently (`up = false`) for the key holding an approval key, so only it blinks | `crates/pvault-native/src/ctap/mod.rs` (`Ctap::choose`, `approval_touch`) |
