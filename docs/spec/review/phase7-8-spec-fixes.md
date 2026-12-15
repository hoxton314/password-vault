# Phases 7–8 review E: the spec fixes C3 (VPN route check) and C4 (reseal at every MP entry)

Reviewer E (fresh, read-only on product code), 2026-11-17, `62f66ff` (`mobile-spec-fixes`), diff
`origin/master..62f66ff`. Scope: `crates/pvault-ffi/src/{transport,client,client_account,error}.rs`, the
iOS `TailnetRoute.swift` / `VaultSession.swift` / `AccountView.swift`, the Android `VpnRouteCheck.kt`,
`VaultSession.kt`, `Gates.kt`, `AccountScreens.kt`, `QuickUnlockRecord.kt`, and the api.md §16 / crypto
§22 rows. I read the code, not the hand-off notes. All test data is synthetic.

Proofs and runs:

- `crates/pvault-ffi/tests/review_p78e.rs`: 1 test, **fails** on this commit, `#[ignore = "P78E-3"]`.
  `cargo test -p pvault-ffi --test review_p78e -- --include-ignored`.
- Existing tests pass: `cargo test -p pvault-ffi --test flows` (2/2), Android
  `./gradlew :app:testDebugUnitTest` (BUILD SUCCESSFUL, incl. `SpecFixC3C4Test` 3/3).
  `cargo fmt --all --check` and `cargo clippy -p pvault-ffi --all-targets -- -D warnings` clean with
  the new test. Swift tests not run (needs the full Rust + Xcode build on the Mac).
- The iOS mechanism on the Mac (macOS 27, App Store Tailscale up; Tailscale not toggled, it
  carries the CI runner): a UDP `NWConnection` to `100.64.0.10:443`, `fd7a:115c:a1e0::a`
  and `100.99.1.2` reports `satisfied`, `usesInterfaceType(.other) == true`, interface `utun4`; to
  `1.1.1.1` `satisfied`, `.other == false`, `en1:wifi`. So the per-destination path works as
  designed while Tailscale is up. Off/on transitions are not observable there (see P78E-1).

## Findings

| Id | Sev | Where | Problem | Scenario | Proof | Recommended fix |
|---|---|---|---|---|---|---|
| P78E-1 | **medium** (availability; fails closed) | `apps/ios/VaultKit/Platform/TailnetRoute.swift:68-87` (`start`), `:59-65` (`vpnActive`) | The answer is the cached path of **one long-lived UDP `NWConnection`**. Once `.ready`, a Network.framework flow is bound to the interface it became ready on: `pathUpdateHandler` reports changes of *that* path, and a route that appears later (Tailscale switched on) is only offered through `betterPathUpdateHandler`, which isn't set. Nothing restarts the probe except `.failed`, and a UDP flow on a working Wi-Fi / cellular interface never fails. So a probe that became ready while Tailscale was off keeps answering "no" for the life of the process. The other direction (utun removed → path unsatisfied / `.failed` → "no") looks fine. Separately, there is no freshness bound: after the process was suspended, a request can read the pre-suspension value before the queued path update is delivered (a short stale "yes" window). | The owner opens the app with Tailscale off (or the probe was created during an off period, e.g. the AutoFill extension launched then): "Tailscale isn't connected". They turn Tailscale on and retry: still refused, every time, until iOS kills the process. Any Tailscale off→on cycle while the app (or extension) process lives leaves it stuck. | Code reading + Network.framework semantics (flows don't migrate; `betterPathUpdateHandler` exists for exactly this). Not testable in the simulator (no VPN); **device check**: start the app with Tailscale off, then turn it on and retry without killing the app. | Don't trust a long-lived flow's path. Either evaluate per call (a fresh `NWConnection` to the address, wait ≤ 0.5 s for its first path, cancel it; it sends nothing), or keep the probe but restart it whenever it reads "no", on `betterPathUpdateHandler(true)`, and on `UIApplication.willEnterForeground` / extension request start, and have `vpnActive()` wait for the restarted probe's first path. Keep "unsure = no". |
| P78E-2 | **medium** (security residual broader than documented) | `apps/android/.../platform/VpnRouteCheck.kt:24-30` (`of`); api.md §16 row "§2 (check (3), iOS/Android)" | The check is "the active network has `TRANSPORT_VPN`": **any** VPN passes, including one that doesn't route `100.64.0.10` at all. On Android a `VpnService` becomes the default network of every covered app regardless of its routes; destinations outside its routes fall through to the underlying network (netd's VPN fallthrough rule). api.md §2 check (3) asks that "the system route for the IP is the Tailscale interface/VPN", and the §16 residual only names "another VPN app that also routes `100.64.0.10`" (which is the iOS residual). On Android the residual also covers DNS-only / split-route VPNs (DNS66-style blockers, NextDNS / Intra-type apps, work split tunnels), which route nothing to 100.64/10. The method itself is the orchestrator's decision, so this is a documentation gap at minimum. | Tailscale off (Android allows only one VPN), an ad-blocking or DNS VPN on, phone on cellular: `vpnActive()` = true, the request goes to `100.64.0.10` over the carrier. That is the exact C3 threat: whoever answers there with a valid `vault.example.com` certificate (threat-model §4.2, Cloudflare-token attacker) gets the `AuthKey` at the next MP login. | Code reading: `VpnRouteCheck.of` reads only `hasTransport(TRANSPORT_VPN)`; `VpnRouteDecision` has no route input, so no JVM test can express "VPN without the route" (no Robolectric / Mockito in the project). **Device check**: Tailscale off, a DNS-only VPN on. | Within the decision, add to the same probe: `cm.getLinkProperties(network)` must have a `RouteInfo` that `matches(100.64.0.10)` **and** a link address in `100.64.0.0/10` (or `fd7a:115c:a1e0::/48`), i.e. "the active VPN is a tailnet". Better still, see P78E-4 (bind the socket to the VPN `Network`). If the orchestrator keeps the bare `TRANSPORT_VPN`, extend the §16 residual to say "any VPN on Android, even one that doesn't route the address". |
| P78E-3 | low | `crates/pvault-ffi/src/client.rs:595-596` (`unlock_with_password`), `:712-713` (`enter_master_password`): `after_sign_in(..)?` before `reseal_after_mp_entry`; Android `VaultSession.kt:173-182` (restore-pending branch returns without touching the record) | The reseal runs only after the follow-up sync succeeds. If the server accepted the login (new `mp` session, `last_mp_login_at` / `boot_marker` rewritten, `AuthKey` held: `status().mp_entered == true`) but the sync then fails, the call returns an error with **no `QuickUnlockSeal`**, so the app keeps the old record. crypto §22 says "the old record never stays after an `MP` entry". The clearest case is Android's `rollback` while `restore_pending`: the app goes to `Unlocked(restorePending = true)`, a real `MP` session, with the previous record untouched. Impact is small: the old record is no weaker than before the entry (same `KEK`, earlier `not_after`), it just isn't rotated. | Tailscale drops between the login and the sync (now a refusal by the route check), or a sync refused with `rollback` during a restore. | `review_p78e::p78e_3_mp_entry_with_failed_sync_returns_no_seal` (ignored, fails): after the refused sync the client has `signed_in`, `session_kind = "mp"`, `mp_entered = true`, and the call returned `Network { tailscale_not_connected }` with no seal. | Seal (or decide `Delete`) right after the login succeeds and return it on the error path too, e.g. keep the `QuickUnlockSeal` in `Inner` and expose `take_quick_unlock_seal()` that the apps call after any `MP`-entry call, success or failure; or simplest: on any error after a successful login, return a distinct error variant carrying the seal. At minimum the apps delete the record whenever an `MP`-entry call fails after `status().mp_entered` turned true. |
| P78E-4 | low | `crates/pvault-ffi/src/transport.rs:60-69` (`RouteChecked::send`) | Check-then-connect gap. The check is a separate yes/no before `inner.send`; the socket hyper then opens (or a pooled one) is not tied to the VPN. Linux closed this with `SO_BINDTODEVICE` (api.md §15 P3A-1: "no check-then-connect gap"). On mobile the gap is the time between the callback and `connect()` (ms), and a pooled TCP connection whose route changed under it. It only matters if the VPN drops in that window. | Tailscale reconnecting (network handover) exactly as a request starts: the SYN and ClientHello go out on cellular. TLS still pins `vault.example.com` by Web PKI. | Code reading. | Optional hardening, both platforms have it: Android `android_setsocknetwork(net_handle)` (NDK, API 23) / `Network.bindSocket` with the VPN `Network` the check found, which also makes P78E-2 exact; iOS / Darwin `IP_BOUND_IF` / `IPV6_BOUND_IF` with the utun interface index from the probe's `NWPath`. That would need the `RouteCheck` to return an interface handle instead of a bool and a connector hook in the transport: an orchestrator / owner decision. |

## Resolutions (2026-11-17, review-E fix agent, uncommitted on `mobile-spec-fixes`)

- **P78E-1 Resolution:** fixed. `TailnetRouteCheck` no longer keeps a connection: every
  `vpnActive()` asks a `RoutePathSource` for a fresh path, and the real `NWConnectionPathSource` opens
  a new UDP `NWConnection` to `100.64.0.10:443` per check, takes its first path (or `.ready` /
  `.waiting` `currentPath`; `.failed` = nil) within 0.5 s, then cancels it (sends nothing). Chosen over
  restarting a long-lived probe because it is right after a suspension and in the AutoFill extension
  without any lifecycle hook (the extension has no `willEnterForeground`, and a request right after a
  resume could still read the pre-suspension value); the cost is one path evaluation per request,
  measured on the Mac (Tailscale up): median 0.16–0.5 ms, max 5.7 ms, with `100.64.0.10` and
  the IPv6 address → `utun4` `.other`, `1.1.1.1` → `en1`, loopback → `lo0`. Tests
  (`apps/ios/Tests/SpecFixTests.swift`): `testEveryCallEvaluatesTheRouteOfTheMoment` (scripted source
  off → on → on → none → off gives no/yes/yes/no/no, one evaluation per call, bounded wait),
  `testRealSourceReadsAFreshPath` (real source on the simulator). Device check left: Tailscale
  off → on without killing the app / extension (iOS README step 7).
- **P78E-2 Resolution:** fixed (orchestrator decision 2026-11-17). `VpnRouteCheck` also reads the VPN
  network's `LinkProperties.routes`; `VpnRouteDecision` requires both `100.64.0.10` and
  `fd7a:115c:a1e0::a` to be covered, longest prefix wins and must be `RTN_UNICAST` (both,
  because the transport may use either family on any connection). A default route passes (the iOS
  residual, now stated in the api §16 row). Tests (`SpecFixC3C4Test`): Tailscale routes (with and
  without exit node), host routes, default-only (yes), DNS-only / no routes / unrelated / near-miss
  prefixes, IPv6-only, IPv4-only, `RTN_THROW` exclusions more and less specific, failing probe; prefix
  matching. Device check left: Android README "VPN route check".
- **P78E-3 Resolution:** fixed. New foreign trait `QuickUnlockSink { applySeal(seal) }` passed to
  `unlock_with_password`, `enter_master_password`, `change_master_password`; the library calls it
  exactly once as soon as the entry took effect (after the sync attempt, so `not_after` uses the
  synced `mp_max_age_s`), on success **and** when the sync after the login fails; not on a failure
  before the login. `QuickUnlockSeal` lost `Keep` and the outcomes lost their `quick_unlock` field, so
  there is one channel the app can't skip on an error path (an error variant carrying the seal would
  lose the original error kind the apps branch on, e.g. Android's `rollback` + `restore_pending`;
  a `take_…()` call could be forgotten). Android `QuickUnlockStoreSink` / iOS `QuickUnlockStoreSink`
  write or delete the record (a failed write deletes); Android's restore-pending branch is covered
  since the sink already ran. Residual: an MP entry abandoned mid-sync (caller cancelled or a lock)
  doesn't seal; the old record stays then, as before. Tests: `review_p78e::p78e_3_mp_entry_with_failed_sync_still_seals`
  (un-ignored: `enter_master_password` and `unlock_with_password` with the sync refused after the login
  each hand over a new, working record; a refusal before the login hands over nothing), `flows.rs`,
  Android `theSealSinkStoresOrDeletes`, iOS `testSinkStoresOrDeletesTheRecord`.
- **P78E-4 Resolution:** no code (orchestrator decision 2026-11-17): accepted residual, recorded in
  the api.md §16 row, the handoff and the pvault-ffi README; socket binding (Android
  `Network.bindSocket`, iOS `IP_BOUND_IF`) stays an open owner item.

## Checked and holds

- **No request bypasses the check.** Every FFI request goes `Client<AnyTransport>` → `AnyTransport::Https(RouteChecked<HttpsTransport>)`; `SetupSession` and `VaultClient` take the transport only from an `Endpoint`, and the only production constructor is `Endpoint::production(route_check)` with no default. That covers `meta` before login, prelogin/login, sync, refresh, the Android keep-alive, ceremony begin / status polling / answers, step-ups, attachments, devices, passkey provider calls (Android credential provider and iOS extension use the same `VaultSession` endpoint), and retries (each `send` asks again). Pooled connections are covered because the check is per request, not per connect (`route_check_yes_proceeds_and_is_asked_every_request`). The refusal drops the request before `inner.send`; nothing reaches the inner transport (`route_check_no_refuses_before_sending`).
- **`dev-server` not reachable in release.** The unchecked `Endpoint::dev_unix_socket` and `dev_unix_socket_route_checked` exist only with the `dev-server` feature; the Android build script and the release iOS core don't set it, the iOS `defaultEndpoint` dev branch needs `PVAULT_DEV_SERVER && DEBUG && simulator`, the Xcode build phase refuses a dev core outside the simulator, and `rebuild-install.sh` checks `dev_server=0`. The self dev-dependency with `dev-server` only applies to test builds.
- **Error mapping.** `tailscale_not_connected` maps to `Network` with a fixed detail (prefix stripped, tested). Nothing treats `Network` as destructive: iOS `isDefinitelyGone` / quick-unlock delete and Android `quickUnlock` drop / `call` lock all exclude `Network`. Android `VpnRouteDecision` turns exceptions into "no"; iOS returns "no" before the first path and on `nil`.
- **iOS probe sends nothing and is thread-safe.** A UDP `NWConnection` with no `send` emits no datagram (no handshake). `latest`/`sawPath` are guarded by the `NSCondition`; `connection` is touched only on the private queue; the first-call wait is bounded (0.5 s) and runs on a library worker thread, never the main thread. The extension gets its own `shared` probe on its first endpoint. `.other` is right for Tailscale's utun (measured above, and the whole `100.64/10` + the IPv6 address go through it); Wi-Fi / cellular paths read `.other == false`.
- **Android probe**: `activeNetwork` is per-UID, so an app excluded in Tailscale's settings reads the underlying network ("no"); it's a live binder call each time (no staleness); `ACCESS_NETWORK_STATE` is declared (normal permission); calling it from a library thread is fine.
- **C4 reseal at every in-session MP entry.** `unlock_with_password`, `enter_master_password`, `change_master_password` all take the wrapper and return `QuickUnlockSeal`; `quick_unlock` returns `Keep`. Every app caller applies it: iOS `unlockWithPassword` / `enterMasterPassword` / `changeMasterPassword` (`applyQuickUnlock`; a failed keychain save deletes), Android `unlockWithPassword` / `enterMasterPassword` / `changeMasterPassword` (`QuickUnlockRecord.apply`). Quick unlock off (iOS setting / extension; Android not BIOMETRIC or `quickUnlock` false or no cipher) → `None` wrapper → `Delete{None}` → deleted. A failed seal → `Delete{code}` → deleted, entry still succeeds. A wrong MP seals nothing and leaves the record (not an entry). `not_after` = entry + `mp_max_age_s`, later than the previous record (flow test); after an MP change the record is under the new `KEK`, counts from the change, matching the server (`routes/sync/account.rs:179` sets `last_mp_login_at = now`, boot marker kept), and the pre-change record no longer opens (flow test). `seal_local_unlock` generates a fresh `LocalWrapKey` per call (`seal_local_unlock(&mut OsRng, ..)`), so `rec2 != rec1`.
- **Setup flows delete, don't seal.** iOS `adopt` (enrolment, sign-up, recovery finish all go through it) and Android `adoptEnrolled` (the only setup finish; no sign-up on Android, D41) delete the stored record, as the interim decision says.
- **Biometric prompt before each MP entry (Android) is not a D24 / UV proof.** It authenticates a `LocalUnlockKey` encrypt `Cipher` (crypto §8.3's `DeviceUnlockKey`) and opens the device key's time-bound window; D24 proofs use the separate per-use `SensitiveGateKey` signature with confirmation, untouched here. iOS wraps with the SE public key, no prompt.

## Owner notes (not findings)

- The browser leg of a ceremony (Android Auth Tab on `handoff_url`, the iOS `ASWebAuthenticationSession` fallback) uses the system resolver and TLS and is not behind check (3) (review A, N2). Without Tailscale the app now refuses the `begin` call first, so a handoff URL normally isn't produced; with Tailscale on, N2 stands.
- iOS checks only the IPv4 address; the transport also tries `fd7a:115c:a1e0::a` after 300 ms. With Tailscale up both go through the tunnel (measured). On a shared-in device (deployment note) the IPv4 path still reads "yes" as long as Tailscale routes the whole `100.64/10` (it does on macOS; check on the phone).
- Android MP change: the "Keep fingerprint unlock" prompt now sits between the step-up and the change; cancelling it aborts the change after the step-up was used (before, it only skipped the new record).
- `VaultClient::seal_local_unlock` is still exported ("Settings: turn quick unlock on") but neither app calls it; turning quick unlock on takes effect at the next MP entry.
- The decision counts three calls as MP entries. `verify_master_password` / the D24 password fallback type the MP without a login and don't reseal; the Linux daemon treats an `MP` "confirm" as an entry (crypto §20 row on §8.3). Fine under the decision, noted for consistency.

## Re-review (b18d865)

Fresh read-only re-review of commit `b18d865` (2026-11-17). Ran: `cargo test -p pvault-ffi --locked`
(34 tests, all pass, `review_p78e` un-ignored and passing) and the Android JVM tests
(`:app:testDebugUnitTest --rerun`, 84 pass). iOS not run (no Mac in this review); iOS by code reading.

- **P78E-1: fixed.** `NWConnectionPathSource` makes a new UDP `NWConnection` to the IP literal per
  `vpnActive()` (no DNS, no `send`, so no bytes), settles on the first `pathUpdateHandler` /
  `.ready` / `.waiting` path, `.failed` / `.cancelled` = nil, waits at most `pathWait` = 0.5 s, then
  clears both handlers (breaks the probe ↔ connection retain cycle) and cancels on the private queue.
  `path` / `settled` are only touched on that queue; a late handler racing the timeout returns a path
  that is still fresh. Unsatisfied (`.waiting` / unsatisfied path) → no; nothing within 0.5 s → nil
  → no. App and AutoFill extension both get it through `VaultSession.defaultEndpoint` →
  `TailnetRouteCheck.shared` (the only production `Endpoint` constructor in `apps/ios`).
- **P78E-2: fixed.** `VpnRouteDecision` requires both pinned addresses; `covers` is correct for /0,
  /32, /128, partial-byte prefixes and host bits set past the prefix; mixed families and
  `prefixLength` < 0 or > 8·len are "not covered"; longest prefix wins and must be unicast
  (`RTN_THROW` / `RTN_UNREACHABLE` = no); default-only passes (documented residual); `null` and any
  exception = no. `RouteInfo.getType` is API 29, minSdk is 34. Equal-length unicast + throw for one
  prefix can't come from `VpnService.Builder` (add/exclude of the same prefix override each other).
- **P78E-3: fixed.** `sync_after_mp_login` calls the sink exactly once after the accepted login,
  whether `after_sign_in` succeeded or not, with a record sealed from the new session `KEK` (set in
  `after_sign_in` before the sync) and this entry's time; every pre-login failure returns before it.
  `change_master_password`: the core returns `Ok` once the server accepted (P3A-6), so the sink runs
  once on every accepted change, also with `sync_pending`. Both apps pass a sink at all three calls
  (iOS calls are `iOSApplicationExtension`-unavailable, so dropping the old `isExtension` guard is
  safe); Android's rollback / `restore_pending` branch is covered because the sink ran inside the
  call; both sinks replace or delete, a failed write deletes. No caller of `Keep` /
  `UnlockOutcome.quick_unlock` / `MpChangeOutcome.quick_unlock` / `QuickUnlockRecord.apply(current, …)`
  is left in Rust, Kotlin, Swift or the READMEs. Residual as documented: a lock / cancel during the
  post-login (or post-change) sync drops the future before the sink, so the old record stays.
- **P78E-4: documented residual only** (api.md §16 row, handoff, pvault-ffi README); no code. Correct.

New findings (none introduced by b18d865):

| ID | Severity | Where | Finding |
|---|---|---|---|
| P78F-1 | low (memory hygiene, pre-existing) | Android `VaultSession.unlockWithPassword` (catches only `Verification`); iOS `VaultSession.unlockWithPassword` (no catch) | `VaultClient::unlock_with_password` says "if the sync fails … otherwise call `lock`". When the login was accepted and the sync then fails with anything but Android's `rollback` + `restore_pending` (e.g. `tailscale_not_connected`, the P78E-3 scenario: `review_p78e` asserts `signed_in && mp_entered` afterwards), neither app locks the client: `KEK` / `AuthKey` / the synced vault stay in the library while the UI shows locked, until the next D22 lock event or unlock attempt (both apps' `lock()` call `client.lock()` regardless of phase, so it is bounded by the lock policy). Android also skips `persistQuietly` on that path. Fix: on any error from `unlockWithPassword` other than the restore-pending branch, `client.lock()` (iOS: `await client.lock()` in a `catch`). Not JVM/XCTest-provable without Robolectric / a Mac; code reading plus the existing `review_p78e` status assertions. |
| P78F-2 | info (docs) | `crates/pvault-ffi/src/transport.rs` (`RouteCheck` doc, module doc) | Still says Android = `TRANSPORT_VPN` only, iOS = `NWPathMonitor`, and "keep it fast (read a cached state, no network I/O)". iOS now does a fresh path evaluation per request, blocking one of the runtime's 2 worker threads for its duration (measured ≤ 6 ms; worst case 0.5 s, when hyper's connection tasks on that worker also wait). Update the doc to match api.md §16; no code change needed. |

Note (not a new finding, review E owner note): iOS still checks only the IPv4 address while the
P78E-2 rationale ("the transport may use either family on any connection") applies to iOS too;
probing `fd7a:115c:a1e0::a` as well would make the two platforms consistent.

### Resolution (re-review of b18d865)

- **P78F-1: fixed.** Both apps now follow `VaultClient.unlock_with_password`'s contract on every
  failure: Android `VaultSession.unlockWithPassword` catches any exception and, under
  `NonCancellable`, persists the device state if the library updated it (`persistQuietly`), then
  keeps the client signed in only for `rollback` + `meta().restorePending` (the restore screen) and
  otherwise calls `client.lock()` before rethrowing (also on cancellation). iOS does the same in a
  `catch`: `persistState(force: false)`, the `rollback` + restore-pending case opens the app with the
  alarm (as `sync()` does; the restore is acknowledged in Account), anything else `await
  client.lock()` and rethrows. The decision is pure and unit-tested (`FailedUnlock.mayStaySignedIn`
  in `SessionLogicTest`, `VaultSession.failedUnlockMayStaySignedIn` in `FailedUnlockTests`);
  `review_p78e` now also asserts that `lock` after the accepted-login-failed-sync path leaves the
  client neither signed in nor unlocked.
- **P78F-2: fixed** (docs). `RouteCheck` doc (`transport.rs`) and the pvault-ffi README: iOS does a
  fresh per-destination path evaluation per request (a few ms, bounded 0.5 s, blocking one runtime
  worker thread), Android reads the current `ConnectivityManager` state; no "cached state" claim.
- **IPv6 note: done.** `TailnetRouteCheck` evaluates a fresh path to both pinned addresses
  (`100.64.0.10`, `fd7a:115c:a1e0::a`) concurrently and requires both satisfied over
  `.other` (`TailnetRouteDecision.vpnActive(all:)`, the Android rule); the call stays bounded by
  0.5 s (a path not back in time = no). New XCTests cover both-required and the concurrent bound;
  api.md §16 row and the iOS README updated.
