# Passkeys on the vault server's own origin (2026-11-18)

## The report and the decision

Owner report (the desktop Edge, prod build from master 7412263): the Phase 5 web viewer's "Continue with
security key" on https://vault.example.com calls `navigator.credentials.get` for the YubiKey (D5a,
RP ID `vault.example.com`). The extension's passkey shim intercepted it and showed the in-page bubble
"Sign in with a passkey? · Your vault has no passkey for this site.", so the web viewer looked
impossible to set up.

Lead decisions (PLAN §4 D5b / TM-R26 left this open):

1. **Built.** WebAuthn (get and create) on the vault server's own origin (the build's API base:
   prod https://vault.example.com, the dev config's server too) is never intercepted. The checks
   come before any DOM change or message: the MAIN-world shim doesn't wrap `create`/`get` there
   (`src/passkey/main-world.ts`), and the isolated script hands over no port and asks nothing
   (`src/content/passkey.ts`). The worker also answers "native" for a request from that origin, or
   for the server's host as the RP ID (`src/background/passkey.ts`; defence in depth: the vault never
   serves or stores credentials for its own server). `serverOrigin()` / `isServerOrigin()` in `src/shared/server-origin.ts`.
2. **Withdrawn** (lead, 2026-11-18, after this question): "go native at once, no bubble, when the
   unlocked vault has no usable passkey for the RP ID (no refs, or none of `allowCredentials`)". The
   bubble's host element `[data-pvault-passkey-bubble]` is inserted into the page's DOM (its shadow
   root is closed, the element isn't), so bubble vs no bubble would tell a page, with no user action,
   whether this visitor's vault holds credential id X: a cookie-less re-identification probe, the
   oracle review P4C-1 closed. P4C-1 and its tests stay as they are; other sites keep the bubble with
   "Use another device" for a security key.
3. Locked and create: unchanged.

Tests: `extension/e2e/passkey-server.test.ts` (the browser's own functions on the server origin, a
virtual security key answers create + get, a get there inserts no bubble host; control: the same build
still wraps and shows its bubble on another site; both server-origin tests fail with the fix
disabled), `extension/test/unit/passkey.test.ts` ("the vault server's own origin …"). The e2e stand-in
server origin is `https://vault.localhost:<port>`, so dev builds now also accept `*.localhost` API
bases (still loopback only, `build.mjs` `devApiBase`).

## Review (fresh, read-only, 2026-11-18)

Verdict: the requirement holds; no exploitable regression of TM-R26 / P4C-1..6, no new page-visible
signal on other origins. Findings and resolution:

| id | severity | finding | resolution |
|---|---|---|---|
| PKS-1 | low | The unit test never isolated the worker's origin backstop: every server-origin case also had RP ID = the server host, so the RP-ID check alone passed it. | **Fixed**: cases only the origin check catches (the server origin asking for the parent RP ID `example.com`, top-level and as a delegated subframe under a foreign top), and a test of `serverOrigin` / `isServerOrigin` themselves. |
| PKS-2 | low | The e2e create asked for `authenticatorAttachment: "cross-platform"`, which the worker sends native anyway. | **Fixed**: no attachment, so an intercepted create would reach the bubble. |
| PKS-3 | low | Nothing asserted that no `MessagePort` reaches the page's own listeners on the server origin; the shim and the bridge decided independently. | **Fixed**: one shared `isServerOrigin()` (`src/shared/server-origin.ts`) for both bundles, and the e2e page counts ports in a capture listener registered in its `<head>` (0 on the server origin and on the control site). |
| PKS-4 | info | `https://vault.example.com.` (trailing-dot FQDN) is a different origin: the shim wraps there and a request reaches the worker, which answers native (`precheck` refuses the dotted host), so no bubble. | **Accepted**: no bubble or window, and the server's WebAuthn origin is the undotted one, so a login there fails in the browser anyway. |
| PKS-5 | info | The MAIN-world bundle now inlines the whole `BUILD` object (API base, expected IPs, version, extension ID). | **Accepted**: none of it is secret, the page can't read the IIFE's closure, and a page-realm `URL` patched before document_start (only another extension could) fails toward the old behaviour. |
| PKS-6 | info | A **dev** build still intercepts the real vault.example.com (its server origin is the loopback API). | **Accepted**: dev builds are never the daily browser's extension (separate ID and key, review P4B-8); noted here. |
