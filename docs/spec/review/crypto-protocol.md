# Review: cryptography and protocol (Phase 0)

Reviewer: independent, read-only agent (did not write the specs). Date: 2026-11-12.
Scope: `crypto.md`, `api.md`, `data-model.md`, read against `PLAN.md` (D1–D25), `threat-model.md` (TM-R*),
`research/client-platforms.md`, `README.md`, `OWNER-DECISIONS.md`. Crate facts were checked on crates.io /
docs.rs on 2026-11-12.

Confidence: **confirmed** = follows from the spec text by reasoning, or checked at the source;
**plausible** = likely, but depends on implementation or platform behaviour not verified here.

Summary: **2 high, 7 medium, 12 low, 5 info.** No critical finding. The core hierarchy (Argon2id → HKDF
split → KEK-wrapped bundle → HPKE grants → per-item keys, AD binding, signed manifest chains) is sound for
a native client against a malicious server. The weaknesses are in the joints: key rotation vs. the
manifest chain, recovery vs. rotation, the web-bundle check the web-app story rests on, how strongly
the device key and the ≥2-YubiKey rule are actually enforced, and a few server-triggerable escape hatches.

| # | Sev | Title |
|---|---|---|
| CR-1 | high | Web-bundle verification (TM-R7) can't be built as described in MV3, and has no anti-rollback |
| CR-2 | high | User-key rotation breaks manifest-chain verification on every other device |
| CR-3 | medium | Recovery can be rolled back to pre-rotation (compromised) user keys |
| CR-4 | medium | The ≥2-YubiKey rule can be met with one key, or with a synced phone passkey |
| CR-5 | medium | A device key without user presence can revoke every device and block recovery |
| CR-6 | medium | "Trust current state" is an escape hatch the server can trigger |
| CR-7 | medium | TM-R34 (server identity) is unspecified; a DNS/cert attacker becomes "the server" |
| CR-8 | medium | `bundle_recovery` isn't committed in the manifest; a broken kit is found only in an emergency |
| CR-9 | medium | HIBP decoys are fresh per batch, so intersection reveals the real prefixes |
| CR-10 | low | Challenge purposes don't match across the three documents |
| CR-11 | low | `enrol/finish` signs `SHA-256(AuthKey)`, but the server has nothing to check it against |
| CR-12 | low | Device-op signature doesn't cover method, path or path parameters |
| CR-13 | low | TM-R1 salt / account-id change isn't checked; remembered-record key is unspecified |
| CR-14 | low | Idempotency store caches session tokens and claims "no secrets" |
| CR-15 | low | The crate table isn't one release generation (dalek 2 + hpke + getrandom) |
| CR-16 | low | KDF ceiling (1 GiB) doesn't protect the clients it says it protects |
| CR-17 | low | Extension keeps "unlocked session state" in `chrome.storage.session`, contradicting §11 |
| CR-18 | low | Any gate-passing process can lock the owner out via shared failure counters |
| CR-19 | low | Printing the recovery kit writes it to disk (print spooler) |
| CR-20 | low | Assorted underspecified / inconsistent details |
| CR-21 | low | WebAuthn origins for non-web clients: self-asserted, and `webauthn-rs` handling unverified |
| CR-22 | info | D19 vs OPAQUE: keep D19; get OPAQUE's backup property more cheaply |
| CR-23 | info | Post-quantum hybrid HPKE (X-Wing) already ships in `hpke` |
| CR-24 | info | Before sharing (D15): non-committing wraps allow per-member divergent plaintext |
| CR-25 | info | Recovery cool-down protects account control, not confidentiality |
| CR-26 | info | D24 re-auth and the export step-up are client policy, not core-enforced in a strong sense |

---

## High

### CR-1 — Web-bundle verification (TM-R7) can't be built as described in MV3, and has no anti-rollback

- **Severity:** high. **Confidence:** confirmed (the MV3 API limits are documented platform behaviour;
  the equivocation follows from them).
- **Location:** threat-model §4.1 and TM-R7; crypto §0 (third row) and C5; api §1.10
  (`/bundle-manifest.json`); OWNER-DECISIONS B7. crypto §1.2 has no domain tag for it.
- **Problem.** crypto.md's malicious-server guarantees extend to the web app "only if its bundle is
  integrity-checked from outside", and TM-R7 makes the extension do that check. In Chromium/Edge MV3, an
  extension **cannot read the response bodies** the page actually received: `webRequest` exposes headers
  only (body filtering, `filterResponseData`, is Firefox-only), and `declarativeNetRequest` sees nothing.
  So the extension can only **re-fetch** the URLs itself and hash its own copy. A malicious server can tell
  the two requests apart (`Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Origin: chrome-extension://…`, cookie
  presence, timing), and serve the signed bytes to the extension and a backdoored bundle to the page.
  Even without equivocation, the spec leaves open:
  - **What is signed:** HTML, JS, WASM, CSS, the `/ceremony` page, and whether the CSP/COOP response
    headers are covered.
  - **Format and key:** the signature algorithm, key type and domain tag.
  - **Rollback:** the server can serve an **older, validly signed** bundle with a known bug. Nothing
    requires a monotonic version.
- **Attack.** the server root replaces the web bundle. When the owner opens `vault.example.com` in Edge
  with the extension installed, the extension's verification fetch receives the genuine release and
  shows "verified". The page runs the backdoored JS, captures `MP` and the YubiKey-backed web sign-in,
  and exfiltrates `KEK`. The protections in crypto §0, C5 and TM §4.1 don't hold.
- **Fix.**
  1. Make TM §4.1's other option the primary design: the daily desktop vault UI is an **extension page**
     (code from the installed package). The web app is used only for sign-up, devices without the
     extension, and the mobile ceremony sheet. The latter never sees `MP`.
  2. If a bundle check is kept, specify it as a **detector, not a guarantee**:
     - an owner-signed manifest with its own tag (e.g. `pvault/v1/web-bundle`) and a `u64` release counter;
     - the extension and native clients remember the highest counter they have seen and reject lower ones;
     - the manifest covers every served path plus the CSP header value;
     - the UI never says "verified" based on a re-fetch.
  3. State plainly in crypto §0 that the web app has **no** malicious-server guarantee on Chromium.

### CR-2 — User-key rotation breaks manifest-chain verification on every other device

- **Severity:** high. **Confidence:** confirmed.
- **Location:** crypto §5.1 read rule 1 ("each one's signature must verify with the `UserSignKP.pk` the
  client derived itself"), §9 (user key rotation: "every manifest re-signed"), §5.1 fail-closed rule;
  api §4.15, §5.2 step 1.
- **Problem.** A rotation creates a new `UserSignKP` (`user_key_epoch + 1`). Every other device then
  verifies the gap between its HWM and the head using **only** the public key derived from the **new**
  bundle. Manifests in the gap that were signed before the rotation, by the old key, fail. The spec defines
  **no key-transition statement**: no manifest signed by the old key that authorises the new one. "Every
  manifest re-signed" is ambiguous. Re-signing historic manifests changes their hashes, which breaks
  every `prev_hash` link and every device's `HWM.hash`. Signing only the new heads leaves the gap
  unverifiable.
- **Failure.** After the "full compromise response" (crypto §9, C8), which is exactly when integrity
  matters most, every other device hits "history unavailable, cannot verify". The only way forward is
  the "trust current state" re-anchor (§5.1), so every device gives up its rollback protection at once. A
  malicious server, or the attacker who caused the rotation, can serve a forked or rolled-back head at
  that moment, and the user will accept it. Alternatively, implementers "fix" this by verifying with the
  `user_ed25519_pk` inside each manifest. That is a server-supplied key unless the chain of
  authorisation is defined.
- **Fix.**
  - Define the epoch transition. The first manifest of epoch e+1 is signed by **both** the old and the new
    `UserSignKP`, or carries an old-key signature over `(new_x25519_pk, new_ed25519_pk, epoch)`.
  - Verify each manifest with the key **established by the verified chain so far**, starting from the key in
    the HWM manifest. Accept a change of key only through such a dual-signed transition. At the head,
    require that the key equals the one derived from the bundle.
  - Rotation never rewrites historic manifests. It appends one new manifest per chain.
  - Add test vectors: a chain across a rotation, and a rotation signed only by the new key (must fail).

---

## Medium

### CR-3 — Recovery can be rolled back to pre-rotation (compromised) user keys

- **Severity:** medium. **Confidence:** confirmed.
- **Location:** crypto §7.1 (`RecoveryWrapKey` = f(`RecoveryKey`, `recovery_gen`)), §9 (user key rotation
  re-wraps "both bundle copies"; kit regeneration is a separate operation), §5.3 (fresh device has no HWM);
  api §4.12 (`recover/finish` revokes every other device).
- **Problem.** A user key rotation re-wraps `bundle_recovery` under the **same** `RecoveryKey`. The kit
  therefore opens both the new bundle (epoch e+1) and every **older** `bundle_recovery` the server or a
  backup still holds (epoch e, with the AD fields being public numbers). A recovery always runs on a
  device with no HWM. A malicious server can serve the pre-rotation `bundle_recovery` and the old,
  validly signed manifest chain. The user then "recovers" into the **old, compromised** `UserKP`/`UserSignKP`,
  sets a new `MP`, and signs head+1 on that old branch. `recover/finish` also revokes every device that
  held an HWM, which deletes the only evidence of the fork. (Bumping `recovery_gen` alone doesn't help:
  `gen` is public, so the same `RecoveryKey` still derives the old gen's key.)
- **Attack.** An attacker obtained the old private keys. The owner rotates the user key and vault keys.
  Later the owner loses the YubiKeys and uses the kit. The malicious server serves the old epoch, and
  everything written afterwards is under keys the attacker knows.
- **Fix.**
  - User key rotation **must** also generate a new `RecoveryKey` (and print a new kit), so that the current
    kit cannot open any pre-rotation bundle. The UI's "full compromise" action (C8) already implies this;
    make it normative.
  - A device revoked by recovery should, on its next request, get the account chain from its HWM. It
    should verify that the post-recovery head extends that HWM (with the CR-2 key-transition rules), and
    alert loudly if it doesn't.
  - Show `user_key_epoch` and the head's `created_at_ms` in the recovery UI.

### CR-4 — The ≥2-YubiKey rule can be met with one key, or with a synced phone passkey

- **Severity:** medium. **Confidence:** confirmed by reasoning (WebAuthn semantics).
- **Location:** api §2 WebAuthn policy (`excludeCredentials` = "the account's keys",
  `authenticatorAttachment: "cross-platform"`, `attestation: "none"`, OPEN-API-8); api §3 ("≥ 2
  registrations satisfied"); api §4.11 and §4.12 (`needs_security_keys`); TM-R17; D18.
- **Problem.**
  1. **The same key can be registered twice.** During sign-up, and in `needs_security_keys` after
     recovery, the first new credential isn't yet an account key, so it isn't in `excludeCredentials`.
     With non-resident credentials (`residentKey: "discouraged"`), one YubiKey happily mints two different
     credential ids. "Two registrations" ≠ two authenticators.
  2. **The key may not be a YubiKey at all.** `cross-platform` includes a phone reached over hybrid/caBLE.
     With `attestation: "none"` the server can't tell a YubiKey from an iCloud/Google synced passkey. That
     moves the "second factor" into the Apple/Google account, which TM C8 specifically wants kept out of
     the vault's own trust chain.
- **Failure.** The owner believes there are two hardware keys but has one. Losing it forces a kit
  recovery (D18), the riskiest path. Alternatively, a synced passkey makes "MP + phone account" sufficient
  for enrolment.
- **Fix.**
  - `excludeCredentials` must include credentials registered earlier in the same sign-up or recovery.
  - Reject registrations with the authenticator-data **BE** (backup-eligible) flag set. That works with
    `attestation: "none"` and rejects synced passkeys.
  - Reconsider OPEN-API-8: `direct` attestation with an AAGUID allowlist of YubiKey models is the only
    way to *know* it's a YubiKey. MDS isn't needed for an allowlist; Yubico's attestation roots can be
    pinned.
  - Show the AAGUID / model name next to each key in the list.

### CR-5 — A device key without user presence can revoke every device and block recovery

- **Severity:** medium. **Confidence:** confirmed (spec text); exploitability per platform is plausible.
- **Location:** crypto §8.1 storage table, §8.2; api §4.6 (quick unlock = `DeviceSignKP` only), §4.10
  (revoke = S + DO), §4.12 (cancel = S + DO), §6 (attachments = S), §7.2 (`client-events` = S); api
  Concerns 2–3.
- **Problem.** `DeviceSignKP` is deliberately not bound to biometrics, so a valid `unlock` session needs
  nothing but that key (plus an unauthenticated `boot_marker`). Device-op signatures use **the same key**,
  so they add nothing over the session for whoever holds it. Holding that key alone lets an `unlock`
  session do the following:
  - `POST /v1/devices/{id}/revoke` against every other device (the spec's concern 3 assumes an
    *unlocked* device; a locked one suffices);
  - `POST /v1/recover/{id}/cancel`, which blocks the owner's recovery indefinitely if the cool-down
    (B3) is adopted;
  - fill the 10 GiB attachment quota;
  - inject fake `client-events` into the audit log.

  Realistic key-extraction paths:
  - **Linux:** `~/.local/share/pvault/device.key` (mode 600), or a TPM-sealed object with no auth policy.
    Any same-uid process can read the file or unseal the object. On the desktop that includes remote coding agents
    sessions as `alice`, which Bob's devices reach with a password (TM C3).
  - **Android:** an app-private file under a non-auth-bound Keystore key. Any code running as the app can
    decrypt it and exfiltrate the raw seed.
  - **iOS:** a software Ed25519 key in the Keychain.
- **Fix.**
  - Destructive account operations (device revoke, recovery cancel, policy) need an **`mp` session**, i.e.
    a fresh `AuthKey` proof, or a YubiKey step-up. An `unlock` session gets read/sync/commit only.
  - Cancelling a recovery should also accept a YubiKey assertion alone. That's the owner's natural proof.
  - Use **non-exportable hardware keys** for `DeviceSignKP` where the platform has them: Secure Enclave
    P-256, StrongBox/TEE P-256 or Ed25519 (API 33+), and on Linux a TPM key that is used, not unsealed.
    OPEN-7 already admits `ecdsa-p256`; make it the default on iOS/Android.
  - On Linux without a TPM, don't persist `device.key` in plaintext at all. Re-derive a session from `MP`
    each time, since quick unlock is unavailable there anyway.

### CR-6 — "Trust current state" is an escape hatch the server can trigger

- **Severity:** medium. **Confidence:** confirmed.
- **Location:** crypto §5.1 ("Chain unavailable … 410, or any link missing … the only way forward is …
  'trust current state', which re-anchors the HWM at the served head"); api §5.2 (`manifests?after=` →
  410); data-model §5.2 retention (vault manifests 180 d / ≥ 50).
- **Problem.** The server decides when a chain is "unavailable". It can return 410 or drop one link at
  will, prompting the user to press "trust current state". The re-anchor then accepts **whatever head
  the server serves**: a fork, or an older signed state. TM-R4 ("refuse or loudly warn on regression or
  fork") then rests on a dialog the attacker can summon. The account chain is retained forever, so a 410
  on it is never legitimate. Vault chains have a 180-day retention that an honest server can arrange
  never to hit.
- **Fix.**
  - Never offer re-anchoring for the **account** chain. A missing link there is an attack.
  - Retain vault manifests back to the oldest HWM of any non-revoked device. The server learns it from
    `manifests?after=` and sync calls. Then an honest server never 410s.
  - If re-anchoring stays, at minimum:
    - require `head.seq ≥ HWM.seq`;
    - require an `MP` re-entry plus a YubiKey step-up;
    - show the seq gap and the head's writer/time;
    - push an alert through the account events.
  - Optional: checkpoint each vault's `(seq, hash)` into the next `AccountManifest` write, so vault
    continuity can be re-proved through the never-pruned account chain.

### CR-7 — TM-R34 (server identity) is unspecified; a DNS/cert attacker becomes "the server"

- **Severity:** medium. **Confidence:** confirmed (requirement unmet); impact plausible.
- **Location:** TM-R34, TM C9; api OPEN-API-4; crypto OPEN-12 (`server-identity` tag reserved);
  data-model §7 (pin "compiled in").
- **Problem.** No spec says how native clients or the extension authenticate the server beyond Web PKI.
  The Cloudflare token sits on the server (`/etc/caddy/cloudflare.env`). Anyone who obtains it, for
  example from a leaked backup of `/etc` (the weekly appstate tarball archives `/etc`), can repoint the
  public A record and get a valid certificate by DNS-01. They then **are** `vault.example.com` to
  any device that resolves it publicly, without being root on the server. That attacker can:
  - receive `AuthKey`s, giving an offline-guessing oracle and a replayable credential for `enrol/begin`;
  - serve floor `KdfParams` to fresh devices;
  - relay WebAuthn ceremonies with a valid origin;
  - for the web app, serve arbitrary JS.
- **Fix.** The cheapest strong pin is the **network identity Tailscale already provides**. Native clients,
  the daemon and the extension (where possible) connect only to `100.64.0.10`, overriding DNS, and
  that IP is routed over WireGuard to the server node key. Add an app-level server key only if it buys
  something beyond that (it doesn't against the server root). Decide OPEN-API-4/OPEN-12 now, since the core's
  HTTP client must implement it in Phase 1. Also add the CAA record and CT monitoring (owner).

### CR-8 — `bundle_recovery` isn't committed in the manifest; a broken kit is found only in an emergency

- **Severity:** medium. **Confidence:** confirmed.
- **Location:** crypto §5.1 `AccountManifest` fields (no bundle hashes), §7; api §4.13 (server overwrites
  `bundle_recovery`), §3.
- **Problem.**
  - The server stores `bundle_recovery`, which no device ever decrypts in normal use. A malicious server, a
    storage bug, a botched restore, or a buggy or malicious web client during kit regeneration can replace
    it with garbage or an undecryptable blob. Nobody notices until the YubiKeys are lost and the kit is
    the last resort.
  - The same holds for `bundle_kek` vs. the manifest (DoS only).
  - There's no "test my kit" flow.
- **Fix.**
  - Put `SHA-256(bundle_kek)` and `SHA-256(bundle_recovery)` in every `AccountManifest`. Every device
    checks them at sync, and refuses to sign a manifest whose hashes don't match what it uploaded.
  - Add a client-side **kit self-test**: parse the kit, derive `RecoveryWrapKey`, decrypt the current
    `bundle_recovery` locally, compare the public keys. It makes no server recovery call and sends no
    `RecoveryAuthKey`. Run it at sign-up (instead of "re-type a group"), after regeneration, and offer it
    yearly.

### CR-9 — HIBP decoys are fresh per batch, so intersection reveals the real prefixes

- **Severity:** medium (privacy against a malicious server; TM-R28 not met in effect). **Confidence:** confirmed.
- **Location:** api §7.1 client rule ("at least 3 random decoys per real prefix, shuffled; batches sent on
  a timer"); TM-R28; TM §4.2 (breach-dump confirmation risk).
- **Problem.** Real prefixes recur in every check of the same password (periodic re-checks, re-checks
  after the 7-day cache, every device). Random decoys don't recur. A server logging batches, which it can
  do in its process even though nothing persists it, intersects two batches and is left with the real
  prefixes plus a few chance collisions. With the imported passwords being exactly the ones in public
  breach dumps (D12), each real 20-bit prefix then confirms which dump entries the owner uses.
- **Fix.**
  - Make decoys **deterministic per real prefix**: `decoys(P) = first k prefixes of HMAC(hibp_decoy_key, P ‖ i)`,
    with `hibp_decoy_key` random and stored in the encrypted `vault_settings` so every device uses the same
    set. `P` then always travels with the same `k` companions and intersection can't separate them.
  - Keep `k` ≥ 3 and the batch timer.
  - Optionally pad batches to a fixed size with a fixed per-vault decoy pool.

---

## Low

### CR-10 — Challenge purposes don't match across the three documents

- **Confidence:** confirmed.
- **Location:**
  - crypto §8.1 defines purposes `0x01`–`0x06` (`login`, `unlock`, `refresh`, `enrol`, `signup`,
    `recover`) and says "the server also binds each challenge to the same purpose".
  - api §3 has `signup/begin` return a "challenge(purpose **login**, 15 min)".
  - api §4.4 has `enrol/begin` return a "challenge(**login**, 5 min)".
  - api §4.12 has `recover/start` return a `challenge` with no purpose.
  - api §4.2 and data-model `challenges.purpose` allow only `login`, `unlock`, `refresh`, `op`.
- **Failure.** An implementer either cannot express the binding, or checks "challenge purpose = login"
  for three different flows. That weakens the cross-flow separation the purpose byte was meant to back
  up server-side. It also makes the test vector "signature replayed under another purpose" ambiguous.
- **Fix.** Use one enum everywhere: `login`, `unlock`, `refresh`, `enrol`, `signup`, `recover`, `op`.
  Map each to exactly one endpoint, and check that the signed purpose byte equals the stored challenge
  purpose.

### CR-11 — `enrol/finish` signs `SHA-256(AuthKey)`, but the server has nothing to check it against

- **Confidence:** confirmed.
- **Location:** crypto §8.1 (enrol: `SHA-256(AuthKey)` in the signed message); api §4.4 (`enrol/finish
  {ceremony_id, challenge, device_sig}`, with no `auth_key`); data-model `ceremonies` (no column for it).
- **Problem.** The server stores only `AuthHash` = Argon2id(`AuthKey`), so at `finish` it can't rebuild
  the signed message. To do so it would have to keep `SHA-256(AuthKey)` from `begin`, which would put a
  fast hash of `AuthKey` in a DB table that lives 24 h past expiry and gets backed up. Implementers will
  silently drop the check or store the fast hash.
- **Fix.** Either send `auth_key` again at `finish` (and verify it with Argon2id), or sign zeros for
  `enrol` and rely on `begin` + the ceremony binding to `sign_pk`. State which. If something must be kept
  between the calls, keep it in RAM only.

### CR-12 — Device-op signature doesn't cover method, path or path parameters

- **Confidence:** confirmed.
- **Location:** crypto §8.1 (`"pvault/v1/device-op"\0 ‖ challenge ‖ account_id ‖ device_id ‖ SHA-256(body)`);
  api §1.5, §4.10–4.11, §4.12, §8.
- **Problem.** The operation's target is often only in the path: `POST /v1/devices/{id}/revoke` (body
  `{}` or `{reason}`), `DELETE /v1/security-keys/{cred}` (body `{auth_key}`), `POST
  /v1/recover/{id}/cancel` (no body). A signature for "revoke device A" is equally valid for "revoke
  device B" or for any other endpoint with the same body. Single-use challenges limit this to an
  in-path attacker (Caddy/root) or a confused client, but the signature doesn't mean what the spec
  implies.
- **Fix.** Message = `tag ‖ challenge ‖ account_id ‖ device_id ‖ method ‖ u32-len path (with
  parameters) ‖ SHA-256(body)`. Better still, use a per-operation `op_code u8` in place of the method and
  path pair.

### CR-13 — TM-R1 salt / account-id change isn't checked; remembered-record key is unspecified

- **Confidence:** confirmed.
- **Location:** TM-R1 ("refuse a silent decrease **or salt change**"); crypto §2.3 (checks `m`, `t` only);
  data-model §7 ("verifier state"; the key it's stored under isn't stated); api §4.1 (prelogin returns
  `account_id`).
- **Problem.**
  - A changed salt is accepted silently.
  - Worse, the downgrade memory is presumably keyed by `account_id`, which the server returns at
    prelogin. A malicious server can return a **new** `account_id` for the same username. The device
    then has "no remembered record" and falls back to the floor. After any KDF upgrade above the floor,
    that is a working downgrade.
- **Fix.**
  - Key the remembered record by `(server identity, username)`.
  - Refuse an `account_id` change outright.
  - On a salt or params change: require params ≥ remembered, warn that the `MP` must have been changed
    elsewhere, and after unlock require that the verified chain from the HWM contains a signed
    `KdfParams` change to exactly this record. Lock and alert otherwise.

### CR-14 — Idempotency store caches session tokens and claims "no secrets"

- **Confidence:** confirmed (spec text); exploitability limited to whoever can see or replay requests.
- **Location:** api §1.6 ("every security operation **must**" carry a key; same key + body → stored
  response); data-model `idempotency` ("All P (responses contain no secrets)"); api §2 (session object
  carries `token`, `next_challenge`).
- **Problem.**
  - Session-creating responses (login, unlock, enrol, recover, refresh) contain a bearer token, which the
    design otherwise stores only as SHA-256. Caching them puts live tokens in SQLite and in backups for
    24 h.
  - Replaying the request returns the cached token, even though the challenge inside was single-use.
  - The spec doesn't say whether the idempotency lookup runs before or after authentication.
- **Fix.** Exclude session-creating endpoints from response caching: return 409 `already_processed`
  on a retry and let the client start over. Run idempotency after authentication. Correct the
  data-model text.

### CR-15 — The crate table isn't one release generation (dalek 2 + hpke + getrandom)

- **Confidence:** confirmed (crates.io, 2026-11-12).
- **Location:** crypto §1 (table and "never mix generations"), §12.
- **Problem.** The "0.6 generation" (`argon2` 0.6, `aead` 0.6, `chacha20poly1305` 0.11, `hkdf` 0.13,
  `sha2` 0.11) is matched only by `hpke` **0.14/0.15** (aead 0.6, rand_core 0.10, getrandom 0.4,
  `x25519-dalek` **3**) and `ed25519-dalek` **3.0.0** (sha2 0.11, rand_core 0.10). The spec instead names
  `x25519-dalek 2` / `ed25519-dalek 2` (sha2 0.10, rand_core 0.6, getrandom 0.2) and getrandom 0.3.
  `hpke` 0.12 is aead 0.5 / rand_core 0.6 / x25519-dalek 2, and 0.13 is aead 0.5 / rand_core **0.9**.
  The WASM instructions are the getrandom-0.3 ones (`--cfg getrandom_backend`); getrandom 0.4 uses the
  `wasm_js` feature. A coherent 0.5 set is `hpke 0.12 + dalek 2 + getrandom 0.2`. A coherent 0.6 set is
  `hpke 0.15 + dalek 3 + getrandom 0.4`.
- **Fix.**
  - Rewrite the table as the two coherent sets.
  - Prefer the 0.6 set (dalek 3 keeps `verify_strict`), and confirm that the dalek 3 and `hpke` 0.15
    feature names still provide `static_secrets`, `zeroize` and the RFC 9180 KATs.
  - Have CI fail on duplicate `rand_core`/`getrandom` majors (`cargo deny` bans → `multiple-versions`
    for those crates).

### CR-16 — KDF ceiling (1 GiB) doesn't protect the clients it says it protects

- **Confidence:** confirmed.
- **Location:** crypto §2.3 ceiling row; client-platforms A1 (iOS extension ~120 MB; iOS Safari WASM
  ~300 MB reliable).
- **Problem.** `m ≤ 1 GiB` is ~8× the iOS AutoFill limit and ~3× what iOS Safari WASM reliably gets. A
  malicious server can serve a 1 GiB record and crash the phone web app every time (DoS). An honest KDF
  upgrade chosen on a desktop could lock out the phone's `MP` path.
- **Fix.** Use a ceiling of 256 MiB (or a per-platform ceiling). The KDF-upgrade flow refuses targets
  above the lowest ceiling of any enrolled platform.

### CR-17 — Extension keeps "unlocked session state" in `chrome.storage.session`, contradicting §11

- **Confidence:** confirmed (inconsistency); exposure plausible.
- **Location:** data-model §7 (extension: `chrome.storage.session` holds "session token and the unlocked
  session state"); crypto §11 ("keep keys … inside WASM; JS gets a value only to show or copy it"); TM-R19;
  OWNER-DECISIONS A5.
- **Problem.** Persisting the unlocked state across service-worker restarts means serialising
  `KEK`/`VaultKey`s out of WASM into JS-visible storage. That storage is readable by every trusted
  extension context, and by content scripts if `setAccessLevel` is ever widened. It also survives
  "lock = drop the WASM instance" unless it's explicitly cleared.
- **Fix.**
  - Hold key material in the long-lived offscreen document's WASM, the place §11 already names.
  - Keep only the session token in `storage.session`. If keys must survive a worker restart, store them
    wrapped under a key that lives only in the offscreen document.
  - Specify `setAccessLevel(TRUSTED_CONTEXTS)` and a clear-on-lock rule.

### CR-18 — Any gate-passing process can lock the owner out via shared failure counters

- **Confidence:** confirmed.
- **Location:** api §1.8 (`AuthKey` failures per account 5/15 min; WebAuthn per account; `RecoveryAuthKey`
  3/24 h → 24 h block); api §4.2 (`auth/challenge` and ceremonies are gate-only).
- **Problem.** Gate-passing means any process on an owner tailnet device, for example a same-uid agent
  on the desktop. Such a process can:
  - submit 5 wrong `AuthKey`s every 15 min, keeping the owner's logins and enrolments blocked;
  - post junk WebAuthn assertions to ceremonies it created itself (`auth/challenge` for the web device);
  - burn 3 wrong kits a day to keep recovery blocked permanently, with a high-priority push each time.
- **Fix.**
  - Block per `(account, node_stable_id)`. Use the account-wide count only for alerting and for a much
    higher hard cap.
  - Count WebAuthn failures only on ceremonies that a valid `AuthKey` or session created.
  - For recovery, block per node: a 256-bit key needs no account-wide guessing limit.

### CR-19 — Printing the recovery kit writes it to disk (print spooler)

- **Confidence:** plausible (platform-dependent).
- **Location:** crypto §7.2 (kit printed with QR); TM-R16 ("must not be … saved as a file").
- **Problem.** Printing from a browser or desktop goes through the OS print pipeline. That means CUPS
  spool files (kept if `PreserveJobFiles` is on), "print to PDF" defaults, and printer-side job storage on
  networked printers. A 256-bit takeover token then lands on disk exactly where D3 forbids it.
- **Fix.**
  - Offer "write it down" as the primary path: 14 groups, with a self-test as in CR-8.
  - Document a printing path: a directly attached printer, CUPS `PreserveJobFiles No`, no
    "Save as PDF".
  - Make the UI warn about network printers.

### CR-20 — Assorted underspecified / inconsistent details

- **Confidence:** confirmed.
- **Location and fixes:**
  - **data-model `accounts.self_grant`** is one column per account, but the reserved self-grant (crypto
    OPEN-11) is **per vault** (its AD contains `vault_id`). Move it to `vault_grants`.
  - **Session kind `signup`** exists in api §2, §4.7 and data-model `sessions`, but api says sign-up returns
    an `mp` session. Drop the kind.
  - **`AccountManifest` vault list:** "sorted by vault_id", but uniqueness isn't required (the
    `VaultManifest` item list is "unique"). Require unique.
  - **OPEN-7 ECDSA fallback:** the hash (SHA-256), the signature encoding (WebCrypto returns IEEE P1363
    `r‖s`, not DER), low-S rules, and whether `sign_alg` is bound into the message are all unspecified.
    Specify them before anything ships with it.
  - **Full vault-key rotation:** it isn't stated whether each re-encrypted item gets `revision + 1`. The
    commit rules (api §5.3 step 4) and the merge base (api §5.5) assume revisions only grow. Require
    `+1`.
  - **Recovery with cool-down:** api §4.12 doesn't say whether the second `recover/start` must present
    the same `device` and `sign_pk` recorded in `recoveries`, and re-verify `RecoveryAuthKey`. Require
    both.
  - **Decoy prelogin:** "first bytes of HMAC" for both `account_id` (16 B) and `salt` (16 B). Say it's
    `[0..16]` and `[16..32]`. Unknown-account paths in `enrol/begin` and `auth/login` should run a dummy
    Argon2id to equalise timing (only prelogin is stated).
  - **`next_challenge` TTL** (10 min, api §4.2) is missing from data-model `challenges`.

### CR-21 — WebAuthn origins for non-web clients: self-asserted, and `webauthn-rs` handling unverified

- **Confidence:** plausible.
- **Location:** api §2 origins table (`chrome-extension://<id>`, `pvault:linux`); client-platforms B2/B3/B5.
- **Problem.**
  1. With raw CTAP (Linux daemon, Android fallback), `clientDataJSON` is written by the client. Any
     process that can talk HID to the YubiKey can claim **any** origin, including
     `https://vault.example.com`. So origin entries for raw-CTAP clients add no security, and the
     "audit log shows which client did the ceremony" claim is client-asserted data. That's fine, but say
     so.
  2. `webauthn-rs` checks origins by parsing them as URLs. `pvault:linux` is an opaque-origin URL, and
     opaque origins never compare equal under URL origin semantics. Whether `webauthn-rs` 0.6 accepts it,
     and accepts `chrome-extension://` origins, needs a spike before the format is fixed.
- **Fix.** Prototype both origins against `webauthn-rs` 0.6.2 in Phase 2. If needed, use
  `https://linux.pvault.invalid`-style origins. Describe raw-CTAP origins as labels, not checks.

---

## Info

### CR-22 — D19 vs OPAQUE: keep D19; get OPAQUE's backup property more cheaply

Assessment on the merits (crypto §2.5 is broadly correct):

- **Live malicious server:** equivalent. Both give one-Argon2id-per-guess offline attacks (OPAQUE's
  server holds the OPRF key). D19 is **not unsafe** here.
- **Things crypto §2.5 underweights for D19:**
  - `AuthKey` is a **replayable credential**, not just an oracle. Whoever sees one login (Caddy memory,
    a debug log, root) can later present it to `enrol/begin`, `account/policy`, the security-key
    endpoints and `account/password`'s `current_auth_key` until the next `MP` change. The slow server
    hash doesn't stop pass-the-hash. Today only the server root is in that position, so it's an accepted
    residual, but list it.
  - `AuthKey` also appears in more requests than login (key add/remove, policy, kit regeneration,
    rotation, `MP` change). Each one is an exposure.
- **The difference that matters is backups.** OPAQUE helps only if the OPRF seed is kept **out of** the
  backups. The same property is available under D19 with ordinary at-rest encryption:
  - The server wraps `bundle_kek` with XChaCha20-Poly1305 under a `server_storage_key` that is **excluded
    from every backup**, kept in a systemd credential on the server and in the owner's paper break-glass list.
  - It peppers `AuthHash` with HMAC under the same key.
  - Backups then don't allow `MP` guessing at all. Loss of the key = use the recovery kit
    (`bundle_recovery` stays unwrapped; it's protected by a 256-bit key).
  - It's a small change with no new protocol. It makes "backups can be copied anywhere" (PLAN §3) true
    independently of `MP` strength.
- **Recommendation:** keep D19. Unify TM-R15 and OPEN-2 at **≥ 70 bits** (6 diceware words): the
  64-bit row of the table is only ~2.9·10⁸ GPU-years at today's GPU prices, and the floor never
  increases on old backups. Consider the storage-key wrap above.

### CR-23 — Post-quantum hybrid HPKE (X-Wing) already ships in `hpke`

`hpke` 0.14.0+ (2026-07) depends on `x-wing` and `ml-kem`, behind the default `mlkem` feature (checked
on crates.io). crypto C4's "when `hpke` ships one" is therefore now. Both crates are pre-1.0 and unaudited,
so the recommendation in C4 still stands: adopt the **symmetric self-grant** (OPEN-11) for own vaults
before Phase 1, and use X-Wing for member grants once D15 is designed. Note that `UserSignKP` (Ed25519)
manifests become forgeable by a future quantum attacker, which affects integrity, not stored
confidentiality.

### CR-24 — Before sharing (D15): non-committing wraps allow per-member divergent plaintext

XChaCha20-Poly1305 isn't key-committing (crypto §4.5 considers only password-derived keys). With two
members, a malicious owner can give members A and B **different** `VaultKey`s and craft one
`wrapped_item_key` that decrypts under both, to different `ItemKey`s ("invisible salamanders"). The two
members would then see different, individually "valid" items. Before D15: commit to the `VaultKey`
(e.g. `SHA-256("pvault/v1/vault-key-commit"\0 ‖ VaultKey)` in the signed member list of OPEN-DM-1), or use
a committing AEAD construction for key wraps.

### CR-25 — Recovery cool-down protects account control, not confidentiality

`bundle_recovery` is in every DB backup. The kit plus any backup copy decrypts everything **offline,
instantly**, with no server contact, no cool-down and no Pushover alert. B3 / OPEN-API-5 and TM C1 should
say so: the cool-down only stops the lock-out half of a kit theft.

### CR-26 — D24 re-auth and the export step-up are client policy, not core-enforced in a strong sense

- **D24 on mobile:** the "per-use hardware key" proof arrives at the core as a boolean from Swift/Kotlin,
  so the platform layer, not `pvault-core`, is what enforces it.
- **Export (`stepup export`):** the core asks the (untrusted) server whether a step-up happened.

Neither is wrong given crypto §10 and C7, but TM-R37's "enforced in pvault-core" should be read as
"implemented once", not as a security boundary.

---

## TM-R coverage (crypto/protocol requirements)

| TM-R | Status |
|---|---|
| R1 | Partial: floor, ceiling and remembered `m`/`t` are specified; salt / `account_id` change isn't (CR-13); ceiling too high (CR-16). |
| R2 | Met (crypto §2.4). |
| R3 | Met for own keys (§3.1). Other members' keys: open, D15 (acknowledged). |
| R4 | Met in design, but broken across user-key rotation (CR-2) and bypassable through the re-anchor (CR-6). |
| R5 | Met (signed `VaultManifest` + `record_hash`). |
| R7 | **Not met** as designed on Chromium MV3 (CR-1); format and anti-rollback unspecified. |
| R8 | Met in substance (5-min tokens, signed refresh, DB check per request). Device key not hardware-bound (CR-5). |
| R13 | Met (api §7.2). |
| R14 | Met, but the counters are a DoS lever (CR-18). |
| R15 | Client-only; threshold inconsistent (64 vs 70 bits) (CR-22). |
| R16 | Met (256-bit, revoke all, notify). Printing (CR-19), kit self-test (CR-8). |
| R17 | Weakened: same key twice / synced passkey (CR-4). |
| R18 | Met for hardware unlock keys. The restart rule is policy-only (acknowledged). |
| R19 | Met, except the extension session state (CR-17). |
| R28 | **Not met in effect** (CR-9). |
| R34 | **Not met**: nobody specifies it (CR-7). |
| R35 | Met (whole-vault sync; attachments excepted, acknowledged). |
| R37 | Met as policy (CR-26). |

## Checked and found sound

- **Key separation:** `AuthKey` and `KEK` are HKDF-Expand outputs with distinct NUL-terminated `info`
  labels plus `account_id` (TM-R2). `from_prk` on a 32-byte Argon2id output is fine.
- **Recovery derivations:** `RecoveryWrapKey`/`RecoveryAuthKey` are independent, and the server never sees
  the wrap key. Hashing a 256-bit `RecoveryAuthKey` with Argon2id is harmless.
- **Domain tags:** every HKDF info, AD, HPKE info and signed message has a distinct tag. Fixed-width or
  `u32`-length-prefixed fields leave no concatenation ambiguity. I found no cross-purpose
  signature/ciphertext confusion: `UserSignKP` signs only the two manifest kinds, and `DeviceSignKP` signs
  only the device messages.
- **Byte sizes:** `KdfParams` 29 B, bundle 105 B, `wrapped_item_key` 72 B, HPKE grant 80 B, STREAM
  chunk 65 552 B, manifest entry 56 B. All arithmetic checks out.
- **Nonces:** random 192-bit XChaCha nonces everywhere (no reuse risk). STREAM nonce =
  19 B prefix + `u32` + flag = 24 B, correct for `StreamBE32<XChaCha20Poly1305>`; truncation, reorder
  and extension are covered.
- **Item AD:** binds `fmt`, `vault_id`, `item_id`, `item_type`, `revision` and the part tag, which stops
  cross-item, cross-vault, type and part swaps. The `ItemKey` wrap binds `vault_key_epoch`. Attachment AD
  binds ids and chunk size, and `blob_hash` sits in signed-over details.
- **HPKE grant:** base mode with the RFC 9180 suite ids 0x0020/0x0001/0x0003 is correct. Its `info`
  (56 B) is within the 64-byte minimum that RFC 9180 §7.2.1 requires implementations to support. Grant
  injection is stopped by `grant_hash` in the signed `AccountManifest`.
- **Own public keys:** recomputed from the decrypted bundle (TM-R3).
- **`KdfParams` binding:** in the bundle AD and in the signed manifest. Post-unlock mismatch detection is
  correct.
- **Partitioning-oracle acceptance (§4.5):** correct. It gives the server nothing beyond the `AuthKey`
  oracle it already has.
- **Manifest chain from the HWM by `prev_hash`:** rejects higher-seq forks. Ed25519 `verify_strict`
  makes manifest hashes non-malleable. Server-side re-verification of commits is a robustness bonus.
- **Padding:** 256 B buckets with a strict length/zero-padding check.
- **Recovery-kit encoding:** 52 + 4 symbols, 1 key bit + 4 zero pad bits, a checksum that is a hint
  only, and a QR with no URL scheme.
- **Mobile WebAuthn handoff:** the callback carries no secret, the ceremony id is not a bearer token, the
  result is consumed only by the bound `sign_pk` or session, and the id travels in the URL fragment.
- **Cookies:** `__Host-` prefix plus `SameSite=Strict`, a custom CSRF header and no CORS. This holds even
  though other `*.example.com` vhosts (the Git host, OpenCloud) are **same-site**: `__Host-` stops cookie
  tossing, and the header needs a CORS preflight that is never granted.
- **Sign-up lock:** a 256-bit root-read setup token, consumed in the same transaction that sets
  `signup_closed`.
- **Local unlock blob:** the core-sealed `KEK` under a random `LocalWrapKey`. The platform wraps on
  iOS (SE ECIES, `.biometryCurrentSet`), Android (per-use strong biometric, invalidated on enrolment) and
  Linux (TPM + PIN, DA lockout) meet TM-R18. The no-PIN software fallback is rightly forbidden.
- **RNG policy:** OS CSPRNG only, fail closed, the test RNG gated out of release builds.
- **Spec references:** RFC 9807 (OPAQUE), RFC 9106 §5.3, RFC 9180 §7.1.4, RFC 8032 §7.1 and RFC 9562
  are cited correctly. `argon2` 0.6.0, `chacha20poly1305` 0.11.0, `aead-stream` 0.6.0, `hkdf` 0.13.0,
  `sha2` 0.11 and `webauthn-rs` 0.6.2 exist as named. The licences (MIT/Apache-2.0, BSD-3) are
  GPL-3.0-compatible.
