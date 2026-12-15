# D65 review B: paired extension, C1 device key, C2 passkey UV, C5 bubbles

Reviewer B, 2026-11-17, worktree at `8e2838d` (detached). Scope: D65 paired mode in the extension
(`src/background/{native-session,paired-mode,paired-vault,ext-key,index,senders,session}.ts`,
`src/shared/nm-protocol.ts`, `src/pages/{pairing,setup}.ts`, `src/popup/paired.ts`, the offscreen document
in paired mode); C1 (the WebCrypto device key: `src/offscreen/{device-key,vault-host}.ts`,
`crates/pvault-wasm/src/client/{signer,session,js}.rs`, the re-enrolment path); C2 (UV on every passkey
create/assertion: `crates/pvault-wasm/src/client/session/passkey.rs`, `src/pages/passkey.ts`,
`src/background/passkey.ts`); C5 (the in-page bubbles: `src/passkey/bubble*.ts`,
`src/content/passkey-bubble.ts`, the fallback window). I read the code, not the hand-off notes or commit
messages. Requirements checked: threat-model TM-R19, R25–R27, R42 (as amended by D65 and its §15 row),
the X9 D65 residual; crypto §8.1, §8.3, §8.5, §10, §11; deploy-clients DC-7, DC-8; phase4-passkeys-c
P4C-1, P4C-2; api.md §2.

Proof tests (each **passes** when the weakness is real; synthetic keys only):

- `extension/test/unit/d65-review-b.test.ts` (4 tests): `npm run test:unit`, or
  `node --test build/test/test/unit/d65-review-b.test.js` after `tsc -p tsconfig.test.json`.
- `extension/scripts/d65b-grind.mjs`: the full 6-character grind for D65B-1
  (`node scripts/d65b-grind.mjs [workers]`), result below.

The existing unit suite (247 tests) passes unchanged at this commit. I did not build the WASM: no finding
needed it.

## Findings

| Id | Sev | Where | What | Attack | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| D65B-1 | **medium** | `src/background/native-session.ts:385-495` (`PairingAttempt`: takes `daemon_key` from `welcome`, `pairing_id` + `daemon_nonce` from `pair_pending`, resolves on `paired`); `src/shared/nm-protocol.ts:59-66,107-111`; crypto §8.5 ("a relay that swapped either key would give a different code") | The pairing code is not a commitment. Every input the extension hashes besides its own key comes from the host **after** it has seen `ext_key`, and the extension contributes no randomness. So the host picks `pairing_id`/`daemon_nonce` freely and controls the code the extension shows. Separately, `paired` carries no proof from the daemon: whatever answers on the native port can complete a pairing and get its key pinned as "the desktop app". | A same-uid process that shadows the per-user host manifest (TM-R42's open SPEC-DEVIATION) waits for the owner to pair. It sends its own `pair_begin{ext_key: M}` to the real daemon, gets `(pid, nonce)`, computes the code the daemon's prompt will expect, `code(M, D, pid, nonce)`, then grinds `pid'` until `code(E, D, pid', nonce')` equals it (30 bits). The owner types the code the extension shows into the real prompt and touches the YubiKey: **the daemon pins the attacker's key M**, under the label the owner expects. That gives a permanent paired credential that outlives the shadowing and needs no copy of the browser profile: fill values with no touch whenever the vault is unlocked (TM-R42 amended). The extension pins the real D, gets `not_paired` at its next authentication and forgets the pairing (D65B-2). Simpler variant: a fake host answers `paired` straight away, no prompt at all, and the extension pins the fake host's key; from then on it sends captured logins (`find_for_save`, `save_login`) to the attacker. | `test/unit/d65-review-b.test.ts` "D65B-1" (grinds 4 of 6 characters in the unit test, then a fake-host pairing with no owner step). `scripts/d65b-grind.mjs` does the full 6-character grind: see the result line below. | Make the code a real SAS commitment. In `pair_begin` the extension sends `H(ext_nonce)` and keeps `ext_nonce`. The daemon answers `pair_pending{pairing_id, daemon_nonce}`, and only then does the extension reveal `ext_nonce` (the daemon checks the hash). Code = `H(label ‖ E ‖ D ‖ pairing_id ‖ daemon_nonce ‖ ext_nonce)`. A relay must commit to its nonce towards the daemon before it learns `ext_nonce`, so it gets one 2^-30 guess per pairing instead of a grind. Also have the daemon prove D on `paired` (a signature over the code input plus `"paired"`), and verify it before storing. A fake host with its own D still "pairs" with no prompt, so show the owner on the setup page that the desktop app must have asked for the code ("Didn't see a prompt? Cancel."). |
| D65B-2 | low | `src/background/native-session.ts:334-341` (`auth_begin` phase: `not_paired` → `stop()` + `onPairingRemoved()`), `src/background/index.ts:380-400` (`forgetPairing`: deletes key E and the record, back to standalone), `src/background/paired-mode.ts:153-158` | The module's own invariant ("nothing from the host is acted on before `authenticated`, except what can only make us safer") doesn't hold: an **unauthenticated** `not_paired` error deletes the pairing key E and the pinned daemon key and drops the extension back to standalone or first run. No daemon signature has been checked at that point. | A shadowed host answers every `auth_begin` with `not_paired`. The extension forgets the pairing, shows "pairing removed" and, in the popup, offers "Switch to the desktop app" (the fake host probes as v2). The owner pairs again, which is exactly the moment D65B-1 needs. As a plain DoS it also throws away a working pairing. | `test/unit/d65-review-b.test.ts` "D65B-2": `onPairingRemoved` fires and `verify` was never called. | On `not_paired` before authentication, don't delete anything. Set a link state such as `not_recognised`, keep E and D, and let the owner choose in the popup ("The desktop app doesn't know this browser any more: pair again / forget"). Only the authenticated `pairing_removed` event should forget automatically. When the owner pairs again, compare the new `welcome.daemon_key` with the previously pinned D and warn loudly if it changed (the daemon key is "never overwritten", crypto §8.5). |
| D65B-3 | low | `src/background/index.ts:446-452` (`lock`: `lockDaemon()` then a local lock), `src/background/paired-mode.ts:169-172` (`lockDaemon`: does nothing unless authenticated, swallows every error), `native-session.ts:343-347` (`authenticated{state:"unlocked"}` → `onDaemonState(true)` → `paired_unlocked`) | The popup's **Lock** in paired mode doesn't stick when the daemon's lock didn't go through: the link was down or reconnecting, or the `lock` request timed out or was refused. The extension locks locally and tells nobody. At the next authentication (reconnect, worker restart, `retry` alarm), the daemon reports `unlocked` and the extension unlocks again without the owner doing anything. | The owner presses Lock in the popup and walks away. A later reconnect silently re-unlocks the browser, so fills and passkey sign-ins work again (TM-R19 / D22 expectation of an explicit lock). | Code reading. | If `lockDaemon` didn't get a successful answer, keep a "locked by the owner" latch in the worker (storage.session or local). Ignore `unlocked` until the daemon has reported `locked`, or the owner unlocks from the popup (`unlock.desktop`). Tell the owner when the desktop app couldn't be locked. |
| D65B-4 | low | `src/background/index.ts:472-479` (`unlock` → `reenrol_required` keeps `STORAGE.device`), `:560-573` (`pair.wait` keeps the standalone device state "so Unpair goes back to it"); `crates/pvault-wasm/src/client/session.rs:63-85` (`decode_state` still accepts the old kind for carry-over) | C1 removed the offline `MP` oracle for new states, but an **old-kind** state (an Ed25519 seed wrapped by `KEK`, `device_key_blob`) stays in `chrome.storage.local` until a re-enrolment overwrites it. That's forever if the owner answers "set up again" by pairing with the desktop app instead (the device state is kept on purpose), or just never re-enrols. threat-model §15 (A3, OPEN-11) says a copied profile "gives no way to test MP guesses offline"; that holds only once the old state is gone. | A copied or stolen browser profile of an extension that met `reenrol_required` and then paired (or idled): the XChaCha20-Poly1305 blob under `KEK` lets the attacker test `MP` guesses offline at Argon2id cost, with no server rate limit or alert. | Code reading (unlock refuses the old kind before any network call, `session.rs:263-273`, but nothing removes the blob from storage). | When unlock answers `reenrol_required` for the old kind, rewrite the stored state without `device_key_blob` straight away: a WASM `stripLegacyKey(state)`. `carry_over` needs only the remembered record, HWMs and `last_restore`. Do the same on `pair.wait` for a stored state of the old kind. |
| D65B-5 | info | `src/passkey/bubble.ts:160-164` ("The desktop app asks for your master password."), `src/pages/passkey.ts:168` | Paired mode tells the owner the desktop app will ask for the **master password**. Under D66 the daemon asks for the quick-unlock **PIN** (the `MP` only as a fallback, or for D24 sensitive logins). The owner learns to expect an `MP` prompt, which makes a wrong-looking prompt harder to spot. | — (prompt-hygiene only) | Code reading. | "Confirm in the desktop app (PIN or master password)." |
| D65B-6 | info | `src/background/paired-mode.ts:111-124` (`begin`: `cancel()` of the old attempt → `discardPending()` asynchronously), `src/background/ext-key.ts:66-70` (`generatePending` overwrites `pending`), `native-session.ts:462-474` (the old attempt's `newKey()` isn't cancelled) | A quick Cancel/"Start again" races three writes to the single `pending` slot: the old attempt's in-flight `generatePending`, its `discardPending`, and the new attempt's `generatePending`. If they land out of order, the key promoted on `paired` isn't the one whose public key the daemon pinned. Authentication then fails (`auth_failed`) in a retry loop. Not a confidentiality issue. | — | Code reading. | Name pending keys per attempt (`pending:<random>`), so promotion/discard address the attempt's own key. |

Full grind (D65B-1), `node scripts/d65b-grind.mjs 12` on the server (Ryzen, 12 workers, random keys):

```
{"daemonPromptCode":"XDSH3Y","extensionShows":"XDSH3Y","pid2":"03797bd7000000050000000000000000","tries":699518484,"workers":12,"seconds":245.886}
```

The extension's code for (E, D, pid', 0) equals the daemon's prompt code for the attacker's key M. Node's per-call hashing runs at about 0.6 M SHA-256/s per core, so this took 4 minutes (expected 2^30 tries, about 6 minutes). That is longer than the daemon's 2-minute code-and-touch window, which starts when the relay sends its `pair_begin`. Native SHA-256 (SHA-NI, tens of millions of hashes per second per core) brings it to seconds on this CPU, so the window is no defence: the extension's code simply shows up a few seconds late.

## Concerns for the owner (decisions or spec choices that look risky; not findings)

- **C1. The per-user native-messaging manifest is what makes D65B-1/2 cheap.** TM-R42's open
  SPEC-DEVIATION (manifest in `~/.config/microsoft-edge/NativeMessagingHosts/`, no
  `NativeMessagingUserLevelHosts=false` policy) lets any same-uid process (remote-agent sessions on the desktop run as
  alice, X9) shadow the host without root. X9 already accepts value reads through a shadowed host. A
  persistent paired key of the attacker's own, obtained through the owner's code and touch (D65B-1), goes
  further, and it is what the code-plus-touch ceremony was meant to stop. Closing the manifest gap (root
  script + policy) is the cheap half of the fix.
- **C2. "Non-extractable" is a JavaScript property, not a storage property.** Chromium writes CryptoKeys
  in IndexedDB as serialised key material in the profile's LevelDB, with no OS keyring wrapping. Both the
  device key (C1) and the pairing key E can be copied from a profile on disk (home-directory backups,
  `repo-pull`-style copies, a stolen disk without FDE), not only "used in place". crypto §8.5 says
  "same-uid usable in place". The device-key row in §8.1 is accurate ("a copied profile still lets its
  holder use the key"); §8.5 should say the same.
- **C3. Paired UV is the daemon's word.** The extension sends `uv: true` and passes the daemon's
  `credential_json` through unchecked. A cheap cross-check would parse `authenticatorData` and refuse
  `UV = 0` (create and get), and refuse a credential whose `rpIdHash` isn't `SHA-256(rpId)` of the request.
  It doesn't help against a lying relay (accepted), but it catches a daemon bug that silently drops UV.
- **C4. A clickjacked paired bubble leads to a real PIN prompt.** In paired mode the bubble's "Sign in"
  goes straight to the desktop prompt (no extension window in between). The 600 ms arming holds, but a
  page that makes the owner click there produces a desktop PIN prompt the owner may answer by reflex,
  which is the whole of TM-R26's UV. The daemon's `VerifyUser` prompt must name the RP ID and the asking
  origin(s) prominently (daemon side, outside this review's code).
- **C5. Messages after the handshake are unbound** (crypto §8.5, accepted). With D65B-1 fixed, the next
  cheapest step for a shadowed host is still reading relayed values. If the system-wide manifest stays
  out of reach, consider an AEAD channel keyed from an ECDH between E and D inside the handshake.

## What I checked and found sound

- **Daemon verification before anything else** (session): `auth_begin` carries only `pairing_id` and a
  fresh `ext_nonce`. The daemon signature over `label ‖ pairing_id ‖ ext_nonce ‖ daemon_nonce` is checked
  against the **pinned** key (the `welcome.daemon_key` is ignored there) before `ext_sig` is computed or
  sent. A mismatch drops the port, raises `daemon_key_mismatch` and stops retrying until the owner acts.
  The signed strings are domain-separated (`nm-auth/daemon` vs `nm-auth/ext`), so a reflected signature
  can't be replayed. `fixedBytes` takes only canonical base64url of the exact length, and keys must be
  `0x04` points.
- **No downgrade**: a v1 `welcome` or `version_mismatch` is "outdated", never a fallback to protocol 1.
  The v1 lock follower doesn't run in paired mode (`dispatch` and `init` start it only standalone).
- **Pre-auth events**: only `locked`, a non-`unlocked` `state`, `daemon_unavailable` and a disconnect act
  before `ready`, and all of them lock. `unlocked`/`pairing_removed` wait for `ready`. `handle()`'s phase
  and port checks after every `await` stop stale or interleaved answers. Request ids are per connection
  and fail on drop.
- **Mode and storage**: paired mode stores only `{pairingId, daemonKey (public), label}` in
  storage.local and E in IndexedDB (`pvault-nm`, apart from `pvault-device`). storage.session holds only
  the UI mirror, and a paired worker ignores it at start (starts locked, then follows the authenticated
  daemon). Every lock in paired mode still runs `wipe()` (clipboard, offscreen document closed,
  storage.session cleared, passkey requests and fills ended). The standalone `unlock`, `enrol.*` and the
  WASM `reauthenticate` are refused paired (`paired_mode`, `not_available_paired`), so the extension never
  takes an `MP` paired. `pair.wait` locks a live standalone session (`mode_switch`) before adopting, and
  a worker that dies in between starts locked and closes any offscreen document (`init`).
- **Sender checks for the new requests**: `pair.*` only from the setup tab, `unpair`/`unlock.desktop`
  from the popup, `passkey` page only `state.get` + its token-bound `passkey.*`. The setup page isn't
  web-accessible, there's no `externally_connectable`, and only `runtime.onMessage`/`onConnect` are used
  (own-id checks). The offscreen `paired.vault` RPC is limited to `STASH_METHODS` and needs paired +
  unlocked. Paired `copy`/`totp` take the URL from the browser's active tab, never from the popup.
- **C1**: keys are generated with `extractable: false` (Ed25519, else P-256), stored as CryptoKeys,
  and only the public key reaches WASM. `ExtSigner::checked` makes every signature 64 bytes, normalises
  P-256 to low-S and verifies it with the registered key before sending (unit tests cover high-S
  input). A fresh key replaces the old one only after `enrol/finish`. Unlock refuses an old-kind state, or
  a key whose alg/public key differs from the state, before any network call (`reenrol_required`).
  `mp_matches` re-derives `KEK` and compares it in constant time (`Kek: ConstantTimeEq`) with three tries,
  shared with passkey UV. Apart from D65B-4, no local `MP` verifier is left.
- **C2 standalone**: `verify_user` requires a correct `MP` for every `passkey_create_prepare` and
  `passkey_get` whatever `userVerification` says (`uv_required` otherwise), and the core is called with
  `uv: true` only after it. An excluded create goes back as `InvalidStateError` only after the owner's
  click. The only MP-less confirm (the excluded-create OK) can't create anything. Prepare/commit are bound
  to the request token and re-checked live (P4C-4). Paired: `uv: true` on every create/get, and `mp` is
  dropped before the request.
- **C5 / DC-7**: the bubble is an extension-origin iframe with `use_dynamic_url`, in a closed shadow
  root, at a fixed size. The context comes only over the port after the one-time token, which is
  redeemed once, checked against the tab and the posting origin, and refused while a window serves the
  request. Rendering uses textContent and Trusted Types `'none'`, and page-controlled names go through
  `displayText`. The action buttons need trusted clicks and 600 ms of IOv2 visibility, re-armed on every
  move. The page can only force the **window**, which is extension-origin and focus-armed, so no fallback
  gives the page an `MP` field (DC-7 holds). A page posting fake tokens or move messages into the bubble
  (`window.frames`) can only delay arming or force the window. Nothing vault-dependent decides native vs
  bubble vs window (P4C-1), in either mode. Paired mode adds no page-visible difference (`no_device` is
  false when paired). Keyjacking guards (foreground tab, one request per tab, cancel cooldown) run before
  any UI in both modes (P4C-2).
- **api.md §2 server identity** (standalone) is unchanged by D65: paired mode makes no requests to the
  vault server.

## Resolution: D65B-1..D65B-6, C3 (+ lead decisions of 2026-11-17) (d65-fix-ext, 2026-11-17)

Proof tests inverted in place (same names): `extension/test/unit/d65-review-b.test.ts` (D65B-1 ×2,
D65B-2; the cost note stays informational) plus one new test that pins the accepted residual of
D65B-1. New: `extension/test/unit/d65b-fixes.test.ts` (D65B-2 key change, D65B-3, D65B-6, C3), v2.1
cases in `native-session.test.ts` / `nm-protocol.test.ts`, the strip handler in `vault-host.test.ts`,
two Rust tests in `crates/pvault-wasm/src/client/review_p4b.rs`. `scripts/d65b-grind.mjs` is kept as
written: it grinds the old (v2) code and no longer applies. Gates: lint, 267 unit tests, full e2e,
`cargo test -p pvault-wasm --locked` (45), `cargo fmt --all --check`, wasm32 clippy of pvault-wasm,
workspace clippy (`-D warnings`).

| Id | Status | What changed |
|---|---|---|
| D65B-1 | **Fixed** (lead-approved pairing v2.1, BRIEF-D65 "Pairing v2.1"; residual below) | `pair_begin` carries `commit = SHA-256("pvault/v1/nm-pair-commit" ‖ 0x00 ‖ ext_nonce)`; after `pair_pending` the extension sends `pair_reveal {pairing_id, ext_nonce}` and only then shows the code, which now covers `ext_nonce` (`pairCodeInput`, `pairingCode`). `paired` must carry `daemon_sig` over `"pvault/v1/nm-paired" ‖ 0x00 ‖ E ‖ D ‖ pairing_id ‖ daemon_nonce ‖ ext_nonce`, verified with the `welcome` key before anything is stored; unsigned or wrong-signed → `pair_unverified`, nothing pinned, alert. `bad_reveal` (on the reveal and/or the `pair_begin` id) → `pair_refused_bad_reveal`. The setup page says "Only continue if the Password Vault window asked you for this code." Vectors (keys/nonces/auth unchanged, new `pairing_v21` block) in `extension/test/unit/fixtures/nm-vectors.json` = `p4-cache/d65-nm-vectors-v21.json`, generator `scripts/gen-nm-vectors.mjs <out> [<reuse>]`; the daemon matches them. e2e fake daemon speaks v2.1; e2e covers unsigned and wrong-signed `paired`. **Residual (accepted by the lead):** a fake host with a key of its own can still sign its own `paired` with no prompt at all; the setup-page sentence is the mitigation (pinned by a unit test). Closing the per-user manifest gap (concern C1) is still the cheap half. |
| D65B-2 | **Fixed** | `not_paired` to `auth_begin` (before any daemon signature) no longer forgets anything: link `not_recognised`, no automatic retry, key E and the pinned key stay. The popup says "The desktop app doesn't know this browser any more. Pair again?" with **Pair again** (setup tab `#pair`, allowed while paired only in this state) and **Forget this pairing** (`unpair`). Only the authenticated `pairing_removed` forgets automatically. `PairedMode.wait` now holds a verified pairing without pinning it; if a pinned key exists and differs, `pair.wait` answers `daemon_key_changed` and the setup page warns plainly ("this is not the desktop app this browser was paired with … If you didn't [reinstall], cancel") with Cancel (default) / "Use the new desktop app" (`pair.accept`). e2e: rotated daemon key → not recognised → re-pair → warning → accept. |
| D65B-3 | **Fixed** | Popup Lock in paired mode: `PairedMode.ownerLock()` asks the daemon; if it didn't answer `ok` (link down, timeout, error), the extension locks with reason `user_desktop_not_locked` and sets a latch (`storage.local pv_paired_lock_latch`, survives a worker restart). While latched the daemon's `unlocked` / `authenticated{unlocked}` is ignored; only "Unlock in the desktop app" (or a later confirmed lock, or a new pairing / forget) releases it, and if the daemon is already unlocked the owner's click unlocks at once. The popup says "Locked here, but the desktop app couldn't be locked: it may still be unlocked. This browser stays locked until you unlock it in the desktop app." e2e: lock refused → stays locked across a restart → Unlock in the desktop app. |
| D65B-4 | **Fixed** | New binding `VaultSession.stripLegacyDeviceKey(deviceState)` (`session.rs strip_legacy_key`): an old-kind state loses `device_key_blob`, everything else (account id, remembered record, verifier/HWMs, event cursor: all that `Enrolling::begin` and `carry_over` read) stays; any other state → `undefined`. The worker calls it (offscreen `stripLegacyDeviceKey`) right after unlock answers `reenrol_required`, and when the extension switches to paired mode. Rust test: stripped state is still `reenrol_required` at unlock and still carries over into a re-enrolment. |
| D65B-5 | **Fixed** | Paired bubble (both lines) and passkey window: "Confirm in the desktop app (PIN or master password)." |
| D65B-6 | **Fixed** | Pending keys live in per-attempt slots (`pending:<slot>`, ext-key.ts); `promotePending`/`discardPending` take the slot, so only the attempt that made a key promotes it, and a cancelled attempt discards its own key, including one still being generated when it was cancelled. `forget` removes every slot (and the old single `pending`). Unit test: Cancel → Start again with a slow key generation. |
| C3 | **Fixed** | `paired-passkey-check.ts`: before a paired response reaches the page, `rpIdHash` must equal SHA-256 of the RP ID the extension read from the request (not the daemon's), UP and UV must be set, and for get the credential id must be the picked candidate and (if the page named any) one of `allowCredentials`; for create AT must be set and the attested id equal `id`/`rawId`. Otherwise `NotAllowedError` to the page (`bad_daemon_output`). |

Also (lead decision 2026-11-17): `allowFrameOrigin` on a D24 (sensitive) item needs the item's fresh
re-auth grant in standalone mode too (`session.rs allow_frame_origin` → `gate`, `reauth_required`;
an already-present allowance changes nothing and needs none). The popup's "Allow filling in this
frame…" asks for the MP first for a sensitive item (paired: "Confirm in the desktop app…", the daemon
prompts). Rust test `allow_frame_origin_on_a_sensitive_item_needs_the_mp`.

Not changed here: concerns C1 (manifest), C2 (crypto §8.5 wording; the lead assigned it to the spec
owner), C4 (daemon prompt text) and C5 (unbound messages).
