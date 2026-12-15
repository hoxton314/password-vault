# D65 review C: native-messaging pairing protocol (v2.1) re-review

Reviewer C, 2026-11-17, worktree at `6e92f0a` (detached). Scope: the pairing and authentication
protocol between the extension and the Linux daemon (D65): commit → `pair_pending` → reveal → code over
both nonces → owner types the code + YubiKey touch → signed `paired`; the daemon-wide pairing limit and
cool-down; the per-connection challenge-response. Read: crypto §8.5, threat-model X9, TM-R42 (§13 row,
§15 as-built row and implementation note), `docs/linux-fill.md` "Protocol 2"; code in
`crates/pvault-daemon/src/nm/{mod,crypto,limit,store}.rs`, `crates/pvault-nm-host/src/bridge.rs`,
`extension/src/shared/nm-protocol.ts`, `extension/src/background/{native-session,paired-mode,ext-key,index}.ts`,
`extension/src/pages/pairing.ts`, `extension/test/unit/fixtures/nm-vectors.json`. I did not read commit
messages, briefs, hand-off notes or earlier reviews' resolutions.

Proof tests (each **passes** when the weakness is real; synthetic keys only):

- `crates/pvault-daemon/tests/nm_paired.rs` `d65c_1_limit_abort_race` (real daemon over IPC, test
  clock): `cargo test -p pvault-daemon --test nm_paired d65c_1 -- --nocapture`.
- `extension/test/unit/native-session.test.ts`, `describe("D65C review")` (2 tests): `npm run test:unit`.

Existing suites at this commit: `cargo test -p pvault-daemon --lib nm::` 13/13 (incl.
`extension_vectors`, `extension_vectors_v21`), extension unit 267/267 (269 with the two proofs).

## Findings

| Id | Sev | Where | What | Attack | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| D65C-1 | low | `crates/pvault-daemon/src/nm/mod.rs:514-523` (`disconnected`: `pending.take()` then `task.abort()`), `:728` (busy check only looks at `pending`), `:735` (limit check), `:1126-1145` (`Attempt::drop` records the failure) | The failure of an attempt abandoned by **closing the connection** is recorded only when tokio next polls the aborted task and drops its future. `disconnected` clears `pending` first, so a `pair_begin` on another connection is neither `busy` nor sees that failure if it is checked in between. The check-then-record gap the limit is meant to close is open for exactly one attempt. | A relay keeps several connections open (hello done) spamming `pair_begin`, and closes the one holding the attempt it just found useless. ~5 % of the time the next `pair_begin` is checked against 2 failures instead of 3: **4 attempts before the cool-down instead of 3**. Bounded (the next check sees the late record), so the per-owner-pairing figure in TM-R42 goes from ≤ 12 to ≤ 16 tries (2^-26.4 → 2^-26). | `d65c_1_limit_abort_race`: 200 trials, 9-11 allowed 4 attempts (max 4) in two runs. | In `disconnected`, abort but leave the `PendingPair` in place (the busy check already uses `task.is_finished()`, which turns true only after the future, and so the `Attempt`, was dropped), and let the next `pair_begin` replace a finished one. Or record the failure synchronously in `disconnected` and mark the `Attempt` as recorded. |
| D65C-2 | low | `extension/src/background/native-session.ts:300-306` (`pairing_removed` in phase `ready` → `stop()` + `onPairingRemoved`), `index.ts:382-388` → `forgetPairing` → `PairedMode.forget()` (deletes key E and the stored record with the pinned daemon key) | The "authenticated" `pairing_removed` is not authenticated: messages after the handshake carry no daemon proof (crypto §8.5, accepted for requests), and the event is in fact synthesised by the host (`bridge.rs:378-380`). One injected event makes the extension delete its key and its pinned daemon key. That is the same "forget on the host's word" that D65B-2 removed for `not_paired`, just one step later. It also defeats the D65B-2 key-change warning: after the forget there is no pinned key, so the next pairing is a first pairing (`paired-mode.ts:174`, `keyChanged` needs `this.current !== null`), which D65C-3 then completes. | A shadowed host relays the real handshake unchanged, then sends `{"type":"event","event":"pairing_removed"}`. The extension forgets the pairing and alerts "pairing removed"; the owner pairs again and gets no warning when the host now answers with its own key. | `native-session.test.ts` "D65C-2" (`onPairingRemoved` fires after a genuine handshake on a single relayed injection). | Treat `pairing_removed` like `not_paired`: stop, set `not_recognised`, keep E and the pinned key, ask the owner. Or have the daemon sign it over the session's nonces (`Sign_D("pvault/v1/nm-removed"‖0‖pairing_id‖ext_nonce‖daemon_nonce)`, verified with the pinned key) and only then forget. Keep the pinned daemon key after any forget, for the key-change warning on the next pairing. |
| D65C-3 | low (spec accuracy) | `extension/src/background/native-session.ts:411-546` (`PairingAttempt`), `pages/pairing.ts:80`; crypto §8.5 step 4, TM-R42 §13 row ("can't pass as the daemon") | On a first pairing the `paired` signature proves only the key the same host named in `welcome`. A fake host with its own key completes the pairing on the extension side with **no prompt, no code typed, no touch**: the owner clicks "Use the desktop app", sees a code and then "Done". The only defence is the owner noticing that the desktop app never asked (the page's "Only continue if the Password Vault window asked you" line, which by then has already been bypassed: there is nothing to "continue"). The spec doesn't state this residual; §13 says a shadowed host "can't pass as the daemon", which holds only once a genuine pairing is pinned. | Shadowed host on a first pairing (or after D65C-2/D65B-2): the extension pins the host's key and treats it as the desktop app until the shadowing ends (then `not_recognised`). Marginal over plain relaying (the host already reads what it relays), but it works with the real daemon locked or not running, and the owner believes the browser is paired. | `native-session.test.ts` "D65C-3": welcome with the unrelated vector key, `pair_pending`, `paired` signed by that key → `done` resolves with the fake key, no alert. | Document it in §8.5 / TM-R42 as residual. To close it, confirm in the other direction too: after the touch the daemon's prompt shows a second short code from the same transcript hash (e.g. characters 7-12) that the owner types into the setup page, and the extension pins only if it matches; a host that never raised a prompt can't produce it (short of drawing a fake window, X9). |
| D65C-4 | info | `crates/pvault-daemon/src/nm/crypto.rs:342-373` (`mod vectors`) | The Rust side checks the vectors against **copied constants**, not against `extension/test/unit/fixtures/nm-vectors.json`. Today every constant matches the fixture (checked: 26/26 values present byte for byte), but a regenerated fixture would leave the Rust test green and stale. | Drift between the two implementations goes unnoticed. | Script comparison during this review (all present). | Read the fixture from the repo in the Rust test (`include_str!("../../../../extension/test/unit/fixtures/nm-vectors.json")`, public fields only). |

## Concerns for the owner (decisions or spec choices that look risky; not findings)

- **C1. The attacker the ceremony is built against already has easier ways in.** A shadowed native
  host is same-uid code (X9). Such code can append its own key to `paired-browsers.json` (0600, same
  uid), read `nm-daemon.key`, use key E from the browser profile, and on a session without Hyprland
  `enforce_permissions` type the code into the daemon's prompt itself (it knows the daemon's code: it
  chose `ext_nonce`), leaving only the touch, which the owner gives because they are pairing at that
  moment. TM-R42/X9 record all of this; the commitment scheme is sound but buys little until the
  manifest is root-owned *and* the pairing store and daemon key are out of same-uid write/read reach,
  which isn't on the plan. Worth keeping in mind before spending more on this protocol.
- **C2. "Deny a pairing prompt you didn't start" doesn't help against the relay.** The relay reveals to
  the daemon only when its code matches the one the extension shows, i.e. during a pairing the owner
  did start, so the prompt it causes is indistinguishable from the expected one (label is
  host-chosen and not in the code or the signature).
- **C3. The limit lives in memory.** A daemon restart clears it. Same-uid code can restart the daemon,
  but that locks the vault and `pair_begin` needs it unlocked, so a reset costs an owner unlock; fine as
  is, but don't add any "stay unlocked across restart" path without persisting the limit.
- **C4. Sustained rate, not just per window.** A relay that never trips the cool-down gets 3 tries a
  minute indefinitely; what bounds it is that each try needs a code the owner is currently looking at.
  The per-pairing figure (≤ 12, ≤ 16 with D65C-1) is the meaningful one, multiplied by each "Start
  again" the owner clicks. The page could stop offering an immediate "Start again" after an attempt the
  daemon never prompted for.

## What I checked and found sound

- **Commit-then-reveal vs a full relay.** The relay must send `pair_begin{E', commit}` to the daemon
  before it learns `daemon_nonce`, and must send `pairing_id`/`daemon_nonce` to the extension before it
  learns `ext_nonce`; the extension's code also covers the key from the host's `welcome`, the daemon's
  covers its own key and the key in `pair_begin`. For both codes to agree with any key substituted,
  two independent uniformly random 30-bit values must collide: 2^-30 per daemon-side attempt (32^-6
  exactly; the first 30 bits of SHA-256, Crockford, no bias). Forwarding the extension's own commitment
  to the daemon doesn't help (the keys still differ in the two hashes). The relay can compute the
  daemon's code before revealing (it knows its own nonce) and abandon silently, which is what the limit
  counts; it gets one `K_E` per owner click (no automatic retry in `PairingAttempt`/`pairing.ts`).
- **Commitment.** 32-byte nonce from `crypto.getRandomValues`, SHA-256 with its own label: hiding and
  binding. Compared without early exit (`commit_opens`), not that timing matters here. Only the
  connection that began the pairing can reveal, and only once (`reveal.take()`); a bad reveal ends the
  attempt (`bad_reveal`) and counts.
- **Unambiguous inputs.** Every hashed/signed string is `label ‖ 0x00 ‖ fixed-length fields`; labels
  contain no NUL, so `nm-pair` / `nm-pair-commit` / `nm-paired` / `nm-auth/{daemon,ext}` are
  prefix-free. Rust takes arrays or a validated 65-byte key; TS `labelled()` throws on a wrong length;
  base64url decoding is canonical-only on the extension (`fixedBytes`) and exact-length on the daemon
  (`b64_exact`). Key `D` signs only `nm-paired` and `nm-auth/daemon` strings; key `E` signs only
  `nm-auth/ext`, and only after the daemon signature over the same nonces verified with the pinned key.
- **`paired`.** Signed over ext key, daemon key, pairing id and both nonces; the extension checks the
  pairing id and the signature with the `welcome` key before resolving; nothing is pinned until
  `accept` (and a changed key is held for the owner's choice). A missing or wrong signature alerts
  `pair_unverified`. Old `paired`/`auth` transcripts can't be replayed: `ext_nonce` and the pending key
  are fresh per attempt, `ext_nonce` fresh per connection, `daemon_nonce` fresh per connection and
  consumed by the first `auth_finish`; a bad signature burns the connection.
- **Code display.** The code is computed and shown only after `pair_reveal` is posted (`revealed`
  flag), only on the setup tab (`pair.begin` is in `SENDER_ALLOWED.setup` only), never logged, never
  shown by the daemon (`PromptKind::PairBrowser` has no code field; a wrong code doesn't reveal it).
  Three typed attempts per pairing, normalised, compared without early exit.
- **Limit coverage.** Every way an attempt ends without `paired` passes through `Attempt::drop`
  (outcome `None` on abort/panic = `abandoned`), including locks, timeouts, denials and bad reveals;
  one `Arc<Mutex<PairLimit>>` per daemon, all connections; one attempt at a time daemon-wide (`busy`),
  and the check and the `pending` insertion happen under the `pending` lock, so parallel `pair_begin`s
  can't both pass (apart from D65C-1). Boot clock (`CLOCK_BOOTTIME`), so suspend or wall-clock changes
  don't shorten it; refusals don't extend the cool-down. Logs carry reason, label and 4 bytes of the
  pairing id only (the existing `d65_pairing_limit` test checks no code/nonce/commit appears).
- **Byte identity.** Rust and TS produce the fixture's commit input, commitment, code input, digest,
  full Crockford string, code, `paired` message and both auth messages; signatures cross-verify (P1363,
  high-S accepted on the Rust side). Both suites pass.
- **Documented residuals confirmed as described:** post-handshake requests aren't bound to the
  authentication (a relay can add its own requests and read values, X9/§15); same-uid can keep pairing
  in cool-down (DoS); pairing needs the vault unlocked and one owner code + touch.

## Resolution: D65C-1..D65C-4 (lead-approved; D65C-3 by pairing v2.2) (d65-fix-c, 2026-11-17)

Proofs inverted in place (same names): `crates/pvault-daemon/tests/nm_paired.rs` `d65c_1_limit_abort_race`
(now asserts 0 of 200 races let a 4th attempt through; with the old `disconnected` it fails, 9/200 in a
check run) and `extension/test/unit/native-session.test.ts` `describe("D65C review")` (2). New:
`d65_pairing_v22_code2` and `d65_pairing_v22_confirm_timeout` (real daemon), the host relaying
`pair_confirm` in the main D65 test, v2.2 cases in `native-session.test.ts` / `nm-protocol.test.ts` /
`d65b-fixes.test.ts` / `d65-review-b.test.ts` (its v2.1 "residual" test now shows the residual closed),
`prompt_ui::tests::pairing_show_code_only_cancels`, and e2e (a wrong code 2; `pairing_removed` →
not recognised → Forget). Gates: see the end of this section.

| Id | Status | What changed |
|---|---|---|
| D65C-1 | **Fixed** | `nm/mod.rs` `disconnected` aborts the pairing task but leaves its `PendingPair` in place; the busy check in `pair_begin` (`!task.is_finished()`) then covers the gap until the aborted future, and with it the `Attempt` that records the failure, is gone, and the next `pair_begin` replaces the finished entry. `pair_wait` / `pair_confirm` / `pair_abort` drop the entry only once its task is finished. The TM-R42 figures (≤ 12 tries per pairing the owner starts, ≤ 18 per cool-down window) hold again. |
| D65C-2 | **Fixed** | `native-session.ts`: `pairing_removed` after authentication is handled like `not_paired` (D65B-2): the connection is dropped, the link is `not_recognised`, the extension locks, no automatic retry, key `E` and the pinned daemon key stay; the popup asks "Pair again?" / "Forget this pairing", and only the owner's Forget (`unpair`) forgets. `onPairingRemoved` is gone from the session and `PairedMode` deps. The pinned key therefore survives for the D65B-2 key-change warning on a re-pairing. |
| D65C-3 | **Fixed by pairing v2.2** (BRIEF-D65 "Pairing v2.2") | Daemon: after the code and the touch it signs `paired` as before but stores nothing (provisional), answers the pending `pair_begin`, and switches its prompt to the new additive stage `PairStage::ShowCode` (`PromptKind::PairBrowser` gets `code: Option<String>`, `#[serde(default)]`) showing code 2 = first 6 Crockford base32 characters of `SHA-256("pvault/v1/nm-pair-d2e" ‖ 0x00 ‖ ext_key ‖ daemon_key ‖ pairing_id ‖ daemon_nonce ‖ ext_nonce)` (`crypto::pairing_code2`). `pair_confirm {pairing_id}` (this connection, after `paired`) stores the pairing, answers `ok` and closes the prompt; `pair_abort` (or the owner's Cancel on the prompt, or 2 minutes after `paired`) discards it, closes the prompt and counts toward the limit (logged `refused: cancelled_in_browser` / `denied` / `timeout`); `pair_confirm` before `paired` → `bad_request`, from another connection → `unknown_pairing`, after the pairing ended → `pair_refused` with the reason. `prompt_ui::touch_only` includes `ShowCode` (Cancel only). Desktop and overlay render it minimally: "Type this code in your browser: XXXXXX", Cancel. Extension: `PairingAttempt.verified` resolves on the verified `paired`; `confirm(typed)` compares with `pairingCode2` (normalised as the daemon does, constant time); a match sends `pair_confirm` and `done` resolves only on its `ok`; a mismatch (one try), Cancel or our own 3-minute timer sends `pair_abort` (`pair_code_mismatch` / `pair_cancelled` / `pair_refused_timeout`) and pins nothing. Page: `pair.wait` now answers `{confirm: true}`, a code-2 form says "Type the code shown in the Password Vault window. If no window appeared, stop: something else is answering.", `pair.confirm {code}` (setup page only) pins (or `daemon_key_changed`). Fake daemon speaks v2.2. Vectors: `pairing_v22` (code-2 input, digest, full Crockford string, code) and the `pair_confirm` / `pair_abort` messages added to `extension/test/unit/fixtures/nm-vectors.json` = `p4-cache/d65-nm-vectors-v21.json` (existing values unchanged; `scripts/gen-nm-vectors.mjs` extended). **Residual:** same-uid code drawing a fake Password Vault window with its own code 2 (X9); crypto §8.5, TM-R42 note. |
| D65C-4 | **Fixed** | `nm/crypto.rs` tests read `extension/test/unit/fixtures/nm-vectors.json` (path from `CARGO_MANIFEST_DIR`) instead of copied constants: `extension_vectors` (v2 code, auth messages and signatures) and `extension_vectors_v21_v22` (commitment, v2.1 code, `paired` message and signatures, code 2, the confirm/abort messages). |

Docs: crypto §8.5 (v2.2, both directions confirmed, what remains), threat-model §13 TM-R42 row, §15
TM-R42 as-built row, a new TM-R42 implementation note for review C, the implementation-feedback row
(`pairing_removed`); `docs/linux-fill.md` Protocol 2 (`pair_confirm`, `pair_abort`, the stage);
`pvault-nm-host` crate docs; `pvault_native::ipc` docs; extension README; internal development note (owner
steps: two codes). Concerns C1-C4 unchanged (not findings).

Gates: `cargo fmt --all --check`; `cargo clippy --workspace --all-targets --locked -- -D warnings`;
`cargo test -p pvault-daemon -p pvault-native -p pvault-nm-host -p pvault-desktop -p pvault-picker
--locked` (530 passed, 0 failed; `nm_paired` 11/11); `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` of
those five crates; `cargo deny --locked check`; Windows (`x86_64-pc-windows-gnullvm`) clippy `-D warnings`
of pvault-core/native/ffi/desktop/winsvc and `pvault-daemon --lib`; extension lint, 273 unit tests, full
e2e 68/68.
