# D65 review D: pairing v2.2 (code 2) re-check

Reviewer D, 2026-11-17, worktree at `b2fc1a0` (detached). Scope: pairing v2.2 between the browser
extension and the Linux daemon over native messaging, and the fixes around it (D65C-1 limit race,
D65C-2 `pairing_removed`, D65C-3 code 2, D65C-4 shared vectors). Read: crypto §8.5, threat-model
TM-R42, `docs/linux-fill.md` "Protocol 2"; `crates/pvault-daemon/src/nm/{mod,crypto,limit}.rs`,
`crates/pvault-native/src/ipc/{proto,prompt_ui,server,text}.rs`, `crates/pvault-daemon/src/daemon.rs`
(prompt routing), `crates/pvault-desktop/src/prompt.rs`, `crates/pvault-picker/src/overlay/view.rs`,
`extension/src/shared/nm-protocol.ts`, `extension/src/background/{native-session,paired-mode,index,senders,ext-key}.ts`,
`extension/src/pages/pairing.ts`, `extension/test/unit/fixtures/nm-vectors.json`. Not read: commit
messages, BRIEF/hand-off notes, earlier reviews' Resolution sections.

Proof tests (each **passes** when the weakness is real; synthetic keys only):

- `crates/pvault-daemon/tests/nm_paired.rs` `d65d_1_label_carries_fake_code2` (appended):
  `cargo test -p pvault-daemon --test nm_paired d65d_1 -- --nocapture`.
- `extension/test/unit/native-session.test.ts` "D65D-1 (proof): …" (appended): `npm run test:unit`.

Existing suites at this commit: `nm_paired` 11/11, `nm::` lib tests 13/13 (incl.
`extension_vectors_v21_v22`), extension unit 276/276 — all pass.

## Findings

| Id | Sev | Where | What | Attack | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| D65D-1 | **medium** | `crates/pvault-daemon/src/nm/mod.rs:739-751` (`pair_begin`: the label is any ≤64-char text, cleaned only of control/bidi/format chars); `crates/pvault-picker/src/overlay/view.rs:~588` and `crates/pvault-desktop/src/prompt.rs:848` (EnterCode shows it as "Browser: …"); `extension/src/pages/pairing.ts:122-126` ("Type the code shown in the Password Vault window") | Code 2 is meant to prove the owner sees **the real daemon's** window. But a host can make the real daemon's window display any 6 characters it likes, before any code 1 or touch: the `label` of its own `pair_begin`. A shadowing host with its own key `D'` knows every input of the code 2 the extension expects as soon as the extension reveals its nonce (it chose `D'`, `pairing_id` and `daemon_nonce`), so it can put exactly that code into a genuine Password Vault window. | Shadowing host (X9-adjacent, same as D65C-3's attacker, but **no fake window needed**): welcome `D'` → extension reveals → host computes `code2(E, D', …)`, sends its own signed `paired` → opens a pairing on the real (unlocked) daemon with label `Code for your browser: 554SGJ` and reveals. The real window appears ("A browser asks to pair / Browser: Code for your browser: 554SGJ"); the extension page asks for "the code shown in the Password Vault window". If the owner types it, the extension pins `D'` and promotes E. One daemon attempt suffices (it costs one count toward the limit when it times out), so the pairing limit doesn't help. This is exactly the D65C-3 hole, narrowed from "draw a convincing fake window" to "get the owner to read the wrong line of the real window". | Daemon: `d65d_1_label_carries_fake_code2`: a host's `pair_begin` with that label + reveal → the owner UI's EnterCode prompt carries the computed code 2 verbatim (printed: `label = "Code for your browser: 554SGJ"; extension expects code 2 = 554SGJ`). Extension: "D65D-1 (proof)": fake host computes code 2 after the reveal, owner types it → `done` resolves with `daemonKey = D'`. | Don't let an unauthenticated peer put free text in the daemon's window. Options, strongest first: (a) accept only labels the extension itself produces (`pairingLabel()`: `^(Chrome\|Edge) on (Linux\|Windows\|macOS\|ChromeOS\|this computer)$`) and refuse anything else (`bad_request`); (b) don't show the label at the EnterCode stage at all (show it only after code 1 matched), and never show a code-shaped run (6+ Crockford chars) from it; (c) on the extension page say *where* code 2 is ("after you touched your key, the window says 'Type this code in your browser'") and in the daemon show code 2 only in a distinct, titled field. (a) or (b) is needed; (c) alone is wording. Add a test that a code-shaped label is refused/never displayed. |
| D65D-2 | low | `extension/src/background/native-session.ts:493-498, 501-510, 597` (extension decision timer 3 min re-armed after `paired`; on expiry `finish` sends `pair_abort` even after `pair_confirm` went out); `paired-mode.ts:170-182, 197-201` (`held` lives only in worker memory) ; `ext-key.ts:93-96` (pending slots are only swept by `forget`) | Two edges where the daemon has **stored** a pairing the extension never pins: (1) `pair_confirm` is in flight when the extension's timer fires or the attempt is cancelled (a second setup tab's `pair.begin` calls `cancel()`): the daemon processes the confirm first and stores, the abort that follows is a no-op (`Done(Ok)` → `ok`); the extension discards E. (2) A confirmed pairing held behind the D65B-2 "key changed" screen when the tab is closed or the worker restarts: `held` is lost, the daemon keeps the pairing, and E's private key stays in IndexedDB as `pending:<slot>` until an eventual unpair. Also a narrow microtask race in `PairedMode.confirm` (`this.attempt !== at` after `done` resolved) leaves the slot without discard. | No privilege gain: the orphan daemon entry is visible in Paired browsers, and the leftover E is as reachable as the active one (X9). Clutter and a stored credential the owner didn't intend. | Code reading. | On (1)/(2) the extension can't undo a stored pairing (no message for it); either accept and document ("an orphan entry may appear; remove it in Settings"), or give `pair_abort` after `ok` a meaning only for the same connection within a short grace. Sweep `pending:*` slots that aren't the current attempt's at worker start. Stop the decision timer once `pair_confirm` is posted (wait for the daemon's answer instead). |
| D65D-3 | info | `extension/src/shared/nm-protocol.ts:171-179` vs `crates/pvault-daemon/src/nm/crypto.rs:167-177` | Normalisation differs outside ASCII: JS `/\s/` + `toUpperCase()` (e.g. `ß`→`SS`, `ı`/`ſ`→`I`/`S`, `﻿` dropped) vs Rust `is_whitespace` + `to_ascii_uppercase`. Each side compares only its own code, so this never makes a wrong code match anything other than an owner-typed look-alike; the comment "as the daemon reads one" is just not exact. | None found. | Code reading. | Restrict both to ASCII (`[A-Za-z0-9 -]`, reject anything else) so the two match by construction. |

## What I checked and found sound

- **Fake host without the real daemon (other than D65D-1).** The extension pins only on the `ok` to
  `pair_confirm` (`native-session.ts` `response`/`CONFIRM_ID` handler requires `provisional.answered`,
  which `confirm()` sets only on a code-2 match; a mismatch `finish`es synchronously, so a forged
  `ok` arriving later is dropped by the `this.port !== port` guard). `PairedMode.accept` /
  `adoptPairing` run only after `confirm` resolves; the D65B-2 key-changed path pins nothing until
  `pair.accept`. `paired` is verified with the `welcome` key before code 2 is even computed.
- **Code 2 never leaves the daemon on the wire or in logs.** It exists only in
  `PairFlow::confirmation` (`Zeroizing`) and `PromptKind::PairBrowser{stage: ShowCode, code}`, routed
  with audience `Desktop` → `approver()` = overlay connection or the owner's desktop connection
  (`daemon.rs:820-833`, `server.rs:delivers_to`), never an NM connection. No `tracing` call formats a
  `PromptKind` for pairing (`?kind` appears only in `backend/mod.rs:1055`, quick-unlock). `pair_confirm`
  carries only `pairing_id`. The extension never returns code 2 to a page (`pair.wait` →
  `{confirm:true}`), and page requests are limited to the extension's own pages (`senders.ts`).
- **Domain separation / fixed lengths / constant time.** Labels `nm-pair`, `nm-pair-commit`,
  `nm-paired`, `nm-pair-d2e`, `nm-auth/{daemon,ext}` each followed by `0x00`, so no label is a prefix
  of another's encoding; field order and lengths identical to code 1. TS `labelled()` enforces each
  length; Rust inputs are typed arrays plus `ext_key` checked by `parse_public_key` (65 B, `0x04`).
  `code_eq`/`codeEq` compare lengths then fold XOR with no early exit.
- **Rust ↔ TS ↔ fixture.** `extension_vectors_v21_v22` and the TS "v2.2 code 2" test both read
  `nm-vectors.json` (`code2 = VGQH3F`, input/digest/full base32) and pass.
- **Relay getting its own key stored.** Still needs a code-1 match on the daemon (2^-30 per attempt);
  code 2 adds nothing for the relay on the daemon side (it can compute and confirm it itself), as the
  spec says. `pair_confirm`/`pair_abort` are bound to the pending entry's `conn_id`; the confirm
  oneshot is taken once ("already answered"); confirm before `paired` is `bad_request` without side
  effects; confirm after the owner's Cancel / timeout / lock gets `pair_refused`. Any answer to the
  ShowCode prompt (including a forged "approve" from a UI) ends the pairing as `denied`. The store
  write has no `.await` after the `select!`, so the 2-minute `timeout` can't cut it in half.
  Owner Cancel and `pair_confirm` arriving together are resolved by `select!` at random — acceptable,
  the owner typed code 2 in that case.
- **Limit (D65C-1).** Every exit of `PairFlow` without `Ok` drops `Attempt` with a reason, including
  abort and panic (`None` → `abandoned`), and `Attempt` is dropped before the task is marked finished
  (tokio drops the future before `complete()`), so `pair_begin`'s `!task.is_finished()` busy check
  under the `pending` lock covers the gap; the limit check runs under the same lock. Aborts after
  `paired`, wrong code 2, Cancel and the post-`paired` timeout all count. `d65c_1_limit_abort_race`
  (200 trials) passes.
- **`pairing_removed` (D65C-2).** Acted on only in phase `ready`; it stops the session as
  `not_recognised` and deletes nothing (no key, no pinned daemon key); only the owner's unpair forgets.
  A host can still use it to stop the link (DoS, inherent).
- **Pending key E discarded on abort paths.** Every `finish(Error)` rejects `done`, whose `.catch`
  discards the attempt's own slot (also a key still being generated, `over` flag); key-changed cancel
  calls `dropHeld`. Exceptions are the D65D-2 edges.
- **Nothing page-observable.** Pairing UI is the setup tab only; no content-script surface; codes are
  rendered with `textContent` via `el()`.

## Resolution: D65D-1..D65D-3 (d65-fix-d, 2026-11-17)

Proof tests turned into regression tests in place: `crates/pvault-daemon/tests/nm_paired.rs`
`d65d_1_label_carries_fake_code2` (same name) and `extension/test/unit/native-session.test.ts` "D65D-1
(proof)" (now in `describe("D65D review")`), plus new D65D-2 tests in `native-session.test.ts` and
`d65b-fixes.test.ts`. No protocol codes or message flow changed. `nm_paired` 12/12, extension unit
282/282; e2e 68/69 (the one failure, passkeys "a get without the MP is impossible", fails the same way
with this change's `src/` reverted: it predates it, likely the prebuilt WASM used for the run).

| Id | Status | What changed |
|---|---|---|
| D65D-1 | **Fixed** | The label is exactly `<browser> on <system>`, browser ∈ {Edge, Chrome, Chromium, Brave}, system ∈ {Linux, Windows, macOS, ChromeOS}: `pvault_native::ipc::text::pair_label` (+ `PAIR_LABEL_BROWSERS`/`_SYSTEMS`) and the extension's `PAIR_LABEL_*` / `isPairLabel` in `shared/nm-protocol.ts`, both tested against the vector file's new `pair_labels` (16 valid, 13 invalid, incl. a code-carrying one, case, spaces, RLO, full-width). `pair_begin` (after the `locked`/`ext_key`/`commit`/busy/cool-down checks) answers any other label, or none, `bad_request`, starts no pairing, logs `nm: pairing refused: bad_request (the label is not one the extension makes; <n> failed in the last minute)` without the text, and records a failure in the pairing limit (read as "counted like a pairing that ended without `paired`"). The overlay and desktop prompts show the label only if `pair_label` accepts it ("Unknown browser" otherwise). The extension computes it with `pairingLabelFor(ua, userAgentData brands, navigator.brave)` (no more "this computer"; an unknown system says Linux; Playwright's Chromium is now "Chromium on Linux") and `PairedMode.begin` refuses any other (`bad_request`, nothing sent); the e2e fake daemon refuses it too. Regression: the code-carrying label, an RLO label and a missing label are `bad_request`, raise no prompt and the 4th `pair_begin` meets the cool-down; after it a set label pairs and is what the prompt shows; the fake code is never logged. |
| D65D-2 | **Fixed** (residual documented) | `PairingAttempt` is *confirming* once `pair_confirm` is posted: the decision timer is replaced by a 30 s safety timer (`CONFIRM_ANSWER_MS`) and no path sends `pair_abort` any more; `cancel()` then only marks the attempt, and the daemon's `ok` ends it unpinned (`pair_cancelled`). `PairedMode.begin` waits for a confirming attempt's answer before it starts the next one (also avoids `busy`); the microtask race in `PairedMode.confirm` discards the replaced attempt's slot. `ext-key.ts` `discardPendingExcept(keep)` deletes pending slots inside one IndexedDB transaction (the keep list read in it); `PairedMode.load` (worker start) sweeps all, and an attempt ending unpinned or a dropped held pairing sweeps all but the open and held slots. **Residual:** a pairing the daemon stored but the extension never pinned (cancel while confirming; a confirmed pairing left on the "key changed" screen when the tab/worker went away) stays in Settings → Paired browsers until the owner removes it (crypto §8.5 step 5, TM-R42 note, linux-fill, extension README). |
| D65D-3 | **Fixed** | `normalise_code` (Rust, now `Option<String>`) and `normaliseCode` (TS, `string \| null`): ASCII only, `' '`/`-` dropped, upper case, `O`→`0`, `I`/`L`→`1`, any other character → no match. Both tested against the vector file's new `code_normalise` (17 cases incl. tab, newline, NBSP, BOM, `ß`, `ı`, `ſ`, full-width `Ａ`, em dash, `_`). |

Docs: crypto §8.5 (label rule in step 1, confirming state + orphan pairing in step 5, normalisation,
vectors), threat-model TM-R42 implementation note "review D65D" (+ X9 row and the as-built row's
normalisation), `docs/linux-fill.md` Protocol 2 (`pair_begin` label/errors, v2.2 bullet, prompt label),
`extension/README.md` (label set, normalisation, confirming wait, orphan entry, pending sweep).
`scripts/gen-nm-vectors.mjs` emits `pair_labels` and `code_normalise`; the fixture got only those two
sections added (other values unchanged).
