# D65/D66 review A: extension pairing, paired thin client, passkey UV

Reviewer A, 2026-11-17, worktree at `8e2838d` (detached). Scope (Rust side): `crates/pvault-daemon/src/nm/`
(`mod.rs`, `crypto.rs`, `store.rs`, `items.rs`), `src/nm_hook.rs`, the D65 branches of `src/daemon.rs`
(dispatch, prompt routing, `connection_stop`), `src/backend/passkeys.rs`, `src/backend/verify_user.rs`,
`open_quick` / `verify_quick_unlock` in `src/backend/mod.rs`, `allowed_frame_origins` in
`src/backend/items.rs`; `crates/pvault-nm-host/src/` (bridge, framing); `crates/pvault-native/src/ipc/`
(`server.rs` `connection_stop`/`delivers_to`, `prompt_ui.rs`, the D65 parts of `proto.rs`);
`crates/pvault-core/src/matcher/view.rs`, `client/device.rs` (`sign_async`); the `PairBrowser` /
`VerifyUser` rendering in `pvault-picker/src/overlay/view.rs`, `pvault-desktop/src/prompt.rs`,
`pvault-cli/src/prompts.rs`. I read the code, not the hand-off notes or commit messages. Checked against
threat-model TM-R42 (as amended), TM-R40, TM-R47, TM-R26, the X9 and D65/D66 rows of §15, D24, D46,
D60/D64, D61, D63/D64 records, crypto §8.3 and §8.5, url-matching §7.1/§8, PLAN D65/D66.

Proof tests (each **passes** when the weakness is real; synthetic data only):

- `crates/pvault-daemon/tests/d65a_review.rs` (new): `cargo test -p pvault-daemon --test d65a_review`
  (2 tests; the full-length grind is `--ignored`, run it with `--release`).
- `crates/pvault-daemon/tests/nm_paired.rs`: new test `d65a_2_removal_does_not_cancel_a_request_in_flight`
  (`cargo test -p pvault-daemon --test nm_paired d65a_2`). The harness's `OwnerUi` got one field,
  `hold_reauth` (off by default; the existing tests are unchanged and still pass).

## Findings

| Id | Sev | Where | What | Attack | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| D65A-1 | low | `nm/crypto.rs:93` (`pairing_code`), `nm/mod.rs:573` (`pair_begin`); protocol in crypto §8.5 | The 6-character code is a 30-bit short authentication string **without a commitment**. Every input of the daemon's code (`ext_key`, `daemon_key`, `pairing_id`, `daemon_nonce`) is public to whoever relays, and on the extension's side the relay picks `daemon_key`, `pairing_id` and `daemon_nonce` *after* it has seen the extension's key. So it can grind its own nonce until the code the extension shows equals the code the daemon expects. crypto §8.5 claims the opposite ("a relay that swapped either key would give a different code"), and TM-R42's §13 row says a shadowed host "can't pass as the daemon". | A shadowed native host (per-user manifest, X9) waits for the owner to pair the real extension. It sends `pair_begin{E'}` to the daemon, reads `pairing_id`/`daemon_nonce` from `pair_pending`, and answers the extension's `hello` with its own `D'`, then grinds `n'` (2^30 SHA-256 expected) before it forwards `pair_pending{pid', n'}`. The owner sees the same code in both places, types it and touches the key. The daemon pins `E'` and the extension pins `D'`, so the relay owns both ends from then on, and "Paired browsers" shows the relay's fingerprint as the browser's. Same X9 class as editing `paired-browsers.json` (accepted), so low today. It stops being covered by X9 once the manifest is system-wide (TM-R42's open item) and pairings move out of reach of same-uid writes. | `d65a_review.rs::d65a_1_relay_grinds_the_pairing_code_4_chars`: real `pairing_code`, relay keys both ways, 4 of 6 characters matched in seconds (debug build, 4 threads; ~1.3 M hashes in one run). `…_full` (`cargo test --release … -- --ignored`): **all 6 characters matched after ~7.8·10⁸ hashes in 35.6 s on 6 threads** (release build, this box), well inside the 2-minute pairing window. | Add a commitment (the usual SAS shape): the extension sends `H(ext_nonce)` with `pair_begin`, the daemon answers with `daemon_nonce`, then the extension reveals `ext_nonce`, and `code = H(label ‖ E ‖ D ‖ pid ‖ daemon_nonce ‖ ext_nonce)`. Neither side can then pick its random value after seeing the other's. Or make the daemon commit first (`H(daemon_nonce)` in `pair_pending`, revealed after the extension's nonce). Correct crypto §8.5 and the §13 TM-R42 row either way. |
| D65A-2 | low | `pvault-native/src/ipc/server.rs:384-394` (in-flight handlers keep running after the loop ends; the writer drains their replies), `nm/mod.rs:478` (`end_sessions_of`: burns the state, sends the event, stops the read loop), `nm/mod.rs:828` (`paired()` is checked once, at dispatch) | "A removal ends live sessions at once" (TM-R42) holds only for requests that arrive *after* the removal. A paired request already running isn't cancelled: its prompt stays open after the pairing is removed and after the daemon "closes" the connection, and when it is answered the value is written to that connection. The same holds for a passkey `VerifyUser` prompt and a D24 `update_password`. The stop also only ends the read loop, so the socket stays open until the last in-flight reply has gone out. | A stolen pairing key asks `fill_values` for a D24 login, and the MP prompt appears. The owner, suspicious, removes the browser in Settings. The prompt is still on screen ("Reauthenticate Bank"), and if the owner types the MP, the password goes to the removed connection. Needs the owner to answer a prompt after the removal, hence low, but the UI gives them no reason to think the prompt is dead. | `nm_paired.rs::d65a_2_removal_does_not_cancel_a_request_in_flight`: fill of a sensitive login waiting on the D24 prompt → `RemovePairedBrowser` → `PairingRemoved` received, list empty, 1 s past the grace → the owner answers → the peer gets `{"password": …}`. | Keep the in-flight tasks of a NM connection in its `Conn` (an abort handle or a `CancellationToken`) and cancel them in `end_sessions_of` and `burn` (dropping the future closes its prompts through `PromptHandle`). Also re-check `paired()` right before a value is serialised (after the last await). In `server.rs`, a `connection_stop` should abort the connection's handler tasks rather than wait for them. |
| D65A-3 | info | `nm/mod.rs:320` (`Paired::refused`) | Refusal log lines carry the whole stated URL (`text::clean` drops control/bidi characters only): path, query and fragment, so password-reset links, OAuth `code`/`state`, magic-link tokens and session ids land in the journal (`journalctl --user`, kept by journald, readable by the uid and by `systemd-journal`/`adm`). | No attacker needed. A normal browsing session that hits `origin_mismatch`/`no_match` (e.g. TOTP copy on a sibling page) writes bearer tokens to disk in plaintext. | code reading | Log `origin` (or `scheme://host[:port]`) only. |
| D65A-4 | info | `nm/crypto.rs:173-213` (`DaemonKey::load_or_create`) | The key file is created with `create_new` and then written in place (no temporary file + rename). A crash or full disk between `open` and `sync_all` leaves an empty or truncated file, and from then on every load fails ("not a P-256 PKCS#8 key"): `hello` answers `internal` until someone deletes the file by hand, and nothing says so outside the log. Fails closed. | Robustness only. | `d65a_review.rs::d65a_4_truncated_daemon_key_file_is_permanent` | Write to a 0600 temporary file, fsync, `link`/`rename` without overwriting (`renameat2(RENAME_NOREPLACE)` or `link` + unlink), fsync the directory. Optionally check the mode of an existing file (refuse or warn if group/world readable). |
| D65A-5 | info | `nm/items.rs:247` (`Use::SiblingFill if m.allow_sibling`) | `fill_values` serves a **sibling** (another subdomain, url-matching §8) when the extension sends `allow_sibling: true`, i.e. an item that does *not* match the stated URL by its own rules. That is the WASM behaviour after the popup's confirm sheet, but TM-R42 as amended says values only for an item that matches "exact host per the item's rules". The as-built row (§15) doesn't mention siblings either. Defence in depth only (the URL is claimed anyway). | — | code reading | Either document siblings in TM-R42 / the as-built row, or log sibling fills distinctly (`served fill-sibling`) so they stand out in the audit trail. |
| D65A-6 | info | `docs/spec/threat-model.md` §15, rows `TM-R42 (as amended by D65)` and `X9 (residual…)` | Stale against the code: the as-built row says `allow_frame_origin` and the passkey requests answer `not_implemented` and that the `PairBrowser` prompt has no rendering. The X9 row says a stolen key gets no passkeys ("not served in paired mode yet"). Both are built now. With a stolen key, an attacker gets an assertion **for any RP with an attacker-chosen challenge** once the owner answers one `VerifyUser` prompt (PIN), and can add `allowed_frame_origins` to any matching login, sensitive ones included, with no MP. | — | code reading | Update both rows. In the X9 row, add the passkey residual (one PIN prompt per assertion, purpose shows the RP ID only) and the frame-allowance write. |

## Concerns for the owner (decisions or spec choices that look risky; not findings)

- **C1. How cheap D65A-1 is.** Measured: the full 30-bit code in 35.6 s on 6 CPU threads with the
  daemon's own `pairing_code` (string building included), so seconds with a tighter loop or a GPU. The
  owner would not notice the extension taking a few extra seconds to show its code. Whether to fix it now depends
  on whether you want TM-R42 to mean something beyond X9 once the manifest is system-wide.
- **C2. The `VerifyUser` and D24 prompts don't say who asks.** They show the RP ID (passkeys) or the
  item title (D24), not the paired browser's label or that the request came over native messaging.
  With a stolen key, a passkey assertion for `bank.example` can be timed to coincide with the owner's
  own sign-in elsewhere. Showing "Browser: <label>" in `VerifyUser` and the D24 prompt when the
  requester is a paired connection would make a mismatch visible.
- **C3. A paired peer can write.** `save_login`, `update_password` (non-sensitive) and
  `allow_frame_origin` (sensitive too) need no prompt. That's documented for the first two. Frame
  allowances are a persistent weakening of D49 for the *real* extension, done without the MP on D24
  items. Consider gating `allow_frame_origin` on sensitive items like `update_password`.
- **C4. The daemon's `auth_begin` is a signing oracle** under `pvault/v1/nm-auth/daemon` for any
  same-uid connection that knows a pairing id (`ext_nonce` chosen by the caller). That is what lets a
  shadowed host relay the daemon's authentication (already X9). The labels are domain-separated and the
  key signs nothing else, so it doesn't reach further. Keep the daemon key single-purpose.

## What I checked and found sound

- **Who may send what.** `NmMessage` only from a `NativeMessaging` connection, and the list/remove
  requests only from the owner (`daemon.rs` before the general dispatch). Passkey IPC requests are
  owner-only, and the paired peer reaches them only through `nm` with `verify_user: true`. NM requests
  are not activity (no idle-lock hold-off), and a NM connection never becomes the owner. The paired
  peer builds its own `Request`s; nothing it sends is forwarded as an arbitrary IPC request.
- **Authentication state machine.** Per connection (`conns`, keyed by `conn_id`, registered right
  after the handshake via `connection_stop`). The challenge is single use (`mem::replace` before
  verifying). A bad signature burns the connection and stops it, and `auth_begin` on an
  authenticated or burned connection is refused. `pair_wait` is bound to the asking connection, and
  `disconnected` aborts its flow and drops kept passkey creates. Paired requests re-read
  `paired-browsers.json` each time, so a record deleted by hand ends the session at its next request.
  A concurrent `auth_begin` can only downgrade the state, never upgrade it.
- **Signatures and encodings.** P-256 public keys are uncompressed 65 bytes, on the curve, `0x04`
  prefix required. Signatures are exactly 64 bytes, with `r`,`s` range-checked by `from_slice`, and
  normalised before `verify`. The labels are distinct for code / daemon / extension, the fields are
  fixed-length so the concatenation is unambiguous, and the vectors match the extension's (Node) ones.
  The daemon nonce is OS-random per `auth_begin`, the pairing id per pairing. The code comparison
  normalises, has no early exit, and allows three tries per pairing.
- **Pairing flow.** Needs the vault unlocked at the start, before the touch and before the write. One
  pairing at a time daemon-wide (`busy`), the D46 touch through `approval_gate`, a 2-minute total
  deadline. The prompts go to the overlay (else the owner's desktop), never to the asking connection
  or a self-declared `Desktop`/`PromptOverlay` (`route` → `approver`, `may_answer` by connection id).
  The label is trimmed, ≤ 64 characters and cleaned of control/bidi/format characters. A
  stage-`Unknown` prompt can only be cancelled (`prompt_ui::touch_only`), and on touch prompts a
  click never approves.
- **Paired requests.** Item access goes only through `handle_unlocked` (`ListItems`, `GetItem`,
  `RevealField`, `Otp`, `CreateItem`, `UpdateItem`, `ListVaults`, `Passkey*`), so the D24 gate
  (`Vault::reveal`/`otp` → `gate` → MP prompt, MP only) and the D63/D64 record hiding (`locate`,
  `list_items`, `refuse_record_lookalike`, `is_record` on passkey candidates and accounts) apply. The
  matcher input is limited to the `ListItems` set. Values only for logins (cards, notes, SSH keys and
  attachments are unreachable). `fill_values`/`copy_value`/`totp` re-run the matcher per item.
  `update_password` asks for the MP on sensitive items. `find_for_save` never compares a sensitive
  password. `kept_draft` keeps URL rules (`url_entries: None` keeps stored modes), tags, the sensitive
  flag and notes. While locked, only `status`/`lock`/`unlock_request` run, and `with_vault` →
  `until_lock` cancels work at a lock. Values are serialised into pre-sized wiped buffers, and logs
  carry the item id and kind only (see D65A-3 for URLs).
- **D66.** `verify_user` goes through `open_quick`: the same `quick_turn` mutex, the wrong-PIN count
  charged and persisted **before** the TPM call, the record dropped at `MAX_WRONG_PINS` or when the
  counter is missing, the D64 setting check, and the TPM lockout refunded (not counted). Only a right
  PIN resets the count, as for an unlock. The KEK is dropped at once, with no reseal, no owner change
  and no unlock. A PIN answer to an MP-only prompt is refused without being checked or counted. Rounds
  are bounded (5 + 3 + 2), the MP has three tries per verification, and a sensitive login always goes
  to `confirm_mp` (`ConfirmMasterPassword`, which takes a `Secret` checked as the MP), so the PIN never
  satisfies D24. The core also refuses a sensitive assertion without `reauth`. The verify prompt is
  answerable only by the overlay/owner, so a paired peer (or any same-uid client) can't brute-force
  the PIN through it. UV is 1 only after a successful verification in the same request, and
  assert and prepare re-check `locate` after the prompt.
- **Passkey creates.** They are kept per `(connection, request_id)` (`REQUEST_CONN`), go when the
  connection closes or the vault locks, and commit doesn't skip the prepare-time verification. The
  RP ID check and the caller come from the core's `Caller::from_frame_chain` / `*Options::parse`.
- **Store and key files.** `paired-browsers.json` is written to a temporary file (`create_new`, 0600),
  fsynced, renamed, then the directory fsynced. Writes are serialised by a mutex, there are at most
  32 entries, and a corrupt file fails closed (no lookups, no pairing). The daemon key is created
  0600 with `create_new` and never overwritten (see D65A-4 for a crash in the middle).
- **Host relay.** The host holds no keys. It parses only `type`/`id`/`protocol`/`pairing_id`, refuses
  `pair_wait` from the extension, and caps input at 64 KiB in and 1 MiB out, with 8 relays in
  flight and 8 garbage messages in a row before it gives up. The buffers are `Zeroizing`, and it logs
  no bodies. A reconnect makes a fresh unauthenticated daemon connection, and liveness polling turns
  a dead daemon into `daemon_unavailable`. `PairingRemoved` reaches only that connection
  (`PromptAudience::Connection`).
- **Windows.** `pvault-nm-host` and `pvault-native` pass `cargo check --target x86_64-pc-windows-gnullvm`.
  The daemon couldn't be checked here (aws-lc-sys needs a mingw clang). By reading: `nm` is
  `cfg(unix)`, `nm_hook` is portable, passkey verification falls back to `confirm_mp` under
  `cfg(not(unix))`, and `verify_user` compiles there with `allow(dead_code)`.
- `sign_async` (core): its default delegates to `sign`, and the flows sign only through it. Low-S
  normalisation is the signer's job and the server refuses high-S (fails closed).

## Resolution: D65A-1..D65A-6, C2, C3 (d65-fix-daemon, 2026-11-17)

Proof tests inverted in place (same names): `crates/pvault-daemon/tests/d65a_review.rs` (2 + the
`--ignored` full grind) and `tests/nm_paired.rs::d65a_2_removal_does_not_cancel_a_request_in_flight`.
New: `nm_paired.rs::d65_pairing_bad_reveal`, `d65_sibling_fill_and_sensitive_frame_allowance`;
`nm/crypto.rs::extension_vectors_v21` (the extension agent's `d65-nm-vectors-v21.json`, byte for
byte); `nm/mod.rs::tests::origin_only`. Every pairing in `nm_paired.rs` (direct and through the real
`pvault-nm-host` bridge) now runs v2.1 and verifies `paired`'s `daemon_sig`.

| Id | Status | What changed |
|---|---|---|
| D65A-1 | **Fixed** (pairing v2.1, lead-approved; residual documented) | Commit then reveal, exactly as the lead's "Pairing v2.1" spec: `pair_begin` needs `commit = SHA-256("pvault/v1/nm-pair-commit" ‖ 0x00 ‖ ext_nonce)`; `pair_pending` raises no prompt; the new `pair_reveal {pairing_id, ext_nonce}` answers `ok` and only then does the flow raise the code prompt; a nonce that doesn't open the commitment answers `pair_refused`/`bad_reveal` and ends the pairing (the pending `pair_begin` gets the same). The code covers `ext_nonce` (`crypto::pairing_code` takes it); `paired` carries `daemon_sig = Sign_D("pvault/v1/nm-paired" ‖ 0x00 ‖ ext_key ‖ daemon_key ‖ pairing_id ‖ daemon_nonce ‖ ext_nonce)`. The host relays `pair_reveal` unchanged (no host change needed; its fake-daemon test now covers it). The regression test grinds `daemon_nonce'` against a guessed ext nonce (the grind still works) and shows the code over the real revealed nonce doesn't match. **Residual** (threat-model §15, TM-R42 implementation note): with no prompt before the reveal, a relay can abandon a daemon-side attempt the moment it sees the daemon's code won't fit and retry unseen, one IPC round trip per 2^-30 chance; closed afterwards by the lead's daemon-wide pairing limit (3 failed pairings a minute, then a 5-minute cool-down, `cooldown`; `nm/limit.rs`, `nm_paired.rs::d65_pairing_limit`). Docs: crypto §8.5, nm-host `lib.rs`, linux-fill.md, threat-model §13/§15. |
| D65A-2 | **Fixed** | Each NM connection has a `cancel` flag, set by `end_sessions_of`, `burn` and `disconnected`. A paired request runs under `select!` against it, so a removal drops the request where it is (its `PromptHandle`s close the prompts, `PromptClosed` is sent) and answers `not_authenticated`. Every value-returning handler calls `Paired::still()` (connection not cancelled and the pairing still in the store) right before `secret_out`/the passkey answer, and `dispatch` checks it once more on every paired reply. The in-flight handlers now end at once, so the socket also closes on time; `pvault-native`'s `server.rs` is unchanged. A cancelled write (`save_login`, `update_password`) stops at its await point like a lock's `until_lock` already does. |
| D65A-3 | **Fixed** | `Paired::refused` logs `origin=<scheme://host[:port]>` (core `normalise(…).origin_string()`, cleaned), never the path, query, fragment or userinfo; a non-web string logs `(not a web URL)`. |
| D65A-4 | **Fixed** | `DaemonKey::load_or_create`: new key written to a 0600 `create_new` temp file, fsynced, `hard_link`ed into place (never overwrites a key that appeared meanwhile; `AlreadyExists` → load that one), temp removed, directory fsynced. A file that isn't a key is logged, renamed `nm-daemon.key.corrupt-<ms>` and replaced; existing pairings then fail authentication (the extension sees a daemon key that isn't the pinned one) and the owner pairs again (documented in crypto §8.5 and linux-fill.md). A key file readable by group/others is logged. |
| D65A-5 | **Reversed by the lead** (no refusal) | Lead's decision: paired `fill_values` allows exactly what the standalone `fillValues` allows (same core matcher, the item's own rules, a sibling only with `allow_sibling`, the D49 frame rules), no stricter, no looser. Code unchanged in behaviour; a sibling fill is now logged `served fill-sibling`. Stated in the nm module docs, nm-host `lib.rs`, linux-fill.md and TM-R42 (§6 and the §15 as-built row); tested both ways (`no_match` without the flag, the password with it; `copy_value` still refuses the sibling). |
| D65A-6 | **Fixed** | §15 as-built row: `allow_frame_origin`, passkeys (every use verified, D66) and the desktop rendering are built; removal cancels in-flight requests; origin-only refusal logs. X9 row: what a stolen pairing key gets now: passkey assertions/creates for any RP it claims, each needing a verification prompt the owner must answer (PIN or MP, the MP for D24), naming the browser and origin; frame allowances it can write on non-sensitive logins. |
| C2 | **Fixed** (lead's decision, text only, no prompt type change) | `daemon::with_requester` (task-local) names who asks: every `ConfirmMasterPassword` and `VerifyUser` raised for a paired request gets `…, for the browser "<label>" on <page origin>` appended to its purpose. Inside it the D24 re-auth of a value is asked as `ConfirmMasterPassword` ("use the sensitive item \"<title>\", for the browser …") instead of `Reauthenticate` (which has no purpose text); the check is the same `ask_mp`. Tested (D24 fill, sensitive frame allowance, every passkey `VerifyUser`). |
| C3 | **Fixed** (lead's decision) | `allow_frame_origin` on a D24 sensitive item asks for the MP first (`ConfirmMasterPassword`, "let the frame <origin> fill a sensitive login, for the browser …"; refused → `reauth_required`, nothing written). |
| C1, C4 | Covered by D65A-1 / unchanged | C4: the daemon key still signs only the two domain-separated auth strings and, new, `paired_msg` (its own label). |

Also (lead's wording request): crypto §8.1 and §8.5 and nm-host `lib.rs` now say plainly that a
WebCrypto "non-extractable" key can't be exported through the API but sits in the profile on disk,
where a same-uid reader can copy it (X9).

Gates (worktree at `8e2838d` + this diff): `cargo fmt --all --check`; `cargo clippy --workspace
--all-targets --locked -- -D warnings`; `cargo test -p pvault-daemon -p pvault-native -p
pvault-nm-host --locked` (all pass; the full 6-character grind stays `--ignored`, not run in release
here); rustdoc `-D warnings` for pvault-daemon, pvault-nm-host, pvault-native, pvault-core; `cargo deny
check`; Windows clippy (`x86_64-pc-windows-gnullvm`) for core/native/ffi/desktop/winsvc and
`pvault-daemon --lib`.
