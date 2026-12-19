# Phase AP handoff: in-app passkeys and authenticator (2026-12-19)

Phase AP (PLAN §6, decisions D111 and D112) is built and merged on GitHub `main`, except AP-2 Windows
(the Windows 11 plugin passkey manager, which needs a Windows PC). The spec is data-model §21, crypto
§27, api §5.5 and §22, and threat-model §21 (TM-R61…R67). The gap audit that planned it is
`docs/AP-GAP-AUDIT.md`.

| PR | Step |
|---|---|
| #6 | gap audit and spec |
| #7, #10 | W1 `pvault-core` and its review fixes (F1–F9, F7b) |
| #9, #14 | W2 `pvault-native` + `pvault-daemon` IPC and its review fixes |
| #11, #12 | W3 `pvault-desktop` and its review fixes |
| #8 | W4 `pvault-wasm` |
| #13 | W5 web viewer and extension |
| #15 | final review fixes (M1, M2, L1–L4, L6, tray `OtpList`, test gaps) |
| `ap-d112` | D112, the visual fixes, this note |

## What was built

**`pvault-core`**
- QR decoding behind the `qr` feature (off in wasm and the server): `rqrr` on PNG/JPEG grey pixels.
  Limits are checked from the header (8 MiB, 4096 px a side, 16 M px). The image is downscaled to
  ≤ 1024 px, and more than 64 finder-pattern candidates are refused (`qr_too_complex`). A decoder panic
  is a refusal. Only `otpauth://` and `otpauth-migration://` payloads come back.
- `otpauth-migration://` parsing (`otp::migration`, `prost`) and a planner of its own
  (`import::migration`). The planner adds to a login without `otp`, makes a new login, marks an entry
  already present or a duplicate in the import, or lists a conflict (never overwritten). Multi-QR
  batches are collected by `batch_id`. Writes go through `commit_migration` in chunks, and a failed
  later chunk is reported as partial.
- HOTP: `hotp_step` / `hotp_code`, and `Client::otp_hotp_next`, which commits the counter first and
  steps again from the merged counter after a race (at most 3 attempts).
- Passkeys: `PasskeyRef.label` (rename), delete (ref and secret in one write), and `last_used_at`
  (UTC day, at most once a day). These are exposed as `Client::passkey_list` / `passkey_rename` /
  `passkey_delete` / `passkey_record_use`.
- `Client::otp_list`: TOTP codes only. HOTP and D24 rows come without a code; archived and trashed
  items are left out.
- Merge (api §22):
  - a delete beats a concurrent label or `last_used_at` change;
  - `last_used_at` takes `max`;
  - a label changed on both sides takes the newer one (D111 follow-up);
  - an `otp` replaced with another secret merges as one field (L6);
  - a conflict copy holds no passkeys and no HOTP seed (D112).

**`pvault-native` / `pvault-daemon`**
- IPC: `OtpList`, `OtpHotpNext`, `OtpAdd`, `MigrationPreview` / `MigrationApply`, `PasskeyList` /
  `PasskeyRename` / `PasskeyDelete`. Only the owner connection may send them. The tray panel may send
  `OtpList`, and gets it without HOTP rows (C9).
- Delete asks for the D66 user verification. A HOTP step, `OtpAdd`, rename or migration into a
  sensitive login asks for the D24 re-auth first; a migration asks once.
- A `MigrationApply` that only partly wrote answers an error (`migration_partial`).
- `PasskeyAssert` answers first and records `last_used_at` afterwards as a deferred background step
  (`Backend::deferred_step`). Each commit is bounded to 3 s and the step is cancelled at lock.
- `OtpList` and `Otp` don't count as idle-lock activity.
- D112: `RevealField` / `CopyField` of the built-in `otp` is refused (`bad_request`). The refusal
  comes before the D24 prompt, and before the TM-R40 touch for non-owner connections.

**`pvault-desktop`**
- An Authenticator screen (all codes):
  - search and countdown;
  - copy, cleared at the end of the period or at the policy time (C5);
  - HOTP "Next code";
  - D24 rows without a code until re-auth.
- Adding a code from an `otpauth://` link, or from a QR in an image file or the clipboard image. The
  QR is read only when the owner asks, on one worker thread with a 5 s deadline (C1). Replacing a code
  asks first.
- Migration import: a preview with refusals, missing parts and conflicts; a partial apply opens
  "Partly imported". Afterwards the app offers to clear the clipboard and reminds the owner to delete
  the image (TM-R64).
- Item detail → Passkeys: site, user, label, created and last-used day; rename (label only) and
  delete (confirmation naming the site and user, no undo).
- D112: the item editor offers no "Reveal to edit" for a kept one-time code (only "Replace").

**`pvault-wasm`, web viewer, extension**
- Viewer (`WebSession.otpList`, `passkeys`): a Codes tab (TOTP only, search, countdown, copy cleared
  at the period end) and a read-only passkey list in the item. There is no HOTP, add, rename or
  delete. D24 rows get a code only after the master password.
- Extension: `passkeyRecordUse` after a successful standalone assertion. The other offscreen handlers
  wait for an in-flight record (`withRecordWait`, 45 s for sign-in/fill, 5 s for the rest).

**CLI, FFI** (D112): `pvault get` / `pvault copy` refuse the `otp` field with a usage error naming
`pvault otp`. The FFI `reveal_field` refuses `otp` (`bad_request`) before its gate.
`OtpSecret::to_base32` is now test-only, so no API in the tree turns a stored seed back into text.

## Decisions

- **D111** (owner, 2026-12-18): AP-D1…D8 as recommended in the audit:
  - codes, never seeds;
  - passkey delete in the desktop app only, with confirmation and D66;
  - `last_used_at` synced, once a day;
  - the viewer is read-only (TOTP list and passkey list);
  - `rqrr` + `zune-jpeg` + `prost`;
  - migration import on the desktop only, by explicit action;
  - rename sets a label, never the RP's user name.
- **D111 follow-up** (owner, 2026-12-19, F7b): a passkey label renamed on both sides takes the newer
  side's label (overview `updated_at`, remote on a tie). No conflict copy.
- **D112** (owner, 2026-12-19):
  - Conflict copies never hold passkeys (`passkeys` / `passkey_secrets`) or an HOTP `otp`; those stay
    only in the merged item (data-model §21.6, api §5.5/§22, TM-R67). A TOTP `otp` stays in the copy.
  - No client or binding reveals or copies the stored otp URI or seed; codes only (TM-R61).

## Choices made, to confirm

From the audit (all accepted for the build, D111):

- **C1:** QR decode in the desktop process; the daemon receives only the URI.
- **C2:** Image limits: 8 MiB, 4096 × 4096, 16 M px; PNG and JPEG only.
- **C3:** Migration through a planner with a preview. It matches a login without `otp` by issuer vs
  title or URL host, and never overwrites an `otp`.
- **C4:** Migration entries:
  - `MD5` and unknown values are refused per entry;
  - the period is 30 s;
  - a partial multi-QR batch can be imported after a warning.
- **C5:** A copied TOTP code is cleared at the end of its period or after 30 s, whichever comes first,
  if the clipboard is unchanged.
- **C6:** HOTP writes the counter first and shows the code only after the commit; on a conflict it
  steps from the `max`.
- **C7:** The all-codes list leaves out archived and trashed items, is sorted by title, and searches
  title, issuer, label and account.
- **C8:** A passkey delete beats a concurrent rename or `last_used_at` change.
- **C9:** The tray panel gets no HOTP and no passkey actions.

From the build PRs:

- **W1 (#7, #10):**
  - A merge without a base can bring a deleted passkey back (documented, data-model §21.3).
  - HOTP retries can use up to 3 counter values for one code.
  - The F3 matching rule: a login with a different username is not a match.
- **W2 (#9, #14):**
  - Migration plans live in RAM and are dropped at lock; only the latest plan is kept (L4).
  - A failed `last_used_at` write is logged, and the sign-in still answers.
  - `ImportApplied` keeps its shape, with conflict copies counted in `created`.
- **W3 (#11, #12):**
  - Authenticator is its own sidebar route.
  - One QR worker at a time (`qr_busy`).
  - After a failed list load, the next try comes 10 s later.
  - A single code added from an image gets the same clipboard and delete-image hint as an import.
- **W4 (#8):**
  - The viewer's `otpList` drops HOTP rows.
  - Only the last successful assertion is recorded, once.
- **W5 (#13):**
  - Codes is a third top tab in the viewer.
  - Passkey dates are `YYYY-MM-DD` in UTC; `last_used_at: null` reads "No sign-in recorded".
  - Rows that can't make a code say "Open it in the desktop app".
  - The period-end clear applies to the Codes page only, not to the item detail's TOTP copy.
  - `passkeyRecordUse` doesn't persist the device state itself.
- **Final fixes (#15):**
  - The tray `OtpList` without HOTP.
  - Waits for an in-flight record: 45 s for sign-in/fill, 5 s for the rest.
  - The `last_used_at` commit is bounded to 3 s.
- **`ap-d112`:**
  - The seed refusal is `bad_request` with the message "the seed of a one-time code is never revealed;
    ask for the current code" (no new error code).
  - The CLI picks no default field that is the `otp`.
  - At ≤ 760 px the viewer's code row has two lines: title over code and countdown, with Copy beside
    both.
- **Consequence of D112, accepted by the owner (D113):** when a merge keeps no merged item (the remote part needs a
  newer reader, or the result breaks an invariant), a passkey or HOTP seed that existed only in the
  local version is lost, because the conflict copy is stripped.

## Known gaps

- **No e2e with passkey data in the viewer harness.** The web harness seeds no passkeys. The viewer's
  passkey section is covered by unit tests of its logic and by the wasm native e2e only. The
  `ap-d112` CSS fixes were checked against static fixtures in a sandbox browser.
- **`rotation_open` flake (extension e2e).** It is still intermittent. The diagnostics from PR #2
  showed a `chrome-error://` page with no failed requests: a failed navigation that the request log
  doesn't see. There is no fix without a cause.
- **The QR work bound is approximate.** It counts finder-pattern candidates and doesn't bound `rqrr`
  exactly. Inputs just under the limit took 44–56 ms on the build host.
- **iOS / Android parity.**
  - Neither has an all-codes view, migration import (both still refuse it), or passkey rename or
    delete.
  - Neither records `last_used_at` after an assertion.
  - The FFI refuses the seed reveal (D112), and neither app ever asked for it.
- **Windows passkey manager (AP-2 Windows)** is not built: it needs a Windows PC (like IP-5a).
- **Desktop rename-mode fix** (icon kept, editor indented under the words) was not re-checked on screen.
  No desktop harness seeds an item with passkeys; check it during the next desktop run.
