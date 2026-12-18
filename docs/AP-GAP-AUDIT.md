# Phase AP gap audit: in-app passkeys and authenticator

Status: **audit done, decisions answered (D111, owner 2026-12-18), nothing built.** Phase AP was pulled
forward by the owner on 2026-12-17, ahead of IP-9's live run.
Scope is the AP row of `docs/PLAN.md` §6. The agreed spec text is in:

- `docs/spec/data-model.md` §21 (passkey `label`, `last_used_at` semantics, delete, migration import)
- `docs/spec/crypto.md` §27 (QR decoding and migration parsing in the core, crates, test vectors)
- `docs/spec/threat-model.md` §21 (TM-R61…R66)
- `docs/spec/api.md` §22 (merge rows, daemon IPC, viewer WASM calls)

Line numbers are against `main` at `0cde0be`.

## 1. Audit per AP item

### AP-1 Authenticator

| Item | Exists today | Missing | Touches |
|---|---|---|---|
| TOTP/HOTP engine | `crates/pvault-core/src/otp/mod.rs:242` (`OtpConfig`), `:272` `hotp`, `:291` `totp`, `:307` `totp_seconds_remaining`; `otp/uri.rs:80` `parse_otpauth_uri`; `otp/base32.rs:16`; model `Otp` in `model/login.rs` (data-model §2.4) | nothing in the engine | — |
| Codes in item detail | desktop `crates/pvault-desktop/src/screens/items/detail.rs:382` `otp_call`, `:898` `otp_row` (countdown via `pvault-ui/src/widget.rs:1236` `totp`); copy shortcut `screens/items/mod.rs:374`, `:803`; viewer `web/viewer/src/main.ts:1545` `renderTotp`, `logic.ts:716` `hasTotp`, `:792` `parseTotp`; WASM `crates/pvault-wasm/src/client/session.rs:797` `totp`; tray panel `crates/pvault-daemon/src/panel.rs:478` (TM-R54) | — | — |
| **All-codes view (desktop)**: search, countdown, copy | per-item only; daemon IPC `Request::Otp {item}` `crates/pvault-native/src/ipc/proto.rs:1070` | a list screen; one IPC call for all codes (`OtpList`, api §22) instead of N `Otp` calls; search over title/issuer/label | `pvault-native`, `pvault-daemon`, `pvault-desktop` |
| **HOTP counter step** | merge takes `max` (`pvault-core/src/client/merge.rs:10`, api §5.5); daemon refuses HOTP: `crates/pvault-daemon/src/backend/items.rs:336` (`NotImplemented`); WASM refuses HOTP `session.rs:796`; wasm `otp.rs:57` | write-then-show step (`OtpHotpNext`); a core helper "next HOTP" that returns the updated details | `pvault-core`, `pvault-daemon`, `pvault-native`, `pvault-desktop` |
| Add from `otpauth://` URI | desktop edit field accepts the URI or a bare secret: `screens/items/edit.rs:838`, `:1198`; CLI `pvault-cli/src/cli.rs:481` (`--otp`, no echo); CLI `otp` command `commands.rs:495` | — (exists) | — |
| **Add from QR in an image file / clipboard** | no QR decoding in Rust; the core explicitly has no QR crate (`docs/spec/crypto.md` §1 line 50, §7.2; feedback row line 1839). Mobile decodes on the platform: iOS AVFoundation `apps/ios/PasswordVault/Views/QRScanView.swift:1`, `OtpScan.swift`; Android ZXing `apps/android/app/src/main/kotlin/org/example/pvault/session/OtpQr.kt:91`, `gradle/libs.versions.toml:17`. Desktop clipboard is write-only for secrets: `crates/pvault-desktop/src/clipboard.rs:1` | QR decode in `pvault-core` (feature `qr`, crypto §27), image limits; desktop file chooser + "paste image" (read clipboard image on explicit action), then `OtpAdd` | `pvault-core`, `pvault-desktop` |
| **`otpauth-migration://` import** | refused everywhere: iOS `OtpScan.swift:77`, Android `OtpQr.kt:57`; FFI test `crates/pvault-ffi/tests/otp_scan_codes.rs:40` asserts the refusal. Import planner exists for CSV: `crates/pvault-core/src/import/plan.rs`, `apply.rs`; `plan.rs:148` `totp_seed_exposed` | protobuf parse (`prost`, AP-D6), mapping to `Otp`, batch collection, planner rows, desktop preview screen | `pvault-core`, `pvault-daemon`, `pvault-native`, `pvault-desktop` |
| **Codes list in the web viewer** (read-only, D38) | per-item TOTP only (above) | `WebSession.otpList()` (TOTP only, D24 items without code), a list view with search and countdown, copy via the existing clipboard rule `logic.ts:416` | `pvault-wasm`, `web/viewer` |
| Extension | TOTP fill (`extension/src/background/fill.ts:3`) | nothing in AP scope | — |

### AP-2 Passkeys in the app

| Item | Exists today | Missing | Touches |
|---|---|---|---|
| Data | `PasskeyRef` (overview) `crates/pvault-core/src/model/login.rs:201`; `PasskeySecret` (details) `:249`, `last_used_at` `:263`; data-model §2.4 | `last_used_at` is **never written**: created as `None` in `crates/pvault-core/src/passkey/mod.rs:666`, assertions write nothing ("no write per assertion"). No field for an owner-given name | `PasskeyRef.label`, `last_used_at` daily write (AP-D3) — `pvault-core` |
| Listing API | core `client/passkeys.rs:162` `all_passkey_refs`, `:187` `passkey_refs(rp_id)`; FFI `crates/pvault-ffi/src/passkeys.rs:555`; extension/daemon passkey IPC `proto.rs:1318`–`1377` (create/assert only) | daemon `PasskeyList {item}`; WASM `passkeys(itemId)` | `pvault-native`, `pvault-daemon`, `pvault-wasm` |
| **List in desktop** | none (no passkey UI in `pvault-desktop`) | a passkeys section in item detail: site (`rp_id`), user, label, created, last used | `pvault-desktop` |
| **List in web viewer** | none | read-only section in item detail | `web/viewer` |
| List on mobile (reference) | iOS `apps/ios/PasswordVault/Views/ItemDetailView.swift:117`; text at `:168` says removing a single passkey "isn't possible yet"; Android `ui/ItemScreens.kt:354`–`359` | out of AP scope (the row names desktop and viewer); noted for parity | — |
| **Rename / delete (desktop)** | general item write `UpdateItem` `proto.rs:940`; merge identities `merge.rs:349` (`credential_id`), api §5.5 union row | core helpers `passkey_rename`, `passkey_delete` (keep the §2.4 set rule); daemon IPC; UI with confirm; merge rule delete-vs-edit (api §22) | `pvault-core`, `pvault-daemon`, `pvault-native`, `pvault-desktop` |
| Native-app sign-in via an OS provider | iOS `apps/ios/AutoFill/CredentialProviderViewController.swift`, Android `passkey/PvaultCredentialProviderService.kt`, extension `extension/src/background/passkey.ts`, `offscreen/passkey-host.ts` (D5b) | Windows 11 plugin passkey manager (`pvault-winsvc`): **out of scope now** (needs a Windows PC). Linux: no system API, nothing to build | — |

### D-number check

- **D38**: viewer stays read-only: lists codes and passkeys, no HOTP step, no add, no rename/delete.
- **D43**: unchanged; the viewer's codes list is behind the same YubiKey-every-sign-in session.
- **D5b**: unchanged; AP adds management UI, not new provider paths.
- **D50**: no effect (the rotation agent never sees seeds or codes; nothing in AP feeds it).
- **D24/D36**: sensitive items keep re-auth in every new list.
- **D22/TM-R24**: clipboard rules apply to codes unchanged (TM-R62 adds the period-end clear).

## 2. Spec changes (summary)

See the sections listed at the top. In short: QR decoding with `rqrr` behind a core feature,
JPEG/PNG only, size limits, decode in the desktop process; migration protobuf with `prost` derive; a
`label` on `PasskeyRef`; three options for `last_used_at`; delete-wins merge; new daemon IPC and WASM
calls; codes-never-seeds and clipboard rules.

## 3. Decisions for the owner (answered 2026-12-18: all as recommended, D111)

1. **AP-D1 Seeds never shown.** Confirm that no client (desktop all-codes view, viewer) ever shows a
   stored seed or exports it as `otpauth://`/QR, only the current code. *Recommendation: confirm (no seed
   export in AP).*
2. **AP-D2 Who can delete a passkey.** Desktop only (D38 management client), with confirmation, and
   whether a delete also needs the D66 user verification (quick-unlock PIN) as a create does.
   *Recommendation: desktop only; confirm dialog naming site and user; require D66 verification; no undo
   (the private key isn't kept).*
3. **AP-D3 "Last used" for passkeys.** (a) synced, written at most once per passkey per day (server sees
   a revision near sign-in days), (b) per device, RAM only, (c) not shown. *Recommendation: (a), day
   granularity.*
4. **AP-D4 Viewer scope.** The viewer gets a TOTP codes list and a read-only passkey list per item; no
   HOTP codes (it can't write the counter), no add, no rename/delete; D24 items without a code until
   re-auth. *Recommendation: as written.*
5. **AP-D5 QR decoding dependency.** `rqrr` (small, pure Rust, MIT/Apache; less tolerant of damaged
   images) vs `rxing` (ZXing port, Apache-2.0, more tolerant, much larger) — plus `zune-jpeg` for JPEG.
   Behind a `qr` feature, off for WASM and the server. *Recommendation: `rqrr` + `zune-jpeg`, PNG/JPEG
   only.*
6. **AP-D6 Migration protobuf.** `prost` with hand-written derive structs (no `protoc`) vs a ~100-line
   hand-written reader. *Recommendation: `prost`.*
7. **AP-D7 Import of `otpauth-migration://` with seeds in images/clipboard.** Allow import from an image
   file and from a clipboard image (explicit action only), offer to clear the clipboard afterwards,
   remind the owner to delete the image; never auto-scan. Also: mobile keeps refusing migration exports
   in AP (only desktop imports). *Recommendation: allow on desktop as described; mobile unchanged.*
8. **AP-D8 Rename semantics.** A rename sets a new `label` and never changes the RP's `user_name`
   (OS pickers and the iOS identity store keep the RP's name). *Recommendation: `label` only.*

### Choices the spec leaves open (choice made, to confirm; accepted by the orchestrator for the build)

- **C1** QR decode runs in the `pvault-desktop` process, the daemon gets only the URI (TM-R63). — choice made, to confirm
- **C2** Image limits: ≤ 8 MiB file, ≤ 4096 × 4096, ≤ 16 M pixels; PNG and JPEG only. — choice made, to confirm
- **C3** Migration entries go through the import planner with a preview; match an existing login without `otp` by issuer vs title/URL host; never overwrite an existing `otp` (listed as a conflict). — choice made, to confirm
- **C4** Migration: `MD5`/unknown values refused per entry; period assumed 30 s; partial multi-QR batches importable after a warning. — choice made, to confirm
- **C5** A copied TOTP code is cleared at period end or 30 s, whichever first, if unchanged. — choice made, to confirm
- **C6** HOTP: write the counter first, show the code only after the commit; on conflict, `max` + 1 and retry. — choice made, to confirm
- **C7** All-codes list excludes archived and trashed items; sorted by title; search over title, issuer, label, account name. — choice made, to confirm
- **C8** Merge: delete wins over a concurrent rename/`last_used_at` change of the same passkey. — choice made, to confirm
- **C9** Tray panel (TM-R54) gets no HOTP and no new passkey actions. — choice made, to confirm

## 4. Build split (one writer per top-level directory/crate)

| # | Writer | Scope | Depends on |
|---|---|---|---|
| W1 | `crates/pvault-core` | `qr` feature (decode + limits + vectors), migration parse + planner rows, HOTP next helper, passkey rename/delete helpers, `label` field, `last_used_at` per AP-D3, merge delete-wins | — (D111 answered) |
| W2 | `crates/pvault-native` + `crates/pvault-daemon` (one writer; the proto and its handler move together) | `OtpList`, `OtpHotpNext`, `OtpAdd`, `MigrationPreview/Apply`, `PasskeyList/Rename/Delete`; replace the HOTP `NotImplemented` | W1 |
| W3 | `crates/pvault-desktop` (+ `crates/pvault-ui` widgets if needed) | all-codes screen, add-from-image/clipboard, migration preview, passkeys section with rename/delete | W2 (can start UI against stubbed replies after the proto lands) |
| W4 | `crates/pvault-wasm` | `otpList()`, `passkeys(itemId)` | W1 |
| W5 | `web/viewer` | codes list, passkey list | W4 |
| W6 | `crates/pvault-cli` (optional) | `otp list`, `otp import-migration <image>` for parity/testing | W2 |
| R | fresh read-only reviewer | review per merge (CLAUDE.md) | each W |

Out of scope now: `crates/pvault-winsvc` (Windows plugin passkey manager, needs a Windows PC),
`apps/ios`, `apps/android` (mobile parity, e.g. passkey delete, can follow once W1 lands).
