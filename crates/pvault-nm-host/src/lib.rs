//! `pvault-nm-host`: the native-messaging host the browser extension (Phase 4) talks to
//! (PLAN §4 Linux; TM-R42 as amended by D65, TM-R47).
//!
//! The browser starts it with the caller's origin as the first argument and speaks Chrome native
//! messaging on stdin/stdout ([`frame`]; at most 64 KiB in, 1 MiB out). The host bridges to
//! `pvault-daemon` over its IPC socket as client kind `NativeMessaging`. It holds no vault state
//! and no keys of its own, and logs no message bodies.
//!
//! Every request has a string `type` and an optional `id` (a non-negative integer or a string),
//! echoed in the answer. Events have no `id`. Errors are
//! `{"type":"error","id":…,"code":"<snake_case>","message":"…"}`. The `hello` picks the protocol:
//! 1 (lock follow only, answered by the host) or 2 (D65, paired, relayed to the daemon). Any other
//! version: `version_mismatch` and the host exits.
//!
//! # Protocol 1 (lock follow)
//!
//! | Extension → host | Host → extension |
//! |---|---|
//! | `{"type":"hello","id":1,"protocol":1}` (must be first) | `{"type":"welcome","id":1,"protocol":1,"host_version":"…","state":"locked"}` |
//! | `{"type":"status","id":2}` | `{"type":"status","id":2,"state":"unlocked"}` |
//! | `{"type":"lock","id":3}` | `{"type":"ok","id":3}` |
//! | the old Phase 4 names (`pair`, `match`, `fill`, …; [`bridge::PHASE4_REQUESTS`]) | `not_implemented` (use protocol 2) |
//! | anything else | `unsupported` |
//! | — | pushed: `{"type":"event","event":"locked","reason":"screen_locked"}`, `{"type":"event","event":"unlocked"}`, `{"type":"event","event":"state","state":"…"}`, `{"type":"event","event":"daemon_unavailable"}` |
//!
//! `state` is one of `no_account`, `locked_pending_mp`, `locked`, `unlocking`, `unlocked`,
//! `unknown`, `daemon_unavailable`. Error codes are the daemon's in snake case (`locked`,
//! `cancelled`, …) plus `origin_not_allowed`, `hello_required`, `version_mismatch`,
//! `bad_request`, `unsupported`, `not_implemented`, `daemon_unavailable`, `busy`, `too_large`.
//!
//! TM-R47: when the daemon locks (logind `Lock`, suspend, idle, user) it pushes `Locked` to every
//! IPC client; the host forwards it as the `locked` event, and `daemon_unavailable` when the
//! daemon goes away. The extension must wipe its session on either.
//!
//! # Protocol 2 (D65: paired with the desktop app)
//!
//! Authenticated **end to end between the extension and the daemon** (`pvault-daemon`'s `nm`
//! module); the host relays each message unchanged as one IPC `NmMessage` and the daemon's JSON
//! answer back, concurrently (at most [`bridge::MAX_RELAYED`] in flight, else `busy`; an answer
//! over 1 MiB becomes `too_large`). Binary fields are base64url without padding. Every success
//! answer is `{"type":"result","id":…,"result":<value>}` unless the table says otherwise;
//! `result` has exactly the JSON shape of the WASM `VaultSession` call of the same name
//! (`extension/src/offscreen/wasm-api.ts`).
//!
//! **Windows (D103).** The same protocol, served by `pvault-winsvc`. After authentication the
//! `paste_*`, `rotation_*` and `passkey_*` requests answer `unsupported` there.
//!
//! **Keys.** Extension key `E`: WebCrypto ECDSA P-256, non-extractable (it can't be exported
//! through the API, but it sits in the browser profile on disk, and a same-uid reader of the
//! profile can copy it: X9). Daemon key `D`: ECDSA P-256,
//! made by the daemon on first use, PKCS#8 in `$XDG_DATA_HOME/pvault/nm-daemon.key` (0600; on
//! Windows `%LOCALAPPDATA%\PasswordVault\data\nm-daemon.key` with a user-only DACL).
//! Public keys: 65-byte uncompressed SEC1. Signatures: ECDSA P-256 / SHA-256, 64-byte P1363
//! `r ‖ s`, high-S accepted. Signed and hashed strings are `label ‖ 0x00 ‖ fields`, fixed-length
//! fields in the order listed.
//!
//! | Extension → host | Answer |
//! |---|---|
//! | `{"type":"hello","id":1,"protocol":2}` | `{"type":"welcome","id":1,"protocol":2,"host_version":"…","state":"…","daemon_key":"<D, 65 B>"}` (`daemon_key` null and `state` `daemon_unavailable` without a daemon: reconnect later). A daemon that speaks only protocol 1: `version_mismatch` (fall back to protocol 1). |
//! | `pair_begin {ext_key, label, commit (32 B)}` (label ≤ 64 characters; `commit` = `SHA-256("pvault/v1/nm-pair-commit" ‖ 0x00 ‖ ext_nonce)`; vault unlocked, else `locked`; one pairing at a time, else `busy`; during the pairing cool-down at once `pair_refused` with `details.reason` `cooldown` and `details.retry_after_s`) | `{"type":"pair_pending","id",pairing_id (16 B),daemon_nonce (32 B)}` (no prompt yet), then **later, same `id`**: `{"type":"paired","id",pairing_id,daemon_sig}` (v2.2: **provisional**, nothing stored until `pair_confirm`) or error `pair_refused` with `details.reason` ∈ `denied`, `wrong_code`, `no_touch`, `timeout`, `locked`, `bad_reveal` |
//! | `pair_reveal {pairing_id, ext_nonce (32 B)}` (after `pair_pending`, once) | `{"type":"ok","id"}`, and the daemon raises its pairing prompt; a nonce that doesn't open `commit`: `pair_refused` (`bad_reveal`) here and on the pending `pair_begin`; `unknown_pairing` for another pairing or connection |
//! | `pair_confirm {pairing_id}` (v2.2, after `paired`: the owner typed the code 2 the daemon's prompt shows, and it matched) | `{"type":"ok","id"}` once the pairing is stored (the prompt closes); `pair_refused` (`denied`: the owner cancelled the prompt; `timeout`: 2 minutes after `paired`; `locked`) if it ended meanwhile; `bad_request` before `paired`; `unknown_pairing` for another pairing or connection |
//! | `pair_abort {pairing_id}` (v2.2: a wrong code 2, or cancelled in the browser) | `{"type":"ok","id"}`; the pairing is discarded unstored, the prompt closes, and it counts toward the pairing limit (before `paired` it abandons the pairing like a closed connection) |
//! | `auth_begin {pairing_id, ext_nonce (32 B)}` | `{"type":"auth_challenge","id",daemon_nonce (32 B),daemon_sig}`; `not_paired` for an unknown or removed pairing |
//! | `auth_finish {ext_sig}` | `{"type":"authenticated","id","state"}`; `auth_failed` (the daemon closes the connection: the host reports `daemon_unavailable`); `not_authenticated` without a pending `auth_begin` |
//! | `status` | `{"type":"status","id","state","theme"}`; `theme` = `"graphite"`, `"signal"` or `"kreatura"`, always present: the account's UI theme (the vault's while unlocked, else the daemon's cache of the last synced one) |
//! | `set_theme {theme}` (`"graphite"`, `"signal"` or `"kreatura"`) | `{"type":"set_theme","id","changed"}` (`changed: false`: the vault already held it); commits the account theme like the window (online); `unknown_value` for any other id; no touch, no user verification |
//! | `set_item_icon {vault_id, item_id, page_url, png}` (`png` = base64url of the page's favicon PNG, at most 16 KiB decoded; item icons, data-model §17) | `result` = `{written}` (`false`: nothing to write); the core's host rule, item and PNG checks; ignored (`locked`) while locked; never prompts; one write per item per minute and a small global cap per connection, checked before the PNG is decoded; refusals are `icon_*` codes (`icon_host_mismatch`, `icon_rate_limited`, …), `unknown_item`, `read_only_item`, logged by code only |
//! | `item_icons {items: [{vault_id, item_id}]}` (at most 50) | `result` = `{icons: [{vault_id, item_id, rgba}]}` (`rgba` = base64url of 32×32 RGBA, 4096 B) for the items with a valid stored icon; from the daemon's RAM cache |
//! | `unlock_request` | `{"type":"ok","id"}`; the daemon opens its floating unlock prompt (D61), the unlock comes as the `unlocked` event |
//! | `lock` | `{"type":"ok","id"}` (locks the daemon) |
//! | `open_app` | `{"type":"ok","id"}`; the daemon opens or focuses the vault window through the tray's launcher, locked or unlocked; `busy` (nothing launched) for another `open_app` on the connection within 2 s; `unsupported` without the tray launcher |
//! | `match {url, top_url}` | `result` = `matchWeb` |
//! | `search {query}` | `result` = `search` (metadata only) |
//! | `fill_values {vault_id, item_id, url, top_url, allow_sibling}` | `result` = `{username, password}`; exactly what `fillValues` allows (the core matcher, the item's own rules, a sibling only with `allow_sibling`, the D49 frame rules); `no_match`, `copy_only`, `not_fill_eligible` as `fillValues` |
//! | `copy_value {vault_id, item_id, field, url, top_url}` (`field` = `username`, `password`, `totp`) | `result` = the value; `origin_mismatch` unless the item matches `url` by its own rules (logged). `approve: true` (D116, also on `totp`; ignored by an older daemon): a login that doesn't match is served after the owner's approval in the desktop's prompt (the username without one), refused or no answer = `origin_mismatch` |
//! | `totp {vault_id, item_id, url, top_url}` | `result` = `{code, period, remaining_s}`; `origin_mismatch` as above; `no_totp` |
//! | `find_for_save {url, username, password}`, optional `vault_id` + `item_id` (the login filled in this tab; form-fill §7.3) | `result` = `{action:"same"}`, `{action:"update",vault_id,item_id,title,username,sensitive}`, `{action:"never"}` (D115: the host is on the account's "Never here" list) or `{action:"new"}`, without a username also with `candidates: [{vault_id,item_id,title,username,sensitive}]` when several logins could be meant |
//! | `never_save {url}`, `set_never_save {url, on}` (D115) | `result` = `{never}`, `{changed}`; the account's "Never here" list by the page's exact host; `bad_url`, `too_many`; an ordinary commit (online), no touch |
//! | `save_login {url, username, password, title, vault_id}` | `result` = `{vault_id, item_id}`; `vault_choice_required`, `not_writable`, `no_writable_vault` |
//! | `update_password {vault_id, item_id, url, password}` | `{"type":"ok","id"}`; `no_match` (siblings too); a sensitive item asks for the master password first (`reauth_required` if refused) |
//! | `writable_vaults` | `result` = `[{vault_id, name}]` |
//! | `recipes {url, top_url}`, `recipe_values {vault_id, item_id, url, top_url}`, `recipe_links {url, top_url, form}`, `save_recipe {url, top_url, recipe, vault_id?}` (F5, form-fill.md §14.4) | `result` = the recipe rows; the rows with resolved values (the recipe's own host only: `origin_mismatch`; a sensitive recipe asks for the master password first); per value of the form the saved item it equals or `null`; `{vault_id, item_id}` (`not_https`, `no_fields`, `too_many`, `bad_field`, `bad_link`, `rate_limited`) |
//! | `allow_frame_origin {vault_id, item_id, frame_url, top_url}` | `{"type":"ok","id"}`; `no_match` unless the item is a match for the frame (logged), `not_cross_origin`; a sensitive item asks for the master password first (`reauth_required` if refused) |
//! | `passkey_create_preflight`, `passkey_get_candidates {options_json, frame_url, top_url, ancestor_origins}` | `result` = the WASM JSON |
//! | `passkey_create_prepare {…, vault_id, request_id}`, `passkey_create_commit {request_id}`, `passkey_create_discard {request_id}` | `result` = `null`, `{credential, vault_id, item_id}`, `null`; every create asks for a user verification in the daemon's prompt (D66: the quick-unlock PIN, else the master password; the master password for a sensitive login; UV only then; refused → `reauth_required`) |
//! | `passkey_get {options_json, vault_id, item_id, credential_id, frame_url, top_url, ancestor_origins}` | `result` = the `AuthenticationResponseJSON` string; every assertion asks as above |
//! | `match`, `fill_values` (Phase 6 additions) | `match` entries gain `rotation: {in_progress, unconfirmed}`; `fill_values` takes `which: "current"` (default) or `"candidate"` (the rotation candidate, same checks; `no_candidate`) |
//! | `rotation_queue {day_start_ms}`, `rotation_current {url, top_url}`, `rotation_start`, `rotation_record_discovery`, `rotation_set_sub_step`, `rotation_generate {…, url, top_url, page_hints}`, `rotation_fill_values {…, url, top_url}`, `rotation_submitted`, `rotation_outcome`, `rotation_learn_url`, `rotation_save_typed {…, url, top_url, password}`, `rotation_pending_open`, `rotation_set_generator_policy {…, policy}` (Phase 6, `docs/PHASE6-IPC.md` §3, §6) | `result` = the WASM `VaultSession` JSON of the same name, or `ok`; only `rotation_fill_values` carries passwords back (`{username, current, candidate}`, the `fill_values` checks); `rotation_save_typed` carries one in (the owner typed it in the side panel); `rotation_pending_open` = `{vault_id, item_id, url}` or `null`, the desktop's "Open" taken once (`url` only navigates a new tab, never authorises a fill) |
//! | `paste_list`, `paste_get {paste_id, reveal}`, `paste_send {text \| page_url, target?, lifetime?, secret, once, title?}`, `paste_take {paste_id}`, `paste_pin {paste_id, pinned}`, `paste_expiry {paste_id, lifetime}`, `paste_delete {paste_id}` (D72, paste.md §8.5) | `result` = the list, `{paste_id, text, secret}` (a Secret paste only with `reveal`), `{paste, auto_secret}`, a summary, `{}` (`pvault-daemon`'s `nm/pastes.rs`) |
//! | — | pushed: `locked`, `unlocked` (protocol 1 names), `{"type":"event","event":"pairing_removed"}` (the daemon then closes the connection), `{"type":"event","event":"rotation_open"}` (Phase 6: the desktop's "Open"; ask `rotation_pending_open`, then `rotation_current` on the opened tab), `{"type":"event","event":"pastes_changed"}` (D72: ask `paste_list` again while the popup is open), `state`, `daemon_unavailable` |
//!
//! - **Pairing v2.1, commit then reveal** (review D65A-1): the extension commits to a fresh
//!   `ext_nonce` in `pair_begin` and reveals it with `pair_reveal` only after `pair_pending`, so a
//!   relay must fix the `daemon_nonce` it sends the extension before it learns `ext_nonce`, and
//!   can't grind the code. **Pairing code** (both sides): the first 6 characters of the Crockford
//!   base32 (upper case, `0-9A-Z` without `I L O U`) of `SHA-256("pvault/v1/nm-pair" ‖ 0x00 ‖
//!   ext_key ‖ daemon_key ‖ pairing_id ‖ daemon_nonce ‖ ext_nonce)`. The extension shows it only
//!   after sending the reveal; the owner **types** it into the
//!   daemon's pairing prompt (case and `O`/`I`/`L` look-alikes forgiven), then touches a YubiKey
//!   (D46). Three wrong codes, deny, no touch or 2 minutes: refused. `paired` carries `daemon_sig =
//!   Sign_D("pvault/v1/nm-paired" ‖ 0x00 ‖ ext_key ‖ daemon_key ‖ pairing_id ‖ daemon_nonce ‖
//!   ext_nonce)`; the extension verifies it with the `daemon_key` from `welcome` before going on
//!   (unsigned or wrong: refuse, pin nothing, alert). The host sends the `pair_wait` that
//!   collects the decision itself; the extension never sends it.
//! - **Pairing v2.2, both directions confirmed** (review D65C-3): `paired` is provisional. The
//!   daemon's prompt then shows **code 2** = the first 6 Crockford base32 characters of
//!   `SHA-256("pvault/v1/nm-pair-d2e" ‖ 0x00 ‖ ext_key ‖ daemon_key ‖ pairing_id ‖ daemon_nonce ‖
//!   ext_nonce)` ("Type this code in your browser"); the owner types it into the extension's
//!   setup page, which compares it with its own (constant time, the same look-alikes forgiven).
//!   A match sends `pair_confirm`: the daemon stores the pairing and answers `ok`, and only then
//!   does the extension pin the daemon key. A mismatch (one try) or a cancel sends `pair_abort`
//!   and pins nothing. No answer within 2 minutes of `paired`: abandoned. Every abandon counts
//!   toward the limit. A host that never raised the daemon's prompt can't show code 2, so it
//!   can't complete a pairing on the extension's side even with its own key in `welcome`.
//! - **Pairing limit** (daemon-wide, every connection together): each pairing that ends without
//!   `paired` (abandoned before or after the reveal, a bad reveal, three wrong codes, denied, no
//!   touch, a timeout, a lock, a code 2 aborted, cancelled or not confirmed in time) counts; a `pair_begin` that finds 3 in the last minute starts a
//!   5-minute cool-down, during which every `pair_begin` is answered at once with `pair_refused`,
//!   `details: {"reason":"cooldown","retry_after_s":<seconds left>}`. A successful pairing clears
//!   it. The extension shows "Too many pairing attempts; try again in N min" (N = the seconds
//!   rounded up to minutes) and doesn't retry by itself.
//! - **Authentication**, once per connection, before any paired request (else
//!   `not_authenticated`): `daemon_sig = Sign_D("pvault/v1/nm-auth/daemon" ‖ 0x00 ‖ pairing_id ‖
//!   ext_nonce ‖ daemon_nonce)`, which the extension verifies with its pinned `daemon_key` (a
//!   mismatch: drop the port, alert, send nothing else); `ext_sig = Sign_E("pvault/v1/nm-auth/ext"
//!   ‖ 0x00 ‖ pairing_id ‖ ext_nonce ‖ daemon_nonce)`. `daemon_nonce` is fresh per connection and
//!   single use. After `daemon_unavailable` the next daemon connection is unauthenticated:
//!   authenticate again.
//! - While the daemon is locked everything but `status`, `unlock_request`, `lock` and `open_app`
//!   answers `locked`. D24 sensitive items: the daemon asks for the master password in its own
//!   prompt; refused → `reauth_required`. Every such prompt (and every passkey verification) names the
//!   browser's label and the page's origin. No YubiKey touch per value (D65).
//! - A pairing removal cancels the connection's requests in flight (their prompts close) before
//!   the connection closes; no value is sent after it.
//! - Protocol 2 error codes, besides the rows above: `not_authenticated`, `not_paired`,
//!   `auth_failed`, `pair_refused`, `locked`, `origin_mismatch`, `no_match`, `copy_only`,
//!   `not_fill_eligible`, `not_a_login`, `bad_field`, `no_totp`, `reauth_required`, `bad_url`,
//!   `not_writable`, `no_writable_vault`, `vault_choice_required`, `unknown_item`, `conflict`,
//!   `unknown_pairing`, `unknown_value` (`set_theme`), `read_only_item` and the `icon_*` codes
//!   (`set_item_icon`),
//!   `not_implemented`, plus the host's (`bad_request`, `unsupported`, `busy`, `too_large`,
//!   `daemon_unavailable`) and the daemon's request-layer codes in snake case.
//! - The daemon logs every value it serves (`nm: served <kind> item=<id> to "<label>" (<pairing
//!   id, 8 hex>)`; a sibling fill as `fill-sibling`) and every refusal with the page's origin only
//!   (no path, query or fragment), never a value. The same protocol, with fields and errors per
//!   request, is in `docs/linux-fill.md` ("Protocol 2"); keys and signed strings in
//!   `docs/spec/crypto.md` §8.5; the threat model in TM-R42 and threat-model §15.
//!
//! # Not an authentication
//!
//! The origin check ([`config`]) and the manifest's `allowed_origins` only say which extension the
//! *browser* meant to start the host for. Any same-uid process can run the host itself with any
//! origin (DC-6), so `argv` is not identity: protocol 2's authentication is the extension's key,
//! pinned by the daemon after the owner typed the code and touched a key. The origin check stays
//! as defence in depth.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod bridge;
pub mod config;
pub mod frame;
pub mod register;
