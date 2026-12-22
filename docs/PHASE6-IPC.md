# Phase 6: rotation queue and vault health, interfaces (IPC, native messaging, WASM)

Status: contract for the Phase 6 daemon/IPC, native-messaging and WASM work (2026-11-18). The logic is
in `pvault-core` (`rotation`, `health`, `client::{rotation,hibp}`); everything here is a thin layer over
it. Spec: `docs/spec/rotation-agent.md` §2–§3 (+ §10), `docs/spec/api.md` §5.6, §7.1, PLAN §4. Owner
answers 2026-11-18 (via the coordinating session): weak < 60 bits, old ≥ 3 years, missing 2FA from the
vendored 2fa.directory list (TOTP or security key), leaked and breached separate in core (merged count
in the UI), fill + submit = one atomic click in the **extension side panel** (M1, DC-7; the desktop
never triggers a fill), `candidate_saved` resolution as in rotation-agent §10.

Nothing here ever carries a password to anything but the extension's fill path (`rotation_fill_values`
/ `rotationFillValues`), which has the same M2 / D49 / D24 checks as ordinary `fill_values`. Queue and
health views are metadata only (title, host, username, states, counts).

## 1. Desktop app ↔ daemon (`pvault-native` IPC, protocol 1, additive variants)

All **owner-connection only** (like item editing); the tray panel and other kinds get `NotOwner`.
All need the vault unlocked. `vault: Option<String>` = the personal vault when absent.

| Request | Reply | Notes |
|---|---|---|
| `RotationQueue { vault, day_start_ms }` | `RotationQueue(RotationQueueView)` | `ready`, `waiting` (snoozed / retry later), `needs_you` (site_broken ≥ 3), `unconfirmed` (see §4), `progress`, `discovery`, `health_checked_at`. Entries: item, revision, title, host, username, tier, category, category_source, category_override_invalid, pinned, why[] (code + label), state, sub_step, unconfirmed, has_candidate, attempt_count, availability, subtasks. `day_start_ms` = local midnight from the UI. |
| `RotationDiscoveryPlan { vault, item }` | `RotationPlan { steps[] }` | core `discovery_plan`; steps `learned`/`quirks`/`well_known`/`heuristics`/`by_hand` with their URLs (board 19 "Open the change-password page · https://…"). A `learned` step also carries `other_host` (desktop IPC only, additive; core `on_item_host`), so the desktop shows the other-site warning before **Open** as the extension does. |
| `RotationOpen { vault, item, step: Option<u32> }` | `Ok` / `ExtensionNotConnected` | Desktop "Open" (§2.0 step 3): the daemon records the open target (RAM) and pushes the content-free NM event `rotation_open` to authenticated paired extensions, which then ask `rotation_pending_open` (the page to open, taken once) and `rotation_current` on that tab. With no extension connected the target is not left pending (a browser connecting later opens no tab). Doesn't start the attempt; the extension does (`rotation_start`). |
| `RotationGenerate { vault, item, base_revision, origin: Option<String> }` | `RotationCandidate { item, revision, length, entropy_bits, policy_source, page_rules_ignored, quirks_host }` | Desktop "Generate" (owner answer Q4): starts the attempt if pending, resolves the policy (`resolve_for_item`, no page hints from the desktop), generates, HIBP candidate check (own padded batch of 16; a hit → generate again, at most 3 times), `rotation_save_candidate`; replies only after the server acknowledged it. **Never returns the password.** `origin` absent = the learned change URL's origin, else the item's first https URL origin. |
| `RotationSaveTypedCandidate { vault, item, base_revision, password }` | `RotationCandidate` (+ `weak`, `policy_source: "typed"`) | Q8 (rotation-agent §2.5, §10): a password the owner **typed by hand** in the desktop window becomes the candidate. A D24 sensitive item asks for the re-auth first (as `UpdateItem`). Starts the attempt if pending; HIBP check in its own padded batch (a hit → `ErrorCode::Rotation` `candidate_breached`, **no override**; an HIBP failure → `Network`, nothing saved); no generator floor (`weak` = under 60 bits by core's estimate, the UI warns); replies only after the server acknowledged it, **never with the password**. `empty_password` for an empty one. `origin` = as `RotationGenerate` without one. |
| `RotationAction { vault, item, base_revision, action }` | `ItemSaved { item, revision }` | `action`: `Start`, `SetSubStep{signing_in\|verifying}`, `Abandon`, `Confirm` (rotated), `RejectCandidate`, `ResolveUnconfirmed{works: current\|candidate}`, `Skip{snooze: day\|week\|month\|never}`, `SiteBroken`, `AccountClosed{reason: closed\|abandoned}`, `Flag{reason}`, `Pin(bool)`, `SetCategory(Option<code>)`, `SetChangeUrl(Option<url>)`, `SetGeneratorPolicy(Option<map>)` (the map checked by core `rotation::policy_from_json`, as the NM / WASM kind: unknown keys refused, a map the generator can't build → `Rotation` `invalid_generator_policy`), `DismissSubtask{totp_seed_exposed\|notes_review}`, `RecordDiscovery{found_by, locating_ms}`. Core `TransitionError` codes come back as `ErrorCode::InvalidState` with the core code in the message (or a new additive `ErrorCode::Rotation`). `Confirm` and `ResolveUnconfirmed{works: candidate}` on a D24 sensitive item ask for the re-auth first, as `UpdateItem` (crypto §10; review 2 M-1). |
| `RotationBulk { vault, items: [{item, base_revision}], action }` | `RotationBulkResult { saved: [{item, revision}], failed: [{item, code}] }` | Triage (§2.0 step 2): only `Skip`, `AccountClosed`, `Flag`, `Pin`, `SetCategory`. ≤ 500 items, one commit (and one hold of the client lock) per item. |
| `HealthReport { vault }` | `Health(HealthView)` | counts (logins, leaked, breached, reused, reuse_groups, weak, old, missing_2fa, abandoned, breach_unchecked, password_age_unknown), items (item, title, host, findings[], reuse_group, breach_count, abandoned, in_queue), reuse_groups (id, members), `checked_at`, `check: idle\|running{done,total}\|failed{code}`. |
| `HealthCheckNow { vault }` | `Ok` | Starts a full HIBP check now (same pacing). |
| `HealthAddToQueue { vault, items: [{item, base_revision}], reason }` | `RotationBulkResult` | "Add to rotation queue" from a health list (§3.2): `Flag{reason}` with reason `reused`/`weak`/`breached`/`manual` (`imported` only via import). |
| `SetRotationDailyGoal { vault, goal }` | `Ok` | `vault_settings.rotation.daily_goal` (1–500), default 20. |

Events (additive): `RotationChanged { vault }` after a rotation commit or a sync that changed a queued
item; `HealthUpdated { vault, checked_at, check }`.

## 2. HIBP driver (daemon; same for the WASM session in standalone mode)

- On unlock (after the first sync), `ensure_hibp_decoy_key` on the personal vault, then a full check
  (`HibpCheck`) over every login with a password (details decrypted in the daemon only; D24 sensitive
  items are always passed without details, so they count as `breach_unchecked`: health's "no details" path;
  choice made, owner to confirm). Then every 24 h while unlocked.
- Paced at ≤ 20 requests/min (server limit 30); `hibp_retryable` errors back off (429: `retry_after_s`;
  502: 5 min) and resume; results in RAM only (`BreachResults`, D3), dropped on lock.
- Runs inside `Daemon::tick()` (shared with `pvault-winsvc`), never on its own thread with vault keys.
  A lock cancels the running step (the tick subscribes to the lock epoch before it reads the vault).
  A range request is built under the client lock (`Client::hibp_request`) and sent without it; the
  3 s gap holds across checks (`HealthCheckNow` right after a check waits for it). Review 2 L-1–L-3.
- A candidate check (`CandidateCheck`, 16 prefixes) is sent at once, outside the pacing.
- If the candidate check can't be done (upstream 502/429, offline, no decoy key after one
  `ensure_hibp_decoy_key`), the generate request **fails closed**: nothing saved, nothing filled, the UI
  offers a retry (choice made, owner to confirm; rotation-agent §2.6 step 2).

## 3. Extension ↔ daemon, paired mode (native messaging v2, additive kinds)

New kinds in their own daemon module (`crates/pvault-daemon/src/nm/rotation.rs`), same authentication
and relay as every v2 kind (the host relays them unchanged). Results have exactly the JSON shape of the
WASM `VaultSession` call of the same name (§5). No touch for any of these (D53); D24 sensitive items ask
for the master password in the daemon's prompt before `rotation_fill_values`, and before a
`rotation_outcome` that makes the candidate the password (`rotated`, `resolve` with `works:
candidate`; refused → `reauth_required`, review 2 M-1).

| Request | Result |
|---|---|
| `rotation_queue {day_start_ms}` | queue view as `RotationQueue` (metadata only) |
| `rotation_current {url, top_url}` | the rotation for this tab or `null`: the desktop's open target if it is a fill match of `url` by the item's own rules (not a `copy_only` frame, not a sibling), else the item `in_progress` (or unconfirmed) that is one. `{vault_id, item_id, revision, title, host, username, state, sub_step, unconfirmed, has_candidate, plan, subtasks, category}` |
| `rotation_start {vault_id, item_id}` | `{attempt_id, revision}` |
| `rotation_record_discovery {vault_id, item_id, found_by, locating_ms}` | `ok` |
| `rotation_set_sub_step {vault_id, item_id, sub_step}` | `ok` (`signing_in` / `verifying`) |
| `rotation_generate {vault_id, item_id, url, top_url, page_hints: {passwordrules, min_length, max_length}}` | `{revision, length, entropy_bits, policy_source, page_rules_ignored, quirks_host}`, only after the candidate is acknowledged by the server (M14). `url` must match the item by its own rules (M2); its origin is the candidate's `origin`. A page `passwordrules` that is malformed → `page_rules_ignored: true`. |
| `rotation_fill_values {vault_id, item_id, url, top_url}` | `{username, current, candidate}`: only with a saved candidate; the same matcher / D49 frame checks as `fill_values` (`no_match`, `copy_only`, `not_fill_eligible`), but **never a sibling**, whatever `allow_sibling` says (review 2 M-3; M2: another host needs a URL the owner adds). The extension fills current + new + confirm and submits in one task (M1), then sends `rotation_submitted`. |
| `rotation_submitted {vault_id, item_id}` | `ok` (sub_step `submitted`; the extension retries until acknowledged) |
| `rotation_outcome {vault_id, item_id, outcome, snooze?, reason?, works?}` | `ok`; `outcome` ∈ `rotated`, `rejected`, `abandon`, `skip`, `site_broken`, `account_closed`, `resolve`. `rotated` / `resolve` + `works: candidate` on a D24 sensitive item: the master password first (`reauth_required`) |
| `rotation_learn_url {vault_id, item_id, url}` | `ok` (§2.4: the tab's URL as the learned change URL; https, item host) |
| `rotation_save_typed {vault_id, item_id, url, top_url, password}` | §6.3 + `weak` (`policy_source: "typed"`), only after the server acknowledged it (Q8: typed in the side panel, never in the page). Same page check as `rotation_generate` (`Use::Fill`, https; its origin is the candidate's), the D24 master password for a sensitive login, then the HIBP check (a hit is `candidate_breached`, no override; fails closed) and the save; no floor; `empty_password`. Never the password. |
| `rotation_set_generator_policy {vault_id, item_id, policy}` | `ok`. The side panel's presets (rotation-agent §2.5): `policy` = the desktop's `GeneratorPolicyView` map `{required?: [text], allowed?: text\|null, min_length?, max_length?, max_consecutive?}` (sets = printable ASCII 0x21–0x7E, non-empty; ≤ 8 required sets; `max_consecutive` ≥ 1; no other keys), or `null` to clear. Checked by core `rotation::policy_from_json` (the generator must be able to build it above its floor, `resolve_policy`), then stored as the item override through the desktop's `RotationAction::SetGeneratorPolicy` path. Presets the panel offers: "Letters and digits only" = `{"required": ["A…Z", "a…z", "0…9"]}` (core `PasswordRules::alphanumeric`), "At most 16 characters" = `{"max_length": 16}`. Refused: a map core refuses, or `policy` missing → `bad_request`; an item whose open attempt was not started **on this connection** (§4) and that isn't the desktop's recorded open target (`RotationOpen`, the item `rotation_current` offers first; lead decision 5, 2026-11-18) → `not_started_here`. Nothing secret. |
| `rotation_pending_open` | `{vault_id, item_id, url}` or `null` (none pending): the target the desktop's `RotationOpen` recorded, **taken once** (a second call is `null`; `rotation_current` still prefers the target; a lock clears it). `url` = the recorded plan step's (core `discovery_plan`, rebuilt from the item) https URL if it is the learned change URL or on the item's own site (one of its hosts, or that host's registrable domain: the heuristics root); else (heuristics `root_url: null`, by hand without `site_url`, a quirks URL on another site, no step, a step past the plan) the item's `https://<first host>/`; else `null`. A target the peer may not see answers `null` and stays pending. Nothing secret. **Navigation only (M2)**: the URL never authorises a fill or widens where one may go. |
| — | pushed: `{"type":"event","event":"rotation_open"}` (no payload). Flow: the extension asks `rotation_pending_open`, opens its `url` in a new tab (navigation only), then asks `rotation_current` for that tab. |

Ordinary autofill during rotation (additive fields, §2.6 steps 5 and 8): `match` entries gain
`rotation: {in_progress, unconfirmed}`; `fill_values` takes an optional `which: "current" | "candidate"`
(default `current`; `candidate` only when the item has one; the ordinary `allow_sibling` rule
applies). The extension suppresses its "Update
password?" prompt for an item `in_progress` (§2.6 last paragraph) and labels both passwords when
`unconfirmed`.

## 4. "Unconfirmed" (rotation-agent §10, Q7)

An item is shown as an *Unconfirmed password change* when core `unconfirmed_change` is true **and** the
attempt was not started here, or its sub_step is `submitted`/`verifying`. "Started here" is **per unlock
and per connection** (review 2 M-2): the daemon keeps each attempt id it started with the IPC connection
that asked (the paired extension's NM connection for `rotation_start` / `rotation_generate`, the
desktop owner connection for `Start` / `RotationGenerate`), in the unlock's RAM; a lock clears the set
and a connection's attempts go when it closes, so a `candidate_saved` item left by a crashed browser
shows as unconfirmed. An attempt the desktop started and the extension fills stays "started here"
while the desktop connection is open. The WASM session keeps its own set, which goes with the session
(lock or close). Abandon / skip / account closed on it are
offered only as "the new password was never submitted"; the candidate still goes to history.

## 5. WASM `VaultSession` (standalone extension), additive methods

Same results as §3 (camelCase method, snake_case JSON): `rotationQueue(dayStartMs)`,
`rotationCurrent(url, topUrl)`, `rotationStart`, `rotationRecordDiscovery`, `rotationSetSubStep`,
`rotationGenerate(…, pageHints)`, `rotationFillValues`, `rotationSubmitted`, `rotationOutcome`,
`rotationLearnUrl`, `rotationSetGeneratorPolicy(vaultId, itemId, policy)` (`policy` the §3 map as a JS
object, or `null`; resolves `undefined`; `bad_request` / `not_started_here` as §3, "started here" = this
session's own set), `rotationSaveTyped(vaultId, itemId, url, topUrl, password)` (Q8; `password` a
`Uint8Array` of UTF-8, zeroed before it returns; same checks as `rotation_save_typed`, the item's
re-auth grant for a sensitive login), plus `healthReport()`, `hibpCheckStep()` (runs at most one batch and returns
`{done, total, next_after_ms}` so the background script paces it), `matchWeb`/`fillValues` with the
§3 additions.

## 6. JSON shapes

Built by shared core functions, so the daemon (desktop IPC and native messaging) and the WASM session
answer with identical JSON (the D65 precedent of `pvault_core::matcher::view`):
`pvault_core::rotation::view` (`queue_json`, `current_json`, `plan_json`, `generate_json`,
`learn_url_json`, plus `shown_unconfirmed` / `item_unconfirmed` / `current_attempt` for §4 and
`vault_queue_settings`), `pvault_core::health::view` (`health_json`, `CheckState`), and
`pvault_core::matcher::view::matches_json_with_rotation`. Ids are base64url strings, times are ms
since the epoch, absent values are `null`. Item ids are always `item_id` and `vault_id` (the `item`
of the §1 table is `item_id` here). No view ever holds a password or a candidate.

### 6.1 Queue (`RotationQueue`, `rotation_queue`, `rotationQueue`), one vault

```
{vault_id, ready: [Entry], waiting: [Entry], needs_you: [Entry],
 unconfirmed: [item_id],            // entries shown as unconfirmed (§4), in list order
 progress: {rotated, remaining, snoozed, broken, closed, total, rotated_today, daily_goal,
            median_attempt_ms|null, estimated_days_left|null},
 discovery: {learned, quirks, well_known, heuristics, by_hand, other, not_recorded,
             median_locating_ms|null},
 health_checked_at: ms|null}
Entry = {vault_id, item_id, revision, title, host|null, username|null, tier (0–5),
 category ("identity_provider"…"other", core Category::as_str),
 category_source: "override"|"table"|"keyword"|"suffix"|"default", category_override_invalid,
 pinned, recovery_address, breached, reuse_group_size, has_totp,
 why: [{code, label} | {code:"category", category, label} | {code:"reused", group_size, label}],
      // code ∈ pinned, recovery_address, category, breached, imported, reused, weak, manual
 state ("pending"|"in_progress"|…), sub_step|null, unconfirmed (§4), has_candidate,
 attempt_count,
 availability: {kind:"ready"} | {kind:"snoozed", until: ms|null (null = never)}
             | {kind:"retry_later", after: ms} | {kind:"needs_you"},
 subtasks: null | {totp_seed_exposed, notes_review}}
```

### 6.2 Current rotation (`rotation_current`, `rotationCurrent`)

`null`, or `{vault_id, item_id, revision, title, host|null, username|null, state, sub_step|null,
unconfirmed, has_candidate, plan: Plan, subtasks, category}`.
Plan (also desktop `RotationPlan`) = `{steps: [Step]}`, Step = `{kind:"learned", url}` |
`{kind:"quirks", host, url}` | `{kind:"well_known", host, url, probe_url}` |
`{kind:"heuristics", host, root_url|null, checklist: [string]}` | `{kind:"by_hand", site_url|null}`;
`kind` is the `found_by` value to record.

### 6.3 Generate (`rotation_generate`, `rotationGenerate`; desktop `RotationCandidate` adds `item`)

`{revision, length, entropy_bits, policy_source: "item_override"|"page"|"quirks"|"default",
page_rules_ignored, quirks_host|null, override_status: "absent"|"valid"|"invalid"}`; `revision` is
The server-acknowledged revision holding the candidate. Never the password.

A typed candidate (`RotationSaveTypedCandidate`, `rotation_save_typed`, `rotationSaveTyped`, Q8) has
the same shape plus `weak`: `{revision, length, entropy_bits, policy_source: "typed",
page_rules_ignored: false, quirks_host: null, override_status: "absent", weak}`, where `length` is
the typed password's (Unicode scalar values), `entropy_bits` core's strength estimate
(`strength::estimate_password_bits`, the username as a known input) and `weak` = `entropy_bits <
60` (`WEAK_BITS`). No policy was used, so the policy fields have those fixed values (choice made,
owner to confirm). Core: `rotation::view::typed_json`. A generated result has no `weak` (the
desktop `RotationCandidateView.weak` defaults to false).

### 6.4 Health (`Health`, `healthReport`), one vault

```
{vault_id,
 counts: {logins, leaked, breached, reused, reuse_groups, weak, old, missing_2fa, abandoned,
          breach_unchecked, password_age_unknown},
 items: [{vault_id, item_id, revision, title, host|null,
          findings: ["leaked"|"breached"|"reused"|"weak"|"old"|"missing_2fa"],
          reuse_group|null, breach_count|null, abandoned, in_queue}],
 reuse_groups: [{id, members: [item_id]}],
 cards: [{item_id, title, last4, exp_month, exp_year, expired}],  // form-fill.md §15 (D118); additive
 checked_at: ms|null,          // last full HIBP check finished
 check: {state:"idle"} | {state:"running", done, total} | {state:"failed", code}}
```

### 6.5 Smaller results

- `rotation_learn_url` / `rotationLearnUrl`: `{other_host}` (true when the URL's host isn't one of
  the item's own hosts: the UI warns). Security review rule: `rotation.change_url`,
  `candidate.origin` and any quirk / discovery URL **never authorise a fill or widen where one
  goes**; `rotation_fill_values` and `fill_values which:"candidate"` decide only by the item's own
  URL rules and the D49 frame rules (M2), exactly like `fill_values`.
- `rotation_start` / `rotationStart`: `{attempt_id, revision}`.
- `rotation_fill_values` / `rotationFillValues` (**secret**): `{username|null, current|null,
  candidate}`.
- `match` / `matchWeb` entries (matches and siblings): `rotation: {in_progress, unconfirmed}`
  (`matches_json_with_rotation`).
- `fill_values` / `fillValues` with `which: "candidate"`: `{username, password}` where `password` is
  the candidate (`no_candidate` when there is none).
- WASM only, `hibpCheckStep()`: `{done, total, next_after_ms}` (§2 pacing: `next_after_ms` ≥ 3000,
  longer after a retryable error; `done == total` and `next_after_ms` = time until the 24 h re-check
  when idle).
- Other §3 kinds answer `ok` (WASM: `undefined`).
- WASM argument forms (pvault-wasm `VaultSession`): `rotationQueue(dayStartMs, vaultId?)` and
  `healthReport(vaultId?)` take an optional vault (absent = `Client::personal_vault_id`: the owned
  vault with the `hibp_decoy_key`, Keyring included, else the only owned vault other than the
  Keyring vault, else `vault_choice_required`; orchestrator 2026-11-18, data-model §4.1);
  `rotationGenerate(vaultId, itemId, url, topUrl, pageHints)` with `pageHints` a JS object
  `{passwordrules?, min_length?, max_length?}` or `null`; `rotationOutcome(vaultId, itemId, outcome,
  snooze?, reason?, works?)`; `fillValues(vaultId, itemId, url, topUrl, allowSibling, which?)`.
  The full HIBP check covers every vault's logins except D24 sensitive ones; its results live in the
  session (dropped on lock).
