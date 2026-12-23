# Phase 6 UI handoff: rotation queue and vault health (board 19)

For the **Linux desktop session** (`crates/pvault-desktop`) and the **extension session**
(`extension/`). The logic, IPC, native messaging and WASM are built on branch `phase6-rotation`;
nothing in this note needs new logic. Contract and every JSON shape: `docs/PHASE6-IPC.md` (§1 desktop
IPC, §3 native messaging, §4 "unconfirmed", §5 WASM, §6 shapes). Spec: `docs/spec/rotation-agent.md`
§2–§3 and §10. Board: 19 R-Rotation on the design canvas (Tweaks `screen`: Queue · open the page /
extension filled / confirm outcome / 20 done today, Health · overview / reused).

## Rules both UIs keep (security reviews 1 and 2, owner answers 2026-11-18)

1. **Fill + submit is one atomic click in the extension's side panel** (M1, DC-7). The desktop never
   triggers a fill, and nothing fills without that click. No touch for rotation fills (D53).
2. **Never treat `change_url`, a candidate's origin, a quirk/discovery URL or the desktop's open target
   as permission to fill.** Fills decide only by the item's own URL rules + D49 frames (the daemon /
   WASM enforce it; the UI must not work around a `no_match` / `copy_only` by offering another path).
3. **The new password is never shown during the change** (M4) and never on the clipboard. No reply
   except the extension's fill calls carries a password.
4. **A candidate is never discarded silently.** Abandon / skip / account closed on an item shown as
   *unconfirmed* are worded "The new password was never submitted" (§10); the candidate still goes to
   history.
5. Saving a learned change URL whose answer says `other_host: true` shows a warning ("This page is on
   another site than the login. It's only used to open the page; it never fills there.").
6. Sensitive (D24) items: confirming a rotation or picking "the new one works" asks for the master
   password (desktop D24 gate; extension: the daemon's prompt in paired mode, the re-auth grant
   standalone).

## Desktop (board 19, `crates/pvault-desktop`)

Sidebar: a **HEALTH** group with **Rotation queue** (count = `ready` + `waiting` + `needs_you` lengths,
without the entries set to "Never ask again"; asked for on unlock and on every change, so it is never
stale (D123); amber) and **Vault health** ("5 lists"). The existing `View::NeedsRotation` becomes the queue screen.
Footer as board 19 (connection, "Extension paired · Edge on Linux" from the paired-browsers list).

### Queue screen (`RotationQueue { vault_id: None, day_start_ms }`, refresh on `Event::RotationChanged`)

- Header: "ROTATION QUEUE · ordered by importance", "**{progress.rotated} of {progress.total}
  rotated**" + bar; ring "**{rotated_today} of {daily_goal} today**", "about {median_attempt_ms} each"
  (omit the line when null). `day_start_ms` = local midnight. Daily goal editable in Settings or a
  small menu → `SetRotationDailyGoal`.
- **Card** = first `ready` entry (or the one the owner picked): initial tile, title, `username · host`,
  badge "#{position} · {category label}". Four steps (board):
  1. **Open the change-password page**: subtitle = first plan step URL (`RotationDiscoveryPlan`).
     Button **Open** (Enter) → `RotationOpen`. `ExtensionNotConnected` → inline "No paired
     browser is connected. Open your browser, or copy the link." + a copy button for the URL (D123: any
     paired browser, not only our extension). Opening doesn't start the
     attempt: the extension does. When the first URL is a learned one on another host (`other_host`
     on the plan's `learned` step), the step shows rule 5's warning and the button reads **Open
     anyway**.
  2. **Generate the new password**: subtitle "{length} characters · ≈ {entropy_bits} bits · not in
     use yet" after success. Button **Generate** → `RotationGenerate { base_revision }` (starts the
     attempt if pending). Errors (also for a typed password, below): `Network` → "Couldn't check the new password against breach lists.
     Nothing was saved. Retry"; `Rotation` with a policy code (`below_floor`, …) → offer the presets
     (alphanumeric, max 16) as `RotationAction::SetGeneratorPolicy` and retry; `Conflict` → refresh.
     `page_rules_ignored` / `override_status: invalid` → a short note.
  3. **Fill it in your browser**: **status line only, no button** (owner answer Q4, a board deviation):
     "On the site's change page, enter the old and the new password and save. If your browser offers to
     fill the new one, let it." Done when `sub_step` is `submitted`/`verifying`.
  4. **Confirm it worked**: outcomes row (board): **Rotated** (R) → `Confirm`; **Skip for now** (S) →
     `Skip{day|week|month|never}` (a small menu); **Account closed** (C) → `AccountClosed{closed|
     abandoned}` (abandoned: suggest a random password first, §3.1); **Site broken** (B) →
     `SiteBroken`. Plus "The site refused it" → `RejectCandidate` (back to step 2). Text: "Until you
     say how it went, both passwords are kept."
- Card extras (not on the board, spec): **sub-task checklist** when `subtasks` (§2.7: "Set up 2FA
  again: its secret was in the exported file" / "Review the note"), dismiss → `DismissSubtask`; **D37 reminder** on
  pinned items after Rotated ("Update this password's copy in the Google and Apple password
  managers"); "another item with the same password was rotated" hint when `reuse_group_size` drops (§3.2).
- **Up next** list: following `ready` entries, "#n", title, `why[0].label`.
- **Unconfirmed banner** for each id in `unconfirmed`: "Unconfirmed password change: try the new
  password on the site". Actions: **New one works** → `ResolveUnconfirmed{candidate}`, **Old one still
  works** → `ResolveUnconfirmed{current}`, "Never submitted" → `Abandon`.
- **Waiting** (snoozed / retry later, with dates), **Never ask again** (its own list, D123; "Ask again
  tomorrow" → `Skip{day}`) and **Needs you** (site broken 3 times; "Try again" → `Start`) sections,
  collapsed.
- **Open item** (D123) on the card, the unconfirmed banner and every row of these sections. "Open
  rotation queue" on an item opens this screen at that item: on the card when it is ready, else its
  section opens and a line says why it waits.
- **Change several at once** (§2.0 step 2): multi-select in the list → `RotationBulk` with Skip /
  AccountClosed / Pin ("Put first" / "Normal order") / SetCategory; per-item: the same pin, category
  override (`SetCategory`, show
  `category_override_invalid`), learned URL (`SetChangeUrl`, warn on `other_host`).
- **20 done today** (board state): when `rotated_today ≥ daily_goal`: "{n} done today.", one sentence
  from the data ("{remaining} left … at this pace, done in {estimated_days_left} days"; only claim
  "Mail, banking and both identity providers are rotated" if no tier ≤ 2 entry remains), **Keep
  going** / **Done for today**.
- Empty state: "Nothing to rotate." Discovery summary (§2.4) as a small footer in health and
  queue, once a page was found: "Change-password pages found: n remembered from last time, n from a
  public list, n from the site itself, n by hand. Finding one usually takes {median_locating_ms}."

### Health screen (`HealthReport`, refresh on `Event::HealthUpdated`)

- "VAULT HEALTH · checked {checked_at, relative}" (`check.state`: running → "checking {done}/{total}";
  failed → "couldn't check the breach lists · Check now" → `HealthCheckNow`); title "{counts.logins}
  items checked".
- Five cards (board): **Leaked** = the items that are leaked or breached, each counted once, so the
  card, the title and the list agree (D123; owner answer Q5: merged, split shown inside: "n items ·
  n in a breach list · n imported from a plain file"); **Reused** (`reused`, "same password in
  more than one item"); **Weak** ("under 60 bits"); **Old** ("unchanged for 3 years or more");
  **Missing 2FA** ("site offers it, item has no code or passkey"). Each card opens its list.
- "Fix in this order" box and **Start with leaked** (Enter) → `HealthAddToQueue` for the leaked list,
  then the queue.
- Lists: rows from `items` with that finding; **Open item** (D123) and "Add to rotation queue" per row / per list →
  `HealthAddToQueue { reason }` (`breached`, `reused`, `weak`, `manual`). **Reused** groups by
  `reuse_groups` with "Rotate these {n}" and the note "Grouped by shared password, compared on this
  computer only. The server never learns which items match." Abandoned items (`abandoned: true`) show
  low priority. `breach_unchecked` (sensitive items, no breach check) noted in the leaked list footer.

## Extension (`extension/`): rotation side panel and autofill changes

Paired mode: native-messaging kinds (`PHASE6-IPC.md` §3); standalone: the same-named WASM methods (§5),
identical JSON (§6).

- **`rotation_open` event** (no payload) → call `rotation_pending_open`; when it returns
  `{vault_id, item_id, url}` with a `url`, open that URL in a **new tab** (navigation only: it never
  authorises a fill, M2; fills still go through `rotation_fill_values`' checks). It is taken once (a
  second call is `null`). Then call `rotation_current {url, top_url}` for the active tab (also on tab
  activation and navigation) and open the side panel when it returns an item.
- **Side panel card** (board 19 card, extension side): title, host, plan steps with "Open" per step
  (navigate the tab; record `rotation_record_discovery {found_by: step.kind, locating_ms}` when the
  owner says "This is the page"; offer `rotation_learn_url` for steps 3–5, warn on `other_host`).
  Sign-in uses ordinary autofill (`rotation_set_sub_step signing_in` optional).
- **Generate**: `rotation_start` (if not started) then `rotation_generate {url, top_url, page_hints}`
  with `passwordrules` / `minlength` / `maxlength` from the detected new-password field (ignore
  `pattern`, not built). Show length/bits only. Errors as on the desktop (`network` → retry, nothing
  saved).
- **Fill and submit** (one click, the panel only, never in-page, M1/DC-7): `rotation_fill_values`
  then, in one content-script task addressed by `documentId` with the origin re-check (M2/DC-8):
  current → old field, candidate → new + confirm, submit; then clear the fields (M6) and
  `rotation_submitted` (retry until `ok`). Secrets only into visible, enabled `input[type=password]`;
  a type change after the fill clears the field (M5). Extension review fix round (lead decisions
  1–3, 2026-11-18; `docs/spec/review/phase6-extension.md`): the form must submit to the filled
  document's origin (`formaction` / `action`) and in the same browsing context (`formtarget` / `target` /
  `<base target>`), else nothing is filled and the panel says "This form
  sends your password to another site; change it by hand"; the submit goes only through a real submit
  control of the fields' own form, else "Submit button not found: change it by hand"; after a type
  change (after the fill or during the submit) the candidate is set aside with `rotation_outcome
  {outcome: "abandon", reason: "type_changed"}` (to history, rule 4) and the next Generate makes a fresh
  one. Show a *suggestion* from the result page
  (success text, an error near the field, navigation away); the owner decides via the outcome buttons
  (`rotation_outcome` rotated / rejected / skip / site_broken / account_closed / abandon / resolve).
- **Verify** (offered): sign out and in with `fill_values … which: "candidate"`.
- **Ordinary autofill** (*built*, extension rot-autofill): "New (unconfirmed)" is **fill-only, never
  copied** (lead decision 4, P6E-6; M4): no candidate copy anywhere, so none in a copy-only (D49)
  frame either, where only the Current row is offered. Suppress the "Update password?" prompt for a match whose
  `rotation.in_progress` is true (§2.6). When `rotation.unconfirmed`: offer both passwords, labelled
  "Current" / "New (unconfirmed)", the latter via `which: "candidate"`.
- **Standalone HIBP** (*built*, `src/offscreen/hibp-pacer.ts`: the offscreen document paces it): the background script calls `hibpCheckStep()` after unlock and then again after
  `next_after_ms`; nothing else paces it.

**Status, rotation side panel (rot-panel agent, 2026-11-18; `extension/README.md` "Rotation (Phase 6)"):**
- Built: `rotation_open` → `rotation_pending_open` (lead decision: the desktop's open target, opened in
  a new tab) → `rotation_current`; `rotation_current` on tab activation and navigation, per-tab panel +
  "↻" badge, popup "Continue rotating <title>", action context menu "Open rotation panel" (Q1).
- Built: the card (title, `username · host`, category badge, four steps with the current one
  highlighted), Open per plan step, "This is the page" (`rotation_record_discovery`), "Remember this
  page" for steps 3–5 with the `other_host` warning; Generate with the change form's `passwordrules` /
  `minlength` / `maxlength` (`pattern` ignored), `network` → retry, policy codes → the presets
  (`rotation_set_generator_policy`, lead decision b) and "Type a password instead" (Q8: masked, panel
  only, weak warning, breach refusal); Fill and submit (one click, one task by `documentId`, origin
  re-check, M5/M6, `rotation_submitted` retried until ok, a suggestion); outcomes incl. the unconfirmed
  wording; Verify (`fill_values … which: "candidate"`); D24 per rule 6; standalone Up next (Q2 b: Start →
  `rotationStart` → `https://<entry host>/`).
- Not built: dismissing the §2.7 sub-tasks from the panel (no NM / WASM kind; shown as read-only
  lines), the queue position in the badge ("#n" needs the queue; the panel shows the category only),
  the D37 reminder and "group partner rotated" hint (desktop card extras).

## Typing a password by hand (rotation-agent §2.5, owner Q8 2026-11-18)

When the generator can't meet a site's rules (`below_floor` etc.) the card offers the presets **and**
"Type a password instead". It's typed **only in the desktop window or the extension side panel, never
in the page**, in a masked field: desktop `RotationSaveTypedCandidate`, extension `rotation_save_typed`
/ `rotationSaveTyped` (with `url`, `top_url`). Same path as a generated candidate: breach-checked (a
hit is refused: "This password is in a breach list. Pick another." with no override), saved and acked
before any fill; no length floor. The answer has `length`, `entropy_bits` and `weak`: show the
estimate and, when `weak`, "Weak: under 60 bits. Use it only if the site allows nothing better." D24
sensitive items ask for the master password first.

## Not built
- HTML `pattern` on the new-password field (§2.5; spec gives no rule).
- "Has a stored card" tie-breaker in the order (no link between card items and sites).
