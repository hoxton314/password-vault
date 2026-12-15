# Phase 6 review: extension side of the rotation queue (+ daemon/core/WASM additions)

Independent reviewer, 2026-11-18, worktree at `53d6329` (detached), change `b474ca8..53d6329`. Scope:
the extension's side panel (`src/sidepanel/**`), the worker's rotation service (`src/background/rotation.ts`,
`rotation-paired.ts`), the content task (`src/content/rotation.ts`, `rotation-form.ts`), the offscreen
glue (`src/offscreen/rotation-host.ts`, `hibp-pacer.ts`, the wait wrapper in `offscreen/index.ts`,
`vault-host.ts`), `src/platform/rotation.ts`, `src/shared/rotation-*.ts`, the rotation parts of
`messages.ts`, `senders.ts`, `index.ts`, `native-session.ts`, `paired-vault.ts`; the ordinary-autofill
additions (`which: candidate`, the Update suppression, Current / New (unconfirmed) rows, `vault.copyCandidate`);
the manifest permissions; and on the Rust side `rotation_pending_open` / `rotation_set_generator_policy`
(`crates/pvault-daemon/src/nm/rotation.rs`, `backend/rotation.rs`, `backend/health.rs`), core
`rotation::policy_from_json` and WASM `rotationSetGeneratorPolicy`. I read the code and the spec, not
the hand-off notes or commit messages. Requirements checked: rotation-agent §2–§3 and §10 (M1, M2, M4,
M5, M6, M14, "never discard a candidate silently"), PHASE6-IPC §3–§6, threat-model TM-R25–R29, TM-R42,
DC-7/DC-8, D24, D49, D53, url-matching §7.1.

Proof tests (each **passes** when the weakness is real; synthetic data only):

- `extension/e2e/review-p6e.test.ts` (5 tests; Chromium from `PLAYWRIGHT_BROWSERS_PATH`, the fake
  daemon of `e2e/fake-rotation.ts` for the paired cases, the real side panel page with a stubbed
  `chrome.runtime.sendMessage` for P6E-1): `PVAULT_E2E_FILES=review-p6e.test.js npm run test:e2e` with
  the env of `extension/README.md` (`PVAULT_EXT_HARNESS`, `PVAULT_WASM_PREBUILT=…/rot-wasm2`,
  `PVAULT_E2E_API_PORT`). All 5 pass at `53d6329`.

The existing unit suite (340 tests) passes unchanged at this commit.

## Findings

| Id | Sev | Where | What | Attack | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| P6E-1 | **high** | `src/sidepanel/index.ts:343-361` (`typedForm`: `wipeBytes(bytes)` right after `act` posts `req`), `:105-107` (`act`: `reauthFor = {…, retry: req}` keeps the same object), `:542` (`reauthForm`: `act(c, …, r.retry)` after the MP); core `client/rotation_generate.rs:175-207` (`rotation_save_typed`: only an empty password is refused) | Standalone, D24 sensitive login, "Type a password instead": the first `rotation.saveTyped` is refused `reauth_required` (WASM `gate`), the panel keeps the request for a retry, but its `password` array was zeroed as soon as it was posted. After the owner types the MP, the retry sends **N zero bytes**. They are valid UTF-8 (N × U+0000), not empty, not in HIBP, so core saves them as the candidate (`weak: true`, but `length` = the typed length, so the line looks right). "Fill and submit" then types N NULs into the site and "Rotated" makes them the vault password. | No attacker needed; it hits exactly the most valuable logins (D24). A site that accepts the value now has a password of NUL characters; with bcrypt-style hashing that stops at NUL it is effectively the empty password. The only signal is the generic "Weak: under 60 bits" note, which the owner who chose to type a password (because the generator couldn't meet the site's rules) is primed to accept. | `e2e/review-p6e.test.ts` "P6E-1": the panel page with standalone answers: type `Correct-Horse-Battery-9` → `reauth_required` → MP → the second `rotation.saveTyped` carries 23 bytes, all 0, and the weak note shows. | Don't keep secret-bearing requests for a retry: on `reauth_required` for `rotation.saveTyped`, re-open the typed form (empty) after the MP, or keep the typed value only in the input until the request is answered and wipe after. Belt and braces: core `rotation_save_typed` (and the generator path) should refuse control characters (C0, DEL, C1) like the generator never emits them. |
| P6E-2 | medium | `src/content/rotation.ts:105-117` (`requestSubmit` / `button.click()` with no check of the submission target), `src/content/rotation-form.ts:339-352` (`submitterFor`) | M2 checks the origin of the document the values go **into**, but not where the form **sends** them. "Fill and submit" auto-submits a form whose `action` (or the button's `formaction`) is another origin, with the current and the new password. With ordinary autofill the owner clicks the page's submit button themselves; here the extension does it, in the same click that fills. | Script-less HTML injection on a matched host (a CSP-protected site with a stored-markup bug, an injected `<form action=//attacker/>` in user content, or the DC-7 attacker class of P4A-1/2) gets both passwords posted to its own server by the extension's submit. Also catches benign mistakes (a cross-origin SSO change form the owner thought was local). | `e2e/review-p6e.test.ts` "P6E-2": a change page on the item's host whose form `action` is `https://other.example.test/collect`; one click → the submit carries `old` = current, `new` = candidate, and the item is marked `submitted`. | Before writing anything, resolve the submission URL (`button.formAction` if the button has one, else `form.action`) and refuse unless its origin equals `location.origin` (or, if the owner wants it, a host the item lists); refuse `formtarget`/`target` other than `_self`; report `submit_elsewhere`. In the no-`<form>` case there is nothing to check, so require that case to be a page script's own button (see P6E-4) or skip the auto-submit there. |
| P6E-3 | low | `src/content/rotation.ts:106-115` (`fired` via the extension's own capture listener on the form), `src/background/rotation.ts:489` (any result but `submitted` / `unknown` → error, no `rotation_submitted`), `src/sidepanel/text.ts:98`, `src/sidepanel/index.ts:494-505` | The submit is detected by a listener the extension adds on the form. A page listener earlier in the capture path (`document`/`window`, capture) that calls `stopImmediatePropagation()` takes the event, sends the values itself, and the extension reports `form_invalid`: "refused the new password before sending it, so nothing was submitted". The attempt stays `candidate_saved` and the panel offers "Stop and keep the old password" ("the candidate was never typed into the site"). The same wording follows `type_changed` and the `field_*` refusals that happen after the writes, although by then the page has seen the candidate (input events). §2.6 step 4 treats "might be live" as `submitted`. | A page (hostile or just odd) on the matched host changes the password while the panel says nothing was sent; the owner stops the attempt believing the old password is still valid and is locked out until they dig the candidate out of history (it is kept as `unused_candidate`, so nothing is lost, but the UI steers the wrong way). | `e2e/review-p6e.test.ts` "P6E-3": capture listener on `document` stops the submit and records the form data → the page has `{old: current, new: candidate}`, the panel says "…before sending it…", `rotation_submitted` isn't sent, `sub_step` stays `candidate_saved`, "Stop and keep the old password" is offered. | Once any value has been written, never report "nothing was sent": treat `form_invalid` / `type_changed` / a refusal after the writes as "might be live" (send `rotation_submitted`, show the unconfirmed resolution), or at least drop the "never typed into the site" wording after a fill and offer "The site refused it" (rejected, fresh candidate). A page can always run its own listener before ours, so `fired === false` is never proof of "not sent". |
| P6E-4 | low | `src/content/rotation-form.ts:346-351` (no-`<form>` case: first visible, enabled `button`/`input[type=submit]` in the smallest box holding the fields, any `type`), `src/content/rotation.ts:116-117` | Without a `<form>`, "Fill and submit" clicks the first button in the container, whatever it is: a "Show password" toggle (very common next to password fields), "Cancel", "Generate", "Delete". It then reports `submitted`, so the attempt moves to `submitted`/unconfirmed although nothing was submitted. A show toggle also turns the just-filled new-password field into a text field (cleared in the same task, so not painted). | Benign layouts (SPA change forms without `<form>`, eye toggles) make the one-click flow click the wrong control; a page can choose which control the extension clicks. The owner then has to resolve an "unconfirmed" change that never happened, or the click does something destructive on their account. | `e2e/review-p6e.test.ts` "P6E-4": `div` with old/new/confirm and a `type=button` "Show" before "Change password" → Show clicked, Change not, the new field is `type=text`, `sub_step` = `submitted`. | In the no-form case only click a `button` whose `type` is `submit` (or absent) **and** whose text/`aria-label` reads as a change/save/update/submit action, last in document order after the fields; otherwise answer `no_submit` and let the owner click the page's own button (then "I submitted it" in the panel → `rotation_submitted`). |
| P6E-5 | low | `src/content/rotation.ts:58-71` (`watchTypes`: MutationObserver, runs after the task), `:100-104`, `:118-122`; `src/sidepanel/index.ts:366-377` | M5: "a type change after the fill clears the field **and flags the attempt for a fresh rotation**". The clearing is there (synchronous re-check before submit, the observer after), but nothing flags the attempt: after `type_changed` the same candidate stays `candidate_saved` and "Fill and submit" is offered again with it. A type change made during the submit dispatch (the page's submit handler) is seen only by the observer, whose `typeChanged` is never read: the result is `submitted`, no flag. | A page that switches the new-password field to `type=text` (to put the candidate on screen for a recorder, or simply reads it) gets the same candidate again on the retry, which then becomes the account's password. | `e2e/review-p6e.test.ts` "P6E-5": the page turns the new field into text on input and records the value → `type_changed`, the page has the candidate, no `rejected` outcome, `has_candidate` still true, Fill and submit enabled, a second click fills the same candidate again. | On `type_changed` (and on an observer hit within the watch window, reported back to the worker) retire the candidate: `rotation_outcome rejected` (history `rejected_candidate`, back to Generate) before anything else is offered, and say why. |
| P6E-6 | low | `src/background/fill.ts:386-399` (`copyCandidate`), `src/popup/item.ts:73`, `src/popup/matches.ts:193-205`, `src/shared/rotation-autofill.ts:39-41`; core `rotation/view.rs:86-94` (`shown_unconfirmed` is true at `submitted`/`verifying` even for an attempt started here) | M4: the new password is "never on the clipboard … during the change". `vault.copyCandidate` copies it from the popup's "New (unconfirmed)" row whenever the item is shown unconfirmed, which by §4 includes `submitted` and `verifying` of the attempt in progress, i.e. right after Fill and submit, before the owner confirms. §2.6 step 8 offers both passwords to **autofill**, not to copy. The copy is also allowed only where the fill checks pass (copy-only frames are refused), so it adds clipboard exposure (TM-R24) without adding a place the candidate can go. | Clipboard readers (X8/X9 class, clipboard managers, sync) get the new password during the change; the spec ruled that out for exactly this window. | Code reading (chain: `shown_unconfirmed` → `rotation.unconfirmed` → `fillChoices` → popup row → `copyCandidate` → `copyText`). | Drop `vault.copyCandidate` (fill only, as §2.6 step 8 says), or allow it only for an item that is unconfirmed **and** not started here (the crashed-browser case), and get the owner's decision recorded as a spec change to M4. |
| P6E-7 | info | `src/offscreen/index.ts:104-107` (every handler but lock/clipboardClear/paired.state awaits `hibp.settled()`), `src/offscreen/hibp-pacer.ts:248-260`, `src/offscreen/vault-host.ts:114-148`; WASM `js/ext.rs:493-511` (`lock` while busy: keys dropped when the running call ends) | Standalone HIBP pacing: (a) every offscreen handler, including `match`/`fillValues` for ordinary autofill and the rotation fill, waits for an HIBP request in flight; a slow or stalled `/v1/hibp/ranges` (30 s transport deadline) stalls autofill for up to 30 s per step during the full check. (b) A lock during a step returns at once, but the session (keys) is dropped only when that request finishes (≤ 30 s). Both existed for other long calls; the pacer makes "a call in flight" the normal state for minutes after every unlock. Stopping on lock is correct (`stop()` in `wipe`, `locked` ends the run). | Availability only for (a); (b) widens the post-lock window in which the keys are in WASM memory from "rarely" to "often", bounded by 30 s. | Code reading. | Give the HIBP step its own, shorter deadline (e.g. 10 s) and let fill-path handlers jump the queue (or run the step only while no fill is pending); for (b), abort the in-flight HIBP fetch on lock (an `AbortController` the transport exposes to `wipe`). |

## Concerns for the owner (decisions or spec choices that look risky; not findings)

- **`vault.copyCandidate`** (P6E-6) reads as a deliberate addition; it contradicts M4 as written. Decide
  whether "during the change" ends at submit; if the copy stays, M4 needs the amendment.
- **`rotation_set_generator_policy` "started here"** blocks the presets for an attempt the desktop
  started (`RotationGenerate` / `Start` on the desktop connection) and after any NM reconnect / worker
  restart, so the panel shows presets that then fail with `not_started_here`. Safe direction; the UX
  will surprise. The extension also sends the "At most 16" preset as the four default classes +
  `max_length: 16`, not the `{"max_length": 16}` PHASE6-IPC §3 lists (harmless, but the doc and the
  code differ).
- **Learned change URL on another host** is navigation only (M2 holds: `rotation_fill_values` and
  `fill_values which:"candidate"` decide by the item's own rules), and `rotation_pending_open` returns
  it as is. It can be set by anyone who can write the item (another device, a member of a shared vault)
  and is opened by the desktop's "Open" with no "other site" warning at open time (the warning shows only
  when the owner stores it from the panel). A phishing page there can't get a fill, but it can ask for a
  typed password. Consider showing the other-host warning on Open too.
- **Sticky card**: after a navigation the card stays (so Open steps work), and "This is the page" /
  "Remember this page" act on whatever page the tab is on now, including one reached through redirects
  the site controls. The `other_host` warning appears only after the URL is stored.
- **A shadowing native host** (TM-R42 residual, X9) can inject `rotation_open` and answer
  `rotation_pending_open`, so it can open any https tab in the foreground with no gesture. Same class as
  the already-accepted value relay; noted because it is a new page-opening primitive.
- **"unknown" ⇒ submitted**: when the change document is gone before the fill message lands (a
  navigation between `rotation_fill_values` and the send), the worker records `submitted` although
  nothing was filled. Conservative (the owner resolves an unconfirmed change); fine, but the panel could
  say "probably not submitted" in that case.

## What I checked and found sound

- **Sender checks**: `/sidepanel.html` is a page kind of its own, not web-accessible; it may send only
  `state.get`, `vault.reauth` and `rotation.*`; the popup only `rotation.panel`; content scripts only
  `content.rotationForm`; parsers are exact-key (`hasExactly`) for every `rotation.*` request and
  content message. A content script or page can't drive Generate / Fill / outcomes. The content listener
  accepts rotation messages only from our worker (`sender.id`, no `tabId`).
- **M1 / DC-7 / DC-8**: Fill and submit is one panel click → `rotation_fill_values` for the reported
  frame's URL (browser-set `sender.url` / `tab.url`, never the panel's or the page's word) → one
  `sendToDocument` with that `documentId` → one synchronous content task (re-check `location.origin`,
  all-or-nothing visibility/`type`/enabled checks before any write, fill, submit, clear). A navigation in
  between makes the send fail; a same-document `pushState` can't change the origin. A cross-origin frame
  goes through the D49 checks in the vault (copy-only refused); `rotation_fill_values` never fills a
  sibling (daemon `fill_checks`, WASM `fill_parts(…, false)`).
- **M2 for URLs that only navigate**: the panel's Open takes the step from `rotation_current` of the tab
  (https only), Up next uses the queue's host through a strict host regex, `rotation_pending_open` is
  https-only in the parser; none of them reaches a fill decision. `rotation_learn_url` takes the tab URL
  from the browser.
- **The new password in the panel and the worker**: the panel never receives it (views carry length,
  bits, flags); no logging in any rotation file; the dev-only `data-pvault-rotation` marker carries a
  result code. The typed password is sent as bytes, zeroed in the panel, the worker
  (`handlePage` `finally`) and the offscreen glue; paired, it becomes a JSON string (documented residual).
- **D24 on every candidate path**: `rotation_fill_values` / `rotationFillValues`, `fill_values` /
  `fillValues` with `which:"candidate"` (popup fill, in-page "New (unconfirmed)" row, Verify,
  `copyCandidate`), `rotation_save_typed` / `rotationSaveTyped`, and `rotated` / `resolve candidate`
  outcomes all go through the daemon's `confirm_sensitive` / the WASM grant.
- **Ordinary autofill additions**: the candidate row is offered only for `rotation.unconfirmed` (the
  worker re-checks `whichOffered` against a fresh `match`, and `fillFrame` allows `which` only with mode
  `match`); the inline iframe is fixed-size, so the extra row leaks nothing to the page; the Update
  prompt is suppressed only for an `update` decision on an `in_progress` item.
- **Generator policy**: daemon and WASM both run core `policy_from_json` (exact keys, printable ASCII
  sets, ≤ 8 sets, `max_consecutive` ≥ 1, `resolve_policy` must succeed, so the 12-char / 64-bit floor
  holds, and the generator applies the floor again at generation); only for the item whose current
  attempt this connection/session started (`started_by(attempt, conn)` with the request's connection,
  tested across connections in `nm_paired`). The panel sends only a preset id; the worker builds the map.
- **`rotation_pending_open`**: taken once, only if the target is still the same item, `null` for an item
  the peer can't see, cleared when no extension was connected (`push_open`), cleared by lock; the
  `rotation_open` event is acted on only on an authenticated, ready connection and carries nothing.
- **HIBP pacing**: one step at a time, ≥ 1 s between steps (the WASM's own 3 s floor applies), stopped
  in `wipe` and on a `locked` answer, a step from an older run schedules nothing; nothing is logged;
  paired mode runs none.
- **Manifest**: `sidePanel` (per-tab `setOptions`, no default path; opened only from the popup button or
  the action's context menu, both user gestures) and `contextMenus` (`contexts: ["action"]` only) add no
  host access.

## Resolution: P6E-1..P6E-7 + lead items (p6-fix, 2026-11-18)

Decisions by the project lead (2026-11-18), recorded in `docs/spec/rotation-agent.md` §10. The proof
tests in `extension/e2e/review-p6e.test.ts` keep their ids and now assert the fixed behaviour (P6E-2
also covers a button `formaction`, P6E-5 also a type change during the submit). Unit tests in
`test/unit/rotation.test.ts`, `rotation-autofill.test.ts` and `transport.test.ts`; Rust tests in
`crates/pvault-daemon/tests/{nm_paired,rotation_ipc}.rs` and `crates/pvault-native/src/ipc/rotation.rs`.

| Id | Status | What changed |
|---|---|---|
| P6E-1 | **Fixed** | `src/sidepanel/index.ts`: a request that carries a secret (`rotation.saveTyped`) is never kept for a retry. On `reauth_required` the panel asks for the master password, then reopens the typed form, empty, with "Confirmed. Type the new password again."; the owner types it again. Regression: after the re-auth nothing is resent by itself; both requests carry the typed bytes, and no request carries an all-zero password (the stored candidate is never a zeroed string). The core-side refusal of control characters (the review's belt-and-braces) is not built: not decided, no spec text. |
| P6E-2 | **Fixed** (lead decision 1) | `src/content/rotation.ts` / `rotation-form.ts`: before anything is written the submit target (the submit button's `formaction` if it has one, else the form's `action`, resolved) must be on the filled document's origin (`javascript:` / opaque origins never are). Else `submit_elsewhere`: nothing written, nothing recorded as submitted, the panel says "This form sends your password to another site; change it by hand". The form's IDL members (`action`, `elements`, `noValidate`, `requestSubmit`, the listener calls) are reached through the prototypes, so a control named `action` can't shadow the check. Follow-up (lead, 2026-11-18, rest of P6E-2): the submit must also stay in the same browsing context (the button's `formtarget`, else the form's `target`, else `<base target>`: empty or `_self`, or `_top` / `_parent` in a top-level document), else the same `submit_elsewhere` refusal (lead, 2026-11-18); `submitsInPlace` reads the attributes through `Element.prototype`, so a control named `target` can't shadow the form's. Regression pages `/formtarget`, `/form-target` (with a shadowing control), `/base-target` in the P6E-2 e2e test. |
| P6E-3 | **Fixed** | After the writes the panel says only what is known: `form_invalid` = the form's own validation stopped it (checked with `:valid` before `requestSubmit`): "The new password was typed into the page, but the page's form refused it (its own checks), so the form wasn't sent. The fields were cleared."; `submit_unseen` = the form was valid but our submit listener never saw the event (a page listener took it): "… the page handled the submit itself, so the extension can't tell whether it was sent. … Check on the site whether the password changed." Neither records `rotation_submitted` (wording only, as decided); the attempt stays `candidate_saved`. |
| P6E-4 | **Fixed** (lead decision 2) | `submitterFor` returns only a real submit control (`button[type=submit]`, a `button` with no or an unknown type, `input[type=submit]`), enabled and visible, of the fields' own form; no `<form>` or no such control → `no_submit` before any write: "Submit button not found: change it by hand". Nothing else is ever clicked. |
| P6E-5 | **Fixed** (lead decision 3) | A type change after the fill (`type_changed`) or during the submit itself (`type_changed_submit`, the observer's pending records are taken right after `requestSubmit`, plus a direct `type` check): the field is cleared, the worker records `rotation_outcome {outcome: "abandon", reason: "type_changed"}` (the candidate goes to history as `unused_candidate`, rule 4), then `rotation_start` (a new attempt, so the item stays on the card), so "Fill and submit" is gone and the next Generate makes a fresh candidate. `rotation_submitted` is never sent. The during-submit text says the form may have sent the candidate and to check the site (it is in the item's history). **Choice:** the new `rotation_start` right after the abandon (without it `rotation_current` no longer offers the pending item, so the panel couldn't Generate on that page). |
| P6E-6 | **Fixed** (lead decision 4) | `vault.copyCandidate` removed (message, sender allowlist, router, `FillService.copyCandidate`); the "New (unconfirmed)" row's quick view has no password copy row (Alt+P does nothing there) and says "The new (unconfirmed) password is only filled, never copied." M4 holds as written. Docs: `docs/DESIGN-IMPLEMENTATION.md` (board 19), `docs/PHASE6-UI-HANDOFF.md` ("Ordinary autofill"), `extension/README.md`. |
| P6E-7 | **Fixed** (+ lead item) | (a) `withHibpWait` (`src/offscreen/hibp-pacer.ts`): each offscreen handler waits for an HIBP step in flight at most `HIBP_WAIT_MS` (5 s, its own timer), then answers `busy`; it never runs on a busy session and never hangs. (b) The lock path never waits; `VaultHost.wipe` now aborts every API request in flight (`transport.abortAll`, an `AbortController` per exchange combined with the 30 s deadline) before it locks the session, so the WASM's running call ends and the keys are dropped at once; the worker still closes the offscreen document afterwards. Fill-path handlers don't jump the queue (not decided). Unit tests with a stuck step and a stuck fetch. |

Lead items and the owner concerns above:

- **`rotation_set_generator_policy` "started here"** (lead decision 5): also accepted when the item is
  the desktop's recorded open target (`RotationOpen`, what `rotation_current` offers the connection
  first), on any paired connection; `not_started_here` otherwise. `nm_paired` test: another connection
  is refused, then accepted once the desktop opens that item, refused again when the target moves to
  another item.
- **"At most 16 characters"** is now PHASE6-IPC §3's `{"max_length": 16}` (core's `policy_from_json`
  test builds it); unit test pins both preset maps.
- **Desktop `SetGeneratorPolicy`** (`crates/pvault-daemon/src/backend/rotation.rs`) runs the same core
  `rotation::policy_from_json` as the NM / WASM kind: `GeneratorPolicyView` has `deny_unknown_fields`
  (a request with an extra key doesn't decode; the daemon answers it `Unsupported` and stores nothing),
  and a map the generator can't build → `ErrorCode::Rotation` `invalid_generator_policy`.
  `rotation_ipc` test: under the floor, a non-ASCII set, an empty set, `max_consecutive` 0, 9 sets are
  refused with nothing stored; both presets and `None` pass. Note: `deny_unknown_fields` makes a future
  key in this map a protocol change (the IPC's "new struct fields with a default" rule no longer
  applies to this one struct), same as the NM side's exact keys.
- **Sticky card** ("This is the page" / "Remember this page" on a page reached since): refused with
  `page_changed` ("The tab is on another page now. Check the page, then try again."). The panel sends the
  URL it showed the button for (`PanelView.pageUrl`, the browser's tab URL), and "Remember this page"
  stores only the URL "This is the page" confirmed.
- **Candidate copy in a copy-only (D49) frame**: moot after P6E-6; "New (unconfirmed)" is fill-only,
  never copied, noted in `docs/DESIGN-IMPLEMENTATION.md` and `docs/PHASE6-UI-HANDOFF.md`.
- Not changed (no decision): the other-host warning on the desktop's Open, the shadowing native host
  (TM-R42 residual), "unknown ⇒ submitted" wording.
