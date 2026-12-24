# Form fill: the field classifier (phase F1)

Status: **built in F1, 2026-11-19** (branch `f1-classifier`; open choices in internal development note). Implements D68. Research and sources:
`docs/spec/research/form-fill.md` (§1–2 label inference, §7 scoring model and corpus). Proposal:
internal development note. Later phases (F2 corrections, F3 addresses, F4 cards, F5 recipes) extend
the same record and model; this file covers logins, one-time codes, new passwords and save capture.

## 1. Rules that don't change

The classifier only decides **which already-allowed value goes into which field**, and which typed values
a submit carries. The page controls everything the classifier reads (labels, layout, headings), so a
label is never a security boundary:

- Origin binding (D7, url-matching §7.1), https-only (D39), cross-origin frames copy-only unless the item
  allows the frame (D49): unchanged, decided in the worker / core matcher, never by the classifier.
- Fills start only from a user action (P4A-3, TM-R27), go only into visible, uncovered fields
  (`fill-visibility.ts`, TM-R25), all or nothing, and only after the `location.origin` re-check (DC-8):
  unchanged. A field the classifier calls `username` still has to pass the visibility check.
- Save capture counts only trusted user actions and typed or vault-filled values (P4A-2,
  `provenance.ts`): unchanged.
- The icon appears on every login and one-time-code field the same way whatever the lock state or
  matches (P4A-3): unchanged; the classifier only changes *which* fields count as login/OTP fields.
  **Amended (owner 2026-11-19, D68 F2):** a correction (§10) may make the icon differ locked vs unlocked
  on that one field; accepted.

## 2. Where it runs

```
content script (each frame)                 service worker              offscreen document (WASM)
  DOM + layout reads → PageRecord  ──content.classify──▶  checks sender  ──classify──▶  pvault-core
  caches classes per <input>        ◀──────────────────  relays result  ◀───────────  formfill::classify
```

- **Feature extraction** (DOM, layout, visible text) is in the content script, because only it sees the
  page. It produces a plain `PageRecord` (§3). **Scoring** is `pvault_core::formfill::classify`
  (rule: all matching logic in the core), exposed by `pvault-wasm` as `classify_form(json) -> json`, a
  pure function with no session, keys or vault data.
- **Both modes, any lock state** (architecture decision, **orchestrator 2026-11-19, owner D68**). The
  classifier needs no vault, so the worker serves `content.classify` in standalone and paired mode
  (D65) alike, and while locked, once the browser is set up (`no_device` answers nothing). Conditions:
  - the classify path is **pure and stateless**: it touches or creates no vault, session or device
    state, and never makes the offscreen document "unlocked";
  - a **lock still closes** whatever offscreen document exists, exactly as TM-R19 / crypto §11 say;
    only a *later* classify request may create a new one, so a classify-only document is always fresh
    after a lock, never the key-holding one kept alive;
  - while locked that document holds **no keys, session, device state, matches or pending save**; the
    save stash still refuses while locked. Review A C3 is amended accordingly
    (`docs/spec/review/phase4-extension-a.md`; e2e `save.test.ts` C3);
  - the request carries **only the PageRecord** (no values, no URL, no item data); size and count
    limits are enforced in the worker and the core; the worker accepts `content.classify` only from
    our content scripts (the same sender checks as every content message, `senders.ts`).
  Rejected: no classification while locked (fallback types would differ between locked and unlocked,
  which a page can observe, against P4A-3); a WASM in the content script (P4A-4). Kept for later: a
  small classify-only WASM in the service worker, if the offscreen document's memory or start-up cost
  becomes a problem. Android later calls the same core function with a record built from
  `AssistStructure` (research §6.1).
- **Async, cached.** Each scan (the existing throttled scan, at most one per 300 ms) builds the record;
  when it differs from the last one answered (boxes ignored: the core reads none), the content script
  sends it and stores the answer per input element (`WeakMap`, `content/classify.ts`). Decisions that
  must be synchronous (a submit, a click, the generator target) use the cached classes. A frame with no
  visible candidate field sends nothing; any visible candidate does, a lone search box included, so
  the offscreen document is woken on most pages with a text field. Answers are numbered: one older than
  the newest applied answer is dropped, and a field's answer is ignored once the page changes its
  `type`. A record over 200 KiB (JSON) isn't sent and isn't retried until it changes.
- **Limits in the worker** (`background/classify-limit.ts`): one `content.classify` in flight per
  document and at most 20 per tab in 10 s; over a limit the request answers `busy` and the frame keeps
  its answers or the fallback. A lock that closes the offscreen document doesn't drop the port of a
  new, keyless one a classify opened meanwhile. Until a field has
  an answer, the fallback of §7.4 types it; `fill.apply` re-scans and waits for the answer first.
- **No values, no secrets.** The record has no field values, no `value` attribute, no URL and no
  cookies. It contains page text near fields (labels, headings, button text): page content, not user
  data. It is never logged or stored; debug explanations (§6.4) contain feature names and numbers only.
- Limits: the worker relays only an object of ≤ 256 KiB as JSON (`parseContentRequest`); the core
  checks the shape and the rest (`PageRecord::check`): ≤ 200 fields, ≤ 50 groups, ≤ 64 buttons, every
  string ≤ 256 characters, ≤ 8 heading strings per group, finite boxes, button group indices in range.
  A refused record answers an error and the frame keeps the fallback.

## 3. The feature record

One `PageRecord` per frame scan. Field order is tree order (open shadow roots included, in place).

```
PageRecord   = { groups: [Group], buttons: [Button] }
Group        = {                      // a <form>, or all formless candidate fields of the frame
  form: bool,                         // a real <form> element
  headings: [str],                    // visible headings for the group, nearest first (§4.4)
  fields: [Field] }
Button       = { text: str,           // visible text (or value of input[type=submit]); aria-label weak
                 aria: str,
                 kind: "submit"|"button"|"link"|"other",
                 group: int | null }  // index of the group whose controls it is (§4.4)
Field        = {
  input_type: str,                    // lower-cased type ("" → "text"); textarea/select are not candidates
  label: str, label_source: LabelSource,  // best visible label (§4.2), "" + "none" if none
  near: str,                          // other visible text left/above within reach, not the label (§4.3)
  placeholder: str,                   // the placeholder attribute, only while the field is empty
  aria: str,                          // aria-label (not visible: weak)
  attrs: str,                         // name, id, class tokens joined (weak)
  autocomplete: str,                  // autocomplete attribute tokens, lower-cased (weak)
  max_length: int,                    // -1 when unset
  numeric: bool,                      // inputmode numeric/decimal, type=number, or a digits-only pattern
  rect: { x, y, w, h },               // CSS px, viewport coordinates at scan time
  visible: bool }                     // usable (rendered, enabled, editable, ≥ 4 px) and on the page
                                      // (not parked off-screen, e.g. a honeypot at -9999px)
LabelSource  = "label_for" | "label_wrap" | "aria_labelledby" | "floating" | "left" | "above"
             | "table" | "none"
```

Candidate fields: `input` of type text, email, tel, password, number, search, url, "" and unknown
types, enabled, not read-only. Invisible candidates are sent with `visible: false` (they shape field
order and structure) but are never classified as anything but `other`. `type=hidden` is not a candidate.

## 4. Extracting what the user sees (content script)

### 4.1 Visible text

Text counts only if the user can see it: a text node counts when its parent element passes
`checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })`,
its computed `font-size` is ≥ 6 px, and a `Range` over it has a client rect ≥ 2 × 2 px that isn't
clipped away by an `overflow:hidden` ancestor or `clip`/`clip-path` collapse (a rect intersecting the
clip box of the nearest clipping ancestor). Text of `script`, `style`, `noscript`, `option`, form
controls and our own UI never counts. Whitespace is collapsed; `* : ( )` decorations are stripped.
Known gap: text coloured like its background still counts (labels aren't a security boundary).

### 4.2 The label, in order of trust

1. `label_for` / `label_wrap`: `input.labels` (same tree), plus Chromium's `for=<name>` fallback; only
   the **visible** text of the label. A label whose visible text is empty (an `sr-only` label) is skipped,
   and so is a `<label for>` that isn't drawn beside its field (around it, over it, left on the same line
   or just above, within the reaches of 4.): an off-by-one `for` then doesn't name the wrong field, and
   the label counts as free text for the field it *is* drawn next to (D68: the visible label, not the
   code's).
2. `aria_labelledby`: the visible text of the referenced elements (same tree).
3. `floating`: an element after the input (next siblings, or the parent's next siblings, depth ≤ 2)
   whose box intersects the input's box, is horizontally inside it and doesn't reach below its bottom
   (Chromium's overlaying-label rule, research §1.1).
4. `table`: a definition list's `<dt>` for the field's `<dd>` (Chromium's ancestor rule).
5. `left` / `above` by **geometry**: visible text boxes within the field's container (up to 4 ancestors,
   stopping at the group's form) that lie on the same line to the left (vertical overlap ≥ 50 % of the
   text's height, gap ≤ 320 px) or directly above (horizontal overlap with the field, gap ≤ 64 px).
   The nearest text on the left wins, else the nearest above (a row layout's "Label: [field]" beats the
   previous row's hint text); text that is another field's label and button text are excluded. The text
   is widened to its inline wrappers (`<b>Nazwa</b> użytkownika`). A text in another table cell is
   reported as `table`. RTL mirroring is not done yet (Polish and English only).

The first source with non-empty visible text is the `label`. `near` holds up to three other visible
texts found by 5 (the two nearest per side, ≤ 256 chars), which helps with "label above, hint between"
layouts.

### 4.3 Placeholder, aria and attributes

`placeholder` is a medium signal (visible only while the field is empty, which is when we scan).
`aria-label` is not visible, so it is weak, as are `name`, `id`, `class` and `autocomplete`.
Attribute strings are split on camelCase, digits and separators (`newPassword2` → `new password 2`).
`data-*` attributes are never read.

### 4.4 Group context

`headings` = visible text of the field's `fieldset > legend`, of `legend` and headings (`h1`–`h6`,
`[role=heading]`) inside the form, and of the nearest visible heading above the group in the document
or the fields' shadow roots (by geometry: ending above the group's top, horizontally overlapping it),
≤ 8 strings. `buttons` = visible `button`, `input[type=submit|button|image]`, `[role=button]` and
`a[href]` with text or an `aria-label`, inside the form (for a formless group: within the parent of
the fields' nearest common ancestor, not inside a form), each once, ≤ 64 per frame.

### 4.5 Cost

All reads for a scan happen in one pass, with no writes in between (research §2.3). Each text node is
measured at most once per scan and each container's text list is built once (a cache in the scan's
`Reader`); the geometric search tests boxes before it walks ancestors. Only groups with at least one
visible candidate are measured; groups with none are dropped before the 200-field / 50-group caps, so
hidden inputs can't push a form out. Measured: a 200-field table page with 3 000 paragraphs takes
~40 ms per scan in Chromium on the server; a fixture login page a few ms. The scan stays throttled (≤ 1 per
300 ms) and the record is sent only when it changed.

## 5. Field types and form intents

| Field type | Meaning |
|---|---|
| `username` | the account identifier: login, e-mail, client number, phone used to sign in; in a sign-up form, the identifier the new account uses |
| `current_password` | the password of an existing account (login forms; the "current" field of change forms) |
| `new_password` | the first new password of a sign-up, change or reset form |
| `confirm_password` | the repeat of the new password |
| `otp` | a one-time code (each box of a split code) |
| `other` | anything else (search, names, address, postcode, promo, card, captcha, newsletter e-mail…) |

| Form intent | Cues |
|---|---|
| `login` | one password field, heading/button "sign in / log in / zaloguj", "forgot password" text |
| (not-account cue) | contact, comment, newsletter, order, checkout, application, calculator, search: lowers `username` and `login` in that group |
| `signup` | "register / create account / sign up / zarejestruj / załóż konto", password + repeat |
| `change_password` | "change / update / reset password", "zmień hasło / nowe hasło", current + new |
| `otp_step` | a code field and "verification / two-step / kod SMS / weryfikacja" |
| `other` | none of these |

## 6. Scoring

### 6.1 Text normalisation and vocabulary

Text is NFKC-normalised, lower-cased, combining marks removed, and `ł`→`l` mapped explicitly (it has no
decomposition, research §2.2). Vocabularies (English + Polish, `crates/pvault-core/src/formfill/vocab.rs`)
are word-boundary regular expressions per concept: username, email, phone, password, current, new,
confirm, otp, not-otp (postcode, promo, captcha, card, cvv…), search, other-identity (name, surname,
address, PESEL, company…), and intent cues (login, signup, change, otp step, forgot).

### 6.2 Features and model

For each candidate field the core computes a vector of named features (booleans and small numbers):
for each concept, whether it appears in the **label**, **near** text, **placeholder**, **aria**,
**attributes** and **autocomplete** (one feature each, so the weights tell sources apart); the input
type (password, email, tel, number, text-like); `max_length` buckets and `numeric`; field order (index
among the group's visible password fields, number of visible password fields, whether a password field
follows, whether the field is the first visible text field before the first password); and the group's
intent cues (headings and buttons per intent concept).

Each field type `t` has a logistic model `p_t = σ(b_t + Σ w_t,i · f_i)` (one-vs-rest), Fathom-style
(research §7.1); each form intent has one over group features. The hand-set weights are
`crates/pvault-core/src/formfill/prior.rs` (edited by hand only); the weights that run are
`weights.rs`, **learned offline** by the trainer (§8), which regularises towards the prior so a
feature the corpus never shows keeps its hand-set weight. The model is small and explainable:
per-feature contributions `w_t,i · f_i` are available in tests and the trainer (§6.4).

### 6.3 Decision and structure

1. Invisible fields are `other`. A visible `password`-type field whose visible label or placeholder
   uses the not-a-code vocabulary (card security code, postcode, security answer…) and no password
   word is `other` (a CVV field drawn as a password field is not a password).
2. A visible `password`-type field is always one of `current_password`, `new_password`,
   `confirm_password` or `otp` (highest probability); a text-like field gets the highest of `username`
   and `otp` if that probability is ≥ **0.5**, else `other`.
3. Structure (per group, in order): a `confirm_password` with no `new_password` before it becomes
   `new_password`; a second `new_password` right after a `new_password` becomes `confirm_password`;
   at most one `current_password` (the highest; later ones become `new_password`) and at most one
   `username` per password field run (the best one before the first password field, else the best
   one in the group: a username-only step of a multi-step login); a `username` after all password
   fields of a group with password fields becomes `other`.
4. The group's intent is the highest intent probability ≥ 0.5, else `other`.
5. **Code fields the model leaves as `other`** (`formfill/otp.rs`, 2026-12-24): only in a group where the
   model found no `otp`, and never against another type it gave. The rule types as `otp` (score 0.75):
   - 4–8 boxes that are all the group's visible fields, each for one character (`maxlength=1`, or small, of
     one size and in one row), when something says it is a code: a heading or button of a code step, a
     box's own words, or on every box the `one-time-code` token or a name like "Digit 1 of 6";
   - a group's only visible field whose label or placeholder names a one-time code ("Kod jednorazowy"), or
     that only asks for "a code" or has no words at all while the page or the field's shape (4–8
     characters, numeric) agrees. The `one-time-code` token counts here when no words speak against it.

   The token alone is never enough: pages put it on names and searches to keep the browser's suggestions
   away. A postcode, discount, customer, product, captcha or recovery code is not a one-time code. An
   e-mail address in a heading ("the code sent to a***e@example.com"), masked or not, is left out first.

The answer, per group: `intent`, and per field: `type` and `score` (its probability).

### 6.4 Explanations

`formfill::explain` returns, per field, each type's probability and the top contributions by feature
name. Used by the core's tests and the trainer; never with page text, never logged by the extension.

## 7. What the extension does with the classes

### 7.1 Fill (url-matching §7.1, §8)

- **Login fields** = each `current_password` field with its `username` (the group's; null if none).
  `new_password` / `confirm_password` fields are login fields of kind `new` (no icon, as today).
- **OTP fields** = `otp` fields (text or password type). A code typed one digit per box (at least 4 boxes
  in the group: `maxlength=1`, or typed `otp`) goes in box by box, as typed, starting at the user's box if
  the code fits after it, else at the first. All of these boxes pass the visibility check before the first
  digit, and each one again right before its own, since the page's code runs in between; a box that fails
  then ends the fill with its reason. If the page took no single digits after 60 ms and the first box has
  no `maxlength=1`, it gets the whole code (such boxes spread a pasted one). Too few boxes: `no_field`.
- `fill.apply` re-runs the scan and waits for the classification before writing (it already
  re-detected), re-checks `location.origin` after the wait (DC-8), then the same visibility checks and
  all-or-nothing writes.
- **Identifier-only step** of a multi-step login (orchestrator 2026-11-19): a group the classifier
  answered for, with intent `login`, a `username` field and no password field of any kind
  (`usernameStep` in `content/detect.ts`) is reported as a login (`content.fillState` `login: true`),
  shows the icon on that field, and a fill writes **the username only**. Same matching (D7, D49),
  user-started and visibility rules as a normal fill; never on the fallback, never for sign-up,
  newsletter, search, OTP or other intents. **No password reaches the page's renderer on this step**
  (orchestrator 2026-11-19, D65 "only what a fill needs"): the frame reports `usernameOnly` with
  `content.fillState`; the worker asks `fillValues` with `usernameOnly: true`, which the offscreen
  document answers without the password (standalone); the paired daemon's `fill_values` has no such
  mode (protocol 2), so the worker drops the password from its answer before anything else sees it;
  and `fill.apply` to such a frame always carries `password: null`, whatever the vault answered. Remembering the identifier of step 1
  for a save on step 2 is not in F1 (follow-up).

### 7.2 Generator target

The focused `new_password` / `confirm_password` field and the others of its group; with no focus, the
`new_password` + `confirm_password` fields of the first group that has them; else a lone password field.

### 7.3 Save capture

A submit's fields are classified by their cached types: the username is the `username` field with a
value (else an `autocomplete=username|email` field, also a hidden one, else the nearest text field with
a value before the first password field, as today); passwords are split into current / new / confirm by
type (unclassified fields: by the `current-password` / `new-password` tokens). The value rules of `pickCredentials` stay: new and
confirm must agree, a vault fill left unchanged is not offered, "a, b" / "a, b, b" structures when the
types don't decide.

**Which login it is** (`find_for_save`; the core matcher's logins for the page, a sensitive one is never compared):

- With a username: the login with that username. Its password is the captured one → `same`; else `update`.
- Without a username (a change-password form often has none; D123), when the client asks for it with
  `candidates: true`: every login of the page counts. One has this password → `same`; exactly one can be written →
  `update` of that one; else → `new` with `candidates` (the ones that can be written: at most 10, best match first,
  maybe none), so the prompt can ask which one. A client that doesn't ask gets the logins without a username only, as
  before: the extension finds the page's single account itself.
- The client may name the login it filled in this tab (`vault_id`, `item_id`): if it matches the page, can be written
  and the username is empty or the same, only that one is compared or updated.
- `update` says the login's `title` and `username`, so the prompt can name it.

### 7.4 Fallback

With no classification for a visible field of a group (classifier not answered yet, offscreen document
unavailable, a record refused), the whole group is typed by the fallback (`resolveTypes` in
`content/detect.ts`): first the **standard** autocomplete tokens (`one-time-code`, `current-password`,
`new-password` — the second one `confirm_password` —, `username`/`email` on a text-like field), then the
input type and position: the first remaining password field is `current_password` (unless a current or
new one was marked), later ones `new_password`; the nearest text-like field before the first password
field is `username`. Save capture keeps its value rules for unclassified fields (equal values =
sign-up + confirm, …). No vocabulary in TypeScript: words live in the core only.

### 7.5 Submit-like controls

`isSubmitLike` keeps its structural rules (submit buttons, a button without type inside a form). The
text rule ("Zaloguj się", "Continue", …) uses the `submit` flag the core returns for the record's
`buttons` (cached per element), so the vocabulary is the core's. The record lists each group's
controls (links included) and then the frame's other buttons (`button`, `input[type=submit|button|
image]`, `[role=button]`, no links), up to 64. A click on a control that is in no record (a link
outside every form, a button rendered after the last answer) counts by structure only; the fetch
snapshot path (a password field that disappears after a fetch) still catches those logins.

### 7.6 Is it a password to save? (D123)

A page draws the same field for an account's password and for an API key pasted into its settings.
§6.3 rule 2 types both as a password on purpose: a fill has to find the field. Whether a *sent* value is
worth offering to save is a second question, answered by `formfill::save::verdict` from the same record,
the field, whether an account name went with it, and the **shape** of the value (`shape`: a known key
prefix, a private key, a JWT; or random text longer than people's passwords). The value is looked at in
the core and dropped; it is in no answer.

The answer is `{kind, offer, sure, ask?}`, `kind` one of `login`, `signup`, `change`, `secret`, `code`,
`unknown`. In this order:

1. a one-time code, a card's security code, a field that is no password: `code`, not offered;
2. the field calls itself a key, a token or a secret and not a password, or the value is a known key:
   `secret`, not offered;
3. a new password that is repeated, or on a form that says sign-up or change: `signup` / `change`, offered;
4. the form says sign-in, sign-up or "forgot password": `login` / `signup`, offered (a token-shaped value
   without an account name: not offered, unsure);
5. nothing says it is an account: a token-shaped value is a `secret`; an account name and a password on a
   form without settings words and without a button that stores something is offered as a `login`, unsure;
   the rest is `unknown`, not offered.

A wrong "no" must not lose a password: the client keeps a way to save the last sent password by hand.

`ask` is there only when the answer is unsure: the form in words (labels, placeholders, the field's
code name, headings, buttons; at most 80 characters each, e-mails, links, numbers of three digits or
more, codes of letters and digits, the account name and the site's own name masked; the client passes the
last two as `username` and `host`), whether an account name was sent, nothing else: **no value, no address
of the page**. A client
may give it to an outside classifier if the owner turned that on (off by default; Goon can use
TypeSafe's Jev with the owner's own key) and replace `offer` with its answer; without an answer
`offer` stands.

Goon uses it. The extension keeps §7.3 alone for now.

## 8. Training and fixtures

- **Corpus**: our own HTML pages (written for this project with made-up brands, never copied from real
  sites: research §7.4) under `extension/test/forms/{pl,en}/`, each with a JSON expectation per field
  (`type` incl. `hidden`, the visible `label`, optional `accept` list for genuinely ambiguous fields) and
  per form (`forms`: letter → intent, `document` for formless fields). Every input carries a `data-fx`
  marker; extraction never reads `data-*`. F1: 53 pages (27 Polish, 26 English), 197 candidate fields;
  **F3: 90 pages (48 Polish, 42 English), 505 candidate fields** (selects, textareas and date inputs
  included), each also with an `id` (identity type) expectation.
- **Dump**: `node extension/scripts/formfill-corpus.mjs` loads each page in Chromium (1280 × 900),
  runs the content script's extraction (`form-record.ts`) and writes the records plus expectations to
  `crates/pvault-core/tests/formfill/corpus.json` (also prints the label-extraction check; `--check`
  fails on a stale corpus; `--baseline` scores the pre-F1 attribute detector, a frozen copy in
  `scripts/formfill-baseline-detect.ts`).
- **Trainer**: `cargo run -p pvault-core --example formfill-train` reads the corpus, computes the core's
  own features (so training and runtime can't drift), fits each one-vs-rest logistic model by
  deterministic full-batch gradient descent with L2, reports leave-one-page-out accuracy, and writes
  `weights.rs`. Same corpus → same weights.
- **Gates**: the core's test (`tests/formfill.rs`) runs the corpus and requires ≥ 95 % field-type
  accuracy and no security-negative miss (no hidden field classified; no `other`-expected field
  classified as `current_password`, `username` or `otp`); the e2e test (`e2e/forms.test.ts`) loads every
  page through the enrolled dev extension (content script → worker → offscreen WASM) with the same bar.
  The trainer's `--check` fails on a stale `weights.rs`.
- **Results (2026-11-19)**: pre-F1 attribute detector 73.6 % of fields (80.2 % counting confirm as
  new); hand-set prior 95.9 %; trained weights 100 % on the corpus and **96.4 % leave-one-page-out**
  (the honest estimate for unseen layouts: 2 security-negative misses there, both phone/e-mail fields
  in sign-up forms); intents 97.1 %. Visible labels extracted: 160/165.

## 9. Changes against existing text

- `detect.ts` / `save-heuristics.ts` attribute regexes are replaced by the core's classifier (D68).
- New worker message `content.classify` (content script → worker → offscreen `classify`), served in
  every mode and lock state once the browser is set up (`no_device` answers nothing); the offscreen
  document may now exist while locked, without keys.
- New `pvault-wasm` export `classifyForm` (feature `extension`, in the defaults; not in the viewer).

## 10. Corrections: "teach this field" (phase F2)

Status: **agreed, F2 (2026-11-19, orchestrator OK; owner decision on P4A-3 in 10.8)** (branch `f2-teach`). Implements
D68 proposal item 4 (internal development note), research §7.3. When the classifier types a field
wrong, the owner corrects it where the mistake is; the fix is stored in the login item, synced, and wins
over the classifier on later visits while the page still looks the same. §1 still holds: a correction
only changes **which already-allowed value goes into which field**; origin binding, D49, visibility,
user-started fills and the password-only-into-`type=password` rule (review F1-1) stay outside it.

### 10.1 The anchor (shared with F5 recipes, D71)

A field is named by **anchors**, never by a CSS selector or a page value. `FieldAnchor` is one type in
`pvault_core::formfill::anchor`; F5 recipes (site-tied or reusable) reuse it unchanged.

```
FieldAnchor = {
  label: str,          // the field's visible label (§4.2) or, without one, its placeholder; normalised
                       // as §6.1 (NFKC, lower case, no diacritics); ≤ 128 chars; "" = none
  ordinal: int,        // index among the visible candidate fields of its group (0-based, ≤ 199)
  count: int,          // visible candidate fields in that group (1–200)
  input_type: str,     // §3 input_type (≤ 32)
  intent: str,         // the group's intent when taught (§5), unknown values kept and ignored
  name: str, id: str   // the `name` / `id` attributes, ≤ 128 each, "" if none: tie-breakers only
}
```

No values, no URL, no classes, no `data-*`. The record (§3) gains two weak fields for this, `name` and
`id` (raw attribute values, ≤ 256 chars, "" if absent); the classifier's features don't read them
(`attrs` already carries their tokens). The anchor is built **in the core** from a `PageRecord` and a
(group, field) index (`formfill::anchor_for`, WASM `fieldAnchor`), pure like `classify`.

### 10.2 Matching (core, `formfill::corrections`)

Each correction is scored against every visible candidate field of the record:

| Anchor | Score |
|---|---|
| label equal (normalised) | +4 |
| label shares ≥ half of its words (Jaccard ≥ 0.5) | +2 |
| both labels empty | +1 |
| both labels non-empty, no word in common | −1 |
| same `ordinal` in its group | +2 (±1: +1) |
| same `input_type` | +1, different: −2 |
| same group intent | +1 |
| same non-empty `name` | +1; same non-empty `id`: +1 |

A correction **applies** to the best field when its score is ≥ **4**, it beats the next field by ≥ 1,
and at least one **strong** anchor agrees (label equal or ≥ 0.5 words, or the same `ordinal`): weak
attributes alone never place a correction (D68). Corrections are assigned greedily by score; a field takes
at most one correction and a correction at most one field. Otherwise the correction doesn't apply and
the classifier decides (the page changed). Expected outcomes, tested: label renamed but position, type
and name/id kept → applies; field moved with its label → applies; two fields with the same label → the
ordinal decides; label, position and attributes changed → classifier.

### 10.3 What a correction does

| `kind` | Effect on the field (after §6.3 structure) |
|---|---|
| `username` | `username`, on a non-password input only; the group's other `username` becomes `other`; a group of intent `other` (or `payment`, F4 §12.1) becomes `login` |
| `current_password` | `current_password`, on a `type=password` input only; the group's other current becomes `new_password` |
| `new_password` | `new_password`, on a `type=password` input only (a following new one stays `confirm_password` by §6.3) |
| `otp` | `otp` |
| `ignore` ("don't fill here") | `other`: no icon, never filled, not a save-capture field |
| unknown | inert (data-model §1.2 rule 2) |

A kind that doesn't fit the input (a password kind on a text input) is inert. The answer marks such
fields `corrected: true` (dev e2e marker only; never shown to the page).

**Several items match a frame** (before the owner picks one): each item's corrections are one set. An
override applies when every set that places a correction on that field agrees on its kind; `ignore`
applies only when **every** matching item ignores that field (another item could still fill there).
At fill time only the chosen item's set is used.

### 10.4 Where it runs

- **Classify** (`content.classify`, §2): the worker attaches corrections; the content script never holds
  them. While unlocked, the worker matches the frame's browser-set URL (as for `content.fillState`) and
  passes the corrections of the matches (not siblings) **whose `host` equals the frame's host** to the
  offscreen `classify` (`classifyForm(record, corrections)`). Locked, no match, or no correction: the
  plain classifier, as in F1.
- **Fill**: `fill.apply` carries its `fillId`; the content script's re-scan sends `content.classify
  {record, fillId}` and the worker uses only the corrections of that fill's item (it knows the item from
  its own pending fill, keyed by `sender.documentId`). The answer is used for that fill, and no
  ordinary answer may replace it while it is pending; without it the fill refuses (`not_classified`)
  rather than run on another item's corrections. It isn't cached as the record's answer. A `fillId`
  from any other document gets the plain classifier, under the F1 limiter; the fill's own re-scan
  isn't page-driven and skips that limiter.
- **Refresh**: after a correction is added or removed, and on unlock and lock, the worker sends
  `fill.reclassify` to the frames it knows; they classify again even if the record didn't change.
- **P4A-3 (icon carries no bit)**: amended by the owner (10.8, 1): corrections change the icon too
  (`ignore` hides it, a re-typed field gets it), only on corrected fields, only on the taught host, only
  while unlocked. Every other field keeps the lock- and match-independent icon.

### 10.5 Teaching (extension UI)

1. **From the field's icon**: the inline menu (extension-origin iframe, DC-7) gets "Fix this field".
   It opens a teach view for the field the menu was opened for: *Username · Password · New password ·
   One-time code · Don't fill here*, and the item (the plain matches; with one, it's implied).
2. **From the popup**: "Fix fields on this page" on a matched item (the popup lists matches, also
   sensitive ones). The worker asks the tab's frames to enter **pick mode**: our top-layer UI (F0
   `in-page-guard.ts`: closed shadow root, top layer, style lock) outlines each visible candidate field
   and shows "Click the field to fix · Esc to cancel". A trusted click on an outlined field that passes
   the guard's hit test opens the same teach view (inline iframe) on that field, item preselected (a
   sensitive item's title isn't shown in the page, DC-7: "the item you chose"). Pick mode ends after one
   pick, on Esc, after 60 s, on navigation and on lock. This is how a field the classifier called
   `other` (no icon) gets taught.
3. The iframe sends `inline.teach {vaultId, itemId, kind}` on its port; the worker asks that document
   for its current record and the index of the field the iframe is anchored to (`fill.teachAnchor`),
   gets the anchor from the offscreen `fieldAnchor` (pure), then writes through the session
   (standalone: WASM `addFieldCorrection`; paired: NM `add_field_correction`, 10.6), then
   `fill.reclassify`. Teaching the same field again (same host, an existing correction whose anchor
   would be placed on this field: score ≥ 4 with a strong anchor, 10.2) replaces it in place, keeping its
   `id` (so a concurrent edit merges as one element, api §5.5).

**Write rules (core, both modes)**: `https` frame URL; the item is a **match** for that frame URL (D7,
not a sibling) and a login this reader may edit, not trashed or archived, in a writable vault; host =
the frame's host (url-matching §4); valid anchor and a known kind that fits the input (a password kind
only on `type=password`, `username` never there: refused, not saved inert); ≤ 32 corrections per item
(the teach rule: a merge of two devices' additions may exceed it and still encodes); at most 10
correction writes per minute per extension instance / NM connection. No prompt, D24 items included (a
correction only routes values the item may already fill there). Nothing about corrections is logged
beyond refusal codes.

**Listing and removing**: the popup's item view (opened from a match row) lists the item's corrections
**for the page's host** (from the match row, 10.6) with Remove, plus "Fix fields on this page"; the
desktop app's item view lists them for **every** host ("Fixed fields": kind, the label in quotes or
"field N", host) with Remove… (confirm dialog; IPC `RemoveFieldCorrection {item, correction}`).
Removing restores the classifier. Native editors may remove, never add. The web viewer shows nothing
and never writes. Mobile apps: follow-up (10.8).

### 10.6 Paired mode (D65, additive, protocol stays 2)

- `match` rows gain `field_corrections: [{id, kind, field: FieldAnchor}]`, only those whose `host`
  equals the URL's host (the core's view does this for both modes).
- `add_field_correction {vault_id, item_id, url, top_url, anchor, kind}` → `ok` | refusal codes
  (`no_match`, `not_https`, `read_only_item`, `unknown_item`, `bad_anchor`, `too_many`, `rate_limited`,
  `locked`). The anchor travels as `anchor` (`field` is already a string key of the NM message,
  `copy_value`'s). The daemon writes like `set_item_icon`: through the core client
  (`add_field_correction_prepare`, every rule of `pvault_core::formfill::teach`), then the
  connection's rate limit (10 writes per minute). There is no `ItemDraft` field for corrections, so
  no IPC client can add one (native editors remove only).
- `remove_field_correction` goes through the request layer as IPC `RemoveFieldCorrection` (allowed in
  the trash).
- `remove_field_correction {vault_id, item_id, correction_id}` → `ok`.
- An older daemon answers `unsupported`; the popup then says the computer's app needs an update.

### 10.7 Not in F2

- A host-wide "don't fill here" with **no** item (e.g. a search box the classifier calls a username on a
  site without a login): needs a synced place that isn't a login. It fits F5 as a site-tied recipe
  (`form_recipe`, same `FieldAnchor`); not built in F2.
- Teaching on Android / iOS autofill (F2 corrections are web-only: `host` + DOM anchors).

### 10.8 Decisions (orchestrator, 2026-11-19)

1. **P4A-3, owner decision 2026-11-19 (D68 F2):** a correction may make the icon differ locked vs
   unlocked on that field; accepted. An `ignore`d field shows the icon while locked and not while
   unlocked; a field taught as `username` shows it only while unlocked. Nothing else about P4A-3 changes.
2. The login overview field `field_corrections` (data-model §2.4) and the two additive NM kinds (10.6;
   an older daemon answers `unsupported`): agreed, with the limits of 10.5 (≤ 32 per item, 10 writes /
   min, https, the item matches the frame, writable and not trashed/archived).
3. The record's raw `name` / `id` (10.1): agreed, weak tie-breakers only.
4. No prompt for corrections, D24 items included: agreed (a correction never releases a value). "Password
   kinds only on `type=password` inputs" is a hard rule with its own test.
5. Mobile apps: list + remove only if cheap, else a follow-up. Built: not cheap (FFI types plus the
   Swift and Kotlin item views); a follow-up.
6. Host-wide "don't fill" without an item: F5 (10.7).

## 11. Identities and addresses: fill + save (phase F3)

Status: **agreed (orchestrator OK 2026-11-19; owner decisions in 11.3, 11.6)**, branch `f3-identity`. Implements D68 proposal
item 5 (identities; cards are F4), D70 (preview, click, no PIN; save offers never silent), closes
OPEN-DM-3 for identities. Research §5. §1 holds unchanged: the classifier only decides which value goes
into which field; visibility (F0), user-started fills, the origin re-check after the wait (DC-8) and
https-only stay outside it.

### 11.1 Record changes (additive)

- **Candidates gain `select`, `textarea` and `input[type=date]`** (`input_type` `"select"` /
  `"textarea"` / `"date"`; a `multiple` select is not a candidate). They are never login, password or
  OTP fields: the login heads type them `other` by rule (§6.3), and F1's own field and group features
  leave them out, so F1's decisions and the login icon are unchanged.
- A `select` carries `options: [{text, value}]`: the visible option text and the `value` attribute
  (page markup, not user data), ≤ 300 options, each ≤ 64 characters; the selected option is **not**
  sent (it is a value). A record still has no field values.
- Limits (`PageRecord::check`): options count towards the 256 KiB worker limit; ≤ 1 000 options per
  record in total.

### 11.2 Identity field types (a second head, `id_type`)

The classifier answers, per visible field, the F1 `type` **and** an `id_type` (one-vs-rest logistic
heads over the same feature machinery, new EN + PL vocabulary concepts, prior + trained weights; a
field gets the highest `id_type` with p ≥ 0.5, else `none`). Two heads instead of new F1 types, so an
e-mail field of a sign-up form stays `username` for logins and is also `email` for identities.

| `id_type` | Fills from the identity (data-model §2.7) |
|---|---|
| `name_full` | `given_name` [+ `middle_name`] + `family_name`, one space |
| `name_given`, `name_family` | `given_name`, `family_name` (middle name not filled separately) |
| `email` | `emails[0]` (preview lets the owner pick another) |
| `phone` | the whole number, format by 11.4 |
| `phone_cc`, `phone_national` | split: calling code (`+48`, or a select option) / national number |
| `street_line1`, `street_line2` | `address.line1` / `line2` as stored; a single street field with no line 2 field gets line1 + ", " + line2 |
| `street_name`, `house_number`, `flat_number` | the Polish split of line1 (11.4) |
| `house_flat` | house + "/" + flat ("10/5"), or house alone |
| `postcode` | `address.postal_code` |
| `postcode_1`, `postcode_2` | split NN / NNN (only when the code matches `^\d{2}-\d{3}$`) |
| `city`, `region` | `address.city`, `address.region` (empty region: not filled) |
| `country` | `address.country` (ISO code; a select's option matched by code, EN or PL name; text: the name in the page's language by its vocabulary hits, EN otherwise) |
| `company` | `company` |
| `birth_date` | `birth_date`, format by 11.4 |
| `birth_day`, `birth_month`, `birth_year` | split (selects: by number, or month name EN/PL) |
| `national_id`, `passport_no`, `licence_no` | only per field, behind the PIN (11.3) |

Not typed (`none`): honorific, middle name alone, NIP/REGON/tax ids, login, password, card, search,
message, captcha, promo. Each identity field type needs its visible label (or placeholder, or `near`)
to agree: like F1, `autocomplete`/`name`/`id` are weak and never decide alone.

### 11.3 ID numbers: per field, behind the PIN (owner decision 2026-11-19)

**`national_id` (PESEL), `passport_no` and `licence_no` are not part of the one-click identity fill and are
never captured by save.** They are filled only when the owner presses our icon **on that input itself**
(per field, user-started on the field, never from the group preview's Fill), and that fill asks the
**quick-unlock PIN every time** (the card path of D66/D70; MP fallback where there is no PIN; D24's
re-auth still applies on top for a sensitive identity). The group preview lists them as "fill from the
field's own button (PIN)". The classifier types them so the preview can say that and so they are never
mistaken for a fillable type. Standalone: the extension has no quick-unlock record (api.md §4.16), so this is the MP fallback: the
`vault.reauth` step of D24, every time, for that one value. Paired: a separate NM kind (11.8, `identity_id_value`)
whose daemon side runs the PIN step; the value is never in `identity_values`.

Birth date with no format hint is not filled (orchestrator 2026-11-19); the owner can teach the field
later through F2 anchors (follow-up).

### 11.4 Mapping one identity onto a form (core, `formfill::identity`)

`identity_plan(record, answer, group, identity) -> [PlanRow {field, label, value | option_index,
skipped_reason}]`: pure, in the core, the same in both modes (standalone: offscreen WASM with the item;
paired: offscreen WASM with the daemon's values, 11.8). Rules:

- **Polish street split** (Chromium's PL model, research §5): line1 is parsed as
  `[prefix] street-name house[letter]["/" | " m. " | " lok. " | " m " flat]`; prefixes `ul.`/`ul` are
  dropped for a `street_name` field (the "Ulica" label implies it), `al.`, `pl.`, `os.` and the rest
  are kept as part of the name. Examples: "ul. Marszałkowska 10/5" → Marszałkowska / 10 / 5;
  "al. Jerozolimskie 123A m. 7" → al. Jerozolimskie / 123A / 7; "Wólka 15" → Wólka / 15 / —.
  An unparseable line1 fills `street_name` with line1 and leaves the numbers empty (preview says so).
  A form with one street field gets line1 as stored.
- **Postcode**: whole as stored; split only for `NN-NNN`.
- **Phone** (calling-code table generated from libphonenumber's metadata, Apache-2.0 with notice;
  no runtime dependency; orchestrator 2026-11-19: the generator script is in the repo and its
  `--check` mode is a gate): a stored number starting `+` or `00` is international; otherwise it is
  national to the identity's address country (PL when none). Whole `phone` field: the **national
  number** (digits only) when the group also has a `phone_cc` field, or the field's `max_length` is
  < 12, or its placeholder/label shows a national format (9 digits / no `+`); otherwise `+CC NNN…` as
  E.164 with the `+`. `phone_cc` select: the option whose text or value has the code (`+48`, `48`,
  `PL`, Polska/Poland); text: `+48`.
- **Birth date** (stored ISO `YYYY-MM-DD`): `type=date` → ISO; a text field with a format hint in its
  placeholder, label or `near` (`DD.MM.RRRR`, `dd/mm/yyyy`, `mm/dd/yyyy`, `rrrr-mm-dd`, …) → that
  format; **no hint → not filled** (preview: "date format unknown"). Split fields zero-padded to their
  `max_length`.
- **Selects**: an option is chosen only on an exact normalised match (code, number or name list);
  none → the row is skipped and the preview says so. Never the first option by default.
- Rows whose identity value is empty are left out. One phone and one e-mail per group (the first
  field of each type in the group; later ones are skipped, Chrome's rationalizer).

### 11.5 When the offer appears (no icon on every text field)

An **identity group** is a group (form, or the formless fields of a frame) where:
1. the group intent is not `login`, `change_password` or `otp_step`; and
2. its **visible** fields have **≥ 3 distinct `id_type`s** (Chrome's rule; split parts count once:
   `postcode_1/2` = postcode, street parts = street, birth parts = birth date, `phone_cc/national` =
   phone; the ID-number types of 11.3 don't count).

New form intent **`address`**: checkout, delivery/shipping/billing address, "dane do wysyłki / dostawy /
faktury", personal details, applications (EN + PL heading/button cues). It is reported and trained like
the F1 intents; the offer rule doesn't need it (a sign-up with name + e-mail + phone qualifies), it
lowers `username`/`login` in that group (it joins the "not-account" cues).

Only fields of an identity group with an `id_type` other than `none` get the identity icon (the ID-number
fields of 11.3 too: their menu offers only the per-field, PIN-gated fill). It is decided from the record alone, so it is the same locked or unlocked, with or
without identities in the vault (P4A-3). A field that also has a login icon (a sign-up `username` that
is `email`) keeps one icon; its menu lists the login rows and a "Fill identity…" row.

### 11.6 Which identity, and the preview (D70)

- **Not host-bound**: every non-trashed, non-archived identity of the unlocked vaults is a candidate on
  any https page; http pages get no identity fill (as D39 for logins). Frames (owner 2026-11-19): any
  frame of an https page, same rules; when the frame's origin differs from the top's, the preview says
  "Fills into <frame origin>".
- **Default identity**: the one whose plan fills the most rows; ties by title. The preview has an
  identity picker (titles; a D24 sensitive identity shows its title too, it's our iframe).
- **Preview** (in the inline menu's extension-origin iframe, F0 guard: top layer, closed shadow root,
  style lock, hit test on the click): one row per plan row, the field's visible label (or "field N")
  → the value (e-mail/phone pickers where the identity has several), skipped rows greyed with the
  reason, ID-number fields (11.3) listed as "fill from the field's own button (PIN)". Values are shown only in our iframe; the page
  gets nothing until **Fill**.
- **Fill** (one trusted click on Fill): the worker sends the plan's values for the previewed fields only
  to **that frame**; the content script re-scans, re-classifies, re-checks `location.origin` (DC-8)
  and requires every previewed field to still be the same element, visible and uncovered (F0) and of
  the same `id_type`: otherwise **nothing is filled** (all or nothing, as logins) and the preview says
  the page changed. Writes go in tree order with `country` first, with the usual input/change events;
  a field that becomes hidden during the writes (a country change re-rendering the form) is skipped and
  reported. No other field, group or frame is touched.
- **D24 sensitive identity**: the values are released only after the re-auth of D24 (standalone: MP /
  biometric as for logins; paired: the desktop prompt, `confirm_sensitive`).
- **Popup**: on a page with an identity group (any frame), an "Identities" section lists the
  identities (title, e-mail, city) with **Fill**: it opens the same in-page preview on that identity,
  anchored to the last-focused identity group, else the first visible one of the top frame, else of the
  first frame that has one. The popup never fills without the preview.

### 11.7 Save and update on submit (D70: never silent)

- **Trigger**: a submit of an identity group (F1 save-capture rules unchanged: trusted user action,
  `provenance.ts`, typed or vault-filled values; top frame or a same-origin frame for the bar, as
  logins; while locked nothing is captured, review A C3) whose **typed** values include an address:
  line1 (or street name + house number) + city + postcode. Values the vault filled and left unchanged
  don't count as new.
- **Captured**: given/family name (a `name_full` split on the last space), e-mail, phone, company,
  address (line1 built back as `street-name house/flat`, line2, city, region, postcode, country), birth
  date (only when its format was known). Never `national_id` / `passport_no` / `licence_no`, never a
  password, card or field typed `none`.
- **Country** (required by data-model §2.7): the form's `country` field, else `PL` when the postcode is
  `NN-NNN`, else the bar asks (a select, no default).
- **Dedup** (core, `identity_save_offer(captured, identities)`; normalisation: §6.1 text normalisation,
  `ul.` dropped, whitespace collapsed, postcode digits only, phone as E.164):
  - the captured address equals an identity's address and every other captured value is already in
    it → **no offer**;
  - an identity has the same address, or the same full name or e-mail but a different address →
    **"Update <identity>"** (the bar lists what changes: new address replaces the old; a new phone or
    e-mail is added to the list; empty fields are filled; a different non-empty name is shown and
    replaced only if the owner keeps its row ticked);
  - otherwise → **"Save address"** (a new identity; title = the full name, else "Address, <city>").
  The bar always offers "Save as new" as well as the update, and "Not now".
- **Writes**: standalone through the core client (as `save_login`); paired via NM (11.8). Updating a
  D24 sensitive identity asks for the MP as `update_password` does. Read-only vaults and trashed or
  archived identities are not offered for update.

### 11.8 Paired mode (D65, additive, protocol stays 2)

- `identities {url, top_url}` → rows `{vault_id, item_id, title, email, city, sensitive, kinds:
  [present field kinds]}` (https URL required; no other values).
- `identity_values {vault_id, item_id, url, top_url}` → only the fill-eligible fields (names, e-mails,
  phones, address, company, birth date; never the three of 11.3); D24 → desktop MP prompt. The
  offscreen WASM builds the plan (11.4) from them.
- `identity_id_value {vault_id, item_id, url, top_url, field}` (`field` = `national_id` /
  `passport_no` / `licence_no`) → that one value after the daemon's user verification
  (`verify_user`, the passkey UV path of D66: quick-unlock PIN in the daemon's prompt checked through
  the TPM, same wrong-PIN count; no usable record → the MP; a D24 sensitive identity → the MP), every
  time (11.3). The PIN is typed in the desktop prompt, never sent over NM.
- `identity_save_offer {url, top_url, captured}` → the core's dedup answer (offer kind, the candidate
  identity's id/title and the list of changes; no other values).
- `save_identity {vault_id, url, top_url, captured}` / `update_identity {vault_id, item_id, url,
  top_url, captured, accepted_changes}` → `ok` | refusal codes. Written through the core client
  (`Client::save_identity_prepare`/`update_identity_prepare`), the connection's write rate limit, D24
  through `confirm_sensitive`. An older daemon answers `unsupported`: the popup and preview say the
  computer's app needs an update.

### 11.9 Data model

No change: data-model §2.7 already holds everything F3 fills or saves (line1 keeps the Polish street
form; `phones`/`emails` are lists). Values from a page are stored as the page had them (trimmed).

### 11.10 Training, fixtures and gates

New fixtures under `extension/test/forms/{pl,en}/` (written by us, made-up brands): checkout, delivery
and billing address, registration with personal data, bank / government-style forms (PESEL, ID card,
birth date), Polish split address (ulica / nr domu / nr lokalu, NN-NNN split), floating labels, selects
(country, województwo, birth date), phone with a `+48` prefix select, contact forms, newsletter and
search negatives, hidden honeypot address fields. Target ≥ 30 new pages, ≥ half Polish. The corpus
expectation gains `id_type` per field.

Gates: F1's unchanged (≥ 95 % `type`, 100 % on login security negatives, no hidden field typed, LOO
reported); `id_type` ≥ 95 % on the corpus with leave-one-page-out reported; **identity security
negatives 100 %**: no hidden field gets an `id_type`, no login/password/OTP/card field gets one, no
ID-number field is typed as a one-click type; identity-group decision per group reported with a
confusion matrix.

### 11.11 Results (2026-11-19)

Model: 27 identity heads over 225 identity features (35 EN + PL concepts × 4 sources, `autocomplete`,
input type, length, select option sets, a date-format hint, neighbours), prior in `prior.rs`, trained
like F1 (trainer L2 towards the prior lowered from 0.005 to 0.002 for the larger corpus). Two structural
rules were added to the login side so the larger corpus keeps F1's security negatives: a text field
visibly labelled as a repeat ("Confirm e-mail") is never the username, and an `address` group with no
password field has no username; and a field feature "another field is visibly labelled as the
identifier" (an e-mail field beside "Login" / "Numer klienta" is not the username). F1's `Identity`
concept no longer fires on "e-mail address".

| Corpus: 90 pages, 505 fields | Trained, on the corpus | Leave one page out |
|---|---|---|
| Login types (F1 gate ≥ 95 %) | 99.8 %, 0 security-negative misses | 98.8 %, 1 (a sign-up field typed username) |
| Identity types, all fields | 99.4 % | 98.2 % |
| Identity types, fields expecting one (288) | 287 (99.7 %) | 282 (97.9 %) |
| Identity security negatives | 0 | 0 |
| Identity groups (36 yes / 76 no) | all right | all right |
| Intents | 97.3 % | |

On F1's own 53 pages: master 100 % trained / 96.4 % leave-one-page-out (2 security-negative misses);
F3 99.5 % / 97.1 % (1). The one field F3 loses when trained on all pages is a phone-only identifier
step with no login word (`en/phone-login-sms-code#2`), now indistinguishable from the call-back forms. The
confusion matrices are printed by the trainer (`--loo`) and the corpus test.


## 12. Payment cards: fill + save (phase F4)

Status: **agreed (orchestrator OK 2026-11-21; owner decisions in 12.2, 12.5, 12.6)**, branch `f4-cards`. Implements D68 proposal item 5
(cards), D69 (fill per frame, a confirmation the page can't cover, no processor list), D70 (preview, the
quick-unlock PIN on **every** card fill, MP fallback, D24 on top; save offers on submit, never silent).
Closes OPEN-DM-3 for cards. Research §4. §1 holds unchanged: the classifier only decides which value
goes into which field; origin re-check (DC-8), visibility (F0), user-started fills and https stay outside
it. D49 for logins is unchanged.

### 12.1 Card field types (a third head, `cc`)

The classifier answers, per visible field, the F1 `type`, the F3 `id_type` **and** a `cc` type (one-vs-rest
logistic heads, new EN + PL vocabulary, prior + trained weights; highest with p ≥ 0.5, else none). A third
head, so card fields never compete with login or identity types.

| `cc` | Fills from the card (data-model §2.6) |
|---|---|
| `cc_number` | `number`, formatted by 12.4 |
| `cc_number_part` | one box of a number split into groups (3–5 adjacent boxes) |
| `cc_exp` | expiry in one field (MM/YY, MM / YY, MM-YY, MMYY, MM/YYYY, …: 12.4) |
| `cc_exp_month`, `cc_exp_year` | expiry split (text or select; year 2 or 4 digits) |
| `cc_cvc` | `cvv` (CVC / CVV / CVV2 / kod CVV / kod zabezpieczający), 12.6 |
| `cc_name` | `cardholder` ("Name on card", "Imię i nazwisko na karcie", "Właściciel karty") |
| `cc_brand` | `brand` (a "Card type" select: Visa / Mastercard / …; exact option match only) |

Vocabulary (EN + PL): card number / numer karty / nr karty; expiry, expiration, valid thru, good thru /
data ważności / ważna do / termin ważności; CVC, CVV, CVV2, CID, security code / kod CVV/CVC / kod
zabezpieczający / trzy cyfry z tyłu karty; name on card, cardholder / imię i nazwisko na karcie,
właściciel karty, posiadacz karty; card type / typ karty, rodzaj karty. **Placeholder shapes** are visible
text and count as medium signals: grouped digits or bullets (`1234 1234 1234 1234`, `•••• ••••`), `MM/YY`,
`MM / RR`, `MM/RRRR`, `CVC`, `123`. `autocomplete` `cc-*`, `name`/`id`/`class` and `aria-label` are weak, as
everywhere (D68); a lone processor field labelled only by `aria-label` relies on its placeholder shape.

**Eligibility** (rule, before the heads): a field may get a `cc` type only if it is visible, its F1 type is
`other` (a `type=password` CVC is `other` by §6.3 rule 1), its group's intent is not `login`,
`change_password` or `otp_step`, and it has **visible card evidence**: a card word in its label, near
text or placeholder, a card-shaped placeholder, a month/year/brand option set, or (unlabelled) it
follows such a field (a split number's later boxes, a year beside the month); a loyalty, gift or bank
word ("Numer karty klienta", "Gift card", "Numer konta") removes it. `aria-label`, `autocomplete` and
attributes alone never make a card field (D68). **A field with a `cc` type gets no `id_type`** (the card head runs before
the identity head; "Imię i nazwisko na karcie" is `cc_name`, never `name_full`). Structure: 3–5 adjacent
visible fields with `max_length` 3–6, each typed `cc_number` or `cc_number_part`, become
`cc_number_part`; a lone `cc_number_part` becomes `cc_number`; at most one `cc_number`, one `cc_exp`, one
`cc_cvc`, one `cc_name` per group (the highest; the others none). **Login side** (§6.3): a text field
visibly labelled as a card number, CVC, expiry or cardholder (not a loyalty/gift/bank card, no password
word) is never `username` or `otp`, and a `type=password` field so labelled is `other` (rule 1); a
card field doesn't count towards F3's "≥ 3 identity-labelled fields" group feature.

New form intent **`payment`**: a card form with no address block ("Płatność", "Zapłać", "Dane karty",
"Pay", "Payment details", "Card details", and a group feature "a field is visibly a card field"), the
processor frames included; a checkout with an address block stays `address`. Like `address`, a `payment`
group with no password field has no username.

### 12.2 Card groups and the icon

A **card group** is a group (form, or the formless fields of a frame) where either
1. it has a visible `cc_number` (or a full set of `cc_number_part` boxes) — **the number is required**; or
2. **processor frame** (D69, one frame per field): the frame's record has 1–3 visible candidate fields and
   **every** one of them has a `cc` type (Stripe/Adyen/Braintree/PayU-style frames holding only the
   expiry or only the CVC). **Orchestrator OK 2026-11-21**, with conditions: https only; no other
   visible input in that frame; **never the top frame** (the extension ignores rule 2 there, so a
   top-frame page with a lone CVC field gets no icon); the preview names the frame origin; the owner
   still starts the fill from our icon in that frame and passes the PIN step.

Only fields of a card group with a `cc` type get the card icon. Decided from the record alone: the same
locked or unlocked, with or without cards in the vault (P4A-3). A field that also has a login or identity
icon keeps one icon; its menu lists both.

### 12.3 Per frame (D69)

- **Start**: a trusted click on our icon (or its menu row) on a card field **inside frame F** opens the
  preview for F's card group. The popup's Cards section offers Fill only for a card group in the **top
  frame** (it opens the same preview there); for card fields in subframes it says "click the card icon
  in the card field" (a popup click is not inside the frame). Orchestrator OK 2026-11-21.
- **Only F's fields** get values: the worker sends values to F's document only; no other frame, group or
  field is touched. https only for F and the top page (D39 as for logins); when F's origin differs from
  the top's, the preview says "Fills into <F's origin>".
- **One frame per field**: each frame needs its own start (one PIN each, 12.5). The preview lists what
  this frame will get and, from the worker's view of the tab's other frames' card groups
  (`content.fillState` gains `card: [cc kinds]`), what the others need: "Expiry and CVC are in other
  fields on this page (<origin>): use the card icon in each." No processor list (D69).

### 12.4 Mapping and formatting (core, `formfill::card`)

`card_preview(record, answer, group, meta)` → `{rows: [{field, cc, label, kind, display, skip}], expired,
fillable}` from the **overview only** (`meta` = a `cards` row: brand, last4, expiry, cardholder, whether a
CVV is stored, the number's length and check): the number shows as
"Visa •••• 4242", the CVC as "•••". `card_fill(record, answer, group, values, rows)` → the formatted
value per previewed row, or a refusal `page_changed` / `bad_number` / `doesnt_fit` / `no_value` (all or
nothing). Pure, the same in both modes (WASM `cardPreview`, `cardFill`, `cardCapture`).

- **Number**: Luhn check and 12–19 digits **before** fill; a stored number that fails → the preview says
  "the card number in the vault fails its check digit" and Fill is disabled. Digits only, unless the
  field's placeholder shows grouped digits (`1234 1234 …`, `1234-1234-…`) → that separator in the brand's
  grouping (4-4-4-4; Amex 4-6-5; Diners 4-6-4); a `max_length` shorter than the value → refused.
- **Split boxes**: the boxes' `max_length`s (or 4 each when unset) must sum to the number's length and
  match the brand grouping or equal boxes; otherwise refused ("the boxes don't fit this card").
- **Expiry, one field**: the format the field shows (placeholder, label or `near`: `MM/YY`, `MM / YY`,
  `MM-YY`, `MMYY`, `MM/YYYY`, PL `RR`/`RRRR`); no hint → by `max_length` (4 → `MMYY`, 5 → `MM/YY`, 7 →
  `MM/YYYY`), else `MM/YY` (Chrome's default).
- **Month**: text → two digits; select → the option whose value or text is the number (`8`, `08`) or the
  month name (EN/PL, full or 3-letter). **Year**: text → 2 digits when `max_length` is 2 or the field shows
  `YY`/`RR`, else 4; select → the option whose text or value equals the 4- or 2-digit year.
- **Brand select**: exact match on the brand's names (visa; mastercard / master card / MC; amex /
  american express; maestro; discover; jcb; diners; unionpay). **Name**: the cardholder, never a
  fallback to an identity. **Selects**: never the first option by default; no match → that row skipped.
- An empty value (no expiry, no cardholder, no CVV) leaves its row out. An expired card is listed with
  "Expired 08/24" and can still be filled.

### 12.5 Which card, the preview and the PIN (D70)

- **Candidates**: every non-trashed, non-archived card of the unlocked vaults; not host-bound. Order: not
  expired first, then by title; default = the first. Picker rows: title, brand •••• last4, expiry.
- **Preview** in the inline menu's extension-origin iframe (F0 guard: top layer, closed shadow root, style
  lock, hit test on every click): one row per card field of F (label or "field N" → masked display),
  skipped rows with the reason, the other-frames line (12.3). The card number and CVC never reach our
  iframe (it shows brand •••• last4 and •••; the expiry and cardholder are overview data and shown), and
  the page gets nothing before Fill.
- **Small frames** (orchestrator 2026-11-22, D69): processor frames are typically 40–48 px tall, too
  small for the inline preview (it needs a viewport ≥ 220 px, DV3-4). There the trusted click on our
  icon in that frame, after F0's checks, opens the same preview in the **toolbar popup**
  (`chrome.action.openPopup`), else in a **small extension window**: extension-origin UI the page can't
  cover. Tall frames keep the inline preview. The preview names **both** the frame's origin and the top
  page's origin. The fill is bound to that exact frame (tab + frame + document id) and re-checks its
  origin, F0 visibility and the previewed fields at fill time, all or nothing; a frame that navigated or
  changed refuses. The PIN step is unchanged (every fill). The popup / window gets only the masked
  preview, never card values, and closes after Fill or Cancel. One popout per tab (a new click replaces
  it), expiring after 3 minutes; a lock ends it; while locked the icon click in a small frame does
  nothing (no surface to say "Locked"). The window is `popup.html?card=<token>` (not web-accessible;
  the 128-bit token is the only link to the worker's popout).
- **Fill** (trusted click) → **user verification every time**, no caching between fills:
  - paired: NM `card_values` (12.8); the daemon runs `verify_user` (D66: quick-unlock PIN in the desktop
    prompt checked through the TPM, same wrong-PIN count and lockout; no usable record → the MP; a D24
    sensitive card → the MP). The PIN is never typed in the page or sent over NM.
  - standalone (no quick-unlock record, api §4.16): the MP in the toolbar popup (`vault.reauth`, as F3's
    ID numbers; DC-7), **for that one fill only** (orchestrator 2026-11-21, D70): each fill consumes its
    own re-auth, there is no reuse window, two fills ask twice. (F3's 2-minute window for ID numbers
    stays as built, on the owner's confirm list.)
  - A wrong PIN/MP releases nothing; the preview says so and stays open.
- Then the offscreen document runs `card_fill` for **the previewed rows only**, and the worker sends those
  values to F only. The content script re-scans, re-classifies, re-checks `location.origin` (DC-8) and
  requires each previewed field to be the same element, visible and uncovered (F0) and of the same `cc`
  type; otherwise **nothing is filled** and the preview says the page changed. Writes in tree order with
  the usual input/change events; selects first.

### 12.6 Which card values are ever released

| Card field | Filled? |
|---|---|
| `number`, `exp_month`/`exp_year`, `cardholder`, `brand` | yes, per 12.4, after the PIN |
| `cvv` | **yes when stored** (owner decision 2026-11-21), as its own preview row, ticked by default, untickable (Chrome, 1Password, Dashlane fill a stored CVC). Saving a typed CVV stays opt-in (unticked). |
| `pin` (the card's PIN) | **never** filled, captured or sent over NM for fill |
| `valid_from` | never (no form field type) |

`card_values` returns only the kinds the preview showed and the owner left ticked.

### 12.7 Save and update on submit (D70: never silent)

- **Trigger**: a submit of a card group in the **top frame or a same-origin frame** (F1 capture rules:
  trusted user action, `provenance.ts`; nothing while locked, review A C3) whose **typed** values include
  a card number (12–19 digits, Luhn) **and** an expiry (month 1–12, year 2 or 4 digits; 2 → 20YY).
  Vault-filled values left unchanged don't count.
- **Cross-origin processor frames: no capture** (orchestrator OK 2026-11-21: not built). Our
  content script does run there and could read typed values, but the submit happens in the merchant's
  frame, so the processor frame never sees one; capturing would mean stashing every typed card number in
  the worker on each change on the chance of a later merchant submit, and joining values across origins.
  The owner can add the card in the desktop app instead.
- **Captured**: number (digits), expiry, cardholder (trimmed), brand from the number's prefix, CVC (held
  only for the bar; written only if the owner ticks "Also save the security code").
- **Dedup by number** (core `card_save_offer(captured, cards)`, digits compared): same number with the same
  expiry and cardholder → **no offer**; same number, different expiry or cardholder → **"Update <card>"**
  listing the changes (expiry replaces; a cardholder fills an empty one or replaces a different one;
  all ticked); otherwise **"Save card"** (a new card, title "<Brand> •••• last4"). The CVC checkbox is
  unticked by default in both. "Not now" always. Read-only vaults and trashed/archived cards are not
  offered. Updating a D24 sensitive card asks for the MP. Saving needs no PIN (the owner just typed it).

### 12.8 Paired mode (D65, additive kinds, protocol stays 2)

- `cards {url, top_url}` → rows `{vault_id, item_id, title, sensitive, brand, last4, exp_month,
  exp_year, cardholder, has_cvv, number_len, number_ok}` (https; no number, CVV or PIN; `number_len`
  and `number_ok` = the stored number's digit count and its Luhn + 12–19 check, so the preview can
  refuse a bad or non-fitting number without the number). Not expired first, then by title.
- `card_values {vault_id, item_id, url, top_url, fields: ["number"|"expiry"|"cardholder"|"brand"|"cvv"]}`
  → after `verify_user` **every time** (D24 → MP) only those values `{number?, exp_month?, exp_year?,
  cardholder?, brand?, cvv?}`; never `pin` or `valid_from`.
- `card_save_offer {url, top_url, captured}` → the core's offer (kind, candidate ids/title, changes; no
  number or CVV back).
- `save_card {url, top_url, captured, save_cvv, vault_id?}` / `update_card {vault_id, item_id, url,
  top_url, captured, accepted, save_cvv}` → through the core client, the connection's write limiter
  (shared with F2/F3: 10 a minute), D24 via `confirm_sensitive`. An older daemon answers `unsupported`.

### 12.9 Data model and desktop

No new field: data-model §2.6 has everything. Its sentence "Card items are never filled into web forms in
v1 (OPEN-DM-3)" becomes "Filled and saved per form-fill.md §12 (D69, D70)". `brand` values written by
save: `visa`, `mastercard`, `amex`, `maestro`, `discover`, `jcb`, `diners`, `unionpay`, else `""`.
The desktop app already shows and edits every card field; F4 checks that what the extension writes
appears there. Mobile: follow-up. **"Expires soon"**: §15 (D118).

### 12.10 Fixtures and gates

New pages under `extension/test/forms/{pl,en}/` (written by us, made-up brands), ≥ 30, ≥ half Polish:
processor frame documents modelled on Stripe/Adyen/Braintree/PayU markup (one field per frame: number,
expiry, CVC; all-in-one), merchant checkouts with plain fields, split number boxes, month/year selects,
combined expiry, card + address checkouts, a card-type select; negatives: gift card / voucher codes,
loyalty card number in a login ("Numer karty klienta" = username), bank transfer (IBAN, account number),
BLIK code, PESEL, promo codes, hidden honeypot card fields. The expectation gains `cc` per field.

Gates: F1 and F3 unchanged (≥ 95 %, their security negatives 100 %); `cc` ≥ 95 % on the corpus with
leave-one-page-out reported and a confusion matrix; **card security negatives 100 %**: no hidden, login,
password, OTP or identity-expected field gets a `cc` type; no card field gets a login type
(`username`/passwords/`otp`) or an `id_type`; card-group decisions per group reported.

### 12.11 Results (2026-11-21)

Model: 8 card heads over the card features (18 EN + PL concepts × 4 sources, `cc-*` autocomplete,
placeholder shapes, input type, length, month / year / brand option sets, neighbours, group cues, a
"processor frame" flag), prior in `prior.rs`, trained like F1 / F3. New intent head `payment`. Corpus:
124 pages (65 PL, 59 EN), 624 fields; 34 new card pages, 78 card fields.

| Corpus: 124 pages, 624 fields | Trained, on the corpus | Leave one page out |
|---|---|---|
| Card types, fields expecting one (78) | 78 (100 %) | 78 (100 %) |
| Card types, all fields | 100 % | 100 % |
| Card security negatives | 0 | 0 |
| Card groups (28 yes / 118 no) | all right | all right |
| Login types (F1 gate ≥ 95 %) | 99.8 %, 0 security-negative misses | 98.9 %, 2 (sign-up e-mail/phone fields typed username) |
| Identity fields (311) | 310 (99.7 %) | 304 (97.7 %) |
| Identity security negatives | 0 | 0 |
| Intents | 97.3 % | |

Against F3 (90 pages): logins trained 99.8 % → 99.8 % (the same one miss,
`en/phone-login-sms-code#2`), leave-one-page-out 98.8 % (1 violation) → 98.9 % (2: `en/signup-placeholder-only#4`,
`en/travel-booking-passport#10`, both the known sign-up identifier class of §8); identity fields trained
287/288 → 310/311. The card leave-one-page-out score is on our own fixtures only; unseen processor
markup may score lower.

## 13. Save prompts, the locked menu and non-matching copies (D115, D116)

Status: **agreed** (owner 2026-12-22). Everything here is the same standalone and paired unless it says so.

### 13.1 A login submitted while locked

- Still nothing is stashed while locked (review A C3): the password and the username are dropped, no
  offscreen document is made, and the page gets the same `ignored` answer as always (P4A-3).
- The worker remembers the browser-set origin of the page (≤ 8, newest kept, 60 min) and whether the form had a
  new-password field, in memory and in `storage.session` (RAM only, never disk), because the browser stops an idle worker
  within a minute. Nothing else about the login is kept.
- After the unlock each host is checked once: it is announced when no saved login matches the page, or when the
  form set a new password. A plain sign-in on a site that has a saved login is not announced (almost always
  the saved login itself). A host on the "never" list (13.2) is not announced.
- The notice is in the popup, "The login for X wasn't saved: the vault was locked. Sign in again to save it, or add it by
  hand.", with Dismiss, and the toolbar badge shows it. Never in the page.
- A lock removes an announced one; Dismiss or a later save for that host removes it. Closing the browser forgets it.

### 13.2 "Never here"

- The save prompt for a **new** login (bar and popup) has "Never here". It adds the page's host (exact host,
  url-matching §4; no subdomains) to the account's list, data-model §22.1, and drops the pending login.
- The **core** applies it: `find_for_save` answers `never` instead of `new` for a listed host, so every client and
  both modes agree (also instead of `new` with `candidates`, 7.3). An `update` of a saved login is still offered; so are identity and card offers.
- It is undone where it was done: on a listed host the popup says "Logins aren't offered for saving on X" with "Offer again".
- Saving by hand is never stopped by the list. *Choice:* neither is a login whose password this vault's generator just
  made for that page: it is still offered, because it exists nowhere else.

### 13.3 "Save as new"

An "Update password?" prompt also has "Save as new": a second login with the captured username and password and the
page's URL; the old one is unchanged. Also for a sensitive (D24) item: a new login changes nothing of it, so
no MP is asked.

### 13.4 The locked inline menu

The locked menu says "Locked." with an **Unlock** button. The menu never asks for a credential. A trusted click that
passes the visibility gate: paired → `unlock_request` (the desktop app's prompt, D61); standalone → the
toolbar popup (`action.openPopup`), or, where the browser refuses that, the old text pointing to the button.
The page learns nothing: the menu is our iframe and its size doesn't change.

### 13.5 Copying a login that doesn't match the page, paired (D116)

- `copy_value` / `totp` gain an optional `approve: true`. Without it nothing changes (`origin_mismatch`).
- The popup asks first ("This login isn't for X. Copy its password anyway? You approve it in the desktop app."), then sends
  `approve: true`. The daemon runs the TM-R40 approval of a secret release to a non-owner connection: the prompt
  names the item, the field, the browser and the page. A D24 item also asks for the MP, as always.
- Only for a login the connection may see at all; the username needs no approval beyond the popup's question.
- Refused, timed out, no factor: `origin_mismatch`. Audit lines as for a refused and a served copy.
- An older daemon ignores the key and answers `origin_mismatch`. **Never a fill:** `fill_values` is unchanged.

## 14. Custom form recipes (phase F5, D71, D118)

Since D122 a recipe is a form fill template saved from a page: §16 says how it is listed and filled together with the
identities. §14.1 (what it never holds) and §14.2 (what may be saved) hold unchanged.

Status: **built** (D71, D118); the item type and the lines marked *choice* are this section's, confirmed by the
owner (2026-12-22).

A recipe fills a form that isn't a login, an identity or a card: a parcel locker number, a customer number, a
"reason for visit". Record: data-model §22.2.

### 14.1 What a recipe holds

- **Scope:** one host (exact host, https), or none = a reusable profile the owner can pick on any https page.
- **1–64 fields**, each a `FieldAnchor` (§10.1, unchanged) and one value:
  - `text`: a literal, ≤ 2,048 characters;
  - `link`: another item's field: an identity's one-click field (§11.2, never the three of §11.3), or a login's
    `username`. Resolved at fill time, so the recipe follows the item.
- **Never** a password, a one-time code, a card value or an ID number, not as a link and not taken as text when a
  recipe is made (14.2): the classifier's types, and also a field whose label, placeholder or `autocomplete` says so by
  itself. Those have guarded paths (origin match, PIN, MP) a recipe must not go around.

### 14.2 Making one

Popup → "Save this form as a recipe", on an https page while unlocked. The content script answers with the record
(§3) and the current values of the group the owner used last, else the group with the most filled-in fields:

- only **visible** (F0) fields with a non-empty value; a select's value is its option text;
- never `type=password`, and never a field the core types as a password, `otp`, any `cc` type or an ID number. The
  **core** makes this cut (`formfill::recipe::draft`), so no client can skip it.

The popup lists label → value, each with a tick box, a title, and "Only on X" (on by default). Where a value equals
an identity's field, or the user name of a login saved for this page, the row offers "From <item>" and picks it (never
a sensitive item, never a value under 3 characters). An empty title becomes "Form on <host>". Nothing is written before **Save**,
and the save refuses an anchor whose own words name a password, code or card field.

### 14.3 Filling

- Only from the popup (*choice:* no in-page icon in F5): the section "Form recipes" lists the recipes of the frame's host first,
  then the profiles. A recipe of another host isn't offered.
- **Preview** in the popup: the field's label → the value, and skipped rows with the reason (no such field here, the
  linked item is gone, it is sensitive, no such option). **Fill** sends the previewed values to that frame only.
- Matching is §10.2 as it is (score ≥ 4, ahead by ≥ 1, one strong anchor), greedy, one field per row. A row never
  lands on a password, `otp`, `cc` or ID-number field, whatever its anchor says: the core refuses it.
- The content script re-scans and re-checks the origin (DC-8), and that every previewed field is the same element,
  visible and uncovered. Otherwise nothing is filled (all or nothing, as §11.6). Selects need an exact option.
- A linked item that is D24-sensitive is skipped: *choice*, a recipe has no re-auth step of its own.

- *Choice:* the save button shows only while a visible field has a value (a select counts once the owner has
  chosen in it). The frame is the one the owner used last, else the top page, else the one with the most fields.
  A frame from another https host adds only that host's own recipes (at most four frames are asked).
- *Choice:* a preview left by closing the popup is shown again for two minutes on the same page; a lock drops it.

### 14.4 Paired mode (additive, protocol stays 2)

- `recipes {url, top_url}` → `[{vault_id, item_id, title, site, field_count, sensitive}]`: the host's recipes, then the
  profiles.
- `recipe_values {vault_id, item_id, url, top_url}` → `[{id, field: anchor, text | identity: {as, values} | skip}]`:
  the rows with resolved values; a linked identity gives only the values that field is made of, and the form's own
  format is applied by the plan. A site recipe of another host: `origin_mismatch`. A D24-sensitive recipe: the master
  password in the desktop prompt first. The offscreen WASM makes the plan, as §11.8.
- `recipe_links {url, top_url, form: {record, values}}` → for each value `null` or `{vault_id, item_id, title, field}` (14.2).
- `save_recipe {url, top_url, vault_id?, recipe: {title, site_only, fields: [{field: anchor, value: {text} | {link}}]}}` →
  `{vault_id, item_id}`; the daemon takes the host from `url` itself and runs the core's checks. The connection's write
  limit applies. Refusals: `not_https`, `no_fields`, `too_many`, `bad_field`, `bad_link`, `not_writable`,
  `rate_limited`, `vault_choice_required`.
- An older daemon answers `unsupported`: the popup lists no recipes, and says the computer's app needs an update when
  the owner tries to save one.

### 14.5 Other clients

The desktop app lists recipes as items: view, rename, change a literal, remove a row, trash. It doesn't make them (there is
no form to read). Android, iOS and the web viewer show the title and the rows read only, or keep the item untouched
where they have no view for it. Search finds a recipe by title and host.

### 14.6 Not in F5

A host-wide "don't fill here" without an item (§10.7) stays not built. No scripted steps, no clicks, no submit.

## 15. Cards that expire soon (D118)

The health report lists cards whose expiry month ends within **60 days**, or has ended: title, last four digits,
expiry, "expires soon" or "expired". A card is valid to the last day of its month. It is computed in the core from
the card's overview, shown in the desktop app's health screen, and doesn't change the health score's password
counts. Trashed and archived cards are left out. No notification. Status: **built** (`health/cards.rs`; the report's
`cards`, PHASE6-IPC §6.4).

## 16. One "Form fill" (D122)

For the user there is one thing: a **form fill template**. It replaces "Identities" and "Form recipes" on every list,
menu and panel. Two item types stay underneath, because they are made in two ways:

| Stored as | Made | Names a field by |
|---|---|---|
| `identity` (data-model §2.7) | by hand: ordinary fields + own fields | the kind of field (§11.2); an own field by its label (16.2) |
| `form_recipe` (data-model §22.2) | "Save this form" on a page | its anchor (§10.1) |

Nothing is converted. Cards (§12) are not templates: they keep their own list and the PIN every time.

### 16.1 Where a template works

- `site` absent: any https page. `site` set: only pages of that host. For an identity a leading `www.` is ignored on
  both sides (*choice:* the owner types this one by hand); a recipe keeps the exact host (§14.1).
- The core checks it when it lists templates and again when it gives values out (`origin_mismatch`), also for the older
  `identities` and `identity_values` messages, for the ID numbers of §11.3 and for "Update <identity>" (§11.7).
- What the owner types is an address or a host; the core stores the host.

### 16.2 Own fields

- An own field is a custom field of the identity: label + value.
- It goes into the field of **the chosen form** whose visible label (or placeholder) is the same after the normalisation
  of §6.1; without one, into the field that shares at least half of the words, all words of the shorter label included.
  Two equally good fields: neither, and the preview says there is no such field.
- One own field per form field, the best match first. With the same label, an own field goes before the ordinary value
  for that field; with a partly equal label only where there is no ordinary value.
- **Never** filled, and never given to a browser: a custom field of kind `hidden` (*choice*), and one whose label names
  a password, a one-time code, a card value or an ID number (§14.1, `anchor_blocked`). On the page such fields are
  refused by the core whatever the own field is called (`blocked`).

### 16.3 Filling

- The owner picks a template, sees one preview (ordinary fields, own fields, skipped rows with the reason) and fills
  everything at once. ID numbers stay one at a time behind the PIN (§11.3).
- A template picked by hand fills the ordinary fields it recognises also in a form with fewer than three identity types
  (the rule of §11.5 decides only what is offered by itself), but never in a login, change-password or code form.
- The order of the offer: templates of this site first, then the ones that fill the most fields, then by title.
- **When it is offered** at a field (*choice*): the field of an identity group as in §11.5; or a field into which one of
  the templates would put an own field or a saved row. A sensitive template shows no labels, so one tied to the site is
  offered at any text field of a form with two or more fields. Never at a password, code, card or login field.
- The write is §14.3's: the same elements, visible and uncovered, the same origin, else nothing. Country first (§11.6).

### 16.4 "Save this form"

As §14.2, from the browser's panel; the entry is a `form_recipe` and appears on the "Form fill" list.

### 16.5 Paired mode (additive, protocol stays 2)

- `templates {url, top_url}` → `[{vault_id, item_id, title, email, city, site, sensitive, kinds, labels, anchors,
  saved}]`: both types; `labels` are the labels of the own fields and `anchors` the rows of a saved form, both empty for
  a sensitive one; `saved` = a `form_recipe`. No values.
- `template_values {vault_id, item_id, url, top_url}` → `{values, own: [{id, label, text}], rows}`: `values` as
  `identity_values`, `rows` as `recipe_values`. A sensitive one: the master password in the desktop prompt first.
- Saving: `recipe_links` and `save_recipe` (§14.4). The plan, the order of the offer and the writes are the core's
  (`formfill::template`), run by the client.
- An older daemon answers `unsupported`: the client falls back to `identities` / `identity_values`.

### 16.6 Clients

- **Desktop app:** one "Form fill" type in the sidebar and in New. The editor shows the ordinary fields, then the own
  fields, then "Works on" (every site, or one). A saved form is edited as §14.5.
- **Our extension** (*not built*): keeps §11 and §14 as they are; it honours `site`.
- **Android, iOS, web viewer:** "Form fill" as the type's name; `site` is shown read only and kept.
