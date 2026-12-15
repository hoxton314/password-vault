# Form-fill research: label inference, visibility, cards, addresses, mobile

Research date: 2026-11-19. Upstream sources were read at their `main`/`master` heads on that date unless a date is given. "Unverified" means I looked and could not confirm it from a primary source.

Context: the Password Vault extension currently classifies fields from attributes and regexes (`extension/src/content/detect.ts`: `autocomplete`, `name`, `id`, `placeholder`, `aria-label`, `inputmode`, `maxlength`, `pattern`; `save-heuristics.ts`: hint regexes over the same strings plus label text; `fill-visibility.ts`: computed-style chain, viewport, and one `elementFromPoint` hit test at the field centre). The project is GPL-3.0-or-later (`~/password-vault/LICENSE`), which matters for the reuse notes in section 7.

---

## 1. How established engines infer a field's label and type

### 1.1 Chromium Autofill (Chrome, Edge)

**Label extraction** is DOM-order based, not geometric (one exception below). It runs in the renderer, in `components/autofill/content/renderer/form_autofill_util.cc` (read at commit of 2026-11-13).

1. `MatchLabelsAndFields()` walks every `<label>` in the document. The control is `label.CorrespondingControl()` (the `for` target or a wrapped input). If the `for` value matches no id, it falls back to a unique field whose **name** equals the `for` value ("site authors incorrectly specify the name"). If a wrapping label has no text before the input, it takes text after the input. Several labels for one field are concatenated. Source: `LabelSource::kForId` / `kForName`.
2. Only if that gave nothing, `InferLabelForElement()` tries these in order and stops at the first non-empty result:
   - `InferLabelFromPrevious`: previous siblings. Consecutive text nodes and "lightweight" inline elements (`b`, `strong`, `span`, `font`) are joined. `<img>` and `<br>` are skipped. A `<p>` or `<label>` sibling is taken whole. Anything else stops the walk.
   - Placeholder, then `InferPlaceholderFromOverlayingSuccessor`: the **only geometric rule**. The next element sibling counts as a label if its box (from `BoundsInWidget()`) intersects the input, is horizontally contained in it, and its bottom doesn't go below the input's bottom. That last condition skips error messages under the field. This handles "floating label" spans placed after the input. When the feature `kAutofillBetterLocalHeuristicPlaceholderSupport` is on, these two are skipped here, and placeholder matches are scored as a lower-quality label in parsing (`form_field_parser.cc`, `MatchAttribute::kLowQualityLabel`).
   - `aria-labelledby` (text of the referenced ids, joined), else `aria-label` (`GetAriaLabel()`).
   - `InferLabelFromAncestors`: walks up and uses the first of an ancestor `<label>`, a div table (text nodes and unassigned `<label>`s met while walking up through `<div>`s, skipping sibling divs that contain form controls), a table cell (previous `<td>`/`<th>` in the row, else the cell **in the same column** of the previous row when the column spans line up, else the whole previous row), `<dd>` → preceding `<dt>`, or `<li>`. It stops at `<fieldset>`.
   - The `value` attribute, if it still equals the current value (old-style "value as placeholder").
3. Text comes from `FindChildText()`. It recurses to a depth of 10 and skips `script`, `noscript`, `style`, `option` and any autofillable control. It uses DOM `NodeValue()`, so **text hidden by CSS still counts**. Labels are cut to 1024 characters (`kMaxStringLength`). A label is valid only if it has a character other than whitespace or `+*:-–()`.

**Visibility**: `IsWebElementVisible()` = focusable and at least 10×10 px client or scroll size. It deliberately does **not** check the viewport position ("fields in iframes commonly are visible despite the body having height zero"). Limits: at most 200 fields per form, 20 child frames, 3 distinct field types before address heuristics apply (`components/autofill/core/common/autofill_constants.h`: `kMaxExtractableFields`, `kMaxExtractableChildFrames`, `kMinRequiredFieldsForHeuristics`).

**Type regexes**: `components/autofill/core/browser/form_parsing/resources/legacy_regex_patterns.json` holds 83 pattern names in 19 languages (ar, de, el, en, es, fa, fr, hi, id, it, ja, ko, ml, pl, pt, ru, tr, zh-CN, zh-TW). Each entry has `positive_pattern`, `positive_score`, `negative_pattern`, `match_field_attributes` (`LABEL`, `NAME`) and `form_control_types`. `regex_patterns.cc` picks the page language's patterns and falls back to the union of all languages when a type has no patterns for that language. Official builds can compile in non-public patterns instead (`BUILDFLAG(USE_INTERNAL_AUTOFILL_PATTERNS)`, `internal_resources/`). Their contents are unverified.

**Polish in the public patterns** (checked by parsing the JSON):
- Present: `ulica|ulicy` (street / address line 1); `(?:nr|numer)[.\s]*(?:domu|budynku)` (house number); `(?:nr|numer)?[.\s]*(?:lokalu|(?<!za)mieszkani[ae])` (apartment); `kod.?pocztowy` (zip); `miasto|miejscowość` (city); `(?<!o)kraj|pa[nń]stwo` (country).
- Absent: no Polish patterns for first name, last name, full name, e-mail, card number, CVC, name on card or expiry month, and nothing for *województwo*. `ONE_TIME_CODE` is English only (`otp|verification.code|2fa|six.digit`). For those types a Polish page falls back to the all-language union, which contains none of *imię*, *nazwisko*, *numer karty*, *hasło* or *kod*. Only the `PHONE` union contains "telefon" (Turkish/German entries).

**Rationalization** (`form_structure_rationalizer.h`) rewrites types using the context. Examples: a lone card field in a non-card form loses its type; card number and CVC fields on the main frame lose their type when a child frame also has them (crbug.com/1450502); adjacent 4-character card fields get offsets 0/4/8/12; only one phone number is filled per section; 2–3 street-address fields become lines 1/2/3; and `cc-exp-year` becomes a 2- or 4-digit year from `maxlength`.

**Crowdsourcing**: the server returns field types keyed by a **form signature**, a 64-bit hash of `scheme://host&formname&name1&name2…`, and a field signature, a hash of `name&type` (`components/autofill/core/common/signatures.cc`). Chrome's per-site "learning" is therefore keyed on developer-set names.

**Local ML**: `components/autofill/core/browser/ml_model/`. The encoder tokenises per-field label, autocomplete, placeholder, id, name and type, plus form-level button titles, form id/name and frame URL path (`field_classification_model_encoder.cc`). The model ships through the optimization guide. `kAutofillModelPredictions` is `FEATURE_DISABLED_BY_DEFAULT` in source (`autofill_features.cc`); any field-trial rollout is unverified. The same handler also serves a password-manager target (`OPTIMIZATION_TARGET_PASSWORD_MANAGER_FORM_CLASSIFICATION`).

**Password manager** (`components/password_manager/core/browser/form_parsing/form_data_parser.cc`): it uses server predictions, then `autocomplete` (ignored if implausible, e.g. more than one `username`), then heuristics. Fields are ranked by "interactability": unlikely = invisible, possible = visible/focusable, certain = user typed. The username is the last plausible text field before the first relevant password.

Accuracy: Chrome publishes no precision figures. Timing is tracked in the UMA histogram `Autofill.TimingPrecise.InferLabelForElement`.

### 1.2 Firefox

- **Labels** (`toolkit/components/formautofill/shared/LabelUtils.sys.mjs`, MPL-2.0): it maps `label.control`. Labels with no control are attached to the nearest following form control with the same parent, else the nearest preceding one, else the nearest following one. With no label, `findNearbyText()` walks **backwards in document order** over up to 10 nodes, joining text nodes. It stops early at a `div` once it has text, and at `button`, `input`, `label`, `select`, `textarea`, `form`, `fieldset`, `script` and `style`. Excluded tags (`SCRIPT`, `NOSCRIPT`, `OPTION`, `STYLE`) are copied from Chromium. `aria-label` is added. Again DOM order, not geometry.
- **Strings matched** (`FormAutofillHeuristics.sys.mjs`): `id`, `name` and `placeholder` (`_getElementStrings`), plus label strings. Rules (`HeuristicsRegExp.sys.mjs`) merge Firefox's own, Bitwarden's (converted, with a source link to bitwarden/browser) and Chromium's. Polish entries: `ulica(.*(numer|nr))?`, `domu`, `kod.?pocztowy`, `imię`, `nazwisko`, `ważna.*do`, `data.*ważności`, `miesiąc`, `rok`, `typ.*karty`, `(numer|nr)?\.?telefonu`, `mieszkan(ie|ia)`. There's no *województwo*.
- **Visibility**: `FormAutofillUtils.isFieldVisible()` = `checkVisibility({checkOpacity, checkVisibilityCSS})` and not `aria-hidden="true"`. Invisible inputs are skipped, but invisible `<select>`s are kept, because custom dropdowns hide the real select.
- **Fathom** (Mozilla's rule-plus-trained-weights framework, `toolkit/modules/third_party/fathom/fathom.mjs`, MPL-2.0; `mozilla/fathom` repo archived):
  - *Credit-card fields*: `CreditCardRuleset.sys.mjs`, trained out of tree in `mozilla-services/fathom-form-autofill` ("over a GB of training, validation, and testing data"). That repo now returns 404. Confidence threshold 0.5.
  - *New-password fields*: `toolkit/components/passwordmgr/shared/NewPasswordModel.sys.mjs`, from `fathom-login-forms`, threshold 0.75 (`signon.generation.confidenceThreshold`). It's a logistic model with about 45 named features and weights. Examples: `hasNewLabel` 2.92, `closestLabelMatchesNew` 2.97, `formButtonIsRegister` 3.09, `hasCurrentAriaLabel` −4.37, `closestHeaderAboveIsRegistery` 2.19, `nextInputIsConfirmy` 2.53. "Closest header above" means the last `h1–h6`, `legend` or `div[class*=heading|header|title]` that precedes the field in document order (`compareDocumentPosition`). Multilingual regexes include Polish `hasło` and `Zarejestruj się`.
  - *Sign-up forms*: `SignUpFormRuleset` in `toolkit/components/satchel`, threshold 0.75. Relay integration is its only consumer. A known false positive is bug 1844660. (Located via search results and Debian's mirror at https://sources.debian.org/src/firefox/147.0-1/toolkit/components/satchel/SignUpFormRuleset.sys.mjs; I didn't read the source myself.)
- **Local ML** (`FormAutofillML.sys.mjs`): the default model is `mozilla/tinybert-address-autofill` (text classification). An opt-in "two-head" variant has a feature-extraction encoder (`mozilla/form-autofill-embed`, 384-dim) plus a small ONNX head that scores a field together with **its two neighbours**. Tokens are `id`/`name` split on case, the placeholder, label strings, the input type and, optionally, select-option ranges and `maxlength`/`inputmode`. `extensions.formautofill.useml` defaults to true only on non-release Windows/macOS builds (`modules/libpref/init/all.js`). No accuracy figures found.
- Site-specific overrides: see §7.3 (LoginRecipes).

### 1.3 Safari / WebKit

- Open-source part: `Source/WebCore/editing/cocoa/AutofillElements.cpp` pairs username and password by **sequential focus navigation order** (`FocusController::previous/nextFocusableElement`), not DOM order. A password field takes the previous focusable text/email field as the username, and the next empty password field as a second (new/confirm) field. A lone username needs `autocomplete="username"` or `webauthn`.
- Safari's own form classifier is closed source. I found no public description, so its signals are unverified.
- The Leaky Autofill study (§3.2) singles out Safari as the exception for filling hidden **password** fields.

### 1.4 Bitwarden (GPL-3.0; `bitwarden/clients`, `apps/browser/src/autofill/`)

- **Collection** (`services/collect-autofill-content.service.ts`) stores several label sources per field:
  - `label-tag`: `element.labels`, else `label[for=<id>]`/`label[for=<name>]` in the field's root node, plus wrapping `<label>` ancestors, else the `<dt>` before a parent `<dd>`.
  - `label-aria` (`aria-label`) and `label-data` (`data-label`).
  - `label-left`: previous siblings, read recursively.
  - `label-right`: next siblings until a "new section" tag (`button`, `form`, `iframe`, `input`, `select`, `table`, `textarea`, …) or an element containing a field.
  - `label-top`: the cell in the same `cellIndex` of the previous `<tr>`.
  - Also `placeholder`, `title` and `aria-describedby`.
  - Text is read with `textContent || innerText`. `textContent` comes first, so **CSS-hidden text is included**.
- **Qualification** (`utils/qualification.ts`): keyword lists are substring-matched against one token set built from `htmlID`, `htmlName`, `htmlClass`, `type`, `title`, `placeholder`, `autocomplete`, dataset values, and all the label sources above (`buildAutofillFieldKeywords`). New-password detection tests `htmlID`, `htmlName`, `placeholder`, `label-aria`, `label-tag` and `label-top` (`inline-menu-field-qualification.service.ts`).
- **Shadow DOM**: it uses `chrome.dom.openOrClosedShadowRoot()` (Chromium) or `element.openOrClosedShadowRoot` (Firefox) to reach **closed** shadow roots (`services/dom-query.service.ts`).
- Visibility, frames and dynamic pages: see §2.4, §3 and §4.

### 1.5 1Password and Dashlane (closed source; public statements only)

- **1Password**: no public description of its classifier. A 1Password developer on the community forum says a collection script gathers field details and a "brain" holds all fill logic (https://1password.community/discussion/comment/269935). That the brain is Rust/WASM comes only from a third-party page (https://codermine.github.io/whyrust/ecosystem/companies-1password.html), so it's unverified. Its security page (https://support.1password.com/browser-autofill-security/) says:
  - it never fills without user input;
  - it "uses a variety of checks to avoid filling hidden fields unless you're filling an Identity item";
  - it won't fill a Login in an iframe whose origin doesn't match the item;
  - card fills always show a confirmation that "cannot be hidden or covered" by the page.
- **Dashlane**:
  - It moved from a hand-written "semantic rule engine" to ML. The engine took 15 ms on average per page; users autofilled 7.6% more forms (https://www.dashlane.com/blog/autofill-machine-learning, May 2021).
  - The current model is distilled from a larger GenAI model, runs entirely on-device, and uses "HTML tag types, input types, and field names" plus visible text: "labels, placeholder text, and surrounding content" (https://www.dashlane.com/blog/ai-autofill-privacy, updated 2026-04-16). No accuracy, language or layout details.
  - There's no open-source engine. The only public piece is the site-side `data-form-type` attribute. A Dashlane patent application covers a crowdsourced semantic engine (US 2018/0181866).
- NordPass also says it has an ML autofill engine (https://nordpass.com/blog/machine-learning-enhanced-autofill/), with no details.

---

## 2. Practical "visible label" extraction in a content script

### 2.1 Label sources, in the order the engines above trust them
1. `input.labels` (covers `<label for>` and wrapping labels, same tree only). Add Chrome's `for=<name>` fallback.
2. `aria-labelledby` (joined text of the ids, same tree), then `aria-label`.
3. Text before the field in the same visual line or block: DOM previous siblings (Chrome, Bitwarden `label-left`), backward text-node walk (Firefox).
4. An overlaying successor (floating label): Chrome's geometric rule in §1.1 is a good concrete spec.
5. Table column header / previous row (Chrome, Bitwarden `label-top`), `<dt>` for `<dd>`, `<legend>` of the enclosing `<fieldset>`, and the nearest preceding heading (Firefox Fathom `closestHeaderAbove`, used as a **section/form-intent** signal, not as a field label).
6. Placeholder, which disappears once text is typed. Chrome demotes it to a "low quality" label.

### 2.2 Making it "what the user sees"
- **Visible text, not DOM text.**
  - `textContent` includes `display:none` children and `<style>`/`<script>` content. `innerText` applies CSS (it skips `display:none` and `visibility:hidden` and respects line breaks), but it forces layout and still includes text hidden by `opacity:0`, `font-size:0`, a colour matching the background, `clip`, or an off-screen position.
  - Neither includes CSS-generated content (`::before`/`::after`). The accessible-name algorithm does include it (W3C Accessible Name and Description Computation, https://www.w3.org/TR/accname-1.2/, step 2F).
  - A robust "visible text" function walks text nodes. For each node it checks the parent with `checkVisibility({opacityProperty:true, visibilityProperty:true})` and measures the node with `Range.getBoundingClientRect()` (non-zero, on screen). Optionally it reads `::before`/`::after` `content` through `getComputedStyle(el, '::before')`.
  - `checkVisibility()` is Baseline since March 2024. It ignores off-screen and occluded elements; MDN: "may still return true" (https://developer.mozilla.org/en-US/docs/Web/API/Element/checkVisibility).
- **Geometry instead of DOM order.** Measure text-node rects (Range) and the field rect, then score candidates in a band to the left on the same line (vertical overlap) or directly above (horizontal overlap), within a distance limit. Mirror left and right for RTL. Penalise text below the field (Chrome's error-message rule). This is a design proposal: none of the open engines does a general geometric search. Chromium's only geometric rule is the overlaying-label check, and Firefox's two-head ML model uses neighbouring fields, not coordinates.
- **Shadow DOM**:
  - `label.for` and `aria-labelledby` can't cross shadow boundaries, and `input.labels` only sees the field's own tree, so labels can sit in the host's light DOM or a parent shadow root. Geometric search avoids that problem.
  - `document.elementFromPoint()` returns the shadow host; call `shadowRoot.elementFromPoint()` inside.
  - Closed roots are reachable from an extension with `chrome.dom.openOrClosedShadowRoot()` (as Bitwarden does).
- **Iframes**:
  - With `all_frames`, a content script runs per frame and sees only its own frame. A cross-origin frame can't read `frameElement`, the parent geometry or the parent text, so a label drawn by the parent around a payment iframe isn't visible to the frame's script.
  - The frame can still learn its clipped intersection with the top-level viewport through IntersectionObserver with the implicit root. MDN describes recursive clipping through nested browsing contexts (https://developer.mozilla.org/en-US/docs/Web/API/Intersection_Observer_API).
- **i18n**: normalise with NFKC, lower-case, and strip combining marks. Polish **ł/Ł has no Unicode decomposition**, so "hasło" doesn't become "haslo" by NFKD alone; map it explicitly. Polish vocabulary is thin in Chrome's public patterns (§1.1) and fuller in Firefox's (§1.2). A suggested starter list (my own, not sourced): *login, nazwa użytkownika, adres e-mail, hasło, powtórz hasło, nowe hasło, obecne/aktualne hasło, kod weryfikacyjny, kod SMS, kod jednorazowy, numer karty, data ważności, kod CVV/CVC, imię, nazwisko, ulica, nr domu, nr lokalu/mieszkania, kod pocztowy, miejscowość, województwo, telefon, zaloguj się, zarejestruj się, załóż konto*.

### 2.3 Cost of layout reads
- `getBoundingClientRect`, `getClientRects`, `innerText`, `elementFromPoint`, `scrollIntoView`, `offset*` and `getComputedStyle` (for layout-dependent values) all force a synchronous style/layout flush ("What forces layout/reflow", https://gist.github.com/paulirish/5d52fb081b3570c81e3a).
- Batch them: gather all reads for a form in one pass after the DOM settles, and never interleave writes.
- Chromium caps extraction at 200 fields and 20 frames (§1.1) and times label inference.
- IntersectionObserver gives viewport intersection asynchronously, without forced layout.

### 2.4 Dynamic pages (Bitwarden as the worked example)
- One `MutationObserver`. Attribute mutations are queued per element and childList mutations are flagged only when they add or remove a form field. Work is drained in `requestIdleCallback(…, {timeout: 500})`, and page-details refresh is debounced.
- An `IntersectionObserver` with `threshold: 0.9999` defers fields until they're on screen ("Safari doesn't seem to function properly with a threshold of 1").
- New shadow roots are tracked.
- Since the clickjacking fixes, nodes with `popover` or `<dialog>` (top-layer candidates), including nested ones, are tracked too (`collect-autofill-content.service.ts`, `handleMutationObserverMutation`).

---

## 3. Visibility and anti-abuse

### 3.1 Known attacks
- **Hidden fields filled by browser autofill** (Antti Kuosmanen, PoC published 2017-01-05, https://github.com/anttiviljami/browser-autofill-phishing): extra address/phone fields pushed off-screen with `margin-left:-500px` get filled along with the visible name/e-mail. Chrome and Safari were affected; Firefox when the user picked an identity.
- **Invisible login forms injected by trackers** (Acar, Englehardt, Narayanan, 2017-12-27, https://blog.citp.princeton.edu/2017/12/27/no-boundaries-for-user-identities-web-trackers-exploit-browser-login-managers/): the Adthink and OnAudience scripts injected hidden login forms on non-login pages, let the **browser** login managers fill the username, and sent hashes home. The authors reported LastPass, 1Password and Dashlane not filling invisible forms. Extended in PETS 2020 (https://petsymposium.org/popets/2020/popets-2020-0070.php).
- **Leaky Autofill** (Yanduo Fu, Ding Wang, ACSAC 2024):
  - 30 password managers (24 extensions + 6 built into browsers), **15 concealment techniques**, three forms (login, PII, card). Every manager filled hidden fields in at least one form type; overall fill rate 58.7% of 1032 scenarios, login 65.7% (from search summaries of the paper and slides; the PDF URL returned 404 to my fetcher, so these numbers are secondary).
  - The test pages are public (BSD-3-Clause, https://github.com/LeakyAutofill/leakyautofill.github.io): `hidden-clip`, `hidden-clippath`, `hidden-content-visibility`, `hidden-css-display`, `hidden-css-opacity`, `hidden-css-visibility1/2`, `hidden-font-size-zero`, `hidden-hidden`, `hidden-non-effective-size`, `hidden-off-screen`, `hidden-overflow`, `hidden-overlay`, `hidden-scale`, `hidden-tiny-size`, for each form type.
  - Built from 1Password's https://fill.dev test site; I found no public source repo or licence for fill.dev.
- **DOM-based extension clickjacking** (Marek Tóth, DEF CON 33, 2025-08-09; https://marektoth.com/blog/dom-based-extension-clickjacking/, last updated 2026-01-14):
  - The extension's injected UI (inline menu, dropdown) is made invisible but stays clickable, through `opacity:0` on the extension root (or its children in an open shadow root), `opacity:0` on `<html>`/`<body>` with a screenshot as background, partial overlays, full overlays with `pointer-events:none`, or Popover-API top-layer elements. A fake form follows the cursor so any click triggers the fill.
  - Affected: credentials 10 of 11 managers, TOTP 9/11, cards 6/9, PII 8/10, passkeys 8/11 in some scenarios.
  - Fixed per the article: Bitwarden 2025.8.2 (2025-08-31), Dashlane 6.2531.1, Enpass 6.11.6, iCloud Passwords 3.1.30, Keeper 17.2.0, LogMeOnce 7.12.7, NordPass 5.13.24, Proton Pass 1.31.6, RoboForm 9.7.6, KeePassXC-Browser 1.9.11. Still vulnerable as of 2026-01-14: 1Password ≤ 8.11.27.2 and LastPass ≤ 4.150.1.
  - Recommended fixes: closed shadow root plus a MutationObserver on style changes; watch `<html>`/`<body>` opacity; render the UI with the Popover API, last in the DOM, highest z-index; close the UI if other top-layer elements exist; `elementsFromPoint()` before filling, temporarily removing `pointer-events:none` from popovers. Tóth calls a separate popup window the safest option.
- **Cross-origin iframe fills**:
  - Flashpoint (March 2023) showed Bitwarden auto-fill-on-load filling credentials into foreign iframes embedded in a trusted page. Bitwarden then added an "untrusted iframe" warning and block (https://www.bleepingcomputer.com/news/security/bitwarden-flaw-can-let-hackers-steal-passwords-using-iframes/).
  - The current code: `inUntrustedIframe()` checks the frame URL against the login's URIs, and a page-load fill is denied when it fails (`services/autofill.service.ts`). In my reading this check is computed for login and targeted fills, not in `generateCardFillScript`.
  - Earlier academic work on iframe/invisible-form sweeps: Silver et al., "Password Managers: Attacks and Defenses", USENIX Security 2014 (not re-read for this report).
- **Label spoofing**: no paper found that specifically attacks label-driven classifiers. The mechanics follow from §2.2: text hidden from the user but present in `textContent` (Bitwarden reads `textContent` first; Chromium reads DOM node values), or text shown with `::before` that DOM readers miss. A visible-text extractor narrows this gap, but **the page always controls what the user sees**, so a label can never be a security boundary. It can only decide which approved value goes into which field.

### 3.2 What the open engines check before filling
| Check | Chromium | Firefox | Bitwarden (`dom-element-visibility.service.ts`) | Ours (`fill-visibility.ts`) |
|---|---|---|---|---|
| display/visibility | focusable | `checkVisibility` | element only | whole chain incl. same-origin parent frames, `inert`, `hidden` |
| opacity | — | `checkOpacity` (=0 only) | < 0.1 on element **and ancestors** | product < 0.1 or any 0 |
| size | ≥ 10×10 | — | ≥ 10×10 | ≥ 4×4 |
| position | not checked by design | — | inside the **document** scroll bounds (not the viewport) | centre inside the viewport (scrolls into view first) |
| clip-path | — | — | fixed list (`inset(50%)`, `circle(0)`, empty polygon, …) | not checked (hit test may catch it) |
| occlusion | — | — | `elementFromPoint` at the centre = field, its label, or own inline menu | same idea, centre point |

### 3.3 Checks needed to fill only what the user really sees
- **Hit testing has a known hole.** `elementFromPoint` **ignores elements with `pointer-events:none`** (MDN: "will be ignored, and the element below it will be returned", https://developer.mozilla.org/en-US/docs/Web/API/Document/elementFromPoint). A visual overlay with `pointer-events:none` therefore passes a centre-point hit test. That's Tóth's "full overlay". Use `elementsFromPoint()` and inspect what is painted **above** the field: opacity, background, size; treat any opaque non-descendant above it as covering. Sample several points (centre plus inset corners), not just the centre, to catch partial overlays.
- **Opacity**: multiply through the flat-tree chain (we already do). Remember `<html>`/`<body>` opacity (Tóth). `filter: opacity(…)` and `mix-blend-mode` aren't covered by the `opacity` property (my note; unverified against any manager).
- **Clipping**: `clip`, `clip-path`, ancestor `overflow:hidden` with the field outside the visible box, `transform: scale(…)` (`getBoundingClientRect` reflects transforms), `content-visibility:hidden` (`checkVisibility` default), `font-size:0`. The Leaky Autofill pages give one ready test per technique.
- **IntersectionObserver v2** (`trackVisibility: true`, `delay ≥ 100` ms): `isVisible` has "no false positives". It is false if any transform beyond 2D translate or proportional upscale, effective opacity < 1, any filter, or possible occlusion applies (https://web.dev/articles/intersectionobserver-v2). It's conservative, so it gives false negatives on ordinary pages (fades, filters). It's also expensive and async, so it's better as a strong signal or a gate for silent or one-click fills than as the only check. Support beyond Chromium is unverified; Edge is Chromium.
- **Timing**: measure at fill time, not detection time (we do). Re-check after any `scrollIntoView`. Treat recently added top-layer elements (popover/dialog) as suspicious, as Bitwarden now does.

---

## 4. Payment cards: where the fields live and how managers fill them

- **Stripe Elements**: card inputs are iframes from `js.stripe.com`. Stripe's CSP guide lists `frame-src https://*.js.stripe.com` because "Stripe.js … [starts] frames on different origins, where possible" (https://docs.stripe.com/security/guide). So split elements (`cardNumber`/`cardExpiry`/`cardCvc`) may sit in different origins, which matters for same-origin fill rules. Whether that actually happens for split card elements is unverified.
- **Adyen** (Card Component / custom card "secured fields"): "renders card input fields in iframes served by Adyen". Its config has a separate `iframeTitle` for `encryptedCardNumber`, `encryptedExpiryDate` and `encryptedSecurityCode`, which implies one iframe per field (my inference) (https://docs.adyen.com/payment-methods/cards/custom-card-integration).
- **Braintree Hosted Fields**: Braintree writes an iframe into each container you provide, one per field (number, CVV, expiry, postal code), and positions it as SAQ A (https://developer.paypal.com/braintree/docs/guides/hosted-fields/overview/javascript/v3/; Braintree blog https://www.braintreepayments.com/blog/your-checkout-our-iframes/).
- **Checkout.com Frames**: either a single iframe (one combined input) or multiple iframes (card number, expiry, CVV) (https://checkout.com/docs/integrate/frames/get-started). The React wrapper is deprecated in favour of "Flow".
- **PayU (PL/EU) Secure Form**: hosted by PayU in an iframe. `secureForms.add` takes the types `card` (all-in-one), `number`, `date` or `cvv` (https://developers.payu.com/europe/docs/checkout/secure-form/).
- **Przelewy24**: no official P24 documentation found for an embedded card iframe. A third-party plugin README describes "Card Payment 2.0 (white-label iframe)" with a `Przelewy24CardTokenization` script. Most P24 payments redirect to P24's own page. Unverified.

**How managers fill them**:
- **Chrome** (`AutofillDriverRouter::IsSafeToFill`, `components/autofill/core/browser/foundations/autofill_driver_router.{h,cc}`): forms from all frames of a tab are flattened. A field is filled if any of these holds:
  - its frame's origin equals the triggering field's origin;
  - it's on the main origin, the value is non-sensitive, and the permissions-policy feature `autofill` is enabled there;
  - the trigger was on the main origin and `autofill` is enabled in the field's frame.

  "Sensitive" is every type except card type, name and expiry, so the card number and CVC are sensitive. The `autofill` policy defaults to self and is force-enabled for frames that share the main frame's origin (`ContentAutofillDriver::IsPolicyControlledFeatureAutofillEnabled`). A cross-origin payment iframe therefore gets number/CVC only when the user triggers fill inside that origin's frame, unless the embedder delegates with `allow="autofill"`. The main-frame card number and CVC lose their type if a child frame also has them (rationalizer).
- **Bitwarden**: content scripts in every frame. Page details are collected per frame and a fill script is sent to each frame (`autofill.service.ts`). The untrusted-iframe check applies to logins (§3.1).
- **1Password**: "credit card data can span origins", always behind a confirmation the page cannot cover (support page, §1.5).
- **Dashlane** (2020): "We also explicitly exclude autofill for payment fields and Social Security number" from automatic fill, and all personal-data fill needs a click (https://www.dashlane.com/blog/how-dashlane-protects-you-against-autofill-attacks).

**Trade-offs**: per-field iframes mean a fill touches several frames. Allowing it widens the set of origins that receive the card number. Requiring the user to act inside the processor's frame (Chrome's model) is safe but needs per-frame triggers. The frame's own content script can't see the merchant's labels around it, so classification inside processor frames must rely on the frame's own DOM. Processors do label their inputs inside the frame (Adyen ARIA labels; Braintree hidden screen-reader labels per its styling docs).

**PCI**: these iframe integrations exist to keep the merchant at SAQ A. In January 2025 SAQ A (v4.0.1) dropped requirements 6.4.3 and 11.6.1 and replaced them with an eligibility attestation about script attacks on the payment page (secondary sources: https://blog.report-uri.com/pci-dss-4-0-1-saq-a-and-client-side-security-a-plain-english-faq/; exact SSC wording not checked). Nothing found that governs a user's password manager filling the processor iframe.

---

## 5. Addresses and identities

- **Poland**:
  - Google's address metadata (libaddressinput, Apache-2.0; https://chromium-i18n.appspot.com/ssl-address/data/PL): format `%N%n%O%n%A%n%Z %C` (name / organisation / street lines / "postcode city"); required fields address, city and zip; zip regex `\d{2}-\d{3}`; examples `00-950, 05-470, 48-300`. No province (województwo) in the postal format.
  - Chromium has a dedicated Polish address model (`components/autofill/core/browser/data_model/addresses/autofill_i18n_hierarchies.h`; countries with models: AU, BR, CA, DE, FR, IN, IT, MX, NL, PL, US). Formatting (`autofill_i18n_formatting_expressions.h`): `STREET_LOCATION = STREET_NAME + " " + HOUSE_NUMBER_AND_APT`, `HOUSE_NUMBER_AND_APT = HOUSE_NUMBER "/" APT`, `APT = APT_TYPE + APT_NUM`, `ZIP = ZIP_PREFIX "-" ZIP_SUFFIX`, full address = street, "zip city", state. Parsing expressions exist for PL zip, street location, street address, house number + apt and apt (`autofill_i18n_parsing_expressions.h`). With these, Chrome can split "ul. Marszałkowska 10/5" into street, house number and flat for forms with separate *ulica / nr domu / nr lokalu* fields, and fill each zip half separately.
- **Phones**: libphonenumber (Apache-2.0): PL country code 48, international prefix 00, and no national (trunk) prefix attribute in the metadata. National lengths are 9 (plus 7 for some types) (`resources/PhoneNumberMetadata.xml`). Chrome has split-phone types (country code, area code, prefix, suffix) and fills only one phone per section (rationalizer).
- **Names**: Chrome's structured name model (`autofill_structured_address_name.cc`, `autofill_structured_address_regex_provider.cc`) has CJK rules (two-character surnames) and Hispanic/Latinx rules (two last names, conjunctions `y|e|i`). For Polish "Imię" / "Nazwisko" it uses the generic first/last split. Field-type patterns for Polish names exist in Firefox (`imię`, `nazwisko`) but not in Chrome's public file (§1.1).
- **Identity-specific Polish fields** (PESEL, NIP, REGON): not covered by any engine's public patterns as far as I found. Unverified.

---

## 6. Mobile

### 6.1 Android AutofillService
- **What a provider gets**: `AssistStructure.ViewNode` (https://developer.android.com/reference/android/app/assist/AssistStructure.ViewNode) exposes:
  - identity and hints: `getAutofillHints`, `getAutofillType`, `getAutofillValue`, `getAutofillOptions`, `getImportantForAutofill`, `getIdEntry`, `getClassName`, `getInputType`, `getMaxTextLength`, `getMinTextEms`, `getMaxTextEms`;
  - text: `getText`, `getHint`, `getHintIdEntry`, `getTextIdEntry`, `getContentDescription`, plus text styling (`getTextSize`, `getTextColor`, `getTextBackgroundColor`, `getTextStyle`);
  - web: `getHtmlInfo` (tag + attributes), `getWebDomain`, `getWebScheme`;
  - geometry: `getLeft`, `getTop`, `getWidth`, `getHeight`, `getScrollX`, `getScrollY`, `getTransformation`, `getElevation`, `getAlpha`, `getVisibility`;
  - state: `isFocused`, `isEnabled`, `isOpaque`, and so on.

  Data a view marks sensitive via `ViewStructure.setDataIsSensitive` is stripped before `onFillRequest`. There's no `labelFor`-style link from a field to its label view in `ViewNode`, so a native app's label is a separate sibling `TextView` node. Whether such non-editable views are always present in the structure (the "important for autofill" rules) is unverified.
- **Chrome on Android** passes its own analysis to third-party providers (`components/android_autofill/browser/java/src/org/chromium/components/autofill/FormData.java`):
  - per field: `setAutofillHints(autocomplete tokens)`, `setHint(placeholder)`, `setWebDomain(origin)`, `setDimens(bounds)`, and `setVisibility` (focusable → VISIBLE);
  - `HtmlInfo` attributes: `name`, `type`, `label` (Chrome's inferred label from §1.1), `id`, `ua-autofill-hints` (Chrome's heuristic type), `crowdsourcing-autofill-hints`, `computed-autofill-hints`, `crowdsourcing-predictions-autofill-hints`, `maxlength`, and `visibility` behind a feature flag.

  Native third-party autofill in Chrome was announced for Chrome 135, replacing accessibility "compatibility mode" (https://android-developers.googleblog.com/2024/10/chrome-3p-autofill-services.html). That it shipped as planned is unverified.
- **Reusing one classifier**: the inputs map well onto a shared feature record: label text (Chrome's `label` attribute, or the nearest sibling `TextView` by geometry for native apps), hint/placeholder, autocomplete hints, input type, max length, and geometry. Native apps need geometry from accumulated `getLeft`/`getTop` and scroll offsets. Browsers other than Chrome may pass less: GeckoView's structure is unverified.
- **Security**: AutoSpill (Black Hat Europe 2023) showed managers filling credentials for a WebView page into the hosting app's view hierarchy, where the app can read them (https://www.bleepingcomputer.com/news/security/autospill-attack-steals-credentials-from-android-password-managers/). Bind fills to `getWebDomain()` and the package, not to labels.

### 6.2 iOS credential providers (`ASCredentialProviderViewController`)
From Apple's AuthenticationServices updates page (https://developer.apple.com/documentation/updates/authenticationservices; the newest section there is June 2024):
- passwords;
- passkeys;
- one-time codes (iOS 18: `ProvidesOneTimeCodes`, `ASOneTimeCodeCredentialRequest`, `completeOneTimeCodeRequest`);
- **text insertion into arbitrary fields** (iOS 18: `ProvidesTextToInsert`, `prepareInterfaceForUserChoosingTextToInsert()`, `completeRequest(withTextToInsert:)`), which the user starts from the AutoFill menu.

There's **no API for third-party card or address fill**; text insertion is the only general path. I found no iOS 26 credential-provider additions for cards or addresses (unverified). The WWDC25 passkey session covers account creation, passkey import/export and upgrades (https://developer.apple.com/videos/play/wwdc2025/279/). The provider doesn't receive the page's DOM or labels, so no label classifier runs there.

---

## 7. Recommendations

### 7.1 Scoring model vs ML
- **What the evidence shows:**
  - Chrome ships regex patterns with per-pattern scores and keeps its ML model behind a default-off flag.
  - Firefox ships Fathom (hand-written features + learned weights + logistic output, thresholds 0.5–0.75) for card, new-password and sign-up detection, and keeps transformer ML for addresses on pre-release only.
  - Dashlane says it ships a distilled on-device neural model.
- **Suggested path:** a Fathom-style model.
  - Features are computed in the content script, then scored in the Rust/WASM core.
  - Signals:
    - strong: the visible label (explicit `<label>` / `aria-labelledby` / geometric left-or-above text, read as *visible* text), input type, `autocomplete` (kept as a signal, not a decision), and field order relative to other classified fields (password after username, confirm after new);
    - medium: placeholder, section heading or legend, submit-button text, form-level intent (login vs sign-up vs change: heading, button and field-count features as in Firefox's NewPasswordModel);
    - weak: `name`, `id` and `class` tokens.
  - Weights are learned offline with logistic regression on a labelled corpus. That keeps the model small, explainable (per-feature contributions can be logged) and identical on Android.
  - Distil a neural model later only if the corpus shows the linear model plateauing. This is my recommendation, not a sourced fact.
- **Keep security outside the classifier**: origin binding, visibility checks, user-initiated fill, cross-origin frame rules. Visible labels are page-controlled (§3.1).

### 7.2 Section and rationalization rules worth copying
- Chrome's: at least 3 distinct types before address heuristics, one phone per section, card-number offset splitting, the multi-origin card rule, `maxlength`-based year format, and street-line renumbering.
- Firefox keeps invisible `<select>`s, because custom dropdowns hide the real select.

### 7.3 Per-site learned corrections ("this field is the username")
How others store them:
- **Firefox LoginRecipes** (`toolkit/components/passwordmgr/LoginRecipes.sys.mjs`): JSON recipes with `hosts`, `pathRegex`, `usernameSelector`, `passwordSelector`, `notUsernameSelector`, `notPasswordSelector` and `description`, from Remote Settings collection `password-recipes` plus local ones.
- **Bitwarden**: per-item custom fields whose *name* is a matcher: plain name, or `id=`, `name=`, `label=`, `placeholder=`, `regex=`, `csv=`, matched against `htmlID`, `htmlName`, `label-left/right/tag/aria` and `placeholder`. "Linked" custom fields map a page field to the item's username/password (`autofill.service.ts`, `findMatchingFieldIndex`, `fieldPropertyIsMatch`). Stored encrypted in the vault item.
- **Dashlane "Train Dashlane"**: user overrides per field (what to fill, or don't fill) and per page or site from the popup or extension; "the app will remember your settings" (https://www.dashlane.com/blog/train-dashlane-autofill-customization-settings, 2021–22). Storage and sync aren't documented.
- **Chrome**: crowdsourced types keyed by form/field signatures, which are hashes of host + form name + field **names** (§1.1).
- **Apple's password-manager-resources** (MIT): community quirks, i.e. password rules, shared credentials, change-password URLs, sites that append 2FA to the password, and sites asking for other services' credentials when embedded (https://github.com/apple/password-manager-resources/tree/main/quirks).

For a vault that distrusts developer attributes: store a correction as an encrypted per-item (or per-site) recipe with **several anchors** (visible label text, ordinal among visible fields of the form, input type, plus id/name as tie-breakers), match with a score, and fall back to the classifier when anchors disagree. Custom form recipes for user-defined items are the same structure. This is my design proposal.

### 7.4 Test corpus
- **Chromium** (BSD-3 for Chromium-authored files):
  - `components/test/data/autofill/heuristics/input/*.html` (184 files) with expected output in `…/output/*.out`. Format: `TYPE | name | label | value | section`, e.g. `NAME_FIRST | fn | First name: |  | fn_1`. Many inputs are snapshots of real retailer checkouts (e.g. `017_checkout_advanceautoparts.com.html`), whose copyright isn't Chromium's. I found no licence statement, so treat those as not reusable without checking.
  - `components/test/data/autofill/label-doms/basic-test.{html,json}` is a small, Chromium-authored label-inference fixture (expected label and source per input).
  - No Polish fixture names found. `heuristics-json/` and `internal/` dirs exist; `internal` is not public.
- **Firefox** (MPL-2.0 code):
  - Synthetic fixtures in `browser/extensions/formautofill/test/fixtures/*.html` (iframes, sandboxed iframes, dynamic forms, DE/FR heuristics).
  - Real-site snapshots in `…/fixtures/third_party/` (BestBuy, Ebay, Lufthansa, Walmart, …). Its README says: "These files are not made available under an open source license".
  - The Fathom training corpora (`fathom-form-autofill`, `fathom-login-forms`) aren't reachable (404).
- **Leaky Autofill** test site (BSD-3-Clause, https://github.com/LeakyAutofill/leakyautofill.github.io): 15 hiding techniques × login/PII/card. A ready negative-visibility suite for `fill-visibility.ts`.
- **Tóth's demo pages**: linked from his article. Licence not checked.
- **Licence fit**: the project is GPL-3.0-or-later. Chromium (BSD-3), libaddressinput/libphonenumber (Apache-2.0), Apple quirks (MIT) and Leaky Autofill (BSD-3) can be included with notices. Mozilla code is MPL-2.0, file-level copyleft that is GPL-compatible through MPL's Secondary License clause unless a file is marked "Incompatible With Secondary Licenses" (not checked per file). Bitwarden's GPL-3.0 code (outside `/bitwarden_license`) is compatible. Real-site HTML snapshots from either browser are not open-licensed.
- **Practical approach**: author our own fixtures (DOM snapshots that reproduce real layouts, written by us), with a JSON expectation per field (type, expected visible label, label source, visible yes/no). Run them headless (Playwright with Edge/Chromium) so geometry and visibility are real, add a Polish set, and add the Leaky Autofill and clickjacking pages as negative tests.

### 7.5 Specific gaps this research points at in the current extension (read-only review)
- `detect.ts` classifies only from attributes, and `isShown()` does a single computed-style check on the field itself. Label text enters only the save path (`save-heuristics.ts` `hints`).
- `fill-visibility.ts`:
  - tests one centre point with `elementFromPoint`, which **skips `pointer-events:none` overlays** (§3.3), so an overlay above the field can pass. Use `elementsFromPoint` at several points;
  - doesn't check clip-path or `clip`, and doesn't watch for top-layer (popover/dialog) elements;
  - minimum size is 4 px (Chromium and Bitwarden use 10).
- Our own inline UI (`fill-inline.ts`, not reviewed in depth) should be checked against Tóth's list: closed shadow root, opacity watch on root, `<html>` and `<body>`, top-layer checks, a hit test before acting on a click.
