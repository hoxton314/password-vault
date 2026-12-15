# Design v3 review: browser extension restyle (board 14)

Independent reviewer, 2026-11-18, worktree at `e1f7d33` (detached), compared with master `4b7e47c`
(`git diff 4b7e47c..e1f7d33 -- extension/ crates/`). Scope: the toolbar popup (unlock, MP fields, confirm
sheets, D24 re-prompt, copy + "Clear now", keyboard shortcuts, the new `clipboard.clear` and
`desktop.open` page requests), the setup tab (pairing code 1 / code 2, the stop warning, standalone MP +
key step, error screens), the in-page UI (field icon, suggestion iframe, save/update bubble, passkey
bubble and window, one-time-code row), the shared C v2 CSS / fonts / mark, and the daemon's new paired
request `open_app` (`crates/pvault-daemon/src/nm/`). The question throughout: did the restyle change
what a click or key does, what a page can observe, or what secret is shown where. I read the code and
the spec, not the commit messages, briefs or docs/DESIGN-IMPLEMENTATION.md. Requirements checked:
deploy-clients DC-7, DC-8; threat-model TM-R25, R26, R27, R42; reviews P4A-1, P4A-3, P4C-1, P4C-2;
PLAN D22, D24, D49.

Proof (passes when the weakness is real; synthetic data only):

- `extension/e2e-proof/dv3-1-rp-clamp.mjs` (not committed: it rebuilds the pre-fix layout, so its check now lives as the regression test "the RP ID has its own line … (review DV3-1)" in `extension/e2e/passkey.test.ts`) (Chromium 1255, no extension load, layout only): after
  `npm run build`, `PVAULT_CHROMIUM=$PLAYWRIGHT_BROWSERS_PATH/chromium-1255/chrome-linux64/chrome node
  e2e-proof/dv3-1-rp-clamp.mjs`. It builds the same DOM as `bubble.ts` `show()` (create, standalone)
  against the built `passkey-bubble.css` at the bubble's fixed 340 × 280 and checks whether the RP ID's
  line boxes are inside the clamped `.pkb-sub`. Result: 1 of 3 line boxes of `evil-shop.example` is
  clipped while the page-chosen user name `alice · accounts.google.com · joins your “Google” login …`
  is fully shown. Exits 0 ("WEAKNESS REAL").

The existing unit suite (296 tests) passes unchanged at this commit. The daemon's `open_app` test
(`tests/nm_paired.rs`) was read, not re-run (the fast disk at 77 %).

## Findings

| Id | Sev | Where | What | Attack | Proof | Suggested fix |
|---|---|---|---|---|---|---|
| DV3-1 | low | `src/passkey/bubble.ts` (`sub` for create: user name · RP ID · target in one `.pkb-sub`), `static/passkey-bubble.css` (`.pkb-sub` `-webkit-line-clamp: 2; overflow: hidden`) | Before the restyle the RP ID had its own line in the bubble's head (`pkb-head`, always visible). In "Save a passkey?" it now comes **after the page-chosen `user.name`** inside a paragraph clamped to two lines. `displayText` allows 64 characters and keeps `·`, so a page can fill the visible lines with its own text and push the real RP ID (partly or wholly) out of view. The paired "Sign in with a passkey?" variant (RP ID alone in `.pkb-sub`) and the passkey window are not affected. | A page registers a passkey with `user.name = "alice · accounts.google.com · joins your “Google” login …"`: the bubble reads like a Google passkey being added to the owner's Google login, while the real RP ID is clipped. Limited: the browser restricts the RP ID to the calling origin's registrable domain, "Asked by `<origin>`" stays visible on its own line, and the outcome is a passkey for the attacker's own site (no secret leaves). Mostly a trust/confusion regression of a "name the host" rule. | `extension/e2e-proof/dv3-1-rp-clamp.mjs` (layout proof, see above). | Put the RP ID back on a line of its own that page-chosen text can't reach (e.g. in the title line or directly under it, `white-space: nowrap; text-overflow: ellipsis` from the left, never clamped), and put the user name after it. Same rule for the save bubble's "update" line (host before user). |
| DV3-2 | info | `src/popup/item.ts` (`fetchCode` + `totpTimer`) | The quick view shows a non-sensitive item's one-time code as soon as it opens and refreshes it every period while the popup stays open. If a fetch fails after the first success (vault locked meanwhile, `locked`, paired `daemon_unavailable`), the last code stays on screen unmasked and `fetchCode` is retried **every second** (paired: one native request, and one daemon refusal log line, per second) until the popup closes. The popup doesn't re-render on lock. | No page involvement. Someone at the unattended screen sees a code (≤ 1 period valid) after the vault locked; log noise in paired mode. | Code reading. | On a failed refresh mask the code again, stop the interval, and say why ("Locked."); or listen for the worker's lock event and re-render the popup. |
| DV3-3 | info | `extension/src/pages/pairing.ts` `NO_WINDOW_WARNING` vs `docs/spec/crypto.md` §8.5 step 5, review D65C-3 | The code-2 stop warning was reworded ("If no Password Vault window showed you a code, stop: something else is answering this browser.") and now sits in an attention banner next to the field (and stays on the wrong-code screen). Meaning and placement are kept (TM-R42: the warning is shown with the code-2 field, before anything is typed); the spec still quotes the old sentence and the code comment says "word for word". | None. | Code reading. | Update the quoted text in crypto §8.5 / the D65C-3 note, or keep the old sentence. |
| DV3-4 | info | `src/content/save-capture.ts` (bar host `right:12px; width:min(340px, calc(100vw - 24px))`), `src/content/fill-inline.ts` (`IFRAME_W` 320 → 340) | `100vw` includes the vertical scrollbar but a fixed box's `right` is measured from the viewport without it, so in a window narrower than ~364 px with a classic scrollbar the save bubble's left edge goes off-screen (12 px − scrollbar width). IntersectionObserver v2 then never reports it fully visible and Save/Update never arm. The wider inline iframe has the same edge case below 342 px. Fails closed (the popup still has the pending save); no security impact. | A page can't use it for anything but making the bubble unusable at tiny widths, which it can do anyway by covering it. | Code reading. | `width: min(340px, calc(100% - 24px))` on a host whose containing block is the viewport (or compute from `document.documentElement.clientWidth`). |

## Concerns for the owner (decisions or spec choices that look risky; not findings)

- **Decision 4: the popup shows a one-time code without a click.** A non-sensitive item's code is
  fetched and displayed when the quick view opens (sensitive ones aren't, D24 holds: the core's `totp`
  is gated and `item.ts` skips the fetch for `sensitive`). In paired mode every display and refresh is a
  value the daemon serves and logs. Showing it only after a click on "Show" (or on Alt+T) would keep the
  popup's "nothing secret is shown" rule intact.
- **Enter fills from the popup by default.** The first fill row is focused when the matches arrive, so
  toolbar click + Enter fills the top match. Only matching logins (the matcher decides again in the
  worker/core) and only the popup can receive the key, so no page can drive it; but a held or stray
  Enter after opening the popup fills without a look at the reason line of a flagged match (insecure
  page, possibly framed, non-unique host). Consider "Enter fills" only for matches without flags.
- **`open_app` focuses a window on the extension's request.** Paired only, rate-limited per connection
  (a reconnect resets it), works while locked. A popup click is the only caller, so it's fine as built;
  if the extension ever calls it automatically (e.g. on a passkey request), focus stealing while the
  owner types in a page would send keystrokes to the vault window.
- Pre-existing, not changed by the restyle: the field icon's own gate is `ICON_VISIBLE_MS = 300`, below
  DC-7's 500 ms (the suggestion iframe it opens keeps the 500 ms gate before any fill).

## What I checked and found sound

- **Popup keyboard.** Enter on a row (`addRow` keydown) and in the search field ignore `repeat`;
  Enter at document level only fires with `document.body` as target, never inside a sheet, never on a
  non-home screen. Every confirm sheet (`sheet()`: manual fill TM-R25, D49 "Allow filling …", sibling
  "Fill once") focuses **Cancel**, never the confirm; a held Enter that opened a sheet hits Cancel on
  its first repeat and closes it, and the next repeat is dropped (`e.repeat`). No shortcut reaches a
  sheet's yes button: `runSelected` runs the selected row's *primary*, which for a manual result or a
  sibling *opens* the sheet; the D49 "Allow" sits only behind the banner button + sheet. Alt+G with a
  sheet open replaces the screen and clears the sheet registration; Esc closes the sheet first, then goes
  back. Alt+U/P/T act only in the quick view and go through `copyField` → `withReauth`, so a sensitive
  item's password and one-time code still ask for the MP (standalone) or the desktop prompt (paired);
  username copies need none (as before). Shortcuts do nothing while locked (`view.state !== "unlocked"`).
  Copy-only (D49) rows' Enter copies (D24-gated), never fills. Paired mode still has no manual fill.
- **D24 in the quick view.** The `sensitive` flag comes from both `matchWeb` and `search`
  (`js.rs`), the quick view never fetches a sensitive item's code, and the core's `totp`/`copy_value`
  gate them anyway (`session.rs`), so a UI slip would yield `reauth_required`, not a value.
- **D22 / "Clear now".** All copies (standalone and paired, generator included) go through the offscreen
  `copyText` with the unchanged 30 s timer; `clipboard.clear` is popup-only (`PAGE_ALLOWED`), takes no
  parameters (`hasExactly`), and only clears when a copy of ours is pending (`clearClipboard` checks the
  timer). The popup's countdown is display only.
- **`desktop.open` / `open_app`.** Popup-only request; the worker refuses it unpaired (`not_paired`) and
  waits for an authenticated connection. Daemon: listed in `PAIRED` only, so unauthenticated peers get
  `not_authenticated`; returns exactly `{"type":"ok","id"}`; nothing about the vault; ≤ 1 launch per 2 s
  per connection (`busy` otherwise); goes through the same cancel/`paired.still()` wrapper as other
  paired requests (the launch itself happens before the final `still()` check, harmless); logged with
  the label and pairing short id only. Working while locked is by design (TM-R42 as built lists it).
- **In-page surfaces (DC-7, P4A-1, P4A-3, P4C-1).** No MP field anywhere page-embedded (inline locked
  text, save bubble, passkey bubble's captions point to the window/desktop). The field icon has no
  state classes and one constant label/title; size changes only (18 → 26 px), same for every state. The
  one-time-code row says "Fill code · `<title>`" with no digits. The suggestion iframe, save bubble and
  passkey bubble keep fixed sizes that don't depend on vault content (340 × 212, 340 × 172, 340 × 280);
  the visibility gates, `isTrusted` checks, arming delays, token-over-postMessage and `runtime.Port`
  context are untouched. The passkey bubble's larger height only makes more frames fall back to the
  extension window (`bubbleRefusal` → `too_small`), which is the safer surface. All new DOM is built with
  `el()` / `createElementNS` and `textContent` (TM-R27); `markSvg` sets only static attributes.
- **Passkey window and bubble (TM-R26, P4C-2).** Same armed/other button lists, no initial focus on any
  action, primary renamed only ("Verify", "Verify and save"); a paired "Verify" still only asks the
  daemon, which verifies per use.
- **Setup tab (TM-R42).** Code 1 is rendered only from `pair.begin`'s result (after the reveal), split
  into two spans for reading while `textContent` stays the six characters; code 2 is typed and sent to
  the worker (no comparison in the page); a mismatch shows the stopped screen with no retry on the same
  pairing; the stop warning is visible beside the code-2 field before anything is typed (wording: DV3-3).
  The "key changed" screen focuses Cancel. The choice screen's pre-focused pairing card only starts a
  pairing (code + touch still needed). SecurityError on the key step now cancels the enrolment instead
  of offering a retry that can't work (fine).
- **CSS / fonts / mark.** Everything is bundled: `build.mjs` copies the OFL TTFs, tokens and SVG marks
  from in-repo sources into `c2/`; no `@import`/`url()` points outside the extension, the manifest's
  `web_accessible_resources` still lists only `inline.html`, `notify.html`, `passkey-bubble.html` (the
  CSS and fonts are fetched by those extension-origin documents, not exposed to pages). The extension
  CSP is unchanged. Our iframes' boxes are styled inline inside closed shadow roots (`frameBoxCss`), so
  pages can't restyle them beyond what they already could on the host (covered by `hostStyleOk` and IOv2).
  The fonts and colours are public, so a page could imitate the look, which it always could; the trust
  rules don't rest on the look.

## Resolution: DV3-1..DV3-4 (+ the code row's ring, `#pair` on first run) (dv3-fix, 2026-11-18)

The proof `extension/e2e-proof/dv3-1-rp-clamp.mjs` is kept as written (it rebuilds the old bubble DOM, so
it still prints "WEAKNESS REAL" by construction); its check now lives in the e2e suite against the real
bubble: `e2e/passkey.test.ts` "the RP ID has its own line before the page-chosen user name, never
clamped (review DV3-1)". Lint, unit (302) and the full e2e suite pass; `./build.sh --no-wasm prod` builds.

| Id | Status | What changed |
|---|---|---|
| DV3-1 | **Fixed** | `passkey/bubble.ts`: the RP ID is its own `<p class="c-mono pkb-rp">` right under the title, before any page-chosen text; `passkey-bubble.css` gives it no clamp and no ellipsis (a long one wraps; the area above the buttons shrinks instead). "Save a passkey?" then shows `<user name> · <the login it joins>` in `.pkb-sub`, still clamped to two lines. "Asked by <origin>" is unchanged. The passkey window already had the RP ID on its own unclamped line before the account, so it is unchanged. e2e: a 64-character user name naming another site; the RP ID's line boxes are all inside the card, its box isn't cut, its computed line clamp is `none`, it precedes the user-name line, and that line is clamped. |
| DV3-2 | **Fixed** | `popup/code-refresh.ts` (new, timers injected) runs the quick view's code: a failed refresh (not ok, bad shape or thrown: locked, `daemon_unavailable`, …) replaces the code at once with "Code unavailable" (no digits), stops the per-second interval, retries once a second later and then stops until the popup is opened again; requests never overlap. `item.ts` uses it and disposes it with the view. Unit: failure → hidden at once, exactly one retry, no timer left, no further requests; a successful retry resumes; a thrown fetch counts as a failure. |
| DV3-3 | **Fixed** (code follows the spec) | `pages/pairing.ts` `NO_WINDOW_WARNING` is now crypto §8.5 step 5's sentence word for word: "Type the code shown in the Password Vault window. If no window appeared, stop: something else is answering." (same text in `linux-fill.md`, `extension/README.md` and the D65C-3 note, which already quoted it). Placement unchanged (beside the code 2 field before anything is typed, and on the wrong-code screen). e2e `setup.test.ts` / `paired.test.ts` assert the new text exactly; `DESIGN-IMPLEMENTATION.md` updated. |
| DV3-4 | **Fixed** (fail closed below the minimum) | `content/in-page-style.ts` `fitWidth` / `viewportWidth`: width = min(design width, viewport − 24 px), the viewport measured with `documentElement.clientWidth` (no scrollbar; capped by `innerWidth` for quirks pages); height stays fixed. Below 240 px wide, or a viewport shorter than the surface, the surface **isn't shown**: the save bubble isn't created (the popup keeps the pending save) and the field icon opens no iframe (the popup lists the matches). The save bubble follows a resize (new width, or hidden; either restarts its visibility clock through the existing watch); an open iframe closes when the width it may have changes. e2e at 360 px with a scrollbar: both surfaces fully inside `clientWidth`, the iframe's row fills and the bubble's Not now works (both armed); at 250 px neither is shown and the popup has the pending save. Unit: `fitWidth`. |

**Lead-approved addition, the code row's countdown ring.** `background/fill.ts` keeps, per item, the
period and the end of the current period from TOTP results the worker already gets (the inline code fill's
`totpFor`, and the popup's `vault.totp` through `index.ts` → `fill.noteTotp`); only those two numbers,
dropped on lock. The OTP offer in `inline.context` gets additive `period` / `remaining_s` when known. **No
code is fetched to draw the ring** (there is no period without a code in the core's API, and a paired
fetch would be a logged daemon value), so an item's first offer in a session has no ring. `inline/index.ts`
draws a 20 px SVG ring (no text, `aria-hidden`) and counts down and wraps it locally once a second
(`shared/totp-ring.ts`; periods are epoch-aligned like the core's `otp::totp_seconds_remaining`), with no
further request; the code is fetched only on the user's click, as before. Unit: ring maths; the context's
keys with and without a seen result, no `totp` call to draw it, the code not in the context. e2e: the ring
appears after the popup showed the code, counts down, the frame has no digits, and the popup's code is in
neither the iframe's nor the page's HTML; without a seen result the row has no ring.

**Popup → setup `#pair`.** `pages/setup.ts`: on first run (no device) with the desktop app answering
protocol 2 (running or not), `#pair` starts the pairing directly, with the first-run choice as its way
back (Cancel / "Choose another way"), as the re-pair paths already did. e2e (`paired.test.ts`): the popup's
card opens `setup.html#pair`, code 1 shows without the choice screen, Cancel returns to the choice.
