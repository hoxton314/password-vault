# Kreatura theme handoff (2026-11-25)

A third built-in UI theme, **Kreatura** (plum ground `#251E2D`, cream action `#E2CFA0`), on every
client, added the way Graphite and Signal were (see internal development note, whose storage, cache,
daemon/NM and contrast-test rules apply unchanged). Unlike those two it is more than a token swap: the
owner chose the boards' fonts, square corners, cut-paper fills and dashed focus ring too (section
"The Kreatura look"). Owner request 2026-11-25, orchestrator OK. Graphite and Signal are unchanged
(except the mobile Settings row, choice 5).

Design canvas: a private design canvas, page "Page 3 · Kreatura (plum +
cream)" (`page-kreatura`), boards `project/K-*.dc.html`, token board `K-C-Tokens`.

## Branch

| Branch | What |
|---|---|
| `theme-kreatura` | Everything: core + FFI + WASM, spec rows, `design/themes.json`, daemon/NM tests, `pvault-ui` palette (desktop, picker, tray panel, prompts, keyring overlay), extension, web viewer, `/ceremony`, iOS, Android, this file |

One branch from `origin/master` `ed95f8e`, so it merges on its own.

## How it works

- **Stored value** `"kreatura"` in the personal vault's `vault_settings.theme` (data-model §2.9; the
  §2.9 text and the §16 row now list three values). Absent, unknown or non-text values still mean
  graphite and are kept verbatim. Every cache is parsed strictly: only the exact string `kreatura`
  selects it (`Kreatura`, `kreatura\n`, `kreatura ` are graphite), in core `Theme::parse`, WASM
  `themeFromCache`, the extension's `parseTheme`, the viewer's `themeId`, `/ceremony`'s
  `themeFromCached`, iOS/Android through the FFI's `theme_from_cache`. (Exception, unchanged from
  before: the daemon's own cache file, 0600 and written only by the daemon, is trimmed of
  surrounding whitespace before parsing, for every theme.)
- **Core**: `Theme::Kreatura`, `Theme::ALL` has three entries (the order pickers show: Graphite,
  Signal, Kreatura). FFI `ThemeId::Kreatura` (uniffi: Swift `.kreatura`, Kotlin `ThemeId.KREATURA`).
  NM `set_theme` accepts `"kreatura"` through `Theme::from_known`; nothing else changed there.
- **Tokens**: `design/themes.json` `themes.kreatura`, 47 tokens, generated into
  `web/shared/themes.css` + `extension/static/c2/themes.css` (`:root[data-theme="kreatura"]`), and
  repeated in `pvault-ui` (`Palette::KREATURA`), iOS (`PVPalette.kreatura`), Android
  (`ThemePalette.Kreatura`); each client's test compares its copy with the JSON token by token.
- **Where the values come from**: the 25 rows of `K-C-Tokens`; every other token was read off the
  K-* boards against their C-* twins. Once each board's `<helmet>` style block is removed, every K
  board lists exactly as many colours as its C twin in the same order, so each graphite token maps to
  the Kreatura value in the same element (e.g. `secondary_hover #252A34 → #3A3043`,
  `touch_panel #1D1A33 → #2F2738`, `stage #08090B → #17121D`, `working_dialog → #2D2535`,
  `danger_hover → #F6B8A8`, `danger_pressed → #E08A74`, borders `#866C4E / #566561 / #805858`).
  `link_hover #FBF1D6` is the boards' `a:hover`.
- **Kreatura behaves like graphite where Signal is special**: its selection is a dark fill
  (`#40354A`), so `selection_busy = selection`, `on_selection` is white (the boards' selected nav
  text), and every colour the screens put on a selection keeps itself (`on_selection_or` is the
  identity; tested). Its cream accent is text-safe (8.9:1 on raised), so `accent_text` is `accent`
  (as graphite), not `accent_hover` (as Signal). The extension's `--sel-*` overrides stay
  Signal-only.
- **Contrast**: every text pair the existing tests check is ≥ 4.5:1 in Kreatura (lowest:
  `text_subtle` on `raised` 4.82, then `text_subtle` on `surface` 5.32, `on_highlight` on
  `highlight` 5.33, `danger` on `danger_bg` 5.41); `text_subtle` is never on a
  selection (4.06 there; the tokens board says "counts, hints only"). Tests iterate over all themes on
  every client (Rust `pvault-ui` + prompt styles + picker overlay, extension stylesheets rule by rule,
  viewer, `/ceremony`, iOS, Android).
- **Settings**: every theme picker shows three choices from the one list (`Theme::ALL`, `THEMES`,
  `themeChoices`, `ThemeChoices`).

## The Kreatura look (owner decision 2026-11-25: the full board look)

Kreatura is not only a token swap: the owner chose the boards' fonts, square corners, cut-paper
fills and dashed focus ring too (orchestrator message 2026-11-25). Graphite and Signal keep Space
Grotesk + Fira Code, their radii and their 2 px solid ring. Where the boards contradict themselves,
the drawn elements win over the board's CSS block and the K-Main rule text. Every client follows
these rules (derived element by element from the K-* boards against their C-* twins):

1. **Fonts** (both SIL OFL 1.1, unmodified upstream TTFs in `crates/pvault-ui/fonts/`, latin +
   latin-ext, licences next to them; self-hosted, never fetched):
   - **UI text** (everything that is Space Grotesk in graphite): **IBM Plex Mono**, same size and
     weight (400 Regular, 500 Medium, 600 SemiBold, 700 Bold).
   - **Exact text** (everything that is Fira Code in graphite: secrets, codes, hosts, keys):
     **IBM Plex Mono**, same size and weight, ligatures / contextual alternates off as before.
   - **Titles**: every **bold (700) heading of 20 px or more** becomes **Amatic SC 700** at
     `round(1.55 × size)` px (20→31, 22→34, 24→37, 26→40, 28→43, 30→46, 32→50, 36→56, 40→62; the
     boards' one exception, 30→46, is used where a 30 px title exists), line height 0.95, letter
     spacing +0.02 em. Bold text under 20 px stays IBM Plex Mono at its size.
2. **Radius**: every corner radius of **8 px or less** (r_xs 3, r_sm 4, r_md 6, phone cards 8,
   pills drawn with those) is **0**. Radii of **10 px or more** stay as they are (toggle tracks,
   Android's Material shapes, bottom sheets, iOS switch-like pills, app icons, device frames), as do
   circles (status dots, radio buttons).
3. **Focus ring** (where the app draws its own; system-drawn focus keeps its look): **3 px dashed
   accent `#E2CFA0`, 3 px offset**, instead of 2 px solid with 2 px offset. Over a selection fill
   it stays cream (7.5:1 on `#40354A`).
4. **Cut paper**: a solid cream fill (`accent #E2CFA0`) is clipped to the polygon
   `(0.8 % 6 %, 99 % 0 %, 100 % 94 %, 0 % 100 %)` of its box (CSS `clip-path: polygon(...)`; on
   native clients the same four points with the platform's path / shape API). It applies to:
   primary buttons (in every state, so hover/pressed don't jump), kbd chips on an accent fill,
   accent-filled progress / meter bars, and the "on" track of toggles. Elements that are not a
   solid cream fill (outlines, text, icons, the selection) are not clipped. Text inside stays
   within the clipped area (the cut is at most 6 % of the height / 1 % of the width).
5. Every text pair stays ≥ 4.5:1; touch targets keep their size; labels must still fit with Plex
   Mono's wider glyphs (phone widths, the 380 px popup): truncate or wrap the way each screen
   already does, never overlap.

## Choices made, owner to confirm

1. **Contradictions on the boards** were settled by the drawn elements (orchestrator rule,
   owner decision 2026-11-25): radius 0 (the token board's CSS block and K-Main rule 06 still say
   4 / 6 px) and a 3 px dashed ring with a 3 px offset (K-Main rule 04 still says 2 px solid). The
   radius cut-off (≤ 8 px → 0, ≥ 10 px kept), the title rule (bold ≥ 20 px → Amatic at ×1.55) and
   the list of cut-paper elements are read off the boards (see "The Kreatura look").
2. (orchestrator OK 2026-11-25) **Scrim** is the board's plum-black 82 % (`#110D15D1`, table row + every board element), not the
   62 % black in the board's CSS block (copied from the template). On iOS `PV.scrim` now follows the
   theme (it was a constant; nothing draws it yet).
3. (orchestrator OK 2026-11-25) **`kbd_on_danger`** keeps the boards' literal value, graphite's `#2A0A1029` (the boards didn't
   re-tint it).
4. (orchestrator OK 2026-11-25) **Avatars unchanged.** The boards turn graphite's `#C4B5FF` into cream everywhere, which also
   recolours avatar `id_6`'s letter; as with Signal (theming choice 4) the avatars keep their shared
   hues, and cream is used only for `selection_icon`.
5. **Mobile Settings layout.** Three choices don't fit next to "Theme" on a phone (the two-choice
   control was 200 pt / 184 dp wide). On iOS and Android the segmented control now sits under the
   title and subtitle, full width, equal shares, in every theme. Desktop and extension keep their
   inline control (three segments fit). This is the one change Graphite and Signal users see.
6. The app icons, tray icon and system-drawn UI keep their look (as for Signal).
7. **Cut paper in every state, disabled included** (desktop, web, iOS, Android): the primary button
   keeps the cut when hovered, pressed or disabled (disabled fill is `disabled_fill` / `raised`, not
   cream), so its shape never jumps. Only cream fills are cut otherwise.
8. **What counts as a cut fill.** Cut: primary buttons (and on Android the FAB and the editor's
   Save, which are primary actions), accent kbd chips, the step indicator's current bar, the accent
   progress bars (desktop unlock/overlay, Android `BusyBar`, whose clip also covers its track) and
   app-drawn toggle "on" tracks (desktop, iOS), the desktop attachment upload bar (square and cut in
   Kreatura; iced's own bar as before in the other themes). Key chips *on* a primary button are
   translucent, not cream, so they are not cut (review 2026-11-25). Not cut: the checked checkbox's
   cream box (a 16 px control mark, like the radio dots), Android's Material `Switch` track
   (Material draws it), desktop tab underlines, the extension's step circle and length slider
   (gradient, under a pixel), the generator slider, letter-rail bubble, radio dots and other circles.
9. **Web cut paper sits on a `::before` layer** behind the button's content (the button itself is
   transparent), so `clip-path` doesn't also cut the button's own dashed focus ring.
10. **Focus ring details.**
    - The dash pattern is 9 px dashes with ~6 px gaps, stretched so each side starts and ends on a dash (desktop; the web uses the browser's `dashed`).
    - Desktop draws the ring outside the control without changing layout, so next to a clipping container's edge it can be cut off.
    - Web rings that were inset (popup open row, inline suggestion rows) stay inset at -3 px, because a ring outside a row would be cut off by the scrolling list.
    - The extension's in-page field icon uses the same ring.
    - Focus iced doesn't track (buttons, rows) still gets no ring, as before.
    - The picker panel's search field has no ring in any theme.
    - iOS and Android draw no focus ring of their own; the focused input border, a 1 pt/dp accent stroke, is treated as an input state and is unchanged.
11. **Title details.**
    - iced has no letter-spacing, so desktop titles don't get the +0.02 em.
    - SwiftUI has no line height below the font's own, so iOS Amatic titles keep their natural line height (about 1.26) instead of 0.95.
    - Medium-weight headings (Android screen titles at 22, dialog titles; desktop's "password vault" wordmark at 22 / 500) stay Plex Medium: the rule only covers bold.
    - The desktop avatar letter (20 px bold in a 40 px tile) and the overlay's "?" tile are glyphs, not titles.
12. **Fonts on the web:** the viewer and `/ceremony` ship Plex Mono 400 / 500 / 700 (no rule uses 600); the extension ships all four weights. Kreatura's fonts are only fetched on a Kreatura page (e2e-checked).
13. **Viewer header:** at 390 px, Plex Mono's width cut "Read-only · signs out in 15 min" mid-word, so the text is now in a span that ends with an ellipsis (same look in Graphite).
14. **Icons keep their geometry** (the danger glyph's 2 px rounded square, Material icons).

## Gates (the server, 2026-11-25)

- Rust: fmt, clippy (workspace, ctap, wasm32 ext + web, Windows cross `-p pvault-win -p pvault-winsvc`
  all targets and `-p pvault-native -p pvault-desktop -p pvault-cli -p pvault-nm-host`), rustdoc,
  Windows cross build, `cargo deny`, workspace tests (1983 passed) + ctap tests. One workspace test,
  `pvault-ffi` `p78d_3_abandoned_create_still_commits`, failed once in the full run and passed 3 of 3
  alone; this branch doesn't touch pvault-ffi's code (flaky, not from this change).
- Extension: lint, unit 614, e2e 223, dev + prod builds, WASM class check.
- Viewer: lint, unit 63, build, e2e 28. `/ceremony`: lint, unit 21, build, e2e 20.
- Android: JVM unit tests (152), debug + release builds, lint.
- iOS: not built here (no Xcode); compiled and tested by the Mac CI runner on push.
- Windows cross clippy of `pvault-desktop --all-targets` fails on `src/ipc.rs`'s Unix-only test
  module. That file is unchanged on this branch; the standard gate doesn't run it.
- Two fresh read-only reviews: findings fixed (cut-paper content drawn on a child layer so a
  toggle's knob and key chips stay visible; pressed state as iced's button; error texts and protocol
  docs list three ids; process-wide switch tested with Kreatura; upload bar; translucent key chips
  not cut).

## To check on real devices

- Desktop (the desktop): Settings → Appearance shows three segments; picking Kreatura re-themes the window,
  picker, tray panel and a keyring prompt; unlock after a restart starts in Kreatura (daemon cache).
- Extension in Edge: popup row, setup page, inline suggestions and save bar on a light and a dark
  site.
- Web viewer: sign in, "Theme: Kreatura. Change it in the desktop or phone app.", reload (first
  paint from IndexedDB), then `/ceremony` in the same browser.
- iPhone / iPad and Android: Settings → Appearance (control under the title), AutoFill sheet and
  Android autofill / passkey activities in Kreatura, and the Graphite / Signal looks unchanged.
- The server image needs the usual `deploy/setup.sh` rebuild (`web/` changed).
