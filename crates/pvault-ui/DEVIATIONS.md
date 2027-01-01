# Design → iced 0.14: what can't be drawn, and what pvault-ui does instead

The design (system C v2, `L-Components`, `L-Prompts`, `C-Tokens`) is mostly flat fills, 1 px borders,
4/6 px radii, text and icons, which iced draws directly. These are the exceptions.

- **Focus outline, 2 px, 2 px outside the control** → focused text inputs get a 2 px accent
  *border* instead (iced draws borders inside the bounds; there is no outline or offset).
- **Focus on buttons, rows, toggles, checkboxes, segments, tabs, menu items** → not drawn. iced 0.14 only
  tracks keyboard focus for text inputs (`Tab` moves between inputs); buttons have no focused
  status. The design's keyboard-focus states (sidebar "inset ring", focused button) need
  app-side focus tracking; screens that add it can pass `selected`.
- **Letter-spacing** (section labels .06em, secrets .03–.04em, masked bullets .18em, PIN .2em) →
  none; iced has no tracking. Section labels are upper-cased, secrets rely on Fira Code's spacing.
- **`text-overflow: ellipsis`** → long titles, hosts and labels are clipped at their container's
  edge (`clip(true)`, no wrap). `widget::ellipsize` truncates by character count where a "…" is
  needed. The full text belongs in the detail pane, as the design says.
- **Fira Code ligatures off (`font-variant-ligatures: none`)** → iced can't switch OpenType
  features. Mono text built by pvault-ui uses `Shaping::Basic` (no substitution, so no ligatures),
  and secrets are drawn as runs of `Basic` text rather than rich text (always shaped `Advanced`).
  Cost: no font fallback in mono text (a character Fira Code lacks shows as a missing glyph).
  **Text inputs are always shaped `Advanced` by iced**, so a value typed into a visible mono input
  (recovery-kit check, setup token) can ligate (`0x`, `--`, `www`); masked inputs show bullets.
- **Key-hint chip changes colour on hover** (secondary `#2A2F38` → `#2F3540`, ghost `#1C2029` →
  `#2A2F38`) → the chip is built with the view and can't follow the pointer; it keeps one colour
  (ghost and secondary use `#2A2F38`, the colour it has in dialogs).
- **Icon colours inside hovered/pressed controls** → icons are drawn at view time in one colour;
  only the control's fill and text change on hover.
- **Per-side borders** (tab underline on the tab bar's bottom edge, dialog footer's top hairline,
  sidebar's right edge) → a 2 px accent bar over a separate 1 px hairline for tabs, a 1 px divider
  above the footer, and a full 1 px border on panes.
- **SVG icons** → drawn as vector paths on an iced `canvas` from the same path data (`path.rs`
  reads it), not with iced's `svg` feature (resvg brings an unmaintained text shaper, raster
  decoders and duplicate crates). Same geometry; on wgpu the apps turn MSAA on so edges stay smooth.
  Cut-outs in glyphs (the "!" in the attention triangle, the check in the safe circle, the × in
  the danger square) are real holes (even-odd fill), not painted in the background colour.
- **Motion** (90 / 140 / 180 ms, `cubic-bezier(.2,0,0,1)`) → exported as tokens only; iced has no
  implicit transitions, so states switch instantly (nothing ever delays input, as the design asks).
  The busy spinner turns only if the caller passes a `turn` from its clock.
- **Avatar letter contrast "≥ 7"** → measured, the sky hue on its tile is 6.88:1 (still well above
  4.5); the tests check ≥ 6.5.
- **Strength meter's marker poking 4 px above and below the 6 px bar** → drawn by stacking a
  14 px marker over the bar; the bar's 1 px radius is kept, the marker is square.
- **Hover-only scroll shadows, blur, gradients** → none in the design, none here.
- **Key hints on icon-only buttons** (the editor's generate button, Ctrl+G) → an icon button has no
  room for a chip, so the hint is in its tooltip (`blocks::tip_key`).

## Kreatura (the third theme's board look, `docs/KREATURA-THEME-HANDOFF.md`)

How each rule is drawn with iced 0.14 (`src/kreatura.rs`, `src/fonts.rs`):

- **Fonts** → the app's default font is fixed at start, so every text sets its font from the theme
  when the view is built (`pvault_ui::text`, `rich_text`, `fonts::ui()` …). A view built before a
  theme change keeps its fonts until the next rebuild (iced rebuilds on every update).
- **Title letter spacing (+0.02 em)** → not drawn (iced has no tracking, as above).
- **Dashed focus ring, 3 px, 3 px outside** → drawn by a wrapper widget as dash quads (9 px dashes,
  ~6 px gaps, each side starting and ending on a dash) over whatever lies around the control; the
  layout doesn't change, so a ring next to a clipped edge (a scrollable's, a `clip(true)`
  container's) can be cut there. Text inputs and editors get it while they have keyboard focus (the
  wrapper asks the input after each event and before each frame); the health screen's focused
  cards and Start button get it as before. Focus that iced doesn't track (buttons, rows) is still
  not drawn.
- **Cut paper (`clip-path: polygon(...)`)** → iced has no clip paths: a wrapper widget draws the
  polygon as a canvas path behind the content, and the wrapped widget draws no fill of its own in
  Kreatura. The wrapper follows the pointer (hover, press) the same way iced's button does, so
  hover / pressed fills don't jump. A rounded box (the toggle's "on" track) is the rounded box
  clipped to the polygon.
- **Square corners** → every radius goes through one seam (`style::border` → `kreatura::corner`):
  8 px or less is 0 in Kreatura; 10 px or more (toggle tracks) and circles (`style::circle`,
  toggle knobs, touch rings) are kept. Canvas-drawn icon shapes (the danger glyph's rounded
  square) are icons and keep their geometry.

## Layout choices where the design draws one fixed size

The design draws the window at 1280 × 800 and only some panes. pvault-ui fixes the rules the other
screens follow (`blocks.rs`), so they line up with `L-Items`:

- **Pane width** → the design's detail pane fills a fixed window; here every right-hand pane
  (detail, editor, generator, import, fork, devices, keys, settings, recovery, restore) is one
  `blocks::pane_frame`: 24 px top/bottom and 32 px side padding, 20 px between blocks, at most
  880 px wide (`layout::PANE`) on wide windows. The editor's form is no longer narrower than the
  other panes.
- **Confirmation dialogs** → one anatomy everywhere (`blocks::confirm`): 440 px dialog, mono
  context line, 16/700 question, Back (secondary, `Esc`) and the action (`Enter`). The scrim
  covers the pane the dialog belongs to, not the sidebar (the dialog is part of that pane's view);
  the daemon's prompts still cover the whole window.
- **Toasts** → the design's toasts hug their text; here every toast and the clipboard toast share
  one 380 px column at the bottom right (`layout::TOAST_WIDTH`), so the stack's edges line up.
- **Two who/what blocks** → as drawn: the window's prompts (`L-Prompts`) use the plain 72 px
  `kv_grid`, the keyring overlay (`L-Keyring`) the sunken 84 px `kv_block`.
- **Skeletons** → the design has no loading state; lists and panes show `blocks::skeleton_row` /
  `skeleton_card` bars (raised on the window, border colour on the picker's raised surface).
- **Unlock footer "Connected"** → the window doesn't reach the server while locked, so the footer
  shows the host with a neutral icon until a call fails ("Server unreachable"); the lock reason and
  the daemon's version are shown as drawn, when the window knows them (a window started after the
  lock shows only "Locked").
- **"Use master password instead" on the prompts' action row** (`L-Prompts2` 1–2, 10–13) → on the field's label line,
  right-aligned (`v3_prompts::field_head`). Beside Deny and Unlock/Verify with their key hints it is wider than the
  dialog, and its `Ctrl+M` chip was drawn over Deny (owner, 2027-01-01).
