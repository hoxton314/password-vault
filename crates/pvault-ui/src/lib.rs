//! `pvault-ui`: Password Vault's design system (C v2) for the iced 0.14 UIs, shared by
//! `pvault-desktop` (the window) and `pvault-picker` (the quick picker and the prompt overlay) so
//! both look the same.
//!
//! # Layout
//!
//! * [`tokens`]: colour, space, type size, line height, radius, layout, elevation and motion
//!   tokens, with the design's values (`C-Tokens`). Re-exported at the root: `color`, `space`, …
//!   The colours come in three palettes, graphite, Signal and Kreatura (`design/themes.json`),
//!   behind one process-wide switch ([`color::set_theme`]); screens call the token functions.
//! * [`fonts`]: the bundled Space Grotesk (UI) and Fira Code (exact text) files, Kreatura's IBM
//!   Plex Mono and Amatic SC (titles), the theme-aware `Font` functions, and how mono text keeps
//!   Fira Code's ligatures off. Build text with [`text`] / [`rich_text`] (they take the current
//!   theme's UI font), never iced's.
//! * [`kreatura`]: the Kreatura look that isn't a colour: the radius seam, the dashed focus ring
//!   and cut-paper fills.
//! * [`icons`]: the 45-icon set, the key mark, the meaning glyphs (triangle / circle / square),
//!   status dots, countdown ring and spinner, drawn as cached vector paths on an iced canvas
//!   ([`path`] reads their SVG path data).
//! * [`style`]: style functions for iced widgets in every state, plus [`Tone`] and
//!   [`ButtonKind`].
//! * [`widget`]: builders for every component on the component sheet and the prompt anatomy
//!   (buttons with key hints, fields, secret field, strength meter, sidebar items, list rows,
//!   segmented control, toggle, tabs, tags, connection status, TOTP, toasts, banners, step
//!   indicator, menu, card, dialogs, touch ring and panel, kv grid, kbd chip).
//! * [`blocks`]: page-level pieces built from those: the right-hand pane, its header, section
//!   labels over cards, rows and field rows, skeletons, empty states, notices, the confirmation
//!   dialog, the checkbox, the URL-match preview, and the prompt family's shared pieces.
//! * [`keys`]: view-local key chords (a dialog's Esc / Enter).
//! * [`daemon_text`]: how the daemon's prompt text is read for titles (display only).
//! * [`item_icon`]: an item's icon tile for lists and the item view header (never a prompt), and a
//!   client's RAM cache of icon pixels.
//!
//! `DEVIATIONS.md` next to this crate lists what the design asks for that iced 0.14 can't draw,
//! and what is drawn instead.
//!
//! # The rule
//!
//! Screens read tokens and builders from here, **never hex values** or ad-hoc styles. A component
//! the screens need that isn't here is added here, once, for both apps.
//!
//! # Startup
//!
//! ```ignore
//! let mut app = iced::application(boot, update, view).theme(|_| pvault_ui::theme());
//! for f in pvault_ui::fonts::ALL {
//!     app = app.font(f);
//! }
//! app.default_font(pvault_ui::fonts::UI).run() // texts set their own font from the theme
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod blocks;
pub mod daemon_text;
pub mod fonts;
pub mod icons;
pub mod item_icon;
pub mod keys;
pub mod kreatura;
pub mod path;
pub mod style;
pub mod tokens;
pub mod v3_health;
pub mod v3_items;
pub mod v3_prompts;
pub mod v3_rotation;
pub mod v3_settings;
pub mod v3_setup;
pub mod widget;

pub use icons::{Glyph, Icon};
pub use style::{ButtonKind, Field, Tone, theme};
pub use tokens::{color, elevation, layout, line, motion, radius, size, space};
pub use widget::{TextExt, UiButton, UiInput, rich_text, text};
