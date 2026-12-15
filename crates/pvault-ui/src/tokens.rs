//! Design tokens of system C v2 (`C-Tokens`, `L-Components`): colours, spacing, type sizes, radii,
//! layout sizes, elevation and motion. Values are exact copies of the design; screens read these
//! names, never hex values.

/// Colour tokens of the three themes (`design/themes.json`): graphite (`C-Tokens`, the default),
/// Signal (`T-C-Tokens`) and Kreatura (`K-C-Tokens`). Screens call the token functions ([`text`](color::text),
/// [`surface`](color::surface), …), which read the **current palette**: one process-wide switch
/// ([`set_theme`](color::set_theme)) set at start and whenever the account's theme changes, so the
/// whole UI re-themes on its next redraw. Wording and icons never depend on the theme; Kreatura
/// also changes fonts, radii, the focus ring and cut-paper fills (`crate::kreatura`).
/// Contrast rules are checked for every palette in this module's tests.
pub mod color {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU8, Ordering};

    use iced::Color;
    pub use pvault_core::theme::Theme;

    /// An opaque colour from `0xRRGGBB`.
    pub const fn rgb(hex: u32) -> Color {
        Color {
            r: ((hex >> 16) & 0xff) as f32 / 255.0,
            g: ((hex >> 8) & 0xff) as f32 / 255.0,
            b: (hex & 0xff) as f32 / 255.0,
            a: 1.0,
        }
    }

    /// `c` with alpha `a`.
    pub const fn alpha(c: Color, a: f32) -> Color {
        Color { a, ..c }
    }

    macro_rules! palette {
        ($( $(#[$doc:meta])* $name:ident, )*) => {
            /// One theme's colour tokens (names = `design/themes.json`'s keys).
            #[derive(Debug, Clone, Copy, PartialEq)]
            pub struct Palette {
                $( $(#[$doc])* pub $name: Color, )*
            }

            impl Palette {
                /// Every token by its name, in declaration order.
                pub fn tokens(&self) -> Vec<(&'static str, Color)> {
                    vec![$( (stringify!($name), self.$name), )*]
                }
            }

            $(
                $(#[$doc])*
                ///
                /// From the current palette ([`palette`]).
                #[inline]
                pub fn $name() -> Color {
                    palette().$name
                }
            )*
        };
    }

    palette! {
        // --- surfaces ---
        /// Window background.
        bg,
        /// Sidebar, list pane, cards, dialog footers.
        surface,
        /// Inputs, hovered rows, dialogs, menus, toasts.
        raised,
        /// Secret fields, picker search, segmented-control track.
        sunken,
        /// Selected row, active nav item, selected segment.
        selection,
        /// The selection on busy screens (lists with a primary button, settings, the picker), so
        /// the primary button stays the loudest thing (Signal rule 01; graphite: [`selection`]); see
        /// [`set_busy`].
        selection_busy,
        /// Hairlines.
        border,
        /// Hovered inputs, dialog and menu edges, secondary buttons (3:1 non-text).
        border_strong,
        // --- text ---
        /// Titles, values.
        text,
        /// Labels, hosts.
        text_muted,
        /// Counts and hints only.
        text_subtle,
        /// Disabled controls (exempt from 4.5:1).
        text_disabled,
        /// Text on [`selection`] and [`selection_busy`].
        on_selection,
        /// Secondary text (hosts, counts) on [`selection`] and [`selection_busy`] (graphite:
        /// [`text_muted`]).
        on_selection_muted,
        /// Icons and counts inside a selected nav item or menu item.
        selection_icon,
        /// Text on the search-match [`highlight`].
        on_highlight,
        // --- accent ---
        /// The one accent: primary action, focus ring.
        accent,
        /// Accent hover; links.
        accent_hover,
        /// Accent pressed.
        accent_pressed,
        /// Link hover.
        link_hover,
        /// Text on the accent.
        on_accent,
        /// Search-match highlight (text [`on_highlight`] on it).
        highlight,
        // --- meaning ---
        /// Weak, leaked, PIN low, reconnecting.
        attention,
        /// Attention banner fill.
        attention_bg,
        /// Attention banner border.
        attention_border,
        /// Done, connected.
        safe,
        /// Safe banner fill.
        safe_bg,
        /// Safe banner border.
        safe_border,
        /// Destructive, unreachable.
        danger,
        /// Danger banner fill.
        danger_bg,
        /// Danger banner border; outline of the "abort" button in the fingerprint check.
        danger_border,
        /// Text on [`danger`].
        on_danger,
        // --- secrets ---
        /// Digits inside a secret.
        secret_digit,
        /// Symbols inside a secret.
        secret_symbol,
        /// Modal backdrop (black 62 %).
        scrim,
        // --- in-between state values from the component sheet ---
        /// Secondary button, hover fill.
        secondary_hover,
        /// Secondary button, hover border.
        secondary_hover_border,
        /// Key-hint chip inside a hovered secondary button.
        kbd_hover,
        /// Secondary / ghost button, pressed fill (also their busy fill).
        pressed,
        /// Disabled primary / danger fill.
        disabled_fill,
        /// Danger button, hover.
        danger_hover,
        /// Danger button, pressed.
        danger_pressed,
        /// Key-hint chip on a primary button (on_accent at 16 %, Signal 18 %).
        kbd_on_accent,
        /// Key-hint chip on a danger button (on_danger at 16 %).
        kbd_on_danger,
        /// "Touch your key" panel fill.
        touch_panel,
        /// Dialog fill in its "answered, working" state.
        working_dialog,
        /// Backdrop of the prompt overlay's own surface (the area around a dialog on its own
        /// layer).
        stage,
    }

    impl Palette {
        /// System C v2 graphite (`C-Tokens`): the default theme.
        pub const GRAPHITE: Palette = Palette {
            bg: rgb(0x0F1115),
            surface: rgb(0x151820),
            raised: rgb(0x1C2029),
            sunken: rgb(0x0A0C0F),
            selection: rgb(0x262145),
            selection_busy: rgb(0x262145),
            border: rgb(0x2A2F38),
            border_strong: rgb(0x434A57),
            text: rgb(0xECEEF2),
            text_muted: rgb(0xA7AEBA),
            text_subtle: rgb(0x8A93A1),
            text_disabled: rgb(0x6B7380),
            on_selection: rgb(0xFFFFFF),
            on_selection_muted: rgb(0xA7AEBA),
            selection_icon: rgb(0xC4B5FF),
            on_highlight: rgb(0xFFFFFF),
            accent: rgb(0x9D8BFF),
            accent_hover: rgb(0xB3A5FF),
            accent_pressed: rgb(0x8775F0),
            link_hover: rgb(0xD0C7FF),
            on_accent: rgb(0x0F0B24),
            highlight: rgb(0x4A3F99),
            attention: rgb(0xFFB547),
            attention_bg: rgb(0x2E2412),
            attention_border: rgb(0x6B5220),
            safe: rgb(0x4FD1C5),
            safe_bg: rgb(0x0F2A28),
            safe_border: rgb(0x1E4A45),
            danger: rgb(0xFF6B7A),
            danger_bg: rgb(0x331820),
            danger_border: rgb(0x7A2F3A),
            on_danger: rgb(0x2A0A10),
            secret_digit: rgb(0x7FD3FF),
            secret_symbol: rgb(0xFF9ED2),
            scrim: alpha(rgb(0x000000), 0.62),
            secondary_hover: rgb(0x252A34),
            secondary_hover_border: rgb(0x535B69),
            kbd_hover: rgb(0x2F3540),
            pressed: rgb(0x13161B),
            disabled_fill: rgb(0x23262E),
            danger_hover: rgb(0xFF8794),
            danger_pressed: rgb(0xE85A69),
            kbd_on_accent: alpha(rgb(0x0F0B24), 0.16),
            kbd_on_danger: alpha(rgb(0x2A0A10), 0.16),
            touch_panel: rgb(0x1D1A33),
            working_dialog: rgb(0x171A20),
            stage: rgb(0x08090B),
        };

        /// System C v2 Signal (`T-C-Tokens`): blue ground, orange action.
        pub const SIGNAL: Palette = Palette {
            bg: rgb(0x1F2A8A),
            surface: rgb(0x25319C),
            raised: rgb(0x2833A3),
            sunken: rgb(0x131B63),
            selection: rgb(0xFF6A00),
            selection_busy: rgb(0xFFE3CC),
            border: rgb(0x3B49C2),
            border_strong: rgb(0x7B88EC),
            text: rgb(0xF4F5FF),
            text_muted: rgb(0xC5CAF2),
            text_subtle: rgb(0xB3B9EF),
            text_disabled: rgb(0x7C86CC),
            on_selection: rgb(0x1A0B00),
            on_selection_muted: rgb(0x3F1A00),
            selection_icon: rgb(0x1A0B00),
            on_highlight: rgb(0xFFFFFF),
            accent: rgb(0xFF6A00),
            accent_hover: rgb(0xFFA54F),
            accent_pressed: rgb(0xE65F00),
            link_hover: rgb(0xFFC48C),
            on_accent: rgb(0x1A0B00),
            highlight: rgb(0x5B3DFF),
            attention: rgb(0xFFD84A),
            attention_bg: rgb(0x434680),
            attention_border: rgb(0x9A8A67),
            safe: rgb(0x3DEBB8),
            safe_bg: rgb(0x244991),
            safe_border: rgb(0x2B779C),
            danger: rgb(0xFF9EC1),
            danger_bg: rgb(0x473F94),
            danger_border: rgb(0x845EA3),
            on_danger: rgb(0x2A0016),
            secret_digit: rgb(0x8CEBFF),
            secret_symbol: rgb(0xFFB8E2),
            scrim: alpha(rgb(0x000000), 0.62),
            secondary_hover: rgb(0x3846BE),
            secondary_hover_border: rgb(0x8592F0),
            kbd_hover: rgb(0x3E4CC4),
            pressed: rgb(0x1B257F),
            disabled_fill: rgb(0x2A3598),
            danger_hover: rgb(0xFFB5D0),
            danger_pressed: rgb(0xF087AE),
            kbd_on_accent: alpha(rgb(0x1A0B00), 0.18),
            kbd_on_danger: alpha(rgb(0x2A0016), 0.16),
            touch_panel: rgb(0x2B22B8),
            working_dialog: rgb(0x2834A2),
            stage: rgb(0xF06400),
        };

        /// System C v2 Kreatura (`K-C-Tokens`): plum ground, cream action (owner request
        /// 2026-11-25). Values not on the tokens board were read off the K-* boards against their
        /// C-* twins (`design/themes.json`).
        pub const KREATURA: Palette = Palette {
            bg: rgb(0x251E2D),
            surface: rgb(0x2B2333),
            raised: rgb(0x332A3C),
            sunken: rgb(0x1D1724),
            selection: rgb(0x40354A),
            selection_busy: rgb(0x40354A),
            border: rgb(0x3A3043),
            border_strong: rgb(0x86788E),
            text: rgb(0xF4E6C2),
            text_muted: rgb(0xC9B88E),
            text_subtle: rgb(0xA79878),
            text_disabled: rgb(0x7C6E84),
            on_selection: rgb(0xFFFFFF),
            on_selection_muted: rgb(0xC9B88E),
            selection_icon: rgb(0xE2CFA0),
            on_highlight: rgb(0xF4E6C2),
            accent: rgb(0xE2CFA0),
            accent_hover: rgb(0xF4E6C2),
            accent_pressed: rgb(0xC9B88E),
            link_hover: rgb(0xFBF1D6),
            on_accent: rgb(0x251E2D),
            highlight: rgb(0x6E5A35),
            attention: rgb(0xE6B970),
            attention_bg: rgb(0x443738),
            attention_border: rgb(0x866C4E),
            safe: rgb(0x9FD0AE),
            safe_bg: rgb(0x393A42),
            safe_border: rgb(0x566561),
            danger: rgb(0xF0A08C),
            danger_bg: rgb(0x4A353E),
            danger_border: rgb(0x805858),
            on_danger: rgb(0x251E2D),
            secret_digit: rgb(0xB9B4E8),
            secret_symbol: rgb(0xE6B970),
            scrim: alpha(rgb(0x110D15), 0.82),
            secondary_hover: rgb(0x3A3043),
            secondary_hover_border: rgb(0x6A5C73),
            kbd_hover: rgb(0x433850),
            pressed: rgb(0x211A28),
            disabled_fill: rgb(0x2F2738),
            danger_hover: rgb(0xF6B8A8),
            danger_pressed: rgb(0xE08A74),
            kbd_on_accent: alpha(rgb(0x251E2D), 0.18),
            kbd_on_danger: alpha(rgb(0x2A0A10), 0.16),
            touch_panel: rgb(0x2F2738),
            working_dialog: rgb(0x2D2535),
            stage: rgb(0x17121D),
        };

        /// The palette of `theme`.
        pub const fn of(theme: Theme) -> &'static Palette {
            match theme {
                Theme::Graphite => &Self::GRAPHITE,
                Theme::Signal => &Self::SIGNAL,
                Theme::Kreatura => &Self::KREATURA,
            }
        }
    }

    /// The process-wide theme (`0` graphite, `1` Signal, `2` Kreatura).
    static CURRENT: AtomicU8 = AtomicU8::new(0);

    thread_local! {
        /// [`with_theme`]'s override for this thread.
        static OVERRIDE: Cell<Option<Theme>> = const { Cell::new(None) };
    }

    /// Switches the whole process to `theme` (at start, and when the account's theme changes);
    /// every window shows it on its next redraw.
    pub fn set_theme(theme: Theme) {
        CURRENT.store(
            match theme {
                Theme::Graphite => 0,
                Theme::Signal => 1,
                Theme::Kreatura => 2,
            },
            Ordering::Relaxed,
        );
    }

    /// [`set_theme`] from a theme id the daemon sent (`SessionStatus::theme`): untrusted, parsed
    /// by [`Theme::parse`] (unknown: graphite); it only ever picks the palette. A status without a
    /// theme keeps the current one ([`Theme::follow`]): it is never drawn as graphite once a
    /// theme is known.
    pub fn set_theme_id(id: Option<&str>) {
        // `None` writes nothing (no read-modify-write that could undo a concurrent change).
        if let Some(v) = id {
            set_theme(Theme::parse(Some(v)));
        }
    }

    /// The theme the token functions read now.
    pub fn current_theme() -> Theme {
        OVERRIDE
            .with(Cell::get)
            .unwrap_or_else(|| match CURRENT.load(Ordering::Relaxed) {
                1 => Theme::Signal,
                2 => Theme::Kreatura,
                _ => Theme::Graphite,
            })
    }

    /// The current palette.
    #[inline]
    pub fn palette() -> &'static Palette {
        Palette::of(current_theme())
    }

    /// Runs `f` with `theme` as this thread's palette (tests and previews; the process-wide
    /// theme is left alone).
    pub fn with_theme<R>(theme: Theme, f: impl FnOnce() -> R) -> R {
        struct Restore(Option<Theme>);
        impl Drop for Restore {
            fn drop(&mut self) {
                OVERRIDE.with(|o| o.set(self.0));
            }
        }
        let _restore = Restore(OVERRIDE.with(|o| o.replace(Some(theme))));
        f()
    }

    thread_local! {
        /// Whether the screen being built on this thread is a busy one ([`set_busy`]).
        static BUSY: Cell<bool> = const { Cell::new(false) };
    }

    /// Marks what this thread builds and draws from now on as a **busy screen** or not (the
    /// item list, the rotation queue and health are busy: lists with a primary button). Selection
    /// fills built on a busy screen use [`selection_busy`] (Signal rule 01: cream, so the primary
    /// button stays the loudest; graphite: the same fill as anywhere). A window sets it at the
    /// start of each `view` for the screen it shows; it stays until the next call, because iced
    /// builds `responsive` content later, during layout.
    pub fn set_busy(busy: bool) {
        BUSY.with(|b| b.set(busy));
    }

    /// Runs `f` with this thread's busy flag set to `busy` (a dialog over a busy screen is not
    /// busy), then puts the flag back.
    pub fn with_busy<R>(busy: bool, f: impl FnOnce() -> R) -> R {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                BUSY.with(|b| b.set(self.0));
            }
        }
        let _restore = Restore(BUSY.with(|b| b.replace(busy)));
        f()
    }

    /// The fill of a selected row, nav item, menu item or segment **built now**:
    /// [`selection_busy`] on a busy screen ([`set_busy`]), else [`selection`]. Style builders call it when
    /// the widget is built (in `view`), not in the style closure, which iced runs later.
    pub fn selection_fill() -> Color {
        if BUSY.with(Cell::get) {
            selection_busy()
        } else {
            selection()
        }
    }

    /// `fg` (an icon, a meaning colour, a label) drawn on [`selection_fill`]: itself when it
    /// clears 4.5:1 there, else [`on_selection`]. Every graphite colour clears it on graphite's
    /// selection (checked in the tests), so this only changes Signal's orange and cream fills.
    pub fn on_selection_or(fg: Color) -> Color {
        if contrast(fg, selection_fill()) >= 4.5 {
            fg
        } else {
            on_selection()
        }
    }

    /// The accent used **as text** (a caption that calls attention to a change): graphite's
    /// accent, as before; Signal's accent is a non-text colour (`T-C-Tokens`: 3.5:1 on raised),
    /// so its text form is [`accent_hover`] (the boards' link colour).
    pub fn accent_text() -> Color {
        match current_theme() {
            // Kreatura's cream accent is text-safe (K-C-Tokens: 8.9:1 on raised).
            Theme::Graphite | Theme::Kreatura => accent(),
            Theme::Signal => accent_hover(),
        }
    }

    // --- letter avatars (the same in both themes) ---

    /// Avatar letter hues `id_1 … id_6` (sky, lime, rose, cyan, sand, lilac). Letters only.
    pub const ID: [Color; 6] = [
        rgb(0x6CB8FF),
        rgb(0xB8E06A),
        rgb(0xFF8FC7),
        rgb(0x56D4E8),
        rgb(0xE6C9A0),
        rgb(0xC4B5FF),
    ];
    /// The avatar tile behind each [`ID`] hue, same order.
    pub const ID_TILE: [Color; 6] = [
        rgb(0x1B2A3D),
        rgb(0x27321A),
        rgb(0x3A2030),
        rgb(0x173238),
        rgb(0x33291F),
        rgb(0x2C2347),
    ];

    /// WCAG 2.x contrast ratio of two opaque colours.
    pub fn contrast(a: Color, b: Color) -> f32 {
        fn lum(c: Color) -> f32 {
            fn ch(v: f32) -> f32 {
                if v <= 0.040_45 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            }
            0.2126 * ch(c.r) + 0.7152 * ch(c.g) + 0.0722 * ch(c.b)
        }
        let (la, lb) = (lum(a), lum(b));
        let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }
}

/// Spacing scale (px).
pub mod space {
    /// 4 px.
    pub const XS: f32 = 4.0;
    /// 8 px.
    pub const S: f32 = 8.0;
    /// 12 px.
    pub const M: f32 = 12.0;
    /// 16 px.
    pub const L: f32 = 16.0;
    /// 24 px.
    pub const XL: f32 = 24.0;
    /// 32 px.
    pub const XXL: f32 = 32.0;
    /// 48 px (the design's `3XL`).
    pub const XXXL: f32 = 48.0;
}

/// Type sizes (px). Weights: see [`crate::fonts`].
pub mod size {
    /// Captions, hints, section labels (12/16, 400 or 700).
    pub const CAPTION: f32 = 12.0;
    /// Body copy, labels, buttons (14/20, 400 or 500).
    pub const BODY: f32 = 14.0;
    /// Subtitles, row titles, dialog titles (16/22, 500; dialog titles 700).
    pub const SUBTITLE: f32 = 16.0;
    /// Screen titles (22/28, 700).
    pub const TITLE: f32 = 22.0;
    /// A secret shown large (20/28, Fira Code 500).
    pub const SECRET: f32 = 20.0;
    /// Hosts (13/18, Fira Code 400).
    pub const HOST: f32 = 13.0;
    /// Small body (banners, toasts, prompt details: 13).
    pub const SMALL: f32 = 13.0;
    /// Key-hint chips (Fira Code 11/16, 500).
    pub const KBD: f32 = 11.0;
}

/// Line heights (px) for the type sizes.
pub mod line {
    /// [`super::size::CAPTION`].
    pub const CAPTION: f32 = 16.0;
    /// [`super::size::BODY`].
    pub const BODY: f32 = 20.0;
    /// [`super::size::SUBTITLE`].
    pub const SUBTITLE: f32 = 22.0;
    /// [`super::size::TITLE`].
    pub const TITLE: f32 = 28.0;
    /// [`super::size::SECRET`].
    pub const SECRET: f32 = 28.0;
    /// [`super::size::HOST`].
    pub const HOST: f32 = 18.0;
}

/// Radii (px).
pub mod radius {
    /// Key-hint chips, tags, segments inside a segmented control.
    pub const XS: f32 = 3.0;
    /// Inputs, buttons, rows, tags (`r_sm`).
    pub const S: f32 = 4.0;
    /// Cards, dialogs, menus, toasts (`r_md`).
    pub const M: f32 = 6.0;
}

/// Layout sizes (px).
pub mod layout {
    /// Dense row, sidebar item, text field, tab.
    pub const ROW: f32 = 34.0;
    /// Two-line list row.
    pub const ROW_TALL: f32 = 44.0;
    /// Sidebar width.
    pub const SIDEBAR: f32 = 220.0;
    /// Item list pane width.
    pub const LIST: f32 = 340.0;
    /// Form / wizard column width.
    pub const FORM: f32 = 520.0;
    /// Dialog width.
    pub const DIALOG: f32 = 440.0;
    /// Most width of a right-hand pane, padding included (detail, editor, settings, …).
    pub const PANE: f32 = 880.0;
    /// Gap between the blocks of a pane (header, banners, sections).
    pub const PANE_GAP: f32 = 20.0;
    /// The centred column of the unlock, welcome and connect views.
    pub const COLUMN: f32 = 400.0;
    /// Width of the toast stack.
    pub const TOAST_WIDTH: f32 = 380.0;
    /// Label column of a field card's rows.
    pub const FIELD_LABEL: f32 = 132.0;
    /// Quick picker width.
    pub const PICKER_WIDTH: f32 = 640.0;
    /// Quick picker height.
    pub const PICKER_HEIGHT: f32 = 400.0;
    /// Extension popup width (reference only).
    pub const POPUP_WIDTH: f32 = 380.0;
    /// Extension popup height (reference only).
    pub const POPUP_HEIGHT: f32 = 600.0;
    /// Button height.
    pub const BUTTON: f32 = 32.0;
    /// Button height inside dialogs.
    pub const BUTTON_DIALOG: f32 = 36.0;
    /// Compact button (the touch panel's Deny).
    pub const BUTTON_COMPACT: f32 = 30.0;
    /// Small button (banner actions, toast links).
    pub const BUTTON_SMALL: f32 = 28.0;
    /// Icon button (square).
    pub const ICON_BUTTON: f32 = 32.0;
    /// Text field.
    pub const FIELD: f32 = 34.0;
    /// Secret field / PIN and master-password inputs in dialogs.
    pub const SECRET_FIELD: f32 = 40.0;
    /// Menu item.
    pub const MENU_ITEM: f32 = 30.0;
    /// Toast.
    pub const TOAST: f32 = 40.0;
    /// Segment inside a segmented control.
    pub const SEGMENT: f32 = 28.0;
    /// Tag.
    pub const TAG: f32 = 22.0;
    /// Strength-meter bar.
    pub const METER: f32 = 6.0;
    /// Touch ring, large.
    pub const TOUCH_RING: f32 = 64.0;
    /// Touch ring, small.
    pub const TOUCH_RING_SMALL: f32 = 40.0;
}

/// Elevation: two shadow levels.
pub mod elevation {
    use iced::{Color, Shadow, Vector};

    /// e1: menus, toasts (`0 4 12` black 45 %).
    pub const E1: Shadow = Shadow {
        color: Color {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.45,
        },
        offset: Vector { x: 0.0, y: 4.0 },
        blur_radius: 12.0,
    };
    /// e2: dialogs, picker (`0 16 40` black 60 %). Dialogs also get the scrim and border_strong.
    pub const E2: Shadow = Shadow {
        color: Color {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.6,
        },
        offset: Vector { x: 0.0, y: 16.0 },
        blur_radius: 40.0,
    };
}

/// Motion. Nothing ever delays input; no motion on lock.
pub mod motion {
    use std::time::Duration;

    /// Hover, press.
    pub const FAST: Duration = Duration::from_millis(90);
    /// Menus, toasts in.
    pub const BASE: Duration = Duration::from_millis(140);
    /// Dialog in, list reflow.
    pub const SLOW: Duration = Duration::from_millis(180);
    /// An exit takes this fraction of its enter.
    pub const EXIT_FACTOR: f32 = 0.7;
    /// The design's easing, `cubic-bezier(.2, 0, 0, 1)`, as its four control values.
    pub const EASE: [f32; 4] = [0.2, 0.0, 0.0, 1.0];
}

#[cfg(test)]
mod tests {
    use super::color::*;

    /// The only test that sets the process-wide theme. An unlock sequence (welcome while locked,
    /// `StateChanged` without a theme, then the vault's) never draws a graphite frame when the
    /// cache says Signal; a real value still switches.
    #[test]
    fn a_status_without_a_theme_keeps_the_current_one() {
        let mut frames = Vec::new();
        for id in [Some("signal"), None, None, Some("signal")] {
            set_theme_id(id);
            frames.push(current_theme());
        }
        assert_eq!(frames, [Theme::Signal; 4]);
        set_theme_id(Some("graphite"));
        assert_eq!(current_theme(), Theme::Graphite);
        set_theme_id(None);
        assert_eq!(current_theme(), Theme::Graphite);
        set_theme_id(Some("neon"));
        assert_eq!(current_theme(), Theme::Graphite);
        // The process-wide switch stores Kreatura too (index 2), and keeps it like Signal.
        for id in [Some("kreatura"), None, Some("kreatura")] {
            set_theme_id(id);
            assert_eq!(current_theme(), Theme::Kreatura);
            assert_eq!(palette(), &Palette::KREATURA);
        }
        set_theme_id(Some("Kreatura"));
        assert_eq!(current_theme(), Theme::Graphite);
    }

    /// Every palette, for the rules that hold in every theme.
    fn each(f: impl Fn(&str, &Palette)) {
        for t in Theme::ALL {
            f(t.as_str(), Palette::of(t));
        }
    }

    /// C-Tokens / T-C-Tokens: every text token clears 4.5:1 on every surface it sits on, in both
    /// themes; `text_disabled` is exempt. Security text, warnings and banners included.
    #[test]
    fn text_meets_4_5_to_1_on_every_surface() {
        each(|theme, p| {
            let check = |what: &str, fg, bg| {
                let c = contrast(fg, bg);
                assert!(c >= 4.5, "{theme}: {what}: {c:.2}");
            };
            let surfaces = [
                ("bg", p.bg),
                ("surface", p.surface),
                ("raised", p.raised),
                ("sunken", p.sunken),
                ("working", p.working_dialog),
                ("touch panel", p.touch_panel),
                ("secondary hover", p.secondary_hover),
                ("pressed", p.pressed),
            ];
            for (name, bg) in surfaces {
                check(&format!("text on {name}"), p.text, bg);
                check(&format!("text_muted on {name}"), p.text_muted, bg);
            }
            // text_subtle: counts and hints, never on selection.
            for (name, bg) in [
                ("bg", p.bg),
                ("surface", p.surface),
                ("raised", p.raised),
                ("sunken", p.sunken),
            ] {
                check(&format!("text_subtle on {name}"), p.text_subtle, bg);
            }
            // Meaning colours as text on the neutral surfaces and on their own banner fills.
            // The accent as text is `accent_text` (Signal's accent is non-text, T-C-Tokens).
            let accent_as_text = with_theme(Theme::parse(Some(theme)), accent_text);
            for (fg_name, fg) in [
                ("accent_text", accent_as_text),
                ("accent_hover", p.accent_hover),
                ("attention", p.attention),
                ("safe", p.safe),
                ("danger", p.danger),
            ] {
                for (name, bg) in [
                    ("bg", p.bg),
                    ("surface", p.surface),
                    ("raised", p.raised),
                    ("sunken", p.sunken),
                ] {
                    check(&format!("{fg_name} on {name}"), fg, bg);
                }
            }
            check("accent_hover on touch panel", p.accent_hover, p.touch_panel);
            for (what, fg, bg) in [
                ("attention on its banner", p.attention, p.attention_bg),
                ("safe on its banner", p.safe, p.safe_bg),
                ("danger on its banner", p.danger, p.danger_bg),
                ("text on attention banner", p.text, p.attention_bg),
                ("text on safe banner", p.text, p.safe_bg),
                ("text on danger banner", p.text, p.danger_bg),
                (
                    "text_muted on attention banner",
                    p.text_muted,
                    p.attention_bg,
                ),
                ("text_muted on danger banner", p.text_muted, p.danger_bg),
                // Text on fills.
                ("on_accent on accent", p.on_accent, p.accent),
                ("on_accent on accent_hover", p.on_accent, p.accent_hover),
                ("on_accent on accent_pressed", p.on_accent, p.accent_pressed),
                ("on_danger on danger", p.on_danger, p.danger),
                ("on_danger on danger_hover", p.on_danger, p.danger_hover),
                ("on_danger on danger_pressed", p.on_danger, p.danger_pressed),
                ("on_selection on selection", p.on_selection, p.selection),
                (
                    "on_selection on selection_busy",
                    p.on_selection,
                    p.selection_busy,
                ),
                (
                    "on_selection_muted on selection",
                    p.on_selection_muted,
                    p.selection,
                ),
                (
                    "on_selection_muted on selection_busy",
                    p.on_selection_muted,
                    p.selection_busy,
                ),
                ("selection_icon on selection", p.selection_icon, p.selection),
                (
                    "selection_icon on selection_busy",
                    p.selection_icon,
                    p.selection_busy,
                ),
                ("on_highlight on highlight", p.on_highlight, p.highlight),
            ] {
                check(what, fg, bg);
            }
            // Secrets on the fields they sit in.
            for fg in [p.secret_digit, p.secret_symbol] {
                for bg in [p.sunken, p.bg, p.surface, p.raised] {
                    check("secret glyph", fg, bg);
                }
            }
        });
        // Avatar letters on their tiles (both themes). The design rounds these to "≥ 7"; sky on
        // its tile measures 6.88, so the check is the AA floor plus margin.
        for (hue, tile) in ID.iter().zip(ID_TILE) {
            assert!(contrast(*hue, tile) >= 6.5, "{hue:?} on {tile:?}");
        }
    }

    #[test]
    fn non_text_borders_reach_3_to_1_where_they_carry_state() {
        each(|theme, p| {
            // A focused field's 2 px accent border, against the raised field and the page.
            for bg in [p.raised, p.surface, p.bg, p.sunken] {
                assert!(contrast(p.accent, bg) >= 3.0, "{theme}: {bg:?}");
            }
        });
    }

    #[test]
    fn values_match_the_design() {
        assert_eq!(Palette::GRAPHITE.bg, rgb(0x0F1115));
        assert_eq!(Palette::GRAPHITE.accent, rgb(0x9D8BFF));
        assert!((Palette::GRAPHITE.scrim.a - 0.62).abs() < f32::EPSILON);
        // Graphite's split tokens equal the ones they split from, so graphite draws as before.
        let g = Palette::GRAPHITE;
        assert_eq!(g.selection_busy, g.selection);
        assert_eq!(g.on_selection_muted, g.text_muted);
        assert_eq!(g.on_highlight, g.on_selection);
    }

    fn hex(c: iced::Color) -> String {
        let b = |v: f32| (v * 255.0).round() as u8;
        let mut s = format!("#{:02X}{:02X}{:02X}", b(c.r), b(c.g), b(c.b));
        if c.a < 1.0 {
            s.push_str(&format!("{:02X}", b(c.a)));
        }
        s
    }

    /// The Rust palettes are `design/themes.json`, token by token (no drift, no extra tokens).
    #[test]
    fn palettes_equal_design_themes_json() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../../../design/themes.json")).unwrap();
        assert_eq!(json["default"], Theme::default().as_str());
        for t in Theme::ALL {
            let want = json["themes"][t.as_str()].as_object().unwrap();
            assert_eq!(want["label"], t.label());
            let have = Palette::of(t).tokens();
            assert_eq!(have.len() + 1, want.len(), "{t}: token count");
            for (name, c) in have {
                let w = want[name]
                    .as_str()
                    .unwrap_or_else(|| panic!("{t}: no {name}"));
                assert_eq!(hex(c), w.to_ascii_uppercase(), "{t}: {name}");
            }
        }
        let ids: Vec<String> = ID.iter().map(|c| hex(*c)).collect();
        let want: Vec<String> = json["shared"]["id"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids, want);
    }

    /// Graphite's selection keeps every foreground the screens put on it (so graphite is
    /// unchanged); Signal's orange and cream swap the ones that would fall below 4.5:1.
    #[test]
    fn selection_guard_is_identity_on_graphite() {
        with_theme(Theme::Graphite, || {
            for fg in [
                text(),
                text_muted(),
                text_subtle(),
                attention(),
                danger(),
                safe(),
                accent(),
            ] {
                assert_eq!(on_selection_or(fg), fg);
                with_busy(true, || assert_eq!(on_selection_or(fg), fg));
            }
            assert_eq!(with_busy(true, selection_fill), selection());
        });
        with_theme(Theme::Signal, || {
            assert_eq!(selection_fill(), selection());
            assert_eq!(with_busy(true, selection_fill), selection_busy());
            for fg in [text(), text_muted(), attention(), danger(), safe()] {
                assert!(contrast(on_selection_or(fg), selection_fill()) >= 4.5);
                with_busy(true, || {
                    assert!(contrast(on_selection_or(fg), selection_fill()) >= 4.5)
                });
            }
            assert!(contrast(accent_text(), raised()) >= 4.5);
        });
        // Kreatura's selection is a plum fill like graphite's: the colours the screens put on it
        // keep themselves; `text_subtle` (never on a selection, K-C-Tokens) would swap.
        with_theme(Theme::Kreatura, || {
            assert_eq!(with_busy(true, selection_fill), selection());
            for fg in [
                text(),
                text_muted(),
                attention(),
                danger(),
                safe(),
                accent(),
            ] {
                assert_eq!(on_selection_or(fg), fg);
            }
            assert_eq!(accent_text(), accent());
        });
    }

    #[test]
    fn the_switch_and_the_thread_override() {
        // The override is this thread's only (other tests run in parallel on the global switch).
        with_theme(Theme::Signal, || {
            assert_eq!(current_theme(), Theme::Signal);
            assert_eq!(bg(), Palette::SIGNAL.bg);
            with_theme(Theme::Graphite, || {
                assert_eq!(accent(), Palette::GRAPHITE.accent)
            });
            assert_eq!(accent(), Palette::SIGNAL.accent);
        });
        assert_eq!(
            Palette::of(Theme::parse(Some("nonsense"))),
            &Palette::GRAPHITE
        );
        with_theme(Theme::Kreatura, || {
            assert_eq!(current_theme(), Theme::Kreatura);
            assert_eq!(bg(), rgb(0x251E2D));
            assert_eq!(accent(), rgb(0xE2CFA0));
        });
    }
}
