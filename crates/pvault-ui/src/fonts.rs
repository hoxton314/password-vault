//! The bundled fonts. **Graphite and Signal**: Space Grotesk for the UI, Fira Code for anything
//! exact (secrets, codes, hosts, fingerprints, keys). **Kreatura**: IBM Plex Mono for both, and
//! Amatic SC 700 for titles (bold headings of 20 px or more, [`Heading`]). All are OFL-1.1 and
//! cover Polish; see `fonts/README.md` for sources and checksums.
//!
//! Load every file in [`ALL`] at startup (`iced::application(..).font(bytes)` for each) and make
//! [`UI`] the default font. The default font is fixed when the app starts, but the theme can change
//! while it runs, so every text pvault-ui and the apps build sets its font explicitly from the
//! theme the view is built in: [`ui`], [`ui_medium`], [`ui_bold`], [`mono`], [`mono_medium`],
//! [`mono_semibold`] (or [`themed`] for any of the constants), and [`crate::text`] instead of
//! `iced::widget::text`. The constants ([`UI`], [`MONO`], …) are the graphite / Signal faces.
//!
//! # Ligatures
//!
//! Fira Code draws programming ligatures (`->`, `==`, `0x`, `www` …) through OpenType `calt`. They
//! must never change how a secret reads. iced 0.14 has no way to turn a font feature off, so
//! pvault-ui relies on its shaping modes instead:
//!
//! * [`MONO_SHAPING`] (`Shaping::Basic`) maps characters to glyphs one by one, with no OpenType
//!   substitution at all, so no ligature can form. Every mono text built by pvault-ui (secrets,
//!   codes, hosts, key hints) uses it, and [`crate::widget::secret_text`] draws a secret as runs of
//!   `Basic`-shaped text rather than a rich text (iced always shapes rich text with `Advanced`).
//!   `Basic` has no font fallback: a character Fira Code lacks shows as a missing glyph instead of
//!   coming from another font. Fira Code covers Latin, Latin Extended (Polish), Greek and Cyrillic.
//!   IBM Plex Mono (Kreatura) mono text gets the same shaping.
//! * Text **inputs** are always shaped `Advanced` by iced, so a value typed into a mono input can
//!   ligate. Secret inputs are masked (bullets, no ligatures); the visible mono inputs (recovery
//!   kit check, setup token) use alphabets where Fira Code has no ligature that changes a
//!   character's identity. Recorded in `DEVIATIONS.md`.

use iced::Font;
use iced::font::{Family, Stretch, Style, Weight};
use iced::widget::text::{LineHeight, Shaping};

use crate::tokens::color::{Theme, current_theme};

/// Space Grotesk 400.
pub const SPACE_GROTESK_REGULAR: &[u8] = include_bytes!("../fonts/SpaceGrotesk-Regular.ttf");
/// Space Grotesk 500.
pub const SPACE_GROTESK_MEDIUM: &[u8] = include_bytes!("../fonts/SpaceGrotesk-Medium.ttf");
/// Space Grotesk 700.
pub const SPACE_GROTESK_BOLD: &[u8] = include_bytes!("../fonts/SpaceGrotesk-Bold.ttf");
/// Fira Code 400.
pub const FIRA_CODE_REGULAR: &[u8] = include_bytes!("../fonts/FiraCode-Regular.ttf");
/// Fira Code 500.
pub const FIRA_CODE_MEDIUM: &[u8] = include_bytes!("../fonts/FiraCode-Medium.ttf");
/// Fira Code 600.
pub const FIRA_CODE_SEMIBOLD: &[u8] = include_bytes!("../fonts/FiraCode-SemiBold.ttf");
/// IBM Plex Mono 400 (Kreatura).
pub const IBM_PLEX_MONO_REGULAR: &[u8] = include_bytes!("../fonts/IBMPlexMono-Regular.ttf");
/// IBM Plex Mono 500 (Kreatura).
pub const IBM_PLEX_MONO_MEDIUM: &[u8] = include_bytes!("../fonts/IBMPlexMono-Medium.ttf");
/// IBM Plex Mono 600 (Kreatura).
pub const IBM_PLEX_MONO_SEMIBOLD: &[u8] = include_bytes!("../fonts/IBMPlexMono-SemiBold.ttf");
/// IBM Plex Mono 700 (Kreatura).
pub const IBM_PLEX_MONO_BOLD: &[u8] = include_bytes!("../fonts/IBMPlexMono-Bold.ttf");
/// Amatic SC 700 (Kreatura titles).
pub const AMATIC_SC_BOLD: &[u8] = include_bytes!("../fonts/AmaticSC-Bold.ttf");

/// Every bundled font file, to load at startup.
pub const ALL: [&[u8]; 11] = [
    SPACE_GROTESK_REGULAR,
    SPACE_GROTESK_MEDIUM,
    SPACE_GROTESK_BOLD,
    FIRA_CODE_REGULAR,
    FIRA_CODE_MEDIUM,
    FIRA_CODE_SEMIBOLD,
    IBM_PLEX_MONO_REGULAR,
    IBM_PLEX_MONO_MEDIUM,
    IBM_PLEX_MONO_SEMIBOLD,
    IBM_PLEX_MONO_BOLD,
    AMATIC_SC_BOLD,
];

const fn font(family: &'static str, weight: Weight) -> Font {
    Font {
        family: Family::Name(family),
        weight,
        stretch: Stretch::Normal,
        style: Style::Normal,
    }
}

const SPACE_GROTESK: &str = "Space Grotesk";
const FIRA_CODE: &str = "Fira Code";
const IBM_PLEX_MONO: &str = "IBM Plex Mono";

/// UI text, 400 (graphite / Signal). The application's default font.
pub const UI: Font = font(SPACE_GROTESK, Weight::Normal);
/// UI text, 500 (buttons, row titles, subtitles; graphite / Signal).
pub const UI_MEDIUM: Font = font(SPACE_GROTESK, Weight::Medium);
/// UI text, 700 (titles, primary buttons, section labels, lead words; graphite / Signal).
pub const UI_BOLD: Font = font(SPACE_GROTESK, Weight::Bold);
/// Exact text, 400 (hosts, fingerprints, ids; graphite / Signal).
pub const MONO: Font = font(FIRA_CODE, Weight::Normal);
/// Exact text, 500 (secrets, codes, key hints; graphite / Signal).
pub const MONO_MEDIUM: Font = font(FIRA_CODE, Weight::Medium);
/// Exact text, 600 (graphite / Signal).
pub const MONO_SEMIBOLD: Font = font(FIRA_CODE, Weight::Semibold);
/// Kreatura's titles: Amatic SC 700.
pub const TITLE_KREATURA: Font = font("Amatic SC", Weight::Bold);

/// `f` (one of the graphite / Signal faces) as `theme` draws it: Kreatura turns Space Grotesk and
/// Fira Code into IBM Plex Mono at the same weight; graphite and Signal keep `f`. Any other font
/// is returned as is.
pub fn for_theme(theme: Theme, f: Font) -> Font {
    match (theme, f.family) {
        (Theme::Kreatura, Family::Name(SPACE_GROTESK | FIRA_CODE)) => Font {
            family: Family::Name(IBM_PLEX_MONO),
            ..f
        },
        _ => f,
    }
}

/// [`for_theme`] in the theme the view is built in ([`current_theme`]).
pub fn themed(f: Font) -> Font {
    for_theme(current_theme(), f)
}

/// UI text, 400, in the current theme.
pub fn ui() -> Font {
    themed(UI)
}
/// UI text, 500, in the current theme.
pub fn ui_medium() -> Font {
    themed(UI_MEDIUM)
}
/// UI text, 700, in the current theme (headings of 20 px or more use [`Heading`] instead).
pub fn ui_bold() -> Font {
    themed(UI_BOLD)
}
/// Exact text, 400, in the current theme.
pub fn mono() -> Font {
    themed(MONO)
}
/// Exact text, 500, in the current theme.
pub fn mono_medium() -> Font {
    themed(MONO_MEDIUM)
}
/// Exact text, 600, in the current theme.
pub fn mono_semibold() -> Font {
    themed(MONO_SEMIBOLD)
}

/// How a bold (700) heading of `px` is drawn in a theme: graphite and Signal keep Space Grotesk
/// Bold at `px` and the caller's line height; Kreatura (the title rule, from 20 px up) draws Amatic
/// SC 700 at `round(1.55 × px)` (30 px: 46, as on the boards) with a line height of 0.95. The rule's letter spacing (+0.02 em)
/// can't be drawn by iced (`DEVIATIONS.md`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Heading {
    /// The face.
    pub font: Font,
    /// The size in px.
    pub size: f32,
    /// The line height to force, or `None` to keep the caller's.
    pub line_height: Option<LineHeight>,
}

impl Heading {
    /// The smallest bold size the title rule applies to.
    pub const MIN_PX: f32 = 20.0;

    /// A bold heading of `px` in `theme`.
    pub fn for_theme(theme: Theme, px: f32) -> Self {
        if theme == Theme::Kreatura && px >= Self::MIN_PX {
            Self {
                font: TITLE_KREATURA,
                // The boards' one exception: 30 px titles are 46, not round(46.5).
                size: if px == 30.0 {
                    46.0
                } else {
                    (1.55 * px).round()
                },
                line_height: Some(LineHeight::Relative(0.95)),
            }
        } else {
            Self {
                font: for_theme(theme, UI_BOLD),
                size: px,
                line_height: None,
            }
        }
    }

    /// A bold heading of `px` in the current theme.
    pub fn of(px: f32) -> Self {
        Self::for_theme(current_theme(), px)
    }
}

/// The shaping every mono text uses: no OpenType substitution, so Fira Code's ligatures stay off.
pub const MONO_SHAPING: Shaping = Shaping::Basic;

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a big-endian u16 / u32.
    fn u16_at(b: &[u8], o: usize) -> u16 {
        u16::from_be_bytes([b[o], b[o + 1]])
    }
    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }

    /// Whether the font's `cmap` (format 4 or 12 subtable) maps `c` to a glyph.
    fn has_glyph(font: &[u8], c: char) -> bool {
        let tables = u16_at(font, 4) as usize;
        let cmap = (0..tables)
            .map(|i| 12 + 16 * i)
            .find(|&rec| &font[rec..rec + 4] == b"cmap")
            .map(|rec| u32_at(font, rec + 8) as usize)
            .expect("cmap table");
        let cp = c as u32;
        let subtables = u16_at(font, cmap + 2) as usize;
        for i in 0..subtables {
            let off = cmap + u32_at(font, cmap + 4 + 8 * i + 4) as usize;
            match u16_at(font, off) {
                4 => {
                    if cp > 0xFFFF {
                        continue;
                    }
                    let segs = u16_at(font, off + 6) as usize / 2;
                    let ends = off + 14;
                    let starts = ends + 2 * segs + 2;
                    let deltas = starts + 2 * segs;
                    let ranges = deltas + 2 * segs;
                    for s in 0..segs {
                        let end = u32::from(u16_at(font, ends + 2 * s));
                        let start = u32::from(u16_at(font, starts + 2 * s));
                        if cp < start || cp > end {
                            continue;
                        }
                        let delta = u16_at(font, deltas + 2 * s);
                        let range = u16_at(font, ranges + 2 * s) as usize;
                        let gid = if range == 0 {
                            (cp as u16).wrapping_add(delta)
                        } else {
                            let at = ranges + 2 * s + range + 2 * (cp - start) as usize;
                            let g = u16_at(font, at);
                            if g == 0 { 0 } else { g.wrapping_add(delta) }
                        };
                        if gid != 0 {
                            return true;
                        }
                    }
                }
                12 => {
                    let groups = u32_at(font, off + 12) as usize;
                    for g in 0..groups {
                        let at = off + 16 + 12 * g;
                        let (start, end, gid) =
                            (u32_at(font, at), u32_at(font, at + 4), u32_at(font, at + 8));
                        if (start..=end).contains(&cp) && gid + (cp - start) != 0 {
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }

    #[test]
    fn every_font_covers_polish() {
        let polish = "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ";
        for (i, f) in ALL.iter().enumerate() {
            assert!(has_glyph(f, 'a'), "font {i}: basic Latin");
            for c in polish.chars() {
                assert!(has_glyph(f, c), "font {i} lacks {c}");
            }
        }
        // The confusables the brief names exist in the mono, which tells them apart by design.
        for c in "0Oo1lI|5S2Z8B".chars() {
            assert!(has_glyph(FIRA_CODE_MEDIUM, c));
            assert!(has_glyph(IBM_PLEX_MONO_MEDIUM, c));
        }
    }

    #[test]
    fn fonts_resolve_per_theme() {
        use crate::tokens::color::with_theme;
        let faces = [
            (UI, ui as fn() -> Font),
            (UI_MEDIUM, ui_medium),
            (UI_BOLD, ui_bold),
            (MONO, mono),
            (MONO_MEDIUM, mono_medium),
            (MONO_SEMIBOLD, mono_semibold),
        ];
        for th in Theme::ALL {
            with_theme(th, || {
                for (konst, f) in faces {
                    let got = f();
                    assert_eq!(got.weight, konst.weight, "{th}");
                    if th == Theme::Kreatura {
                        assert_eq!(got.family, Family::Name("IBM Plex Mono"), "{th}");
                    } else {
                        assert_eq!(got, konst, "{th}: unchanged");
                    }
                }
            });
        }
        // Faces that aren't the UI's own pass through.
        assert_eq!(for_theme(Theme::Kreatura, Font::MONOSPACE), Font::MONOSPACE);
        assert_eq!(for_theme(Theme::Kreatura, TITLE_KREATURA), TITLE_KREATURA);
    }

    #[test]
    fn the_title_rule() {
        for (px, k) in [
            (20.0, 31.0),
            (22.0, 34.0),
            (24.0, 37.0),
            (26.0, 40.0),
            (28.0, 43.0),
            (30.0, 46.0),
            (32.0, 50.0),
            (36.0, 56.0),
            (40.0, 62.0),
        ] {
            let h = Heading::for_theme(Theme::Kreatura, px);
            assert_eq!(h.size, k, "{px}");
            assert_eq!(h.font, TITLE_KREATURA);
            assert_eq!(h.line_height, Some(LineHeight::Relative(0.95)));
            for th in [Theme::Graphite, Theme::Signal] {
                let g = Heading::for_theme(th, px);
                assert_eq!((g.font, g.size, g.line_height), (UI_BOLD, px, None));
            }
        }
        // Bold under 20 px stays IBM Plex Mono at its size.
        let small = Heading::for_theme(Theme::Kreatura, 18.0);
        assert_eq!(small.size, 18.0);
        assert_eq!(small.font, for_theme(Theme::Kreatura, UI_BOLD));
        assert_eq!(small.line_height, None);
    }

    #[test]
    fn fonts_are_truetype() {
        for f in ALL {
            assert_eq!(u32_at(f, 0), 0x0001_0000, "TrueType outlines");
        }
    }
}
