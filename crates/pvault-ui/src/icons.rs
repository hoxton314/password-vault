//! The icon set (45 stroked icons on a 20-unit grid), the key mark, and the small filled glyphs
//! that carry meaning (triangle = attention, circle = safe, square = danger), the status dots, the
//! countdown ring and the busy spinner.
//!
//! The shapes keep the design's SVG path data (icons from the component sheet `L-Components`, the
//! mark from `C-Mark`) and are drawn as vector paths on an iced `canvas` (see [`crate::path`] for
//! why not iced's `svg`). Each drawn shape caches its tessellated geometry in its widget state and
//! redraws only when its size, colour or value changes, so a view rebuilt every frame costs
//! nothing extra.

use std::cell::Cell;
use std::hash::{DefaultHasher, Hash, Hasher};

use iced::widget::canvas::{self, Cache, Fill, LineCap, LineJoin, Path, Stroke, fill::Rule};
use iced::{Color, Element, Length, Rectangle, Renderer, Theme, mouse};

use crate::path::{self, P, Seg};

/// One icon of the set. 20-unit viewBox, 1.5 stroke at 20 px, 1.75 at 16 px, round caps and joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)] // the names are the design's
pub enum Icon {
    Login,
    Note,
    Card,
    Identity,
    SshKey,
    Keyring,
    Attach,
    Passkey,
    Totp,
    Copy,
    Reveal,
    Hide,
    Fill,
    Generate,
    Edit,
    Delete,
    Add,
    Search,
    Lock,
    Unlock,
    Open,
    Import,
    Settings,
    Devices,
    SecurityKey,
    Touch,
    Fingerprint,
    History,
    Tag,
    Menu,
    More,
    Close,
    Check,
    ChevronDown,
    ChevronRight,
    Attention,
    Safe,
    Danger,
    Rotate,
    Online,
    Offline,
    Recovery,
    Fork,
    Qr,
    Print,
}

impl Icon {
    /// Every icon, in the component sheet's order.
    pub const ALL: [Icon; 45] = [
        Icon::Login,
        Icon::Note,
        Icon::Card,
        Icon::Identity,
        Icon::SshKey,
        Icon::Keyring,
        Icon::Attach,
        Icon::Passkey,
        Icon::Totp,
        Icon::Copy,
        Icon::Reveal,
        Icon::Hide,
        Icon::Fill,
        Icon::Generate,
        Icon::Edit,
        Icon::Delete,
        Icon::Add,
        Icon::Search,
        Icon::Lock,
        Icon::Unlock,
        Icon::Open,
        Icon::Import,
        Icon::Settings,
        Icon::Devices,
        Icon::SecurityKey,
        Icon::Touch,
        Icon::Fingerprint,
        Icon::History,
        Icon::Tag,
        Icon::Menu,
        Icon::More,
        Icon::Close,
        Icon::Check,
        Icon::ChevronDown,
        Icon::ChevronRight,
        Icon::Attention,
        Icon::Safe,
        Icon::Danger,
        Icon::Rotate,
        Icon::Online,
        Icon::Offline,
        Icon::Recovery,
        Icon::Fork,
        Icon::Qr,
        Icon::Print,
    ];

    /// The design's name (`ssh-key`, `chev-down` …).
    pub fn name(self) -> &'static str {
        match self {
            Icon::Login => "login",
            Icon::Note => "note",
            Icon::Card => "card",
            Icon::Identity => "identity",
            Icon::SshKey => "ssh-key",
            Icon::Keyring => "keyring",
            Icon::Attach => "attach",
            Icon::Passkey => "passkey",
            Icon::Totp => "totp",
            Icon::Copy => "copy",
            Icon::Reveal => "reveal",
            Icon::Hide => "hide",
            Icon::Fill => "fill",
            Icon::Generate => "generate",
            Icon::Edit => "edit",
            Icon::Delete => "delete",
            Icon::Add => "add",
            Icon::Search => "search",
            Icon::Lock => "lock",
            Icon::Unlock => "unlock",
            Icon::Open => "open",
            Icon::Import => "import",
            Icon::Settings => "settings",
            Icon::Devices => "devices",
            Icon::SecurityKey => "sec-key",
            Icon::Touch => "touch",
            Icon::Fingerprint => "fingerprt",
            Icon::History => "history",
            Icon::Tag => "tag",
            Icon::Menu => "menu",
            Icon::More => "more",
            Icon::Close => "close",
            Icon::Check => "check",
            Icon::ChevronDown => "chev-down",
            Icon::ChevronRight => "chev-right",
            Icon::Attention => "attention",
            Icon::Safe => "safe",
            Icon::Danger => "danger",
            Icon::Rotate => "rotate",
            Icon::Online => "online",
            Icon::Offline => "offline",
            Icon::Recovery => "recovery",
            Icon::Fork => "fork",
            Icon::Qr => "qr",
            Icon::Print => "print",
        }
    }

    /// The SVG path data (20-unit grid).
    pub fn path(self) -> &'static str {
        match self {
            Icon::Login => "M6 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM9 10h8.25M14.25 10v3M17 10v2",
            Icon::Note => "M5 2.75h7l3.25 3.25V17.25H5ZM12 2.75V6h3.25M7.75 10h4.5M7.75 13h4.5",
            Icon::Card => "M2.75 5h14.5v10H2.75ZM2.75 8.25h14.5M5.5 12.25h3",
            Icon::Identity => {
                "M10 9.25a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM4 17c.8-3.2 3.1-5 6-5s5.2 1.8 6 5"
            }
            Icon::SshKey => "M2.75 3.75h14.5v12.5H2.75ZM6 8l2.5 2L6 12M10.5 12.5H14",
            Icon::Keyring => {
                "M2.75 9a3.25 3.25 0 1 0 6.5 0 3.25 3.25 0 1 0-6.5 0ZM10.75 11a3.25 3.25 0 1 0 \
                 6.5 0 3.25 3.25 0 1 0-6.5 0Z"
            }
            Icon::Attach => {
                "M14.5 9.5 9.25 14.75a3.2 3.2 0 0 1-4.5-4.5l6.25-6.25a2.1 2.1 0 0 1 3 3L7.75 \
                 13.25a1 1 0 0 1-1.5-1.5L11.5 6.5"
            }
            Icon::Passkey => {
                "M7.5 8.75a2.75 2.75 0 1 0 0-5.5 2.75 2.75 0 0 0 0 5.5ZM2.75 16.5c.6-2.8 2.4-4.5 \
                 4.75-4.5 1 0 1.9.3 2.6.8M14.5 12.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM14.5 \
                 12.5v4.75M14.5 15h1.75"
            }
            Icon::Totp => {
                "M10 17.25a7.25 7.25 0 1 0 0-14.5 7.25 7.25 0 0 0 0 14.5ZM10 6v4l2.75 1.75"
            }
            Icon::Copy => "M7 7h10.25v10.25H7ZM13 7V2.75H2.75V13H7",
            Icon::Reveal => {
                "M1.75 10S4.75 4.5 10 4.5 18.25 10 18.25 10 15.25 15.5 10 15.5 1.75 10 1.75 \
                 10ZM10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z"
            }
            Icon::Hide => {
                "M1.75 10S4.75 4.5 10 4.5 18.25 10 18.25 10 15.25 15.5 10 15.5 1.75 10 1.75 \
                 10ZM10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM3 3l14 14"
            }
            Icon::Fill => "M3 16.25h14M10 3v9M6.5 8.5 10 12l3.5-3.5",
            Icon::Generate => {
                "M3.25 3.25h13.5v13.5H3.25ZM6.25 7a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM12.25 \
                 7a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM9.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 \
                 0-1.5 0ZM6.25 13a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM12.25 13a.75.75 0 1 0 \
                 1.5 0 .75.75 0 1 0-1.5 0Z"
            }
            Icon::Edit => "M12.75 3.75l3.5 3.5L7.5 16H4v-3.5ZM10.75 5.75l3.5 3.5",
            Icon::Delete => {
                "M3.5 5.5h13M8 5.5V3.25h4V5.5M5.25 5.5l.75 11.25h8l.75-11.25M8.5 8.75v5M11.5 \
                 8.75v5"
            }
            Icon::Add => "M10 3.5v13M3.5 10h13",
            Icon::Search => {
                "M8.75 14.5a5.75 5.75 0 1 0 0-11.5 5.75 5.75 0 0 0 0 11.5ZM13 13l4.25 4.25"
            }
            Icon::Lock => "M4.25 9h11.5v8.25H4.25ZM6.75 9V6.25a3.25 3.25 0 0 1 6.5 0V9",
            Icon::Unlock => "M4.25 9h11.5v8.25H4.25ZM6.75 9V6.25a3.25 3.25 0 0 1 6.3-1.1",
            Icon::Open => "M11.5 2.75h5.75V8.5M17.25 2.75 9.5 10.5M14.75 11.5v5.75H2.75V5.25H8.5",
            Icon::Import => "M10 2.75v9.5M6.5 8.75 10 12.25l3.5-3.5M3.25 13v4.25h13.5V13",
            Icon::Settings => "M3 5.5h8M14.5 5.5H17M3 14.5h2.5M9 14.5h8M12.75 3.5v4M7.25 12.5v4",
            Icon::Devices => "M2.75 4h10.5v8H2.75ZM1.5 15h12.75M15.5 7.5h3v8.75h-3Z",
            Icon::SecurityKey => {
                "M5.75 2.75h8.5v10h-8.5ZM7.5 12.75v4.5h5v-4.5M10 8.75a1.75 1.75 0 1 0 0-3.5 1.75 \
                 1.75 0 0 0 0 3.5Z"
            }
            Icon::Touch => {
                "M10 10v3.5M6.75 15c.6-1 1-2.3 1-3.75V10a2.25 2.25 0 0 1 4.5 0v1.5M13.6 \
                 14.5c.4-1 .65-2.1.65-3.25V10a4.25 4.25 0 0 0-8.5 0v.75M3.75 13.25V10a6.25 6.25 0 \
                 0 1 11.6-3.2"
            }
            Icon::Fingerprint => "M7.5 2.75 6 17.25M14 2.75l-1.5 14.5M3.25 7h14M2.75 13h14",
            Icon::History => "M3 10a7 7 0 1 0 2.05-4.95M3 3v3.5h3.5M10 6.5V10l2.5 1.5",
            Icon::Tag => {
                "M2.75 2.75h6.5l8 8-6.5 6.5-8-8ZM5.5 6.25a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z"
            }
            Icon::Menu => "M3.25 5.5h13.5M3.25 10h13.5M3.25 14.5h13.5",
            Icon::More => {
                "M4.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0ZM9.25 10a.75.75 0 1 0 1.5 0 .75.75 \
                 0 1 0-1.5 0ZM14.25 10a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z"
            }
            Icon::Close => "M4.5 4.5l11 11M15.5 4.5l-11 11",
            Icon::Check => "M4 10.5l3.75 3.75L16 6",
            Icon::ChevronDown => "M5.5 8 10 12.5 14.5 8",
            Icon::ChevronRight => "M8 5.5 12.5 10 8 14.5",
            Icon::Attention => "M10 2.75 17.75 16.5H2.25ZM10 8v3.75M10 14v.01",
            Icon::Safe => {
                "M10 17.25a7.25 7.25 0 1 0 0-14.5 7.25 7.25 0 0 0 0 14.5ZM6.75 10.25 9 \
                 12.5l4.25-4.5"
            }
            Icon::Danger => "M3 3h14v14H3ZM7 7l6 6M13 7l-6 6",
            Icon::Rotate => {
                "M16.5 7.5A7 7 0 0 0 3.6 6.5M3.5 12.5a7 7 0 0 0 12.9 1M3.25 3v3.75H7M16.75 \
                 17v-3.75H13"
            }
            Icon::Online => {
                "M2.75 7.5a10.5 10.5 0 0 1 14.5 0M5.5 10.75a6.5 6.5 0 0 1 9 0M8.5 13.75a2.25 2.25 \
                 0 0 1 3 0M9.25 16.5a.75.75 0 1 0 1.5 0 .75.75 0 1 0-1.5 0Z"
            }
            Icon::Offline => {
                "M2.75 7.5a10.5 10.5 0 0 1 14.5 0M5.5 10.75a6.5 6.5 0 0 1 9 0M8.5 13.75a2.25 2.25 \
                 0 0 1 3 0M3 3l14 14"
            }
            Icon::Recovery => {
                "M10 17.25a7.25 7.25 0 1 0 0-14.5 7.25 7.25 0 0 0 0 14.5ZM10 13a3 3 0 1 0 0-6 3 3 \
                 0 0 0 0 6ZM4.9 4.9l2.95 2.95M15.1 4.9l-2.95 2.95M4.9 15.1l2.95-2.95M15.1 \
                 15.1l-2.95-2.95"
            }
            Icon::Fork => "M6 2.75v4.5a3 3 0 0 0 3 3h2a3 3 0 0 0 3-3v-4.5M10 10.25v7",
            Icon::Qr => {
                "M3 3h5v5H3ZM12 3h5v5h-5ZM3 12h5v5H3ZM12 12h2v2h-2ZM15.5 15.5h1.5v1.5h-1.5Z"
            }
            Icon::Print => "M5.5 7.5V3h9v4.5M5.5 14H3V7.5h14V14h-2.5M5.5 11.5h9v5.5h-9Z",
        }
    }
}

/// Small filled glyphs that carry meaning (16-unit grid unless noted). Cut-outs are holes (even-odd
/// fill), so a glyph reads on any fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Glyph {
    /// Filled triangle with a cut-out "!": attention in banners, the strength meter, prompts.
    Attention,
    /// Plain filled triangle (attention tags, "master password due").
    Triangle,
    /// Filled circle with a cut-out check: safe / done.
    Safe,
    /// Plain filled circle (safe tags).
    Circle,
    /// Filled rounded square with a cut-out ×: danger, errors.
    Danger,
    /// Plain filled square (danger tags).
    Square,
    /// Stroked circle with an "i": info banners (20-unit grid).
    Info,
    /// Status dot: filled circle (connected, waiting for touch). 10-unit grid.
    Dot,
    /// Status dot: ring (reconnecting). 10-unit grid.
    DotRing,
    /// Status dot: square (unreachable). 10-unit grid.
    DotSquare,
    /// Ring with a centre dot: the step that is waiting (prompt step lists).
    Waiting,
}

impl Glyph {
    /// Every glyph.
    pub const ALL: [Glyph; 11] = [
        Glyph::Attention,
        Glyph::Triangle,
        Glyph::Safe,
        Glyph::Circle,
        Glyph::Danger,
        Glyph::Square,
        Glyph::Info,
        Glyph::Dot,
        Glyph::DotRing,
        Glyph::DotSquare,
        Glyph::Waiting,
    ];

    fn view_box(self) -> f32 {
        match self {
            Glyph::Info => 20.0,
            Glyph::Dot | Glyph::DotRing | Glyph::DotSquare => 10.0,
            _ => 16.0,
        }
    }
}

/// The key mark, master cut (64-unit grid; the design uses it at 24 px and above).
pub const MARK_PATH: &str = "M12.43 5.0A11.47 11.47 0 0 1 28.65 5.0L35.12 11.47A2.79 2.79 0 0 1 \
    35.12 15.41L32.76 17.78A1.67 1.67 0 0 0 32.76 20.14L58.64 46.03A1.34 1.34 0 0 1 59.0 \
    47.28L56.99 55.99A1.34 1.34 0 0 1 55.99 56.99L47.28 59.0A1.34 1.34 0 0 1 46.03 58.64L43.71 \
    56.32A0.89 0.89 0 0 1 43.46 55.58L44.43 48.1A0.89 0.89 0 0 0 43.43 47.1L35.95 48.07A0.89 0.89 \
    0 0 1 35.21 47.82L34.22 46.83A0.89 0.89 0 0 1 33.96 46.16L34.29 39.26A0.89 0.89 0 0 0 33.35 \
    38.32L26.45 38.65A0.89 0.89 0 0 1 25.78 38.39L20.14 32.76A1.67 1.67 0 0 0 17.78 32.76L15.41 \
    35.12A2.79 2.79 0 0 1 11.47 35.12L5.0 28.65A11.47 11.47 0 0 1 5.0 12.43ZM21.33 21.33A6.13 \
    6.13 0 1 0 12.65 12.65A6.13 6.13 0 1 0 21.33 21.33Z";

/// The key mark, heavier small cut (20 px and below: smaller margin, bigger hole, deeper cuts).
pub const MARK_SMALL_PATH: &str = "M12.64 1.0A13.02 13.02 0 0 1 31.05 1.0L38.28 8.23A3.32 3.32 0 \
    0 1 38.28 12.93L35.46 15.74A1.99 1.99 0 0 0 35.46 18.56L62.56 45.66A1.59 1.59 0 0 1 63.0 \
    47.1L60.56 59.31A1.59 1.59 0 0 1 59.31 60.56L47.1 63.0A1.59 1.59 0 0 1 45.66 62.56L44.31 \
    61.21A1.06 1.06 0 0 1 44.02 60.27L45.98 49.66A1.06 1.06 0 0 0 44.74 48.42L34.14 50.39A1.06 \
    1.06 0 0 1 33.19 50.09L31.63 48.53A1.06 1.06 0 0 1 31.33 47.6L32.87 38.34A1.06 1.06 0 0 0 \
    31.65 37.12L22.39 38.66A1.06 1.06 0 0 1 21.46 38.36L18.56 35.46A1.99 1.99 0 0 0 15.74 \
    35.46L12.93 38.28A3.32 3.32 0 0 1 8.23 38.28L1.0 31.05A13.02 13.02 0 0 1 1.0 12.64ZM22.32 \
    22.32A7.97 7.97 0 1 0 11.05 11.05A7.97 7.97 0 1 0 22.32 22.32Z";

/// The `sec-key` outline without its contact (the touch icon fills the contact separately).
const TOUCH_KEY_BODY: &str = "M5.75 2.75h8.5v10h-8.5ZM7.5 12.75v4.5h5v-4.5";

/// Stroke width (grid units) for an icon drawn at `px`: 1.5 at 20 px and above, 1.75 at 16 px and
/// below, interpolated in between.
pub fn stroke_width(px: f32) -> f32 {
    if px >= 20.0 {
        1.5
    } else if px <= 16.0 {
        1.75
    } else {
        1.75 - (px - 16.0) / 4.0 * 0.25
    }
}

// --- drawing -------------------------------------------------------------------------------------

/// What to draw (cheap to copy; geometry is built only when the cached drawing is stale).
#[derive(Debug, Clone, Copy, PartialEq)]
enum Spec {
    Icon(Icon, Color),
    Glyph(Glyph, Color),
    Mark(Color),
    TouchKey {
        stroke: Color,
        dot: Color,
    },
    Ring {
        fraction: f32,
        weight: f32,
        fg: Color,
        track: Color,
    },
    Spinner {
        color: Color,
        turn: f32,
    },
}

/// One layer of a drawing, in grid units.
#[derive(Debug, Clone, PartialEq)]
pub enum Layer {
    /// Stroke with round caps and joins (`round = false`: butt caps).
    Stroke {
        /// Segments.
        segs: Vec<Seg>,
        /// Width in grid units.
        width: f32,
        /// Colour.
        color: Color,
        /// Round caps and joins.
        round: bool,
    },
    /// Fill (`even_odd` for shapes with cut-outs).
    Fill {
        /// Segments.
        segs: Vec<Seg>,
        /// Colour.
        color: Color,
        /// Even-odd rule.
        even_odd: bool,
    },
}

fn parsed(d: &str) -> Vec<Seg> {
    // The strings are constants checked by the tests; a parse error draws nothing.
    path::parse(d).unwrap_or_default()
}

fn stroke(segs: Vec<Seg>, width: f32, color: Color) -> Layer {
    Layer::Stroke {
        segs,
        width,
        color,
        round: true,
    }
}

fn fill(segs: Vec<Seg>, color: Color, even_odd: bool) -> Layer {
    Layer::Fill {
        segs,
        color,
        even_odd,
    }
}

fn glyph_layers(g: Glyph, c: Color) -> Vec<Layer> {
    let c8 = P::new(8.0, 8.0);
    match g {
        Glyph::Attention => vec![fill(
            parsed("M8 1.5 15.5 14.5H.5ZM7.2 6h1.6v4.5H7.2ZM7.2 11.5h1.6v1.6H7.2Z"),
            c,
            true,
        )],
        Glyph::Triangle => vec![fill(parsed("M8 1.5 15.5 14.5H.5Z"), c, false)],
        Glyph::Safe => {
            let mut s = path::circle(c8, 7.0);
            s.extend(path::stroke_outline(
                P::new(4.8, 8.2),
                P::new(7.0, 10.4),
                P::new(11.2, 6.0),
                1.8,
            ));
            vec![fill(s, c, true)]
        }
        Glyph::Circle => vec![fill(path::circle(c8, 7.0), c, false)],
        Glyph::Danger => {
            let mut s = path::rounded_rect(1.0, 1.0, 14.0, 14.0, 2.0);
            s.extend(path::cross(c8, 2.5 * std::f32::consts::SQRT_2, 1.8));
            vec![fill(s, c, true)]
        }
        Glyph::Square => vec![fill(
            path::rounded_rect(1.5, 1.5, 13.0, 13.0, 1.5),
            c,
            false,
        )],
        Glyph::Info => {
            let mut s = path::circle(P::new(10.0, 10.0), 7.25);
            s.extend(parsed("M10 9v4.5M10 6.5v.01"));
            vec![stroke(s, 1.6, c)]
        }
        Glyph::Dot => vec![fill(path::circle(P::new(5.0, 5.0), 5.0), c, false)],
        Glyph::DotRing => vec![stroke(path::circle(P::new(5.0, 5.0), 4.0), 2.0, c)],
        Glyph::DotSquare => vec![fill(
            path::rounded_rect(0.0, 0.0, 10.0, 10.0, 1.0),
            c,
            false,
        )],
        Glyph::Waiting => vec![
            stroke(path::circle(c8, 6.0), 2.0, c),
            fill(path::circle(c8, 2.5), c, false),
        ],
    }
}

impl Spec {
    /// The grid size and the layers, for a drawing `px` wide.
    fn layers(self, px: f32) -> (f32, Vec<Layer>) {
        let quarter = -std::f32::consts::FRAC_PI_2;
        match self {
            Spec::Icon(i, c) => (20.0, vec![stroke(parsed(i.path()), stroke_width(px), c)]),
            Spec::Glyph(g, c) => (g.view_box(), glyph_layers(g, c)),
            Spec::Mark(c) => {
                let d = if px <= 20.0 {
                    MARK_SMALL_PATH
                } else {
                    MARK_PATH
                };
                (64.0, vec![fill(parsed(d), c, true)])
            }
            Spec::TouchKey { stroke: s, dot } => (
                20.0,
                vec![
                    stroke(
                        parsed(TOUCH_KEY_BODY),
                        if px >= 28.0 { 1.4 } else { 1.5 },
                        s,
                    ),
                    fill(path::circle(P::new(10.0, 7.0), 1.9), dot, false),
                ],
            ),
            Spec::Ring {
                fraction,
                weight,
                fg,
                track,
            } => {
                let mut v = vec![Layer::Stroke {
                    segs: path::circle(P::new(8.0, 8.0), 6.0),
                    width: weight,
                    color: track,
                    round: false,
                }];
                let f = fraction.clamp(0.0, 1.0);
                if f > 0.0 {
                    v.push(Layer::Stroke {
                        segs: path::circle_arc(
                            P::new(8.0, 8.0),
                            6.0,
                            quarter,
                            f * std::f32::consts::TAU,
                        ),
                        width: weight,
                        color: fg,
                        round: false,
                    });
                }
                (16.0, v)
            }
            Spec::Spinner { color, turn } => (
                16.0,
                vec![
                    stroke(
                        path::circle(P::new(8.0, 8.0), 6.0),
                        2.0,
                        Color {
                            a: color.a * 0.3,
                            ..color
                        },
                    ),
                    stroke(
                        path::circle_arc(
                            P::new(8.0, 8.0),
                            6.0,
                            quarter + turn.rem_euclid(1.0) * std::f32::consts::TAU,
                            std::f32::consts::FRAC_PI_2,
                        ),
                        2.0,
                        color,
                    ),
                ],
            ),
        }
    }

    fn key(self, px: f32) -> u64 {
        fn col(h: &mut DefaultHasher, c: Color) {
            c.into_rgba8().hash(h);
        }
        let mut h = DefaultHasher::new();
        px.to_bits().hash(&mut h);
        match self {
            Spec::Icon(i, c) => {
                0u8.hash(&mut h);
                i.hash(&mut h);
                col(&mut h, c);
            }
            Spec::Glyph(g, c) => {
                1u8.hash(&mut h);
                g.hash(&mut h);
                col(&mut h, c);
            }
            Spec::Mark(c) => {
                2u8.hash(&mut h);
                col(&mut h, c);
            }
            Spec::TouchKey { stroke: s, dot } => {
                3u8.hash(&mut h);
                col(&mut h, s);
                col(&mut h, dot);
            }
            Spec::Ring {
                fraction,
                weight,
                fg,
                track,
            } => {
                4u8.hash(&mut h);
                fraction.to_bits().hash(&mut h);
                weight.to_bits().hash(&mut h);
                col(&mut h, fg);
                col(&mut h, track);
            }
            Spec::Spinner { color, turn } => {
                5u8.hash(&mut h);
                turn.to_bits().hash(&mut h);
                col(&mut h, color);
            }
        }
        h.finish()
    }
}

/// The canvas program that draws one [`Spec`].
#[derive(Debug, Clone, Copy)]
struct Art(Spec);

/// Per-widget cache: the drawing's key and its tessellated geometry.
#[derive(Default)]
struct ArtState {
    key: Cell<u64>,
    cache: Cache,
}

fn to_path(segs: &[Seg], scale: f32) -> Path {
    let pt = |p: P| iced::Point::new(p.x * scale, p.y * scale);
    Path::new(|b| {
        for s in segs {
            match *s {
                Seg::Move(p) => b.move_to(pt(p)),
                Seg::Line(p) => b.line_to(pt(p)),
                Seg::Cubic(a, c, e) => b.bezier_curve_to(pt(a), pt(c), pt(e)),
                Seg::Close => b.close(),
            }
        }
    })
}

impl<M> canvas::Program<M> for Art {
    type State = ArtState;

    fn draw(
        &self,
        state: &ArtState,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let px = bounds.width.min(bounds.height);
        let key = self.0.key(px);
        if state.key.get() != key {
            state.cache.clear();
            state.key.set(key);
        }
        let geometry = state.cache.draw(renderer, bounds.size(), |frame| {
            let (view, layers) = self.0.layers(px);
            // Geometry is scaled here, not with a frame transform, so stroke widths stay in pixels
            // on both renderers.
            let scale = px / view;
            for layer in &layers {
                match layer {
                    Layer::Stroke {
                        segs,
                        width,
                        color,
                        round,
                    } => frame.stroke(
                        &to_path(segs, scale),
                        Stroke {
                            width: width * scale,
                            line_cap: if *round {
                                LineCap::Round
                            } else {
                                LineCap::Butt
                            },
                            line_join: if *round {
                                LineJoin::Round
                            } else {
                                LineJoin::Miter
                            },
                            ..Stroke::default()
                        }
                        .with_color(*color),
                    ),
                    Layer::Fill {
                        segs,
                        color,
                        even_odd,
                    } => frame.fill(
                        &to_path(segs, scale),
                        Fill {
                            rule: if *even_odd {
                                Rule::EvenOdd
                            } else {
                                Rule::NonZero
                            },
                            ..Fill::from(*color)
                        },
                    ),
                }
            }
        });
        vec![geometry]
    }
}

fn draw<'a, M: 'a>(spec: Spec, px: f32) -> Element<'a, M> {
    canvas::Canvas::new(Art(spec))
        .width(Length::Fixed(px))
        .height(Length::Fixed(px))
        .into()
}

/// The layers a shape is drawn from, in grid units (for tests and previews).
pub fn layers_of_icon(i: Icon, px: f32) -> Vec<Layer> {
    Spec::Icon(i, Color::WHITE).layers(px).1
}

/// The layers of a glyph, in grid units.
pub fn layers_of_glyph(g: Glyph) -> Vec<Layer> {
    glyph_layers(g, Color::WHITE)
}

/// An icon at `px` (16 or 20 in the design) in `color`.
pub fn icon<'a, M: 'a>(icon: Icon, px: f32, color: Color) -> Element<'a, M> {
    draw(Spec::Icon(icon, color), px)
}

/// A filled glyph at `px` in `color`.
pub fn glyph<'a, M: 'a>(g: Glyph, px: f32, color: Color) -> Element<'a, M> {
    draw(Spec::Glyph(g, color), px)
}

/// The key mark at `px` in `color` (the heavier small cut at 20 px and below).
pub fn mark<'a, M: 'a>(px: f32, color: Color) -> Element<'a, M> {
    draw(Spec::Mark(color), px)
}

/// The security key drawn for "touch your key": the `sec-key` outline in `stroke` with its
/// contact filled in `dot` (the accent while waiting).
pub fn touch_key<'a, M: 'a>(px: f32, stroke: Color, dot: Color) -> Element<'a, M> {
    draw(Spec::TouchKey { stroke, dot }, px)
}

/// A countdown ring: a `track` circle with an arc in `fg` covering `fraction` (0–1) of it, from
/// 12 o'clock clockwise. `weight` is the stroke width on the 16-unit grid (2.5 for the one-time
/// code, 3 for the clipboard chip).
pub fn ring<'a, M: 'a>(
    fraction: f32,
    px: f32,
    weight: f32,
    fg: Color,
    track: Color,
) -> Element<'a, M> {
    draw(
        Spec::Ring {
            fraction,
            weight,
            fg,
            track,
        },
        px,
    )
}

/// The busy spinner: a faint full circle with a quarter arc. `turn` (0–1) rotates it; pass a
/// value from a clock to animate, or 0 for a still spinner.
pub fn spinner<'a, M: 'a>(px: f32, color: Color, turn: f32) -> Element<'a, M> {
    draw(Spec::Spinner { color, turn }, px)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn points(layers: &[Layer]) -> Vec<P> {
        let mut out = Vec::new();
        for l in layers {
            let segs = match l {
                Layer::Stroke { segs, .. } | Layer::Fill { segs, .. } => segs,
            };
            for s in segs {
                match *s {
                    Seg::Move(p) | Seg::Line(p) => out.push(p),
                    Seg::Cubic(_, _, e) => out.push(e),
                    Seg::Close => {}
                }
            }
        }
        out
    }

    #[test]
    fn the_set_has_45_distinct_icons() {
        let names: std::collections::HashSet<_> = Icon::ALL.iter().map(|i| i.name()).collect();
        assert_eq!(names.len(), 45);
        let paths: std::collections::HashSet<_> = Icon::ALL.iter().map(|i| i.path()).collect();
        assert_eq!(paths.len(), 45);
    }

    /// Every icon parses and stays on its 20-unit grid (the design keeps a 2 px safe margin; the
    /// devices icon's stand reaches 1.5 and 18.5).
    #[test]
    fn every_icon_parses_inside_the_grid() {
        for i in Icon::ALL {
            let segs = path::parse(i.path()).unwrap_or_else(|e| panic!("{}: {e:?}", i.name()));
            assert!(segs.len() >= 2, "{}", i.name());
            for p in points(&layers_of_icon(i, 20.0)) {
                assert!(
                    (1.0..=19.0).contains(&p.x) && (1.0..=19.0).contains(&p.y),
                    "{}: {p:?}",
                    i.name()
                );
            }
        }
    }

    #[test]
    fn glyphs_and_marks_parse_inside_their_grids() {
        for g in Glyph::ALL {
            let pts = points(&layers_of_glyph(g));
            assert!(!pts.is_empty(), "{g:?}");
            let vb = g.view_box();
            for p in pts {
                assert!(
                    (-0.01..=vb + 0.01).contains(&p.x) && (-0.01..=vb + 0.01).contains(&p.y),
                    "{g:?}: {p:?}"
                );
            }
        }
        for d in [MARK_PATH, MARK_SMALL_PATH, TOUCH_KEY_BODY] {
            let segs = path::parse(d).expect("mark");
            assert!(segs.iter().filter(|s| matches!(s, Seg::Move(_))).count() >= 1);
            assert!(segs.iter().all(|s| match s {
                Seg::Move(p) | Seg::Line(p) | Seg::Cubic(_, _, p) =>
                    (0.0..=64.0).contains(&p.x) && (0.0..=64.0).contains(&p.y),
                Seg::Close => true,
            }));
        }
    }

    #[test]
    fn stroke_follows_size() {
        assert_eq!(stroke_width(20.0), 1.5);
        assert_eq!(stroke_width(16.0), 1.75);
        assert_eq!(stroke_width(24.0), 1.5);
    }

    #[test]
    fn keys_change_with_what_is_drawn() {
        let a = Spec::Icon(Icon::Lock, Color::WHITE);
        assert_eq!(a.key(16.0), a.key(16.0));
        assert_ne!(a.key(16.0), a.key(20.0));
        assert_ne!(a.key(16.0), Spec::Icon(Icon::Lock, Color::BLACK).key(16.0));
        let ring = |f| Spec::Ring {
            fraction: f,
            weight: 2.5,
            fg: Color::WHITE,
            track: Color::BLACK,
        };
        assert_ne!(ring(0.5).key(18.0), ring(0.4).key(18.0));
    }

    #[test]
    fn ring_draws_track_and_arc() {
        let (_, l) = Spec::Ring {
            fraction: 0.25,
            weight: 2.5,
            fg: Color::WHITE,
            track: Color::BLACK,
        }
        .layers(18.0);
        assert_eq!(l.len(), 2);
        // The arc starts at 12 o'clock and ends at 3 o'clock.
        let pts = points(&l[1..]);
        let (first, last) = (pts[0], pts[pts.len() - 1]);
        assert!(
            (first.x - 8.0).abs() < 1e-3 && (first.y - 2.0).abs() < 1e-3,
            "{first:?}"
        );
        assert!(
            (last.x - 14.0).abs() < 1e-3 && (last.y - 8.0).abs() < 1e-3,
            "{last:?}"
        );
        let (_, empty) = Spec::Ring {
            fraction: 0.0,
            weight: 2.5,
            fg: Color::WHITE,
            track: Color::BLACK,
        }
        .layers(18.0);
        assert_eq!(empty.len(), 1);
    }

    #[test]
    fn mark_switches_to_the_small_cut() {
        let small = Spec::Mark(Color::WHITE).layers(16.0).1;
        let big = Spec::Mark(Color::WHITE).layers(48.0).1;
        assert_ne!(small, big);
    }
}
