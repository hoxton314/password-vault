//! Style functions for iced widgets, one per component and state, as in the component sheet. The
//! builders in [`crate::widget`] use these; screens may use them directly for a widget pvault-ui
//! doesn't wrap. Every function reads tokens only.

use iced::border::Radius;
use iced::widget::{
    button as btn, checkbox as cb, container, pick_list as pl, text_editor as te, text_input as ti,
};
use iced::{Background, Border, Color, Shadow, Theme};

use crate::tokens::{color, elevation, radius};

/// The application theme: iced's catalog fed with the palette, for the few widgets pvault-ui
/// doesn't style itself (scrollbars, tooltips' defaults).
pub fn theme() -> Theme {
    Theme::custom(
        "Password Vault",
        iced::theme::Palette {
            background: color::bg(),
            text: color::text(),
            primary: color::accent(),
            success: color::safe(),
            warning: color::attention(),
            danger: color::danger(),
        },
    )
}

/// A border of `width` px in `c` with radius `r`. Every radius goes through
/// [`crate::kreatura::corner`] (Kreatura squares off 8 px and less); circles use [`circle`].
pub fn border(c: Color, width: f32, r: f32) -> Border {
    Border {
        color: c,
        width,
        radius: Radius::from(corner(r)),
    }
}

/// [`crate::kreatura::corner`]: the radius `r` as the current theme draws it.
pub fn corner(r: f32) -> f32 {
    crate::kreatura::corner(r)
}

/// A circle's border (status dots, toggle knobs, touch rings): `width` px in `c` around a
/// `diameter` px box. Circles stay round in every theme.
pub fn circle(c: Color, width: f32, diameter: f32) -> Border {
    Border {
        color: c,
        width,
        radius: Radius::from(diameter / 2.0),
    }
}

/// A filled circle of `diameter` px (toggle knobs).
pub fn fill_circle(c: Color, diameter: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(c)),
        border: circle(Color::TRANSPARENT, 0.0, diameter),
        text_color: Some(color::text()),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Whether `c` is drawn as cut paper ([`crate::kreatura::CutPaper`]) rather than as a box fill:
/// Kreatura's solid cream fill (the accent).
pub fn is_cut(c: Color) -> bool {
    crate::kreatura::active() && c == color::accent()
}

/// [`fill`] for a box wrapped in [`crate::kreatura::cut_solid`]: in Kreatura a cream fill is left
/// to the wrapper (cut paper); otherwise exactly [`fill`].
pub fn cut_fill(c: Color, r: f32) -> impl Fn(&Theme) -> container::Style {
    move |t| {
        let mut s = fill(c, r)(t);
        if is_cut(c) {
            s.background = None;
        }
        s
    }
}

/// A container style: `fill`, a 1 px `edge` (none if `None`), radius `r`.
pub fn boxed(fill: Option<Color>, edge: Option<Color>, r: f32) -> container::Style {
    container::Style {
        background: fill.map(Background::Color),
        border: match edge {
            Some(c) => border(c, 1.0, r),
            None => border(Color::TRANSPARENT, 0.0, r),
        },
        text_color: Some(color::text()),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Meaning of a banner, tag, toast or message. Each tone pairs its colour with a glyph shape
/// (triangle = attention, circle = safe, square = danger), so it reads without colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tone {
    /// Neutral information.
    Info,
    /// Needs attention: weak, leaked, PIN low, reconnecting.
    Attention,
    /// Done / safe.
    Safe,
    /// Destructive or failed.
    Danger,
}

impl Tone {
    /// The tone's foreground colour (glyph, lead word, tag text). Info uses the text colour.
    pub fn color(self) -> Color {
        match self {
            Tone::Info => color::text(),
            Tone::Attention => color::attention(),
            Tone::Safe => color::safe(),
            Tone::Danger => color::danger(),
        }
    }

    /// Banner fill.
    pub fn fill(self) -> Color {
        match self {
            Tone::Info => color::raised(),
            Tone::Attention => color::attention_bg(),
            Tone::Safe => color::safe_bg(),
            Tone::Danger => color::danger_bg(),
        }
    }

    /// Banner border.
    pub fn edge(self) -> Color {
        match self {
            Tone::Info => color::border_strong(),
            Tone::Attention => color::attention_border(),
            Tone::Safe => color::safe_border(),
            Tone::Danger => color::danger_border(),
        }
    }

    /// The glyph that says the same thing without colour.
    pub fn glyph(self) -> crate::icons::Glyph {
        use crate::icons::Glyph;
        match self {
            Tone::Info => Glyph::Info,
            Tone::Attention => Glyph::Attention,
            Tone::Safe => Glyph::Safe,
            Tone::Danger => Glyph::Danger,
        }
    }

    /// A one-character text stand-in for [`Self::glyph`], for places that can only hold text.
    pub fn symbol(self) -> &'static str {
        match self {
            Tone::Info => "i",
            Tone::Attention => "▲",
            Tone::Safe => "●",
            Tone::Danger => "■",
        }
    }
}

// --- containers ----------------------------------------------------------------------------------

/// The window background.
pub fn page(_: &Theme) -> container::Style {
    boxed(Some(color::bg()), None, 0.0)
}

/// Sidebar / list pane: surface fill, hairline edge.
pub fn sidebar(_: &Theme) -> container::Style {
    boxed(Some(color::surface()), Some(color::border()), 0.0)
}

/// A pane on the surface colour without an edge.
pub fn surface(_: &Theme) -> container::Style {
    boxed(Some(color::surface()), None, 0.0)
}

/// A card.
pub fn card(_: &Theme) -> container::Style {
    boxed(Some(color::surface()), Some(color::border()), radius::M)
}

/// A raised box (raised fill, hairline).
pub fn raised(_: &Theme) -> container::Style {
    boxed(Some(color::raised()), Some(color::border()), radius::S)
}

/// A sunken box: secret fields, the recovery kit, fingerprints, command lines.
pub fn sunken(_: &Theme) -> container::Style {
    boxed(Some(color::sunken()), Some(color::border()), radius::S)
}

/// A dialog: raised, border_strong, e2.
pub fn dialog(_: &Theme) -> container::Style {
    container::Style {
        shadow: elevation::E2,
        ..boxed(
            Some(color::raised()),
            Some(color::border_strong()),
            radius::M,
        )
    }
}

/// A dialog in its "answered, working" state: darker fill, hairline edge, e2.
pub fn dialog_working(_: &Theme) -> container::Style {
    container::Style {
        shadow: elevation::E2,
        ..boxed(
            Some(color::working_dialog()),
            Some(color::border()),
            radius::M,
        )
    }
}

/// The queue footer at the bottom of a dialog (surface fill, bottom corners rounded).
pub fn dialog_footer(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(color::surface())),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius {
                top_left: 0.0,
                top_right: 0.0,
                bottom_right: corner(radius::M - 1.0),
                bottom_left: corner(radius::M - 1.0),
            },
        },
        text_color: Some(color::text_muted()),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// The modal backdrop.
pub fn scrim(_: &Theme) -> container::Style {
    boxed(Some(color::scrim()), None, 0.0)
}

/// A menu or toast: raised, border_strong, e1.
pub fn menu(_: &Theme) -> container::Style {
    container::Style {
        shadow: elevation::E1,
        ..boxed(
            Some(color::raised()),
            Some(color::border_strong()),
            radius::M,
        )
    }
}

/// A toast (same as [`menu`]).
pub fn toast(t: &Theme) -> container::Style {
    menu(t)
}

/// A banner: the tone's tinted fill and 1 px border.
pub fn banner(tone: Tone) -> impl Fn(&Theme) -> container::Style {
    move |_| boxed(Some(tone.fill()), Some(tone.edge()), radius::S)
}

/// A tag: 1 px border in `c`, no fill.
pub fn tag(c: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(c),
        ..boxed(None, Some(c), radius::XS)
    }
}

/// A key-hint chip with `fill` (a cream chip is cut paper in Kreatura, drawn by
/// [`crate::kreatura::cut_solid`]).
pub fn kbd(fill: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| boxed((!is_cut(fill)).then_some(fill), None, radius::XS)
}

/// The "touch your key" panel: accent border, violet-tinted fill.
pub fn touch_panel(_: &Theme) -> container::Style {
    boxed(Some(color::touch_panel()), Some(color::accent()), radius::S)
}

/// A flat fill with radius `r` (bars, swatches, avatar tiles).
pub fn fill(c: Color, r: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| boxed(Some(c), None, r)
}

/// A circle outline of `diameter` px with a 2 px `edge` (touch rings).
pub fn ring(edge: Color, diameter: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: None,
        border: circle(edge, 2.0, diameter),
        text_color: Some(color::text()),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// A list row drawn as a container (not clickable): selection fill when `selected`.
pub fn row(selected: bool) -> impl Fn(&Theme) -> container::Style {
    let fill = color::selection_fill();
    move |_| container::Style {
        text_color: Some(if selected {
            color::on_selection()
        } else {
            color::text()
        }),
        ..boxed(selected.then_some(fill), None, radius::S)
    }
}

// --- buttons -------------------------------------------------------------------------------------

/// Button variants. One primary per view; everything else is secondary or ghost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ButtonKind {
    /// Accent fill.
    Primary,
    /// Raised fill, border_strong edge.
    Secondary,
    /// Danger fill.
    Danger,
    /// No fill until hovered.
    Ghost,
    /// Danger text with a dark-red edge, no fill (the fingerprint check's "abort").
    DangerOutline,
}

fn button_style(bg: Option<Color>, text: Color, edge: Option<Color>) -> btn::Style {
    btn::Style {
        background: bg.map(Background::Color),
        text_color: text,
        border: match edge {
            Some(c) => border(c, 1.0, radius::S),
            None => border(Color::TRANSPARENT, 0.0, radius::S),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

/// A button's style for every state (default, hover, pressed, disabled). Focus on buttons isn't
/// tracked by iced 0.14 (see `DEVIATIONS.md`). In Kreatura a primary button has no fill of its
/// own: the button is wrapped in [`crate::kreatura::cut_button`], which draws it as cut paper
/// ([`cut_button_fill`]).
pub fn button(kind: ButtonKind) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    move |t, status| {
        let mut s = button_filled(kind)(t, status);
        if cut_button_fill(kind, status, false).is_some() {
            s.background = None;
        }
        s
    }
}

/// The fill [`crate::kreatura::cut_button`] draws as cut paper for a button of `kind` in
/// `status` (`busy`: [`button_busy`]'s look): a primary button's fill in Kreatura, `None`
/// otherwise.
pub fn cut_button_fill(kind: ButtonKind, status: btn::Status, busy: bool) -> Option<Color> {
    if kind != ButtonKind::Primary || !crate::kreatura::active() {
        return None;
    }
    let t = theme();
    let s = if busy {
        button_busy_filled(kind)(&t, status)
    } else {
        button_filled(kind)(&t, status)
    };
    match s.background {
        Some(Background::Color(c)) => Some(c),
        _ => None,
    }
}

/// [`button`] with every fill drawn by the button itself (graphite and Signal: the same).
fn button_filled(kind: ButtonKind) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    move |_, status| {
        use btn::Status::{Active, Disabled, Hovered, Pressed};
        match (kind, status) {
            (ButtonKind::Primary, Active) => {
                button_style(Some(color::accent()), color::on_accent(), None)
            }
            (ButtonKind::Primary, Hovered) => {
                button_style(Some(color::accent_hover()), color::on_accent(), None)
            }
            (ButtonKind::Primary, Pressed) => {
                button_style(Some(color::accent_pressed()), color::on_accent(), None)
            }
            (ButtonKind::Primary | ButtonKind::Danger, Disabled) => {
                button_style(Some(color::disabled_fill()), color::text_disabled(), None)
            }
            (ButtonKind::Secondary, Active) => button_style(
                Some(color::raised()),
                color::text(),
                Some(color::border_strong()),
            ),
            (ButtonKind::Secondary, Hovered) => button_style(
                Some(color::secondary_hover()),
                color::text(),
                Some(color::secondary_hover_border()),
            ),
            (ButtonKind::Secondary, Pressed) => button_style(
                Some(color::pressed()),
                color::text(),
                Some(color::border_strong()),
            ),
            (ButtonKind::Secondary, Disabled) => {
                button_style(None, color::text_disabled(), Some(color::border()))
            }
            (ButtonKind::Danger, Active) => {
                button_style(Some(color::danger()), color::on_danger(), None)
            }
            (ButtonKind::Danger, Hovered) => {
                button_style(Some(color::danger_hover()), color::on_danger(), None)
            }
            (ButtonKind::Danger, Pressed) => {
                button_style(Some(color::danger_pressed()), color::on_danger(), None)
            }
            (ButtonKind::Ghost, Active) => button_style(None, color::text(), None),
            (ButtonKind::Ghost, Hovered) => {
                button_style(Some(color::raised()), color::text(), None)
            }
            (ButtonKind::Ghost, Pressed) => {
                button_style(Some(color::pressed()), color::text(), None)
            }
            (ButtonKind::Ghost, Disabled) => button_style(None, color::text_disabled(), None),
            (ButtonKind::DangerOutline, Active) => {
                button_style(None, color::danger(), Some(color::danger_border()))
            }
            (ButtonKind::DangerOutline, Hovered) => button_style(
                Some(color::danger_bg()),
                color::danger(),
                Some(color::danger_border()),
            ),
            (ButtonKind::DangerOutline, Pressed) => button_style(
                Some(color::pressed()),
                color::danger(),
                Some(color::danger_border()),
            ),
            (ButtonKind::DangerOutline, Disabled) => {
                button_style(None, color::text_disabled(), Some(color::border()))
            }
        }
    }
}

/// [`button`] inside a selected / focused row (on [`color::selection_fill`], built now): the
/// states without a fill of their own (ghost, outline) draw their text in
/// [`color::on_selection_or`] of it (Signal; graphite is unchanged).
pub fn button_on_selection(kind: ButtonKind) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    let base = button(kind);
    let fill = color::selection_fill();
    move |t, status| {
        let mut s = base(t, status);
        if s.background.is_none() && color::contrast(s.text_color, fill) < 4.5 {
            s.text_color = color::on_selection();
        }
        s
    }
}

/// A button in its "busy · answered, working" state: the pressed look, whatever the pointer does.
/// (Kreatura: a primary one is cut paper, like [`button`].)
pub fn button_busy(kind: ButtonKind) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    move |t, status| {
        let mut s = button_busy_filled(kind)(t, status);
        if cut_button_fill(kind, status, true).is_some() {
            s.background = None;
        }
        s
    }
}

fn button_busy_filled(kind: ButtonKind) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    move |_, _| match kind {
        ButtonKind::Primary => {
            button_style(Some(color::accent_pressed()), color::on_accent(), None)
        }
        ButtonKind::Danger => button_style(Some(color::danger_pressed()), color::on_danger(), None),
        ButtonKind::Secondary | ButtonKind::DangerOutline => button_style(
            Some(color::pressed()),
            color::text_muted(),
            Some(color::border_strong()),
        ),
        ButtonKind::Ghost => button_style(Some(color::pressed()), color::text_muted(), None),
    }
}

/// A 32 × 32 icon button. `active` = toggled on (e.g. a revealed secret): raised fill.
pub fn icon_button(active: bool) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    move |_, status| {
        use btn::Status::{Active, Disabled, Hovered, Pressed};
        match status {
            Active if active => button_style(Some(color::raised()), color::text(), None),
            Active => button_style(None, color::text_muted(), None),
            Hovered => button_style(Some(color::raised()), color::text(), None),
            Pressed => button_style(Some(color::pressed()), color::text(), None),
            Disabled => button_style(None, color::text_disabled(), None),
        }
    }
}

/// A text link ("Clear now", "Use master password instead").
pub fn link(_: &Theme, status: btn::Status) -> btn::Style {
    use btn::Status::{Active, Disabled, Hovered, Pressed};
    match status {
        Active => button_style(None, color::accent_hover(), None),
        Hovered | Pressed => button_style(None, color::link_hover(), None),
        Disabled => button_style(None, color::text_disabled(), None),
    }
}

/// [`link`] on a tinted `fill` (a banner, a notice): the link colour if it clears 4.5:1 there,
/// else [`color::link_hover`] (Signal's `accent_hover` is 4.4:1 on its banner fills; graphite
/// keeps `accent_hover`).
pub fn link_on(fill: Color) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    let rest = if color::contrast(color::accent_hover(), fill) >= 4.5 {
        color::accent_hover()
    } else {
        color::link_hover()
    };
    move |_, status| {
        use btn::Status::{Active, Disabled, Hovered, Pressed};
        match status {
            Active => button_style(None, rest, None),
            Hovered | Pressed => button_style(None, color::link_hover(), None),
            Disabled => button_style(None, color::text_disabled(), None),
        }
    }
}

/// A sidebar item (nav / filter): selected = selection fill + white text; hover = raised fill.
pub fn sidebar_item(selected: bool) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    let fill = color::selection_fill();
    move |_, status| {
        use btn::Status::{Disabled, Hovered, Pressed};
        if selected {
            return button_style(Some(fill), color::on_selection(), None);
        }
        match status {
            Hovered => button_style(Some(color::raised()), color::text(), None),
            Pressed => button_style(Some(color::pressed()), color::text(), None),
            Disabled => button_style(None, color::text_disabled(), None),
            _ => button_style(None, color::text(), None),
        }
    }
}

/// A clickable list row: same states as [`sidebar_item`].
pub fn list_row(selected: bool) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    sidebar_item(selected)
}

/// A menu item; `destructive` items use the danger colour.
pub fn menu_item(selected: bool, destructive: bool) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    // Built now (busy screens, Signal's guard against unreadable text on the fill).
    let fill = color::selection_fill();
    let on_fill = |c: Color| color::on_selection_or(c);
    let (danger_on_fill, text_on_fill) = (on_fill(color::danger()), on_fill(color::text()));
    move |_, status| {
        use btn::Status::{Disabled, Hovered, Pressed};
        let text = if destructive {
            color::danger()
        } else {
            color::text()
        };
        match status {
            Disabled => button_style(None, color::text_disabled(), None),
            _ if selected => button_style(
                Some(fill),
                if destructive {
                    danger_on_fill
                } else {
                    color::on_selection()
                },
                None,
            ),
            Hovered | Pressed => button_style(
                Some(fill),
                if destructive {
                    danger_on_fill
                } else {
                    text_on_fill
                },
                None,
            ),
            _ => button_style(None, text, None),
        }
    }
}

/// A segment of a segmented control.
pub fn segment(selected: bool) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    let fill = color::selection_fill();
    move |_, status| {
        use btn::Status::{Disabled, Hovered, Pressed};
        let mut s = match (selected, status) {
            (_, Disabled) => button_style(None, color::text_disabled(), None),
            (true, _) => button_style(Some(fill), color::on_selection(), None),
            (false, Hovered | Pressed) => button_style(Some(color::raised()), color::text(), None),
            (false, _) => button_style(None, color::text_muted(), None),
        };
        s.border.radius = Radius::from(corner(radius::XS));
        s
    }
}

/// A tab label (the underline is drawn by the builder).
pub fn tab(selected: bool) -> impl Fn(&Theme, btn::Status) -> btn::Style {
    move |_, status| {
        use btn::Status::{Disabled, Hovered, Pressed};
        match (selected, status) {
            (_, Disabled) => button_style(None, color::text_disabled(), None),
            (true, _) | (false, Hovered | Pressed) => button_style(None, color::text(), None),
            (false, _) => button_style(None, color::text_muted(), None),
        }
    }
}

/// A button with no look of its own (clickable areas whose content draws everything).
pub fn bare(_: &Theme, _: btn::Status) -> btn::Style {
    button_style(None, color::text(), None)
}

// --- inputs --------------------------------------------------------------------------------------

/// Field states that change the border.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Field {
    /// Raised fill (forms).
    #[default]
    Normal,
    /// Raised fill, danger border (with an error line under it).
    Error,
    /// Sunken fill (secret fields, PIN and master password in dialogs, picker search).
    Sunken,
    /// Sunken fill, danger border.
    SunkenError,
}

/// A text input. Focused = 2 px accent border (the design's outline can't be drawn outside the
/// control in iced; see `DEVIATIONS.md`); hovered = border_strong; error = danger border. In
/// Kreatura the focus is the dashed ring of [`crate::kreatura::focus_frame`] (every input is
/// wrapped in one), and the focused input keeps its unfocused edge.
pub fn text_input(field: Field) -> impl Fn(&Theme, ti::Status) -> ti::Style {
    move |_, status| {
        use ti::Status::{Active, Disabled, Focused, Hovered};
        let error = matches!(field, Field::Error | Field::SunkenError);
        let sunken = matches!(field, Field::Sunken | Field::SunkenError);
        let status = match status {
            Focused { is_hovered } if crate::kreatura::active() => {
                if is_hovered {
                    Hovered
                } else {
                    Active
                }
            }
            s => s,
        };
        let (edge, width) = match status {
            Focused { .. } => (color::accent(), 2.0),
            _ if error => (color::danger(), 1.0),
            Hovered => (color::border_strong(), 1.0),
            Active | Disabled => (color::border(), 1.0),
        };
        let disabled = matches!(status, Disabled);
        ti::Style {
            background: Background::Color(match (disabled, sunken) {
                (true, _) => color::surface(),
                (false, true) => color::sunken(),
                (false, false) => color::raised(),
            }),
            border: border(edge, width, radius::S),
            icon: color::text_muted(),
            placeholder: color::text_subtle(),
            value: if disabled {
                color::text_disabled()
            } else {
                color::text()
            },
            selection: color::highlight(),
        }
    }
}

/// A multi-line editor drawn exactly like a text input of the same `field` state.
pub fn text_editor(field: Field) -> impl Fn(&Theme, te::Status) -> te::Style {
    move |t, status| {
        let s = text_input(field)(
            t,
            match status {
                te::Status::Active => ti::Status::Active,
                te::Status::Hovered => ti::Status::Hovered,
                te::Status::Focused { is_hovered } => ti::Status::Focused { is_hovered },
                te::Status::Disabled => ti::Status::Disabled,
            },
        );
        te::Style {
            background: s.background,
            border: s.border,
            placeholder: s.placeholder,
            value: s.value,
            selection: s.selection,
        }
    }
}

/// A pick list drawn like a 34 px field (open = accent border).
pub fn pick_list(_: &Theme, status: pl::Status) -> pl::Style {
    let edge = match status {
        pl::Status::Opened { .. } => color::accent(),
        pl::Status::Hovered => color::border_strong(),
        pl::Status::Active => color::border(),
    };
    pl::Style {
        text_color: color::text(),
        placeholder_color: color::text_subtle(),
        handle_color: color::text_muted(),
        background: Background::Color(color::raised()),
        border: border(edge, 1.0, radius::S),
    }
}

/// A checkbox (`L-Prompts`): sunken box with a border_strong edge, accent edge on hover, accent
/// fill when ticked.
pub fn checkbox(_: &Theme, status: cb::Status) -> cb::Style {
    use cb::Status::{Active, Disabled, Hovered};
    let (checked, edge, fg) = match status {
        Active { is_checked } => (is_checked, color::border_strong(), color::text()),
        Hovered { is_checked } => (is_checked, color::accent(), color::text()),
        Disabled { is_checked } => (is_checked, color::border(), color::text_disabled()),
    };
    cb::Style {
        background: Background::Color(if checked {
            color::accent()
        } else {
            color::sunken()
        }),
        icon_color: color::on_accent(),
        border: border(
            if checked { color::accent() } else { edge },
            1.0,
            radius::XS,
        ),
        text_color: Some(fg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokens::color::{Palette, Theme, contrast, with_theme};

    fn bg_of(b: Option<Background>) -> Option<Color> {
        match b {
            Some(Background::Color(c)) => Some(c),
            _ => None,
        }
    }

    /// The prompt anatomy (dialog, working state, queue footer, buttons in every state, banners,
    /// the touch panel, secret fields) resolved with **both** token sets: each style takes the
    /// theme's own tokens, and every text on its fill clears 4.5:1 (disabled is exempt), so
    /// security text and warnings stay at least as visible in Signal as in graphite.
    #[test]
    fn prompt_styles_render_with_both_token_sets() {
        let t = theme();
        let mut dialogs = Vec::new();
        for th in Theme::ALL {
            with_theme(th, || {
                let p = Palette::of(th);
                assert_eq!(super::theme().palette().background, p.bg, "{th}");
                let d = dialog(&t);
                assert_eq!(bg_of(d.background), Some(p.raised), "{th}");
                assert_eq!(d.border.color, p.border_strong, "{th}");
                dialogs.push(d.background);
                let text_on = |what: &str, fg: Color, fill: Color| {
                    let c = contrast(fg, fill);
                    assert!(c >= 4.5, "{th}: {what}: {c:.2}");
                };
                text_on("dialog text", d.text_color.unwrap(), p.raised);
                let w = dialog_working(&t);
                assert_eq!(bg_of(w.background), Some(p.working_dialog));
                text_on("working dialog text", p.text, p.working_dialog);
                let f = dialog_footer(&t);
                text_on(
                    "queue footer",
                    f.text_color.unwrap(),
                    bg_of(f.background).unwrap(),
                );
                for kind in [
                    ButtonKind::Primary,
                    ButtonKind::Secondary,
                    ButtonKind::Danger,
                    ButtonKind::Ghost,
                    ButtonKind::DangerOutline,
                ] {
                    for status in [
                        btn::Status::Active,
                        btn::Status::Hovered,
                        btn::Status::Pressed,
                    ] {
                        let s = button(kind)(&t, status);
                        // A button without a fill sits on the dialog, or on its cut-paper fill
                        // (Kreatura's primary).
                        let fill = bg_of(s.background)
                            .or(cut_button_fill(kind, status, false))
                            .unwrap_or(p.raised);
                        text_on(&format!("{kind:?} {status:?}"), s.text_color, fill);
                    }
                    let busy = button_busy(kind)(&t, btn::Status::Active);
                    let fill = bg_of(busy.background)
                        .or(cut_button_fill(kind, btn::Status::Active, true))
                        .unwrap_or(p.raised);
                    text_on(&format!("{kind:?} busy"), busy.text_color, fill);
                }
                for tone in [Tone::Info, Tone::Attention, Tone::Safe, Tone::Danger] {
                    let b = banner(tone)(&t);
                    let fill = bg_of(b.background).unwrap();
                    text_on(&format!("{tone:?} banner lead"), tone.color(), fill);
                    text_on(&format!("{tone:?} banner text"), p.text, fill);
                }
                let tp = touch_panel(&t);
                assert_eq!(bg_of(tp.background), Some(p.touch_panel));
                text_on("touch panel text", p.text, p.touch_panel);
                text_on("touch panel link", p.accent_hover, p.touch_panel);
                for field in [Field::Sunken, Field::SunkenError, Field::Normal] {
                    let s = text_input(field)(&t, ti::Status::Active);
                    let fill = bg_of(Some(s.background)).unwrap();
                    text_on(&format!("{field:?} value"), s.value, fill);
                    text_on(&format!("{field:?} on selection"), s.value, s.selection);
                }
            });
        }
        assert_ne!(dialogs[0], dialogs[1], "the swap reaches the styles");
    }

    /// Meaning-tone tags and fill-less buttons inside a selected / focused row, on the plain and
    /// the busy selection fill, in both themes: 4.5:1 (Signal swaps them to `on_selection`;
    /// graphite keeps them).
    #[test]
    fn tags_and_ghost_buttons_on_selection_fills() {
        let t = theme();
        for th in Theme::ALL {
            with_theme(th, || {
                for busy in [false, true] {
                    color::with_busy(busy, || {
                        let fill = color::selection_fill();
                        for tone in [Tone::Info, Tone::Attention, Tone::Safe, Tone::Danger] {
                            let (_, fg, _) = crate::widget::tag_colors(tone, true);
                            let c = contrast(fg, fill);
                            assert!(c >= 4.5, "{th} busy={busy}: {tone:?} tag {c:.2}");
                            if th == Theme::Graphite {
                                assert_eq!(fg, crate::widget::tag_colors(tone, false).1);
                            }
                        }
                        for kind in [ButtonKind::Ghost, ButtonKind::DangerOutline] {
                            let s = button_on_selection(kind)(&t, btn::Status::Active);
                            let c = contrast(s.text_color, fill);
                            assert!(c >= 4.5, "{th} busy={busy}: {kind:?} {c:.2}");
                            if th == Theme::Graphite {
                                assert_eq!(
                                    s.text_color,
                                    button(kind)(&t, btn::Status::Active).text_color
                                );
                            }
                        }
                    });
                }
            });
        }
    }

    /// Links on the banner fills (a banner's "Dismiss", a notice's "Try again"): 4.5:1 in both
    /// themes, resting and hovered; graphite keeps `accent_hover`.
    #[test]
    fn links_on_banner_fills() {
        let t = theme();
        for th in Theme::ALL {
            with_theme(th, || {
                for tone in [Tone::Info, Tone::Attention, Tone::Safe, Tone::Danger] {
                    let fill = tone.fill();
                    for status in [btn::Status::Active, btn::Status::Hovered] {
                        let s = link_on(fill)(&t, status);
                        let c = contrast(s.text_color, fill);
                        assert!(c >= 4.5, "{th}: link on {tone:?} {status:?}: {c:.2}");
                    }
                    if th == Theme::Graphite {
                        let s = link_on(fill)(&t, btn::Status::Active);
                        assert_eq!(s.text_color, link(&t, btn::Status::Active).text_color);
                    }
                }
            });
        }
    }

    /// Graphite is drawn exactly as before the theme switch: the styles resolve to the same
    /// values the constants had.
    #[test]
    fn graphite_styles_are_unchanged() {
        let t = theme();
        with_theme(Theme::Graphite, || {
            let s = button(ButtonKind::Primary)(&t, btn::Status::Active);
            assert_eq!(bg_of(s.background), Some(color::rgb(0x9D8BFF)));
            assert_eq!(s.text_color, color::rgb(0x0F0B24));
            let r = sidebar_item(true)(&t, btn::Status::Active);
            assert_eq!(bg_of(r.background), Some(color::rgb(0x262145)));
            assert_eq!(r.text_color, color::rgb(0xFFFFFF));
            let m = menu_item(false, true)(&t, btn::Status::Hovered);
            assert_eq!(m.text_color, color::rgb(0xFF6B7A));
            assert_eq!(bg_of(dialog(&t).background), Some(color::rgb(0x1C2029)));
        });
    }

    /// Kreatura's look in the styles: small radii square off, toggle tracks and circles keep
    /// theirs, a primary button's fill moves to the cut-paper wrapper (same colour in every
    /// state), and the focused input keeps its unfocused edge (the dashed ring is drawn around
    /// it). Graphite and Signal are unchanged.
    #[test]
    fn kreatura_radius_cut_paper_and_focus_seams() {
        let t = theme();
        let focused = ti::Status::Focused { is_hovered: false };
        for th in Theme::ALL {
            with_theme(th, || {
                let k = th == Theme::Kreatura;
                let r = |b: Border| b.radius.top_left;
                assert_eq!(r(card(&t).border), if k { 0.0 } else { radius::M });
                assert_eq!(r(raised(&t).border), if k { 0.0 } else { radius::S });
                assert_eq!(
                    r(kbd(color::border())(&t).border),
                    if k { 0.0 } else { 3.0 }
                );
                assert_eq!(
                    dialog_footer(&t).border.radius.bottom_left,
                    if k { 0.0 } else { radius::M - 1.0 }
                );
                let b = button(ButtonKind::Secondary)(&t, btn::Status::Active);
                assert_eq!(r(b.border), if k { 0.0 } else { radius::S });
                // ≥ 10 px and circles are kept.
                assert_eq!(r(fill(color::accent(), 10.0)(&t).border), 10.0);
                assert_eq!(r(ring(color::accent(), 16.0)(&t).border), 8.0);
                assert_eq!(r(fill_circle(color::text(), 14.0)(&t).border), 7.0);
                for status in [
                    btn::Status::Active,
                    btn::Status::Hovered,
                    btn::Status::Pressed,
                    btn::Status::Disabled,
                ] {
                    let s = button(ButtonKind::Primary)(&t, status);
                    let cut = cut_button_fill(ButtonKind::Primary, status, false);
                    let filled = button_filled(ButtonKind::Primary)(&t, status);
                    if k {
                        assert_eq!(s.background, None);
                        assert_eq!(cut, bg_of(filled.background));
                    } else {
                        assert_eq!(s.background, filled.background);
                        assert_eq!(cut, None);
                    }
                    assert_eq!(cut_button_fill(ButtonKind::Secondary, status, false), None);
                }
                // Cream chips and bars are cut; other fills never are.
                assert_eq!(kbd(color::accent())(&t).background.is_none(), k);
                assert_eq!(cut_fill(color::accent(), 0.0)(&t).background.is_none(), k);
                assert!(cut_fill(color::border(), 0.0)(&t).background.is_some());
                let ti = text_input(Field::Normal)(&t, focused);
                if k {
                    assert_eq!(ti.border.color, color::border());
                    assert_eq!(ti.border.width, 1.0);
                } else {
                    assert_eq!(ti.border.color, color::accent());
                    assert_eq!(ti.border.width, 2.0);
                }
                let err = text_input(Field::SunkenError)(&t, focused);
                assert_eq!(
                    err.border.color,
                    if k { color::danger() } else { color::accent() }
                );
            });
        }
    }

    /// Signal: busy screens select in cream, everything else in orange; the text on both is dark.
    #[test]
    fn signal_selection_and_busy_screens() {
        let t = theme();
        with_theme(Theme::Signal, || {
            let p = Palette::SIGNAL;
            let r = list_row(true)(&t, btn::Status::Active);
            assert_eq!(bg_of(r.background), Some(p.selection));
            let busy = color::with_busy(true, || list_row(true))(&t, btn::Status::Active);
            assert_eq!(bg_of(busy.background), Some(p.selection_busy));
            for s in [r, busy] {
                assert!(contrast(s.text_color, bg_of(s.background).unwrap()) >= 4.5);
            }
            // A hovered menu item on the orange fill: its text follows the fill.
            for destructive in [false, true] {
                let m = menu_item(false, destructive)(&t, btn::Status::Hovered);
                assert!(contrast(m.text_color, bg_of(m.background).unwrap()) >= 4.5);
            }
        });
    }
}
