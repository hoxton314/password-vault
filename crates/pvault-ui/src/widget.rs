//! Widget builders for every component on the component sheet (`L-Components`) and the prompt
//! anatomy (`L-Prompts`). Each returns an iced widget already styled for all its states; screens
//! compose these and never style iced widgets with raw values.
//!
//! Conventions: `on_press: None` draws a control disabled; labels take anything that converts to
//! text (`&str`, `String`); builders that return a concrete widget (`Button`, `TextInput`, `Text`)
//! let the caller add an id, a width or handlers.

use std::borrow::Cow;

use iced::alignment::Vertical;
use iced::widget::text::{IntoFragment, Shaping, Wrapping};
use iced::widget::{
    Button, Space, Text, TextInput, button as button_w, center, column, container, opaque, row,
    span, stack, text_input,
};
use iced::{Alignment, Color, Element, Length, Padding, Pixels};

use crate::fonts::{self, MONO_SHAPING, mono_medium, ui, ui_bold, ui_medium};
use crate::icons::{self, Glyph, Icon};
use crate::style::{self, ButtonKind, Field, Tone};
use crate::tokens::{color, layout, line, radius, size, space};

// --- text ----------------------------------------------------------------------------------------

/// `iced::widget::text` in the current theme's UI font ([`crate::fonts::ui`]). The apps' default
/// font is fixed at start, so every text sets its font when the view is built: use this instead of
/// iced's `text`.
pub fn text<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    iced::widget::text(s).font(crate::fonts::ui())
}

/// `iced::widget::rich_text` in the current theme's UI font (spans without a font of their own
/// take it): use this instead of iced's.
pub fn rich_text<'a, Link: Clone + 'static, M: 'a>(
    spans: impl AsRef<[iced::widget::text::Span<'a, Link>]> + 'a,
) -> iced::widget::text::Rich<'a, Link, M> {
    iced::widget::rich_text(spans).font(crate::fonts::ui())
}

/// Text helpers that depend on the theme.
pub trait TextExt: Sized {
    /// A bold (700) heading of `px`: [`crate::fonts::Heading`] (Kreatura draws titles of 20 px or
    /// more in Amatic SC). Call it after any `line_height`, which Kreatura's titles override.
    fn heading(self, px: f32) -> Self;
}

impl TextExt for Text<'_> {
    fn heading(self, px: f32) -> Self {
        let h = crate::fonts::Heading::of(px);
        let t = self.size(h.size).font(h.font);
        match h.line_height {
            Some(l) => t.line_height(l),
            None => t,
        }
    }
}

/// Screen title: 22/28, bold.
pub fn title<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    text(s)
        .line_height(Pixels(line::TITLE))
        .heading(size::TITLE)
        .color(color::text())
}

/// Subtitle / section title: 16/22, medium.
pub fn subtitle<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    text(s)
        .size(size::SUBTITLE)
        .line_height(Pixels(line::SUBTITLE))
        .font(ui_medium())
        .color(color::text())
}

/// Body text: 14/20.
pub fn body<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    text(s)
        .size(size::BODY)
        .line_height(Pixels(line::BODY))
        .font(ui())
        .color(color::text())
}

/// Secondary body text: 14/20, muted.
pub fn muted<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    body(s).color(color::text_muted())
}

/// Small text (banners, toasts, prompt details): 13.
pub fn small<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    text(s).size(size::SMALL).font(ui()).color(color::text())
}

/// Caption: 12/16, muted.
pub fn caption<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    text(s)
        .size(size::CAPTION)
        .line_height(Pixels(line::CAPTION))
        .font(ui())
        .color(color::text_muted())
}

/// Counts and hints: 12/16, subtle.
pub fn hint<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    caption(s).color(color::text_subtle())
}

/// Section label: 12/16, bold, muted, upper case (the design's letter-spacing can't be drawn).
pub fn section_label<'a>(s: &str) -> Text<'a> {
    text(s.to_uppercase())
        .size(size::CAPTION)
        .line_height(Pixels(line::CAPTION))
        .font(ui_bold())
        .color(color::text_muted())
}

/// Exact text in Fira Code (ids, fingerprints), 14, ligatures off. Not for secrets: see
/// [`secret_text`].
pub fn mono<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    text(s)
        .size(size::BODY)
        .font(fonts::mono())
        .shaping(MONO_SHAPING)
        .color(color::text())
}

/// A host: Fira Code 13/18, muted.
pub fn host<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    text(s)
        .size(size::HOST)
        .line_height(Pixels(line::HOST))
        .font(fonts::mono())
        .shaping(MONO_SHAPING)
        .color(color::text_muted())
}

/// Mono caption (timers, counts, the queue footer): Fira Code 12, muted.
pub fn mono_caption<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    text(s)
        .size(size::CAPTION)
        .line_height(Pixels(line::CAPTION))
        .font(fonts::mono())
        .shaping(MONO_SHAPING)
        .color(color::text_muted())
}

/// What a character of a secret is drawn as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretClass {
    /// Letters and spaces: text colour.
    Letter,
    /// `0–9`: [`color::secret_digit()`].
    Digit,
    /// Everything else: [`color::secret_symbol()`].
    Symbol,
}

impl SecretClass {
    /// The class of `c`.
    pub fn of(c: char) -> Self {
        if c.is_ascii_digit() {
            Self::Digit
        } else if c.is_alphabetic() || c == ' ' {
            Self::Letter
        } else {
            Self::Symbol
        }
    }

    /// Its colour.
    pub fn color(self) -> Color {
        match self {
            Self::Letter => color::text(),
            Self::Digit => color::secret_digit(),
            Self::Symbol => color::secret_symbol(),
        }
    }
}

/// `s` split into runs of one [`SecretClass`].
pub fn secret_runs(s: &str) -> Vec<(SecretClass, String)> {
    let mut out: Vec<(SecretClass, String)> = Vec::new();
    for c in s.chars() {
        let k = SecretClass::of(c);
        match out.last_mut() {
            Some((last, run)) if *last == k => run.push(c),
            _ => out.push((k, c.to_string())),
        }
    }
    out
}

/// A secret in Fira Code 500 at `px`, digits and symbols in their own colours, ligatures off
/// (each run is `Basic`-shaped text; see [`crate::fonts`]). Wraps between runs when it doesn't
/// fit.
pub fn secret_text<'a, M: 'a>(s: &str, px: f32) -> Element<'a, M> {
    let pieces = secret_runs(s).into_iter().map(|(k, run)| {
        text(run)
            .size(px)
            .font(mono_medium())
            .shaping(Shaping::Basic)
            .wrapping(Wrapping::None)
            .color(k.color())
            .into()
    });
    row(pieces).wrap().into()
}

/// The masked form of a secret: a fixed run of bullets (never the real length).
pub fn masked<'a>(px: f32) -> Text<'a> {
    text("••••••••••••••••••••")
        .size(px)
        .font(fonts::mono())
        .shaping(MONO_SHAPING)
        .wrapping(Wrapping::None)
        .color(color::text_muted())
}

/// A key-hint chip (`Enter`, `Ctrl+C`) on a neutral surface.
pub fn kbd<'a, M: 'a>(keys: impl IntoFragment<'a>) -> Element<'a, M> {
    kbd_styled(keys, color::border(), color::text_muted())
}

/// A key-hint chip with an explicit fill and text colour.
pub fn kbd_styled<'a, M: 'a>(
    keys: impl IntoFragment<'a>,
    fill: Color,
    fg: Color,
) -> Element<'a, M> {
    let chip = container(
        text(keys)
            .size(size::KBD)
            .line_height(Pixels(16.0))
            .font(mono_medium())
            .shaping(MONO_SHAPING)
            .color(fg),
    )
    .padding(Padding::from([0.0, 4.0]))
    .style(style::kbd(fill));
    if fill == color::accent() {
        // A cream chip (the picker footer's primary key) is cut paper in Kreatura.
        crate::kreatura::cut_solid(chip, fill, radius::XS)
    } else {
        chip.into()
    }
}

/// A 1 px horizontal hairline.
pub fn divider<'a, M: 'a>() -> Element<'a, M> {
    container(Space::new().height(1))
        .width(Length::Fill)
        .height(1)
        .style(style::fill(color::border(), 0.0))
        .into()
}

/// A 1 px vertical hairline of height `h`.
pub fn vdivider<'a, M: 'a>(h: f32) -> Element<'a, M> {
    container(Space::new().width(1))
        .width(1)
        .height(h)
        .style(style::fill(color::border(), 0.0))
        .into()
}

fn centered<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> Element<'a, M> {
    container(content)
        .height(Length::Fill)
        .align_y(Vertical::Center)
        .into()
}

// --- buttons -------------------------------------------------------------------------------------

/// Button heights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ButtonSize {
    /// 28 px, 13 px text (banner actions, toast links).
    Small,
    /// 30 px, 13 px text (the touch panel's Deny).
    Compact,
    /// 32 px (default).
    #[default]
    Regular,
    /// 36 px (inside dialogs).
    Dialog,
}

impl ButtonSize {
    /// Height in px.
    pub fn height(self) -> f32 {
        match self {
            Self::Small => layout::BUTTON_SMALL,
            Self::Compact => layout::BUTTON_COMPACT,
            Self::Regular => layout::BUTTON,
            Self::Dialog => layout::BUTTON_DIALOG,
        }
    }

    fn text(self) -> f32 {
        match self {
            Self::Small | Self::Compact => size::SMALL,
            Self::Regular | Self::Dialog => size::BODY,
        }
    }
}

fn label_font(kind: ButtonKind) -> iced::Font {
    match kind {
        ButtonKind::Primary | ButtonKind::Danger => ui_bold(),
        _ => ui_medium(),
    }
}

/// The key-hint chip colours on a button of `kind`, or `None` where the design hides the chip.
fn hint_colors(kind: ButtonKind, enabled: bool) -> Option<(Color, Color)> {
    match (kind, enabled) {
        (ButtonKind::Primary, true) => Some((color::kbd_on_accent(), color::on_accent())),
        (ButtonKind::Danger, true) => Some((color::kbd_on_danger(), color::on_danger())),
        (ButtonKind::Primary, false) => Some((color::border(), color::text_disabled())),
        (ButtonKind::Secondary, false) => Some((color::raised(), color::text_disabled())),
        (ButtonKind::Danger | ButtonKind::Ghost | ButtonKind::DangerOutline, false) => None,
        (_, true) => Some((color::border(), color::text_muted())),
    }
}

/// A pvault-ui button of a [`ButtonKind`]: an iced [`Button`] plus what the Kreatura look needs
/// to draw a primary one as cut paper ([`crate::kreatura::cut_button`], applied when it becomes
/// an [`Element`]). Chain the usual `Button` settings on it.
pub struct UiButton<'a, M> {
    button: Button<'a, M>,
    kind: ButtonKind,
    enabled: bool,
    busy: bool,
}

impl<'a, M: Clone + 'a> UiButton<'a, M> {
    /// Wraps `button`, a button styled as `kind` (`busy`: [`style::button_busy`]).
    pub fn new(button: Button<'a, M>, kind: ButtonKind, enabled: bool, busy: bool) -> Self {
        Self {
            button,
            kind,
            enabled,
            busy,
        }
    }

    /// [`Button::width`].
    pub fn width(mut self, w: impl Into<Length>) -> Self {
        self.button = self.button.width(w);
        self
    }

    /// [`Button::height`].
    pub fn height(mut self, h: impl Into<Length>) -> Self {
        self.button = self.button.height(h);
        self
    }

    /// [`Button::padding`].
    pub fn padding(mut self, p: impl Into<Padding>) -> Self {
        self.button = self.button.padding(p);
        self
    }

    /// [`Button::style`] (replaces the kind's style; a primary button's cut-paper fill still
    /// follows its kind).
    pub fn style(
        mut self,
        f: impl Fn(&iced::Theme, iced::widget::button::Status) -> iced::widget::button::Style + 'a,
    ) -> Self {
        self.button = self.button.style(f);
        self
    }

    /// [`Button::clip`].
    pub fn clip(mut self, clip: bool) -> Self {
        self.button = self.button.clip(clip);
        self
    }

    /// [`Button::on_press`].
    pub fn on_press(mut self, m: M) -> Self {
        self.button = self.button.on_press(m);
        self.enabled = true;
        self
    }

    /// [`Button::on_press_maybe`].
    pub fn on_press_maybe(mut self, m: Option<M>) -> Self {
        self.enabled = m.is_some();
        self.button = self.button.on_press_maybe(m);
        self
    }
}

impl<'a, M: Clone + 'a> From<UiButton<'a, M>> for Element<'a, M> {
    fn from(b: UiButton<'a, M>) -> Self {
        crate::kreatura::cut_button(b.button, b.kind, b.enabled, b.busy)
    }
}

/// A button with an optional key hint (`hint`, drawn as a chip inside, right of the label).
/// `on_press: None` = disabled.
pub fn button<'a, M: Clone + 'a>(
    label: impl IntoFragment<'a>,
    kind: ButtonKind,
    bsize: ButtonSize,
    hint: Option<&'a str>,
    on_press: Option<M>,
) -> UiButton<'a, M> {
    let enabled = on_press.is_some();
    let chip = hint.and_then(|h| hint_colors(kind, enabled).map(|(f, c)| kbd_styled(h, f, c)));
    let compact = matches!(bsize, ButtonSize::Small | ButtonSize::Compact);
    let left = match (kind, compact) {
        (_, true) => 10.0,
        (ButtonKind::Ghost, false) => 10.0,
        (ButtonKind::Primary | ButtonKind::Danger, false) if bsize == ButtonSize::Dialog => 14.0,
        _ => 12.0,
    };
    let right = match (&chip, compact) {
        (Some(_), true) => 6.0,
        (Some(_), false) => 8.0,
        (None, _) => left,
    };
    let mut content = row![
        text(label)
            .size(bsize.text())
            .font(label_font(kind))
            .wrapping(Wrapping::None)
    ]
    .spacing(if compact { 6.0 } else { space::S })
    .align_y(Alignment::Center);
    if let Some(c) = chip {
        content = content.push(c);
    }
    UiButton::new(
        button_w(centered(content))
            .height(bsize.height())
            .padding(Padding {
                top: 0.0,
                right,
                bottom: 0.0,
                left,
            })
            .style(style::button(kind))
            .on_press_maybe(on_press),
        kind,
        enabled,
        false,
    )
}

/// A button in its "busy · answered, working" state: spinner + label, pressed look, no hint, not
/// clickable. `turn` rotates the spinner (0 for still).
pub fn button_busy<'a, M: Clone + 'a>(
    label: impl IntoFragment<'a>,
    kind: ButtonKind,
    bsize: ButtonSize,
    turn: f32,
) -> UiButton<'a, M> {
    let fg = match kind {
        ButtonKind::Primary => color::on_accent(),
        ButtonKind::Danger => color::on_danger(),
        _ => color::text_muted(),
    };
    let content = row![
        icons::spinner(14.0, fg, turn),
        text(label)
            .size(bsize.text())
            .font(label_font(kind))
            .wrapping(Wrapping::None)
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    UiButton::new(
        button_w(centered(content))
            .height(bsize.height())
            .padding(Padding::from([0.0, 12.0]))
            .style(style::button_busy(kind)),
        kind,
        false,
        true,
    )
}

/// A 32 × 32 icon button (reveal, copy, more). `active` draws it toggled on.
pub fn icon_button<'a, M: Clone + 'a>(
    ic: Icon,
    on_press: Option<M>,
    active: bool,
) -> Button<'a, M> {
    let fg = match (&on_press, active) {
        (None, _) => color::text_disabled(),
        (Some(_), true) => color::text(),
        (Some(_), false) => color::text_muted(),
    };
    button_w(
        container(icons::icon(ic, 18.0, fg))
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    )
    .width(layout::ICON_BUTTON)
    .height(layout::ICON_BUTTON)
    .padding(0)
    .style(style::icon_button(active))
    .on_press_maybe(on_press)
}

/// [`link`] inside a banner or notice of `tone` (its tinted fill): [`style::link_on`].
pub fn banner_link<'a, M: Clone + 'a>(
    label: impl IntoFragment<'a>,
    tone: Tone,
    on_press: Option<M>,
) -> Button<'a, M> {
    link(label, on_press).style(style::link_on(tone.fill()))
}

/// A text link ("Clear now", "Use master password instead"), 28 px tall.
pub fn link<'a, M: Clone + 'a>(label: impl IntoFragment<'a>, on_press: Option<M>) -> Button<'a, M> {
    button_w(centered(
        text(label)
            .size(size::SMALL)
            .font(ui_medium())
            .wrapping(Wrapping::None),
    ))
    .height(layout::BUTTON_SMALL)
    .padding(Padding::from([0.0, 8.0]))
    .style(style::link)
    .on_press_maybe(on_press)
}

// --- fields --------------------------------------------------------------------------------------

/// The error line under a field: danger square glyph + message, 12 px, danger colour.
pub fn error_line<'a, M: 'a>(msg: impl IntoFragment<'a>) -> Element<'a, M> {
    row![
        icons::glyph(Glyph::Danger, 12.0, color::danger()),
        text(msg).size(size::CAPTION).color(color::danger())
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .into()
}

/// A labelled field: 12 px muted label above (skipped if empty), the control, then the error
/// line if `error` is set.
pub fn field<'a, M: 'a>(
    label: impl IntoFragment<'a>,
    control: impl Into<Element<'a, M>>,
    error: Option<&'a str>,
) -> Element<'a, M> {
    let label = label.into_fragment();
    let mut c = column![].spacing(6);
    if !label.is_empty() {
        c = c.push(caption(label));
    }
    c = c.push(control);
    if let Some(e) = error {
        c = c.push(error_line(e));
    }
    c.into()
}

/// A pvault-ui text input: an iced [`TextInput`] that becomes an [`Element`] inside
/// [`crate::kreatura::focus_frame`] (Kreatura's dashed focus ring). Chain the usual `TextInput`
/// settings on it; [`UiInput::into_inner`] gives the bare input to a builder that frames it
/// itself ([`crate::blocks::search_field`]).
pub struct UiInput<'a, M>(TextInput<'a, M>);

macro_rules! forward {
    ($($(#[$doc:meta])* $name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            $(#[$doc])*
            pub fn $name(self, $($arg: $ty),*) -> Self {
                Self(self.0.$name($($arg),*))
            }
        )*
    };
}

impl<'a, M: Clone + 'a> UiInput<'a, M> {
    forward! {
        /// [`TextInput::id`].
        id(id: impl Into<iced::widget::Id>);
        /// [`TextInput::secure`].
        secure(on: bool);
        /// [`TextInput::on_input`].
        on_input(f: impl Fn(String) -> M + 'a);
        /// [`TextInput::on_input_maybe`].
        on_input_maybe(f: Option<impl Fn(String) -> M + 'a>);
        /// [`TextInput::on_submit`].
        on_submit(m: M);
        /// [`TextInput::on_submit_maybe`].
        on_submit_maybe(m: Option<M>);
        /// [`TextInput::on_paste`].
        on_paste(f: impl Fn(String) -> M + 'a);
        /// [`TextInput::font`].
        font(f: iced::Font);
        /// [`TextInput::width`].
        width(w: impl Into<Length>);
        /// [`TextInput::padding`].
        padding(p: impl Into<Padding>);
        /// [`TextInput::size`].
        size(px: impl Into<Pixels>);
        /// [`TextInput::line_height`].
        line_height(l: impl Into<iced::widget::text::LineHeight>);
        /// [`TextInput::style`].
        style(f: impl Fn(&iced::Theme, text_input::Status) -> text_input::Style + 'a);
    }

    /// The bare input, for a caller that wraps it in its own [`crate::kreatura::focus_frame`].
    pub fn into_inner(self) -> TextInput<'a, M> {
        self.0
    }
}

impl<'a, M: Clone + 'a> From<UiInput<'a, M>> for Element<'a, M> {
    fn from(i: UiInput<'a, M>) -> Self {
        crate::kreatura::focus_frame(i.0)
    }
}

/// A 34 px text input in the UI font. Add `.id()`, `.on_input()`, `.on_submit()` as needed.
pub fn input<'a, M: Clone + 'a>(placeholder: &str, value: &str, state: Field) -> UiInput<'a, M> {
    UiInput(
        text_input(placeholder, value)
            .size(size::BODY)
            .line_height(Pixels(line::BODY))
            .font(ui())
            .padding(Padding::from([7.0, 10.0]))
            .style(style::text_input(state)),
    )
}

/// A 34 px text input in Fira Code (tokens, codes, the kit check). iced shapes inputs with
/// ligatures on; see `DEVIATIONS.md`.
pub fn mono_input<'a, M: Clone + 'a>(
    placeholder: &str,
    value: &str,
    state: Field,
) -> UiInput<'a, M> {
    input(placeholder, value, state).font(fonts::mono())
}

/// A 40 px sunken, masked input in Fira Code 16 (PIN, master password in dialogs).
pub fn secret_input<'a, M: Clone + 'a>(
    placeholder: &str,
    value: &str,
    error: bool,
) -> UiInput<'a, M> {
    UiInput(
        text_input(placeholder, value)
            .secure(true)
            .size(size::SUBTITLE)
            .line_height(Pixels(line::BODY))
            .font(mono_medium())
            .padding(Padding::from([10.0, 12.0]))
            .style(style::text_input(if error {
                Field::SunkenError
            } else {
                Field::Sunken
            })),
    )
}

/// A secret value field: sunken, 40 px, masked bullets or the revealed value (digits and symbols
/// coloured), with reveal and copy icon buttons when their messages are given.
pub fn secret_field<'a, M: Clone + 'a>(
    revealed: Option<&str>,
    on_reveal: Option<M>,
    on_copy: Option<M>,
) -> Element<'a, M> {
    let value: Element<'a, M> = match revealed {
        Some(v) => secret_text(v, size::SUBTITLE),
        None => masked(size::SUBTITLE).into(),
    };
    let mut r = row![container(value).width(Length::Fill).clip(true)]
        .spacing(6)
        .align_y(Alignment::Center);
    if let Some(m) = on_reveal {
        let ic = if revealed.is_some() {
            Icon::Hide
        } else {
            Icon::Reveal
        };
        r = r.push(icon_button(ic, Some(m), revealed.is_some()));
    }
    if let Some(m) = on_copy {
        r = r.push(icon_button(Icon::Copy, Some(m), false));
    }
    container(centered(r))
        .height(layout::SECRET_FIELD)
        .width(Length::Fill)
        .padding(Padding {
            top: 0.0,
            right: 4.0,
            bottom: 0.0,
            left: 12.0,
        })
        .style(style::sunken)
        .into()
}

/// The master-password strength meter: a 6 px bar on a 100-bit scale with the 80-bit marker,
/// the bit count, and the glyph + message that teaches what passes.
pub fn strength_meter<'a, M: 'a>(
    bits: f64,
    accepted: bool,
    message: impl IntoFragment<'a>,
) -> Element<'a, M> {
    let filled = ((bits / 100.0).clamp(0.0, 1.0) * 1000.0).round() as u16;
    let tone = if accepted {
        color::safe()
    } else {
        color::attention()
    };
    let mut bar = row![].height(layout::METER);
    if filled > 0 {
        bar = bar.push(
            container(Space::new())
                .width(Length::FillPortion(filled))
                .height(Length::Fill)
                .style(style::fill(tone, 1.0)),
        );
    }
    if filled < 1000 {
        bar = bar.push(
            container(Space::new())
                .width(Length::FillPortion(1000 - filled))
                .height(Length::Fill)
                .style(style::fill(color::border(), 1.0)),
        );
    }
    let marker = if filled >= 800 {
        color::bg()
    } else {
        color::text()
    };
    let meter = stack![
        column![Space::new().height(4), bar].width(Length::Fill),
        row![
            Space::new().width(Length::FillPortion(800)),
            container(Space::new())
                .width(2)
                .height(14)
                .style(style::fill(marker, 0.0)),
            Space::new().width(Length::FillPortion(200)),
        ]
    ]
    .height(14);
    let bits_label = format!("≈ {bits:.0} bits");
    let verdict: Element<'a, M> = if accepted {
        row![
            icons::glyph(Glyph::Safe, 14.0, color::safe()),
            mono_caption(bits_label).color(color::safe()),
            small(message)
        ]
        .spacing(space::S)
        .align_y(Alignment::Center)
        .into()
    } else {
        column![
            row![
                mono_caption(bits_label).color(color::attention()),
                Space::new().width(Length::Fill),
                mono_caption("80 needed"),
            ],
            row![
                icons::glyph(Glyph::Attention, 14.0, color::attention()),
                small(message).width(Length::Fill)
            ]
            .spacing(space::S)
        ]
        .spacing(space::S)
        .into()
    };
    column![meter, verdict].spacing(space::S).into()
}

// --- navigation and lists ------------------------------------------------------------------------

/// A sidebar item, 34 px: icon, label, count. Selected = selection fill, white label, lilac icon
/// and count; `attention` = attention icon and the count as a bordered chip.
pub fn sidebar_item<'a, M: Clone + 'a>(
    ic: Option<Icon>,
    label: impl IntoFragment<'a>,
    count: Option<String>,
    selected: bool,
    attention: bool,
    on_press: Option<M>,
) -> Button<'a, M> {
    let accent = if attention {
        if selected {
            color::on_selection_or(color::attention())
        } else {
            color::attention()
        }
    } else if selected {
        color::selection_icon()
    } else {
        color::text_muted()
    };
    let mut r = row![].spacing(10).align_y(Alignment::Center);
    if let Some(ic) = ic {
        r = r.push(icons::icon(ic, 16.0, accent));
    }
    r = r.push(
        container(
            text(label)
                .size(size::BODY)
                .font(if selected { ui_medium() } else { ui() })
                .wrapping(Wrapping::None),
        )
        .width(Length::Fill)
        .clip(true),
    );
    if let Some(n) = count {
        let n = mono_caption(n).color(accent);
        let n: Element<'a, M> = if attention {
            container(n)
                .height(20)
                .padding(Padding::from([0.0, 6.0]))
                .align_y(Vertical::Center)
                .style(style::tag(accent))
                .into()
        } else {
            n.into()
        };
        r = r.push(n);
    }
    button_w(centered(r))
        .width(Length::Fill)
        .height(layout::ROW)
        .padding(Padding::from([0.0, 10.0]))
        .style(style::sidebar_item(selected))
        .on_press_maybe(on_press)
}

/// The avatar-hue index (0–5) for a title: deterministic, case-insensitive.
pub fn avatar_index(title: &str) -> usize {
    // FNV-1a over the lower-cased, trimmed title.
    let mut h: u32 = 0x811c_9dc5;
    for b in title.trim().to_lowercase().bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    (h % 6) as usize
}

/// The letter an avatar shows: the title's first letter or digit, upper-cased ("?" if none).
pub fn avatar_letter(title: &str) -> String {
    title
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "?".into())
}

/// A letter avatar tile at `px` (24 in rows, 26, 40 in the detail header).
pub fn avatar<'a, M: 'a>(title: &str, px: f32) -> Element<'a, M> {
    let i = avatar_index(title);
    let (font_px, r) = if px >= 40.0 {
        (20.0, radius::M)
    } else {
        (13.0, radius::S)
    };
    container(
        text(avatar_letter(title))
            .size(font_px)
            .font(ui_bold())
            .color(color::ID[i]),
    )
    .width(px)
    .height(px)
    .center_x(px)
    .center_y(px)
    .style(style::fill(color::ID_TILE[i], r))
    .into()
}

/// Trailing marks on a list row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowMark {
    /// Needs rotation (attention).
    Rotation,
    /// Sensitive: asks again.
    Sensitive,
    /// Marked for an action on several items: a check in the avatar's place.
    Marked,
}

/// A two-line list row, 44 px: avatar, title (medium), mono subtitle, trailing marks. Long text
/// is clipped at the row's edge.
pub fn list_row<'a, M: Clone + 'a>(
    title: &str,
    subtitle: &str,
    selected: bool,
    marks: &[RowMark],
    on_press: Option<M>,
) -> Button<'a, M> {
    list_row_with_icon(title, subtitle, selected, marks, None, on_press)
}

/// [`list_row`] with the item's icon in the avatar's place when it has one
/// ([`crate::item_icon::item_tile`]; lists only, never a prompt).
pub fn list_row_with_icon<'a, M: Clone + 'a>(
    title: &str,
    subtitle: &str,
    selected: bool,
    marks: &[RowMark],
    icon: Option<&crate::item_icon::IconImage>,
    on_press: Option<M>,
) -> Button<'a, M> {
    let lines = column![
        text(title.to_owned())
            .size(size::BODY)
            .line_height(Pixels(18.0))
            .font(ui_medium())
            .wrapping(Wrapping::None),
        text(subtitle.to_owned())
            .size(size::CAPTION)
            .line_height(Pixels(16.0))
            .font(fonts::mono())
            .shaping(MONO_SHAPING)
            .wrapping(Wrapping::None)
            .color(if selected {
                color::on_selection_muted()
            } else {
                color::text_muted()
            }),
    ];
    let lead = if marks.contains(&RowMark::Marked) {
        crate::blocks::accent_tile(Icon::Check, 24.0)
    } else {
        crate::item_icon::item_tile(title, 24.0, icon)
    };
    let mut r = row![lead, container(lines).width(Length::Fill).clip(true)]
        .spacing(10)
        .align_y(Alignment::Center);
    for m in marks {
        let icon = match m {
            // The leading tile shows it.
            RowMark::Marked => continue,
            RowMark::Rotation if selected => icons::icon(
                Icon::Rotate,
                16.0,
                color::on_selection_or(color::attention()),
            ),
            RowMark::Rotation => icons::icon(Icon::Rotate, 16.0, color::attention()),
            RowMark::Sensitive if selected => {
                icons::icon(Icon::Lock, 16.0, color::on_selection_muted())
            }
            RowMark::Sensitive => icons::icon(Icon::Lock, 16.0, color::text_muted()),
        };
        r = r.push(icon);
    }
    button_w(centered(r))
        .width(Length::Fill)
        .height(layout::ROW_TALL)
        .padding(Padding::from([0.0, 10.0]))
        .style(style::list_row(selected))
        .on_press_maybe(on_press)
}

/// A segmented control: a sunken track with 28 px segments; the selected one has the selection
/// fill. Items: (label, selected, on_press).
pub fn segmented<'a, M, L, I>(items: I) -> Element<'a, M>
where
    M: Clone + 'a,
    L: IntoFragment<'a>,
    I: IntoIterator<Item = (L, bool, Option<M>)>,
{
    let segs = items.into_iter().map(|(label, selected, on_press)| {
        button_w(centered(
            text(label)
                .size(size::SMALL)
                .font(ui_medium())
                .wrapping(Wrapping::None),
        ))
        .height(layout::SEGMENT)
        .padding(Padding::from([0.0, 12.0]))
        .style(style::segment(selected))
        .on_press_maybe(on_press)
        .into()
    });
    container(row(segs)).padding(2).style(style::sunken).into()
}

/// A toggle: 36 × 20 track (accent when on; sunken with a strong border when off) and its label.
pub fn toggle<'a, M: Clone + 'a>(
    label: impl IntoFragment<'a>,
    on: bool,
    on_toggle: Option<M>,
) -> Button<'a, M> {
    let enabled = on_toggle.is_some();
    let track: Element<'a, M> = if on {
        let knob = container(
            container(Space::new())
                .width(16)
                .height(16)
                .style(style::fill_circle(color::on_accent(), 16.0)),
        )
        .width(36)
        .height(20)
        .padding(2)
        .align_x(Alignment::End);
        let fill = if enabled {
            color::accent()
        } else {
            color::disabled_fill()
        };
        // Cut paper in Kreatura (the track keeps its 10 px ends).
        crate::kreatura::cut_solid(knob.style(style::cut_fill(fill, 10.0)), fill, 10.0)
    } else {
        container(
            container(Space::new())
                .width(14)
                .height(14)
                .style(style::fill_circle(
                    if enabled {
                        color::text_muted()
                    } else {
                        color::text_disabled()
                    },
                    14.0,
                )),
        )
        .width(36)
        .height(20)
        .padding(2)
        .align_y(Vertical::Center)
        .style(|_: &iced::Theme| {
            style::boxed(Some(color::sunken()), Some(color::border_strong()), 10.0)
        })
        .into()
    };
    let fg = match (enabled, on) {
        (false, _) => color::text_disabled(),
        (true, true) => color::text(),
        (true, false) => color::text_muted(),
    };
    button_w(
        row![track, text(label).size(size::BODY).color(fg)]
            .spacing(10)
            .align_y(Alignment::Center),
    )
    .padding(0)
    .style(style::bare)
    .on_press_maybe(on_toggle)
}

/// Tabs: 34 px labels with a 2 px accent underline under the selected one, on a hairline.
/// Items: (label, count, selected, on_press).
pub fn tabs<'a, M, L, I>(items: I) -> Element<'a, M>
where
    M: Clone + 'a,
    L: IntoFragment<'a>,
    I: IntoIterator<Item = (L, Option<String>, bool, Option<M>)>,
{
    let tabs = items.into_iter().map(|(label, count, selected, on_press)| {
        let mut r = row![
            text(label)
                .size(size::BODY)
                .font(ui_medium())
                .wrapping(Wrapping::None)
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if let Some(n) = count {
            r = r.push(
                text(n)
                    .size(size::CAPTION)
                    .font(fonts::mono())
                    .shaping(MONO_SHAPING),
            );
        }
        let underline = if selected {
            color::accent()
        } else {
            Color::TRANSPARENT
        };
        column![
            button_w(centered(r))
                .height(layout::ROW - 2.0)
                .padding(0)
                .style(style::tab(selected))
                .on_press_maybe(on_press),
            container(Space::new())
                .width(Length::Fill)
                .height(2)
                .style(style::fill(underline, 0.0)),
        ]
        .width(Length::Shrink)
        .into()
    });
    column![row(tabs).spacing(20), divider()].into()
}

// --- status --------------------------------------------------------------------------------------

/// A tag: glyph + word in the tone's colour with a 1 px border, 22 px. Shapes: triangle =
/// attention, circle = safe, square = danger; info is neutral.
pub fn tag<'a, M: 'a>(tone: Tone, word: impl IntoFragment<'a>) -> Element<'a, M> {
    let (g, c, edge) = tag_colors(tone, false);
    tag_with(icons::glyph(g, 12.0, c), word, c, edge)
}

/// [`tag`] inside a selected / focused row (on [`color::selection_fill`]): a tone colour that
/// doesn't clear 4.5:1 on the fill becomes [`color::on_selection`], glyph and edge with it
/// (Signal; graphite is unchanged). The glyph shape still says the tone.
pub fn tag_on_selection<'a, M: 'a>(tone: Tone, word: impl IntoFragment<'a>) -> Element<'a, M> {
    let (g, c, edge) = tag_colors(tone, true);
    tag_with(icons::glyph(g, 12.0, c), word, c, edge)
}

/// A tag's glyph, text colour and edge; `on_selection`: on the selection fill built now.
pub fn tag_colors(tone: Tone, on_selection: bool) -> (Glyph, Color, Color) {
    let (g, c, edge) = match tone {
        Tone::Attention => (Glyph::Triangle, color::attention(), color::attention()),
        Tone::Safe => (Glyph::Circle, color::safe(), color::safe()),
        Tone::Danger => (Glyph::Square, color::danger(), color::danger()),
        Tone::Info => (Glyph::Info, color::text_muted(), color::border_strong()),
    };
    if on_selection {
        let fg = color::on_selection_or(c);
        if fg != c {
            return (g, fg, fg);
        }
    }
    (g, c, edge)
}

/// A neutral tag with an icon ("Sensitive" with the lock).
pub fn tag_icon<'a, M: 'a>(ic: Icon, word: impl IntoFragment<'a>) -> Element<'a, M> {
    tag_with(
        icons::icon(ic, 12.0, color::text_muted()),
        word,
        color::text_muted(),
        color::border_strong(),
    )
}

fn tag_with<'a, M: 'a>(
    mark: Element<'a, M>,
    word: impl IntoFragment<'a>,
    fg: Color,
    edge: Color,
) -> Element<'a, M> {
    container(
        row![
            mark,
            text(word)
                .size(size::CAPTION)
                .font(ui_bold())
                .wrapping(Wrapping::None)
                .color(fg)
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .height(layout::TAG)
    .padding(Padding::from([0.0, 7.0]))
    .align_y(Vertical::Center)
    .style(move |_: &iced::Theme| style::boxed(None, Some(edge), radius::XS))
    .into()
}

/// The one connection-status element per surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection<'a> {
    /// Connected to `server`.
    Connected {
        /// The server's name.
        server: &'a str,
    },
    /// Reconnecting while unlocked: vault readable, edits paused.
    Reconnecting,
    /// Server unreachable; `hint` says what to check.
    Unreachable {
        /// What to check ("is Tailscale on?").
        hint: &'a str,
    },
    /// Locked.
    Locked,
    /// The master password is due; `detail` says why.
    PasswordDue {
        /// "14 days since last".
        detail: &'a str,
    },
}

/// The connection status: shape + word (+ detail), 13 px.
pub fn connection_status<'a, M: 'a>(state: Connection<'a>) -> Element<'a, M> {
    let word = |s: &'static str, c: Color| text(s).size(size::SMALL).font(ui_medium()).color(c);
    let detail = |s: String| small(s).color(color::text_muted());
    let r: iced::widget::Row<'a, M> = match state {
        Connection::Connected { server } => row![
            icons::glyph(Glyph::Dot, 10.0, color::safe()),
            word("Connected", color::text()),
            mono_caption(server)
        ],
        Connection::Reconnecting => row![
            icons::glyph(Glyph::DotRing, 10.0, color::attention()),
            word("Reconnecting", color::attention()),
            detail("· vault readable, edits paused".into())
        ],
        Connection::Unreachable { hint } => row![
            icons::glyph(Glyph::DotSquare, 10.0, color::danger()),
            word("Server unreachable", color::danger()),
            detail(format!("· {hint}"))
        ],
        Connection::Locked => row![
            icons::icon(Icon::Lock, 10.0, color::text_muted()),
            word("Locked", color::text_muted())
        ],
        Connection::PasswordDue { detail: d } => row![
            icons::glyph(Glyph::Triangle, 10.0, color::attention()),
            word("Master password due", color::attention()),
            detail(format!("· {d}"))
        ],
    };
    r.spacing(space::S).align_y(Alignment::Center).into()
}

/// `482913` → `482 913` (6 or 8 digits split in half; other lengths unchanged).
pub fn group_code(code: &str) -> String {
    let n = code.chars().count();
    if (n == 6 || n == 8) && code.chars().all(|c| c.is_ascii_digit()) {
        let (a, b) = code.split_at(n / 2);
        format!("{a} {b}")
    } else {
        code.to_owned()
    }
}

/// Seconds at or under which a countdown turns to the attention colour.
pub const COUNTDOWN_ATTENTION_SECS: u32 = 5;

/// A one-time code: the code in Fira Code 20/500, the countdown ring and the seconds left
/// (attention colour at 5 s and under).
pub fn totp<'a, M: 'a>(code: &str, seconds_left: u32, period: u32) -> Element<'a, M> {
    let low = seconds_left <= COUNTDOWN_ATTENTION_SECS;
    let fg = if low {
        color::attention()
    } else {
        color::text()
    };
    let frac = seconds_left as f32 / period.max(1) as f32;
    row![
        text(group_code(code))
            .size(size::SECRET)
            .font(mono_medium())
            .shaping(MONO_SHAPING)
            .color(fg),
        icons::ring(frac, 18.0, 2.5, fg, color::border()),
        mono_caption(format!("{seconds_left} s")).color(if low {
            color::attention()
        } else {
            color::text_muted()
        }),
    ]
    .spacing(space::M)
    .align_y(Alignment::Center)
    .into()
}

/// The clipboard countdown chip: "clears in N s" with a shrinking ring.
pub fn clipboard_chip<'a, M: 'a>(seconds_left: u32, total: u32) -> Element<'a, M> {
    container(
        row![
            icons::ring(
                seconds_left as f32 / total.max(1) as f32,
                12.0,
                3.0,
                color::text_muted(),
                color::border()
            ),
            mono_caption(format!("clears in {seconds_left} s"))
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .height(24)
    .padding(Padding::from([0.0, 8.0]))
    .align_y(Vertical::Center)
    .style(|_: &iced::Theme| style::boxed(None, Some(color::border()), radius::XS))
    .into()
}

/// A toast (e1, 40 px): optional tone glyph, message, optional trailing element.
pub fn toast<'a, M: 'a>(
    tone: Option<Tone>,
    message: impl IntoFragment<'a>,
    trailing: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let mut r = row![].spacing(10).align_y(Alignment::Center);
    if let Some(t) = tone {
        r = r.push(icons::glyph(t.glyph(), 14.0, t.color()));
    }
    r = r.push(small(message).width(Length::Fill));
    let right = if trailing.is_some() { 6.0 } else { 12.0 };
    if let Some(t) = trailing {
        r = r.push(t);
    }
    container(centered(r))
        .height(layout::TOAST)
        .padding(Padding {
            top: 0.0,
            right,
            bottom: 0.0,
            left: 12.0,
        })
        .style(style::toast)
        .into()
}

/// The clipboard toast: message, the countdown chip and "Clear now".
pub fn clipboard_toast<'a, M: Clone + 'a>(
    message: impl IntoFragment<'a>,
    seconds_left: u32,
    total: u32,
    on_clear: Option<M>,
) -> Element<'a, M> {
    let trailing = row![
        clipboard_chip(seconds_left, total),
        link("Clear now", on_clear)
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    toast(None, message, Some(trailing.into()))
}

/// A banner, full width of its pane: tinted fill, 1 px border, glyph, bold lead (in the tone's
/// colour; skipped if empty), body, optional action on the right.
pub fn banner<'a, M: 'a>(
    tone: Tone,
    lead: impl IntoFragment<'a>,
    body_text: impl IntoFragment<'a>,
    action: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let lead = lead.into_fragment();
    let mut spans: Vec<iced::widget::text::Span<'a>> = Vec::new();
    if !lead.is_empty() {
        spans.push(span(lead).font(ui_bold()).color(tone.color()));
        spans.push(span(" "));
    }
    spans.push(span(body_text).color(color::text()));
    let mut r = row![
        icons::glyph(tone.glyph(), 16.0, tone.color()),
        container(rich_text(spans).size(size::SMALL).font(ui())).width(Length::Fill)
    ]
    .spacing(space::M)
    .align_y(Alignment::Center);
    if let Some(a) = action {
        r = r.push(a);
    }
    container(r)
        .padding(Padding::from([10.0, 12.0]))
        .width(Length::Fill)
        .style(style::banner(tone))
        .into()
}

/// The step indicator: 28 × 4 bars (done = text colour, current = accent, rest = border),
/// "2 / 5" in mono and the step's name.
pub fn steps<'a, M: 'a>(
    current: usize,
    total: usize,
    name: impl IntoFragment<'a>,
) -> Element<'a, M> {
    let bars = (1..=total).map(|i| {
        let c = if i < current {
            color::text()
        } else if i == current {
            color::accent()
        } else {
            color::border()
        };
        // The current step's accent bar is cut paper in Kreatura.
        crate::kreatura::cut_solid(
            container(Space::new())
                .width(28)
                .height(4)
                .style(style::cut_fill(c, 0.0)),
            c,
            0.0,
        )
    });
    row![
        row(bars).spacing(space::XS),
        mono_caption(format!("{current} / {total}")),
        text(name)
            .size(size::BODY)
            .font(ui_medium())
            .color(color::text()),
    ]
    .spacing(space::L)
    .align_y(Alignment::Center)
    .into()
}

/// The state of one step in a prompt's step list (e.g. "Key PIN · done").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    /// Finished (safe circle, muted).
    Done,
    /// Waiting for the user now (accent ring, bold, touch-panel fill).
    Waiting,
    /// Not reached yet.
    Pending,
}

/// One 36 px row of a prompt's step list: glyph, label, state word.
pub fn step_row<'a, M: 'a>(state: StepState, label: impl IntoFragment<'a>) -> Element<'a, M> {
    let (g, word, word_c, fill) = match state {
        StepState::Done => (
            icons::glyph(Glyph::Safe, 14.0, color::safe()),
            "done",
            color::text_muted(),
            None,
        ),
        StepState::Waiting => (
            icons::glyph(Glyph::Waiting, 14.0, color::accent()),
            "waiting",
            color::accent_hover(),
            Some(color::touch_panel()),
        ),
        StepState::Pending => (
            icons::glyph(Glyph::DotRing, 14.0, color::text_disabled()),
            "next",
            color::text_muted(),
            None,
        ),
    };
    let label = small(label)
        .width(Length::Fill)
        .font(if state == StepState::Waiting {
            ui_bold()
        } else {
            ui()
        })
        .color(if state == StepState::Waiting {
            color::text()
        } else {
            color::text_muted()
        });
    container(centered(
        row![g, label, mono_caption(word).color(word_c)]
            .spacing(10)
            .align_y(Alignment::Center),
    ))
    .height(36)
    .width(Length::Fill)
    .padding(Padding::from([0.0, 12.0]))
    .style(move |_: &iced::Theme| style::boxed(fill, None, 0.0))
    .into()
}

/// A list of [`step_row`]s in a bordered box with hairlines between rows.
pub fn step_list<'a, M: 'a>(rows: Vec<Element<'a, M>>) -> Element<'a, M> {
    let mut c = column![];
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        c = c.push(r);
        if i + 1 < n {
            c = c.push(divider());
        }
    }
    container(c)
        .width(Length::Fill)
        .style(|_: &iced::Theme| style::boxed(None, Some(color::border()), radius::S))
        .into()
}

/// One entry of a [`menu`].
#[derive(Debug, Clone)]
pub enum MenuEntry<'a, M> {
    /// A 30 px item.
    Item {
        /// Label.
        label: Cow<'a, str>,
        /// Shortcut shown right-aligned.
        shortcut: Option<&'a str>,
        /// Action (`None` = disabled).
        on_press: Option<M>,
        /// Destructive: danger colour; put it last and end the label in "…".
        destructive: bool,
        /// Keyboard-selected.
        selected: bool,
    },
    /// A hairline between groups.
    Separator,
}

impl<'a, M> MenuEntry<'a, M> {
    /// An ordinary item.
    pub fn item(
        label: impl Into<Cow<'a, str>>,
        shortcut: Option<&'a str>,
        on_press: Option<M>,
    ) -> Self {
        Self::Item {
            label: label.into(),
            shortcut,
            on_press,
            destructive: false,
            selected: false,
        }
    }

    /// A destructive item.
    pub fn destructive(
        label: impl Into<Cow<'a, str>>,
        shortcut: Option<&'a str>,
        on_press: Option<M>,
    ) -> Self {
        Self::Item {
            label: label.into(),
            shortcut,
            on_press,
            destructive: true,
            selected: false,
        }
    }

    /// Marks the item keyboard-selected.
    #[must_use]
    pub fn selected(mut self, yes: bool) -> Self {
        if let Self::Item { selected, .. } = &mut self {
            *selected = yes;
        }
        self
    }
}

/// A menu (e1, 4 px inset, 30 px items, shortcuts right-aligned) `width` px wide.
pub fn menu<'a, M: Clone + 'a>(width: f32, entries: Vec<MenuEntry<'a, M>>) -> Element<'a, M> {
    let mut c = column![];
    for e in entries {
        match e {
            MenuEntry::Separator => {
                c = c.push(container(divider()).padding(Padding::from([4.0, 0.0])));
            }
            MenuEntry::Item {
                label,
                shortcut,
                on_press,
                destructive,
                selected,
            } => {
                let mut r = row![
                    text(label)
                        .size(size::SMALL)
                        .wrapping(Wrapping::None)
                        .width(Length::Fill)
                ]
                .spacing(10)
                .align_y(Alignment::Center);
                if let Some(k) = shortcut {
                    r = r.push(
                        text(k)
                            .size(size::KBD)
                            .font(fonts::mono())
                            .shaping(MONO_SHAPING)
                            .color(if selected {
                                color::selection_icon()
                            } else {
                                color::text_muted()
                            }),
                    );
                }
                c = c.push(
                    button_w(centered(r))
                        .width(Length::Fill)
                        .height(layout::MENU_ITEM)
                        .padding(Padding::from([0.0, 8.0]))
                        .style(style::menu_item(selected, destructive))
                        .on_press_maybe(on_press),
                );
            }
        }
    }
    container(c)
        .width(width)
        .padding(4)
        .style(style::menu)
        .into()
}

// --- blocks --------------------------------------------------------------------------------------

/// A card: surface fill, hairline, 6 px radius, 16 px padding, full width.
pub fn card<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> Element<'a, M> {
    container(content)
        .padding(space::L)
        .width(Length::Fill)
        .style(style::card)
        .into()
}

/// A key–value line: the label column (muted, `label_width` px) and the value.
pub fn kv<'a, M: 'a>(
    label: impl IntoFragment<'a>,
    value: impl Into<Element<'a, M>>,
    label_width: f32,
) -> Element<'a, M> {
    row![
        container(small(label).color(color::text_muted())).width(label_width),
        container(value).width(Length::Fill)
    ]
    .spacing(space::S)
    .align_y(Alignment::Center)
    .into()
}

/// A key–value grid (prompts use a 72 px label column, pages 140).
pub fn kv_grid<'a, M: 'a>(
    label_width: f32,
    rows: Vec<(&'a str, Element<'a, M>)>,
) -> Element<'a, M> {
    column(rows.into_iter().map(|(k, v)| kv(k, v, label_width)))
        .spacing(6)
        .into()
}

// --- dialogs and prompts -------------------------------------------------------------------------

/// The queue footer of a prompt: left = time-out, right = what else waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Footer {
    /// "Times out in 93 s" / "No time-out".
    pub left: String,
    /// "1 more waiting" / "nothing else waiting".
    pub right: String,
}

/// The footer for a prompt that times out in `timeout_secs` (`None` = never) with `waiting` more
/// prompts queued behind it.
pub fn queue_footer(timeout_secs: Option<u64>, waiting: usize) -> Footer {
    Footer {
        left: match timeout_secs {
            Some(s) => format!("Times out in {s} s"),
            None => "No time-out".into(),
        },
        right: match waiting {
            0 => "nothing else waiting".into(),
            n => format!("{n} more waiting"),
        },
    }
}

/// A dialog's header: optional mono context line ("sign-in · YubiKey 5C NFC") over the 16/700
/// title (muted when `working`).
pub fn dialog_header<'a, M: 'a>(
    context: impl IntoFragment<'a>,
    heading: impl IntoFragment<'a>,
    working: bool,
) -> Element<'a, M> {
    let context = context.into_fragment();
    let mut c = column![].spacing(space::XS);
    if !context.is_empty() {
        c = c.push(mono_caption(context));
    }
    c = c.push(
        text(heading)
            .size(size::SUBTITLE)
            .line_height(Pixels(line::SUBTITLE))
            .font(ui_bold())
            .color(if working {
                color::text_muted()
            } else {
                color::text()
            }),
    );
    c.into()
}

/// A 440 px dialog: header, body (16 px gaps, 20 px padding) and the queue footer if given.
/// Raised fill, border_strong, e2. Put it in a [`modal`].
pub fn dialog<'a, M: 'a>(
    context: impl IntoFragment<'a>,
    heading: impl IntoFragment<'a>,
    content: impl Into<Element<'a, M>>,
    footer: Option<Footer>,
) -> Element<'a, M> {
    dialog_shell(
        dialog_header(context, heading, false),
        content.into(),
        footer,
        false,
    )
}

/// The "answered, working" dialog: darker fill, hairline edge, muted title, no controls, no
/// footer. Replaced by the next prompt as soon as the service finishes.
pub fn dialog_working<'a, M: 'a>(
    context: impl IntoFragment<'a>,
    heading: impl IntoFragment<'a>,
    content: impl Into<Element<'a, M>>,
) -> Element<'a, M> {
    dialog_shell(
        dialog_header(context, heading, true),
        content.into(),
        None,
        true,
    )
}

/// A dialog from a ready-made header (for titles that mix fonts).
pub fn dialog_shell<'a, M: 'a>(
    header: Element<'a, M>,
    content: Element<'a, M>,
    footer: Option<Footer>,
    working: bool,
) -> Element<'a, M> {
    let mut c = column![container(column![header, content].spacing(space::L)).padding(20)];
    if let Some(f) = footer {
        c = c.push(divider());
        c = c.push(
            container(row![
                mono_caption(f.left),
                Space::new().width(Length::Fill),
                mono_caption(f.right)
            ])
            .padding(Padding::from([8.0, 20.0]))
            .width(Length::Fill)
            .style(style::dialog_footer),
        );
    }
    container(c)
        .width(layout::DIALOG)
        .padding(1)
        .style(if working {
            style::dialog_working
        } else {
            style::dialog
        })
        .into()
}

/// A dialog's action row: `left` (a note or a secondary action) and the buttons on the right.
pub fn dialog_actions<'a, M: 'a>(
    left: Option<Element<'a, M>>,
    right: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    let mut r = row![].spacing(space::S).align_y(Alignment::Center);
    r = r.push(container(left.unwrap_or_else(|| Space::new().into())).width(Length::Fill));
    for b in right {
        r = r.push(b);
    }
    r.into()
}

/// `base` with `dialog` centred on a scrim on top. The scrim swallows clicks.
pub fn modal<'a, M: 'a>(base: Element<'a, M>, dialog: Element<'a, M>) -> Element<'a, M> {
    stack![base, opaque(center(dialog).style(style::scrim))].into()
}

/// The touch ring: a `px` circle (64 or 40) with a 2 px border, accent while waiting (the key
/// inside, its contact in accent), border colour once the touch is received (a safe check).
pub fn touch_ring<'a, M: 'a>(px: f32, waiting: bool) -> Element<'a, M> {
    let inner: Element<'a, M> = if waiting {
        icons::touch_key(px / 2.0, color::text(), color::accent())
    } else {
        icons::icon(Icon::Check, (px * 0.44).round(), color::safe())
    };
    container(inner)
        .width(px)
        .height(px)
        .center_x(px)
        .center_y(px)
        .style(style::ring(
            if waiting {
                color::accent()
            } else {
                color::border()
            },
            px,
        ))
        .into()
}

/// "Waiting for touch": accent dot + accent-hover word.
pub fn waiting_status<'a, M: 'a>(label: impl IntoFragment<'a>) -> Element<'a, M> {
    row![
        icons::glyph(Glyph::Dot, 8.0, color::accent()),
        text(label)
            .size(size::SMALL)
            .font(ui_medium())
            .color(color::accent_hover())
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .into()
}

/// "Checking with the server…": a muted spinner and line (the working dialog's body).
pub fn working_status<'a, M: 'a>(label: impl IntoFragment<'a>, turn: f32) -> Element<'a, M> {
    row![
        icons::spinner(14.0, color::text_muted(), turn),
        small(label).color(color::text_muted())
    ]
    .spacing(space::S)
    .align_y(Alignment::Center)
    .into()
}

/// The touch panel inside an approval prompt: accent border, violet fill, the key, the bold line
/// ("Touch your key to approve"), an optional muted status, and Deny (Esc). A click can only deny.
pub fn touch_panel<'a, M: Clone + 'a>(
    heading: impl IntoFragment<'a>,
    status: Option<&'a str>,
    on_deny: Option<M>,
) -> Element<'a, M> {
    let mut lines = column![
        text(heading)
            .size(size::SMALL)
            .font(ui_bold())
            .color(color::text())
    ]
    .spacing(2)
    .width(Length::Fill);
    if let Some(s) = status {
        lines = lines.push(caption(s));
    }
    container(
        row![
            icons::touch_key(22.0, color::text(), color::accent()),
            lines,
            button(
                "Deny",
                ButtonKind::Secondary,
                ButtonSize::Compact,
                Some("Esc"),
                on_deny
            )
        ]
        .spacing(space::M)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([10.0, 12.0]))
    .width(Length::Fill)
    .style(style::touch_panel)
    .into()
}

/// A text with characters past `max_chars` replaced by "…" (iced has no text-overflow; use for
/// labels whose container can't clip).
pub fn ellipsize(s: &str, max_chars: usize) -> Cow<'_, str> {
    if s.chars().count() <= max_chars {
        Cow::Borrowed(s)
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        Cow::Owned(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_runs_split_by_class() {
        let r = secret_runs("fake-Tr0ut|l1me#5ail.B8");
        let classes: Vec<_> = r.iter().map(|(k, _)| *k).collect();
        assert_eq!(r[0], (SecretClass::Letter, "fake".into()));
        assert_eq!(r[1], (SecretClass::Symbol, "-".into()));
        assert_eq!(r[3], (SecretClass::Digit, "0".into()));
        assert!(classes.windows(2).all(|w| w[0] != w[1]));
        let joined: String = r.into_iter().map(|(_, s)| s).collect();
        assert_eq!(joined, "fake-Tr0ut|l1me#5ail.B8");
        // Polish letters are letters, spaces too.
        assert_eq!(secret_runs("żółw ą").len(), 1);
    }

    #[test]
    fn avatars_are_deterministic() {
        assert_eq!(avatar_index("Forge"), avatar_index("forge"));
        assert_eq!(avatar_index("  Forge "), avatar_index("Forge"));
        assert!(avatar_index("Example Bank") < 6);
        assert_eq!(avatar_letter("Żółwiowa spółdzielnia"), "Ż");
        assert_eq!(avatar_letter("@home"), "H");
        assert_eq!(avatar_letter("—"), "?");
        let spread: std::collections::HashSet<_> = [
            "Allegro",
            "Example Bank",
            "Forge",
            "Deploy key",
            "Mail",
            "Bank",
            "Git",
            "Router",
        ]
        .iter()
        .map(|t| avatar_index(t))
        .collect();
        assert!(spread.len() >= 3, "hues spread over titles");
    }

    #[test]
    fn footer_words() {
        assert_eq!(
            queue_footer(Some(93), 1),
            Footer {
                left: "Times out in 93 s".into(),
                right: "1 more waiting".into()
            }
        );
        assert_eq!(queue_footer(None, 0).right, "nothing else waiting");
        assert_eq!(queue_footer(None, 0).left, "No time-out");
    }

    #[test]
    fn codes_group_in_halves() {
        assert_eq!(group_code("482913"), "482 913");
        assert_eq!(group_code("12345678"), "1234 5678");
        assert_eq!(group_code("12345"), "12345");
    }

    #[test]
    fn ellipsis_counts_chars() {
        assert_eq!(ellipsize("Łódź", 4), "Łódź");
        assert_eq!(ellipsize("Żółwiowa", 5), "Żółw…");
    }
}
