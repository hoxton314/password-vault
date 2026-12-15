//! The generator panel: random password or diceware passphrase from the daemon (core
//! `generator`), its options, an entropy estimate, copy, and "use" inside the editor.

use iced::widget::{Space, column, container, row, slider};
use iced::{Alignment, Element, Length, Padding};
use pvault_core::generator::{
    DEFAULT_LENGTH, DEFAULT_SYMBOLS, MAX_PASSPHRASE_WORDS, MIN_LENGTH, MP_DICEWARE_WORDS,
    diceware_bits,
};
use pvault_native::ipc::{GeneratorOptions, Reply, Request, SecretField};

use super::clear_seconds;
use crate::ipc::{Effect, Outcome};
use crate::secret_input::SecretInput;
use crate::widgets::Toast;
use pvault_ui::ButtonKind as UiKind;
use pvault_ui::blocks::{icon_tile, pane_header, section};
use pvault_ui::widget as ui;
use pvault_ui::widget::ButtonSize;
use pvault_ui::{Icon, icons};
use pvault_ui::{Tone, color, size, space};

/// Longest password the slider offers (the core allows up to 128).
pub const MAX_UI_LENGTH: u32 = 64;
/// Fewest passphrase words the slider offers (5 words ≈ 64.6 bits, the generator floor).
pub const MIN_WORDS: u32 = 5;

/// State.
pub struct State {
    /// Passphrase instead of a password.
    pub passphrase: bool,
    /// Password length.
    pub length: u32,
    /// Passphrase words.
    pub words: u32,
    /// Digits in passwords.
    pub digits: bool,
    /// Symbols in passwords.
    pub symbols: bool,
    /// The last value.
    pub value: Option<SecretInput>,
    /// Waiting for the daemon.
    pub busy: bool,
    /// Last error.
    pub error: Option<String>,
    /// Clipboard clear time for [`State::value`] (the daemon's, from its reply).
    clear_after_seconds: u32,
    generation: u64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            passphrase: false,
            length: DEFAULT_LENGTH as u32,
            words: MP_DICEWARE_WORDS as u32,
            digits: true,
            symbols: true,
            value: None,
            busy: false,
            error: None,
            clear_after_seconds: 0,
            generation: 0,
        }
    }
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Passphrase on/off.
    Passphrase(bool),
    /// Length.
    Length(u32),
    /// Words.
    Words(u32),
    /// Digits.
    Digits(bool),
    /// Symbols.
    Symbols(bool),
    /// New value.
    Generate,
    /// The daemon's value (generation).
    Generated(u64, Outcome),
    /// Copy the value.
    Copy,
    /// Use the value (the editor handles this).
    Use,
    /// Close (the parent handles this).
    Close,
}

impl State {
    /// The request for the current options.
    pub fn options(&self) -> GeneratorOptions {
        if self.passphrase {
            GeneratorOptions {
                passphrase: true,
                length: Some(self.words),
                digits: None,
                symbols: None,
            }
        } else {
            GeneratorOptions {
                passphrase: false,
                length: Some(self.length),
                digits: Some(self.digits),
                symbols: Some(self.symbols),
            }
        }
    }

    /// Estimated entropy of a value from these options, in bits.
    pub fn bits(&self) -> f64 {
        if self.passphrase {
            diceware_bits(self.words as usize)
        } else {
            let pool = 52
                + if self.digits { 10 } else { 0 }
                + if self.symbols {
                    DEFAULT_SYMBOLS.len()
                } else {
                    0
                };
            f64::from(self.length) * (pool as f64).log2()
        }
    }
}

/// The verdict for `bits`.
pub fn verdict(bits: f64) -> (Tone, &'static str) {
    if bits >= 100.0 {
        (Tone::Safe, "Very strong")
    } else if bits >= 80.0 {
        (Tone::Safe, "Strong")
    } else if bits >= 64.0 {
        (Tone::Attention, "Acceptable for a site password")
    } else {
        (Tone::Danger, "Too weak")
    }
}

/// Asks the daemon for a value.
pub fn generate(s: &mut State) -> Effect<Msg> {
    s.busy = true;
    s.generation += 1;
    let g = s.generation;
    Effect::call(
        Request::Generate {
            options: s.options(),
        },
        move |o| Msg::Generated(g, o),
    )
}

/// Update.
pub fn update(s: &mut State, msg: Msg) -> Effect<Msg> {
    match msg {
        Msg::Passphrase(v) => s.passphrase = v,
        Msg::Length(v) => s.length = v.clamp(MIN_LENGTH as u32, MAX_UI_LENGTH),
        Msg::Words(v) => s.words = v.clamp(MIN_WORDS, MAX_PASSPHRASE_WORDS as u32),
        Msg::Digits(v) => s.digits = v,
        Msg::Symbols(v) => s.symbols = v,
        Msg::Generate => {}
        Msg::Generated(g, o) => {
            if g != s.generation {
                return Effect::None;
            }
            s.busy = false;
            match o.as_deref() {
                Ok(Reply::Generated {
                    value,
                    clear_after_seconds,
                }) => {
                    s.value = value.expose_str().map(|v| SecretInput::new(v.to_owned()));
                    s.clear_after_seconds = clear_seconds(*clear_after_seconds);
                    s.error = None;
                }
                Ok(_) => {}
                Err(e) => s.error = Some(e.text()),
            }
            return Effect::None;
        }
        Msg::Copy => {
            return match &s.value {
                Some(v) => Effect::Copy {
                    value: SecretField::from_str_copy(v.expose()),
                    clear_after_seconds: clear_seconds(s.clear_after_seconds),
                }
                .and(Effect::Notify(Toast::safe(format!(
                    "Copied. Clears in {} s.",
                    clear_seconds(s.clear_after_seconds)
                )))),
                None => Effect::None,
            };
        }
        Msg::Use | Msg::Close => return Effect::None,
    }
    // Every option change (and Generate) makes a new value.
    generate(s)
}

/// The meter under the value: a 6 px bar on a 128-bit scale in the verdict's colour, the bit count
/// and the verdict with its glyph. (The master-password meter's 80-bit "needed" marker doesn't
/// apply here: a site password from the generator only has to beat guessing online.)
fn bits_meter<'a>(bits: f64) -> Element<'a, Msg> {
    let (tone, word) = verdict(bits);
    let filled = ((bits / 128.0).clamp(0.0, 1.0) * 1000.0).round() as u16;
    let mut bar = row![].height(pvault_ui::layout::METER);
    if filled > 0 {
        bar = bar.push(
            container(Space::new())
                .width(Length::FillPortion(filled))
                .height(Length::Fill)
                .style(pvault_ui::style::fill(tone.color(), 1.0)),
        );
    }
    if filled < 1000 {
        bar = bar.push(
            container(Space::new())
                .width(Length::FillPortion(1000 - filled))
                .height(Length::Fill)
                .style(pvault_ui::style::fill(color::border(), 1.0)),
        );
    }
    column![
        bar,
        row![
            icons::glyph(tone.glyph(), 14.0, tone.color()),
            ui::mono_caption(format!("≈ {bits:.0} bits")).color(tone.color()),
            ui::small(word),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center),
    ]
    .spacing(space::S)
    .into()
}

/// A stepper: − value +, the value in mono.
fn stepper<'a>(value: u32, min: u32, max: u32, on: fn(u32) -> Msg) -> Element<'a, Msg> {
    row![
        ui::button(
            "−",
            UiKind::Secondary,
            ButtonSize::Small,
            None,
            (value > min).then(|| on(value - 1))
        ),
        container(ui::mono(value.to_string()))
            .width(36)
            .center_x(36),
        ui::button(
            "+",
            UiKind::Secondary,
            ButtonSize::Small,
            None,
            (value < max).then(|| on(value + 1))
        ),
    ]
    .spacing(space::XS)
    .align_y(Alignment::Center)
    .into()
}

/// One option row: the label on the left, the control on the right, 34 px.
fn option_row<'a>(label: &'a str, control: Element<'a, Msg>) -> Element<'a, Msg> {
    row![container(ui::body(label)).width(Length::Fill), control]
        .height(pvault_ui::layout::ROW)
        .align_y(Alignment::Center)
        .into()
}

/// The generated value, large in a sunken box (it is fresh and shown on purpose), or the waiting
/// state.
fn value_box(s: &State) -> Element<'_, Msg> {
    let inner: Element<'_, Msg> = match &s.value {
        Some(v) => ui::secret_text(v.expose(), size::SECRET),
        None if s.busy => ui::muted("Generating…").into(),
        None => ui::muted("No value yet. Press Regenerate.").into(),
    };
    container(inner)
        .padding(Padding::from([14.0, 16.0]))
        .width(Length::Fill)
        .clip(true)
        .style(pvault_ui::style::sunken)
        .into()
}

/// The generator's body: mode, value, meter, options, error.
fn body(s: &State) -> Element<'_, Msg> {
    let bits = s.bits();
    let mode = ui::segmented([
        ("Random", !s.passphrase, Some(Msg::Passphrase(false))),
        ("Passphrase", s.passphrase, Some(Msg::Passphrase(true))),
    ]);
    let mut opts = column![].spacing(0);
    if s.passphrase {
        opts = opts.push(option_row(
            "Words",
            row![
                slider(
                    MIN_WORDS..=MAX_PASSPHRASE_WORDS as u32 / 2,
                    s.words,
                    Msg::Words
                )
                .width(160),
                stepper(
                    s.words,
                    MIN_WORDS,
                    MAX_PASSPHRASE_WORDS as u32 / 2,
                    Msg::Words
                ),
            ]
            .spacing(space::M)
            .align_y(Alignment::Center)
            .into(),
        ));
        opts = opts.push(ui::caption(
            "Words from the EFF long list, separated by spaces.",
        ));
    } else {
        opts = opts.push(option_row(
            "Length",
            row![
                slider(MIN_LENGTH as u32..=MAX_UI_LENGTH, s.length, Msg::Length).width(160),
                stepper(s.length, MIN_LENGTH as u32, MAX_UI_LENGTH, Msg::Length),
            ]
            .spacing(space::M)
            .align_y(Alignment::Center)
            .into(),
        ));
        opts = opts.push(option_row(
            "Digits (0–9)",
            ui::toggle("", s.digits, Some(Msg::Digits(!s.digits))).into(),
        ));
        opts = opts.push(option_row(
            "Symbols",
            ui::toggle("", s.symbols, Some(Msg::Symbols(!s.symbols))).into(),
        ));
    }
    let mut c = column![mode, value_box(s), bits_meter(bits), ui::card(opts)].spacing(space::M);
    if let Some(e) = &s.error {
        c = c.push(ui::banner(Tone::Danger, "", e.as_str(), None));
    }
    c.into()
}

/// View; `can_use` = opened from the editor's password field: a compact panel with "Use this
/// password" as its primary action. Otherwise the full pane with its header.
pub fn view(s: &State, can_use: bool) -> Element<'_, Msg> {
    let has = s.value.is_some();
    let regen = |hint: Option<&'static str>| {
        ui::button(
            "Regenerate",
            UiKind::Secondary,
            ButtonSize::Regular,
            hint,
            (!s.busy).then_some(Msg::Generate),
        )
    };
    if can_use {
        // Inside the editor: Ctrl+G isn't routed to this panel, so no key hint on Regenerate.
        let actions = row![
            ui::button(
                "Use this password",
                UiKind::Primary,
                ButtonSize::Regular,
                None,
                has.then_some(Msg::Use)
            ),
            ui::button(
                "Copy",
                UiKind::Secondary,
                ButtonSize::Regular,
                None,
                has.then_some(Msg::Copy)
            ),
            regen(None),
            Space::new().width(Length::Fill),
            ui::button(
                "Close",
                UiKind::Ghost,
                ButtonSize::Regular,
                None,
                Some(Msg::Close)
            ),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center);
        return container(column![section("Generator", None, body(s)), actions].spacing(space::L))
            .padding(space::L)
            .width(Length::Fill)
            .style(pvault_ui::style::raised)
            .into();
    }
    let meta = if s.passphrase {
        format!("Passphrase · {} words", s.words)
    } else {
        format!("Random password · {} characters", s.length)
    };
    let header = pane_header(
        icon_tile(Icon::Generate, None, 40.0),
        "Password generator",
        meta,
        vec![
            regen(Some("Ctrl+G")).into(),
            ui::button(
                "Copy",
                UiKind::Primary,
                ButtonSize::Regular,
                Some("Ctrl+C"),
                has.then_some(Msg::Copy),
            )
            .into(),
            ui::button(
                "Close",
                UiKind::Ghost,
                ButtonSize::Regular,
                Some("Esc"),
                Some(Msg::Close),
            )
            .into(),
        ],
    );
    pvault_ui::blocks::pane_column(header, vec![body(s)]).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;

    #[test]
    fn options_regenerate_and_stale_answers_are_dropped() {
        let mut s = State::default();
        let first = update(&mut s, Msg::Generate);
        let second = update(&mut s, Msg::Passphrase(true));
        match second.request_list()[..] {
            [Request::Generate { options }] => {
                assert!(options.passphrase);
                assert_eq!(options.length, Some(MP_DICEWARE_WORDS as u32));
            }
            _ => panic!(),
        }
        let stale = first
            .answer(ok(Reply::Generated {
                value: SecretField::from_str_copy("old-synthetic"),
                clear_after_seconds: 0,
            }))
            .unwrap();
        update(&mut s, stale);
        assert!(s.value.is_none());
        let m = second
            .answer(ok(Reply::Generated {
                value: SecretField::from_str_copy("new synthetic words"),
                clear_after_seconds: 20,
            }))
            .unwrap();
        update(&mut s, m);
        assert_eq!(s.value.as_ref().unwrap().expose(), "new synthetic words");
        let copy = format!("{:?}", update(&mut s, Msg::Copy));
        assert!(
            copy.contains("Copy(..)") && copy.contains("Clears in 20 s"),
            "{copy}"
        );
    }

    #[test]
    fn strength_estimate() {
        let mut s = State::default();
        // 24 characters from 76: ~150 bits.
        assert!(s.bits() > 140.0);
        update(&mut s, Msg::Length(3));
        assert_eq!(s.length, MIN_LENGTH as u32, "clamped to the floor");
        s.passphrase = true;
        s.words = 5;
        assert!((s.bits() - 64.6).abs() < 0.2);
        assert_eq!(verdict(s.bits()).0, Tone::Attention);
        assert_eq!(verdict(90.0).0, Tone::Safe);
    }

    #[test]
    fn both_layouts_render() {
        let mut s = State::default();
        let _ = view(&s, false);
        let _ = view(&s, true);
        s.value = Some(SecretInput::new("synthetic-Pa55word!".into()));
        s.error = Some("failed".into());
        let _ = view(&s, false);
        let _ = view(&s, true);
        let _ = bits_meter(40.0);
        let _ = bits_meter(200.0);
    }
}
