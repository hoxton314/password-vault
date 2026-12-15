//! Design v3, board 10 (`L-Setup`, `L-Setup-Compact`): the account and setup screens of the
//! desktop window (welcome, sign-up, enrol, recovery, the integrity screens).
//!
//! The anatomy, as drawn: a 52 px top bar (the key mark, the wordmark, the step indicator, the
//! server host on the right), then one centred column (520 px; 820 px for the kit and the
//! integrity screens; 760 px of those at the compact size), headed by a mono eyebrow, the title
//! (26/700, 22 compact) and a 15 px lead, then the content, then one action row: Back (ghost, Esc)
//! on the left, the primary action (Enter) on the right.
//!
//! The compact board (1024 × 640) only tightens the page: 20/24 px padding instead of 40, the
//! smaller title and kit groups. [`page`] picks it from the space it gets ([`is_compact`]).

use crate::TextExt;
use crate::rich_text;
use crate::text;
use iced::widget::text::{Shaping, Wrapping};
use iced::widget::{Space, column, container, responsive, row, scrollable, span};
use iced::{Alignment, Element, Length, Padding, Size, Theme};

use crate::fonts::{mono, mono_medium, ui, ui_bold, ui_medium};
use crate::style::{self, ButtonKind};
use crate::widget::{self as ui, ButtonSize};
use crate::{Glyph, Tone, color, icons, radius, size, space};

/// The column of the forms (`col` 520 px).
pub const COLUMN: f32 = 520.0;
/// The wide column (kit, integrity, the recovery warning): 820 px.
pub const COLUMN_WIDE: f32 = 820.0;
/// The wide column at the compact size: 760 px.
pub const COLUMN_WIDE_COMPACT: f32 = 760.0;
/// The title, regular size.
pub const TITLE_PX: f32 = 26.0;
/// The title, compact.
pub const TITLE_COMPACT_PX: f32 = 22.0;
/// The kit's groups on screen, regular size.
pub const KIT_PX: f32 = 20.0;
/// The kit's groups on screen, compact.
pub const KIT_COMPACT_PX: f32 = 17.0;
/// The top bar's height.
pub const BAR: f32 = 52.0;

/// Whether a page of `size` uses the compact board (drawn at 1024 × 640; the regular one at
/// 1280 × 800).
pub fn is_compact(size: Size) -> bool {
    size.width < 1180.0 || size.height < 720.0
}

/// The column width for a page.
pub fn column_width(wide: bool, compact: bool) -> f32 {
    match (wide, compact) {
        (false, _) => COLUMN,
        (true, false) => COLUMN_WIDE,
        (true, true) => COLUMN_WIDE_COMPACT,
    }
}

/// The step indicator in the top bar: current step, total, the step's name.
#[derive(Debug, Clone, Copy)]
pub struct Steps<'a> {
    /// 1-based.
    pub current: usize,
    /// How many.
    pub total: usize,
    /// The step's name.
    pub name: &'a str,
}

/// The 52 px top bar: mark, "password vault", the steps (if any), the server host with a neutral
/// dot (the window doesn't know the server's reachability before an account exists), then a
/// hairline.
pub fn top_bar<'a, M: 'a>(steps: Option<Steps<'a>>, host: &'a str) -> Element<'a, M> {
    let mut r = row![
        icons::mark(20.0, color::text()),
        text("password vault")
            .size(15.0)
            .font(ui_medium())
            .color(color::text())
            .wrapping(Wrapping::None),
    ]
    .spacing(space::L)
    .align_y(Alignment::Center);
    if let Some(s) = steps {
        r = r.push(Space::new().width(space::S));
        r = r.push(ui::steps(s.current, s.total, s.name));
    }
    r = r.push(Space::new().width(Length::Fill));
    r = r.push(
        row![
            icons::glyph(Glyph::Dot, 8.0, color::text_subtle()),
            ui::mono_caption(host).wrapping(Wrapping::None),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center),
    );
    column![
        container(r)
            .height(BAR)
            .width(Length::Fill)
            .padding(Padding::from([0.0, space::XL]))
            .align_y(Alignment::Center),
        ui::divider(),
    ]
    .into()
}

/// The head: the mono eyebrow (danger for the integrity and recovery-warning screens), the title,
/// and the lead (if any).
pub fn head<'a, M: 'a>(
    eyebrow: impl Into<String>,
    title: impl Into<String>,
    lead: Option<String>,
    danger: bool,
    compact: bool,
) -> Element<'a, M> {
    let mut c = column![
        text(eyebrow.into())
            .size(size::CAPTION)
            .font(mono())
            .shaping(Shaping::Basic)
            .color(if danger {
                color::danger()
            } else {
                color::text_muted()
            }),
        text(title.into())
            .heading(if compact { TITLE_COMPACT_PX } else { TITLE_PX })
            .color(color::text()),
    ]
    .spacing(6);
    if let Some(l) = lead.filter(|l| !l.is_empty()) {
        c = c.push(
            text(l)
                .size(15.0)
                .line_height(iced::Pixels(23.0))
                .font(ui())
                .color(color::text_muted()),
        );
    }
    c.into()
}

/// The page body: one centred column, `width` wide at most, padded 40 px (20/24 compact), 20 px
/// between blocks; scrolls when it doesn't fit.
pub fn body<'a, M: 'a>(blocks: Vec<Element<'a, M>>, width: f32, compact: bool) -> Element<'a, M> {
    let pad = if compact {
        Padding::from([20.0, 24.0])
    } else {
        Padding::from(40.0)
    };
    scrollable(
        container(
            column(blocks)
                .spacing(20)
                .width(Length::Fill)
                .max_width(width),
        )
        .padding(pad)
        .center_x(Length::Fill),
    )
    .height(Length::Fill)
    .into()
}

/// A whole page: the optional top bar over [`body`]. `build(compact)` makes the blocks; the page
/// chooses compact from the space it gets.
pub fn page<'a, M: 'a>(
    bar: Option<(Option<Steps<'a>>, &'a str)>,
    wide: bool,
    build: impl Fn(bool) -> Vec<Element<'a, M>> + 'a,
) -> Element<'a, M> {
    responsive(move |size| {
        let compact = is_compact(size);
        let b = body(build(compact), column_width(wide, compact), compact);
        match bar {
            Some((steps, host)) => column![top_bar(steps, host), b].into(),
            None => b,
        }
    })
    .into()
}

/// The action row: `left` (Back, Abort…), a gap, then `right` (the primary last).
pub fn actions<'a, M: 'a>(left: Vec<Element<'a, M>>, right: Vec<Element<'a, M>>) -> Element<'a, M> {
    let mut r = row(left).spacing(space::M).align_y(Alignment::Center);
    r = r.push(Space::new().width(Length::Fill));
    for b in right {
        r = r.push(b);
    }
    container(r.spacing(space::M))
        .padding(Padding {
            top: space::XS,
            ..Padding::ZERO
        })
        .into()
}

/// A 36 px button of the action row (`hint` = its key chip, only where the key is bound).
pub fn action<'a, M: Clone + 'a>(
    label: impl Into<String>,
    kind: ButtonKind,
    hint: Option<&'a str>,
    on_press: Option<M>,
) -> Element<'a, M> {
    ui::button(label.into(), kind, ButtonSize::Dialog, hint, on_press).into()
}

/// One choice of the welcome card.
pub struct Choice<'a, M> {
    /// Title (16; bold on the leading choice).
    pub title: &'a str,
    /// The line under it.
    pub line: &'a str,
    /// The key chip on the right (`Enter` on the leading one).
    pub key: Option<&'a str>,
    /// The leading choice (accent-tinted fill).
    pub lead: bool,
    /// What a click does.
    pub on_press: M,
}

/// The welcome card: the choices as rows of one bordered surface card, hairlines between them.
pub fn choices<'a, M: Clone + 'a>(items: Vec<Choice<'a, M>>) -> Element<'a, M> {
    let n = items.len();
    let mut c = column![];
    for (i, ch) in items.into_iter().enumerate() {
        let mut r = row![
            column![
                text(ch.title)
                    .size(size::SUBTITLE)
                    .font(if ch.lead { ui_bold() } else { ui_medium() })
                    .color(color::text()),
                text(ch.line)
                    .size(size::SMALL)
                    .font(ui())
                    .color(color::text_muted()),
            ]
            .spacing(space::XS)
            .width(Length::Fill),
        ]
        .spacing(space::L)
        .align_y(Alignment::Center);
        r = r.push(match ch.key {
            Some(k) => ui::kbd(k),
            None => icons::icon(crate::Icon::ChevronRight, 16.0, color::text_muted()),
        });
        let lead = ch.lead;
        c = c.push(
            iced::widget::button(r)
                .width(Length::Fill)
                .padding(18)
                .style(move |t: &Theme, st| {
                    let mut s = style::list_row(false)(t, st);
                    if lead && st == iced::widget::button::Status::Active {
                        s.background = Some(color::touch_panel().into());
                    }
                    s.border.radius = 0.0.into();
                    s
                })
                .on_press(ch.on_press),
        );
        if i + 1 < n {
            c = c.push(ui::divider());
        }
    }
    container(c)
        .width(Length::Fill)
        .clip(true)
        .style(|_: &Theme| style::boxed(Some(color::surface()), Some(color::border()), radius::M))
        .into()
}

/// A bordered list card (the registered keys, the "after this" rows): an optional header (12/700
/// upper-case label, a mono count on the right in `count_color`), then the rows, hairlines
/// between.
pub fn list_card<'a, M: 'a>(
    header: Option<(&'a str, String, iced::Color)>,
    rows: Vec<Element<'a, M>>,
    fill: Option<iced::Color>,
) -> Element<'a, M> {
    let mut c = column![];
    let mut first = true;
    if let Some((label, count, count_color)) = header {
        c = c.push(
            container(
                row![
                    ui::section_label(label).width(Length::Fill),
                    ui::mono_caption(count).color(count_color),
                ]
                .align_y(Alignment::Center),
            )
            .height(36)
            .padding(Padding::from([0.0, 14.0]))
            .align_y(Alignment::Center),
        );
        first = false;
    }
    for r in rows {
        if !first {
            c = c.push(ui::divider());
        }
        first = false;
        c = c.push(r);
    }
    container(c)
        .width(Length::Fill)
        .clip(true)
        .style(move |_: &Theme| style::boxed(fill, Some(color::border()), radius::M))
        .into()
}

/// The state of one stage of adding a key (PIN, touch, fingerprint check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Not reached.
    Todo,
    /// Happening now (accent ring, bold, tinted).
    Now,
    /// Done.
    Done,
    /// Failed (danger square, bold, tinted).
    Bad,
}

/// One 40 px stage row: glyph, label, an optional mono note on the right.
pub fn stage_row<'a, M: 'a>(
    stage: Stage,
    label: impl Into<String>,
    note: Option<String>,
) -> Element<'a, M> {
    let (g, gc) = match stage {
        Stage::Todo => (Glyph::DotRing, color::border_strong()),
        Stage::Now => (Glyph::DotRing, color::accent()),
        Stage::Done => (Glyph::Safe, color::safe()),
        Stage::Bad => (Glyph::Danger, color::danger()),
    };
    let strong = matches!(stage, Stage::Now | Stage::Bad);
    let mut r = row![
        icons::glyph(g, 14.0, gc),
        text(label.into())
            .size(size::SMALL)
            .font(if strong { ui_bold() } else { ui() })
            .color(if stage == Stage::Todo {
                color::text_muted()
            } else {
                color::text()
            })
            .width(Length::Fill),
    ]
    .spacing(space::M)
    .align_y(Alignment::Center);
    if let Some(n) = note {
        r = r.push(ui::mono_caption(n).color(if stage == Stage::Bad {
            color::danger()
        } else {
            color::text_muted()
        }));
    }
    let fill = strong.then_some(color::touch_panel());
    container(r)
        .height(40)
        .width(Length::Fill)
        .padding(Padding::from([0.0, 14.0]))
        .align_y(Alignment::Center)
        .style(move |_: &Theme| style::boxed(fill, None, 0.0))
        .into()
}

/// A labelled row inside a [`list_card`] (the key-name row of "add a key"): a 90 px muted label,
/// then the control.
pub fn labelled_row<'a, M: 'a>(label: &'a str, control: Element<'a, M>) -> Element<'a, M> {
    container(
        row![
            container(ui::caption(label)).width(90),
            container(control).width(Length::Fill)
        ]
        .spacing(space::M)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([12.0, 14.0]))
    .width(Length::Fill)
    .into()
}

/// The kit on screen: `PV1` then the numbered groups, three to a line, in Fira Code (digits and
/// symbols in their colours), on the sunken surface. `groups` are the 14 groups without the prefix.
pub fn kit_groups<'a, M: 'a>(prefix: &str, groups: &[&str], compact: bool) -> Element<'a, M> {
    let px = if compact { KIT_COMPACT_PX } else { KIT_PX };
    let cell = |n: String, g: &str| -> Element<'a, M> {
        row![
            container(
                text(n)
                    .size(11.0)
                    .font(mono())
                    .shaping(Shaping::Basic)
                    .color(color::text_subtle())
            )
            .width(20),
            ui::secret_text(g, px),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .width(Length::FillPortion(1))
        .into()
    };
    let mut cells: Vec<Element<'a, M>> = Vec::new();
    if !prefix.is_empty() {
        cells.push(cell(String::new(), prefix));
    }
    for (i, g) in groups.iter().enumerate() {
        cells.push(cell(format!("{:02}", i + 1), g));
    }
    let mut lines = column![].spacing(6);
    let mut it = cells.into_iter().peekable();
    while it.peek().is_some() {
        let mut r = row![].spacing(18);
        for _ in 0..3 {
            match it.next() {
                Some(c) => r = r.push(c),
                None => r = r.push(Space::new().width(Length::FillPortion(1))),
            }
        }
        lines = lines.push(r);
    }
    container(lines)
        .padding(20)
        .width(Length::Fill)
        .style(|_: &Theme| style::boxed(Some(color::sunken()), Some(color::border()), radius::M))
        .into()
}

/// A tone box with a glyph, a bold lead in the tone's colour, then the body (the "write it down"
/// warning, "Key not added.").
pub fn callout<'a, M: 'a>(tone: Tone, lead: &'a str, body: impl Into<String>) -> Element<'a, M> {
    let mut spans: Vec<iced::widget::text::Span<'a>> = Vec::new();
    if !lead.is_empty() {
        spans.push(span(lead).font(ui_bold()).color(tone.color()));
        spans.push(span(" "));
    }
    spans.push(span(body.into()).color(color::text()));
    container(
        row![
            icons::glyph(tone.glyph(), 14.0, tone.color()),
            rich_text(spans)
                .size(size::SMALL)
                .line_height(iced::Pixels(19.0))
                .font(ui())
                .width(Length::Fill),
        ]
        .spacing(10),
    )
    .padding(Padding::from([10.0, 12.0]))
    .width(Length::Fill)
    .style(style::banner(tone))
    .into()
}

/// The countdown block of the recovery cool-down: muted label, the time left in 44 px mono, then a
/// muted line under it.
pub fn countdown<'a, M: 'a>(label: &'a str, value: String, under: String) -> Element<'a, M> {
    container(
        column![
            ui::caption(label),
            text(value)
                .size(44.0)
                .font(mono_medium())
                .shaping(Shaping::Basic)
                .color(color::text()),
            ui::caption(under),
        ]
        .spacing(6),
    )
    .padding(20)
    .width(Length::Fill)
    .style(|_: &Theme| style::boxed(Some(color::sunken()), Some(color::border()), radius::M))
    .into()
}

/// A numbered list of steps (the finish of a recovery): the number in mono, the step, the current
/// one bold on the tinted fill, done ones muted.
pub fn numbered<'a, M: 'a>(items: Vec<(String, Stage)>) -> Element<'a, M> {
    let rows = items
        .into_iter()
        .enumerate()
        .map(|(i, (t, st))| {
            let now = st == Stage::Now;
            let fill = now.then_some(color::touch_panel());
            container(
                row![
                    ui::mono_caption(format!("{}", i + 1)),
                    text(t)
                        .size(size::BODY)
                        .font(if now { ui_bold() } else { ui() })
                        .color(if st == Stage::Done {
                            color::text_muted()
                        } else {
                            color::text()
                        })
                        .width(Length::Fill),
                    if st == Stage::Done {
                        icons::glyph(Glyph::Safe, 14.0, color::safe())
                    } else {
                        Space::new().width(14).into()
                    },
                ]
                .spacing(space::M)
                .align_y(Alignment::Center),
            )
            .height(44)
            .width(Length::Fill)
            .padding(Padding::from([0.0, 14.0]))
            .align_y(Alignment::Center)
            .style(move |_: &Theme| style::boxed(fill, None, 0.0))
            .into()
        })
        .collect();
    list_card(None, rows, Some(color::surface()))
}

/// The recovery warning every enrolled device shows: a 2 px danger frame on the danger fill, the
/// 18/700 title with the glyph, the body, then the buttons.
pub fn recovery_alert<'a, M: 'a>(
    title: &'a str,
    body: Element<'a, M>,
    buttons: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    container(
        column![
            row![
                icons::glyph(Glyph::Danger, 18.0, color::danger()),
                text(title)
                    .size(18.0)
                    .font(ui_bold())
                    .color(color::danger()),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            body,
            row(buttons).spacing(10),
        ]
        .spacing(space::M),
    )
    .padding(18)
    .width(Length::Fill)
    .style(|_: &Theme| container::Style {
        background: Some(color::danger_bg().into()),
        border: style::border(color::danger(), 2.0, radius::M),
        text_color: Some(color::text()),
        ..container::Style::default()
    })
    .into()
}

/// The safe "done" line (enrolment): the safe glyph and the text on the safe fill.
pub fn done_line<'a, M: 'a>(body: Element<'a, M>) -> Element<'a, M> {
    container(
        row![icons::glyph(Glyph::Safe, 16.0, color::safe()), body]
            .spacing(space::M)
            .align_y(Alignment::Center),
    )
    .padding(14)
    .width(Length::Fill)
    .style(style::banner(Tone::Safe))
    .into()
}

/// One head fingerprint card (the integrity screen): the muted label, the fingerprint in 24 px mono
/// with its digits coloured, a mono line under it. `danger` frames it in the danger border.
pub fn fingerprint_card<'a, M: 'a>(
    label: String,
    fingerprint: &str,
    under: String,
    danger: bool,
) -> Element<'a, M> {
    container(
        column![
            ui::caption(label).color(if danger {
                color::danger()
            } else {
                color::text_muted()
            }),
            ui::secret_text(fingerprint, 24.0),
            ui::mono_caption(under),
        ]
        .spacing(space::S),
    )
    .padding(space::L)
    .width(Length::Fill)
    .style(move |_: &Theme| {
        style::boxed(
            Some(color::sunken()),
            Some(if danger {
                color::danger_border()
            } else {
                color::border()
            }),
            radius::M,
        )
    })
    .into()
}

/// A sunken key/value block (the restore details): 160 px muted labels, 8 px between rows.
pub fn facts<'a, M: 'a>(rows: Vec<(&'a str, Element<'a, M>)>) -> Element<'a, M> {
    let c = rows
        .into_iter()
        .fold(column![].spacing(space::S), |c, (k, v)| {
            c.push(
                row![
                    container(ui::muted(k)).width(160),
                    container(v).width(Length::Fill)
                ]
                .align_y(Alignment::Center),
            )
        });
    container(c)
        .padding(space::L)
        .width(Length::Fill)
        .style(|_: &Theme| style::boxed(Some(color::sunken()), Some(color::border()), radius::M))
        .into()
}

/// `h:mm:ss` (hours unbounded) for a countdown.
pub fn fmt_hms(secs: u64) -> String {
    format!("{}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// `21 h 14 m` (`45 m`, `0 m` under a minute).
pub fn fmt_hm(secs: u64) -> String {
    let (h, m) = (secs / 3600, secs / 60 % 60);
    if h > 0 {
        format!("{h} h {m} m")
    } else {
        format!("{m} m")
    }
}

/// A head's change number, thousands separated by a space as drawn (`rev 2 058`).
pub fn fmt_rev(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    format!("rev {out}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_follows_the_compact_board() {
        assert!(!is_compact(Size::new(1280.0, 800.0)));
        assert!(is_compact(Size::new(1024.0, 640.0)));
        assert!(is_compact(Size::new(1280.0, 640.0)));
        assert_eq!(column_width(true, true), 760.0);
        assert_eq!(column_width(true, false), 820.0);
        assert_eq!(column_width(false, true), 520.0);
    }

    #[test]
    fn formats() {
        assert_eq!(fmt_hms(21 * 3600 + 14 * 60 + 7), "21:14:07");
        assert_eq!(fmt_hms(59), "0:00:59");
        assert_eq!(fmt_hm(21 * 3600 + 14 * 60 + 7), "21 h 14 m");
        assert_eq!(fmt_hm(30), "0 m");
        assert_eq!(fmt_rev(2058), "rev 2 058");
        assert_eq!(fmt_rev(7), "rev 7");
        assert_eq!(fmt_rev(1_234_567), "rev 1 234 567");
    }

    #[test]
    fn blocks_build() {
        let _: Element<'_, ()> = top_bar(
            Some(Steps {
                current: 2,
                total: 5,
                name: "Security keys",
            }),
            "vault.example.invalid",
        );
        let _: Element<'_, ()> = kit_groups("PV1", &["0000", "AAAA", "1B2C", "DDDD"], true);
        let _: Element<'_, ()> = choices(vec![Choice {
            title: "a",
            line: "b",
            key: Some("Enter"),
            lead: true,
            on_press: (),
        }]);
        let _: Element<'_, ()> = numbered(vec![("x".into(), Stage::Now)]);
    }
}
