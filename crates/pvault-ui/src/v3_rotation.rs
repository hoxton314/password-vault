//! Design v3, board 19 (`R-Rotation`, the Queue screens): the pieces the rotation queue adds over
//! [`crate::blocks`] and [`crate::widget`].
//!
//! * [`page_frame`]: the board's wider main area (28 px top, 40 px sides, no pane cap);
//! * [`queue_header`]: the mono eyebrow, the "37 of 412 rotated" title, the 420 px progress bar
//!   and, on the right, the [`today_ring`];
//! * [`progress_bar`]: a 6 px bar, safe fill on a border-coloured track;
//! * [`today_ring`]: the 44 px "today" ring with its bold line and caption, optionally a button
//!   (the daily-goal menu);
//! * [`card`], [`card_head`], [`position_badge`]: the queue card, its 44 px initial tile, title,
//!   `username · host` line and the amber "#2 · email" badge;
//! * [`card_step`] / [`card_steps`]: the card's four step rows (done circle, current ring with the
//!   touch-panel fill, next ring) in a bordered box;
//! * [`attention_button`]: the amber outline button ("Site broken");
//! * [`side_list`] / [`next_row`]: the 300 px "UP NEXT" column;
//! * [`collapsible`]: a section header that opens and closes ("WAITING  3");
//! * [`done_panel`]: the safe-tinted "20 done today." panel.

use crate::TextExt;
use crate::text;
use iced::widget::text::{IntoFragment, Wrapping};
use iced::widget::{Space, button as button_w, column, container, row, scrollable};
use iced::{Alignment, Background, Border, Element, Length, Padding, Shadow};

use crate::fonts::{MONO_SHAPING, mono, ui_bold, ui_medium};
use crate::icons::{self, Glyph, Icon};
use crate::style;
use crate::tokens::{color, radius, size, space};
use crate::widget::{self, ButtonSize};

/// The width of the "UP NEXT" column.
pub const SIDE_WIDTH: f32 = 300.0;
/// The width of the header's progress bar.
pub const BAR_WIDTH: f32 = 420.0;
/// The today ring's size.
pub const RING: f32 = 44.0;

/// The board's main area: scrolls, 28 px top/bottom and 40 px side padding, 20 px between blocks,
/// at most 1200 px wide.
pub fn page_frame<'a, M: 'a>(blocks: Vec<Element<'a, M>>) -> Element<'a, M> {
    scrollable(
        container(column(blocks).spacing(20).width(Length::Fill))
            .padding(Padding::from([28.0, 40.0]))
            .max_width(1200)
            .width(Length::Fill),
    )
    .height(Length::Fill)
    .width(Length::Fill)
    .into()
}

/// A 6 px progress bar `width` px wide: `fraction` (0–1) in the safe colour on the border track.
pub fn progress_bar<'a, M: 'a>(fraction: f32, width: f32) -> Element<'a, M> {
    let f = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let filled = (f * 1000.0).round() as u16;
    let mut r = row![];
    if filled > 0 {
        r = r.push(
            container(Space::new())
                .width(Length::FillPortion(filled))
                .height(6)
                .style(style::fill(color::safe(), 0.0)),
        );
    }
    if filled < 1000 {
        r = r.push(
            Space::new()
                .width(Length::FillPortion(1000 - filled))
                .height(6),
        );
    }
    container(r)
        .width(width)
        .height(6)
        .style(style::fill(color::border(), 0.0))
        .into()
}

/// The header of the queue: the mono eyebrow over the 22/700 title and the progress bar, `right`
/// (the today ring) bottom-aligned on the right.
pub fn queue_header<'a, M: 'a>(
    eyebrow: impl IntoFragment<'a>,
    heading: impl IntoFragment<'a>,
    fraction: f32,
    right: Element<'a, M>,
) -> Element<'a, M> {
    let left = column![
        widget::mono_caption(eyebrow),
        widget::title(heading).wrapping(Wrapping::None),
        progress_bar(fraction, BAR_WIDTH),
    ]
    .spacing(6);
    row![container(left).width(Length::Fill), right]
        .spacing(space::XL)
        .align_y(Alignment::End)
        .into()
}

/// The today ring: a 44 px ring (accent arc covering `fraction`), the 16/700 line ("6 of 20
/// today") and an optional caption ("about 2 min each"). With `on_press` the whole block is a
/// button (it opens the daily-goal menu).
pub fn today_ring<'a, M: Clone + 'a>(
    fraction: f32,
    line: impl IntoFragment<'a>,
    caption: Option<String>,
    on_press: Option<M>,
) -> Element<'a, M> {
    let f = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let mut words = column![
        text(line)
            .size(size::SUBTITLE)
            .font(ui_bold())
            .color(color::text())
            .wrapping(Wrapping::None)
    ];
    if let Some(c) = caption {
        words = words.push(widget::caption(c).wrapping(Wrapping::None));
    }
    let body = row![
        icons::ring(f, RING, 1.8, color::accent(), color::border()),
        words
    ]
    .spacing(space::M)
    .align_y(Alignment::Center);
    match on_press {
        Some(m) => button_w(body)
            .padding(Padding::from([2.0, 4.0]))
            .style(style::bare)
            .on_press(m)
            .into(),
        None => body.into(),
    }
}

/// The queue card: surface fill, hairline, 6 px radius, 24 px padding, 16 px between blocks.
pub fn card<'a, M: 'a>(blocks: Vec<Element<'a, M>>) -> Element<'a, M> {
    container(column(blocks).spacing(space::L))
        .padding(space::XL)
        .width(Length::Fill)
        .style(style::card)
        .into()
}

/// The card's head: the 44 px initial tile, the 20/700 title over the mono `meta` line
/// (`username · host`), then `badge`.
pub fn card_head<'a, M: 'a>(
    title: &str,
    meta: impl IntoFragment<'a>,
    badge: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let words = column![
        text(title.to_owned())
            .heading(20.0)
            .color(color::text())
            .wrapping(Wrapping::None),
        widget::host(meta).wrapping(Wrapping::None),
    ];
    let mut r = row![
        widget::avatar(title, RING),
        container(words).width(Length::Fill).clip(true)
    ]
    .spacing(14)
    .align_y(Alignment::Center);
    if let Some(b) = badge {
        r = r.push(b);
    }
    r.into()
}

/// The amber outlined badge, 22 px ("#2 · email").
pub fn position_badge<'a, M: 'a>(word: impl IntoFragment<'a>) -> Element<'a, M> {
    container(
        text(word)
            .size(size::CAPTION)
            .font(ui_bold())
            .color(color::attention())
            .wrapping(Wrapping::None),
    )
    .height(22)
    .padding(Padding::from([0.0, 7.0]))
    .align_y(Alignment::Center)
    .style(|_: &iced::Theme| style::boxed(None, Some(color::attention()), radius::XS))
    .into()
}

/// Where a card step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepMark {
    /// Done: the safe circle.
    Done,
    /// The step to do now: accent ring, bold title, the touch-panel fill.
    Current,
    /// Not reached: a grey ring, muted title.
    Next,
}

/// One step row of the card, at least 48 px: glyph, title over `detail` (12 px muted; anything,
/// so a status line can mix fonts), then `action` (a button) on the right.
pub fn card_step<'a, M: 'a>(
    mark: StepMark,
    title: impl IntoFragment<'a>,
    detail: Option<Element<'a, M>>,
    action: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let (g, gc, fg, font, fill) = match mark {
        StepMark::Done => (
            Glyph::Circle,
            color::safe(),
            color::text(),
            ui_medium(),
            None,
        ),
        StepMark::Current => (
            Glyph::Waiting,
            color::accent(),
            color::text(),
            ui_bold(),
            Some(color::touch_panel()),
        ),
        StepMark::Next => (
            Glyph::DotRing,
            color::border_strong(),
            color::text_muted(),
            ui_medium(),
            None,
        ),
    };
    let mut words = column![text(title).size(size::BODY).font(font).color(fg)].spacing(2);
    if let Some(d) = detail {
        words = words.push(d);
    }
    let mut r = row![
        icons::glyph(g, 16.0, gc),
        container(words).width(Length::Fill).clip(true)
    ]
    .spacing(space::M)
    .align_y(Alignment::Center);
    if let Some(a) = action {
        r = r.push(a);
    }
    container(row![Space::new().width(0).height(32), r].align_y(Alignment::Center))
        .width(Length::Fill)
        .padding(Padding::from([8.0, 14.0]))
        .style(move |_: &iced::Theme| style::boxed(fill, None, 0.0))
        .into()
}

/// The card's steps in a bordered box, hairlines between them.
pub fn card_steps<'a, M: 'a>(rows: Vec<Element<'a, M>>) -> Element<'a, M> {
    widget::step_list(rows)
}

/// The amber outline button ("Site broken"), 36 px, with its key hint.
pub fn attention_button<'a, M: Clone + 'a>(
    label: impl IntoFragment<'a>,
    hint: Option<&'a str>,
    on_press: Option<M>,
) -> Element<'a, M> {
    let enabled = on_press.is_some();
    let mut content = row![
        text(label)
            .size(size::BODY)
            .font(ui_medium())
            .wrapping(Wrapping::None)
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    if let Some(h) = hint {
        content = content.push(widget::kbd_styled(h, color::border(), color::text_muted()));
    }
    button_w(
        container(content)
            .height(Length::Fill)
            .align_y(Alignment::Center),
    )
    .height(ButtonSize::Dialog.height())
    .padding(Padding {
        top: 0.0,
        right: if hint.is_some() { 8.0 } else { 12.0 },
        bottom: 0.0,
        left: 12.0,
    })
    .style(move |_: &iced::Theme, status| attention_style(enabled, status))
    .on_press_maybe(on_press)
    .into()
}

fn attention_style(enabled: bool, status: button_w::Status) -> button_w::Style {
    let (bg, fg, edge) = match (enabled, status) {
        (false, _) => (None, color::text_disabled(), color::border()),
        (_, button_w::Status::Hovered) => (
            Some(color::attention_bg()),
            color::attention(),
            color::attention_border(),
        ),
        (_, button_w::Status::Pressed) => (
            Some(color::pressed()),
            color::attention(),
            color::attention_border(),
        ),
        _ => (None, color::attention(), color::attention_border()),
    };
    button_w::Style {
        background: bg.map(Background::Color),
        text_color: fg,
        border: Border {
            color: edge,
            width: 1.0,
            radius: style::corner(radius::S).into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

/// The side column ("UP NEXT"): its 36 px caps header, then `rows` with hairlines.
pub fn side_list<'a, M: 'a>(label: &str, rows: Vec<Element<'a, M>>) -> Element<'a, M> {
    let mut c = column![
        container(widget::section_label(label).wrapping(Wrapping::None))
            .height(36)
            .width(Length::Fill)
            .padding(Padding::from([0.0, 14.0]))
            .align_y(Alignment::Center),
    ];
    for r in rows {
        c = c.push(widget::divider());
        c = c.push(r);
    }
    container(c).width(SIDE_WIDTH).style(style::card).into()
}

/// One "UP NEXT" row, 40 px: the mono position, the title, the muted reason; a button when
/// `on_press` is given (picks the item for the card).
pub fn next_row<'a, M: Clone + 'a>(
    position: impl IntoFragment<'a>,
    title: impl IntoFragment<'a>,
    why: impl IntoFragment<'a>,
    on_press: Option<M>,
) -> Element<'a, M> {
    let r = row![
        container(
            text(position)
                .size(size::CAPTION)
                .font(mono())
                .shaping(MONO_SHAPING)
                .color(color::text_muted())
        )
        .width(28),
        container(
            text(title)
                .size(size::BODY)
                .color(color::text())
                .wrapping(Wrapping::None)
        )
        .width(Length::Fill)
        .clip(true),
        text(why)
            .size(11)
            .color(color::text_muted())
            .wrapping(Wrapping::None),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    button_w(container(r).height(40).align_y(Alignment::Center))
        .width(Length::Fill)
        .padding(Padding::from([0.0, 14.0]))
        .style(style::list_row(false))
        .on_press_maybe(on_press)
        .into()
}

/// A section header that opens and closes: chevron, the caps label, the count, and an optional
/// note on the right.
pub fn collapsible<'a, M: Clone + 'a>(
    label: &str,
    count: usize,
    open: bool,
    on_toggle: M,
) -> Element<'a, M> {
    let r = row![
        icons::icon(
            if open {
                Icon::ChevronDown
            } else {
                Icon::ChevronRight
            },
            14.0,
            color::text_muted()
        ),
        widget::section_label(label).wrapping(Wrapping::None),
        text(count.to_string())
            .size(size::CAPTION)
            .font(mono())
            .shaping(MONO_SHAPING)
            .color(color::text_muted()),
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    button_w(container(r).height(28).align_y(Alignment::Center))
        .padding(Padding::from([0.0, 4.0]))
        .style(style::bare)
        .on_press(on_toggle)
        .into()
}

/// The "20 done today." panel: safe fill and border, the 20/700 heading in the safe colour, the
/// 15 px sentence, then `actions`. At most 720 px wide.
pub fn done_panel<'a, M: 'a>(
    heading: impl IntoFragment<'a>,
    sentence: impl IntoFragment<'a>,
    actions: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    container(
        column![
            text(heading).heading(20.0).color(color::safe()),
            text(sentence).size(15).color(color::text()),
            row(actions).spacing(space::S),
        ]
        .spacing(space::M),
    )
    .padding(space::XXL)
    .max_width(720)
    .width(Length::Fill)
    .style(|_: &iced::Theme| {
        style::boxed(
            Some(color::safe_bg()),
            Some(color::safe_border()),
            radius::M,
        )
    })
    .into()
}

/// A muted 12 px line under a step title.
pub fn step_detail<'a, M: 'a>(s: impl IntoFragment<'a>) -> Element<'a, M> {
    widget::caption(s).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone)]
    struct M;

    #[test]
    fn builders_build() {
        let _: Element<'_, M> = page_frame(vec![
            queue_header(
                "ROTATION QUEUE",
                "1 of 2 rotated",
                0.5,
                today_ring(0.3, "6 of 20 today", Some("about 2 min".into()), Some(M)),
            ),
            progress_bar(f32::NAN, 100.0),
            progress_bar(1.0, 100.0),
            progress_bar(0.0, 100.0),
            card(vec![
                card_head("Mail", "a · b", Some(position_badge("#2 · email"))),
                card_steps(vec![
                    card_step(StepMark::Done, "Open", Some(step_detail("x")), None),
                    card_step(StepMark::Current, "Generate", None, None),
                    card_step(StepMark::Next, "Fill", None, None),
                ]),
                attention_button("Site broken", Some("B"), Some(M)),
                attention_button("Site broken", None, None),
            ]),
            side_list("Up next", vec![next_row("#3", "Bank", "banking", Some(M))]),
            collapsible("Waiting", 3, false, M),
            done_panel("20 done today.", "x", vec![]),
        ]);
    }
}
