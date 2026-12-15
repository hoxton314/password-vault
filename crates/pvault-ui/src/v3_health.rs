//! Design v3, board 19 (`R-Rotation`), the vault-health screens ("Health · overview",
//! "Health · reused"): the pieces they add over [`crate::blocks`].
//!
//! * [`eyebrow_header`]: the mono caps line ("VAULT HEALTH · checked 2 min ago") over the 22/700
//!   title, the actions on the right;
//! * [`finding_card`]: one of the five overview cards (shape + label, 30 px mono count, muted
//!   description), clickable, with the keyboard-focus border; [`card_look`] picks its colours;
//! * [`fix_box`]: the "Fix in this order" card;
//! * [`group_card`] / [`item_row`]: a reuse group (or a whole list) as a card of 40 px rows;
//! * [`focus_ring`]: a 2 px accent ring around a control the keyboard focus is on (iced 0.14
//!   draws no focus on buttons, `DEVIATIONS.md`).

use crate::text;
use iced::widget::text::{IntoFragment, Wrapping};
use iced::widget::{Space, button, column, container, row};
use iced::{Alignment, Border, Color, Element, Length, Padding, Pixels};

use crate::fonts::{MONO_SHAPING, mono, mono_medium, ui_medium};
use crate::icons::{self, Glyph};
use crate::style;
use crate::tokens::{color, radius, size, space};
use crate::widget;

/// How loud a finding card is (board 19: leaked and reused alarm, weak warns, old and missing
/// 2FA are quiet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weight {
    /// Amber triangle, amber count, amber border (leaked, reused).
    Urgent,
    /// Amber triangle, plain count (weak).
    Warn,
    /// Grey square, plain count (old, missing 2FA).
    Quiet,
}

/// The colours of a finding card.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CardLook {
    /// The 12 px shape next to the label.
    pub glyph: Glyph,
    /// Its colour.
    pub glyph_color: Color,
    /// The count's colour.
    pub number_color: Color,
    /// The card's 1 px border.
    pub edge: Color,
}

/// The look of a card of `weight` holding `count` findings. An empty list is drawn quiet, so a
/// clean vault doesn't show amber.
pub fn card_look(weight: Weight, count: u64) -> CardLook {
    let weight = if count == 0 { Weight::Quiet } else { weight };
    match weight {
        Weight::Urgent => CardLook {
            glyph: Glyph::Triangle,
            glyph_color: color::attention(),
            number_color: color::attention(),
            edge: color::attention_border(),
        },
        Weight::Warn => CardLook {
            glyph: Glyph::Triangle,
            glyph_color: color::attention(),
            number_color: color::text(),
            edge: color::border(),
        },
        Weight::Quiet => CardLook {
            glyph: Glyph::Square,
            glyph_color: color::border_strong(),
            number_color: color::text(),
            edge: color::border(),
        },
    }
}

/// The header of the health screens: a 12 px mono muted line (`eyebrow`, which may hold a link),
/// the 22/700 title under it, and `actions` bottom-aligned on the right.
pub fn eyebrow_header<'a, M: 'a>(
    eyebrow: Element<'a, M>,
    heading: impl IntoFragment<'a>,
    actions: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    let words = column![eyebrow, widget::title(heading).wrapping(Wrapping::None)].spacing(6);
    let mut r = row![container(words).width(Length::Fill).clip(true)]
        .spacing(space::M)
        .align_y(Alignment::End);
    for a in actions {
        r = r.push(a);
    }
    r.into()
}

/// The eyebrow text itself: Fira Code 12, muted, no wrap.
pub fn eyebrow<'a>(s: impl IntoFragment<'a>) -> iced::widget::Text<'a> {
    widget::mono_caption(s).wrapping(Wrapping::None)
}

fn card_border(edge: Color, focused: bool) -> Border {
    // Kreatura: the focus is the dashed ring around the card (`finding_card`).
    if focused && !crate::kreatura::active() {
        style::border(color::accent(), 2.0, radius::M)
    } else {
        style::border(edge, 1.0, radius::M)
    }
}

/// One overview card (board 19): `label` with its shape, the count in 30 px mono, `detail` in
/// 12 px muted. Pressing it sends `on_press`; `focused` draws the 2 px accent border.
pub fn finding_card<'a, M: Clone + 'a>(
    look: CardLook,
    label: impl IntoFragment<'a>,
    count: impl IntoFragment<'a>,
    detail: impl IntoFragment<'a>,
    focused: bool,
    on_press: Option<M>,
) -> Element<'a, M> {
    let body = column![
        row![
            icons::glyph(look.glyph, 12.0, look.glyph_color),
            text(label)
                .size(size::SMALL)
                .font(ui_medium())
                .wrapping(Wrapping::None)
        ]
        .spacing(space::S)
        .align_y(Alignment::Center),
        text(count)
            .size(30.0)
            .font(mono_medium())
            .shaping(MONO_SHAPING)
            .color(look.number_color)
            .wrapping(Wrapping::None),
        widget::caption(detail).line_height(Pixels(17.0)),
    ]
    .spacing(space::S);
    let edge = look.edge;
    // A 120 px strut keeps the five cards level unless a description wraps further.
    let content = row![Space::new().width(0).height(120), body];
    let card = button(container(content).width(Length::Fill).clip(true))
        .width(Length::Fill)
        .padding(space::L)
        .style(move |_, status| {
            let hovered = matches!(
                status,
                iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
            );
            iced::widget::button::Style {
                background: Some(iced::Background::Color(if hovered {
                    color::raised()
                } else {
                    color::surface()
                })),
                text_color: color::text(),
                border: card_border(edge, focused),
                shadow: iced::Shadow::default(),
                snap: true,
            }
        })
        .on_press_maybe(on_press);
    crate::kreatura::focus_ring(card, focused)
}

/// The "Fix in this order" card: a 14/500 heading, a 13 px muted paragraph, then `action`, at
/// most 760 px wide.
pub fn fix_box<'a, M: 'a>(
    heading: impl IntoFragment<'a>,
    body: impl IntoFragment<'a>,
    action: Element<'a, M>,
) -> Element<'a, M> {
    container(
        column![
            text(heading).size(size::BODY).font(ui_medium()),
            widget::small(body)
                .color(color::text_muted())
                .line_height(Pixels(21.0)),
            action,
        ]
        .spacing(space::S),
    )
    .padding(space::L)
    .max_width(760.0)
    .width(Length::Fill)
    .style(style::card)
    .into()
}

/// A card of rows with a 44 px header: an optional shape (the reuse groups' amber triangle), the
/// 14/500 title and `action` on the right; hairlines between the rows.
pub fn group_card<'a, M: 'a>(
    shape: Option<(Glyph, Color)>,
    heading: impl IntoFragment<'a>,
    action: Option<Element<'a, M>>,
    rows: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    let mut head = row![].spacing(space::M).align_y(Alignment::Center);
    if let Some((g, c)) = shape {
        head = head.push(icons::glyph(g, 12.0, c));
    }
    head = head.push(
        container(
            text(heading)
                .size(size::BODY)
                .font(ui_medium())
                .wrapping(Wrapping::None),
        )
        .width(Length::Fill)
        .clip(true),
    );
    if let Some(a) = action {
        head = head.push(a);
    }
    let mut c = column![
        container(head)
            .height(44.0)
            .width(Length::Fill)
            .padding(Padding::from([0.0, 14.0]))
            .align_y(Alignment::Center)
    ];
    for r in rows {
        c = c.push(widget::divider());
        c = c.push(r);
    }
    container(c).width(Length::Fill).style(style::card).into()
}

/// One 40 px row of a [`group_card`]: the title (with `tags` after it), the host in mono, then
/// `action`. `focused` gives it the selection fill (the keyboard's row); `dim` mutes the title
/// (a low-priority item).
pub fn item_row<'a, M: 'a>(
    title: impl IntoFragment<'a>,
    host: Option<&'a str>,
    tags: Vec<Element<'a, M>>,
    action: Option<Element<'a, M>>,
    focused: bool,
    dim: bool,
) -> Element<'a, M> {
    let base = if dim {
        color::text_muted()
    } else {
        color::text()
    };
    // On the selection fill the text follows it (Signal: dark on cream; graphite unchanged).
    let (title_color, host_color) = if focused {
        (color::on_selection_or(base), color::on_selection_muted())
    } else {
        (base, color::text_muted())
    };
    let mut lead = row![
        container(
            widget::body(title)
                .color(title_color)
                .wrapping(Wrapping::None)
        )
        .clip(true)
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    for t in tags {
        lead = lead.push(t);
    }
    let mut r = row![container(lead).width(Length::Fill).clip(true)]
        .spacing(space::M)
        .align_y(Alignment::Center);
    if let Some(h) = host {
        r = r.push(
            text(h)
                .size(size::CAPTION)
                .font(mono())
                .shaping(MONO_SHAPING)
                .color(host_color)
                .wrapping(Wrapping::None),
        );
    }
    if let Some(a) = action {
        r = r.push(a);
    }
    container(row![Space::new().width(0).height(40), r].align_y(Alignment::Center))
        .width(Length::Fill)
        .padding(Padding::from([2.0, 14.0]))
        .style(style::row(focused))
        .into()
}

/// A 2 px accent ring around `content` when `focused` (a transparent one otherwise, so focus
/// never shifts the layout). Kreatura: the dashed ring ([`crate::kreatura::focus_ring`]) 3 px
/// outside `content`, in the same 3 px padding.
pub fn focus_ring<'a, M: 'a>(content: impl Into<Element<'a, M>>, focused: bool) -> Element<'a, M> {
    container(crate::kreatura::focus_ring(content, focused))
        .padding(3)
        .style(move |_: &iced::Theme| iced::widget::container::Style {
            border: style::border(
                if focused && !crate::kreatura::active() {
                    color::accent()
                } else {
                    Color::TRANSPARENT
                },
                2.0,
                radius::M,
            ),
            ..Default::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_follow_the_board_and_go_quiet_when_empty() {
        let l = card_look(Weight::Urgent, 3);
        assert_eq!(l.glyph, Glyph::Triangle);
        assert_eq!(l.number_color, color::attention());
        assert_eq!(l.edge, color::attention_border());
        let w = card_look(Weight::Warn, 3);
        assert_eq!(w.glyph_color, color::attention());
        assert_eq!(w.number_color, color::text());
        assert_eq!(w.edge, color::border());
        assert_eq!(card_look(Weight::Quiet, 3).glyph, Glyph::Square);
        assert_eq!(card_look(Weight::Urgent, 0), card_look(Weight::Quiet, 0));
    }

    #[test]
    fn blocks_build() {
        let _: Element<'_, ()> = eyebrow_header(eyebrow("VAULT HEALTH").into(), "t", vec![]);
        let _: Element<'_, ()> = finding_card(
            card_look(Weight::Urgent, 1),
            "Leaked",
            "1",
            "d",
            true,
            Some(()),
        );
        let _: Element<'_, ()> = fix_box("Fix", "b", Space::new().into());
        let _: Element<'_, ()> = group_card(
            Some((Glyph::Triangle, color::attention())),
            "Shared by 2 items",
            None,
            vec![item_row("a", Some("h"), vec![], None, true, false)],
        );
        let _: Element<'_, ()> = focus_ring(Space::new(), true);
    }
}
