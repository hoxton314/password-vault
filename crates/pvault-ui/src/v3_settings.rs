//! Design v3, board 12 (`L-Settings`: devices, security keys, settings, the lock screen) and the
//! in-app part of board 18 (`W-Windows`): the pieces those screens add over [`crate::blocks`].
//!
//! * [`page_header`]: the boards' management header, a 22/700 title over a muted line and the
//!   actions on the right, with no icon tile;
//! * [`section_tagged`]: a section label with a tag next to it ("QUICK UNLOCK  On");
//! * [`table_header`] / [`table_row`]: the devices table (caps column labels, 48 px rows);
//! * [`sub_header`]: a card's own caps header row ("REMEMBERED APPS");
//! * [`status_dot`]: a small shape and a caption in one colour ("● Running", "▲ Unavailable");
//! * [`disabled_row`]: a setting that isn't offered here, greyed (Windows' keyring row);
//! * [`lock_note`]: the 12 px lock glyph and a caption under a card;
//! * [`optional_label`]: a field label with a subtle "· optional";
//! * [`pin_length_hint`]: "At least 6 characters · 4 of 6" while a new PIN is too short.

use crate::rich_text;
use iced::widget::text::{IntoFragment, Span, Wrapping};
use iced::widget::{Space, column, container, row, span};
use iced::{Alignment, Color, Element, Length, Padding};

use crate::fonts::ui;
use crate::icons::{self, Glyph, Icon};
use crate::tokens::{color, layout, size, space};
use crate::widget;

/// The management page header of board 12: the 22/700 title over a muted 14 px line (it wraps:
/// the boards use it for a sentence), the actions bottom-aligned on the right.
pub fn page_header<'a, M: 'a>(
    heading: impl IntoFragment<'a>,
    meta: impl IntoFragment<'a>,
    actions: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    let words = column![
        widget::title(heading).wrapping(Wrapping::None),
        widget::muted(meta),
    ]
    .spacing(space::XS);
    let mut r = row![container(words).width(Length::Fill)]
        .spacing(space::M)
        .align_y(Alignment::End);
    for a in actions {
        r = r.push(a);
    }
    r.into()
}

/// A section whose label carries a tag ("QUICK UNLOCK" + "On"), 10 px above its content.
pub fn section_tagged<'a, M: 'a>(
    label: &str,
    tag: Element<'a, M>,
    content: impl Into<Element<'a, M>>,
) -> Element<'a, M> {
    column![
        row![widget::section_label(label), tag]
            .spacing(10)
            .align_y(Alignment::Center),
        content.into()
    ]
    .spacing(10)
    .into()
}

/// The caps header row of a table: 34 px, 16 px sides, 16 px between columns. `cols` are
/// `(label, width)`, the same widths the rows use.
pub fn table_header<'a, M: 'a>(cols: &[(&str, Length)]) -> Element<'a, M> {
    let mut r = row![].spacing(space::L).align_y(Alignment::Center);
    for (label, w) in cols {
        r = r.push(
            container(widget::section_label(label).wrapping(Wrapping::None))
                .width(*w)
                .clip(true),
        );
    }
    container(r)
        .height(layout::ROW)
        .width(Length::Fill)
        .padding(Padding::from([0.0, space::L]))
        .align_y(Alignment::Center)
        .into()
}

/// One table row: at least 48 px, 16 px sides, 16 px between cells; each cell `(content, width)`.
pub fn table_row<'a, M: 'a>(cells: Vec<(Element<'a, M>, Length)>) -> Element<'a, M> {
    let mut r = row![].spacing(space::L).align_y(Alignment::Center);
    for (c, w) in cells {
        r = r.push(container(c).width(w).clip(true));
    }
    // 48 px at least: a 32 px strut beside the 8 px padding.
    container(row![Space::new().width(0).height(32), r].align_y(Alignment::Center))
        .width(Length::Fill)
        .padding(Padding::from([8.0, space::L]))
        .into()
}

/// A card's own caps header row (34 px), "REMEMBERED APPS".
pub fn sub_header<'a, M: 'a>(label: &str) -> Element<'a, M> {
    container(widget::section_label(label).wrapping(Wrapping::None))
        .height(layout::ROW)
        .width(Length::Fill)
        .padding(Padding::from([0.0, space::L]))
        .align_y(Alignment::Center)
        .into()
}

/// A status: an 8 px shape and a 12 px caption, both in `fg` ("● Running", "▲ Unavailable").
pub fn status_dot<'a, M: 'a>(
    shape: Glyph,
    fg: Color,
    label: impl IntoFragment<'a>,
) -> Element<'a, M> {
    row![
        icons::glyph(shape, 8.0, fg),
        widget::caption(label).color(fg)
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .into()
}

/// A setting that isn't offered here: label and detail in the disabled colour, no control.
pub fn disabled_row<'a, M: 'a>(
    label: impl IntoFragment<'a>,
    detail: impl IntoFragment<'a>,
) -> Element<'a, M> {
    container(
        column![
            widget::body(label).color(color::text_disabled()),
            widget::caption(detail).color(color::text_disabled()),
        ]
        .spacing(2),
    )
    .width(Length::Fill)
    .padding(Padding::from([10.0, space::L]))
    .into()
}

/// The note under the lock card: a 12 px lock and a muted caption.
pub fn lock_note<'a, M: 'a>(s: impl IntoFragment<'a>) -> Element<'a, M> {
    row![
        icons::icon(Icon::Lock, 12.0, color::text_muted()),
        widget::caption(s)
    ]
    .spacing(space::S)
    .align_y(Alignment::Center)
    .into()
}

/// A field label with a subtle "· optional" after it (12 px).
pub fn optional_label<'a, M: 'a>(label: impl Into<String>) -> Element<'a, M> {
    let spans: Vec<Span<'a>> = vec![
        span(label.into()).color(color::text_muted()),
        span(" \u{b7} optional").color(color::text_subtle()),
    ];
    rich_text(spans).size(size::CAPTION).font(ui()).into()
}

/// "At least 6 characters · 4 of 6" while a typed PIN of `len` characters is shorter than `min`
/// (and not empty); `None` once it is long enough. `platform` names where the rule comes from
/// ("on Windows"), empty for none.
pub fn pin_length_hint(len: usize, min: usize, platform: &str) -> Option<String> {
    if len == 0 || len >= min {
        return None;
    }
    let on = if platform.is_empty() {
        String::new()
    } else {
        format!(" {platform}")
    };
    Some(format!(
        "At least {min} characters{on} \u{b7} {len} of {min}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_hint_counts_until_long_enough() {
        assert_eq!(pin_length_hint(0, 6, "on Windows"), None);
        assert_eq!(
            pin_length_hint(4, 6, "on Windows").as_deref(),
            Some("At least 6 characters on Windows \u{b7} 4 of 6")
        );
        assert_eq!(
            pin_length_hint(2, 4, "").as_deref(),
            Some("At least 4 characters \u{b7} 2 of 4")
        );
        assert_eq!(pin_length_hint(6, 6, "on Windows"), None);
    }

    #[test]
    fn blocks_build() {
        let _: Element<'_, ()> = page_header("Devices", "x", vec![]);
        let _: Element<'_, ()> = section_tagged(
            "Quick unlock",
            widget::tag(crate::Tone::Safe, "On"),
            Space::new(),
        );
        let _: Element<'_, ()> =
            table_header(&[("Name", Length::Fill), ("Seen", Length::Fixed(140.0))]);
        let _: Element<'_, ()> = table_row(vec![(widget::body("a").into(), Length::Fill)]);
        let _: Element<'_, ()> = sub_header("Remembered apps");
        let _: Element<'_, ()> = status_dot(Glyph::Circle, color::safe(), "Running");
        let _: Element<'_, ()> = disabled_row("a", "b");
        let _: Element<'_, ()> = lock_note("n");
        let _: Element<'_, ()> = optional_label("PIN");
    }
}
