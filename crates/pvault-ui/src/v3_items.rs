//! Pieces the design v3 items board (`L-ItemTypes`) adds: the New… menu with type icons and
//! one-letter keys, the large empty state of the right-hand pane, the list's footer line and
//! grouped counts ("2 418").

use crate::TextExt;
use crate::text;
use iced::alignment::Vertical;
use iced::widget::text::{IntoFragment, Wrapping};
use iced::widget::{button, column, container, row};
use iced::{Alignment, Element, Length, Padding, Pixels};

use crate::fonts::{MONO_SHAPING, mono};
use crate::icons::{self, Icon};
use crate::style;
use crate::tokens::{color, size, space};
use crate::widget;

/// One entry of [`icon_menu`].
pub struct IconMenuItem<'a, M> {
    /// The leading icon.
    pub icon: Icon,
    /// Label.
    pub label: &'a str,
    /// The key shown right-aligned (a letter that picks it while the menu is open, or a chord).
    pub key: Option<&'a str>,
    /// Action (`None` = disabled).
    pub on_press: Option<M>,
    /// Keyboard-selected.
    pub selected: bool,
}

/// A menu like [`widget::menu`] (e1, 4 px inset), with 32 px items that lead with a 16 px icon
/// (the board's New… menu).
pub fn icon_menu<'a, M: Clone + 'a>(
    width: f32,
    entries: Vec<IconMenuItem<'a, M>>,
) -> Element<'a, M> {
    let items = entries.into_iter().map(|e| {
        let fg = if e.selected {
            color::selection_icon()
        } else {
            color::text_muted()
        };
        let mut r = row![
            icons::icon(e.icon, 16.0, fg),
            text(e.label)
                .size(size::BODY)
                .wrapping(Wrapping::None)
                .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        if let Some(k) = e.key {
            r = r.push(
                text(k)
                    .size(size::KBD)
                    .font(mono())
                    .shaping(MONO_SHAPING)
                    .color(fg),
            );
        }
        button(container(r).height(Length::Fill).align_y(Vertical::Center))
            .width(Length::Fill)
            .height(32)
            .padding(Padding::from([0.0, 8.0]))
            .style(style::menu_item(e.selected, false))
            .on_press_maybe(e.on_press)
            .into()
    });
    container(column(items))
        .width(width)
        .padding(4)
        .style(style::menu)
        .into()
}

/// The pane's empty state (nothing selected, an empty vault, an empty trash): a 20/700 heading,
/// a muted 14 px paragraph and optional buttons, at most 420 px wide, centred in the pane.
pub fn pane_empty<'a, M: 'a>(
    heading: impl IntoFragment<'a>,
    body: impl IntoFragment<'a>,
    actions: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    let mut c = column![
        text(heading)
            .line_height(Pixels(26.0))
            .heading(20.0)
            .color(color::text()),
        widget::muted(body).size(size::BODY),
    ]
    .spacing(10)
    .max_width(420);
    if !actions.is_empty() {
        c = c.push(
            container(row(actions).spacing(space::S).align_y(Alignment::Center)).padding(Padding {
                top: 6.0,
                ..Padding::ZERO
            }),
        );
    }
    container(c).center(Length::Fill).into()
}

/// The list's footer line: a hairline, then mono 12 px muted text (the board's
/// "K · 214 items · Ctrl+↓ jumps a letter").
pub fn list_footer<'a, M: 'a>(line: impl IntoFragment<'a>) -> Element<'a, M> {
    column![
        widget::divider(),
        container(widget::mono_caption(line).wrapping(Wrapping::None))
            .padding(Padding::from([8.0, 12.0]))
            .width(Length::Fill)
            .clip(true),
    ]
    .into()
}

/// A count with its thousands grouped by a no-break space: `2418` → `"2 418"`.
pub fn group_count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 * 2);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('\u{a0}');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_group_by_thousands() {
        assert_eq!(group_count(0), "0");
        assert_eq!(group_count(412), "412");
        assert_eq!(group_count(2418), "2\u{a0}418");
        assert_eq!(group_count(1_000_000), "1\u{a0}000\u{a0}000");
    }

    #[test]
    fn pieces_build() {
        let _: Element<'_, ()> = icon_menu(
            260.0,
            vec![IconMenuItem {
                icon: Icon::Login,
                label: "Login",
                key: Some("L"),
                on_press: Some(()),
                selected: true,
            }],
        );
        let _: Element<'_, ()> = pane_empty("Your vault is empty", "Add one.", vec![]);
        let _: Element<'_, ()> = list_footer("K · 2 items");
    }
}
