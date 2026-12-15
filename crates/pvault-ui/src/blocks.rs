//! Page-level blocks built from the components: the right-hand pane and its header (`L-Items`),
//! section labels over cards, cards of rows, field rows, skeletons, empty states, notices, the
//! confirmation dialog, checkboxes, and the pieces of the prompt family both apps draw (titles
//! mixing fonts, the who/what block, the PIN-attempts hint).
//!
//! Every pane of the window (detail, editor, generator, import, fork, devices, keys, settings,
//! recovery, restore) is drawn with [`pane`] + [`pane_header`] + [`section`], so they share one
//! padding, one width rule and one rhythm.

use std::borrow::Cow;

use crate::rich_text;
use crate::text;
use iced::alignment::Vertical;
use iced::widget::text::{IntoFragment, Span, Wrapping};
use iced::widget::{
    Space, button as button_w, checkbox, column, container, row, scrollable, span, stack, tooltip,
};
use iced::{Alignment, Color, Element, Length, Padding, Pixels};

use crate::fonts::{mono, mono_medium, ui_bold, ui_medium};
use crate::icons::{self, Glyph, Icon};
use crate::keys::{Chord, with_keys};
use crate::style::{self, ButtonKind, Tone};
use crate::tokens::{color, layout, line, radius, size, space};
use crate::widget::{self, ButtonSize};

// --- panes ---------------------------------------------------------------------------------------

/// A right-hand pane's frame: scrolls, 24 px top/bottom and 32 px side padding (`L-Items`), at
/// most [`layout::PANE`] wide. `body` is the pane's column (header first, [`layout::PANE_GAP`]
/// between blocks).
pub fn pane_frame<'a, M: 'a>(body: impl Into<Element<'a, M>>) -> Element<'a, M> {
    scrollable(
        container(body)
            .padding(Padding::from([space::XL, space::XXL]))
            .max_width(layout::PANE)
            .width(Length::Fill),
    )
    .height(Length::Fill)
    .width(Length::Fill)
    .into()
}

/// A pane: the header, then `blocks`, [`layout::PANE_GAP`] apart, in a [`pane_frame`].
pub fn pane<'a, M: 'a>(header: Element<'a, M>, blocks: Vec<Element<'a, M>>) -> Element<'a, M> {
    pane_frame(pane_column(header, blocks))
}

/// The pane's column without the frame (for panes the caller frames, or stacks a menu on).
pub fn pane_column<'a, M: 'a>(
    header: Element<'a, M>,
    blocks: Vec<Element<'a, M>>,
) -> iced::widget::Column<'a, M> {
    let mut c = column![header]
        .spacing(layout::PANE_GAP)
        .width(Length::Fill);
    for b in blocks {
        c = c.push(b);
    }
    c
}

/// The pane header (`L-Items`): the 40 px lead (an [`icon_tile`] or a letter avatar), the 22/700
/// title over the muted 13 px meta line (both clipped, never wrapped), then the actions.
pub fn pane_header<'a, M: 'a>(
    lead: Element<'a, M>,
    heading: impl IntoFragment<'a>,
    meta: impl IntoFragment<'a>,
    actions: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    let words = column![
        widget::title(heading).wrapping(Wrapping::None),
        widget::small(meta)
            .color(color::text_muted())
            .wrapping(Wrapping::None),
    ]
    .spacing(2);
    let mut r = row![lead, container(words).width(Length::Fill).clip(true)]
        .spacing(14)
        .align_y(Alignment::Center);
    for a in actions {
        r = r.push(a);
    }
    r.into()
}

/// A tile with an icon, `px` square (40 in headers, 28 in rows): raised fill and hairline, or a
/// tone's fill and border.
pub fn icon_tile<'a, M: 'a>(ic: Icon, tone: Option<Tone>, px: f32) -> Element<'a, M> {
    let (fg, fill, edge) = match tone {
        Some(t) if t != Tone::Info => (t.color(), t.fill(), t.edge()),
        _ => (color::text_muted(), color::raised(), color::border()),
    };
    tile(ic, px, fg, fill, edge)
}

/// The accent tile (the choice a view leads with).
pub fn accent_tile<'a, M: 'a>(ic: Icon, px: f32) -> Element<'a, M> {
    tile(
        ic,
        px,
        color::selection_icon(),
        color::selection(),
        color::accent(),
    )
}

fn tile<'a, M: 'a>(ic: Icon, px: f32, fg: Color, fill: Color, edge: Color) -> Element<'a, M> {
    let r = if px >= 40.0 { radius::M } else { radius::S };
    container(icons::icon(ic, if px >= 40.0 { 20.0 } else { 16.0 }, fg))
        .width(px)
        .height(px)
        .center_x(px)
        .center_y(px)
        .style(move |_: &iced::Theme| style::boxed(Some(fill), Some(edge), r))
        .into()
}

/// A section: the 12/700 muted caps label, an optional 12 px muted note on the right ("1 URL"),
/// 10 px above its content.
pub fn section<'a, M: 'a>(
    label: &str,
    aside: Option<String>,
    content: impl Into<Element<'a, M>>,
) -> Element<'a, M> {
    let mut head = row![container(widget::section_label(label)).width(Length::Fill)]
        .align_y(Alignment::Center);
    if let Some(a) = aside {
        head = head.push(widget::caption(a).wrapping(Wrapping::None));
    }
    column![head, content.into()].spacing(10).into()
}

// --- cards of rows -------------------------------------------------------------------------------

/// A card of rows: surface, hairline, 6 px radius, hairlines between the rows. Rows bring their
/// own side padding ([`row_44`], [`setting_row`], [`field_row`]).
pub fn rows_card<'a, M: 'a>(rows: Vec<Element<'a, M>>) -> Element<'a, M> {
    let mut c = column![];
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        c = c.push(r);
        if i + 1 < n {
            c = c.push(widget::divider());
        }
    }
    container(c).width(Length::Fill).style(style::card).into()
}

/// One 44 px row of a [`rows_card`]: anything, vertically centred, 16 px side padding.
pub fn row_44<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> Element<'a, M> {
    container(content)
        .height(layout::ROW_TALL)
        .width(Length::Fill)
        .padding(Padding::from([0.0, space::L]))
        .align_y(Alignment::Center)
        .into()
}

/// A settings row: label (with an optional muted detail under it) on the left, the control on
/// the right. 44 px, taller when the detail needs it.
pub fn setting_row<'a, M: 'a>(
    label: impl IntoFragment<'a>,
    detail: Option<String>,
    control: Element<'a, M>,
) -> Element<'a, M> {
    let mut words = column![widget::body(label)].spacing(2);
    let tall = detail.is_some();
    if let Some(d) = detail {
        words = words.push(widget::caption(d));
    }
    container(
        row![container(words).width(Length::Fill), control]
            .spacing(space::L)
            .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .height(if tall {
        Length::Shrink
    } else {
        Length::Fixed(layout::ROW_TALL)
    })
    .padding(if tall {
        Padding::from([10.0, space::L])
    } else {
        Padding::from([0.0, space::L])
    })
    .align_y(Alignment::Center)
    .into()
}

/// One row of a field card (`L-Items`): the [`layout::FIELD_LABEL`] muted label, the value, the
/// actions; at least 48 px.
pub fn field_row<'a, M: 'a>(
    label: Element<'a, M>,
    value: Element<'a, M>,
    actions: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let right = if actions.is_some() { 8.0 } else { space::L };
    let mut r = row![
        container(label).width(layout::FIELD_LABEL),
        container(value).width(Length::Fill).clip(true),
    ]
    .spacing(space::L)
    .align_y(Alignment::Center);
    if let Some(a) = actions {
        r = r.push(a);
    }
    r = r.push(Space::new().width(0).height(40));
    container(r)
        .width(Length::Fill)
        .padding(Padding {
            top: 4.0,
            right,
            bottom: 4.0,
            left: space::L,
        })
        .into()
}

/// A concealed value in a field row: sunken, 36 px, the masked bullets or the revealed value with
/// digits and symbols coloured.
pub fn sunken_secret<'a, M: 'a>(revealed: Option<&str>) -> Element<'a, M> {
    let v: Element<'a, M> = match revealed {
        Some(v) => widget::secret_text(v, size::SUBTITLE),
        None => widget::masked(size::SUBTITLE).into(),
    };
    container(v)
        .height(36)
        .width(Length::Fill)
        .padding(Padding::from([0.0, 12.0]))
        .align_y(Vertical::Center)
        .clip(true)
        .style(style::sunken)
        .into()
}

// --- loading and empty ---------------------------------------------------------------------------

/// A skeleton bar, `w` × `h`, in `fill` (raised on the window, border on raised surfaces).
pub fn skeleton_bar<'a, M: 'a>(w: f32, h: f32, fill: Color) -> Element<'a, M> {
    container(Space::new())
        .width(w)
        .height(h)
        .style(style::fill(fill, radius::XS))
        .into()
}

/// The `i`th loading row of a list: a 24 px tile and two bars, `height` tall, 10 px side
/// padding. Widths vary by `i` so a column of them reads as a list.
pub fn skeleton_row<'a, M: 'a>(i: usize, height: f32, fill: Color) -> Element<'a, M> {
    let w = [150.0, 110.0, 180.0, 130.0, 160.0, 120.0][i % 6];
    container(
        row![
            container(Space::new())
                .width(24)
                .height(24)
                .style(style::fill(fill, radius::S)),
            column![
                skeleton_bar(w, 10.0, fill),
                skeleton_bar(w * 0.6, 8.0, fill)
            ]
            .spacing(6)
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .height(height)
    .width(Length::Fill)
    .padding(Padding::from([0.0, 10.0]))
    .align_y(Vertical::Center)
    .into()
}

/// A card of three loading rows (a list in a pane that is loading).
pub fn skeleton_card<'a, M: 'a>() -> Element<'a, M> {
    rows_card(
        (0..3)
            .map(|i| skeleton_row(i, layout::ROW_TALL, color::raised()))
            .collect(),
    )
}

/// An empty state (or a message in a list's place): an optional mark, the 16/700 heading in
/// `heading_color`, then the body.
pub fn empty_state<'a, M: 'a>(
    mark: Option<Element<'a, M>>,
    heading: impl IntoFragment<'a>,
    heading_color: Color,
    body: Element<'a, M>,
) -> Element<'a, M> {
    let mut head = row![].spacing(10).align_y(Alignment::Center);
    if let Some(m) = mark {
        head = head.push(m);
    }
    head = head.push(
        text(heading)
            .size(size::SUBTITLE)
            .line_height(Pixels(line::SUBTITLE))
            .font(ui_bold())
            .color(heading_color),
    );
    column![head, body].spacing(space::S).into()
}

// --- notices -------------------------------------------------------------------------------------

/// A multi-line notice (`L-Unlock`'s "Can't reach the server", `L-Prompts`' low-retries panel):
/// the tone's fill and border, the glyph, the bold heading in the tone's colour (if any), then the
/// lines.
pub fn notice<'a, M: 'a>(
    tone: Tone,
    heading: &'a str,
    lines: Vec<Element<'a, M>>,
) -> Element<'a, M> {
    let glyph = icons::glyph(tone.glyph(), 16.0, tone.color());
    if heading.is_empty() {
        return container(
            row![glyph, column(lines).spacing(6).width(Length::Fill)].spacing(space::M),
        )
        .padding(space::M)
        .width(Length::Fill)
        .style(style::banner(tone))
        .into();
    }
    container(
        column![
            row![
                glyph,
                text(heading)
                    .size(size::BODY)
                    .font(ui_bold())
                    .color(tone.color())
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            column(lines).spacing(6)
        ]
        .spacing(10),
    )
    .padding(14)
    .width(Length::Fill)
    .style(style::banner(tone))
    .into()
}

/// 13/19 body text for notices and explanations.
pub fn note<'a>(s: impl IntoFragment<'a>) -> iced::widget::Text<'a> {
    widget::small(s).line_height(Pixels(19.0))
}

/// Mixed text at 13/19 from spans ([`plain`], [`mono_span`], [`command_span`], bold).
pub fn spans<'a, M: 'a>(parts: Vec<Span<'a>>) -> Element<'a, M> {
    rich_text(parts)
        .size(size::SMALL)
        .line_height(Pixels(19.0))
        .width(Length::Fill)
        .into()
}

/// A plain span.
pub fn plain<'a>(s: impl Into<Cow<'a, str>>) -> Span<'a> {
    span(s.into()).color(color::text())
}

/// A bold span.
pub fn bold<'a>(s: impl Into<Cow<'a, str>>) -> Span<'a> {
    span(s.into()).font(ui_bold()).color(color::text())
}

/// A mono span (hosts, durations, counts, program names).
pub fn mono_span<'a>(s: impl Into<Cow<'a, str>>) -> Span<'a> {
    span(s.into()).font(mono()).color(color::text())
}

/// A muted mono span (a command to run).
pub fn command_span<'a>(s: impl Into<Cow<'a, str>>) -> Span<'a> {
    span(s.into()).font(mono()).color(color::text_muted())
}

/// A banner whose body mixes fonts: the box of [`widget::banner`], with spans for the body.
pub fn banner_spans<'a, M: 'a>(
    tone: Tone,
    lead: &'a str,
    body: Vec<Span<'a>>,
    action: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let mut all = Vec::new();
    if !lead.is_empty() {
        all.push(span(lead).font(ui_bold()).color(tone.color()));
        all.push(span(" "));
    }
    all.extend(body);
    let mut r = row![
        icons::glyph(tone.glyph(), 16.0, tone.color()),
        container(spans(all)).width(Length::Fill)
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

// --- controls ------------------------------------------------------------------------------------

/// A 32 px button with a leading 16 px icon (Print, Add key …) and an optional key hint; same
/// box and states as [`widget::button`].
pub fn button_with_icon<'a, M: Clone + 'a>(
    ic: Icon,
    label: impl IntoFragment<'a>,
    kind: ButtonKind,
    hint: Option<&'a str>,
    on_press: Option<M>,
) -> Element<'a, M> {
    let enabled = on_press.is_some();
    let fg = match (kind, enabled) {
        (_, false) => color::text_disabled(),
        (ButtonKind::Primary, true) => color::on_accent(),
        (ButtonKind::Danger, true) => color::on_danger(),
        (ButtonKind::DangerOutline, true) => color::danger(),
        _ => color::text(),
    };
    let mut r = row![
        icons::icon(ic, 16.0, fg),
        text(label)
            .size(size::BODY)
            .font(
                if matches!(kind, ButtonKind::Primary | ButtonKind::Danger) {
                    ui_bold()
                } else {
                    ui_medium()
                }
            )
            .wrapping(Wrapping::None)
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    if let Some(h) = hint {
        let (fill, c) = match (kind, enabled) {
            (ButtonKind::Primary, true) => (color::kbd_on_accent(), color::on_accent()),
            (_, true) => (color::border(), color::text_muted()),
            (_, false) => (color::raised(), color::text_disabled()),
        };
        r = r.push(widget::kbd_styled(h, fill, c));
    }
    crate::kreatura::cut_button(
        button_w(container(r).height(Length::Fill).align_y(Alignment::Center))
            .height(layout::BUTTON)
            .padding(Padding {
                top: 0.0,
                right: if hint.is_some() { 8.0 } else { 12.0 },
                bottom: 0.0,
                left: 10.0,
            })
            .style(style::button(kind))
            .on_press_maybe(on_press),
        kind,
        enabled,
        false,
    )
}

/// A 32 px secondary button holding only an icon (the pane header's More).
pub fn icon_button_secondary<'a, M: Clone + 'a>(ic: Icon, on_press: Option<M>) -> Element<'a, M> {
    let fg = if on_press.is_some() {
        color::text()
    } else {
        color::text_disabled()
    };
    button_w(
        container(icons::icon(ic, 18.0, fg))
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    )
    .width(layout::ICON_BUTTON)
    .height(layout::ICON_BUTTON)
    .padding(0)
    .style(style::button(ButtonKind::Secondary))
    .on_press_maybe(on_press)
    .into()
}

/// A tooltip in the menu's look (raised, e2), below its control.
pub fn tip<'a, M: 'a>(
    content: impl Into<Element<'a, M>>,
    label: impl IntoFragment<'a>,
) -> Element<'a, M> {
    tooltip(
        content,
        container(widget::small(label))
            .padding(Padding::from([4.0, 8.0]))
            .style(style::menu),
        tooltip::Position::Bottom,
    )
    .into()
}

/// A tooltip showing a key hint ("Ctrl+G"), below its control.
pub fn tip_key<'a, M: 'a>(
    content: impl Into<Element<'a, M>>,
    label: &'a str,
    keys: &'a str,
) -> Element<'a, M> {
    tooltip(
        content,
        container(
            row![widget::small(label), widget::kbd(keys)]
                .spacing(space::S)
                .align_y(Alignment::Center),
        )
        .padding(Padding::from([4.0, 8.0]))
        .style(style::menu),
        tooltip::Position::Bottom,
    )
    .into()
}

/// A checkbox (`L-Prompts`): 18 px box, 10 px to its 14 px label. `on_toggle: None` = disabled.
pub fn check<'a, M: 'a>(
    label: impl IntoFragment<'a>,
    on: bool,
    on_toggle: Option<impl Fn(bool) -> M + 'a>,
) -> Element<'a, M> {
    checkbox(on)
        .label(label)
        .size(18)
        .spacing(10)
        .text_size(size::BODY)
        .font(crate::fonts::ui())
        .style(style::checkbox)
        .on_toggle_maybe(on_toggle)
        .into()
}

/// A search field: the search icon, the input (the caller's, with its id and handlers), and an
/// optional key hint at the right. The input keeps its own focus border.
pub fn search_field<'a, M: Clone + 'a>(
    input: crate::UiInput<'a, M>,
    hint: Option<&'a str>,
) -> Element<'a, M> {
    let mut over = row![
        icons::icon(Icon::Search, 16.0, color::text_muted()),
        Space::new().width(Length::Fill),
    ]
    .align_y(Alignment::Center);
    if let Some(h) = hint {
        over = over.push(widget::kbd(h));
    }
    stack![
        crate::kreatura::focus_frame(input.into_inner().padding(Padding {
            top: 7.0,
            right: if hint.is_some() { 64.0 } else { 10.0 },
            bottom: 7.0,
            left: 34.0,
        })),
        container(over)
            .height(layout::FIELD)
            .width(Length::Fill)
            .padding(Padding {
                top: 0.0,
                right: 8.0,
                bottom: 0.0,
                left: 10.0,
            })
            .align_y(Vertical::Center),
    ]
    .into()
}

/// A 1 px vertical hairline the height of its parent (a pane's edge).
pub fn vline<'a, M: 'a>() -> Element<'a, M> {
    container(Space::new())
        .width(1)
        .height(Length::Fill)
        .style(style::fill(color::border(), 0.0))
        .into()
}

/// A compact segmented control (12 px, 26 px tall), as for URL match rules in `L-Items`. With
/// `on_press: None` the segments are read-only and draw exactly like active ones.
pub fn segmented_compact<'a, M, I>(items: I) -> Element<'a, M>
where
    M: Clone + 'a,
    I: IntoIterator<Item = (&'a str, bool, Option<M>)>,
{
    let sel_fill = color::selection_fill();
    let segs = items.into_iter().map(move |(label, selected, on_press)| {
        let words = container(
            text(label)
                .size(size::CAPTION)
                .font(ui_medium())
                .wrapping(Wrapping::None),
        )
        .height(Length::Fill)
        .align_y(Vertical::Center);
        match on_press {
            Some(m) => button_w(words)
                .height(26)
                .padding(Padding::from([0.0, 9.0]))
                .style(style::segment(selected))
                .on_press(m)
                .into(),
            None => container(words)
                .height(26)
                .padding(Padding::from([0.0, 9.0]))
                .style(move |_: &iced::Theme| {
                    let (fill, fg) = if selected {
                        (sel_fill, color::on_selection())
                    } else {
                        (Color::TRANSPARENT, color::text_muted())
                    };
                    container::Style {
                        text_color: Some(fg),
                        ..style::boxed(Some(fill), None, radius::XS)
                    }
                })
                .into(),
        }
    });
    container(row(segs)).padding(2).style(style::sunken).into()
}

/// How the matcher treats a sample URL in a preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// Offered.
    Offered,
    /// Only as "a login for another subdomain" (needs a deliberate action).
    Sibling,
    /// Not offered.
    NotOffered,
}

/// The read-only "Offered on / Not offered on" preview of one URL entry (`L-Items`), from the
/// core matcher's answers: green box, neutral box, and the attention box for siblings. `None`
/// when there's nothing to show.
pub fn url_preview<'a, M: 'a>(preview: &[(String, Offer)]) -> Option<Element<'a, M>> {
    if preview.is_empty() {
        return None;
    }
    let group = |o: Offer| -> Vec<String> {
        preview
            .iter()
            .filter(|(_, m)| *m == o)
            .map(|(x, _)| x.clone())
            .collect()
    };
    let boxed = |mark: Element<'a, M>,
                 word: &'static str,
                 head: Color,
                 urls: Vec<String>,
                 fg: Color,
                 fill: Color,
                 edge: Color|
     -> Element<'a, M> {
        let mut c = column![
            row![
                mark,
                text(word).size(size::CAPTION).font(ui_bold()).color(head)
            ]
            .spacing(6)
            .align_y(Alignment::Center)
        ]
        .spacing(5);
        for x in urls {
            c = c.push(
                container(widget::host(x).color(fg).wrapping(Wrapping::None))
                    .width(Length::Fill)
                    .clip(true),
            );
        }
        container(c)
            .padding(Padding::from([10.0, 12.0]))
            .width(Length::Fill)
            .style(move |_: &iced::Theme| style::boxed(Some(fill), Some(edge), radius::S))
            .into()
    };
    let mut r = row![].spacing(space::M);
    let offered = group(Offer::Offered);
    if !offered.is_empty() {
        r = r.push(boxed(
            icons::glyph(Glyph::Safe, 12.0, color::safe()),
            "Offered on",
            color::safe(),
            offered,
            color::text(),
            color::safe_bg(),
            color::safe_border(),
        ));
    }
    let not = group(Offer::NotOffered);
    if !not.is_empty() {
        r = r.push(boxed(
            icons::icon(Icon::Close, 12.0, color::text_muted()),
            "Not offered on",
            color::text_muted(),
            not,
            color::text_muted(),
            color::bg(),
            color::border(),
        ));
    }
    let mut c = column![r].spacing(space::M);
    let sib = group(Offer::Sibling);
    if !sib.is_empty() {
        c = c.push(boxed(
            icons::glyph(Glyph::Triangle, 12.0, color::attention()),
            "Only as \u{201c}a login for another subdomain\u{201d} on",
            color::attention(),
            sib,
            color::text(),
            color::attention_bg(),
            color::attention_border(),
        ));
    }
    Some(c.into())
}

// --- dialogs -------------------------------------------------------------------------------------

/// A confirmation dialog (the `L-Components` dialog anatomy): optional mono context line, the
/// 16/700 question, body lines, then the way back (secondary, `Esc`) and the action (`kind`,
/// `Enter`). Put it in a [`widget::modal`]; [`confirm`] does both and binds the keys.
pub fn confirm_dialog<'a, M: Clone + 'a>(
    context: impl IntoFragment<'a>,
    heading: impl IntoFragment<'a>,
    lines: Vec<Element<'a, M>>,
    back: (&'a str, M),
    action: (&'a str, ButtonKind, Option<M>),
) -> Element<'a, M> {
    let (back_label, back_msg) = back;
    let (label, kind, msg) = action;
    let body = column![
        column(lines).spacing(space::S),
        widget::dialog_actions(
            None,
            vec![
                widget::button(
                    back_label,
                    ButtonKind::Secondary,
                    ButtonSize::Dialog,
                    Some("Esc"),
                    Some(back_msg)
                )
                .into(),
                // Disabled, never busy, while the call runs: a step-up prompt may take over.
                widget::button(label, kind, ButtonSize::Dialog, Some("Enter"), msg).into(),
            ],
        ),
    ]
    .spacing(20);
    widget::dialog(context, heading, body, None)
}

/// `base` with a [`confirm_dialog`] on a scrim; Esc goes back, Enter (when enabled) acts.
pub fn confirm<'a, M: Clone + 'a>(
    base: Element<'a, M>,
    context: impl IntoFragment<'a>,
    heading: impl IntoFragment<'a>,
    lines: Vec<Element<'a, M>>,
    back: (&'a str, M),
    action: (&'a str, ButtonKind, Option<M>),
) -> Element<'a, M> {
    let mut keys = vec![(Chord::Escape, back.1.clone())];
    if let Some(m) = &action.2 {
        keys.push((Chord::Enter, m.clone()));
    }
    with_keys(
        widget::modal(base, confirm_dialog(context, heading, lines, back, action)),
        keys,
    )
}

// --- prompt pieces -------------------------------------------------------------------------------

/// A 16/700 dialog title mixing UI text and mono names (program, key): `(text, mono)` parts;
/// muted on the working dialog.
pub fn rich_title<'a, M: 'a>(parts: Vec<(String, bool)>, working: bool) -> Element<'a, M> {
    let fg = if working {
        color::text_muted()
    } else {
        color::text()
    };
    let spans: Vec<Span<'a>> = parts
        .into_iter()
        .map(|(s, mono)| {
            span(s)
                .font(if mono { mono_medium() } else { ui_bold() })
                .color(fg)
        })
        .collect();
    rich_text(spans)
        .size(size::SUBTITLE)
        .line_height(Pixels(line::SUBTITLE))
        .width(Length::Fill)
        .into()
}

/// A plain 16/700 dialog title (muted on the working dialog).
pub fn plain_title<'a, M: 'a>(s: impl Into<String>, working: bool) -> Element<'a, M> {
    rich_title(vec![(s.into(), false)], working)
}

/// The sunken who/what block of an approval: `label_width` px muted labels, 8 px between rows.
pub fn kv_block<'a, M: 'a>(
    label_width: f32,
    rows: Vec<(&'a str, Element<'a, M>)>,
) -> Element<'a, M> {
    let col = column(rows.into_iter().map(|(k, v)| {
        row![
            container(widget::small(k).color(color::text_muted())).width(label_width),
            container(v).width(Length::Fill),
        ]
        .spacing(space::M)
        .into()
    }))
    .spacing(space::S);
    container(col)
        .padding(Padding::from([12.0, 14.0]))
        .width(Length::Fill)
        .style(style::sunken)
        .into()
}

/// A value in the who/what block: mono 13, wrapping (paths and fingerprints are shown in full).
pub fn kv_mono<'a, M: 'a>(s: String) -> Element<'a, M> {
    widget::mono(s).size(size::SMALL).into()
}

/// A value in the who/what block: UI text 13.
pub fn kv_text<'a, M: 'a>(s: String) -> Element<'a, M> {
    widget::small(s).color(color::text()).into()
}

/// A keyring approval's access sentence as the "Access" value (D62): each kind of access on its
/// own wrapping line, the scope ("for the asking connections only, …") muted under them, and,
/// when the daemon changed the prompt in place, a muted "Updated: more requests joined" line.
/// All of the daemon's text is shown; only the "; " separators become line breaks.
pub fn keyring_access_value<'a, M: 'a>(access: &str, updated: bool) -> Element<'a, M> {
    let (parts, scope) = crate::daemon_text::keyring_parts(access);
    let mut col = column(
        parts
            .into_iter()
            .map(|p| kv_text(p.to_owned()))
            .collect::<Vec<_>>(),
    )
    .spacing(2);
    if let Some(scope) = scope {
        col = col.push(widget::caption(scope.to_owned()));
    }
    if updated {
        col =
            col.push(widget::caption("Updated: more requests joined").color(color::accent_text()));
    }
    col.width(Length::Fill).into()
}

/// "Once · every request asks again": the scope, then a muted note.
pub fn scope_line<'a, M: 'a>((scope, note): (&'static str, &'static str)) -> Element<'a, M> {
    let spans: Vec<Span<'a>> = vec![
        span(scope).color(color::text()),
        span(note).color(color::text_muted()),
    ];
    rich_text(spans).size(size::SMALL).into()
}

/// "8 attempts left before the key locks its PIN": attention (glyph + colour) at 3 or fewer.
pub fn attempts_hint<'a, M: 'a>(n: u8) -> Element<'a, M> {
    let rest = format!(
        " attempt{} left before the key locks its PIN",
        if n == 1 { "" } else { "s" }
    );
    if n <= 3 {
        let spans: Vec<Span<'a>> = vec![
            span(n.to_string()).font(mono_medium()),
            span(rest).font(ui_bold()),
        ];
        row![
            icons::glyph(Glyph::Attention, 12.0, color::attention()),
            rich_text(spans)
                .size(size::CAPTION)
                .color(color::attention())
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into()
    } else {
        let spans: Vec<Span<'a>> = vec![
            span(n.to_string()).font(mono_medium()).color(color::text()),
            span(rest).color(color::text_muted()),
        ];
        rich_text(spans).size(size::CAPTION).into()
    }
}

/// The attention panel of the low-retries prompt: a [`notice`] whose text has a bold run in the
/// middle.
pub fn attention_panel<'a, M: 'a>(parts: Vec<Span<'a>>) -> Element<'a, M> {
    notice(
        Tone::Attention,
        "",
        vec![
            rich_text(parts)
                .size(size::SMALL)
                .color(color::text())
                .width(Length::Fill)
                .into(),
        ],
    )
}

/// A footer key chip and its word ("Enter fill"), clickable when `on_press` is set. `accent` =
/// the primary chip.
pub fn key_chip<'a, M: Clone + 'a>(
    key: &'a str,
    label: &'a str,
    accent: bool,
    on_press: Option<M>,
) -> Element<'a, M> {
    let (fill, fg) = if accent {
        (color::accent(), color::on_accent())
    } else {
        (color::border(), color::text())
    };
    let word = text(label)
        .size(size::CAPTION)
        .font(if accent {
            ui_medium()
        } else {
            crate::fonts::ui()
        })
        .color(if accent {
            color::text()
        } else {
            color::text_muted()
        });
    button_w(
        row![widget::kbd_styled(key, fill, fg), word]
            .spacing(6)
            .align_y(Alignment::Center),
    )
    .padding(0)
    .style(style::bare)
    .on_press_maybe(on_press)
    .into()
}
