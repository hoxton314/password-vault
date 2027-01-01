//! The prompt family's new members (design v3, `L-Prompts2`, and `W-Windows` "Approval · PIN +
//! touch"), shared by the window's prompts (`pvault-desktop`) and the prompt window
//! (`pvault-picker --prompt-overlay`): the batched approval's item rows, the pairing steps and
//! codes, the verify prompt's hint line, and the Windows approval's step row.
//!
//! Display only: nothing here decides what an answer is. Text from the daemon is passed in already
//! cleaned by the caller.

use crate::rich_text;
use crate::text;
use iced::widget::text::Span;
use iced::widget::{Space, column, container, row, span};
use iced::{Alignment, Element, Length, Padding};

use crate::daemon_text::BatchRow;
use crate::widget::{self, ButtonSize, StepState};
use crate::{ButtonKind, color, radius, size, space, style};

// --- batched keyring approval (cards 3–5) ---------------------------------------------------------

/// The banner over a batch the daemon changed in place (D62). The touch covers what joined only
/// once a UI confirmed showing it, which the UIs do as soon as it is on screen.
pub const JOINED_NOTE: &str = "Updated: more requests joined. One touch still answers all of them.";

/// "read × 3": the access word and, for more than one item, the count.
pub fn access_count(access_word: &str, count: Option<u32>) -> String {
    match count {
        Some(n) if n > 1 => format!("{access_word} \u{d7} {n}"),
        _ => access_word.to_owned(),
    }
}

/// "Touch your key to allow all 3" / "Touch your key to allow".
pub fn touch_to_allow(count: Option<u32>) -> String {
    match count {
        Some(n) if n > 1 => format!("Touch your key to allow all {n}"),
        _ => "Touch your key to allow".to_owned(),
    }
}

/// The batch's rows in a sunken box (hairlines between rows): the label in mono, and on the right
/// the kind of access (when `show_verb`, i.e. the batch mixes kinds) or "joined just now" in
/// accent on the touch-panel fill for what the daemon added since the last content.
pub fn batch_block<'a, M: 'a>(
    rows: &[BatchRow],
    joined: &[bool],
    show_verb: bool,
) -> Element<'a, M> {
    let n = rows.len();
    let mut col = column![];
    for (i, r) in rows.iter().enumerate() {
        let new = joined.get(i).copied().unwrap_or(false);
        // Security review: in a mixed batch the verb stays next to the joined marker ("delete ·
        // joined just now"), so what joined says what it does, not only the title.
        let joined_mark = || {
            text("joined just now")
                .size(size::CAPTION)
                .color(color::accent_hover())
        };
        let note: Option<Element<'a, M>> = match (new, show_verb) {
            (true, true) => Some(
                row![widget::caption(format!("{} \u{b7}", r.verb)), joined_mark()]
                    .spacing(4)
                    .align_y(Alignment::Center)
                    .into(),
            ),
            (true, false) => Some(joined_mark().into()),
            (false, true) => Some(widget::caption(r.verb).into()),
            (false, false) => None,
        };
        let label = widget::mono(r.label.clone())
            .size(size::SMALL)
            .color(if r.more {
                color::text_muted()
            } else {
                color::text()
            })
            .width(Length::Fill);
        let mut line = row![label].spacing(10).align_y(Alignment::Center);
        if let Some(note) = note {
            line = line.push(note);
        }
        col = col.push(
            container(line)
                .padding(Padding::from([7.0, 12.0]))
                .width(Length::Fill)
                .style(move |_: &iced::Theme| {
                    style::boxed(new.then_some(color::touch_panel()), None, 0.0)
                }),
        );
        if i + 1 < n {
            col = col.push(widget::divider());
        }
    }
    container(col)
        .width(Length::Fill)
        .style(|_: &iced::Theme| {
            style::boxed(Some(color::sunken()), Some(color::border()), radius::S)
        })
        .into()
}

// --- master-password confirmation (card 14) -------------------------------------------------------

/// A loosened setting's value change as the board writes it: "15 min → 1 h".
pub fn change_text(from: &str, to: &str) -> String {
    format!("{from} \u{2192} {to}")
}

/// Card 14: the settings a confirmation loosens, one row each in a sunken box: the setting on the
/// left (mono), "from → to" on the right in the attention colour. `rows` are (label, change
/// text), already cleaned by the caller; nothing is drawn for an empty list.
pub fn changes_block<'a, M: 'a>(rows: &[(String, String)]) -> Option<Element<'a, M>> {
    if rows.is_empty() {
        return None;
    }
    let n = rows.len();
    let mut col = column![];
    for (i, (label, change)) in rows.iter().enumerate() {
        col = col.push(
            container(
                row![
                    widget::mono(label.clone())
                        .size(size::SMALL)
                        .color(color::text())
                        .width(Length::Fill),
                    text(change.clone())
                        .size(size::CAPTION)
                        .color(color::attention()),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([7.0, 12.0]))
            .width(Length::Fill),
        );
        if i + 1 < n {
            col = col.push(widget::divider());
        }
    }
    Some(
        container(col)
            .width(Length::Fill)
            .style(|_: &iced::Theme| {
                style::boxed(Some(color::sunken()), Some(color::border()), radius::S)
            })
            .into(),
    )
}

// --- pairing (cards 6–8) --------------------------------------------------------------------------

/// The pairing stage as "1 of 3" (code), "2 of 3" (touch), "3 of 3" (code 2); "" for a stage this
/// UI doesn't know.
pub fn pair_step(stage: u8) -> &'static str {
    match stage {
        1 => "1 of 3",
        2 => "2 of 3",
        3 => "3 of 3",
        _ => "",
    }
}

/// The hint under the pairing code field: the browser's codes are Crockford base32 (the daemon
/// also reads a typed look-alike as the right character).
pub const PAIR_CODE_HINT: &str = "Letters I, L, O and U are never used";

/// A 6-character pairing code shown as `K7P2 Q7` (4, a space, the rest), for code 2. The space is
/// display only.
pub fn pair_code_display(code: &str) -> String {
    if code.chars().count() > 4 {
        let split = code.char_indices().nth(4).map_or(code.len(), |(i, _)| i);
        format!("{} {}", &code[..split], &code[split..])
    } else {
        code.to_owned()
    }
}

/// "Expires in 4:21": a pairing prompt's footer (it is refused when the time runs out).
pub fn expires_line(seconds_left: i64) -> String {
    let s = seconds_left.max(0);
    format!("Expires in {}:{:02}", s / 60, s % 60)
}

/// The note under code 2 (pairing v2.2): only a code this app showed is the real one.
pub const SHOW_CODE_NOTE: &str =
    "If no Password Vault window asked you for a code, something else is answering. Cancel.";

/// Code 2 for the owner to type into the browser: a sunken box, "Type this in your browser" and
/// the code at 40 px in mono (digits coloured, so `0` and `O` can't be mixed up).
pub fn big_code<'a, M: 'a>(code: &str) -> Element<'a, M> {
    container(
        column![
            widget::caption("Type this in your browser"),
            widget::secret_text(&pair_code_display(code), 40.0),
        ]
        .spacing(6),
    )
    .padding(space::L)
    .width(Length::Fill)
    .style(|_: &iced::Theme| style::boxed(Some(color::sunken()), Some(color::border()), radius::S))
    .into()
}

// --- verify it's you (cards 10–13) and unlock (cards 1–2) ---------------------------------------

/// "Quick-unlock PIN (no master password until reboot) · optional".
pub fn optional_label<'a, M: 'a>(label: &'a str) -> Element<'a, M> {
    rich_text(vec![
        span(label).color(color::text_muted()),
        span(" \u{b7} optional").color(color::text_subtle()),
    ] as Vec<Span<'a>>)
    .size(size::CAPTION)
    .into()
}

/// The verify prompt asks for the master password because the PIN stopped being accepted (the
/// daemon's error says why: the limit was reached, the record expired…), not because the last
/// master password was wrong.
pub fn verify_pin_gone(master_password: bool, error: Option<&str>) -> bool {
    master_password && error.is_some_and(|e| !e.starts_with("Wrong "))
}

/// "3 tries left" / "1 try left".
fn tries(n: u32) -> String {
    format!("{n} {} left", if n == 1 { "try" } else { "tries" })
}

/// The line under the verify prompt's field and whether it is an error: "Wrong PIN · 3 tries
/// left, then the master password" (danger), "4 tries left, then the master password" (muted), or
/// the daemon's error. `None` when there is nothing to say (the PIN-gone error is a banner, see
/// [`verify_pin_gone`]).
pub fn verify_hint(
    pin_mode: bool,
    error: Option<&str>,
    attempts: Option<u32>,
) -> Option<(String, bool)> {
    let then = |n| format!("{}, then the master password", tries(n));
    match (pin_mode, error, attempts) {
        (true, Some(e), Some(n)) => Some((
            format!("{} \u{b7} {}", e.trim_end_matches('.'), then(n)),
            true,
        )),
        (true, Some(e), None) => Some((e.to_owned(), true)),
        (true, None, Some(n)) => Some((then(n), false)),
        (true, None, None) => None,
        (false, Some(e), _) if !verify_pin_gone(true, Some(e)) => Some((e.to_owned(), true)),
        (false, _, _) => None,
    }
}

/// Height of a field's label line that carries the other way in ([`field_head`]).
pub const FIELD_HEAD: f32 = 20.0;

/// A credential field's label line: the label, and on the right the other way in ("Use master
/// password instead"), if there is one. It sits here and not on the action row: beside two dialog
/// buttons with key hints it is too wide for the dialog and was drawn over Deny.
pub fn field_head<'a, M: 'a>(label: &'a str, alt: Option<Element<'a, M>>) -> Element<'a, M> {
    let Some(alt) = alt else {
        return widget::caption(label).into();
    };
    row![widget::caption(label).width(Length::Fill), alt]
        .spacing(space::S)
        .height(FIELD_HEAD)
        .align_y(Alignment::Center)
        .into()
}

/// A field's hint line: 12 px, danger or muted.
pub fn hint_line<'a, M: 'a>(s: String, danger: bool) -> Element<'a, M> {
    text(s)
        .size(size::CAPTION)
        .color(if danger {
            color::danger()
        } else {
            color::text_muted()
        })
        .into()
}

// --- Windows: every approval asks PIN + touch (W-Windows) ---------------------------------------

/// The step row's label.
pub const WINDOWS_STEP: &str = "Key PIN, then touch \u{b7} Windows asks";
/// The note under it.
pub const WINDOWS_NOTE: &str = "Windows has no separate approval key, so every approval asks the \
                                key's PIN and a touch, in Windows' own dialog.";

/// The bottom of an approval on Windows: the "Key PIN, then touch · Windows asks" step, the note,
/// and the one control, `deny` (Esc). A click can only deny; Windows' dialog asks the PIN and the
/// touch that approve.
pub fn windows_pin_touch<'a, M: Clone + 'a>(deny: &'a str, on_deny: Option<M>) -> Element<'a, M> {
    column![
        widget::step_list(vec![widget::step_row(StepState::Waiting, WINDOWS_STEP)]),
        widget::caption(WINDOWS_NOTE),
        row![
            Space::new().width(Length::Fill),
            widget::button(
                deny,
                ButtonKind::Secondary,
                ButtonSize::Dialog,
                Some("Esc"),
                on_deny,
            ),
        ],
    ]
    .spacing(space::M)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        assert_eq!(access_count("read", Some(3)), "read \u{d7} 3");
        assert_eq!(access_count("read", Some(1)), "read");
        assert_eq!(touch_to_allow(Some(4)), "Touch your key to allow all 4");
        assert_eq!(touch_to_allow(None), "Touch your key to allow");
        assert_eq!(pair_code_display("K7P2Q7"), "K7P2 Q7");
        assert_eq!(pair_code_display("K7P"), "K7P");
        assert_eq!(expires_line(261), "Expires in 4:21");
        assert_eq!(expires_line(-3), "Expires in 0:00");
        assert_eq!(pair_step(2), "2 of 3");
    }

    #[test]
    fn change_rows() {
        assert_eq!(change_text("15 min", "1 h"), "15 min \u{2192} 1 h");
        assert!(changes_block::<()>(&[]).is_none());
        assert!(
            changes_block::<()>(&[("Lock after idle".into(), change_text("15 min", "1 h"))])
                .is_some()
        );
    }

    #[test]
    fn verify_lines() {
        assert_eq!(
            verify_hint(true, Some("Wrong PIN."), Some(3)),
            Some((
                "Wrong PIN \u{b7} 3 tries left, then the master password".into(),
                true
            ))
        );
        assert_eq!(
            verify_hint(true, None, Some(1)),
            Some(("1 try left, then the master password".into(), false))
        );
        assert_eq!(
            verify_hint(false, Some("Wrong master password."), None),
            Some(("Wrong master password.".into(), true))
        );
        let gone = "Quick unlock is off until you enter the master password.";
        assert!(verify_pin_gone(true, Some(gone)));
        assert!(!verify_pin_gone(true, Some("Wrong master password.")));
        assert_eq!(verify_hint(false, Some(gone), None), None);
    }

    #[test]
    fn blocks_build() {
        let rows =
            crate::daemon_text::batch_rows("read 2 items: \u{201c}a\u{201d}, +1 more; for x");
        let _: Element<'_, ()> = batch_block(&rows, &[false, true], true);
        let _: Element<'_, ()> = big_code("S6WMNB");
        let _: Element<'_, ()> = windows_pin_touch("Deny", Some(()));
        let _: Element<'_, ()> = optional_label("Quick-unlock PIN");
    }
}
