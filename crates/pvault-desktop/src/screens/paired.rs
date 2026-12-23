//! Settings → "Paired browsers" (D65, TM-R42): the browser extensions paired with this daemon
//! ([`Request::ListPairedBrowsers`]), each with its label (the extension's own claim, a hint),
//! its key fingerprint, when it was paired and last used, and Remove
//! ([`Request::RemovePairedBrowser`], after a confirmation): the daemon closes that browser's
//! session at once. The list reloads on [`Event::PairedBrowsersChanged`]. While the daemon's
//! pairing cool-down runs ([`Request::PairingCooldown`]: too many failed pairings, TM-R42), the
//! section says so ([`cooldown_line`]).
//!
//! Drawn as design v3 board 12 ("Paired browsers"): a row per browser (label, key fingerprint,
//! when; Remove), the empty state, and the cool-down as an attention line under the card.

use iced::widget::{column, container};
use pvault_ui::text;
use std::time::{Duration, Instant};

use iced::{Element, Length, Padding};
use pvault_native::ipc::{ErrorCode, Event, PairedBrowserView, Reply, Request};
use pvault_ui::fonts::ui_medium;
use pvault_ui::v3_settings as v3;
use pvault_ui::widget as ui;
use pvault_ui::{ButtonKind, Glyph, color, size, space};

use super::parts::{self, button};
use crate::ipc::{Effect, Outcome};
use crate::widgets::{Toast, fmt_time};

/// What the empty list says.
pub const EMPTY: &str =
    "No browsers paired. Pair from the extension: Use the desktop app on this computer.";

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Load the list.
    List,
    /// Remove one.
    Remove,
    /// The pairing cool-down (alongside [`Op::List`]; doesn't make the screen busy).
    Cooldown,
}

/// State.
#[derive(Debug, Default)]
pub struct State {
    /// The list, once loaded (most recently used first, as the daemon sends it).
    pub list: Option<Vec<PairedBrowserView>>,
    /// Why the list couldn't load.
    pub error: Option<String>,
    /// The running call.
    pub busy: Option<Op>,
    /// The list changed while a call ran: load again when it ends.
    pub stale: bool,
    /// Waiting for confirmation: remove this pairing id.
    pub confirm: Option<String>,
    /// The daemon's pairing cool-down ends then (`None`: pairing is allowed, or an older daemon).
    pub cooldown_until: Option<Instant>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Ask before removing (the pairing id).
    AskRemove(String),
    /// Confirmed.
    Confirm,
    /// Close the question.
    Escape,
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// Loads (or reloads) the list.
pub fn load(s: &mut State) -> Effect<Msg> {
    s.busy = Some(Op::List);
    s.stale = false;
    Effect::call(Request::ListPairedBrowsers, |o| Msg::Reply(Op::List, o))
        .and(Effect::call(Request::PairingCooldown, |o| {
            Msg::Reply(Op::Cooldown, o)
        }))
}

/// What the section says during the pairing cool-down, `remaining_s` seconds before it ends (as
/// the extension's pairing page says it).
pub fn cooldown_line(remaining_s: u64) -> String {
    format!(
        "Too many pairing attempts; try again in {} min",
        remaining_s.div_ceil(60).max(1)
    )
}

fn find<'a>(s: &'a State, id: &str) -> Option<&'a PairedBrowserView> {
    s.list.iter().flatten().find(|b| b.id == id)
}

/// Update.
pub fn update(s: &mut State, msg: Msg) -> Effect<Msg> {
    match msg {
        Msg::AskRemove(id) => {
            if s.busy.is_none() && find(s, &id).is_some() {
                s.confirm = Some(id);
            }
        }
        Msg::Confirm => {
            if s.busy.is_some() {
                return Effect::None;
            }
            if let Some(id) = s.confirm.clone() {
                s.busy = Some(Op::Remove);
                s.error = None;
                return Effect::call(Request::RemovePairedBrowser { id }, |o| {
                    Msg::Reply(Op::Remove, o)
                });
            }
        }
        Msg::Escape => {
            if s.busy != Some(Op::Remove) {
                s.confirm = None;
            }
        }
        Msg::Reply(Op::List, o) => {
            s.busy = None;
            match o {
                Ok(r) => {
                    if let Reply::PairedBrowsers(list) = &*r {
                        // A confirmation for a pairing that is gone has nothing to ask about.
                        if let Some(id) = &s.confirm
                            && !list.iter().any(|b| &b.id == id)
                        {
                            s.confirm = None;
                        }
                        s.list = Some(list.clone());
                        s.error = None;
                    }
                }
                Err(e) if e.code == Some(ErrorCode::Unsupported) => {
                    s.error = Some("Pairing browsers isn't available in this version.".into());
                }
                Err(e) => s.error = Some(e.text()),
            }
            if s.stale {
                return load(s);
            }
        }
        Msg::Reply(Op::Cooldown, o) => {
            // An older daemon has no cool-down to show.
            s.cooldown_until = match o.as_deref() {
                Ok(Reply::PairingCooldown {
                    remaining_s: Some(left),
                }) => Some(Instant::now() + Duration::from_secs(*left)),
                _ => None,
            };
        }
        Msg::Reply(Op::Remove, o) => {
            s.busy = None;
            let label = s
                .confirm
                .take()
                .and_then(|id| find(s, &id).map(|b| b.label.clone()));
            match o {
                Ok(_) => {
                    let what = label.map_or_else(
                        || "Browser removed: it stops filling at once.".to_owned(),
                        |l| {
                            format!(
                                "Removed {}: it stops filling at once.",
                                ui::ellipsize(&l, 40)
                            )
                        },
                    );
                    return Effect::Notify(Toast::safe(what)).and(load(s));
                }
                // Removed meanwhile (another window): the list says so.
                Err(e) if e.code == Some(ErrorCode::NotFound) => return load(s),
                Err(e) => {
                    s.error = Some(e.text());
                    if s.stale {
                        return load(s);
                    }
                }
            }
        }
    }
    Effect::None
}

/// A daemon event: the list changed (paired, removed, used), so ask again.
pub fn on_event(s: &mut State, ev: &Event) -> Effect<Msg> {
    if !matches!(ev, Event::PairedBrowsersChanged) {
        return Effect::None;
    }
    if s.busy.is_some() {
        s.stale = true;
        return Effect::None;
    }
    load(s)
}

/// The "Paired browsers" section: one row per browser, or the empty state.
pub fn section(s: &State) -> Element<'_, Msg> {
    let idle = s.busy.is_none();
    let mut rows: Vec<Element<'_, Msg>> = Vec::new();
    match (&s.list, &s.error) {
        (_, Some(e)) => rows.push(
            container(ui::caption(format!(
                "Couldn't load the paired browsers: {e}"
            )))
            .padding(Padding::from([10.0, space::L]))
            .into(),
        ),
        (Some(list), None) if list.is_empty() => rows.push(
            container(ui::muted(EMPTY))
                .padding(Padding::from([20.0, space::L]))
                .into(),
        ),
        (Some(list), None) => {
            for b in list {
                rows.push(browser_row(b, idle));
            }
        }
        (None, None) => rows.push(parts::row_44(ui::caption("Loading…"))),
    }
    let aside = s
        .list
        .as_ref()
        .filter(|l| !l.is_empty())
        .map(|l| format!("{} paired", l.len()));
    let mut body = column![parts::rows_card(rows)].spacing(10);
    if let Some(left) = s
        .cooldown_until
        .and_then(|u| u.checked_duration_since(Instant::now()))
        .filter(|d| !d.is_zero())
    {
        body = body.push(v3::status_dot(
            Glyph::Triangle,
            color::attention(),
            cooldown_line(left.as_secs() + u64::from(left.subsec_nanos() > 0)),
        ));
    }
    parts::section("Paired browsers", aside, body)
}

/// "paired 2026-11-17 09:12 UTC · last used 2026-11-17 10:40 UTC" (or "never used").
pub fn when_line(b: &PairedBrowserView) -> String {
    let last = match b.last_used_ms {
        Some(ms) => format!("last used {}", fmt_time(ms)),
        None => "never used".to_owned(),
    };
    format!("paired {} · {last}", fmt_time(b.created_ms))
}

/// One browser (board 12): label, key fingerprint and when; Remove.
fn browser_row(b: &PairedBrowserView, idle: bool) -> Element<'_, Msg> {
    let words = column![
        text(b.label.as_str())
            .size(size::BODY)
            .font(ui_medium())
            .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
        ui::mono_caption(format!("key {}", b.key_fingerprint))
            .wrapping(iced::widget::text::Wrapping::Glyph),
    ]
    .spacing(2);
    v3::table_row(vec![
        (words.into(), Length::Fill),
        (ui::caption(when_line(b)).into(), Length::Fixed(230.0)),
        (
            container(button(
                "Remove",
                ButtonKind::Secondary,
                None,
                idle.then_some(Msg::AskRemove(b.id.clone())),
            ))
            .align_right(Length::Fill)
            .into(),
            Length::Fixed(90.0),
        ),
    ])
}

/// `page` with the Remove confirmation over it, while one is asked.
pub fn confirm<'a, M: Clone + 'a>(
    page: Element<'a, M>,
    s: &'a State,
    map: impl Fn(Msg) -> M,
) -> Element<'a, M> {
    let Some(id) = &s.confirm else {
        return page;
    };
    let label = find(s, id).map_or("this browser", |b| b.label.as_str());
    parts::confirm(
        page,
        "paired browsers",
        format!("Remove {}?", ui::ellipsize(label, 48)),
        vec![parts::note("It stops filling at once.").into()],
        ("Keep", map(Msg::Escape)),
        (
            "Remove",
            ButtonKind::Danger,
            s.busy.is_none().then(|| map(Msg::Confirm)),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};

    fn browser(id: &str, label: &str, last: Option<i64>) -> PairedBrowserView {
        PairedBrowserView {
            id: id.into(),
            label: label.into(),
            key_fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
            created_ms: 0,
            last_used_ms: last,
        }
    }

    /// A fake daemon: answers the effect's one call.
    fn reply(s: &mut State, e: Effect<Msg>, outcome: Outcome) -> Effect<Msg> {
        let m = e.answer(outcome).expect("a call");
        update(s, m)
    }

    #[test]
    fn list_renders_and_empty_state() {
        let mut s = State::default();
        let e = load(&mut s);
        assert_eq!(e.requests(), ["list_paired_browsers", "pairing_cooldown"]);
        let _ = section(&s);
        reply(&mut s, e, ok(Reply::PairedBrowsers(vec![])));
        assert_eq!(s.list.as_deref(), Some(&[][..]));
        let _ = section(&s);
        let e = load(&mut s);
        reply(
            &mut s,
            e,
            ok(Reply::PairedBrowsers(vec![
                browser("p1", "Edge on the desktop", Some(1_794_746_096_000)),
                browser("p2", "Edge on laptop", None),
            ])),
        );
        assert_eq!(s.list.as_ref().map(Vec::len), Some(2));
        let _ = section(&s);
        assert_eq!(
            when_line(&s.list.as_ref().unwrap()[0]),
            "paired 1970-01-01 00:00 UTC · last used 2026-11-15 12:34 UTC"
        );
        assert_eq!(
            when_line(&s.list.as_ref().unwrap()[1]),
            "paired 1970-01-01 00:00 UTC · never used"
        );
        // An older daemon.
        let e = load(&mut s);
        reply(
            &mut s,
            e,
            Err(UiError::with_code(ErrorCode::Unsupported, "no")),
        );
        assert!(s.error.as_deref().unwrap().starts_with("Not available"));
        let _ = section(&s);
    }

    #[test]
    fn remove_asks_first_then_reloads() {
        let mut s = State::default();
        let e = load(&mut s);
        reply(
            &mut s,
            e,
            ok(Reply::PairedBrowsers(vec![browser(
                "p1",
                "Edge on the desktop",
                None,
            )])),
        );
        // Unknown id: nothing to ask.
        update(&mut s, Msg::AskRemove("nope".into()));
        assert!(s.confirm.is_none());
        update(&mut s, Msg::AskRemove("p1".into()));
        assert_eq!(s.confirm.as_deref(), Some("p1"));
        // Keep: nothing sent.
        assert!(update(&mut s, Msg::Escape).requests().is_empty());
        assert!(s.confirm.is_none());
        update(&mut s, Msg::AskRemove("p1".into()));
        let e = update(&mut s, Msg::Confirm);
        match e.request_list().as_slice() {
            [Request::RemovePairedBrowser { id }] => assert_eq!(id, "p1"),
            other => panic!("{other:?}"),
        }
        assert!(
            update(&mut s, Msg::Confirm).requests().is_empty(),
            "no double remove"
        );
        let e = reply(&mut s, e, ok(Reply::Ok));
        assert!(s.confirm.is_none());
        assert_eq!(
            e.requests(),
            ["list_paired_browsers", "pairing_cooldown"],
            "reloads"
        );
        reply(&mut s, e, ok(Reply::PairedBrowsers(vec![])));
        assert_eq!(s.list.as_ref().map(Vec::len), Some(0));
    }

    #[test]
    fn remove_of_a_gone_pairing_reloads() {
        let mut s = State {
            list: Some(vec![browser("p1", "x", None)]),
            ..State::default()
        };
        update(&mut s, Msg::AskRemove("p1".into()));
        let e = update(&mut s, Msg::Confirm);
        let e = reply(
            &mut s,
            e,
            Err(UiError::with_code(ErrorCode::NotFound, "gone")),
        );
        assert_eq!(e.requests(), ["list_paired_browsers", "pairing_cooldown"]);
        assert!(s.error.is_none());
    }

    /// The daemon's pairing cool-down shows in the section; an older daemon (no such request)
    /// shows nothing.
    #[test]
    fn the_pairing_cooldown_shows() {
        assert_eq!(
            cooldown_line(300),
            "Too many pairing attempts; try again in 5 min"
        );
        assert_eq!(
            cooldown_line(241),
            "Too many pairing attempts; try again in 5 min"
        );
        assert_eq!(
            cooldown_line(240),
            "Too many pairing attempts; try again in 4 min"
        );
        assert_eq!(
            cooldown_line(1),
            "Too many pairing attempts; try again in 1 min"
        );
        let mut s = State::default();
        let e = load(&mut s);
        let mut calls = match e {
            Effect::Batch(v) => v,
            other => panic!("{other:?}"),
        };
        let cooldown = calls.pop().unwrap();
        assert_eq!(cooldown.requests(), ["pairing_cooldown"]);
        let m = cooldown
            .answer(ok(Reply::PairingCooldown {
                remaining_s: Some(290),
            }))
            .unwrap();
        assert!(update(&mut s, m).requests().is_empty());
        assert_eq!(s.busy, Some(Op::List), "the list call still runs");
        let left = s
            .cooldown_until
            .unwrap()
            .saturating_duration_since(Instant::now());
        assert!(left > Duration::from_secs(280) && left <= Duration::from_secs(290));
        let _ = section(&s);
        // Ended (the daemon says so on the next load).
        assert_eq!(load(&mut s).requests().len(), 2);
        update(
            &mut s,
            Msg::Reply(
                Op::Cooldown,
                ok(Reply::PairingCooldown { remaining_s: None }),
            ),
        );
        assert!(s.cooldown_until.is_none());
        // An older daemon.
        s.cooldown_until = Some(Instant::now() + Duration::from_secs(60));
        update(
            &mut s,
            Msg::Reply(
                Op::Cooldown,
                Err(UiError::with_code(ErrorCode::Unsupported, "no")),
            ),
        );
        assert!(s.cooldown_until.is_none());
    }

    #[test]
    fn the_changed_event_reloads() {
        let mut s = State::default();
        assert!(on_event(&mut s, &Event::ItemsChanged).requests().is_empty());
        let e = on_event(&mut s, &Event::PairedBrowsersChanged);
        assert_eq!(e.requests(), ["list_paired_browsers", "pairing_cooldown"]);
        // Changed again while that load runs: load once more when it ends.
        assert!(
            on_event(&mut s, &Event::PairedBrowsersChanged)
                .requests()
                .is_empty()
        );
        assert!(s.stale);
        let e = reply(
            &mut s,
            e,
            ok(Reply::PairedBrowsers(vec![browser("p1", "x", None)])),
        );
        assert_eq!(e.requests(), ["list_paired_browsers", "pairing_cooldown"]);
        let e = reply(&mut s, e, ok(Reply::PairedBrowsers(vec![])));
        assert!(e.requests().is_empty());
        assert!(!s.stale);
    }
}
