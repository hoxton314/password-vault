//! Restore acknowledgement (api.md §5.2a, crypto §5.5 step 1). The server was restored from a
//! backup: its account head is older than what this device saw. The button asks the daemon, which
//! then shows its own prompt (P3A-9: the owner types RESTORE there, in the window that unlocked, next
//! to the counts of what is lost), asks for a step-up touch and commits the restore manifest.
//! Until then nothing is written on top of the restored state.
//!
//! Drawn as board 10 ("Integrity · restored from backup"): the danger eyebrow, the title and lead,
//! the sunken facts, what happens next, then "Stop and lock" · "Acknowledge".

use iced::Element;
use pvault_native::ipc::{Reply, Request, RestoreView};
use pvault_ui::v3_setup as v3;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, color};

use super::parts::{self, Chord};
use super::{Ctx, Route};
use crate::ipc::{Effect, Outcome};
use crate::widgets::{Toast, fmt_time};

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `RestoreInfo`.
    Info,
    /// `RestoreAcknowledge`.
    Acknowledge,
    /// `Lock` ("Stop and lock").
    Lock,
}

/// State.
#[derive(Default)]
pub struct State {
    /// The details.
    pub info: Option<RestoreView>,
    /// The running call.
    pub busy: Option<Op>,
    /// Last error.
    pub error: Option<String>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Acknowledge.
    Acknowledge,
    /// Don't acknowledge now: lock the vault (it comes back here after the next unlock).
    Lock,
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// Enter: loads the details.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    let s = State {
        busy: Some(Op::Info),
        ..State::default()
    };
    (
        s,
        Effect::call(Request::RestoreInfo, |o| Msg::Reply(Op::Info, o)),
    )
}

/// Update.
pub fn update(s: &mut State, msg: Msg, _: &Ctx<'_>) -> Effect<Msg> {
    match msg {
        Msg::Acknowledge => {
            if s.busy.is_none() {
                s.busy = Some(Op::Acknowledge);
                s.error = None;
                return Effect::call(Request::RestoreAcknowledge, |o| {
                    Msg::Reply(Op::Acknowledge, o)
                });
            }
        }
        Msg::Lock => {
            if s.busy.is_none() {
                s.busy = Some(Op::Lock);
                s.error = None;
                return Effect::call(Request::Lock, |o| Msg::Reply(Op::Lock, o));
            }
        }
        Msg::Reply(op, o) => {
            s.busy = None;
            match (op, o) {
                // The daemon's Locked event takes the window to the unlock screen.
                (Op::Lock, Ok(_)) => {}
                (Op::Info, Ok(r)) => {
                    if let Reply::Restore(v) = &*r {
                        s.info = Some(v.clone());
                    }
                }
                (Op::Acknowledge, Ok(_)) => {
                    return Effect::Notify(Toast::safe(
                        "Restore acknowledged. Repeat the changes listed above.",
                    ))
                    .and(Effect::RefreshStatus)
                    .and(Effect::Navigate(Route::Items));
                }
                (_, Err(e)) if e.is_cancel() => {}
                (_, Err(e)) => s.error = Some(e.text()),
            }
        }
    }
    Effect::None
}

/// View: an integrity screen, not an ordinary error (board 10, "Integrity · restored from
/// backup"). Inside the window's shell, so without the setup top bar.
pub fn view<'a>(s: &'a State, _: &Ctx<'a>) -> Element<'a, Msg> {
    let idle = s.busy.is_none();
    let page = v3::page(None, true, move |compact| blocks(s, compact));
    let keys = if idle {
        vec![(Chord::Enter, Msg::Acknowledge)]
    } else {
        Vec::new()
    };
    parts::with_keys(page, keys)
}

fn blocks(s: &State, compact: bool) -> Vec<Element<'_, Msg>> {
    let idle = s.busy.is_none();
    let mut v = vec![v3::head(
        "integrity · action needed",
        "Your server was restored from a backup",
        Some(
            "Changes after the backup are gone from the server. Nothing new is written until you \
             acknowledge."
                .into(),
        ),
        true,
        compact,
    )];
    match &s.info {
        Some(i) => {
            let lost = i.device_seq.saturating_sub(i.server_seq);
            let mut rows: Vec<(&str, Element<'_, Msg>)> = vec![(
                "Backup from",
                ui::body(
                    i.backup_ts_ms
                        .map_or_else(|| "Not reported by the server".into(), fmt_time),
                )
                .into(),
            )];
            if let Some(r) = i.restored_at_ms {
                rows.push(("Restored", ui::body(fmt_time(r)).into()));
            }
            rows.push((
                "Server is at",
                ui::mono(format!(
                    "{}{}",
                    v3::fmt_rev(i.server_seq),
                    i.server_created_at_ms
                        .map_or_else(String::new, |t| format!(" · {}", fmt_time(t)))
                ))
                .into(),
            ));
            rows.push((
                "This device saw",
                ui::mono(v3::fmt_rev(i.device_seq)).into(),
            ));
            rows.push((
                "Lost on the server",
                ui::body(if lost == 1 {
                    "1 change".to_string()
                } else {
                    format!("{lost} changes")
                })
                .into(),
            ));
            v.push(v3::facts(rows));
        }
        None if s.busy == Some(Op::Info) => {
            v.push(parts::skeleton_bar(560.0, 120.0, color::raised()));
        }
        None => {}
    }
    v.push(
        ui::muted(
            "After you acknowledge, the background service asks you in its own prompt to type \
             RESTORE and touch your security key, next to the count of what is lost. Then repeat \
             what the restore undid: device revocations, security-key removals, master-password \
             changes and kit regenerations made after the backup. Items you changed after it are \
             back to their older version.",
        )
        .into(),
    );
    if let Some(e) = &s.error {
        v.push(parts::error_banner(e));
    }
    let go: Element<'_, Msg> = if s.busy == Some(Op::Acknowledge) {
        ui::button_busy(
            "Acknowledging…",
            ButtonKind::Primary,
            ButtonSize::Dialog,
            0.0,
        )
        .into()
    } else {
        v3::action(
            "Acknowledge",
            ButtonKind::Primary,
            Some("Enter"),
            idle.then_some(Msg::Acknowledge),
        )
    };
    v.push(v3::actions(
        vec![v3::action(
            "Stop and lock",
            ButtonKind::Ghost,
            None,
            idle.then_some(Msg::Lock),
        )],
        vec![go],
    ));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;
    use crate::screens::test_support::status;
    use pvault_native::ipc::SessionState;

    #[test]
    fn needs_the_word() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, e) = enter(&c);
        assert_eq!(e.requests(), ["restore_info"]);
        update(
            &mut s,
            e.answer(ok(Reply::Restore(RestoreView {
                restored_at_ms: None,
                backup_ts_ms: Some(0),
                server_seq: 3,
                server_created_at_ms: None,
                device_seq: 7,
            })))
            .unwrap(),
            &c,
        );
        assert_eq!(s.info.as_ref().map(|i| i.device_seq), Some(7));
        let e = update(&mut s, Msg::Acknowledge, &c);
        assert_eq!(e.requests(), ["restore_acknowledge"]);
        let done = update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert_eq!(done.navigation(), Some(Route::Items));
        let _ = view(&s, &c);
        // "Stop and lock" locks; nothing else.
        let e = update(&mut s, Msg::Lock, &c);
        assert_eq!(e.requests(), ["lock"]);
        assert!(
            update(&mut s, Msg::Acknowledge, &c).requests().is_empty(),
            "busy"
        );
        let after = update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert!(after.navigation().is_none() && after.requests().is_empty());
    }
}
