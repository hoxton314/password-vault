//! Sign-ins waiting for an approval (keyless accounts; crypto §26.4, api.md §19.3).
//!
//! Each waiting sign-in is a card: where it asks from (the network address and node name the server
//! saw, set apart and large, D94), the new device's name and platform (labelled as reported by the
//! new device, D94), its key fingerprint (mono, to compare with the new device's screen), the time
//! left, the fixed warning, and the code field. The owner **types** the 8-character code the new
//! device shows (spaces and dashes don't matter; the field groups it `ABCD-EFGH`), then Approve:
//! the daemon checks it was typed and asks for the device's PIN (or the master password) in its
//! own prompt overlay, which names what is approved (IP-9 review H1/L2). A click alone never
//! approves; Deny is a click (a click may always deny, D46).

use std::collections::HashMap;

use iced::widget::text::Wrapping;
use iced::widget::{column, container, row};
use iced::{Alignment, Element, Length};
use pvault_native::ipc::{AccountSecurityView, ApprovalView, ErrorCode, Reply, Request};
use pvault_ui::fonts::ui_medium;
use pvault_ui::text;
use pvault_ui::v3_settings as v3;
use pvault_ui::widget as ui;
use pvault_ui::{ButtonKind, Field, Tone, size, space};

use super::Ctx;
use super::keyless::{self, APPROVAL_WARNING};
use super::parts::{self, button};
use crate::ipc::{Effect, Outcome, UiError};
use crate::secret_input::SecretInput;
use crate::widgets::{Toast, fmt_time};

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `ListApprovals`.
    Load,
    /// `ApproveSignIn`.
    Approve,
    /// `DenySignIn`.
    Deny,
}

/// State.
#[derive(Default)]
pub struct State {
    /// `None` while loading.
    pub approvals: Option<Vec<ApprovalView>>,
    /// The code typed per approval id (as the field shows it, `ABCD-EFGH`).
    codes: HashMap<String, SecretInput>,
    /// The running call and the approval it is about.
    pub busy: Option<(Op, String)>,
    /// Last error, and the approval it is about (`None` for the list).
    pub error: Option<(Option<String>, String)>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Reload the list.
    Reload,
    /// A code typed for an approval.
    Code(String, SecretInput),
    /// Approve with the typed code.
    Approve(String),
    /// Deny (a click).
    Deny(String),
    /// A daemon answer.
    Reply(Op, String, Outcome),
}

/// Enter: loads the list.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State::default();
    let e = load(&mut s);
    (s, e)
}

fn load(s: &mut State) -> Effect<Msg> {
    s.busy = Some((Op::Load, String::new()));
    Effect::call(Request::ListApprovals, |o| {
        Msg::Reply(Op::Load, String::new(), o)
    })
}

/// The shell's latest [`AccountSecurityView`]: its waiting approvals replace the list (typed codes
/// stay with their approvals).
pub fn set_security(s: &mut State, v: &AccountSecurityView) {
    if s.busy.as_ref().is_some_and(|(op, _)| *op == Op::Load) {
        return;
    }
    set_list(s, v.waiting_approvals.clone());
}

fn set_list(s: &mut State, list: Vec<ApprovalView>) {
    s.codes.retain(|id, _| list.iter().any(|a| &a.id == id));
    s.approvals = Some(list);
}

/// The code typed for `id`, as the field shows it.
pub fn code<'a>(s: &'a State, id: &str) -> &'a str {
    s.codes.get(id).map_or("", SecretInput::expose)
}

fn approval<'a>(s: &'a State, id: &str) -> Option<&'a ApprovalView> {
    s.approvals.iter().flatten().find(|a| a.id == id)
}

/// Whether `a` can still be answered at `now_ms`.
pub fn answerable(a: &ApprovalView, now_ms: i64) -> bool {
    a.state == "waiting" && a.expires_ms > now_ms
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    if s.busy.is_some() && !matches!(msg, Msg::Reply(..) | Msg::Code(..)) {
        return Effect::None;
    }
    match msg {
        Msg::Reload => return load(s),
        Msg::Code(id, v) => {
            let grouped = keyless::group_code(v.expose());
            s.codes.insert(id, SecretInput::new(grouped));
        }
        Msg::Approve(id) => {
            let Some(a) = approval(s, &id) else {
                return Effect::None;
            };
            if !answerable(a, ctx.now_ms) {
                return Effect::None;
            }
            // A click alone never approves: only with a complete typed code.
            let Some(code) = keyless::normalise_code(code(s, &id)) else {
                return Effect::None;
            };
            s.busy = Some((Op::Approve, id.clone()));
            s.error = None;
            let request = Request::ApproveSignIn {
                approval_id: id.clone(),
                code: pvault_native::ipc::SecretField::from_str_copy(&code),
            };
            return Effect::call(request, move |o| Msg::Reply(Op::Approve, id, o));
        }
        Msg::Deny(id) => {
            if approval(s, &id).is_some_and(|a| a.state == "waiting") {
                s.busy = Some((Op::Deny, id.clone()));
                s.error = None;
                return Effect::call(
                    Request::DenySignIn {
                        approval_id: id.clone(),
                    },
                    move |o| Msg::Reply(Op::Deny, id, o),
                );
            }
        }
        Msg::Reply(op, id, o) => {
            s.busy = None;
            return on_reply(s, op, id, o);
        }
    }
    Effect::None
}

fn on_reply(s: &mut State, op: Op, id: String, o: Outcome) -> Effect<Msg> {
    let name = approval(s, &id).map(|a| a.device_name.clone());
    match (op, o) {
        (Op::Load, Ok(r)) => {
            if let Reply::Approvals(list) = &*r {
                set_list(s, list.clone());
            } else {
                s.error = Some((
                    None,
                    "Something went wrong: an unexpected answer. Try again.".into(),
                ));
            }
            Effect::None
        }
        (Op::Approve, Ok(_)) => {
            s.codes.remove(&id);
            let who = name.unwrap_or_else(|| "The new device".into());
            Effect::Notify(Toast::safe(format!(
                "Approved. {who} can finish signing in."
            )))
            .and(load(s))
        }
        (Op::Deny, Ok(_)) => {
            s.codes.remove(&id);
            Effect::Notify(Toast::info("Sign-in denied.")).and(load(s))
        }
        (_, Err(e)) if e.is_cancel() => Effect::None,
        (Op::Load, Err(e)) => {
            if s.approvals.is_none() {
                s.approvals = Some(Vec::new());
            }
            s.error = Some((None, e.text()));
            Effect::None
        }
        (op, Err(e)) => {
            if op == Op::Approve {
                s.codes.remove(&id);
            }
            s.error = Some((Some(id), error_text(&e)));
            load(s)
        }
    }
}

/// The sentence for a refused approve or deny.
pub fn error_text(e: &UiError) -> String {
    match e.server_code.as_deref() {
        Some("approval_code_invalid") => "That code didn't match. Type the code the new device \
             shows; after three wrong codes the sign-in is denied."
            .into(),
        Some("approval_expired") => {
            "This sign-in expired. Start it again on the new device.".into()
        }
        Some("approval_denied") => "This sign-in was already denied.".into(),
        Some("device_under_revocation") => {
            "This device is being removed from the account, so it can't approve or deny.".into()
        }
        Some("attestation_required") => {
            "This device is sign-in only: it can't approve other devices.".into()
        }
        _ if e.code == Some(ErrorCode::WrongCredentials) => {
            "That didn't match. Check it and try again.".into()
        }
        _ => e.text(),
    }
}

/// View.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let idle = s.busy.is_none();
    let mut c = column![].spacing(18);
    if let Some((None, e)) = &s.error {
        c = c.push(parts::error_banner(e));
    }
    match &s.approvals {
        None => c = c.push(parts::skeleton_card()),
        Some(list) => {
            let waiting: Vec<&ApprovalView> =
                list.iter().filter(|a| a.state == "waiting").collect();
            if waiting.is_empty() {
                c = c.push(ui::card(ui::muted(
                    "No sign-in is waiting for an approval.",
                )));
            }
            for a in waiting {
                c = c.push(card(s, a, ctx.now_ms, idle));
            }
        }
    }
    parts::pane(
        v3::page_header(
            "Approve sign-ins",
            "New devices and web sign-ins of this account wait here for a device that is \
             already signed in.",
            vec![button(
                "Reload",
                ButtonKind::Ghost,
                None,
                idle.then_some(Msg::Reload),
            )],
        ),
        vec![c.into()],
    )
}

/// One waiting sign-in.
fn card<'a>(s: &'a State, a: &'a ApprovalView, now_ms: i64, idle: bool) -> Element<'a, Msg> {
    let open = answerable(a, now_ms);
    let what = if a.kind == "web_login" {
        "Web viewer sign-in"
    } else {
        "New device"
    };
    let typed = code(s, &a.id);
    let ready = keyless::normalise_code(typed).is_some();
    let id = a.id.clone();
    let field = ui::mono_input("ABCD-EFGH", typed, Field::Normal)
        .on_input_maybe(open.then_some(move |v: String| Msg::Code(id.clone(), SecretInput::new(v))))
        .on_submit_maybe((open && idle && ready).then(|| Msg::Approve(a.id.clone())));
    let busy_here = s
        .busy
        .as_ref()
        .filter(|(_, i)| *i == a.id)
        .map(|(op, _)| *op);
    let approve: Element<'a, Msg> = if busy_here == Some(Op::Approve) {
        parts::busy("Confirm in the prompt…", ButtonKind::Primary)
    } else {
        button(
            "Approve",
            ButtonKind::Primary,
            Some("Enter"),
            (open && idle && ready).then(|| Msg::Approve(a.id.clone())),
        )
    };
    let deny = button(
        "Deny",
        ButtonKind::DangerOutline,
        None,
        (idle && a.state == "waiting").then(|| Msg::Deny(a.id.clone())),
    );
    let expiry = match keyless::left(a.expires_ms, now_ms) {
        Some(l) => format!("Expires in {l} (at {})", fmt_time(a.expires_ms)),
        None => "Expired".into(),
    };
    let mut col = column![
        row![
            column![
                text(a.device_name.as_str())
                    .size(size::BODY)
                    .font(ui_medium())
                    .wrapping(Wrapping::WordOrGlyph),
                ui::caption(format!(
                    "{what} · {} · {REPORTED}",
                    super::devices::platform_label(&a.platform)
                )),
            ]
            .spacing(2)
            .width(Length::Fill),
            ui::caption(expiry).wrapping(Wrapping::None),
        ]
        .spacing(space::M)
        .align_y(Alignment::Center),
        network_address(a),
        v3_setup_facts(a),
        ui::banner(Tone::Attention, "", APPROVAL_WARNING, None),
        ui::field(
            "The code shown on the new device",
            row![container(field).width(Length::Fill), approve, deny]
                .spacing(space::S)
                .align_y(Alignment::Center),
            None,
        ),
    ]
    .spacing(space::M);
    if let Some((Some(i), e)) = &s.error
        && *i == a.id
    {
        col = col.push(parts::error_banner(e));
    }
    if !open {
        col = col.push(ui::hint("This sign-in can no longer be approved."));
    }
    ui::card(col)
}

/// D94: the device name and platform are what the new device says about itself.
pub(crate) const REPORTED: &str = "name and platform as reported by the new device";

/// D94: where the sign-in asks from (what the server saw), set apart and large: the fact that
/// tells a stranger's sign-in from the owner's own.
fn network_address(a: &ApprovalView) -> Element<'_, Msg> {
    let peer = if a.peer.is_empty() {
        "unknown"
    } else {
        a.peer.as_str()
    };
    let mut col = column![
        ui::caption("Signing in from network address"),
        ui::mono(peer).size(size::SECRET).wrapping(Wrapping::Glyph),
    ]
    .spacing(2);
    // IP-9 weakness 4 (D97): this device's own address to compare, and the warning for a network
    // none of the account's devices has used.
    if !a.viewer_peer.is_empty() {
        col = col.push(ui::caption(format!("This device: {}", a.viewer_peer)));
    }
    let card = ui::card(col);
    match &a.peer_warning {
        Some(w) => column![card, ui::banner(Tone::Danger, "", w.as_str(), None)]
            .spacing(space::S)
            .into(),
        None => card,
    }
}

/// The facts to compare: the fingerprint (mono).
fn v3_setup_facts(a: &ApprovalView) -> Element<'_, Msg> {
    pvault_ui::v3_setup::facts(vec![(
        "Key fingerprint",
        ui::mono(a.fingerprint.as_str())
            .wrapping(Wrapping::None)
            .into(),
    )])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;
    use crate::screens::keyless::test_support::approval;
    use crate::screens::test_support::status;
    use pvault_core::theme::Theme;
    use pvault_native::ipc::SessionState;

    fn ctx(st: &pvault_native::ipc::SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "x",
            now_ms: 1_000,
            daemon_version: None,
            lock_reason: None,
        }
    }

    fn loaded(c: &Ctx<'_>) -> State {
        let (mut s, e) = enter(c);
        assert_eq!(e.requests(), ["list_approvals"]);
        update(
            &mut s,
            e.answer(ok(Reply::Approvals(vec![approval("p1")])))
                .unwrap(),
            c,
        );
        s
    }

    #[test]
    fn a_click_alone_never_approves() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        assert!(
            update(&mut s, Msg::Approve("p1".into()), &c)
                .requests()
                .is_empty()
        );
        update(
            &mut s,
            Msg::Code("p1".into(), SecretInput::new("abcd efg".into())),
            &c,
        );
        assert_eq!(code(&s, "p1"), "ABCD-EFG");
        assert!(
            update(&mut s, Msg::Approve("p1".into()), &c)
                .requests()
                .is_empty(),
            "seven characters"
        );
        update(
            &mut s,
            Msg::Code("p1".into(), SecretInput::new("abcd-efgh".into())),
            &c,
        );
        let e = update(&mut s, Msg::Approve("p1".into()), &c);
        match e.request_list().as_slice() {
            [Request::ApproveSignIn { approval_id, code }] => {
                assert_eq!(approval_id, "p1");
                assert_eq!(code.expose(), b"ABCDEFGH");
            }
            other => panic!("{other:?}"),
        }
        // Busy: nothing else goes out.
        assert!(
            update(&mut s, Msg::Deny("p1".into()), &c)
                .requests()
                .is_empty()
        );
        let m = e.answer(ok(Reply::Ok)).unwrap();
        let e = update(&mut s, m, &c);
        assert_eq!(e.requests(), ["list_approvals"]);
        assert_eq!(code(&s, "p1"), "", "the code is forgotten");
    }

    #[test]
    fn deny_is_a_click_and_errors_are_per_card() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        let e = update(&mut s, Msg::Deny("p1".into()), &c);
        assert_eq!(e.requests(), ["deny_sign_in"]);
        let _ = update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        // A wrong code: said on the card, the code cleared, the list reloaded.
        let mut s = loaded(&c);
        update(
            &mut s,
            Msg::Code("p1".into(), SecretInput::new("WXYZ2345".into())),
            &c,
        );
        let e = update(&mut s, Msg::Approve("p1".into()), &c);
        let mut err = UiError::with_code(ErrorCode::Server, "refused");
        err.server_code = Some("approval_code_invalid".into());
        let e = update(&mut s, e.answer(Err(err)).unwrap(), &c);
        assert_eq!(e.requests(), ["list_approvals"]);
        let (on, text) = s.error.clone().unwrap();
        assert_eq!(on.as_deref(), Some("p1"));
        assert!(text.contains("three wrong codes"));
        assert_eq!(code(&s, "p1"), "");
        // A cancelled prompt is quiet.
        let mut s = loaded(&c);
        update(
            &mut s,
            Msg::Code("p1".into(), SecretInput::new("WXYZ2345".into())),
            &c,
        );
        let e = update(&mut s, Msg::Approve("p1".into()), &c);
        update(
            &mut s,
            e.answer(Err(UiError::with_code(ErrorCode::Cancelled, "x")))
                .unwrap(),
            &c,
        );
        assert!(s.error.is_none());
    }

    #[test]
    fn expired_ones_cant_be_approved() {
        let st = status(SessionState::Unlocked);
        let mut c = ctx(&st);
        let mut s = loaded(&c);
        update(
            &mut s,
            Msg::Code("p1".into(), SecretInput::new("WXYZ2345".into())),
            &c,
        );
        c.now_ms = 700_000;
        assert!(
            update(&mut s, Msg::Approve("p1".into()), &c)
                .requests()
                .is_empty()
        );
    }

    #[test]
    fn the_shell_refreshes_the_list_and_keeps_typed_codes() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        update(
            &mut s,
            Msg::Code("p1".into(), SecretInput::new("WXYZ".into())),
            &c,
        );
        let mut v = crate::screens::keyless::test_support::security(
            pvault_native::ipc::AccountModeView::Keyless,
        );
        v.waiting_approvals = vec![approval("p1"), approval("p2")];
        set_security(&mut s, &v);
        assert_eq!(s.approvals.as_ref().unwrap().len(), 2);
        assert_eq!(code(&s, "p1"), "WXYZ");
        v.waiting_approvals = vec![approval("p2")];
        set_security(&mut s, &v);
        assert_eq!(code(&s, "p1"), "", "gone with its approval");
    }

    #[test]
    fn view_builds_in_every_theme() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        let mut web = approval("p2");
        web.kind = "web_login".into();
        web.expires_ms = 0;
        s.approvals.as_mut().unwrap().push(web);
        s.error = Some((Some("p1".into()), "x".into()));
        for th in Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = view(&s, &c);
                let (empty, _) = enter(&c);
                let _ = view(&empty, &c);
            });
        }
    }
}
