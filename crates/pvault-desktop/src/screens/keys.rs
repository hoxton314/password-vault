//! Security keys (api.md §4.11, D18): list with model and fingerprint, add (PIN, touch and the
//! fingerprint confirmation come as prompts; a step-up touch of an existing key first), rename,
//! remove (step-up with another key; never below two).
//!
//! Drawn as design v3 board 12 ("Security keys"): the header sentence, a table of name over
//! model, fingerprint, the date added and the row's actions (Remove off, with its reason, at two
//! keys), the note on why, and the add form. Ctrl+N (the header's "Add a key") puts the cursor in
//! the add form's name field: the add request needs a name first, and the request itself still
//! only goes out from that form.
//!
//! IP-4 (api.md §20.3–20.4, crypto §26.6): each key shows its FIDO certification level and the MDS
//! BLOB number it was checked against, and a key whose model FIDO later reported gets a red "replace
//! this key" banner. On a keyless account, adding a key starts the delayed `key_add` action (the
//! daemon answers [`Reply::ActionStarted`]: "takes effect at … unless cancelled"). "Make account
//! keyless" is offered only when this build, the daemon's build and the server allow it and exactly
//! one key remains, behind a confirmation that says what is lost.

use iced::keyboard::{Key, Modifiers};
use iced::widget::text::Wrapping;
use iced::widget::{column, container, row};
use iced::{Alignment, Element, Length};
use pvault_native::ipc::{
    AccountSecurityView, ActionView, ErrorCode, Reply, Request, SecurityKeyView,
};
use pvault_ui::fonts::ui_medium;
use pvault_ui::text;
use pvault_ui::v3_settings as v3;
use pvault_ui::widget as ui;
use pvault_ui::{ButtonKind, Field, Icon, Tone, size, space};

use super::Ctx;
use super::keyless;
use super::parts::{self, busy, button, button_with_icon};
use crate::ipc::{Effect, Outcome};
use crate::widgets::Toast;

/// The label field for a new key.
pub const LABEL_INPUT: &str = "keys-new-label";
/// The rename field.
pub const RENAME_INPUT: &str = "keys-rename";

/// The minimum number of keys (D18).
pub const MIN_KEYS: usize = 2;

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// List.
    Load,
    /// Add.
    Add,
    /// Rename.
    Rename,
    /// Remove.
    Remove,
    /// IP-4: make the account keyless (crypto §26.6).
    MakeKeyless,
}

/// State.
#[derive(Default)]
pub struct State {
    /// `None` while loading.
    pub keys: Option<Vec<SecurityKeyView>>,
    /// The running call.
    pub busy: Option<Op>,
    /// Last error.
    pub error: Option<String>,
    label: String,
    /// `(key id, new label)` while renaming.
    pub renaming: Option<(String, String)>,
    /// Key id waiting for "remove?" confirmation.
    pub confirm_remove: Option<String>,
    /// IP-4: the shell's account security view (mode, what the builds and server allow).
    pub security: Option<AccountSecurityView>,
    /// IP-4: the delayed `key_add` this screen started (keyless accounts).
    pub started: Option<ActionView>,
    /// IP-4: "Make account keyless?" is open.
    pub confirm_keyless: bool,
    /// IP-4: its "I understand" tick.
    pub keyless_ack: bool,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Reload.
    Reload,
    /// New key label typed.
    Label(String),
    /// Add a key.
    Add,
    /// Ctrl+N / the header's "Add a key": focus the name field (nothing is sent).
    StartAdd,
    /// Start renaming.
    Rename(String),
    /// Rename text.
    RenameText(String),
    /// Save the name.
    RenameSave,
    /// Ask before removing.
    AskRemove(String),
    /// Remove (confirmed).
    Remove,
    /// Close the rename / remove question.
    Escape,
    /// IP-4: ask before making the account keyless.
    AskKeyless,
    /// IP-4: the "I understand" tick.
    KeylessAck(bool),
    /// IP-4: make it keyless (confirmed).
    MakeKeyless,
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// Enter: loads the list.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State::default();
    let e = load(&mut s);
    (s, e)
}

fn load(s: &mut State) -> Effect<Msg> {
    s.busy = Some(Op::Load);
    Effect::call(Request::ListSecurityKeys, |o| Msg::Reply(Op::Load, o))
}

fn count(s: &State) -> usize {
    s.keys.as_ref().map_or(0, Vec::len)
}

/// The shell's latest account security view.
pub fn set_security(s: &mut State, v: Option<&AccountSecurityView>) {
    s.security = v.cloned();
    if !offer_keyless(s) {
        s.confirm_keyless = false;
        s.keyless_ack = false;
    }
}

/// Whether "Make account keyless" is offered (see [`keyless::downgrade_offered`]).
pub fn offer_keyless(s: &State) -> bool {
    keyless::downgrade_offered(s.security.as_ref(), count(s))
}

fn is_keyless(s: &State) -> bool {
    keyless::is_keyless(s.security.as_ref())
}

/// Update.
pub fn update(s: &mut State, msg: Msg, _: &Ctx<'_>) -> Effect<Msg> {
    if s.busy.is_some() && !matches!(msg, Msg::Reply(..) | Msg::Label(_) | Msg::RenameText(_)) {
        return Effect::None;
    }
    match msg {
        Msg::Reload => return load(s),
        Msg::Label(v) => s.label = v,
        Msg::Add => {
            let label = s.label.trim();
            if label.is_empty() || label.chars().count() > 64 {
                return Effect::None;
            }
            let req = Request::AddSecurityKey {
                label: label.to_owned(),
            };
            s.busy = Some(Op::Add);
            s.error = None;
            return Effect::call(req, |o| Msg::Reply(Op::Add, o));
        }
        Msg::StartAdd => {
            // Not over the "remove?" question or a rename in progress (that field has the keys).
            if s.confirm_remove.is_none() && s.renaming.is_none() {
                return Effect::Focus(LABEL_INPUT);
            }
        }
        Msg::Rename(id) => {
            let current = s
                .keys
                .iter()
                .flatten()
                .find(|k| k.id == id)
                .map(|k| k.label.clone())
                .unwrap_or_default();
            s.renaming = Some((id, current));
            s.confirm_remove = None;
            return Effect::Focus(RENAME_INPUT);
        }
        Msg::RenameText(v) => {
            if let Some((_, l)) = s.renaming.as_mut() {
                *l = v;
            }
        }
        Msg::RenameSave => {
            if let Some((id, label)) = s.renaming.clone() {
                let label = label.trim().to_owned();
                if label.is_empty() || label.chars().count() > 64 {
                    return Effect::None;
                }
                s.busy = Some(Op::Rename);
                s.error = None;
                return Effect::call(Request::RenameSecurityKey { key_id: id, label }, |o| {
                    Msg::Reply(Op::Rename, o)
                });
            }
        }
        Msg::AskRemove(id) => {
            if count(s) > MIN_KEYS {
                s.confirm_remove = Some(id);
                s.renaming = None;
            }
        }
        Msg::Remove => {
            if let Some(id) = s.confirm_remove.clone()
                && count(s) > MIN_KEYS
            {
                s.busy = Some(Op::Remove);
                s.error = None;
                return Effect::call(Request::RemoveSecurityKey { key_id: id }, |o| {
                    Msg::Reply(Op::Remove, o)
                });
            }
        }
        Msg::Escape => {
            s.renaming = None;
            s.confirm_remove = None;
            s.confirm_keyless = false;
            s.keyless_ack = false;
        }
        Msg::AskKeyless => {
            if offer_keyless(s) {
                s.confirm_keyless = true;
                s.keyless_ack = false;
                s.renaming = None;
                s.confirm_remove = None;
            }
        }
        Msg::KeylessAck(on) => {
            if s.confirm_keyless {
                s.keyless_ack = on;
            }
        }
        Msg::MakeKeyless => {
            if s.confirm_keyless
                && s.keyless_ack
                && offer_keyless(s)
                && let Some(k) = s.keys.as_ref().and_then(|k| k.first())
            {
                let key_id = k.id.clone();
                s.busy = Some(Op::MakeKeyless);
                s.error = None;
                return Effect::call(Request::MakeAccountKeyless { key_id }, |o| {
                    Msg::Reply(Op::MakeKeyless, o)
                });
            }
        }
        Msg::Reply(op, o) => {
            s.busy = None;
            match o {
                Ok(r) => {
                    if let Reply::SecurityKeys(k) = &*r {
                        s.keys = Some(k.clone());
                    }
                    // A keyless account: adding a key is a delayed action (crypto §26.6).
                    if let Reply::ActionStarted(a) = &*r {
                        if op == Op::Add {
                            s.label.clear();
                        }
                        s.started = Some(a.clone());
                        return Effect::Notify(keyless::started_toast(a)).and(load(s));
                    }
                    if op == Op::MakeKeyless {
                        s.confirm_keyless = false;
                        s.keyless_ack = false;
                        if let Reply::AccountSecurity(v) = &*r {
                            s.security = Some(v.clone());
                        }
                        return Effect::Notify(Toast::safe(
                            "The account is now keyless. Your devices were alerted.",
                        ))
                        .and(load(s));
                    }
                    let toast = match op {
                        Op::Load => None,
                        Op::Add => {
                            s.label.clear();
                            Some("Security key added.")
                        }
                        Op::Rename => {
                            s.renaming = None;
                            Some("Renamed.")
                        }
                        Op::Remove => {
                            s.confirm_remove = None;
                            Some("Security key removed.")
                        }
                        Op::MakeKeyless => None,
                    };
                    let reload = if matches!(&*r, Reply::SecurityKeys(_)) || op == Op::Load {
                        Effect::None
                    } else {
                        load(s)
                    };
                    return match toast {
                        Some(t) => Effect::Notify(Toast::safe(t)).and(reload),
                        None => reload,
                    };
                }
                Err(e) if e.is_cancel() => {}
                Err(e) if e.server_code.as_deref() == Some("min_security_keys") => {
                    s.error = Some("At least two security keys must stay registered (D18).".into());
                }
                Err(e) if e.code == Some(ErrorCode::Locked) => {}
                Err(e) => s.error = Some(e.text()),
            }
        }
    }
    Effect::None
}

/// Keyboard shortcuts of this screen (`None` = not ours): Ctrl+N starts adding a key. The app
/// calls this only while no prompt is open.
pub fn on_key(
    s: &mut State,
    key: &Key,
    mods: Modifiers,
    _captured: bool,
    ctx: &Ctx<'_>,
) -> Option<Effect<Msg>> {
    if !parts::Chord::Ctrl('n').matches(key, mods) {
        return None;
    }
    Some(update(s, Msg::StartAdd, ctx))
}

/// View.
pub fn view<'a>(s: &'a State, _: &Ctx<'a>) -> Element<'a, Msg> {
    let idle = s.busy.is_none();
    let n = count(s);
    let mut c = column![].spacing(20);
    match &s.keys {
        None if s.busy == Some(Op::Load) => c = c.push(parts::skeleton_card()),
        None => {}
        Some(keys) => {
            for k in keys {
                if let Some(status) = &k.mds_flag {
                    c = c.push(ui::banner(
                        Tone::Danger,
                        "Replace this key.",
                        mds_flag_text(k, status),
                        None,
                    ));
                }
            }
            if is_keyless(s) {
                c = c.push(ui::banner(
                    Tone::Info,
                    "No security keys.",
                    keyless_note(s.security.as_ref()),
                    None,
                ));
            } else if n < MIN_KEYS {
                c = c.push(ui::banner(
                    Tone::Attention,
                    format!("{n} of 2 keys."),
                    "Register at least two (D18), for example after a recovery.",
                    None,
                ));
            }
            let rows: Vec<Element<'a, Msg>> = if keys.is_empty() {
                vec![parts::row_44(ui::muted("No security key registered."))]
            } else {
                keys.iter().map(|k| key_row(s, k, idle, n)).collect()
            };
            let mut list = column![parts::rows_card(rows)].spacing(10);
            if n <= MIN_KEYS && n > 0 {
                list = list.push(ui::banner(Tone::Info, "", remove_off_note(n), None));
            }
            c = c.push(parts::section(
                "Registered keys",
                Some(format!("{n} of 2")),
                list,
            ));
        }
    }
    if let Some(a) = s.started.as_ref().filter(|a| keyless::is_open(a)) {
        c = c.push(ui::banner(
            Tone::Attention,
            "Key requested.",
            format!(
                "{} {} Your devices were alerted.",
                a.summary,
                keyless::takes_effect(a)
            ),
            None,
        ));
    }
    let label = ui::input("Name, e.g. YubiKey backup", &s.label, Field::Normal)
        .id(LABEL_INPUT)
        .on_input(Msg::Label)
        .on_submit_maybe(idle.then_some(Msg::Add));
    let add: Element<'a, Msg> = if s.busy == Some(Op::Add) {
        busy("Waiting for the key…", ButtonKind::Primary)
    } else {
        button_with_icon(
            Icon::Add,
            "Add key",
            ButtonKind::Primary,
            Some("Enter"),
            (idle && !s.label.trim().is_empty()).then_some(Msg::Add),
        )
    };
    c = c.push(parts::section(
        "Add a key",
        None,
        ui::card(
            column![
                row![container(label).width(Length::Fill), add]
                    .spacing(space::S)
                    .align_y(Alignment::Center),
                ui::hint(if is_keyless(s) {
                    "Your key's PIN and a touch, then its model and fingerprint: abort if \
                     they're not the key in your hand. On this account the key starts working \
                     only after the account's delay, unless a device cancels it."
                } else {
                    "You'll touch a registered key first (step-up), then the new key (PIN + \
                     touch). The window then shows the new key's model and fingerprint: abort if \
                     they're not the key in your hand."
                }),
            ]
            .spacing(space::S),
        ),
    ));
    if offer_keyless(s) {
        c = c.push(parts::section(
            "Keyless mode",
            None,
            parts::rows_card(vec![parts::setting_row(
                "Make account keyless",
                Some(
                    "Remove the last key. Account changes then wait a delay instead of a touch"
                        .into(),
                ),
                button(
                    "Make keyless…",
                    ButtonKind::DangerOutline,
                    None,
                    idle.then_some(Msg::AskKeyless),
                ),
            )]),
        ));
    }
    if let Some(e) = &s.error {
        c = c.push(parts::error_banner(e));
    }
    let page = parts::pane(
        v3::page_header(
            "Security keys",
            if is_keyless(s) {
                "This account has no security keys. Adding one waits the account's delay."
            } else {
                "At least 2, always. Losing one never locks you out."
            },
            vec![
                button(
                    "Reload",
                    ButtonKind::Ghost,
                    None,
                    idle.then_some(Msg::Reload),
                ),
                button(
                    "Add a key",
                    ButtonKind::Primary,
                    Some("Ctrl+N"),
                    (idle && s.renaming.is_none()).then_some(Msg::StartAdd),
                ),
            ],
        ),
        vec![c.into()],
    );
    if s.confirm_keyless {
        return keyless_confirm(page, s, idle);
    }
    match &s.confirm_remove {
        Some(id) => {
            let name = s
                .keys
                .iter()
                .flatten()
                .find(|k| &k.id == id)
                .map_or("this key", |k| k.label.as_str());
            parts::confirm(
                page,
                "security keys",
                "Remove this key?",
                vec![parts::spans(vec![
                    parts::mono_span(ui::ellipsize(name, 48).into_owned()),
                    parts::plain(
                        " stops working for this account at once. You'll touch another \
                             registered key to confirm (step-up).",
                    ),
                ])],
                ("Keep", Msg::Escape),
                (
                    "Remove key",
                    ButtonKind::Danger,
                    idle.then_some(Msg::Remove),
                ),
            )
        }
        None => page,
    }
}

/// The api.md §20.3 sentence for a key whose model FIDO reported later.
pub fn mds_flag_text(k: &SecurityKeyView, status: &str) -> String {
    format!(
        "Security key {} ({}): FIDO reports {status}. Replace it.",
        k.label,
        k.model.as_deref().unwrap_or("unknown model")
    )
}

/// What the keyless banner says (the delay when the daemon knows it).
fn keyless_note(v: Option<&AccountSecurityView>) -> String {
    let delay = v.and_then(|v| v.action_delay_s).map_or_else(
        || "the account's delay".to_owned(),
        crate::widgets::fmt_duration,
    );
    format!(
        "Account changes wait {delay} and can be cancelled from your other devices. Adding a key \
         is such a change: once it applies, the account uses security keys again."
    )
}

/// "Make account keyless?" (crypto §26.6): what the account loses, an "I understand" tick, then
/// the master password (and the last key's touch) in the daemon's prompts.
fn keyless_confirm<'a>(page: Element<'a, Msg>, s: &'a State, idle: bool) -> Element<'a, Msg> {
    let name = s
        .keys
        .iter()
        .flatten()
        .next()
        .map_or("the last key", |k| k.label.as_str());
    let delay = s
        .security
        .as_ref()
        .and_then(|v| v.action_delay_s)
        .map_or_else(
            || "the server's default delay".to_owned(),
            crate::widgets::fmt_duration,
        );
    let lines: Vec<Element<'a, Msg>> = vec![
        parts::spans(vec![
            parts::mono_span(ui::ellipsize(name, 48).into_owned()),
            parts::plain(
                " is removed now, with a touch of that key. Without a security key, your master \
                 password and a device you have enrolled are the whole credential.",
            ),
        ]),
        parts::note(format!(
            "From then on, changing the master password, adding a key, removing a device and \
             other account changes wait {delay} before they apply. Every device and your phone \
             are alerted, and the change can be cancelled until then."
        ))
        .into(),
        parts::note(
            "New devices and web sign-ins need an approval with a typed code on a device you \
             already use. Someone who has your master password and your oldest device can take \
             over the account; a security key is what stops that. A recovery with your kit can't \
             be cancelled on a keyless account.",
        )
        .into(),
        pvault_ui::blocks::check(
            "I understand: my account will have no security key",
            s.keyless_ack,
            idle.then_some(Msg::KeylessAck as fn(bool) -> Msg),
        ),
    ];
    parts::confirm(
        page,
        "security keys",
        "Make the account keyless?",
        lines,
        ("Keep the key", Msg::Escape),
        (
            "Make keyless",
            ButtonKind::Danger,
            (idle && s.keyless_ack).then_some(Msg::MakeKeyless),
        ),
    )
}

/// Why Remove is off (board 12): at two keys, add one first; below two, never.
pub fn remove_off_note(n: usize) -> String {
    if n == MIN_KEYS {
        "Remove is off because you have exactly 2. Add a third key first, then remove the one \
         you're replacing. Removing needs a touch of a key that stays."
            .to_owned()
    } else {
        "Remove is off: never below 2 keys. Add keys until you have at least 2.".to_owned()
    }
}

/// One key (board 12): name over model, the fingerprint, when it was added, then Rename and
/// Remove (off at two keys, with the reason in its tooltip).
fn key_row<'a>(s: &'a State, k: &'a SecurityKeyView, idle: bool, n: usize) -> Element<'a, Msg> {
    if let Some((_, l)) = s.renaming.as_ref().filter(|(id, _)| *id == k.id) {
        return parts::row_44(
            row![
                parts::icon_tile(Icon::SecurityKey, None, 28.0),
                parts::rename_input(RENAME_INPUT, l, Msg::RenameText, Msg::RenameSave),
                button("Cancel", ButtonKind::Ghost, None, Some(Msg::Escape)),
                button(
                    "Save",
                    ButtonKind::Primary,
                    Some("Enter"),
                    idle.then_some(Msg::RenameSave)
                ),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center),
        );
    }
    let model = model_line(k);
    let words = column![
        text(k.label.as_str())
            .size(size::BODY)
            .font(ui_medium())
            .wrapping(Wrapping::None),
        ui::caption(model).wrapping(Wrapping::None),
    ]
    .spacing(2);
    let can_remove = n > MIN_KEYS;
    let remove = button(
        "Remove…",
        ButtonKind::DangerOutline,
        None,
        (idle && can_remove).then_some(Msg::AskRemove(k.id.clone())),
    );
    let remove = if can_remove {
        remove
    } else {
        pvault_ui::blocks::tip(remove, "You need at least 2 keys")
    };
    let actions = row![
        button(
            "Rename",
            ButtonKind::Ghost,
            None,
            idle.then_some(Msg::Rename(k.id.clone())),
        ),
        remove
    ]
    .spacing(space::XS);
    v3::table_row(vec![
        (words.into(), Length::Fill),
        (
            ui::mono(k.fingerprint.as_str())
                .wrapping(Wrapping::None)
                .into(),
            Length::Fixed(200.0),
        ),
        (
            ui::caption(format!("Added {}", parts::date(k.created_ms)))
                .wrapping(Wrapping::None)
                .into(),
            Length::Fixed(110.0),
        ),
        (
            container(actions).align_right(Length::Fill).into(),
            Length::Fixed(170.0),
        ),
    ])
}

/// The model line: model, certification level and MDS number (api.md §20.4), last use.
pub fn model_line(k: &SecurityKeyView) -> String {
    let mut m = k.model.as_deref().unwrap_or("Unknown model").to_owned();
    if let Some(l) = &k.cert_level {
        m.push_str(&format!(" · FIDO {l}"));
    }
    if let Some(n) = k.mds_no {
        m.push_str(&format!(" · MDS {n}"));
    }
    if let Some(t) = k.last_used_ms {
        m.push_str(&format!(" · used {}", parts::date(t)));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use crate::screens::test_support::status;
    use pvault_native::ipc::SessionState;

    fn key(i: u8) -> SecurityKeyView {
        SecurityKeyView {
            id: format!("k{i}"),
            label: format!("YubiKey {i}"),
            fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
            created_ms: 0,
            model: None,
            last_used_ms: None,
            cert_level: None,
            mds_no: None,
            mds_flag: None,
        }
    }

    #[test]
    fn remove_off_note_and_view() {
        assert!(remove_off_note(2).contains("exactly 2"));
        assert!(remove_off_note(1).contains("never below 2"));
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        s.busy = None;
        for keys in [
            vec![key(1)],
            vec![key(1), key(2)],
            vec![key(1), key(2), key(3)],
        ] {
            s.keys = Some(keys);
            let _ = view(&s, &c);
        }
    }

    #[test]
    fn remove_needs_confirmation_and_more_than_two_keys() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, e) = enter(&c);
        assert_eq!(e.requests(), ["list_security_keys"]);
        update(
            &mut s,
            e.answer(ok(Reply::SecurityKeys(vec![key(1), key(2)])))
                .unwrap(),
            &c,
        );
        update(&mut s, Msg::AskRemove("k1".into()), &c);
        assert!(s.confirm_remove.is_none(), "two keys: remove not offered");
        s.keys = Some(vec![key(1), key(2), key(3)]);
        update(&mut s, Msg::AskRemove("k1".into()), &c);
        assert_eq!(s.confirm_remove.as_deref(), Some("k1"));
        let e = update(&mut s, Msg::Remove, &c);
        assert_eq!(e.requests(), ["remove_security_key"]);
        let mut err = UiError::with_code(ErrorCode::Server, "refused");
        err.server_code = Some("min_security_keys".into());
        update(&mut s, e.answer(Err(err)).unwrap(), &c);
        assert!(s.error.as_deref().unwrap().contains("two"));
    }

    #[test]
    fn rename_and_add() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let mut s = State {
            keys: Some(vec![key(1), key(2)]),
            ..State::default()
        };
        update(&mut s, Msg::Rename("k2".into()), &c);
        update(&mut s, Msg::RenameText("Backup".into()), &c);
        let e = update(&mut s, Msg::RenameSave, &c);
        match e.request_list().as_slice() {
            [Request::RenameSecurityKey { key_id, label }] => {
                assert_eq!((key_id.as_str(), label.as_str()), ("k2", "Backup"))
            }
            other => panic!("{other:?}"),
        }
        update(
            &mut s,
            e.answer(ok(Reply::SecurityKeys(vec![key(1), key(2)])))
                .unwrap(),
            &c,
        );
        assert!(s.renaming.is_none());
        update(&mut s, Msg::Label("Spare".into()), &c);
        let e = update(&mut s, Msg::Add, &c);
        assert_eq!(e.requests(), ["add_security_key"]);
        // A cancelled touch is not an error.
        update(
            &mut s,
            e.answer(Err(UiError::with_code(ErrorCode::Cancelled, "x")))
                .unwrap(),
            &c,
        );
        assert!(s.error.is_none());
    }

    /// IP-4: certification level and MDS number in the model line; a flagged model's banner text
    /// (api.md §20.3).
    #[test]
    fn mds_fields_and_flag() {
        let mut k = key(1);
        k.model = Some("YubiKey 5C".into());
        k.cert_level = Some("L2".into());
        k.mds_no = Some(42);
        assert_eq!(model_line(&k), "YubiKey 5C · FIDO L2 · MDS 42");
        assert_eq!(
            mds_flag_text(&k, "REVOKED"),
            "Security key YubiKey 1 (YubiKey 5C): FIDO reports REVOKED. Replace it."
        );
        assert_eq!(model_line(&key(2)), "Unknown model");
    }

    /// IP-4: on a keyless account adding a key starts the delayed `key_add`: no error, the action
    /// and its time are shown.
    #[test]
    fn add_on_a_keyless_account_starts_a_delayed_action() {
        use crate::screens::keyless::test_support::{action, security};
        use pvault_native::ipc::AccountModeView;
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let mut s = State {
            keys: Some(Vec::new()),
            ..State::default()
        };
        set_security(&mut s, Some(&security(AccountModeView::Keyless)));
        update(&mut s, Msg::Label("Spare".into()), &c);
        let e = update(&mut s, Msg::Add, &c);
        assert_eq!(e.requests(), ["add_security_key"]);
        let mut a = action("a1", "key_add");
        a.started_here = true;
        let e = update(&mut s, e.answer(ok(Reply::ActionStarted(a))).unwrap(), &c);
        assert!(s.error.is_none());
        assert_eq!(s.started.as_ref().map(|a| a.id.as_str()), Some("a1"));
        assert_eq!(e.requests(), ["list_security_keys"]);
        for th in pvault_core::theme::Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = view(&s, &c);
            });
        }
    }

    /// IP-4: "Make account keyless" only with exactly one key, when the builds and the server
    /// allow it, and only after the "I understand" tick. Hidden in the Strict build.
    #[test]
    fn make_keyless_needs_the_last_key_and_a_tick() {
        use crate::screens::keyless::test_support::security;
        use pvault_native::ipc::AccountModeView;
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let mut s = State {
            keys: Some(vec![key(1), key(2)]),
            ..State::default()
        };
        set_security(&mut s, Some(&security(AccountModeView::Keyed)));
        update(&mut s, Msg::AskKeyless, &c);
        assert!(!s.confirm_keyless, "two keys");
        s.keys = Some(vec![key(1)]);
        update(&mut s, Msg::AskKeyless, &c);
        if !keyless::keyless_build() {
            // The Strict build: never offered, nothing sent.
            assert!(!offer_keyless(&s) && !s.confirm_keyless);
            assert!(update(&mut s, Msg::MakeKeyless, &c).requests().is_empty());
            let _ = view(&s, &c);
            return;
        }
        assert!(s.confirm_keyless);
        assert!(
            update(&mut s, Msg::MakeKeyless, &c).requests().is_empty(),
            "no tick"
        );
        update(&mut s, Msg::KeylessAck(true), &c);
        for th in pvault_core::theme::Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = view(&s, &c);
            });
        }
        let e = update(&mut s, Msg::MakeKeyless, &c);
        match e.request_list().as_slice() {
            [Request::MakeAccountKeyless { key_id }] => assert_eq!(key_id, "k1"),
            other => panic!("{other:?}"),
        }
        let e = update(
            &mut s,
            e.answer(ok(Reply::AccountSecurity(security(
                AccountModeView::Keyless,
            ))))
            .unwrap(),
            &c,
        );
        assert!(!s.confirm_keyless);
        assert_eq!(e.requests(), ["list_security_keys"]);
    }

    #[test]
    fn ctrl_n_focuses_the_name_field_and_sends_nothing() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let mut s = State {
            keys: Some(vec![key(1), key(2), key(3)]),
            ..State::default()
        };
        let n = Key::Character("n".into());
        let e = on_key(&mut s, &n, Modifiers::CTRL, false, &c).unwrap();
        assert!(matches!(e, Effect::Focus(LABEL_INPUT)), "{e:?}");
        assert!(e.requests().is_empty());
        // Plain N (typing a name), Ctrl+Shift+N and other chords aren't ours.
        assert!(on_key(&mut s, &n, Modifiers::empty(), false, &c).is_none());
        assert!(on_key(&mut s, &n, Modifiers::CTRL | Modifiers::SHIFT, false, &c).is_none());
        let one = Key::Character("1".into());
        assert!(on_key(&mut s, &one, Modifiers::CTRL, false, &c).is_none());
        // Not over the "remove?" dialog, not while renaming, not while a call runs.
        s.confirm_remove = Some("k1".into());
        let e = on_key(&mut s, &n, Modifiers::CTRL, false, &c).unwrap();
        assert!(matches!(e, Effect::None));
        assert_eq!(s.confirm_remove.as_deref(), Some("k1"));
        s.confirm_remove = None;
        update(&mut s, Msg::Rename("k2".into()), &c);
        let e = on_key(&mut s, &n, Modifiers::CTRL, false, &c).unwrap();
        assert!(matches!(e, Effect::None));
        s.renaming = None;
        s.busy = Some(Op::Add);
        let e = on_key(&mut s, &n, Modifiers::CTRL, false, &c).unwrap();
        assert!(matches!(e, Effect::None));
    }
}
