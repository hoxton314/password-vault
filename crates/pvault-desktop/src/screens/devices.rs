//! Devices (api.md §4.10, D42, D54): list (revoked ones included), rename, revoke another device
//! (step-up touch, through prompts), sign this device out (no step-up, D54).
//!
//! Drawn as design v3 board 12 ("Devices"): the header sentence and "Sign this computer out", a
//! table of name (with "This device" / "Revoked"), platform, last seen and the row's actions.

use iced::widget::{column, container, row};
use iced::{Alignment, Element, Length};
use pvault_native::ipc::{DeviceView, Reply, Request};
use pvault_ui::fonts::ui_medium;
use pvault_ui::text;
use pvault_ui::v3_settings as v3;
use pvault_ui::widget as ui;
use pvault_ui::{ButtonKind, Tone, color, size, space};

use super::parts::{self, button};
use super::{Ctx, Route};
use crate::ipc::{Effect, Outcome};
use crate::widgets::{Toast, fmt_time};

/// The rename field.
pub const RENAME_INPUT: &str = "devices-rename";

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// List.
    Load,
    /// Rename.
    Rename,
    /// Revoke another device.
    Revoke,
    /// Sign this device out.
    SignOut,
}

/// What the confirmation bar asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    /// Revoke that device.
    Revoke(String),
    /// Sign this device out.
    SignOut,
}

/// State.
#[derive(Default)]
pub struct State {
    /// `None` while loading.
    pub devices: Option<Vec<DeviceView>>,
    /// The running call.
    pub busy: Option<Op>,
    /// Last error.
    pub error: Option<String>,
    /// `(device id, new name)` while renaming.
    pub renaming: Option<(String, String)>,
    /// Waiting for confirmation.
    pub confirm: Option<Confirm>,
    /// After a revoke: suggest an MP change (api.md §4.10).
    pub suggest_mp_change: bool,
    /// IP-4: a revoke that started a delayed action (keyless accounts, crypto §26.3).
    pub started: Option<pvault_native::ipc::ActionView>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Reload.
    Reload,
    /// Start renaming.
    Rename(String),
    /// Rename text.
    RenameText(String),
    /// Save the name.
    RenameSave,
    /// Ask before revoking.
    AskRevoke(String),
    /// Ask before signing out.
    AskSignOut,
    /// Confirmed.
    Confirm,
    /// Close the question / rename.
    Escape,
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// Enter: loads.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State::default();
    let e = load(&mut s);
    (s, e)
}

fn load(s: &mut State) -> Effect<Msg> {
    s.busy = Some(Op::Load);
    Effect::call(Request::ListDevices, |o| Msg::Reply(Op::Load, o))
}

fn device<'a>(s: &'a State, id: &str) -> Option<&'a DeviceView> {
    s.devices.iter().flatten().find(|d| d.id == id)
}

/// Update.
pub fn update(s: &mut State, msg: Msg, _: &Ctx<'_>) -> Effect<Msg> {
    if s.busy.is_some() && !matches!(msg, Msg::Reply(..) | Msg::RenameText(_)) {
        return Effect::None;
    }
    match msg {
        Msg::Reload => return load(s),
        Msg::Rename(id) => {
            let name = device(s, &id).map(|d| d.name.clone()).unwrap_or_default();
            s.renaming = Some((id, name));
            s.confirm = None;
            return Effect::Focus(RENAME_INPUT);
        }
        Msg::RenameText(v) => {
            if let Some((_, n)) = s.renaming.as_mut() {
                *n = v;
            }
        }
        Msg::RenameSave => {
            if let Some((id, name)) = s.renaming.clone() {
                let name = name.trim().to_owned();
                if name.is_empty()
                    || name.chars().count() > 64
                    || name.chars().any(char::is_control)
                {
                    return Effect::None;
                }
                s.busy = Some(Op::Rename);
                s.error = None;
                return Effect::call(
                    Request::RenameDevice {
                        device_id: id,
                        name,
                    },
                    |o| Msg::Reply(Op::Rename, o),
                );
            }
        }
        Msg::AskRevoke(id) => {
            if device(s, &id).is_some_and(|d| !d.current && d.revoked_ms.is_none()) {
                s.confirm = Some(Confirm::Revoke(id));
                s.renaming = None;
            }
        }
        Msg::AskSignOut => {
            s.confirm = Some(Confirm::SignOut);
            s.renaming = None;
        }
        Msg::Confirm => match s.confirm.clone() {
            Some(Confirm::Revoke(id)) => {
                s.busy = Some(Op::Revoke);
                s.error = None;
                return Effect::call(Request::RevokeDevice { device_id: id }, |o| {
                    Msg::Reply(Op::Revoke, o)
                });
            }
            Some(Confirm::SignOut) => {
                s.busy = Some(Op::SignOut);
                s.error = None;
                return Effect::call(Request::SignOutThisDevice, |o| Msg::Reply(Op::SignOut, o));
            }
            None => {}
        },
        Msg::Escape => {
            s.renaming = None;
            s.confirm = None;
        }
        Msg::Reply(op, o) => {
            s.busy = None;
            match o {
                Ok(r) => {
                    if let Reply::Devices(d) = &*r {
                        s.devices = Some(d.clone());
                    }
                    // A keyless account: the removal waits the account's delay.
                    if let Reply::ActionStarted(a) = &*r {
                        s.confirm = None;
                        s.started = Some(a.clone());
                        return Effect::Notify(super::keyless::started_toast(a)).and(load(s));
                    }
                    match op {
                        Op::Load => {}
                        Op::Rename => {
                            s.renaming = None;
                            let reload = if matches!(&*r, Reply::Devices(_)) {
                                Effect::None
                            } else {
                                load(s)
                            };
                            return Effect::Notify(Toast::safe("Renamed.")).and(reload);
                        }
                        Op::Revoke => {
                            s.confirm = None;
                            s.suggest_mp_change = true;
                            return Effect::Notify(Toast::safe("Device revoked.")).and(load(s));
                        }
                        Op::SignOut => {
                            return Effect::Notify(Toast::info(
                                "This device was signed out and its local data wiped.",
                            ))
                            .and(Effect::RefreshStatus)
                            .and(Effect::Navigate(Route::Welcome));
                        }
                    }
                }
                Err(e) if e.is_cancel() => {}
                Err(e) => s.error = Some(e.text()),
            }
        }
    }
    Effect::None
}

/// The table's columns (board 12): name, platform, last seen, actions.
const COLS: [(&str, Length); 4] = [
    ("Name", Length::FillPortion(14)),
    ("Platform", Length::FillPortion(10)),
    ("Last seen", Length::Fixed(150.0)),
    ("", Length::Fixed(170.0)),
];

/// The platform as the table shows it ("linux" → "Linux"); unknown values as sent.
pub fn platform_label(p: &str) -> String {
    match p.to_ascii_lowercase().as_str() {
        "linux" => "Linux".into(),
        "windows" => "Windows".into(),
        "macos" => "macOS".into(),
        "ios" => "iOS".into(),
        "ipados" => "iPadOS".into(),
        "android" => "Android".into(),
        "extension" | "browser" => "Browser extension".into(),
        _ => p.to_owned(),
    }
}

/// The device key's kind as the list shows it (D74): a hardware key is the TPM's on Linux and
/// Windows (Secure Enclave / Keystore on phones, WebCrypto in a browser). `None` from an older
/// server.
pub fn key_label(platform: &str, hardware_key: Option<bool>) -> Option<&'static str> {
    let tpm = matches!(platform.to_ascii_lowercase().as_str(), "linux" | "windows");
    hardware_key.map(|h| match (h, tpm) {
        (false, _) => "software key",
        (true, true) => "hardware key",
        (true, false) => "hardware key",
    })
}

/// View.
pub fn view<'a>(s: &'a State, _: &Ctx<'a>) -> Element<'a, Msg> {
    let idle = s.busy.is_none();
    let mut c = column![].spacing(18);
    if let Some(a) = s.started.as_ref().filter(|a| super::keyless::is_open(a)) {
        c = c.push(ui::banner(
            Tone::Attention,
            "Removal requested.",
            format!(
                "{} {} Your devices were alerted.",
                a.summary,
                super::keyless::takes_effect(a)
            ),
            None,
        ));
    }
    if s.suggest_mp_change {
        c = c.push(ui::banner(
            Tone::Attention,
            "Consider a new master password.",
            "If the revoked device may still hold this vault's local key blob (a lost or stolen \
             machine), change the master password.",
            None,
        ));
    }
    let count = s.devices.as_ref().map(|list| {
        let active = list.iter().filter(|d| d.revoked_ms.is_none()).count();
        let revoked = list.len() - active;
        if revoked > 0 {
            format!("{active} active · {revoked} revoked")
        } else {
            format!("{active} active")
        }
    });
    match &s.devices {
        None if s.busy == Some(Op::Load) => c = c.push(parts::skeleton_card()),
        None => {}
        Some(list) if list.is_empty() => {
            c = c.push(parts::rows_card(vec![parts::row_44(ui::muted(
                "No devices listed.",
            ))]));
        }
        Some(list) => {
            let mut rows = vec![v3::table_header(&COLS)];
            rows.extend(list.iter().map(|d| device_row(s, d, idle)));
            c = c.push(parts::section("Devices", count, parts::rows_card(rows)));
        }
    }
    if let Some(e) = &s.error {
        c = c.push(ui::banner(
            Tone::Danger,
            "",
            e.as_str(),
            Some(
                ui::button(
                    "Reload",
                    ButtonKind::Secondary,
                    ui::ButtonSize::Small,
                    None,
                    idle.then_some(Msg::Reload),
                )
                .into(),
            ),
        ));
    }
    c = c.push(ui::hint(
        "Signing this computer out wipes its local data and needs no touch.",
    ));
    let page = parts::pane(
        v3::page_header(
            "Devices",
            "Everything that can open your vault. Revoking another device needs your security \
             key.",
            vec![
                button(
                    "Reload",
                    ButtonKind::Ghost,
                    None,
                    idle.then_some(Msg::Reload),
                ),
                button(
                    "Sign this computer out…",
                    ButtonKind::Secondary,
                    None,
                    idle.then_some(Msg::AskSignOut),
                ),
            ],
        ),
        vec![c.into()],
    );
    match &s.confirm {
        Some(Confirm::Revoke(id)) => {
            let name = device(s, id).map_or("this device", |d| d.name.as_str());
            parts::confirm(
                page,
                "devices",
                "Revoke this device?",
                vec![parts::spans(vec![
                    parts::mono_span(ui::ellipsize(name, 48).into_owned()),
                    parts::plain(
                        " is signed out everywhere at once. You'll touch a security key to \
                             confirm (step-up).",
                    ),
                ])],
                ("Keep", Msg::Escape),
                (
                    "Revoke device",
                    ButtonKind::Danger,
                    idle.then_some(Msg::Confirm),
                ),
            )
        }
        Some(Confirm::SignOut) => parts::confirm(
            page,
            "devices",
            "Sign this device out?",
            vec![
                parts::note(
                    "Its local data is wiped, with its rescue copy if it keeps one. To use it again you'll need the master password \
                     and a security key. This device's rollback memory (what it has already \
                     seen of your account) is reset too: its next enrolment starts as a new \
                     device.",
                )
                .into(),
            ],
            ("Stay", Msg::Escape),
            ("Sign out", ButtonKind::Danger, idle.then_some(Msg::Confirm)),
        ),
        None => page,
    }
}

fn device_row<'a>(s: &'a State, d: &'a DeviceView, idle: bool) -> Element<'a, Msg> {
    let renaming = s.renaming.as_ref().filter(|(id, _)| *id == d.id);
    let revoked = d.revoked_ms.is_some();
    let name: Element<'a, Msg> = match renaming {
        Some((_, n)) => parts::rename_input(RENAME_INPUT, n, Msg::RenameText, Msg::RenameSave),
        None => {
            let mut r = row![
                container(
                    text(d.name.as_str())
                        .size(size::BODY)
                        .font(ui_medium())
                        .color(if revoked {
                            color::text_muted()
                        } else {
                            color::text()
                        })
                        .wrapping(iced::widget::text::Wrapping::None)
                )
                .clip(true)
            ]
            .spacing(space::S)
            .align_y(Alignment::Center);
            if d.current {
                r = r.push(ui::tag(Tone::Info, "This device"));
            }
            if revoked {
                r = r.push(ui::tag(Tone::Danger, "Revoked"));
            }
            r.into()
        }
    };
    let enrolled = match key_label(&d.platform, d.hardware_key) {
        Some(k) => format!("enrolled {} · {k}", parts::date(d.created_ms)),
        None => format!("enrolled {}", parts::date(d.created_ms)),
    };
    let platform = column![
        ui::muted(platform_label(&d.platform)).wrapping(iced::widget::text::Wrapping::None),
        ui::caption(enrolled).wrapping(iced::widget::text::Wrapping::None),
    ]
    .spacing(2);
    let seen = match (d.revoked_ms, d.last_seen_ms) {
        (Some(t), _) => format!("revoked {}", fmt_time(t)),
        (None, Some(t)) => fmt_time(t),
        (None, None) => "never".into(),
    };
    let actions: Element<'a, Msg> = if renaming.is_some() {
        row![
            button("Cancel", ButtonKind::Ghost, None, Some(Msg::Escape)),
            button(
                "Save",
                ButtonKind::Primary,
                Some("Enter"),
                idle.then_some(Msg::RenameSave)
            ),
        ]
        .spacing(space::XS)
        .into()
    } else if revoked {
        iced::widget::Space::new().into()
    } else {
        let mut r = row![button(
            "Rename",
            ButtonKind::Ghost,
            None,
            idle.then_some(Msg::Rename(d.id.clone()))
        )]
        .spacing(space::XS);
        if !d.current {
            r = r.push(button(
                "Revoke…",
                ButtonKind::DangerOutline,
                None,
                idle.then_some(Msg::AskRevoke(d.id.clone())),
            ));
        }
        r.into()
    };
    v3::table_row(vec![
        (name, COLS[0].1),
        (platform.into(), COLS[1].1),
        (
            ui::mono_caption(seen)
                .wrapping(iced::widget::text::Wrapping::None)
                .into(),
            COLS[2].1,
        ),
        (
            container(actions).align_right(Length::Fill).into(),
            COLS[3].1,
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;
    use crate::screens::test_support::status;
    use pvault_native::ipc::SessionState;

    fn dev(id: &str, current: bool) -> DeviceView {
        DeviceView {
            id: id.into(),
            name: id.into(),
            platform: "linux".into(),
            created_ms: 0,
            last_seen_ms: None,
            current,
            revoked_ms: None,
            hardware_key: None,
            key_fingerprint: None,
        }
    }

    #[test]
    fn revoke_others_only_and_sign_out_self() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, e) = enter(&c);
        update(
            &mut s,
            e.answer(ok(Reply::Devices(vec![
                dev("me", true),
                dev("phone", false),
            ])))
            .unwrap(),
            &c,
        );
        update(&mut s, Msg::AskRevoke("me".into()), &c);
        assert!(
            s.confirm.is_none(),
            "can't revoke itself (that is sign-out)"
        );
        update(&mut s, Msg::AskRevoke("phone".into()), &c);
        let e = update(&mut s, Msg::Confirm, &c);
        assert_eq!(e.requests(), ["revoke_device"]);
        let after = update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert_eq!(after.requests(), ["list_devices"], "reloads");
        assert!(s.suggest_mp_change);
        s.busy = None;
        update(&mut s, Msg::AskSignOut, &c);
        let e = update(&mut s, Msg::Confirm, &c);
        assert_eq!(e.requests(), ["sign_out_this_device"]);
        let after = update(
            &mut s,
            e.answer(ok(Reply::Status(status(SessionState::NoAccount))))
                .unwrap(),
            &c,
        );
        assert_eq!(after.navigation(), Some(Route::Welcome));
    }

    /// IP-4: on a keyless account a revoke starts a delayed action: no error, no "consider a new
    /// master password" yet, the time it takes effect is shown.
    #[test]
    fn revoke_on_a_keyless_account_waits() {
        use crate::screens::keyless::test_support::action;
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, e) = enter(&c);
        update(
            &mut s,
            e.answer(ok(Reply::Devices(vec![
                dev("me", true),
                dev("phone", false),
            ])))
            .unwrap(),
            &c,
        );
        update(&mut s, Msg::AskRevoke("phone".into()), &c);
        let e = update(&mut s, Msg::Confirm, &c);
        let after = update(
            &mut s,
            e.answer(ok(Reply::ActionStarted(action("a1", "revoke"))))
                .unwrap(),
            &c,
        );
        assert_eq!(after.requests(), ["list_devices"]);
        assert!(s.error.is_none() && s.confirm.is_none() && !s.suggest_mp_change);
        assert!(s.started.is_some());
        for th in pvault_core::theme::Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = view(&s, &c);
            });
        }
    }

    #[test]
    fn platform_labels_and_table_view() {
        assert_eq!(platform_label("linux"), "Linux");
        assert_eq!(platform_label("iOS"), "iOS");
        assert_eq!(platform_label("plan9"), "plan9");
        assert_eq!(key_label("linux", Some(true)), Some("hardware key"));
        assert_eq!(key_label("linux", Some(false)), Some("software key"));
        assert_eq!(key_label("ios", Some(true)), Some("hardware key"));
        assert_eq!(key_label("linux", None), None);
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        let mut revoked = dev("old", false);
        revoked.revoked_ms = Some(1);
        s.busy = None;
        s.devices = Some(vec![dev("me", true), dev("phone", false), revoked]);
        let _ = view(&s, &c);
        update(&mut s, Msg::Rename("phone".into()), &c);
        let _ = view(&s, &c);
    }
}
