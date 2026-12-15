//! Fork detection (crypto OPEN-6, D51): this device's account and vault head fingerprints, with how
//! to compare them with another device. Shown on request and when the daemon reports
//! `ForkSuspected`; the suspected state is drawn as board 10 ("Integrity · fork detected"): the
//! danger eyebrow and title, this device's fingerprints, how to compare, "Stop and lock".

use iced::widget::text::Wrapping;
use iced::widget::{column, container, row};
use iced::{Alignment, Element, Length, Theme};
use pvault_native::ipc::{
    ErrorCode, HeadFingerprintView, HeadFingerprintsView, Reply, Request, VaultSummary,
};
use pvault_ui::text;

use crate::ipc::{Effect, Outcome};
use crate::widgets::fmt_time;
use pvault_ui::ButtonKind as UiKind;
use pvault_ui::blocks::{icon_tile, pane_header, section};
use pvault_ui::widget as ui;
use pvault_ui::widget::ButtonSize;
use pvault_ui::{Glyph, Icon, icons};
use pvault_ui::{Tone, color, radius, size, space};

/// State.
#[derive(Default)]
pub struct State {
    /// The fingerprints.
    pub heads: Option<HeadFingerprintsView>,
    /// Waiting for the daemon.
    pub busy: bool,
    /// Last error.
    pub error: Option<String>,
    /// The busy call is a sync (not a reload).
    pub syncing: bool,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Load.
    Load,
    /// Answer.
    Loaded(Outcome),
    /// Older daemon: account fingerprint only.
    Legacy(Outcome),
    /// Sync now, then load.
    Sync,
    /// Sync answer.
    Synced(Outcome),
    /// Close (the parent handles this).
    Close,
    /// "Stop and lock": lock the vault.
    Lock,
    /// Lock answer (the daemon's Locked event moves the window).
    Locked(Outcome),
}

/// Enter: loads.
pub fn enter() -> (State, Effect<Msg>) {
    let mut s = State::default();
    let e = load(&mut s);
    (s, e)
}

fn load(s: &mut State) -> Effect<Msg> {
    s.busy = true;
    Effect::call(Request::HeadFingerprints, Msg::Loaded)
}

/// Update.
pub fn update(s: &mut State, msg: Msg) -> Effect<Msg> {
    match msg {
        Msg::Load if !s.busy => return load(s),
        Msg::Load => {}
        Msg::Loaded(o) => match o.as_deref() {
            Ok(Reply::HeadFingerprints(h)) => {
                s.busy = false;
                s.error = None;
                s.heads = Some(h.clone());
            }
            Ok(_) => s.busy = false,
            Err(e)
                if matches!(
                    e.code,
                    Some(ErrorCode::Unsupported | ErrorCode::NotImplemented)
                ) =>
            {
                return Effect::call(Request::ForkFingerprint, Msg::Legacy);
            }
            Err(e) => {
                s.busy = false;
                s.error = Some(e.text());
            }
        },
        Msg::Legacy(o) => {
            s.busy = false;
            match o.as_deref() {
                Ok(Reply::ForkFingerprint { fingerprint, seq }) => {
                    s.error = None;
                    s.heads = Some(HeadFingerprintsView {
                        account: HeadFingerprintView {
                            seq: *seq,
                            fingerprint: fingerprint.clone(),
                        },
                        vaults: Vec::new(),
                        synced_ms: None,
                    });
                }
                Ok(_) => {}
                Err(e) => s.error = Some(e.text()),
            }
        }
        Msg::Sync if !s.busy => {
            s.busy = true;
            s.syncing = true;
            return Effect::call(Request::Sync, Msg::Synced);
        }
        Msg::Sync => {}
        Msg::Synced(o) => {
            s.busy = false;
            s.syncing = false;
            match o {
                Ok(_) => return load(s),
                Err(e) => s.error = Some(e.text()),
            }
        }
        Msg::Lock if !s.busy => {
            s.busy = true;
            s.error = None;
            return Effect::call(Request::Lock, Msg::Locked);
        }
        Msg::Lock => {}
        Msg::Locked(o) => {
            s.busy = false;
            if let Err(e) = o {
                s.error = Some(e.text());
            }
        }
        Msg::Close => {}
    }
    Effect::None
}

/// One head: what it is, its seq, and its fingerprint large in mono with the digits coloured (as
/// the fingerprint check, `L-Prompts` #5), in a sunken box.
fn head<'a>(label: String, h: &'a HeadFingerprintView) -> Element<'a, Msg> {
    container(
        column![
            row![
                container(ui::caption(label).wrapping(Wrapping::None))
                    .width(Length::Fill)
                    .clip(true),
                ui::mono_caption(format!("#{}", h.seq)),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center),
            ui::secret_text(&h.fingerprint, FINGERPRINT_PX),
        ]
        .spacing(10),
    )
    .padding(space::L)
    .width(Length::Fill)
    .style(pvault_ui::style::sunken)
    .into()
}

/// Fingerprint size (the fingerprint check's 22 px).
const FINGERPRINT_PX: f32 = 22.0;

/// One numbered instruction.
fn step<'a>(n: u8, body: &'a str) -> Element<'a, Msg> {
    row![
        container(ui::mono_caption(format!("{n}."))).width(20),
        ui::small(body).color(color::text()).width(Length::Fill),
    ]
    .spacing(space::S)
    .into()
}

/// The fingerprints of this device (the account head, then each vault head), or their loading /
/// empty state.
fn heads<'a>(s: &'a State, vaults: &'a [VaultSummary]) -> Element<'a, Msg> {
    let Some(h) = &s.heads else {
        return container(ui::muted(if s.busy {
            "Reading this device's fingerprints…"
        } else {
            "No fingerprints yet. Press Reload."
        }))
        .padding(space::L)
        .width(Length::Fill)
        .style(pvault_ui::style::sunken)
        .into();
    };
    let mut c = column![head("Account".into(), &h.account)].spacing(space::S);
    for v in &h.vaults {
        let name = if v.name.is_empty() {
            vaults
                .iter()
                .find(|x| x.id == v.vault)
                .map_or_else(|| v.vault.clone(), |x| x.name.clone())
        } else {
            v.name.clone()
        };
        c = c.push(head(format!("Vault · {name}"), &v.head));
    }
    if h.vaults.is_empty() {
        c = c.push(ui::hint(
            "This daemon reports the account head only; vault heads come with a newer daemon.",
        ));
    }
    if let Some(t) = h.synced_ms {
        c = c.push(ui::hint(format!("Last verified sync {}", fmt_time(t))));
    }
    c.into()
}

/// View: a rare, serious integrity screen when a fork is suspected (danger-bordered panel, no
/// ordinary error look), the calm "Compare devices" otherwise. Same fingerprints in both.
pub fn view<'a>(s: &'a State, suspected: bool, vaults: &'a [VaultSummary]) -> Element<'a, Msg> {
    if suspected {
        return suspected_view(s, vaults);
    }
    let sync = |kind: UiKind| {
        if s.syncing {
            Element::from(ui::button_busy("Syncing…", kind, ButtonSize::Regular, 0.0))
        } else {
            ui::button(
                "Sync now",
                kind,
                ButtonSize::Regular,
                None,
                (!s.busy).then_some(Msg::Sync),
            )
            .into()
        }
    };
    let reload = ui::button(
        "Reload",
        UiKind::Secondary,
        ButtonSize::Regular,
        None,
        (!s.busy).then_some(Msg::Load),
    );
    let (tile, heading, meta, actions): (_, &str, &str, Vec<Element<'a, Msg>>) = if suspected {
        (
            icon_tile(Icon::Fork, Some(Tone::Danger), 40.0),
            "Possible fork: compare devices",
            "Integrity check · don't change items or devices until you have compared",
            vec![
                sync(UiKind::Secondary),
                ui::button(
                    "Stop",
                    UiKind::Secondary,
                    ButtonSize::Regular,
                    Some("Esc"),
                    Some(Msg::Close),
                )
                .into(),
            ],
        )
    } else {
        (
            icon_tile(Icon::Fork, None, 40.0),
            "Compare devices",
            "Integrity check · this device's view of your vault history",
            vec![
                sync(UiKind::Primary),
                ui::button(
                    "Close",
                    UiKind::Ghost,
                    ButtonSize::Regular,
                    Some("Esc"),
                    Some(Msg::Close),
                )
                .into(),
            ],
        )
    };
    let mut page =
        pvault_ui::blocks::pane_column(pane_header(tile, heading, meta, actions), Vec::new());

    let mut panel = column![].spacing(space::L);
    if suspected {
        panel = panel.push(
            row![
                icons::glyph(Glyph::Danger, 20.0, color::danger()),
                column![
                    text("This device may be seeing a different history from your other devices.")
                        .size(size::SUBTITLE)
                        .font(pvault_ui::fonts::ui_bold())
                        .color(color::danger()),
                    ui::small(
                        "The server can't read or forge your vault, but it could show different \
                         devices different, older histories. Check by eye before you trust it \
                         again."
                    )
                    .color(color::text()),
                ]
                .spacing(space::XS)
                .width(Length::Fill),
            ]
            .spacing(space::M),
        );
    } else {
        panel = panel.push(
            ui::small(
                "The server can't read or forge your vault, but it could show different devices \
             different, older histories. These fingerprints let you check by eye that every \
             device sees the same one.",
            )
            .color(color::text_muted()),
        );
    }
    panel = panel.push(section("This device", None, heads(s, vaults)));
    panel = panel.push(section(
        "Compare on another device",
        None,
        column![
            step(
                1,
                "Press Sync now here and on the other device (phone, browser, the other \
                 computer)."
            ),
            step(
                2,
                "Open this screen there (Items → Compare devices) and compare each line."
            ),
            step(
                3,
                "Same number (#) and same fingerprint: fine. Same number but a different \
                 fingerprint: a fork. Stop, keep both devices as they are, and check the server. \
                 Different numbers: sync the older device again and compare once more."
            ),
        ]
        .spacing(space::S),
    ));
    if let Some(e) = &s.error {
        panel = panel.push(ui::banner(
            Tone::Danger,
            "Couldn't load.",
            e.as_str(),
            Some(reload.into()),
        ));
    } else {
        panel = panel.push(row![reload]);
    }
    let panel = container(panel).padding(20).width(Length::Fill);
    page = page.push(if suspected {
        panel.style(|_: &Theme| {
            pvault_ui::style::boxed(
                Some(color::surface()),
                Some(color::danger_border()),
                radius::M,
            )
        })
    } else {
        panel.style(pvault_ui::style::card)
    });
    page.into()
}

/// The vault name of a head.
fn vault_name<'a>(
    v: &'a pvault_native::ipc::VaultFingerprintView,
    vaults: &'a [VaultSummary],
) -> &'a str {
    if v.name.is_empty() {
        vaults
            .iter()
            .find(|x| x.id == v.vault)
            .map_or(v.vault.as_str(), |x| x.name.as_str())
    } else {
        v.name.as_str()
    }
}

/// Board 10, "Integrity · fork detected": what this device last saw (the server's side isn't
/// known to the window, so there is no side-by-side and no "trust the server" action), how to
/// compare on another device, then Sync now, Close and "Stop and lock".
fn suspected_view<'a>(s: &'a State, vaults: &'a [VaultSummary]) -> Element<'a, Msg> {
    use pvault_ui::v3_setup as v3;
    let mut c = column![v3::head(
        "integrity · stopped",
        "The server shows a different history",
        Some(
            "The account history the server sent doesn't continue the one this device has, so \
             this device didn't accept it. Someone may be showing it a forked vault. Compare on \
             another device before doing anything."
                .into()
        ),
        true,
        false,
    )]
    .spacing(20);
    match &s.heads {
        Some(h) => {
            let when = h
                .synced_ms
                .map_or_else(String::new, |t| format!(" · {}", fmt_time(t)));
            let mut cards = column![v3::fingerprint_card(
                "This device last saw · account".into(),
                &h.account.fingerprint,
                format!("{}{when}", v3::fmt_rev(h.account.seq)),
                false,
            )]
            .spacing(space::S);
            for v in &h.vaults {
                cards = cards.push(v3::fingerprint_card(
                    format!("This device last saw · vault {}", vault_name(v, vaults)),
                    &v.head.fingerprint,
                    v3::fmt_rev(v.head.seq),
                    false,
                ));
            }
            c = c.push(cards);
        }
        None => c = c.push(heads(s, vaults)),
    }
    c = c.push(
        column![
            step(
                1,
                "On another device (phone, browser, the other computer), press Sync now, then \
                 open Items → Compare devices."
            ),
            step(
                2,
                "If it shows the same number and fingerprint as this device, the server changed \
                 history: stop, keep both devices as they are, and check the server."
            ),
            step(
                3,
                "If its number is higher, sync this device again and compare once more. Don't \
                 change items or devices until both agree."
            ),
        ]
        .spacing(space::S),
    );
    if let Some(e) = &s.error {
        c = c.push(ui::banner(Tone::Danger, "", e.as_str(), None));
    }
    let sync: Element<'a, Msg> = if s.syncing {
        ui::button_busy("Syncing…", UiKind::Secondary, ButtonSize::Dialog, 0.0).into()
    } else {
        v3::action(
            "Sync now",
            UiKind::Secondary,
            None,
            (!s.busy).then_some(Msg::Sync),
        )
    };
    c = c.push(v3::actions(
        vec![v3::action(
            "Close",
            UiKind::Ghost,
            Some("Esc"),
            Some(Msg::Close),
        )],
        vec![
            sync,
            v3::action(
                "Stop and lock",
                UiKind::Primary,
                None,
                (!s.busy).then_some(Msg::Lock),
            ),
        ],
    ));
    c.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use pvault_native::ipc::VaultFingerprintView;

    #[test]
    fn loads_heads_and_falls_back_on_old_daemons() {
        let (mut s, e) = enter();
        assert_eq!(e.requests(), ["head_fingerprints"]);
        let m = e
            .answer(Err(UiError::with_code(ErrorCode::Unsupported, "old")))
            .unwrap();
        let e = update(&mut s, m);
        assert_eq!(e.requests(), ["fork_fingerprint"]);
        let m = e
            .answer(ok(Reply::ForkFingerprint {
                fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
                seq: 41,
            }))
            .unwrap();
        update(&mut s, m);
        assert_eq!(s.heads.as_ref().unwrap().account.seq, 41);

        let (mut s, e) = enter();
        let m = e
            .answer(ok(Reply::HeadFingerprints(HeadFingerprintsView {
                account: HeadFingerprintView {
                    seq: 3,
                    fingerprint: "0000 1111 2222 3333".into(),
                },
                vaults: vec![VaultFingerprintView {
                    vault: "v1".into(),
                    name: "Personal".into(),
                    head: HeadFingerprintView {
                        seq: 9,
                        fingerprint: "aaaa bbbb cccc dddd".into(),
                    },
                }],
                synced_ms: Some(1),
            })))
            .unwrap();
        update(&mut s, m);
        assert_eq!(s.heads.as_ref().unwrap().vaults.len(), 1);
        // Sync, then reload.
        let e = update(&mut s, Msg::Sync);
        assert_eq!(e.requests(), ["sync"]);
        let m = e.answer(ok(Reply::Ok)).unwrap();
        assert_eq!(update(&mut s, m).requests(), ["head_fingerprints"]);
    }

    #[test]
    fn both_states_render_and_the_suspected_one_offers_no_trust_action() {
        let (mut s, _) = enter();
        let _ = view(&s, true, &[]);
        let _ = view(&s, false, &[]);
        // There is no "trust the server" message: the screen can only compare, sync, reload,
        // close and lock.
        let e = update(&mut s, Msg::Sync);
        assert!(e.requests().is_empty(), "no sync while loading");
        s.busy = false;
        let e = update(&mut s, Msg::Sync);
        assert!(s.syncing);
        let m = e.answer(ok(Reply::Ok)).unwrap();
        update(&mut s, m);
        assert!(!s.syncing);
        s.busy = false;
        s.heads = Some(HeadFingerprintsView {
            account: HeadFingerprintView {
                seq: 2058,
                fingerprint: "9c4e 21b0".into(),
            },
            vaults: Vec::new(),
            synced_ms: Some(0),
        });
        let _ = view(&s, true, &[]);
        let e = update(&mut s, Msg::Lock);
        assert_eq!(e.requests(), ["lock"]);
        assert!(update(&mut s, Msg::Lock).requests().is_empty(), "once");
        update(&mut s, e.answer(ok(Reply::Ok)).unwrap());
        assert!(!s.busy && s.error.is_none());
    }
}
