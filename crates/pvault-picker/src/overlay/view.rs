//! The approval prompt's view (design C v2, `L-Keyring`): one prompt at a time in a 480 px dialog
//! that is the whole window. The window is square-cornered (the compositor draws its own border and
//! rounding), so the dialog's frame has no radius or shadow here.
//!
//! The D61 unlock prompt ([`PromptKind::UnlockVault`], `L-Keyring` variant D "Vault locked ·
//! unlock, then touch") has its own view ([`unlock`]): the PIN or master password field, the
//! other way in, Deny (Esc) and Unlock (Enter), the unsealing busy state, and the "N apps
//! waiting" footer.
//!
//! Design v3 (`L-Prompts2`, the prompt family's new members) inside this window's frame (the
//! strip stays: it is the drag handle and carries the context, "keyring · read × 3",
//! "browser pairing · 1 of 3 · 1a2b3c4d"): the unlock prompt's optional quick-unlock PIN and
//! its "other way in" on the action row (1–2); the batched keyring approval's item rows, what
//! joined, its scope and the counted touch line (3–5); the pairing steps with the grouped code
//! field, the touch, and code 2 in large mono with its warning (6–8); the verify prompt's
//! titles, hint line and PIN-gone banner (10–13).
//!
//! Safety rules drawn here: a prompt a click can't approve ([`prompt_ui::touch_only`]) offers only
//! Deny / Cancel ([`controls`]); the working state (after an answer) has no controls; every text
//! from the daemon is cleaned before it is shown, and names derived from it for the title are
//! always shown in full in the who/what block too.

use iced::border::Radius;
use iced::widget::text::Span;
use iced::widget::{Column, Space, column, container, mouse_area, row, scrollable, span};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding, Shadow};
use pvault_native::ipc::prompt_ui::{self, UiAction, UiAnswer};
use pvault_native::ipc::{FingerprintState, PairStage, PromptKind, PromptUnlockMethod};
use pvault_ui::blocks::{attempts_hint, attention_panel, kv_mono, kv_text, scope_line};
use pvault_ui::daemon_text::{
    batch_count, batch_joined, batch_rows, capitalise, keyring_access, keyring_verb_counted,
    split_unverified,
};
pub(super) use pvault_ui::daemon_text::{program_name, requester_kind};
use pvault_ui::rich_text;
use pvault_ui::text;
use pvault_ui::v3_prompts as v3;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Glyph, Icon, Tone, color, fonts, icons, layout, radius, size, space};
use zeroize::Zeroizing;

use super::{MIN_QUICK_PIN, Message, Open, PAIR_CODE_LEN, PIN_ID, QUICK_PIN_ID, Typed, c};

/// Label width of the who/what block (the design's 84 px).
const KV_LABEL: f32 = 84.0;
/// The requester line's size (the design's 17/22).
const REQUESTER_TITLE: f32 = 17.0;

/// The clickable controls a prompt offers, by the action they send. A prompt a click can't
/// approve never has a [`UiAction::Primary`] control (D46 / TM-R40).
pub(super) fn controls(kind: &PromptKind) -> &'static [UiAction] {
    match kind {
        k if prompt_ui::takes_secret(k) || matches!(k, PromptKind::PinRetriesLow { .. }) => {
            &[UiAction::Cancel, UiAction::Primary]
        }
        PromptKind::ApproveSshUse { .. }
        | PromptKind::ApproveSecretAccess { .. }
        | PromptKind::ApproveRelease { .. } => &[UiAction::Deny],
        // Touch prompts, and prompts that belong in the vault window: a way out only.
        _ => &[UiAction::Cancel],
    }
}

/// The banner tone of the fingerprint note (D114): it stands out once a finger wasn't accepted.
pub(crate) fn fingerprint_tone(state: Option<FingerprintState>) -> Tone {
    match state {
        Some(FingerprintState::Ready) => Tone::Info,
        _ => Tone::Attention,
    }
}

/// The whole window: the front prompt (nothing between prompts; the window is closed then).
pub(super) fn view(
    open: Option<&Open>,
    queued: usize,
    now_ms: i64,
    after_unlock: bool,
) -> Element<'_, Message> {
    let Some(open) = open else {
        return Space::new().into();
    };
    let look = Look::of(&open.prompt.kind);
    if matches!(open.prompt.kind, PromptKind::UnlockVault { .. })
        && !matches!(open.sent, Some(UiAnswer::Cancel | UiAnswer::Deny))
    {
        return unlock(open, &look, now_ms);
    }
    if let Some(sent) = open.sent {
        return working(&look, &open.prompt.kind, sent, now_ms);
    }
    let left = prompt_ui::seconds_left(open.prompt.timeout_seconds, now_ms - open.received_ms);
    let mut middle = body(open, &look);
    // Review I1: after an unlock in this window, the touch is a separate step.
    if after_unlock && prompt_ui::touch_only(&open.prompt.kind) {
        middle = column![step_line(), middle].spacing(space::L);
    }
    if open.prompt.key_missing {
        middle = middle.push(ui::banner(
            Tone::Attention,
            "",
            prompt_ui::KEY_MISSING_NOTE,
            None,
        ));
    }
    if let Some(note) = prompt_ui::fingerprint_note(open.prompt.fingerprint) {
        middle = middle.push(ui::banner(
            fingerprint_tone(open.prompt.fingerprint),
            "",
            note,
            None,
        ));
    }
    if let Some(e) = &open.error {
        middle = middle.push(ui::banner(Tone::Danger, "", e.clone(), None));
    }
    // L-Prompts2 6–8: a pairing is refused when its time runs out.
    let footer_left = if matches!(open.prompt.kind, PromptKind::PairBrowser { .. }) {
        v3::expires_line(left)
    } else if look.denies_itself {
        format!("Denies itself in {left} s")
    } else {
        format!("Times out in {left} s")
    };
    let footer_right = match queued.saturating_sub(1) {
        0 => "nothing else waiting".to_owned(),
        n => format!("{n} more waiting"),
    };
    let attention = look.unverified.is_some();
    container(column![
        strip(&look, attention, false),
        scrollable(
            container(middle.spacing(space::L))
                .padding(Padding {
                    top: 18.0,
                    right: 20.0,
                    bottom: 0.0,
                    left: 20.0,
                })
                .width(Length::Fill),
        )
        .height(Length::Fill),
        container(bottom(open))
            .padding(Padding {
                top: space::L,
                right: 20.0,
                bottom: 20.0,
                left: 20.0,
            })
            .width(Length::Fill),
        ui::divider(),
        container(row![
            ui::mono_caption(footer_left),
            Space::new().width(Length::Fill),
            ui::mono_caption(footer_right),
        ])
        .padding(Padding::from([8.0, 20.0]))
        .width(Length::Fill)
        .style(|t: &iced::Theme| square(pvault_ui::style::dialog_footer(t))),
    ])
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(1)
    .style(move |t: &iced::Theme| {
        square(if attention {
            pvault_ui::style::boxed(Some(color::raised()), Some(color::attention()), 0.0)
        } else {
            pvault_ui::style::dialog(t)
        })
    })
    .into()
}

// --- what a prompt looks like --------------------------------------------------------------------

/// The parts of a prompt's look read from its kind.
struct Look {
    /// "Password Vault · keyring".
    strip: String,
    /// The kind of access, mono, right of the strip ("read", "read × 3", "sign", "PIN", the
    /// pairing step "1 of 3 · 1a2b3c4d").
    access: String,
    /// The program that asks (short name, for the avatar and the title).
    program: Option<String>,
    /// Why the daemon couldn't verify the program, if it says so.
    unverified: Option<String>,
    /// An approval that denies itself when nobody touches the key.
    denies_itself: bool,
    /// The strip's icon.
    icon: Icon,
}

impl Look {
    fn of(kind: &PromptKind) -> Self {
        let base = |strip: &str, access: &str| Look {
            strip: format!("Password Vault · {strip}"),
            access: access.to_owned(),
            program: None,
            unverified: None,
            denies_itself: false,
            icon: Icon::Keyring,
        };
        match kind {
            PromptKind::ApproveSecretAccess { app, item_title } => {
                let app = c(app);
                let (name, why) = split_unverified(&app);
                let access = c(item_title);
                Look {
                    program: Some(program_name(name)),
                    unverified: why.map(str::to_owned),
                    denies_itself: true,
                    ..base(
                        "keyring",
                        &v3::access_count(keyring_access(&access), batch_count(&access)),
                    )
                }
            }
            PromptKind::ApproveSshUse { client, .. } => Look {
                program: Some(program_name(&c(client))),
                denies_itself: true,
                ..base("ssh-agent", "sign")
            },
            PromptKind::ApproveRelease { requester, .. } => Look {
                program: requester_kind(&c(requester)),
                denies_itself: true,
                ..base("secret release", "once")
            },
            PromptKind::UnlockVault {
                requester,
                wants,
                unverified,
                ..
            } => Look {
                program: Some(program_name(&c(requester))),
                unverified: unverified.as_deref().map(c),
                denies_itself: true,
                icon: Icon::Lock,
                ..base("locked", access_word(wants))
            },
            PromptKind::TouchSecurityKey { .. } => base("security key", "touch"),
            PromptKind::SecurityKeyPin { .. } | PromptKind::PinRetriesLow { .. } => {
                base("security key", "PIN")
            }
            PromptKind::VerifyUser { method, .. } => Look {
                icon: Icon::Lock,
                ..base(
                    "verify",
                    match method {
                        PromptUnlockMethod::QuickUnlockPin => "PIN",
                        PromptUnlockMethod::MasterPassword => "password",
                    },
                )
            },
            // L-Prompts2 6–8: the step, and the pairing's short id to tell two attempts apart.
            PromptKind::PairBrowser {
                stage,
                pairing_short,
                ..
            } => Look {
                icon: Icon::Devices,
                ..base("browser pairing", &pair_access(*stage, &c(pairing_short)))
            },
            _ => base("vault window", ""),
        }
    }
}

/// The pairing stage's number (1 code, 2 touch, 3 code 2; 0 unknown).
pub(super) fn pair_stage_no(stage: PairStage) -> u8 {
    match stage {
        PairStage::EnterCode => 1,
        PairStage::Touch => 2,
        PairStage::ShowCode => 3,
        PairStage::Unknown => 0,
    }
}

/// The strip's right side on a pairing prompt: "1 of 3 · 1a2b3c4d".
fn pair_access(stage: PairStage, pairing_short: &str) -> String {
    match v3::pair_step(pair_stage_no(stage)) {
        "" => pairing_short.to_owned(),
        step => format!("{step} · {pairing_short}"),
    }
}

/// The 32 px header strip, which is also the window's drag handle (a press moves the window; it
/// answers nothing). Attention variant: "Unverified program" on the attention fill.
fn strip<'a>(look: &Look, attention: bool, working: bool) -> Element<'a, Message> {
    let (label, fg, fill, edge) = if attention && !working {
        (
            "Unverified program".to_owned(),
            color::attention(),
            Some(color::attention_bg()),
            color::attention_border(),
        )
    } else {
        (
            look.strip.clone(),
            color::text_muted(),
            (!working).then_some(color::surface()),
            color::border(),
        )
    };
    let mark: Element<'a, Message> = if attention && !working {
        icons::glyph(Glyph::Attention, 14.0, color::attention())
    } else {
        icons::icon(look.icon, 14.0, color::text_muted())
    };
    column![
        mouse_area(
            container(
                row![
                    mark,
                    text(label)
                        .size(size::CAPTION)
                        .font(if attention && !working {
                            fonts::ui_bold()
                        } else {
                            fonts::ui()
                        })
                        .color(fg)
                        .width(Length::Fill),
                    ui::mono_caption(look.access.clone()).color(fg),
                ]
                .spacing(space::S)
                .align_y(Alignment::Center),
            )
            .height(32)
            .padding(Padding::from([0.0, space::L]))
            .align_y(Alignment::Center)
            .width(Length::Fill)
            .style(move |_: &iced::Theme| strip_style(fill)),
        )
        .on_press(Message::Drag)
        .interaction(iced::mouse::Interaction::Grab),
        container(Space::new())
            .width(Length::Fill)
            .height(1)
            .style(pvault_ui::style::fill(edge, 0.0)),
    ]
    .into()
}

/// The scrolling middle of the dialog: requester, who/what block, notes.
fn body<'a>(open: &'a Open, look: &Look) -> Column<'a, Message> {
    let enabled = !open.answered();
    match &open.prompt.kind {
        PromptKind::ApproveSecretAccess { app, item_title } => {
            let app = c(app);
            let access = c(item_title);
            let (name, _) = split_unverified(&app);
            let prog = look.program.clone().unwrap_or_default();
            let sub = if look.unverified.is_some() {
                "The daemon couldn't verify this program"
            } else {
                "Keyring request (Secret Service)"
            };
            let mut col = column![requester(
                &prog,
                vec![(prog.clone(), true), (keyring_verb_counted(&access), false)],
                sub.into(),
                look.unverified.is_some(),
            )];
            if let Some(why) = &look.unverified {
                col = col.push(
                    rich_text(vec![
                        span(format!("{why}. ")).color(color::attention()),
                        span(
                            "Anything you ran today could be asking under this name. If you \
                             didn't start it yourself just now, deny.",
                        )
                        .color(color::text()),
                    ] as Vec<Span<'a>>)
                    .size(size::SMALL)
                    .width(Length::Fill),
                );
            }
            // Security review: the window is a fixed 480×440 and its middle scrolls, so what
            // changes the meaning of the one touch (more requests joined, the scope: D63
            // remembered or why not) comes before the item rows, never below the fold. The
            // title above already counts the items and names every kind of access.
            if open.revisions > 0 {
                col = col.push(ui::banner(Tone::Attention, "", v3::JOINED_NOTE, None));
            }
            if let (_, Some(scope)) = pvault_ui::daemon_text::keyring_parts(&access) {
                col = col.push(ui::caption(capitalise(scope)));
            }
            let mut rows = vec![("Program", kv_mono(name.to_owned()))];
            if let Some(pid) = open.prompt.requester_pid {
                rows.push(("Process", kv_mono_muted(format!("pid {pid}"))));
            }
            col = col.push(pvault_ui::blocks::kv_block(KV_LABEL, rows));
            // L-Prompts2 3–5 (D62): every item on its own row, what joined marked.
            let items = batch_rows(&access);
            let joined = batch_joined(open.before.as_deref(), &items);
            col.push(v3::batch_block(
                &items,
                &joined,
                keyring_access(&access) == "several",
            ))
        }
        PromptKind::ApproveSshUse {
            key_name,
            client,
            fingerprint,
            purpose,
            forwarded,
            once_per_unlock,
        } => {
            let prog = look.program.clone().unwrap_or_default();
            let mut rows = vec![
                ("Program", kv_mono(c(client))),
                ("Key", kv_mono(c(fingerprint))),
            ];
            if !purpose.is_empty() {
                rows.push(("For", kv_mono(c(purpose))));
            }
            rows.push((
                "Scope",
                scope_line(if *once_per_unlock {
                    ("Until the vault locks", " · set on this key")
                } else {
                    ("Once", " · every signature asks again")
                }),
            ));
            let mut col = column![
                requester(
                    &prog,
                    vec![
                        (prog.clone(), true),
                        (" wants to sign with ".into(), false),
                        (c(key_name), true),
                    ],
                    "ssh-agent signature".into(),
                    false,
                ),
                pvault_ui::blocks::kv_block(KV_LABEL, rows),
            ];
            if *forwarded {
                col = col.push(ui::banner(
                    Tone::Attention,
                    "Forwarded agent.",
                    "This request came through a forwarded connection, from another machine.",
                    None,
                ));
            }
            col
        }
        PromptKind::ApproveRelease {
            what,
            item_title,
            requester: who,
        } => {
            let who = c(who);
            let kind_word = look.program.clone();
            let lead = capitalise(&match &kind_word {
                Some(k) => format!("a {k}"),
                None => "a program".to_owned(),
            });
            let mut title = vec![(lead, false), (format!(" wants {}", c(what)), false)];
            if !item_title.is_empty() {
                title.push((format!(" of {}", c(item_title)), false));
            }
            let mut rows = vec![("Asked by", kv_mono(who))];
            if !item_title.is_empty() {
                rows.push(("Item", kv_text(c(item_title))));
            }
            rows.push(("Scope", scope_line(("Once", " · every request asks again"))));
            column![
                requester(
                    kind_word.as_deref().unwrap_or("program"),
                    title,
                    "It didn't unlock the vault. Touch only if you asked for this.".into(),
                    false,
                ),
                pvault_ui::blocks::kv_block(KV_LABEL, rows),
            ]
        }
        PromptKind::TouchSecurityKey { purpose, .. } => column![
            title("Touch your security key"),
            ui::small(format!("For: {}", c(purpose))).color(color::text_muted()),
            ui::small("The key's light is blinking. Tap its contact.").color(color::text()),
        ],
        PromptKind::SecurityKeyPin { attempts_left, .. } => {
            let mut input = ui::secret_input("", &open.pin, false).id(PIN_ID);
            if enabled {
                input = input
                    .on_input(|s| Message::Pin(Typed(Zeroizing::new(s))))
                    .on_submit(Message::Act(UiAction::Primary));
            }
            let mut field = column![ui::caption("Key PIN"), input].spacing(6);
            if let Some(n) = attempts_left {
                field = field.push(attempts_hint(*n));
            }
            column![
                title("Enter your security key's PIN"),
                ui::small("Needed before the touch that approves the request.")
                    .color(color::text_muted()),
                field,
            ]
        }
        PromptKind::PinRetriesLow { attempts_left } => {
            let n = *attempts_left;
            column![
                title(format!(
                    "Only {n} PIN attempt{} left on this key",
                    if n == 1 { "" } else { "s" }
                )),
                attention_panel(vec![
                    span("If the PIN blocks, the key must be reset, which "),
                    span("wipes every credential on it")
                        .font(fonts::ui_bold())
                        .color(color::attention()),
                    span(
                        ", including this vault's. If you're not sure of the PIN, cancel and \
                         check it first."
                    ),
                ]),
                pvault_ui::blocks::check(
                    "I understand, ask for the PIN",
                    open.understood,
                    enabled.then_some(Message::Understood),
                ),
            ]
        }
        PromptKind::PairBrowser {
            label,
            stage,
            error,
            attempts_left,
            code,
            ..
        } => pair_browser(
            open,
            // Review D65D-1: only a label from the extension's fixed set is shown.
            &c(pvault_native::ipc::text::pair_label(label)
                .unwrap_or(pvault_native::ipc::text::PAIR_LABEL_UNKNOWN)),
            *stage,
            error.as_deref(),
            *attempts_left,
            &c(code.as_deref().unwrap_or("")),
        ),
        PromptKind::VerifyUser {
            purpose,
            attempts_left,
            error,
            ..
        } => verify_user(open, &c(purpose), *attempts_left, error.as_deref()),
        // Not routed here (they need the master password or the vault window): a way out only.
        _ => column![
            title("Answer this in Password Vault"),
            ui::small("This prompt belongs in the vault window.").color(color::text_muted()),
        ],
    }
}

/// D66, `L-Prompts2` 10–13: the verify prompt's middle. What it confirms, the PIN or
/// master-password field (the way in the user picked, [`Open::method`]) with its hint line
/// ("Wrong PIN · 3 tries left, then the master password"), and, once the PIN isn't accepted any
/// more, the daemon's reason as an attention banner under "Enter your master password". The
/// switch to the other way in sits in the action row ([`bottom`]).
fn verify_user<'a>(
    open: &'a Open,
    purpose: &str,
    attempts_left: Option<u32>,
    error: Option<&str>,
) -> Column<'a, Message> {
    let enabled = !open.answered();
    let pin_mode = open.method == PromptUnlockMethod::QuickUnlockPin;
    let pin_gone = v3::verify_pin_gone(!pin_mode, error);
    let hint = v3::verify_hint(pin_mode, error, attempts_left);
    let mut input = ui::secret_input("", &open.pin, hint.as_ref().is_some_and(|h| h.1)).id(PIN_ID);
    if enabled {
        input = input
            .on_input(|s| Message::Pin(Typed(Zeroizing::new(s))))
            .on_submit(Message::Act(UiAction::Primary));
    }
    let mut field = column![
        ui::caption(if pin_mode {
            "Quick-unlock PIN"
        } else {
            "Master password"
        }),
        input,
    ]
    .spacing(6);
    if let Some((h, danger)) = hint {
        field = field.push(v3::hint_line(h, danger));
    }
    let mut col = column![
        title(if pin_gone {
            "Enter your master password"
        } else {
            "Confirm it's you"
        }),
        ui::small(format!("To {purpose}.")).color(color::text_muted()),
    ];
    if pin_gone && let Some(e) = error {
        col = col.push(ui::banner(Tone::Attention, "", c(e), None));
    }
    col.push(field)
}

/// The verify prompt's other way in, for the action row: the PIN only while the daemon offers it.
fn verify_alt(open: &Open) -> Option<Element<'_, Message>> {
    let PromptKind::VerifyUser {
        method: offered, ..
    } = &open.prompt.kind
    else {
        return None;
    };
    let on = (!open.answered()).then_some(Message::ToggleMethod);
    match (open.method, offered) {
        (PromptUnlockMethod::QuickUnlockPin, _) => {
            Some(alt_link("Use master password instead", on))
        }
        (PromptUnlockMethod::MasterPassword, PromptUnlockMethod::QuickUnlockPin) => {
            Some(alt_link("Use quick-unlock PIN instead", on))
        }
        (PromptUnlockMethod::MasterPassword, PromptUnlockMethod::MasterPassword) => None,
    }
}

/// D65, `L-Prompts2` 6–8: the browser pairing prompt's middle. The browser's label is its own
/// claim (one of the fixed `<browser> on <system>` strings, review D65D-1); the pairing's short
/// id is on the strip. `EnterCode`: the code field (typed, ungrouped), the daemon's
/// error and the attempts left. `Touch`: what the touch approves (the touch panel is in
/// [`bottom`]). `ShowCode` (v2.2): code 2 in large mono for the owner to type into the browser,
/// and the warning that only a code this app showed is real. Unknown stage: a way out only.
fn pair_browser<'a>(
    open: &'a Open,
    label: &str,
    stage: PairStage,
    error: Option<&str>,
    attempts_left: u8,
    code: &str,
) -> Column<'a, Message> {
    let enabled = !open.answered();
    match stage {
        PairStage::EnterCode => {
            let mut input = ui::secret_input("", &open.pin, error.is_some())
                // The browser shows the same code: not a secret the owner keeps.
                .secure(false)
                .id(PIN_ID);
            if enabled {
                input = input
                    .on_input(|s| Message::Pin(Typed(Zeroizing::new(s))))
                    .on_submit(Message::Act(UiAction::Primary));
            }
            let mut field = column![ui::caption("Code from the browser"), input].spacing(6);
            if let Some(e) = error {
                field = field.push(ui::error_line(c(e)));
            }
            if attempts_left > 0 {
                field = field.push(ui::caption(attempts_line(attempts_left)));
            }
            field = field.push(ui::caption(v3::PAIR_CODE_HINT));
            column![
                title(format!("{label} wants to pair")),
                ui::small(
                    "Type the code shown in the browser tab, then touch your key. Deny if you \
                     didn't start this."
                )
                .color(color::text_muted()),
                field,
            ]
        }
        PairStage::Touch => column![
            title(format!("Approve pairing {label}")),
            ui::small(
                "Code matched. Paired, it fills without a touch while the vault is unlocked."
            )
            .color(color::text_muted()),
        ],
        PairStage::ShowCode => column![
            title("Type this code in your browser"),
            v3::big_code(code),
            ui::small(format!(
                "The pairing with {label} is finished once the browser has the code."
            ))
            .color(color::text_muted()),
            ui::banner(Tone::Attention, "", v3::SHOW_CODE_NOTE, None),
        ],
        PairStage::Unknown => column![
            title("Open the desktop app"),
            ui::small(
                "This pairing step needs a newer prompt. Cancel, then pair again from the \
                 browser."
            )
            .color(color::text_muted()),
        ],
    }
}

/// "3 attempts left" / "1 attempt left".
pub(super) fn attempts_line(n: u8) -> String {
    format!("{n} attempt{} left", if n == 1 { "" } else { "s" })
}

/// The fixed bottom of the dialog: the touch panel for approvals, the actions otherwise. Draws
/// only what [`controls`] offers.
fn bottom(open: &Open) -> Element<'_, Message> {
    let kind = &open.prompt.kind;
    let enabled = !open.answered();
    let on = |a: UiAction| enabled.then_some(Message::Act(a));
    let offered = controls(kind);
    // D65: the code-2 stage (v2.2) and a pairing stage this overlay doesn't know: Cancel only,
    // and no "touch" panel.
    if matches!(
        kind,
        PromptKind::PairBrowser {
            stage: PairStage::ShowCode | PairStage::Unknown,
            ..
        }
    ) {
        let label = if matches!(
            kind,
            PromptKind::PairBrowser {
                stage: PairStage::ShowCode,
                ..
            }
        ) {
            "Cancel pairing"
        } else {
            "Cancel"
        };
        return ui::dialog_actions(
            None,
            vec![
                ui::button(
                    label,
                    ButtonKind::Secondary,
                    ButtonSize::Dialog,
                    Some("Esc"),
                    on(UiAction::Cancel),
                )
                .into(),
            ],
        );
    }
    if prompt_ui::touch_only(kind) {
        let (heading, deny) = match kind {
            PromptKind::TouchSecurityKey { .. } => ("Touch your key".to_owned(), "Cancel"),
            PromptKind::ApproveRelease { .. } => {
                ("Touch your key to release it".to_owned(), "Deny")
            }
            PromptKind::ApproveSshUse { .. } => ("Touch your key to approve".to_owned(), "Deny"),
            PromptKind::PairBrowser { .. } => ("Touch your key to approve".to_owned(), "Deny"),
            PromptKind::ApproveSecretAccess { item_title, .. } => {
                (v3::touch_to_allow(batch_count(&c(item_title))), "Deny")
            }
            _ => ("Touch your key to allow".to_owned(), "Deny"),
        };
        return touch_panel(heading, deny, on(offered[0]));
    }
    let pairing = super::takes_pair_code(kind);
    let verify = matches!(kind, PromptKind::VerifyUser { .. });
    let mut right: Vec<Element<'_, Message>> = Vec::new();
    if offered.contains(&UiAction::Cancel) {
        // D65: on the pairing prompt the way out refuses the pairing.
        right.push(
            ui::button(
                if pairing || verify { "Deny" } else { "Cancel" },
                ButtonKind::Ghost,
                ButtonSize::Dialog,
                Some("Esc"),
                on(UiAction::Cancel),
            )
            .into(),
        );
    }
    if offered.contains(&UiAction::Primary) {
        let ready = match kind {
            PromptKind::PinRetriesLow { .. } => open.understood,
            k if super::takes_pair_code(k) => open.pin.chars().count() == PAIR_CODE_LEN,
            _ => !open.pin.is_empty(),
        };
        right.push(
            ui::button(
                if pairing {
                    "Next"
                } else if verify {
                    "Verify"
                } else {
                    "Continue"
                },
                ButtonKind::Primary,
                ButtonSize::Dialog,
                Some("Enter"),
                if ready { on(UiAction::Primary) } else { None },
            )
            .into(),
        );
    }
    ui::dialog_actions(verify_alt(open), right)
}

/// The "answered, working" dialog: grey ring, muted title, a spinner line, no controls, no footer.
fn working<'a>(
    look: &Look,
    kind: &PromptKind,
    sent: UiAnswer,
    now_ms: i64,
) -> Element<'a, Message> {
    let turn = (now_ms.rem_euclid(1000)) as f32 / 1000.0;
    let who = look
        .program
        .clone()
        .unwrap_or_else(|| "the program".to_owned());
    let (title, line) = match (kind, sent) {
        (_, UiAnswer::Deny) => ("Denied".to_owned(), format!("Telling {who}…")),
        (_, UiAnswer::Cancel | UiAnswer::Nothing) => ("Cancelled".to_owned(), "Closing…".into()),
        (PromptKind::SecurityKeyPin { .. }, _) => (
            "PIN sent".to_owned(),
            "Checking the PIN with the key…".into(),
        ),
        (PromptKind::PinRetriesLow { .. }, _) => {
            ("Understood".to_owned(), "Asking for the PIN…".into())
        }
        (PromptKind::PairBrowser { .. }, _) => {
            ("Code sent".to_owned(), "Checking the code…".into())
        }
        (PromptKind::VerifyUser { .. }, _) => ("Sent".to_owned(), "Checking…".into()),
        _ => ("Sent".to_owned(), "Working…".into()),
    };
    container(column![
        strip(look, false, true),
        container(
            row![
                container(icons::spinner(16.0, color::text_muted(), turn))
                    .width(layout::TOUCH_RING_SMALL)
                    .height(layout::TOUCH_RING_SMALL)
                    .center_x(layout::TOUCH_RING_SMALL)
                    .center_y(layout::TOUCH_RING_SMALL)
                    .style(pvault_ui::style::ring(
                        color::border(),
                        layout::TOUCH_RING_SMALL
                    )),
                column![
                    text(title)
                        .size(size::BODY)
                        .font(fonts::ui_bold())
                        .color(color::text_muted()),
                    ui::caption(line),
                ]
                .spacing(2),
            ]
            .spacing(14)
            .align_y(Alignment::Center),
        )
        .padding(Padding::from([18.0, 20.0])),
    ])
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(1)
    .style(|t: &iced::Theme| square(pvault_ui::style::dialog_working(t)))
    .into()
}

// --- the unlock prompt (D61) ---------------------------------------------------------------------

/// Wrong PINs in a row after which the daemon drops quick unlock (its `MAX_WRONG_PINS`, D60);
/// shown in the warning, never enforced here (the vault window's wording).
pub(super) const MAX_WRONG_PINS: u32 = 5;
/// The unlock prompt's hint under the field.
pub(super) const UNLOCK_HINT: &str =
    "Unlocks the whole vault, same as the app. Approving still needs your key.";

/// The mono word right of the strip, from what the app wants.
fn access_word(wants: &str) -> &'static str {
    let w = wants.to_ascii_lowercase();
    if w.contains("sign") {
        "sign"
    } else if w.contains("ssh keys") {
        "list"
    } else if w.contains("save") || w.contains("create") {
        "create"
    } else if w.contains("delete") {
        "delete"
    } else if w.contains("read") {
        "read"
    } else {
        "unlock"
    }
}

/// The footer's right side: how many apps wait for this unlock.
pub(super) fn waiting_line(waiting: u32) -> String {
    match waiting {
        0 | 1 => "nothing else waiting".to_owned(),
        n => format!("{n} apps waiting"),
    }
}

/// `L-Keyring` D: "Unlock to answer <program>", the PIN or master password, Deny and Unlock.
/// After Unlock is sent the same dialog shows its busy state (the TPM unsealing bar for the PIN)
/// until the daemon closes it or shows what went wrong.
fn unlock<'a>(open: &'a Open, look: &Look, now_ms: i64) -> Element<'a, Message> {
    let PromptKind::UnlockVault {
        wants,
        method: offered,
        waiting,
        wrong,
        error,
        ..
    } = &open.prompt.kind
    else {
        return Space::new().into();
    };
    let busy = open.answered();
    let pin_mode = open.method == PromptUnlockMethod::QuickUnlockPin;
    let prog = look.program.clone().unwrap_or_else(|| "An app".to_owned());
    let turn = (now_ms.rem_euclid(1000)) as f32 / 1000.0;

    // The requester row.
    let wants = c(wants);
    let sub: Vec<Span<'a>> = vec![
        span("It wants ").color(color::text_muted()),
        span(wants).color(color::text()).font(fonts::ui_medium()),
        span(". Your key is asked after this.").color(color::text_muted()),
    ];
    let avatar: Element<'a, Message> = if look.unverified.is_some() {
        unverified_tile()
    } else {
        ui::avatar(&prog, 40.0)
    };
    let who = row![
        avatar,
        column![
            text(format!("Unlock to answer {prog}"))
                .size(REQUESTER_TITLE)
                .line_height(iced::Pixels(22.0))
                .font(fonts::ui_bold())
                .color(color::text())
                .width(Length::Fill),
            rich_text(sub).size(size::SMALL).width(Length::Fill),
        ]
        .spacing(2)
        .width(Length::Fill),
    ]
    .spacing(14)
    .align_y(Alignment::Center);

    // The field.
    let mut input = ui::secret_input("", &open.pin, *wrong).id(PIN_ID);
    if !busy {
        input = input
            .on_input(|s| Message::Pin(Typed(Zeroizing::new(s))))
            .on_submit(Message::Act(UiAction::Primary));
    }
    let mut field = column![
        ui::caption(if pin_mode {
            "Quick-unlock PIN"
        } else {
            "Master password"
        }),
        input,
    ]
    .spacing(6);
    if busy && pin_mode {
        field = field.push(unsealing());
    } else if *wrong && let Some(e) = error {
        field = field.push(ui::error_line(c(e)));
    }
    if !(busy && pin_mode) {
        field = field.push(ui::caption(if busy {
            "Deriving keys and signing in. If your security key blinks, touch it."
        } else {
            UNLOCK_HINT
        }));
    }

    // The other way in: its own line under the field, so it never shares a row with the buttons.
    let alt: Option<Element<'a, Message>> = match (open.method, offered) {
        (PromptUnlockMethod::QuickUnlockPin, _) => Some(alt_link(
            "Use master password instead",
            (!busy).then_some(Message::ToggleMethod),
        )),
        (PromptUnlockMethod::MasterPassword, PromptUnlockMethod::QuickUnlockPin) => Some(alt_link(
            "Use quick-unlock PIN instead",
            (!busy).then_some(Message::ToggleMethod),
        )),
        (PromptUnlockMethod::MasterPassword, PromptUnlockMethod::MasterPassword) => None,
    };

    let mut middle = column![who].spacing(space::L);
    if let Some(why) = &look.unverified {
        middle = middle.push(unverified_note(why));
    }
    middle = middle.push(field);
    if open.offers_quick_pin() {
        let mut q = ui::secret_input("", &open.quick_pin, false).id(QUICK_PIN_ID);
        if !busy {
            q = q
                .on_input(|s| Message::QuickPin(Typed(Zeroizing::new(s))))
                .on_submit(Message::Act(UiAction::Primary));
        }
        let mut quick = column![
            v3::optional_label(
                if matches!(
                    open.prompt.kind,
                    PromptKind::UnlockVault {
                        quick_pin_survives_restart: true,
                        ..
                    }
                ) {
                    "Quick-unlock PIN (no master password until it\u{2019}s due)"
                } else {
                    "Quick-unlock PIN (no master password until reboot)"
                }
            ),
            q,
        ]
        .spacing(6);
        match open.error.as_deref() {
            Some(e) if !busy => quick = quick.push(ui::error_line(e)),
            _ => {
                quick = quick.push(ui::caption(format!(
                    "Optional. At least {MIN_QUICK_PIN} characters; leave it empty to skip."
                )));
            }
        }
        middle = middle.push(quick);
    }
    if !busy {
        if *wrong && pin_mode {
            middle = middle.push(ui::banner(
                Tone::Attention,
                "PIN attempts are counted.",
                format!(
                    "After {MAX_WRONG_PINS} wrong PINs in a row, quick unlock turns off and only \
                     the master password unlocks."
                ),
                None,
            ));
        } else if !*wrong && let Some(e) = error {
            middle = middle.push(ui::banner(Tone::Attention, "", c(e), None));
        }
    }

    // Deny and Unlock, pinned under the scrolling part so they can't be pushed out of view.
    let deny = ui::button(
        "Deny",
        ButtonKind::Ghost,
        ButtonSize::Dialog,
        Some("Esc"),
        (!busy).then_some(Message::Act(UiAction::Cancel)),
    );
    let go: Element<'a, Message> = if busy {
        ui::button_busy("Unlocking…", ButtonKind::Primary, ButtonSize::Dialog, turn).into()
    } else {
        ui::button(
            "Unlock",
            ButtonKind::Primary,
            ButtonSize::Dialog,
            Some("Enter"),
            (!open.pin.is_empty()).then_some(Message::Act(UiAction::Primary)),
        )
        .into()
    };
    // L-Prompts2 1–2: the other way in on the left of the action row (the subline says the key
    // is asked after this, so Enter's meaning is stated above the field).
    let actions = ui::dialog_actions(alt, vec![deny.into(), go]);

    let left = prompt_ui::seconds_left(open.prompt.timeout_seconds, now_ms - open.received_ms);
    let attention = look.unverified.is_some();
    container(column![
        strip(look, attention, false),
        scrollable(
            container(middle)
                .padding(Padding {
                    top: 18.0,
                    right: 20.0,
                    bottom: 0.0,
                    left: 20.0,
                })
                .width(Length::Fill),
        )
        .height(Length::Fill),
        container(actions)
            .padding(Padding {
                top: space::M,
                right: 20.0,
                bottom: 20.0,
                left: 20.0,
            })
            .width(Length::Fill),
        ui::divider(),
        container(row![
            ui::mono_caption(format!("Denies itself in {left} s")),
            Space::new().width(Length::Fill),
            ui::mono_caption(waiting_line(*waiting)),
        ])
        .padding(Padding::from([8.0, 20.0]))
        .width(Length::Fill)
        .style(|t: &iced::Theme| square(pvault_ui::style::dialog_footer(t))),
    ])
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(1)
    .style(move |t: &iced::Theme| {
        square(if attention {
            pvault_ui::style::boxed(Some(color::raised()), Some(color::attention()), 0.0)
        } else {
            pvault_ui::style::dialog(t)
        })
    })
    .into()
}

/// The approval's "second step" line after an unlock in this window (review I1).
fn step_line<'a>() -> Element<'a, Message> {
    rich_text(vec![
        span("Step 2 of 2 · approve. ")
            .font(fonts::mono_medium())
            .color(color::accent_hover()),
        span("The vault is unlocked. This touch answers the request, separately.")
            .color(color::text_muted()),
    ] as Vec<Span<'a>>)
    .size(size::SMALL)
    .width(Length::Fill)
    .into()
}

/// The "?" tile on attention for a program the daemon couldn't verify.
fn unverified_tile<'a>() -> Element<'a, Message> {
    container(
        text("?")
            .size(20)
            .font(fonts::ui_bold())
            .color(color::attention()),
    )
    .width(40)
    .height(40)
    .center_x(40)
    .center_y(40)
    .style(|_: &iced::Theme| {
        pvault_ui::style::boxed(None, Some(color::attention_border()), radius::M)
    })
    .into()
}

/// The approval's wording for an unverified program.
fn unverified_note<'a>(why: &str) -> Element<'a, Message> {
    rich_text(vec![
        span(format!("{why}. ")).color(color::attention()),
        span(
            "Anything you ran today could be asking under this name. If you didn't start it \
             yourself just now, deny.",
        )
        .color(color::text()),
    ] as Vec<Span<'a>>)
    .size(size::SMALL)
    .width(Length::Fill)
    .into()
}

/// "Use master password instead  Ctrl+M" (the vault window's link).
fn alt_link<'a>(label: &'a str, on_press: Option<Message>) -> Element<'a, Message> {
    let fg = if on_press.is_some() {
        color::text_muted()
    } else {
        color::text_disabled()
    };
    row![
        ui::link(label, on_press),
        ui::kbd_styled("Ctrl+M", color::raised(), fg)
    ]
    .spacing(space::XS)
    .align_y(Alignment::Center)
    .into()
}

/// The 2 px unsealing bar and its line (the vault window's "Unsealing (TPM)").
fn unsealing<'a>() -> Element<'a, Message> {
    let bar = row![
        // Cut paper in Kreatura (an accent progress bar).
        pvault_ui::kreatura::cut_solid(
            container(Space::new())
                .width(Length::FillPortion(62))
                .height(2)
                .style(pvault_ui::style::cut_fill(color::accent(), 0.0)),
            color::accent(),
            0.0,
        ),
        container(Space::new())
            .width(Length::FillPortion(38))
            .height(2)
            .style(pvault_ui::style::fill(color::border(), 0.0)),
    ];
    column![
        bar,
        row![
            ui::caption("TPM is unsealing your vault key").width(Length::Fill),
            ui::mono_caption("about 1 s"),
        ]
    ]
    .spacing(6)
    .into()
}

// --- pieces --------------------------------------------------------------------------------------

/// The requester row: 40 px avatar (a "?" tile on attention for an unverified program), the
/// "<program> wants …" line and a muted subline.
fn requester<'a>(
    avatar_of: &str,
    title: Vec<(String, bool)>,
    sub: String,
    unverified: bool,
) -> Element<'a, Message> {
    let avatar: Element<'a, Message> = if unverified {
        container(
            text("?")
                .size(20)
                .font(fonts::ui_bold())
                .color(color::attention()),
        )
        .width(40)
        .height(40)
        .center_x(40)
        .center_y(40)
        .style(|_: &iced::Theme| {
            pvault_ui::style::boxed(None, Some(color::attention_border()), radius::M)
        })
        .into()
    } else {
        ui::avatar(avatar_of, 40.0)
    };
    let spans: Vec<Span<'a>> = title
        .into_iter()
        .map(|(s, mono)| {
            span(s).font(if mono {
                fonts::mono_medium()
            } else {
                fonts::ui_bold()
            })
        })
        .collect();
    row![
        avatar,
        column![
            rich_text(spans)
                .size(REQUESTER_TITLE)
                .line_height(iced::Pixels(22.0))
                .color(color::text())
                .width(Length::Fill),
            ui::small(sub).color(color::text_muted()),
        ]
        .spacing(2)
        .width(Length::Fill),
    ]
    .spacing(14)
    .align_y(Alignment::Center)
    .into()
}

fn kv_mono_muted<'a>(s: String) -> Element<'a, Message> {
    ui::mono(s)
        .size(size::SMALL)
        .color(color::text_muted())
        .into()
}

/// The overlay's touch panel: 40 px accent ring with the key, "Touch your key to allow",
/// "Waiting for touch", and the one control: Deny (Esc). A click can only deny.
fn touch_panel<'a>(
    heading: String,
    deny: &'static str,
    on_deny: Option<Message>,
) -> Element<'a, Message> {
    container(
        row![
            ui::touch_ring(layout::TOUCH_RING_SMALL, true),
            column![
                text(heading)
                    .size(size::BODY)
                    .font(fonts::ui_bold())
                    .color(color::text()),
                text("Waiting for touch")
                    .size(size::CAPTION)
                    .color(color::accent_hover()),
            ]
            .spacing(2)
            .width(Length::Fill),
            ui::button(
                deny,
                ButtonKind::Secondary,
                ButtonSize::Regular,
                Some("Esc"),
                on_deny
            ),
        ]
        .spacing(14)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([12.0, 14.0]))
    .width(Length::Fill)
    .style(pvault_ui::style::touch_panel)
    .into()
}

/// A dialog style for a window that is the dialog: square corners, no shadow (nothing behind it
/// to cast one on).
fn square(style: container::Style) -> container::Style {
    container::Style {
        border: Border {
            radius: Radius::from(0.0),
            ..style.border
        },
        shadow: Shadow::default(),
        ..style
    }
}

/// The header strip's fill.
fn strip_style(fill: Option<Color>) -> container::Style {
    container::Style {
        background: fill.map(Background::Color),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::from(0.0),
        },
        text_color: Some(color::text_muted()),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// A 16/700 title for the prompts without a requester row (PIN, touch).
fn title<'a>(s: impl Into<String>) -> Element<'a, Message> {
    pvault_ui::blocks::plain_title(s, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_native::ipc::Prompt;

    fn kinds() -> Vec<PromptKind> {
        vec![
            PromptKind::ApproveSecretAccess {
                app: "python3 /tmp/x.py (unverified: an interpreter)".into(),
                item_title: "read \u{201c}Example\u{201d}; for this connection only".into(),
            },
            PromptKind::ApproveSecretAccess {
                app: "firefox (/usr/lib/firefox/firefox)".into(),
                item_title: "create \u{201c}Example\u{201d}".into(),
            },
            PromptKind::ApproveSshUse {
                key_name: "deploy".into(),
                client: "/usr/bin/ssh (pid 4)".into(),
                fingerprint: "SHA256:fake".into(),
                purpose: "git@example.com".into(),
                forwarded: true,
                once_per_unlock: true,
            },
            PromptKind::ApproveRelease {
                what: "the password".into(),
                item_title: "Example".into(),
                requester: "a command line (pid 9, /usr/bin/pv)".into(),
            },
            PromptKind::TouchSecurityKey {
                purpose: "approve".into(),
                several_keys: false,
            },
            PromptKind::SecurityKeyPin {
                attempts_left: Some(3),
                purpose: None,
            },
            PromptKind::PinRetriesLow { attempts_left: 2 },
            PromptKind::Reauthenticate {
                item_title: "Example".into(),
            },
            pair(PairStage::EnterCode, None),
            pair(PairStage::EnterCode, Some("That code doesn't match.")),
            pair(PairStage::Touch, None),
            pair(PairStage::ShowCode, None),
            pair(PairStage::Unknown, None),
            PromptKind::VerifyUser {
                purpose: "sign in to pk.test with a passkey".into(),
                method: PromptUnlockMethod::QuickUnlockPin,
                attempts_left: Some(4),
                error: Some("Wrong PIN.".into()),
            },
            PromptKind::VerifyUser {
                purpose: "save a new passkey for pk.test".into(),
                method: PromptUnlockMethod::MasterPassword,
                attempts_left: None,
                error: None,
            },
            // L-Prompts2 13: the PIN isn't accepted any more.
            PromptKind::VerifyUser {
                purpose: "sign in to pk.test with a passkey".into(),
                method: PromptUnlockMethod::MasterPassword,
                attempts_left: None,
                error: Some("Quick unlock is off until you enter the master password.".into()),
            },
            // L-Prompts2 3–5: a batch, mixed kinds, remembered / can't be remembered.
            PromptKind::ApproveSecretAccess {
                app: "twig".into(),
                item_title: "read 3 items: \u{201c}a\u{201d}, \u{201c}b\u{201d}, +1 more; \
                             delete \u{201c}c\u{201d}; for the asking connections only, until \
                             they close or the keyring closes (this app can't be remembered: \
                             an interpreter)"
                    .into(),
            },
        ]
    }

    /// D66: the verify prompt's look and controls: a field (Cancel / Continue), never a touch.
    #[test]
    fn verify_prompt_look_and_controls() {
        let k = PromptKind::VerifyUser {
            purpose: "p".into(),
            method: PromptUnlockMethod::QuickUnlockPin,
            attempts_left: Some(5),
            error: None,
        };
        assert_eq!(controls(&k), &[UiAction::Cancel, UiAction::Primary]);
        assert!(!prompt_ui::touch_only(&k));
        let look = Look::of(&k);
        assert_eq!(look.strip, "Password Vault · verify");
        assert_eq!(look.access, "PIN");
        assert_eq!(
            v3::verify_hint(true, None, Some(2)),
            Some(("2 tries left, then the master password".into(), false))
        );
    }

    fn pair(stage: PairStage, error: Option<&str>) -> PromptKind {
        PromptKind::PairBrowser {
            label: "Edge on Linux".into(),
            pairing_short: "1a2b3c4d".into(),
            stage,
            error: error.map(str::to_owned),
            attempts_left: 2,
            code: (stage == PairStage::ShowCode).then(|| "VGQH3F".to_owned()),
        }
    }

    /// D65: the pairing prompt's look and controls per stage.
    #[test]
    fn pairing_prompt_look_and_controls() {
        let l = Look::of(&pair(PairStage::EnterCode, None));
        assert_eq!(l.strip, "Password Vault · browser pairing");
        assert_eq!(l.access, "1 of 3 · 1a2b3c4d");
        assert_eq!(l.icon, Icon::Devices);
        assert!(!l.denies_itself);
        assert_eq!(
            Look::of(&pair(PairStage::Touch, None)).access,
            "2 of 3 · 1a2b3c4d"
        );
        assert_eq!(
            controls(&pair(PairStage::EnterCode, None)),
            &[UiAction::Cancel, UiAction::Primary]
        );
        assert_eq!(controls(&pair(PairStage::Touch, None)), &[UiAction::Cancel]);
        assert_eq!(
            controls(&pair(PairStage::Unknown, None)),
            &[UiAction::Cancel]
        );
        // v2.2: code 2 is shown, nothing to approve.
        assert_eq!(
            controls(&pair(PairStage::ShowCode, None)),
            &[UiAction::Cancel]
        );
        assert_eq!(
            Look::of(&pair(PairStage::ShowCode, None)).access,
            "3 of 3 · 1a2b3c4d"
        );
        assert_eq!(Look::of(&pair(PairStage::Unknown, None)).access, "1a2b3c4d");
        let _ = view(
            Some(&open(pair(PairStage::ShowCode, None))),
            1,
            1_000,
            false,
        );
        assert_eq!(attempts_line(1), "1 attempt left");
        assert_eq!(attempts_line(2), "2 attempts left");
        // The code field states: empty, partly typed, complete.
        let mut o = open(pair(PairStage::EnterCode, None));
        for code in ["", "ABC", "ABC123"] {
            o.pin = Zeroizing::new(code.into());
            let _ = view(Some(&o), 1, 1_000, false);
        }
        o.sent = Some(UiAnswer::Secret);
        let _ = view(Some(&o), 1, 1_000, false);
    }

    fn open(kind: PromptKind) -> Open {
        Open::new(
            Prompt {
                prompt_id: 1,
                kind,
                timeout_seconds: 60,
                audience: Default::default(),
                requester_pid: Some(42),
                fallback_reason: None,
                key_missing: false,
                fingerprint: None,
            },
            0,
        )
    }

    /// The approval overlay never offers a click (or Enter) that approves a touch prompt.
    #[test]
    fn approval_view_has_no_approve_control() {
        for k in kinds() {
            let offered = controls(&k);
            assert!(!offered.is_empty(), "{k:?}: a way out");
            if prompt_ui::touch_only(&k) {
                assert!(!offered.contains(&UiAction::Primary), "{k:?}");
                for a in offered {
                    assert_ne!(prompt_ui::answer_for(&k, *a), UiAnswer::Approve, "{k:?}");
                }
                // Enter goes through the same rule and sends nothing.
                assert_eq!(
                    prompt_ui::answer_for(&k, UiAction::Primary),
                    UiAnswer::Nothing
                );
            }
        }
    }

    #[test]
    fn every_kind_renders_waiting_and_working() {
        for k in kinds() {
            let mut o = open(k);
            let _ = view(Some(&o), 2, 1_000, false);
            o.sent = Some(UiAnswer::Deny);
            let _ = view(Some(&o), 1, 1_000, true);
        }
        let _ = view(None, 0, 0, false);
    }

    fn unlock_open(method: PromptUnlockMethod, waiting: u32, wrong: bool, mp_needed: bool) -> Open {
        open(PromptKind::UnlockVault {
            requester: "msedge".into(),
            wants: "to read keyring secrets".into(),
            unverified: wrong.then(|| "process not identified".to_owned()),
            method,
            waiting,
            wrong,
            error: if wrong {
                Some("Wrong PIN.".into())
            } else if mp_needed {
                Some("The master password is needed this time.".into())
            } else {
                None
            },
            failed: u32::from(wrong || mp_needed),
            revision: 0,
            offer_quick_pin: false,
            quick_pin_survives_restart: false,
        })
    }

    /// D61: the unlock prompt renders its PIN and master-password states, a wrong PIN, MP
    /// required, the busy (unsealing) state and the waiting count.
    #[test]
    fn unlock_prompt_states_render() {
        for method in [
            PromptUnlockMethod::QuickUnlockPin,
            PromptUnlockMethod::MasterPassword,
        ] {
            for (wrong, mp) in [(false, false), (true, false), (false, true)] {
                let mut o = unlock_open(method, 3, wrong, mp);
                let _ = view(Some(&o), 1, 1_000, true);
                o.pin = Zeroizing::new("2718".into());
                let _ = view(Some(&o), 1, 1_000, true);
                o.sent = Some(UiAnswer::Secret);
                let _ = view(Some(&o), 1, 1_000, true);
                o.sent = Some(UiAnswer::Cancel);
                let _ = view(Some(&o), 1, 1_000, true);
            }
        }
        assert_eq!(waiting_line(1), "nothing else waiting");
        assert_eq!(waiting_line(3), "3 apps waiting");
    }

    #[test]
    fn unlock_prompt_look() {
        let l = Look::of(
            &unlock_open(PromptUnlockMethod::QuickUnlockPin, 1, true, false)
                .prompt
                .kind,
        );
        assert_eq!(l.unverified.as_deref(), Some("process not identified"));
        let l = Look::of(
            &unlock_open(PromptUnlockMethod::QuickUnlockPin, 1, false, false)
                .prompt
                .kind,
        );
        assert_eq!(l.strip, "Password Vault · locked");
        assert_eq!(l.access, "read");
        assert_eq!(l.icon, Icon::Lock);
        assert_eq!(access_word("to sign with an ssh key"), "sign");
        assert_eq!(access_word("the list of ssh keys"), "list");
        assert_eq!(access_word("to save a keyring secret"), "create");
        assert_eq!(access_word("to delete a keyring secret"), "delete");
        // Unlock is the one prompt here where Enter does something, and it isn't an approval.
        let k = unlock_open(PromptUnlockMethod::QuickUnlockPin, 1, false, false)
            .prompt
            .kind;
        assert!(!prompt_ui::touch_only(&k));
        assert_eq!(
            prompt_ui::answer_for(&k, UiAction::Primary),
            UiAnswer::Secret
        );
        assert!(controls(&k).contains(&UiAction::Cancel));
    }

    #[test]
    fn the_look_follows_what_the_daemon_says() {
        let l = Look::of(&kinds()[0]);
        assert_eq!(l.unverified.as_deref(), Some("an interpreter"));
        assert_eq!(l.program.as_deref(), Some("python3"));
        assert_eq!(l.access, "read");
        assert!(l.denies_itself);
        let l = Look::of(&kinds()[1]);
        assert!(l.unverified.is_none());
        assert_eq!(l.access, "create");
        assert_eq!(Look::of(&kinds()[2]).program.as_deref(), Some("ssh"));
        assert_eq!(
            Look::of(&kinds()[3]).program.as_deref(),
            Some("command line")
        );
        assert!(!Look::of(&kinds()[5]).denies_itself);
        assert_eq!(program_name("unknown process (:1.4)"), "An unknown program");
        assert_eq!(requester_kind("nobody"), None);
    }
}
