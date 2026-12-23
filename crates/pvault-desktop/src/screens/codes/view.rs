//! The one-time codes page (management-page layout of board 12): header with Add, the add /
//! import panel, the search field and the list. Codes only, never seeds (TM-R61); issuer, account
//! and site names are cleaned display text.

use iced::widget::text::Wrapping;
use iced::widget::{Space, column, container, pick_list, row};
use iced::{Alignment, Element, Length, Padding};
use pvault_native::ipc::text::clean;
use pvault_native::ipc::{MigrationChoiceView, MigrationPlanView, OtpKindView};
use pvault_ui::fonts::ui_medium;
use pvault_ui::text;
use pvault_ui::v3_settings as v3;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Field, Tone, color, size, space};

use super::{
    Add, Imported, Migration, Msg, PATH_INPUT, Panel, Row, SEARCH_INPUT, State, Target, URI_INPUT,
    refused_reason,
};
use crate::screens::{Ctx, parts};

/// A target choice for the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetChoice {
    /// The target.
    pub target: Target,
    /// What the picker shows.
    pub label: String,
}

impl std::fmt::Display for TargetChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// "New login in `<vault>`" for every vault a login can go to, then "Add to `<login>`" for every login
/// (a login that has a code says so: adding replaces it, after a question).
pub fn target_choices(s: &State) -> Vec<TargetChoice> {
    let mut v: Vec<TargetChoice> = s
        .target_vaults()
        .map(|x| TargetChoice {
            target: Target::New(x.id.clone()),
            label: format!("New login in {}", ui::ellipsize(&clean(&x.name), 40)),
        })
        .collect();
    for l in &s.logins {
        let title = ui::ellipsize(&clean(&l.title), 48).into_owned();
        v.push(TargetChoice {
            target: Target::Existing(l.id.clone()),
            label: if l.otp_kind.is_some() {
                format!("Add to {title} (replaces its code)")
            } else {
                format!("Add to {title}")
            },
        });
    }
    v
}

/// A vault choice for the import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultChoice {
    /// Vault id.
    pub id: String,
    /// Its name.
    pub label: String,
}

impl std::fmt::Display for VaultChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// The issuer and account line of a row ("Example · alice@example.com").
pub fn subline(r: &Row) -> String {
    let parts: Vec<&str> = [r.issuer.as_deref(), r.label.as_deref()]
        .into_iter()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .collect();
    parts.join(" · ")
}

/// View.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let mut blocks: Vec<Element<'a, Msg>> = Vec::new();
    if let Some(e) = &s.error {
        blocks.push(parts::error_banner(e));
    }
    if let Some(d) = decoding(s, ctx) {
        blocks.push(d);
    }
    match &s.panel {
        Panel::None => {}
        Panel::Add(a) => blocks.push(add_panel(s, a)),
        Panel::Migration(m) => blocks.push(migration_panel(s, m)),
        Panel::Imported(i) => blocks.push(imported_panel(i)),
    }
    blocks.push(pvault_ui::blocks::search_field(
        ui::input("Search codes", &s.query, Field::Normal)
            .id(SEARCH_INPUT)
            .on_input(Msg::Query),
        Some("Ctrl+K"),
    ));
    blocks.push(list(s, ctx));
    let adding = !matches!(s.panel, Panel::None);
    let page = parts::pane(
        v3::page_header(
            "One-time codes",
            "The current codes of your logins. Copied codes are cleared when they expire.",
            vec![
                parts::button(
                    "Reload",
                    ButtonKind::Ghost,
                    None,
                    (!s.loading).then_some(Msg::Reload),
                ),
                parts::button(
                    "Add a code…",
                    ButtonKind::Primary,
                    None,
                    (!adding && s.decoding.is_none()).then_some(Msg::OpenAdd),
                ),
            ],
        ),
        blocks,
    );
    overlay(s, page)
}

fn decoding<'a>(s: &'a State, ctx: &Ctx<'a>) -> Option<Element<'a, Msg>> {
    s.decoding?;
    let turn = (ctx.now_ms.rem_euclid(2000)) as f32 / 2000.0;
    Some(
        container(
            row![
                container(ui::working_status(
                    "Reading the QR code in the image…",
                    turn
                ))
                .width(Length::Fill),
                ui::button(
                    "Cancel",
                    ButtonKind::Secondary,
                    ButtonSize::Small,
                    Some("Esc"),
                    Some(Msg::CancelDecode),
                ),
            ]
            .align_y(Alignment::Center)
            .spacing(space::M),
        )
        .padding(space::M)
        .width(Length::Fill)
        .style(pvault_ui::style::banner(Tone::Info))
        .into(),
    )
}

fn image_buttons<'a>(s: &'a State) -> Element<'a, Msg> {
    let idle = s.decoding.is_none();
    row![
        ui::button(
            "Read QR from image file…",
            ButtonKind::Secondary,
            ButtonSize::Small,
            None,
            idle.then_some(Msg::PickImage),
        ),
        ui::button(
            "Read QR from clipboard image",
            ButtonKind::Secondary,
            ButtonSize::Small,
            None,
            idle.then_some(Msg::PasteImage),
        ),
    ]
    .spacing(space::S)
    .into()
}

fn add_panel<'a>(s: &'a State, a: &'a Add) -> Element<'a, Msg> {
    let mut c = column![ui::subtitle("Add a code")].spacing(space::M);
    c = c.push(parts::note(
        "Paste the otpauth:// link a site shows under its QR code, or read the QR code from a \
         screenshot. A Google Authenticator export (otpauth-migration://) opens the import.",
    ));
    if !a.found.is_empty() {
        let mut rows = column![ui::small(format!(
            "The image holds {} codes. Which one?",
            a.found.len()
        ))]
        .spacing(space::XS);
        for (i, (_, label)) in a.found.iter().enumerate() {
            rows = rows.push(ui::button(
                label.as_str(),
                ButtonKind::Ghost,
                ButtonSize::Small,
                None,
                Some(Msg::PickFound(i)),
            ));
        }
        c = c.push(rows);
    } else if a.from_qr && !a.uri.is_empty() {
        // Read from a QR: what it names, never the link (it holds the seed).
        let what = a.described.as_deref().unwrap_or("A one-time code");
        c = c.push(
            row![
                ui::small("From the image:").color(color::text_muted()),
                text(what)
                    .size(size::BODY)
                    .font(ui_medium())
                    .wrapping(Wrapping::WordOrGlyph),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center),
        );
    } else {
        c = c.push(ui::field(
            "otpauth:// link",
            ui::secret_input("otpauth://totp/…", a.uri.expose(), a.error.is_some())
                .id(URI_INPUT)
                .on_input(|t| Msg::Uri(crate::secret_input::SecretInput::new(t)))
                .on_submit(Msg::Save),
            None,
        ));
    }
    c = c.push(image_buttons(s));
    let choices = target_choices(s);
    let selected = a
        .target
        .as_ref()
        .and_then(|t| choices.iter().find(|c| c.target == *t).cloned());
    c = c.push(ui::field(
        "Where it goes",
        pick_list(choices, selected, |t: TargetChoice| Msg::Target(t.target))
            .text_size(size::SMALL)
            .font(pvault_ui::fonts::ui())
            .width(Length::Fill)
            .style(pvault_ui::style::pick_list),
        None,
    ));
    if let Some(e) = &a.error {
        c = c.push(ui::error_line(e.as_str()));
    }
    let ready = !a.busy && a.found.is_empty() && !a.uri.is_empty() && s.decoding.is_none();
    c = c.push(parts::actions(
        vec![parts::button(
            "Cancel",
            ButtonKind::Secondary,
            None,
            Some(Msg::Close),
        )],
        vec![if a.busy {
            parts::busy("Adding…", ButtonKind::Primary)
        } else {
            parts::button(
                "Add code",
                ButtonKind::Primary,
                None,
                ready.then_some(Msg::Save),
            )
        }],
    ));
    ui::card(c)
}

fn migration_panel<'a>(s: &'a State, m: &'a Migration) -> Element<'a, Msg> {
    let mut c = column![ui::subtitle("Import from Google Authenticator")].spacing(space::M);
    c = c.push(parts::note(format!(
        "{} QR code{} read. Nothing is saved until you import. A multi-part export: read every \
         part, one image after another.",
        m.payloads.len(),
        if m.payloads.len() == 1 { "" } else { "s" }
    )));
    let choices: Vec<VaultChoice> = s
        .target_vaults()
        .map(|v| VaultChoice {
            id: v.id.clone(),
            label: ui::ellipsize(&clean(&v.name), 40).into_owned(),
        })
        .collect();
    let selected = m
        .vault
        .as_ref()
        .and_then(|id| choices.iter().find(|c| c.id == *id).cloned());
    c = c.push(
        row![
            ui::field(
                "Import into",
                pick_list(choices, selected, |v: VaultChoice| Msg::MigrationVault(
                    v.id
                ))
                .text_size(size::SMALL)
                .font(pvault_ui::fonts::ui())
                .width(260)
                .style(pvault_ui::style::pick_list),
                None,
            ),
            Space::new().width(Length::Fill),
            image_buttons(s),
        ]
        .align_y(Alignment::End)
        .spacing(space::M),
    );
    if let Some(p) = &m.plan {
        c = c.push(plan_view(p, m));
    } else if m.busy {
        c = c.push(ui::working_status("Preparing the preview…", 0.0));
    } else {
        c = c.push(ui::button(
            "Preview again",
            ButtonKind::Secondary,
            ButtonSize::Small,
            None,
            Some(Msg::Preview),
        ));
    }
    if let Some(e) = &m.error {
        c = c.push(ui::error_line(e.as_str()));
    }
    let importable = m.plan.as_ref().is_some_and(|p| {
        p.rows.iter().any(|r| match r.target.action.as_str() {
            "new_login" | "add_to" => true,
            "conflict" => m.choices.get(&r.index) == Some(&MigrationChoiceView::NewLogin),
            _ => false,
        })
    });
    c = c.push(parts::actions(
        vec![parts::button(
            "Cancel",
            ButtonKind::Secondary,
            None,
            Some(Msg::Close),
        )],
        vec![if m.busy && m.plan.is_some() {
            parts::busy("Importing…", ButtonKind::Primary)
        } else {
            parts::button(
                "Import",
                ButtonKind::Primary,
                None,
                (importable && !m.busy).then_some(Msg::Apply),
            )
        }],
    ));
    ui::card(c)
}

/// The words of a row's action.
pub fn action_text(action: &str, item_title: Option<&str>, new_title: Option<&str>) -> String {
    let t = |x: Option<&str>| clean(x.unwrap_or("?"));
    match action {
        "new_login" => format!("New login “{}”", t(new_title)),
        "add_to" => format!("Added to “{}”", t(item_title)),
        "conflict" => format!("“{}” already has a code", t(item_title)),
        "already_present" => format!("Already in “{}”", t(item_title)),
        other => other.replace('_', " "),
    }
}

fn plan_view<'a>(p: &'a MigrationPlanView, m: &'a Migration) -> Element<'a, Msg> {
    let mut c = column![].spacing(space::M);
    if !p.missing_parts.is_empty() {
        let lines = p
            .missing_parts
            .iter()
            .map(|x| {
                let parts: Vec<String> = x.missing.iter().map(|i| (i + 1).to_string()).collect();
                parts::note(format!(
                    "Parts {} of {} are missing. Read them too, or import what is here.",
                    parts.join(", "),
                    x.batch_size
                ))
                .into()
            })
            .collect();
        c = c.push(parts::notice(
            Tone::Attention,
            "This export is incomplete.",
            lines,
        ));
    }
    if !p.payload_errors.is_empty() {
        let lines = p
            .payload_errors
            .iter()
            .map(|x| {
                parts::note(format!(
                    "QR code {}: not a readable export ({}).",
                    x.payload + 1,
                    x.code
                ))
                .into()
            })
            .collect();
        c = c.push(parts::notice(
            Tone::Danger,
            "Some QR codes didn't read.",
            lines,
        ));
    }
    if !p.repeated_payloads.is_empty() {
        c = c.push(parts::note(format!(
            "{} QR code{} read twice; the repeat is left out.",
            p.repeated_payloads.len(),
            if p.repeated_payloads.len() == 1 {
                " was"
            } else {
                "s were"
            }
        )));
    }
    let name = |issuer: &Option<String>, account: &Option<String>| {
        let parts: Vec<String> = [issuer, account]
            .into_iter()
            .flatten()
            .map(|s| clean(s))
            .filter(|s| !s.trim().is_empty())
            .collect();
        if parts.is_empty() {
            "(no name)".to_owned()
        } else {
            parts.join(" · ")
        }
    };
    let mut rows: Vec<Element<'a, Msg>> = Vec::new();
    for r in &p.rows {
        let kind = match r.kind {
            OtpKindView::Totp => "TOTP",
            OtpKindView::Hotp => "HOTP",
            OtpKindView::Unknown => "?",
        };
        let action = action_text(
            &r.target.action,
            r.target.item_title.as_deref(),
            r.target.new_title.as_deref(),
        );
        let mut right = row![].spacing(space::S).align_y(Alignment::Center);
        if r.target.action == "conflict" {
            let cur = m.choices.get(&r.index).copied().unwrap_or_default();
            let idx = r.index;
            right = right.push(pvault_ui::blocks::segmented_compact([
                (
                    "Skip",
                    cur != MigrationChoiceView::NewLogin,
                    Some(Msg::MigrationChoice(idx, MigrationChoiceView::Skip)),
                ),
                (
                    "New login",
                    cur == MigrationChoiceView::NewLogin,
                    Some(Msg::MigrationChoice(idx, MigrationChoiceView::NewLogin)),
                ),
            ]));
        }
        rows.push(
            container(
                row![
                    column![
                        text(name(&r.issuer, &r.account))
                            .size(size::BODY)
                            .font(ui_medium())
                            .wrapping(Wrapping::WordOrGlyph),
                        ui::caption(format!("{kind} · {action}")),
                    ]
                    .width(Length::Fill),
                    right,
                ]
                .align_y(Alignment::Center)
                .spacing(space::M),
            )
            .padding(Padding::from([space::S, space::M]))
            .width(Length::Fill)
            .into(),
        );
    }
    if rows.is_empty() {
        c = c.push(parts::note("Nothing in this export can be imported."));
    } else {
        c = c.push(parts::rows_card(rows));
    }
    if !p.refused.is_empty() {
        let lines = p
            .refused
            .iter()
            .map(|x| {
                parts::note(format!(
                    "{}: {}",
                    name(&x.issuer, &x.account),
                    refused_reason(&x.reason)
                ))
                .into()
            })
            .collect();
        c = c.push(parts::notice(Tone::Attention, "Not imported", lines));
    }
    c.into()
}

fn imported_panel(i: &Imported) -> Element<'_, Msg> {
    if i.single {
        let mut c = column![ui::subtitle("Code added")].spacing(space::M);
        if let Some(h) = hint(i) {
            c = c.push(h);
        }
        c = c.push(parts::actions(
            vec![],
            vec![parts::button(
                "Done",
                ButtonKind::Primary,
                None,
                Some(Msg::Close),
            )],
        ));
        return ui::card(c);
    }
    let mut c = column![ui::subtitle(if i.partial {
        "Partly imported"
    } else {
        "Imported"
    })]
    .spacing(space::M);
    if i.partial {
        c = c.push(parts::notice(
            Tone::Attention,
            "Not finished",
            vec![
                parts::note(
                    "Some codes were imported, but the rest weren't written. Preview the export \
                     again to finish: what's already imported is skipped.",
                )
                .into(),
            ],
        ));
    }
    c = c.push(parts::note(format!(
        "{}{} new login{}, {} code{} added to existing logins, {} skipped.",
        if i.partial { "Written: " } else { "" },
        i.created,
        if i.created == 1 { "" } else { "s" },
        i.updated,
        if i.updated == 1 { "" } else { "s" },
        i.skipped
    )));
    if let Some(h) = hint(i) {
        c = c.push(h);
    }
    c = c.push(parts::actions(
        vec![],
        vec![parts::button(
            "Done",
            ButtonKind::Primary,
            None,
            Some(Msg::Close),
        )],
    ));
    ui::card(c)
}

fn code_cell<'a>(s: &'a State, r: &'a Row, now: i64) -> Element<'a, Msg> {
    let busy = s.busy_item.is_some();
    let small = |label: &'a str, hint: Option<&'a str>, m: Option<Msg>| -> Element<'a, Msg> {
        ui::button(label, ButtonKind::Ghost, ButtonSize::Small, hint, m).into()
    };
    let shown = s.shown.as_ref().filter(|x| x.item == r.item);
    let mut c = row![].spacing(space::S).align_y(Alignment::Center);
    if let Some(x) = shown {
        let left = ((x.until_ms - now).max(0) as u64).div_ceil(1000) as u32;
        c = c.push(if x.period > 0 {
            ui::totp(x.code.expose(), left, x.period)
        } else {
            ui::secret_text(&ui::group_code(x.code.expose()), size::SECRET)
        });
        c = c.push(small("Copy", None, Some(Msg::CopyShown)));
        c = c.push(small("Hide", None, Some(Msg::HideShown)));
        if r.kind == OtpKindView::Hotp {
            c = c.push(small(
                "Next code",
                None,
                (!busy).then(|| Msg::HotpNext(r.item.clone())),
            ));
        }
        return c.into();
    }
    match r.kind {
        OtpKindView::Totp => match (&r.code, r.sensitive) {
            (Some(code), _) => {
                let left = r.remaining(now);
                c = c.push(ui::totp(code.expose(), left, r.period.unwrap_or(30)));
                c = c.push(small(
                    "Copy",
                    None,
                    (left > 0).then(|| Msg::Copy(r.item.clone())),
                ));
            }
            (None, true) => {
                c = c.push(ui::masked(size::SECRET));
                c = c.push(small(
                    "Show code",
                    None,
                    (!busy).then(|| Msg::AskCode(r.item.clone(), false)),
                ));
                c = c.push(small(
                    "Copy",
                    None,
                    (!busy).then(|| Msg::AskCode(r.item.clone(), true)),
                ));
            }
            (None, false) => {
                c = c.push(ui::caption("No code (check the login's settings)"));
            }
        },
        OtpKindView::Hotp => {
            c = c.push(ui::caption("Counter-based"));
            c = c.push(small(
                "Next code",
                None,
                (!busy).then(|| Msg::HotpNext(r.item.clone())),
            ));
        }
        OtpKindView::Unknown => {
            c = c.push(ui::caption("A kind of code this version can't show"));
        }
    }
    c.into()
}

fn list<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    if !s.loaded {
        return parts::skeleton_card();
    }
    let rows: Vec<Element<'a, Msg>> = s
        .visible()
        .map(|r| {
            let sub = subline(r);
            let mut words = column![
                text(ui::ellipsize(&r.title, 60).into_owned())
                    .size(size::BODY)
                    .font(ui_medium())
                    .wrapping(Wrapping::None),
            ];
            if !sub.is_empty() {
                words = words.push(ui::caption(ui::ellipsize(&sub, 80).into_owned()));
            }
            if r.sensitive {
                words = words.push(ui::caption("Sensitive: asks for confirmation"));
            }
            container(
                row![
                    pvault_ui::item_icon::item_tile(&r.title, 32.0, None),
                    container(words).width(Length::Fill).clip(true),
                    code_cell(s, r, ctx.now_ms),
                    ui::button(
                        "Open item",
                        ButtonKind::Ghost,
                        ButtonSize::Small,
                        None,
                        Some(Msg::OpenItem(r.item.clone())),
                    ),
                ]
                .spacing(space::M)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([space::S, space::M]))
            .width(Length::Fill)
            .into()
        })
        .collect();
    if rows.is_empty() {
        let (head, body) = if s.rows.is_empty() {
            (
                "No one-time codes yet",
                "Add one from a site's QR code or link, or import a Google Authenticator export.",
            )
        } else {
            ("Nothing matches", "Try another search.")
        };
        return pvault_ui::blocks::empty_state(None, head, color::text(), parts::note(body).into());
    }
    parts::rows_card(rows)
}

fn overlay<'a>(s: &'a State, page: Element<'a, Msg>) -> Element<'a, Msg> {
    if let Some(p) = &s.path_ask {
        return parts::confirm(
            page,
            "one-time codes",
            "Which image?",
            vec![
                parts::note("No file dialog answered; type the image's path instead.").into(),
                ui::mono_input("", p, Field::Normal)
                    .id(PATH_INPUT)
                    .on_input(Msg::Path)
                    .on_submit(Msg::PathDone)
                    .into(),
            ],
            ("Cancel", Msg::Escape),
            ("Read", ButtonKind::Primary, Some(Msg::PathDone)),
        );
    }
    if let Panel::Add(a) = &s.panel
        && a.confirm_replace
    {
        let title = match &a.target {
            Some(Target::Existing(id)) => s
                .login(id)
                .map(|l| clean(&l.title))
                .unwrap_or_else(|| "this login".into()),
            _ => "this login".into(),
        };
        return parts::confirm(
            page,
            format!("login · {}", ui::ellipsize(&title, 40)),
            "Replace this login's code?",
            vec![
                parts::note(format!(
                    "“{title}” already has a one-time code. The new one replaces it on every \
                     device; the old one stops working here."
                ))
                .into(),
            ],
            ("Cancel", Msg::Escape),
            ("Replace", ButtonKind::Danger, Some(Msg::ConfirmReplace)),
        );
    }
    page
}

/// TM-R64: delete the image file(s); clear the clipboard if it still holds the image.
fn hint(i: &Imported) -> Option<Element<'_, Msg>> {
    let mut lines: Vec<Element<'_, Msg>> = Vec::new();
    if !i.files.is_empty() {
        lines.push(
            parts::note(
                "Delete the image file now: it holds the secret of these codes. This app \
                 didn't copy it anywhere.",
            )
            .into(),
        );
        for f in &i.files {
            lines.push(ui::mono_caption(clean(f)).into());
        }
    }
    if i.clipboard.is_some() || i.cleared.is_some() {
        lines.push(
            parts::note(
                "The clipboard still holds the image with the codes' secrets. Clear it \
                 unless you put something else there.",
            )
            .into(),
        );
        let after = match i.cleared {
            Some(true) => Some("Clipboard cleared."),
            Some(false) => Some("Not cleared: the clipboard holds something else now."),
            None => None,
        };
        let mut r = row![ui::button(
            "Clear the clipboard",
            ButtonKind::Secondary,
            ButtonSize::Small,
            None,
            i.clipboard.map(|_| Msg::ClearClipboard),
        )]
        .spacing(space::M)
        .align_y(Alignment::Center);
        if let Some(t) = after {
            r = r.push(ui::small(t).color(color::text_muted()));
        }
        lines.push(r.into());
    }
    (!lines.is_empty()).then(|| parts::notice(Tone::Attention, "Remove the image", lines))
}
