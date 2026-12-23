//! Drawing of the queue screen (board 19, Queue states). Every number, title and sentence comes
//! from the queue view or a reply; nothing here decides (see `model`).

use iced::widget::{Space, column, container, row};
use iced::{Alignment, Element, Length};
use pvault_core::rotation::Category;
use pvault_native::ipc::{RotationAction, RotationEntryView, RotationQueueView};
use pvault_ui::blocks;
use pvault_ui::v3_rotation::{self as v3, StepMark};
use pvault_ui::widget::{self as ui, ButtonSize, MenuEntry};
use pvault_ui::{ButtonKind, Field, Tone, color, space};

use super::model::{self, Preset, Stage};
use super::{GOAL_INPUT, Issue, Menu, Msg, State, TYPED_INPUT, URL_INPUT, card_stage};
use crate::screens::{Ctx, parts};

/// "Until you pick …" (handoff).
const BOTH_KEPT: &str = "Until you say how it went, both passwords are kept.";
/// Rule 4 of the handoff: the wording for abandon / skip / closed on an unconfirmed item.
const NEVER_SUBMITTED: &str = "The new password was never submitted";
/// Rule 5 of the handoff.
const OTHER_HOST: &str = "This page is on another site than the login. It's only used to open the page; it never \
     fills there.";
/// D37 (rotation-agent §2.2 tier 0).
const D37: &str = "Update this password's copy in the Google and Apple password managers.";
/// Q8.
const WEAK: &str = "Weak: under 60 bits. Use it only if the site allows nothing better.";
/// Q8.
const BREACHED: &str = "This password is in a breach list. Pick another.";

fn small_button<'a>(
    label: impl Into<String>,
    kind: ButtonKind,
    on: Option<Msg>,
) -> Element<'a, Msg> {
    ui::button(label.into(), kind, ButtonSize::Small, None, on).into()
}

/// View.
pub fn view<'a>(s: &'a State, _ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let idle = s.busy.is_none();
    let mut blocks: Vec<Element<'a, Msg>> = Vec::new();
    if let Some(t) = &s.reminder {
        blocks.push(ui::banner(
            Tone::Info,
            format!("{t} rotated."),
            D37,
            Some(small_button(
                "OK",
                ButtonKind::Secondary,
                Some(Msg::DismissReminder),
            )),
        ));
    }
    if let Some(e) = &s.error {
        blocks.push(ui::banner(
            Tone::Danger,
            "",
            e.as_str(),
            Some(small_button(
                "Reload",
                ButtonKind::Secondary,
                Some(Msg::Reload),
            )),
        ));
    }
    if let Some(n) = &s.note {
        blocks.push(ui::banner(
            Tone::Info,
            "",
            n.as_str(),
            Some(small_button(
                "OK",
                ButtonKind::Secondary,
                Some(Msg::DismissNote),
            )),
        ));
    }
    let Some(q) = &s.queue else {
        blocks.push(ui::mono_caption("ROTATION QUEUE · ordered by importance").into());
        if s.loading {
            blocks.push(parts::skeleton_card());
        }
        return v3::page_frame(blocks);
    };
    for id in &q.unconfirmed {
        if let Some(e) = model::entry(q, id) {
            blocks.push(unconfirmed_banner(e, idle));
        }
    }
    blocks.push(header(s, q, idle));
    if s.menu == Some(Menu::Goal) {
        blocks.push(goal_menu(s, idle));
    }
    if model::goal_reached(q) && !s.keep_going {
        blocks.push(v3::done_panel(
            format!("{} done today.", q.progress.rotated_today),
            model::day_sentence(q),
            vec![
                ui::button(
                    "Keep going",
                    ButtonKind::Secondary,
                    ButtonSize::Dialog,
                    None,
                    Some(Msg::KeepGoing),
                )
                .into(),
                ui::button(
                    "Done for today",
                    ButtonKind::Primary,
                    ButtonSize::Dialog,
                    None,
                    Some(Msg::DoneForToday),
                )
                .into(),
            ],
        ));
    } else if let Some(e) = model::card_entry(q, s.picked.as_deref()) {
        blocks.push(
            row![
                container(card(s, q, e, idle)).width(Length::Fill),
                up_next(q, &e.item_id)
            ]
            .spacing(space::XL)
            .into(),
        );
    } else {
        blocks.push(blocks::empty_state(
            None,
            "Nothing to rotate.",
            color::text(),
            Space::new().into(),
        ));
    }
    if !model::waiting(q).is_empty() {
        blocks.push(waiting(s, q));
    }
    if !q.needs_you.is_empty() {
        blocks.push(needs_you(s, q, idle));
    }
    if !model::never_again(q).is_empty() {
        blocks.push(never_again(s, q, idle));
    }
    if model::queue_count(q) > 0 {
        blocks.push(triage(s, q, idle));
    }
    if let Some(line) = model::discovery_line(&q.discovery) {
        blocks.push(ui::caption(line).into());
    }
    v3::page_frame(blocks)
}

fn header<'a>(s: &'a State, q: &'a RotationQueueView, idle: bool) -> Element<'a, Msg> {
    let p = &q.progress;
    let ring = v3::today_ring(
        model::today_fraction(q),
        format!("{} of {} today", p.rotated_today, p.daily_goal),
        p.median_attempt_ms.map(model::about_each),
        idle.then_some(Msg::Menu(Menu::Goal)),
    );
    let _ = s;
    v3::queue_header(
        "ROTATION QUEUE · ordered by importance",
        format!("{} of {} rotated", p.rotated, p.total),
        model::progress_fraction(q),
        blocks::tip(ring, "Change the daily goal"),
    )
}

fn goal_menu<'a>(s: &'a State, idle: bool) -> Element<'a, Msg> {
    let valid = model::parse_goal(&s.goal_text).is_some();
    container(
        row![
            ui::small("Daily goal").color(color::text_muted()),
            parts::number_input(
                GOAL_INPUT,
                &s.goal_text,
                "a day",
                Some(Msg::GoalText),
                Some(Msg::SaveGoal)
            ),
            ui::caption("1 to 500"),
            ui::button(
                "Save",
                ButtonKind::Primary,
                ButtonSize::Small,
                None,
                (idle && valid).then_some(Msg::SaveGoal)
            ),
            ui::button(
                "Cancel",
                ButtonKind::Ghost,
                ButtonSize::Small,
                None,
                Some(Msg::CloseMenu)
            ),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .align_right(Length::Fill)
    .into()
}

fn unconfirmed_banner<'a>(e: &'a RotationEntryView, idle: bool) -> Element<'a, Msg> {
    let id = &e.item_id;
    let on = |m: Msg| idle.then_some(m);
    blocks::notice(
        Tone::Attention,
        "Unconfirmed password change: try the new password on the site",
        vec![
            ui::small(format!("{} · {}", e.title, model::meta_line(e))).into(),
            row![
                small_button(
                    "Open item",
                    ButtonKind::Ghost,
                    Some(Msg::OpenItem(id.clone()))
                ),
                small_button(
                    "New one works",
                    ButtonKind::Primary,
                    on(Msg::Resolve(id.clone(), "candidate".into()))
                ),
                small_button(
                    "Old one still works",
                    ButtonKind::Secondary,
                    on(Msg::Resolve(id.clone(), "current".into()))
                ),
                // L2: abandon only where core takes it (not once submitted).
                if model::can_abandon(e) {
                    small_button(
                        NEVER_SUBMITTED,
                        ButtonKind::Ghost,
                        on(Msg::NeverSubmitted(id.clone())),
                    )
                } else {
                    Space::new().into()
                },
            ]
            .spacing(space::S)
            .into(),
        ],
    )
}

fn card<'a>(
    s: &'a State,
    q: &'a RotationQueueView,
    e: &'a RotationEntryView,
    idle: bool,
) -> Element<'a, Msg> {
    let id = e.item_id.as_str();
    let stage = card_stage(s).unwrap_or(Stage::Open);
    let pos = model::position(q, id).unwrap_or(1);
    let mut c: Vec<Element<'a, Msg>> = vec![v3::card_head(
        &e.title,
        model::meta_line(e),
        Some(
            row![
                small_button(
                    "Open item",
                    ButtonKind::Ghost,
                    Some(Msg::OpenItem(e.item_id.clone()))
                ),
                v3::position_badge(model::badge(pos, e)),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center)
            .into(),
        ),
    )];
    if s.partners.contains(id) {
        c.push(ui::banner(
            Tone::Info,
            "",
            "Another item with the same password was rotated: rotate this one too.",
            None,
        ));
    }
    if e.category_override_invalid {
        c.push(ui::caption("The saved category isn't known and is ignored.").into());
    }
    let mark = |i: usize| match i.cmp(&stage.index()) {
        std::cmp::Ordering::Less => StepMark::Done,
        std::cmp::Ordering::Equal => StepMark::Current,
        std::cmp::Ordering::Greater => StepMark::Next,
    };
    let primary = |label: &'a str, m: Msg| -> Element<'a, Msg> {
        ui::button(
            label,
            ButtonKind::Primary,
            ButtonSize::Compact,
            Some("Enter"),
            idle.then_some(m),
        )
        .into()
    };
    // 1. Open.
    let url = s
        .plan
        .as_ref()
        .filter(|(p, _)| p == id)
        .and_then(|(_, steps)| model::first_plan_url(steps));
    // A learned change URL on another host: the same warning as when it is learned, before the
    // owner opens it (it only opens there; it never fills there).
    let other_host = s
        .plan
        .as_ref()
        .filter(|(p, _)| p == id)
        .is_some_and(|(_, steps)| model::open_warns_other_host(steps));
    let not_connected = s.not_connected.as_deref() == Some(id);
    let open_detail: Option<Element<'a, Msg>> = if not_connected {
        Some(
            column![
                ui::caption(if url.is_some() {
                    "No paired browser is connected. Open your browser, or copy the link."
                } else {
                    "No paired browser is connected. Open the site in your browser yourself."
                })
                .color(color::attention()),
                url.map_or_else(
                    || Element::from(Space::new()),
                    |u| ui::mono_caption(u).into()
                ),
            ]
            .spacing(2)
            .into(),
        )
    } else if s.opened.contains(id) && url.is_some() {
        // A paired browser took the request; whether it opens pages for us isn't known here.
        Some(
            column![
                ui::caption("Nothing opened in your browser? Copy the link."),
                url.map_or_else(
                    || Element::from(Space::new()),
                    |u| ui::mono_caption(u).into()
                ),
            ]
            .spacing(2)
            .into(),
        )
    } else {
        url.map(|u| ui::mono_caption(u).into())
    };
    let open_detail = if other_host {
        Some(
            column![
                open_detail.unwrap_or_else(|| Space::new().into()),
                ui::caption(OTHER_HOST).color(color::attention()),
            ]
            .spacing(2)
            .into(),
        )
    } else {
        open_detail
    };
    let by_link = not_connected || (stage != Stage::Open && s.opened.contains(id));
    let open_action = match (stage, by_link, url) {
        (_, true, Some(u)) => Some(small_button(
            "Copy link",
            ButtonKind::Secondary,
            Some(Msg::CopyUrl(u.to_owned())),
        )),
        (Stage::Open, _, _) => Some(primary(
            if other_host { "Open anyway" } else { "Open" },
            Msg::Open(e.item_id.clone()),
        )),
        _ => None,
    };
    // 2. Generate.
    let cand = s
        .candidate
        .as_ref()
        .filter(|(c, _)| c == id)
        .map(|(_, v)| v);
    let gen_detail: Option<Element<'a, Msg>> = match cand {
        Some(v) => Some(v3::step_detail(model::candidate_line(
            v.length,
            v.entropy_bits,
        ))),
        None if e.has_candidate => Some(v3::step_detail("Saved, not in use yet")),
        None => None,
    };
    let gen_action = (stage == Stage::Generate && s.typing.is_none())
        .then(|| primary("Generate", Msg::Generate(e.item_id.clone())));
    // 3. Fill: a status line only (owner answer Q4: the desktop never fills).
    let fill_detail = v3::step_detail(
        "On the site's change page, enter the old and the new password and save. If your browser \
         offers to fill the new one, let it.",
    );
    c.push(v3::card_steps(vec![
        v3::card_step(
            mark(0),
            "Open the change-password page",
            open_detail,
            open_action,
        ),
        v3::card_step(mark(1), "Generate the new password", gen_detail, gen_action),
        v3::card_step(mark(2), "Fill it in your browser", Some(fill_detail), None),
        v3::card_step(
            mark(3),
            "Confirm it worked",
            Some(v3::step_detail(
                "Once the site took it, say below how it went",
            )),
            None,
        ),
    ]));
    if let Some(v) = cand {
        if v.weak {
            c.push(ui::banner(Tone::Attention, "", WEAK, None));
        }
        if v.page_rules_ignored {
            c.push(
                ui::caption("The page's password rules couldn't be read and were skipped.").into(),
            );
        }
        if v.override_status == "invalid" {
            c.push(
                ui::caption("This item's saved password rules are invalid and were ignored.")
                    .into(),
            );
        }
    }
    if let Some((_, issue)) = s.issue.as_ref().filter(|(i, _)| i == id) {
        c.push(issue_block(id, issue, idle));
    }
    if let Some((_, v)) = s.typing.as_ref().filter(|(t, _)| t == id) {
        c.push(typed_form(v, idle));
    }
    c.push(outcomes(s, e, stage, idle));
    if let Some(st) = e.subtasks.filter(|t| t.totp_seed_exposed || t.notes_review) {
        let mut rows = Vec::new();
        if st.totp_seed_exposed {
            rows.push(subtask_row(
                "Set up 2FA again: its secret was in the exported file",
                id,
                "totp_seed_exposed",
                idle,
            ));
        }
        if st.notes_review {
            rows.push(subtask_row("Review the note", id, "notes_review", idle));
        }
        c.push(parts::section("Also", None, parts::rows_card(rows)));
    }
    v3::card(c)
}

fn subtask_row<'a>(label: &'a str, id: &str, code: &'static str, idle: bool) -> Element<'a, Msg> {
    parts::row_44(
        row![
            container(ui::body(label)).width(Length::Fill),
            small_button(
                "Done",
                ButtonKind::Ghost,
                idle.then(|| Msg::Dismiss(id.to_owned(), code.into()))
            ),
        ]
        .align_y(Alignment::Center),
    )
}

fn issue_block<'a>(id: &str, issue: &'a Issue, idle: bool) -> Element<'a, Msg> {
    let presets = || -> Element<'a, Msg> {
        let mut r = row![].spacing(space::S).align_y(Alignment::Center);
        for p in Preset::ALL {
            r = r.push(small_button(
                p.label(),
                ButtonKind::Secondary,
                idle.then(|| Msg::Preset(id.to_owned(), p)),
            ));
        }
        r = r.push(ui::link(
            "Type a password instead",
            idle.then_some(Msg::TypeInstead),
        ));
        r.into()
    };
    match issue {
        Issue::Network { typed } => ui::banner(
            Tone::Attention,
            "",
            "Couldn't check the new password against breach lists. Nothing was saved.",
            Some(small_button(
                "Retry",
                ButtonKind::Secondary,
                idle.then_some(if *typed {
                    Msg::SaveTyped
                } else {
                    Msg::Generate(id.to_owned())
                }),
            )),
        ),
        Issue::Policy(_) => column![
            ui::banner(
                Tone::Attention,
                "",
                "No strong password fits this site's rules. Pick simpler rules, or type a \
                 password.",
                None
            ),
            presets()
        ]
        .spacing(space::S)
        .into(),
        Issue::Refused => column![
            ui::banner(
                Tone::Attention,
                "",
                "The site refused it. Pick stricter rules and generate again, or type one the \
                 site takes.",
                None
            ),
            presets()
        ]
        .spacing(space::S)
        .into(),
        Issue::Breached => ui::banner(Tone::Danger, "", BREACHED, None),
        Issue::Note(t) => ui::banner(Tone::Danger, "", t.as_str(), None),
    }
}

fn typed_form<'a>(v: &'a crate::secret_input::SecretInput, idle: bool) -> Element<'a, Msg> {
    column![
        parts::secret_field(
            TYPED_INPUT,
            "Type a password instead",
            v,
            Some(Msg::Typed),
            Some(Msg::SaveTyped),
            None,
        ),
        ui::caption(
            "Type it only here. It's checked against breach lists and saved before anything fills \
             it in."
        ),
        row![
            small_button(
                "Save as the new password",
                ButtonKind::Primary,
                (idle && !v.is_empty()).then_some(Msg::SaveTyped)
            ),
            small_button("Cancel", ButtonKind::Ghost, Some(Msg::CancelTyped)),
        ]
        .spacing(space::S),
    ]
    .spacing(space::S)
    .into()
}

fn outcomes<'a>(
    s: &'a State,
    e: &'a RotationEntryView,
    stage: Stage,
    idle: bool,
) -> Element<'a, Msg> {
    let id = &e.item_id;
    let on = |m: Msg| idle.then_some(m);
    let big = |label: &'a str, kind: ButtonKind, hint: &'a str, m: Msg| -> Element<'a, Msg> {
        ui::button(label, kind, ButtonSize::Dialog, Some(hint), on(m)).into()
    };
    let mut c = column![].spacing(10);
    if stage == Stage::Confirm {
        // L2: once submitted, core takes only "it works" or "the site refused it".
        c = c.push(
            ui::small(
                "Did the site accept the new password? Sign out and back in on the site to be \
                 sure.",
            )
            .color(color::text_muted()),
        );
        c = c.push(big(
            "Rotated",
            ButtonKind::Primary,
            "R",
            Msg::Rotated(id.clone()),
        ));
        c = c.push(ui::link(
            "The site refused it",
            on(Msg::Refused(id.clone())),
        ));
        c = c.push(ui::caption(if e.unconfirmed {
            "To skip or close it, first say which password works: New one works or Old one \
             still works above."
        } else {
            "To skip, close or mark it broken, first pick Rotated or The site refused it."
        }));
        c = c.push(ui::caption(BOTH_KEPT));
        return c.into();
    }
    let mut r = row![].spacing(space::S);
    if model::can_leave(e) {
        r = r.push(big(
            "Skip for now",
            ButtonKind::Secondary,
            "S",
            Msg::Menu(Menu::Skip),
        ));
        r = r.push(big(
            "Account closed",
            ButtonKind::Secondary,
            "C",
            Msg::Menu(Menu::Closed),
        ));
    }
    if model::can_mark_broken(e) {
        r = r.push(v3::attention_button(
            "Site broken",
            Some("B"),
            on(Msg::SiteBroken(id.clone())),
        ));
    }
    c = c.push(r.wrap());
    let never = model::retires_candidate(e);
    match s.menu {
        Some(Menu::Skip) => {
            c = c.push(skip_menu(never, idle, |sn| {
                Msg::Skip(id.clone(), sn.into())
            }));
        }
        Some(Menu::Closed) => {
            c = c.push(closed_menu(never, idle, |r| {
                Msg::Closed(id.clone(), r.into())
            }));
        }
        _ => {}
    }
    if e.has_candidate {
        c = c.push(ui::caption(BOTH_KEPT));
    }
    c.into()
}

fn skip_menu<'a>(never: bool, idle: bool, f: impl Fn(&'static str) -> Msg) -> Element<'a, Msg> {
    let mut e = Vec::new();
    if never {
        e.push(MenuEntry::item(format!("{NEVER_SUBMITTED}:"), None, None));
    }
    for (label, code) in [
        ("For a day", "day"),
        ("For a week", "week"),
        ("For a month", "month"),
        ("Never ask again", "never"),
    ] {
        e.push(MenuEntry::item(label, None, idle.then(|| f(code))));
    }
    ui::menu(240.0, e)
}

fn closed_menu<'a>(never: bool, idle: bool, f: impl Fn(&'static str) -> Msg) -> Element<'a, Msg> {
    let mut e = Vec::new();
    if never {
        e.push(MenuEntry::item(format!("{NEVER_SUBMITTED}:"), None, None));
    }
    e.push(MenuEntry::item(
        "Closed: I deleted the account",
        None,
        idle.then(|| f("closed")),
    ));
    e.push(MenuEntry::item(
        "Abandoned: it still exists",
        None,
        idle.then(|| f("abandoned")),
    ));
    column![
        ui::menu(280.0, e),
        // rotation-agent §3.1: suggest a random password before abandoning.
        ui::caption(
            "Abandoning? Change its password to a random one first (Generate, then fill it in on \
             the site), so the old one stops working."
        ),
    ]
    .spacing(space::XS)
    .into()
}

fn up_next<'a>(q: &'a RotationQueueView, card: &str) -> Element<'a, Msg> {
    const SHOWN: usize = 10;
    let rest: Vec<(usize, &RotationEntryView)> = q
        .ready
        .iter()
        .enumerate()
        .filter(|(_, e)| e.item_id != card)
        .collect();
    let mut rows: Vec<Element<'a, Msg>> = rest
        .iter()
        .take(SHOWN)
        .map(|(i, e)| {
            v3::next_row(
                format!("#{}", i + 1),
                e.title.as_str(),
                model::why(e),
                Some(Msg::Pick(e.item_id.clone())),
            )
        })
        .collect();
    if rest.len() > SHOWN {
        rows.push(
            container(ui::caption(format!("{} more", rest.len() - SHOWN)))
                .padding([10.0, 14.0])
                .into(),
        );
    }
    if rows.is_empty() {
        rows.push(
            container(ui::caption("Nothing else is ready."))
                .padding([10.0, 14.0])
                .into(),
        );
    }
    v3::side_list("Up next", rows)
}

fn entry_line<'a>(e: &'a RotationEntryView, note: String) -> Element<'a, Msg> {
    row![
        container(ui::body(e.title.as_str()).wrapping(iced::widget::text::Wrapping::None))
            .width(Length::FillPortion(3))
            .clip(true),
        container(ui::mono_caption(e.host.as_deref().unwrap_or("")))
            .width(Length::FillPortion(3))
            .clip(true),
        container(ui::caption(note).wrapping(iced::widget::text::Wrapping::None))
            .width(Length::FillPortion(2))
            .clip(true),
    ]
    .spacing(space::M)
    .align_y(Alignment::Center)
    .into()
}

fn waiting<'a>(s: &'a State, q: &'a RotationQueueView) -> Element<'a, Msg> {
    let mut c = column![v3::collapsible(
        "Waiting",
        model::waiting(q).len(),
        s.waiting_open,
        Msg::ToggleWaiting
    )]
    .spacing(10);
    if s.waiting_open {
        c = c.push(parts::rows_card(
            model::waiting(q)
                .into_iter()
                .map(|e| entry_row(e, model::waiting_note(e, s.offset_ms), None))
                .collect(),
        ));
    }
    c.into()
}

/// One row of a section: the entry, "Open item", and the section's own button.
fn entry_row<'a>(
    e: &'a RotationEntryView,
    note: String,
    action: Option<Element<'a, Msg>>,
) -> Element<'a, Msg> {
    let mut r = row![
        container(entry_line(e, note)).width(Length::Fill),
        small_button(
            "Open item",
            ButtonKind::Ghost,
            Some(Msg::OpenItem(e.item_id.clone()))
        ),
    ]
    .spacing(space::M)
    .align_y(Alignment::Center);
    if let Some(a) = action {
        r = r.push(a);
    }
    parts::row_44(r)
}

fn never_again<'a>(s: &'a State, q: &'a RotationQueueView, idle: bool) -> Element<'a, Msg> {
    let list = model::never_again(q);
    let mut c = column![v3::collapsible(
        "Never ask again",
        list.len(),
        s.never_open,
        Msg::ToggleNever
    )]
    .spacing(10);
    if s.never_open {
        c = c.push(parts::rows_card(
            list.into_iter()
                .map(|e| {
                    entry_row(
                        e,
                        model::why_all(e),
                        Some(small_button(
                            "Ask again tomorrow",
                            ButtonKind::Secondary,
                            idle.then(|| Msg::AskAgain(e.item_id.clone())),
                        )),
                    )
                })
                .collect(),
        ));
    }
    c.into()
}

fn needs_you<'a>(s: &'a State, q: &'a RotationQueueView, idle: bool) -> Element<'a, Msg> {
    let mut c = column![v3::collapsible(
        "Needs you",
        q.needs_you.len(),
        s.needs_open,
        Msg::ToggleNeeds
    )]
    .spacing(10);
    if s.needs_open {
        c = c.push(parts::rows_card(
            q.needs_you
                .iter()
                .map(|e| {
                    entry_row(
                        e,
                        model::broken_note(e),
                        Some(small_button(
                            "Try again",
                            ButtonKind::Secondary,
                            idle.then(|| Msg::TryAgain(e.item_id.clone())),
                        )),
                    )
                })
                .collect(),
        ));
    }
    c.into()
}

fn category_entries<'a>(idle: bool, f: impl Fn(Option<String>) -> Msg) -> Vec<MenuEntry<'a, Msg>> {
    let mut e = vec![MenuEntry::item(
        "Automatic (no override)",
        None,
        idle.then(|| f(None)),
    )];
    e.push(MenuEntry::Separator);
    for c in Category::ALL {
        e.push(MenuEntry::item(
            c.label(),
            None,
            idle.then(|| f(Some(c.as_str().to_owned()))),
        ));
    }
    e
}

fn triage<'a>(s: &'a State, q: &'a RotationQueueView, idle: bool) -> Element<'a, Msg> {
    let mut c = column![v3::collapsible(
        "Change several at once",
        model::queue_count(q),
        s.triage_open,
        Msg::ToggleTriage
    )]
    .spacing(10);
    if !s.triage_open {
        return c.into();
    }
    c = c.push(bulk_bar(s, q, idle));
    let mut rows = Vec::new();
    for e in model::active(q) {
        rows.push(triage_row(s, q, e, idle));
    }
    c = c.push(parts::rows_card(rows));
    c.into()
}

fn bulk_bar<'a>(s: &'a State, q: &'a RotationQueueView, idle: bool) -> Element<'a, Msg> {
    let n = s.selected.len();
    let any = idle && n > 0;
    let on = |m: Msg| any.then_some(m);
    let mut c = column![
        row![
            ui::small(if n == 0 {
                "Select items to change them together.".to_owned()
            } else {
                format!("{n} selected")
            })
            .color(color::text_muted()),
            Space::new().width(Length::Fill),
            small_button(
                "Skip…",
                ButtonKind::Secondary,
                on(Msg::Menu(Menu::BulkSkip))
            ),
            small_button(
                "Account closed…",
                ButtonKind::Secondary,
                on(Msg::Menu(Menu::BulkClosed))
            ),
            small_button(
                "Put first",
                ButtonKind::Secondary,
                on(Msg::Bulk(RotationAction::Pin(true)))
            ),
            small_button(
                "Normal order",
                ButtonKind::Secondary,
                on(Msg::Bulk(RotationAction::Pin(false)))
            ),
            small_button(
                "Category…",
                ButtonKind::Secondary,
                on(Msg::Menu(Menu::BulkCategory))
            ),
            small_button(
                "Select all",
                ButtonKind::Ghost,
                idle.then_some(Msg::SelectAll)
            ),
            small_button(
                "Clear",
                ButtonKind::Ghost,
                (n > 0).then_some(Msg::ClearSelection)
            ),
        ]
        .spacing(space::XS)
        .align_y(Alignment::Center)
        .wrap()
    ]
    .spacing(space::S);
    let never = s
        .selected
        .iter()
        .any(|id| model::entry(q, id).is_some_and(model::retires_candidate));
    match s.menu {
        Some(Menu::BulkSkip) => {
            c = c.push(skip_menu(never, idle, |sn| {
                Msg::Bulk(RotationAction::Skip { snooze: sn.into() })
            }));
        }
        Some(Menu::BulkClosed) => {
            c = c.push(closed_menu(never, idle, |r| {
                Msg::Bulk(RotationAction::AccountClosed { reason: r.into() })
            }));
        }
        Some(Menu::BulkCategory) => {
            c = c.push(ui::menu(
                240.0,
                category_entries(idle, |cat| Msg::Bulk(RotationAction::SetCategory(cat))),
            ));
        }
        _ => {}
    }
    c.into()
}

fn triage_row<'a>(
    s: &'a State,
    q: &'a RotationQueueView,
    e: &'a RotationEntryView,
    idle: bool,
) -> Element<'a, Msg> {
    let id = e.item_id.clone();
    let on = s.selected.contains(&e.item_id);
    let sel_id = id.clone();
    let pos = model::position(q, &e.item_id).map_or_else(String::new, |p| format!("#{p}"));
    let mut title_line = row![
        container(ui::mono_caption(pos)).width(36),
        container(ui::body(e.title.as_str()).wrapping(iced::widget::text::Wrapping::None))
            .clip(true),
        ui::caption(model::why_all(e)).wrapping(iced::widget::text::Wrapping::None),
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    if e.pinned {
        title_line = title_line.push(ui::tag(Tone::Info, "First"));
    }
    if e.category_source == "override" {
        title_line = title_line.push(ui::tag(
            Tone::Info,
            format!("Category: {}", model::category_label(&e.category)),
        ));
    }
    if e.category_override_invalid {
        title_line = title_line.push(ui::tag(Tone::Attention, "Saved category unknown, ignored"));
    }
    if e.unconfirmed {
        title_line = title_line.push(ui::tag(Tone::Attention, "Unconfirmed"));
    }
    let act = |m: Msg| idle.then_some(m);
    let r = row![
        blocks::check("", on, Some(move |b| Msg::Select(sel_id.clone(), b))),
        container(title_line).width(Length::Fill).clip(true),
        small_button(
            if e.pinned {
                "Normal order"
            } else {
                "Put first"
            },
            ButtonKind::Ghost,
            act(Msg::Pin(id.clone(), !e.pinned))
        ),
        small_button(
            "Category…",
            ButtonKind::Ghost,
            act(Msg::Menu(Menu::Category(id.clone())))
        ),
        small_button(
            "Change page…",
            ButtonKind::Ghost,
            act(Msg::EditUrl(id.clone()))
        ),
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    let mut c = column![r].spacing(space::S);
    if s.menu == Some(Menu::Category(id.clone())) {
        let item = id.clone();
        c = c.push(ui::menu(
            240.0,
            category_entries(idle, move |cat| Msg::SetCategory(item.clone(), cat)),
        ));
    }
    if let Some((_, v)) = s.url_edit.as_ref().filter(|(i, _)| *i == id) {
        c = c.push(
            row![
                ui::input("https://…", v, Field::Normal)
                    .id(URL_INPUT)
                    .on_input(Msg::UrlText)
                    .on_submit(Msg::SaveUrl)
                    .width(Length::Fill),
                small_button(
                    "Save",
                    ButtonKind::Primary,
                    (idle && !v.trim().is_empty()).then_some(Msg::SaveUrl)
                ),
                small_button(
                    "Forget it",
                    ButtonKind::Ghost,
                    act(Msg::ClearUrl(id.clone()))
                ),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center),
        );
        c = c.push(ui::caption(
            "The page where this site changes its password. It's only used to open the page.",
        ));
    }
    if s.url_warning.as_deref() == Some(e.item_id.as_str()) {
        c = c.push(ui::banner(Tone::Attention, "", OTHER_HOST, None));
    }
    container(c)
        .width(Length::Fill)
        .padding([8.0, space::L])
        .into()
}
