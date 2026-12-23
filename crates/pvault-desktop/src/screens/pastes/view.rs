//! The Paste view's drawing (design system C v2, the management-page layout of board 12): page
//! header, the service's banners, the composer card, the list, the settings, and the dialogs.
//! Text is always plain text (paste.md §10, TM-R6).

use iced::widget::text::Wrapping;
use iced::widget::{Space, column, container, pick_list, row, text_editor};
use iced::{Alignment, Element, Length, Padding};
use pvault_native::ipc::{
    DeviceView, PasteEntryState, PasteKind, PasteLifetime, PasteServiceState, PasteSettingsChange,
    PasteSettingsView, PasteSummary, PasteTarget,
};
use pvault_ui::fonts::ui_medium;
use pvault_ui::item_icon::{self, IconImage};
use pvault_ui::text;
use pvault_ui::v3_settings as v3;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Field, Tone, color, size, space};

use super::{
    COLLAPSE_LINES, Confirm, FILTER_INPUT, LIST_LINES, Msg, Op, PATH_INPUT, PAUSE_SECONDS, PathAsk,
    State, TITLE_INPUT, copyable, is_text, needs_take, service_state, visible,
};
use crate::screens::{Ctx, parts};
use crate::widgets::fmt_duration;

/// The longer side of a drawn preview, logical px (480 physical at scale 2).
pub const PREVIEW_MAX: f32 = 240.0;

/// A "Send to" choice for the pickers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetChoice {
    /// The target.
    pub target: PasteTarget,
    /// What the picker shows.
    pub label: String,
}

impl std::fmt::Display for TargetChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// All my devices, then every other device that isn't revoked.
pub fn target_choices(devices: &[DeviceView]) -> Vec<TargetChoice> {
    let mut v = vec![TargetChoice {
        target: PasteTarget::All,
        label: "All my devices".into(),
    }];
    for d in devices
        .iter()
        .filter(|d| !d.current && d.revoked_ms.is_none())
    {
        v.push(TargetChoice {
            target: PasteTarget::Device(d.id.clone()),
            label: ui::ellipsize(&pvault_native::ipc::text::clean(&d.name), 40).into_owned(),
        });
    }
    v
}

fn choice_for(choices: &[TargetChoice], t: &PasteTarget) -> Option<TargetChoice> {
    choices
        .iter()
        .find(|c| c.target == *t)
        .cloned()
        .or_else(|| {
            // A device no longer listed (revoked, or not loaded yet).
            matches!(t, PasteTarget::Device(_)).then(|| TargetChoice {
                target: t.clone(),
                label: "A device not listed".into(),
            })
        })
}

/// "10 min", "1 h", "1 day", "7 days", "30 days", "Never".
pub fn lifetime_label(l: PasteLifetime) -> &'static str {
    match l {
        PasteLifetime::TenMinutes => "10 min",
        PasteLifetime::OneHour => "1 h",
        PasteLifetime::OneDay => "1 day",
        PasteLifetime::SevenDays => "7 days",
        PasteLifetime::ThirtyDays => "30 days",
        PasteLifetime::Never => "Never",
        PasteLifetime::Unknown => "?",
    }
}

/// A size as people read it: `18 B`, `1.2 KB`, `2.1 MB` (paste.md §5.2's style).
pub fn human_size(n: u64) -> String {
    const K: f64 = 1000.0;
    let f = n as f64;
    if n < 1000 {
        format!("{n} B")
    } else if f < K * K {
        format!("{:.1} KB", f / K)
    } else if f < K * K * K {
        format!("{:.1} MB", f / (K * K))
    } else {
        format!("{:.1} GB", f / (K * K * K))
    }
}

/// "just now", "5 min ago", "3 h ago", "2 days ago".
pub fn ago(then_ms: u64, now_ms: i64) -> String {
    let secs = (now_ms.max(0) as u64).saturating_sub(then_ms) / 1000;
    match secs {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", secs / 60),
        3600..86_400 => format!("{} h ago", secs / 3600),
        86_400..172_800 => "yesterday".into(),
        _ => format!("{} days ago", secs / 86_400),
    }
}

/// "expires in 6 d 23 h", "kept forever", "expired".
pub fn left(expires_ms: Option<u64>, now_ms: i64) -> String {
    match expires_ms {
        None => "kept forever".into(),
        Some(t) => {
            let now = now_ms.max(0) as u64;
            if t <= now {
                "expired".into()
            } else {
                format!("expires in {}", fmt_duration((t - now) / 1000))
            }
        }
    }
}

/// "text, 18 B", "image, 340.0 KB", "file, 2.1 MB", "not opened yet".
pub fn kind_line(e: &PasteSummary) -> String {
    let k = match e.kind {
        Some(PasteKind::Text) => "text",
        Some(PasteKind::Image) => "image",
        Some(PasteKind::File) => "file",
        Some(PasteKind::Unknown) => "paste",
        None => return "not opened yet".into(),
    };
    match e.size {
        Some(n) => format!("{k}, {}", human_size(n)),
        None => k.into(),
    }
}

/// Who sent it: "this device", the device's name, or "another device".
pub fn sender(e: &PasteSummary) -> String {
    if e.from_this_device {
        "this device".into()
    } else {
        e.sender_name
            .as_deref()
            .map(|n| ui::ellipsize(&pvault_native::ipc::text::clean(n), 40).into_owned())
            .unwrap_or_else(|| "another device".into())
    }
}

/// The first `n` lines of `t` (plain text), and whether more follow.
pub fn first_lines(t: &str, n: usize) -> (String, bool) {
    let mut lines = t.lines();
    let shown: Vec<&str> = lines.by_ref().take(n).collect();
    (shown.join("\n"), lines.next().is_some())
}

/// The heading of a row: the title, else what it is ("One-time paste from Phone" for a waiting
/// one-time paste, paste.md §2).
pub fn heading(e: &PasteSummary) -> String {
    if e.state == PasteEntryState::Unreadable {
        return "Unreadable paste".into();
    }
    if needs_take(e) {
        return format!("One-time paste from {}", sender(e));
    }
    if let Some(t) = e.title.as_deref().filter(|t| !t.trim().is_empty()) {
        return ui::ellipsize(&pvault_native::ipc::text::clean(t), 80).into_owned();
    }
    match (e.kind, e.secret) {
        (Some(PasteKind::Image), Some(true)) => "Secret image".into(),
        (_, Some(true)) => "Secret paste".into(),
        (Some(PasteKind::Image | PasteKind::File), _) => e
            .file_name
            .as_deref()
            .map(|n| ui::ellipsize(&pvault_native::ipc::text::clean(n), 80).into_owned())
            .unwrap_or_else(|| "File".into()),
        _ => "Text".into(),
    }
}

/// The view.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let mut blocks: Vec<Element<'a, Msg>> = Vec::new();
    let state = service_state(s, ctx);
    if let Some(b) = service_banner(state, ctx) {
        blocks.push(b);
    }
    if let Some(e) = &s.error {
        blocks.push(ui::banner(Tone::Danger, "", e.as_str(), None));
    }
    let ready = state == PasteServiceState::Ready;
    if ready {
        blocks.push(composer(s));
    }
    if state != PasteServiceState::RollbackDetected {
        blocks.push(list(s, ctx, ready));
    }
    // After the rollback alert the only action is the reset (crypto §23.5 check 6).
    if let Some(st) = s
        .settings
        .as_ref()
        .filter(|_| state != PasteServiceState::RollbackDetected)
    {
        blocks.push(settings(s, st, ctx));
    }
    let page = parts::pane(
        v3::page_header(
            "Paste",
            "Text and files between your devices, end-to-end encrypted. Held in memory only, \
             and dropped when the vault locks.",
            vec![parts::button(
                "Reload",
                ButtonKind::Ghost,
                None,
                (!s.busy.contains(&Op::Load)).then_some(Msg::Reload),
            )],
        ),
        blocks,
    );
    overlay(s, page)
}

fn service_banner<'a>(state: PasteServiceState, ctx: &Ctx<'a>) -> Option<Element<'a, Msg>> {
    let owner = ctx.status.connection_is_owner == Some(true);
    let reset = |label: &'static str| -> Option<Element<'a, Msg>> {
        Some(
            ui::button(
                label,
                ButtonKind::Secondary,
                ButtonSize::Small,
                None,
                owner.then_some(Msg::AskReset),
            )
            .into(),
        )
    };
    Some(match state {
        PasteServiceState::Ready => return None,
        PasteServiceState::Starting => ui::banner(Tone::Info, "", "Starting…", None),
        PasteServiceState::Off => ui::banner(
            Tone::Info,
            "",
            "Paste is off while the vault is locked.",
            None,
        ),
        PasteServiceState::Unavailable => ui::banner(
            Tone::Attention,
            "Can't reach the server.",
            "Pastes come back when it answers; Password Vault keeps trying.",
            None,
        ),
        PasteServiceState::NeedsReset => ui::banner(
            Tone::Attention,
            "Pastes need a reset.",
            if owner {
                "The paste key was made for an older account key. A reset deletes every paste on \
                 the server and makes a new one."
            } else {
                "The paste key was made for an older account key. Reset it from the window that \
                 unlocked the vault."
            },
            reset("Reset pastes…"),
        ),
        PasteServiceState::RollbackDetected => ui::banner(
            Tone::Danger,
            "The server sent an older paste key.",
            "Pastes are off on this device until the key checks out again. The vault itself is \
             fine. Reset only if you know why this happened.",
            reset("Reset pastes…"),
        ),
        PasteServiceState::Unknown => return None,
    })
}

fn composer(s: &State) -> Element<'_, Msg> {
    let c = &s.composer;
    let sending = s.busy.contains(&Op::Send);
    let choices = target_choices(&s.devices);
    let body: Element<'_, Msg> = match &c.file {
        Some(p) => {
            let name = std::path::Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.clone());
            row![
                pvault_ui::icons::icon(pvault_ui::Icon::Attach, 16.0, color::text_muted()),
                container(
                    ui::mono(
                        ui::ellipsize(&pvault_native::ipc::text::clean(&name), 80).into_owned()
                    )
                    .wrapping(Wrapping::None)
                )
                .width(Length::Fill)
                .clip(true),
                ui::button(
                    "Remove",
                    ButtonKind::Ghost,
                    ButtonSize::Small,
                    None,
                    (!sending).then_some(Msg::ClearFile)
                ),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center)
            .into()
        }
        None => pvault_ui::kreatura::focus_frame(
            text_editor(&c.text)
                .placeholder("Type or paste text, or drop a file on the window")
                .on_action(Msg::Edit)
                .size(size::BODY)
                .font(pvault_ui::fonts::ui())
                .padding(Padding::from([7.0, 10.0]))
                .height(120)
                .style(pvault_ui::style::text_editor(Field::Normal)),
        ),
    };
    // D90: only the choices the server's cap allows (no "Never" under a finite cap).
    let lifetimes = PasteLifetime::offered(s.lifetime_cap())
        .into_iter()
        .map(|l| (lifetime_label(l), c.lifetime == l, Some(Msg::Lifetime(l))));
    let target = pick_list(choices.clone(), choice_for(&choices, &c.target), |t| {
        Msg::Target(t.target)
    })
    .text_size(size::SMALL)
    .font(pvault_ui::fonts::ui())
    .style(pvault_ui::style::pick_list);
    let flags = row![
        ui::toggle("Secret", c.secret, Some(Msg::Secret(!c.secret))),
        ui::toggle("One-time", c.once, Some(Msg::Once(!c.once))),
        ui::toggle("Pin", c.pinned, Some(Msg::Pin(!c.pinned))),
    ]
    .spacing(space::L)
    .align_y(Alignment::Center);
    let mut col = column![
        body,
        row![
            ui::button(
                "Choose file…",
                ButtonKind::Secondary,
                ButtonSize::Small,
                None,
                (!sending && !s.choosing).then_some(Msg::ChooseFile)
            ),
            container(
                ui::input("Title (optional)", &c.title, Field::Normal)
                    .id(TITLE_INPUT)
                    .on_input(Msg::Title)
                    .size(size::SMALL)
            )
            .width(Length::Fill),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center),
        row![
            ui::caption("Send to").width(60),
            container(target).width(Length::Fill),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center),
        row![
            ui::caption("Keep for").width(60),
            pvault_ui::blocks::segmented_compact(lifetimes),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center),
        row![
            flags,
            Space::new().width(Length::Fill),
            ui::button(
                if sending { "Sending…" } else { "Send" },
                ButtonKind::Primary,
                ButtonSize::Regular,
                Some("Ctrl+Enter"),
                (!sending && c.ready()).then_some(Msg::Send)
            ),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(space::M);
    if c.secret {
        col = col.push(ui::hint(
            "Secret: masked everywhere, never previewed or in notifications, and copies clear \
             after 30 s.",
        ));
    }
    col = col.push(ui::hint(
        "Pastes that exactly match a password in your vault are marked Secret on their own. A \
         password the vault doesn't hold, or one inside a longer text, isn't detected: mark it \
         Secret yourself.",
    ));
    if s.auto_secret {
        col = col.push(ui::banner(
            Tone::Info,
            "",
            "Marked Secret: it matches a vault entry.",
            None,
        ));
    }
    parts::section("New paste", None, ui::card(col))
}

fn list<'a>(s: &'a State, ctx: &Ctx<'a>, ready: bool) -> Element<'a, Msg> {
    let rows = visible(s);
    let total = s.list.as_ref().map_or(0, |l| l.entries.len());
    let filter = pvault_ui::blocks::search_field(
        ui::input("Filter pastes", &s.filter, Field::Normal)
            .id(FILTER_INPUT)
            .on_input(Msg::Filter),
        Some("Ctrl+F"),
    );
    let mut c = column![filter].spacing(space::M);
    match &s.list {
        None if s.busy.contains(&Op::Load) => c = c.push(parts::skeleton_card()),
        None => {}
        Some(_) if total == 0 => {
            c = c.push(parts::rows_card(vec![parts::row_44(ui::muted(
                "No pastes. What you send from any of your devices shows here.",
            ))]))
        }
        Some(_) if rows.is_empty() => {
            c = c.push(parts::rows_card(vec![parts::row_44(ui::muted(
                "Nothing matches the filter.",
            ))]))
        }
        Some(_) => {
            let rows: Vec<Element<'a, Msg>> = rows
                .iter()
                .enumerate()
                .map(|(i, e)| paste_row(s, e, ctx, ready, s.selected == Some(i)))
                .collect();
            c = c.push(parts::rows_card(rows));
        }
    }
    let live = s.list.as_ref().is_some_and(|l| l.live);
    let aside = match (s.list.is_some(), live) {
        (false, _) => None,
        (true, true) => Some(format!("{total} · live")),
        (true, false) => Some(format!("{total} · checking every 2 min")),
    };
    parts::section("Pastes", aside, c)
}

fn small<'a>(label: &'a str, kind: ButtonKind, on: Option<Msg>) -> Element<'a, Msg> {
    ui::button(label, kind, ButtonSize::Small, None, on).into()
}

fn paste_row<'a>(
    s: &'a State,
    e: &'a PasteSummary,
    ctx: &Ctx<'a>,
    ready: bool,
    selected: bool,
) -> Element<'a, Msg> {
    let busy = s.busy.contains(&Op::Row(e.id.clone()));
    let idle = ready && !busy;
    let unreadable = e.state == PasteEntryState::Unreadable;
    let secret = e.secret == Some(true);
    // Line 1: heading and badges.
    let mut head = row![
        container(
            text(heading(e))
                .size(size::BODY)
                .font(ui_medium())
                .wrapping(Wrapping::None)
        )
        .clip(true)
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    if e.pinned {
        head = head.push(ui::tag(Tone::Info, "Pinned"));
    }
    if secret {
        head = head.push(ui::tag(Tone::Attention, "Secret"));
    }
    if e.one_time {
        head = head.push(ui::tag(
            Tone::Info,
            if e.taken { "Taken" } else { "One-time" },
        ));
    }
    if e.target_device_id.is_some() {
        let to = if e.to_this_device {
            "to this device".to_owned()
        } else {
            format!(
                "to {}",
                e.target_name
                    .as_deref()
                    .map(|n| ui::ellipsize(&pvault_native::ipc::text::clean(n), 30).into_owned())
                    .unwrap_or_else(|| "another device".into())
            )
        };
        head = head.push(ui::tag(Tone::Info, to));
    }
    // Line 2: sender · when · lifetime left · kind and size.
    let when = e.created_at.map(|t| ago(t, ctx.now_ms)).unwrap_or_default();
    let meta = ui::caption(format!(
        "{} · {} · {} · {}",
        sender(e),
        when,
        left(e.expires_at, ctx.now_ms),
        kind_line(e)
    ))
    .wrapping(Wrapping::None);
    let mut words = column![head, meta].spacing(2).width(Length::Fill);
    // Line 3: the content's preview, masked for Secret (paste.md §6).
    if !unreadable {
        if let Some(b) = body(s, e) {
            words = words.push(b);
        }
    } else {
        words = words.push(ui::caption(
            "This device can't read it (it was meant for another device, or it was damaged).",
        ));
    }
    // Actions.
    let mut actions = row![].spacing(space::XS).align_y(Alignment::Center);
    let shown = s.shown.as_ref().is_some_and(|x| x.id == e.id);
    if !unreadable {
        if needs_take(e) {
            actions = actions.push(small(
                "Take",
                ButtonKind::Secondary,
                idle.then(|| Msg::Take(e.id.clone())),
            ));
        }
        if copyable(e) {
            actions = actions.push(small(
                "Copy",
                ButtonKind::Secondary,
                idle.then(|| Msg::Copy(e.id.clone())),
            ));
        }
        if is_text(e) {
            let (label, msg) = match (shown, secret) {
                (true, _) => ("Hide", Msg::Hide),
                (false, true) => ("Reveal", Msg::Show(e.id.clone())),
                (false, false) if e.preview_truncated => ("Show all", Msg::Show(e.id.clone())),
                (false, false) => ("", Msg::Hide),
            };
            if !label.is_empty() {
                actions = actions.push(small(label, ButtonKind::Ghost, idle.then_some(msg)));
            }
        }
        if e.kind == Some(PasteKind::Image) && secret {
            let open = s.secret_preview.as_ref().is_some_and(|p| p.id == e.id);
            actions = actions.push(small(
                if open { "Hide" } else { "Reveal" },
                ButtonKind::Ghost,
                idle.then(|| {
                    if open {
                        Msg::Hide
                    } else {
                        Msg::RevealImage(e.id.clone())
                    }
                }),
            ));
        }
        if matches!(e.kind, Some(PasteKind::Image | PasteKind::File)) {
            actions = actions.push(small(
                "Save as…",
                ButtonKind::Ghost,
                (idle && !s.choosing).then(|| Msg::SaveAs(e.id.clone())),
            ));
        }
        if e.link && !secret {
            actions = actions.push(small(
                "Open link",
                ButtonKind::Ghost,
                idle.then(|| Msg::OpenLink(e.id.clone())),
            ));
        }
    }
    actions = actions.push(ui::icon_button(
        pvault_ui::Icon::More,
        ready.then(|| Msg::More(e.id.clone())),
        s.more.as_deref() == Some(e.id.as_str()),
    ));
    let mut c = column![
        row![words, actions]
            .spacing(space::M)
            .align_y(Alignment::Start)
    ]
    .spacing(space::S);
    if s.more.as_deref() == Some(e.id.as_str()) {
        c = c.push(more_row(e, idle, unreadable, s.lifetime_cap()));
    }
    let r = container(c)
        .padding(Padding::from([10.0, space::L]))
        .width(Length::Fill);
    r.style(pvault_ui::style::row(selected)).into()
}

/// The row's content: text lines (or the whole text on request, collapsed after 20 lines),
/// `••••••` for a Secret, the image preview, a file's name.
fn body<'a>(s: &'a State, e: &'a PasteSummary) -> Option<Element<'a, Msg>> {
    let secret = e.secret == Some(true);
    if let Some(x) = s.shown.as_ref().filter(|x| x.id == e.id) {
        let t = clean_lines(x.text.expose_str().unwrap_or(""));
        let (lines, more) = if x.expanded {
            (t.clone(), false)
        } else {
            first_lines(&t, COLLAPSE_LINES)
        };
        let mut c = column![
            container(ui::mono(lines).size(size::SMALL))
                .padding(Padding::from([8.0, 10.0]))
                .width(Length::Fill)
                .style(pvault_ui::style::sunken)
        ]
        .spacing(4);
        if more || x.expanded {
            let n = t.lines().count();
            c = c.push(ui::link(
                if x.expanded {
                    "Show less".to_owned()
                } else {
                    format!("Show all {n} lines")
                },
                Some(Msg::Expand),
            ));
        }
        if x.until_ms.is_some() {
            c = c.push(ui::caption(
                "Hidden again after 30 s or when you leave this view.",
            ));
        }
        return Some(c.into());
    }
    match e.kind {
        Some(PasteKind::Text) if secret => {
            Some(ui::mono("••••••").color(color::text_muted()).into())
        }
        Some(PasteKind::Text) => {
            let p = e.preview.as_deref()?;
            let (lines, more) = first_lines(&clean_lines(p), LIST_LINES);
            let tail = if more || e.preview_truncated {
                " …"
            } else {
                ""
            };
            Some(
                ui::mono(format!("{lines}{tail}"))
                    .size(size::SMALL)
                    .color(color::text_muted())
                    .into(),
            )
        }
        Some(PasteKind::Image) => {
            let img: Option<&IconImage> = if secret {
                s.secret_preview
                    .as_ref()
                    .filter(|p| p.id == e.id)
                    .map(|p| &p.image)
            } else {
                s.previews.get(&e.id)
            };
            match img {
                Some(i) => {
                    let px = i.pixels();
                    let (w, h) = item_icon::fit_size(px.width(), px.height(), PREVIEW_MAX);
                    Some(
                        container(item_icon::rgba_tile(i, w, h))
                            .padding(4)
                            .style(pvault_ui::style::sunken)
                            .into(),
                    )
                }
                None if secret => Some(ui::caption("Secret image: Reveal to see it.").into()),
                None => None,
            }
        }
        _ => None,
    }
}

fn more_row<'a>(
    e: &'a PasteSummary,
    idle: bool,
    unreadable: bool,
    cap: Option<u64>,
) -> Element<'a, Msg> {
    let id = &e.id;
    let mut r = row![].spacing(space::XS).align_y(Alignment::Center);
    if !unreadable {
        r = r.push(small(
            if e.pinned { "Unpin" } else { "Pin" },
            ButtonKind::Ghost,
            idle.then(|| Msg::SetPinned(id.clone(), !e.pinned)),
        ));
        if !e.taken {
            r = r.push(ui::caption("Keep for"));
            r = r.push(pvault_ui::blocks::segmented_compact(
                PasteLifetime::offered(cap).into_iter().map(|l| {
                    (
                        lifetime_label(l),
                        false,
                        idle.then(|| Msg::SetLifetime(id.clone(), l)),
                    )
                }),
            ));
        }
        if is_text(e) {
            r = r.push(small(
                "Save to vault",
                ButtonKind::Ghost,
                idle.then(|| Msg::SaveToVault(id.clone())),
            ));
        }
    }
    r = r.push(Space::new().width(Length::Fill));
    r = r.push(small(
        "Delete…",
        ButtonKind::DangerOutline,
        idle.then(|| Msg::AskDelete(id.clone())),
    ));
    r.into()
}

fn settings<'a>(s: &'a State, st: &'a PasteSettingsView, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let idle = !s.busy.contains(&Op::SetSettings);
    let choices = target_choices(&s.devices);
    let toggle = |on: bool, change: fn(bool) -> PasteSettingsChange| -> Element<'a, Msg> {
        ui::toggle("", on, idle.then(|| Msg::Settings(change(!on)))).into()
    };
    let target_pick = |cur: &PasteTarget, f: fn(PasteTarget) -> PasteSettingsChange| {
        Element::from(
            pick_list(choices.clone(), choice_for(&choices, cur), move |t| {
                Msg::Settings(f(t.target))
            })
            .text_size(size::SMALL)
            .font(pvault_ui::fonts::ui())
            .width(220)
            .style(pvault_ui::style::pick_list),
        )
    };
    let mut rows = vec![
        parts::setting_row(
            "Notifications for pastes",
            Some("From your other devices; never the content.".into()),
            toggle(st.notifications, |b| PasteSettingsChange {
                notifications: Some(b),
                ..Default::default()
            }),
        ),
        parts::setting_row(
            "Auto-copy received pastes",
            Some("Text and images that arrive while unlocked go on the clipboard.".into()),
            toggle(st.auto_copy, |b| PasteSettingsChange {
                auto_copy: Some(b),
                ..Default::default()
            }),
        ),
        parts::setting_row(
            "Default lifetime",
            None,
            pvault_ui::blocks::segmented_compact(
                PasteLifetime::offered(st.max_lifetime_s)
                    .into_iter()
                    .map(|l| {
                        (
                            lifetime_label(l),
                            st.default_lifetime == l,
                            idle.then(|| {
                                Msg::Settings(PasteSettingsChange {
                                    default_lifetime: Some(l),
                                    ..Default::default()
                                })
                            }),
                        )
                    }),
            ),
        ),
        parts::setting_row(
            "Default target",
            None,
            target_pick(&st.default_target, |t| PasteSettingsChange {
                default_target: Some(t),
                ..Default::default()
            }),
        ),
    ];
    // Clipboard sync (paste.md §7.1).
    let sync_on = st.clipboard_sync;
    rows.push(parts::setting_row(
        "Send my clipboard to my devices",
        Some(sync_meaning(st)),
        ui::toggle(
            "",
            sync_on,
            idle.then(|| {
                if sync_on {
                    Msg::Settings(super::sync(false))
                } else {
                    Msg::AskSyncOn
                }
            }),
        )
        .into(),
    ));
    if sync_on {
        let paused = st.sync_paused_until.filter(|t| *t as i64 > ctx.now_ms);
        let (detail, pause): (String, Element<'a, Msg>) = match paused {
            Some(t) => (
                format!(
                    "Paused for {} more.",
                    fmt_duration(((t as i64 - ctx.now_ms) / 1000).max(0) as u64)
                ),
                small(
                    "Resume",
                    ButtonKind::Secondary,
                    idle.then_some(Msg::Pause(0)),
                ),
            ),
            None => (
                "Sending while the vault is unlocked.".into(),
                small(
                    "Pause 1 h",
                    ButtonKind::Secondary,
                    idle.then_some(Msg::Pause(PAUSE_SECONDS)),
                ),
            ),
        };
        rows.push(parts::setting_row("Clipboard sync", Some(detail), pause));
        rows.push(parts::setting_row(
            "Include images",
            Some("PNG images up to 25 MiB; never other files.".into()),
            toggle(st.sync_images, |b| PasteSettingsChange {
                sync_images: Some(b),
                ..Default::default()
            }),
        ));
        let mut lts = vec![(
            "Default",
            st.sync_lifetime.is_none(),
            idle.then(|| Msg::Settings(super::sync_lifetime(None))),
        )];
        lts.extend(
            PasteLifetime::offered(st.max_lifetime_s)
                .into_iter()
                .map(|l| {
                    (
                        lifetime_label(l),
                        st.sync_lifetime == Some(l),
                        idle.then(|| Msg::Settings(super::sync_lifetime(Some(l)))),
                    )
                }),
        );
        rows.push(parts::setting_row(
            "Synced pastes last",
            Some("Secret ones always last 2 minutes.".into()),
            pvault_ui::blocks::segmented_compact(lts),
        ));
        rows.push(parts::setting_row(
            "Synced pastes go to",
            None,
            target_pick(&st.sync_target, |t| PasteSettingsChange {
                sync_target: Some(t),
                ..Default::default()
            }),
        ));
    }
    parts::section(
        "Paste settings on this device",
        None,
        parts::rows_card(rows),
    )
}

/// What clipboard sync means (paste.md §7.1), with the lifetime it would use.
pub fn sync_meaning(st: &PasteSettingsView) -> String {
    let l = st.sync_lifetime.unwrap_or(st.default_lifetime);
    let keep = match l {
        PasteLifetime::Never => "kept until you delete it".to_owned(),
        l => format!("kept for {}", lifetime_label(l)),
    };
    format!(
        "Everything you copy on this computer while the vault is unlocked is sent, encrypted, to \
         your devices and {keep}."
    )
}

fn overlay<'a>(s: &'a State, page: Element<'a, Msg>) -> Element<'a, Msg> {
    if let Some(ask) = &s.path_ask {
        let (heading, value, action) = match ask {
            PathAsk::Send(v) => ("Which file?", v, "Use this file"),
            PathAsk::Save(_, v) => ("Save where?", v, "Save"),
        };
        return parts::confirm(
            page,
            "paste",
            heading,
            vec![
                parts::note("No file dialog answered; type the path instead.").into(),
                ui::mono_input("", value, Field::Normal)
                    .id(PATH_INPUT)
                    .on_input(Msg::Path)
                    .on_submit(Msg::PathDone)
                    .into(),
            ],
            ("Cancel", Msg::Escape),
            (action, ButtonKind::Primary, Some(Msg::PathDone)),
        );
    }
    match &s.confirm {
        Some(Confirm::Delete(id)) => {
            let what = s
                .list
                .as_ref()
                .and_then(|l| l.entries.iter().find(|e| e.id == *id))
                .map(heading)
                .unwrap_or_else(|| "this paste".into());
            parts::confirm(
                page,
                "paste",
                "Delete this paste?",
                vec![parts::spans(vec![
                    parts::bold(what),
                    parts::plain(" is deleted on every device."),
                ])],
                ("Keep", Msg::Escape),
                ("Delete", ButtonKind::Danger, Some(Msg::Confirm)),
            )
        }
        Some(Confirm::Reset) => parts::confirm(
            page,
            "paste",
            "Reset pastes?",
            vec![
                parts::note(
                    "Every paste on the server is deleted, for all your devices, and a new paste \
                     key is made. Your vault isn't touched.",
                )
                .into(),
            ],
            ("Cancel", Msg::Escape),
            (
                "Reset pastes",
                ButtonKind::Danger,
                (!s.busy.contains(&Op::Reset)).then_some(Msg::Confirm),
            ),
        ),
        Some(Confirm::SyncOn) => parts::confirm(
            page,
            "paste",
            "Send your clipboard to your devices?",
            vec![
                parts::note(s.settings.as_ref().map(sync_meaning).unwrap_or_default()).into(),
                parts::note(
                    "Copies the vault makes, and copies other password managers mark as secret, \
                     go as Secret pastes that last 2 minutes. Pause it any time from the tray.",
                )
                .into(),
            ],
            ("Cancel", Msg::Escape),
            ("Turn on", ButtonKind::Primary, Some(Msg::Confirm)),
        ),
        None => page,
    }
}

/// Plain text for display (paste.md §10, TM-R6): each line cleaned of control, bidi and format
/// characters (shown as `?`), line breaks kept, tabs as spaces.
pub fn clean_lines(t: &str) -> String {
    t.replace('\t', "    ")
        .lines()
        .map(pvault_native::ipc::text::clean)
        .collect::<Vec<_>>()
        .join("\n")
}
