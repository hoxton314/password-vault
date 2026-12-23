//! Import from another password manager's or browser's CSV export (rotation-agent §1): pick the
//! program for its export instructions, then the file → the daemon tells the format from the file's
//! header and plans it (nothing is uploaded) → preview with duplicates, conflicts and the per-row choices → apply →
//! the reminder to delete the CSV, with "Delete the file now" (not a secure erase, §1.6).
//!
//! The file never leaves this machine as plaintext: the daemon reads it, the core plans it, and
//! only encrypted items reach the server. This screen never sees a password from it.

use std::collections::{BTreeMap, BTreeSet};

use iced::widget::text::Wrapping;
use iced::widget::{checkbox, column, container, pick_list, row};
use iced::{Alignment, Element, Length, Padding, Pixels, Task};
use pvault_native::ipc::{
    ImportChoice, ImportEntryView, ImportFormat, ImportPlanView, ImportResolution, Reply, Request,
    VaultSummary,
};
use pvault_ui::text;

use super::{PATH_INPUT, expand_path};
use crate::ipc::{Effect, Outcome};
use crate::portal::{self, Chosen};
use crate::widgets::Toast;
use pvault_ui::ButtonKind as UiKind;
use pvault_ui::blocks::{icon_tile, pane_header, section};
use pvault_ui::widget as ui;
use pvault_ui::widget::ButtonSize;
use pvault_ui::{Glyph, Icon, icons};
use pvault_ui::{Tone, color, size, space};

/// A program in the picker. It selects the instructions; the file's own header decides the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatChoice(pub ImportFormat);

impl std::fmt::Display for FormatChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.name().unwrap_or("?"))
    }
}

const FORMATS: [FormatChoice; 7] = [
    FormatChoice(ImportFormat::EdgeCsv),
    FormatChoice(ImportFormat::AppleCsv),
    FormatChoice(ImportFormat::BitwardenCsv),
    FormatChoice(ImportFormat::OnePasswordCsv),
    FormatChoice(ImportFormat::KeePassXcCsv),
    FormatChoice(ImportFormat::KeePass2Csv),
    FormatChoice(ImportFormat::FirefoxCsv),
];

/// How to export from each program.
fn how_to_export(f: ImportFormat) -> &'static str {
    match f {
        ImportFormat::AppleCsv => {
            "In Apple Passwords: File → Export Passwords. Bring the file to this computer on a USB \
             stick or over your own private network, never through a synced folder or a chat."
        }
        ImportFormat::BitwardenCsv => {
            "In Bitwarden: export the vault with the file format .csv (not the .json ones). Only \
             logins are imported; the preview lists the notes it leaves out."
        }
        ImportFormat::OnePasswordCsv => {
            "In 1Password 8: File → Export (on Windows and Linux in the ⋮ menu), pick the account, \
             then the format CSV."
        }
        ImportFormat::KeePassXcCsv => {
            "In KeePassXC: Database → Export → CSV File. The file also holds the recycle bin's \
             entries. They are left out if that group is called Recycle Bin; if it has another \
             name, untick them in the preview."
        }
        ImportFormat::KeePass2Csv => {
            "In KeePass 2: File → Export → KeePass CSV (1.x). The file also holds the recycle bin's \
             entries, with nothing to mark them as deleted: untick them in the preview."
        }
        ImportFormat::FirefoxCsv => {
            "In Firefox: open the Passwords page (about:logins), then Export Passwords in its menu."
        }
        _ => "In Edge: Settings → Passwords → Export passwords.",
    }
}

/// A vault in the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultChoice {
    /// Id.
    pub id: String,
    /// Name.
    pub name: String,
}

impl std::fmt::Display for VaultChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)
    }
}

/// A conflict resolution in the picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResChoice(pub ImportResolution);

impl std::fmt::Display for ResChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            ImportResolution::KeepVault => "Keep vault password (file's to history)",
            ImportResolution::Replace => "Use file's password (vault's to history)",
            ImportResolution::KeepBoth => "Keep both as separate items",
            ImportResolution::Unknown => "?",
        })
    }
}

const RESOLUTIONS: [ResChoice; 3] = [
    ResChoice(ImportResolution::KeepVault),
    ResChoice(ImportResolution::Replace),
    ResChoice(ImportResolution::KeepBoth),
];

/// Where the import stands.
#[derive(Debug, Clone)]
pub enum Step {
    /// Pick the source (format) and the vault.
    Source,
    /// Pick the file.
    Choose,
    /// The preview.
    Plan(ImportPlanView),
    /// Done.
    Done {
        /// Items created.
        created: u32,
        /// Items updated.
        updated: u32,
        /// Entries skipped.
        skipped: u32,
    },
}

/// One entry's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Choice {
    /// Resolution (conflicts).
    pub resolution: ImportResolution,
    /// Add the row's URLs (with keep-vault).
    pub add_urls: bool,
}

/// State.
pub struct State {
    /// The program whose instructions are shown.
    pub format: ImportFormat,
    /// The format the daemon found in the file.
    pub detected: Option<ImportFormat>,
    /// Path as typed.
    pub path: String,
    /// The expanded path the plan was made from (for "Delete the file now").
    pub planned_path: Option<String>,
    /// Target vault.
    pub vault: Option<String>,
    /// Step.
    pub step: Step,
    /// Entries the user leaves out.
    pub skip: BTreeSet<u32>,
    /// Per conflict entry.
    pub choices: BTreeMap<u32, Choice>,
    /// Waiting for the daemon.
    pub busy: bool,
    /// The system's file dialog is open.
    pub choosing: bool,
    /// Last error.
    pub error: Option<String>,
    /// The CSV was deleted (or why not).
    pub file_deleted: Option<Result<(), String>>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Program.
    Format(FormatChoice),
    /// Path text.
    Path(String),
    /// "Choose file…": the system's file dialog.
    ChooseFile,
    /// The dialog's answer.
    FileChosen(Result<Chosen, String>),
    /// Vault.
    Vault(VaultChoice),
    /// Make the plan.
    Plan,
    /// Plan answer.
    Planned(Outcome),
    /// Leave an entry out (or not).
    Skip(u32, bool),
    /// A conflict's resolution.
    Resolution(u32, ResChoice),
    /// A conflict's "add this row's URLs".
    AddUrls(u32, bool),
    /// Every conflict at once.
    BulkResolution(ResChoice),
    /// Every keep-vault conflict's URLs at once.
    BulkAddUrls(bool),
    /// Apply.
    Apply,
    /// The choices were sent.
    Resolved(Outcome),
    /// Apply answer.
    Applied(Outcome),
    /// Delete the CSV.
    DeleteFile,
    /// Deleted (or why not).
    FileDeleted(Result<(), String>),
    /// Source chosen: on to the file.
    Next,
    /// One step back (preview → file → source).
    Back,
    /// Close (the parent handles this).
    Close,
}

impl State {
    /// A fresh import into `vault`.
    pub fn new(vault: Option<String>) -> Self {
        Self {
            format: ImportFormat::EdgeCsv,
            detected: None,
            path: String::new(),
            planned_path: None,
            vault,
            step: Step::Source,
            skip: BTreeSet::new(),
            choices: BTreeMap::new(),
            busy: false,
            choosing: false,
            error: None,
            file_deleted: None,
        }
    }

    fn plan(&self) -> Option<&ImportPlanView> {
        match &self.step {
            Step::Plan(p) => Some(p),
            _ => None,
        }
    }

    fn choice(&self, e: &ImportEntryView) -> Choice {
        self.choices.get(&e.index).copied().unwrap_or(Choice {
            resolution: e.resolution.unwrap_or_default(),
            add_urls: e.add_urls,
        })
    }

    /// What applying would do now: `(new items, merged into vault items, conflicts, left out)`.
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let Some(p) = self.plan() else {
            return (0, 0, 0, 0);
        };
        let (mut new, mut dup, mut conf, mut out) = (0, 0, 0, p.not_imported.len());
        for e in &p.entries {
            if self.skip.contains(&e.index) {
                out += 1;
                continue;
            }
            match e.action.as_str() {
                "conflict" => {
                    conf += 1;
                    new += usize::from(self.choice(e).resolution == ImportResolution::KeepBoth);
                }
                "duplicate" => dup += 1,
                _ => new += 1,
            }
        }
        (new, dup, conf, out)
    }
}

fn apply_call(s: &mut State, plan_id: u64) -> Effect<Msg> {
    s.busy = true;
    Effect::call(
        Request::ImportApply {
            plan_id,
            skip: s.skip.iter().copied().collect(),
        },
        Msg::Applied,
    )
}

/// Update.
pub fn update(s: &mut State, msg: Msg) -> Effect<Msg> {
    match msg {
        Msg::Format(f) => s.format = f.0,
        Msg::Path(p) => s.path = p,
        Msg::ChooseFile if !s.busy && !s.choosing => {
            s.choosing = true;
            return Effect::Task(Task::perform(
                portal::open_file("Choose the CSV file".into()),
                Msg::FileChosen,
            ));
        }
        Msg::ChooseFile => {}
        Msg::FileChosen(r) => {
            s.choosing = false;
            match r {
                Ok(Chosen::Path(p)) => {
                    s.path = p;
                    s.error = None;
                }
                Ok(Chosen::Cancelled) => {}
                // No file dialog on this desktop: the path field is right there.
                Err(_) => {
                    s.error = Some("Type the full path: this desktop has no file dialog.".into());
                    return Effect::Focus(PATH_INPUT);
                }
            }
        }
        Msg::Vault(v) => s.vault = Some(v.id),
        Msg::Plan if !s.busy => {
            let Some(path) = expand_path(&s.path) else {
                s.error = Some("Type the full path of the CSV, starting with / or ~/.".into());
                return Effect::None;
            };
            let Some(vault) = s.vault.clone() else {
                s.error = Some("Pick the vault to import into.".into());
                return Effect::None;
            };
            s.busy = true;
            s.error = None;
            s.detected = None;
            s.planned_path = Some(path.clone());
            return Effect::call(
                Request::ImportPlan {
                    format: ImportFormat::Auto,
                    path,
                    vault,
                },
                Msg::Planned,
            );
        }
        Msg::Plan => {}
        Msg::Planned(o) => {
            s.busy = false;
            match o.as_deref() {
                Ok(Reply::ImportPlan(p)) => {
                    s.skip.clear();
                    s.choices.clear();
                    s.detected = Some(p.format).filter(|f| f.name().is_some());
                    s.step = Step::Plan(p.clone());
                }
                Ok(_) => {}
                Err(e) => s.error = Some(e.text()),
            }
        }
        Msg::Skip(i, on) => {
            if on {
                s.skip.insert(i);
            } else {
                s.skip.remove(&i);
            }
        }
        Msg::Resolution(i, r) => {
            if let Some(e) = s
                .plan()
                .and_then(|p| p.entries.iter().find(|e| e.index == i))
            {
                let mut c = s.choice(e);
                c.resolution = r.0;
                s.choices.insert(i, c);
            }
        }
        Msg::AddUrls(i, on) => {
            if let Some(e) = s
                .plan()
                .and_then(|p| p.entries.iter().find(|e| e.index == i))
            {
                let mut c = s.choice(e);
                c.add_urls = on;
                s.choices.insert(i, c);
            }
        }
        Msg::BulkResolution(_) | Msg::BulkAddUrls(_) if s.plan().is_some() => {
            let conflicts: Vec<ImportEntryView> = s
                .plan()
                .map(|p| {
                    p.entries
                        .iter()
                        .filter(|e| e.action == "conflict")
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            for e in conflicts {
                let mut c = s.choice(&e);
                match &msg {
                    Msg::BulkResolution(r) => c.resolution = r.0,
                    Msg::BulkAddUrls(on) => c.add_urls = *on,
                    _ => {}
                }
                s.choices.insert(e.index, c);
            }
        }
        Msg::BulkResolution(_) | Msg::BulkAddUrls(_) => {}
        Msg::Apply if !s.busy => {
            let Some(p) = s.plan() else {
                return Effect::None;
            };
            let plan_id = p.plan_id;
            let choices: Vec<ImportChoice> = p
                .entries
                .iter()
                .filter(|e| e.action == "conflict" && !s.skip.contains(&e.index))
                .map(|e| {
                    let c = s.choice(e);
                    ImportChoice {
                        index: e.index,
                        resolution: c.resolution,
                        add_urls: c.add_urls && c.resolution == ImportResolution::KeepVault,
                    }
                })
                .collect();
            s.error = None;
            if choices.is_empty() {
                return apply_call(s, plan_id);
            }
            s.busy = true;
            return Effect::call(Request::ImportResolve { plan_id, choices }, Msg::Resolved);
        }
        Msg::Apply => {}
        Msg::Resolved(o) => {
            s.busy = false;
            match o {
                Ok(_) => {
                    if let Some(id) = s.plan().map(|p| p.plan_id) {
                        return apply_call(s, id);
                    }
                }
                Err(e) => s.error = Some(e.text()),
            }
        }
        Msg::Applied(o) => {
            s.busy = false;
            match o.as_deref() {
                Ok(Reply::ImportApplied {
                    created,
                    updated,
                    skipped,
                }) => {
                    s.step = Step::Done {
                        created: *created,
                        updated: *updated,
                        skipped: *skipped,
                    };
                    return Effect::Notify(Toast::safe("Import done."));
                }
                Ok(_) => {}
                Err(e) => s.error = Some(e.text()),
            }
        }
        Msg::DeleteFile => {
            if let Some(p) = s.planned_path.clone() {
                return Effect::Task(Task::perform(
                    async move { std::fs::remove_file(&p).map_err(|e| e.to_string()) },
                    Msg::FileDeleted,
                ));
            }
        }
        Msg::FileDeleted(r) => s.file_deleted = Some(r),
        Msg::Next => {
            if s.vault.is_none() {
                s.error = Some("Pick the vault to import into.".into());
                return Effect::None;
            }
            s.error = None;
            s.step = Step::Choose;
            return Effect::Focus(PATH_INPUT);
        }
        Msg::Back if !s.busy => {
            s.step = match s.step {
                Step::Plan(_) => Step::Choose,
                _ => Step::Source,
            };
            s.error = None;
        }
        Msg::Back => {}
        Msg::Close => {}
    }
    Effect::None
}

// --- view ---------------------------------------------------------------------------------------

/// Where an error from `update` is shown.
fn field_error(e: &str) -> bool {
    e.starts_with("Type the full path") || e.starts_with("Pick the vault")
}

/// The program the file is from: the detected one once there's a plan, before that the picked one.
fn source_name(s: &State) -> &'static str {
    let f = match s.step {
        Step::Source | Step::Choose => Some(s.format),
        Step::Plan(_) | Step::Done { .. } => s.detected,
    };
    f.and_then(ImportFormat::name).unwrap_or("a file")
}

/// The resolutions' short names on the segmented control.
fn res_label(r: ImportResolution) -> &'static str {
    match r {
        ImportResolution::Replace => "Use the file's",
        ImportResolution::KeepBoth => "Keep both",
        _ => "Keep the vault's",
    }
}

/// A count card of the preview: the number large in mono over its tag.
fn stat<'a>(n: usize, tag: Element<'a, Msg>) -> Element<'a, Msg> {
    ui::card(
        column![
            text(n.to_string())
                .size(size::SECRET)
                .font(pvault_ui::fonts::mono_medium())
                .color(color::text()),
            tag,
        ]
        .spacing(space::S),
    )
}

fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

fn entry_view<'a>(s: &'a State, e: &'a ImportEntryView) -> Element<'a, Msg> {
    let skipped = s.skip.contains(&e.index);
    let tag: Element<'a, Msg> = match e.action.as_str() {
        "conflict" => ui::tag(Tone::Attention, "Conflict"),
        "duplicate" => ui::tag(Tone::Info, "In the vault"),
        "create" => ui::tag(Tone::Safe, "New"),
        other => ui::tag(Tone::Info, other.to_owned()),
    };
    let mut sub = e.username.clone().unwrap_or_else(|| "(no username)".into());
    match e.url.as_deref().filter(|u| !u.trim().is_empty()) {
        Some(u) => {
            sub.push_str(" · ");
            sub.push_str(host_of(u));
        }
        None => sub.push_str(" · no URL"),
    }
    let mut marks = Vec::new();
    if !e.password_present {
        marks.push("no password");
    }
    if e.has_otp {
        marks.push("one-time code");
    }
    if e.has_notes {
        marks.push("note");
    }
    if e.has_fields {
        marks.push("custom fields");
    }
    if e.archived {
        marks.push("archived");
    }
    let fg = if skipped {
        color::text_disabled()
    } else {
        color::text()
    };
    let mut line = row![
        checkbox(!skipped)
            .on_toggle_maybe((!s.busy).then_some(move |on: bool| Msg::Skip(e.index, !on))),
        ui::avatar(&e.title, 24.0),
        container(column![
            text(e.title.as_str())
                .size(size::BODY)
                .line_height(Pixels(18.0))
                .font(pvault_ui::fonts::ui_medium())
                .wrapping(Wrapping::None)
                .color(fg),
            ui::mono_caption(sub).wrapping(Wrapping::None),
        ])
        .width(Length::Fill)
        .clip(true),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    if !marks.is_empty() {
        line = line.push(ui::hint(marks.join(" · ")).wrapping(Wrapping::None));
    }
    line = line.push(tag);
    if !skipped && e.action != "duplicate" {
        line = line.push(icons::icon(Icon::Rotate, 16.0, color::attention()));
    }
    let mut c = column![
        container(line)
            .height(pvault_ui::layout::ROW_TALL)
            .align_y(iced::alignment::Vertical::Center)
    ]
    .spacing(6);
    let mut extra = column![].spacing(6).padding(Padding {
        top: 0.0,
        right: 0.0,
        bottom: 10.0,
        left: 58.0,
    });
    let mut has_extra = false;
    if let Some(t) = &e.vault_item_title {
        extra = extra.push(ui::hint(format!("Matches vault item \u{201c}{t}\u{201d}")));
        has_extra = true;
    }
    if e.action == "conflict" && !skipped {
        let ch = s.choice(e);
        let mut r = row![ui::segmented(RESOLUTIONS.iter().map(|r| {
            (
                res_label(r.0),
                r.0 == ch.resolution,
                (!s.busy).then_some(Msg::Resolution(e.index, *r)),
            )
        }))]
        .spacing(space::M)
        .align_y(Alignment::Center);
        if ch.resolution == ImportResolution::KeepVault {
            r = r.push(ui::toggle(
                "Also add this row's websites",
                ch.add_urls,
                (!s.busy).then_some(Msg::AddUrls(e.index, !ch.add_urls)),
            ));
        }
        extra = extra.push(r);
        extra = extra.push(ui::hint(match ch.resolution {
            ImportResolution::Replace => {
                "The file's password replaces the vault's; the vault's goes to the history."
            }
            ImportResolution::KeepBoth => "Imported as a separate item next to the vault's.",
            _ => "The vault's password stays; the file's goes to the history.",
        }));
        has_extra = true;
    }
    if e.export_conflict_group.is_some() {
        extra = extra.push(ui::hint(
            "Conflict in the export: another row has the same site and username with a \
             different password. Both are imported.",
        ));
        has_extra = true;
    }
    if e.reuse_group.is_some() {
        extra = extra.push(ui::hint(
            "Same password as a login on another site (reuse group).",
        ));
        has_extra = true;
    }
    for w in &e.warnings {
        extra = extra.push(
            row![
                icons::glyph(Glyph::Attention, 12.0, color::attention()),
                ui::caption(w.as_str()).color(color::attention()),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        );
        has_extra = true;
    }
    if has_extra {
        c = c.push(extra);
    }
    container(c)
        .padding(Padding::from([0.0, 10.0]))
        .width(Length::Fill)
        .into()
}

/// The step indicator's position and name.
fn step_of(s: &State) -> (usize, &'static str) {
    match &s.step {
        Step::Source => (1, "Source"),
        Step::Choose => (2, "File"),
        Step::Plan(_) if s.busy => (4, "Import"),
        Step::Plan(_) => (3, "Preview"),
        Step::Done { .. } => (5, "Done"),
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// View.
pub fn view<'a>(s: &'a State, vaults: &'a [VaultSummary]) -> Element<'a, Msg> {
    let vault_name = s
        .vault
        .as_deref()
        .and_then(|id| vaults.iter().find(|v| v.id == id))
        .map(|v| v.name.as_str());
    let meta = match vault_name {
        Some(v) => format!("From {} (CSV) · into {v}", source_name(s)),
        None => format!("From {} (CSV)", source_name(s)),
    };
    let cancel = |label: &'static str| -> Element<'a, Msg> {
        ui::button(
            label,
            UiKind::Ghost,
            ButtonSize::Regular,
            Some("Esc"),
            Some(Msg::Close),
        )
        .into()
    };
    let back = || -> Element<'a, Msg> {
        ui::button(
            "Back",
            UiKind::Secondary,
            ButtonSize::Regular,
            None,
            (!s.busy).then_some(Msg::Back),
        )
        .into()
    };
    let field_err = s.error.as_deref().filter(|e| field_error(e));
    let banner_err = s.error.as_deref().filter(|e| !field_error(e));
    let (actions, body): (Vec<Element<'a, Msg>>, Element<'a, Msg>) = match &s.step {
        Step::Source => {
            let choices: Vec<VaultChoice> = vaults
                .iter()
                .map(|v| VaultChoice {
                    id: v.id.clone(),
                    name: v.name.clone(),
                })
                .collect();
            let cur = choices
                .iter()
                .find(|v| s.vault.as_deref() == Some(v.id.as_str()))
                .cloned();
            let body = column![
                section(
                    "Source",
                    None,
                    ui::card(
                        column![
                            ui::field(
                                "Program",
                                pick_list(FORMATS, Some(FormatChoice(s.format)), Msg::Format)
                                    .text_size(size::BODY)
                                    .font(pvault_ui::fonts::ui())
                                    .padding(Padding::from([7.0, 10.0]))
                                    .width(Length::Fill)
                                    .style(pvault_ui::style::pick_list),
                                None,
                            ),
                            ui::small(how_to_export(s.format)).color(color::text_muted()),
                        ]
                        .spacing(space::M)
                    )
                ),
                section(
                    "Into vault",
                    None,
                    ui::card(ui::field(
                        "Vault",
                        pick_list(choices, cur, Msg::Vault)
                            .placeholder("Pick a vault…")
                            .text_size(size::BODY)
                            .font(pvault_ui::fonts::ui())
                            .padding(Padding::from([7.0, 10.0]))
                            .width(Length::Fill)
                            .style(pvault_ui::style::pick_list),
                        field_err,
                    ))
                ),
                ui::banner(
                    Tone::Info,
                    "",
                    "The file is plaintext. The daemon reads it on this machine; nothing is \
                     uploaded until you confirm, and every imported login is marked Needs \
                     rotation.",
                    None
                ),
            ]
            .spacing(20);
            (
                vec![
                    ui::button(
                        "Continue",
                        UiKind::Primary,
                        ButtonSize::Regular,
                        None,
                        Some(Msg::Next),
                    )
                    .into(),
                    cancel("Cancel"),
                ],
                body.into(),
            )
        }
        Step::Choose => {
            let busy: Element<'a, Msg> = if s.busy {
                ui::button_busy("Reading…", UiKind::Primary, ButtonSize::Regular, 0.0).into()
            } else {
                ui::button(
                    "Preview",
                    UiKind::Primary,
                    ButtonSize::Regular,
                    Some("Enter"),
                    Some(Msg::Plan),
                )
                .into()
            };
            let mut body = column![section(
                "File",
                None,
                ui::card(
                    column![
                        ui::field(
                            "The CSV file (full path)",
                            ui::mono_input(
                                "~/Downloads/passwords.csv",
                                &s.path,
                                if field_err.is_some() {
                                    pvault_ui::Field::Error
                                } else {
                                    pvault_ui::Field::Normal
                                }
                            )
                            .id(PATH_INPUT)
                            .on_input(Msg::Path)
                            .on_submit(Msg::Plan),
                            field_err,
                        ),
                        ui::button(
                            "Choose file…",
                            UiKind::Secondary,
                            ButtonSize::Compact,
                            None,
                            (!s.busy && !s.choosing).then_some(Msg::ChooseFile),
                        ),
                        ui::hint(
                            "Start with / or ~/. Reading it uploads nothing: you see the plan \
                             first."
                        ),
                    ]
                    .spacing(space::S)
                )
            )]
            .spacing(20);
            if let Some(e) = banner_err {
                body = body.push(ui::banner(Tone::Danger, "Couldn't read it.", e, None));
            }
            (vec![busy, back(), cancel("Cancel")], body.into())
        }
        Step::Plan(p) => {
            let (new, dup, conf, out) = s.counts();
            let included = |e: &&ImportEntryView| !s.skip.contains(&e.index);
            let problems = p.not_imported.len()
                + p.entries
                    .iter()
                    .filter(included)
                    .filter(|e| !e.warnings.is_empty())
                    .count();
            let no_url = p
                .entries
                .iter()
                .filter(included)
                .filter(|e| e.url.as_deref().is_none_or(|u| u.trim().is_empty()))
                .count();
            let rotate = p
                .entries
                .iter()
                .filter(included)
                .filter(|e| e.action != "duplicate")
                .count();
            let primary: Element<'a, Msg> = if s.busy {
                ui::button_busy("Importing…", UiKind::Primary, ButtonSize::Regular, 0.0).into()
            } else {
                ui::button(
                    format!("Import {}", new + conf),
                    UiKind::Primary,
                    ButtonSize::Regular,
                    None,
                    Some(Msg::Apply),
                )
                .into()
            };
            let mut body = column![
                row![
                    stat(new, ui::tag(Tone::Safe, "New")),
                    stat(dup, ui::tag(Tone::Info, "Duplicates")),
                    stat(conf, ui::tag(Tone::Attention, "Conflicts")),
                    stat(problems, ui::tag(Tone::Danger, "Problems")),
                    stat(no_url, ui::tag(Tone::Attention, "Without URL")),
                ]
                .spacing(space::S),
                ui::hint(format!(
                    "{}{} rows in the file · {out} left out. Rows show host, username and whether \
                     a password is present, never the password. Untick a row to leave it out.",
                    s.detected
                        .and_then(ImportFormat::name)
                        .map(|f| format!("Read as a {f} export · "))
                        .unwrap_or_default(),
                    p.rows
                )),
            ]
            .spacing(20);
            if s.busy {
                body = body.push(ui::banner(
                    Tone::Info,
                    "Importing.",
                    "Encrypting the items on this machine and saving them to the vault…",
                    None,
                ));
            }
            body = body.push(ui::banner(
                Tone::Attention,
                "Needs rotation.",
                format!(
                    "All {rotate} imported logins will be marked Needs rotation: the export was \
                     plaintext, so treat those passwords as leaked until changed."
                ),
                None,
            ));
            if conf > 0 {
                body = body.push(section(
                    "Conflicts",
                    Some(format!("{conf}")),
                    ui::card(
                        column![
                            ui::small(
                                "The vault has a login for the same site and username with a \
                                 different password. The default keeps the vault's password and \
                                 puts the file's in the history. The file's websites are only \
                                 added if you say so: they came with a different password."
                            )
                            .color(color::text_muted()),
                            row![
                                ui::caption("Set every conflict:"),
                                ui::segmented(RESOLUTIONS.iter().map(|r| {
                                    (
                                        res_label(r.0),
                                        false,
                                        (!s.busy).then_some(Msg::BulkResolution(*r)),
                                    )
                                })),
                            ]
                            .spacing(space::M)
                            .align_y(Alignment::Center),
                            row![
                                ui::caption("Websites from the file:"),
                                ui::link(
                                    "Add for all",
                                    (!s.busy).then_some(Msg::BulkAddUrls(true))
                                ),
                                ui::link("For none", (!s.busy).then_some(Msg::BulkAddUrls(false))),
                            ]
                            .spacing(space::S)
                            .align_y(Alignment::Center),
                        ]
                        .spacing(space::M),
                    ),
                ));
            }
            let mut list = column![];
            for (i, e) in p.entries.iter().enumerate() {
                if i > 0 {
                    list = list.push(ui::divider());
                }
                list = list.push(entry_view(s, e));
            }
            let n = p.entries.len();
            body = body.push(section(
                "Rows",
                Some(if n == 1 {
                    "1 row".into()
                } else {
                    format!("{n} rows")
                }),
                container(list)
                    .width(Length::Fill)
                    .style(pvault_ui::style::card),
            ));
            if !p.not_imported.is_empty() {
                let mut ni = column![].spacing(space::S);
                for r in &p.not_imported {
                    let mut t = format!("Row {}: {}", r.row, r.reason);
                    if r.had_otp {
                        t.push_str(" (its one-time code isn't imported either)");
                    }
                    if r.had_notes {
                        t.push_str(" (its note isn't imported either)");
                    }
                    if r.had_fields {
                        t.push_str(" (its custom fields aren't imported either)");
                    }
                    ni = ni.push(
                        row![
                            icons::glyph(Glyph::Danger, 12.0, color::danger()),
                            ui::small(t).width(Length::Fill),
                        ]
                        .spacing(space::S),
                    );
                }
                body = body.push(section(
                    "Not imported",
                    Some(p.not_imported.len().to_string()),
                    ui::card(ni),
                ));
            }
            if !p.extra_columns.is_empty() {
                body = body.push(ui::hint(format!(
                    "Ignored columns: {}",
                    p.extra_columns.join(", ")
                )));
            }
            if let Some(e) = banner_err {
                body = body.push(ui::banner(Tone::Danger, "Not imported.", e, None));
            }
            (vec![primary, back(), cancel("Cancel")], body.into())
        }
        Step::Done {
            created,
            updated,
            skipped,
        } => {
            let name = s.planned_path.as_deref().map_or("the CSV", file_name);
            let mut body = column![ui::banner(
                Tone::Safe,
                "Imported.",
                format!("{created} items added, {updated} updated, {skipped} skipped."),
                None
            ),]
            .spacing(20);
            let delete: Option<Element<'a, Msg>> = match &s.file_deleted {
                None => Some(
                    ui::button(
                        "Delete the file now",
                        UiKind::DangerOutline,
                        ButtonSize::Small,
                        None,
                        s.planned_path.is_some().then_some(Msg::DeleteFile),
                    )
                    .into(),
                ),
                Some(_) => None,
            };
            let firm: Element<'a, Msg> = match &s.file_deleted {
                Some(Ok(())) => ui::banner(
                    Tone::Safe,
                    "Deleted.",
                    format!("{name} is unlinked (not securely erased)."),
                    None,
                ),
                _ => ui::banner(
                    Tone::Info,
                    "Import finished.",
                    format!("Delete {name} now: it is plaintext."),
                    delete,
                ),
            };
            body = body.push(firm);
            if let Some(Err(e)) = &s.file_deleted {
                body = body.push(ui::banner(
                    Tone::Danger,
                    "Couldn't delete it.",
                    e.as_str(),
                    None,
                ));
            }
            let mut details = column![].spacing(space::S);
            if let Some(p) = &s.planned_path {
                details = details.push(
                    row![
                        ui::caption("The file"),
                        container(ui::host(p.as_str()).wrapping(Wrapping::None))
                            .width(Length::Fill)
                            .clip(true)
                    ]
                    .spacing(space::S)
                    .align_y(Alignment::Center),
                );
            }
            let from = s
                .detected
                .and_then(ImportFormat::name)
                .unwrap_or("the program you exported from");
            details = details.push(ui::small(format!(
                "Deleting unlinks the file. It is not a secure erase: SSDs, btrfs snapshots and \
                 backups may still hold the bytes. Check Downloads, empty the trash, and \
                 remember any synced folder (OneDrive, iCloud Drive, Syncthing, a NAS \
                 share) has a copy too. Then delete the passwords from {from} as well.",
            ))
            .color(color::text_muted()));
            body = body.push(section("The CSV file", None, ui::card(details)));
            body = body.push(ui::banner(
                Tone::Attention,
                "Needs rotation.",
                "Every imported login is in Needs rotation: the export was plaintext, so treat \
                 those passwords as leaked.",
                None,
            ));
            (
                vec![
                    ui::button(
                        "Done",
                        UiKind::Primary,
                        ButtonSize::Regular,
                        Some("Esc"),
                        Some(Msg::Close),
                    )
                    .into(),
                ],
                body.into(),
            )
        }
    };
    let (cur, name) = step_of(s);
    pvault_ui::blocks::pane_column(
        pane_header(
            icon_tile(Icon::Import, None, 40.0),
            "Import passwords",
            meta,
            actions,
        ),
        vec![ui::steps(cur, 5, name), body],
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;

    fn entry(index: u32, action: &str) -> ImportEntryView {
        ImportEntryView {
            index,
            title: format!("Site {index}"),
            username: Some("someone".into()),
            url: Some(format!("https://s{index}.example.com")),
            action: action.into(),
            password_present: true,
            resolution: (action == "conflict").then_some(ImportResolution::KeepVault),
            ..ImportEntryView::default()
        }
    }

    fn planned() -> State {
        let mut s = State::new(Some("v1".into()));
        update(&mut s, Msg::Path("/tmp/synthetic-export.csv".into()));
        let e = update(&mut s, Msg::Plan);
        match e.request_list()[..] {
            [
                Request::ImportPlan {
                    format,
                    path,
                    vault,
                },
            ] => {
                assert_eq!(*format, ImportFormat::Auto, "the header decides");
                assert_eq!(path, "/tmp/synthetic-export.csv");
                assert_eq!(vault, "v1");
            }
            _ => panic!(),
        }
        let m = e
            .answer(ok(Reply::ImportPlan(ImportPlanView {
                plan_id: 9,
                entries: vec![
                    entry(0, "create"),
                    entry(1, "duplicate"),
                    entry(2, "conflict"),
                    entry(3, "conflict"),
                ],
                rows: 5,
                format: ImportFormat::BitwardenCsv,
                ..ImportPlanView::default()
            })))
            .unwrap();
        update(&mut s, m);
        s
    }

    #[test]
    fn plan_choices_resolve_then_apply() {
        let mut s = planned();
        assert_eq!(s.counts(), (1, 1, 2, 0));
        update(
            &mut s,
            Msg::Resolution(2, ResChoice(ImportResolution::KeepBoth)),
        );
        update(&mut s, Msg::AddUrls(3, true));
        update(&mut s, Msg::Skip(0, true));
        assert_eq!(s.counts(), (1, 1, 2, 1), "keep-both counts as new");
        let e = update(&mut s, Msg::Apply);
        match e.request_list()[..] {
            [Request::ImportResolve { plan_id, choices }] => {
                assert_eq!(*plan_id, 9);
                let c: Vec<(u32, ImportResolution, bool)> = choices
                    .iter()
                    .map(|c| (c.index, c.resolution, c.add_urls))
                    .collect();
                assert_eq!(
                    c,
                    [
                        (2, ImportResolution::KeepBoth, false),
                        (3, ImportResolution::KeepVault, true)
                    ]
                );
            }
            _ => panic!("{e:?}"),
        }
        let m = e
            .answer(ok(Reply::ImportPlan(ImportPlanView::default())))
            .unwrap();
        let e = update(&mut s, m);
        match e.request_list()[..] {
            [Request::ImportApply { plan_id, skip }] => {
                assert_eq!((*plan_id, skip.as_slice()), (9, &[0][..]));
            }
            _ => panic!("{e:?}"),
        }
        let m = e
            .answer(ok(Reply::ImportApplied {
                created: 2,
                updated: 1,
                skipped: 1,
            }))
            .unwrap();
        update(&mut s, m);
        assert!(matches!(s.step, Step::Done { created: 2, .. }));
        assert!(matches!(update(&mut s, Msg::DeleteFile), Effect::Task(_)));
    }

    #[test]
    fn bulk_choices_and_no_conflicts_apply_directly() {
        let mut s = planned();
        update(
            &mut s,
            Msg::BulkResolution(ResChoice(ImportResolution::Replace)),
        );
        update(&mut s, Msg::BulkAddUrls(true));
        let e = update(&mut s, Msg::Apply);
        match e.request_list()[..] {
            [Request::ImportResolve { choices, .. }] => {
                assert!(
                    choices
                        .iter()
                        .all(|c| c.resolution == ImportResolution::Replace)
                );
                assert!(
                    choices.iter().all(|c| !c.add_urls),
                    "URLs only ride with keep-vault"
                );
            }
            _ => panic!(),
        }
        let mut s = planned();
        update(&mut s, Msg::Skip(2, true));
        update(&mut s, Msg::Skip(3, true));
        assert_eq!(update(&mut s, Msg::Apply).requests(), ["import_apply"]);
    }

    #[test]
    fn needs_a_full_path_and_a_vault() {
        let mut s = State::new(None);
        update(&mut s, Msg::Path("/tmp/x.csv".into()));
        assert!(update(&mut s, Msg::Plan).requests().is_empty());
        assert!(s.error.as_deref().unwrap().contains("vault"));
        let mut s = State::new(Some("v".into()));
        update(&mut s, Msg::Path("x.csv".into()));
        assert!(update(&mut s, Msg::Plan).requests().is_empty());
    }

    #[test]
    fn the_file_dialog_fills_the_path() {
        let mut s = State::new(Some("v1".into()));
        update(&mut s, Msg::Next);
        assert!(matches!(update(&mut s, Msg::ChooseFile), Effect::Task(_)));
        assert!(matches!(update(&mut s, Msg::ChooseFile), Effect::None));
        update(&mut s, Msg::FileChosen(Ok(Chosen::Cancelled)));
        assert!(s.path.is_empty() && s.error.is_none() && !s.choosing);
        update(
            &mut s,
            Msg::FileChosen(Ok(Chosen::Path("/tmp/export.csv".into()))),
        );
        assert_eq!(s.path, "/tmp/export.csv");
        assert_eq!(update(&mut s, Msg::Plan).requests(), ["import_plan"]);
        // No dialog on this desktop: said at the path field, which gets the focus.
        let mut s = State::new(Some("v1".into()));
        update(&mut s, Msg::Next);
        let e = update(&mut s, Msg::FileChosen(Err("no portal".into())));
        assert!(matches!(e, Effect::Focus(PATH_INPUT)));
        assert!(field_error(s.error.as_deref().unwrap()));
    }

    #[test]
    fn source_then_file_then_back() {
        let mut s = State::new(None);
        assert!(matches!(s.step, Step::Source));
        assert!(matches!(update(&mut s, Msg::Next), Effect::None));
        assert!(s.error.as_deref().unwrap().contains("vault"));
        let _ = view(&s, &[]);
        let mut s = State::new(Some("v1".into()));
        assert!(matches!(
            update(&mut s, Msg::Next),
            Effect::Focus(PATH_INPUT)
        ));
        assert!(matches!(s.step, Step::Choose) && s.error.is_none());
        let _ = view(&s, &[]);
        update(&mut s, Msg::Back);
        assert!(matches!(s.step, Step::Source));
    }

    #[test]
    fn detected_format_replaces_the_picked_one() {
        let mut s = State::new(Some("v1".into()));
        assert_eq!(source_name(&s), "Microsoft Edge");
        for f in FORMATS {
            update(&mut s, Msg::Format(f));
            assert_eq!(Some(source_name(&s)), f.0.name());
            let _ = view(&s, &[]);
        }
        let mut s = planned();
        assert_eq!(source_name(&s), "Bitwarden");
        // A second file that doesn't parse doesn't keep the first one's name.
        update(&mut s, Msg::Back);
        update(&mut s, Msg::Plan);
        assert_eq!(s.detected, None);
        // An older daemon names no format.
        s.busy = false;
        let e = update(&mut s, Msg::Plan);
        let m = e
            .answer(ok(Reply::ImportPlan(ImportPlanView::default())))
            .unwrap();
        update(&mut s, m);
        assert_eq!(source_name(&s), "a file");
        let _ = view(&s, &[]);
    }

    #[test]
    fn every_step_renders() {
        let mut s = planned();
        let _ = view(&s, &[]);
        let _ = update(&mut s, Msg::Apply);
        assert!(s.busy);
        let _ = view(&s, &[]);
        update(&mut s, Msg::Back);
        assert!(
            matches!(s.step, Step::Plan(_)),
            "no going back while importing"
        );
        s.step = Step::Done {
            created: 1,
            updated: 0,
            skipped: 0,
        };
        let _ = view(&s, &[]);
        s.file_deleted = Some(Ok(()));
        let _ = view(&s, &[]);
        assert_eq!(
            file_name("/tmp/synthetic-export.csv"),
            "synthetic-export.csv"
        );
        assert_eq!(host_of("https://a.example.com/login?x"), "a.example.com");
    }
}
