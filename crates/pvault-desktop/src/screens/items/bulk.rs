//! Several items at once (D123): which ones are marked (Ctrl+click, Shift+click, Ctrl+A), the bar
//! that counts them, and what the bar does. Every action goes to the daemon as the ordinary
//! request for one item, one after another; one that fails doesn't stop the rest, and the bar
//! lists what failed and why.

use std::collections::{BTreeSet, VecDeque};

use iced::widget::{column, container, row, scrollable};
use iced::{Alignment, Element, Length, Padding};
use pvault_native::ipc::{ItemView, Reply, Request, kinds};
use pvault_ui::ButtonKind as UiKind;
use pvault_ui::blocks;
use pvault_ui::widget as ui;
use pvault_ui::widget::ButtonSize;
use pvault_ui::{Icon, color, space};

use super::list::View;
use super::{Leave, Panel, edit};
use crate::ipc::{Effect, Outcome};
use crate::widgets::Toast;

/// The bar's tag field.
pub const TAG_INPUT: &str = "items-bulk-tag";

/// What to do with the marked items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Move to the trash.
    Trash,
    /// Take out of the trash.
    Restore,
    /// Delete for good.
    Delete,
    /// Add this tag.
    AddTag(String),
    /// Remove this tag.
    RemoveTag(String),
}

/// One item of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Item id.
    pub id: String,
    /// Its title, for the list of what failed.
    pub title: String,
    kind: String,
}

/// An action running over several items.
pub struct Job {
    action: Action,
    todo: VecDeque<Target>,
    current: Option<Target>,
    total: usize,
    done: Vec<Target>,
    failed: Vec<(Target, String)>,
    /// No further item after the one that runs (Stop, or a cancelled prompt).
    stopped: bool,
    /// The owner opened or marked something else meanwhile: what fails isn't marked again.
    moved_on: bool,
    /// Where to go when it is done (another screen was asked for meanwhile).
    pub leave: Option<Leave>,
}

/// How a job ended, shown until it is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    action: Action,
    done: Vec<Target>,
    failed: Vec<(Target, String)>,
    /// Items it never got to (stopped).
    left: usize,
}

/// A question about several items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// Delete the marked items for good?
    Delete,
    /// Delete everything in the trash for good?
    EmptyTrash,
}

/// The bar's tag line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagLine {
    /// Typing the tag to add.
    Add(String),
    /// Picking the tag to remove.
    Remove,
}

/// State.
#[derive(Default)]
pub struct State {
    /// Marked item ids (always items the list shows).
    pub marked: BTreeSet<String>,
    /// Where a Shift+click range starts.
    pub anchor: Option<String>,
    /// A question is up.
    pub ask: Option<Ask>,
    /// The items it is about: what comes into the trash meanwhile isn't part of the answer.
    asked: BTreeSet<String>,
    /// The tag line is open.
    pub tag: Option<TagLine>,
    /// The running action.
    pub job: Option<Job>,
    /// How the last one ended.
    pub report: Option<Report>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Mark every item the list shows.
    MarkAll,
    /// Ctrl+A in the search field: the same, if the field has the focus.
    MarkAllIf(bool),
    /// Mark nothing.
    Clear,
    /// Move the marked items to the trash.
    Trash,
    /// Restore the marked items.
    Restore,
    /// Ask before deleting for good.
    Ask(Ask),
    /// Close the question.
    Keep,
    /// The question's answer: delete.
    Confirm,
    /// Open the tag line.
    Tag(TagLine),
    /// Close the tag line.
    CloseTag,
    /// Add the typed tag.
    AddTag,
    /// Remove this tag.
    RemoveTag(String),
    /// The daemon's answer for one item.
    Answer(String, Outcome),
    /// Stop after the item that runs.
    Stop,
    /// Bring back what was just moved to the trash.
    Undo,
    /// Ctrl+Z: the same, unless the search field has the focus.
    UndoUnless(bool),
    /// Close the report.
    CloseReport,
}

impl State {
    /// Whether Undo (Ctrl+Z) has something to bring back.
    pub fn can_undo(&self) -> bool {
        self.job.is_none()
            && self
                .report
                .as_ref()
                .is_some_and(|r| r.action == Action::Trash && !r.done.is_empty())
    }

    /// Another item was opened: nothing marked, and a report without failures goes.
    pub fn opened(&mut self, id: &str) {
        self.unmark();
        self.anchor = Some(id.to_owned());
        if self.report.as_ref().is_some_and(|r| r.failed.is_empty()) {
            self.report = None;
        }
    }

    /// Marks nothing.
    pub fn unmark(&mut self) {
        self.marked.clear();
        self.tag = None;
        if let Some(job) = self.job.as_mut() {
            job.moved_on = true;
        }
    }
}

/// Whether `m` starts an action (the editor's unsaved changes are asked about first).
pub fn starts(m: &Msg) -> bool {
    matches!(
        m,
        Msg::Trash | Msg::Restore | Msg::Ask(_) | Msg::AddTag | Msg::RemoveTag(_) | Msg::Undo
    )
}

/// Keeps only the marks the list still shows.
pub fn prune(s: &mut super::State) {
    if s.bulk.marked.is_empty() {
        return;
    }
    let shown: BTreeSet<String> = s.shown().iter().map(|i| i.id.clone()).collect();
    s.bulk.marked.retain(|id| shown.contains(id));
    if s.bulk.marked.is_empty() {
        s.bulk.unmark();
    }
}

/// Ctrl+click marks or unmarks one item (the open one is part of the first pick), Shift+click
/// marks everything from the last click to here.
pub fn click(s: &mut super::State, id: String) {
    if s.bulk.job.is_some() {
        return;
    }
    let shown: Vec<String> = s.shown().iter().map(|i| i.id.clone()).collect();
    let at = |id: &str| shown.iter().position(|x| x == id);
    let open = s.selected.clone().filter(|o| at(o).is_some());
    if s.mods.shift() {
        let Some(to) = at(&id) else { return };
        let from = s.bulk.anchor.clone().or(open).unwrap_or(id);
        let from_at = at(&from).unwrap_or(to);
        s.bulk.anchor = Some(shown[from_at].clone());
        if !s.mods.control() {
            s.bulk.marked.clear();
        }
        let range = shown[from_at.min(to)..=from_at.max(to)].iter().cloned();
        s.bulk.marked.extend(range);
        return;
    }
    if s.bulk.marked.is_empty()
        && let Some(o) = open.filter(|o| *o != id && !matches!(s.panel, Panel::Edit(_)))
    {
        s.bulk.marked.insert(o);
    }
    if !s.bulk.marked.remove(&id) {
        s.bulk.marked.insert(id.clone());
    }
    s.bulk.anchor = Some(id);
    if s.bulk.marked.is_empty() {
        s.bulk.unmark();
    }
}

/// The marked items, in list order.
fn targets(s: &super::State) -> Vec<Target> {
    listed(s, |id| s.bulk.marked.contains(id))
}

fn listed(s: &super::State, want: impl Fn(&str) -> bool) -> Vec<Target> {
    s.shown()
        .into_iter()
        .filter(|i| want(&i.id))
        .map(|i| Target {
            id: i.id.clone(),
            title: i.title.clone(),
            kind: i.kind.clone(),
        })
        .collect()
}

fn start(s: &mut super::State, action: Action, items: Vec<Target>) -> Effect<super::Msg> {
    if s.bulk.job.is_some() || items.is_empty() {
        return Effect::None;
    }
    // The editor would go on with an item that changes under it.
    if matches!(s.panel, Panel::Edit(_)) {
        super::close_panel(s);
    }
    s.bulk.ask = None;
    s.bulk.tag = None;
    s.bulk.report = None;
    s.bulk.job = Some(Job {
        action,
        total: items.len(),
        todo: items.into(),
        current: None,
        done: Vec::new(),
        failed: Vec::new(),
        stopped: false,
        moved_on: false,
        leave: None,
    });
    step(s)
}

fn answer(id: String) -> impl FnOnce(Outcome) -> super::Msg + Send + 'static {
    move |o| super::Msg::Bulk(Msg::Answer(id, o))
}

/// The next item's request, or the end.
fn step(s: &mut super::State) -> Effect<super::Msg> {
    if let Some(job) = s.bulk.job.as_mut() {
        while !job.stopped
            && let Some(t) = job.todo.pop_front()
        {
            let id = t.id.clone();
            let request = match &job.action {
                Action::Trash => Request::TrashItem { item: id.clone() },
                Action::Restore => Request::RestoreItem { item: id.clone() },
                Action::Delete => Request::DeleteItem { item: id.clone() },
                Action::AddTag(_) | Action::RemoveTag(_) if t.kind == kinds::KEYRING_SECRET => {
                    job.failed.push((
                        t,
                        "Belongs to an app on this computer, so it can't be edited here.".into(),
                    ));
                    continue;
                }
                // The tags are part of the item: read it, then save it with the new ones.
                Action::AddTag(_) | Action::RemoveTag(_) => Request::GetItem { item: id.clone() },
            };
            job.current = Some(t);
            return Effect::call(request, answer(id));
        }
    }
    finish(s)
}

/// The save that puts `action`'s tag on (or takes it off) `v`; `None` when it is so already.
fn retag(v: &ItemView, action: &Action) -> Result<Option<Request>, String> {
    let mut tags = v.summary.tags.clone();
    match action {
        Action::AddTag(t) if !tags.iter().any(|x| x.to_lowercase() == t.to_lowercase()) => {
            tags.push(t.clone());
        }
        Action::RemoveTag(t) if tags.contains(t) => tags.retain(|x| x != t),
        _ => return Ok(None),
    }
    let mut e = edit::State::edit(v);
    e.set_tags(tags);
    e.request().map(Some)
}

fn on_answer(s: &mut super::State, id: String, o: &Outcome) -> Effect<super::Msg> {
    let Some(job) = s.bulk.job.as_mut() else {
        return Effect::None;
    };
    let Some(t) = job.current.take_if(|t| t.id == id) else {
        return Effect::None;
    };
    match o.as_deref() {
        Ok(Reply::Item(v)) if matches!(job.action, Action::AddTag(_) | Action::RemoveTag(_)) => {
            match retag(v, &job.action) {
                Ok(Some(request)) => {
                    job.current = Some(t);
                    return Effect::call(request, answer(id));
                }
                Ok(None) => job.done.push(t),
                Err(why) => job.failed.push((t, why)),
            }
        }
        Ok(_) => job.done.push(t),
        Err(e) => {
            // The same prompt would come for every other item.
            job.stopped |= e.is_cancel();
            let why = if e.is_cancel() {
                "You cancelled it.".into()
            } else {
                e.text()
            };
            job.failed.push((t, why));
        }
    }
    step(s)
}

fn finish(s: &mut super::State) -> Effect<super::Msg> {
    let Some(job) = s.bulk.job.take() else {
        return Effect::None;
    };
    let clean = job.failed.is_empty() && job.todo.is_empty();
    let mut e = super::load(s);
    // What moved to another list isn't open any more; what changed is read again.
    if let Some(open) = s.selected.clone()
        && job.done.iter().any(|t| t.id == open)
    {
        if matches!(job.action, Action::AddTag(_) | Action::RemoveTag(_)) {
            e = e.and(super::get_item(open));
        } else {
            s.selected = None;
            s.detail = None;
            if matches!(s.panel, Panel::Detail) {
                s.panel = Panel::Empty;
            }
        }
    }
    // What didn't work stays marked, for another try.
    if !job.moved_on && !matches!(job.action, Action::AddTag(_) | Action::RemoveTag(_)) {
        let left = job.failed.iter().map(|(t, _)| t).chain(&job.todo);
        s.bulk.marked = left.map(|t| t.id.clone()).collect();
    }
    if clean && let Some(leave) = job.leave {
        return e.and(super::go(s, leave));
    }
    let report = Report {
        left: job.todo.len(),
        action: job.action,
        done: job.done,
        failed: job.failed,
    };
    if clean && report.action != Action::Trash {
        return e.and(Effect::Notify(Toast::safe(done_text(&report))));
    }
    s.bulk.report = Some(report);
    e
}

/// Update.
pub fn update(s: &mut super::State, m: Msg) -> Effect<super::Msg> {
    match m {
        Msg::MarkAll | Msg::MarkAllIf(true) => {
            if s.bulk.job.is_none() {
                s.bulk.marked = s.shown().iter().map(|i| i.id.clone()).collect();
            }
        }
        Msg::MarkAllIf(false) | Msg::UndoUnless(true) => {}
        Msg::Clear => s.bulk.unmark(),
        Msg::Trash => {
            let t = targets(s);
            return start(s, Action::Trash, t);
        }
        Msg::Restore => {
            let t = targets(s);
            return start(s, Action::Restore, t);
        }
        Msg::Ask(a) => {
            let about: BTreeSet<String> = match a {
                Ask::Delete => s.bulk.marked.clone(),
                Ask::EmptyTrash => s.shown().iter().map(|i| i.id.clone()).collect(),
            };
            if s.bulk.job.is_none() && s.filter.view == View::Trash && !about.is_empty() {
                s.bulk.asked = about;
                s.bulk.ask = Some(a);
            }
        }
        Msg::Keep => s.bulk.ask = None,
        Msg::Confirm => {
            if s.bulk.ask.take().is_none() {
                return Effect::None;
            }
            let t = asked(s);
            if s.filter.view == View::Trash {
                return start(s, Action::Delete, t);
            }
        }
        Msg::Tag(t) => {
            let focus = matches!(t, TagLine::Add(_));
            let opened = s.bulk.tag.is_none();
            s.bulk.tag = Some(t);
            if focus && opened {
                return Effect::Focus(TAG_INPUT);
            }
        }
        Msg::CloseTag => s.bulk.tag = None,
        Msg::AddTag => {
            if let Some(TagLine::Add(t)) = &s.bulk.tag {
                // The editor keeps tags as one comma-separated line.
                let tag = t.replace(',', " ").trim().to_owned();
                if !tag.is_empty() {
                    let t = targets(s);
                    return start(s, Action::AddTag(tag), t);
                }
            }
        }
        Msg::RemoveTag(tag) => {
            // Only the ones that have it.
            let with: Vec<Target> = targets(s)
                .into_iter()
                .filter(|t| s.summary(&t.id).is_some_and(|i| i.tags.contains(&tag)))
                .collect();
            return start(s, Action::RemoveTag(tag), with);
        }
        Msg::Answer(id, o) => return on_answer(s, id, &o),
        Msg::Stop => {
            if let Some(j) = s.bulk.job.as_mut() {
                j.stopped = true;
            }
        }
        Msg::Undo | Msg::UndoUnless(false) => {
            if s.bulk.can_undo()
                && let Some(r) = s.bulk.report.take()
            {
                return start(s, Action::Restore, r.done);
            }
        }
        Msg::CloseReport => s.bulk.report = None,
    }
    Effect::None
}

// --- words ---------------------------------------------------------------------------------------

/// "1 item", "12 items".
fn items(n: usize) -> String {
    format!(
        "{} {}",
        pvault_ui::v3_items::group_count(n),
        if n == 1 { "item" } else { "items" }
    )
}

fn tag_name(t: &str) -> std::borrow::Cow<'_, str> {
    ui::ellipsize(t, 24)
}

/// "3 items moved to the trash."
fn done_text(r: &Report) -> String {
    let n = items(r.done.len());
    match &r.action {
        Action::Trash => format!("{n} moved to the trash."),
        Action::Restore => format!("{n} restored."),
        Action::Delete => format!("{n} deleted for good."),
        Action::AddTag(t) => format!("Tag “{}” added to {n}.", tag_name(t)),
        Action::RemoveTag(t) => format!("Tag “{}” removed from {n}.", tag_name(t)),
    }
}

/// "2 items couldn't be moved:"
fn failed_text(r: &Report) -> String {
    let n = items(r.failed.len());
    match &r.action {
        Action::Trash => format!("{n} couldn't be moved to the trash:"),
        Action::Restore => format!("{n} couldn't be restored:"),
        Action::Delete => format!("{n} couldn't be deleted:"),
        Action::AddTag(_) | Action::RemoveTag(_) => format!("{n} couldn't be changed:"),
    }
}

/// "Moving to the trash · 3 of 12"
fn progress_text(j: &Job) -> String {
    let what = match &j.action {
        Action::Trash => "Moving to the trash",
        Action::Restore => "Restoring",
        Action::Delete => "Deleting for good",
        Action::AddTag(_) => "Adding the tag",
        Action::RemoveTag(_) => "Removing the tag",
    };
    let at = (j.done.len() + j.failed.len() + 1).min(j.total);
    format!("{what} · {at} of {}", j.total)
}

/// The items the question is about, as far as they are still there.
fn asked(s: &super::State) -> Vec<Target> {
    listed(s, |id| s.bulk.asked.contains(id))
}

// --- view ----------------------------------------------------------------------------------------

fn small<'a>(
    label: impl iced::widget::text::IntoFragment<'a>,
    kind: UiKind,
    m: Msg,
) -> Element<'a, super::Msg> {
    ui::button(
        label,
        kind,
        ButtonSize::Small,
        None,
        Some(super::Msg::Bulk(m)),
    )
    .into()
}

/// The question about deleting several items for good, over `page`.
pub fn overlay<'a>(s: &super::State, page: Element<'a, super::Msg>) -> Element<'a, super::Msg> {
    let Some(a) = s.bulk.ask else {
        return page;
    };
    let n = items(asked(s).len());
    let heading = match a {
        Ask::Delete => format!("Delete {n} for good?"),
        Ask::EmptyTrash => format!("Empty the trash: delete {n} for good?"),
    };
    blocks::confirm(
        page,
        "trash",
        heading,
        vec![
            ui::small("This can't be undone; their attachments go too.")
                .color(color::text_muted())
                .into(),
        ],
        ("Cancel", super::Msg::Bulk(Msg::Keep)),
        (
            "Delete forever",
            UiKind::Danger,
            Some(super::Msg::Bulk(Msg::Confirm)),
        ),
    )
}

/// The bar under the list: the running action, how the last one ended, the marked items and what
/// can be done with them, or "Empty trash". `None`: nothing to say.
pub fn bar(s: &super::State) -> Option<Element<'_, super::Msg>> {
    let mut parts: Vec<Element<'_, super::Msg>> = Vec::new();
    if let Some(j) = &s.bulk.job {
        parts.push(job_part(j));
    } else {
        if let Some(r) = &s.bulk.report {
            parts.push(report_part(r));
        }
        if !s.bulk.marked.is_empty() {
            parts.push(marked_part(s));
        } else if s.filter.view == View::Trash
            && s.filter.query.trim().is_empty()
            && !s.shown().is_empty()
        {
            parts.push(
                row![
                    container(ui::caption(format!(
                        "Deleted for good {}.",
                        super::list::after_days(s.trash_days())
                    )))
                    .width(Length::Fill)
                    .clip(true),
                    small("Empty trash…", UiKind::Secondary, Msg::Ask(Ask::EmptyTrash)),
                ]
                .spacing(space::S)
                .align_y(Alignment::Center)
                .into(),
            );
        }
    }
    (!parts.is_empty()).then(|| {
        container(column(parts).spacing(space::M))
            .padding(Padding::from([10.0, 12.0]))
            .width(Length::Fill)
            .into()
    })
}

fn job_part(j: &Job) -> Element<'_, super::Msg> {
    let mut c = column![
        row![
            container(ui::small(progress_text(j)))
                .width(Length::Fill)
                .clip(true),
            if j.stopped {
                ui::button(
                    "Stopping…",
                    UiKind::Secondary,
                    ButtonSize::Small,
                    None,
                    None,
                )
                .into()
            } else {
                small("Stop", UiKind::Secondary, Msg::Stop)
            },
        ]
        .spacing(space::S)
        .align_y(Alignment::Center)
    ]
    .spacing(space::XS);
    if let Some(l) = &j.leave {
        c = c.push(ui::caption(match l {
            Leave::Quit => "The window closes when this is done.",
            _ => "The other screen opens when this is done.",
        }));
    }
    c.into()
}

fn report_part(r: &Report) -> Element<'_, super::Msg> {
    let undo = r.action == Action::Trash && !r.done.is_empty();
    let mut c = column![].spacing(space::S);
    if !r.done.is_empty() {
        c = c.push(ui::small(done_text(r)));
    }
    if !r.failed.is_empty() {
        c = c.push(ui::small(failed_text(r)).color(color::danger()));
        let lines = r.failed.iter().map(|(t, why)| {
            column![
                ui::small(ui::ellipsize(&t.title, 40).into_owned()),
                ui::caption(why.as_str())
            ]
            .into()
        });
        c = c.push(
            container(
                scrollable(column(lines).spacing(space::S).width(Length::Fill)).spacing(space::XS),
            )
            .max_height(180.0),
        );
    }
    if r.left > 0 {
        c = c.push(ui::caption(format!(
            "Stopped; {} not touched.",
            items(r.left)
        )));
    }
    let mut b: Vec<Element<'_, super::Msg>> = Vec::new();
    if undo {
        b.push(
            ui::button(
                "Undo",
                UiKind::Secondary,
                ButtonSize::Small,
                Some("Ctrl+Z"),
                Some(super::Msg::Bulk(Msg::Undo)),
            )
            .into(),
        );
    }
    b.push(small("OK", UiKind::Ghost, Msg::CloseReport));
    c.push(row(b).spacing(space::S)).into()
}

fn marked_part(s: &super::State) -> Element<'_, super::Msg> {
    let n = s.bulk.marked.len();
    let mut head = row![
        container(ui::small(format!(
            "{} selected",
            pvault_ui::v3_items::group_count(n)
        )))
        .width(Length::Fill)
        .clip(true)
    ]
    .spacing(space::XS)
    .align_y(Alignment::Center);
    if n < s.shown().len() {
        head = head.push(small("Select all", UiKind::Ghost, Msg::MarkAll));
    }
    head = head.push(blocks::tip(
        ui::icon_button(Icon::Close, Some(super::Msg::Bulk(Msg::Clear)), false),
        "Select none (Esc)",
    ));
    let c = column![head].spacing(space::S);
    if s.filter.view == View::Trash {
        return c
            .push(
                row![
                    small("Restore", UiKind::Secondary, Msg::Restore),
                    small("Delete forever…", UiKind::Danger, Msg::Ask(Ask::Delete)),
                ]
                .spacing(space::S)
                .wrap(),
            )
            .into();
    }
    let tags: BTreeSet<&str> = targets(s)
        .iter()
        .filter_map(|t| s.summary(&t.id))
        .flat_map(|i| i.tags.iter().map(String::as_str))
        .collect();
    match &s.bulk.tag {
        Some(TagLine::Add(t)) => c.push(
            row![
                ui::input("Tag to add", t, pvault_ui::Field::Normal)
                    .id(TAG_INPUT)
                    .on_input(|t| super::Msg::Bulk(Msg::Tag(TagLine::Add(t))))
                    .on_submit(super::Msg::Bulk(Msg::AddTag)),
                small("Add", UiKind::Primary, Msg::AddTag),
                small("Cancel", UiKind::Ghost, Msg::CloseTag),
            ]
            .spacing(space::XS)
            .align_y(Alignment::Center),
        ),
        Some(TagLine::Remove) if !tags.is_empty() => {
            let mut b: Vec<Element<'_, super::Msg>> = tags
                .into_iter()
                .map(|t| {
                    small(
                        tag_name(t).into_owned(),
                        UiKind::Secondary,
                        Msg::RemoveTag(t.to_owned()),
                    )
                })
                .collect();
            b.push(small("Cancel", UiKind::Ghost, Msg::CloseTag));
            c.push(ui::caption("Which tag to remove?"))
                .push(row(b).spacing(space::XS).wrap())
        }
        _ => {
            let mut b = vec![
                small("Move to trash", UiKind::Secondary, Msg::Trash),
                small(
                    "Add tag…",
                    UiKind::Secondary,
                    Msg::Tag(TagLine::Add(String::new())),
                ),
            ];
            if !tags.is_empty() {
                b.push(small(
                    "Remove tag…",
                    UiKind::Secondary,
                    Msg::Tag(TagLine::Remove),
                ));
            }
            c.push(row(b).spacing(space::XS).wrap())
        }
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::super::list::tests::item;
    use super::super::tests::{ctx_with, key, loaded, view_of};
    use super::super::{Ctx, Msg as Screen, NewChoice, State as Items, update as go, view};
    use super::*;
    use crate::ipc::{UiError, ok};
    use crate::screens::test_support::status;
    use iced::keyboard::{Key, Modifiers, key::Named};
    use pvault_native::ipc::{ErrorCode, ItemSummary, SessionState};

    fn marked(s: &Items) -> Vec<&str> {
        s.bulk.marked.iter().map(String::as_str).collect()
    }

    fn act(s: &mut Items, m: Msg, ctx: &Ctx<'_>) -> Effect<Screen> {
        go(s, Screen::Bulk(m), ctx)
    }

    /// Logins `ids`, all live, in the order of their names.
    fn five(ctx: &Ctx<'_>) -> Items {
        let mut s = loaded(ctx);
        let v: Vec<ItemSummary> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|id| item(id, "v1", kinds::LOGIN, &format!("Item {id}")))
            .collect();
        go(&mut s, Screen::Items(ok(Reply::Items(v))), ctx);
        s
    }

    fn click_with(s: &mut Items, id: &str, mods: Modifiers, ctx: &Ctx<'_>) {
        s.mods = mods;
        let e = go(s, Screen::Click(id.into()), ctx);
        assert!(e.requests().is_empty(), "marking opens nothing");
        s.mods = Modifiers::empty();
    }

    #[test]
    fn ctrl_and_shift_clicks_mark_and_a_plain_click_opens() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        let e = go(&mut s, Screen::Click("b".into()), &ctx);
        assert_eq!(e.requests(), ["get_item"]);
        assert!(s.bulk.marked.is_empty());
        // The open item is part of the first pick.
        click_with(&mut s, "d", Modifiers::CTRL, &ctx);
        assert_eq!(marked(&s), ["b", "d"]);
        click_with(&mut s, "d", Modifiers::CTRL, &ctx);
        assert_eq!(marked(&s), ["b"]);
        // Shift: from the last click to here, both ways, instead of what was marked.
        click_with(&mut s, "b", Modifiers::SHIFT, &ctx);
        assert_eq!(marked(&s), ["b", "c", "d"]);
        click_with(&mut s, "e", Modifiers::SHIFT, &ctx);
        assert_eq!(marked(&s), ["d", "e"]);
        click_with(&mut s, "a", Modifiers::CTRL | Modifiers::SHIFT, &ctx);
        assert_eq!(marked(&s), ["a", "b", "c", "d", "e"]);
        let _: Element<'_, Screen> = view(&s, &ctx);
        // Escape unmarks, and keeps the open item.
        go(&mut s, Screen::Escape, &ctx);
        assert!(s.bulk.marked.is_empty() && s.selected.is_some());
        click_with(&mut s, "c", Modifiers::CTRL, &ctx);
        go(&mut s, Screen::Click("a".into()), &ctx);
        assert!(s.bulk.marked.is_empty(), "opening one item unmarks");
    }

    #[test]
    fn ctrl_a_marks_what_the_list_shows() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        go(&mut s, Screen::Query("item".into()), &ctx);
        key(&mut s, Key::Character("a".into()), Modifiers::CTRL, &ctx);
        assert_eq!(s.bulk.marked.len(), 5);
        // What the search hides isn't marked any more: the bar counts what is on screen.
        go(&mut s, Screen::Query("item c".into()), &ctx);
        assert_eq!(marked(&s), ["c"]);
        go(&mut s, Screen::Pick(View::Trash, None), &ctx);
        assert!(s.bulk.marked.is_empty());
        // Not while editing: the form has the key.
        go(&mut s, Screen::Pick(View::All, None), &ctx);
        go(&mut s, Screen::New(NewChoice(kinds::LOGIN)), &ctx);
        key(&mut s, Key::Character("a".into()), Modifiers::CTRL, &ctx);
        assert!(s.bulk.marked.is_empty());
    }

    /// Answers the running request; the next effect.
    fn answered(s: &mut Items, e: Effect<Screen>, o: Outcome, ctx: &Ctx<'_>) -> Effect<Screen> {
        let m = e.answer(o).expect("a request to answer");
        go(s, m, ctx)
    }

    #[test]
    fn trash_goes_one_by_one_past_a_failure_and_undo_restores() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        for id in ["a", "b", "c"] {
            click_with(&mut s, id, Modifiers::CTRL, &ctx);
        }
        let e = key(&mut s, Key::Named(Named::Delete), Modifiers::empty(), &ctx);
        assert!(matches!(e.request_list()[..], [Request::TrashItem { item }] if item == "a"));
        assert_eq!(
            progress_text(s.bulk.job.as_ref().unwrap()),
            "Moving to the trash · 1 of 3"
        );
        let _: Element<'_, Screen> = view(&s, &ctx);
        // Nothing else starts meanwhile, and the marks stay as they are.
        assert!(act(&mut s, Msg::Trash, &ctx).requests().is_empty());
        click_with(&mut s, "e", Modifiers::CTRL, &ctx);
        assert_eq!(s.bulk.marked.len(), 3);
        let e = answered(&mut s, e, ok(Reply::Ok), &ctx);
        assert!(matches!(e.request_list()[..], [Request::TrashItem { item }] if item == "b"));
        let e = answered(
            &mut s,
            e,
            Err(UiError::with_code(ErrorCode::NotFound, "no such item")),
            &ctx,
        );
        assert!(matches!(e.request_list()[..], [Request::TrashItem { item }] if item == "c"));
        let e = answered(&mut s, e, ok(Reply::Ok), &ctx);
        assert_eq!(e.requests(), ["list_vaults", "list_items"]);
        assert!(s.bulk.job.is_none());
        let r = s.bulk.report.clone().expect("a report");
        assert_eq!(done_text(&r), "2 items moved to the trash.");
        assert_eq!(failed_text(&r), "1 item couldn't be moved to the trash:");
        assert_eq!(r.failed[0].0.title, "Item b");
        assert!(!r.failed[0].1.contains("not_found"), "{}", r.failed[0].1);
        assert_eq!(marked(&s), ["b"], "the failed one stays marked");
        let _: Element<'_, Screen> = view(&s, &ctx);
        // Undo: exactly the ones that moved.
        assert!(s.bulk.can_undo());
        let e = act(&mut s, Msg::Undo, &ctx);
        assert!(matches!(e.request_list()[..], [Request::RestoreItem { item }] if item == "a"));
        let e = answered(&mut s, e, ok(Reply::Ok), &ctx);
        assert!(matches!(e.request_list()[..], [Request::RestoreItem { item }] if item == "c"));
        let e = answered(&mut s, e, ok(Reply::Ok), &ctx);
        assert!(e.has("2 items restored."), "{e:?}");
        assert!(s.bulk.report.is_none() && !s.bulk.can_undo());
    }

    #[test]
    fn what_failed_is_not_marked_again_after_moving_on() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        click_with(&mut s, "a", Modifiers::CTRL, &ctx);
        let e = act(&mut s, Msg::Trash, &ctx);
        go(&mut s, Screen::Select("d".into()), &ctx);
        let no = || Err(UiError::with_code(ErrorCode::NotFound, "no such item"));
        answered(&mut s, e, no(), &ctx);
        assert!(marked(&s).is_empty() && s.bulk.report.is_some());
        // Closing the window waits for the action, then asks about what was typed since.
        go(
            &mut s,
            Screen::New(super::super::NewChoice(kinds::LOGIN)),
            &ctx,
        );
        s.bulk.job = Some(Job {
            action: Action::Trash,
            todo: VecDeque::new(),
            current: None,
            total: 1,
            done: Vec::new(),
            failed: Vec::new(),
            stopped: false,
            moved_on: true,
            leave: Some(Leave::Quit),
        });
        go(&mut s, Screen::Edit(edit::Msg::Title("typed".into())), &ctx);
        let e = finish(&mut s);
        assert!(!e.has("CloseWindow"), "{e:?}");
        assert!(matches!(s.leaving, Some(Leave::Quit)));
    }

    #[test]
    fn a_tag_with_a_comma_stays_one_tag() {
        let mut v = view_of("a");
        v.summary.tags = vec!["Work, Home".into()];
        let Ok(Some(Request::UpdateItem { draft, .. })) = retag(&v, &Action::AddTag("new".into()))
        else {
            panic!()
        };
        assert_eq!(draft.tags.unwrap(), ["Work, Home", "new"]);
    }

    #[test]
    fn deleting_for_good_asks_once_and_names_the_count() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        for i in s.items.as_mut().unwrap().iter_mut().take(3) {
            i.trashed = true;
        }
        // Not outside the trash, whatever is asked.
        act(&mut s, Msg::MarkAll, &ctx);
        act(&mut s, Msg::Ask(Ask::Delete), &ctx);
        assert!(act(&mut s, Msg::Confirm, &ctx).requests().is_empty());
        go(&mut s, Screen::Pick(View::Trash, None), &ctx);
        click_with(&mut s, "a", Modifiers::CTRL, &ctx);
        click_with(&mut s, "b", Modifiers::CTRL, &ctx);
        let e = key(&mut s, Key::Named(Named::Delete), Modifiers::empty(), &ctx);
        assert!(e.requests().is_empty(), "asks first");
        assert_eq!(s.bulk.ask, Some(Ask::Delete));
        assert_eq!(items(asked(&s).len()), "2 items");
        let _: Element<'_, Screen> = view(&s, &ctx);
        // Esc closes the question and nothing else.
        key(&mut s, Key::Named(Named::Escape), Modifiers::empty(), &ctx);
        assert!(s.bulk.ask.is_none());
        assert_eq!(marked(&s), ["a", "b"]);
        assert!(act(&mut s, Msg::Confirm, &ctx).requests().is_empty());
        // What comes into the trash while the question is up isn't part of it.
        act(&mut s, Msg::Ask(Ask::EmptyTrash), &ctx);
        s.items.as_mut().unwrap()[3].trashed = true;
        assert_eq!(asked(&s).len(), 3);
        // Another list closes the question.
        go(&mut s, Screen::Pick(View::All, None), &ctx);
        assert!(s.bulk.ask.is_none());
        s.items.as_mut().unwrap()[3].trashed = false;
        go(&mut s, Screen::Pick(View::Trash, None), &ctx);
        // Empty trash: all three, one question. Enter answers it.
        act(&mut s, Msg::Ask(Ask::EmptyTrash), &ctx);
        assert_eq!(asked(&s).len(), 3);
        let mut e = key(&mut s, Key::Named(Named::Enter), Modifiers::empty(), &ctx);
        for id in ["a", "b", "c"] {
            assert!(matches!(e.request_list()[..], [Request::DeleteItem { item }] if item == id));
            e = answered(&mut s, e, ok(Reply::Ok), &ctx);
        }
        assert!(e.has("3 items deleted for good."), "{e:?}");
        // An empty trash has nothing to ask.
        go(&mut s, Screen::Items(ok(Reply::Items(vec![]))), &ctx);
        act(&mut s, Msg::Ask(Ask::EmptyTrash), &ctx);
        assert!(s.bulk.ask.is_none());
        assert!(bar(&s).is_none());
    }

    #[test]
    fn a_tag_is_added_without_touching_the_rest_of_the_item() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        s.items.as_mut().unwrap()[1].tags = vec!["Work".into()];
        click_with(&mut s, "a", Modifiers::CTRL, &ctx);
        click_with(&mut s, "b", Modifiers::CTRL, &ctx);
        act(&mut s, Msg::Tag(TagLine::Add(String::new())), &ctx);
        assert!(
            act(&mut s, Msg::AddTag, &ctx).requests().is_empty(),
            "empty"
        );
        act(&mut s, Msg::Tag(TagLine::Add(" work, ".into())), &ctx);
        let _: Element<'_, Screen> = view(&s, &ctx);
        let e = act(&mut s, Msg::AddTag, &ctx);
        assert_eq!(e.requests(), ["get_item"]);
        let mut v = view_of("a");
        v.summary.tags = vec!["old".into()];
        let e = answered(&mut s, e, ok(Reply::Item(v)), &ctx);
        match e.request_list()[..] {
            [Request::UpdateItem { item, draft, .. }] => {
                assert_eq!(item, "a");
                assert_eq!(draft.tags, Some(vec!["old".into(), "work".into()]));
                assert!(
                    draft
                        .fields
                        .iter()
                        .any(|f| f.kind == kinds::PASSWORD && f.keep),
                    "the password stays, unread"
                );
            }
            _ => panic!("{e:?}"),
        }
        let saved = Reply::ItemSaved {
            item: "a".into(),
            revision: 2,
        };
        let e = answered(&mut s, e, ok(saved), &ctx);
        // "b" has it already (another case): nothing to save.
        let mut v = view_of("b");
        v.summary.tags = vec!["Work".into()];
        let e = answered(&mut s, e, ok(Reply::Item(v)), &ctx);
        assert_eq!(e.requests(), ["list_vaults", "list_items"]);
        assert!(e.has("added to 2 items"), "{e:?}");
        assert_eq!(s.bulk.marked.len(), 2, "still marked for the next action");

        // Removing: only the items that have it are read.
        act(&mut s, Msg::Tag(TagLine::Remove), &ctx);
        let _: Element<'_, Screen> = view(&s, &ctx);
        let e = act(&mut s, Msg::RemoveTag("Work".into()), &ctx);
        assert!(matches!(e.request_list()[..], [Request::GetItem { item }] if item == "b"));
        let mut v = view_of("b");
        v.summary.tags = vec!["Work".into(), "x".into()];
        let e = answered(&mut s, e, ok(Reply::Item(v)), &ctx);
        assert!(
            matches!(e.request_list()[..], [Request::UpdateItem { draft, .. }] if draft.tags == Some(vec!["x".into()]))
        );
    }

    #[test]
    fn an_apps_secret_gets_no_tag_and_says_why() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        s.items.as_mut().unwrap()[0].kind = kinds::KEYRING_SECRET.into();
        click_with(&mut s, "a", Modifiers::CTRL, &ctx);
        act(&mut s, Msg::Tag(TagLine::Add("x".into())), &ctx);
        let e = act(&mut s, Msg::AddTag, &ctx);
        assert_eq!(e.requests(), ["list_vaults", "list_items"]);
        let r = s.bulk.report.as_ref().unwrap();
        assert!(r.failed[0].1.contains("Belongs to an app"));
    }

    #[test]
    fn stop_and_a_cancelled_prompt_leave_the_rest_alone() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        act(&mut s, Msg::MarkAll, &ctx);
        let e = act(&mut s, Msg::Trash, &ctx);
        act(&mut s, Msg::Stop, &ctx);
        let e = answered(&mut s, e, ok(Reply::Ok), &ctx);
        assert_eq!(e.requests(), ["list_vaults", "list_items"]);
        assert_eq!(s.bulk.report.as_ref().unwrap().left, 4);
        assert_eq!(marked(&s), ["b", "c", "d", "e"]);

        let mut s = five(&ctx);
        act(&mut s, Msg::MarkAll, &ctx);
        let e = act(&mut s, Msg::Trash, &ctx);
        answered(
            &mut s,
            e,
            Err(UiError::with_code(ErrorCode::Cancelled, "cancelled")),
            &ctx,
        );
        let r = s.bulk.report.as_ref().unwrap();
        assert_eq!((r.failed.len(), r.left), (1, 4), "not asked five times");
    }

    /// Another screen or closing the window waits for the running action, and then goes on.
    #[test]
    fn leaving_waits_for_the_running_action() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = five(&ctx);
        click_with(&mut s, "a", Modifiers::CTRL, &ctx);
        let e = act(&mut s, Msg::Trash, &ctx);
        assert!(super::super::ask_first(&mut s, Leave::Quit));
        let _: Element<'_, Screen> = view(&s, &ctx);
        let e = answered(&mut s, e, ok(Reply::Ok), &ctx);
        assert!(e.has("CloseWindow"), "{e:?}");
        // A second close doesn't wait.
        click_with(&mut s, "b", Modifiers::CTRL, &ctx);
        let _ = act(&mut s, Msg::Trash, &ctx);
        assert!(super::super::ask_first(&mut s, Leave::Quit));
        assert!(!super::super::ask_first(&mut s, Leave::Quit));
    }
}
