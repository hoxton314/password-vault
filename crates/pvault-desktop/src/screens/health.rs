//! Vault health (board 19 R-Rotation, "Health · overview" and "Health · reused";
//! docs/PHASE6-UI-HANDOFF.md "Health screen", PHASE6-IPC §1 and §6.4).
//!
//! The overview: "VAULT HEALTH · checked …" (or the running / failed HIBP check), "{logins} items
//! checked", five cards (leaked + breached merged, reused, weak, old, missing 2FA) that each open
//! their list, and "Fix in this order" with **Start with leaked** (Enter), which flags the leaked
//! list for rotation (`HealthAddToQueue`, reason `breached`) and goes to the queue.
//!
//! A list shows the report's items with that finding; "Add to rotation queue" per row and per
//! list (per reuse group: "Rotate these {n}"), reporting the items the daemon refused. Abandoned
//! accounts are listed last, as low priority; items already queued say so. Esc goes back to the
//! overview. Arrow keys move a visible keyboard focus (cards and the start button on the
//! overview, rows in a list); Enter acts on it.
//!
//! Metadata only: no request or reply here ever carries a password.

use iced::keyboard::{Key, Modifiers, key::Named};
use iced::widget::{column, row};
use iced::{Alignment, Element, Length};
use pvault_native::ipc::{
    DiscoverySummaryView, Event, ExpiringCardView, HealthCheckState, HealthCountsView,
    HealthItemView, HealthView, Reply, Request, RotationFailed, RotationProgressView,
    RotationTarget,
};
use pvault_ui::v3_health::{self as v3, Weight};
use pvault_ui::v3_items::group_count;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Glyph, Tone, color, space};

use super::parts;
use super::rotation::model::{discovery_line, refusal};
use super::{Ctx, Route};
use crate::ipc::{Effect, Outcome};
use crate::widgets::{Toast, fmt_time};

/// Items per `HealthAddToQueue` (the daemon's `MAX_BULK`); longer lists go in several calls.
pub const MAX_BULK: usize = 500;

/// The five lists (board 19's cards, in order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List {
    /// `leaked` (imported from a plain file) + `breached` (in a breach list), merged (owner Q5).
    Leaked,
    /// Same password in more than one item.
    Reused,
    /// Under 60 bits.
    Weak,
    /// Unchanged for 3 years or more.
    Old,
    /// The site offers 2FA, the item has none.
    Missing2fa,
}

impl List {
    /// The cards, in order.
    pub const ALL: [List; 5] = [
        List::Leaked,
        List::Reused,
        List::Weak,
        List::Old,
        List::Missing2fa,
    ];

    /// The card's label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Leaked => "Leaked",
            Self::Reused => "Reused",
            Self::Weak => "Weak",
            Self::Old => "Old",
            Self::Missing2fa => "Missing 2FA",
        }
    }

    /// The card's description (board 19).
    pub fn detail(self) -> &'static str {
        match self {
            Self::Leaked => "in a breach list, or imported from a plain file",
            Self::Reused => "same password in more than one item",
            Self::Weak => "under 60 bits",
            Self::Old => "unchanged for 3 years or more",
            Self::Missing2fa => "site offers it, item has no code or passkey",
        }
    }

    /// How loud the card is.
    pub fn weight(self) -> Weight {
        match self {
            Self::Leaked | Self::Reused => Weight::Urgent,
            Self::Weak => Weight::Warn,
            Self::Old | Self::Missing2fa => Weight::Quiet,
        }
    }

    /// The `HealthAddToQueue` reason for this list (`breached`, `reused`, `weak`, `manual`).
    /// For the merged leaked list this is the breached items' reason only: see [`item_reason`].
    pub fn reason(self) -> &'static str {
        match self {
            Self::Leaked => "breached",
            Self::Reused => "reused",
            Self::Weak => "weak",
            Self::Old | Self::Missing2fa => "manual",
        }
    }

    /// The card's count: how many items its list shows. An item both imported from a plain file
    /// and in a breach list counts once (the report counts the two findings apart).
    pub fn count(self, r: &HealthView) -> u64 {
        let c = &r.counts;
        match self {
            Self::Leaked => rows(r, self).len() as u64,
            Self::Reused => c.reused,
            Self::Weak => c.weak,
            Self::Old => c.old,
            Self::Missing2fa => c.missing_2fa,
        }
    }

    /// Whether `item` belongs to this list.
    pub fn has(self, item: &HealthItemView) -> bool {
        let f = |code: &str| item.findings.iter().any(|x| x == code);
        match self {
            Self::Leaked => f("leaked") || f("breached"),
            Self::Reused => f("reused"),
            Self::Weak => f("weak"),
            Self::Old => f("old"),
            Self::Missing2fa => f("missing_2fa"),
        }
    }

    /// The list's title noun.
    fn noun(self) -> &'static str {
        match self {
            Self::Leaked => "Leaked passwords",
            Self::Reused => "Reused passwords",
            Self::Weak => "Weak passwords",
            Self::Old => "Old passwords",
            Self::Missing2fa => "Missing 2FA",
        }
    }
}

/// Where the keyboard focus is on the overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    /// A card (index into [`List::ALL`]).
    Card(usize),
    /// "Start with leaked" (the default, so Enter starts).
    Start,
}

/// What a running "Add to rotation queue" does when it is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Then {
    /// Stay here (and reload the report).
    Stay,
    /// "Start with leaked": go to the queue.
    Queue,
}

/// A running "Add to rotation queue" (possibly several calls).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddJob {
    /// After the last answer.
    pub then: Then,
    /// Calls not answered yet.
    pub pending: usize,
    /// Items saved so far.
    pub saved: usize,
    /// Items refused so far.
    pub failed: Vec<RotationFailed>,
    /// A call that failed as a whole.
    pub error: Option<String>,
}

/// The screen's state.
#[derive(Debug)]
pub struct State {
    /// The last report (`None` before the first answer).
    pub report: Option<HealthView>,
    /// A `HealthReport` is out.
    pub loading: bool,
    /// An event arrived while loading: load again after.
    pub reload_pending: bool,
    /// The last load error.
    pub error: Option<String>,
    /// The open list (`None` = the overview).
    pub list: Option<List>,
    /// The overview's keyboard focus.
    pub focus: Focus,
    /// The list's keyboard row (index into [`rows`]).
    pub row: Option<usize>,
    /// A running add.
    pub adding: Option<AddJob>,
    /// The items the last add couldn't flag (title or id, code).
    pub add_failures: Vec<(String, String)>,
    /// A whole add call failed.
    pub add_error: Option<String>,
    /// A `HealthCheckNow` is out.
    pub checking: bool,
    /// The rotation queue's progress and discovery summary (§3.2), read-only; `None` before it
    /// answers or when it failed (the summary is then left out).
    pub queue: Option<QueueSummary>,
    /// A `RotationQueue` is out.
    pub queue_loading: bool,
    /// A `RotationChanged` arrived while it was out.
    pub queue_reload_pending: bool,
}

/// What the health screen shows from the queue (spec §3.2): progress and discovery only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueSummary {
    /// The vault.
    pub vault_id: String,
    /// "{rotated} of {total} rotated", today against the goal.
    pub progress: RotationProgressView,
    /// How the change pages were found.
    pub discovery: DiscoverySummaryView,
}

impl Default for State {
    fn default() -> Self {
        Self {
            report: None,
            loading: false,
            reload_pending: false,
            error: None,
            list: None,
            focus: Focus::Start,
            row: None,
            adding: None,
            add_failures: Vec::new(),
            add_error: None,
            checking: false,
            queue: None,
            queue_loading: false,
            queue_reload_pending: false,
        }
    }
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Load the report again.
    Reload,
    /// The report.
    Loaded(Outcome),
    /// Open a list.
    Open(List),
    /// Back to the overview.
    Back,
    /// "Start with leaked".
    StartLeaked,
    /// "Add to rotation queue" on one row.
    AddRow(String),
    /// "Add to rotation queue" for the open list.
    AddList,
    /// "Rotate these {n}" on a reuse group.
    AddGroup(u32),
    /// An add call's answer.
    Added(Outcome),
    /// "Check now" after a failed breach check.
    CheckNow,
    /// Its answer.
    Checked(Outcome),
    /// Show a row's item.
    OpenItem(String),
    /// Close the add-failure banner.
    DismissFailures,
    /// The rotation queue (for its summary only).
    QueueLoaded(Outcome),
}

/// Opens the screen: asks for the report.
pub fn enter(ctx: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State::default();
    let e = load(&mut s).and(load_queue(&mut s, ctx));
    (s, e)
}

/// `RotationQueue` with the UI's local midnight, read for the progress and discovery summary.
fn load_queue(s: &mut State, ctx: &Ctx<'_>) -> Effect<Msg> {
    s.queue_loading = true;
    s.queue_reload_pending = false;
    Effect::call(
        Request::RotationQueue {
            vault_id: None,
            day_start_ms: super::rotation::localday::local_day_start_ms(ctx.now_ms),
        },
        Msg::QueueLoaded,
    )
}

fn reload_queue(s: &mut State, ctx: &Ctx<'_>) -> Effect<Msg> {
    if s.queue_loading {
        s.queue_reload_pending = true;
        Effect::None
    } else {
        load_queue(s, ctx)
    }
}

fn load(s: &mut State) -> Effect<Msg> {
    s.loading = true;
    s.reload_pending = false;
    Effect::call(Request::HealthReport { vault_id: None }, Msg::Loaded)
}

fn reload(s: &mut State) -> Effect<Msg> {
    if s.loading {
        s.reload_pending = true;
        Effect::None
    } else {
        load(s)
    }
}

/// The report's vault for follow-up requests (`None`: the personal vault, as the report asked).
fn vault(s: &State) -> Option<String> {
    s.report
        .as_ref()
        .map(|r| r.vault_id.clone())
        .filter(|v| !v.is_empty())
}

/// The rows of `list`, in display order: reuse groups member by member for the reused list,
/// else the report's order; abandoned accounts (low priority) last in each block.
pub fn rows(report: &HealthView, list: List) -> Vec<&HealthItemView> {
    if list == List::Reused {
        groups(report)
            .into_iter()
            .flat_map(|(_, members)| members)
            .collect()
    } else {
        let mut v: Vec<&HealthItemView> = report.items.iter().filter(|i| list.has(i)).collect();
        v.sort_by_key(|i| i.abandoned);
        v
    }
}

/// The reuse groups with their items (members the report has no row for are left out; reused
/// items in no group come last, as group `None`).
pub fn groups(report: &HealthView) -> Vec<(Option<u32>, Vec<&HealthItemView>)> {
    let find = |id: &str| report.items.iter().find(|i| i.item_id == id);
    let mut out: Vec<(Option<u32>, Vec<&HealthItemView>)> = report
        .reuse_groups
        .iter()
        .map(|g| {
            let mut m: Vec<&HealthItemView> = g.members.iter().filter_map(|id| find(id)).collect();
            m.sort_by_key(|i| i.abandoned);
            (Some(g.id), m)
        })
        .filter(|(_, m)| !m.is_empty())
        .collect();
    let grouped = |i: &HealthItemView| {
        report
            .reuse_groups
            .iter()
            .any(|g| g.members.contains(&i.item_id))
    };
    let loose: Vec<&HealthItemView> = report
        .items
        .iter()
        .filter(|i| List::Reused.has(i) && !grouped(i))
        .collect();
    if !loose.is_empty() {
        out.push((None, loose));
    }
    out
}

/// The target of "Add to rotation queue" for one item: not already queued, and with the
/// revision the report showed.
pub fn target(item: &HealthItemView) -> Option<RotationTarget> {
    match (item.in_queue, item.revision) {
        (false, Some(rev)) => Some(RotationTarget {
            item_id: item.item_id.clone(),
            base_revision: rev,
        }),
        _ => None,
    }
}

/// The targets of a whole list or group: queued items and abandoned accounts (low priority,
/// still offered per row) are left out.
pub fn bulk_targets<'a>(
    items: impl IntoIterator<Item = &'a HealthItemView>,
) -> Vec<RotationTarget> {
    items
        .into_iter()
        .filter(|i| !i.abandoned)
        .filter_map(target)
        .collect()
}

/// The reason one item of `list` is flagged with (security review L5): in the merged leaked list
/// only an item whose findings hold `breached` is `breached`; one imported from a plain file and
/// not in a breach list is `manual` (`imported` is set by the import alone).
pub fn item_reason(list: List, item: &HealthItemView) -> &'static str {
    match list {
        List::Leaked if !item.findings.iter().any(|f| f == "breached") => "manual",
        l => l.reason(),
    }
}

/// The targets split by [`item_reason`], in first-seen order of the reasons (one call each).
pub fn by_reason<'a>(
    list: List,
    items: impl IntoIterator<Item = &'a HealthItemView>,
) -> Vec<(&'static str, Vec<RotationTarget>)> {
    let mut out: Vec<(&'static str, Vec<RotationTarget>)> = Vec::new();
    for it in items {
        let Some(t) = target(it) else { continue };
        let reason = item_reason(list, it);
        match out.iter_mut().find(|(r, _)| *r == reason) {
            Some((_, v)) => v.push(t),
            None => out.push((reason, vec![t])),
        }
    }
    out
}

/// [`by_reason`] over a whole list or group (abandoned accounts left out, as [`bulk_targets`]).
fn bulk_by_reason<'a>(
    list: List,
    items: impl IntoIterator<Item = &'a HealthItemView>,
) -> Vec<(&'static str, Vec<RotationTarget>)> {
    by_reason(list, items.into_iter().filter(|i| !i.abandoned))
}

fn add(
    s: &mut State,
    batches: Vec<(&'static str, Vec<RotationTarget>)>,
    then: Then,
) -> Effect<Msg> {
    if s.adding.is_some() {
        return Effect::None;
    }
    s.add_failures.clear();
    s.add_error = None;
    let chunks: Vec<(&'static str, Vec<RotationTarget>)> = batches
        .iter()
        .flat_map(|(reason, targets)| targets.chunks(MAX_BULK).map(move |c| (*reason, c.to_vec())))
        .collect();
    if chunks.is_empty() {
        return match then {
            Then::Queue => Effect::Navigate(Route::Rotation),
            Then::Stay => Effect::None,
        };
    }
    s.adding = Some(AddJob {
        then,
        pending: chunks.len(),
        saved: 0,
        failed: Vec::new(),
        error: None,
    });
    let vault_id = vault(s);
    chunks.into_iter().fold(Effect::None, |e, (reason, items)| {
        e.and(Effect::call(
            Request::HealthAddToQueue {
                vault_id: vault_id.clone(),
                items,
                reason: reason.to_owned(),
            },
            Msg::Added,
        ))
    })
}

/// "Added 3 to the rotation queue."
pub fn added_text(n: usize) -> String {
    format!("Added {n} to the rotation queue.")
}

/// "Couldn't add 2: Mail (changed in the meantime), Bank (already at another step)." (at most
/// five named).
pub fn failures_text(failures: &[(String, String)]) -> String {
    let named: Vec<String> = failures
        .iter()
        .take(5)
        .map(|(t, c)| format!("{t} ({})", refusal(c)))
        .collect();
    let more = failures.len().saturating_sub(5);
    let tail = if more > 0 {
        format!(", and {more} more")
    } else {
        String::new()
    };
    format!(
        "Couldn't add {}: {}{tail}.",
        failures.len(),
        named.join(", ")
    )
}

fn finish_add(s: &mut State, job: AddJob) -> Effect<Msg> {
    let title = |id: &str| {
        s.report
            .as_ref()
            .and_then(|r| r.items.iter().find(|i| i.item_id == id))
            .and_then(|i| i.title.clone())
            .unwrap_or_else(|| id.to_owned())
    };
    let failures: Vec<(String, String)> = job
        .failed
        .iter()
        .map(|f| (title(&f.item_id), f.code.clone()))
        .collect();
    let mut e = Effect::None;
    if job.saved > 0 {
        e = e.and(Effect::Notify(Toast::safe(added_text(job.saved))));
    }
    let nothing_failed = failures.is_empty() && job.error.is_none();
    if job.then == Then::Queue && (job.saved > 0 || nothing_failed) {
        // The screen is left: what went wrong goes in a toast.
        if !failures.is_empty() {
            e = e.and(Effect::Notify(Toast::danger(failures_text(&failures))));
        }
        if let Some(err) = job.error {
            e = e.and(Effect::Notify(Toast::danger(err)));
        }
        return e.and(Effect::Navigate(Route::Rotation));
    }
    s.add_failures = failures;
    s.add_error = job.error;
    e.and(reload(s))
}

/// Update.
pub fn update(s: &mut State, m: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    match m {
        Msg::Reload => return reload(s),
        Msg::Loaded(o) => {
            s.loading = false;
            match o {
                Ok(r) => match &*r {
                    Reply::Health(v) => {
                        s.report = Some(v.clone());
                        s.error = None;
                        clamp_row(s);
                    }
                    _ => {
                        s.error =
                            Some("Something went wrong: an unexpected answer. Try again.".into())
                    }
                },
                Err(e) if e.is_cancel() => {}
                Err(e) => s.error = Some(e.text()),
            }
            if s.reload_pending {
                return load(s);
            }
        }
        Msg::Open(l) => {
            s.list = Some(l);
            s.row = None;
            s.focus = Focus::Card(card_index(l));
        }
        Msg::Back => back(s),
        Msg::StartLeaked => {
            let Some(r) = &s.report else {
                return Effect::None;
            };
            let leaked = rows(r, List::Leaked);
            if leaked.is_empty() {
                return Effect::None;
            }
            let b = bulk_by_reason(List::Leaked, leaked);
            return add(s, b, Then::Queue);
        }
        Msg::AddRow(id) => {
            let (Some(r), Some(l)) = (&s.report, s.list) else {
                return Effect::None;
            };
            let b = by_reason(l, r.items.iter().filter(|i| i.item_id == id));
            return add(s, b, Then::Stay);
        }
        Msg::AddList => {
            let (Some(r), Some(l)) = (&s.report, s.list) else {
                return Effect::None;
            };
            let b = bulk_by_reason(l, rows(r, l));
            return add(s, b, Then::Stay);
        }
        Msg::AddGroup(g) => {
            let Some(r) = &s.report else {
                return Effect::None;
            };
            let b = groups(r)
                .into_iter()
                .find(|(id, _)| *id == Some(g))
                .map(|(_, m)| bulk_by_reason(List::Reused, m))
                .unwrap_or_default();
            return add(s, b, Then::Stay);
        }
        Msg::Added(o) => {
            let Some(job) = s.adding.as_mut() else {
                return Effect::None;
            };
            job.pending = job.pending.saturating_sub(1);
            match o {
                Ok(r) => match &*r {
                    Reply::RotationBulkResult { saved, failed } => {
                        job.saved += saved.len();
                        job.failed.extend(failed.iter().cloned());
                    }
                    _ => {
                        job.error =
                            Some("Something went wrong: an unexpected answer. Try again.".into())
                    }
                },
                Err(e) => job.error = Some(e.text()),
            }
            if job.pending == 0
                && let Some(job) = s.adding.take()
            {
                return finish_add(s, job);
            }
        }
        Msg::CheckNow => {
            if s.checking {
                return Effect::None;
            }
            s.checking = true;
            return Effect::call(Request::HealthCheckNow { vault_id: vault(s) }, Msg::Checked);
        }
        Msg::Checked(o) => {
            s.checking = false;
            match o {
                Ok(_) => return reload(s),
                Err(e) if e.is_cancel() => {}
                Err(e) => return Effect::Notify(Toast::danger(e.text())),
            }
        }
        Msg::QueueLoaded(o) => {
            s.queue_loading = false;
            s.queue = match o.as_deref() {
                Ok(Reply::RotationQueue(q)) => Some(QueueSummary {
                    vault_id: q.vault_id.clone(),
                    progress: q.progress.clone(),
                    discovery: q.discovery.clone(),
                }),
                // Never blocks the health view: the summary is just left out.
                _ => None,
            };
            if s.queue_reload_pending {
                return load_queue(s, ctx);
            }
        }
        Msg::OpenItem(id) => return Effect::OpenItem(id),
        Msg::DismissFailures => {
            s.add_failures.clear();
            s.add_error = None;
        }
    }
    Effect::None
}

fn card_index(l: List) -> usize {
    List::ALL.iter().position(|x| *x == l).unwrap_or(0)
}

fn back(s: &mut State) {
    if let Some(l) = s.list.take() {
        s.focus = Focus::Card(card_index(l));
        s.row = None;
    }
}

fn clamp_row(s: &mut State) {
    let n = match (&s.report, s.list) {
        (Some(r), Some(l)) => rows(r, l).len(),
        _ => 0,
    };
    s.row = s.row.filter(|_| n > 0).map(|i| i.min(n - 1));
}

/// A daemon event: the report changed (HIBP progress, a rotation, an item edit).
pub fn on_event(s: &mut State, ev: &Event, ctx: &Ctx<'_>) -> Effect<Msg> {
    let ours = |v: &str| s.report.as_ref().is_none_or(|r| r.vault_id == v);
    match ev {
        Event::HealthUpdated {
            vault_id,
            checked_at,
            check,
        } if ours(vault_id) => {
            // Shown at once; the reload brings the findings.
            if let Some(r) = s.report.as_mut() {
                r.checked_at = *checked_at;
                r.check = check.clone();
            }
            reload(s)
        }
        Event::RotationChanged { vault_id } if ours(vault_id) => {
            reload(s).and(reload_queue(s, ctx))
        }
        Event::ItemsChanged => reload(s),
        _ => Effect::None,
    }
}

/// The screen's own keys: arrows move the focus, Enter acts on it. Never inside a text field
/// (there is none here) or with a modifier (the app's Ctrl shortcuts).
pub fn on_key(
    s: &mut State,
    key: &Key,
    mods: Modifiers,
    captured: bool,
    ctx: &Ctx<'_>,
) -> Option<Effect<Msg>> {
    if captured || mods.control() || mods.alt() || mods.logo() {
        return None;
    }
    let Key::Named(k) = key else {
        return None;
    };
    match s.list {
        None => {
            let next = match (k, s.focus) {
                (Named::ArrowRight, Focus::Card(i)) => Focus::Card((i + 1).min(4)),
                (Named::ArrowLeft, Focus::Card(i)) => Focus::Card(i.saturating_sub(1)),
                (Named::ArrowDown, Focus::Card(_)) => Focus::Start,
                (Named::ArrowUp, Focus::Start) => Focus::Card(0),
                (Named::ArrowLeft | Named::ArrowRight | Named::ArrowUp | Named::ArrowDown, f) => f,
                (Named::Enter, Focus::Card(i)) => {
                    return Some(update(s, Msg::Open(List::ALL[i]), ctx));
                }
                (Named::Enter, Focus::Start) => return Some(update(s, Msg::StartLeaked, ctx)),
                _ => return None,
            };
            s.focus = next;
            Some(Effect::None)
        }
        Some(l) => {
            let n = s.report.as_ref().map_or(0, |r| rows(r, l).len());
            match k {
                Named::ArrowDown if n > 0 => {
                    s.row = Some(s.row.map_or(0, |i| (i + 1).min(n - 1)));
                    Some(Effect::None)
                }
                Named::ArrowUp if n > 0 => {
                    s.row = Some(s.row.map_or(0, |i| i.saturating_sub(1)));
                    Some(Effect::None)
                }
                Named::Enter => {
                    let id = s.row.and_then(|i| {
                        s.report
                            .as_ref()
                            .and_then(|r| rows(r, l).get(i).map(|it| it.item_id.clone()))
                    });
                    Some(match id {
                        Some(id) => update(s, Msg::AddRow(id), ctx),
                        None => Effect::None,
                    })
                }
                _ => None,
            }
        }
    }
}

/// Escape: from a list back to the overview; on the overview, closes the failure banner.
pub fn escape(s: &mut State, _ctx: &Ctx<'_>) -> Effect<Msg> {
    if s.list.is_some() {
        back(s);
    } else {
        s.add_failures.clear();
        s.add_error = None;
    }
    Effect::None
}

// --- text ----------------------------------------------------------------------------------------

/// "checked 2 min ago" from the last full check's time; "not checked yet" without one.
pub fn checked_ago(checked_at: Option<u64>, now_ms: i64) -> String {
    let Some(t) = checked_at else {
        return "not checked yet".into();
    };
    let t = i64::try_from(t).unwrap_or(i64::MAX);
    let secs = (now_ms - t).max(0) / 1000;
    let (m, h, d) = (secs / 60, secs / 3600, secs / 86_400);
    match () {
        _ if m < 1 => "checked just now".into(),
        _ if h < 1 => format!("checked {m} min ago"),
        _ if d < 1 => format!("checked {h} h ago"),
        _ if d == 1 => "checked yesterday".into(),
        _ if d < 31 => format!("checked {d} days ago"),
        _ => format!("checked {}", &fmt_time(t)[..10]),
    }
}

/// The header's mono line, and whether "Check now" follows it (a failed check).
pub fn eyebrow_text(r: &HealthView, now_ms: i64) -> (String, bool) {
    match &r.check {
        HealthCheckState::Running { done, total } => {
            (format!("VAULT HEALTH · checking {done}/{total}"), false)
        }
        HealthCheckState::Failed { .. } => (
            "VAULT HEALTH · couldn't check the breach lists".into(),
            true,
        ),
        HealthCheckState::Idle | HealthCheckState::Unknown => (
            format!("VAULT HEALTH · {}", checked_ago(r.checked_at, now_ms)),
            false,
        ),
    }
}

fn items(n: usize) -> String {
    if n == 1 {
        "1 item".into()
    } else {
        format!("{} items", group_count(n))
    }
}

/// "37 of 412 rotated".
pub fn progress_text(p: &RotationProgressView) -> String {
    format!(
        "{} of {} rotated",
        group_count(to_usize(p.rotated)),
        group_count(to_usize(p.total))
    )
}

/// "6 of 20 today".
pub fn today_text(p: &RotationProgressView) -> String {
    format!(
        "{} of {} today",
        group_count(to_usize(p.rotated_today)),
        group_count(to_usize(p.daily_goal))
    )
}

fn to_usize(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// The title: "{logins} items checked" on the overview; per list "Reused passwords · 18 items in
/// 6 groups" (board 19) or "Weak passwords · 41 items".
pub fn title(r: &HealthView, list: Option<List>) -> String {
    match list {
        None => format!("{} checked", items(to_usize(r.counts.logins))),
        Some(List::Reused) => {
            let g = to_usize(r.counts.reuse_groups);
            format!(
                "Reused passwords · {} in {} {}",
                items(to_usize(r.counts.reused)),
                group_count(g),
                if g == 1 { "group" } else { "groups" }
            )
        }
        Some(l) => format!("{} · {}", l.noun(), items(rows(r, l).len())),
    }
}

/// The leaked list's split (owner Q5): "12 items · 4 in a breach list · 9 imported from a plain
/// file" (one item can be both).
pub fn leaked_split(r: &HealthView) -> String {
    let c = &r.counts;
    format!(
        "{} · {} in a breach list · {} imported from a plain file",
        items(rows(r, List::Leaked).len()),
        group_count(to_usize(c.breached)),
        group_count(to_usize(c.leaked)),
    )
}

/// The leaked list's footer when some logins have no breach result.
pub fn unchecked_note(c: &HealthCountsView) -> Option<String> {
    (c.breach_unchecked > 0).then(|| {
        format!(
            "{} not checked against breach lists. Sensitive items are always left out of the \
             check.",
            items(to_usize(c.breach_unchecked))
        )
    })
}

/// The reused list's note (board 19).
pub const REUSE_NOTE: &str = "Grouped by shared password, compared on this computer only. The \
                              server never learns which items match.";

/// "Fix in this order" (board 19).
pub const FIX_ORDER: &str = "1 · Leaked first: someone may already have them. 2 · Reused: one \
                             leak opens all of them. 3 · Missing 2FA on email and banking. Weak \
                             and old follow from rotating.";

// --- view ----------------------------------------------------------------------------------------

/// View.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let Some(r) = &s.report else {
        let block = match &s.error {
            Some(e) => error_with_reload(e, !s.loading),
            None => parts::skeleton_card(),
        };
        return parts::pane(
            v3::eyebrow_header(v3::eyebrow("VAULT HEALTH").into(), "Vault health", vec![]),
            vec![block],
        );
    };
    let mut blocks: Vec<Element<'a, Msg>> = Vec::new();
    if let Some(e) = &s.error {
        blocks.push(error_with_reload(e, !s.loading));
    }
    if !s.add_failures.is_empty() || s.add_error.is_some() {
        let mut body = String::new();
        if !s.add_failures.is_empty() {
            body.push_str(&failures_text(&s.add_failures));
        }
        if let Some(e) = &s.add_error {
            if !body.is_empty() {
                body.push(' ');
            }
            body.push_str(e);
        }
        blocks.push(ui::banner(
            Tone::Danger,
            "",
            body,
            Some(ui::banner_link("Dismiss", Tone::Danger, Some(Msg::DismissFailures)).into()),
        ));
    }
    match s.list {
        None => overview(s, r, &mut blocks),
        Some(l) => list_view(s, r, l, &mut blocks),
    }
    parts::pane(header(s, r, ctx), blocks)
}

fn error_with_reload(e: &str, idle: bool) -> Element<'_, Msg> {
    ui::banner(
        Tone::Danger,
        "",
        e,
        Some(
            ui::button(
                "Reload",
                ButtonKind::Secondary,
                ButtonSize::Small,
                None,
                idle.then_some(Msg::Reload),
            )
            .into(),
        ),
    )
}

fn header<'a>(s: &'a State, r: &'a HealthView, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let (line, check_now) = eyebrow_text(r, ctx.now_ms);
    let mut eyebrow = row![v3::eyebrow(line)]
        .spacing(space::XS)
        .align_y(Alignment::Center);
    if check_now {
        eyebrow = eyebrow.push(v3::eyebrow("·"));
        eyebrow = eyebrow.push(ui::link(
            "Check now",
            (!s.checking).then_some(Msg::CheckNow),
        ));
    }
    let actions = match s.list {
        None => vec![],
        Some(_) => vec![parts::button(
            "Back",
            ButtonKind::Ghost,
            Some("Esc"),
            Some(Msg::Back),
        )],
    };
    v3::eyebrow_header(eyebrow.into(), title(r, s.list), actions)
}

/// "•••• 4242 · 08/2028" of a card in the "Cards" section.
fn card_line(c: &ExpiringCardView) -> String {
    let date = format!("{:02}/{}", c.exp_month, c.exp_year);
    if c.last4.is_empty() {
        date
    } else {
        format!("•••• {} · {date}", c.last4)
    }
}

fn overview<'a>(s: &'a State, r: &'a HealthView, blocks: &mut Vec<Element<'a, Msg>>) {
    let mut cards = row![].spacing(space::M).width(Length::Fill);
    for (i, l) in List::ALL.into_iter().enumerate() {
        let n = l.count(r);
        cards = cards.push(
            iced::widget::container(v3::finding_card(
                v3::card_look(l.weight(), n),
                l.label(),
                group_count(to_usize(n)),
                l.detail(),
                s.focus == Focus::Card(i),
                Some(Msg::Open(l)),
            ))
            .width(Length::FillPortion(1)),
        );
    }
    blocks.push(cards.into());
    let leaked = !rows(r, List::Leaked).is_empty();
    let start: Element<'a, Msg> = if s.adding.as_ref().is_some_and(|j| j.then == Then::Queue) {
        ui::button_busy("Adding…", ButtonKind::Primary, ButtonSize::Regular, 0.0).into()
    } else {
        parts::button(
            "Start with leaked",
            ButtonKind::Primary,
            Some("Enter"),
            (leaked && s.adding.is_none()).then_some(Msg::StartLeaked),
        )
    };
    blocks.push(v3::fix_box(
        "Fix in this order",
        FIX_ORDER,
        v3::focus_ring(start, s.focus == Focus::Start),
    ));
    if !r.cards.is_empty() {
        let rows = r
            .cards
            .iter()
            .map(|c| {
                let tag = if c.expired {
                    ui::tag(Tone::Attention, "Expired")
                } else {
                    ui::tag(Tone::Info, "Expires soon")
                };
                v3::item_row(
                    &c.title,
                    None,
                    vec![tag],
                    Some(
                        row![
                            ui::mono_caption(card_line(c)),
                            ui::button(
                                "Open item",
                                ButtonKind::Ghost,
                                ButtonSize::Small,
                                None,
                                Some(Msg::OpenItem(c.item_id.clone())),
                            ),
                        ]
                        .spacing(space::S)
                        .align_y(Alignment::Center)
                        .into(),
                    ),
                    false,
                    false,
                )
            })
            .collect();
        blocks.push(parts::section("Cards", None, parts::rows_card(rows)));
    }
    if let Some(q) = s.queue.as_ref().filter(|q| q.vault_id == r.vault_id) {
        blocks.push(parts::section(
            "Rotation",
            None,
            ui::card(
                column![
                    row![
                        ui::body(progress_text(&q.progress)).font(pvault_ui::fonts::ui_medium()),
                        ui::mono_caption(today_text(&q.progress)),
                    ]
                    .spacing(space::M)
                    .align_y(Alignment::Center),
                ]
                .push(discovery_line(&q.discovery).map(ui::caption))
                .spacing(space::S),
            ),
        ));
    }
}

fn row_tags(it: &HealthItemView, list: List, focused: bool) -> Vec<Element<'_, Msg>> {
    // On the focused row's selection fill the tags follow it (Signal: dark on cream).
    let tag = |tone, word| {
        if focused {
            ui::tag_on_selection(tone, word)
        } else {
            ui::tag(tone, word)
        }
    };
    let mut t = Vec::new();
    if list == List::Leaked {
        if it.findings.iter().any(|f| f == "breached") {
            t.push(tag(Tone::Attention, "in a breach list"));
        }
        if it.findings.iter().any(|f| f == "leaked") {
            t.push(tag(Tone::Attention, "imported from a plain file"));
        }
    }
    if it.abandoned {
        t.push(tag(Tone::Info, "Abandoned · low priority"));
    }
    t
}

fn item_row<'a>(
    s: &'a State,
    it: &'a HealthItemView,
    list: List,
    index: usize,
) -> Element<'a, Msg> {
    let focused = s.row == Some(index);
    let action: Option<Element<'a, Msg>> = if it.in_queue {
        Some(if focused {
            ui::tag_on_selection(Tone::Info, "In queue")
        } else {
            ui::tag(Tone::Info, "In queue")
        })
    } else if it.revision.is_some() {
        let b = ui::button(
            "Add to rotation queue",
            ButtonKind::Ghost,
            ButtonSize::Small,
            None,
            s.adding.is_none().then(|| Msg::AddRow(it.item_id.clone())),
        );
        Some(if focused {
            b.style(pvault_ui::style::button_on_selection(ButtonKind::Ghost))
                .into()
        } else {
            b.into()
        })
    } else {
        None
    };
    let open = ui::button(
        "Open item",
        ButtonKind::Ghost,
        ButtonSize::Small,
        None,
        Some(Msg::OpenItem(it.item_id.clone())),
    );
    let open: Element<'a, Msg> = if focused {
        open.style(pvault_ui::style::button_on_selection(ButtonKind::Ghost))
            .into()
    } else {
        open.into()
    };
    let action = Some(
        row![open]
            .push(action)
            .spacing(space::S)
            .align_y(Alignment::Center)
            .into(),
    );
    v3::item_row(
        it.title.as_deref().unwrap_or("(no title)"),
        it.host.as_deref(),
        row_tags(it, list, focused),
        action,
        focused,
        it.abandoned,
    )
}

fn list_view<'a>(s: &'a State, r: &'a HealthView, l: List, blocks: &mut Vec<Element<'a, Msg>>) {
    let idle = s.adding.is_none();
    if l == List::Reused {
        let mut index = 0;
        let mut c = column![].spacing(space::M);
        let gs = groups(r);
        if gs.is_empty() {
            c = c.push(parts::rows_card(vec![parts::row_44(ui::muted(
                "No items in this list.",
            ))]));
        }
        for (gid, members) in gs {
            let n = members.len();
            let action = gid.map(|g| {
                ui::button(
                    format!("Rotate these {n}"),
                    ButtonKind::Primary,
                    ButtonSize::Small,
                    None,
                    (idle && !bulk_targets(members.iter().copied()).is_empty())
                        .then_some(Msg::AddGroup(g)),
                )
                .into()
            });
            let heading = match gid {
                Some(_) => format!("Shared by {n} items"),
                None => format!("Reused, no group listed · {}", items(n)),
            };
            let rows: Vec<Element<'a, Msg>> = members
                .into_iter()
                .map(|it| {
                    let e = item_row(s, it, l, index);
                    index += 1;
                    e
                })
                .collect();
            c = c.push(v3::group_card(
                Some((Glyph::Triangle, color::attention())),
                heading,
                action,
                rows,
            ));
        }
        c = c.push(ui::caption(REUSE_NOTE));
        blocks.push(c.into());
        return;
    }
    let list = rows(r, l);
    let n_add = bulk_targets(list.iter().copied()).len();
    let add_label = if n_add == 0 {
        "Add to rotation queue".to_owned()
    } else {
        format!("Add {} to rotation queue", group_count(n_add))
    };
    let add: Element<'a, Msg> = ui::button(
        add_label,
        ButtonKind::Secondary,
        ButtonSize::Small,
        None,
        (idle && n_add > 0).then_some(Msg::AddList),
    )
    .into();
    let heading = if l == List::Leaked {
        leaked_split(r)
    } else {
        items(list.len())
    };
    let rows: Vec<Element<'a, Msg>> = if list.is_empty() {
        vec![parts::row_44(ui::muted("No items in this list."))]
    } else {
        list.iter()
            .enumerate()
            .map(|(i, it)| item_row(s, it, l, i))
            .collect()
    };
    let mut c = column![v3::group_card(None, heading, Some(add), rows)].spacing(space::M);
    if l == List::Leaked
        && let Some(note) = unchecked_note(&r.counts)
    {
        c = c.push(ui::caption(note));
    }
    blocks.push(c.into());
}

// --- local day -----------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use crate::screens::test_support::status;
    use pvault_native::ipc::{
        ErrorCode, ReuseGroupView, RotationQueueView, RotationSaved, SessionState,
    };

    fn ctx(st: &pvault_native::ipc::SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "x",
            now_ms: 10_000_000,
            daemon_version: None,
            lock_reason: None,
        }
    }

    fn item(id: &str, findings: &[&str]) -> HealthItemView {
        HealthItemView {
            vault_id: "v".into(),
            item_id: id.into(),
            revision: Some(3),
            title: Some(format!("T-{id}")),
            host: Some(format!("{id}.example.com")),
            findings: findings.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        }
    }

    fn card(title: &str, exp_month: u8, expired: bool) -> ExpiringCardView {
        ExpiringCardView {
            item_id: title.into(),
            title: title.into(),
            last4: "4242".into(),
            exp_month,
            exp_year: 2028,
            expired,
        }
    }

    #[test]
    fn a_card_line_has_the_last_four_and_the_date() {
        let mut c = card("Bank card", 8, false);
        assert_eq!(card_line(&c), "•••• 4242 · 08/2028");
        c.last4 = String::new();
        assert_eq!(card_line(&c), "08/2028");
    }

    fn report() -> HealthView {
        let mut abandoned = item("ab", &["breached"]);
        abandoned.abandoned = true;
        let mut queued = item("q", &["leaked"]);
        queued.in_queue = true;
        let mut r1 = item("r1", &["reused", "weak"]);
        r1.reuse_group = Some(1);
        let mut r2 = item("r2", &["reused"]);
        r2.reuse_group = Some(1);
        HealthView {
            vault_id: "v".into(),
            counts: HealthCountsView {
                logins: 412,
                leaked: 2,
                breached: 2,
                reused: 2,
                reuse_groups: 1,
                weak: 1,
                old: 1,
                missing_2fa: 0,
                abandoned: 1,
                breach_unchecked: 3,
                password_age_unknown: 0,
            },
            items: vec![
                abandoned,
                item("b", &["breached", "leaked"]),
                queued,
                item("c", &["breached", "old"]),
                r1,
                r2,
            ],
            reuse_groups: vec![ReuseGroupView {
                id: 1,
                members: vec!["r1".into(), "r2".into()],
            }],
            cards: vec![card("Old card", 7, true), card("Bank card", 8, false)],
            checked_at: Some(10_000_000 - 120_000),
            check: HealthCheckState::Idle,
        }
    }

    /// Answers every call of `e` with `f(request)`.
    fn answer_all(e: Effect<Msg>, f: &dyn Fn(&Request) -> Outcome) -> Vec<Msg> {
        match e {
            Effect::Call { request, on_reply } => vec![on_reply(f(&request))],
            Effect::Batch(v) => v.into_iter().flat_map(|e| answer_all(e, f)).collect(),
            _ => Vec::new(),
        }
    }

    fn queue_view() -> RotationQueueView {
        RotationQueueView {
            vault_id: "v".into(),
            progress: RotationProgressView {
                rotated: 37,
                total: 412,
                rotated_today: 6,
                daily_goal: 20,
                ..Default::default()
            },
            discovery: DiscoverySummaryView {
                learned: 3,
                quirks: 12,
                well_known: 40,
                heuristics: 9,
                by_hand: 2,
                median_locating_ms: Some(65_000),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn answers(r: &Request) -> Outcome {
        match r {
            Request::HealthReport { .. } => ok(Reply::Health(report())),
            Request::RotationQueue { .. } => ok(Reply::RotationQueue(queue_view())),
            _ => ok(Reply::Ok),
        }
    }

    fn loaded(c: &Ctx<'_>) -> State {
        let (mut s, e) = enter(c);
        match e.request_list().as_slice() {
            [
                Request::HealthReport { vault_id: None },
                Request::RotationQueue {
                    vault_id: None,
                    day_start_ms,
                },
            ] => {
                let d = i64::try_from(*day_start_ms).unwrap();
                assert!(
                    d <= c.now_ms && c.now_ms - d < 26 * 3_600_000,
                    "local midnight"
                );
            }
            other => panic!("{other:?}"),
        }
        for m in answer_all(e, &answers) {
            update(&mut s, m, c);
        }
        s
    }

    fn bulk_of(e: &Effect<Msg>) -> Vec<(Vec<String>, String)> {
        e.request_list()
            .into_iter()
            .filter_map(|r| match r {
                Request::HealthAddToQueue {
                    vault_id,
                    items,
                    reason,
                } => {
                    assert_eq!(vault_id.as_deref(), Some("v"));
                    Some((
                        items.iter().map(|t| t.item_id.clone()).collect(),
                        reason.clone(),
                    ))
                }
                _ => None,
            })
            .collect()
    }

    fn bulk_ok(saved: &[&str], failed: &[(&str, &str)]) -> Outcome {
        ok(Reply::RotationBulkResult {
            saved: saved
                .iter()
                .map(|i| RotationSaved {
                    item_id: (*i).into(),
                    revision: 4,
                })
                .collect(),
            failed: failed
                .iter()
                .map(|(i, c)| RotationFailed {
                    item_id: (*i).into(),
                    code: (*c).into(),
                })
                .collect(),
        })
    }

    #[test]
    fn lists_merge_leaked_group_reused_and_put_abandoned_last() {
        let r = report();
        assert_eq!(List::Leaked.count(&r), 4, "each item once");
        let of = |l| {
            rows(&r, l)
                .iter()
                .map(|i| i.item_id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(of(List::Leaked), ["b", "q", "c", "ab"]);
        assert_eq!(of(List::Reused), ["r1", "r2"]);
        assert_eq!(of(List::Weak), ["r1"]);
        assert_eq!(of(List::Old), ["c"]);
        assert!(of(List::Missing2fa).is_empty());
        let t: Vec<String> = bulk_targets(rows(&r, List::Leaked))
            .into_iter()
            .map(|t| t.item_id)
            .collect();
        assert_eq!(t, ["b", "c"], "queued and abandoned are left out of bulk");
        assert_eq!(
            List::ALL.map(List::reason),
            ["breached", "reused", "weak", "manual", "manual"]
        );
    }

    #[test]
    fn header_texts_follow_the_check_state() {
        let mut r = report();
        let now = 10_000_000;
        assert_eq!(
            eyebrow_text(&r, now),
            ("VAULT HEALTH · checked 2 min ago".into(), false)
        );
        r.check = HealthCheckState::Running {
            done: 40,
            total: 412,
        };
        assert_eq!(eyebrow_text(&r, now).0, "VAULT HEALTH · checking 40/412");
        r.check = HealthCheckState::Failed {
            code: "hibp_unavailable".into(),
        };
        assert_eq!(
            eyebrow_text(&r, now),
            (
                "VAULT HEALTH · couldn't check the breach lists".into(),
                true
            )
        );
        assert_eq!(checked_ago(None, now), "not checked yet");
        assert_eq!(checked_ago(Some(10_000_000), now), "checked just now");
        assert_eq!(title(&r, None), "412 items checked");
        assert_eq!(
            title(&r, Some(List::Reused)),
            "Reused passwords · 2 items in 1 group"
        );
        assert_eq!(title(&r, Some(List::Weak)), "Weak passwords · 1 item");
        assert_eq!(
            leaked_split(&r),
            "4 items · 2 in a breach list · 2 imported from a plain file"
        );
        assert!(
            unchecked_note(&r.counts)
                .unwrap()
                .starts_with("3 items not checked")
        );
        r.counts.breach_unchecked = 0;
        assert_eq!(unchecked_note(&r.counts), None);
    }

    #[test]
    fn start_with_leaked_flags_as_breached_then_opens_the_queue() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        // Enter on the overview = the default focus, "Start with leaked".
        let e = on_key(
            &mut s,
            &Key::Named(Named::Enter),
            Modifiers::empty(),
            false,
            &c,
        )
        .unwrap();
        assert_eq!(
            bulk_of(&e),
            [(vec!["b".into(), "c".into()], "breached".into())]
        );
        assert!(s.adding.is_some());
        let after = update(&mut s, e.answer(bulk_ok(&["b", "c"], &[])).unwrap(), &c);
        assert_eq!(after.navigation(), Some(Route::Rotation));
        assert!(s.adding.is_none());
    }

    #[test]
    fn start_with_leaked_stays_when_everything_failed() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        let e = update(&mut s, Msg::StartLeaked, &c);
        let after = update(
            &mut s,
            e.answer(bulk_ok(&[], &[("b", "conflict"), ("c", "not_found")]))
                .unwrap(),
            &c,
        );
        assert_eq!(after.navigation(), None);
        assert_eq!(after.requests(), ["health_report"], "reloads");
        assert_eq!(
            failures_text(&s.add_failures),
            "Couldn't add 2: T-b (changed in the meantime), T-c (no longer there)."
        );
        escape(&mut s, &c);
        assert!(s.add_failures.is_empty());
    }

    #[test]
    fn rows_groups_and_lists_send_their_reason() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        update(&mut s, Msg::Open(List::Weak), &c);
        let e = update(&mut s, Msg::AddRow("r1".into()), &c);
        assert_eq!(bulk_of(&e), [(vec!["r1".into()], "weak".into())]);
        update(&mut s, e.answer(bulk_ok(&["r1"], &[])).unwrap(), &c);
        update(&mut s, Msg::Open(List::Reused), &c);
        let e = update(&mut s, Msg::AddGroup(1), &c);
        assert_eq!(
            bulk_of(&e),
            [(vec!["r1".into(), "r2".into()], "reused".into())]
        );
        update(
            &mut s,
            e.answer(bulk_ok(&["r1"], &[("r2", "wrong_rotation_state")]))
                .unwrap(),
            &c,
        );
        assert_eq!(
            s.add_failures,
            [("T-r2".to_owned(), "wrong_rotation_state".to_owned())]
        );
        update(&mut s, Msg::Open(List::Old), &c);
        let e = update(&mut s, Msg::AddList, &c);
        assert_eq!(bulk_of(&e), [(vec!["c".into()], "manual".into())]);
        // A queued row sends nothing.
        s.adding = None;
        update(&mut s, Msg::Open(List::Leaked), &c);
        assert!(
            update(&mut s, Msg::AddRow("q".into()), &c)
                .requests()
                .is_empty()
        );
        // An abandoned one still can, per row.
        let e = update(&mut s, Msg::AddRow("ab".into()), &c);
        assert_eq!(bulk_of(&e), [(vec!["ab".into()], "breached".into())]);
    }

    #[test]
    fn a_whole_call_error_is_reported_and_long_lists_are_chunked() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        update(&mut s, Msg::Open(List::Old), &c);
        let e = update(&mut s, Msg::AddList, &c);
        update(
            &mut s,
            e.answer(Err(UiError::with_code(ErrorCode::Locked, "locked")))
                .unwrap(),
            &c,
        );
        assert_eq!(s.add_error.as_deref(), Some("The vault is locked."));
        let mut r = report();
        r.items = (0..1001)
            .map(|i| item(&format!("o{i}"), &["old"]))
            .collect();
        s.report = Some(r);
        s.add_error = None;
        let e = update(&mut s, Msg::AddList, &c);
        let calls = bulk_of(&e);
        assert_eq!(
            calls.iter().map(|(v, _)| v.len()).collect::<Vec<_>>(),
            [500, 500, 1]
        );
        assert_eq!(s.adding.as_ref().unwrap().pending, 3);
    }

    #[test]
    fn keys_move_focus_open_lists_and_escape_returns() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        let key =
            |s: &mut State, k: Named| on_key(s, &Key::Named(k), Modifiers::empty(), false, &c);
        assert_eq!(s.focus, Focus::Start);
        key(&mut s, Named::ArrowUp);
        assert_eq!(s.focus, Focus::Card(0));
        key(&mut s, Named::ArrowRight);
        key(&mut s, Named::ArrowRight);
        assert_eq!(s.focus, Focus::Card(2));
        key(&mut s, Named::Enter);
        assert_eq!(s.list, Some(List::Weak));
        key(&mut s, Named::ArrowDown);
        assert_eq!(s.row, Some(0));
        let e = key(&mut s, Named::Enter).unwrap();
        assert_eq!(bulk_of(&e), [(vec!["r1".into()], "weak".into())]);
        escape(&mut s, &c);
        assert_eq!(s.list, None);
        assert_eq!(s.focus, Focus::Card(2), "back on the card it came from");
        // Captured keys and Ctrl chords belong to others.
        assert!(
            on_key(
                &mut s,
                &Key::Named(Named::Enter),
                Modifiers::empty(),
                true,
                &c
            )
            .is_none()
        );
        assert!(
            on_key(
                &mut s,
                &Key::Named(Named::Enter),
                Modifiers::CTRL,
                false,
                &c
            )
            .is_none()
        );
        assert!(key(&mut s, Named::Tab).is_none());
    }

    #[test]
    fn events_reload_once_and_check_now_asks_the_daemon() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        let ev = Event::HealthUpdated {
            vault_id: "v".into(),
            checked_at: Some(1),
            check: HealthCheckState::Running { done: 1, total: 9 },
        };
        let e = on_event(&mut s, &ev, &c);
        assert_eq!(e.requests(), ["health_report"]);
        assert_eq!(
            s.report.as_ref().unwrap().check,
            HealthCheckState::Running { done: 1, total: 9 }
        );
        // A second event while loading waits for the answer, then loads once more.
        assert!(on_event(&mut s, &ev, &c).requests().is_empty());
        let again = update(&mut s, e.answer(ok(Reply::Health(report()))).unwrap(), &c);
        assert_eq!(again.requests(), ["health_report"]);
        s.loading = false;
        let other = Event::RotationChanged {
            vault_id: "someone-else".into(),
        };
        assert!(on_event(&mut s, &other, &c).requests().is_empty());
        let e = update(&mut s, Msg::CheckNow, &c);
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::HealthCheckNow { vault_id: Some(v) }] if v == "v"
        ));
        assert!(
            update(&mut s, Msg::CheckNow, &c).requests().is_empty(),
            "one at a time"
        );
        let after = update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert_eq!(after.requests(), ["health_report"]);
    }

    #[test]
    fn queue_summary_is_read_only_and_never_blocks() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        let q = s.queue.clone().expect("summary");
        assert_eq!(progress_text(&q.progress), "37 of 412 rotated");
        assert_eq!(today_text(&q.progress), "6 of 20 today");
        // RotationChanged reloads both; a failed queue answer drops the summary only.
        let e = on_event(
            &mut s,
            &Event::RotationChanged {
                vault_id: "v".into(),
            },
            &c,
        );
        assert_eq!(e.requests(), ["health_report", "rotation_queue"]);
        for m in answer_all(e, &|r| match r {
            Request::RotationQueue { .. } => Err(UiError::with_code(ErrorCode::Locked, "locked")),
            r => answers(r),
        }) {
            update(&mut s, m, &c);
        }
        assert!(s.queue.is_none());
        assert!(s.report.is_some() && s.error.is_none(), "health unaffected");
        let _ = view(&s, &c);
        // HealthUpdated doesn't ask the queue.
        let e = on_event(
            &mut s,
            &Event::HealthUpdated {
                vault_id: "v".into(),
                checked_at: None,
                check: HealthCheckState::Idle,
            },
            &c,
        );
        assert_eq!(e.requests(), ["health_report"]);
        // A second RotationChanged while the queue is out waits for it.
        s.loading = false;
        let ev = Event::RotationChanged {
            vault_id: "v".into(),
        };
        s.queue_loading = true;
        assert_eq!(on_event(&mut s, &ev, &c).requests(), ["health_report"]);
        let again = update(
            &mut s,
            Msg::QueueLoaded(ok(Reply::RotationQueue(queue_view()))),
            &c,
        );
        assert_eq!(again.requests(), ["rotation_queue"]);
    }

    #[test]
    fn rows_open_their_item() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        let e = update(&mut s, Msg::OpenItem("b".into()), &c);
        assert!(matches!(e, Effect::OpenItem(ref id) if id == "b"));
    }

    #[test]
    fn imported_only_items_are_manual_not_breached() {
        // L5: the merged leaked list flags `breached` only for breach-list items.
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let mut s = loaded(&c);
        s.report
            .as_mut()
            .unwrap()
            .items
            .push(item("imp", &["leaked"]));
        let r = s.report.as_ref().unwrap();
        let imp = r.items.iter().find(|i| i.item_id == "imp").unwrap();
        let b = r.items.iter().find(|i| i.item_id == "b").unwrap();
        assert_eq!(item_reason(List::Leaked, imp), "manual");
        assert_eq!(item_reason(List::Leaked, b), "breached");
        assert_eq!(item_reason(List::Weak, imp), "weak");
        // Start with leaked: one call per reason; navigate only after both, failures merged.
        let e = update(&mut s, Msg::StartLeaked, &c);
        assert_eq!(
            bulk_of(&e),
            [
                (vec!["b".into(), "c".into()], "breached".into()),
                (vec!["imp".into()], "manual".into())
            ]
        );
        let mut msgs = answer_all(e, &|r| match r {
            Request::HealthAddToQueue { reason, .. } if reason == "breached" => {
                bulk_ok(&["b"], &[("c", "conflict")])
            }
            _ => bulk_ok(&[], &[("imp", "not_found")]),
        });
        let second = msgs.pop().unwrap();
        let first = update(&mut s, msgs.pop().unwrap(), &c);
        assert_eq!(first.navigation(), None, "waits for the second answer");
        assert_eq!(s.adding.as_ref().unwrap().pending, 1);
        let after = update(&mut s, second, &c);
        assert_eq!(after.navigation(), Some(Route::Rotation));
        // Some saved → navigates; the merged failures went to a toast.
        assert!(
            after.has("Couldn't add 2: T-c (changed in the meantime), T-imp (no longer there).")
        );
        // Per row and per list.
        s.adding = None;
        update(&mut s, Msg::Open(List::Leaked), &c);
        let e = update(&mut s, Msg::AddRow("imp".into()), &c);
        assert_eq!(bulk_of(&e), [(vec!["imp".into()], "manual".into())]);
        s.adding = None;
        let e = update(&mut s, Msg::AddList, &c);
        assert_eq!(
            bulk_of(&e).into_iter().map(|(_, r)| r).collect::<Vec<_>>(),
            ["breached", "manual"]
        );
    }

    #[test]
    fn every_state_draws() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        let _ = view(&s, &c);
        s.error = Some("x".into());
        let _ = view(&s, &c);
        let mut s = loaded(&c);
        let _ = view(&s, &c);
        s.add_failures = vec![("a".into(), "conflict".into())];
        s.report.as_mut().unwrap().check = HealthCheckState::Failed { code: "x".into() };
        let _ = view(&s, &c);
        for l in List::ALL {
            update(&mut s, Msg::Open(l), &c);
            s.row = Some(0);
            let _ = view(&s, &c);
        }
    }
}
