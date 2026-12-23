//! Rotation queue (board 19 R-Rotation, the Queue screens; docs/PHASE6-UI-HANDOFF.md "Queue
//! screen", PHASE6-IPC §1, §4, §6).
//!
//! The screen asks the daemon for the queue (`RotationQueue`, again on `RotationChanged`) and
//! drives one card at a time: open the change page in the paired extension, generate (or type)
//! the candidate, and record the outcome. **It never triggers a fill and never sees a password**:
//! step 3 is a status line (the browser's job), and no reply here carries one.
//! The only secret is a password the owner types by hand ("Type a password instead"), kept in a
//! [`SecretInput`] (wiped on drop) tied to the item the form was opened for, and sent with
//! `RotationSaveTypedCandidate` for that item only. It is kept after a Network, Note or Cancelled
//! error so Retry can resend it; it is dropped on success, Esc, a breach refusal
//! (`candidate_breached`), a change of the card's item and leaving the screen.
//! D24 sensitive items: the daemon asks for the master password in its own prompt (the app's
//! prompt layer); this screen only shows a refusal.
//!
//! * [`model`]: the pure decisions (which entry, which step, every sentence from the data).
//! * [`localday`]: the owner's local midnight for `day_start_ms`.
//! * `view`: drawing.

pub mod localday;
pub mod model;
mod view;

use std::collections::{BTreeMap, BTreeSet};

use iced::Element;
use iced::keyboard::{Key, Modifiers, key::Named};
use pvault_native::ipc::{
    ErrorCode, Event, Reply, Request, RotationAction, RotationCandidateView, RotationEntryView,
    RotationPlanStep, RotationQueueView, RotationTarget, SecretField,
};

use self::model::{Preset, Stage};
use super::{Ctx, Route};
use crate::ipc::{Effect, Outcome, UiError};
use crate::secret_input::SecretInput;
use crate::widgets::Toast;

/// The typed-password field.
pub const TYPED_INPUT: &str = "rotation-typed";
/// The daily-goal field.
pub const GOAL_INPUT: &str = "rotation-goal";
/// The learned-URL field.
pub const URL_INPUT: &str = "rotation-url";
/// `RotationBulk` takes at most this many items.
pub const MAX_BULK: usize = 500;
/// How long a copied change-page URL stays on the clipboard (D22's default).
const COPY_CLEAR_SECS: u32 = 30;

/// A running call.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// `RotationOpen` for an item.
    Open(String),
    /// `RotationGenerate` for an item.
    Generate(String),
    /// `RotationSaveTypedCandidate` for an item.
    Typed(String),
    /// `RotationAction` on an item.
    Action(String, RotationAction),
    /// `RotationBulk`.
    Bulk,
    /// `SetRotationDailyGoal`.
    Goal,
}

/// An open menu (drawn inline under the control that opened it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Menu {
    /// Skip for now: day / week / month / never.
    Skip,
    /// Account closed: closed / abandoned.
    Closed,
    /// The daily goal.
    Goal,
    /// Triage: skip the selection.
    BulkSkip,
    /// Triage: account closed for the selection.
    BulkClosed,
    /// Triage: a category for the selection.
    BulkCategory,
    /// Triage: one item's category override.
    Category(String),
}

/// What the card says under step 2 after a failed generate / typed password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    /// The breach check couldn't run: nothing saved, retry (`typed`: the typed form's Save).
    Network {
        /// It was a typed password.
        typed: bool,
    },
    /// The generator can't meet the rules (`below_floor`, …): presets or type one.
    Policy(String),
    /// The owner said the site refused the candidate: a stricter preset or type one.
    Refused,
    /// The typed password is in a breach list (no override).
    Breached,
    /// Anything else, as the daemon said it.
    Note(String),
}

/// The screen's state.
#[derive(Debug, Default)]
pub struct State {
    /// The queue, once loaded.
    pub queue: Option<RotationQueueView>,
    /// The local midnight the queue was asked for.
    pub day_start_ms: u64,
    /// The local zone's offset (dates in the waiting list).
    pub offset_ms: i64,
    /// A queue load is running.
    pub loading: bool,
    /// A change arrived during a load: load once more.
    pub stale: bool,
    /// The running call.
    pub busy: Option<Op>,
    /// The page's error banner.
    pub error: Option<String>,
    /// The entry the owner picked for the card (else the first ready one).
    pub picked: Option<String>,
    /// The card item's discovery plan.
    pub plan: Option<(String, Vec<RotationPlanStep>)>,
    /// The plan being loaded for this item.
    pub plan_loading: Option<String>,
    /// Items opened with "Open" in this window.
    pub opened: BTreeSet<String>,
    /// The item whose "Open" found no paired extension.
    pub not_connected: Option<String>,
    /// The last candidate saved here (no password: length and bits).
    pub candidate: Option<(String, RotationCandidateView)>,
    /// Step 2's problem, for an item.
    pub issue: Option<(String, Issue)>,
    /// "Type a password instead" is open: the item it was opened for and the value (wiped on
    /// drop). Kept after a Network, Note or Cancelled error so Retry works; dropped on success,
    /// Esc, a breach refusal, a card change and leaving the screen.
    pub typing: Option<(String, SecretInput)>,
    /// Keys are ignored until then (ms): a reload just put another item on the card, so a key
    /// meant for the one the owner saw doesn't act on the new one.
    pub keys_held_until_ms: i64,
    /// The open menu.
    pub menu: Option<Menu>,
    /// The daily-goal field.
    pub goal_text: String,
    /// "Keep going" after the daily goal.
    pub keep_going: bool,
    /// D37: a pinned item was rotated (its title): update its copies elsewhere.
    pub reminder: Option<String>,
    /// Items whose reuse group shrank since the last load (§3.2 "your group partner was
    /// rotated").
    pub partners: BTreeSet<String>,
    /// Reuse-group sizes at the last load.
    pub group_sizes: BTreeMap<String, u64>,
    /// The Waiting section is open.
    pub waiting_open: bool,
    /// The Needs you section is open.
    pub needs_open: bool,
    /// The "Never ask again" section is open.
    pub never_open: bool,
    /// The "Change several at once" section is open.
    pub triage_open: bool,
    /// The item another screen asked to be opened at, until the queue is loaded.
    pub goto: Option<String>,
    /// Where that item is, when it isn't on the card.
    pub note: Option<String>,
    /// Triage selection.
    pub selected: BTreeSet<String>,
    /// `(item, text)` while editing a learned change URL.
    pub url_edit: Option<(String, String)>,
    /// The item whose learned URL is on another host (the warning).
    pub url_warning: Option<String>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// The queue answer.
    Loaded(Outcome),
    /// A plan answer for an item.
    Plan(String, Outcome),
    /// A call's answer.
    Reply(Op, Outcome),
    /// Reload the queue.
    Reload,
    /// Put this ready entry on the card.
    Pick(String),
    /// Open the queue at this item, wherever it is in it.
    GoTo(String),
    /// Show the item itself.
    OpenItem(String),
    /// Close the note about the asked-for item.
    DismissNote,
    /// Step 1: Open (the card item it was drawn for).
    Open(String),
    /// Copy the change page's URL (no extension connected).
    CopyUrl(String),
    /// Step 2: Generate (also "Retry"), for the card item it was drawn for.
    Generate(String),
    /// Open "Type a password instead".
    TypeInstead,
    /// The typed password.
    Typed(SecretInput),
    /// Save the typed password.
    SaveTyped,
    /// Close the typed form.
    CancelTyped,
    /// Save a generator preset on the item, then generate.
    Preset(String, Preset),
    /// Step 4: Rotated.
    Rotated(String),
    /// Open (or close, if open) a menu.
    Menu(Menu),
    /// Close the menu.
    CloseMenu,
    /// Skip the card item (`day`, `week`, `month`, `never`).
    Skip(String, String),
    /// Account closed for the card item (`closed`, `abandoned`).
    Closed(String, String),
    /// Site broken.
    SiteBroken(String),
    /// "The site refused it".
    Refused(String),
    /// Dismiss a sub-task of the card item.
    Dismiss(String, String),
    /// An unconfirmed change: which password works (`current`, `candidate`).
    Resolve(String, String),
    /// An unconfirmed change was never submitted: abandon.
    NeverSubmitted(String),
    /// Open / close Waiting.
    ToggleWaiting,
    /// Open / close Needs you.
    ToggleNeeds,
    /// Open / close "Never ask again".
    ToggleNever,
    /// A "Never ask again" item: ask again from tomorrow.
    AskAgain(String),
    /// Open / close Triage.
    ToggleTriage,
    /// Needs you: try again (`Start`).
    TryAgain(String),
    /// Triage: select or unselect.
    Select(String, bool),
    /// Triage: select every listed entry (up to 500).
    SelectAll,
    /// Triage: clear the selection.
    ClearSelection,
    /// Triage: one action on the selection.
    Bulk(RotationAction),
    /// Pin (root account) or unpin one item.
    Pin(String, bool),
    /// One item's category override (`None` = automatic).
    SetCategory(String, Option<String>),
    /// Edit an item's learned change URL.
    EditUrl(String),
    /// URL text.
    UrlText(String),
    /// Save the URL.
    SaveUrl,
    /// Clear the item's learned URL.
    ClearUrl(String),
    /// Goal text.
    GoalText(String),
    /// Save the goal.
    SaveGoal,
    /// "Keep going" after the goal.
    KeepGoing,
    /// "Done for today".
    DoneForToday,
    /// Close the D37 reminder.
    DismissReminder,
}

/// Opens the screen: loads the queue for the owner's day.
pub fn enter(ctx: &Ctx<'_>) -> (State, Effect<Msg>) {
    // The zone is read once per entry; reloads reuse the day and the offset.
    let (day_start_ms, offset_ms) = localday::local_day(ctx.now_ms);
    let mut s = State {
        day_start_ms,
        offset_ms,
        ..State::default()
    };
    let e = load(&mut s);
    (s, e)
}

/// The queue request, for the app's sidebar count while this screen is closed.
pub fn queue_call<M: Send + 'static>(
    now_ms: i64,
    done: impl FnOnce(Outcome) -> M + Send + 'static,
) -> Effect<M> {
    Effect::call(
        Request::RotationQueue {
            vault_id: None,
            day_start_ms: localday::local_day(now_ms).0,
        },
        done,
    )
}

pub use model::queue_count;

/// Shows the asked-for item: on the card if it is ready, else its section opens and a note says
/// where it is.
fn go_to_asked(s: &mut State) {
    let Some(q) = &s.queue else {
        return;
    };
    let Some(id) = s.goto.take() else {
        return;
    };
    s.note = None;
    if q.ready.iter().any(|e| e.item_id == id) {
        s.picked = Some(id);
        // The day's goal would hide the card.
        s.keep_going = true;
        return;
    }
    s.note = Some(match model::entry(q, &id) {
        Some(e) if model::never(e) => {
            s.never_open = true;
            format!("{} is set to never ask again. See the list below.", e.title)
        }
        Some(e) if q.needs_you.iter().any(|n| n.item_id == id) => {
            s.needs_open = true;
            format!("{} needs you. See the list below.", e.title)
        }
        Some(e) => {
            s.waiting_open = true;
            format!(
                "{} is waiting. {}.",
                e.title,
                model::waiting_note(e, s.offset_ms)
            )
        }
        None => "That item isn't in the queue any more.".into(),
    });
}

/// The sidebar's count, once the queue is loaded.
pub fn sidebar_count(s: &State) -> Option<usize> {
    s.queue.as_ref().map(model::queue_count)
}

fn load(s: &mut State) -> Effect<Msg> {
    if s.loading {
        s.stale = true;
        return Effect::None;
    }
    s.loading = true;
    Effect::call(
        Request::RotationQueue {
            vault_id: None,
            day_start_ms: s.day_start_ms,
        },
        Msg::Loaded,
    )
}

/// The card's item id.
pub fn card_id(s: &State) -> Option<&str> {
    let q = s.queue.as_ref()?;
    model::card_entry(q, s.picked.as_deref()).map(|e| e.item_id.as_str())
}

/// The card's step.
pub fn card_stage(s: &State) -> Option<Stage> {
    let q = s.queue.as_ref()?;
    let e = model::card_entry(q, s.picked.as_deref())?;
    Some(model::stage(e, opened(s, &e.item_id)))
}

fn opened(s: &State, id: &str) -> bool {
    s.opened.contains(id) || s.not_connected.as_deref() == Some(id)
}

fn revision(s: &State, id: &str) -> Option<u64> {
    model::entry(s.queue.as_ref()?, id).map(|e| e.revision)
}

/// The plan for the card item, if it isn't there or on its way.
fn plan_if_needed(s: &mut State) -> Effect<Msg> {
    let Some(id) = card_id(s).map(str::to_owned) else {
        return Effect::None;
    };
    if s.plan.as_ref().is_some_and(|(p, _)| *p == id) || s.plan_loading.as_deref() == Some(&id) {
        return Effect::None;
    }
    s.plan_loading = Some(id.clone());
    let item = id.clone();
    Effect::call(
        Request::RotationDiscoveryPlan {
            vault_id: None,
            item_id: id,
        },
        move |o| Msg::Plan(item, o),
    )
}

fn act(s: &mut State, id: &str, action: RotationAction) -> Effect<Msg> {
    if s.busy.is_some() {
        return Effect::None;
    }
    let Some(base_revision) = revision(s, id) else {
        return Effect::None;
    };
    s.menu = None;
    s.error = None;
    let op = Op::Action(id.to_owned(), action.clone());
    s.busy = Some(op.clone());
    Effect::call(
        Request::RotationAction {
            vault_id: None,
            item_id: id.to_owned(),
            base_revision,
            action,
        },
        move |o| Msg::Reply(op, o),
    )
}

/// The message was built for the item that is still on the card (M2: a reload may have put
/// another one there since).
fn card_is(s: &State, id: &str) -> bool {
    card_id(s) == Some(id)
}

/// [`card_is`], and the card entry passes `ok`.
fn card_entry_is(s: &State, id: &str, ok: fn(&RotationEntryView) -> bool) -> bool {
    card_is(s, id)
        && s.queue
            .as_ref()
            .and_then(|q| model::entry(q, id))
            .is_some_and(ok)
}

fn generate(s: &mut State, id: String, base_revision: u64) -> Effect<Msg> {
    s.error = None;
    s.issue = None;
    s.menu = None;
    let op = Op::Generate(id.clone());
    s.busy = Some(op.clone());
    Effect::call(
        Request::RotationGenerate {
            vault_id: None,
            item_id: id,
            base_revision,
            origin: None,
        },
        move |o| Msg::Reply(op, o),
    )
}

/// The page's sentence for a refused action.
fn err_text(e: &UiError) -> String {
    match e.code {
        Some(ErrorCode::Rotation) => format!("Not possible now: {}.", model::refusal(&e.message)),
        Some(ErrorCode::Conflict) => {
            "The item changed in the meantime. The queue was refreshed; try again.".into()
        }
        _ => e.text(),
    }
}

/// The issue a failed generate / typed password leaves on step 2.
fn issue_of(e: &UiError, typed: bool) -> Issue {
    match e.code {
        Some(ErrorCode::Network) => Issue::Network { typed },
        Some(ErrorCode::Rotation) if e.message == "candidate_breached" => Issue::Breached,
        Some(ErrorCode::Rotation) if model::is_policy_code(&e.message) => {
            Issue::Policy(e.message.clone())
        }
        _ => Issue::Note(err_text(e)),
    }
}

fn forget_item(s: &mut State, id: &str) {
    if s.picked.as_deref() == Some(id) {
        s.picked = None;
    }
    s.opened.remove(id);
    if s.not_connected.as_deref() == Some(id) {
        s.not_connected = None;
    }
    if s.candidate.as_ref().is_some_and(|(c, _)| c == id) {
        s.candidate = None;
    }
    if s.issue.as_ref().is_some_and(|(c, _)| c == id) {
        s.issue = None;
    }
    s.partners.remove(id);
    if s.typing.as_ref().is_some_and(|(t, _)| t == id) {
        s.typing = None;
    }
}

/// How long keys wait after a reload changed the card (the next frame shows the new one).
pub const KEY_HOLD_MS: i64 = 1_000;

fn on_loaded(s: &mut State, q: RotationQueueView, now_ms: i64) {
    let before = card_id(s).map(str::to_owned);
    let all = || q.ready.iter().chain(&q.waiting).chain(&q.needs_you);
    for e in all() {
        if let Some(prev) = s.group_sizes.get(&e.item_id)
            && e.reuse_group_size < *prev
        {
            s.partners.insert(e.item_id.clone());
        }
    }
    s.group_sizes = all()
        .map(|e| (e.item_id.clone(), e.reuse_group_size))
        .collect();
    // Only what the list shows (not what is set to "Never ask again").
    s.selected
        .retain(|id| model::active(&q).any(|e| e.item_id == *id));
    s.partners.retain(|id| all().any(|e| e.item_id == *id));
    if s.goal_text.is_empty() {
        s.goal_text = q.progress.daily_goal.to_string();
    }
    s.queue = Some(q);
    if before.is_some() && card_id(s) != before.as_deref() {
        // M2: another item is on the card. Nothing typed or opened for the old one may act on
        // the new one: drop the typed password (wiped), close menus and the URL field, and hold
        // keys until the new card is on screen.
        s.typing = None;
        s.menu = None;
        s.url_edit = None;
        s.keys_held_until_ms = now_ms + KEY_HOLD_MS;
    }
}

/// Update.
pub fn update(s: &mut State, m: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    match m {
        Msg::Loaded(o) => {
            s.loading = false;
            match o {
                Ok(r) => {
                    if let Reply::RotationQueue(q) = &*r {
                        on_loaded(s, q.clone(), ctx.now_ms);
                        go_to_asked(s);
                    }
                }
                Err(e) => s.error = Some(e.text()),
            }
            if s.stale {
                s.stale = false;
                return load(s);
            }
            return plan_if_needed(s);
        }
        Msg::Plan(id, o) => {
            if s.plan_loading.as_deref() == Some(&id) {
                s.plan_loading = None;
            }
            if let Ok(r) = o
                && let Reply::RotationPlan { steps } = &*r
            {
                s.plan = Some((id, steps.clone()));
            }
            return plan_if_needed(s);
        }
        Msg::Reply(op, o) => {
            s.busy = None;
            return on_reply(s, op, o);
        }
        Msg::Reload => {
            s.error = None;
            return load(s);
        }
        Msg::Pick(id) => {
            s.picked = Some(id);
            s.menu = None;
            s.url_edit = None;
            s.typing = None;
            return plan_if_needed(s);
        }
        Msg::GoTo(id) => {
            s.goto = Some(id);
            s.menu = None;
            s.url_edit = None;
            s.typing = None;
            go_to_asked(s);
            return if s.queue.is_some() {
                plan_if_needed(s)
            } else {
                Effect::None
            };
        }
        Msg::OpenItem(id) => return Effect::OpenItem(id),
        Msg::DismissNote => s.note = None,
        Msg::Open(id) => {
            if s.busy.is_some() || !card_is(s, &id) {
                return Effect::None;
            }
            s.error = None;
            let op = Op::Open(id.clone());
            s.busy = Some(op.clone());
            return Effect::call(
                Request::RotationOpen {
                    vault_id: None,
                    item_id: id,
                    step: None,
                },
                move |o| Msg::Reply(op, o),
            );
        }
        Msg::CopyUrl(url) => {
            return Effect::Copy {
                value: SecretField::from_str_copy(&url),
                clear_after_seconds: COPY_CLEAR_SECS,
            }
            .and(Effect::Notify(Toast::safe("Link copied.")));
        }
        Msg::Generate(id) => {
            if s.busy.is_some() || !card_is(s, &id) {
                return Effect::None;
            }
            let Some(rev) = revision(s, &id) else {
                return Effect::None;
            };
            return generate(s, id, rev);
        }
        Msg::TypeInstead => {
            let Some(id) = card_id(s).map(str::to_owned) else {
                return Effect::None;
            };
            s.typing = Some((id, SecretInput::default()));
            s.menu = None;
            return Effect::Focus(TYPED_INPUT);
        }
        Msg::Typed(v) => {
            if let Some((_, t)) = s.typing.as_mut() {
                *t = v;
            }
        }
        Msg::SaveTyped => {
            if s.busy.is_some() {
                return Effect::None;
            }
            // The form's own item, and only while it is still the card (M2).
            let Some((id, value)) = s.typing.clone().filter(|(_, v)| !v.is_empty()) else {
                return Effect::None;
            };
            if !card_is(s, &id) {
                s.typing = None;
                return Effect::None;
            }
            let Some(base_revision) = revision(s, &id) else {
                return Effect::None;
            };
            s.error = None;
            s.issue = None;
            let op = Op::Typed(id.clone());
            s.busy = Some(op.clone());
            return Effect::call(
                Request::RotationSaveTypedCandidate {
                    vault_id: None,
                    item_id: id,
                    base_revision,
                    password: value.to_field(),
                },
                move |o| Msg::Reply(op, o),
            );
        }
        Msg::CancelTyped => s.typing = None,
        Msg::Preset(id, p) => {
            if card_is(s, &id) {
                return act(s, &id, RotationAction::SetGeneratorPolicy(Some(p.policy())));
            }
        }
        Msg::Rotated(id) => {
            if card_is(s, &id) && card_stage(s) == Some(Stage::Confirm) {
                return act(s, &id, RotationAction::Confirm);
            }
        }
        Msg::Menu(m) => {
            s.menu = if s.menu.as_ref() == Some(&m) {
                None
            } else {
                Some(m)
            };
            if s.menu == Some(Menu::Goal) {
                if let Some(q) = &s.queue {
                    s.goal_text = q.progress.daily_goal.to_string();
                }
                return Effect::Focus(GOAL_INPUT);
            }
        }
        Msg::CloseMenu => s.menu = None,
        // L2: core refuses skip / closed / site broken once the candidate was submitted
        // (`unresolved_candidate`); they are offered only before that.
        Msg::Skip(id, snooze) => {
            if card_entry_is(s, &id, model::can_leave) {
                return act(s, &id, RotationAction::Skip { snooze });
            }
        }
        Msg::Closed(id, reason) => {
            if card_entry_is(s, &id, model::can_leave) {
                return act(s, &id, RotationAction::AccountClosed { reason });
            }
        }
        Msg::SiteBroken(id) => {
            if card_entry_is(s, &id, model::can_mark_broken) {
                return act(s, &id, RotationAction::SiteBroken);
            }
        }
        Msg::Refused(id) => {
            if card_is(s, &id) && card_stage(s) == Some(Stage::Confirm) {
                return act(s, &id, RotationAction::RejectCandidate);
            }
        }
        Msg::Dismiss(id, subtask) => {
            if card_is(s, &id) {
                return act(s, &id, RotationAction::DismissSubtask { subtask });
            }
        }
        Msg::Resolve(id, works) => {
            return act(s, &id, RotationAction::ResolveUnconfirmed { works });
        }
        Msg::NeverSubmitted(id) => {
            let ok = s
                .queue
                .as_ref()
                .and_then(|q| model::entry(q, &id))
                .is_some_and(model::can_abandon);
            if ok {
                return act(s, &id, RotationAction::Abandon);
            }
        }
        Msg::ToggleWaiting => s.waiting_open = !s.waiting_open,
        Msg::ToggleNeeds => s.needs_open = !s.needs_open,
        Msg::ToggleNever => s.never_open = !s.never_open,
        // Core has no "ask again now" for a skipped item; a day is its shortest wait.
        Msg::AskAgain(id) => {
            return act(
                s,
                &id,
                RotationAction::Skip {
                    snooze: "day".into(),
                },
            );
        }
        Msg::ToggleTriage => s.triage_open = !s.triage_open,
        Msg::TryAgain(id) => return act(s, &id, RotationAction::Start),
        Msg::Select(id, on) => {
            if on {
                if s.selected.len() < MAX_BULK {
                    s.selected.insert(id);
                }
            } else {
                s.selected.remove(&id);
            }
        }
        Msg::SelectAll => {
            if let Some(q) = &s.queue {
                s.selected = model::active(q)
                    .take(MAX_BULK)
                    .map(|e| e.item_id.clone())
                    .collect();
            }
        }
        Msg::ClearSelection => {
            s.selected.clear();
            s.menu = None;
        }
        Msg::Bulk(action) => return bulk(s, action),
        Msg::Pin(id, on) => return act(s, &id, RotationAction::Pin(on)),
        Msg::SetCategory(id, c) => return act(s, &id, RotationAction::SetCategory(c)),
        Msg::EditUrl(id) => {
            let start = s
                .plan
                .as_ref()
                .filter(|(p, _)| *p == id)
                .and_then(|(_, steps)| model::learned_url(steps))
                .unwrap_or_default()
                .to_owned();
            s.url_edit = Some((id, start));
            s.menu = None;
            return Effect::Focus(URL_INPUT);
        }
        Msg::UrlText(t) => {
            if let Some((_, v)) = s.url_edit.as_mut() {
                *v = t;
            }
        }
        Msg::SaveUrl => {
            if let Some((id, v)) = s.url_edit.clone() {
                let v = v.trim().to_owned();
                if v.is_empty() {
                    return Effect::None;
                }
                return act(s, &id, RotationAction::SetChangeUrl(Some(v)));
            }
        }
        Msg::ClearUrl(id) => return act(s, &id, RotationAction::SetChangeUrl(None)),
        Msg::GoalText(t) => s.goal_text = t,
        Msg::SaveGoal => {
            if s.busy.is_some() {
                return Effect::None;
            }
            let Some(goal) = model::parse_goal(&s.goal_text) else {
                return Effect::None;
            };
            s.busy = Some(Op::Goal);
            s.error = None;
            return Effect::call(
                Request::SetRotationDailyGoal {
                    vault_id: None,
                    goal,
                },
                |o| Msg::Reply(Op::Goal, o),
            );
        }
        Msg::KeepGoing => s.keep_going = true,
        Msg::DoneForToday => return Effect::Navigate(Route::Items),
        Msg::DismissReminder => s.reminder = None,
    }
    Effect::None
}

fn bulk(s: &mut State, action: RotationAction) -> Effect<Msg> {
    if s.busy.is_some() || s.selected.is_empty() || !action.is_bulk() {
        return Effect::None;
    }
    let Some(q) = &s.queue else {
        return Effect::None;
    };
    let items: Vec<RotationTarget> = s
        .selected
        .iter()
        .filter_map(|id| model::entry(q, id))
        .take(MAX_BULK)
        .map(|e| RotationTarget {
            item_id: e.item_id.clone(),
            base_revision: e.revision,
        })
        .collect();
    if items.is_empty() {
        return Effect::None;
    }
    s.menu = None;
    s.error = None;
    s.busy = Some(Op::Bulk);
    Effect::call(
        Request::RotationBulk {
            vault_id: None,
            items,
            action,
        },
        |o| Msg::Reply(Op::Bulk, o),
    )
}

fn on_reply(s: &mut State, op: Op, o: Outcome) -> Effect<Msg> {
    match (op, o) {
        (_, Err(e)) if e.is_cancel() => Effect::None,
        (Op::Open(id), Ok(_)) => {
            s.opened.insert(id);
            s.not_connected = None;
            Effect::None
        }
        (Op::Open(id), Err(e)) if e.code == Some(ErrorCode::ExtensionNotConnected) => {
            s.not_connected = Some(id);
            Effect::None
        }
        (Op::Generate(id) | Op::Typed(id), Ok(r)) => {
            if let Reply::RotationCandidate(v) = &*r {
                s.candidate = Some((id, v.clone()));
            }
            s.typing = None;
            s.issue = None;
            load(s)
        }
        (Op::Generate(id), Err(e)) => {
            let reload = e.code == Some(ErrorCode::Conflict);
            s.issue = Some((id, issue_of(&e, false)));
            if reload { load(s) } else { Effect::None }
        }
        (Op::Typed(id), Err(e)) => {
            let reload = e.code == Some(ErrorCode::Conflict);
            let issue = issue_of(&e, true);
            if issue == Issue::Breached {
                // Refused with no override: the value is dropped (wiped), the field starts
                // empty for another one. Network / Note / Cancelled keep it for Retry.
                s.typing = Some((id.clone(), SecretInput::default()));
            }
            s.issue = Some((id, issue));
            if reload { load(s) } else { Effect::None }
        }
        (Op::Action(id, action), Ok(r)) => on_action_done(s, id, action, &r),
        (Op::Action(..) | Op::Bulk | Op::Goal | Op::Open(_), Err(e)) => {
            s.error = Some(err_text(&e));
            if e.code == Some(ErrorCode::Conflict) {
                load(s)
            } else {
                Effect::None
            }
        }
        (Op::Bulk, Ok(r)) => {
            let mut toast = Effect::None;
            if let Reply::RotationBulkResult { saved, failed } = &*r {
                for x in saved {
                    s.selected.remove(&x.item_id);
                }
                if !saved.is_empty() {
                    toast = Effect::Notify(Toast::safe(format!("{} updated.", saved.len())));
                }
                let codes: Vec<String> = failed.iter().map(|f| f.code.clone()).collect();
                s.error = model::failed_line(&codes);
            }
            toast.and(load(s))
        }
        (Op::Goal, Ok(_)) => {
            s.menu = None;
            Effect::Notify(Toast::safe("Daily goal saved.")).and(load(s))
        }
    }
}

fn on_action_done(s: &mut State, id: String, action: RotationAction, r: &Reply) -> Effect<Msg> {
    let entry = s.queue.as_ref().and_then(|q| model::entry(q, &id)).cloned();
    let mut e = Effect::None;
    match &action {
        RotationAction::Confirm => {
            if let Some(x) = entry.as_ref().filter(|x| x.pinned) {
                s.reminder = Some(x.title.clone());
            }
            forget_item(s, &id);
            e = Effect::Notify(Toast::safe("Rotated."));
        }
        RotationAction::ResolveUnconfirmed { .. }
        | RotationAction::Abandon
        | RotationAction::Skip { .. }
        | RotationAction::AccountClosed { .. }
        | RotationAction::SiteBroken => forget_item(s, &id),
        RotationAction::RejectCandidate => {
            s.candidate = None;
            s.issue = Some((id.clone(), Issue::Refused));
        }
        RotationAction::SetGeneratorPolicy(_) => {
            // The preset is saved: generate under it at once (handoff: "offer the presets … and
            // retry"), on the revision that holds it.
            if let Reply::ItemSaved { revision, .. } = r {
                return generate(s, id, *revision);
            }
        }
        RotationAction::SetChangeUrl(_) => {
            s.url_edit = None;
            s.url_warning = match r {
                Reply::RotationChangeUrlSaved {
                    other_host: true, ..
                } => Some(id.clone()),
                _ => None,
            };
            if s.plan.as_ref().is_some_and(|(p, _)| *p == id) {
                s.plan = None;
            }
            e = Effect::Notify(Toast::safe("Change page saved."));
        }
        _ => {}
    }
    e.and(load(s))
}

/// A daemon event: the queue changed (a rotation commit, a sync).
pub fn on_event(s: &mut State, ev: &Event, _ctx: &Ctx<'_>) -> Effect<Msg> {
    match ev {
        Event::RotationChanged { vault_id }
            if s.queue.as_ref().is_none_or(|q| q.vault_id == *vault_id) =>
        {
            load(s)
        }
        _ => Effect::None,
    }
}

/// The screen's own keys (`None`: not handled): Enter on steps 1 and 2, R / S / C / B on step 4,
/// only when no text field took the key and no menu or form is open.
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
    if s.menu.is_some() || s.typing.is_some() || s.url_edit.is_some() {
        return None;
    }
    let q = s.queue.as_ref()?;
    if model::goal_reached(q) && !s.keep_going {
        // The done panel is showing, not the card.
        return None;
    }
    let e = model::card_entry(q, s.picked.as_deref())?;
    let m = key_msg(e, card_stage(s)?, key, mods)?;
    if ctx.now_ms < s.keys_held_until_ms {
        // M2: the card just changed under the owner; this key was meant for the old one.
        return Some(Effect::None);
    }
    Some(update(s, m, ctx))
}

/// The message a key stands for on the card entry `e` at `stage` (board 19's hints): Enter =
/// Open / Generate; R = Rotated on step 4; S / C (skip, account closed) and B (site broken) only
/// where core accepts them, i.e. not once the candidate was submitted (L2).
pub fn key_msg(e: &RotationEntryView, stage: Stage, key: &Key, mods: Modifiers) -> Option<Msg> {
    let id = e.item_id.clone();
    if *key == Key::Named(Named::Enter) && !mods.shift() {
        return match stage {
            Stage::Open => Some(Msg::Open(id)),
            Stage::Generate => Some(Msg::Generate(id)),
            Stage::Fill | Stage::Confirm => None,
        };
    }
    let Key::Character(c) = key else {
        return None;
    };
    match c.to_ascii_lowercase().as_str() {
        "r" if stage == Stage::Confirm => Some(Msg::Rotated(id)),
        "s" if model::can_leave(e) => Some(Msg::Menu(Menu::Skip)),
        "c" if model::can_leave(e) => Some(Msg::Menu(Menu::Closed)),
        "b" if model::can_mark_broken(e) => Some(Msg::SiteBroken(id)),
        _ => None,
    }
}

/// Escape: the menu, then the typed form, then the URL field, then the selection.
pub fn escape(s: &mut State, _ctx: &Ctx<'_>) -> Effect<Msg> {
    if s.menu.is_some() {
        s.menu = None;
    } else if s.typing.is_some() {
        s.typing = None;
    } else if s.url_edit.is_some() {
        s.url_edit = None;
    } else {
        s.selected.clear();
    }
    Effect::None
}

/// View.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    view::view(s, ctx)
}

#[cfg(test)]
mod tests;
