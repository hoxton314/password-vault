//! Paste (D72, `docs/spec/paste.md` §4, §5.1, §6, §7.1, §8.4, §9, §10): the window's Paste view.
//!
//! A composer on top (text box, a file from the portal's dialog or dropped on the window, target,
//! lifetime, Secret, one-time, pin, title), the list below (pinned first, then newest first, as the
//! daemon sorts it), the device's paste settings at the end. Everything goes through the daemon:
//! the list holds summaries only (a 200-character preview of a text that isn't Secret); a paste's
//! whole text is asked for on a click (`PasteGet`), copies are the daemon's (`PasteCopy`, the value
//! never reaches this process), files are saved by the daemon to the path the portal's dialog
//! returned, and image previews are pixels the daemon decoded (`PastePreview`).
//!
//! **Secret** (§6): masked (`••••••`); Reveal shows it until the screen is left or 30 s pass
//! ([`REVEAL_MS`], the window's 1 s tick hides it and drops the value); never previewed (a Secret
//! image shows "Secret image" and its preview only after Reveal, with the same 30 s).
//! **Rendering** (§10): plain text only, links open on a click only (`http`/`https`), long text
//! collapsed after [`COLLAPSE_LINES`] lines, file names reduced to a safe name before the save
//! dialog sees them.
//!
//! The list follows `SessionStatus::paste_seq` and `Event::PastesChanged`: a new counter value
//! lists again. Leaving the screen (or a lock, which leaves it) drops every text, preview and the
//! composer.

mod view;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};

use iced::keyboard::{Key, Modifiers, key::Named};
use iced::widget::text_editor;
use pvault_core::text::fold;
use pvault_native::ipc::{
    DeviceView, ErrorCode, Event, PasteDraftView, PasteEntryState, PasteKind, PasteLifetime,
    PasteListView, PasteSendContent, PasteServiceState, PasteSettingsChange, PasteSettingsView,
    PasteSummary, PasteSyncLifetime, PasteTarget, Reply, Request, SecretField,
};
use pvault_ui::item_icon::IconImage;
use zeroize::Zeroizing;

use super::Ctx;
use crate::ipc::{Effect, Outcome};
use crate::portal::{self, Chosen};
use crate::widgets::Toast;

pub use view::view;

/// The list's filter field.
pub const FILTER_INPUT: &str = "pastes-filter";
/// The composer's title field.
pub const TITLE_INPUT: &str = "pastes-title";
/// The typed path (no portal: the file to send, or where to save).
pub const PATH_INPUT: &str = "pastes-path";
/// How long a revealed Secret stays shown (paste.md §6).
pub const REVEAL_MS: i64 = 30_000;
/// A shown text is collapsed after this many lines (paste.md §10).
pub const COLLAPSE_LINES: usize = 20;
/// Lines of a text's preview a list row shows.
pub const LIST_LINES: usize = 3;
/// Image previews kept at once (each at most 256 × 256 RGBA, plus scaled copies under the shared
/// `pvault_ui::item_icon::MAX_SCALED_BYTES`).
pub const MAX_PREVIEWS: usize = 40;
/// Previews asked for at once after a list.
const PREVIEW_BATCH: usize = 6;
/// How long "Pause" pauses clipboard sync (paste.md §7.1).
pub const PAUSE_SECONDS: u64 = 3600;

/// Calls whose answer the screen waits for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Op {
    /// The list.
    Load,
    /// Devices (targets).
    Devices,
    /// Settings.
    Settings,
    /// Sending.
    Send,
    /// A row action on that paste.
    Row(String),
    /// A settings change.
    SetSettings,
    /// The reset.
    Reset,
}

/// The composer (paste.md §4): what the next send will be.
pub struct Composer {
    /// The text box.
    pub text: text_editor::Content,
    /// A file to send instead of the text (absolute path; the daemon reads it).
    pub file: Option<String>,
    /// "Send to".
    pub target: PasteTarget,
    /// The lifetime shown.
    pub lifetime: PasteLifetime,
    /// The user chose the lifetime (or Secret set it): sent as chosen. Otherwise `None` goes to
    /// the daemon, so its auto-Secret rule may still apply one-time and 10 minutes (paste.md §4).
    pub lifetime_chosen: bool,
    /// Secret.
    pub secret: bool,
    /// One-time.
    pub once: bool,
    /// Pinned.
    pub pinned: bool,
    /// The optional title.
    pub title: String,
}

impl Composer {
    /// A fresh composer with the device's defaults (paste.md §9: 7 days, all devices).
    pub fn new(settings: Option<&PasteSettingsView>) -> Self {
        let d = settings.cloned().unwrap_or_default();
        Self {
            text: text_editor::Content::new(),
            file: None,
            target: d.default_target,
            lifetime: d.default_lifetime,
            lifetime_chosen: false,
            secret: false,
            once: false,
            pinned: false,
            title: String::new(),
        }
    }

    /// The Secret switch (paste.md §2): turning it on also turns one-time on and sets 10 minutes;
    /// both stay changeable. Turning it off changes nothing else.
    pub fn set_secret(&mut self, on: bool) {
        self.secret = on;
        if on {
            self.once = true;
            self.lifetime = PasteLifetime::TenMinutes;
            self.lifetime_chosen = true;
        }
    }

    /// Whether there is something to send.
    pub fn ready(&self) -> bool {
        self.file.is_some() || !self.text.text().trim().is_empty()
    }

    /// The draft to send; `None` when empty.
    pub fn draft(&self) -> Option<PasteDraftView> {
        let content = match &self.file {
            Some(path) => PasteSendContent::File { path: path.clone() },
            None => {
                let t = Zeroizing::new(self.text.text());
                if t.trim().is_empty() {
                    return None;
                }
                // The editor ends its text with a newline it added; the user's own last line
                // break is kept.
                let t = t.strip_suffix('\n').unwrap_or(&t);
                PasteSendContent::Text(SecretField::from_str_copy(t))
            }
        };
        let title = self.title.trim();
        Some(PasteDraftView {
            content,
            target: Some(self.target.clone()),
            lifetime: self.lifetime_chosen.then_some(self.lifetime),
            secret: self.secret,
            once: self.once,
            pinned: self.pinned,
            title: (!title.is_empty()).then(|| title.chars().take(256).collect()),
            page_url: None,
            toast: false,
        })
    }
}

/// A paste's whole text, shown on request (wiped on drop).
pub struct Shown {
    /// Paste id.
    pub id: String,
    /// The text.
    pub text: SecretField,
    /// When a Secret one is hidden again (ms since the epoch).
    pub until_ms: Option<i64>,
    /// Past [`COLLAPSE_LINES`] lines shown too.
    pub expanded: bool,
}

/// A revealed Secret image.
pub struct SecretPreview {
    /// Paste id.
    pub id: String,
    /// The pixels.
    pub image: IconImage,
    /// Hidden again then.
    pub until_ms: i64,
}

/// What a confirmation dialog asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    /// Delete that paste.
    Delete(String),
    /// Reset the account's pastes.
    Reset,
    /// Turn clipboard sync on (paste.md §7.1 says what it means first).
    SyncOn,
}

/// A path typed by hand (no portal answered).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathAsk {
    /// The file to send.
    Send(String),
    /// Where to save that paste.
    Save(String, String),
}

/// State.
pub struct State {
    /// The last list (`None` until the first answer).
    pub list: Option<PasteListView>,
    /// The `paste_seq` the list follows.
    pub seen_seq: Option<u64>,
    /// A change arrived while a list was being fetched: list again after it.
    pub stale: bool,
    /// Calls in flight.
    pub busy: HashSet<Op>,
    /// The last error (never content).
    pub error: Option<String>,
    /// The composer.
    pub composer: Composer,
    /// "Marked Secret: it matches a vault entry" after the last send.
    pub auto_secret: bool,
    /// The account's devices (targets).
    pub devices: Vec<DeviceView>,
    /// This device's paste settings.
    pub settings: Option<PasteSettingsView>,
    /// The list's filter.
    pub filter: String,
    /// The keyboard-selected row (an index into [`visible`]).
    pub selected: Option<usize>,
    /// The row whose secondary actions (pin, lifetime, save to vault, delete) are open.
    pub more: Option<String>,
    /// A paste's whole text, on request.
    pub shown: Option<Shown>,
    /// Image previews by paste id (not Secret ones).
    pub previews: HashMap<String, IconImage>,
    /// Previews asked for (a miss stays a miss until the list forgets the paste).
    pub asked: HashSet<String>,
    /// A revealed Secret image.
    pub secret_preview: Option<SecretPreview>,
    /// The open confirmation.
    pub confirm: Option<Confirm>,
    /// A typed path (no portal).
    pub path_ask: Option<PathAsk>,
    /// A drag-and-drop or a dialog is choosing a file.
    pub choosing: bool,
}

impl Op {
    fn row(id: &str) -> Self {
        Self::Row(id.to_owned())
    }
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// List again.
    Reload,
    /// A daemon answer.
    Reply(Op, Outcome),
    // --- composer ---
    /// The text box.
    Edit(text_editor::Action),
    /// Title.
    Title(String),
    /// "Send to".
    Target(PasteTarget),
    /// Lifetime.
    Lifetime(PasteLifetime),
    /// Secret switch.
    Secret(bool),
    /// One-time switch.
    Once(bool),
    /// Pin switch.
    Pin(bool),
    /// "Choose file…" (the portal's open dialog).
    ChooseFile,
    /// The portal answered (`Err`: no portal; type the path instead).
    FileChosen(Result<Chosen, String>),
    /// A file was dropped on the window.
    Dropped(String),
    /// Forget the chosen file.
    ClearFile,
    /// Send.
    Send,
    // --- list ---
    /// The filter.
    Filter(String),
    /// Copy (the daemon copies; a one-time paste is taken).
    Copy(String),
    /// Show a paste's whole text (Reveal for a Secret one).
    Show(String),
    /// Hide it again.
    Hide,
    /// Past 20 lines too.
    Expand,
    /// Reveal a Secret image.
    RevealImage(String),
    /// Take a one-time paste.
    Take(String),
    /// "Save as…" (the portal's save dialog).
    SaveAs(String),
    /// The save dialog answered for that paste.
    SaveChosen(String, Result<Chosen, String>),
    /// Open the paste's link (http/https only).
    OpenLink(String),
    /// Open / close a row's secondary actions.
    More(String),
    /// Pin or unpin.
    SetPinned(String, bool),
    /// Change the lifetime, from now.
    SetLifetime(String, PasteLifetime),
    /// Save to vault (a new secure note).
    SaveToVault(String),
    /// Ask before deleting.
    AskDelete(String),
    /// Ask before resetting.
    AskReset,
    /// Confirmed.
    Confirm,
    /// Closed (Esc).
    Escape,
    // --- typed path ---
    /// The typed path.
    Path(String),
    /// Use it.
    PathDone,
    // --- settings ---
    /// Change settings.
    Settings(PasteSettingsChange),
    /// Ask before turning clipboard sync on.
    AskSyncOn,
    /// Pause clipboard sync (0 = resume).
    Pause(u64),
    /// A preview arrived.
    Preview(String, Outcome),
    /// `xdg-open` ran (or couldn't).
    #[cfg_attr(not(unix), allow(dead_code))]
    Opened(Result<(), String>),
}

impl Default for State {
    fn default() -> Self {
        Self {
            list: None,
            seen_seq: None,
            stale: false,
            busy: HashSet::new(),
            error: None,
            composer: Composer::new(None),
            auto_secret: false,
            devices: Vec::new(),
            settings: None,
            filter: String::new(),
            selected: None,
            more: None,
            shown: None,
            previews: HashMap::new(),
            asked: HashSet::new(),
            secret_preview: None,
            confirm: None,
            path_ask: None,
            choosing: false,
        }
    }
}

/// Enter: the list, the devices and the settings.
pub fn enter(ctx: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State {
        seen_seq: ctx.status.paste_seq,
        ..State::default()
    };
    let e = load(&mut s)
        .and(call(&mut s, Op::Devices, Request::ListDevices))
        .and(call(&mut s, Op::Settings, Request::GetPasteSettings));
    (s, e)
}

fn call(s: &mut State, op: Op, request: Request) -> Effect<Msg> {
    s.busy.insert(op.clone());
    Effect::call(request, move |o| Msg::Reply(op, o))
}

fn load(s: &mut State) -> Effect<Msg> {
    if s.busy.contains(&Op::Load) {
        s.stale = true;
        return Effect::None;
    }
    s.stale = false;
    call(s, Op::Load, Request::PasteList)
}

/// The entries the list shows now: the daemon's order (pinned first, then newest), filtered by
/// the text the user typed (paste.md §5.1: text previews, titles, file names; case and accents
/// don't matter).
pub fn visible(s: &State) -> Vec<&PasteSummary> {
    let Some(l) = &s.list else {
        return Vec::new();
    };
    let q = fold(s.filter.trim());
    l.entries
        .iter()
        .filter(|e| q.is_empty() || matches(e, &q))
        .collect()
}

fn matches(e: &PasteSummary, q: &str) -> bool {
    [&e.preview, &e.title, &e.file_name]
        .into_iter()
        .flatten()
        .any(|t| fold(t).contains(q))
}

fn entry<'a>(s: &'a State, id: &str) -> Option<&'a PasteSummary> {
    s.list.as_ref()?.entries.iter().find(|e| e.id == id)
}

/// Whether a paste is a text paste whose whole text can be shown (opened, or taken).
pub fn is_text(e: &PasteSummary) -> bool {
    e.kind == Some(PasteKind::Text)
}

/// Whether a one-time paste still waits for a Take on this device.
pub fn needs_take(e: &PasteSummary) -> bool {
    e.one_time && !e.taken && e.state == PasteEntryState::NotOpened
}

/// Whether the daemon can copy it (text and images; a waiting one-time paste is taken by it).
pub fn copyable(e: &PasteSummary) -> bool {
    e.state != PasteEntryState::Unreadable
        && (needs_take(e) || matches!(e.kind, Some(PasteKind::Text | PasteKind::Image)))
}

/// A safe file name for the save dialog (paste.md §10): the last path component, leading dots and
/// control characters removed; empty → `paste-<date>`.
pub fn safe_name(name: Option<&str>, now_ms: i64) -> String {
    let last = name.unwrap_or("").rsplit(['/', '\\']).next().unwrap_or("");
    // Control characters, and bidi / format characters (Unicode Cf, e.g. U+202E) that would make
    // the dialog show another name or extension than the file gets.
    let clean: String = last
        .chars()
        .filter(|c| !c.is_control() && !pvault_native::ipc::text::is_format(*c))
        .collect();
    let clean = clean.trim().trim_start_matches('.').trim().to_owned();
    if clean.is_empty() {
        format!("paste-{}", crate::screens::parts::date(now_ms))
    } else {
        clean.chars().take(200).collect()
    }
}

/// An `http`/`https` URL (the whole text, trimmed) that "Open" may hand to the browser; anything
/// else isn't a link (paste.md §10).
pub fn link_target(text: &str) -> Option<&str> {
    let t = text.trim();
    let lower = t.get(..8).map(str::to_ascii_lowercase).unwrap_or_default();
    let ok = (lower.starts_with("https://") || lower.starts_with("http://"))
        && t.len() > 8
        && t.len() <= 4096
        && !t.chars().any(|c| c.is_whitespace() || c.is_control());
    ok.then_some(t)
}

/// Opens `url` in the default browser on a click (never on its own): `xdg-open` with the URL as
/// its only argument (it starts with `http`, so it can't be read as an option).
pub fn open_url<M: Send + 'static>(
    url: &str,
    done: impl Fn(Result<(), String>) -> M + Send + 'static,
) -> Effect<M> {
    #[cfg(unix)]
    {
        let url = url.to_owned();
        Effect::Task(iced::Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    // Like the clipboard tools: the system's own, never one from `$PATH`.
                    let tool = ["/usr/bin/xdg-open", "/bin/xdg-open"]
                        .into_iter()
                        .find(|p| std::path::Path::new(p).is_file())
                        .ok_or_else(|| "xdg-open isn't installed".to_owned())?;
                    std::process::Command::new(tool)
                        .arg(url)
                        .spawn()
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
            },
            done,
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = (url, done);
        Effect::Notify(Toast::info("Opening links isn't available here yet."))
    }
}

/// The settings change that turns clipboard sync on or off.
fn sync(on: bool) -> PasteSettingsChange {
    PasteSettingsChange {
        clipboard_sync: Some(on),
        ..Default::default()
    }
}

/// The window's 1 s tick: a revealed Secret is hidden (and its value dropped) after 30 s.
pub fn tick(s: &mut State, now_ms: i64) {
    if s.shown
        .as_ref()
        .and_then(|x| x.until_ms)
        .is_some_and(|t| now_ms >= t)
    {
        s.shown = None;
    }
    if s.secret_preview
        .as_ref()
        .is_some_and(|p| now_ms >= p.until_ms)
    {
        s.secret_preview = None;
    }
}

/// The previews to ask for after a list: images that aren't Secret, opened, not asked yet.
fn previews_to_ask(s: &mut State) -> Effect<Msg> {
    let Some(l) = &s.list else {
        return Effect::None;
    };
    let live: HashSet<&str> = l.entries.iter().map(|e| e.id.as_str()).collect();
    s.previews.retain(|id, _| live.contains(id.as_str()));
    s.asked.retain(|id| live.contains(id.as_str()));
    let want: Vec<String> = l
        .entries
        .iter()
        .filter(|e| {
            e.kind == Some(PasteKind::Image)
                && e.secret == Some(false)
                && e.state == PasteEntryState::Opened
        })
        .filter(|e| !s.asked.contains(&e.id))
        .take(PREVIEW_BATCH.min(MAX_PREVIEWS.saturating_sub(s.asked.len())))
        .map(|e| e.id.clone())
        .collect();
    let mut eff = Effect::None;
    for id in want {
        s.asked.insert(id.clone());
        let i = id.clone();
        eff = eff.and(Effect::call(
            Request::PastePreview {
                paste_id: id,
                reveal: false,
            },
            move |o| Msg::Preview(i, o),
        ));
    }
    eff
}

/// A daemon event: the paste list changed (its counter moved).
pub fn on_event(s: &mut State, ev: &Event, _ctx: &Ctx<'_>) -> Effect<Msg> {
    let seq = match ev {
        Event::PastesChanged { seq } => Some(*seq),
        Event::StateChanged(st) => st.paste_seq,
        _ => None,
    };
    match seq {
        Some(n) if s.seen_seq != Some(n) => {
            s.seen_seq = Some(n);
            load(s)
        }
        _ => Effect::None,
    }
}

/// Keys (keyboard-first, `docs/DESIGN-IMPLEMENTATION.md`): Ctrl+Enter sends, Ctrl+F the filter,
/// ↑/↓ move the selection, Enter copies the selected paste, Delete asks to delete it.
pub fn on_key(
    s: &mut State,
    key: &Key,
    mods: Modifiers,
    captured: bool,
    ctx: &Ctx<'_>,
) -> Option<Effect<Msg>> {
    if s.confirm.is_some() || s.path_ask.is_some() {
        return None;
    }
    if mods.control() {
        return match key {
            Key::Named(Named::Enter) => Some(update(s, Msg::Send, ctx)),
            Key::Character(c) if c.as_str() == "f" => Some(Effect::Focus(FILTER_INPUT)),
            _ => None,
        };
    }
    if captured || mods.alt() {
        return None;
    }
    let n = visible(s).len();
    match key {
        Key::Named(Named::ArrowDown) if n > 0 => {
            s.selected = Some(s.selected.map_or(0, |i| (i + 1).min(n - 1)));
            Some(Effect::None)
        }
        Key::Named(Named::ArrowUp) if n > 0 => {
            s.selected = Some(s.selected.map_or(0, |i| i.saturating_sub(1)));
            Some(Effect::None)
        }
        Key::Named(Named::Enter) => {
            let id = selected_id(s)?;
            Some(update(s, Msg::Copy(id), ctx))
        }
        Key::Named(Named::Delete) => {
            let id = selected_id(s)?;
            Some(update(s, Msg::AskDelete(id), ctx))
        }
        _ => None,
    }
}

fn selected_id(s: &State) -> Option<String> {
    let v = visible(s);
    v.get(s.selected?).map(|e| e.id.clone())
}

fn copied_toast(secs: u32) -> Toast {
    if secs > 0 {
        Toast::safe(format!("Copied. Clears in {secs} s."))
    } else {
        Toast::safe("Copied.")
    }
}

fn row_busy(s: &State, id: &str) -> bool {
    s.busy.contains(&Op::row(id))
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    match msg {
        Msg::Reload => {
            s.error = None;
            load(s)
        }
        Msg::Reply(op, o) => on_reply(s, op, o, ctx),
        Msg::Edit(a) => {
            s.composer.text.perform(a);
            Effect::None
        }
        Msg::Title(t) => {
            s.composer.title = t.chars().take(256).collect();
            Effect::None
        }
        Msg::Target(t) => {
            s.composer.target = t;
            Effect::None
        }
        Msg::Lifetime(l) => {
            s.composer.lifetime = l;
            s.composer.lifetime_chosen = true;
            Effect::None
        }
        Msg::Secret(on) => {
            s.composer.set_secret(on);
            Effect::None
        }
        Msg::Once(on) => {
            s.composer.once = on;
            Effect::None
        }
        Msg::Pin(on) => {
            s.composer.pinned = on;
            Effect::None
        }
        Msg::ChooseFile => {
            if s.choosing {
                return Effect::None;
            }
            s.choosing = true;
            Effect::Task(iced::Task::perform(
                portal::open_file("Send a file to your devices".into()),
                Msg::FileChosen,
            ))
        }
        Msg::FileChosen(r) => {
            s.choosing = false;
            match r {
                Ok(Chosen::Path(p)) => s.composer.file = Some(p),
                Ok(Chosen::Cancelled) => {}
                Err(_) => {
                    s.path_ask = Some(PathAsk::Send("~/".into()));
                    return Effect::Focus(PATH_INPUT);
                }
            }
            Effect::None
        }
        Msg::Dropped(p) => {
            if p.starts_with('/') {
                s.composer.file = Some(p);
            }
            Effect::None
        }
        Msg::ClearFile => {
            s.composer.file = None;
            Effect::None
        }
        Msg::Send => {
            if s.busy.contains(&Op::Send) {
                return Effect::None;
            }
            let Some(draft) = s.composer.draft() else {
                return Effect::None;
            };
            s.error = None;
            s.auto_secret = false;
            call(s, Op::Send, Request::PasteSend { draft })
        }
        Msg::Filter(f) => {
            s.filter = f;
            s.selected = None;
            Effect::None
        }
        Msg::Copy(id) => {
            if row_busy(s, &id) || !entry(s, &id).is_some_and(copyable) {
                return Effect::None;
            }
            call(s, Op::row(&id), Request::PasteCopy { paste_id: id })
        }
        Msg::Show(id) => {
            let Some(e) = entry(s, &id) else {
                return Effect::None;
            };
            if !is_text(e) || row_busy(s, &id) {
                return Effect::None;
            }
            let reveal = e.secret == Some(true);
            call(
                s,
                Op::row(&id),
                Request::PasteGet {
                    paste_id: id,
                    reveal,
                },
            )
        }
        Msg::Hide => {
            s.shown = None;
            s.secret_preview = None;
            Effect::None
        }
        Msg::Expand => {
            if let Some(x) = s.shown.as_mut() {
                x.expanded = !x.expanded;
            }
            Effect::None
        }
        Msg::RevealImage(id) => {
            if row_busy(s, &id) {
                return Effect::None;
            }
            s.busy.insert(Op::row(&id));
            let i = id.clone();
            Effect::call(
                Request::PastePreview {
                    paste_id: id,
                    reveal: true,
                },
                move |o| Msg::Preview(i, o),
            )
        }
        Msg::Take(id) => {
            if row_busy(s, &id) {
                return Effect::None;
            }
            call(s, Op::row(&id), Request::PasteTake { paste_id: id })
        }
        Msg::SaveAs(id) => {
            let Some(e) = entry(s, &id) else {
                return Effect::None;
            };
            let name = safe_name(e.file_name.as_deref(), ctx.now_ms);
            if s.choosing {
                return Effect::None;
            }
            s.choosing = true;
            Effect::Task(iced::Task::perform(
                portal::save_file("Save the paste".into(), name),
                move |r| Msg::SaveChosen(id.clone(), r),
            ))
        }
        Msg::SaveChosen(id, r) => {
            s.choosing = false;
            match r {
                Ok(Chosen::Path(path)) => save(s, id, path),
                Ok(Chosen::Cancelled) => Effect::None,
                Err(_) => {
                    let name = entry(s, &id)
                        .map(|e| safe_name(e.file_name.as_deref(), ctx.now_ms))
                        .unwrap_or_else(|| safe_name(None, ctx.now_ms));
                    s.path_ask = Some(PathAsk::Save(id, format!("~/Downloads/{name}")));
                    Effect::Focus(PATH_INPUT)
                }
            }
        }
        Msg::OpenLink(id) => {
            let Some(e) = entry(s, &id) else {
                return Effect::None;
            };
            if !e.link || e.secret == Some(true) {
                return Effect::None;
            }
            if let Some(u) = e.page_url.as_deref().and_then(link_target) {
                return open_url(u, Msg::Opened);
            }
            match (&e.preview, e.preview_truncated) {
                (Some(p), false) => match link_target(p) {
                    Some(u) => open_url(u, Msg::Opened),
                    None => Effect::None,
                },
                // A long URL: its whole text first, then open (`Shown` with a link opens).
                _ => {
                    let r = Request::PasteGet {
                        paste_id: id.clone(),
                        reveal: false,
                    };
                    s.busy.insert(Op::row(&id));
                    Effect::call(r, move |o| Msg::Reply(Op::Row(format!("open:{id}")), o))
                }
            }
        }
        Msg::More(id) => {
            s.more = if s.more.as_deref() == Some(id.as_str()) {
                None
            } else {
                Some(id)
            };
            Effect::None
        }
        Msg::SetPinned(id, pinned) => call(
            s,
            Op::row(&id),
            Request::PastePin {
                paste_id: id.clone(),
                pinned,
            },
        ),
        Msg::SetLifetime(id, lifetime) => call(
            s,
            Op::row(&id),
            Request::PasteSetExpiry {
                paste_id: id.clone(),
                lifetime,
            },
        ),
        Msg::SaveToVault(id) => call(
            s,
            Op::row(&id),
            Request::PasteSaveToVault {
                paste_id: id.clone(),
                vault: None,
            },
        ),
        Msg::AskDelete(id) => {
            if entry(s, &id).is_some() {
                s.confirm = Some(Confirm::Delete(id));
            }
            Effect::None
        }
        Msg::AskReset => {
            if ctx.status.connection_is_owner == Some(true) {
                s.confirm = Some(Confirm::Reset);
            }
            Effect::None
        }
        Msg::AskSyncOn => {
            s.confirm = Some(Confirm::SyncOn);
            Effect::None
        }
        Msg::Confirm => match s.confirm.take() {
            Some(Confirm::Delete(id)) => {
                s.more = None;
                call(
                    s,
                    Op::row(&id),
                    Request::PasteDelete {
                        paste_id: id.clone(),
                    },
                )
            }
            Some(Confirm::Reset) => call(s, Op::Reset, Request::PasteReset),
            Some(Confirm::SyncOn) => call(
                s,
                Op::SetSettings,
                Request::SetPasteSettings { change: sync(true) },
            ),
            None => Effect::None,
        },
        Msg::Escape => {
            if s.confirm.take().is_some() || s.path_ask.take().is_some() {
                return Effect::None;
            }
            if s.more.take().is_some() {
                return Effect::None;
            }
            if s.shown.is_some() || s.secret_preview.is_some() {
                s.shown = None;
                s.secret_preview = None;
                return Effect::None;
            }
            s.filter.clear();
            s.selected = None;
            Effect::None
        }
        Msg::Path(p) => {
            match s.path_ask.as_mut() {
                Some(PathAsk::Send(v) | PathAsk::Save(_, v)) => *v = p,
                None => {}
            }
            Effect::None
        }
        Msg::PathDone => match s.path_ask.clone() {
            Some(PathAsk::Send(raw)) => match crate::screens::items::expand_path(&raw) {
                Some(p) => {
                    s.path_ask = None;
                    s.composer.file = Some(p);
                    Effect::None
                }
                None => {
                    s.error = Some("Type an absolute path (or one starting with ~/).".into());
                    Effect::None
                }
            },
            Some(PathAsk::Save(id, raw)) => match crate::screens::items::expand_path(&raw) {
                Some(p) => {
                    s.path_ask = None;
                    save(s, id, p)
                }
                None => {
                    s.error = Some("Type an absolute path (or one starting with ~/).".into());
                    Effect::None
                }
            },
            None => Effect::None,
        },
        Msg::Opened(r) => {
            if let Err(e) = r {
                s.error = Some(format!("Couldn't open your browser: {e}"));
            }
            Effect::None
        }
        Msg::Settings(change) => call(s, Op::SetSettings, Request::SetPasteSettings { change }),
        Msg::Pause(seconds) => call(s, Op::SetSettings, Request::PasteSyncPause { seconds }),
        Msg::Preview(id, o) => {
            s.busy.remove(&Op::row(&id));
            match o.as_deref() {
                Ok(Reply::PastePreview {
                    paste_id,
                    width,
                    height,
                    rgba,
                    secret,
                }) if *paste_id == id => {
                    let img = IconImage::image_from_rgba(*width, *height, rgba.expose().to_vec());
                    match (img, secret) {
                        (Some(image), true) => {
                            s.secret_preview = Some(SecretPreview {
                                id,
                                image,
                                until_ms: ctx.now_ms + REVEAL_MS,
                            });
                        }
                        (Some(image), false) => {
                            if s.previews.len() < MAX_PREVIEWS {
                                s.previews.insert(id, image);
                            }
                        }
                        (None, _) => {}
                    }
                    previews_to_ask(s)
                }
                Err(e) if !e.is_cancel() && s.secret_preview.is_none() => {
                    // A Secret image's reveal that failed says why; a list preview just stays a
                    // file row.
                    if entry(s, &id).is_some_and(|e| e.secret == Some(true)) {
                        s.error = Some(e.text());
                    }
                    Effect::None
                }
                _ => Effect::None,
            }
        }
    }
}

fn save(s: &mut State, id: String, path: String) -> Effect<Msg> {
    call(
        s,
        Op::Row(format!("save:{id}")),
        Request::PasteSaveFile { paste_id: id, path },
    )
}

fn on_reply(s: &mut State, op: Op, o: Outcome, ctx: &Ctx<'_>) -> Effect<Msg> {
    s.busy.remove(&op);
    // The "open a long link" and "save" calls carry their own key.
    if let Op::Row(k) = &op
        && let Some(id) = k.strip_prefix("open:").or_else(|| k.strip_prefix("save:"))
    {
        s.busy.remove(&Op::row(id));
    }
    let r = match o {
        Ok(r) => r,
        Err(e) if e.is_cancel() => return Effect::None,
        Err(e) => {
            if op == Op::Load {
                s.list.get_or_insert_with(PasteListView::default);
            }
            // Windows daemons have no Paste yet: say so once, plainly.
            s.error = Some(
                if e.code == Some(ErrorCode::Unsupported) && op == Op::Load {
                    format!("Paste isn't available: {}", e.message)
                } else {
                    e.text()
                },
            );
            return if op == Op::Load && s.stale {
                load(s)
            } else {
                Effect::None
            };
        }
    };
    match (&op, &*r) {
        (Op::Load | Op::Reset, Reply::Pastes(l)) => {
            if op == Op::Reset {
                s.error = None;
            }
            s.list = Some(l.clone());
            if s.selected.is_some_and(|i| i >= visible(s).len()) {
                s.selected = None;
            }
            // A shown text or preview whose paste is gone goes too.
            if let Some(x) = &s.shown
                && entry(s, &x.id).is_none()
            {
                s.shown = None;
            }
            if let Some(x) = &s.secret_preview
                && entry(s, &x.id).is_none()
            {
                s.secret_preview = None;
            }
            let e = previews_to_ask(s);
            if s.stale {
                return e.and(load(s));
            }
            e
        }
        (Op::Devices, Reply::Devices(d)) => {
            s.devices = d.clone();
            Effect::None
        }
        (Op::Settings | Op::SetSettings, Reply::PasteSettings(v)) => {
            let first = s.settings.is_none();
            s.settings = Some(v.clone());
            if first && !s.composer.ready() {
                // The composer starts from the device's defaults once they are known.
                s.composer.target = v.default_target.clone();
                if !s.composer.lifetime_chosen {
                    s.composer.lifetime = v.default_lifetime;
                }
            }
            Effect::None
        }
        (Op::Send, Reply::PasteSent(v)) => {
            s.auto_secret = v.auto_secret;
            s.composer = Composer::new(s.settings.as_ref());
            let to = match &v.paste.target_name {
                Some(n) if v.paste.target_device_id.is_some() => format!("Sent to {n}."),
                _ if v.paste.target_device_id.is_some() => "Sent to your device.".into(),
                _ => "Sent to all your devices.".into(),
            };
            Effect::Notify(Toast::safe(to)).and(load(s))
        }
        (
            Op::Row(_),
            Reply::Copied {
                clear_after_seconds,
            },
        ) => Effect::Notify(copied_toast(*clear_after_seconds)),
        (
            Op::Row(k),
            Reply::PasteText {
                paste_id,
                text,
                secret,
            },
        ) => {
            if let Some(id) = k.strip_prefix("open:") {
                return match text.expose_str().and_then(link_target) {
                    Some(u) if id == paste_id && !secret => open_url(u, Msg::Opened),
                    _ => Effect::None,
                };
            }
            s.shown = Some(Shown {
                id: paste_id.clone(),
                text: SecretField::from_slice(text.expose()),
                until_ms: secret.then_some(ctx.now_ms + REVEAL_MS),
                expanded: false,
            });
            Effect::None
        }
        (Op::Row(_), Reply::Paste(p)) => {
            if let Some(l) = s.list.as_mut()
                && let Some(e) = l.entries.iter_mut().find(|e| e.id == p.id)
            {
                *e = p.clone();
            }
            Effect::None
        }
        (Op::Row(k), Reply::Ok) if k.starts_with("save:") => {
            Effect::Notify(Toast::safe("Saved (readable by you only)."))
        }
        (Op::Row(id), Reply::Ok) => {
            if let Some(l) = s.list.as_mut() {
                l.entries.retain(|e| e.id != *id);
            }
            if s.shown.as_ref().is_some_and(|x| x.id == *id) {
                s.shown = None;
            }
            Effect::Notify(Toast::info("Paste deleted."))
        }
        (Op::Row(_), Reply::ItemSaved { .. }) => {
            Effect::Notify(Toast::safe("Saved to the vault as a secure note."))
        }
        _ => Effect::None,
    }
}

/// The state shown above the list for the paste service (paste.md §8.1, crypto §23.5).
pub fn service_state(s: &State, ctx: &Ctx<'_>) -> PasteServiceState {
    s.list
        .as_ref()
        .map(|l| l.state)
        .or(ctx.status.paste_state)
        .unwrap_or_default()
}

impl State {
    /// The server's paste lifetime cap in seconds (D90), from the last list or settings answer:
    /// `None` = no cap (or not known yet), when "Never" is offered.
    pub fn lifetime_cap(&self) -> Option<u64> {
        self.list
            .as_ref()
            .and_then(|l| l.max_lifetime_s)
            .or_else(|| self.settings.as_ref().and_then(|s| s.max_lifetime_s))
    }
}

/// The settings change for a sync lifetime choice (`None` = follow the default).
pub fn sync_lifetime(l: Option<PasteLifetime>) -> PasteSettingsChange {
    PasteSettingsChange {
        sync_lifetime: Some(match l {
            None => PasteSyncLifetime::Default,
            Some(l) => PasteSyncLifetime::Fixed(l),
        }),
        ..Default::default()
    }
}
