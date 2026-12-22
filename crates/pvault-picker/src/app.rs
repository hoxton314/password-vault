//! The picker window: a wlr-layer-shell overlay (iced_layershell) with an exclusive keyboard grab.
//!
//! A layer surface is not a window, so the app that asked stays Hyprland's active window the whole
//! time (the daemon checks exactly that before typing, TM-R46). On a pick the picker drops its
//! keyboard grab (focus returns to the target), then asks the daemon to type; it shows the
//! daemon's "touch your key" prompt meanwhile and exits when the daemon is done.
//!
//! # Look (design C v2, `C-Picker`)
//!
//! A 640 × 400 surface drawn as one window (raised fill, border_strong, 6 px radius): a 56 px
//! sunken search row (key mark, the query, a "types into *app*" chip), 46 px result rows (avatar,
//! name, mono subtitle, "asks again" on sensitive items), and a 40 px footer with the real
//! shortcuts as key chips (Enter = what Enter types for the selected item, as the accent chip)
//! and the connection status. Loading, locked, daemon unreachable, nothing found, "focus moved"
//! and working states take the list's place in the same frame.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::border::Radius;
use iced::widget::operation::AbsoluteOffset;
use iced::widget::scrollable::Viewport;
use iced::widget::{Space, button, column, container, row, scrollable, span, text_input};
use iced::{
    Alignment, Background, Border, Color, Element, Length, Padding, Shadow, Subscription, Task,
};
use iced_layershell::reexport::{Anchor, KeyboardInteractivity, Layer};
use iced_layershell::settings::{LayerShellSettings, Settings, StartMode};
use iced_layershell::to_layer_message;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, FillTargetView, FillWhat, FingerprintState,
    IpcClient, ItemFilter, ItemSummary, PromptKind, Reply, Request, SessionState, kinds, prompt_ui,
};
use pvault_ui::rich_text;
use pvault_ui::text;
use pvault_ui::widget as ui;
use pvault_ui::{Glyph, Icon, Tone, color, fonts, icons, layout, radius, size, space};
use tokio::sync::{Mutex, broadcast};

use crate::choice::{self, Fields};
use crate::keys::KeyAction;
use crate::search::{Candidate, SearchState};

const SEARCH_ID: &str = "pvault-picker-search";
const LIST_ID: &str = "pvault-picker-list";
/// Time for the compositor to hand keyboard focus back to the target before the daemon types.
const RELEASE_GRAB: Duration = Duration::from_millis(150);
/// How long a closing state ("Copied", "Focus moved") stays before the picker exits.
const CLOSE_AFTER: Duration = Duration::from_millis(2500);
/// Result row height and the gap between rows.
const ROW_H: f32 = 46.0;
const ROW_GAP: f32 = 1.0;
/// Padding around the result list.
const LIST_PAD: f32 = 6.0;
/// The list's visible height before the first scroll event reports it (400 − border − search −
/// footer − hairlines).
const LIST_VIEW_H: f32 = 300.0;

/// Untrusted text for display (window class from the compositor, daemon messages).
fn c(s: &str) -> String {
    pvault_native::ipc::text::clean(s)
}

/// What the picker knows about an item after `GetItem` (no values).
#[derive(Debug, Clone, Default)]
struct ItemInfo {
    fields: Fields,
    password_field: Option<String>,
}

/// Connection to the daemon plus what the picker loaded at start.
#[derive(Clone)]
pub struct Loaded {
    client: Arc<IpcClient>,
    events: Arc<Mutex<broadcast::Receiver<Event>>>,
    target: FillTargetView,
    items: Vec<ItemSummary>,
    /// D72: the latest text paste from another device (summaries only), if any.
    paste: Option<crate::latest_paste::LatestPaste>,
}

impl std::fmt::Debug for Loaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Loaded")
            .field("target", &self.target)
            .field("items", &self.items.len())
            .finish_non_exhaustive()
    }
}

/// Why the picker couldn't start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// pvault-daemon isn't reachable.
    Unreachable(String),
    /// The vault is locked (the picker never unlocks, TM-R21).
    Locked,
    /// Anything else.
    Other(String),
}

/// How a fill or copy ended.
#[derive(Debug, Clone)]
pub enum Done {
    /// Typed: the picker closes at once.
    Typed,
    /// The target window changed before typing (P3B-19); the daemon's message.
    Moved(String),
    /// Copied; the message says when the clipboard clears.
    Copied(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Loading,
    Ready,
    Working,
    Failed(LoadError),
    /// Focus moved: nothing was typed. `to` = the app that has focus now, if known.
    Moved {
        to: Option<String>,
        detail: Option<String>,
    },
    /// A copy finished (closing).
    Done(String),
}

/// The picker's state.
pub struct Picker {
    phase: Phase,
    /// A one-line note above the footer ("This item has no password to copy.").
    status: Option<(Tone, String)>,
    /// What the working state says ("Typing into kitty…").
    working: String,
    /// The daemon's "touch your key" prompt for the fill, if one is open: its purpose, and what the
    /// fingerprint reader says (D114).
    prompt: Option<(String, Option<FingerprintState>)>,
    loaded: Option<Loaded>,
    search: SearchState,
    sensitive: HashSet<String>,
    info: HashMap<String, ItemInfo>,
    fetching: HashSet<String>,
    /// When a closing state started (for "Closing in N s").
    closing_since: Option<Instant>,
    /// The list's scroll offset and visible height (to keep the selection in view).
    scroll_y: f32,
    view_h: f32,
    /// Item icons in the result list (never in a prompt).
    icons: crate::item_icons::Icons,
}

/// Messages. (`to_layer_message` adds the layer-shell variants, undocumented upstream.)
#[allow(missing_docs)]
#[to_layer_message]
#[derive(Debug, Clone)]
pub enum Message {
    /// Start-up finished.
    Loaded(Result<Loaded, LoadError>),
    /// The window opened or resized (a scale change resizes a layer surface): ask for its scale
    /// factor, so item icon tiles are drawn at their size in physical pixels.
    QueryScale(iced::window::Id),
    /// The window's scale factor.
    ScaleFactor(f32),
    /// The search text changed.
    Query(String),
    /// A shortcut.
    Key(KeyAction),
    /// A row was clicked.
    Select(usize),
    /// `GetItem` answered.
    Info(String, Result<ItemInfoMsg, String>),
    /// Type something (footer chip or shortcut).
    Pick(Option<FillWhat>),
    /// Copy the password.
    Copy,
    /// D72: type the latest paste.
    TypePaste,
    /// A daemon event (or `None`: the connection is gone).
    Daemon(Option<Event>),
    /// The fill or copy ended.
    Finished(Result<Done, String>),
    /// A fresh target after a failed fill.
    Retarget(Result<FillTargetView, String>),
    /// The result list scrolled.
    Scrolled(Viewport),
    /// Redraw (spinner, closing countdown).
    Tick,
    /// Leave.
    Exit,
    /// A batch of item icons arrived.
    Icons(crate::item_icons::Answer),
}

/// `ItemInfo` in a message.
#[derive(Debug, Clone)]
pub struct ItemInfoMsg(ItemInfo);

fn err_text(e: ClientError) -> String {
    match e {
        ClientError::Daemon(e) => e.message,
        other => other.to_string(),
    }
}

async fn load() -> Result<Loaded, LoadError> {
    let client = IpcClient::connect_default(ClientKind::Picker)
        .await
        .map_err(|e| LoadError::Unreachable(e.to_string()))?;
    // Subscribe before any call, so a prompt raised at once isn't missed.
    let events = client.events();
    // The account theme (the daemon's: the vault's, or its cache), for the whole picker.
    color::set_theme_id(client.welcome().status.theme.as_deref());
    match client.welcome().status.state {
        SessionState::Unlocked => {}
        // No unlock prompt here (TM-R21: the owner opens the app; a picker asking for the master
        // password would be the easiest thing to fake).
        _ => return Err(LoadError::Locked),
    }
    let other = |e: ClientError| LoadError::Other(err_text(e));
    let unexpected = || LoadError::Other("unexpected reply from the daemon".into());
    let target = match client.call(Request::FillBegin).await.map_err(other)? {
        Reply::FillTarget(t) => t,
        _ => return Err(unexpected()),
    };
    // D63: which vault is the Keyring (to leave the daemon's record note out).
    let vaults = match client.call(Request::ListVaults).await.map_err(other)? {
        Reply::Vaults(v) => v,
        _ => return Err(unexpected()),
    };
    let kv = pvault_ui::daemon_text::keyring_vault_ids(
        vaults.iter().map(|v| (v.id.as_str(), v.keyring)),
    );
    let items = match client
        .call(Request::ListItems {
            filter: ItemFilter::default(),
        })
        .await
        .map_err(other)?
    {
        Reply::Items(v) => v
            .into_iter()
            .filter(|i| {
                !i.trashed
                    && !pvault_ui::daemon_text::is_system_item(&i.kind, &i.title, &i.vault, &kv)
            })
            .collect(),
        _ => return Err(unexpected()),
    };
    // D72: pastes are optional (locked service, an older daemon, Windows): no entry then.
    let paste = match client.call(Request::PasteList).await {
        Ok(Reply::Pastes(l)) => crate::latest_paste::latest(&l.entries),
        _ => None,
    };
    Ok(Loaded {
        client: Arc::new(client),
        events: Arc::new(Mutex::new(events)),
        target,
        items,
        paste,
    })
}

fn next_event(rx: Arc<Mutex<broadcast::Receiver<Event>>>) -> Task<Message> {
    Task::perform(
        async move {
            let mut rx = rx.lock().await;
            loop {
                match rx.recv().await {
                    Ok(ev) => return Some(ev),
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
        Message::Daemon,
    )
}

async fn get_info(client: Arc<IpcClient>, id: String) -> Result<ItemInfoMsg, String> {
    match client
        .call(Request::GetItem { item: id })
        .await
        .map_err(err_text)?
    {
        Reply::Item(v) => Ok(ItemInfoMsg(ItemInfo {
            fields: Fields::of(&v),
            password_field: v
                .fields
                .iter()
                .find(|f| f.kind == kinds::PASSWORD)
                .map(|f| f.id.clone()),
        })),
        _ => Err("unexpected reply".into()),
    }
}

async fn commit(
    client: Arc<IpcClient>,
    fill_id: u64,
    item: String,
    what: FillWhat,
) -> Result<Done, String> {
    tokio::time::sleep(RELEASE_GRAB).await;
    match client
        .call(Request::FillCommit {
            fill_id,
            item,
            what,
        })
        .await
    {
        Ok(_) => Ok(Done::Typed),
        // The target changed (another window or an overlay took focus): never re-target silently
        // (P3B-19). Say so and close; the owner presses the hotkey again in the right window.
        Err(ClientError::Daemon(e)) if e.code == ErrorCode::FillTargetChanged => {
            Ok(Done::Moved(e.message))
        }
        Err(e) => Err(err_text(e)),
    }
}

/// D72: the daemon types the paste into the target (the text never comes here).
async fn commit_paste(
    client: Arc<IpcClient>,
    fill_id: u64,
    paste_id: String,
) -> Result<Done, String> {
    tokio::time::sleep(RELEASE_GRAB).await;
    match client.call(Request::PasteType { fill_id, paste_id }).await {
        Ok(_) => Ok(Done::Typed),
        Err(ClientError::Daemon(e)) if e.code == ErrorCode::FillTargetChanged => {
            Ok(Done::Moved(e.message))
        }
        Err(e) => Err(err_text(e)),
    }
}

async fn copy(client: Arc<IpcClient>, item: String, field: String) -> Result<Done, String> {
    let reply = client
        .call(Request::CopyField { item, field })
        .await
        .map_err(err_text)?;
    let Reply::Copy {
        value,
        clear_after_seconds,
    } = reply
    else {
        return Err("unexpected reply".into());
    };
    // wl-copy and the detached clearer are blocking child processes.
    let secs = tokio::task::spawn_blocking(move || {
        pvault_native::clipboard::copy_with_autoclear(
            &pvault_native::clipboard::WlClipboard,
            &pvault_native::clipboard::DetachedClearer,
            value.expose(),
            clear_after_seconds,
        )
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    Ok(Done::Copied(format!(
        "Copied. The clipboard clears in {secs} s."
    )))
}

fn exit_later() -> Task<Message> {
    Task::perform(tokio::time::sleep(CLOSE_AFTER), |()| Message::Exit)
}

impl Picker {
    fn boot() -> (Self, Task<Message>) {
        (
            Self {
                phase: Phase::Loading,
                status: None,
                working: String::new(),
                prompt: None,
                loaded: None,
                icons: crate::item_icons::Icons::default(),
                search: SearchState::default(),
                sensitive: HashSet::new(),
                info: HashMap::new(),
                fetching: HashSet::new(),
                closing_since: None,
                scroll_y: 0.0,
                view_h: LIST_VIEW_H,
            },
            Task::batch([
                Task::perform(load(), Message::Loaded),
                iced::widget::operation::focus(SEARCH_ID),
                crate::item_icons::query_scale(None).map(Message::ScaleFactor),
            ]),
        )
    }

    /// Fetches the selected item's fields if not known yet.
    fn ensure_info(&mut self) -> Task<Message> {
        let (Some(l), Some(sel)) = (&self.loaded, self.search.selected()) else {
            return Task::none();
        };
        let id = sel.id.clone();
        if self.info.contains_key(&id) || !self.fetching.insert(id.clone()) {
            return Task::none();
        }
        let client = l.client.clone();
        Task::perform(get_info(client, id.clone()), move |r| {
            Message::Info(id.clone(), r)
        })
    }

    /// Scrolls the list so the selected row is in view.
    fn follow(&self) -> Task<Message> {
        match row_scroll(self.search.selected_index(), self.scroll_y, self.view_h) {
            Some(y) => iced::widget::operation::scroll_to(LIST_ID, AbsoluteOffset { x: 0.0, y }),
            None => Task::none(),
        }
    }

    fn grab(&self, on: bool) -> Task<Message> {
        Task::done(Message::KeyboardInteractivityChange(if on {
            KeyboardInteractivity::Exclusive
        } else {
            KeyboardInteractivity::None
        }))
    }

    fn closing(&mut self, phase: Phase) {
        self.phase = phase;
        self.prompt = None;
        self.status = None;
        self.closing_since = Some(Instant::now());
    }

    fn pick(&mut self, what: Option<FillWhat>) -> Task<Message> {
        if self.phase != Phase::Ready {
            return Task::none();
        }
        let (Some(l), Some(sel)) = (&self.loaded, self.search.selected()) else {
            return Task::none();
        };
        let Some(info) = self.info.get(&sel.id) else {
            self.status = Some((Tone::Info, "Loading the item…".into()));
            return self.ensure_info();
        };
        let what = match what.or_else(|| info.fields.default_choice()) {
            Some(w) if info.fields.allows(w) => w,
            Some(w) => {
                self.status = Some((
                    Tone::Attention,
                    format!("This item has no {}.", choice::label(w).to_lowercase()),
                ));
                return Task::none();
            }
            None => {
                self.status = Some((Tone::Attention, "Nothing to type for this item.".into()));
                return Task::none();
            }
        };
        self.phase = Phase::Working;
        self.status = None;
        self.working = format!("Typing into {}…", c(&l.target.app));
        let task = Task::perform(
            commit(l.client.clone(), l.target.fill_id, sel.id.clone(), what),
            Message::Finished,
        );
        self.grab(false).chain(task)
    }

    /// D72: "Type the latest paste" (Ctrl+L or its row).
    fn type_paste(&mut self) -> Task<Message> {
        if self.phase != Phase::Ready {
            return Task::none();
        }
        let Some(l) = &self.loaded else {
            return Task::none();
        };
        let Some(p) = &l.paste else {
            self.status = Some((
                Tone::Info,
                "No paste from your other devices to type.".into(),
            ));
            return Task::none();
        };
        self.phase = Phase::Working;
        self.status = None;
        self.working = format!("Typing the paste into {}…", c(&l.target.app));
        let task = Task::perform(
            commit_paste(l.client.clone(), l.target.fill_id, p.id.clone()),
            Message::Finished,
        );
        self.grab(false).chain(task)
    }

    fn copy_password(&mut self) -> Task<Message> {
        if self.phase != Phase::Ready {
            return Task::none();
        }
        let (Some(l), Some(sel)) = (&self.loaded, self.search.selected()) else {
            return Task::none();
        };
        let Some(field) = self
            .info
            .get(&sel.id)
            .and_then(|i| i.password_field.clone())
        else {
            self.status = Some((Tone::Attention, "This item has no password to copy.".into()));
            return self.ensure_info();
        };
        self.phase = Phase::Working;
        self.status = None;
        self.working = "Copying…".into();
        Task::perform(
            copy(l.client.clone(), sel.id.clone(), field),
            Message::Finished,
        )
    }

    fn cancel(&self) -> Task<Message> {
        if let Some(l) = &self.loaded {
            let client = l.client.clone();
            let fill_id = l.target.fill_id;
            return Task::perform(
                async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(1),
                        client.call(Request::FillCancel { fill_id }),
                    )
                    .await;
                },
                |()| Message::Exit,
            );
        }
        iced::exit()
    }

    fn update(&mut self, m: Message) -> Task<Message> {
        match m {
            Message::QueryScale(id) => {
                crate::item_icons::query_scale(Some(id)).map(Message::ScaleFactor)
            }
            Message::ScaleFactor(f) => {
                pvault_ui::item_icon::set_scale_factor(f);
                Task::none()
            }
            Message::Loaded(Ok(l)) => {
                let items = l.items.iter().map(Candidate::from_summary).collect();
                self.sensitive = l
                    .items
                    .iter()
                    .filter(|i| i.sensitive)
                    .map(|i| i.id.clone())
                    .collect();
                self.search = SearchState::new(items);
                self.status = None;
                self.phase = Phase::Ready;
                let ev = next_event(l.events.clone());
                let icons = self.icons.plan(&l.items).into_iter().map(|b| {
                    Task::perform(
                        crate::item_icons::fetch(l.client.clone(), b),
                        Message::Icons,
                    )
                });
                let mut tasks = vec![ev];
                tasks.extend(icons);
                self.loaded = Some(l);
                tasks.push(self.ensure_info());
                Task::batch(tasks)
            }
            Message::Icons(a) => {
                self.icons.answer(a);
                Task::none()
            }
            Message::Loaded(Err(e)) => {
                self.phase = Phase::Failed(e);
                Task::none()
            }
            Message::Query(q) => {
                self.search.set_query(&q);
                self.status = None;
                self.scroll_y = 0.0;
                Task::batch([
                    self.ensure_info(),
                    iced::widget::operation::scroll_to(LIST_ID, AbsoluteOffset { x: 0.0, y: 0.0 }),
                ])
            }
            Message::Select(i) => {
                self.search.select(i);
                self.status = None;
                self.ensure_info()
            }
            Message::Key(k) => match k {
                KeyAction::Cancel => self.cancel(),
                KeyAction::Up => {
                    self.search.up();
                    self.status = None;
                    Task::batch([self.ensure_info(), self.follow()])
                }
                KeyAction::Down => {
                    self.search.down();
                    self.status = None;
                    Task::batch([self.ensure_info(), self.follow()])
                }
                KeyAction::Fill(w) => self.pick(w),
                KeyAction::CopyPassword => self.copy_password(),
                KeyAction::TypePaste => self.type_paste(),
            },
            Message::Pick(w) => self.pick(w),
            Message::Copy => self.copy_password(),
            Message::TypePaste => self.type_paste(),
            Message::Info(id, r) => {
                self.fetching.remove(&id);
                match r {
                    Ok(ItemInfoMsg(i)) => {
                        self.info.insert(id, i);
                        if matches!(&self.status, Some((Tone::Info, _))) {
                            self.status = None;
                        }
                    }
                    Err(e) => self.status = Some((Tone::Danger, c(&e))),
                }
                Task::none()
            }
            Message::Daemon(None) => {
                self.phase =
                    Phase::Failed(LoadError::Unreachable("pvault-daemon went away.".into()));
                self.prompt = None;
                Task::none()
            }
            Message::Daemon(Some(ev)) => {
                let again = self
                    .loaded
                    .as_ref()
                    .map_or_else(Task::none, |l| next_event(l.events.clone()));
                match ev {
                    Event::Prompt(p) => {
                        if let PromptKind::TouchSecurityKey { purpose, .. } = p.kind {
                            self.prompt = Some((c(&purpose), p.fingerprint));
                        }
                    }
                    Event::PromptClosed { .. } => self.prompt = None,
                    // The vault locked under us: nothing left to pick from.
                    Event::Locked { .. } => return iced::exit(),
                    _ => {}
                }
                again
            }
            Message::Finished(Ok(Done::Typed)) => iced::exit(),
            Message::Finished(Ok(Done::Moved(msg))) => {
                self.closing(Phase::Moved {
                    to: None,
                    detail: Some(c(&msg)),
                });
                exit_later()
            }
            Message::Finished(Ok(Done::Copied(msg))) => {
                self.closing(Phase::Done(msg));
                exit_later()
            }
            Message::Finished(Err(e)) => {
                self.prompt = None;
                self.status = Some((Tone::Danger, c(&e)));
                // The target was one use; get a new one for another try. Never after a target
                // change: that ends as `Finished(Ok(Moved))` and closes the picker (P3B-19).
                // Other failures (a refused touch, an item without a password) didn't move focus.
                let Some(l) = &self.loaded else {
                    return self.grab(true);
                };
                let client = l.client.clone();
                self.grab(true).chain(Task::perform(
                    async move {
                        match client.call(Request::FillBegin).await {
                            Ok(Reply::FillTarget(t)) => Ok(t),
                            Ok(_) => Err("unexpected reply".to_owned()),
                            Err(e) => Err(err_text(e)),
                        }
                    },
                    Message::Retarget,
                ))
            }
            Message::Retarget(r) => {
                match (r, &mut self.loaded) {
                    // A different window now: don't switch targets behind the owner's back
                    // (P3B-19). Drop the new target and close.
                    (Ok(t), Some(l))
                        if t.pid != l.target.pid
                            || t.app != l.target.app
                            || t.title != l.target.title =>
                    {
                        let client = l.client.clone();
                        let fill_id = t.fill_id;
                        self.closing(Phase::Moved {
                            to: Some(c(&t.app)),
                            detail: None,
                        });
                        return Task::perform(
                            async move {
                                let _ = client.call(Request::FillCancel { fill_id }).await;
                                tokio::time::sleep(CLOSE_AFTER).await;
                            },
                            |()| Message::Exit,
                        );
                    }
                    (Ok(t), Some(l)) => {
                        l.target = t;
                        self.phase = Phase::Ready;
                    }
                    (Err(e), _) => {
                        self.phase = Phase::Failed(LoadError::Other(c(&e)));
                    }
                    (Ok(_), None) => {}
                }
                iced::widget::operation::focus(SEARCH_ID)
            }
            Message::Scrolled(v) => {
                self.scroll_y = v.absolute_offset().y;
                self.view_h = v.bounds().height;
                Task::none()
            }
            Message::Tick => Task::none(),
            Message::Exit => iced::exit(),
            _ => Task::none(),
        }
    }

    // --- view -----------------------------------------------------------------------------------

    fn view(&self) -> Element<'_, Message> {
        let mut col = column![self.search_row(), ui::divider(), self.body()];
        if let Some((tone, msg)) = &self.status {
            col = col.push(status_line(*tone, msg));
        }
        col = col.push(ui::divider()).push(self.footer());
        container(col)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(1)
            .style(|_: &iced::Theme| {
                pvault_ui::style::boxed(
                    Some(color::raised()),
                    Some(color::border_strong()),
                    radius::M,
                )
            })
            .into()
    }

    /// The 56 px sunken search row: key mark, the query (20/500), "types into <app>".
    fn search_row(&self) -> Element<'_, Message> {
        let input = text_input("Search by name", self.search.query())
            .id(SEARCH_ID)
            .on_input(Message::Query)
            .size(20)
            .line_height(iced::Pixels(26.0))
            .font(fonts::ui_medium())
            .padding(Padding::from([5.0, 8.0]))
            .width(Length::Fill)
            .style(search_input);
        let mut r = row![
            icons::mark(20.0, color::text()),
            pvault_ui::kreatura::focus_frame(input)
        ]
        .spacing(space::M)
        .align_y(Alignment::Center);
        if let Some(l) = &self.loaded {
            let app = c(&l.target.app);
            r = r.push(
                container(
                    row![
                        ui::caption("types into"),
                        text(ui::ellipsize(&app, 24).into_owned())
                            .size(size::CAPTION)
                            .font(fonts::mono_medium())
                            .shaping(fonts::MONO_SHAPING)
                            .color(color::text()),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .height(26)
                .padding(Padding::from([0.0, 8.0]))
                .align_y(Alignment::Center)
                .style(|_: &iced::Theme| {
                    pvault_ui::style::boxed(None, Some(color::border()), radius::S)
                }),
            );
        }
        container(r)
            .height(56)
            .width(Length::Fill)
            .padding(Padding {
                top: 0.0,
                right: 12.0,
                bottom: 0.0,
                left: 16.0,
            })
            .align_y(Alignment::Center)
            .style(|_: &iced::Theme| top_fill(color::sunken()))
            .into()
    }

    /// What takes the space between the search row and the footer.
    fn body(&self) -> Element<'_, Message> {
        let content: Element<'_, Message> = match &self.phase {
            Phase::Loading => skeleton(),
            Phase::Failed(e) => failed(e),
            Phase::Moved { to, detail } => {
                let from = self
                    .loaded
                    .as_ref()
                    .map(|l| c(&l.target.app))
                    .unwrap_or_else(|| "the window you started from".into());
                moved(&from, to.as_deref(), detail.as_deref(), self.closing_left())
            }
            Phase::Done(msg) => notice(
                icons::glyph(Glyph::Safe, 16.0, color::safe()),
                msg.clone(),
                color::text(),
                ui::mono_caption(format!("Closing in {} s", self.closing_left())).into(),
            ),
            Phase::Working => self.working_view(),
            Phase::Ready if self.search.is_empty() => self.empty(),
            Phase::Ready => self.results(),
        };
        let mut col = column![];
        if self.phase == Phase::Ready
            && self.search.query().trim().is_empty()
            && let Some(p) = self.loaded.as_ref().and_then(|l| l.paste.as_ref())
        {
            col = col.push(paste_row(p)).push(ui::divider());
        }
        container(col.push(content))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn results(&self) -> Element<'_, Message> {
        let selected = self.search.selected_index();
        let rows = self.search.results().enumerate().map(|(i, cand)| {
            result_row(
                cand,
                i == selected,
                self.sensitive.contains(&cand.id),
                self.icons.get(&cand.id),
                Message::Select(i),
            )
        });
        scrollable(
            column(rows)
                .spacing(ROW_GAP)
                .padding(LIST_PAD)
                .width(Length::Fill),
        )
        .id(LIST_ID)
        .on_scroll(Message::Scrolled)
        // Embedded scrollbar: rows narrow while it shows, so nothing sits under the track.
        .spacing(space::XS)
        .height(Length::Fill)
        .into()
    }

    fn empty(&self) -> Element<'_, Message> {
        let q = self.search.query().trim();
        if q.is_empty() {
            return notice(
                Space::new().into(),
                "Nothing to pick yet".into(),
                color::text(),
                ui::muted("Your vault has no items. Add them in Password Vault.").into(),
            );
        }
        notice(
            Space::new().into(),
            format!("No item named \u{201c}{}\u{201d}", ui::ellipsize(q, 40)),
            color::text(),
            ui::muted(
                "The picker matches names only, because the window asking can't prove which site \
                 it is. Try the item's title, or open the app to search hosts.",
            )
            .into(),
        )
    }

    /// Typing or copying: the daemon's touch prompt if one is open, else a spinner line.
    fn working_view(&self) -> Element<'_, Message> {
        let turn = self.spin();
        let app = self
            .loaded
            .as_ref()
            .map(|l| c(&l.target.app))
            .unwrap_or_default();
        match &self.prompt {
            Some((purpose, finger)) => container(
                column![
                    row![
                        ui::touch_ring(layout::TOUCH_RING_SMALL, true),
                        column![
                            text(format!("Touch your key to type into {app}"))
                                .size(size::SUBTITLE)
                                .font(fonts::ui_bold())
                                .color(color::text()),
                            ui::waiting_status("Waiting for touch"),
                        ]
                        .spacing(space::XS)
                        .width(Length::Fill),
                    ]
                    .spacing(14)
                    .align_y(Alignment::Center),
                    ui::small(format!("For: {purpose}")).color(color::text_muted()),
                ]
                .push(prompt_ui::fingerprint_note(*finger).map(|note| {
                    ui::banner(
                        crate::overlay::fingerprint_tone(*finger),
                        "",
                        note,
                        None::<Element<'_, Message>>,
                    )
                }))
                .push(ui::caption("A click can't approve this."))
                .spacing(space::M),
            )
            .padding(Padding::from([0.0, 40.0]))
            .height(Length::Fill)
            .align_y(Alignment::Center)
            .into(),
            None => container(ui::working_status(self.working.clone(), turn))
                .padding(Padding::from([0.0, 40.0]))
                .height(Length::Fill)
                .align_y(Alignment::Center)
                .into(),
        }
    }

    /// The 40 px footer: the real shortcuts as key chips, then the connection status.
    fn footer(&self) -> Element<'_, Message> {
        let mut r = row![].spacing(space::L).align_y(Alignment::Center);
        let ready = self.phase == Phase::Ready;
        let info = self
            .search
            .selected()
            .and_then(|cand| self.info.get(&cand.id));
        if ready && self.search.selected().is_some() {
            let default = info.and_then(|i| i.fields.default_choice());
            r = r.push(pvault_ui::blocks::key_chip(
                "Enter",
                default.map_or("type", short_label),
                true,
                Some(Message::Pick(None)),
            ));
            if let Some(i) = info {
                for w in i.fields.choices() {
                    if Some(w) != default {
                        r = r.push(pvault_ui::blocks::key_chip(
                            fill_key(w),
                            short_label(w),
                            false,
                            Some(Message::Pick(Some(w))),
                        ));
                    }
                }
                if i.password_field.is_some() {
                    r = r.push(pvault_ui::blocks::key_chip(
                        "Ctrl+C",
                        "copy",
                        false,
                        Some(Message::Copy),
                    ));
                }
            }
        } else {
            r = r.push(pvault_ui::blocks::key_chip("Esc", "close", false, None));
        }
        if ready && self.loaded.as_ref().is_some_and(|l| l.paste.is_some()) {
            r = r.push(pvault_ui::blocks::key_chip(
                "Ctrl+L",
                "paste",
                false,
                Some(Message::TypePaste),
            ));
        }
        r = r.push(Space::new().width(Length::Fill));
        r = r.push(self.connection());
        container(r)
            .height(40)
            .width(Length::Fill)
            .padding(Padding::from([0.0, space::L]))
            .align_y(Alignment::Center)
            .style(pvault_ui::style::dialog_footer)
            .into()
    }

    fn connection(&self) -> Element<'_, Message> {
        let (mark, word, fg): (Element<'_, Message>, &str, Color) = match &self.phase {
            Phase::Loading => (
                icons::glyph(Glyph::DotRing, 8.0, color::text_muted()),
                "Connecting…",
                color::text_muted(),
            ),
            Phase::Failed(LoadError::Locked) => (
                icons::icon(Icon::Lock, 10.0, color::text_muted()),
                "Locked",
                color::text_muted(),
            ),
            Phase::Failed(LoadError::Unreachable(_)) => (
                icons::glyph(Glyph::DotSquare, 8.0, color::danger()),
                "Daemon unreachable",
                color::danger(),
            ),
            _ => (
                icons::glyph(Glyph::Dot, 8.0, color::safe()),
                "Connected",
                color::text_muted(),
            ),
        };
        row![mark, text(word).size(size::CAPTION).color(fg)]
            .spacing(6)
            .align_y(Alignment::Center)
            .into()
    }

    /// Whole seconds left of a closing state.
    fn closing_left(&self) -> u64 {
        let since = self.closing_since.map_or(Duration::ZERO, |t| t.elapsed());
        CLOSE_AFTER.saturating_sub(since).as_secs_f32().ceil() as u64
    }

    /// The spinner's turn (0–1) from the clock.
    fn spin(&self) -> f32 {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() % 1000);
        ms as f32 / 1000.0
    }

    fn subscription(&self) -> Subscription<Message> {
        let keys = iced::event::listen_with(|event, _status, window| match event {
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                crate::keys::action_for(&key, modifiers).map(Message::Key)
            }
            iced::Event::Window(
                iced::window::Event::Opened { .. } | iced::window::Event::Resized(_),
            ) => Some(Message::QueryScale(window)),
            iced::Event::Window(iced::window::Event::Rescaled(f)) => Some(Message::ScaleFactor(f)),
            _ => None,
        });
        let animating = self.phase == Phase::Working || self.closing_since.is_some();
        if animating {
            Subscription::batch([
                keys,
                iced::time::every(Duration::from_millis(120)).map(|_| Message::Tick),
            ])
        } else {
            keys
        }
    }
}

// --- view pieces ---------------------------------------------------------------------------------

/// D72: the "Type the latest paste" entry above the results (summaries only: who and when; a
/// Secret paste says it asks for the touch).
fn paste_row(p: &crate::latest_paste::LatestPaste) -> Element<'_, Message> {
    let mut sub = String::new();
    if let Some(t) = p.created_at {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let s = now.saturating_sub(t) / 1000;
        sub = match s {
            0..60 => "just now".into(),
            60..3600 => format!("{} min ago", s / 60),
            3600..86_400 => format!("{} h ago", s / 3600),
            _ => format!("{} d ago", s / 86_400),
        };
    }
    if p.secret {
        if !sub.is_empty() {
            sub.push_str(" · ");
        }
        sub.push_str("asks for a key touch");
    }
    let lines = column![
        text(crate::latest_paste::label(p))
            .size(15)
            .line_height(iced::Pixels(19.0))
            .font(fonts::ui_medium())
            .wrapping(iced::widget::text::Wrapping::None),
        text(sub)
            .size(size::CAPTION)
            .font(fonts::mono())
            .shaping(fonts::MONO_SHAPING)
            .wrapping(iced::widget::text::Wrapping::None)
            .color(color::text_muted()),
    ];
    button(
        container(
            row![
                icons::icon(
                    if p.secret { Icon::Lock } else { Icon::Copy },
                    18.0,
                    color::text_muted()
                ),
                container(lines).width(Length::Fill).clip(true),
                pvault_ui::widget::kbd("Ctrl+L"),
            ]
            .spacing(space::M)
            .align_y(Alignment::Center),
        )
        .height(Length::Fill)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .height(ROW_H)
    .padding(Padding::from([0.0, 16.0]))
    .style(pvault_ui::style::list_row(false))
    .on_press(Message::TypePaste)
    .into()
}

/// The scroll offset that brings row `i` into a view of height `view_h` scrolled to `scroll_y`,
/// or `None` if it is already in view.
fn row_scroll(i: usize, scroll_y: f32, view_h: f32) -> Option<f32> {
    let top = LIST_PAD + i as f32 * (ROW_H + ROW_GAP);
    let bottom = top + ROW_H;
    if top < scroll_y + LIST_PAD {
        Some((top - LIST_PAD).max(0.0))
    } else if bottom > scroll_y + view_h - LIST_PAD {
        Some(bottom + LIST_PAD - view_h)
    } else {
        None
    }
}

/// A 46 px result row: 26 px avatar, the name (15/500), the mono subtitle, "asks again" on a
/// sensitive item. Long names are clipped at the row's edge.
fn result_row<'a>(
    cand: &'a Candidate,
    selected: bool,
    sensitive: bool,
    icon: Option<&pvault_ui::item_icon::IconImage>,
    on_press: Message,
) -> Element<'a, Message> {
    let sub = cand
        .username
        .clone()
        .filter(|u| !u.is_empty())
        .or_else(|| cand.urls.first().cloned())
        .unwrap_or_default();
    // Secondary text on the selection fill (Signal: dark on orange).
    let muted = if selected {
        color::on_selection_muted()
    } else {
        color::text_muted()
    };
    let mut lines = column![
        text(cand.title.as_str())
            .size(15)
            .line_height(iced::Pixels(19.0))
            .font(fonts::ui_medium())
            .wrapping(iced::widget::text::Wrapping::None),
    ];
    if !sub.is_empty() {
        lines = lines.push(
            text(sub)
                .size(size::CAPTION)
                .line_height(iced::Pixels(16.0))
                .font(fonts::mono())
                .shaping(fonts::MONO_SHAPING)
                .wrapping(iced::widget::text::Wrapping::None)
                .color(muted),
        );
    }
    let mut r = row![
        pvault_ui::item_icon::item_tile(&cand.title, 26.0, icon),
        container(lines).width(Length::Fill).clip(true),
    ]
    .spacing(space::M)
    .align_y(Alignment::Center);
    if sensitive {
        r = r.push(
            row![
                icons::icon(Icon::Lock, 13.0, muted),
                ui::caption("asks again").color(muted),
            ]
            .spacing(space::XS)
            .align_y(Alignment::Center),
        );
    }
    button(container(r).height(Length::Fill).align_y(Alignment::Center))
        .width(Length::Fill)
        .height(ROW_H)
        .padding(Padding::from([0.0, 10.0]))
        .style(pvault_ui::style::list_row(selected))
        .on_press(on_press)
        .into()
}

/// Loading: five placeholder rows in the list's place (never a full-screen spinner). Bars in
/// the border colour, since the picker is a raised surface.
fn skeleton<'a>() -> Element<'a, Message> {
    column((0..5).map(|i| pvault_ui::blocks::skeleton_row(i, ROW_H, color::border())))
        .spacing(ROW_GAP)
        .padding(LIST_PAD)
        .into()
}

/// A message in the list's place: the empty-state block (glyph, 16/700 title, body), centred.
fn notice<'a>(
    mark: Element<'a, Message>,
    heading: String,
    heading_color: Color,
    body: Element<'a, Message>,
) -> Element<'a, Message> {
    container(pvault_ui::blocks::empty_state(
        Some(mark),
        heading,
        heading_color,
        body,
    ))
    .padding(Padding::from([0.0, 40.0]))
    .width(Length::Fill)
    .height(Length::Fill)
    .align_y(Alignment::Center)
    .into()
}

fn failed(e: &LoadError) -> Element<'_, Message> {
    match e {
        LoadError::Locked => notice(
            icons::icon(Icon::Lock, 16.0, color::text_muted()),
            "The vault is locked".into(),
            color::text(),
            column![
                ui::muted(
                    "Open Password Vault and unlock it, then press the hotkey again. The picker \
                     never asks for your master password."
                ),
                ui::mono_caption("Esc closes"),
            ]
            .spacing(space::M)
            .into(),
        ),
        LoadError::Unreachable(why) => notice(
            icons::glyph(Glyph::Danger, 16.0, color::danger()),
            "pvault-daemon isn't reachable".into(),
            color::danger(),
            column![
                ui::muted(c(why)),
                row![
                    ui::caption("Start it:"),
                    ui::mono("systemctl --user start pvault-daemon").size(size::CAPTION),
                ]
                .spacing(space::S)
                .align_y(Alignment::Center),
            ]
            .spacing(space::M)
            .into(),
        ),
        LoadError::Other(why) => notice(
            icons::glyph(Glyph::Danger, 16.0, color::danger()),
            "Can't open the picker".into(),
            color::danger(),
            ui::muted(c(why)).into(),
        ),
    }
}

/// "Focus moved. Nothing was typed.": which app the picker was opened from, which has focus now,
/// and the closing countdown.
fn moved<'a>(
    from: &str,
    to: Option<&str>,
    detail: Option<&str>,
    left: u64,
) -> Element<'a, Message> {
    let mut spans = vec![
        span("You opened the picker from "),
        span(from.to_owned()).font(fonts::mono_medium()),
    ];
    match to {
        Some(app) => {
            spans.push(span(", but "));
            spans.push(span(app.to_owned()).font(fonts::mono_medium()));
            spans.push(span(" now has focus."));
        }
        None => spans.push(span(", but another window now has focus.")),
    }
    spans.push(span(" The picker never switches target on its own."));
    let spans: Vec<iced::widget::text::Span<'a>> = spans;
    let mut body = column![
        rich_text(spans)
            .size(size::BODY)
            .color(color::text())
            .width(Length::Fill)
    ]
    .spacing(space::M);
    if let Some(d) = detail.filter(|d| !d.is_empty()) {
        body = body.push(ui::small(d.to_owned()).color(color::text_muted()));
    }
    body = body.push(ui::mono_caption(format!(
        "Closing in {left} s · press the hotkey again from the right window"
    )));
    notice(
        icons::glyph(Glyph::Attention, 16.0, color::attention()),
        "Focus moved. Nothing was typed.".into(),
        color::attention(),
        body.into(),
    )
}

/// A one-line note above the footer, with its tone's glyph.
fn status_line(tone: Tone, msg: &str) -> Element<'_, Message> {
    let fg = match tone {
        Tone::Info => color::text_muted(),
        t => t.color(),
    };
    container(
        row![
            icons::glyph(tone.glyph(), 12.0, fg),
            ui::small(msg).color(fg).width(Length::Fill),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([6.0, space::L]))
    .width(Length::Fill)
    .into()
}

/// The picker's real shortcut for typing `w` (see [`crate::keys::action_for`]).
fn fill_key(w: FillWhat) -> &'static str {
    match w {
        FillWhat::UsernameTabPassword => "Ctrl+B",
        FillWhat::Username => "Ctrl+U",
        FillWhat::Password => "Ctrl+P",
        FillWhat::Otp => "Ctrl+T",
        FillWhat::Unknown => "",
    }
}

/// The footer word for typing `w`.
fn short_label(w: FillWhat) -> &'static str {
    match w {
        FillWhat::UsernameTabPassword => "user ⇥ password",
        FillWhat::Username => "username",
        FillWhat::Password => "password",
        FillWhat::Otp => "code",
        FillWhat::Unknown => "?",
    }
}

/// The search input: no frame of its own on the sunken row, white 20/500 text; focused = the
/// 2 px accent border (visible focus; Kreatura: the dashed ring of its `focus_frame`).
fn search_input(_: &iced::Theme, status: text_input::Status) -> text_input::Style {
    let edge = match status {
        text_input::Status::Focused { .. } if !pvault_ui::kreatura::active() => {
            (color::accent(), 2.0)
        }
        _ => (Color::TRANSPARENT, 0.0),
    };
    text_input::Style {
        background: Background::Color(Color::TRANSPARENT),
        border: pvault_ui::style::border(edge.0, edge.1, radius::S),
        icon: color::text_muted(),
        placeholder: color::text_subtle(),
        value: color::on_highlight(),
        selection: color::highlight(),
    }
}

/// A fill with the window's top corners rounded (the search row).
fn top_fill(fill: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(fill)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius {
                top_left: pvault_ui::style::corner(radius::M - 1.0),
                top_right: pvault_ui::style::corner(radius::M - 1.0),
                bottom_right: 0.0,
                bottom_left: 0.0,
            },
        },
        text_color: Some(color::text()),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Runs the picker until it exits.
pub fn run() -> Result<(), iced_layershell::Error> {
    iced_layershell::application(
        Picker::boot,
        || "pvault-picker".to_owned(),
        Picker::update,
        Picker::view,
    )
    .theme(|_: &Picker| pvault_ui::theme())
    // The surface is the window; what shows at its rounded corners is the overlay stage.
    .style(|_: &Picker, _: &iced::Theme| iced::theme::Style {
        background_color: color::stage(),
        text_color: color::text(),
    })
    .subscription(Picker::subscription)
    .settings(Settings {
        layer_settings: LayerShellSettings {
            anchor: Anchor::Top,
            layer: Layer::Overlay,
            size: Some((layout::PICKER_WIDTH as u32, layout::PICKER_HEIGHT as u32)),
            margin: (160, 0, 0, 0),
            exclusive_zone: 0,
            keyboard_interactivity: KeyboardInteractivity::Exclusive,
            start_mode: StartMode::Active,
            events_transparent: false,
        },
        // `settings()` replaces every setting, so the bundled fonts (pvault-ui) and the default font
        // go here, not through `.font()` / `.default_font()`. Antialiasing: the icons are canvas
        // paths.
        fonts: pvault_ui::fonts::ALL
            .iter()
            .map(|f| std::borrow::Cow::Borrowed(*f))
            .collect(),
        default_font: pvault_ui::fonts::UI,
        antialiasing: true,
        ..Settings::default()
    })
    .run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::keyboard::key::Named;
    use iced::keyboard::{Key, Modifiers};

    /// The footer chips are the picker's real bindings (`keys.rs`), not the design's examples.
    #[test]
    fn footer_chips_name_the_real_shortcuts() {
        let parse = |chip: &str| -> (Key, Modifiers) {
            match chip.strip_prefix("Ctrl+") {
                Some(k) => (Key::Character(k.to_lowercase().into()), Modifiers::CTRL),
                None if chip == "Enter" => (Key::Named(Named::Enter), Modifiers::empty()),
                None if chip == "Esc" => (Key::Named(Named::Escape), Modifiers::empty()),
                None => panic!("unknown chip {chip}"),
            }
        };
        for w in [
            FillWhat::UsernameTabPassword,
            FillWhat::Username,
            FillWhat::Password,
            FillWhat::Otp,
        ] {
            let (k, m) = parse(fill_key(w));
            assert_eq!(
                crate::keys::action_for(&k, m),
                Some(KeyAction::Fill(Some(w))),
                "{w:?}"
            );
        }
        let (k, m) = parse("Ctrl+C");
        assert_eq!(
            crate::keys::action_for(&k, m),
            Some(KeyAction::CopyPassword)
        );
        let (k, m) = parse("Enter");
        assert_eq!(crate::keys::action_for(&k, m), Some(KeyAction::Fill(None)));
        let (k, m) = parse("Esc");
        assert_eq!(crate::keys::action_for(&k, m), Some(KeyAction::Cancel));
        let (k, m) = parse("Ctrl+L");
        assert_eq!(crate::keys::action_for(&k, m), Some(KeyAction::TypePaste));
    }

    #[test]
    fn the_selection_scrolls_into_view() {
        // Row 0 at the top is in view.
        assert_eq!(row_scroll(0, 0.0, LIST_VIEW_H), None);
        // Row 9 is below a 300 px view: scroll so its bottom (+ padding) is the view's bottom.
        let y = row_scroll(9, 0.0, LIST_VIEW_H).unwrap();
        let bottom = LIST_PAD + 9.0 * (ROW_H + ROW_GAP) + ROW_H;
        assert!((y + LIST_VIEW_H - (bottom + LIST_PAD)).abs() < 0.01);
        // Wrapping back to row 0 from far down scrolls to the top.
        assert_eq!(row_scroll(0, 400.0, LIST_VIEW_H), Some(0.0));
    }

    #[test]
    fn every_state_renders() {
        // In every theme (Kreatura wraps inputs, buttons and bars in its own widgets).
        for th in pvault_ui::color::Theme::ALL {
            pvault_ui::color::with_theme(th, every_state_renders_in);
        }
    }

    fn every_state_renders_in() {
        let (mut p, _) = Picker::boot();
        let _ = p.view();
        for phase in [
            Phase::Ready,
            Phase::Working,
            Phase::Failed(LoadError::Locked),
            Phase::Failed(LoadError::Unreachable("no socket".into())),
            Phase::Failed(LoadError::Other("x".into())),
            Phase::Moved {
                to: Some("example-app".into()),
                detail: None,
            },
            Phase::Done("Copied.".into()),
        ] {
            p.phase = phase;
            p.status = Some((Tone::Attention, "This item has no password.".into()));
            let _ = p.view();
        }
        p.phase = Phase::Ready;
        p.search = SearchState::new(vec![Candidate::new(
            "1",
            "Example",
            Some("alice"),
            &[],
            false,
        )]);
        p.sensitive.insert("1".into());
        let _ = p.view();
        p.search.set_query("nothing like it");
        let _ = p.view();
        p.phase = Phase::Working;
        for finger in [
            None,
            Some(FingerprintState::Ready),
            Some(FingerprintState::NoMatch),
        ] {
            p.prompt = Some(("type the password".into(), finger));
            let _ = p.view();
        }
    }
}
