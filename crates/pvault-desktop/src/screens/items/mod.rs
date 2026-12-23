//! Items: the unlocked shell's main route (sidebar entry 1, Ctrl+1), as `L-Items` draws it: the
//! shell's sidebar holds the filters (types, health, show, vaults, tools; see [`Sidebar`]), this
//! screen draws the item list with search (340 px, 280 in narrow windows) and the panel (item
//! detail, editor, generator, import, device comparison).
//!
//! Submodules: [`list`] (filtering, pure), [`detail`], [`edit`], [`generator`], [`import`],
//! [`fork`]. Every daemon call goes through [`Effect::call`]; copies through [`Effect::Copy`]
//! (auto-clear by the shell's clipboard module).
//!
//! Keyboard (also in the tooltips): Ctrl+F / Ctrl+K search, ↑ ↓ move in the list (Ctrl+↑ ↓ jump a
//! letter group), Ctrl+N new login, Ctrl+E edit, Ctrl+S save, Esc close / clear, Delete trash,
//! Ctrl+G generator, Ctrl+Shift+C copy password, Ctrl+Shift+U copy username, Ctrl+Shift+O copy the
//! one-time code, Ctrl+I import, Ctrl+Z restore a trashed item (only while no text field has
//! focus), Ctrl+Shift+W open the item's website. In the open New… menu: ↑ ↓, Enter, or the type's
//! letter (L N C I S). Several items ([`bulk`]): Ctrl+click, Shift+click, Ctrl+A; Delete and Ctrl+Z
//! then act on all of them, Esc unmarks them.
//!
//! The editor's unsaved changes never go without a question: everything that would replace it asks
//! first ([`ask_first`]), whichever screen, item or window button it was.

pub mod bulk;
pub mod detail;
pub mod edit;
pub mod fork;
pub mod generator;
pub mod import;
pub mod list;

use iced::alignment::Horizontal;
use iced::keyboard::{Key, Modifiers, key::Named};
use iced::widget::{Space, column, container, mouse_area, responsive, row, stack};
use iced::{Alignment, Element, Length, Padding};
use pvault_native::ipc::{
    Event, ItemFilter, ItemRef, ItemSummary, Reply, Request, VaultSummary, kinds,
};
use pvault_ui::ButtonKind as UiKind;
use pvault_ui::item_icon::{IconImage, IconStore};
use pvault_ui::v3_items::{IconMenuItem, group_count, icon_menu, list_footer, pane_empty};
use pvault_ui::widget::ButtonSize;

use super::{Ctx, Route};
use crate::ipc::{Effect, Outcome};
use crate::widgets::Toast;
use list::{Filter, View};
use pvault_ui::Icon;
use pvault_ui::blocks;
use pvault_ui::widget as ui;
use pvault_ui::{Tone, color, space};

/// Clipboard clear time when the daemon doesn't say (an older daemon sends 0; D22 default).
/// Replies that carry a value to copy give the daemon's `clear_after_seconds` (its lock policy).
pub const CLEAR_SECONDS: u32 = 30;

/// The daemon's clipboard clear time from a reply, or [`CLEAR_SECONDS`] if it sent none.
pub fn clear_seconds(from_daemon: u32) -> u32 {
    if from_daemon == 0 {
        CLEAR_SECONDS
    } else {
        from_daemon
    }
}
/// The search field.
pub const SEARCH_INPUT: &str = "items-search";
/// A path field (attachments, import).
pub const PATH_INPUT: &str = "items-path";

/// A path as typed → an absolute path (`~/` = `$HOME`), or `None`.
pub fn expand_path(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let p = match raw.strip_prefix("~/") {
        Some(rest) => format!("{}/{rest}", std::env::var("HOME").ok()?),
        None => raw.to_owned(),
    };
    (p.starts_with('/') && p.len() > 1).then_some(p)
}

/// People's name for a URL match rule (url-matching §3).
pub fn mode_label(wire: &str) -> &'static str {
    match wire {
        "host" | "" => "exact host",
        "host+port" => "host and port",
        "domain" => "whole domain",
        "prefix" => "starts with",
        "regex" => "regular expression",
        "never" => "never offered",
        "android_app" => "Android app",
        _ => "unknown rule (never offered)",
    }
}

/// What the right-hand panel shows.
pub enum Panel {
    /// Nothing selected.
    Empty,
    /// The selected item.
    Detail,
    /// The editor.
    Edit(Box<edit::State>),
    /// The generator on its own.
    Generator(generator::State),
    /// Import.
    Import(Box<import::State>),
    /// Fork detection.
    Fork(fork::State),
}

/// What was asked for while the editor had unsaved changes (or an action on several items ran):
/// done once that is settled.
#[derive(Debug, Clone)]
pub enum Leave {
    /// Close the editor.
    Close,
    /// Something else on this screen (another item, New, the generator…).
    Then(Box<Msg>),
    /// Another screen.
    Go(Route),
    /// Close the window.
    Quit,
}

/// State.
pub struct State {
    /// Vaults, once loaded.
    pub vaults: Option<Vec<VaultSummary>>,
    /// Every item (trash included), once loaded.
    pub items: Option<Vec<ItemSummary>>,
    /// The list filter.
    pub filter: Filter,
    /// Selected item id.
    pub selected: Option<String>,
    /// The selected item's detail, once loaded.
    pub detail: Option<detail::State>,
    /// The panel.
    pub panel: Panel,
    /// A list load is running.
    pub loading: bool,
    /// Another reload was asked for while one ran.
    reload_again: bool,
    /// Last error.
    pub error: Option<String>,
    /// The daemon reported a fork suspicion (crypto OPEN-6).
    pub fork_suspected: bool,
    /// The New… menu is open.
    pub new_menu_open: bool,
    /// The New… menu's keyboard-selected entry ([`NEW_MENU`] index).
    pub new_menu_sel: usize,
    /// Item icons for the list and the item header (RAM only, dropped with the screen at lock).
    pub icons: IconStore,
    /// "Save changes?" is up: what to do after the answer.
    pub leaving: Option<Leave>,
    /// The keyboard modifiers held now (the app keeps them current; clicks don't carry them).
    pub mods: Modifiers,
    /// Several marked items and what runs over them.
    pub bulk: bulk::State,
    /// An item opened from another screen before the list came: its place is shown with the list.
    reveal: Option<String>,
}

/// What the New… menu offers, in order: (type, icon, the letter that picks it). The last entry
/// opens import.
pub const NEW_MENU: [(Option<&str>, Icon, &str); 6] = [
    (Some(edit::CREATABLE[0]), Icon::Login, "L"),
    (Some(edit::CREATABLE[1]), Icon::Note, "N"),
    (Some(edit::CREATABLE[2]), Icon::Card, "C"),
    (Some(edit::CREATABLE[3]), Icon::Fill, "F"),
    (Some(edit::CREATABLE[4]), Icon::SshKey, "S"),
    (None, Icon::Import, ""),
];

/// The New… menu import entry's key hint (the screen's Ctrl+I).
const IMPORT_KEY: &str = "Ctrl+I";

/// The message of New… menu entry `i`.
fn new_menu_msg(i: usize) -> Msg {
    match NEW_MENU.get(i).and_then(|e| e.0) {
        Some(k) => Msg::New(NewChoice(k)),
        None => Msg::OpenImport,
    }
}

/// A new-item choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewChoice(pub &'static str);

impl std::fmt::Display for NewChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(list::type_label(self.0))
    }
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Reload vaults and items.
    Reload,
    /// Vaults answer.
    Vaults(Outcome),
    /// Items answer.
    Items(Outcome),
    /// Icons answer (the ids asked for, the answer).
    Icons(Vec<String>, Outcome),
    /// Search text.
    Query(String),
    /// Vault filter.
    Vault(Option<String>),
    /// A sidebar row: show `view` of `kind` (`None` = every type).
    Pick(View, Option<String>),
    /// Open / close the New… menu.
    ToggleNewMenu,
    /// Close the New… menu.
    CloseNewMenu,
    /// A click on a list row: opens the item; with Ctrl or Shift held it marks instead.
    Click(String),
    /// Select an item.
    Select(String),
    /// Open an item from another screen, whatever the list was filtered to.
    OpenItem(String),
    /// Several items.
    Bulk(bulk::Msg),
    /// Search every item: drop the filter, keep the words.
    SearchAll,
    /// "Save changes?": save, then go on.
    LeaveSave,
    /// "Save changes?": drop the changes, then go on.
    LeaveDiscard,
    /// "Save changes?": go back to the editor.
    LeaveStay,
    /// The selected item (id, answer).
    ItemLoaded(String, Outcome),
    /// New item of a type.
    New(NewChoice),
    /// Open the generator.
    OpenGenerator,
    /// Open import.
    OpenImport,
    /// Ctrl+Z on a trashed item, once the search field's focus is known (a focused text field
    /// keeps the key).
    RestoreKey {
        /// The item that was open when the key came.
        item: String,
        /// The search field had focus.
        search_focused: bool,
    },
    /// Open the device comparison.
    OpenFork,
    /// Escape.
    Escape,
    /// Detail pane.
    Detail(detail::Msg),
    /// How an action on this item went ([`detail::Msg::Done`]).
    DetailDone(String, Box<detail::Msg>),
    /// Editor.
    Edit(edit::Msg),
    /// The daemon's answer for the editor with this [`edit::State::serial`].
    EditAnswer(u64, Box<edit::Msg>),
    /// Generator.
    Gen(generator::Msg),
    /// Import.
    Import(import::Msg),
    /// Fork screen.
    Fork(fork::Msg),
}

/// Enter: first loads.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State {
        vaults: None,
        items: None,
        filter: Filter::default(),
        selected: None,
        detail: None,
        panel: Panel::Empty,
        loading: false,
        reload_again: false,
        error: None,
        fork_suspected: false,
        new_menu_open: false,
        new_menu_sel: 0,
        icons: IconStore::new(),
        leaving: None,
        mods: Modifiers::empty(),
        bulk: bulk::State::default(),
        reveal: None,
    };
    let e = load(&mut s).and(Effect::Focus(SEARCH_INPUT));
    (s, e)
}

fn load(s: &mut State) -> Effect<Msg> {
    if s.loading {
        s.reload_again = true;
        return Effect::None;
    }
    s.loading = true;
    Effect::call(Request::ListVaults, Msg::Vaults).and(Effect::call(
        Request::ListItems {
            filter: ItemFilter {
                vault: None,
                query: None,
                include_trashed: true,
            },
        },
        Msg::Items,
    ))
}

/// Asks the daemon for the icons the list doesn't have yet (in batches of
/// [`MAX_ICON_BATCH`](pvault_native::ipc::MAX_ICON_BATCH)).
fn fetch_icons(s: &mut State) -> Effect<Msg> {
    let Some(items) = s.items.as_ref() else {
        return Effect::None;
    };
    let plan = s.icons.plan(
        items
            .iter()
            .map(|i| (i.vault.as_str(), i.id.as_str(), i.icon.as_deref())),
        usize::MAX,
    );
    let mut e = Effect::None;
    for chunk in plan.chunks(pvault_native::ipc::MAX_ICON_BATCH) {
        let ids: Vec<String> = chunk.iter().map(|(_, id)| id.clone()).collect();
        let items = chunk
            .iter()
            .map(|(vault, id)| ItemRef {
                vault: vault.clone(),
                id: id.clone(),
            })
            .collect();
        e = e.and(Effect::call(Request::ItemIcons { items }, move |o| {
            Msg::Icons(ids, o)
        }));
    }
    e
}

impl State {
    /// The icon of item `it` to draw in the list or its header, if loaded.
    pub fn icon_of(&self, it: &ItemSummary) -> Option<&IconImage> {
        self.icons.get(&it.id, it.icon.as_deref())
    }
}

fn get_item(id: String) -> Effect<Msg> {
    Effect::call(Request::GetItem { item: id.clone() }, move |o| {
        Msg::ItemLoaded(id, o)
    })
}

impl State {
    /// The items the list shows.
    pub fn shown(&self) -> Vec<&ItemSummary> {
        self.items
            .as_deref()
            .map(|i| list::visible(i, &self.filter))
            .unwrap_or_default()
    }

    fn summary(&self, id: &str) -> Option<&ItemSummary> {
        self.items.iter().flatten().find(|i| i.id == id)
    }

    /// The loaded detail of the selected item.
    pub fn current_detail(&self) -> Option<&detail::State> {
        self.detail
            .as_ref()
            .filter(|d| self.selected.as_deref() == Some(d.view.summary.id.as_str()))
    }

    fn editing(&self) -> bool {
        matches!(self.panel, Panel::Edit(_) | Panel::Import(_))
    }

    /// How many days the shown trash is kept.
    pub fn trash_days(&self) -> Option<u32> {
        list::trash_days(self.vaults.as_deref(), self.filter.vault.as_deref())
    }

    /// The editor is open and something in it isn't saved.
    pub fn unsaved(&self) -> bool {
        matches!(&self.panel, Panel::Edit(e) if e.dirty)
    }

    /// The vault a new item or import goes to: the one filtered on (the Keyring vault too), else
    /// the first one that isn't the daemon's Keyring vault (its `keyring` flag, core's rule); never
    /// the Keyring vault by default.
    fn default_vault(&self) -> Option<String> {
        self.filter.vault.clone().or_else(|| {
            self.vaults
                .as_ref()?
                .iter()
                .find(|v| !v.keyring)
                .map(|v| v.id.clone())
        })
    }
}

/// The item Ctrl+Z restores: the open detail of a trashed item, with no question, menu, path field
/// or call of its own up.
fn restore_target(s: &State) -> Option<String> {
    if !matches!(s.panel, Panel::Detail) || s.new_menu_open {
        return None;
    }
    let d = s.current_detail()?;
    (d.view.summary.trashed
        && d.confirm.is_none()
        && d.path_ask.is_none()
        && !d.menu_open
        && d.busy.is_none())
    .then(|| d.view.summary.id.clone())
}

/// A question of the detail pane is up (Delete forever…, remove an attachment).
fn dialog_open(s: &State) -> bool {
    s.detail.as_ref().is_some_and(|d| d.confirm.is_some())
}

/// Asks "Save changes?" when `leave` would drop unsaved changes: true = the question is up and
/// `leave` waits for the answer. An action running over several items is finished first, too
/// (closing the window a second time doesn't wait).
pub fn ask_first(s: &mut State, leave: Leave) -> bool {
    if s.unsaved() {
        s.new_menu_open = false;
        s.leaving = Some(leave);
        return true;
    }
    if let Some(job) = s.bulk.job.as_mut()
        && matches!(leave, Leave::Go(_) | Leave::Quit)
    {
        if matches!((&job.leave, &leave), (Some(Leave::Quit), Leave::Quit)) {
            return false;
        }
        job.leave = Some(leave);
        return true;
    }
    false
}

/// Whether `m` would replace the open editor.
fn replaces_editor(s: &State, m: &Msg) -> bool {
    match m {
        // The item that is being edited is already open.
        Msg::Select(id) => !matches!(&s.panel, Panel::Edit(e) if e.item_id() == Some(id.as_str())),
        Msg::New(_) | Msg::OpenGenerator | Msg::OpenImport | Msg::OpenFork | Msg::OpenItem(_) => {
            true
        }
        Msg::Bulk(b) => bulk::starts(b),
        _ => false,
    }
}

/// Leaves the screen or the window. Both ask again first: something may have been typed, or an action
/// started, since it was asked for ([`Effect::Navigate`] does it itself).
fn go(s: &mut State, leave: Leave) -> Effect<Msg> {
    match leave {
        Leave::Go(r) => Effect::Navigate(r),
        Leave::Quit if ask_first(s, Leave::Quit) => Effect::None,
        Leave::Quit => Effect::CloseWindow,
        Leave::Close | Leave::Then(_) => Effect::None,
    }
}

/// Goes on with what waited for the "Save changes?" answer.
fn leave_now(s: &mut State, leave: Leave, ctx: &Ctx<'_>) -> Effect<Msg> {
    match leave {
        Leave::Then(m) => update(s, *m, ctx),
        l => go(s, l),
    }
}

/// Opens `id` from another screen: without a filter, in the list that holds it.
fn open_item(s: &mut State, id: String) -> Effect<Msg> {
    s.filter = Filter::default();
    s.bulk.unmark();
    if s.items.is_none() {
        s.reveal = Some(id.clone());
    }
    show_place(s, &id);
    select(s, id)
}

/// Shows the list `id` is in (the trash, the archive, or all items).
fn show_place(s: &mut State, id: &str) {
    if let Some(it) = s.summary(id) {
        s.filter.view = match (it.trashed, it.archived) {
            (true, _) => View::Trash,
            (false, true) => View::Archived,
            _ => View::All,
        };
    }
}

fn select(s: &mut State, id: String) -> Effect<Msg> {
    if s.selected.as_deref() == Some(id.as_str()) && s.current_detail().is_some() {
        if !matches!(s.panel, Panel::Import(_)) {
            s.panel = Panel::Detail;
        }
        return Effect::None;
    }
    s.selected = Some(id.clone());
    s.panel = Panel::Detail;
    get_item(id)
}

fn copy_shortcut(s: &State, kind: &str) -> Effect<Msg> {
    let Some(d) = s.current_detail() else {
        return Effect::None;
    };
    let item = d.view.summary.id.clone();
    if kind == kinds::OTP {
        if !d.has_otp() {
            return Effect::None;
        }
        return detail::otp_call(item, true).map(Msg::Detail);
    }
    let Some(f) = d.field_of(kind) else {
        return Effect::None;
    };
    let what = if kind == kinds::PASSWORD {
        "Password"
    } else {
        "Username"
    };
    detail::copy_field(item, f, what.into()).map(Msg::Detail)
}

/// D63: leaves the daemon's record note out of the list (once the vaults say which is the
/// Keyring vault).
fn hide_system_items(s: &mut State) {
    use pvault_ui::daemon_text::{is_system_item, keyring_vault_ids};
    let (Some(items), Some(vaults)) = (s.items.as_mut(), s.vaults.as_ref()) else {
        return;
    };
    let kv = keyring_vault_ids(vaults.iter().map(|v| (v.id.as_str(), v.keyring)));
    items.retain(|i| !is_system_item(&i.kind, &i.title, &i.vault, &kv));
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    if s.unsaved() && replaces_editor(s, &msg) {
        ask_first(s, Leave::Then(Box::new(msg)));
        return Effect::None;
    }
    match msg {
        Msg::Reload => return load(s),
        Msg::Vaults(o) => match o.as_deref() {
            Ok(Reply::Vaults(v)) => {
                s.vaults = Some(v.clone());
                hide_system_items(s);
            }
            Ok(_) => {}
            Err(e) => s.error = Some(e.text()),
        },
        Msg::Items(o) => {
            s.loading = false;
            match o.as_deref() {
                Ok(Reply::Items(v)) => {
                    s.items = Some(v.clone());
                    hide_system_items(s);
                    s.error = None;
                    if let Some(id) = s.reveal.take() {
                        show_place(s, &id);
                    }
                    if s.bulk.job.is_none() {
                        bulk::prune(s);
                    }
                }
                Ok(_) => {}
                Err(e) => s.error = Some(e.text()),
            }
            let icons = fetch_icons(s);
            if std::mem::take(&mut s.reload_again) {
                return icons.and(load(s));
            }
            return icons;
        }
        Msg::Icons(ids, o) => match o.as_deref() {
            Ok(Reply::ItemIcons(v)) => {
                for i in v {
                    s.icons
                        .put(&i.id, &i.key, i.width, i.height, i.rgba.as_bytes().to_vec());
                }
            }
            // An older daemon or a failure: asked again on the next load.
            _ => {
                for id in &ids {
                    s.icons.forget(id);
                }
            }
        },
        Msg::Query(q) => {
            s.filter.query = q;
            bulk::prune(s);
            // Keep the selection on a hit while typing (search is the navigation).
            let first = s.shown().first().map(|i| i.id.clone());
            let still_shown = s.shown().iter().any(|i| Some(&i.id) == s.selected.as_ref());
            if let Some(id) = first
                && !still_shown
                && !s.editing()
            {
                return select(s, id);
            }
        }
        Msg::Vault(v) => {
            s.filter.vault = v;
            s.bulk.ask = None;
            s.bulk.unmark();
        }
        Msg::Pick(v, k) => {
            s.filter.view = v;
            s.filter.kind = k;
            s.bulk.ask = None;
            s.bulk.unmark();
        }
        Msg::SearchAll => {
            s.filter = Filter {
                query: std::mem::take(&mut s.filter.query),
                ..Filter::default()
            };
            let q = s.filter.query.clone();
            return update(s, Msg::Query(q), ctx);
        }
        Msg::ToggleNewMenu => {
            s.new_menu_open = !s.new_menu_open;
            s.new_menu_sel = 0;
        }
        Msg::CloseNewMenu => s.new_menu_open = false,
        Msg::Click(id) if s.mods.control() || s.mods.shift() => bulk::click(s, id),
        Msg::Click(id) => return update(s, Msg::Select(id), ctx),
        Msg::Select(id) => {
            s.bulk.opened(&id);
            // The item in the editor is already open.
            if matches!(&s.panel, Panel::Edit(e) if e.item_id() == Some(id.as_str())) {
                return Effect::None;
            }
            return select(s, id);
        }
        Msg::OpenItem(id) => return open_item(s, id),
        Msg::Bulk(m) => return bulk::update(s, m),
        Msg::LeaveStay => s.leaving = None,
        Msg::LeaveDiscard => {
            if let Some(leave) = s.leaving.take() {
                close_panel(s);
                return leave_now(s, leave, ctx);
            }
        }
        Msg::LeaveSave => {
            let e = edit_msg(s, edit::Msg::Save, ctx);
            // Nothing was sent (a field needs attention): back to the editor, which says so.
            if matches!(&s.panel, Panel::Edit(ed) if !ed.busy) {
                s.leaving = None;
            }
            return e;
        }
        Msg::ItemLoaded(id, o) => {
            if s.selected.as_deref() != Some(id.as_str()) {
                return Effect::None;
            }
            match o.as_deref() {
                Ok(Reply::Item(v)) => {
                    match s.detail.as_mut() {
                        Some(d) if d.view.summary.id == id => d.replace(v.clone()),
                        _ => s.detail = Some(detail::State::new(v.clone(), ctx.now_ms)),
                    }
                    // D73: the vault's Keyring role, for the move actions.
                    let role = s.vaults.as_ref().and_then(|vs| {
                        vs.iter()
                            .find(|x| x.id == v.summary.vault)
                            .and_then(|x| x.keyring_role.clone())
                    });
                    if let Some(d) = s.detail.as_mut() {
                        d.keyring_role = role;
                    }
                    // Audit run 1, C3: whether another app renamed it.
                    let mut e = detail::load_rename_notice(id.clone());
                    // Phase AP: a login's passkeys (metadata only).
                    if v.summary.kind == kinds::LOGIN {
                        e = e.and(detail::load_passkeys(id));
                    }
                    return e.map(Msg::Detail);
                }
                Ok(_) => {}
                Err(e) => s.error = Some(e.text()),
            }
        }
        Msg::New(k) => {
            s.new_menu_open = false;
            let Some(vault) = s.default_vault() else {
                s.error = Some("No vault to add to yet.".into());
                return Effect::None;
            };
            s.panel = Panel::Edit(Box::new(edit::State::new(k.0, vault)));
            return Effect::Focus(edit::TITLE_INPUT);
        }
        Msg::OpenGenerator => {
            let mut g = generator::State::default();
            let e = generator::generate(&mut g);
            s.panel = Panel::Generator(g);
            return e.map(Msg::Gen);
        }
        Msg::OpenImport => {
            s.new_menu_open = false;
            s.panel = Panel::Import(Box::new(import::State::new(s.default_vault())));
            return Effect::Focus(PATH_INPUT);
        }
        Msg::RestoreKey {
            item,
            search_focused,
        } => {
            // The same request as the header's Restore, for the same item, still restorable.
            if search_focused || restore_target(s).as_deref() != Some(item.as_str()) {
                return Effect::None;
            }
            return update(s, Msg::Detail(detail::Msg::Restore), ctx);
        }
        Msg::OpenFork => {
            let (f, e) = fork::enter();
            s.panel = Panel::Fork(f);
            return e.map(Msg::Fork);
        }
        Msg::Escape => {
            if s.new_menu_open {
                s.new_menu_open = false;
                return Effect::None;
            }
            if s.bulk.tag.is_some() {
                s.bulk.tag = None;
                return Effect::None;
            }
            if !s.bulk.marked.is_empty() && s.bulk.job.is_none() {
                s.bulk.unmark();
                return Effect::None;
            }
            if let (Panel::Detail, Some(d)) = (&s.panel, s.detail.as_mut())
                && d.menu_open
            {
                d.menu_open = false;
                return Effect::None;
            }
            if let (Panel::Detail, Some(d)) = (&s.panel, s.detail.as_mut())
                && (d.confirm.is_some() || d.path_ask.is_some())
            {
                return detail::update(d, detail::Msg::Cancel, ctx.now_ms).map(Msg::Detail);
            }
            // The password-history page goes back to the item.
            if let (Panel::Detail, Some(d)) = (&s.panel, s.detail.as_mut())
                && d.history_open
            {
                return detail::update(d, detail::Msg::ToggleHistory, ctx.now_ms).map(Msg::Detail);
            }
            match s.panel {
                // The editor asks before dropping unsaved changes.
                Panel::Edit(_) => return edit_msg(s, edit::Msg::Cancel, ctx),
                Panel::Generator(_) | Panel::Import(_) | Panel::Fork(_) => {
                    close_panel(s);
                }
                Panel::Detail | Panel::Empty => {
                    s.filter.query.clear();
                    return Effect::Focus(SEARCH_INPUT);
                }
            }
        }
        Msg::Detail(m) => return detail_msg(s, m, ctx),
        Msg::DetailDone(id, m) => {
            if s.detail.as_ref().is_some_and(|d| d.view.summary.id == id) {
                return detail_msg(s, *m, ctx);
            }
            // Another item is open by now: only how it went.
            if let detail::Msg::Done(op, o) = *m {
                return match o {
                    Ok(_) => Effect::Notify(Toast::safe(detail::done_text(op))).and(load(s)),
                    Err(e) if e.is_cancel() => Effect::None,
                    Err(e) => Effect::Notify(Toast::danger(e.text())),
                };
            }
        }
        Msg::Edit(m) => return edit_msg(s, m, ctx),
        Msg::EditAnswer(serial, m) => {
            if matches!(&s.panel, Panel::Edit(ed) if ed.serial == serial) {
                return edit_msg(s, *m, ctx);
            }
            // That editor is closed: only how its save went.
            return match *m {
                edit::Msg::Saved(Ok(_)) => Effect::Notify(Toast::safe("Saved.")).and(load(s)),
                edit::Msg::Saved(Err(e)) if !e.is_cancel() => {
                    Effect::Notify(Toast::danger(format!("Not saved: {}", e.text())))
                }
                _ => Effect::None,
            };
        }
        Msg::Gen(generator::Msg::Close) => close_panel(s),
        Msg::Gen(m) => {
            if let Panel::Generator(g) = &mut s.panel {
                return generator::update(g, m).map(Msg::Gen);
            }
        }
        Msg::Import(import::Msg::Close) => {
            let done =
                matches!(&s.panel, Panel::Import(i) if matches!(i.step, import::Step::Done { .. }));
            close_panel(s);
            if done {
                s.filter.view = View::NeedsRotation;
            }
        }
        Msg::Import(m) => {
            if let Panel::Import(i) = &mut s.panel {
                let applied = matches!(&m, import::Msg::Applied(Ok(_)));
                let e = import::update(i, m).map(Msg::Import);
                return if applied { e.and(load(s)) } else { e };
            }
        }
        Msg::Fork(fork::Msg::Close) => close_panel(s),
        Msg::Fork(m) => {
            if let Panel::Fork(f) = &mut s.panel {
                return fork::update(f, m).map(Msg::Fork);
            }
        }
    }
    Effect::None
}

fn close_panel(s: &mut State) {
    s.panel = if s.selected.is_some() {
        Panel::Detail
    } else {
        Panel::Empty
    };
}

fn detail_msg(s: &mut State, m: detail::Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    if matches!(
        m,
        detail::Msg::Edit
            | detail::Msg::CopyRole(_)
            | detail::Msg::OpenRotationQueue
            | detail::Msg::OpenOriginal(_)
    ) && let Some(d) = s.detail.as_mut()
    {
        d.menu_open = false;
    }
    match m {
        detail::Msg::CopyRole(kind) => copy_shortcut(s, kind),
        detail::Msg::OpenRotationQueue => s
            .selected
            .clone()
            .map_or(Effect::None, Effect::OpenRotation),
        detail::Msg::Edit => {
            if let Some(d) = s.current_detail()
                && d.view.summary.kind != kinds::KEYRING_SECRET
                && !d.view.summary.trashed
            {
                s.panel = Panel::Edit(Box::new(edit::State::edit(&d.view)));
                return Effect::Focus(edit::TITLE_INPUT);
            }
            Effect::None
        }
        detail::Msg::OpenOriginal(id) => open_item(s, id),
        m => {
            let Some(d) = s.detail.as_mut() else {
                return Effect::None;
            };
            let after = match &m {
                detail::Msg::Done(op, Ok(_)) => Some(*op),
                _ => None,
            };
            let item = d.view.summary.id.clone();
            let of = item.clone();
            let mut e = detail::update(d, m, ctx.now_ms).map(move |m| match m {
                m @ detail::Msg::Done(..) => Msg::DetailDone(of.clone(), Box::new(m)),
                m => Msg::Detail(m),
            });
            match after {
                Some(detail::Op::Delete | detail::Op::KeyringMove) => {
                    s.detail = None;
                    if s.selected.as_ref() == Some(&item) {
                        s.selected = None;
                        // An editor that was opened meanwhile stays.
                        if matches!(s.panel, Panel::Detail) {
                            s.panel = Panel::Empty;
                        }
                    }
                    e = e.and(load(s));
                }
                Some(
                    detail::Op::Trash
                    | detail::Op::Restore
                    | detail::Op::Unarchive
                    | detail::Op::Reopen,
                ) => {
                    e = e.and(load(s)).and(get_item(item));
                }
                Some(
                    detail::Op::AddAttachment
                    | detail::Op::RemoveAttachment
                    | detail::Op::RemoveCorrection
                    | detail::Op::RenamePasskey
                    | detail::Op::DeletePasskey,
                ) => {
                    e = e.and(get_item(item));
                }
                Some(detail::Op::SaveAttachment) | None => {}
            }
            e
        }
    }
}

fn edit_msg(s: &mut State, m: edit::Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    let Panel::Edit(ed) = &mut s.panel else {
        return Effect::None;
    };
    match m {
        edit::Msg::Cancel => {
            if !ask_first(s, Leave::Close) {
                close_panel(s);
            }
            Effect::None
        }
        edit::Msg::Saved(Ok(r)) => {
            let id = match &*r {
                Reply::ItemSaved { item, .. } => Some(item.clone()),
                _ => None,
            };
            let mut e = Effect::Notify(Toast::safe(saved_text(&ed.title)));
            let leave = s.leaving.take();
            // Off this screen: nothing to load here any more.
            if let Some(l @ (Leave::Go(_) | Leave::Quit)) = leave {
                close_panel(s);
                return e.and(go(s, l));
            }
            match id {
                Some(id) => {
                    s.selected = Some(id.clone());
                    s.panel = Panel::Detail;
                    e = e.and(load(s)).and(get_item(id));
                }
                None => {
                    close_panel(s);
                    e = e.and(load(s));
                }
            }
            match leave {
                Some(l) => e.and(leave_now(s, l, ctx)),
                None => e,
            }
        }
        m => {
            // Not saved: the question closes, the editor shows why.
            if matches!(m, edit::Msg::Saved(Err(_))) {
                s.leaving = None;
            }
            let serial = ed.serial;
            edit::update(ed, m).map(move |m| Msg::EditAnswer(serial, Box::new(m)))
        }
    }
}

/// The toast after a save: "Saved · Forge" ("Saved." for an untitled item).
pub fn saved_text(title: &str) -> String {
    match title.trim() {
        "" => "Saved.".into(),
        t => format!("Saved · {}", ui::ellipsize(t, 40)),
    }
}

/// Keys while the New… menu is open: ↑ ↓ move, Enter and a type's letter pick (unless a text
/// field has the key).
fn new_menu_key(s: &mut State, key: &Key, captured: bool, ctx: &Ctx<'_>) -> Option<Effect<Msg>> {
    let n = NEW_MENU.len();
    match key {
        Key::Named(Named::ArrowDown) => s.new_menu_sel = (s.new_menu_sel + 1) % n,
        Key::Named(Named::ArrowUp) => s.new_menu_sel = (s.new_menu_sel + n - 1) % n,
        Key::Named(Named::Enter) if !captured => {
            return Some(update(s, new_menu_msg(s.new_menu_sel), ctx));
        }
        Key::Character(c) if !captured => {
            let c = c.to_uppercase();
            let i = NEW_MENU.iter().position(|e| !e.2.is_empty() && e.2 == c)?;
            return Some(update(s, new_menu_msg(i), ctx));
        }
        _ => return None,
    }
    Some(Effect::None)
}

/// Daemon events.
pub fn on_event(s: &mut State, ev: &Event, ctx: &Ctx<'_>) -> Effect<Msg> {
    match ev {
        // An action over several items reloads once, at its end.
        Event::ItemsChanged if s.bulk.job.is_some() => Effect::None,
        Event::ItemsChanged => {
            let mut e = load(s);
            if let (Some(id), Panel::Detail) = (s.selected.clone(), &s.panel) {
                e = e.and(get_item(id));
            }
            e
        }
        Event::ForkSuspected => {
            s.fork_suspected = true;
            if !s.editing() {
                let (f, e) = fork::enter();
                s.panel = Panel::Fork(f);
                return e.map(Msg::Fork);
            }
            Effect::None
        }
        Event::AttachmentProgress {
            transfer_id,
            done,
            total,
            ..
        } => match s.detail.as_mut() {
            Some(d) => detail::update(
                d,
                detail::Msg::Progress(*transfer_id, *done, *total),
                ctx.now_ms,
            )
            .map(Msg::Detail),
            None => Effect::None,
        },
        _ => Effect::None,
    }
}

/// Keys while a question of this screen is up ("Save changes?", deleting several items): Esc goes
/// back, Enter does what the main button does, and no other key reaches the page under it (the
/// window's own Ctrl shortcuts still work). `None`: no question. A text field under the question
/// may have the focus, so it doesn't matter whether the key was captured.
fn question_key(
    s: &mut State,
    key: &Key,
    mods: Modifiers,
    ctx: &Ctx<'_>,
) -> Option<Option<Effect<Msg>>> {
    let (back, go) = match (&s.leaving, &s.panel) {
        (Some(_), Panel::Edit(ed)) => (
            Msg::LeaveStay,
            (!ed.busy && !ed.conflict).then_some(Msg::LeaveSave),
        ),
        _ if s.bulk.ask.is_some() => (
            Msg::Bulk(bulk::Msg::Keep),
            Some(Msg::Bulk(bulk::Msg::Confirm)),
        ),
        _ => return None,
    };
    if mods.control() {
        return Some(None);
    }
    Some(Some(match key {
        Key::Named(Named::Escape) => update(s, back, ctx),
        Key::Named(Named::Enter) if !mods.alt() && !mods.shift() => match go {
            Some(m) => update(s, m, ctx),
            None => Effect::None,
        },
        _ => Effect::None,
    }))
}

/// Keyboard shortcuts of this screen (`None` = not ours).
pub fn on_key(
    s: &mut State,
    key: &Key,
    mods: Modifiers,
    captured: bool,
    ctx: &Ctx<'_>,
) -> Option<Effect<Msg>> {
    if let Some(e) = question_key(s, key, mods, ctx) {
        return e;
    }
    // Not while editing: a pick would replace the open form without asking.
    if s.new_menu_open
        && !s.editing()
        && !mods.control()
        && !mods.alt()
        && let Some(e) = new_menu_key(s, key, captured, ctx)
    {
        return Some(e);
    }
    if mods.control() {
        // Ctrl+↓ / Ctrl+↑: jump a letter group in the list.
        if let Key::Named(n @ (Named::ArrowDown | Named::ArrowUp)) = key {
            if s.editing() {
                return None;
            }
            let next =
                list::jump_letter(&s.shown(), s.selected.as_deref(), *n == Named::ArrowDown)?;
            return Some(update(s, Msg::Select(next), ctx));
        }
        let Key::Character(c) = key else {
            return None;
        };
        let c = c.to_lowercase();
        let e = match (c.as_str(), mods.shift()) {
            ("c", true) => copy_shortcut(s, kinds::PASSWORD),
            ("u", true) => copy_shortcut(s, kinds::USERNAME),
            ("o", true) => copy_shortcut(s, kinds::OTP),
            ("w", true) if matches!(s.panel, Panel::Detail) => {
                update(s, Msg::Detail(detail::Msg::OpenFirstWebsite), ctx)
            }
            ("f" | "k", false) => Effect::Focus(SEARCH_INPUT),
            // Every item of the list. A text field keeps the key for its own text; an empty
            // search field (it has the focus at the start) has none.
            ("a", false) if !s.editing() && !captured => {
                update(s, Msg::Bulk(bulk::Msg::MarkAll), ctx)
            }
            ("a", false) if !s.editing() && s.filter.query.is_empty() => Effect::Task(
                iced::widget::operation::is_focused(SEARCH_INPUT)
                    .map(|f| Msg::Bulk(bulk::Msg::MarkAllIf(f))),
            ),
            // Plain Ctrl+C copies the generated value unless a text field has the selection.
            ("c", false) if !captured && matches!(s.panel, Panel::Generator(_)) => {
                update(s, Msg::Gen(generator::Msg::Copy), ctx)
            }
            ("n", false) if !s.editing() => update(s, Msg::New(NewChoice(kinds::LOGIN)), ctx),
            // The New… menu's last entry (and the empty pane's button).
            ("i", false) if !s.editing() && !dialog_open(s) => update(s, Msg::OpenImport, ctx),
            // Restore, as the trashed item's header button. iced's text fields don't take
            // Ctrl+Z, so ask whether the search field has focus before acting (the only text
            // field left once the editor, import, the path and the tag field are ruled out).
            ("z", false) if matches!(s.bulk.tag, Some(bulk::TagLine::Add(_))) => return None,
            ("z", false) if !captured && restore_target(s).is_none() && s.bulk.can_undo() => {
                if s.editing() {
                    return None;
                }
                Effect::Task(
                    iced::widget::operation::is_focused(SEARCH_INPUT)
                        .map(|f| Msg::Bulk(bulk::Msg::UndoUnless(f))),
                )
            }
            ("z", false) if !captured => {
                let item = restore_target(s)?;
                Effect::Task(iced::widget::operation::is_focused(SEARCH_INPUT).map(
                    move |focused| Msg::RestoreKey {
                        item: item.clone(),
                        search_focused: focused,
                    },
                ))
            }
            ("e", false) if matches!(s.panel, Panel::Detail) => {
                update(s, Msg::Detail(detail::Msg::Edit), ctx)
            }
            ("s", false) if matches!(s.panel, Panel::Edit(_)) => {
                update(s, Msg::Edit(edit::Msg::Save), ctx)
            }
            ("g", false) => match &s.panel {
                Panel::Generator(_) => update(s, Msg::Gen(generator::Msg::Generate), ctx),
                // In the editor: the generator for the password field (if the type has one).
                Panel::Edit(ed) => {
                    let i = ed.password_field()?;
                    update(s, Msg::Edit(edit::Msg::Generate(i)), ctx)
                }
                Panel::Import(_) => return None,
                _ => update(s, Msg::OpenGenerator, ctx),
            },
            _ => return None,
        };
        return Some(e);
    }
    if s.editing() {
        return None;
    }
    match key {
        Key::Named(n @ (Named::ArrowDown | Named::ArrowUp)) => {
            let delta = if *n == Named::ArrowDown { 1 } else { -1 };
            let next = list::step(&s.shown(), s.selected.as_deref(), delta)?;
            Some(update(s, Msg::Select(next), ctx))
        }
        Key::Named(Named::Delete) if !captured && !s.bulk.marked.is_empty() => {
            let m = if s.filter.view == View::Trash {
                bulk::Msg::Ask(bulk::Ask::Delete)
            } else {
                bulk::Msg::Trash
            };
            Some(update(s, Msg::Bulk(m), ctx))
        }
        Key::Named(Named::Delete) if !captured && matches!(s.panel, Panel::Detail) => {
            let trashed = s.current_detail()?.view.summary.trashed;
            let m = if trashed {
                detail::Msg::AskDeleteForever
            } else {
                detail::Msg::Trash
            };
            Some(update(s, Msg::Detail(m), ctx))
        }
        _ => None,
    }
}

// --- the shell's sidebar ------------------------------------------------------------------------

/// What the shell's sidebar shows of this screen: counts and the current filter. The shell keeps
/// the last one while another route is open, so the filters stay visible there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sidebar {
    /// The items are loaded (counts are real).
    pub loaded: bool,
    /// Live items (not trashed or archived), vault filter applied.
    pub all: usize,
    /// Live items per type, in [`list::TYPES`] order.
    pub types: Vec<(&'static str, usize)>,
    /// Counts of the other views (favourites, needs rotation, conflicts, archived, trash).
    pub views: Vec<(View, usize)>,
    /// Vaults (id, name).
    pub vaults: Vec<(String, String)>,
    /// The current filter (the query is left out).
    pub filter: Filter,
}

/// The sidebar data of this screen.
pub fn sidebar(s: &State) -> Sidebar {
    let items = s.items.as_deref().unwrap_or(&[]);
    let base = Filter {
        vault: s.filter.vault.clone(),
        ..Filter::default()
    };
    let types = list::TYPES
        .iter()
        .map(|k| {
            let f = Filter {
                kind: Some((*k).to_owned()),
                ..base.clone()
            };
            (*k, list::count(items, &f, View::All))
        })
        .collect();
    let views = [
        View::Favorites,
        View::NeedsRotation,
        View::Conflicts,
        View::Archived,
        View::Trash,
    ]
    .into_iter()
    .map(|v| (v, list::count(items, &base, v)))
    .collect();
    Sidebar {
        loaded: s.items.is_some(),
        all: list::count(items, &base, View::All),
        types,
        views,
        vaults: s
            .vaults
            .iter()
            .flatten()
            .map(|v| (v.id.clone(), v.name.clone()))
            .collect(),
        filter: Filter {
            query: String::new(),
            ..s.filter.clone()
        },
    }
}

// --- view ---------------------------------------------------------------------------------------

/// Window width at and below which the list narrows to [`LIST_NARROW`] (the items area is the
/// window minus the 56 px rail).
pub const NARROW_AREA: f32 = 900.0 - 56.0;
/// The list's width in narrow windows.
pub const LIST_NARROW: f32 = 280.0;

/// The list column's width for an items area `width` px wide.
pub fn list_width(width: f32) -> f32 {
    if width <= NARROW_AREA {
        LIST_NARROW
    } else {
        pvault_ui::layout::LIST
    }
}

/// The caption over the list: what it shows and in which order.
pub fn caption_label(s: &State) -> String {
    if !s.filter.query.trim().is_empty() {
        return "Search · best match first".into();
    }
    let what = match (&s.filter.kind, s.filter.view) {
        (Some(k), View::All) => list::type_plural(k).to_owned(),
        (_, v) => v.label().to_owned(),
    };
    let vault = s
        .filter
        .vault
        .as_deref()
        .map(|id| list::vault_name(s.vaults.as_deref(), id))
        .filter(|n| !n.is_empty());
    match vault {
        Some(v) => format!("{v} · {what} · A–Z"),
        None => format!("{what} · A–Z"),
    }
}

/// The search field: search icon, the input, the `Ctrl+K` hint.
fn search_field(s: &State) -> Element<'_, Msg> {
    let live = s
        .items
        .as_deref()
        .map_or(0, |i| list::count(i, &Filter::default(), View::All));
    let placeholder = if s.items.is_some() {
        format!(
            "Search {} {}",
            group_count(live),
            if live == 1 { "item" } else { "items" }
        )
    } else {
        "Search".to_owned()
    };
    blocks::search_field(
        ui::input(&placeholder, &s.filter.query, pvault_ui::Field::Normal)
            .id(SEARCH_INPUT)
            .on_input(Msg::Query),
        Some("Ctrl+K"),
    )
}

fn new_menu<'a>(sel: usize) -> Element<'a, Msg> {
    let entries = NEW_MENU
        .iter()
        .enumerate()
        .map(|(i, (k, icon, letter))| IconMenuItem {
            icon: *icon,
            label: match k {
                Some(k) => list::type_label(k),
                None => "Import from another app…",
            },
            // Import has no letter; it shows its own chord.
            key: Some(if letter.is_empty() {
                IMPORT_KEY
            } else {
                *letter
            }),
            on_press: Some(new_menu_msg(i)),
            selected: i == sel,
        })
        .collect();
    icon_menu(260.0, entries)
}

fn list_column(s: &State, width: f32) -> Element<'_, Msg> {
    let shown = s.shown();
    let n = shown.len();
    let caption_row = row![
        container(ui::caption(caption_label(s)))
            .width(Length::Fill)
            .clip(true),
        ui::mono_caption(group_count(n)),
        blocks::tip(
            ui::icon_button(Icon::Rotate, (!s.loading).then_some(Msg::Reload), false),
            "Reload",
        ),
        blocks::tip(
            ui::icon_button(Icon::Add, Some(Msg::ToggleNewMenu), s.new_menu_open),
            "New…",
        ),
    ]
    .spacing(space::XS)
    .align_y(Alignment::Center);
    let head = container(column![search_field(s), caption_row].spacing(10)).padding(Padding {
        top: 12.0,
        right: 8.0,
        bottom: 6.0,
        left: 12.0,
    });
    let body: Element<'_, Msg> = match &s.items {
        None if s.error.is_none() => list::skeleton(),
        None => container(list::empty_state(
            "The list didn't load".into(),
            "See the message above; Reload tries again.".into(),
        ))
        .padding(space::L)
        .into(),
        Some(_) if shown.is_empty() => {
            let live = s
                .items
                .as_deref()
                .map_or(0, |i| list::count(i, &Filter::default(), View::All));
            let vault = s.filter.vault.as_deref().unwrap_or("");
            let vault = list::vault_name(s.vaults.as_deref(), vault);
            let (h, b) = list::empty_text(&s.filter, live, vault, s.trash_days());
            let mut c = column![list::empty_state(h, b)].spacing(space::M);
            if !s.filter.query.trim().is_empty() && s.filter.narrowed(vault).is_some() {
                c = c.push(ui::button(
                    "Search all items",
                    UiKind::Secondary,
                    ButtonSize::Compact,
                    None,
                    Some(Msg::SearchAll),
                ));
            }
            container(c).padding(space::L).into()
        }
        Some(_) => list::list_view(
            &shown,
            s.selected.as_deref(),
            &s.bulk.marked,
            width,
            |it| s.icon_of(it),
            Msg::Click,
        ),
    };
    let mut col = column![head, ui::divider()]
        .width(width)
        .height(Length::Fill);
    // The bar goes under the list: above it, the rows would move away under the pointer between
    // two Ctrl+clicks.
    col = col.push(container(body).height(Length::Fill));
    if let Some(b) = bulk::bar(s) {
        col = col.push(ui::divider()).push(b);
    }
    if s.filter.query.trim().is_empty()
        && let Some(f) = list::letter_footer(&shown, s.selected.as_deref())
    {
        col = col.push(list_footer(f));
    }
    if !s.new_menu_open {
        return col.into();
    }
    stack![
        col,
        mouse_area(Space::new().width(Length::Fill).height(Length::Fill))
            .on_press(Msg::CloseNewMenu),
        container(new_menu(s.new_menu_sel))
            .width(width)
            .align_x(Horizontal::Right)
            .padding(Padding {
                top: 92.0,
                right: 8.0,
                ..Padding::ZERO
            }),
    ]
    .into()
}

fn panel<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let vaults = s.vaults.as_deref().unwrap_or(&[]);
    // The vault's name only when there is more than one.
    let vault = |id: &str| {
        if vaults.len() > 1 {
            list::vault_name(Some(vaults), id)
        } else {
            ""
        }
    };
    match &s.panel {
        Panel::Empty => empty_pane(s),
        Panel::Detail => match s.current_detail() {
            Some(d) => {
                let info = detail::Info {
                    vault: vault(&d.view.summary.vault),
                    trash_days: list::trash_days(Some(vaults), Some(&d.view.summary.vault)),
                    icon: s.icon_of(&d.view.summary),
                };
                detail::overlay(d, blocks::pane_frame(detail::view(d, info, ctx.now_ms)))
                    .map(Msg::Detail)
            }
            None => match s.selected.as_deref().and_then(|id| s.summary(id)) {
                Some(it) => {
                    let info = detail::Info {
                        vault: vault(&it.vault),
                        trash_days: None,
                        icon: s.icon_of(it),
                    };
                    blocks::pane_frame(detail::loading(it, info, ctx.now_ms)).map(Msg::Detail)
                }
                None => blocks::pane_frame(ui::caption("Loading…")),
            },
        },
        Panel::Edit(e) => blocks::pane_frame(edit::view(e)).map(Msg::Edit),
        Panel::Generator(g) => blocks::pane_frame(generator::view(g, false).map(Msg::Gen)),
        Panel::Import(i) => blocks::pane_frame(import::view(i, vaults).map(Msg::Import)),
        Panel::Fork(f) => {
            blocks::pane_frame(fork::view(f, s.fork_suspected, vaults).map(Msg::Fork))
        }
    }
}

/// What the empty pane says: an empty vault (with its two ways in), a search with no hits, an
/// empty trash, or plainly nothing selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyPane {
    /// Nothing selected.
    NoneSelected,
    /// The vault has no live items at all.
    EmptyVault,
    /// The search found nothing.
    NoResults,
    /// The trash view, empty.
    EmptyTrash,
}

/// Which empty pane to show.
pub fn empty_pane_kind(s: &State) -> EmptyPane {
    let Some(items) = s.items.as_deref() else {
        return EmptyPane::NoneSelected;
    };
    let shown = s.shown().is_empty();
    if shown && !s.filter.query.trim().is_empty() {
        EmptyPane::NoResults
    } else if shown && s.filter.view == View::Trash {
        EmptyPane::EmptyTrash
    } else if s.filter.view == View::All
        && s.filter.kind.is_none()
        && list::count(items, &Filter::default(), View::All) == 0
    {
        EmptyPane::EmptyVault
    } else {
        EmptyPane::NoneSelected
    }
}

fn empty_pane(s: &State) -> Element<'_, Msg> {
    match empty_pane_kind(s) {
        EmptyPane::EmptyVault => pane_empty(
            "Your vault is empty",
            "Add logins one by one, or bring them all in from a CSV export of Microsoft \
             Edge, Apple Passwords, Bitwarden, 1Password, KeePass or Firefox. Imported passwords \
             are queued for rotation.",
            vec![
                ui::button(
                    "New login",
                    UiKind::Primary,
                    ButtonSize::Regular,
                    Some("Ctrl+N"),
                    Some(Msg::New(NewChoice(kinds::LOGIN))),
                )
                .into(),
                ui::button(
                    "Import from another app",
                    UiKind::Secondary,
                    ButtonSize::Regular,
                    None,
                    Some(Msg::OpenImport),
                )
                .into(),
            ],
        ),
        EmptyPane::NoResults => pane_empty(
            "Nothing found",
            "Clear the search with Esc, or make a new login with Ctrl+N.",
            Vec::new(),
        ),
        EmptyPane::EmptyTrash => pane_empty(
            "Nothing in the trash",
            "Deleted items wait here first, so you can still restore them.",
            Vec::new(),
        ),
        EmptyPane::NoneSelected => pane_empty(
            "No item selected",
            "Search, or move with ↑ ↓ (Ctrl+↓ jumps a letter). Ctrl+N makes a new login. Ctrl+click \
             and Shift+click select several items.",
            Vec::new(),
        ),
    }
}

/// The banners at the top of the items area (fork suspected, load errors).
fn banners(s: &State) -> Vec<Element<'_, Msg>> {
    let mut v = Vec::new();
    if s.fork_suspected && !matches!(s.panel, Panel::Fork(_)) {
        v.push(ui::banner(
            Tone::Danger,
            "Fork suspected.",
            "The server may be showing this device a different history than your other \
             devices. Compare fingerprints before changing anything.",
            Some(
                ui::button(
                    "Compare now",
                    UiKind::Danger,
                    ButtonSize::Small,
                    None,
                    Some(Msg::OpenFork),
                )
                .into(),
            ),
        ));
    }
    if let Some(e) = &s.error {
        v.push(ui::banner(
            Tone::Danger,
            "",
            e.as_str(),
            Some(
                ui::button(
                    "Try again",
                    UiKind::Secondary,
                    ButtonSize::Small,
                    None,
                    (!s.loading).then_some(Msg::Reload),
                )
                .into(),
            ),
        ));
    }
    v
}

/// `page` with the "Save changes?" question on top while it is up ([`question_key`] has its keys).
fn leave_question<'a>(s: &'a State, page: Element<'a, Msg>) -> Element<'a, Msg> {
    let (Some(_), Panel::Edit(ed)) = (&s.leaving, &s.panel) else {
        return page;
    };
    let what = match ed.title.trim() {
        "" => format!("new {}", list::type_label(&ed.kind).to_lowercase()),
        t => ui::ellipsize(t, 40).into_owned(),
    };
    let body = if ed.conflict {
        "This item changed on another device, so what you typed here can't be saved over it."
    } else {
        "You changed something here and didn't save it yet."
    };
    let save = (!ed.busy && !ed.conflict).then_some(Msg::LeaveSave);
    let button = |label, kind, hint, m| ui::button(label, kind, ButtonSize::Dialog, hint, m).into();
    let actions = ui::dialog_actions(
        Some(button(
            "Discard",
            UiKind::Danger,
            None,
            (!ed.busy).then_some(Msg::LeaveDiscard),
        )),
        vec![
            button(
                "Keep editing",
                UiKind::Secondary,
                Some("Esc"),
                Some(Msg::LeaveStay),
            ),
            button(
                if ed.busy { "Saving…" } else { "Save" },
                UiKind::Primary,
                Some("Enter"),
                save,
            ),
        ],
    );
    let dialog = ui::dialog(
        what,
        "Save changes?",
        column![ui::small(body).color(color::text_muted()), actions].spacing(20),
        None,
    );
    ui::modal(page, dialog)
}

/// View.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let ctx = *ctx;
    let mut c = column![].spacing(0);
    let b = banners(s);
    if !b.is_empty() {
        c = c.push(
            column(b)
                .spacing(space::S)
                .padding(Padding::from([space::S, space::M])),
        );
    }
    c = c.push(
        responsive(move |size| {
            let w = list_width(size.width);
            row![list_column(s, w), blocks::vline(), panel(s, &ctx)]
                .height(Length::Fill)
                .into()
        })
        .height(Length::Fill),
    );
    leave_question(s, bulk::overlay(s, c.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;
    use crate::screens::test_support::status;
    use list::tests::item;
    use pvault_native::ipc::{FieldView, ItemView, SessionState, SessionStatus};

    pub(super) fn ctx_with(st: &SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "https://passwords.example.invalid",
            now_ms: 1_000,
            daemon_version: None,
            lock_reason: None,
        }
    }

    pub(super) fn loaded(ctx: &Ctx<'_>) -> State {
        let (mut s, e) = enter(ctx);
        assert_eq!(e.requests(), ["list_vaults", "list_items"]);
        update(
            &mut s,
            Msg::Vaults(ok(Reply::Vaults(vec![VaultSummary {
                id: "v1".into(),
                name: "Personal".into(),
                items: 3,
                keyring: false,
                keyring_role: None,
                trash_retention_days: None,
            }]))),
            ctx,
        );
        let mut a = item("a", "v1", kinds::LOGIN, "Alpha");
        a.urls = vec!["https://alpha.example".into()];
        let b = item("b", "v1", kinds::LOGIN, "Beta");
        let mut t = item("t", "v1", kinds::LOGIN, "Trashed");
        t.trashed = true;
        update(&mut s, Msg::Items(ok(Reply::Items(vec![a, b, t]))), ctx);
        s
    }

    /// Item icons: the list asks for the items with a key, once per key, and shows the pixels
    /// only while the item's key still matches; a failed batch is asked again on the next load.
    #[test]
    fn icons_are_fetched_once_per_key() {
        use pvault_native::ipc::ItemIconView;
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let (mut s, _) = enter(&ctx);
        let mut a = item("a", "v1", kinds::LOGIN, "Alpha");
        a.icon = Some("k1".into());
        let b = item("b", "v1", kinds::LOGIN, "Beta");
        let e = update(
            &mut s,
            Msg::Items(ok(Reply::Items(vec![a.clone(), b]))),
            &ctx,
        );
        assert_eq!(e.requests(), ["item_icons"]);
        let Request::ItemIcons { items } = e.request_list()[0] else {
            panic!()
        };
        assert_eq!(items, &vec![a.item_ref()]);
        let m = e
            .answer(ok(Reply::ItemIcons(vec![
                ItemIconView::new(
                    "v1".into(),
                    "a".into(),
                    "k1".into(),
                    64,
                    64,
                    vec![7; 64 * 64 * 4],
                )
                .unwrap(),
            ])))
            .unwrap();
        update(&mut s, m, &ctx);
        assert!(s.icon_of(&a).is_some());
        // Same key: not asked again. A new key: asked, and the old pixels aren't shown.
        let e = update(&mut s, Msg::Items(ok(Reply::Items(vec![a.clone()]))), &ctx);
        assert!(e.requests().is_empty());
        a.icon = Some("k2".into());
        let e = update(&mut s, Msg::Items(ok(Reply::Items(vec![a.clone()]))), &ctx);
        assert_eq!(e.requests(), ["item_icons"]);
        assert!(s.icon_of(&a).is_none());
        let m = e.answer(Err(crate::ipc::UiError::not_connected())).unwrap();
        update(&mut s, m, &ctx);
        let e = update(&mut s, Msg::Items(ok(Reply::Items(vec![a.clone()]))), &ctx);
        assert_eq!(e.requests(), ["item_icons"]);
        // Removed: no key, nothing drawn.
        a.icon = None;
        assert!(s.icon_of(&a).is_none());
    }

    /// A new item's default vault skips the daemon's Keyring vault even when it is listed first,
    /// and is never the Keyring vault by default (owner bug 2026-11-18); a filtered vault wins.
    #[test]
    fn default_vault_skips_keyring() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        let vault = |id: &str, name: &str, keyring: bool| VaultSummary {
            id: id.into(),
            name: name.into(),
            items: 1,
            keyring,
            keyring_role: None,
            trash_retention_days: None,
        };
        update(
            &mut s,
            Msg::Vaults(ok(Reply::Vaults(vec![
                vault("k", "Keyring", true),
                vault("p", "Personal", false),
            ]))),
            &ctx,
        );
        assert_eq!(s.default_vault().as_deref(), Some("p"));
        update(
            &mut s,
            Msg::Vaults(ok(Reply::Vaults(vec![vault("k", "Keyring", true)]))),
            &ctx,
        );
        assert_eq!(s.default_vault(), None);
        s.filter.vault = Some("k".into());
        assert_eq!(s.default_vault().as_deref(), Some("k"));
    }

    pub(super) fn view_of(id: &str) -> ItemView {
        ItemView {
            summary: item(id, "v1", kinds::LOGIN, "Alpha"),
            fields: vec![
                FieldView {
                    id: format!("{id}-u"),
                    label: "Username".into(),
                    kind: kinds::USERNAME.into(),
                    concealed: false,
                    value: Some("someone".into()),
                },
                FieldView {
                    id: format!("{id}-p"),
                    label: "Password".into(),
                    kind: kinds::PASSWORD.into(),
                    concealed: true,
                    value: None,
                },
            ],
            attachments: vec![],
            field_corrections: Vec::new(),
        }
    }

    pub(super) fn key(s: &mut State, k: Key, mods: Modifiers, ctx: &Ctx<'_>) -> Effect<Msg> {
        on_key(s, &k, mods, false, ctx).unwrap_or(Effect::None)
    }

    #[test]
    fn ctrl_g_in_the_editor_opens_the_generator_for_the_password() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        update(&mut s, Msg::New(NewChoice(kinds::LOGIN)), &ctx);
        let pw = match &s.panel {
            Panel::Edit(e) => e.password_field().expect("a login has a password field"),
            _ => panic!("the editor is open"),
        };
        let e = key(&mut s, Key::Character("g".into()), Modifiers::CTRL, &ctx);
        assert!(!matches!(e, Effect::None), "the generator starts");
        match &s.panel {
            Panel::Edit(ed) => assert_eq!(ed.generator.as_ref().map(|g| g.0), Some(pw)),
            _ => panic!("still editing"),
        }
        let _: Element<'_, Msg> = view(&s, &ctx);
    }

    #[test]
    fn keyboard_selects_and_copies() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        assert_eq!(s.shown().len(), 2, "the trashed item is hidden");
        let e = key(
            &mut s,
            Key::Named(Named::ArrowDown),
            Modifiers::empty(),
            &ctx,
        );
        assert_eq!(s.selected.as_deref(), Some("a"));
        assert_eq!(e.requests(), ["get_item"]);
        // Copy before the detail arrived: nothing.
        let shift_ctrl = Modifiers::CTRL | Modifiers::SHIFT;
        assert!(
            key(&mut s, Key::Character("C".into()), shift_ctrl, &ctx)
                .requests()
                .is_empty()
        );
        let m = e.answer(ok(Reply::Item(view_of("a")))).unwrap();
        update(&mut s, m, &ctx);
        let e = key(&mut s, Key::Character("C".into()), shift_ctrl, &ctx);
        match e.request_list()[..] {
            [Request::CopyField { item, field }] => {
                assert_eq!((item.as_str(), field.as_str()), ("a", "a-p"));
            }
            _ => panic!("{e:?}"),
        }
        let e = key(&mut s, Key::Character("u".into()), shift_ctrl, &ctx);
        assert!(
            matches!(e.request_list()[..], [Request::CopyField { field, .. }] if field == "a-u")
        );
        // No one-time code on this item.
        assert!(
            key(&mut s, Key::Character("o".into()), shift_ctrl, &ctx)
                .requests()
                .is_empty()
        );
        let e = key(
            &mut s,
            Key::Named(Named::ArrowDown),
            Modifiers::empty(),
            &ctx,
        );
        assert_eq!(s.selected.as_deref(), Some("b"));
        assert_eq!(e.requests(), ["get_item"]);
        // A late answer for "a" is dropped.
        update(
            &mut s,
            Msg::ItemLoaded("a".into(), ok(Reply::Item(view_of("a")))),
            &ctx,
        );
        assert!(s.current_detail().is_none());
        // Delete trashes the shown item.
        update(
            &mut s,
            Msg::ItemLoaded("b".into(), ok(Reply::Item(view_of("b")))),
            &ctx,
        );
        let e = key(&mut s, Key::Named(Named::Delete), Modifiers::empty(), &ctx);
        assert_eq!(e.requests(), ["trash_item"]);
        // Ctrl+F focuses the search; the app's own keys aren't ours.
        assert!(matches!(
            key(&mut s, Key::Character("f".into()), Modifiers::CTRL, &ctx),
            Effect::Focus(SEARCH_INPUT)
        ));
        assert!(
            on_key(
                &mut s,
                &Key::Character("l".into()),
                Modifiers::CTRL,
                false,
                &ctx
            )
            .is_none()
        );
    }

    #[test]
    fn search_selects_the_first_hit_and_escape_clears() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        let e = update(&mut s, Msg::Query("bet".into()), &ctx);
        assert_eq!(s.selected.as_deref(), Some("b"));
        assert_eq!(e.requests(), ["get_item"]);
        update(&mut s, Msg::Escape, &ctx);
        assert!(s.filter.query.is_empty());
    }

    #[test]
    fn edit_save_reloads_and_selects() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        let e = update(&mut s, Msg::Select("a".into()), &ctx);
        let m = e.answer(ok(Reply::Item(view_of("a")))).unwrap();
        update(&mut s, m, &ctx);
        let e = key(&mut s, Key::Character("e".into()), Modifiers::CTRL, &ctx);
        assert!(matches!(e, Effect::Focus(edit::TITLE_INPUT)));
        assert!(matches!(s.panel, Panel::Edit(_)));
        // Arrows belong to the form now.
        assert!(
            on_key(
                &mut s,
                &Key::Named(Named::ArrowDown),
                Modifiers::empty(),
                false,
                &ctx
            )
            .is_none()
        );
        let e = key(&mut s, Key::Character("s".into()), Modifiers::CTRL, &ctx);
        match e.request_list()[..] {
            [Request::UpdateItem { item, draft, .. }] => {
                assert_eq!(item, "a");
                assert!(
                    draft
                        .fields
                        .iter()
                        .any(|f| f.kind == kinds::PASSWORD && f.keep)
                );
            }
            _ => panic!("{e:?}"),
        }
        let m = e
            .answer(ok(Reply::ItemSaved {
                item: "a".into(),
                revision: 2,
            }))
            .unwrap();
        let e = update(&mut s, m, &ctx);
        assert!(matches!(s.panel, Panel::Detail));
        assert_eq!(e.requests(), ["list_vaults", "list_items", "get_item"]);
    }

    #[test]
    fn new_item_needs_a_vault_and_uses_the_filtered_one() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let (mut s, _) = enter(&ctx);
        update(&mut s, Msg::New(NewChoice(kinds::CARD)), &ctx);
        assert!(s.error.is_some());
        let mut s = loaded(&ctx);
        update(&mut s, Msg::New(NewChoice(kinds::CARD)), &ctx);
        match &s.panel {
            Panel::Edit(e) => assert_eq!(e.target, edit::Target::New { vault: "v1".into() }),
            _ => panic!(),
        }
        // Nothing changed: Esc closes the editor without a question.
        update(&mut s, Msg::Escape, &ctx);
        assert!(matches!(s.panel, Panel::Empty) && s.leaving.is_none());
    }

    /// "a" open in the editor, with a new title that isn't saved.
    fn changed_editor(ctx: &Ctx<'_>) -> State {
        let mut s = loaded(ctx);
        let e = update(&mut s, Msg::Select("a".into()), ctx);
        let m = e.answer(ok(Reply::Item(view_of("a")))).unwrap();
        update(&mut s, m, ctx);
        update(&mut s, Msg::Detail(detail::Msg::Edit), ctx);
        assert!(!s.unsaved(), "opening the editor changes nothing");
        update(&mut s, Msg::Edit(edit::Msg::Title("Alpha 2".into())), ctx);
        assert!(s.unsaved());
        s
    }

    #[test]
    fn a_late_answer_leaves_another_editor_alone() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        // "a" is saved unchanged, and before the answer a new item is typed.
        let mut s = loaded(&ctx);
        let e = update(&mut s, Msg::Select("a".into()), &ctx);
        let m = e.answer(ok(Reply::Item(view_of("a")))).unwrap();
        update(&mut s, m, &ctx);
        update(&mut s, Msg::Detail(detail::Msg::Edit), &ctx);
        let saving = update(&mut s, Msg::Edit(edit::Msg::Save), &ctx);
        // Under a running save nothing is typed.
        update(&mut s, Msg::Edit(edit::Msg::Title("late".into())), &ctx);
        assert!(!s.unsaved());
        update(&mut s, Msg::New(NewChoice(kinds::LOGIN)), &ctx);
        update(&mut s, Msg::Edit(edit::Msg::Title("New one".into())), &ctx);
        let m = saving
            .answer(ok(Reply::ItemSaved {
                item: "a".into(),
                revision: 2,
            }))
            .unwrap();
        let e = update(&mut s, m, &ctx);
        assert!(e.has("Saved."), "{e:?}");
        assert!(s.unsaved() && title_of(&s) == "New one");
        // A refused save of a closed editor is still told.
        let e = update(
            &mut s,
            Msg::EditAnswer(
                0,
                Box::new(edit::Msg::Saved(Err(crate::ipc::UiError::with_code(
                    pvault_native::ipc::ErrorCode::NotFound,
                    "no",
                )))),
            ),
            &ctx,
        );
        assert!(e.has("Not saved"), "{e:?}");
        // The item that was open is deleted for good meanwhile.
        let e = update(
            &mut s,
            Msg::DetailDone(
                "a".into(),
                Box::new(detail::Msg::Done(detail::Op::Delete, ok(Reply::Ok))),
            ),
            &ctx,
        );
        assert!(e.has("Deleted for good."), "{e:?}");
        assert!(s.selected.is_none() && s.unsaved() && title_of(&s) == "New one");
    }

    fn title_of(s: &State) -> &str {
        match &s.panel {
            Panel::Edit(e) => &e.title,
            _ => panic!("the editor is closed"),
        }
    }

    /// D123: whatever would replace the editor asks first when something isn't saved, and only
    /// then.
    #[test]
    fn unsaved_changes_are_asked_about_before_anything_replaces_the_editor() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let ways: Vec<(&str, Msg)> = vec![
            ("another item", Msg::Click("b".into())),
            ("an item from another screen", Msg::OpenItem("b".into())),
            ("New", Msg::New(NewChoice(kinds::CARD))),
            ("Generator", Msg::OpenGenerator),
            ("Import", Msg::OpenImport),
            ("Compare", Msg::OpenFork),
            ("Cancel", Msg::Edit(edit::Msg::Cancel)),
            ("Esc", Msg::Escape),
        ];
        for (what, m) in &ways {
            let mut s = changed_editor(&ctx);
            let e = update(&mut s, m.clone(), &ctx);
            assert!(e.requests().is_empty(), "{what}");
            assert!(s.leaving.is_some(), "{what}");
            let _: Element<'_, Msg> = view(&s, &ctx);
            // Keep editing: the text is still there.
            update(&mut s, Msg::LeaveStay, &ctx);
            assert_eq!(title_of(&s), "Alpha 2", "{what}");
            assert!(s.leaving.is_none() && s.unsaved(), "{what}");
        }
        for (what, m) in ways {
            let mut s = loaded(&ctx);
            update(&mut s, Msg::New(NewChoice(kinds::LOGIN)), &ctx);
            update(&mut s, m, &ctx);
            assert!(s.leaving.is_none(), "{what}: nothing changed, no question");
        }
        // The item that is being edited is already open; no question, no lost text.
        let mut s = changed_editor(&ctx);
        update(&mut s, Msg::Click("a".into()), &ctx);
        assert!(s.leaving.is_none());
        assert_eq!(title_of(&s), "Alpha 2");
    }

    #[test]
    fn discard_and_save_go_on_with_what_was_asked() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = changed_editor(&ctx);
        update(&mut s, Msg::Click("b".into()), &ctx);
        let e = update(&mut s, Msg::LeaveDiscard, &ctx);
        assert_eq!(e.requests(), ["get_item"]);
        assert_eq!(s.selected.as_deref(), Some("b"));
        assert!(!s.unsaved());

        let mut s = changed_editor(&ctx);
        update(&mut s, Msg::Click("b".into()), &ctx);
        let e = update(&mut s, Msg::LeaveSave, &ctx);
        assert_eq!(e.requests(), ["update_item"]);
        assert!(s.leaving.is_some(), "waits for the answer");
        let m = e
            .answer(ok(Reply::ItemSaved {
                item: "a".into(),
                revision: 2,
            }))
            .unwrap();
        update(&mut s, m, &ctx);
        assert_eq!(s.selected.as_deref(), Some("b"));
        assert!(matches!(s.panel, Panel::Detail) && s.leaving.is_none());

        // Another screen.
        let mut s = changed_editor(&ctx);
        assert!(ask_first(&mut s, Leave::Go(Route::Health)));
        let e = update(&mut s, Msg::LeaveDiscard, &ctx);
        assert_eq!(e.navigation(), Some(Route::Health));
        let mut s = changed_editor(&ctx);
        assert!(ask_first(&mut s, Leave::Quit));
        let m = update(&mut s, Msg::LeaveSave, &ctx)
            .answer(ok(Reply::ItemSaved {
                item: "a".into(),
                revision: 2,
            }))
            .unwrap();
        assert!(update(&mut s, m, &ctx).has("CloseWindow"));
    }

    /// The question's Esc and Enter hints are true, wherever the focus is; nothing else gets
    /// through to the editor under it.
    #[test]
    fn the_save_question_takes_esc_and_enter() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let none = Modifiers::empty();
        for captured in [false, true] {
            let mut s = changed_editor(&ctx);
            update(&mut s, Msg::Click("b".into()), &ctx);
            let esc = Key::Named(Named::Escape);
            assert!(on_key(&mut s, &esc, none, captured, &ctx).is_some());
            assert!(s.leaving.is_none() && s.unsaved());
            assert_eq!(title_of(&s), "Alpha 2");

            update(&mut s, Msg::Click("b".into()), &ctx);
            let g = Key::Character("g".into());
            assert!(on_key(&mut s, &g, Modifiers::CTRL, captured, &ctx).is_none());
            let enter = Key::Named(Named::Enter);
            let e = on_key(&mut s, &enter, none, captured, &ctx).unwrap();
            assert_eq!(e.requests(), ["update_item"]);
            // Enter again while it saves: once is enough.
            let e = on_key(&mut s, &enter, none, captured, &ctx).unwrap();
            assert!(e.requests().is_empty());
        }
    }

    #[test]
    fn a_failed_save_keeps_the_editor_and_its_text() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = changed_editor(&ctx);
        update(&mut s, Msg::Click("b".into()), &ctx);
        let m = update(&mut s, Msg::LeaveSave, &ctx)
            .answer(Err(crate::ipc::UiError::not_connected()))
            .unwrap();
        let e = update(&mut s, m, &ctx);
        assert!(e.requests().is_empty());
        assert_eq!(title_of(&s), "Alpha 2");
        assert!(s.leaving.is_none() && s.unsaved());
        assert_eq!(s.selected.as_deref(), Some("a"));
        // A field that needs attention: nothing is sent, the editor says why.
        update(&mut s, Msg::Edit(edit::Msg::Title("  ".into())), &ctx);
        update(&mut s, Msg::Click("b".into()), &ctx);
        let e = update(&mut s, Msg::LeaveSave, &ctx);
        assert!(e.requests().is_empty() && s.leaving.is_none());
        assert_eq!(title_of(&s), "  ");
    }

    #[test]
    fn an_item_opens_in_the_list_that_holds_it() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        s.filter.query = "zzz".into();
        s.filter.kind = Some(kinds::CARD.into());
        let e = update(&mut s, Msg::OpenItem("b".into()), &ctx);
        assert_eq!(e.requests(), ["get_item"]);
        assert_eq!(s.filter, Filter::default());
        update(&mut s, Msg::OpenItem("t".into()), &ctx);
        assert_eq!(s.filter.view, View::Trash);
        // Before the list came: its place is shown once it does.
        let (mut s, _) = enter(&ctx);
        update(&mut s, Msg::OpenItem("x".into()), &ctx);
        let mut x = item("x", "v1", kinds::LOGIN, "X");
        x.archived = true;
        update(&mut s, Msg::Items(ok(Reply::Items(vec![x]))), &ctx);
        assert_eq!(s.filter.view, View::Archived);
        assert_eq!(s.selected.as_deref(), Some("x"));
    }

    #[test]
    fn search_all_keeps_the_words_and_drops_the_filter() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        update(&mut s, Msg::Pick(View::All, Some(kinds::CARD.into())), &ctx);
        update(&mut s, Msg::Query("beta".into()), &ctx);
        assert!(s.shown().is_empty());
        let _: Element<'_, Msg> = view(&s, &ctx);
        let e = update(&mut s, Msg::SearchAll, &ctx);
        assert_eq!(s.filter.query, "beta");
        assert_eq!(s.filter.kind, None);
        assert_eq!(s.shown().len(), 1);
        assert_eq!(e.requests(), ["get_item"], "the hit opens, as while typing");
    }

    #[test]
    fn events_reload_show_the_fork_screen_and_route_progress() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        let e = update(&mut s, Msg::Select("a".into()), &ctx);
        let m = e.answer(ok(Reply::Item(view_of("a")))).unwrap();
        update(&mut s, m, &ctx);
        let e = on_event(&mut s, &Event::ItemsChanged, &ctx);
        assert_eq!(e.requests(), ["list_vaults", "list_items", "get_item"]);
        // A second change while loading is queued, not doubled.
        assert_eq!(
            on_event(&mut s, &Event::ItemsChanged, &ctx).requests(),
            ["get_item"]
        );
        let e = update(&mut s, Msg::Items(ok(Reply::Items(vec![]))), &ctx);
        assert_eq!(e.requests(), ["list_vaults", "list_items"]);

        let e = on_event(&mut s, &Event::ForkSuspected, &ctx);
        assert!(s.fork_suspected);
        assert!(matches!(s.panel, Panel::Fork(_)));
        assert_eq!(e.requests(), ["head_fingerprints"]);

        update(&mut s, Msg::Fork(fork::Msg::Close), &ctx);
        let d = s.detail.as_mut().unwrap();
        d.transfer = Some(detail::Transfer {
            id: 5,
            label: String::new(),
            done: 0,
            total: 0,
        });
        on_event(
            &mut s,
            &Event::AttachmentProgress {
                transfer_id: 5,
                done: 3,
                total: 9,
                audience: pvault_native::ipc::PromptAudience::Connection(1),
            },
            &ctx,
        );
        let t = s.detail.as_ref().unwrap().transfer.as_ref().unwrap();
        assert_eq!(t.done, 3);
    }

    #[test]
    fn conflict_copy_opens_the_original_and_delete_forever_clears() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        s.filter.view = View::Conflicts;
        let e = update(
            &mut s,
            Msg::Detail(detail::Msg::OpenOriginal("b".into())),
            &ctx,
        );
        assert_eq!(s.filter.view, View::All);
        assert_eq!(s.selected.as_deref(), Some("b"));
        assert_eq!(e.requests(), ["get_item"]);

        let mut v = view_of("t");
        v.summary.trashed = true;
        s.selected = Some("t".into());
        update(
            &mut s,
            Msg::ItemLoaded("t".into(), ok(Reply::Item(v))),
            &ctx,
        );
        let e = key(&mut s, Key::Named(Named::Delete), Modifiers::empty(), &ctx);
        assert!(e.requests().is_empty(), "Delete in the trash asks first");
        let e = update(&mut s, Msg::Detail(detail::Msg::Confirm), &ctx);
        assert_eq!(e.requests(), ["delete_item"]);
        let m = e.answer(ok(Reply::Ok)).unwrap();
        let e = update(&mut s, m, &ctx);
        assert!(s.selected.is_none() && s.detail.is_none());
        assert_eq!(e.requests(), ["list_vaults", "list_items"]);
    }

    /// The proto additions survive the CBOR round trip, and an older daemon's item (without the
    /// new fields) still decodes.
    #[test]
    fn proto_additions_round_trip() {
        use pvault_native::ipc::{
            ClientMsg, FieldDraft, HeadFingerprintView, HeadFingerprintsView, ItemDraft,
            RequestFrame, SecretField, ServerMsg, UrlEntryView, decode, encode,
        };
        let req = ClientMsg::Request(RequestFrame {
            id: 1,
            request: Request::UpdateItem {
                item: "i".into(),
                base_revision: 3,
                draft: ItemDraft {
                    kind: kinds::LOGIN.into(),
                    title: "T".into(),
                    fields: vec![FieldDraft {
                        id: Some("f".into()),
                        label: "Password".into(),
                        kind: kinds::PASSWORD.into(),
                        value: SecretField::from_slice(b""),
                        keep: true,
                    }],
                    url_entries: Some(vec![UrlEntryView {
                        value: "https://a.example".into(),
                        mode: "prefix".into(),
                        cert_sha256: vec![],
                    }]),
                    tags: Some(vec!["x".into()]),
                    sensitive: Some(true),
                    ..ItemDraft::default()
                },
            },
        });
        match decode::<ClientMsg>(&encode(&req).unwrap()[4..]).unwrap() {
            ClientMsg::Request(RequestFrame {
                request: Request::UpdateItem { draft, .. },
                ..
            }) => {
                assert_eq!(draft.sensitive, Some(true));
                assert_eq!(draft.url_entries.unwrap()[0].mode, "prefix");
                assert!(draft.fields[0].keep);
            }
            other => panic!("{other:?}"),
        }
        for r in [
            Request::DeleteItem { item: "i".into() },
            Request::HeadFingerprints,
            Request::AddAttachment {
                item: "i".into(),
                path: "/p".into(),
                transfer_id: 2,
            },
        ] {
            let f = ClientMsg::Request(RequestFrame { id: 1, request: r });
            assert!(decode::<ClientMsg>(&encode(&f).unwrap()[4..]).is_ok());
        }
        let ev = ServerMsg::Event(Event::AttachmentProgress {
            transfer_id: 2,
            done: 1,
            total: 4,
            audience: pvault_native::ipc::PromptAudience::All,
        });
        assert!(matches!(
            decode::<ServerMsg>(&encode(&ev).unwrap()[4..]).unwrap(),
            ServerMsg::Event(Event::AttachmentProgress { total: 4, .. })
        ));
        let h = HeadFingerprintsView {
            account: HeadFingerprintView {
                seq: 1,
                fingerprint: "1a2b".into(),
            },
            ..HeadFingerprintsView::default()
        };
        let back: HeadFingerprintsView = decode(&encode(&h).unwrap()[4..]).unwrap();
        assert_eq!(back.account.seq, 1);
        // An item summary as the wave-A daemon sends it.
        let old: std::collections::BTreeMap<&str, &str> = [
            ("id", "i"),
            ("vault", "v"),
            ("kind", "login"),
            ("title", "T"),
        ]
        .into();
        let back: ItemSummary = decode(&encode(&old).unwrap()[4..]).unwrap();
        assert!(!back.sensitive && back.url_entries.is_empty() && back.conflict_of.is_none());
    }

    #[test]
    fn sidebar_counts_and_picks() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let (s0, _) = enter(&ctx);
        assert!(!sidebar(&s0).loaded, "no counts before the list arrives");
        let mut s = loaded(&ctx);
        s.items.as_mut().unwrap()[1].needs_rotation = true;
        let sb = sidebar(&s);
        assert!(sb.loaded);
        assert_eq!(sb.all, 2);
        assert_eq!(sb.types[0], (kinds::LOGIN, 2));
        assert!(sb.views.contains(&(View::Trash, 1)));
        assert!(sb.views.contains(&(View::NeedsRotation, 1)));
        assert_eq!(sb.vaults, [("v1".to_owned(), "Personal".to_owned())]);
        update(&mut s, Msg::Pick(View::All, Some(kinds::CARD.into())), &ctx);
        assert_eq!(s.filter.kind.as_deref(), Some(kinds::CARD));
        assert_eq!(caption_label(&s), "Cards · A–Z");
        update(&mut s, Msg::Pick(View::Trash, None), &ctx);
        assert_eq!(
            (s.filter.view, s.filter.kind.as_deref()),
            (View::Trash, None)
        );
        assert_eq!(sidebar(&s).filter.view, View::Trash);
        assert_eq!(s.shown().len(), 1);
        s.filter.query = "x".into();
        assert_eq!(caption_label(&s), "Search · best match first");
    }

    #[test]
    fn menus_open_close_and_escape_closes_them_first() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        update(&mut s, Msg::ToggleNewMenu, &ctx);
        assert!(s.new_menu_open);
        s.filter.query = "al".into();
        update(&mut s, Msg::Escape, &ctx);
        assert!(!s.new_menu_open);
        assert_eq!(s.filter.query, "al", "the first Esc only closes the menu");
        update(&mut s, Msg::ToggleNewMenu, &ctx);
        update(&mut s, Msg::New(NewChoice(kinds::LOGIN)), &ctx);
        assert!(!s.new_menu_open && matches!(s.panel, Panel::Edit(_)));
        update(&mut s, Msg::Escape, &ctx);

        // The detail's More menu: copy through the same path as the shortcut, then it closes.
        let e = update(&mut s, Msg::Select("a".into()), &ctx);
        let m = e.answer(ok(Reply::Item(view_of("a")))).unwrap();
        update(&mut s, m, &ctx);
        update(&mut s, Msg::Detail(detail::Msg::ToggleMenu), &ctx);
        assert!(s.current_detail().unwrap().menu_open);
        let e = update(
            &mut s,
            Msg::Detail(detail::Msg::CopyRole(kinds::PASSWORD)),
            &ctx,
        );
        assert!(
            matches!(e.request_list()[..], [Request::CopyField { field, .. }] if field == "a-p")
        );
        assert!(!s.current_detail().unwrap().menu_open);
        update(&mut s, Msg::Detail(detail::Msg::ToggleMenu), &ctx);
        update(&mut s, Msg::Escape, &ctx);
        assert!(!s.current_detail().unwrap().menu_open);
        assert!(matches!(s.panel, Panel::Detail));
    }

    #[test]
    fn the_rotation_link_opens_the_queue_at_this_item() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        // The real queue opens, at this item.
        s.selected = Some("b".into());
        let e = update(&mut s, Msg::Detail(detail::Msg::OpenRotationQueue), &ctx);
        assert!(
            matches!(e, Effect::OpenRotation(ref id) if id == "b"),
            "{e:?}"
        );
    }

    #[test]
    fn new_menu_keys_pick_types_and_import() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        update(&mut s, Msg::ToggleNewMenu, &ctx);
        assert_eq!(s.new_menu_sel, 0);
        // A letter typed into the search field stays there.
        assert!(
            on_key(
                &mut s,
                &Key::Character("c".into()),
                Modifiers::empty(),
                true,
                &ctx
            )
            .is_none()
        );
        assert!(s.new_menu_open);
        key(&mut s, Key::Character("c".into()), Modifiers::empty(), &ctx);
        assert!(!s.new_menu_open);
        assert!(matches!(&s.panel, Panel::Edit(e) if e.kind == kinds::CARD));
        update(&mut s, Msg::Edit(edit::Msg::Cancel), &ctx);
        // Arrows wrap; Enter picks the selected entry (the last one opens import).
        update(&mut s, Msg::ToggleNewMenu, &ctx);
        key(&mut s, Key::Named(Named::ArrowUp), Modifiers::empty(), &ctx);
        assert_eq!(s.new_menu_sel, NEW_MENU.len() - 1);
        key(&mut s, Key::Named(Named::Enter), Modifiers::empty(), &ctx);
        assert!(!s.new_menu_open && matches!(s.panel, Panel::Import(_)));
        for (i, (k, _, _)) in NEW_MENU.iter().enumerate().take(edit::CREATABLE.len()) {
            assert_eq!(*k, Some(edit::CREATABLE[i]));
        }
        let _: Element<'_, Msg> = new_menu(2);
    }

    #[test]
    fn ctrl_arrows_jump_letters_and_long_lists_get_a_footer() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        let e = key(&mut s, Key::Named(Named::ArrowDown), Modifiers::CTRL, &ctx);
        assert_eq!(s.selected.as_deref(), Some("a"));
        assert_eq!(e.requests(), ["get_item"]);
        key(&mut s, Key::Named(Named::ArrowDown), Modifiers::CTRL, &ctx);
        assert_eq!(s.selected.as_deref(), Some("b"), "Alpha → Beta");
        key(&mut s, Key::Named(Named::ArrowUp), Modifiers::CTRL, &ctx);
        assert_eq!(s.selected.as_deref(), Some("a"));
        let many: Vec<ItemSummary> = (0..list::LETTER_FOOTER_MIN)
            .map(|i| item(&format!("k{i}"), "v1", kinds::LOGIN, &format!("Kasa {i}")))
            .collect();
        update(&mut s, Msg::Items(ok(Reply::Items(many))), &ctx);
        assert!(list::letter_footer(&s.shown(), None).is_some());
        let _: Element<'_, Msg> = view(&s, &ctx);
    }

    #[test]
    fn the_empty_pane_says_why() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let (s0, _) = enter(&ctx);
        assert_eq!(empty_pane_kind(&s0), EmptyPane::NoneSelected);
        let mut s = loaded(&ctx);
        assert_eq!(empty_pane_kind(&s), EmptyPane::NoneSelected);
        s.filter.query = "gitea".into();
        assert_eq!(empty_pane_kind(&s), EmptyPane::NoResults);
        s.filter.query.clear();
        update(&mut s, Msg::Pick(View::Trash, None), &ctx);
        assert_eq!(
            empty_pane_kind(&s),
            EmptyPane::NoneSelected,
            "one trashed item"
        );
        update(&mut s, Msg::Items(ok(Reply::Items(vec![]))), &ctx);
        assert_eq!(empty_pane_kind(&s), EmptyPane::EmptyTrash);
        update(&mut s, Msg::Pick(View::All, None), &ctx);
        assert_eq!(empty_pane_kind(&s), EmptyPane::EmptyVault);
        let _: Element<'_, Msg> = view(&s, &ctx);
        assert_eq!(saved_text("Forge"), "Saved · Forge");
        assert_eq!(saved_text("  "), "Saved.");
    }

    #[test]
    fn escape_leaves_the_history_page_first() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = loaded(&ctx);
        let e = update(&mut s, Msg::Select("a".into()), &ctx);
        let m = e.answer(ok(Reply::Item(view_of("a")))).unwrap();
        update(&mut s, m, &ctx);
        s.filter.query = "al".into();
        let e = update(&mut s, Msg::Detail(detail::Msg::ToggleHistory), &ctx);
        assert_eq!(e.requests(), ["password_history"]);
        assert!(s.current_detail().unwrap().history_open);
        let _: Element<'_, Msg> = view(&s, &ctx);
        update(&mut s, Msg::Escape, &ctx);
        assert!(!s.current_detail().unwrap().history_open);
        assert_eq!(
            s.filter.query, "al",
            "the first Esc only leaves the history"
        );
    }

    #[test]
    fn narrow_windows_narrow_the_list() {
        assert_eq!(list_width(1280.0 - 220.0), pvault_ui::layout::LIST);
        assert_eq!(list_width(1024.0 - 56.0), pvault_ui::layout::LIST);
        assert_eq!(list_width(900.0 - 56.0), LIST_NARROW);
        assert_eq!(list_width(700.0), LIST_NARROW);
    }

    #[test]
    fn path_expansion() {
        assert_eq!(expand_path("/a/b").as_deref(), Some("/a/b"));
        assert_eq!(expand_path("rel"), None);
        assert_eq!(expand_path("/"), None);
        if let Ok(h) = std::env::var("HOME") {
            assert_eq!(expand_path(" ~/x.csv ").unwrap(), format!("{h}/x.csv"));
        }
    }

    /// The trashed item "t" open in the detail pane.
    fn trashed_open(ctx: &Ctx<'_>) -> State {
        let mut s = loaded(ctx);
        s.filter.view = View::Trash;
        let mut v = view_of("t");
        v.summary.trashed = true;
        s.selected = Some("t".into());
        s.panel = Panel::Detail;
        update(&mut s, Msg::ItemLoaded("t".into(), ok(Reply::Item(v))), ctx);
        s
    }

    fn restore_key(item: &str, search_focused: bool) -> Msg {
        Msg::RestoreKey {
            item: item.into(),
            search_focused,
        }
    }

    #[test]
    fn ctrl_z_restores_the_trashed_item_unless_a_text_field_has_focus() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let z = || Key::Character("z".into());
        let mut s = trashed_open(&ctx);
        // The key asks iced whether the search field has focus first.
        let e = key(&mut s, z(), Modifiers::CTRL, &ctx);
        assert!(matches!(e, Effect::Task(_)), "{e:?}");
        assert!(e.requests().is_empty());
        // Search field focused: its text editing keeps the key.
        let e = update(&mut s, restore_key("t", true), &ctx);
        assert!(e.requests().is_empty());
        // Otherwise the header's Restore request goes out.
        let e = update(&mut s, restore_key("t", false), &ctx);
        assert_eq!(e.request_list().len(), 1);
        assert!(matches!(
            e.request_list()[0],
            Request::RestoreItem { item } if item == "t"
        ));
        // Another item selected in between: nothing.
        let mut s = trashed_open(&ctx);
        s.selected = Some("a".into());
        assert!(
            update(&mut s, restore_key("t", false), &ctx)
                .requests()
                .is_empty()
        );
        // Plain Z, Ctrl+Shift+Z: not ours.
        let mut s = trashed_open(&ctx);
        assert!(on_key(&mut s, &z(), Modifiers::empty(), false, &ctx).is_none());
        assert!(
            on_key(
                &mut s,
                &z(),
                Modifiers::CTRL | Modifiers::SHIFT,
                false,
                &ctx
            )
            .is_none()
        );
    }

    #[test]
    fn ctrl_z_needs_an_open_trashed_item_and_no_dialog_or_form() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let z = Key::Character("z".into());
        // A live item: Ctrl+Z does nothing.
        let mut s = loaded(&ctx);
        s.selected = Some("a".into());
        s.panel = Panel::Detail;
        update(
            &mut s,
            Msg::ItemLoaded("a".into(), ok(Reply::Item(view_of("a")))),
            &ctx,
        );
        assert!(on_key(&mut s, &z, Modifiers::CTRL, false, &ctx).is_none());
        // The Delete forever question is up.
        let mut s = trashed_open(&ctx);
        update(&mut s, Msg::Detail(detail::Msg::AskDeleteForever), &ctx);
        assert!(dialog_open(&s));
        assert!(on_key(&mut s, &z, Modifiers::CTRL, false, &ctx).is_none());
        assert!(
            update(&mut s, restore_key("t", false), &ctx)
                .requests()
                .is_empty()
        );
        // The editor (text fields) or import is open.
        let mut s = trashed_open(&ctx);
        update(&mut s, Msg::OpenImport, &ctx);
        assert!(on_key(&mut s, &z, Modifiers::CTRL, false, &ctx).is_none());
        let mut s = trashed_open(&ctx);
        update(&mut s, Msg::New(NewChoice(kinds::LOGIN)), &ctx);
        assert!(on_key(&mut s, &z, Modifiers::CTRL, false, &ctx).is_none());
        // The More menu or the New… menu is open.
        let mut s = trashed_open(&ctx);
        update(&mut s, Msg::Detail(detail::Msg::ToggleMenu), &ctx);
        assert!(on_key(&mut s, &z, Modifiers::CTRL, false, &ctx).is_none());
    }

    #[test]
    fn ctrl_i_opens_import_like_the_new_menu() {
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let i = Key::Character("i".into());
        let mut s = trashed_open(&ctx);
        let e = key(&mut s, i.clone(), Modifiers::CTRL, &ctx);
        assert!(matches!(s.panel, Panel::Import(_)));
        assert!(matches!(e, Effect::Focus(PATH_INPUT)), "{e:?}");
        assert!(e.requests().is_empty());
        // Again while import (a form) is open: not ours, the form stays.
        assert!(on_key(&mut s, &i, Modifiers::CTRL, false, &ctx).is_none());
        // Not over the editor, nor over a question of the detail pane.
        let mut s = loaded(&ctx);
        update(&mut s, Msg::New(NewChoice(kinds::LOGIN)), &ctx);
        assert!(on_key(&mut s, &i, Modifiers::CTRL, false, &ctx).is_none());
        assert!(matches!(s.panel, Panel::Edit(_)));
        let mut s = trashed_open(&ctx);
        update(&mut s, Msg::Detail(detail::Msg::AskDeleteForever), &ctx);
        assert!(on_key(&mut s, &i, Modifiers::CTRL, false, &ctx).is_none());
        assert!(matches!(s.panel, Panel::Detail));
        // Plain letters pick in the open New… menu: I is nothing there (not import), F is Form fill.
        let mut s = loaded(&ctx);
        update(&mut s, Msg::ToggleNewMenu, &ctx);
        assert!(s.new_menu_open);
        let _ = key(&mut s, i.clone(), Modifiers::empty(), &ctx);
        assert!(!matches!(s.panel, Panel::Edit(_) | Panel::Import(_)));
        let _ = key(&mut s, Key::Character("f".into()), Modifiers::empty(), &ctx);
        assert!(matches!(&s.panel, Panel::Edit(e) if e.kind == kinds::IDENTITY));
    }

    #[test]
    fn new_shortcuts_do_not_clash() {
        // Ctrl+Z and Ctrl+I are new to every screen; the menu shows Ctrl+I on the import entry.
        assert_eq!(IMPORT_KEY, "Ctrl+I");
        assert!(NEW_MENU.iter().all(|e| e.2 != "Ctrl+I"));
        let st = status(SessionState::Unlocked);
        let ctx = ctx_with(&st);
        let mut s = trashed_open(&ctx);
        // Ctrl+N still makes a login, Ctrl+E is off on a trashed item, Ctrl+1 isn't the screen's.
        assert!(
            on_key(
                &mut s,
                &Key::Character("1".into()),
                Modifiers::CTRL,
                false,
                &ctx
            )
            .is_none()
        );
        let _ = key(&mut s, Key::Character("n".into()), Modifiers::CTRL, &ctx);
        assert!(matches!(s.panel, Panel::Edit(_)));
    }
}
