//! The D-Bus side of the tray: `org.kde.StatusNotifierItem` at `/StatusNotifierItem` and
//! `com.canonical.dbusmenu` at `/MenuBar`, on the tray's own session-bus connection under the name
//! `org.kde.StatusNotifierItem-<pid>-1`, registered with `org.kde.StatusNotifierWatcher` (on
//! The desktop: Quickshell). Implemented on zbus directly (the daemon's zbus 6; `ksni` would bring a
//! second zbus major).
//!
//! Any process on the session bus can call these methods: they only open or focus the window,
//! start the picker or lock the vault, none of which releases anything.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use zbus::object_server::SignalEmitter;
use zbus::wire::{StructureBuilder, Type};
use zbus::{OwnedObjectPath, OwnedVariant, Variant, interface};

use super::icons::{self, Pixmap};
use super::model::{self, MenuEntry, MenuKind, TrayAction, TrayView};

/// The item's object path.
pub const ITEM_PATH: &str = "/StatusNotifierItem";
/// The menu's object path.
pub const MENU_PATH: &str = "/MenuBar";
/// The watcher's bus name, path and interface.
pub const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
/// What the tooltip and the item title say.
const TITLE: &str = "Password Vault";

/// The tray's bus name for this process.
pub fn bus_name() -> String {
    format!("org.kde.StatusNotifierItem-{}-1", std::process::id())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// State shared by the two interfaces and the driver.
pub struct Shared {
    view: Mutex<TrayView>,
    /// (layout revision, entries).
    menu: Mutex<(u32, Vec<MenuEntry>)>,
    actions: mpsc::UnboundedSender<TrayAction>,
    icon_theme_path: String,
}

impl Shared {
    /// For `view`; clicks go to `actions`.
    pub fn new(
        view: TrayView,
        actions: mpsc::UnboundedSender<TrayAction>,
        icon_theme_path: String,
    ) -> Arc<Self> {
        let menu = model::menu(&view);
        Arc::new(Self {
            view: Mutex::new(view),
            menu: Mutex::new((1, menu)),
            actions,
            icon_theme_path,
        })
    }

    /// The current view.
    pub fn view(&self) -> TrayView {
        lock(&self.view).clone()
    }

    /// Replaces the view. Returns (icon or tooltip changed, new layout revision if the menu
    /// changed).
    pub fn set_view(&self, view: TrayView) -> (bool, Option<u32>) {
        let changed = {
            let mut v = lock(&self.view);
            let changed = *v != view;
            *v = view.clone();
            changed
        };
        let new_menu = model::menu(&view);
        let mut m = lock(&self.menu);
        let revision = if m.1 != new_menu {
            m.0 = m.0.wrapping_add(1);
            m.1 = new_menu;
            Some(m.0)
        } else {
            None
        };
        (changed, revision)
    }

    fn send(&self, action: TrayAction) {
        let _ = self.actions.send(action);
    }
}

// --- org.kde.StatusNotifierItem -----------------------------------------------------------------

/// `org.kde.StatusNotifierItem`.
pub struct ItemIface {
    shared: Arc<Shared>,
}

impl ItemIface {
    /// Over `shared`.
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl ItemIface {
    #[zbus(property)]
    fn category(&self) -> String {
        "ApplicationStatus".into()
    }

    #[zbus(property)]
    fn id(&self) -> String {
        pvault_native::desktop::APP_ID.into()
    }

    #[zbus(property)]
    fn title(&self) -> String {
        TITLE.into()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        "Active".into()
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> String {
        self.shared.icon_theme_path.clone()
    }

    #[zbus(property)]
    fn icon_name(&self) -> String {
        self.shared.view().icon.icon_name().into()
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<Pixmap> {
        icons::pixmaps(self.shared.view().icon)
    }

    #[zbus(property)]
    fn overlay_icon_name(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn overlay_icon_pixmap(&self) -> Vec<Pixmap> {
        Vec::new()
    }

    #[zbus(property)]
    fn attention_icon_name(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn attention_icon_pixmap(&self) -> Vec<Pixmap> {
        Vec::new()
    }

    #[zbus(property)]
    fn attention_movie_name(&self) -> String {
        String::new()
    }

    /// (icon name, icon pixmaps, title, text). The text is the status line only.
    #[zbus(property)]
    fn tool_tip(&self) -> (String, Vec<Pixmap>, String, String) {
        let v = self.shared.view();
        (
            String::new(),
            Vec::new(),
            TITLE.into(),
            v.status_line.into(),
        )
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn menu(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(MENU_PATH).unwrap_or_default()
    }

    /// Left click: open or close the quick-use panel (`crate::panel`); the window when the
    /// daemon has no panel.
    fn activate(&self, x: i32, y: i32) {
        self.shared.send(TrayAction::TogglePanel { x, y });
    }

    /// Middle click: the same.
    fn secondary_activate(&self, _x: i32, _y: i32) {
        self.shared.send(TrayAction::OpenWindow);
    }

    /// The host shows the dbusmenu itself; nothing to do here.
    fn context_menu(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: String) {}

    #[zbus(signal)]
    async fn new_title(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_attention_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_overlay_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
}

// --- com.canonical.dbusmenu ---------------------------------------------------------------------

/// A dbusmenu layout node, `(ia{sv}av)`.
#[derive(Debug, Type, serde::Serialize)]
pub struct Layout(
    pub i32,
    pub HashMap<String, OwnedVariant>,
    pub Vec<OwnedVariant>,
);

fn owned(v: Variant<'_>) -> zbus::fdo::Result<OwnedVariant> {
    OwnedVariant::try_from(v).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
}

/// The dbusmenu properties of an entry, limited to `names` when that's not empty.
fn props(e: &MenuEntry, names: &[String]) -> zbus::fdo::Result<HashMap<String, OwnedVariant>> {
    let mut p: Vec<(&str, Variant<'_>)> = Vec::new();
    match &e.kind {
        MenuKind::Action { label, .. } => {
            p.push(("label", Variant::from(*label)));
            p.push(("enabled", Variant::from(true)));
        }
        MenuKind::Info(text) => {
            p.push(("label", Variant::from(*text)));
            p.push(("enabled", Variant::from(false)));
        }
        MenuKind::Separator => p.push(("type", Variant::from("separator"))),
    }
    p.push(("visible", Variant::from(true)));
    p.into_iter()
        .filter(|(k, _)| names.is_empty() || names.iter().any(|n| n == k))
        .map(|(k, v)| Ok((k.to_owned(), owned(v)?)))
        .collect()
}

fn root_props(names: &[String]) -> zbus::fdo::Result<HashMap<String, OwnedVariant>> {
    let mut m = HashMap::new();
    if names.is_empty() || names.iter().any(|n| n == "children-display") {
        m.insert(
            "children-display".to_owned(),
            owned(Variant::from("submenu"))?,
        );
    }
    Ok(m)
}

fn child(e: &MenuEntry, names: &[String]) -> zbus::fdo::Result<OwnedVariant> {
    let s = StructureBuilder::new()
        .add_field(e.id)
        .add_field(props(e, names)?)
        .add_field(Vec::<OwnedVariant>::new())
        .build()
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
    owned(Variant::Structure(s))
}

/// The layout under `parent` (0 = root; entries have no children).
pub fn layout(
    entries: &[MenuEntry],
    parent: i32,
    depth: i32,
    names: &[String],
) -> zbus::fdo::Result<Layout> {
    if parent == 0 {
        let children = if depth == 0 {
            Vec::new()
        } else {
            entries
                .iter()
                .map(|e| child(e, names))
                .collect::<zbus::fdo::Result<_>>()?
        };
        return Ok(Layout(0, root_props(names)?, children));
    }
    let e = entries
        .iter()
        .find(|e| e.id == parent)
        .ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("no menu item {parent}")))?;
    Ok(Layout(e.id, props(e, names)?, Vec::new()))
}

/// `com.canonical.dbusmenu`.
pub struct MenuIface {
    shared: Arc<Shared>,
}

impl MenuIface {
    /// Over `shared`.
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    fn entries(&self) -> (u32, Vec<MenuEntry>) {
        lock(&self.shared.menu).clone()
    }

    fn click(&self, id: i32, event_id: &str) -> bool {
        let (_, entries) = self.entries();
        let known = id == 0 || entries.iter().any(|e| e.id == id);
        if event_id == "clicked"
            && let Some(action) = model::action_for(&entries, id)
        {
            self.shared.send(action);
        }
        known
    }
}

#[interface(name = "com.canonical.dbusmenu")]
impl MenuIface {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> String {
        "ltr".into()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        "normal".into()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(out_args("revision", "layout"))]
    fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        property_names: Vec<String>,
    ) -> zbus::fdo::Result<(u32, Layout)> {
        let (rev, entries) = self.entries();
        Ok((
            rev,
            layout(&entries, parent_id, recursion_depth, &property_names)?,
        ))
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        property_names: Vec<String>,
    ) -> zbus::fdo::Result<Vec<(i32, HashMap<String, OwnedVariant>)>> {
        let (_, entries) = self.entries();
        let mut out = Vec::new();
        for e in &entries {
            if ids.is_empty() || ids.contains(&e.id) {
                out.push((e.id, props(e, &property_names)?));
            }
        }
        if ids.contains(&0) {
            out.push((0, root_props(&property_names)?));
        }
        Ok(out)
    }

    fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<OwnedVariant> {
        let (_, entries) = self.entries();
        let names = [name];
        let mut p = if id == 0 {
            root_props(&names)?
        } else {
            let e = entries
                .iter()
                .find(|e| e.id == id)
                .ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("no menu item {id}")))?;
            props(e, &names)?
        };
        p.remove(&names[0])
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs("no such property".into()))
    }

    fn event(&self, id: i32, event_id: String, _data: OwnedVariant, _timestamp: u32) {
        self.click(id, &event_id);
    }

    /// Returns the ids that were not found.
    fn event_group(&self, events: Vec<(i32, String, OwnedVariant, u32)>) -> Vec<i32> {
        events
            .into_iter()
            .filter_map(|(id, ev, _, _)| (!self.click(id, &ev)).then_some(id))
            .collect()
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    #[zbus(out_args("updatesNeeded", "idErrors"))]
    fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (Vec::new(), Vec::new())
    }

    #[zbus(signal)]
    async fn items_properties_updated(
        emitter: &SignalEmitter<'_>,
        updated: Vec<(i32, HashMap<String, OwnedVariant>)>,
        removed: Vec<(i32, Vec<String>)>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_activation_requested(
        emitter: &SignalEmitter<'_>,
        id: i32,
        timestamp: u32,
    ) -> zbus::Result<()>;
}

// --- signals and registration -------------------------------------------------------------------

/// Tells hosts what changed (after [`Shared::set_view`]).
pub async fn announce(conn: &zbus::Connection, icon_changed: bool, revision: Option<u32>) {
    if icon_changed && let Ok(em) = SignalEmitter::new(conn, ITEM_PATH) {
        let _ = ItemIface::new_icon(&em).await;
        let _ = ItemIface::new_tool_tip(&em).await;
    }
    if let Some(rev) = revision
        && let Ok(em) = SignalEmitter::new(conn, MENU_PATH)
    {
        let _ = MenuIface::layout_updated(&em, rev, 0).await;
    }
}

/// Registers `name` with the watcher.
pub async fn register(conn: &zbus::Connection, name: &str) -> zbus::Result<()> {
    conn.call_method(
        Some(WATCHER),
        WATCHER_PATH,
        Some(WATCHER),
        "RegisterStatusNotifierItem",
        &(name,),
    )
    .await
    .map(|_| ())
}

/// Registers now if a watcher runs, and again whenever one (re)appears. Logs a missing watcher
/// once, at info. Runs until the connection closes.
pub async fn keep_registered(conn: zbus::Connection, name: String) {
    use futures_core::Stream;
    use std::pin::Pin;

    let dbus = match zbus::fdo::DBusProxy::new(&conn).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "tray: no bus proxy; the icon won't register");
            return;
        }
    };
    let mut changes = match dbus
        .receive_name_owner_changed_with_args(&[(0, WATCHER)])
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "tray: can't watch for a tray host");
            return;
        }
    };
    let watcher = zbus::names::BusName::try_from(WATCHER).ok();
    let present = match &watcher {
        Some(w) => dbus.name_has_owner(w.clone()).await.unwrap_or(false),
        None => false,
    };
    if present {
        try_register(&conn, &name).await;
    } else {
        tracing::info!(
            "tray: no tray host (StatusNotifierWatcher) yet; the icon appears when one starts"
        );
    }
    loop {
        let next = std::future::poll_fn(|cx| Pin::new(&mut changes).poll_next(cx)).await;
        let Some(sig) = next else { return };
        let Ok(args) = sig.args() else { continue };
        if args.new_owner().is_some() {
            try_register(&conn, &name).await;
        } else {
            tracing::debug!("tray: the tray host went away");
        }
    }
}

async fn try_register(conn: &zbus::Connection, name: &str) {
    match register(conn, name).await {
        Ok(()) => tracing::info!("tray: registered with the tray host"),
        Err(e) => tracing::info!(error = %e, "tray: the tray host refused the icon"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::model::{TrayIcon, ids};

    fn view(can_lock: bool) -> TrayView {
        TrayView {
            icon: TrayIcon::Unlocked,
            status_line: "Unlocked",
            can_lock,
            sync_paused: None,
        }
    }

    #[test]
    fn layout_shape() {
        let entries = model::menu(&view(true));
        let l = layout(&entries, 0, -1, &[]).unwrap();
        assert_eq!(l.0, 0);
        assert_eq!(l.2.len(), entries.len());
        assert!(l.1.contains_key("children-display"));
        let sig = <Layout as Type>::SIGNATURE.to_string();
        assert_eq!(sig, "(ia{sv}av)");
        // Depth 0: the root alone.
        assert!(layout(&entries, 0, 0, &[]).unwrap().2.is_empty());
        // One entry, filtered properties.
        let one = layout(&entries, ids::LOCK, -1, &["label".into()]).unwrap();
        assert_eq!(one.0, ids::LOCK);
        assert_eq!(one.1.keys().collect::<Vec<_>>(), ["label"]);
        assert!(layout(&entries, 77, -1, &[]).is_err());
    }

    #[test]
    fn status_line_is_disabled_and_separator_typed() {
        let entries = model::menu(&view(false));
        let status = props(&entries[0], &[]).unwrap();
        assert!(!bool::try_from(status["enabled"].try_clone().unwrap()).unwrap());
        let sep = props(&entries[1], &[]).unwrap();
        assert!(sep.contains_key("type"));
        assert!(!sep.contains_key("label"));
    }

    #[test]
    fn set_view_bumps_revision_only_on_menu_change() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let shared = Shared::new(view(false), tx, String::new());
        assert_eq!(shared.set_view(view(false)), (false, None));
        let (changed, rev) = shared.set_view(view(true));
        assert!(changed);
        assert_eq!(rev, Some(2));
        // Clicks: only known actions.
        let menu = MenuIface::new(shared.clone());
        assert!(menu.click(ids::LOCK, "clicked"));
        assert_eq!(rx.try_recv().unwrap(), TrayAction::Lock);
        assert!(menu.click(ids::STATUS, "clicked"));
        assert!(menu.click(ids::OPEN, "hovered"));
        assert!(rx.try_recv().is_err());
        assert!(!menu.click(99, "clicked"));
    }
}
