//! The tray (StatusNotifierItem + dbusmenu) on a private `dbus-daemon` with a fake
//! `org.kde.StatusNotifierWatcher`: registration (also after the watcher restarts), properties,
//! clicks and state changes. Skipped when `dbus-daemon` is not installed.

mod ss_common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pvault_daemon::tray::launch::Launcher;
use pvault_daemon::tray::model::{TrayIcon, ids};
use pvault_daemon::tray::reach::{Reach, Reachability};
use pvault_daemon::tray::sni::{ITEM_PATH, MENU_PATH, WATCHER};
use pvault_daemon::tray::{Tray, TraySource};
use pvault_native::ipc::{Event, SessionState, SessionStatus};
use ss_common::PrivateBus;
use tokio::sync::{broadcast, mpsc};
use zbus::{Connection, OwnedVariant, interface};

const LONG: Duration = Duration::from_secs(10);

struct FakeSource {
    status: Mutex<SessionStatus>,
    events: broadcast::Sender<Event>,
    locks: AtomicUsize,
}

impl FakeSource {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            status: Mutex::new(SessionStatus {
                state: SessionState::Locked,
                username: Some("synthetic".into()),
                ..Default::default()
            }),
            events: broadcast::channel(16).0,
            locks: AtomicUsize::new(0),
        })
    }

    fn set(&self, state: SessionState) {
        let s = {
            let mut st = self.status.lock().unwrap();
            st.state = state;
            st.clone()
        };
        let _ = self.events.send(Event::StateChanged(s));
    }
}

impl TraySource for FakeSource {
    fn status(&self) -> SessionStatus {
        self.status.lock().unwrap().clone()
    }
    fn lock_now(&self) {
        self.locks.fetch_add(1, Ordering::SeqCst);
        self.set(SessionState::Locked);
    }
    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }
}

#[derive(Default)]
struct FakeLauncher {
    windows: AtomicUsize,
    pickers: AtomicUsize,
    /// Left clicks, with the coordinates the host sent.
    panel_clicks: std::sync::Mutex<Vec<(i32, i32)>>,
    panels: AtomicUsize,
}

impl Launcher for FakeLauncher {
    fn open_window(&self) {
        self.windows.fetch_add(1, Ordering::SeqCst);
    }
    fn open_picker(&self) {
        self.pickers.fetch_add(1, Ordering::SeqCst);
    }
    fn toggle_panel(&self, x: i32, y: i32) {
        self.panel_clicks.lock().unwrap().push((x, y));
        self.panels.fetch_add(1, Ordering::SeqCst);
    }
}

struct Watcher {
    tx: mpsc::UnboundedSender<String>,
}

#[interface(name = "org.kde.StatusNotifierWatcher")]
impl Watcher {
    fn register_status_notifier_item(&self, service: String) {
        let _ = self.tx.send(service);
    }
}

async fn start_watcher(bus: &PrivateBus) -> (Connection, mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let conn = zbus::connection::Builder::address(bus.address.as_str())
        .name(WATCHER)
        .serve_at("/StatusNotifierWatcher", Watcher { tx })
        .build()
        .await
        .unwrap();
    (conn, rx)
}

async fn prop(client: &Connection, name: &str, iface: &str, prop: &str) -> OwnedVariant {
    let p = zbus::fdo::PropertiesProxy::builder(client)
        .destination(name.to_owned())
        .path(ITEM_PATH)
        .build()
        .await
        .unwrap();
    p.get(iface.try_into().unwrap(), prop).await.unwrap()
}

async fn icon_name(client: &Connection, name: &str) -> String {
    String::try_from(prop(client, name, "org.kde.StatusNotifierItem", "IconName").await).unwrap()
}

async fn wait_icon(client: &Connection, name: &str, want: TrayIcon) {
    let deadline = tokio::time::Instant::now() + LONG;
    loop {
        if icon_name(client, name).await == want.icon_name() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "icon never became {want:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_count(c: &AtomicUsize, n: usize) {
    tokio::time::timeout(LONG, async {
        while c.load(Ordering::SeqCst) < n {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("count not reached");
}

type Pixmaps = Vec<(i32, i32, Vec<u8>)>;
type ToolTip = (String, Pixmaps, String, String);
type LayoutReply = (u32, (i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>));

async fn layout(client: &Connection, name: &str) -> LayoutReply {
    let msg = client
        .call_method(
            Some(name),
            MENU_PATH,
            Some("com.canonical.dbusmenu"),
            "GetLayout",
            &(0i32, -1i32, Vec::<String>::new()),
        )
        .await
        .unwrap();
    msg.body().deserialize::<LayoutReply>().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tray_registers_follows_state_and_handles_clicks() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let source = FakeSource::new();
    let reach = Reachability::default();
    let launcher = Arc::new(FakeLauncher::default());

    // No watcher yet: the tray starts anyway.
    let tray = Tray::start(
        source.clone(),
        reach.clone(),
        launcher.clone(),
        zbus::connection::Builder::address(bus.address.as_str()),
        String::new(),
    )
    .await
    .unwrap();
    let name = tray.bus_name().to_owned();
    assert!(name.starts_with("org.kde.StatusNotifierItem-"));

    // The watcher appears: the item registers.
    let (watcher, mut registered) = start_watcher(&bus).await;
    let got = tokio::time::timeout(LONG, registered.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, name);

    let client = bus.connect().await;
    wait_icon(&client, &name, TrayIcon::Locked).await;
    let pixmaps: Pixmaps = prop(&client, &name, "org.kde.StatusNotifierItem", "IconPixmap")
        .await
        .try_into()
        .unwrap();
    assert!(!pixmaps.is_empty());
    let menu_path: zbus::OwnedObjectPath =
        prop(&client, &name, "org.kde.StatusNotifierItem", "Menu")
            .await
            .try_into()
            .unwrap();
    assert_eq!(menu_path.as_str(), MENU_PATH);
    let (_, _, title, text): ToolTip =
        prop(&client, &name, "org.kde.StatusNotifierItem", "ToolTip")
            .await
            .try_into()
            .unwrap();
    assert_eq!(
        (title.as_str(), text.as_str()),
        ("Password Vault", "Locked")
    );

    // Locked menu: status, separator, open, picker (no lock).
    let (rev1, (root, _, children)) = layout(&client, &name).await;
    assert_eq!(root, 0);
    assert_eq!(children.len(), 4);

    // Left click toggles the quick-use panel, with the host's coordinates; middle click opens
    // the window.
    client
        .call_method(
            Some(name.as_str()),
            ITEM_PATH,
            Some("org.kde.StatusNotifierItem"),
            "Activate",
            &(6380i32, 20i32),
        )
        .await
        .unwrap();
    wait_count(&launcher.panels, 1).await;
    assert_eq!(*launcher.panel_clicks.lock().unwrap(), vec![(6380, 20)]);
    client
        .call_method(
            Some(name.as_str()),
            ITEM_PATH,
            Some("org.kde.StatusNotifierItem"),
            "SecondaryActivate",
            &(0i32, 0i32),
        )
        .await
        .unwrap();
    wait_count(&launcher.windows, 1).await;

    // Unlock: icon and menu follow (Lock now appears, new revision).
    source.set(SessionState::Unlocked);
    wait_icon(&client, &name, TrayIcon::Unlocked).await;
    let (rev2, (_, _, children)) = layout(&client, &name).await;
    assert_eq!(children.len(), 5);
    assert!(rev2 > rev1);

    // Menu clicks: picker, then lock.
    for id in [ids::PICKER, ids::LOCK] {
        client
            .call_method(
                Some(name.as_str()),
                MENU_PATH,
                Some("com.canonical.dbusmenu"),
                "Event",
                &(id, "clicked", zbus::Variant::from(""), 0u32),
            )
            .await
            .unwrap();
    }
    wait_count(&launcher.pickers, 1).await;
    wait_count(&source.locks, 1).await;
    wait_icon(&client, &name, TrayIcon::Locked).await;

    // The server stops answering.
    reach.record(Reach::Unreachable);
    wait_icon(&client, &name, TrayIcon::Unreachable).await;
    reach.record(Reach::Reachable);
    wait_icon(&client, &name, TrayIcon::Locked).await;

    // The tray host restarts: the item registers again.
    drop(watcher);
    let (_watcher2, mut registered2) = start_watcher(&bus).await;
    let got = tokio::time::timeout(LONG, registered2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, name);
    drop(tray);
}
