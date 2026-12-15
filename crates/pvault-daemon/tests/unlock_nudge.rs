//! The unlock nudge (2026-11-16, owner request): an app that starts waiting for the locked vault
//! opens the vault window (once per lock period) and one notification (closed on unlock); the
//! request then goes on to the approval as before. On a private `dbus-daemon` with a fake
//! `org.freedesktop.Notifications` and a fake launcher. Skipped without `dbus-daemon`. All data is
//! synthetic.

mod ss_common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pvault_daemon::nudge::{ACTION_UNLOCK, NOTIFICATIONS, NOTIFICATIONS_PATH, Nudge, SUMMARY};
use pvault_daemon::secret_service::client::{self, PromptOutcome};
use pvault_daemon::secret_service::wire::BUS_NAME;
use pvault_daemon::secret_service::{Config, SecretService};
use pvault_daemon::tray::launch::Launcher;
use ss_common::{FakeStore, PrivateBus, attrs, text};
use zbus::object_server::SignalEmitter;
use zbus::{Connection, OwnedObjectPath, OwnedVariant, interface};

const LONG: Duration = Duration::from_secs(10);

#[derive(Default)]
struct FakeLauncher {
    windows: AtomicUsize,
}

impl Launcher for FakeLauncher {
    fn open_window(&self) {
        self.windows.fetch_add(1, Ordering::SeqCst);
    }
    fn open_picker(&self) {}
}

#[derive(Debug, Clone)]
struct Shown {
    replaces: u32,
    id: u32,
    summary: String,
    body: String,
    actions: Vec<String>,
}

#[derive(Default)]
struct Log {
    shown: Mutex<Vec<Shown>>,
    closed: Mutex<Vec<u32>>,
}

struct FakeNotifications {
    log: Arc<Log>,
    next: AtomicU32,
}

#[interface(name = "org.freedesktop.Notifications")]
impl FakeNotifications {
    fn get_capabilities(&self) -> Vec<String> {
        vec!["actions".into(), "body".into()]
    }

    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        _app_name: String,
        replaces_id: u32,
        _app_icon: String,
        summary: String,
        body: String,
        actions: Vec<String>,
        _hints: HashMap<String, OwnedVariant>,
        _expire_timeout: i32,
    ) -> u32 {
        let id = if replaces_id == 0 {
            self.next.fetch_add(1, Ordering::SeqCst)
        } else {
            replaces_id
        };
        self.log.shown.lock().unwrap().push(Shown {
            replaces: replaces_id,
            id,
            summary,
            body,
            actions,
        });
        id
    }

    fn close_notification(&self, id: u32) {
        self.log.closed.lock().unwrap().push(id);
    }

    #[zbus(signal)]
    async fn action_invoked(e: &SignalEmitter<'_>, id: u32, action_key: &str) -> zbus::Result<()>;
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + LONG;
    while !f() {
        assert!(Instant::now() < until, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A connection that found the item as locked (it has no approval yet).
async fn client_with_item(bus: &PrivateBus) -> (Connection, OwnedObjectPath) {
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let (_, locked) = svc
        .search_items(HashMap::from([("application", "synthetic-app")]))
        .await
        .unwrap();
    assert_eq!(locked.len(), 1);
    (conn, locked[0].clone())
}

/// Starts `Unlock(item)` + `Prompt()` in a task.
async fn start_unlock(
    conn: Connection,
    item: OwnedObjectPath,
) -> tokio::task::JoinHandle<PromptOutcome> {
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let (now, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert!(now.is_empty());
    tokio::spawn(async move {
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_request_opens_the_window_once_and_notifies_until_unlock() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    store.insert(
        "Synthetic App Key",
        attrs(&[("application", "synthetic-app")]),
        text("synthetic-secret"),
    );
    let server_conn = bus.connect().await;
    let config = Config {
        approval_round_min: Duration::from_millis(10),
        ..Config::default()
    };
    let _ss = SecretService::start(&server_conn, store.clone(), config)
        .await
        .unwrap();

    let log = Arc::new(Log::default());
    let notif_conn = zbus::connection::Builder::address(bus.address.as_str())
        .name(NOTIFICATIONS)
        .serve_at(
            NOTIFICATIONS_PATH,
            FakeNotifications {
                log: log.clone(),
                next: AtomicU32::new(1),
            },
        )
        .build()
        .await
        .unwrap();
    let launcher = Arc::new(FakeLauncher::default());
    let nudge = Nudge::start(
        pvault_daemon::secret_service::KeyringStore::state(&*store),
        Some(launcher.clone()),
        Some(bus.connect().await),
    );
    assert!(store.nudge.set(nudge).is_ok());

    let (c1, item1) = client_with_item(&bus).await;
    let (c2, item2) = client_with_item(&bus).await;
    let (c3, item3) = client_with_item(&bus).await;
    // Nothing while unlocked.
    assert_eq!(launcher.windows.load(Ordering::SeqCst), 0);

    // Locked: the first waiting request opens the window and shows one notification.
    store.lock();
    let a = start_unlock(c1, item1).await;
    wait_for("window + notification", || {
        launcher.windows.load(Ordering::SeqCst) == 1 && log.shown.lock().unwrap().len() == 1
    })
    .await;
    let first = log.shown.lock().unwrap()[0].clone();
    assert_eq!(first.replaces, 0);
    assert_eq!(first.summary, SUMMARY);
    assert!(
        first
            .body
            .ends_with("is waiting for the keyring. Unlock to continue."),
        "{}",
        first.body
    );
    assert!(!first.body.contains("Synthetic App Key"), "no item labels");
    assert!(first.actions.iter().any(|a| a == ACTION_UNLOCK));

    // A second request in the same lock period (same app): no second window, no new notification.
    let b = start_unlock(c2, item2).await;
    wait_for("second wait", || store.waiting.load(Ordering::SeqCst) == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(launcher.windows.load(Ordering::SeqCst), 1);
    assert_eq!(log.shown.lock().unwrap().len(), 1);

    // The notification's Unlock action opens the window again (the owner asked).
    let em = SignalEmitter::new(&notif_conn, NOTIFICATIONS_PATH).unwrap();
    FakeNotifications::action_invoked(&em, first.id, ACTION_UNLOCK)
        .await
        .unwrap();
    // An action on another notification id does nothing.
    FakeNotifications::action_invoked(&em, first.id + 100, ACTION_UNLOCK)
        .await
        .unwrap();
    wait_for("action opens the window", || {
        launcher.windows.load(Ordering::SeqCst) == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(launcher.windows.load(Ordering::SeqCst), 2);

    // Unlock: the notification closes, both requests go on to their approval and complete.
    store.unlock();
    wait_for("notification closed", || {
        log.closed.lock().unwrap().contains(&first.id)
    })
    .await;
    for t in [a, b] {
        let out = tokio::time::timeout(LONG, t).await.unwrap().unwrap();
        assert!(matches!(out, PromptOutcome::Completed(_)), "{out:?}");
    }
    // Both wait for the same unlock and come from the same app (this test process): one prompt,
    // one touch (D62).
    assert_eq!(store.approvals(), 1);

    // Lock again: the next waiting request nudges again, with a fresh notification.
    store.lock();
    let c = start_unlock(c3, item3).await;
    wait_for("nudged again", || {
        launcher.windows.load(Ordering::SeqCst) == 3 && log.shown.lock().unwrap().len() == 2
    })
    .await;
    let second = log.shown.lock().unwrap()[1].clone();
    assert_eq!(second.replaces, 0);
    assert_ne!(second.id, first.id);
    store.unlock();
    let out = tokio::time::timeout(LONG, c).await.unwrap().unwrap();
    assert!(matches!(out, PromptOutcome::Completed(_)), "{out:?}");
    wait_for("second closed", || {
        log.closed.lock().unwrap().contains(&second.id)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_notification_server_the_window_still_opens_and_requests_wait() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    store.insert(
        "Synthetic App Key",
        attrs(&[("application", "synthetic-app")]),
        text("synthetic-secret"),
    );
    let server_conn = bus.connect().await;
    let _ss = SecretService::start(&server_conn, store.clone(), Config::default())
        .await
        .unwrap();
    let launcher = Arc::new(FakeLauncher::default());
    let nudge = Nudge::start(
        pvault_daemon::secret_service::KeyringStore::state(&*store),
        Some(launcher.clone()),
        Some(bus.connect().await),
    );
    assert!(store.nudge.set(nudge).is_ok());
    let (c1, item1) = client_with_item(&bus).await;
    store.lock();
    let a = start_unlock(c1, item1).await;
    wait_for("window", || launcher.windows.load(Ordering::SeqCst) == 1).await;
    store.unlock();
    let out = tokio::time::timeout(LONG, a).await.unwrap().unwrap();
    assert!(matches!(out, PromptOutcome::Completed(_)), "{out:?}");
}
