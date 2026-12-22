//! D62, one touch per app: requests of the same app (pid + exe) that wait for an approval at the
//! same time share one prompt and one touch; a request that joins an open prompt is covered only
//! once a UI confirmed showing it long enough before the touch; for a while after a touch, the same
//! connection may make more requests of the approved kinds without one. Driven over a private
//! `dbus-daemon` with the in-memory store. All data is synthetic.

mod ss_common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use pvault_daemon::secret_service::client::{self, PromptOutcome};
use pvault_daemon::secret_service::wire::BUS_NAME;
use pvault_daemon::secret_service::{Access, CallerInfo, Config, SecretService};
use ss_common::{FakeStore, PrivateBus, attrs, text};
use tokio::task::JoinHandle;
use zbus::{Connection, OwnedObjectPath};

const LONG: Duration = Duration::from_secs(10);
/// The shortest a joined request must have been on screen (the daemon's default is 1 s).
const SHOWN_MIN: Duration = Duration::from_millis(400);
/// The follow-on window (the daemon's default is 10 s).
const FOLLOW_ON: Duration = Duration::from_millis(1500);

struct Setup {
    bus: PrivateBus,
    store: Arc<FakeStore>,
    ss: SecretService,
    _server: Connection,
    /// The items' paths: "Alpha", "Bravo", "Charlie".
    items: Vec<OwnedObjectPath>,
}

async fn setup() -> Option<Setup> {
    let bus = PrivateBus::start()?;
    let store = FakeStore::new(true);
    for (label, app) in [("Alpha", "a"), ("Bravo", "b"), ("Charlie", "c")] {
        store.insert(
            label,
            attrs(&[("app", app)]),
            text(&format!("synthetic-{app}")),
        );
    }
    let server = bus.connect().await;
    let config = Config {
        approval_round_min: Duration::from_millis(10),
        batch_collect: Duration::from_millis(500),
        batch_shown_min: SHOWN_MIN,
        follow_on: FOLLOW_ON,
        ..Config::default()
    };
    let ss = SecretService::start(&server, store.clone(), config)
        .await
        .unwrap();
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let mut items = Vec::new();
    for app in ["a", "b", "c"] {
        let (_, locked) = svc
            .search_items(HashMap::from([("app", app)]))
            .await
            .unwrap();
        items.push(locked[0].clone());
    }
    Some(Setup {
        bus,
        store,
        ss,
        _server: server,
        items,
    })
}

/// Makes `conn` look like another program (another pid) to the service.
fn as_other_app(ss: &SecretService, conn: &Connection, pid: u32) {
    let name = conn.unique_name().unwrap().to_string();
    let uid = rustix::process::getuid().as_raw();
    ss.pretend_caller(CallerInfo::unknown(&name, Some(uid), Some(pid)));
}

/// The service identifies `conn` now (it reads and hashes this test's exe), so requests meant for
/// one batch arrive within the collect window on a busy machine too.
async fn known(conn: &Connection) {
    let svc = client::service(conn, BUS_NAME).await.unwrap();
    svc.search_items(HashMap::from([("app", "a")]))
        .await
        .unwrap();
}

/// `Unlock(item)` on `conn`, then runs its prompt in a task.
async fn read(conn: &Connection, item: &OwnedObjectPath) -> JoinHandle<PromptOutcome> {
    let svc = client::service(conn, BUS_NAME).await.unwrap();
    let (now, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert!(now.is_empty(), "already open");
    let conn = conn.clone();
    tokio::spawn(async move {
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap()
    })
}

async fn completed(h: JoinHandle<PromptOutcome>) {
    let outcome = h.await.unwrap();
    assert!(
        matches!(outcome, PromptOutcome::Completed(_)),
        "expected Completed, got {outcome:?}"
    );
}

async fn dismissed(h: JoinHandle<PromptOutcome>) {
    let outcome = h.await.unwrap();
    assert!(
        matches!(outcome, PromptOutcome::Dismissed),
        "expected Dismissed, got {outcome:?}"
    );
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + LONG;
    while !f() {
        assert!(Instant::now() < until, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `conn` can read `item`'s secret now.
async fn can_read(conn: &Connection, item: &OwnedObjectPath, want: &str) {
    let svc = client::service(conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let ip = client::item(conn, BUS_NAME, item.clone()).await.unwrap();
    assert_eq!(
        ip.get_secret(&session.as_ref()).await.unwrap().value,
        want.as_bytes()
    );
}

fn touch_gate(store: &FakeStore) -> Arc<tokio::sync::Notify> {
    let n = Arc::new(tokio::sync::Notify::new());
    *store.touch.lock().unwrap() = Some(n.clone());
    n
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_reads_from_one_app_share_one_prompt_and_one_touch() {
    let Some(t) = setup().await else { return };
    // Two connections of the same program (this test process), at nearly the same moment.
    let c1 = t.bus.connect().await;
    let c2 = t.bus.connect().await;
    known(&c1).await;
    known(&c2).await;
    let a = read(&c1, &t.items[0]).await;
    let b = read(&c2, &t.items[1]).await;
    completed(a).await;
    completed(b).await;
    assert_eq!(t.store.approvals(), 1, "one prompt, one touch");
    {
        let asked = t.store.approvals.lock().unwrap();
        assert_eq!(asked[0].parts.len(), 1);
        assert_eq!(asked[0].parts[0].access, Access::Read);
        let mut labels = asked[0].parts[0].items.clone();
        labels.sort();
        assert_eq!(labels, ["Alpha", "Bravo"]);
    }
    can_read(&c1, &t.items[0], "synthetic-a").await;
    can_read(&c2, &t.items[1], "synthetic-b").await;
    // Each yes is still per connection: c1 was not approved for Bravo by c2's request.
    let svc = client::service(&c1, BUS_NAME).await.unwrap();
    let (open, _) = svc
        .search_items(HashMap::from([("app", "b")]))
        .await
        .unwrap();
    assert!(open.is_empty(), "Bravo stays locked for c1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_while_open_updates_the_prompt_and_is_covered() {
    let Some(t) = setup().await else { return };
    let touch = touch_gate(&t.store);
    t.store.ack_updates.store(true, Ordering::SeqCst);
    let c1 = t.bus.connect().await;
    let c2 = t.bus.connect().await;
    let a = read(&c1, &t.items[0]).await;
    wait_for("the prompt", || {
        t.store.in_flight.load(Ordering::SeqCst) == 1
    })
    .await;
    // Another connection of the same app (so no follow-on could cover it).
    let b = read(&c2, &t.items[1]).await;
    wait_for("the update in place", || {
        t.store.updates.load(Ordering::SeqCst) >= 1
    })
    .await;
    let live = t.store.live.lock().unwrap().clone().unwrap();
    let (revision, parts) = live.current();
    assert_eq!(revision, 1);
    assert_eq!(parts[0].items, ["Alpha", "Bravo"]);
    tokio::time::sleep(SHOWN_MIN + Duration::from_millis(200)).await;
    touch.notify_one();
    completed(a).await;
    completed(b).await;
    assert_eq!(
        t.store.approvals(),
        1,
        "the update was on screen: one touch"
    );
    can_read(&c2, &t.items[1], "synthetic-b").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_just_before_the_touch_is_not_covered() {
    let Some(t) = setup().await else { return };
    let touch = touch_gate(&t.store);
    t.store.ack_updates.store(true, Ordering::SeqCst);
    let c1 = t.bus.connect().await;
    let c2 = t.bus.connect().await;
    let a = read(&c1, &t.items[0]).await;
    wait_for("the prompt", || {
        t.store.in_flight.load(Ordering::SeqCst) == 1
    })
    .await;
    let b = read(&c2, &t.items[1]).await;
    wait_for("the update in place", || {
        t.store.updates.load(Ordering::SeqCst) >= 1
    })
    .await;
    // Touched right after Bravo appeared: it was not on screen long enough.
    touch.notify_one();
    completed(a).await;
    wait_for("a prompt of its own", || t.store.approvals() == 2).await;
    {
        let asked = t.store.approvals.lock().unwrap();
        assert_eq!(asked[1].items, ["Bravo"]);
    }
    touch.notify_one();
    completed(b).await;
    assert_eq!(t.store.approvals(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ui_that_ignores_the_update_never_approves_more_than_it_showed() {
    let Some(t) = setup().await else { return };
    let touch = touch_gate(&t.store);
    // The UI never confirms the update (an older prompt UI).
    let c1 = t.bus.connect().await;
    let c2 = t.bus.connect().await;
    let a = read(&c1, &t.items[0]).await;
    wait_for("the prompt", || {
        t.store.in_flight.load(Ordering::SeqCst) == 1
    })
    .await;
    let b = read(&c2, &t.items[1]).await;
    wait_for("the update in place", || {
        t.store.updates.load(Ordering::SeqCst) >= 1
    })
    .await;
    tokio::time::sleep(SHOWN_MIN + Duration::from_millis(200)).await;
    touch.notify_one();
    completed(a).await;
    wait_for("a prompt of its own", || t.store.approvals() == 2).await;
    touch.notify_one();
    completed(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_of_different_apps_never_merge() {
    let Some(t) = setup().await else { return };
    let c1 = t.bus.connect().await;
    let c2 = t.bus.connect().await;
    as_other_app(&t.ss, &c2, 4_000_001);
    let a = read(&c1, &t.items[0]).await;
    let b = read(&c2, &t.items[1]).await;
    completed(a).await;
    completed(b).await;
    assert_eq!(t.store.approvals(), 2, "one prompt per app");
    let asked = t.store.approvals.lock().unwrap();
    assert!(asked.iter().all(|r| r.items.len() == 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deny_refuses_the_whole_batch() {
    let Some(t) = setup().await else { return };
    t.store.approve_answer.store(false, Ordering::SeqCst);
    let c1 = t.bus.connect().await;
    let c2 = t.bus.connect().await;
    known(&c1).await;
    known(&c2).await;
    let a = read(&c1, &t.items[0]).await;
    let b = read(&c1, &t.items[1]).await;
    let c = read(&c2, &t.items[2]).await;
    dismissed(a).await;
    dismissed(b).await;
    dismissed(c).await;
    assert_eq!(t.store.approvals(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_batch_too() {
    let Some(t) = setup().await else { return };
    let conn = t.bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let coll = client::collection(
        &conn,
        BUS_NAME,
        OwnedObjectPath::try_from("/org/freedesktop/secrets/aliases/default").unwrap(),
    )
    .await
    .unwrap();
    let mut runs = Vec::new();
    for (label, app) in [("New one", "n1"), ("New two", "n2")] {
        let props = HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label",
                zbus::Variant::from(label),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes",
                zbus::Variant::from(HashMap::from([("app", app)])),
            ),
        ]);
        let secret = pvault_daemon::secret_service::wire::Secret {
            session: session.clone(),
            parameters: Vec::new(),
            value: b"synthetic-new".to_vec(),
            content_type: "text/plain".into(),
        };
        let (_, prompt) = coll.create_item(props, &secret, false).await.unwrap();
        let conn = conn.clone();
        runs.push(tokio::spawn(async move {
            client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
                .await
                .unwrap()
        }));
    }
    for r in runs {
        completed(r).await;
    }
    assert_eq!(t.store.approvals(), 1);
    let asked = t.store.approvals.lock().unwrap();
    assert_eq!(asked[0].access, Access::Create);
    let mut labels = asked[0].items.clone();
    labels.sort();
    assert_eq!(labels, ["New one", "New two"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follow_on_within_the_window_needs_no_touch() {
    let Some(t) = setup().await else { return };
    let c1 = t.bus.connect().await;
    completed(read(&c1, &t.items[0]).await).await;
    assert_eq!(t.store.approvals(), 1);
    completed(read(&c1, &t.items[1]).await).await;
    assert_eq!(
        t.store.approvals(),
        1,
        "same connection, same kind, in the window"
    );
    can_read(&c1, &t.items[1], "synthetic-b").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_window_a_prompt() {
    let Some(t) = setup().await else { return };
    let c1 = t.bus.connect().await;
    completed(read(&c1, &t.items[0]).await).await;
    // A follow-on use doesn't extend the window.
    completed(read(&c1, &t.items[1]).await).await;
    assert_eq!(t.store.approvals(), 1);
    tokio::time::sleep(FOLLOW_ON + Duration::from_millis(100)).await;
    completed(read(&c1, &t.items[2]).await).await;
    assert_eq!(t.store.approvals(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_lock_a_prompt() {
    let Some(t) = setup().await else { return };
    let c1 = t.bus.connect().await;
    completed(read(&c1, &t.items[0]).await).await;
    t.store.lock();
    t.store.unlock();
    // The service sees the new epoch (its watcher may run a little later; the epoch is checked
    // on use either way).
    completed(read(&c1, &t.items[1]).await).await;
    assert_eq!(t.store.approvals(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_app_during_the_window_gets_a_prompt() {
    let Some(t) = setup().await else { return };
    let c1 = t.bus.connect().await;
    let c2 = t.bus.connect().await;
    as_other_app(&t.ss, &c2, 4_000_002);
    completed(read(&c1, &t.items[0]).await).await;
    completed(read(&c2, &t.items[1]).await).await;
    assert_eq!(t.store.approvals(), 2);
    // And another connection of the same app too: the window is per connection.
    let c3 = t.bus.connect().await;
    completed(read(&c3, &t.items[2]).await).await;
    assert_eq!(t.store.approvals(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_window_never_covers_another_kind() {
    let Some(t) = setup().await else { return };
    let c1 = t.bus.connect().await;
    completed(read(&c1, &t.items[0]).await).await;
    // A delete is another kind: it needs its own touch.
    let ip = client::item(&c1, BUS_NAME, t.items[1].clone())
        .await
        .unwrap();
    let prompt = ip.delete().await.unwrap();
    let outcome = client::run_prompt(&c1, BUS_NAME, &prompt, LONG)
        .await
        .unwrap();
    assert!(
        matches!(outcome, PromptOutcome::Completed(_)),
        "{outcome:?}"
    );
    assert_eq!(t.store.approvals(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_shown_min_is_measured_from_the_touch() {
    // The request that joined was confirmed on screen only 50 ms before the touch; the store
    // answers 600 ms after it. Measured from the answer it would look shown long enough.
    let Some(t) = setup().await else { return };
    let touch = touch_gate(&t.store);
    t.store.post_touch_ms.store(600, Ordering::SeqCst);
    let c1 = t.bus.connect().await;
    let c2 = t.bus.connect().await;
    let a = read(&c1, &t.items[0]).await;
    wait_for("the prompt", || {
        t.store.in_flight.load(Ordering::SeqCst) == 1
    })
    .await;
    let b = read(&c2, &t.items[1]).await;
    wait_for("the update in place", || {
        t.store.updates.load(Ordering::SeqCst) >= 1
    })
    .await;
    let live = t.store.live.lock().unwrap().clone().unwrap();
    let (revision, _) = live.current();
    assert_eq!(revision, 1);
    live.shown(revision);
    tokio::time::sleep(Duration::from_millis(50)).await;
    touch.notify_one();
    completed(a).await;
    wait_for("a prompt of its own", || t.store.approvals() == 2).await;
    {
        let asked = t.store.approvals.lock().unwrap();
        assert_eq!(asked[1].items, ["Bravo"]);
    }
    touch.notify_one();
    completed(b).await;
    assert_eq!(t.store.approvals(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_follow_on_is_measured_from_the_touch() {
    // The store answers 1 s after the touch; the follow-on (1.5 s) still ends 1.5 s after the touch.
    let Some(t) = setup().await else { return };
    let touch = touch_gate(&t.store);
    t.store.post_touch_ms.store(1000, Ordering::SeqCst);
    let c1 = t.bus.connect().await;
    let a = read(&c1, &t.items[0]).await;
    wait_for("the prompt", || {
        t.store.in_flight.load(Ordering::SeqCst) == 1
    })
    .await;
    let touched = Instant::now();
    touch.notify_one();
    completed(a).await;
    let later = touched + Duration::from_millis(1700);
    tokio::time::sleep(later.saturating_duration_since(Instant::now())).await;
    let b = read(&c1, &t.items[1]).await;
    wait_for("a new prompt", || t.store.approvals() == 2).await;
    touch.notify_one();
    completed(b).await;
    assert_eq!(t.store.approvals(), 2);
}
