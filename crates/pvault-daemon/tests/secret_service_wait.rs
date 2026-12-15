//! A Secret Service approval that nobody answers in time is asked again (2026-11-16: Edge's Safe
//! Storage prompt timed out once, Edge got `Completed(dismissed)` and dropped every cookie). The
//! request ends only on a touch, a refusal (Deny/Cancel, wrong PIN), the caller's `Dismiss()` or
//! disconnect, a lock, or the total wait limit. Driven over a private `dbus-daemon` with the
//! in-memory store, whose rounds time out as told. All data is synthetic.

mod ss_common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use pvault_daemon::secret_service::client::{self, PromptOutcome};
use pvault_daemon::secret_service::wire::BUS_NAME;
use pvault_daemon::secret_service::{Config, SecretService};
use ss_common::{FakeStore, PrivateBus, attrs, text};
use zbus::{Connection, OwnedObjectPath};

const LONG: Duration = Duration::from_secs(10);
/// A timed-out round in these tests (a real one is the key's ~30 s).
const ROUND_MS: u64 = 100;

async fn start(bus: &PrivateBus, store: Arc<FakeStore>) -> (Connection, SecretService) {
    let conn = bus.connect().await;
    let config = Config {
        approval_round_min: Duration::from_millis(10),
        ..Config::default()
    };
    let ss = SecretService::start(&conn, store, config).await.unwrap();
    (conn, ss)
}

/// A store with one item (Edge's Safe Storage key) and its locked path for `conn`.
async fn setup(
    bus: &PrivateBus,
) -> (
    Arc<FakeStore>,
    (Connection, SecretService),
    Connection,
    OwnedObjectPath,
) {
    let store = FakeStore::new(true);
    store.insert(
        "Chromium Safe Storage",
        attrs(&[("application", "chromium")]),
        text("synthetic-safe-storage"),
    );
    store.round_ms.store(ROUND_MS, Ordering::SeqCst);
    let server = start(bus, store.clone()).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let (_, locked) = svc
        .search_items(HashMap::from([("application", "chromium")]))
        .await
        .unwrap();
    assert_eq!(locked.len(), 1);
    (store, server, conn, locked[0].clone())
}

async fn unlock_prompt(conn: &Connection, item: &OwnedObjectPath) -> OwnedObjectPath {
    let svc = client::service(conn, BUS_NAME).await.unwrap();
    let (now, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert!(now.is_empty());
    prompt
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + LONG;
    while !f() {
        assert!(Instant::now() < until, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_timed_out_round_is_asked_again_and_a_later_touch_completes() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (store, _server, conn, item) = setup(&bus).await;
    store.timeouts_first.store(2, Ordering::SeqCst);

    let prompt = unlock_prompt(&conn, &item).await;
    let outcome = client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap();
    let PromptOutcome::Completed(v) = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };
    assert_eq!(
        Vec::<OwnedObjectPath>::try_from(v).unwrap(),
        vec![item.clone()]
    );
    assert_eq!(
        store.approvals(),
        3,
        "two rounds timed out, the third was touched"
    );
    assert_eq!(store.in_flight.load(Ordering::SeqCst), 0);

    // Edge gets its key.
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let ip = client::item(&conn, BUS_NAME, item).await.unwrap();
    assert_eq!(
        ip.get_secret(&session.as_ref()).await.unwrap().value,
        b"synthetic-safe-storage"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deny_after_a_timed_out_round_dismisses() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (store, _server, conn, item) = setup(&bus).await;
    store.timeouts_first.store(1, Ordering::SeqCst);
    // A refusal (a Deny/Cancel, a wrong PIN) ends it: no further round.
    store.approve_answer.store(false, Ordering::SeqCst);

    let prompt = unlock_prompt(&conn, &item).await;
    let outcome = client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap();
    assert!(matches!(outcome, PromptOutcome::Dismissed), "{outcome:?}");
    assert_eq!(store.approvals(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_while_waiting_dismisses() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (store, _server, conn, item) = setup(&bus).await;
    store.never_touched.store(true, Ordering::SeqCst);

    let prompt = unlock_prompt(&conn, &item).await;
    let c2 = conn.clone();
    let waiter =
        tokio::spawn(async move { client::run_prompt(&c2, BUS_NAME, &prompt, LONG).await });
    wait_for("a second round", || store.approvals() >= 2).await;
    assert!(!waiter.is_finished(), "still waiting for the touch");
    store.lock();
    let outcome = waiter.await.unwrap().unwrap();
    assert!(matches!(outcome, PromptOutcome::Dismissed), "{outcome:?}");
    wait_for("the round to close", || {
        store.in_flight.load(Ordering::SeqCst) == 0
    })
    .await;
    let asked = store.approvals();
    tokio::time::sleep(Duration::from_millis(3 * ROUND_MS)).await;
    assert_eq!(store.approvals(), asked, "no round after the lock");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_caller_dismissing_or_disconnecting_ends_the_rounds() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (store, _server, conn, item) = setup(&bus).await;
    store.never_touched.store(true, Ordering::SeqCst);

    // Dismiss() while the rounds go on.
    let prompt = unlock_prompt(&conn, &item).await;
    let c2 = conn.clone();
    let p2 = prompt.clone();
    let waiter = tokio::spawn(async move { client::run_prompt(&c2, BUS_NAME, &p2, LONG).await });
    wait_for("a second round", || store.approvals() >= 2).await;
    let pp = client::SecretPromptProxy::builder(&conn)
        .destination(BUS_NAME)
        .path(prompt)
        .build()
        .await
        .unwrap();
    pp.dismiss().await.unwrap();
    let outcome = waiter.await.unwrap().unwrap();
    assert!(matches!(outcome, PromptOutcome::Dismissed), "{outcome:?}");
    wait_for("the round to close", || {
        store.in_flight.load(Ordering::SeqCst) == 0
    })
    .await;

    // A caller that goes away (Edge quits) while the rounds go on.
    let edge = bus.connect().await;
    let svc = client::service(&edge, BUS_NAME).await.unwrap();
    let (_, locked) = svc
        .search_items(HashMap::from([("application", "chromium")]))
        .await
        .unwrap();
    let prompt = unlock_prompt(&edge, &locked[0]).await;
    let before = store.approvals();
    let pp = client::SecretPromptProxy::builder(&edge)
        .destination(BUS_NAME)
        .path(prompt.clone())
        .build()
        .await
        .unwrap();
    pp.prompt("").await.unwrap();
    wait_for("a second round", || store.approvals() >= before + 2).await;
    drop(pp);
    drop(svc);
    edge.close().await.unwrap();
    wait_for("the round to close", || {
        store.in_flight.load(Ordering::SeqCst) == 0
    })
    .await;
    let asked = store.approvals();
    tokio::time::sleep(Duration::from_millis(3 * ROUND_MS)).await;
    assert_eq!(store.approvals(), asked, "no round after the disconnect");
    // The prompt object is gone (an existing one would answer "not your prompt").
    let other = client::SecretPromptProxy::builder(&conn)
        .destination(BUS_NAME)
        .path(prompt)
        .build()
        .await
        .unwrap();
    let err = other.dismiss().await.unwrap_err();
    assert!(
        !format!("{err:?}").contains("not your prompt"),
        "the prompt is removed: {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_total_wait_limit_dismisses() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (store, _server, conn, item) = setup(&bus).await;
    store.never_touched.store(true, Ordering::SeqCst);
    store.wait_limit_ms.store(550, Ordering::SeqCst);

    let started = Instant::now();
    let prompt = unlock_prompt(&conn, &item).await;
    let outcome = client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap();
    let took = started.elapsed();
    assert!(matches!(outcome, PromptOutcome::Dismissed), "{outcome:?}");
    assert!(took >= Duration::from_millis(550), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
    assert!(store.approvals() >= 4, "asked again until the limit");
    wait_for("the last round to close", || {
        store.in_flight.load(Ordering::SeqCst) == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_request_of_the_connection_queues_behind_the_rounds() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (store, _server, conn, item) = setup(&bus).await;
    store.timeouts_first.store(2, Ordering::SeqCst);

    let first = unlock_prompt(&conn, &item).await;
    let second = unlock_prompt(&conn, &item).await;
    let (c1, c2) = (conn.clone(), conn.clone());
    let w1 = tokio::spawn(async move { client::run_prompt(&c1, BUS_NAME, &first, LONG).await });
    let w2 = tokio::spawn(async move { client::run_prompt(&c2, BUS_NAME, &second, LONG).await });
    let mut most = 0;
    while !(w1.is_finished() && w2.is_finished()) {
        most = most.max(store.in_flight.load(Ordering::SeqCst));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for w in [w1, w2] {
        let outcome = w.await.unwrap().unwrap();
        assert!(
            matches!(outcome, PromptOutcome::Completed(_)),
            "{outcome:?}"
        );
    }
    assert!(most <= 1, "one approval prompt at a time");
    assert_eq!(
        store.approvals(),
        3,
        "the second request used the first one's yes, no prompt of its own"
    );
}

/// A prompt that waited for the unlock and the service's lock watcher both wake on that unlock.
/// When the prompt's approval was recorded first, the watcher used to withdraw it on seeing the
/// unlock, and the app's next `GetSecrets` was refused with `IsLocked` (`secret-tool lookup` on a
/// locked vault failed about 1 run in 4, 2026-11-16). Here the watcher is parked in a listing until
/// the prompt has completed, so it always comes second. A later real lock still ends the approval.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_recorded_before_the_watcher_sees_the_unlock_is_kept() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (store, _server, conn, item) = setup(&bus).await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let ip = client::item(&conn, BUS_NAME, item.clone()).await.unwrap();

    // Park the watcher: a new item makes it list the store, and that listing waits.
    let release = store.hold_next_list();
    store.insert(
        "Synthetic other",
        attrs(&[("application", "other")]),
        text("synthetic-other"),
    );
    wait_for("the watcher to be parked", || {
        store.list_held.load(Ordering::SeqCst)
    })
    .await;

    // Locked: the app's Unlock prompt waits; the owner unlocks and touches.
    store.lock();
    let prompt = unlock_prompt(&conn, &item).await;
    let c2 = conn.clone();
    let waiter =
        tokio::spawn(async move { client::run_prompt(&c2, BUS_NAME, &prompt, LONG).await });
    wait_for("the prompt to wait for the unlock", || {
        store.waiting.load(Ordering::SeqCst) >= 1
    })
    .await;
    store.unlock();
    let outcome = waiter.await.unwrap().unwrap();
    assert!(
        matches!(outcome, PromptOutcome::Completed(_)),
        "{outcome:?}"
    );
    assert!(
        store.list_held.load(Ordering::SeqCst),
        "the watcher hasn't seen the lock or the unlock yet"
    );

    // Now the watcher sees both (one coalesced update, the epoch moved twice) and handles them:
    // its parked listing ends, then the lock change re-lists the items.
    let calls = store.list_calls.load(Ordering::SeqCst);
    release.notify_one();
    wait_for("the watcher to handle the unlock", || {
        store.list_calls.load(Ordering::SeqCst) >= calls + 2
    })
    .await;
    assert_eq!(
        ip.get_secret(&session.as_ref()).await.unwrap().value,
        b"synthetic-safe-storage",
        "the approval of this unlock is still there"
    );

    // A real lock (and unlock) after the approval still withdraws it.
    let calls = store.list_calls.load(Ordering::SeqCst);
    store.lock();
    store.unlock();
    wait_for("the watcher to handle the relock", || {
        store.list_calls.load(Ordering::SeqCst) > calls
    })
    .await;
    let err = ip.get_secret(&session.as_ref()).await.unwrap_err();
    assert!(format!("{err:?}").contains("IsLocked"), "{err:?}");
}
