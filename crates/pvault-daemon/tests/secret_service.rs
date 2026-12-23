//! The Secret Service on a private `dbus-daemon`, driven by zbus client proxies and, when
//! available, by libsecret's own `secret-tool` (set `SECRET_TOOL` to its path; skipped otherwise).
//! All values are synthetic.

mod ss_common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use pvault_daemon::secret_service::client::{self, PromptOutcome};
use pvault_daemon::secret_service::wire::{BUS_NAME, COLLECTION_PATH, DEFAULT_ALIAS_PATH, Secret};
use pvault_daemon::secret_service::{Access, Config, FailedWrite, SecretService, StartError};
use ss_common::{FakeStore, PrivateBus, attrs, text};
use zbus::{Connection, OwnedObjectPath, Variant};

const LONG: Duration = Duration::from_secs(10);

fn op(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s.to_owned()).unwrap()
}

fn plain(session: &OwnedObjectPath, value: &[u8]) -> Secret {
    Secret {
        session: session.clone(),
        parameters: Vec::new(),
        value: value.to_vec(),
        content_type: "text/plain".into(),
    }
}

fn error_name(e: &zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, _, _) => name.to_string(),
        zbus::Error::FDO(f) => format!("{f:?}"),
        other => format!("{other:?}"),
    }
}

async fn start(
    bus: &PrivateBus,
    store: Arc<FakeStore>,
    index: Option<std::path::PathBuf>,
) -> (Connection, SecretService) {
    let conn = bus.connect().await;
    let config = Config {
        index_path: index,
        ..Config::default()
    };
    let ss = SecretService::start(&conn, store, config).await.unwrap();
    (conn, ss)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_lookup_search_delete_with_scoped_approvals() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    let (_server, _ss) = start(&bus, store.clone(), None).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();

    // An unknown algorithm is refused with NotSupported; DH is covered in secret_service_dh.rs.
    let err = svc
        .open_session("dh-ietf9999-unknown", &Variant::from(vec![2u8; 128]))
        .await
        .unwrap_err();
    assert!(error_name(&err).contains("NotSupported"), "{err:?}");
    let session = client::open_plain_session(&svc).await.unwrap();

    assert_eq!(
        svc.read_alias("default").await.unwrap().as_str(),
        COLLECTION_PATH
    );
    assert_eq!(svc.read_alias("nope").await.unwrap().as_str(), "/");
    assert_eq!(svc.collections().await.unwrap(), vec![op(COLLECTION_PATH)]);

    // libsecret stores through the alias path. Not approved yet → a prompt.
    let col = client::collection(&conn, BUS_NAME, op(DEFAULT_ALIAS_PATH))
        .await
        .unwrap();
    assert!(col.locked().await.unwrap(), "locked until approved");
    let props = HashMap::from([
        (
            "org.freedesktop.Secret.Item.Label",
            Variant::from("Synthetic item"),
        ),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(HashMap::from([
                ("service", "synthetic"),
                ("user", "tester"),
            ])),
        ),
    ]);
    let (item, prompt) = col
        .create_item(props.clone(), &plain(&session, b"synthetic-value-1"), true)
        .await
        .unwrap();
    assert_eq!(item.as_str(), "/");
    let PromptOutcome::Completed(v) = client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap()
    else {
        panic!("prompt did not complete");
    };
    let item = OwnedObjectPath::try_from(v).unwrap();
    assert!(item.as_str().starts_with(COLLECTION_PATH));
    {
        let a = store.approvals.lock().unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].access, Access::Create);
        assert_eq!(a[0].items, vec!["Synthetic item".to_owned()]);
        assert_eq!(a[0].whole_keyring, None);
        assert_eq!(
            a[0].caller.exe.as_deref(),
            std::env::current_exe().ok().as_deref()
        );
        assert!(a[0].caller.exe_sha256.is_some());
        // The test binary is the user's own file: a weak identity, and the prompt says so.
        assert!(a[0].caller.weak_because.is_some());
    }

    // A create's approval is write-only for that item: reading it needs its own approval.
    let (unlocked, locked) = svc
        .search_items(HashMap::from([("service", "synthetic")]))
        .await
        .unwrap();
    assert_eq!((unlocked, locked.clone()), (vec![], vec![item.clone()]));
    let ip = client::item(&conn, BUS_NAME, item.clone()).await.unwrap();
    assert!(ip.locked().await.unwrap());
    let err = ip.get_secret(&session.as_ref()).await.unwrap_err();
    assert!(error_name(&err).contains("IsLocked"), "{err:?}");
    let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    {
        let a = store.approvals.lock().unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(a[1].access, Access::Read);
        assert_eq!(a[1].items, vec!["Synthetic item".to_owned()]);
    }
    let (unlocked, _) = svc
        .search_items(HashMap::from([("service", "synthetic")]))
        .await
        .unwrap();
    assert_eq!(unlocked, vec![item.clone()]);
    assert!(!ip.locked().await.unwrap());
    assert_eq!(ip.label().await.unwrap(), "Synthetic item");
    assert_eq!(ip.attributes().await.unwrap()["user"], "tester");
    assert_eq!(
        ip.get_secret(&session.as_ref()).await.unwrap().value,
        b"synthetic-value-1"
    );
    let all = svc
        .get_secrets(&[item.as_ref()], &session.as_ref())
        .await
        .unwrap();
    assert_eq!(all[&item].value, b"synthetic-value-1");

    // replace=true with the same attributes updates in place (this connection created it).
    let (again, prompt) = col
        .create_item(props, &plain(&session, b"synthetic-value-2"), true)
        .await
        .unwrap();
    assert_eq!((again, prompt.as_str()), (item.clone(), "/"));
    assert_eq!(store.metas().len(), 1);
    ip.set_secret(&plain(&session, b"synthetic-value-3"))
        .await
        .unwrap();
    assert_eq!(
        ip.get_secret(&session.as_ref()).await.unwrap().value,
        b"synthetic-value-3"
    );

    // A secret through somebody else's session is refused.
    let other = bus.connect().await;
    let other_svc = client::service(&other, BUS_NAME).await.unwrap();
    let other_item = client::item(&other, BUS_NAME, item.clone()).await.unwrap();
    let err = other_item.get_secret(&session.as_ref()).await.unwrap_err();
    assert!(error_name(&err).contains("NoSession"), "{err:?}");
    let other_session = client::open_plain_session(&other_svc).await.unwrap();
    // …and a new connection of an unremembered app is not approved.
    let err = other_item
        .get_secret(&other_session.as_ref())
        .await
        .unwrap_err();
    assert!(error_name(&err).contains("IsLocked"), "{err:?}");

    assert_eq!(store.approvals(), 2);

    // Lock withdraws only this caller's approval.
    svc.lock(&[op(COLLECTION_PATH).as_ref()]).await.unwrap();
    assert!(ip.locked().await.unwrap());
    let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    assert_eq!(store.approvals(), 3);

    // Delete: reading doesn't allow deleting, so it asks.
    let prompt = ip.delete().await.unwrap();
    assert_ne!(prompt.as_str(), "/");
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    assert_eq!(store.approvals.lock().unwrap()[3].access, Access::Delete);
    assert!(store.metas().is_empty());
    let (u, l) = svc.search_items(HashMap::new()).await.unwrap();
    assert!(u.is_empty() && l.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn callers_wait_while_locked_then_unlock_completes_the_prompt() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("keyring-index");
    let store = FakeStore::new(true);
    store.insert(
        "Chromium Safe Storage",
        attrs(&[
            ("application", "chromium"),
            ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
        ]),
        text("synthetic-safe-storage"),
    );
    let (_server, ss) = start(&bus, store.clone(), Some(index.clone())).await;
    assert!(index.exists(), "index written at start while unlocked");
    ss.stop().await;

    // A fresh daemon start while locked (boot): the index alone answers searches.
    let locked_store = FakeStore::new(false);
    let (_server2, _ss2) = start(&bus, locked_store.clone(), Some(index.clone())).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let (unlocked, locked) = svc
        .search_items(HashMap::from([("application", "chromium")]))
        .await
        .unwrap();
    assert!(unlocked.is_empty());
    assert_eq!(locked.len(), 1, "found as locked, not 'not found'");
    let (none, _) = svc
        .search_items(HashMap::from([("application", "other")]))
        .await
        .unwrap();
    assert!(none.is_empty());

    let (now, prompt) = svc.unlock(&[locked[0].as_ref()]).await.unwrap();
    assert!(now.is_empty());
    let c2 = conn.clone();
    let waiter =
        tokio::spawn(async move { client::run_prompt(&c2, BUS_NAME, &prompt, LONG).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !waiter.is_finished(),
        "the prompt waits while the vault is locked"
    );
    assert_eq!(locked_store.waiting.load(Ordering::SeqCst), 1);
    assert_eq!(
        locked_store.approvals(),
        0,
        "no approval asked while locked"
    );

    // The owner unlocks; the session then holds the vault's items (same ids as the index).
    let id_secret = "synthetic-safe-storage";
    let new_id = locked_store.insert(
        "Chromium Safe Storage",
        attrs(&[
            ("application", "chromium"),
            ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
        ]),
        text(id_secret),
    );
    locked_store.unlock();
    let outcome = waiter.await.unwrap().unwrap();
    let PromptOutcome::Completed(v) = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };
    let paths = Vec::<OwnedObjectPath>::try_from(v).unwrap();
    assert_eq!(paths, locked);
    assert_eq!(locked_store.approvals(), 1);

    let (unlocked, _) = svc
        .search_items(HashMap::from([("application", "chromium")]))
        .await
        .unwrap();
    assert_eq!(unlocked.len(), 1);
    // Public ids are keyed per install: the vault's own id is not in the path (P3B-13).
    assert!(!unlocked[0].as_str().ends_with(new_id.as_str()));
    let ip = client::item(&conn, BUS_NAME, unlocked[0].clone())
        .await
        .unwrap();
    assert_eq!(
        ip.get_secret(&session.as_ref()).await.unwrap().value,
        id_secret.as_bytes()
    );

    // Locking the vault ends every approval.
    locked_store.lock();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let err = ip.get_secret(&session.as_ref()).await.unwrap_err();
    assert!(error_name(&err).contains("IsLocked"), "{err:?}");
    locked_store.unlock();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let err = ip.get_secret(&session.as_ref()).await.unwrap_err();
    assert!(
        error_name(&err).contains("IsLocked"),
        "approval did not survive the lock"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_without_an_index_is_an_error_not_an_empty_result() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(false);
    let (_server, _ss) = start(&bus, store, None).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let err = svc
        .search_items(HashMap::from([("application", "chromium")]))
        .await
        .unwrap_err();
    assert!(error_name(&err).contains("IsLocked"), "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_approval_and_dismiss_end_the_prompt_dismissed() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    store.insert("Synthetic", attrs(&[("k", "v")]), text("synthetic"));
    let (_server, _ss) = start(&bus, store.clone(), None).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    // Item paths use keyed public ids (P3B-13): find it by its attributes.
    let (_, locked) = svc.search_items(HashMap::from([("k", "v")])).await.unwrap();
    let item = locked[0].clone();

    store.approve_answer.store(false, Ordering::SeqCst);
    let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Dismissed
    ));
    let ip = client::item(&conn, BUS_NAME, item.clone()).await.unwrap();
    let err = ip.get_secret(&session.as_ref()).await.unwrap_err();
    assert!(error_name(&err).contains("IsLocked"), "{err:?}");
    let err = svc
        .get_secrets(&[item.as_ref()], &session.as_ref())
        .await
        .unwrap_err();
    assert!(error_name(&err).contains("IsLocked"), "{err:?}");

    // Dismiss while waiting for the unlock.
    store.lock();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    let c2 = conn.clone();
    let p2 = prompt.clone();
    let waiter = tokio::spawn(async move { client::run_prompt(&c2, BUS_NAME, &p2, LONG).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let pp = client::SecretPromptProxy::builder(&conn)
        .destination(BUS_NAME)
        .path(prompt)
        .build()
        .await
        .unwrap();
    pp.dismiss().await.unwrap();
    assert!(matches!(
        waiter.await.unwrap().unwrap(),
        PromptOutcome::Dismissed
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_owner_fails_clearly_with_do_not_queue() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (_server, _ss) = start(&bus, FakeStore::new(true), None).await;
    let conn = bus.connect().await;
    let err = SecretService::start(&conn, FakeStore::new(true), Config::default())
        .await
        .err()
        .expect("must not start twice");
    match err {
        StartError::NameTaken { owner } => assert!(owner.contains("pid"), "{owner}"),
        other => panic!("unexpected {other:?}"),
    }
    // Nothing was left registered on the losing connection, and it is not queued for the name.
    let dbus = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
    let queued = dbus
        .list_queued_owners(BUS_NAME.try_into().unwrap())
        .await
        .unwrap();
    assert_eq!(queued.len(), 1);
}

// --- libsecret's own client ---------------------------------------------------------------------

fn secret_tool() -> Option<String> {
    std::env::var("SECRET_TOOL").ok().filter(|p| !p.is_empty())
}

fn run_tool(tool: &str, address: &str, args: &[&str], stdin: Option<&str>) -> std::process::Output {
    use std::io::Write;
    let mut child = std::process::Command::new(tool)
        .args(args)
        .env("DBUS_SESSION_BUS_ADDRESS", address)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    if let Some(s) = stdin {
        input.write_all(s.as_bytes()).unwrap();
    }
    drop(input);
    child.wait_with_output().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_tool_store_lookup_search_clear_and_wait() {
    let Some(tool) = secret_tool() else {
        eprintln!("SECRET_TOOL not set: skipping the libsecret test");
        return;
    };
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let store = FakeStore::new(true);
    let (_server, ss) = start(&bus, store.clone(), Some(dir.path().join("idx"))).await;
    let addr = bus.address.clone();

    let t = tool.clone();
    let a = addr.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_tool(
            &t,
            &a,
            &[
                "store",
                "--label=Synthetic tool item",
                "service",
                "synthetic-tool",
                "user",
                "tester",
            ],
            Some("synthetic-tool-value"),
        )
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "store: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(store.metas().len(), 1);
    assert_eq!(store.metas()[0].attributes["service"], "synthetic-tool");

    let t = tool.clone();
    let a = addr.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_tool(&t, &a, &["lookup", "service", "synthetic-tool"], None)
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "lookup: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"synthetic-tool-value");

    let t = tool.clone();
    let a = addr.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_tool(
            &t,
            &a,
            &["search", "--all", "--unlock", "user", "tester"],
            None,
        )
    })
    .await
    .unwrap();
    let all =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(all.contains("Synthetic tool item"), "search: {all}");

    // libsecret (built with crypto, as Debian's and Arch's are) negotiated the DH session every
    // time, and never fell back to plain.
    let stats = ss.session_stats();
    assert!(stats.dh >= 3, "{stats:?}");
    assert_eq!(stats.plain, 0, "{stats:?}");

    // Every secret-tool run is a new process of a user-writable binary in this test: approved per
    // connection, so one approval per run.
    assert!(store.approvals() >= 3);
    assert!(store.approvals.lock().unwrap().iter().all(|r| {
        r.caller
            .exe
            .as_ref()
            .is_some_and(|e| e.ends_with("secret-tool"))
    }));

    // Locked: lookup blocks until the vault unlocks, then answers.
    store.lock();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t = tool.clone();
    let a = addr.clone();
    let waiting = tokio::task::spawn_blocking(move || {
        run_tool(&t, &a, &["lookup", "service", "synthetic-tool"], None)
    });
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!waiting.is_finished(), "secret-tool waits while locked");
    store.unlock();
    let out = tokio::time::timeout(LONG, waiting).await.unwrap().unwrap();
    assert!(
        out.status.success(),
        "locked lookup: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"synthetic-tool-value");

    let t = tool.clone();
    let a = addr.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_tool(&t, &a, &["clear", "service", "synthetic-tool"], None)
    })
    .await
    .unwrap();
    // libsecret's clear deletes only items it sees unlocked; a fresh secret-tool process is not
    // approved yet, so nothing is deleted (by design: a delete needs the same approval).
    let _ = out;
    let t = tool.clone();
    let a = addr.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_tool(&t, &a, &["lookup", "service", "synthetic-tool"], None)
    })
    .await
    .unwrap();
    assert!(out.status.success());
}

/// D73 (data-model §19.3): a shared item is read like any other; an app's change to it is written
/// as a new own item (copy-on-write) that hides it, with the connection's grants carried over;
/// deleting a shared item is refused before any prompt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_items_copy_on_write_and_no_delete() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    let wifi = attrs(&[("service", "synthetic-wifi")]);
    let shared = store.insert_shared("Wi-Fi", wifi.clone(), text("synthetic-shared"));
    let (_server, _ss) = start(&bus, store.clone(), None).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();

    // Read it: one approval, then the shared value.
    let (_, locked) = svc
        .search_items(HashMap::from([("service", "synthetic-wifi")]))
        .await
        .unwrap();
    assert_eq!(locked.len(), 1);
    let path = locked[0].clone();
    let (_, prompt) = svc.unlock(&[path.as_ref()]).await.unwrap();
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    let ip = client::item(&conn, BUS_NAME, path.clone()).await.unwrap();
    assert_eq!(
        ip.get_secret(&session.as_ref()).await.unwrap().value,
        b"synthetic-shared"
    );

    // Delete: refused at once, no prompt.
    let before = store.approvals();
    let err = ip.delete().await.unwrap_err();
    assert!(error_name(&err).contains("NotSupported"), "{err:?}");
    assert_eq!(store.approvals(), before);
    assert_eq!(store.secret_of(&shared), b"synthetic-shared");

    // Replace (CreateItem with replace=true, as libsecret's store does): one Write approval,
    // then the change lands in a new own item; the shared one is unchanged and now hidden.
    let col = client::collection(&conn, BUS_NAME, op(DEFAULT_ALIAS_PATH))
        .await
        .unwrap();
    let props = HashMap::from([
        ("org.freedesktop.Secret.Item.Label", Variant::from("Wi-Fi")),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(HashMap::from([("service", "synthetic-wifi")])),
        ),
    ]);
    let (item, prompt) = col
        .create_item(props, &plain(&session, b"synthetic-mine"), true)
        .await
        .unwrap();
    let copy = if item.as_str() == "/" {
        let PromptOutcome::Completed(v) = client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap()
        else {
            panic!("prompt did not complete");
        };
        OwnedObjectPath::try_from(v).unwrap()
    } else {
        item
    };
    assert_ne!(copy, path, "a new item");
    assert_eq!(store.secret_of(&shared), b"synthetic-shared");
    assert_eq!(store.metas().len(), 2, "the shared item plus the own copy");
    let (unlocked, locked) = svc
        .search_items(HashMap::from([("service", "synthetic-wifi")]))
        .await
        .unwrap();
    assert_eq!(
        (unlocked, locked),
        (vec![copy.clone()], vec![]),
        "only the own copy, readable with the carried-over grant"
    );
    let cp = client::item(&conn, BUS_NAME, copy).await.unwrap();
    assert_eq!(
        cp.get_secret(&session.as_ref()).await.unwrap().value,
        b"synthetic-mine"
    );
}

/// Runs `prompt` and returns how it completed: `(dismissed, signature of the result)`. With
/// `dismiss_first`, `Dismiss()` is called before `Prompt()` (a caller that gives up at once).
async fn completed_raw(
    conn: &Connection,
    prompt: &OwnedObjectPath,
    dismiss_first: bool,
) -> (bool, String) {
    use futures_core::Stream;
    let proxy = client::SecretPromptProxy::builder(conn)
        .destination(BUS_NAME)
        .path(prompt.clone())
        .build()
        .await
        .unwrap();
    let mut done = proxy.receive_completed().await.unwrap();
    if dismiss_first {
        proxy.dismiss().await.unwrap();
    } else {
        proxy.prompt("").await.unwrap();
    }
    let next = std::future::poll_fn(|cx| std::pin::Pin::new(&mut done).poll_next(cx));
    let sig = tokio::time::timeout(LONG, next)
        .await
        .expect("Completed in time")
        .expect("Completed");
    let args = sig.args().unwrap();
    (
        *args.dismissed(),
        args.result().value_signature().to_string(),
    )
}

/// Owner report 2026-11-24 (gvfsd-smb, libsecret 0.21.8): a dismissed `CreateItem` prompt sent an
/// `s` result, which libsecret rejects ("received unexpected result type s … instead of expected
/// o") before failing its task with no error. A dismissal now carries an empty value of the type
/// the request's result has, for every prompt kind, as gnome-keyring does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dismissed_prompt_completes_with_the_request_result_type() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    store.insert("Synthetic", attrs(&[("k", "v")]), text("synthetic"));
    let (_server, _ss) = start(&bus, store.clone(), None).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let (_, locked) = svc.search_items(HashMap::from([("k", "v")])).await.unwrap();
    let item = locked[0].clone();
    let col = client::collection(&conn, BUS_NAME, op(DEFAULT_ALIAS_PATH))
        .await
        .unwrap();
    let props = || {
        HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label",
                Variant::from("Synthetic new"),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Variant::from(HashMap::from([("service", "synthetic-new")])),
            ),
        ])
    };

    // Each kind, refused (the approval says no) and dismissed by the caller before it started.
    store.approve_answer.store(false, Ordering::SeqCst);
    for dismiss_first in [false, true] {
        // Service.Unlock: `ao`.
        let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
        assert_eq!(
            completed_raw(&conn, &prompt, dismiss_first).await,
            (true, "ao".to_owned()),
            "Unlock, dismiss_first = {dismiss_first}"
        );
        // Collection.CreateItem: `o`.
        let (_, prompt) = col
            .create_item(props(), &plain(&session, b"synthetic-new"), true)
            .await
            .unwrap();
        assert_eq!(
            completed_raw(&conn, &prompt, dismiss_first).await,
            (true, "o".to_owned()),
            "CreateItem, dismiss_first = {dismiss_first}"
        );
        // Item.Delete: the same type as its successful result.
        let ip = client::item(&conn, BUS_NAME, item.clone()).await.unwrap();
        let prompt = ip.delete().await.unwrap();
        assert_eq!(
            completed_raw(&conn, &prompt, dismiss_first).await,
            (true, "s".to_owned()),
            "Delete, dismiss_first = {dismiss_first}"
        );
    }

    // The successful results have the same types.
    store.approve_answer.store(true, Ordering::SeqCst);
    let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert_eq!(
        completed_raw(&conn, &prompt, false).await,
        (false, "ao".to_owned())
    );
    let (_, prompt) = col
        .create_item(props(), &plain(&session, b"synthetic-new"), true)
        .await
        .unwrap();
    assert_eq!(
        completed_raw(&conn, &prompt, false).await,
        (false, "o".to_owned())
    );
    let ip = client::item(&conn, BUS_NAME, item.clone()).await.unwrap();
    let prompt = ip.delete().await.unwrap();
    assert_eq!(
        completed_raw(&conn, &prompt, false).await,
        (false, "s".to_owned())
    );
}

/// D123: a write that fails after the approval, or with none needed, is said to the owner by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_that_fails_is_reported() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    let (_server, _ss) = start(&bus, store.clone(), None).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let col = client::collection(&conn, BUS_NAME, op(DEFAULT_ALIAS_PATH))
        .await
        .unwrap();
    let props = || {
        HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label",
                Variant::from("Synthetic item"),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Variant::from(HashMap::from([("service", "synthetic")])),
            ),
        ])
    };
    let failed = || store.failed.lock().unwrap().clone();

    // Approved in the prompt, then the server is away: nothing is stored and the owner hears it.
    store.server_away.store(true, Ordering::SeqCst);
    let (_, prompt) = col
        .create_item(props(), &plain(&session, b"synthetic-1"), true)
        .await
        .unwrap();
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Dismissed
    ));
    assert!(store.metas().is_empty());
    let save = (FailedWrite::Save, "Synthetic item".to_owned());
    assert_eq!(failed(), std::slice::from_ref(&save));

    // The server is back: stored, and nothing more to say.
    store.server_away.store(false, Ordering::SeqCst);
    let (_, prompt) = col
        .create_item(props(), &plain(&session, b"synthetic-2"), true)
        .await
        .unwrap();
    let PromptOutcome::Completed(v) = client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap()
    else {
        panic!("prompt did not complete");
    };
    let item = OwnedObjectPath::try_from(v).unwrap();
    assert_eq!(failed().len(), 1);

    // Without a prompt (this connection made the item): the app gets the error, the owner the line.
    store.server_away.store(true, Ordering::SeqCst);
    let ip = client::item(&conn, BUS_NAME, item).await.unwrap();
    ip.set_secret(&plain(&session, b"synthetic-3"))
        .await
        .unwrap_err();
    col.create_item(props(), &plain(&session, b"synthetic-4"), true)
        .await
        .unwrap_err();
    assert_eq!(failed(), [save.clone(), save.clone(), save]);
    // An app's own mistake is only the app's.
    ip.set_secret(&plain(&op("/org/freedesktop/secrets/session/none"), b"x"))
        .await
        .unwrap_err();
    assert_eq!(failed().len(), 3);
}
