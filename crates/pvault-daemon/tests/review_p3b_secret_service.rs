//! Reviewer B (Phase 3, local surfaces) proof tests for the Secret Service, **inverted** by the
//! fixes: they now prove the findings in `docs/spec/review/phase3-local-surfaces.md` are closed.
//! All data is synthetic.
//!
//! - P3B-4: an approval belongs to one D-Bus connection. A process that borrows another program's
//!   bus socket is still shown as that program (the identity is a hint), but a second connection
//!   made the same way gets nothing without its own touch.
//! - P3B-5: a create approval for one new item gives neither read nor replace nor delete of
//!   another item.
//! - P3B-11: a lock + unlock seen as one coalesced update still ends every approval (lock epoch).
//! - P3B-12: the approval prompt's app name is cleaned of newlines and bidi controls.

mod ss_common;

use std::collections::HashMap;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use pvault_daemon::secret_service::client::{self, PromptOutcome};
use pvault_daemon::secret_service::wire::{BUS_NAME, DEFAULT_ALIAS_PATH, Secret};
use pvault_daemon::secret_service::{Access, CallerInfo, Config, SecretService};
use ss_common::{FakeStore, PrivateBus, attrs, text};
use zbus::{Connection, OwnedObjectPath, Variant};

const LONG: Duration = Duration::from_secs(10);

fn plain(session: &OwnedObjectPath, value: &[u8]) -> Secret {
    Secret {
        session: session.clone(),
        parameters: Vec::new(),
        value: value.to_vec(),
        content_type: "text/plain".into(),
    }
}

async fn start(bus: &PrivateBus, store: Arc<FakeStore>) -> (Connection, SecretService) {
    let conn = bus.connect().await;
    let ss = SecretService::start(&conn, store, Config::default())
        .await
        .unwrap();
    (conn, ss)
}

fn bus_path(address: &str) -> PathBuf {
    let rest = address
        .strip_prefix("unix:path=")
        .expect("a unix:path= bus");
    PathBuf::from(rest.split(',').next().unwrap())
}

/// Starts `/usr/bin/sleep` after connecting a socket to the bus **in the child** (so the bus's
/// SO_PEERCRED / SO_PEERPIDFD name the child), then takes that socket into this process with
/// `pidfd_getfd` and finishes the D-Bus handshake here. The bus then attributes everything this
/// test does on the connection to `/usr/bin/sleep`.
async fn borrowed_identity(bus: &PrivateBus) -> (Connection, Child) {
    let path = bus_path(&bus.address);
    let mut cmd = Command::new("/usr/bin/sleep");
    cmd.arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY (test only): connect + clear CLOEXEC between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            let s = UnixStream::connect(&path)?;
            let fd = s.into_raw_fd();
            rustix::io::fcntl_setfd(BorrowedFd::borrow_raw(fd), rustix::io::FdFlags::empty())?;
            Ok(())
        });
    }
    let child = cmd.spawn().expect("spawn /usr/bin/sleep");
    let pid = child.id();
    // Find the socket fd in the child.
    let mut target = None;
    for e in std::fs::read_dir(format!("/proc/{pid}/fd")).unwrap() {
        let e = e.unwrap();
        let link = std::fs::read_link(e.path()).unwrap_or_default();
        if link.to_string_lossy().starts_with("socket:") {
            target = Some(e.file_name().to_string_lossy().parse::<i32>().unwrap());
        }
    }
    let target = target.expect("the child holds the bus socket");
    let pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_child(&child),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    let fd =
        rustix::process::pidfd_getfd(&pidfd, target, rustix::process::PidfdGetfdFlags::empty())
            .expect("pidfd_getfd (same uid, ptrace allowed)");
    // SAFETY: a fresh fd we own.
    let stream = unsafe { UnixStream::from_raw_fd(fd.into_raw_fd()) };
    stream.set_nonblocking(true).unwrap();
    assert!(stream.as_raw_fd() > 2);
    let conn = zbus::connection::Builder::unix_stream(stream)
        .build()
        .await
        .expect("D-Bus handshake over the borrowed socket");
    (conn, child)
}

async fn locked_path(conn: &Connection, attrs: HashMap<&str, &str>) -> OwnedObjectPath {
    let svc = client::service(conn, BUS_NAME).await.unwrap();
    let (unlocked, locked) = svc.search_items(attrs).await.unwrap();
    assert!(unlocked.is_empty(), "not readable before an approval");
    locked[0].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3b4_an_approval_is_not_inherited_by_another_connection_of_the_same_exe() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    store.insert(
        "Chromium Safe Storage",
        attrs(&[("application", "chromium")]),
        text("synthetic-safe-storage-key"),
    );
    let (_server, _ss) = start(&bus, store.clone()).await;

    // 1. This test binary, posing as /usr/bin/sleep, gets one approval for the collection.
    let (c1, mut child1) = borrowed_identity(&bus).await;
    let svc1 = client::service(&c1, BUS_NAME).await.unwrap();
    let (_, prompt) = svc1
        .unlock(&[OwnedObjectPath::try_from(DEFAULT_ALIAS_PATH)
            .unwrap()
            .as_ref()])
        .await
        .unwrap();
    assert!(matches!(
        client::run_prompt(&c1, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    {
        let a = store.approvals.lock().unwrap();
        assert_eq!(a.len(), 1);
        // The identity is still only a hint (it names /usr/bin/sleep)…
        assert_eq!(
            a[0].caller.exe.as_deref(),
            Some(std::path::Path::new("/usr/bin/sleep"))
        );
        // …and the prompt said what it covers: every item, read.
        assert_eq!(a[0].access, Access::Read);
        assert_eq!(a[0].whole_keyring, Some(1));
    }

    // 2. A second, unrelated connection of the same exe: no secret without its own approval.
    let (c2, mut child2) = borrowed_identity(&bus).await;
    let path = locked_path(&c2, HashMap::from([("application", "chromium")])).await;
    let svc2 = client::service(&c2, BUS_NAME).await.unwrap();
    let s2 = client::open_plain_session(&svc2).await.unwrap();
    let item = client::item(&c2, BUS_NAME, path).await.unwrap();
    let err = item.get_secret(&s2.as_ref()).await.unwrap_err();
    assert!(format!("{err:?}").contains("IsLocked"), "{err:?}");
    assert_eq!(store.approvals(), 1, "nothing inherited");

    let _ = child1.kill();
    let _ = child2.kill();
    let _ = child1.wait();
    let _ = child2.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3b5_a_create_approval_covers_only_the_created_item() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    let chrome = store.insert(
        "Chromium Safe Storage",
        attrs(&[("application", "chromium")]),
        text("synthetic-safe-storage-key"),
    );
    let (_server, _ss) = start(&bus, store.clone()).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let col = client::collection(
        &conn,
        BUS_NAME,
        OwnedObjectPath::try_from(DEFAULT_ALIAS_PATH).unwrap(),
    )
    .await
    .unwrap();
    let props = HashMap::from([
        (
            "org.freedesktop.Secret.Item.Label",
            Variant::from("My tool token"),
        ),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(HashMap::from([("service", "my-tool")])),
        ),
    ]);
    let (_, prompt) = col
        .create_item(props, &plain(&session, b"synthetic-tool-token"), true)
        .await
        .unwrap();
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    {
        let a = store.approvals.lock().unwrap();
        assert_eq!(a[0].access, Access::Create);
        assert_eq!(a[0].items, vec!["My tool token".to_owned()]);
    }
    let path = locked_path(&conn, HashMap::from([("application", "chromium")])).await;
    // No read of another app's item…
    let err = svc
        .get_secrets(&[path.as_ref()], &session.as_ref())
        .await
        .unwrap_err();
    assert!(format!("{err:?}").contains("IsLocked"), "{err:?}");
    // …no silent replace: it asks (and the owner says no here)…
    store
        .approve_answer
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let props = HashMap::from([
        (
            "org.freedesktop.Secret.Item.Label",
            Variant::from("Chromium Safe Storage"),
        ),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(HashMap::from([("application", "chromium")])),
        ),
    ]);
    let (same, p) = col
        .create_item(props, &plain(&session, b"attacker-known-key"), true)
        .await
        .unwrap();
    assert_eq!(same.as_str(), "/");
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &p, LONG).await.unwrap(),
        PromptOutcome::Dismissed
    ));
    {
        let a = store.approvals.lock().unwrap();
        assert_eq!(a[1].access, Access::Write);
        assert_eq!(a[1].items, vec!["Chromium Safe Storage".to_owned()]);
    }
    assert_eq!(store.secret_of(&chrome), b"synthetic-safe-storage-key");
    // …and no silent delete.
    let item = client::item(&conn, BUS_NAME, path).await.unwrap();
    let p = item.delete().await.unwrap();
    assert_ne!(p.as_str(), "/");
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &p, LONG).await.unwrap(),
        PromptOutcome::Dismissed
    ));
    assert_eq!(store.approvals(), 3);
    assert_eq!(store.metas().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3b11_lock_and_unlock_seen_as_one_update_end_approvals() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    store.insert(
        "Synthetic",
        attrs(&[("service", "x")]),
        text("synthetic-value"),
    );
    let (_server, _ss) = start(&bus, store.clone()).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let session = client::open_plain_session(&svc).await.unwrap();
    let path = locked_path(&conn, HashMap::from([("service", "x")])).await;
    let (_, prompt) = svc.unlock(&[path.as_ref()]).await.unwrap();
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    assert_eq!(store.approvals(), 1);
    let item = client::item(&conn, BUS_NAME, path).await.unwrap();
    assert_eq!(
        item.get_secret(&session.as_ref()).await.unwrap().value,
        b"synthetic-value"
    );
    // The vault locks and is unlocked again before the service's watcher runs.
    store.lock();
    store.unlock();
    // Checked at once (the epoch is compared on use) and after the watcher ran.
    for wait in [0, 300] {
        tokio::time::sleep(Duration::from_millis(wait)).await;
        let err = item.get_secret(&session.as_ref()).await.unwrap_err();
        assert!(format!("{err:?}").contains("IsLocked"), "{err:?}");
    }
    assert_eq!(store.approvals(), 1);
}

#[test]
fn p3b12_approval_app_name_is_cleaned() {
    let mut c = CallerInfo::unknown(":1.9", Some(1000), Some(4242));
    // A binary the attacker named (any byte but '/' and NUL is allowed in a file name).
    c.exe = Some(PathBuf::from(
        "/home/u/.cache/msedge [app-microsoft\u{2010}edge.service]\n\n\n\n\n\n\n\n\n\u{202e}xe.live",
    ));
    let shown = c.display_name();
    assert!(
        !shown.contains('\n') && !shown.contains('\u{202e}'),
        "{shown:?}"
    );
    // The full path is shown too, so the ~/.cache location is visible on the same line.
    assert!(shown.contains("/home/u/.cache/"), "{shown:?}");
    // An interpreter's script comes from the (rewritable) command line: cleaned too.
    c.exe = Some(PathBuf::from("/usr/bin/python3"));
    c.script = Some("/usr/lib/firefox/firefox\n\n\n\n\n(really /tmp/x.py)".into());
    let shown = c.display_name();
    assert!(!shown.contains('\n'), "{shown:?}");
}
