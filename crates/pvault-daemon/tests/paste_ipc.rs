//! D72 Paste on the Linux daemon, end to end: two daemons (devices A and B of one account) over
//! their IPC sockets against a real in-process `pvault-server` (unix sockets, fake gate), each with
//! the paste service on the real WebSocket (`/v1/ws`), an in-memory clipboard and a recording
//! notifier (`paste::clip::MemClipboard`, `paste::notify::RecordingNotifier`).
//!
//! - sending and receiving: live delivery over the socket, the list (Secret masked, previews),
//!   `PasteGet` and its reveal rule, Copy, Take, pin / lifetime / delete, Save to vault;
//! - notifications without content, never for own pastes, never for pastes targeted elsewhere,
//!   never on catch-up after an unlock; auto-copy: live only, newest, never untargeted one-time
//!   pastes, one-time pastes targeted here (taken);
//! - clipboard sync: plain and Secret (the password-manager hint: 2 min, not one-time), the loop
//!   guard against a received auto-copy, the pause, nothing while locked, and the clipboard's
//!   content at the unlock never sent;
//! - who may: the reveal of a Secret paste and a reset from a connection that isn't the owner;
//! - the paste-root rollback alert: pastes off, the vault stays unlocked, a reset recovers.
//!
//! Synthetic data only.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
#[allow(dead_code)]
mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use dev_server::{DEV_PEER, DevServer};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::backend::{BackendParts, DaemonBackend, NoQuickUnlock, SoftwareSigners, Store};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::listen;
use pvault_daemon::paste::clip::MemClipboard;
use pvault_daemon::paste::notify::RecordingNotifier;
use pvault_daemon::paste::socket::TransportDialer;
use pvault_daemon::paste::{PasteParts, PasteService};
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, IpcClient, ItemFilter, PasteDraftView,
    PasteEntryState, PasteLifetime, PasteListView, PasteSendContent, PasteServiceState,
    PasteSettingsChange, PasteSummary, PasteTarget, PromptAnswer, PromptKind, Reply, Request,
    SecretField, SessionState,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use tokio::task::JoinHandle;

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";

struct Dev {
    client: Arc<IpcClient>,
    #[allow(dead_code)]
    daemon: Arc<Daemon<DaemonBackend<UnixTransport>>>,
    clip: Arc<MemClipboard>,
    notes: Arc<RecordingNotifier>,
    paths: Paths,
    tasks: Vec<JoinHandle<()>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Dev {
    async fn start(dir: &Path, server: &DevServer, keys: Arc<SyntheticKeys>) -> Self {
        let xdg = dir.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
        let paths = Paths::from_vars(|k| match k {
            "XDG_RUNTIME_DIR" => Some(xdg.clone().into_os_string()),
            "HOME" => Some(dir.as_os_str().to_owned()),
            _ => None,
        })
        .unwrap();
        let mut instance = listen::bind(&paths).unwrap();
        let transport = UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default());
        let store = Store::new(paths.data_dir.clone(), paths.runtime_dir.clone());
        let backend = DaemonBackend::new(
            transport.clone(),
            store,
            BackendParts {
                signers: Arc::new(SoftwareSigners),
                quick: Arc::new(NoQuickUnlock),
                keys,
            },
            OsRng.array::<16>().unwrap(),
        )
        .unwrap();
        let daemon = Arc::new(Daemon::new(
            backend,
            LockPolicy::default(),
            Arc::new(BootClock),
        ));
        let clip = Arc::new(MemClipboard::default());
        let notes = Arc::new(RecordingNotifier::default());
        PasteService::install(
            &daemon,
            PasteParts {
                dialer: Arc::new(TransportDialer::Unix(transport)),
                clipboard: clip.clone(),
                notifier: notes.clone(),
                actions: None,
            },
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let d = daemon.clone();
        let events = daemon.events_sender();
        let serve = tokio::spawn(async move {
            listen::serve(&mut instance, d, events, async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        let client = Arc::new(
            IpcClient::connect(&paths.socket(), ClientKind::Desktop)
                .await
                .unwrap(),
        );
        // This connection answers its own prompts (the key PIN, fingerprints, the MP).
        let mut ev = client.events();
        let me = client.clone();
        let answerer = tokio::spawn(async move {
            while let Ok(e) = ev.recv().await {
                let Event::Prompt(p) = e else { continue };
                let answer = match p.kind {
                    PromptKind::SecurityKeyPin { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                    }
                    PromptKind::Reauthenticate { .. }
                    | PromptKind::ConfirmMasterPassword { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(MP))
                    }
                    PromptKind::ConfirmFingerprint { .. } => PromptAnswer::Approve,
                    _ => continue,
                };
                let me = me.clone();
                tokio::spawn(async move {
                    let _ = me
                        .call(Request::AnswerPrompt {
                            prompt_id: p.prompt_id,
                            answer,
                        })
                        .await;
                });
            }
        });
        Self {
            client,
            daemon,
            clip,
            notes,
            paths,
            tasks: vec![serve, answerer],
            shutdown: Some(tx),
        }
    }

    async fn call(&self, r: Request) -> Reply {
        self.client.call(r).await.unwrap()
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        for t in self.tasks.drain(..) {
            t.abort();
            let _ = t.await;
        }
    }

    /// Another connection (a `pvault` run): never the owner.
    async fn other(&self) -> IpcClient {
        IpcClient::connect(&self.paths.socket(), ClientKind::Cli)
            .await
            .unwrap()
    }

    async fn list(&self) -> PasteListView {
        match self.call(Request::PasteList).await {
            Reply::Pastes(v) => v,
            other => panic!("{other:?}"),
        }
    }

    async fn ready(&self) {
        wait(|| async {
            matches!(self.call(Request::Status).await, Reply::Status(s) if s.paste_state == Some(PasteServiceState::Ready))
        })
        .await;
        wait(|| async { self.list().await.live }).await;
    }

    async fn send(&self, text: &str, f: impl FnOnce(&mut PasteDraftView)) -> PasteSummary {
        let mut d = PasteDraftView {
            content: PasteSendContent::Text(SecretField::from_str_copy(text)),
            target: None,
            lifetime: None,
            secret: false,
            once: false,
            pinned: false,
            title: None,
            page_url: None,
            toast: false,
        };
        f(&mut d);
        match self.call(Request::PasteSend { draft: d }).await {
            Reply::PasteSent(s) => s.paste,
            other => panic!("{other:?}"),
        }
    }

    async fn settings(&self, c: PasteSettingsChange) {
        self.call(Request::SetPasteSettings { change: c }).await;
    }

    async fn entry(&self, id: &str) -> Option<PasteSummary> {
        self.list().await.entries.into_iter().find(|e| e.id == id)
    }

    fn writes(&self) -> Vec<Vec<u8>> {
        self.clip
            .writes
            .lock()
            .unwrap()
            .iter()
            .map(|w| w.1.clone())
            .collect()
    }

    fn notices(&self) -> Vec<String> {
        self.notes
            .shown
            .lock()
            .unwrap()
            .iter()
            .map(|n| format!("{} | {}", n.summary, n.body))
            .collect()
    }

    async fn device_id(&self) -> String {
        let Reply::Devices(d) = self.call(Request::ListDevices).await else {
            panic!()
        };
        d.into_iter().find(|d| d.current).unwrap().id
    }
}

/// Polls `f` until it is true (20 s at most).
async fn wait<F, Fut>(f: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..400 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out");
}

/// Runs `start` (something that turns clipboard sync on for `d`) and waits until the sync has
/// taken its start snapshot: the watcher runs and the clipboard was read after `start` began. A
/// copy made before that read counts as the content at the start (never sent), so a copy right
/// after `watching()` alone races it.
async fn sync_started(d: &Dev, start: impl std::future::Future<Output = ()>) {
    let reads = d.clip.reads();
    start.await;
    wait(|| async { d.clip.watching() && d.clip.reads() > reads }).await;
}

fn mp() -> SecretField {
    SecretField::from_str_copy(MP)
}

async fn server_with_token(dir: &Path) -> (DevServer, String) {
    let srv_dir = dir.join("server");
    std::fs::create_dir(&srv_dir).unwrap();
    std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(raw).into()
    };
    (
        DevServer::start(&srv_dir, Some(hash)).await,
        encode_b64url(&raw),
    )
}

async fn signup(a: &Dev, token: &str) {
    a.call(Request::SignupStart {
        software_key: false,
        setup_token: SecretField::from_str_copy(token),
        username: "owner".into(),
        master_password: mp(),
        device_name: String::new(),
    })
    .await;
    for label in ["Keychain", "Safe"] {
        a.call(Request::SignupAddSecurityKey {
            label: label.into(),
        })
        .await;
    }
    let Reply::RecoveryKit { kit, .. } = a.call(Request::SignupRecoveryKit).await else {
        panic!()
    };
    a.call(Request::SignupConfirmRecoveryKit { check: kit })
        .await;
    let Reply::Status(s) = a.call(Request::SignupFinish).await else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
}

async fn enrol(b: &Dev, keys: &SyntheticKeys) {
    keys.plug(1);
    b.call(Request::EnrolStart {
        software_key: false,
        username: "owner".into(),
        master_password: mp(),
        device_name: "Second".into(),
    })
    .await;
    let Reply::Status(s) = b.call(Request::EnrolFinish).await else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
}

async fn two_devices(tmp: &Path) -> (DevServer, Arc<SyntheticKeys>, Dev, Dev) {
    trust_ca();
    let (server, token) = server_with_token(tmp).await;
    let keys = Arc::new(SyntheticKeys::default());
    for n in ["a", "b"] {
        std::fs::create_dir(tmp.join(n)).unwrap();
    }
    let a = Dev::start(&tmp.join("a"), &server, keys.clone()).await;
    signup(&a, &token).await;
    let b = Dev::start(&tmp.join("b"), &server, keys.clone()).await;
    enrol(&b, &keys).await;
    a.ready().await;
    b.ready().await;
    (server, keys, a, b)
}

fn code(r: Result<Reply, ClientError>) -> ErrorCode {
    match r {
        Err(ClientError::Daemon(e)) => e.code,
        other => panic!("expected a daemon error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pastes_between_two_devices() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, keys, a, b) = two_devices(tmp.path()).await;
    let b_id = b.device_id().await;
    // Notifications on both, auto-copy on B (the owner connections: no master password asked).
    for d in [&a, &b] {
        d.settings(PasteSettingsChange {
            notifications: Some(true),
            ..Default::default()
        })
        .await;
    }
    b.settings(PasteSettingsChange {
        auto_copy: Some(true),
        ..Default::default()
    })
    .await;

    // --- a plain text: live to B, notified there without content, auto-copied ------------------
    let p1 = a.send("synthetic note one", |_| {}).await;
    assert_eq!(p1.preview.as_deref(), Some("synthetic note one"));
    assert!(p1.from_this_device);
    wait(|| async { b.writes().contains(&b"synthetic note one".to_vec()) }).await;
    let e = b.entry(&p1.id).await.unwrap();
    assert_eq!(e.state, PasteEntryState::Opened);
    assert_eq!(e.secret, Some(false));
    assert!(!e.from_this_device);
    assert_eq!(e.sender_name.as_deref(), Some(a_name(&a).await.as_str()));
    let n = b.notices();
    assert_eq!(n.len(), 1, "{n:?}");
    assert!(n[0].starts_with("Paste from "), "{n:?}");
    assert!(n[0].ends_with("| text, 18 B"), "{n:?}");
    assert!(!n.iter().any(|x| x.contains("synthetic")), "no content");
    assert!(a.notices().is_empty(), "never for own pastes");

    // --- a Secret: masked, reveal only on request, auto-copied with the clear -------------------
    let p2 = a
        .send("synthetic secret two", |d| {
            d.secret = true;
            d.lifetime = Some(PasteLifetime::OneHour);
        })
        .await;
    wait(|| async { b.writes().contains(&b"synthetic secret two".to_vec()) }).await;
    let e = b.entry(&p2.id).await.unwrap();
    assert_eq!((e.secret, e.preview.as_ref()), (Some(true), None));
    assert!(
        b.notices()
            .iter()
            .any(|n| n.starts_with("Secret paste from "))
    );
    assert_eq!(
        code(
            b.client
                .call(Request::PasteGet {
                    paste_id: p2.id.clone(),
                    reveal: false,
                })
                .await
        ),
        ErrorCode::BadRequest
    );
    let Reply::PasteText { text, secret, .. } = b
        .call(Request::PasteGet {
            paste_id: p2.id.clone(),
            reveal: true,
        })
        .await
    else {
        panic!()
    };
    assert!(secret);
    assert_eq!(text.expose_str(), Some("synthetic secret two"));
    // Another connection on B isn't the owner: the reveal needs the TM-R40 touch (the synthetic
    // key answers it), and a plain paste's text doesn't.
    let other = b.other().await;
    let touches = keys.approvals.load(std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        other
            .call(Request::PasteGet {
                paste_id: p2.id.clone(),
                reveal: true,
            })
            .await,
        Ok(Reply::PasteText { .. })
    ));
    assert_eq!(
        keys.approvals.load(std::sync::atomic::Ordering::SeqCst),
        touches + 1,
        "one touch for the Secret paste"
    );
    // ... but a plain paste's text and the list are anyone's.
    assert!(matches!(
        other
            .call(Request::PasteGet {
                paste_id: p1.id.clone(),
                reveal: false,
            })
            .await,
        Ok(Reply::PasteText { .. })
    ));
    assert_eq!(
        keys.approvals.load(std::sync::atomic::Ordering::SeqCst),
        touches + 1,
        "no touch for a plain paste"
    );
    // A reset is the owner's.
    assert_eq!(
        code(other.call(Request::PasteReset).await),
        ErrorCode::Unauthorized
    );

    // --- one-time: untargeted stays (no auto-copy); targeted at B is taken by auto-copy --------
    let writes_before = b.writes().len();
    let p3 = a.send("synthetic once three", |d| d.once = true).await;
    wait(|| async {
        b.notices()
            .iter()
            .any(|n| n.starts_with("One-time paste from "))
    })
    .await;
    let e = b.entry(&p3.id).await.unwrap();
    assert_eq!(e.state, PasteEntryState::NotOpened);
    assert!(e.one_time);
    assert_eq!(
        b.writes().len(),
        writes_before,
        "never an untargeted one-time"
    );
    let p4 = a
        .send("synthetic once four", |d| {
            d.once = true;
            d.target = Some(PasteTarget::Device(b_id.clone()));
        })
        .await;
    wait(|| async { b.writes().contains(&b"synthetic once four".to_vec()) }).await;
    let all = b.list().await;
    let e = all
        .entries
        .iter()
        .find(|e| e.id == p4.id)
        .cloned()
        .unwrap_or_else(|| panic!("{all:#?}"));
    assert!(e.taken && e.to_this_device);
    wait(|| async { a.entry(&p4.id).await.is_none() }).await;
    // A paste targeted at A: B lists it but doesn't notify or apply it.
    let a_id = a.device_id().await;
    let notices = b.notices().len();
    let writes = b.writes().len();
    let p5 = a
        .send("synthetic for a", |d| {
            d.target = Some(PasteTarget::Device(a_id.clone()))
        })
        .await;
    wait(|| async { b.entry(&p5.id).await.is_some() }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b.notices().len(), notices);
    assert_eq!(b.writes().len(), writes);

    // --- Take, Copy, pin, lifetime, delete ------------------------------------------------------
    let Reply::Paste(t) = b
        .call(Request::PasteTake {
            paste_id: p3.id.clone(),
        })
        .await
    else {
        panic!()
    };
    assert!(t.taken && t.state == PasteEntryState::Opened);
    let Reply::Copied {
        clear_after_seconds,
    } = b
        .call(Request::PasteCopy {
            paste_id: p1.id.clone(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(clear_after_seconds, 0, "plain: not cleared");
    let Reply::Copied {
        clear_after_seconds,
    } = b
        .call(Request::PasteCopy {
            paste_id: p2.id.clone(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(clear_after_seconds, 30, "Secret: the D22 clear");
    let Reply::Paste(s) = a
        .call(Request::PastePin {
            paste_id: p1.id.clone(),
            pinned: true,
        })
        .await
    else {
        panic!()
    };
    assert!(s.pinned);
    wait(|| async { b.list().await.entries.first().map(|e| e.id.clone()) == Some(p1.id.clone()) })
        .await;
    // D90 (2): the test server has Strict's 366-day cap, so "Keep forever" is refused by the
    // daemon before it asks the server, and the pickers learn the cap from the list.
    assert_eq!(a.list().await.max_lifetime_s, Some(366 * 24 * 3600));
    let e = a
        .client
        .call(Request::PasteSetExpiry {
            paste_id: p1.id.clone(),
            lifetime: PasteLifetime::Never,
        })
        .await
        .unwrap_err();
    assert!(format!("{e:?}").contains("limits how long"), "{e:?}");
    a.call(Request::PasteSetExpiry {
        paste_id: p1.id.clone(),
        lifetime: PasteLifetime::ThirtyDays,
    })
    .await;
    let in_20_days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 20 * 24 * 3600 * 1000;
    wait(|| async {
        b.entry(&p1.id)
            .await
            .is_some_and(|e| e.expires_at.is_some_and(|x| x > in_20_days))
    })
    .await;
    a.call(Request::PasteDelete {
        paste_id: p5.id.clone(),
    })
    .await;
    wait(|| async { b.entry(&p5.id).await.is_none() }).await;

    // --- Save to vault ------------------------------------------------------------------------------
    let Reply::ItemSaved { item, .. } = b
        .call(Request::PasteSaveToVault {
            paste_id: p2.id.clone(),
            vault: None,
        })
        .await
    else {
        panic!()
    };
    let Reply::Items(items) = b
        .call(Request::ListItems {
            filter: ItemFilter::default(),
        })
        .await
    else {
        panic!()
    };
    let note = items.iter().find(|i| i.id == item).unwrap();
    assert_eq!(note.kind, "secure_note");
    assert!(
        note.sensitive,
        "a Secret paste keeps the sensitive flag (D24)"
    );

    // --- catch-up after an unlock: listed, never notified or applied ------------------------------
    b.call(Request::Lock).await;
    let notices = b.notices().len();
    let writes = b.writes().len();
    let p6 = a.send("synthetic while locked", |_| {}).await;
    b.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    b.ready().await;
    wait(|| async { b.entry(&p6.id).await.is_some() }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b.notices().len(), notices, "no notification on catch-up");
    assert_eq!(b.writes().len(), writes, "no auto-copy on catch-up");
    // RAM only: the one-time paste B took before the lock is gone with the lock.
    assert!(b.entry(&p3.id).await.is_none());

    a.stop().await;
    b.stop().await;
    server.stop().await;
}

async fn a_name(a: &Dev) -> String {
    let Reply::Devices(d) = a.call(Request::ListDevices).await else {
        panic!()
    };
    d.into_iter().find(|d| d.current).unwrap().name
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_sync_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _keys, a, b) = two_devices(tmp.path()).await;
    // What A's clipboard holds when sync starts is never sent.
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic old clip",
            false,
            false,
        )
        .await;
    sync_started(
        &a,
        a.settings(PasteSettingsChange {
            clipboard_sync: Some(true),
            ..Default::default()
        }),
    )
    .await;

    // A plain copy: sent, not Secret, the default lifetime.
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic clip one",
            false,
            false,
        )
        .await;
    wait(|| async { find(&b, "synthetic clip one").await.is_some() }).await;
    let e = find(&b, "synthetic clip one").await.unwrap();
    assert_eq!(e.secret, Some(false));
    assert_eq!(e.source.as_deref(), Some("clipboard_sync"));
    assert!(!e.one_time);
    assert!(
        find(&b, "synthetic old clip").await.is_none(),
        "not the old content"
    );

    // A password manager's copy (the hint): Secret, not one-time, 2 minutes.
    let before = b.list().await.entries.len();
    a.clip
        .external("text/plain;charset=utf-8", b"synthetic hinted", true, true)
        .await;
    wait(|| async { b.list().await.entries.len() > before }).await;
    let e = newest(&b).await;
    assert_eq!(e.secret, Some(true));
    assert!(!e.one_time, "synced Secret pastes aren't one-time");
    let left = e.expires_at.unwrap() - e.created_at.unwrap();
    assert!((100_000..=130_000).contains(&left), "{left}");

    // The loop guard: B auto-copies what A sent; B's own sync doesn't send it back.
    sync_started(
        &b,
        b.settings(PasteSettingsChange {
            clipboard_sync: Some(true),
            auto_copy: Some(true),
            ..Default::default()
        }),
    )
    .await;
    let p = a.send("synthetic loop", |_| {}).await;
    wait(|| async { b.writes().contains(&b"synthetic loop".to_vec()) }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let n = a
        .list()
        .await
        .entries
        .iter()
        .filter(|e| e.preview.as_deref() == Some("synthetic loop"))
        .count();
    assert_eq!(n, 1, "sent once, never back");
    assert!(a.entry(&p.id).await.is_some());

    // Paused: nothing sent; resumed: sent again.
    a.call(Request::PasteSyncPause { seconds: 3600 }).await;
    wait(|| async { !a.clip.watching() }).await;
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic paused",
            false,
            false,
        )
        .await;
    sync_started(&a, async {
        a.call(Request::PasteSyncPause { seconds: 0 }).await;
    })
    .await;
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic resumed",
            false,
            false,
        )
        .await;
    wait(|| async { find(&b, "synthetic resumed").await.is_some() }).await;
    assert!(find(&b, "synthetic paused").await.is_none());

    // Locked: no watcher, nothing queued; after the unlock the clipboard's content isn't sent.
    a.call(Request::Lock).await;
    wait(|| async { !a.clip.watching() }).await;
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic while locked",
            false,
            false,
        )
        .await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.ready().await;
    wait(|| async { a.clip.watching() }).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(find(&b, "synthetic while locked").await.is_none());

    // Turning sync off from another connection needs nothing; it stops at once.
    let other = a.other().await;
    other
        .call(Request::SetPasteSettings {
            change: PasteSettingsChange {
                clipboard_sync: Some(false),
                ..Default::default()
            },
        })
        .await
        .unwrap();
    wait(|| async { !a.clip.watching() }).await;

    a.stop().await;
    b.stop().await;
    server.stop().await;
}

/// A synthetic RGBA PNG.
fn png_file(dir: &Path, name: &str, w: u32, h: u32) -> String {
    let mut out = Vec::new();
    {
        let mut e = png::Encoder::new(&mut out, w, h);
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        let mut wr = e.write_header().unwrap();
        wr.write_image_data(&vec![0x80; (w * h * 4) as usize])
            .unwrap();
    }
    let p = dir.join(name);
    std::fs::write(&p, out).unwrap();
    p.to_string_lossy().into_owned()
}

async fn send_clipboard(d: &Dev, lifetime: Option<PasteLifetime>) -> PasteSummary {
    match d
        .call(Request::PasteSend {
            draft: PasteDraftView {
                content: PasteSendContent::FromClipboard,
                target: None,
                lifetime,
                secret: false,
                once: false,
                pinned: false,
                title: None,
                page_url: None,
                toast: false,
            },
        })
        .await
    {
        Reply::PasteSent(s) => s.paste,
        other => panic!("{other:?}"),
    }
}

/// Phase 2b additions: a manual "Send clipboard" follows clipboard sync's Secret rules 1–2 (the
/// vault's own copy, the password-manager hint); image previews are decoded by the daemon, a
/// Secret one only revealed (and with the touch for another connection); `PastesChanged` carries
/// the new `paste_seq`; typing a paste needs hotkey fill (none in tests).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_clipboard_rules_previews_and_events() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, keys, a, b) = two_devices(tmp.path()).await;
    let mut events = b.client.events();

    // A plain clipboard text: not Secret.
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic manual one",
            false,
            false,
        )
        .await;
    let p = send_clipboard(&a, None).await;
    assert_eq!(p.secret, Some(false));
    assert_eq!(p.source.as_deref(), Some("clipboard"));

    // Rule 2, the password-manager hint: Secret, and like the auto-Secret rule one-time with 10
    // minutes when no lifetime was chosen.
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic manual hinted",
            true,
            true,
        )
        .await;
    let p = send_clipboard(&a, None).await;
    assert_eq!(p.secret, Some(true));
    assert!(p.one_time);
    let left = p.expires_at.unwrap() - p.created_at.unwrap();
    assert!((500_000..=700_000).contains(&left), "{left}");
    // ... with a chosen lifetime: Secret, that lifetime, not one-time.
    let p = send_clipboard(&a, Some(PasteLifetime::OneHour)).await;
    assert_eq!(p.secret, Some(true));
    assert!(!p.one_time);
    let left = p.expires_at.unwrap() - p.created_at.unwrap();
    assert!((3_500_000..=3_700_000).contains(&left), "{left}");

    // Rule 1, the vault's own last copy (by fingerprint), even without the hint.
    let mine = b.send("synthetic copied value", |_| {}).await;
    wait(|| async { a.entry(&mine.id).await.is_some() }).await;
    a.call(Request::PasteCopy {
        paste_id: mine.id.clone(),
    })
    .await;
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic copied value",
            false,
            false,
        )
        .await;
    let p = send_clipboard(&a, None).await;
    assert_eq!(p.secret, Some(true), "the daemon's own copy is Secret");

    // `PastesChanged` reached B with the status's counter.
    let seq = loop {
        match tokio::time::timeout(Duration::from_secs(20), events.recv()).await {
            Ok(Ok(Event::PastesChanged { seq })) => break seq,
            Ok(Ok(_)) => continue,
            other => panic!("{other:?}"),
        }
    };
    let Reply::Status(st) = b.call(Request::Status).await else {
        panic!()
    };
    assert!(st.paste_seq.unwrap() >= seq);

    // Image previews: decoded by the daemon, scaled to fit 256 px.
    let img = a
        .call(Request::PasteSend {
            draft: PasteDraftView {
                content: PasteSendContent::File {
                    path: png_file(tmp.path(), "synthetic.png", 1024, 300),
                },
                target: None,
                lifetime: None,
                secret: false,
                once: false,
                pinned: false,
                title: None,
                page_url: None,
                toast: false,
            },
        })
        .await;
    let Reply::PasteSent(img) = img else { panic!() };
    wait(|| async { b.entry(&img.paste.id).await.is_some() }).await;
    let Reply::PastePreview {
        width,
        height,
        rgba,
        secret,
        ..
    } = b
        .call(Request::PastePreview {
            paste_id: img.paste.id.clone(),
            reveal: false,
        })
        .await
    else {
        panic!()
    };
    assert_eq!((width, height, secret), (256, 75, false));
    assert_eq!(rgba.len(), 256 * 75 * 4);
    // A text paste has no preview.
    assert_eq!(
        code(
            b.client
                .call(Request::PastePreview {
                    paste_id: mine.id.clone(),
                    reveal: false,
                })
                .await
        ),
        ErrorCode::BadRequest
    );

    // A Secret image: refused without reveal; revealed by the owner; another connection touches.
    let Reply::PasteSent(simg) = a
        .call(Request::PasteSend {
            draft: PasteDraftView {
                content: PasteSendContent::File {
                    path: png_file(tmp.path(), "secret.png", 16, 16),
                },
                target: None,
                lifetime: Some(PasteLifetime::OneHour),
                secret: true,
                once: false,
                pinned: false,
                title: None,
                page_url: None,
                toast: false,
            },
        })
        .await
    else {
        panic!()
    };
    wait(|| async { b.entry(&simg.paste.id).await.is_some() }).await;
    assert_eq!(
        code(
            b.client
                .call(Request::PastePreview {
                    paste_id: simg.paste.id.clone(),
                    reveal: false,
                })
                .await
        ),
        ErrorCode::BadRequest
    );
    assert!(matches!(
        b.call(Request::PastePreview {
            paste_id: simg.paste.id.clone(),
            reveal: true,
        })
        .await,
        Reply::PastePreview {
            width: 16,
            height: 16,
            secret: true,
            ..
        }
    ));
    let other = b.other().await;
    let touches = keys.approvals.load(std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        other
            .call(Request::PastePreview {
                paste_id: simg.paste.id.clone(),
                reveal: true,
            })
            .await,
        Ok(Reply::PastePreview { .. })
    ));
    assert_eq!(
        keys.approvals.load(std::sync::atomic::Ordering::SeqCst),
        touches + 1
    );

    // Typing a paste goes through hotkey fill, which this test daemon doesn't have.
    assert_eq!(
        code(
            b.client
                .call(Request::PasteType {
                    fill_id: 1,
                    paste_id: mine.id.clone(),
                })
                .await
        ),
        ErrorCode::Unsupported
    );

    a.stop().await;
    b.stop().await;
    server.stop().await;
}

/// Review M1: the paste settings file is anchored: an older copy written back (a replay) and an
/// edited one both read as the defaults, everything off, after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replayed_or_tampered_settings_read_as_off() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, keys, a, b) = two_devices(tmp.path()).await;
    b.stop().await;
    a.settings(PasteSettingsChange {
        clipboard_sync: Some(true),
        auto_copy: Some(true),
        ..Default::default()
    })
    .await;
    let file = a.paths.data_dir.join("paste-settings");
    let with_sync = std::fs::read(&file).unwrap();
    assert!(with_sync.starts_with(b"v2 "), "generation in the file");
    a.settings(PasteSettingsChange {
        clipboard_sync: Some(false),
        auto_copy: Some(false),
        ..Default::default()
    })
    .await;
    let current = std::fs::read(&file).unwrap();
    a.stop().await;

    let restart = |bytes: Vec<u8>| {
        let (dir, server, keys, file) = (tmp.path().join("a"), &server, keys.clone(), file.clone());
        async move {
            std::fs::write(&file, bytes).unwrap();
            let d = Dev::start(&dir, server, keys).await;
            d.call(Request::UnlockWithPassword {
                master_password: mp(),
            })
            .await;
            d.ready().await;
            let Reply::PasteSettings(v) = d.call(Request::GetPasteSettings).await else {
                panic!()
            };
            (d, v)
        }
    };
    // The older copy (sync on) written back: off.
    let (d, v) = restart(with_sync.clone()).await;
    assert!(
        !v.clipboard_sync && !v.auto_copy,
        "a replayed file reads as off"
    );
    assert!(!d.clip.watching());
    d.stop().await;
    // The current file with its body edited to "on": off.
    let edited = String::from_utf8(current.clone())
        .unwrap()
        .replace("\"clipboard_sync\":false", "\"clipboard_sync\":true");
    assert_ne!(edited.as_bytes(), current.as_slice());
    let (d, v) = restart(edited.into_bytes()).await;
    assert!(!v.clipboard_sync, "an edited file reads as off");
    d.stop().await;
    // The current file itself still reads (nothing on in it, but it verifies: a change sticks).
    let (d, _) = restart(current).await;
    d.settings(PasteSettingsChange {
        notifications: Some(true),
        ..Default::default()
    })
    .await;
    d.stop().await;
    let (d, v) = restart(std::fs::read(&file).unwrap()).await;
    assert!(v.notifications, "the current, anchored file is used");
    d.stop().await;
    server.stop().await;
}

/// Review M2: a copy whose write lands after a lock is cleared, even though its request was
/// cancelled by the lock. Review L1: a secret hint that appears between the read and the re-check
/// makes a manual send Secret; other types mean the clipboard changed. Review L6: saving a Secret
/// paste to the vault from another connection takes the touch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_during_a_copy_and_clipboard_rechecks() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, keys, a, b) = two_devices(tmp.path()).await;
    let p = a.send("synthetic slow copy", |_| {}).await;
    wait(|| async { b.entry(&p.id).await.is_some() }).await;
    b.clip
        .write_delay_ms
        .store(1500, std::sync::atomic::Ordering::SeqCst);
    let client = b.client.clone();
    let id = p.id.clone();
    let copy = tokio::spawn(async move { client.call(Request::PasteCopy { paste_id: id }).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    b.call(Request::Lock).await;
    assert!(
        copy.await.unwrap().is_err(),
        "the lock cancelled the request"
    );
    wait(|| async { *b.clip.clears.lock().unwrap() >= 1 }).await;
    assert!(
        b.clip.content.lock().unwrap().is_none(),
        "the late copy was cleared"
    );
    b.clip
        .write_delay_ms
        .store(0, std::sync::atomic::Ordering::SeqCst);

    // L1: the hint appears between the read and the re-check.
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic late hint",
            false,
            false,
        )
        .await;
    *a.clip.next_offer.lock().unwrap() = Some((vec!["text/plain;charset=utf-8".into()], true));
    let sent = send_clipboard(&a, Some(PasteLifetime::OneHour)).await;
    assert_eq!(sent.secret, Some(true));
    // Other types now: the clipboard changed under the read; nothing is sent.
    *a.clip.next_offer.lock().unwrap() = Some((vec!["image/png".into()], false));
    let r = a
        .client
        .call(Request::PasteSend {
            draft: PasteDraftView {
                content: PasteSendContent::FromClipboard,
                target: None,
                lifetime: None,
                secret: false,
                once: false,
                pinned: false,
                title: None,
                page_url: None,
                toast: false,
            },
        })
        .await;
    assert_eq!(code(r), ErrorCode::Conflict);

    // L6: Save to vault of a Secret paste from another connection: one touch.
    let s = a
        .send("synthetic secret note", |d| {
            d.secret = true;
            d.lifetime = Some(PasteLifetime::OneHour);
        })
        .await;
    let other = a.other().await;
    let touches = keys.approvals.load(std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        other
            .call(Request::PasteSaveToVault {
                paste_id: s.id.clone(),
                vault: None,
            })
            .await,
        Ok(Reply::ItemSaved { .. })
    ));
    assert_eq!(
        keys.approvals.load(std::sync::atomic::Ordering::SeqCst),
        touches + 1
    );
    // L8: resuming a running pause from another connection asks that connection for the master
    // password; pausing doesn't.
    let other = Arc::new(other);
    other
        .call(Request::PasteSyncPause { seconds: 600 })
        .await
        .unwrap();
    let mut ev = other.events();
    let answerer = other.clone();
    let asked = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            if let Event::Prompt(p) = e
                && matches!(p.kind, PromptKind::ConfirmMasterPassword { .. })
            {
                let _ = answerer
                    .call(Request::AnswerPrompt {
                        prompt_id: p.prompt_id,
                        answer: PromptAnswer::Secret(SecretField::from_str_copy(MP)),
                    })
                    .await;
                return true;
            }
        }
        false
    });
    other
        .call(Request::PasteSyncPause { seconds: 0 })
        .await
        .unwrap();
    assert!(asked.await.unwrap(), "the master password was asked for");

    a.stop().await;
    b.stop().await;
    server.stop().await;
}

async fn find(d: &Dev, text: &str) -> Option<PasteSummary> {
    d.list()
        .await
        .entries
        .into_iter()
        .find(|e| e.preview.as_deref() == Some(text))
}

async fn newest(d: &Dev) -> PasteSummary {
    let mut v = d.list().await.entries;
    v.sort_by_key(|e| std::cmp::Reverse(e.created_at));
    v.remove(0)
}

/// crypto §23.5 check 6: a server root below this device's HWM raises the alert, turns pastes off
/// and leaves the vault unlocked; the owner's reset recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paste_root_rollback_alerts_without_locking() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let a = Dev::start(&dir, &server, keys.clone()).await;
    signup(&a, &token).await;
    a.ready().await;
    let paths = a.paths.clone();
    a.stop().await;
    // This device saw a much newer root once (its HWM), the server holds epoch 1.
    let store = Store::new(paths.data_dir.clone(), paths.runtime_dir.clone());
    let mut st = store.load_device().unwrap().unwrap();
    assert_eq!(st.verifier.paste_root_epoch, Some(1));
    st.verifier.paste_root_epoch = Some(40);
    store.save_device(&st).unwrap();

    let a = Dev::start(&dir, &server, keys.clone()).await;
    let mut ev = a.client.events();
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    wait(|| async {
        matches!(a.call(Request::Status).await, Reply::Status(s) if s.paste_state == Some(PasteServiceState::RollbackDetected))
    })
    .await;
    let mut alerted = false;
    while let Ok(e) = ev.try_recv() {
        alerted |= matches!(e, Event::ForkSuspected | Event::RestorePending);
        assert!(!matches!(e, Event::Locked { .. }), "never a lock");
    }
    assert!(alerted, "the rollback alert");
    let Reply::Status(s) = a.call(Request::Status).await else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
    assert_eq!(
        code(
            a.client
                .call(Request::PasteSend {
                    draft: PasteDraftView {
                        content: PasteSendContent::Text(SecretField::from_str_copy("x")),
                        target: None,
                        lifetime: None,
                        secret: false,
                        once: false,
                        pinned: false,
                        title: None,
                        page_url: None,
                        toast: false,
                    },
                })
                .await
        ),
        ErrorCode::Unsupported
    );
    // The vault itself works.
    assert!(matches!(
        a.call(Request::ListVaults).await,
        Reply::Vaults(_)
    ));
    // The owner resets past the HWM.
    let Reply::Pastes(v) = a.call(Request::PasteReset).await else {
        panic!()
    };
    assert_eq!(v.state, PasteServiceState::Ready);
    let st = store.load_device().unwrap().unwrap();
    assert_eq!(st.verifier.paste_root_epoch, Some(41));
    a.stop().await;
    server.stop().await;
}

/// Where `d`'s paste-settings record sits: the ids of the vaults holding one, and the
/// generation the daemon reads (the highest across every Keyring vault, D73 §19.6).
async fn paste_records(d: &Dev) -> (Vec<pvault_core::encoding::VaultId>, Option<u64>) {
    let vault = d.daemon.vault().unwrap();
    let g = pvault_daemon::backend::paste_record_generation_for_tests(&vault)
        .await
        .unwrap()
        .unwrap();
    let c = vault.client().await;
    let me = hex::encode(&c.device_state().device_id.as_bytes()[..8]);
    let title = format!("pvault: paste settings, device {me} (kept by the daemon; don't edit)");
    let mut at = Vec::new();
    for v in c.vault_ids() {
        if c.overviews(&v)
            .unwrap()
            .iter()
            .any(|(_, o)| o.common.title == title && o.common.trashed_at.is_none())
        {
            at.push(v);
        }
    }
    (at, g)
}

/// D73 (orchestrator 2026-11-24): while the old "Keyring" vault is unclaimed, a device's
/// generation records go into that legacy vault, so its settings keep working before the claim.
/// After the desktop claims the vault, the other device's record left in it (now the desktop's own vault) still
/// counts: the daemon reads a device's highest record from every Keyring vault. Its next record goes
/// to its own new vault, and the highest generation wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_follow_the_keyring_vaults_across_the_claim() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _keys, a, b) = two_devices(tmp.path()).await;
    // Device A plays the desktop with its pre-D73 vault titled exactly "Keyring".
    let legacy = {
        let vault = a.daemon.vault().unwrap();
        let mut c = vault.client().await;
        let v = c.create_vault("Keyring").await.unwrap();
        vault.save(&c).unwrap();
        v
    };
    b.call(Request::Sync).await;

    // Before the claim: B's settings change is recorded in the legacy vault.
    let (_, before) = paste_records(&b).await;
    b.settings(PasteSettingsChange {
        notifications: Some(true),
        ..Default::default()
    })
    .await;
    let (at, g1) = paste_records(&b).await;
    assert_eq!(at, vec![legacy], "written into the unclaimed legacy vault");
    let g1 = g1.unwrap();
    assert!(before.is_none_or(|b| g1 > b));

    // A claims the legacy vault (core's claim, as the IPC `KeyringClaim` makes it; that request is
    // covered with the Secret Service in modules_e2e.rs). B's record stays and still counts.
    {
        let vault = a.daemon.vault().unwrap();
        let mut c = vault.client().await;
        c.claim_keyring_vault(legacy).await.unwrap();
        vault.save(&c).unwrap();
    }
    b.call(Request::Sync).await;
    let (at, g) = paste_records(&b).await;
    assert_eq!(
        at,
        vec![legacy],
        "the record sits in what is now the desktop's vault"
    );
    assert_eq!(g, Some(g1), "and is still found");
    // A rolled-back settings file (g1 - 1) would still be refused: the floor is g1.

    // B's next change goes into B's own new vault, one generation higher; the highest wins.
    b.settings(PasteSettingsChange {
        notifications: Some(false),
        ..Default::default()
    })
    .await;
    let (at, g2) = paste_records(&b).await;
    assert_eq!(
        at.len(),
        2,
        "the old record in A's vault plus one in B's own vault"
    );
    let own = {
        let vault = b.daemon.vault().unwrap();
        let c = vault.client().await;
        c.keyring_layout().unwrap().own.unwrap()
    };
    assert!(at.contains(&own) && at.contains(&legacy));
    assert_eq!(g2, Some(g1 + 1));

    a.stop().await;
    b.stop().await;
    server.stop().await;
}

/// Audit run 2, D105 (c): a connection that isn't the owner gets no vault match on `PasteSend`. Its
/// reply and the paste's flags are the same for a text that equals a vault password and one that
/// doesn't (before the fix the matching one came back `auto_secret`, Secret and one-time: a
/// password-equality oracle with no touch). The owner connection still gets auto-Secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit2_non_owner_send_gets_no_vault_match() {
    use pvault_native::ipc::{FieldDraft, ItemDraft, PasteSentView};
    let tmp = tempfile::tempdir().unwrap();
    let (server, _keys, a, b) = two_devices(tmp.path()).await;
    const PW: &str = "synthetic-pw-5fd1c2";
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let draft = ItemDraft {
        kind: "login".into(),
        title: "Mail".into(),
        fields: vec![FieldDraft {
            id: None,
            label: "Password".into(),
            kind: "password".into(),
            value: SecretField::from_str_copy(PW),
            keep: false,
        }],
        ..ItemDraft::default()
    };
    let Reply::ItemSaved { .. } = a
        .call(Request::CreateItem {
            vault: vaults[0].id.clone(),
            draft,
        })
        .await
    else {
        panic!()
    };
    let text_draft = |text: &str| PasteDraftView {
        content: PasteSendContent::Text(SecretField::from_str_copy(text)),
        target: None,
        lifetime: None,
        secret: false,
        once: false,
        pinned: false,
        title: None,
        page_url: None,
        toast: false,
    };
    let sent = |r: Reply| -> PasteSentView {
        match r {
            Reply::PasteSent(s) => s,
            other => panic!("{other:?}"),
        }
    };
    // What a caller can see of the outcome.
    let seen = |s: &PasteSentView| {
        (
            s.auto_secret,
            s.paste.secret,
            s.paste.one_time,
            // The lifetime, to the nearest minute (the auto-Secret rule shortens it to 10). Not
            // rounded down: the client sets the expiry before the server stamps the creation, so
            // the difference may be a few ms short of the full lifetime.
            s.paste
                .expires_at
                .zip(s.paste.created_at)
                .map(|(e, c)| (e.saturating_sub(c) + 30_000) / 60_000),
        )
    };
    let other = a.other().await;
    let hit = sent(
        other
            .call(Request::PasteSend {
                draft: text_draft(PW),
            })
            .await
            .unwrap(),
    );
    let miss = sent(
        other
            .call(Request::PasteSend {
                draft: text_draft("synthetic-pw-000000"),
            })
            .await
            .unwrap(),
    );
    assert_eq!(seen(&hit), seen(&miss), "no vault match for a non-owner");
    assert!(!hit.auto_secret);
    assert_eq!(hit.paste.secret, Some(false));
    assert!(!hit.paste.one_time);
    // The list shows the same.
    let e = a.entry(&hit.paste.id).await.unwrap();
    assert_eq!((e.secret, e.one_time), (Some(false), false));
    // A non-owner that says Secret itself gets Secret.
    let mut d = text_draft(PW);
    d.secret = true;
    let own = sent(other.call(Request::PasteSend { draft: d }).await.unwrap());
    assert!(!own.auto_secret);
    assert_eq!(own.paste.secret, Some(true));
    // Control: the owner connection's send of the same text is auto-Secret.
    let owner = sent(
        a.call(Request::PasteSend {
            draft: text_draft(PW),
        })
        .await,
    );
    assert!(owner.auto_secret);
    assert_eq!(owner.paste.secret, Some(true));
    drop(other);
    a.stop().await;
    b.stop().await;
    server.stop().await;
}

/// Audit run 2 review (D106, the siblings of D105 (c)): a connection that isn't trusted learns
/// nothing from the daemon's own-copy match or from clipboard sync's Secret marking. Its "Send
/// clipboard" isn't compared with the daemon's last copy, and this device's clipboard-sync pastes
/// aren't shown to it, in a list or by id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit2_untrusted_caller_sees_no_own_copy_or_sync_marking() {
    use pvault_native::ipc::{FieldDraft, ItemDraft};
    let tmp = tempfile::tempdir().unwrap();
    let (server, _keys, a, b) = two_devices(tmp.path()).await;
    let other = a.other().await;
    let clip_draft = || PasteDraftView {
        content: PasteSendContent::FromClipboard,
        target: None,
        lifetime: None,
        secret: false,
        once: false,
        pinned: false,
        title: None,
        page_url: None,
        toast: false,
    };
    let sent = |r: Reply| match r {
        Reply::PasteSent(s) => s.paste,
        other => panic!("{other:?}"),
    };
    let seen = |p: &PasteSummary| {
        (
            p.secret,
            p.one_time,
            p.expires_at
                .zip(p.created_at)
                .map(|(e, c)| (e.saturating_sub(c) + 30_000) / 60_000),
        )
    };

    // (i) "Send clipboard": the daemon's own last copy is on the clipboard.
    let mine = b.send("synthetic copied value", |_| {}).await;
    wait(|| async { a.entry(&mine.id).await.is_some() }).await;
    a.call(Request::PasteCopy {
        paste_id: mine.id.clone(),
    })
    .await;
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic copied value",
            false,
            false,
        )
        .await;
    let hit = sent(
        other
            .call(Request::PasteSend {
                draft: clip_draft(),
            })
            .await
            .unwrap(),
    );
    // Control: the owner connection's send of the same clipboard is Secret (rule 1).
    let owner = sent(
        a.call(Request::PasteSend {
            draft: clip_draft(),
        })
        .await,
    );
    assert_eq!(owner.secret, Some(true));
    a.clip
        .external(
            "text/plain;charset=utf-8",
            b"synthetic other value",
            false,
            false,
        )
        .await;
    let miss = sent(
        other
            .call(Request::PasteSend {
                draft: clip_draft(),
            })
            .await
            .unwrap(),
    );
    assert_eq!(seen(&hit), seen(&miss), "no own-copy match for a non-owner");
    assert_eq!((hit.secret, hit.one_time), (Some(false), false));

    // (ii) Clipboard sync: one copy that is in the vault, one that isn't.
    const PW: &str = "synthetic-pw-77c0a1";
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let Reply::ItemSaved { .. } = a
        .call(Request::CreateItem {
            vault: vaults[0].id.clone(),
            draft: ItemDraft {
                kind: "login".into(),
                title: "Mail".into(),
                fields: vec![FieldDraft {
                    id: None,
                    label: "Password".into(),
                    kind: "password".into(),
                    value: SecretField::from_str_copy(PW),
                    keep: false,
                }],
                ..ItemDraft::default()
            },
        })
        .await
    else {
        panic!()
    };
    sync_started(
        &a,
        a.settings(PasteSettingsChange {
            clipboard_sync: Some(true),
            ..Default::default()
        }),
    )
    .await;
    let synced = |text: &'static str| {
        let (a, b) = (&a, &b);
        async move {
            let before = b.list().await.entries.len();
            a.clip
                .external("text/plain;charset=utf-8", text.as_bytes(), false, false)
                .await;
            wait(|| async { b.list().await.entries.len() > before }).await;
            newest(b).await
        }
    };
    let matched = synced(PW).await;
    let plain = synced("synthetic clip, not in the vault").await;
    assert_eq!(
        matched.secret,
        Some(true),
        "the vault match marks it Secret"
    );
    assert_eq!(plain.secret, Some(false));
    assert_eq!(matched.source.as_deref(), Some("clipboard_sync"));
    // The owner connection sees both, with their marking.
    wait(|| async { a.entry(&plain.id).await.is_some() }).await;
    assert_eq!(a.entry(&matched.id).await.unwrap().secret, Some(true));
    assert_eq!(a.entry(&plain.id).await.unwrap().secret, Some(false));
    // The other connection sees neither, and can't ask for them by id.
    let Reply::Pastes(v) = other.call(Request::PasteList).await.unwrap() else {
        panic!()
    };
    assert!(
        v.entries
            .iter()
            .all(|e| e.source.as_deref() != Some("clipboard_sync")),
        "this device's clipboard-sync pastes aren't listed for a non-owner"
    );
    assert!(
        v.entries.iter().any(|e| e.id == hit.id),
        "its own sends are still listed"
    );
    for id in [&matched.id, &plain.id] {
        assert_eq!(
            code(
                other
                    .call(Request::PasteGet {
                        paste_id: id.clone(),
                        reveal: true,
                    })
                    .await
            ),
            ErrorCode::NotFound
        );
        assert_eq!(
            code(
                other
                    .call(Request::PasteCopy {
                        paste_id: id.clone(),
                    })
                    .await
            ),
            ErrorCode::NotFound
        );
    }
    // B (another device) is a recipient like before: a non-owner there sees A's synced pastes.
    let b_other = b.other().await;
    let Reply::Pastes(v) = b_other.call(Request::PasteList).await.unwrap() else {
        panic!()
    };
    assert!(v.entries.iter().any(|e| e.id == plain.id));
    drop(other);
    drop(b_other);
    a.stop().await;
    b.stop().await;
    server.stop().await;
}

/// Audit run 2 (D105 (b), paste.md §5.3 "Live", crypto §23.5 check 4): a server that withholds a
/// paste across the lock, or serves a deleted one again, and then nudges gets it **listed** on the
/// device, never notified and never auto-copied. The "malicious server" is the real one plus edits
/// of its own paste rows through a second handle; the nudge is the real server's, caused by an
/// untargeted one-time paste (which auto-copy never applies).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit2_withheld_or_replayed_paste_is_listed_not_applied() {
    const TEXT: &[u8] = b"synthetic sent while B was locked";
    let tmp = tempfile::tempdir().unwrap();
    let (server, _keys, a, b) = two_devices(tmp.path()).await;
    b.settings(PasteSettingsChange {
        notifications: Some(true),
        auto_copy: Some(true),
        ..Default::default()
    })
    .await;
    let db = pvault_server::db::Db::open(&tmp.path().join("server").join("pvault.db")).unwrap();
    let sql = |s: &'static str| db.blocking(|c| c.execute_batch(s).unwrap());
    let copies = |d: &Dev| d.writes().iter().filter(|w| w.as_slice() == TEXT).count();

    // 1: created while B is locked, withheld from B's first list, served after a nudge.
    b.call(Request::Lock).await;
    let p = a.send(std::str::from_utf8(TEXT).unwrap(), |_| {}).await;
    sql("CREATE TABLE audit_held AS SELECT * FROM pastes; DELETE FROM pastes;");
    // The sealed creation time must lie before this unlock by more than the rule's tolerance.
    tokio::time::sleep(Duration::from_millis(
        pvault_core::paste::LIVE_UNLOCK_TOLERANCE_MS + 1_500,
    ))
    .await;
    b.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    b.ready().await;
    assert!(
        b.entry(&p.id).await.is_none(),
        "withheld from the first list"
    );
    let n0 = b.notices().len();
    sql("INSERT INTO pastes SELECT * FROM audit_held; DROP TABLE audit_held;");
    let nudge = a.send("synthetic one-time nudge", |d| d.once = true).await;
    wait(|| async { b.entry(&p.id).await.is_some() && b.entry(&nudge.id).await.is_some() }).await;
    // The nudge's own paste is live: its notification marks the end of that list's handling.
    wait(|| async { b.notices().len() > n0 }).await;
    let new = b.notices()[n0..].to_vec();
    assert_eq!(new.len(), 1, "{new:?}");
    assert!(new[0].starts_with("One-time paste from"), "{new:?}");
    assert_eq!(copies(&b), 0, "the withheld paste is never auto-copied");

    // 2: B deletes it; after the next unlock the server serves the deleted row again.
    sql("CREATE TABLE audit_kept AS SELECT * FROM pastes;");
    b.call(Request::PasteDelete {
        paste_id: p.id.clone(),
    })
    .await;
    wait(|| async { a.entry(&p.id).await.is_none() }).await;
    b.call(Request::Lock).await;
    b.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    b.ready().await;
    assert!(b.entry(&p.id).await.is_none(), "deleted");
    let n1 = b.notices().len();
    sql("INSERT OR IGNORE INTO pastes SELECT * FROM audit_kept; DROP TABLE audit_kept;");
    let nudge = a
        .send("synthetic one-time nudge two", |d| d.once = true)
        .await;
    wait(|| async { b.entry(&p.id).await.is_some() && b.entry(&nudge.id).await.is_some() }).await;
    wait(|| async { b.notices().len() > n1 }).await;
    let new = b.notices()[n1..].to_vec();
    assert_eq!(new.len(), 1, "{new:?}");
    assert!(new[0].starts_with("One-time paste from"), "{new:?}");
    assert_eq!(copies(&b), 0, "the replayed paste is never auto-copied");

    a.stop().await;
    b.stop().await;
    server.stop().await;
}
