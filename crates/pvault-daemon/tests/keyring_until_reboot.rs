//! D63, "keyring stays unlocked until reboot", end to end: the real backend against an in-process
//! `pvault-server`, synthetic YubiKeys, the Secret Service on a private session bus, and simulated
//! reboots (a new daemon with a new `boot_id` over the same data directory).
//!
//! Covered: turning the switch on needs the master password; a touch-approved app is remembered
//! and keeps reading through screen-lock / suspend / idle locks with no prompt while the vault's
//! own IPC is locked; a remembered app asking for a new item gets a prompt; an interpreter is
//! never remembered; an explicit Lock closes the Keyring; after a reboot nothing is open until the
//! unlock, then remembered apps read with no touch; a desktop sign-out closes it; forgetting an app
//! makes it ask again and drops its live connections' grants; a tampered or rolled-back file fails
//! closed. (Switch off = the behaviour of every other Secret Service test.)
//!
//! Skipped (with a note) when `dbus-daemon` is missing. All data is synthetic.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod ss_common;
mod support;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dev_server::{DEV_PEER, DevServer};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::backend::{BackendParts, DaemonBackend, KEYRING_INDEX, Store};
use pvault_daemon::bridge::{self, LockWatch};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::keyring_keep::KEYRING_APPS_FILE;
use pvault_daemon::secret_service::client::{self as ss_client, PromptOutcome, SecretServiceProxy};
use pvault_daemon::secret_service::wire::{BUS_NAME, DEFAULT_ALIAS_PATH, Secret};
use pvault_daemon::secret_service::{CallerInfo, SecretService};
use pvault_native::config::LockPolicy;
use pvault_native::ipc::server::{Handler, PeerInfo};
use pvault_native::ipc::{
    ClientKind, ErrorCode, Event, IpcError, ItemFilter, LockReason, PromptAnswer, PromptKind,
    Reply, Request, SecretField, SessionState, Settings,
};
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use zbus::{Connection, OwnedObjectPath, Variant};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const LONG: Duration = Duration::from_secs(30);
const TOOL: &str = "/usr/bin/synthetic-tool";
const OTHER: &str = "/usr/bin/synthetic-other";
const PYTHON: &str = "/usr/bin/python3";

type D = Daemon<DaemonBackend<UnixTransport>>;

fn owner() -> PeerInfo {
    PeerInfo {
        uid: rustix::process::getuid().as_raw(),
        pid: None,
        client: ClientKind::Desktop,
        conn_id: 1,
    }
}

// Boxed: the daemon's request future is large, and the test body awaits many of them.
async fn call(d: &D, r: Request) -> Reply {
    Box::pin(d.handle(&owner(), r)).await.unwrap()
}

async fn call_err(d: &D, r: Request) -> IpcError {
    Box::pin(d.handle(&owner(), r)).await.unwrap_err()
}

/// One daemon "boot": the backend over `data`, the Secret Service on the bus, a UI answering the
/// owner's prompts.
struct Boot {
    daemon: Arc<D>,
    ss: SecretService,
    ui: tokio::task::JoinHandle<()>,
}

struct Rig {
    bus: ss_common::PrivateBus,
    server_socket: PathBuf,
    keys: Arc<SyntheticKeys>,
    data: PathBuf,
    runtime: PathBuf,
    /// The UI types the right master password when asked again (else it cancels).
    mp_ok: Arc<AtomicBool>,
}

impl Rig {
    async fn boot(&self) -> Boot {
        let backend = DaemonBackend::new(
            UnixTransport::new(&self.server_socket, DEV_PEER, TransportOptions::default()),
            Store::new(self.data.clone(), self.runtime.clone()),
            BackendParts {
                keys: self.keys.clone(),
                ..BackendParts::default()
            },
            // A new boot_id: a reboot.
            OsRng.array::<16>().unwrap(),
        )
        .unwrap();
        let daemon = Arc::new(Daemon::new(
            backend,
            LockPolicy::default(),
            Arc::new(BootClock),
        ));
        let lw = LockWatch::start(&daemon);
        let ss = bridge::start_secret_service(
            &daemon,
            &lw,
            self.bus.connect().await,
            Some(self.data.join(KEYRING_INDEX)),
        )
        .await
        .expect("secret service starts");
        let mut ev = daemon.subscribe();
        let d = daemon.clone();
        let mp_ok = self.mp_ok.clone();
        let ui = tokio::spawn(async move {
            while let Ok(e) = ev.recv().await {
                let Event::Prompt(p) = e else { continue };
                let answer = match p.kind {
                    PromptKind::SecurityKeyPin { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                    }
                    PromptKind::ConfirmFingerprint { .. }
                    | PromptKind::ApproveSecretAccess { .. } => PromptAnswer::Approve,
                    PromptKind::ConfirmMasterPassword { .. } if mp_ok.load(Ordering::SeqCst) => {
                        PromptAnswer::Secret(SecretField::from_str_copy(MP))
                    }
                    PromptKind::ConfirmMasterPassword { .. } => PromptAnswer::Cancel,
                    _ => continue,
                };
                let d = d.clone();
                tokio::spawn(async move {
                    let _ = Box::pin(d.handle(
                        &owner(),
                        Request::AnswerPrompt {
                            prompt_id: p.prompt_id,
                            answer,
                        },
                    ))
                    .await;
                });
            }
        });
        Boot { daemon, ss, ui }
    }

    fn touches(&self) -> usize {
        self.keys.approvals.load(Ordering::SeqCst)
    }
}

impl Boot {
    async fn shut_down(self) {
        self.daemon.lock(LockReason::Shutdown);
        self.ui.abort();
        self.ss.stop().await;
    }
}

/// A Secret Service client that the service identifies as `exe` (a hint; DC-19).
struct App {
    conn: Connection,
    session: OwnedObjectPath,
}

impl App {
    async fn new(rig: &Rig, boot: &Boot, exe: &str) -> Self {
        let conn = rig.bus.connect().await;
        let mut info = CallerInfo::unknown(
            conn.unique_name().unwrap().as_str(),
            Some(rustix::process::getuid().as_raw()),
            Some(std::process::id()),
        );
        info.exe = Some(exe.into());
        info.exe_sha256 = Some([0x5a; 32]);
        info.pidfd_checked = true;
        info.weak_because = None;
        if exe == PYTHON {
            info.script = Some("/usr/lib/synthetic/tool.py".into());
            info.weak_because = Some("an interpreter runs whatever script it is given");
        }
        boot.ss.pretend_caller(info);
        let session = ss_client::open_plain_session(&self_svc(&conn).await)
            .await
            .unwrap();
        Self { conn, session }
    }

    async fn svc(&self) -> SecretServiceProxy<'static> {
        self_svc(&self.conn).await
    }

    /// (unlocked, locked) for `service=<service>`.
    async fn search(&self, service: &str) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        self.svc()
            .await
            .search_items(HashMap::from([("service", service)]))
            .await
            .unwrap()
    }

    async fn secret(&self, item: &OwnedObjectPath) -> Vec<u8> {
        let ip = ss_client::item(&self.conn, BUS_NAME, item.clone())
            .await
            .unwrap();
        ip.get_secret(&self.session.as_ref())
            .await
            .unwrap()
            .value
            .clone()
    }

    async fn create(&self, label: &str, service: &str, value: &[u8]) -> OwnedObjectPath {
        let col = ss_client::collection(
            &self.conn,
            BUS_NAME,
            OwnedObjectPath::try_from(DEFAULT_ALIAS_PATH).unwrap(),
        )
        .await
        .unwrap();
        let props = HashMap::from([
            ("org.freedesktop.Secret.Item.Label", Variant::from(label)),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Variant::from(HashMap::from([("service", service)])),
            ),
        ]);
        let secret = Secret {
            session: self.session.clone(),
            parameters: Vec::new(),
            value: value.to_vec(),
            content_type: "text/plain".into(),
        };
        let (item, prompt) = col.create_item(props, &secret, true).await.unwrap();
        if item.as_str() != "/" {
            return item;
        }
        match ss_client::run_prompt(&self.conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap()
        {
            PromptOutcome::Completed(v) => OwnedObjectPath::try_from(v).unwrap(),
            other => panic!("create not approved: {other:?}"),
        }
    }

    /// `Unlock` of `item`: `None` = open at once, `Some(prompt)` = it asks.
    async fn unlock(&self, item: &OwnedObjectPath) -> Option<OwnedObjectPath> {
        let (open, prompt) = self.svc().await.unlock(&[item.as_ref()]).await.unwrap();
        if prompt.as_str() == "/" {
            assert_eq!(open, vec![item.clone()]);
            None
        } else {
            Some(prompt)
        }
    }

    async fn dismiss(&self, prompt: OwnedObjectPath) {
        let p = ss_client::SecretPromptProxy::builder(&self.conn)
            .destination(BUS_NAME)
            .path(prompt)
            .build()
            .await
            .unwrap();
        p.dismiss().await.unwrap();
    }
}

async fn self_svc(conn: &Connection) -> SecretServiceProxy<'static> {
    ss_client::service(conn, BUS_NAME).await.unwrap()
}

async fn status(d: &D) -> pvault_native::ipc::SessionStatus {
    d.status()
}

async fn settings(d: &D) -> Settings {
    match call(d, Request::GetSettings).await {
        Reply::Settings(s) => s,
        other => panic!("{other:?}"),
    }
}

async fn unlock_mp(d: &D) {
    call(
        d,
        Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        },
    )
    .await;
}

/// Waits until the snapshot holds `n` items with their secrets (it is rebuilt in the background).
async fn snapshot_has(d: &D, n: usize) {
    for _ in 0..200 {
        if d.keyring_keep()
            .snapshot()
            .is_some_and(|s| s.items.len() == n && s.items.iter().all(|i| i.secret.is_some()))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the keyring snapshot never held {n} items");
}

/// Waits until `app` sees `service`'s items as (unlocked, locked) = `want`.
async fn search_until(app: &App, service: &str, want: (usize, usize)) {
    for _ in 0..200 {
        let (u, l) = app.search(service).await;
        if (u.len(), l.len()) == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("search for {service} never became {want:?}");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keyring_until_reboot_with_remembered_apps() {
    Box::pin(scenario()).await;
}

async fn scenario() {
    let Some(bus) = ss_common::PrivateBus::start() else {
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let data = tmp.path().join("data");
    let runtime = tmp.path().join("run");
    for d in [&data, &runtime] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let rig = Rig {
        bus,
        server_socket: server.socket.clone(),
        keys: Arc::new(SyntheticKeys::default()),
        data: data.clone(),
        runtime,
        mp_ok: Arc::new(AtomicBool::new(false)),
    };

    // --- boot 1: sign-up ------------------------------------------------------------------------
    let boot = rig.boot().await;
    let d = boot.daemon.clone();
    call(
        &d,
        Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(&token),
            username: "owner".into(),
            master_password: SecretField::from_str_copy(MP),
            device_name: String::new(),
        },
    )
    .await;
    for label in ["Keychain", "Safe"] {
        call(
            &d,
            Request::SignupAddSecurityKey {
                label: label.into(),
            },
        )
        .await;
    }
    let Reply::RecoveryKit { kit, .. } = call(&d, Request::SignupRecoveryKit).await else {
        panic!()
    };
    call(&d, Request::SignupConfirmRecoveryKit { check: kit }).await;
    call(&d, Request::SignupFinish).await;
    assert_eq!(status(&d).await.state, SessionState::Unlocked);
    assert_eq!(
        settings(&d).await.keyring_until_reboot,
        Some(false),
        "off by default"
    );

    // --- the switch: on needs the master password again ----------------------------------------
    let on = || Request::SetSettings {
        quick_unlock_pin: None,
        settings: Settings {
            keyring_until_reboot: Some(true),
            ..Settings::default()
        },
    };
    let e = call_err(&d, on()).await;
    assert_eq!(e.code, ErrorCode::Cancelled, "{e:?}");
    assert_eq!(settings(&d).await.keyring_until_reboot, Some(false));
    rig.mp_ok.store(true, Ordering::SeqCst);
    let Reply::Settings(s) = call(&d, on()).await else {
        panic!()
    };
    assert_eq!(s.keyring_until_reboot, Some(true));
    rig.mp_ok.store(false, Ordering::SeqCst);

    // --- approvals: two apps create, an interpreter reads -------------------------------------------
    let tool = App::new(&rig, &boot, TOOL).await;
    let item = tool
        .create("Synthetic tool token", "tool", b"tool-secret")
        .await;
    assert_eq!(rig.touches(), 1);
    // Its own item: readable with no further touch (remembered as its owner).
    assert_eq!(tool.search("tool").await.0, vec![item.clone()]);
    assert_eq!(tool.secret(&item).await, b"tool-secret");
    let other = App::new(&rig, &boot, OTHER).await;
    let other_item = other
        .create("Synthetic other token", "other", b"other-secret")
        .await;
    assert_eq!(rig.touches(), 2);
    // A remembered app asking for an item it was never approved for: a prompt and a touch.
    let prompt = tool.unlock(&other_item).await.expect("a new item asks");
    assert!(matches!(
        ss_client::run_prompt(&tool.conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    assert_eq!(rig.touches(), 3);
    let py = App::new(&rig, &boot, PYTHON).await;
    let prompt = py.unlock(&item).await.expect("the interpreter asks");
    assert!(matches!(
        ss_client::run_prompt(&py.conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    assert_eq!(rig.touches(), 4);
    let Reply::RememberedApps(apps) = call(&d, Request::ListRememberedApps).await else {
        panic!()
    };
    let programs: Vec<&str> = apps.iter().map(|a| a.program.as_str()).collect();
    assert_eq!(programs.len(), 2, "{programs:?}");
    assert!(programs.contains(&TOOL) && programs.contains(&OTHER));
    let tool_view = apps.iter().find(|a| a.program == TOOL).unwrap();
    assert_eq!(tool_view.item_count, 2);
    assert_eq!(tool_view.name, "synthetic-tool");
    snapshot_has(&d, 2).await;

    // --- screen lock, suspend, idle: the keyring stays readable, the vault IPC is locked --------
    for reason in [
        LockReason::ScreenLocked,
        LockReason::Suspend,
        LockReason::Idle,
    ] {
        if d.vault().is_none() {
            unlock_mp(&d).await;
            snapshot_has(&d, 2).await;
        }
        d.lock(reason);
        let st = status(&d).await;
        assert_ne!(st.state, SessionState::Unlocked);
        assert!(st.keyring_open, "{reason:?}");
        let e = call_err(
            &d,
            Request::ListItems {
                filter: ItemFilter::default(),
            },
        )
        .await;
        assert_eq!(e.code, ErrorCode::Locked);
        // A new connection of the remembered app: its items, no prompt, no touch.
        let t = App::new(&rig, &boot, TOOL).await;
        search_until(&t, "tool", (1, 0)).await;
        assert_eq!(t.secret(&item).await, b"tool-secret");
        assert_eq!(
            t.unlock(&other_item).await,
            None,
            "approved earlier: remembered"
        );
        assert_eq!(rig.touches(), 4, "{reason:?}: no touch");
        // The other app is remembered for its own item only: the tool's item asks (and waits for
        // the vault, which a touch needs).
        let o = App::new(&rig, &boot, OTHER).await;
        let prompt = o.unlock(&item).await.expect("not remembered for that item");
        o.dismiss(prompt).await;
        // An interpreter on a new connection is not remembered.
        let p = App::new(&rig, &boot, PYTHON).await;
        search_until(&p, "tool", (0, 1)).await;
        // The connection approved in this boot keeps its approval while the keyring is open.
        assert_eq!(py.secret(&item).await, b"tool-secret");
        // Writes wait for the vault.
        let col = ss_client::collection(
            &t.conn,
            BUS_NAME,
            OwnedObjectPath::try_from(DEFAULT_ALIAS_PATH).unwrap(),
        )
        .await
        .unwrap();
        let (created, prompt) = col
            .create_item(
                HashMap::from([(
                    "org.freedesktop.Secret.Item.Label",
                    Variant::from("Synthetic later"),
                )]),
                &Secret {
                    session: t.session.clone(),
                    parameters: Vec::new(),
                    value: b"later".to_vec(),
                    content_type: "text/plain".into(),
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(created.as_str(), "/");
        t.dismiss(prompt).await;
    }

    // --- an explicit Lock closes the keyring ------------------------------------------------------
    call(&d, Request::Lock).await;
    assert!(!status(&d).await.keyring_open);
    assert!(d.keyring_keep().snapshot().is_none());
    let t = App::new(&rig, &boot, TOOL).await;
    search_until(&t, "tool", (0, 1)).await;

    // --- reboot: closed until the unlock, then remembered apps read with no touch ----------------
    boot.shut_down().await;
    let boot = rig.boot().await;
    let d = boot.daemon.clone();
    assert!(!status(&d).await.keyring_open);
    assert_eq!(
        settings(&d).await.keyring_until_reboot,
        None,
        "unknown before the unlock"
    );
    let t = App::new(&rig, &boot, TOOL).await;
    search_until(&t, "tool", (0, 1)).await;
    unlock_mp(&d).await;
    assert_eq!(settings(&d).await.keyring_until_reboot, Some(true));
    search_until(&t, "tool", (1, 0)).await;
    assert_eq!(t.secret(&item).await, b"tool-secret");
    assert_eq!(rig.touches(), 4, "remembered across the reboot");
    // The interpreter isn't.
    let p = App::new(&rig, &boot, PYTHON).await;
    search_until(&p, "tool", (0, 1)).await;
    // And the keyring stays open through a screen lock in this boot too.
    snapshot_has(&d, 2).await;
    d.lock(LockReason::ScreenLocked);
    assert!(status(&d).await.keyring_open);
    assert_eq!(
        App::new(&rig, &boot, OTHER).await.secret(&other_item).await,
        b"other-secret"
    );
    // A desktop sign-out (logind: the last graphical session ended) closes it, as a Lock does:
    // with linger on, the daemon outlives the desktop.
    d.lock(LockReason::LoggedOut);
    assert!(!status(&d).await.keyring_open);
    assert!(d.keyring_keep().snapshot().is_none());
    unlock_mp(&d).await;

    // --- forgetting an app makes it ask again ------------------------------------------------------
    let Reply::RememberedApps(apps) = call(&d, Request::ListRememberedApps).await else {
        panic!()
    };
    let id = apps.iter().find(|a| a.program == TOOL).unwrap().id.clone();
    // Not from another connection.
    let rogue = PeerInfo {
        conn_id: 99,
        client: ClientKind::Cli,
        ..owner()
    };
    let e = Box::pin(d.handle(&rogue, Request::ForgetRememberedApp { id: id.clone() }))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unauthorized);
    assert_eq!(
        Box::pin(d.handle(&rogue, Request::ListRememberedApps))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    call(&d, Request::ForgetRememberedApp { id: id.clone() }).await;
    assert_eq!(
        call_err(&d, Request::ForgetRememberedApp { id }).await.code,
        ErrorCode::NotFound
    );
    let t = App::new(&rig, &boot, TOOL).await;
    let prompt = t.unlock(&item).await.expect("forgotten: it asks again");
    assert!(matches!(
        ss_client::run_prompt(&t.conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    assert_eq!(rig.touches(), 5);

    // --- a tampered file fails closed ------------------------------------------------------------
    boot.shut_down().await;
    let file = data.join(KEYRING_APPS_FILE);
    let mut bytes = std::fs::read(&file).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    let boot = rig.boot().await;
    let d = boot.daemon.clone();
    unlock_mp(&d).await;
    assert_eq!(settings(&d).await.keyring_until_reboot, Some(false));
    let Reply::RememberedApps(apps) = call(&d, Request::ListRememberedApps).await else {
        panic!()
    };
    assert!(apps.is_empty());
    let o = App::new(&rig, &boot, OTHER).await;
    search_until(&o, "other", (0, 1)).await;
    // With the switch off, a lock closes the keyring as before.
    snapshot_has_labels_only(&d).await;
    d.lock(LockReason::ScreenLocked);
    assert!(!status(&d).await.keyring_open);

    boot.shut_down().await;
    server.stop().await;
}

/// With the switch off the snapshot never holds secrets.
async fn snapshot_has_labels_only(d: &D) {
    for _ in 0..200 {
        if let Some(s) = d.keyring_keep().snapshot() {
            assert!(s.items.iter().all(|i| i.secret.is_none()));
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// Review R2: ForgetRememberedApp takes back what a live connection of that app already got through
// the remembered shortcut (with the switch on, the epoch doesn't move on a screen lock, so it would
// keep reading until an explicit Lock or reboot). Review R1, end to end: the generation is recorded
// in the vault, and restoring an older keyring-apps file before a reboot fails closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forget_revokes_live_connections_and_rollback_fails_closed() {
    Box::pin(forget_and_rollback()).await;
}

async fn forget_and_rollback() {
    let Some(bus) = ss_common::PrivateBus::start() else {
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let data = tmp.path().join("data");
    let runtime = tmp.path().join("run");
    for d in [&data, &runtime] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let rig = Rig {
        bus,
        server_socket: server.socket.clone(),
        keys: Arc::new(SyntheticKeys::default()),
        data: data.clone(),
        runtime,
        mp_ok: Arc::new(AtomicBool::new(true)),
    };
    let boot = rig.boot().await;
    let d = boot.daemon.clone();
    call(
        &d,
        Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(&token),
            username: "owner".into(),
            master_password: SecretField::from_str_copy(MP),
            device_name: String::new(),
        },
    )
    .await;
    for label in ["Keychain", "Safe"] {
        call(
            &d,
            Request::SignupAddSecurityKey {
                label: label.into(),
            },
        )
        .await;
    }
    let Reply::RecoveryKit { kit, .. } = call(&d, Request::SignupRecoveryKit).await else {
        panic!()
    };
    call(&d, Request::SignupConfirmRecoveryKit { check: kit }).await;
    call(&d, Request::SignupFinish).await;
    call(
        &d,
        Request::SetSettings {
            quick_unlock_pin: None,
            settings: Settings {
                keyring_until_reboot: Some(true),
                ..Settings::default()
            },
        },
    )
    .await;
    let tool = App::new(&rig, &boot, TOOL).await;
    let item = tool
        .create("Synthetic tool token", "tool", b"tool-secret")
        .await;
    assert_eq!(rig.touches(), 1);
    // A long-lived connection of the remembered app (a browser) opens the item with no touch.
    let t = App::new(&rig, &boot, TOOL).await;
    // Whole-collection Unlock: goes through remembered_shortcut, which records per-connection grants.
    let coll = OwnedObjectPath::try_from(DEFAULT_ALIAS_PATH).unwrap();
    let (_open, prompt) = t.svc().await.unlock(&[coll.as_ref()]).await.unwrap();
    assert!(matches!(
        ss_client::run_prompt(&t.conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    assert_eq!(rig.touches(), 1);
    // A copy of the file as it is now (switch on, the tool remembered), for the rollback below.
    record_caught_up(&d).await;
    let old_file = std::fs::read(data.join(KEYRING_APPS_FILE)).unwrap();
    // The owner removes the app.
    let Reply::RememberedApps(apps) = call(&d, Request::ListRememberedApps).await else {
        panic!()
    };
    let id = apps.iter().find(|a| a.program == TOOL).unwrap().id.clone();
    call(&d, Request::ForgetRememberedApp { id }).await;
    snapshot_has(&d, 1).await;
    d.lock(LockReason::ScreenLocked);
    assert!(status(&d).await.keyring_open);
    // Expected after Forget: the app asks again. Actual: the open connection still reads.
    let ip = ss_client::item(&t.conn, BUS_NAME, item.clone())
        .await
        .unwrap();
    let r = ip.get_secret(&t.session.as_ref()).await;
    assert!(
        r.is_err(),
        "forgotten app's live connection still reads the secret after Forget + screen lock"
    );
    // The switch goes off too; the vault's record follows (written while unlocked).
    unlock_mp(&d).await;
    call(
        &d,
        Request::SetSettings {
            quick_unlock_pin: None,
            settings: Settings {
                keyring_until_reboot: Some(false),
                ..Settings::default()
            },
        },
    )
    .await;
    record_caught_up(&d).await;

    // --- a same-uid process restores the older file; reboot --------------------------------------
    boot.shut_down().await;
    std::fs::write(data.join(KEYRING_APPS_FILE), &old_file).unwrap();
    let boot = rig.boot().await;
    let d = boot.daemon.clone();
    let t = App::new(&rig, &boot, TOOL).await;
    unlock_mp(&d).await;
    // The vault's record is newer than the file: switch off, nothing remembered, a new file.
    for _ in 0..200 {
        if settings(&d).await.keyring_until_reboot == Some(false) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(settings(&d).await.keyring_until_reboot, Some(false));
    let Reply::RememberedApps(apps) = call(&d, Request::ListRememberedApps).await else {
        panic!()
    };
    assert!(apps.is_empty(), "a rolled-back file brought an app back");
    // The new file is saved right after the check (in the background too).
    for _ in 0..200 {
        if std::fs::read(data.join(KEYRING_APPS_FILE)).unwrap() != old_file {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_ne!(
        std::fs::read(data.join(KEYRING_APPS_FILE)).unwrap(),
        old_file
    );
    let prompt = t.unlock(&item).await.expect("not remembered: it asks");
    t.dismiss(prompt).await;
    d.lock(LockReason::ScreenLocked);
    assert!(!status(&d).await.keyring_open, "the switch is off");
    boot.shut_down().await;
    server.stop().await;
}

/// Waits until the vault records the keyring-apps file's generation (written in the background).
async fn record_caught_up(d: &D) {
    for _ in 0..400 {
        if d.keyring_keep().anchor_due().is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the vault never recorded the keyring-apps generation");
}
