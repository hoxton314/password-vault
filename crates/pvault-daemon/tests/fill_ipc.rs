//! Hotkey fill (docs/linux-fill.md) end to end over the daemon's IPC socket, against a real
//! in-process `pvault-server`, with a fake compositor and a fake virtual keyboard behind the
//! daemon's [`FillService`]:
//!
//! - `FillBegin` → `FillCommit` with the D46 touch → the keys typed are username, Tab, password;
//!   a fill id works once.
//! - The target changing before the commit or in the middle of typing aborts with
//!   `FillTargetChanged`; typing stops at once.
//! - A lock aborts: between begin and commit (the target is forgotten), while the approval waits
//!   for the PIN, and in the middle of typing (TM-R19).
//!
//! Synthetic data only.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dev_server::{DEV_PEER, DevServer};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::backend::{BackendParts, DaemonBackend, NoQuickUnlock, SoftwareSigners, Store};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::fill::keymap::Chunk;
use pvault_daemon::fill::{
    Compositor, FillError, FillPolicy, FillService, KeyboardFactory, Step, VirtualKeyboard,
    WindowInfo,
};
use pvault_daemon::listen;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, FieldDraft, FillWhat, IpcClient, ItemDraft,
    LockReason, PromptAnswer, PromptKind, Reply, Request, SecretField,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const USER: &str = "synthetic-user";
const PASSWORD: &str = "synthetic-Pw-1";

type D = Daemon<DaemonBackend<UnixTransport>>;

// --- fake compositor and keyboard -----------------------------------------------------------------

fn window(addr: &str) -> WindowInfo {
    WindowInfo {
        address: addr.into(),
        pid: Some(4242),
        class: "kitty".into(),
        title: "login form".into(),
        exe: None,
    }
}

/// The active window is whatever the test sets.
#[derive(Clone)]
struct FakeCompositor {
    active: Arc<Mutex<Option<WindowInfo>>>,
}

impl FakeCompositor {
    fn focus(&self, addr: &str) {
        *self.active.lock().unwrap() = Some(window(addr));
    }
}

impl Compositor for FakeCompositor {
    fn active_window(&self) -> Result<Option<WindowInfo>, FillError> {
        Ok(self.active.lock().unwrap().clone())
    }
}

type Hook = Arc<Mutex<Option<Box<dyn Fn(usize) + Send>>>>;

/// Records the characters typed (decoded from each chunk's keymap); runs `hook(n)` after the
/// n-th key.
#[derive(Clone, Default)]
struct FakeKeyboards {
    typed: Arc<Mutex<String>>,
    hook: Hook,
}

impl FakeKeyboards {
    fn typed(&self) -> String {
        self.typed.lock().unwrap().clone()
    }
    fn reset(&self) {
        self.typed.lock().unwrap().clear();
        *self.hook.lock().unwrap() = None;
    }
    fn after_key(&self, f: impl Fn(usize) + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(f));
    }
}

/// The keymap's `key <Kn> {[ Uxxxx ]}` lines in order: key code n → the char.
fn decode(chunk: &Chunk) -> String {
    let mut table = Vec::new();
    for line in chunk.keymap.lines() {
        if let Some(rest) = line.trim().strip_prefix("key <K") {
            let name = rest
                .split("{[ ")
                .nth(1)
                .unwrap()
                .split(" ]")
                .next()
                .unwrap();
            table.push(if name == "Tab" {
                '\t'
            } else {
                char::from_u32(u32::from_str_radix(&name[1..], 16).unwrap()).unwrap()
            });
        }
    }
    chunk.keys.iter().map(|&k| table[k as usize - 1]).collect()
}

impl KeyboardFactory for FakeKeyboards {
    type Keyboard = FakeKeyboards;
    fn open(&self) -> Result<FakeKeyboards, FillError> {
        Ok(self.clone())
    }
}

impl VirtualKeyboard for FakeKeyboards {
    fn type_chunks(
        &mut self,
        chunks: &[Chunk],
        check: &mut dyn FnMut(Step) -> Result<(), FillError>,
    ) -> Result<(), FillError> {
        for c in chunks {
            check(Step::Chunk)?;
            for ch in decode(c).chars() {
                check(Step::Key)?;
                let n = {
                    let mut t = self.typed.lock().unwrap();
                    t.push(ch);
                    t.chars().count()
                };
                if let Some(h) = self.hook.lock().unwrap().as_ref() {
                    h(n);
                }
            }
        }
        Ok(())
    }
}

// --- the daemon -------------------------------------------------------------------------------

struct Rig {
    paths: Paths,
    daemon: Arc<D>,
    comp: FakeCompositor,
    kb: FakeKeyboards,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn start(dir: &Path, server: &DevServer, keys: Arc<SyntheticKeys>) -> Rig {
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
        transport,
        store,
        BackendParts {
            signers: Arc::new(SoftwareSigners),
            quick: Arc::new(NoQuickUnlock),
            keys,
        },
        OsRng.array::<16>().unwrap(),
    )
    .unwrap();
    let comp = FakeCompositor {
        active: Arc::new(Mutex::new(Some(window("0xa")))),
    };
    let kb = FakeKeyboards::default();
    backend.set_fill(Arc::new(FillService::new(
        comp.clone(),
        kb.clone(),
        FillPolicy {
            settle: Duration::ZERO,
            focus_wait: Duration::from_millis(200),
            ..FillPolicy::default()
        },
    )));
    let daemon = Arc::new(Daemon::new(
        backend,
        LockPolicy::default(),
        Arc::new(BootClock),
    ));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let d = daemon.clone();
    let events = daemon.events_sender();
    tokio::spawn(async move {
        let _ = listen::serve(&mut instance, d, events, async move {
            let _ = rx.await;
        })
        .await;
    });
    Rig {
        paths,
        daemon,
        comp,
        kb,
        _stop: tx,
    }
}

/// What the owner's window does with prompts: types the key PIN unless `hold`; counts them.
#[derive(Default)]
struct Owner {
    hold: AtomicBool,
    pins: AtomicUsize,
}

async fn owner_connection(paths: &Paths) -> (Arc<IpcClient>, Arc<Owner>) {
    let c = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Desktop)
            .await
            .unwrap(),
    );
    let st = Arc::new(Owner::default());
    let (me, st2) = (Arc::downgrade(&c), st.clone());
    let mut ev = c.events();
    tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            let answer = match p.kind {
                PromptKind::SecurityKeyPin { .. } => {
                    st2.pins.fetch_add(1, Ordering::SeqCst);
                    if st2.hold.load(Ordering::SeqCst) {
                        continue;
                    }
                    PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                }
                PromptKind::ConfirmFingerprint { .. } => PromptAnswer::Approve,
                _ => continue,
            };
            let Some(me) = me.upgrade() else { return };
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
    (c, st)
}

/// The picker: never answers prompts (it can only show a touch prompt); counts touch prompts.
async fn picker(paths: &Paths) -> (Arc<IpcClient>, Arc<AtomicUsize>) {
    let c = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Picker)
            .await
            .unwrap(),
    );
    let touches = Arc::new(AtomicUsize::new(0));
    let t2 = touches.clone();
    let mut ev = c.events();
    tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            if let Event::Prompt(p) = e
                && matches!(p.kind, PromptKind::TouchSecurityKey { .. })
            {
                t2.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    (c, touches)
}

async fn begin(c: &IpcClient) -> u64 {
    match c.call(Request::FillBegin).await.unwrap() {
        Reply::FillTarget(t) => {
            assert_eq!(t.app, "kitty");
            assert_eq!(t.pid, Some(4242));
            t.fill_id
        }
        other => panic!("{other:?}"),
    }
}

fn commit(fill_id: u64, item: &str) -> Request {
    Request::FillCommit {
        fill_id,
        item: item.into(),
        what: FillWhat::UsernameTabPassword,
    }
}

fn code(r: Result<Reply, ClientError>) -> ErrorCode {
    match r {
        Err(ClientError::Daemon(e)) => e.code,
        other => panic!("expected a daemon error, got {other:?}"),
    }
}

async fn unlock(c: &IpcClient) {
    c.call(Request::UnlockWithPassword {
        master_password: SecretField::from_str_copy(MP),
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fill_begin_commit_target_change_and_lock_over_ipc() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let srv_dir = tmp.path().join("server");
    std::fs::create_dir(&srv_dir).unwrap();
    std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(raw).into()
    };
    let server = DevServer::start(&srv_dir, Some(hash)).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let rig = start(&dir, &server, keys.clone()).await;

    // Sign-up on the owner's desktop connection, and one login.
    let (owner, owner_state) = owner_connection(&rig.paths).await;
    owner
        .call(Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(&encode_b64url(&raw)),
            username: "owner".into(),
            master_password: SecretField::from_str_copy(MP),
            device_name: String::new(),
        })
        .await
        .unwrap();
    for label in ["Keychain", "Safe"] {
        owner
            .call(Request::SignupAddSecurityKey {
                label: label.into(),
            })
            .await
            .unwrap();
    }
    let Reply::RecoveryKit { kit, .. } = owner.call(Request::SignupRecoveryKit).await.unwrap()
    else {
        panic!()
    };
    owner
        .call(Request::SignupConfirmRecoveryKit { check: kit })
        .await
        .unwrap();
    owner.call(Request::SignupFinish).await.unwrap();
    let Reply::Vaults(v) = owner.call(Request::ListVaults).await.unwrap() else {
        panic!()
    };
    let field = |label: &str, kind: &str, value: &str| FieldDraft {
        id: None,
        label: label.into(),
        kind: kind.into(),
        value: SecretField::from_str_copy(value),
        keep: false,
    };
    let Reply::ItemSaved { item, .. } = owner
        .call(Request::CreateItem {
            vault: v[0].id.clone(),
            draft: ItemDraft {
                kind: "login".into(),
                title: "Forge".into(),
                fields: vec![
                    field("Username", "username", USER),
                    field("Password", "password", PASSWORD),
                ],
                ..ItemDraft::default()
            },
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let (pick, touches) = picker(&rig.paths).await;
    let full = format!("{USER}\t{PASSWORD}");

    // 1. Begin → commit with the touch → username, Tab, password typed. The id works once.
    let approvals = keys.approvals.load(Ordering::SeqCst);
    let id = begin(&pick).await;
    assert!(matches!(
        pick.call(commit(id, &item)).await.unwrap(),
        Reply::Ok
    ));
    assert_eq!(rig.kb.typed(), full);
    assert_eq!(
        keys.approvals.load(Ordering::SeqCst),
        approvals + 1,
        "D46 touch"
    );
    assert!(
        touches.load(Ordering::SeqCst) >= 1,
        "the picker shows the touch"
    );
    rig.kb.reset();
    assert_eq!(
        code(pick.call(commit(id, &item)).await),
        ErrorCode::NotFound
    );
    assert_eq!(rig.kb.typed(), "");

    // 2. The target lost focus before the commit: nothing typed.
    let id = begin(&pick).await;
    rig.comp.focus("0xb");
    assert_eq!(
        code(pick.call(commit(id, &item)).await),
        ErrorCode::FillTargetChanged
    );
    assert_eq!(rig.kb.typed(), "");
    rig.comp.focus("0xa");

    // 3. Focus moves away after 3 keys: typing stops before the 4th.
    let id = begin(&pick).await;
    let comp = rig.comp.clone();
    rig.kb.after_key(move |n| {
        if n == 3 {
            comp.focus("0xb");
        }
    });
    assert_eq!(
        code(pick.call(commit(id, &item)).await),
        ErrorCode::FillTargetChanged
    );
    assert_eq!(rig.kb.typed(), USER[..3]);
    rig.kb.reset();
    rig.comp.focus("0xa");

    // 4. A lock between begin and commit forgets the target.
    let id = begin(&pick).await;
    owner.call(Request::Lock).await.unwrap();
    unlock(&owner).await;
    assert_eq!(
        code(pick.call(commit(id, &item)).await),
        ErrorCode::NotFound
    );
    assert_eq!(rig.kb.typed(), "");

    // 5. A lock while the approval waits for the key PIN aborts it; nothing is typed.
    owner_state.hold.store(true, Ordering::SeqCst);
    let pins = owner_state.pins.load(Ordering::SeqCst);
    let id = begin(&pick).await;
    let p2 = pick.clone();
    let item2 = item.clone();
    let pending = tokio::spawn(async move { p2.call(commit(id, &item2)).await });
    for _ in 0..200 {
        if owner_state.pins.load(Ordering::SeqCst) > pins {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(owner_state.pins.load(Ordering::SeqCst) > pins, "PIN asked");
    rig.daemon.lock(LockReason::User);
    let r = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .expect("the lock ends the commit")
        .unwrap();
    assert!(r.is_err(), "{r:?}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rig.kb.typed(), "");
    owner_state.hold.store(false, Ordering::SeqCst);
    unlock(&owner).await;

    // 6. A lock in the middle of typing stops the keys (TM-R19).
    let id = begin(&pick).await;
    let d = rig.daemon.clone();
    rig.kb.after_key(move |n| {
        if n == 3 {
            d.lock(LockReason::User);
        }
    });
    let r = pick.call(commit(id, &item)).await;
    assert!(r.is_err(), "{r:?}");
    // Give a typing thread that ignored the lock time to show it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rig.kb.typed(), USER[..3], "no key after the lock");
    drop((owner, pick));
    server.stop().await;
}
