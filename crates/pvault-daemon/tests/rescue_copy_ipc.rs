//! The PC's own rescue copy (D119 phase 2, `docs/spec/rescue.md` §7) over the daemon's IPC socket,
//! against a real in-process `pvault-server` and the real `age` program with a throwaway key: only the
//! master password turns it on, it follows the vault, planted or replayed settings aren't used, and it
//! opens with `pvault-rescue`. Synthetic data only. Without `age` the tests skip; CI sets
//! `PVAULT_REQUIRE_AGE`, where a skip would look green.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dev_server::{DEV_PEER, DevServer};
use pvault_core::client::RescueFactor;
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::SecretString;
use pvault_daemon::backend::{
    BackendParts, DaemonBackend, NoQuickUnlock, RescueNotice, SoftwareSigners, Store,
};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::listen;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, FieldDraft, IpcClient, ItemDraft, PromptAnswer,
    PromptKind, Reply, Request, RescueCopyState, RescueCopyView, SecretField, SettingChange,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use pvault_rescue::Backup;
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use tokio::sync::broadcast;

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const MP2: &str = "uptown nutmeg gravy fiddle abdomen zoom abacus";
const FILES: [&str; 3] = [
    "rescue-copy.age",
    "rescue-copy.identity",
    "rescue-copy.conf",
];

/// The daemon runs `age` from here only.
fn have_age() -> bool {
    let ok = Path::new("/usr/bin/age").is_file() && Path::new("/usr/bin/age-keygen").is_file();
    assert!(
        ok || std::env::var_os("PVAULT_REQUIRE_AGE").is_none(),
        "PVAULT_REQUIRE_AGE is set, but age or age-keygen is missing"
    );
    if !ok {
        eprintln!("skipped: age or age-keygen is missing");
    }
    ok
}

/// A new key file: its path and recipient.
fn keygen(dir: &Path, name: &str) -> (PathBuf, String) {
    let p = dir.join(name);
    let run = |args: &[&std::ffi::OsStr]| {
        let out = Command::new("/usr/bin/age-keygen")
            .args(args)
            .stderr(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    run(&["-o".as_ref(), p.as_ref()]);
    let recipient = run(&["-y".as_ref(), p.as_ref()]);
    (p, recipient)
}

struct Rig {
    paths: Paths,
    notices: broadcast::Receiver<RescueNotice>,
    stop: tokio::sync::oneshot::Sender<()>,
    serve: tokio::task::JoinHandle<()>,
}

impl Rig {
    async fn start(dir: &Path, server: &DevServer, keys: &Arc<SyntheticKeys>) -> Self {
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
        let backend = DaemonBackend::new(
            UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default()),
            Store::new(paths.data_dir.clone(), paths.runtime_dir.clone()),
            BackendParts {
                signers: Arc::new(SoftwareSigners),
                quick: Arc::new(NoQuickUnlock),
                keys: keys.clone(),
            },
            OsRng.array::<16>().unwrap(),
        )
        .unwrap();
        let notices = backend.rescue_notices();
        let daemon = Arc::new(Daemon::new(
            backend,
            LockPolicy::default(),
            Arc::new(BootClock),
        ));
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let events = daemon.events_sender();
        let serve = tokio::spawn(async move {
            let _ = listen::serve(&mut instance, daemon, events, async move {
                let _ = rx.await;
            })
            .await;
        });
        Self {
            paths,
            notices,
            stop,
            serve,
        }
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        self.serve.await.unwrap();
    }

    fn file(&self, name: &str) -> PathBuf {
        self.paths.data_dir.join(name)
    }

    fn copy(&self) -> Vec<u8> {
        std::fs::read(self.file(FILES[0])).unwrap()
    }
}

/// A connection that answers its own prompts, and what it was asked to confirm.
struct Ui {
    c: Arc<IpcClient>,
    /// The master password it types.
    types: Arc<Mutex<String>>,
    asked: Arc<Mutex<Vec<Vec<SettingChange>>>>,
}

impl Ui {
    async fn connect(paths: &Paths) -> Self {
        let c = Arc::new(
            IpcClient::connect(&paths.socket(), ClientKind::Cli)
                .await
                .unwrap(),
        );
        let types = Arc::new(Mutex::new(MP.to_owned()));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (me, mp, rows) = (Arc::downgrade(&c), types.clone(), asked.clone());
        let mut ev = c.events();
        tokio::spawn(async move {
            while let Ok(e) = ev.recv().await {
                let Event::Prompt(p) = e else { continue };
                let answer = match p.kind {
                    PromptKind::SecurityKeyPin { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                    }
                    PromptKind::ConfirmFingerprint { .. } => PromptAnswer::Approve,
                    PromptKind::ConfirmMasterPassword { changes, .. } => {
                        rows.lock().unwrap().push(changes);
                        PromptAnswer::Secret(SecretField::from_str_copy(&mp.lock().unwrap()))
                    }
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
        Self { c, types, asked }
    }

    async fn call(&self, r: Request) -> Reply {
        self.c.call(r).await.unwrap()
    }

    async fn fail(&self, r: Request) -> ErrorCode {
        match self.c.call(r).await {
            Err(ClientError::Daemon(e)) => e.code,
            other => panic!("expected a daemon error, got {other:?}"),
        }
    }

    async fn view(&self, r: Request) -> RescueCopyView {
        match self.call(r).await {
            Reply::RescueCopy(v) => v,
            other => panic!("{other:?}"),
        }
    }

    async fn status(&self) -> RescueCopyView {
        self.view(Request::RescueCopyStatus).await
    }

    async fn on(&self, recipients: &[&String]) -> RescueCopyView {
        self.view(on(recipients)).await
    }

    /// The status once `ok` holds.
    async fn wait(&self, what: &str, ok: impl Fn(&RescueCopyView) -> bool) -> RescueCopyView {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            let v = self.status().await;
            if ok(&v) {
                return v;
            }
            assert!(Instant::now() < until, "{what}: {v:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn unlock(&self, mp: &str) {
        self.call(Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(mp),
        })
        .await;
    }

    async fn relock(&self, mp: &str) {
        self.call(Request::Lock).await;
        self.unlock(mp).await;
    }

    async fn add(&self, title: &str, pw: &str) {
        let Reply::Vaults(v) = self.call(Request::ListVaults).await else {
            panic!()
        };
        self.call(Request::CreateItem {
            vault: v[0].id.clone(),
            draft: ItemDraft {
                kind: "login".into(),
                title: title.into(),
                fields: vec![FieldDraft {
                    id: None,
                    label: "Password".into(),
                    kind: "password".into(),
                    value: SecretField::from_str_copy(pw),
                    keep: false,
                }],
                ..ItemDraft::default()
            },
        })
        .await;
    }

    /// Signs up; the kit.
    async fn signup(&self, token: &str) -> String {
        self.call(Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(token),
            username: "owner".into(),
            master_password: SecretField::from_str_copy(MP),
            device_name: String::new(),
        })
        .await;
        for label in ["Keychain", "Safe"] {
            self.call(Request::SignupAddSecurityKey {
                label: label.into(),
            })
            .await;
        }
        let Reply::RecoveryKit { kit, .. } = self.call(Request::SignupRecoveryKit).await else {
            panic!()
        };
        let text = kit.expose_str().unwrap().to_owned();
        self.call(Request::SignupConfirmRecoveryKit { check: kit })
            .await;
        self.call(Request::SignupFinish).await;
        text
    }
}

fn on(recipients: &[&String]) -> Request {
    Request::RescueCopyOn {
        recipients: recipients.iter().map(|r| (*r).clone()).collect(),
        identity: None,
    }
}

async fn server(dir: &Path) -> (DevServer, String) {
    trust_ca();
    let d = dir.join("server");
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(raw).into()
    };
    (DevServer::start(&d, Some(hash)).await, encode_b64url(&raw))
}

/// The titles in the copy, opened as `pvault rescue` does.
fn titles(copy: &Path, key: &Path, f: &RescueFactor<'_>) -> Vec<String> {
    let b = Backup::read(copy, Some(key)).unwrap();
    assert_eq!(b.accounts().unwrap(), ["owner"]);
    let s = b.snapshot("owner").unwrap();
    let k = s.unlock(f).unwrap();
    let r = s.open(k, pvault_daemon::backend::wall_clock_ms()).unwrap();
    let mut t: Vec<_> = r
        .vault_ids()
        .flat_map(|v| r.overviews(&v).unwrap())
        .map(|(_, _, o)| o.common.title)
        .collect();
    t.sort();
    t
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_copy_is_the_owners_and_follows_the_vault() {
    if !have_age() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let rig = Rig::start(tmp.path(), &server, &keys).await;
    let ui = Ui::connect(&rig.paths).await;
    let kit = ui.signup(&token).await;
    let (key, recipient) = keygen(tmp.path(), "key.txt");
    let (key2, recipient2) = keygen(tmp.path(), "key2.txt");
    ui.add("Mail", "synthetic-mail-pw").await;

    // --- off, and what doesn't turn it on -------------------------------------------------------
    let nothing = |rig: &Rig| FILES.iter().all(|f| !rig.file(f).exists());
    assert_eq!(ui.status().await.state, RescueCopyState::Off);
    assert_eq!(ui.fail(Request::RescueCopyNow).await, ErrorCode::BadRequest);
    // Refused before the master password is asked for: no key, not a key, an option of `age`.
    let bad = ["AGE-SECRET-KEY-1", "--output=/tmp/x", "age1"].map(str::to_owned);
    assert_eq!(ui.fail(on(&[])).await, ErrorCode::BadRequest);
    for r in &bad {
        assert_eq!(ui.fail(on(&[r])).await, ErrorCode::BadRequest, "{r}");
    }
    assert!(ui.asked.lock().unwrap().is_empty());
    // A wrong master password.
    *ui.types.lock().unwrap() = MP2.into();
    assert_eq!(
        ui.fail(on(&[&recipient])).await,
        ErrorCode::WrongCredentials
    );
    // A key `age` itself refuses (the right alphabet, a wrong checksum): the setting isn't kept.
    *ui.types.lock().unwrap() = MP.into();
    let mut broken = recipient.clone();
    let last = if broken.ends_with('q') { "p" } else { "q" };
    broken.replace_range(broken.len() - 1.., last);
    ui.fail(on(&[&broken])).await;
    assert_eq!(ui.status().await.state, RescueCopyState::Off);
    assert!(nothing(&rig));

    // --- on -------------------------------------------------------------------------------------
    ui.asked.lock().unwrap().clear();
    let v = ui.on(&[&recipient]).await;
    assert_eq!(v.state, RescueCopyState::On);
    assert_eq!(v.recipients, std::slice::from_ref(&recipient));
    assert!(
        v.made_ms.is_some() && !v.outdated && v.error.is_none(),
        "{v:?}"
    );
    let copy = rig.file(FILES[0]);
    assert_eq!(Path::new(&v.path), copy);
    // The prompt named the key.
    {
        let asked = ui.asked.lock().unwrap();
        let [rows] = &asked[..] else {
            panic!("{asked:?}")
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].from, "none");
        assert!(recipient.starts_with(rows[0].to.split('…').next().unwrap()));
    }
    for f in [FILES[0], FILES[2]] {
        let mode = std::fs::metadata(rig.file(f)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{f}");
    }
    let mp = SecretString::from_str_copy(MP);
    let mp = RescueFactor::MasterPassword(&mp);
    let all = |more: &[&str]| {
        let mut t: Vec<_> = ["Mail", "Personal"]
            .iter()
            .chain(more)
            .map(|s| s.to_string())
            .collect();
        t.sort();
        t
    };
    assert_eq!(titles(&copy, &key, &mp), all(&[]));
    assert_eq!(titles(&copy, &key, &RescueFactor::Kit(&kit)), all(&[]));
    assert!(Backup::read(&copy, Some(&key2)).is_err());

    // --- it follows an edit ---------------------------------------------------------------------
    // At most once an hour, across unlocks too; `now` doesn't wait.
    let first = rig.copy();
    ui.add("Bank", "synthetic-bank-pw").await;
    ui.relock(MP).await;
    for _ in 0..20 {
        assert!(ui.status().await.outdated);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(rig.copy(), first);
    assert!(!ui.view(Request::RescueCopyNow).await.outdated);
    assert_eq!(titles(&copy, &key, &mp), all(&["Bank"]));

    // --- it is written again when the file is gone or another ------------------------------------
    // At once, with the edit since.
    ui.add("Phone", "synthetic-phone-pw").await;
    std::fs::remove_file(&copy).unwrap();
    let v = ui.wait("the missing file", |v| !v.outdated).await;
    assert_eq!(v.state, RescueCopyState::On);
    assert_eq!(titles(&copy, &key, &mp), all(&["Bank", "Phone"]));
    std::fs::write(&copy, &first).unwrap();
    ui.relock(MP).await;
    let until = Instant::now() + Duration::from_secs(30);
    while rig.copy() == first {
        ui.status().await;
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(titles(&copy, &key, &mp), all(&["Bank", "Phone"]));
    // Unchanged: a new unlock leaves it alone.
    let same = rig.copy();
    ui.relock(MP).await;
    for _ in 0..20 {
        ui.status().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(rig.copy(), same);

    // --- other keys, a new master password --------------------------------------------------------
    let v = ui.on(&[&recipient2, &recipient]).await;
    assert_eq!(v.recipients.len(), 2);
    assert_eq!(titles(&copy, &key2, &mp), titles(&copy, &key, &mp));
    ui.call(Request::ChangeMasterPassword {
        current: SecretField::from_str_copy(MP),
        new: SecretField::from_str_copy(MP2),
    })
    .await;
    *ui.types.lock().unwrap() = MP2.into();
    ui.relock(MP2).await;
    // The settings are still good; the copy follows like after any change.
    let v = ui.status().await;
    assert!(v.state == RescueCopyState::On && v.outdated, "{v:?}");
    ui.view(Request::RescueCopyNow).await;
    let new = SecretString::from_str_copy(MP2);
    assert_eq!(
        titles(&copy, &key, &RescueFactor::MasterPassword(&new)),
        all(&["Bank", "Phone"])
    );

    // --- off ------------------------------------------------------------------------------------
    ui.call(Request::RescueCopyOff).await;
    assert!(nothing(&rig));
    assert_eq!(ui.status().await.state, RescueCopyState::Off);
    ui.relock(MP2).await;
    assert_eq!(ui.status().await.state, RescueCopyState::Off);

    // Signing this device out takes the copy with it.
    ui.on(&[&recipient]).await;
    assert!(copy.exists());
    ui.call(Request::SignOutThisDevice).await;
    assert!(nothing(&rig));
    rig.stop().await;
    server.stop().await;
}

/// Other code of the same user can write the files, but not settings that are used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planted_settings_are_not_used() {
    if !have_age() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let mut rig = Rig::start(tmp.path(), &server, &keys).await;
    let ui = Ui::connect(&rig.paths).await;
    ui.signup(&token).await;
    let (_, mine) = keygen(tmp.path(), "key.txt");
    let (theirs_key, theirs) = keygen(tmp.path(), "theirs.txt");
    ui.on(&[&mine]).await;
    let conf = rig.file(FILES[2]);
    let good = std::fs::read(&conf).unwrap();
    let text = String::from_utf8(good.clone()).unwrap();
    assert!(text.contains(&mine), "the settings aren't secret");

    for (what, planted) in [
        ("another key", Some(text.replace(&mine, &theirs))),
        (
            "no tag",
            Some(format!(r#"{{"recipients":["{theirs}"],"last":null}}"#)),
        ),
        ("no settings", None),
    ] {
        match &planted {
            Some(p) => std::fs::write(&conf, p).unwrap(),
            None => std::fs::remove_file(&conf).unwrap(),
        }
        let before = rig.copy();
        ui.relock(MP).await;
        let n = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                ui.status().await;
                if let Ok(n) = rig.notices.try_recv() {
                    return n;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect(what);
        assert_eq!(n, RescueNotice::NeedsTurningOn, "{what}");
        assert_eq!(ui.status().await.state, RescueCopyState::NeedsTurningOn);
        assert_eq!(ui.fail(Request::RescueCopyNow).await, ErrorCode::BadRequest);
        ui.add(what, "synthetic").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(rig.copy(), before, "{what}: a copy was written");
        assert!(Backup::read(&rig.file(FILES[0]), Some(&theirs_key)).is_err());
        assert!(rig.notices.try_recv().is_err(), "{what}: told twice");
        // Turning it on again asks for the master password and works.
        let asked = ui.asked.lock().unwrap().len();
        assert_eq!(ui.on(&[&mine]).await.state, RescueCopyState::On);
        assert_eq!(ui.asked.lock().unwrap().len(), asked + 1);
    }

    // The settings and the copy survive a restart of the daemon; locked, nothing about them is said.
    drop(ui);
    rig.stop().await;
    let rig = Rig::start(tmp.path(), &server, &keys).await;
    let ui = Ui::connect(&rig.paths).await;
    assert_eq!(ui.fail(Request::RescueCopyStatus).await, ErrorCode::Locked);
    assert_eq!(ui.fail(Request::RescueCopyOff).await, ErrorCode::Locked);
    ui.unlock(MP).await;
    assert_eq!(ui.status().await.state, RescueCopyState::On);
    rig.stop().await;
    server.stop().await;
}
