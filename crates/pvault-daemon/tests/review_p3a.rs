//! Reviewer A's proof tests (Phase 3, client protocol + session surface), **inverted** by the review
//! fixes: each one now shows the weakness is closed. Synthetic data only.
//!
//! - P3A-2: a connection that didn't unlock gets a secret only after a YubiKey approval; the owner
//!   connection doesn't; typing the master password on a second connection makes it the owner.
//! - P3A-4: a sign-up belongs to the connection that started it, and a lock drops it.
//! - P3A-3: a lock cancels a reveal that waits on its re-auth prompt.
//! - P3A-5: clearing `sensitive` needs the re-auth.
//! - P3B-3 (PIN budget): one wrong PIN per approval; a key low on retries asks "I understand".

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use dev_server::{DEV_PEER, DevServer};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::SecretString;
use pvault_daemon::backend::{
    BackendParts, DaemonBackend, KeyError, NoQuickUnlock, SecurityKeys, SoftwareSigners, Store,
    TouchApproval, TouchOutcome,
};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::listen;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientKind, ErrorCode, Event, FieldDraft, IpcClient, ItemDraft, ItemFilter, PromptAnswer,
    PromptKind, Reply, Request, SecretField, SessionState,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";

struct Rig {
    paths: Paths,
    daemon: Arc<Daemon<DaemonBackend<UnixTransport>>>,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn start(dir: &Path, server: &DevServer, keys: Arc<dyn SecurityKeys>) -> Rig {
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
        _stop: tx,
    }
}

/// What a test connection saw and answers.
#[derive(Default)]
struct Seen {
    prompts: AtomicUsize,
    releases: AtomicUsize,
    pins: AtomicUsize,
    low_retries: AtomicUsize,
    /// The PIN it types (`None` = the right one).
    pin: Mutex<Option<String>>,
}

/// A connection that answers its own PIN / fingerprint prompts like the CLI does, cancels master
/// password and "PIN retries low" prompts, and counts what it saw.
async fn ui(paths: &Paths, kind: ClientKind) -> (Arc<IpcClient>, Arc<Seen>) {
    let c = Arc::new(IpcClient::connect(&paths.socket(), kind).await.unwrap());
    let seen = Arc::new(Seen::default());
    // A weak handle: dropping the test's `Arc` closes the connection.
    let (me, seen2) = (Arc::downgrade(&c), seen.clone());
    let mut ev = c.events();
    tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            seen2.prompts.fetch_add(1, Ordering::SeqCst);
            let answer = match p.kind {
                PromptKind::SecurityKeyPin { .. } => {
                    seen2.pins.fetch_add(1, Ordering::SeqCst);
                    let pin = seen2.pin.lock().unwrap().clone().unwrap_or(PIN.into());
                    PromptAnswer::Secret(SecretField::from_str_copy(&pin))
                }
                PromptKind::ConfirmFingerprint { .. } => PromptAnswer::Approve,
                PromptKind::ApproveRelease { .. } => {
                    seen2.releases.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                PromptKind::PinRetriesLow { .. } => {
                    seen2.low_retries.fetch_add(1, Ordering::SeqCst);
                    PromptAnswer::Cancel
                }
                PromptKind::Reauthenticate { .. } | PromptKind::ConfirmMasterPassword { .. } => {
                    PromptAnswer::Cancel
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
    (c, seen)
}

/// SyntheticKeys plus a count of wrong PINs that reached the key, and a settable `pin_retries`.
struct CountingKeys {
    inner: Arc<SyntheticKeys>,
    wrong_pins: AtomicUsize,
    retries: Mutex<Option<u8>>,
}

impl CountingKeys {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(SyntheticKeys::default()),
            wrong_pins: AtomicUsize::new(0),
            retries: Mutex::new(None),
        })
    }
}

impl SecurityKeys for CountingKeys {
    fn register(
        &self,
        o: &serde_json::Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        self.inner.register(o, origin, pin)
    }
    fn assert(
        &self,
        o: &serde_json::Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        self.inner.assert(o, origin, pin)
    }
    fn approve_with_touch(
        &self,
        request: &TouchApproval,
        pin: Option<&SecretString>,
    ) -> Result<TouchOutcome, KeyError> {
        let r = self.inner.approve_with_touch(request, pin);
        if matches!(r, Err(KeyError::WrongPin { .. })) {
            self.wrong_pins.fetch_add(1, Ordering::SeqCst);
        }
        r
    }
    fn pin_retries(&self) -> Result<Option<u8>, KeyError> {
        Ok(*self.retries.lock().unwrap())
    }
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

async fn signup_until_keys(a: &IpcClient, token: &str) {
    a.call(Request::SignupStart {
        software_key: false,
        setup_token: SecretField::from_str_copy(token),
        username: "owner".into(),
        master_password: SecretField::from_str_copy(MP),
        device_name: String::new(),
    })
    .await
    .unwrap();
    for label in ["Keychain", "Safe"] {
        a.call(Request::SignupAddSecurityKey {
            label: label.into(),
        })
        .await
        .unwrap();
    }
}

async fn signup(a: &IpcClient, token: &str) -> String {
    signup_until_keys(a, token).await;
    let Reply::RecoveryKit { kit, .. } = a.call(Request::SignupRecoveryKit).await.unwrap() else {
        panic!()
    };
    a.call(Request::SignupConfirmRecoveryKit { check: kit })
        .await
        .unwrap();
    a.call(Request::SignupFinish).await.unwrap();
    let Reply::Vaults(v) = a.call(Request::ListVaults).await.unwrap() else {
        panic!()
    };
    v[0].id.clone()
}

fn login(title: &str, pw: &str, sensitive: Option<bool>, keep: bool) -> ItemDraft {
    ItemDraft {
        kind: "login".into(),
        title: title.into(),
        fields: vec![
            FieldDraft {
                id: None,
                label: "Username".into(),
                kind: "username".into(),
                value: SecretField::from_str_copy("synthetic-user"),
                keep,
            },
            FieldDraft {
                id: None,
                label: "Password".into(),
                kind: "password".into(),
                value: SecretField::from_str_copy(pw),
                keep,
            },
        ],
        urls: vec![],
        notes: None,
        favorite: false,
        keep_notes: false,
        url_entries: None,
        tags: None,
        sensitive,
        allowed_frame_origins: None,
    }
}

async fn create(c: &IpcClient, vault: &str, d: ItemDraft) -> (String, u64) {
    let Reply::ItemSaved { item, revision } = c
        .call(Request::CreateItem {
            vault: vault.into(),
            draft: d,
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    (item, revision)
}

async fn try_reveal(c: &IpcClient, item: &str) -> Result<String, ErrorCode> {
    match c
        .call(Request::RevealField {
            item: item.into(),
            field: "password".into(),
        })
        .await
    {
        Ok(Reply::Secret { value, .. }) => Ok(value.expose_str().unwrap().to_owned()),
        Ok(other) => panic!("{other:?}"),
        Err(pvault_native::ipc::ClientError::Daemon(e)) => Err(e.code),
        Err(e) => panic!("{e}"),
    }
}

async fn reveal(c: &IpcClient, item: &str) -> String {
    try_reveal(c, item).await.unwrap()
}

fn code<T: std::fmt::Debug>(r: Result<T, pvault_native::ipc::ClientError>) -> ErrorCode {
    match r {
        Err(pvault_native::ipc::ClientError::Daemon(e)) => e.code,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3a_ipc_reveal_from_another_connection_needs_a_touch() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = CountingKeys::new();
    let rig = start(tmp.path(), &server, keys.clone()).await;
    let (owner, owner_seen) = ui(&rig.paths, ClientKind::Desktop).await;
    let vault = signup(&owner, &token).await;
    create(&owner, &vault, login("Bank", "synthetic-pw-1", None, false)).await;
    let approvals = || keys.inner.approvals.load(Ordering::SeqCst);

    // The owner connection (it typed the master password) reveals with no approval.
    let Reply::Items(items) = owner
        .call(Request::ListItems {
            filter: ItemFilter::default(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let bank = items.iter().find(|i| i.title == "Bank").unwrap().id.clone();
    assert_eq!(reveal(&owner, &bank).await, "synthetic-pw-1");
    assert_eq!(approvals(), 0);
    assert_eq!(owner_seen.releases.load(Ordering::SeqCst), 0);

    // Another same-uid process: listing is metadata; the value takes a YubiKey approval, which both
    // it and the owner's window see.
    let (intruder, seen) = ui(&rig.paths, ClientKind::Cli).await;
    assert_eq!(reveal(&intruder, &bank).await, "synthetic-pw-1");
    assert_eq!(approvals(), 1, "one touch for one value");
    assert!(seen.releases.load(Ordering::SeqCst) >= 1);
    assert!(owner_seen.releases.load(Ordering::SeqCst) >= 1);
    let r = intruder.call(Request::Otp { item: bank.clone() }).await;
    assert!(
        r.is_err(),
        "no TOTP on this item, but the approval came first"
    );
    assert_eq!(approvals(), 2, "OTP is a release too");

    // A wrong master password doesn't make it the owner; the right one does.
    assert_eq!(
        code(
            intruder
                .call(Request::UnlockWithPassword {
                    master_password: SecretField::from_str_copy("wrong master password here"),
                })
                .await
        ),
        ErrorCode::WrongCredentials
    );
    intruder
        .call(Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        })
        .await
        .unwrap();
    assert_eq!(reveal(&intruder, &bank).await, "synthetic-pw-1");
    assert_eq!(approvals(), 2, "the new owner needs no touch");
    // …and the old owner is just another connection now.
    assert_eq!(reveal(&owner, &bank).await, "synthetic-pw-1");
    assert_eq!(approvals(), 3);

    // The owner connection closes: nobody is owner until the next unlock.
    drop(intruder);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(rig.daemon.owner().is_none());
    drop(rig);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3a_signup_flow_is_bound_to_its_connection_and_dropped_on_lock() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let rig = start(tmp.path(), &server, Arc::new(SyntheticKeys::default())).await;
    let (owner, _) = ui(&rig.paths, ClientKind::Desktop).await;
    signup_until_keys(&owner, &token).await;
    let (intruder, _) = ui(&rig.paths, ClientKind::Cli).await;
    assert_eq!(
        code(intruder.call(Request::SignupRecoveryKit).await),
        ErrorCode::Unauthorized,
        "another connection can't continue the owner's sign-up"
    );
    assert_eq!(
        code(
            intruder
                .call(Request::SignupStart {
                    software_key: false,
                    setup_token: SecretField::from_str_copy(&token),
                    username: "other".into(),
                    master_password: SecretField::from_str_copy(MP),
                    device_name: String::new(),
                })
                .await
        ),
        ErrorCode::Busy,
        "nor replace it"
    );
    // The screen locks: the flow's keys and kit are dropped.
    owner.call(Request::Lock).await.unwrap();
    assert_eq!(
        code(owner.call(Request::SignupRecoveryKit).await),
        ErrorCode::BadRequest,
        "no sign-up is running any more"
    );
    // A flow also ends with its connection.
    signup_until_keys(&owner, &token).await;
    drop(owner);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (other, _) = ui(&rig.paths, ClientKind::Desktop).await;
    assert_eq!(
        code(other.call(Request::SignupRecoveryKit).await),
        ErrorCode::BadRequest
    );
    drop(rig);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3a_lock_cancels_an_in_flight_reveal() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let rig = start(tmp.path(), &server, Arc::new(SyntheticKeys::default())).await;
    let (owner, _) = ui(&rig.paths, ClientKind::Desktop).await;
    let vault = signup(&owner, &token).await;
    let (broker, _) = create(
        &owner,
        &vault,
        login("Broker", "synthetic-pw-sensitive", Some(true), false),
    )
    .await;

    // The owner asks for the sensitive password; its re-auth prompt is answered only after the
    // vault was locked.
    let c = Arc::new(
        IpcClient::connect(&rig.paths.socket(), ClientKind::Cli)
            .await
            .unwrap(),
    );
    c.call(Request::UnlockWithPassword {
        master_password: SecretField::from_str_copy(MP),
    })
    .await
    .unwrap();
    let mut ev = c.events();
    let (c2, owner2, daemon) = (c.clone(), owner.clone(), rig.daemon.clone());
    let answered = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            if !matches!(p.kind, PromptKind::Reauthenticate { .. }) {
                continue;
            }
            owner2.call(Request::Lock).await.unwrap();
            assert!(daemon.vault().is_none());
            // The prompt is gone with the lock.
            return c2
                .call(Request::AnswerPrompt {
                    prompt_id: p.prompt_id,
                    answer: PromptAnswer::Secret(SecretField::from_str_copy(MP)),
                })
                .await
                .is_err();
        }
        false
    });
    let got = try_reveal(&c, &broker).await;
    assert!(
        matches!(got, Err(ErrorCode::Locked | ErrorCode::Cancelled)),
        "no secret after the lock: {got:?}"
    );
    assert!(
        answered.await.unwrap(),
        "the re-auth prompt was closed by the lock"
    );
    let Reply::Status(s) = owner.call(Request::Status).await.unwrap() else {
        panic!()
    };
    assert_ne!(s.state, SessionState::Unlocked);
    drop(rig);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3a_clearing_sensitive_needs_the_reauth() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let rig = start(tmp.path(), &server, Arc::new(SyntheticKeys::default())).await;
    let (owner, owner_seen) = ui(&rig.paths, ClientKind::Desktop).await;
    let vault = signup(&owner, &token).await;
    let (broker, rev) = create(
        &owner,
        &vault,
        login("Broker", "synthetic-pw-sensitive", Some(true), false),
    )
    .await;
    // Someone at the unlocked, unattended machine, in the owner's own window: no MP known.
    owner
        .call(Request::GetItem {
            item: broker.clone(),
        })
        .await
        .unwrap();
    let before = owner_seen.prompts.load(Ordering::SeqCst);
    let r = owner
        .call(Request::UpdateItem {
            item: broker.clone(),
            base_revision: rev,
            draft: login("Broker", "", Some(false), true),
        })
        .await;
    assert_eq!(
        code(r),
        ErrorCode::Cancelled,
        "the re-auth was asked and refused"
    );
    assert!(owner_seen.prompts.load(Ordering::SeqCst) > before);
    // Still sensitive: a reveal asks again (and is refused here).
    assert_eq!(try_reveal(&owner, &broker).await, Err(ErrorCode::Cancelled));
    drop(rig);
    server.stop().await;
}

/// D24 (crypto §10, Phase 6 report): an ordinary password change of a sensitive login needs the
/// re-auth too, not only clearing the flag; an edit of what the list shows (title, username) with
/// the password kept doesn't, and neither does a password change of an ordinary login.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d24_password_change_of_a_sensitive_login_needs_the_reauth() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let rig = start(tmp.path(), &server, Arc::new(SyntheticKeys::default())).await;
    let (owner, owner_seen) = ui(&rig.paths, ClientKind::Desktop).await;
    let vault = signup(&owner, &token).await;
    let edit = |title: &str, user: &str, pw: Option<&str>| ItemDraft {
        fields: vec![
            FieldDraft {
                id: Some("username".into()),
                label: "Username".into(),
                kind: "username".into(),
                value: SecretField::from_str_copy(user),
                keep: false,
            },
            FieldDraft {
                id: Some("password".into()),
                label: "Password".into(),
                kind: "password".into(),
                value: SecretField::from_str_copy(pw.unwrap_or("")),
                keep: pw.is_none(),
            },
        ],
        keep_notes: true,
        ..login(title, "", Some(true), false)
    };
    let (broker, rev) = create(
        &owner,
        &vault,
        login("Broker", "synthetic-pw-sensitive", Some(true), false),
    )
    .await;
    // Nobody types the MP here: a gated request is refused (Cancelled) after its prompt.
    let before = owner_seen.prompts.load(Ordering::SeqCst);
    let r = owner
        .call(Request::UpdateItem {
            item: broker.clone(),
            base_revision: rev,
            draft: edit("Broker", "synthetic-user", Some("synthetic-pw-new")),
        })
        .await;
    assert_eq!(
        code(r),
        ErrorCode::Cancelled,
        "the re-auth was asked and refused"
    );
    assert!(owner_seen.prompts.load(Ordering::SeqCst) > before);
    // Leaving the password out (which deletes it) is a write too (review M1).
    let before = owner_seen.prompts.load(Ordering::SeqCst);
    let mut only_user = edit("Broker", "synthetic-user", None);
    only_user.fields.retain(|f| f.kind == "username");
    let r = owner
        .call(Request::UpdateItem {
            item: broker.clone(),
            base_revision: rev,
            draft: only_user,
        })
        .await;
    assert_eq!(
        code(r),
        ErrorCode::Cancelled,
        "deleting the password needs the re-auth"
    );
    assert!(owner_seen.prompts.load(Ordering::SeqCst) > before);
    // Nothing changed: the item still has its password, at the same revision.
    let Reply::Item(v) = owner
        .call(Request::GetItem {
            item: broker.clone(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        v.summary.revision, rev,
        "the refused updates changed nothing"
    );
    assert!(v.fields.iter().any(|f| f.id == "password"));
    // Title and username only, the password kept: no re-auth.
    let before = owner_seen.prompts.load(Ordering::SeqCst);
    let Reply::ItemSaved { revision: rev, .. } = owner
        .call(Request::UpdateItem {
            item: broker.clone(),
            base_revision: rev,
            draft: edit("Broker (main)", "synthetic-user-2", None),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(owner_seen.prompts.load(Ordering::SeqCst), before);
    let _ = rev;
    // An ordinary login: a password change needs nothing.
    let (plain, rev) = create(&owner, &vault, login("Shop", "synthetic-pw-1", None, false)).await;
    owner
        .call(Request::UpdateItem {
            item: plain,
            base_revision: rev,
            draft: ItemDraft {
                sensitive: None,
                ..edit("Shop", "synthetic-user", Some("synthetic-pw-2"))
            },
        })
        .await
        .unwrap();
    assert_eq!(owner_seen.prompts.load(Ordering::SeqCst), before);
    drop(rig);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3b3_one_wrong_pin_per_approval_and_low_retries_need_consent() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = CountingKeys::new();
    let rig = start(tmp.path(), &server, keys.clone()).await;
    let (owner, owner_seen) = ui(&rig.paths, ClientKind::Desktop).await;
    let vault = signup(&owner, &token).await;
    let (bank, _) = create(&owner, &vault, login("Bank", "synthetic-pw-1", None, false)).await;

    // Both windows now type a wrong PIN for the approval of a release to another connection.
    *owner_seen.pin.lock().unwrap() = Some("000000".into());
    let (other, seen) = ui(&rig.paths, ClientKind::Cli).await;
    *seen.pin.lock().unwrap() = Some("000000".into());
    assert_eq!(
        try_reveal(&other, &bank).await,
        Err(ErrorCode::WrongCredentials)
    );
    assert_eq!(
        keys.wrong_pins.load(Ordering::SeqCst),
        1,
        "one wrong PIN reached the key, then the approval stopped"
    );

    // The key reports 2 retries: "I understand" is asked first (refused here), no PIN prompt.
    *keys.retries.lock().unwrap() = Some(2);
    // The PIN prompt went to both windows; each counts it on its own event task, which can run
    // after the reveal returned (a flaky "4 != 3" under load). Wait until the counts settle.
    let pins_now = || owner_seen.pins.load(Ordering::SeqCst) + seen.pins.load(Ordering::SeqCst);
    let mut pins_before = pins_now();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let n = pins_now();
        if n == pins_before && n >= 2 {
            break;
        }
        pins_before = n;
    }
    assert_eq!(try_reveal(&other, &bank).await, Err(ErrorCode::Cancelled));
    assert!(
        owner_seen.low_retries.load(Ordering::SeqCst) + seen.low_retries.load(Ordering::SeqCst)
            >= 1
    );
    assert_eq!(
        owner_seen.pins.load(Ordering::SeqCst) + seen.pins.load(Ordering::SeqCst),
        pins_before,
        "no PIN asked"
    );
    assert_eq!(keys.wrong_pins.load(Ordering::SeqCst), 1);
    drop(rig);
    server.stop().await;
}
