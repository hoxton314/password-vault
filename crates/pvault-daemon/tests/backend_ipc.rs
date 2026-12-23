//! The daemon's real backend end to end, through the IPC socket, against a real in-process
//! `pvault-server` (unix sockets, fake gate) and synthetic YubiKeys:
//!
//! sign-up with two keys → lock → wrong MP refused → MP unlock → create / list / reveal / update /
//! trash an item → a second daemon enrols as another device and sees the item → the first revokes it
//! with a step-up → the second is locked out.
//!
//! A UI task per daemon answers the prompts the way a person would (PIN, fingerprint approval).

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod support;
// The swtpm helper: only the `tpm` tests here use it, so only this binary builds it.
#[cfg(feature = "tpm")]
#[path = "support/swtpm.rs"]
mod swtpm;
use support::p256_signer::StoredP256Signers;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dev_server::{DEV_PEER, DevServer};
use pvault_core::client::{DeviceSigner, DeviceState};
use pvault_core::device::LocalWrapKey;
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::kdf::Kek;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::{SecretArray, SecretString};
use pvault_daemon::backend::{
    ApprovalKeyError, ApprovalKeys, ApprovalUndo, BackendParts, DaemonBackend, NoQuickUnlock,
    QuickUnlock, QuickUnlockError, SignerFactory, Store,
};
use pvault_daemon::daemon::{BootClock, Clock, Daemon};
use pvault_daemon::listen;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, FieldDraft, IpcClient, ItemDraft, ItemFilter,
    PromptAnswer, PromptKind, QuickUnlockUnsupported, Reply, Request, RotationAction,
    RotationVaultKeys, SecretField, SessionState, SignupStep,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use tokio::task::JoinHandle;

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
/// The quick-unlock PIN the rig types where an MP confirmation offers one.
const RESEAL_PIN: &str = "471101";

/// A stand-in for the TPM (tests only): the "wrap" is the key XOR SHA-256(PIN), which is exactly what
/// crypto §8.3 forbids for real use (an offline PIN guess). It only exercises the daemon's glue.
struct FakeTpm;

impl FakeTpm {
    fn pad(pin: &SecretString) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(pin.expose_secret().as_bytes()).into()
    }
}

impl QuickUnlock for FakeTpm {
    fn available(&self) -> bool {
        true
    }
    fn wrap(&self, key: &LocalWrapKey, pin: &SecretString) -> Result<Vec<u8>, QuickUnlockError> {
        let pad = Self::pad(pin);
        let mut out: Vec<u8> = key
            .expose_secret()
            .iter()
            .zip(pad)
            .map(|(a, b)| a ^ b)
            .collect();
        out.extend(pad);
        Ok(out)
    }
    fn unwrap(&self, w: &[u8], pin: &SecretString) -> Result<LocalWrapKey, QuickUnlockError> {
        let pad = Self::pad(pin);
        if w[32..] != pad {
            return Err(QuickUnlockError::WrongPin);
        }
        let k: Vec<u8> = w[..32].iter().zip(pad).map(|(a, b)| a ^ b).collect();
        Ok(LocalWrapKey::from_secret(
            SecretArray::from_slice(&k).unwrap(),
        ))
    }
}

/// A boottime clock of a machine that booted when this was made (`CLOCK_BOOTTIME` starts at 0).
#[cfg(feature = "tpm")]
struct JustBooted(std::time::Instant);

#[cfg(feature = "tpm")]
impl Clock for JustBooted {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// The instance lock of `paths`. After [`Rig::stop`] it can stay taken for a moment: a test that
/// starts a process (swtpm) at the same time forks this one, and the child holds a copy of the lock's
/// descriptor until it execs.
async fn bind_after_stop(paths: &Paths) -> listen::Instance {
    for _ in 0..200 {
        match listen::bind(paths) {
            Err(listen::ListenError::AlreadyRunning(_)) => {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            r => return r.unwrap(),
        }
    }
    panic!("the instance lock stays taken")
}

struct Rig {
    client: Arc<IpcClient>,
    daemon: Arc<Daemon<DaemonBackend<UnixTransport>>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    tasks: Vec<JoinHandle<()>>,
    desktop_prompts: Arc<std::sync::atomic::AtomicUsize>,
    /// The daemon's socket (for extra connections).
    socket: std::path::PathBuf,
}

impl Rig {
    async fn start(
        dir: &Path,
        server: &DevServer,
        keys: Arc<SyntheticKeys>,
        quick: Arc<dyn QuickUnlock>,
    ) -> Self {
        Self::start_with(dir, server, keys, move |store| {
            (
                StoredP256Signers::new(store) as Arc<dyn SignerFactory>,
                quick,
            )
        })
        .await
    }

    async fn start_with(
        dir: &Path,
        server: &DevServer,
        keys: Arc<SyntheticKeys>,
        make: impl FnOnce(&Store) -> (Arc<dyn SignerFactory>, Arc<dyn QuickUnlock>),
    ) -> Self {
        Self::start_on_boot(dir, server, keys, OsRng.array::<16>().unwrap(), make).await
    }

    /// A daemon on `dir` as if the machine's `boot_id` were `boot_id` (a restart in the same boot
    /// reuses it; a reboot changes it).
    async fn start_on_boot(
        dir: &Path,
        server: &DevServer,
        keys: Arc<SyntheticKeys>,
        boot_id: [u8; 16],
        make: impl FnOnce(&Store) -> (Arc<dyn SignerFactory>, Arc<dyn QuickUnlock>),
    ) -> Self {
        Self::start_on_boot_clock(dir, server, keys, boot_id, make, Arc::new(BootClock)).await
    }

    /// [`Rig::start_on_boot`] with the daemon's boottime clock `clock` (a machine that has just
    /// booted: [`JustBooted`]).
    async fn start_on_boot_clock(
        dir: &Path,
        server: &DevServer,
        keys: Arc<SyntheticKeys>,
        boot_id: [u8; 16],
        make: impl FnOnce(&Store) -> (Arc<dyn SignerFactory>, Arc<dyn QuickUnlock>),
        clock: Arc<dyn Clock>,
    ) -> Self {
        let xdg = dir.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
        let paths = Paths::from_vars(|k| match k {
            "XDG_RUNTIME_DIR" => Some(xdg.clone().into_os_string()),
            "HOME" => Some(dir.as_os_str().to_owned()),
            _ => None,
        })
        .unwrap();
        let mut instance = bind_after_stop(&paths).await;
        let transport = UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default());
        let store = Store::new(paths.data_dir.clone(), paths.runtime_dir.clone());
        let (signers, quick) = make(&store);
        let backend = DaemonBackend::new(
            transport,
            store,
            BackendParts {
                signers,
                quick,
                keys,
            },
            boot_id,
        )
        .unwrap();
        let daemon = Arc::new(Daemon::new(backend, LockPolicy::default(), clock));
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
            IpcClient::connect(&paths.socket(), ClientKind::Cli)
                .await
                .unwrap(),
        );
        // The requesting connection answers its own prompts, as the CLI does in its terminal.
        let mut ev = client.events();
        let me = client.clone();
        let answerer = tokio::spawn(async move {
            while let Ok(e) = ev.recv().await {
                let Event::Prompt(p) = e else { continue };
                let answer = match p.kind {
                    PromptKind::SecurityKeyPin { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                    }
                    // An MP confirmation that offers the quick-unlock PIN (a key add after a
                    // PIN unlock that ends the record) gets one, as the owner would type it.
                    PromptKind::ConfirmMasterPassword {
                        offer_quick_pin: true,
                        ..
                    } => PromptAnswer::Unlock {
                        method: pvault_native::ipc::PromptUnlockMethod::MasterPassword,
                        secret: SecretField::from_str_copy(MP),
                        quick_unlock_pin: Some(SecretField::from_str_copy(RESEAL_PIN)),
                    },
                    PromptKind::Reauthenticate { .. }
                    | PromptKind::ConfirmMasterPassword { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(MP))
                    }
                    PromptKind::ConfirmFingerprint { fingerprint, .. } => {
                        assert_eq!(fingerprint.split(' ').next().unwrap().len(), 4);
                        PromptAnswer::Approve
                    }
                    // Another connection's release approval (shown to every UI): not ours.
                    PromptKind::TouchSecurityKey { .. } | PromptKind::ApproveRelease { .. } => {
                        continue;
                    }
                    other => panic!("unexpected prompt {other:?}"),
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
        // A desktop UI connected at the same time must see none of those prompts (they belong to
        // the other connection's requests), and can't answer them.
        let desktop = Arc::new(
            IpcClient::connect(&paths.socket(), ClientKind::Desktop)
                .await
                .unwrap(),
        );
        let mut dev = desktop.events();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen2 = seen.clone();
        let watcher = tokio::spawn(async move {
            while let Ok(e) = dev.recv().await {
                if let Event::Prompt(p) = e {
                    seen2.fetch_add(1, Ordering::SeqCst);
                    let r = desktop
                        .call(Request::AnswerPrompt {
                            prompt_id: p.prompt_id,
                            answer: PromptAnswer::Deny,
                        })
                        .await;
                    assert!(r.is_err());
                }
            }
        });
        Self {
            client,
            daemon,
            shutdown: Some(tx),
            tasks: vec![serve, answerer, watcher],
            desktop_prompts: seen,
            socket: paths.socket(),
        }
    }

    async fn call(&self, r: Request) -> Reply {
        self.client.call(r).await.unwrap()
    }

    async fn fail(&self, r: Request) -> ErrorCode {
        match self.client.call(r).await {
            Err(ClientError::Daemon(e)) => e.code,
            other => panic!("expected a daemon error, got {other:?}"),
        }
    }

    async fn state(&self) -> SessionState {
        match self.call(Request::Status).await {
            Reply::Status(s) => s.state,
            other => panic!("{other:?}"),
        }
    }

    async fn items(&self, include_trashed: bool) -> Vec<pvault_native::ipc::ItemSummary> {
        match self
            .call(Request::ListItems {
                filter: ItemFilter {
                    include_trashed,
                    ..ItemFilter::default()
                },
            })
            .await
        {
            Reply::Items(i) => i,
            other => panic!("{other:?}"),
        }
    }

    async fn reveal(&self, item: &str, field: &str) -> String {
        match self
            .call(Request::RevealField {
                item: item.into(),
                field: field.into(),
            })
            .await
        {
            Reply::Secret { value, .. } => value.expose_str().unwrap().to_owned(),
            other => panic!("{other:?}"),
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        for t in self.tasks.drain(..) {
            t.abort();
            // Wait until it's gone: the instance lock and socket go with the serve task.
            let _ = t.await;
        }
    }

    async fn status(&self) -> pvault_native::ipc::SessionStatus {
        match self.call(Request::Status).await {
            Reply::Status(s) => s,
            other => panic!("{other:?}"),
        }
    }
}

fn mp() -> SecretField {
    SecretField::from_str_copy(MP)
}

fn login(title: &str, pw: &str, fields_extra: Vec<FieldDraft>) -> ItemDraft {
    let mut fields = vec![
        FieldDraft {
            id: None,
            label: "Username".into(),
            kind: "username".into(),
            value: SecretField::from_str_copy("alex"),
            keep: false,
        },
        FieldDraft {
            id: None,
            label: "Password".into(),
            kind: "password".into(),
            value: SecretField::from_str_copy(pw),
            keep: false,
        },
    ];
    fields.extend(fields_extra);
    ItemDraft {
        kind: "login".into(),
        title: title.into(),
        fields,
        urls: vec!["https://mail.example.test/".into()],
        notes: None,
        favorite: false,
        keep_notes: false,
        sensitive: None,
        ..ItemDraft::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signup_unlock_items_enrol_revoke_over_ipc() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());

    // --- device A: sign-up -------------------------------------------------------------------
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys.clone(), Arc::new(FakeTpm)).await;
    assert_eq!(a.state().await, SessionState::NoAccount);
    // A weak MP is refused before anything is sent.
    assert_eq!(
        a.fail(Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(&token),
            username: "owner".into(),
            master_password: SecretField::from_str_copy("password1"),
            device_name: String::new(),
        })
        .await,
        ErrorCode::BadRequest
    );
    let Reply::Signup(p) = a
        .call(Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(&token),
            username: "owner".into(),
            master_password: mp(),
            device_name: String::new(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(p.step, SignupStep::AddSecurityKeys);
    assert!(p.mp_strength.unwrap() >= 3);
    for label in ["Keychain", "Safe"] {
        let Reply::Signup(p) = a
            .call(Request::SignupAddSecurityKey {
                label: label.into(),
            })
            .await
        else {
            panic!()
        };
        assert_eq!(p.keys.last().unwrap().label, label);
    }
    assert_eq!(keys.registrations.load(Ordering::SeqCst), 2);
    let Reply::RecoveryKit { kit, .. } = a.call(Request::SignupRecoveryKit).await else {
        panic!()
    };
    let kit = kit.expose_str().unwrap().to_owned();
    // A typo is caught before finishing and the flow survives it.
    let mut typo = kit.clone().into_bytes();
    let last = typo.len() - 1;
    typo[last] = if typo[last] == b'0' { b'1' } else { b'0' };
    assert_eq!(
        a.fail(Request::SignupConfirmRecoveryKit {
            check: SecretField::from_slice(&typo),
        })
        .await,
        ErrorCode::WrongCredentials
    );
    let Reply::Signup(p) = a
        .call(Request::SignupConfirmRecoveryKit {
            check: SecretField::from_str_copy(&kit.to_lowercase()),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(p.step, SignupStep::ReadyToFinish);
    let Reply::Status(s) = a.call(Request::SignupFinish).await else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
    assert_eq!(s.username.as_deref(), Some("owner"));
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].name, "Personal");
    let vault_id = vaults[0].id.clone();
    let Reply::SecurityKeys(k) = a.call(Request::ListSecurityKeys).await else {
        panic!()
    };
    assert_eq!(k.len(), 2);

    // --- lock, wrong MP, MP unlock ------------------------------------------------------------
    a.call(Request::Lock).await;
    assert_eq!(a.state().await, SessionState::LockedPendingMp);
    assert_eq!(
        a.fail(Request::ListItems {
            filter: ItemFilter::default()
        })
        .await,
        ErrorCode::Locked
    );
    assert_eq!(
        a.fail(Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(
                "orbit tundra pastel juniper wobble canvas 2"
            ),
        })
        .await,
        ErrorCode::WrongCredentials
    );
    // A daemon module waiting for the vault asks the UIs to unlock, then gets it.
    let mut ev = a.client.events();
    let d = a.daemon.clone();
    let waiter = tokio::spawn(async move {
        d.with_vault(
            "test module",
            std::time::Duration::from_secs(60),
            |v| async move { v.list_items(&ItemFilter::default()).await },
        )
        .await
    });
    loop {
        if let Event::UnlockRequested { reason } = ev.recv().await.unwrap() {
            assert_eq!(reason, "test module");
            break;
        }
    }
    let Reply::Status(s) = a
        .call(Request::UnlockWithPassword {
            master_password: mp(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
    assert!(waiter.await.unwrap().unwrap().is_empty());

    // --- items ------------------------------------------------------------------------------------
    let mut events = a.client.events();
    let Reply::ItemSaved {
        item: mail,
        revision,
    } = a
        .call(Request::CreateItem {
            vault: vault_id.clone(),
            draft: login(
                "Mail",
                "pw-mail-1",
                vec![FieldDraft {
                    id: None,
                    label: "Recovery PIN".into(),
                    kind: "hidden".into(),
                    value: SecretField::from_str_copy("8642"),
                    keep: false,
                }],
            ),
        })
        .await
    else {
        panic!()
    };
    assert!(revision >= 1);
    let Reply::ItemSaved { item: bank, .. } = a
        .call(Request::CreateItem {
            vault: vault_id.clone(),
            draft: login("Bank", "pw-bank-1", vec![]),
        })
        .await
    else {
        panic!()
    };
    let mut saw_change = false;
    while let Ok(e) = events.try_recv() {
        saw_change |= matches!(e, Event::ItemsChanged);
    }
    assert!(saw_change, "a write announces ItemsChanged");
    let list = a.items(false).await;
    assert_eq!(
        list.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(),
        ["Bank", "Mail"]
    );
    assert_eq!(list[1].subtitle.as_deref(), Some("alex"));
    let Reply::Item(view) = a.call(Request::GetItem { item: mail.clone() }).await else {
        panic!()
    };
    let pw = view.fields.iter().find(|f| f.id == "password").unwrap();
    assert!(pw.concealed && pw.value.is_none(), "no secret in GetItem");
    let pin_field = view
        .fields
        .iter()
        .find(|f| f.label == "Recovery PIN")
        .unwrap();
    assert!(pin_field.concealed);
    assert_eq!(a.reveal(&mail, "password").await, "pw-mail-1");
    assert_eq!(a.reveal(&mail, &pin_field.id).await, "8642");
    let Reply::Copy {
        clear_after_seconds,
        ..
    } = a
        .call(Request::CopyField {
            item: mail.clone(),
            field: "username".into(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(clear_after_seconds, 30);
    // Update from the opened revision: new password, custom field kept by its id.
    let Reply::ItemSaved { revision: rev2, .. } = a
        .call(Request::UpdateItem {
            item: mail.clone(),
            base_revision: view.summary.revision,
            draft: login(
                "Mail (work)",
                "pw-mail-2",
                vec![FieldDraft {
                    id: Some(pin_field.id.clone()),
                    label: "Recovery PIN".into(),
                    kind: "hidden".into(),
                    value: SecretField::from_str_copy("8642"),
                    keep: false,
                }],
            ),
        })
        .await
    else {
        panic!()
    };
    assert!(rev2 > view.summary.revision);
    assert_eq!(a.reveal(&mail, "password").await, "pw-mail-2");
    assert_eq!(a.reveal(&mail, &pin_field.id).await, "8642");
    // A base revision this daemon never opened is a conflict, not a silent overwrite.
    assert_eq!(
        a.fail(Request::UpdateItem {
            item: mail.clone(),
            base_revision: 999,
            draft: login("X", "x", vec![]),
        })
        .await,
        ErrorCode::Conflict
    );
    // A sensitive login with an OTP: reveal and OTP ask for the MP again (answered by the CLI's
    // own connection), and a wrong MP is refused.
    let mut d = login(
        "Broker",
        "pw-broker",
        vec![FieldDraft {
            id: None,
            label: "OTP".into(),
            kind: "otp".into(),
            value: SecretField::from_str_copy(
                "otpauth://totp/Broker:alex?secret=JBSWY3DPEHPK3PXP&issuer=Broker",
            ),
            keep: false,
        }],
    );
    d.sensitive = Some(true);
    let Reply::ItemSaved { item: broker, .. } = a
        .call(Request::CreateItem {
            vault: vault_id.clone(),
            draft: d,
        })
        .await
    else {
        panic!()
    };
    let mut ev = a.client.events();
    assert_eq!(a.reveal(&broker, "password").await, "pw-broker");
    let mut reauths = 0;
    while let Ok(e) = ev.try_recv() {
        if let Event::Prompt(p) = e {
            reauths += usize::from(matches!(p.kind, PromptKind::Reauthenticate { .. }));
        }
    }
    assert_eq!(reauths, 1);
    let Reply::Otp {
        code,
        period_seconds,
        ..
    } = a
        .call(Request::Otp {
            item: broker.clone(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!((code.len(), period_seconds), (6, 30));
    // Codes, never seeds (D112): revealing or copying the stored `otp` is refused, before the D24
    // prompt (none is raised).
    let mut ev = a.client.events();
    for r in [
        Request::RevealField {
            item: broker.clone(),
            field: "otp".into(),
        },
        Request::CopyField {
            item: broker.clone(),
            field: "otp".into(),
        },
    ] {
        assert_eq!(a.fail(r).await, ErrorCode::BadRequest);
    }
    while let Ok(e) = ev.try_recv() {
        assert!(
            !matches!(e, Event::Prompt(_)),
            "no prompt for a refused seed"
        );
    }
    assert!(
        a.items(false)
            .await
            .iter()
            .any(|i| i.id == broker && i.sensitive)
    );
    a.call(Request::TrashItem { item: broker }).await;
    a.call(Request::TrashItem { item: bank.clone() }).await;
    assert_eq!(a.items(false).await.len(), 1);
    let all = a.items(true).await;
    assert!(all.iter().any(|i| i.id == bank && i.trashed));
    let Reply::Generated { value, .. } = a
        .call(Request::Generate {
            options: Default::default(),
        })
        .await
    else {
        panic!()
    };
    assert!(value.len() >= 20);
    let Reply::ForkFingerprint {
        fingerprint: fp_a, ..
    } = a.call(Request::ForkFingerprint).await
    else {
        panic!()
    };

    // --- quick unlock (crypto §8.3 glue, with a stand-in TPM) -----------------------------------
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    a.call(Request::Lock).await;
    let Reply::Status(s) = a.call(Request::Status).await else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Locked);
    assert!(s.quick_unlock_available);
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("000000"),
        })
        .await,
        ErrorCode::WrongCredentials
    );
    // The right PIN opens the local blob (KEK unsealed, device key opened) and the server accepts:
    // this device's key is P-256 (the TPM stand-in), the only Linux key the server allows quick
    // unlock for (api.md §4.6). A software key gets none at all
    // (`a_software_device_key_gets_no_quick_unlock`).
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(a.reveal(&mail, "password").await, "pw-mail-2");
    // An MP change checks the current MP locally first.
    assert_eq!(
        a.fail(Request::ChangeMasterPassword {
            current: SecretField::from_str_copy("abacus zoom abdomen fiddle gravy nutmeg wrong"),
            new: SecretField::from_str_copy("abacus zoom abdomen fiddle gravy nutmeg uptown"),
        })
        .await,
        ErrorCode::WrongCredentials
    );

    // --- device B enrols --------------------------------------------------------------------------
    let b_dir = tmp.path().join("b");
    std::fs::create_dir(&b_dir).unwrap();
    let b = Rig::start(&b_dir, &server, keys.clone(), Arc::new(NoQuickUnlock)).await;
    keys.plug(1);
    let Reply::Enrol(e) = b
        .call(Request::EnrolStart {
            software_key: false,
            username: "owner".into(),
            master_password: mp(),
            device_name: "Second".into(),
        })
        .await
    else {
        panic!()
    };
    assert!(e.needs_security_key && e.fingerprint.is_some());
    let Reply::Status(s) = b.call(Request::EnrolFinish).await else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
    // D105 (h), crypto §5.3: the enrolment's result carries the head this fresh device verified
    // first (the writer named from the device list); no other status does.
    let head = s.first_head.expect("the first verified head");
    assert!(head.seq >= 1 && head.created_at_ms > 0, "{head:?}");
    assert_eq!(head.user_key_epoch, 1);
    let Reply::Devices(devices) = b.call(Request::ListDevices).await else {
        panic!()
    };
    let writer = devices.iter().find(|d| !d.current).unwrap();
    assert_eq!(head.writer_device, writer.name);
    let Reply::Status(later) = b.call(Request::Status).await else {
        panic!()
    };
    assert_eq!(later.first_head, None);
    let seen = b.items(false).await;
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].title, "Mail (work)");
    assert_eq!(b.reveal(&seen[0].id, "password").await, "pw-mail-2");
    a.call(Request::Sync).await;
    let Reply::ForkFingerprint {
        fingerprint: fp_b, ..
    } = b.call(Request::ForkFingerprint).await
    else {
        panic!()
    };
    let Reply::ForkFingerprint {
        fingerprint: fp_a2, ..
    } = a.call(Request::ForkFingerprint).await
    else {
        panic!()
    };
    assert_eq!(fp_a2, fp_b, "two synced devices show the same head");
    let _ = fp_a;

    // --- A revokes B with a step-up -----------------------------------------------------------------
    let Reply::Devices(devs) = a.call(Request::ListDevices).await else {
        panic!()
    };
    assert_eq!(devs.len(), 2);
    let other = devs.iter().find(|d| !d.current).unwrap();
    assert_eq!(other.name, "Second");
    let before = keys.assertions.load(Ordering::SeqCst);
    a.call(Request::RevokeDevice {
        device_id: other.id.clone(),
    })
    .await;
    assert_eq!(
        keys.assertions.load(Ordering::SeqCst),
        before + 1,
        "revoking another device took one key touch"
    );
    let Reply::Devices(devs) = a.call(Request::ListDevices).await else {
        panic!()
    };
    // Revoked devices stay in the list, marked (api.md §4.10).
    assert_eq!(devs.len(), 2);
    assert!(
        devs.iter()
            .find(|d| !d.current)
            .unwrap()
            .revoked_ms
            .is_some()
    );
    // B finds out at its next sync and locks.
    let code = b.fail(Request::Sync).await;
    assert_eq!(code, ErrorCode::Server);
    assert_ne!(b.state().await, SessionState::Unlocked);
    // B's daemon module API: nothing to hand out any more.
    assert!(b.daemon.vault().is_none());
    assert!(a.daemon.vault().is_some());

    assert_eq!(a.desktop_prompts.load(Ordering::SeqCst), 0);
    assert_eq!(b.desktop_prompts.load(Ordering::SeqCst), 0);
    a.stop().await;
    b.stop().await;
    server.stop().await;
}

/// Starts a server with a fresh setup token: `(server, token)`.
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

/// Sign-up through IPC (two keys, kit typed back).
async fn signup(a: &Rig, token: &str) {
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

/// Owner bug 2026-11-30: after a PIN unlock (an `unlock` session, no `AuthKey`), adding a key
/// asked for the key PIN and touches and then failed with "The master password is required this
/// time." with nowhere to type it. Now the daemon asks for the master password first, runs the
/// bound add (D88) on that login's `mp` session and ends it; the vault stays PIN-unlocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adding_a_key_after_a_pin_unlock_asks_for_the_master_password() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys.clone(), Arc::new(FakeTpm)).await;
    signup(&a, &token).await;
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);

    let mut ev = a.client.events();
    let mp_prompts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pin_for = Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
    let seen = mp_prompts.clone();
    let pins = pin_for.clone();
    let watch = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            match p.kind {
                PromptKind::ConfirmMasterPassword {
                    offer_quick_pin, ..
                } => {
                    assert!(!offer_quick_pin, "this boot's record outlives the login");
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                PromptKind::SecurityKeyPin { purpose, .. } => pins.lock().unwrap().push(purpose),
                _ => {}
            }
        }
    });
    // The new key registers; the step-up comes from the first key (still plugged in).
    keys.plug(0);
    keys.keep_plugged.store(true, Ordering::SeqCst);
    let Reply::SecurityKeys(k) = a
        .call(Request::AddSecurityKey {
            label: "Spare".into(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(k.len(), 3, "{k:?}");
    assert!(k.iter().any(|k| k.label == "Spare"));
    assert_eq!(
        mp_prompts.load(Ordering::SeqCst),
        1,
        "asked for the master password once"
    );
    // Each PIN prompt says which key: the new one, then one already on the account.
    {
        let pins = pin_for.lock().unwrap();
        assert_eq!(pins.len(), 2, "{pins:?}");
        assert!(
            pins[0].as_deref().is_some_and(|p| p.contains("NEW")),
            "{pins:?}"
        );
        assert!(
            pins[1].as_deref().is_some_and(|p| p.contains("ALREADY")),
            "{pins:?}"
        );
    }
    // Still the PIN unlock: the vault's own session is unchanged and works.
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.call(Request::Sync).await;

    // After an MP unlock nothing extra is asked.
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    let Reply::SecurityKeys(k) = a
        .call(Request::AddSecurityKey {
            label: "Drawer".into(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(k.len(), 4);
    assert_eq!(mp_prompts.load(Ordering::SeqCst), 1);
    watch.abort();
    a.stop().await;
    server.stop().await;
}

/// The second half of the owner bug of 2026-11-30: with D64 on, a PIN unlock after a reboot uses
/// the record of an earlier boot, which the key add's MP login ends (its `boot_marker` is no longer
/// the server's). The MP prompt then offers the PIN too, and the PIN typed there seals a new
/// record, so the PIN keeps working after the next lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_add_after_a_reboot_pin_unlock_reseals_the_pin_typed_with_the_mp() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let persist = d.data("quick-unlock.persist");
    let pin = || SecretField::from_str_copy(RESEAL_PIN);
    let boot = || OsRng.array::<16>().unwrap();

    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::EnableQuickUnlock { pin: pin() }).await;
    a.call(survives_with_pin(RESEAL_PIN)).await;
    assert!(persist.is_file());
    a.stop().await;

    d.reboot();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    a.call(Request::QuickUnlock { pin: pin() }).await;
    assert_eq!(a.state().await, SessionState::Unlocked);

    let mut ev = a.client.events();
    let offered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let o = offered.clone();
    let watch = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            if let Event::Prompt(p) = e
                && let PromptKind::ConfirmMasterPassword {
                    offer_quick_pin, ..
                } = p.kind
            {
                o.store(offer_quick_pin, Ordering::SeqCst);
            }
        }
    });
    keys.plug(0);
    keys.keep_plugged.store(true, Ordering::SeqCst);
    let Reply::SecurityKeys(k) = a
        .call(Request::AddSecurityKey {
            label: "Spare".into(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(k.len(), 3);
    assert!(
        offered.load(Ordering::SeqCst),
        "the MP prompt offered the PIN"
    );
    assert!(persist.is_file(), "a new record from the login");
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock { pin: pin() }).await;
    assert_eq!(
        a.state().await,
        SessionState::Unlocked,
        "the PIN still unlocks after the key add"
    );
    watch.abort();
    a.stop().await;
    server.stop().await;
}

/// The TPM device key and TPM quick unlock behind the daemon, on a private swtpm (skipped without
/// one: `PVAULT_SWTPM` or `swtpm` on `PATH`).
#[cfg(feature = "tpm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tpm_device_key_and_quick_unlock_over_ipc() {
    use pvault_daemon::backend::tpm::{PlatformSigners, TpmQuickUnlock};
    use pvault_native::tpm::TpmTarget;
    let Some(swtpm) = swtpm::start() else {
        eprintln!("skipped: no swtpm");
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let target = TpmTarget::Tcti(swtpm.tcti.clone());
    let t2 = target.clone();
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys, boot, move |store| {
        (
            Arc::new(PlatformSigners::new(Some(t2.clone()), store.clone()))
                as Arc<dyn SignerFactory>,
            Arc::new(TpmQuickUnlock::new(t2)) as Arc<dyn QuickUnlock>,
        )
    })
    .await;
    signup(&a, &token).await;
    assert!(
        a_dir.join(".local/share/pvault/device-key.tpm").is_file(),
        "TPM key blob stored once the server accepted the device"
    );
    let Reply::Devices(d) = a.call(Request::ListDevices).await else {
        panic!()
    };
    assert_eq!(d.len(), 1);
    // Lock and unlock: the login signature comes from the TPM key loaded from the blob.
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    // PIN rules, then seal; the TPM unseals with the right PIN only.
    assert_eq!(
        a.fail(Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy("123"),
        })
        .await,
        ErrorCode::BadRequest
    );
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("135792"),
    })
    .await;
    a.call(Request::Lock).await;
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("000000"),
        })
        .await,
        ErrorCode::WrongCredentials
    );
    // The right PIN unseals KEK; the device key is the TPM's P-256 one, so the server allows the
    // quick unlock (api.md §4.6: linux with a P-256 key).
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("135792"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    let _ = target;
    a.stop().await;

    // A daemon restart in the same boot: the PIN still unlocks, for real (the server sees the same
    // `boot_marker`, api.md §4.6). A reboot (new `boot_id`) needs the MP.
    let tpm_parts = |t: TpmTarget| {
        move |store: &Store| {
            (
                Arc::new(PlatformSigners::new(Some(t.clone()), store.clone()))
                    as Arc<dyn SignerFactory>,
                Arc::new(TpmQuickUnlock::new(t)) as Arc<dyn QuickUnlock>,
            )
        }
    };
    let keys = Arc::new(SyntheticKeys::default());
    let a = Rig::start_on_boot(
        &a_dir,
        &server,
        keys.clone(),
        boot,
        tpm_parts(target.clone()),
    )
    .await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::Locked);
    assert!(s.quick_unlock_available);
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("135792"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.stop().await;
    let a = Rig::start_on_boot(
        &a_dir,
        &server,
        keys,
        OsRng.array::<16>().unwrap(),
        tpm_parts(target),
    )
    .await;
    assert_eq!(a.state().await, SessionState::LockedPendingMp);
    a.stop().await;
    server.stop().await;
}

/// Owner bug 2026-11-18, end to end on a swtpm (skipped without one): with D64 on, after a reboot
/// the daemon (on a freshly booted machine's clock) offers the PIN and the PIN unlocks for real;
/// a master-password unlock with the PIN seals a new record from that login, so the PIN keeps
/// working after a lock; one without the PIN ends the old record (its marker is no longer the
/// server's) and the status then asks for the PIN with the master password.
#[cfg(feature = "tpm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d64_pin_keeps_working_across_reboots_mp_unlocks_and_locks() {
    use pvault_daemon::backend::tpm::{PlatformSigners, TpmQuickUnlock};
    use pvault_native::tpm::TpmTarget;
    let Some(swtpm) = swtpm::start() else {
        eprintln!("skipped: no swtpm");
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let persist = d.data("quick-unlock.persist");
    let ppins = d.data("quick-unlock.persist.pins");
    let target = TpmTarget::Tcti(swtpm.tcti.clone());
    let tpm_parts = |t: TpmTarget| {
        move |store: &Store| {
            (
                Arc::new(PlatformSigners::new(Some(t.clone()), store.clone()))
                    as Arc<dyn SignerFactory>,
                Arc::new(TpmQuickUnlock::new(t)) as Arc<dyn QuickUnlock>,
            )
        }
    };
    let pin = || SecretField::from_str_copy("135792");
    let boot = || OsRng.array::<16>().unwrap();
    let start = |boot_id: [u8; 16]| {
        Rig::start_on_boot_clock(
            &d.dir,
            &server,
            keys.clone(),
            boot_id,
            tpm_parts(target.clone()),
            Arc::new(JustBooted(std::time::Instant::now())),
        )
    };

    // Boot 1: sign up, turn D64 on with the PIN: the persistent record is sealed now.
    let a = start(boot()).await;
    signup(&a, &token).await;
    // A real MP login first: the sign-up stores no `boot_marker` at the server (as in the test
    // above).
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::EnableQuickUnlock { pin: pin() }).await;
    a.call(survives_with_pin("135792")).await;
    assert!(persist.is_file() && ppins.is_file());
    a.stop().await;

    // Boot 2, the daemon a moment after the boot: the PIN is offered and unlocks for real.
    d.reboot();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let a = start(boot()).await;
    let s = a.status().await;
    assert_eq!(
        s.state,
        SessionState::Locked,
        "the PIN works after a restart"
    );
    assert!(s.quick_unlock_available && s.mp_required_in_seconds.is_some());
    assert!(
        s.quick_unlock_pin_wanted,
        "an MP unlock now would end this record: it asks for the PIN too"
    );
    a.call(Request::QuickUnlock { pin: pin() }).await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.call(Request::Lock).await;
    assert_eq!(
        a.state().await,
        SessionState::Locked,
        "a lock keeps the PIN"
    );

    // The owner picks the master password, with the PIN: a new record from that login.
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: pin(),
    })
    .await;
    assert!(persist.is_file());
    a.call(Request::Lock).await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::Locked);
    assert!(
        !s.quick_unlock_pin_wanted,
        "this boot's login: an MP unlock keeps it"
    );
    a.call(Request::QuickUnlock { pin: pin() }).await;
    assert_eq!(
        a.state().await,
        SessionState::Unlocked,
        "the PIN after an MP unlock"
    );
    a.stop().await;

    // Boot 3: the PIN again; then an MP unlock without the PIN ends the record (logged), and the
    // status asks for the PIN with the next MP unlock.
    d.reboot();
    let a = start(boot()).await;
    assert_eq!(a.state().await, SessionState::Locked);
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert!(
        !persist.exists(),
        "the old boot's record can't pass the server's check"
    );
    a.call(Request::Lock).await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::LockedPendingMp);
    assert!(s.quick_unlock_enabled && s.quick_unlock_pin_wanted);
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: pin(),
    })
    .await;
    assert!(persist.is_file());
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock { pin: pin() }).await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.stop().await;
    server.stop().await;
}

fn fd(id: Option<&str>, kind: &str, value: &str) -> FieldDraft {
    FieldDraft {
        id: id.map(Into::into),
        label: kind.into(),
        kind: kind.into(),
        value: SecretField::from_str_copy(value),
        keep: false,
    }
}

fn kept(id: &str) -> FieldDraft {
    FieldDraft {
        keep: true,
        ..fd(Some(id), id, "")
    }
}

fn typed(kind: &str, title: &str, fields: Vec<FieldDraft>) -> ItemDraft {
    ItemDraft {
        kind: kind.into(),
        title: title.into(),
        fields,
        ..ItemDraft::default()
    }
}

impl Rig {
    async fn item(&self, id: &str) -> pvault_native::ipc::ItemView {
        match self.call(Request::GetItem { item: id.into() }).await {
            Reply::Item(v) => v,
            other => panic!("{other:?}"),
        }
    }

    async fn saved(&self, r: Request) -> (String, u64) {
        match self.call(r).await {
            Reply::ItemSaved { item, revision } => (item, revision),
            other => panic!("{other:?}"),
        }
    }
}

/// The desktop item screens' requests against the real backend: password history, attachments
/// (with progress to the requesting connection only), card / identity / ssh items, purge, an
/// import with a resolved conflict, head fingerprints, and the clipboard time from the policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn item_screens_over_ipc() {
    use pvault_native::ipc::{
        ImportChoice, ImportFormat, ImportResolution, PromptAudience, UrlEntryView, kinds,
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys, Arc::new(NoQuickUnlock)).await;
    signup(&a, &token).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let vault = vaults[0].id.clone();

    // --- password history -----------------------------------------------------------------
    let mut d = login("Mail", "pw-old-1", vec![]);
    d.tags = Some(vec!["work".into()]);
    d.url_entries = Some(vec![UrlEntryView {
        value: "https://mail.example.test/".into(),
        mode: "domain".into(),
        cert_sha256: vec![],
    }]);
    let (mail, rev) = a
        .saved(Request::CreateItem {
            vault: vault.clone(),
            draft: d,
        })
        .await;
    let mut d = login("Mail", "pw-new-2", vec![]);
    d.fields[0] = kept("username");
    // `url_entries: None` keeps the stored rule of a value already there.
    a.saved(Request::UpdateItem {
        item: mail.clone(),
        base_revision: rev,
        draft: d,
    })
    .await;
    let s = a.item(&mail).await.summary;
    assert_eq!(s.tags, ["work"]);
    assert_eq!(s.url_entries[0].mode, "domain");
    assert!(s.updated_ms > 0);
    let Reply::PasswordHistory(h) = a
        .call(Request::PasswordHistory { item: mail.clone() })
        .await
    else {
        panic!()
    };
    assert_eq!(h.len(), 1);
    assert_eq!((h[0].index, h[0].reason.as_str()), (0, "edited"));
    assert_eq!(h[0].via.as_deref(), Some("manual"));
    let Reply::Secret {
        value,
        clear_after_seconds,
    } = a
        .call(Request::RevealHistoryPassword {
            item: mail.clone(),
            index: 0,
        })
        .await
    else {
        panic!()
    };
    assert_eq!(value.expose_str(), Some("pw-old-1"));
    assert_eq!(clear_after_seconds, 30, "the lock policy's clipboard time");
    assert_eq!(
        a.fail(Request::RevealHistoryPassword {
            item: mail.clone(),
            index: 5,
        })
        .await,
        ErrorCode::NotFound
    );
    let Reply::Generated {
        clear_after_seconds,
        ..
    } = a
        .call(Request::Generate {
            options: Default::default(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(clear_after_seconds, 30);

    // --- attachments ----------------------------------------------------------------------
    let files = tmp.path().join("files");
    std::fs::create_dir(&files).unwrap();
    let src = files.join("scan.pdf");
    let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &content).unwrap();
    let other = IpcClient::connect(&a.socket, ClientKind::Desktop)
        .await
        .unwrap();
    let mut other_ev = other.events();
    let mut ev = a.client.events();
    let (_, _) = a
        .saved(Request::AddAttachment {
            item: mail.clone(),
            path: src.display().to_string(),
            transfer_id: 7,
        })
        .await;
    let mut progress = Vec::new();
    // Events travel on their own stream: wait (bounded) for both progress events instead of
    // assuming they arrived before the reply.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while progress.len() < 2 {
        let Ok(Ok(e)) = tokio::time::timeout_at(deadline, ev.recv()).await else {
            break;
        };
        if let Event::AttachmentProgress {
            transfer_id,
            done,
            total,
            audience,
        } = e
        {
            assert!(matches!(audience, PromptAudience::Connection(_)));
            progress.push((transfer_id, done, total));
        }
    }
    let n = content.len() as u64;
    assert_eq!(progress, [(7, 0, n), (7, n, n)]);
    while let Ok(e) = other_ev.try_recv() {
        assert!(
            !matches!(e, Event::AttachmentProgress { .. }),
            "progress goes to the requesting connection only"
        );
    }
    let v = a.item(&mail).await;
    assert_eq!(v.summary.attachment_count, 1);
    assert_eq!(v.attachments.len(), 1);
    let att = v.attachments[0].clone();
    assert_eq!((att.name.as_str(), att.size), ("scan.pdf", n));
    assert_eq!(att.mime.as_deref(), Some("application/pdf"));
    assert!(att.added_ms > 0);
    let out = files.join("saved.pdf");
    let save = |path: &Path| Request::SaveAttachment {
        item: mail.clone(),
        attachment: att.id.clone(),
        path: path.display().to_string(),
        transfer_id: 8,
    };
    assert!(matches!(a.call(save(&out)).await, Reply::Ok));
    assert_eq!(std::fs::read(&out).unwrap(), content);
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // Never over an existing file, never through a symlink.
    assert_eq!(a.fail(save(&out)).await, ErrorCode::BadRequest);
    let link = files.join("link.pdf");
    std::os::unix::fs::symlink(files.join("elsewhere.pdf"), &link).unwrap();
    assert_eq!(a.fail(save(&link)).await, ErrorCode::BadRequest);
    assert!(!files.join("elsewhere.pdf").exists());
    a.saved(Request::RemoveAttachment {
        item: mail.clone(),
        attachment: att.id.clone(),
    })
    .await;
    let v = a.item(&mail).await;
    assert!(v.attachments.is_empty());
    assert_eq!(v.summary.attachment_count, 0);

    // --- card / identity / ssh key round trips ---------------------------------------------
    let (card, rev) = a
        .saved(Request::CreateItem {
            vault: vault.clone(),
            draft: typed(
                kinds::CARD,
                "Visa",
                vec![
                    fd(None, kinds::CARD_HOLDER, "I. Test"),
                    fd(None, kinds::CARD_NUMBER, "4111111111111234"),
                    fd(None, kinds::CARD_EXP_MONTH, "4"),
                    fd(None, kinds::CARD_CVV, "321"),
                ],
            ),
        })
        .await;
    let v = a.item(&card).await;
    assert_eq!(v.summary.subtitle.as_deref(), Some("Visa •••• 1234"));
    let number = v
        .fields
        .iter()
        .find(|f| f.id == kinds::CARD_NUMBER)
        .unwrap();
    assert!(number.concealed && number.value.is_none());
    assert_eq!(a.reveal(&card, kinds::CARD_CVV).await, "321");
    let mut d = typed(
        kinds::CARD,
        "Visa",
        vec![
            kept(kinds::CARD_HOLDER),
            kept(kinds::CARD_NUMBER),
            fd(Some(kinds::CARD_EXP_MONTH), kinds::CARD_EXP_MONTH, "11"),
        ],
    );
    d.tags = Some(vec!["cards".into()]);
    a.saved(Request::UpdateItem {
        item: card.clone(),
        base_revision: rev,
        draft: d,
    })
    .await;
    assert_eq!(
        a.reveal(&card, kinds::CARD_NUMBER).await,
        "4111111111111234"
    );
    assert_eq!(a.reveal(&card, kinds::CARD_EXP_MONTH).await, "11");
    assert_eq!(
        a.fail(Request::RevealField {
            item: card.clone(),
            field: kinds::CARD_CVV.into(),
        })
        .await,
        ErrorCode::NotFound
    );

    let (person, rev) = a
        .saved(Request::CreateItem {
            vault: vault.clone(),
            draft: typed(
                kinds::IDENTITY,
                "Me",
                vec![
                    fd(None, kinds::ID_GIVEN_NAME, "Ada"),
                    fd(None, kinds::ID_FAMILY_NAME, "Test"),
                    fd(None, kinds::ID_EMAIL, "ada@example.test"),
                    fd(None, kinds::ID_EMAIL, "ada2@example.test"),
                    fd(None, kinds::ID_PASSPORT_NO, "P123"),
                ],
            ),
        })
        .await;
    let v = a.item(&person).await;
    assert_eq!(v.summary.subtitle.as_deref(), Some("Ada Test"));
    assert!(v.fields.iter().any(|f| f.id == "email:1"));
    assert_eq!(a.reveal(&person, "email:1").await, "ada2@example.test");
    a.saved(Request::UpdateItem {
        item: person.clone(),
        base_revision: rev,
        draft: typed(
            kinds::IDENTITY,
            "Me",
            vec![
                kept(kinds::ID_GIVEN_NAME),
                kept("email:1"),
                fd(None, kinds::ID_PHONE, "+48 600 000 000"),
            ],
        ),
    })
    .await;
    assert_eq!(
        a.reveal(&person, kinds::ID_EMAIL).await,
        "ada2@example.test"
    );
    assert_eq!(a.reveal(&person, kinds::ID_PHONE).await, "+48 600 000 000");
    assert_eq!(
        a.fail(Request::RevealField {
            item: person.clone(),
            field: kinds::ID_PASSPORT_NO.into(),
        })
        .await,
        ErrorCode::NotFound
    );

    let mut key = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[9; 32]));
    key.set_comment("synthetic@test");
    let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string();
    let (ssh, rev) = a
        .saved(Request::CreateItem {
            vault: vault.clone(),
            draft: typed(
                kinds::SSH_KEY,
                "Deploy key",
                vec![fd(None, kinds::SSH_PRIVATE_KEY, &pem)],
            ),
        })
        .await;
    let v = a.item(&ssh).await;
    let fp = key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    assert_eq!(v.summary.subtitle.as_deref(), Some(fp.as_str()));
    let shown = |id: &str| {
        v.fields
            .iter()
            .find(|f| f.id == id)
            .and_then(|f| f.value.clone())
    };
    assert_eq!(shown(kinds::SSH_KEY_TYPE).as_deref(), Some("ssh-ed25519"));
    assert_eq!(shown(kinds::SSH_COMMENT).as_deref(), Some("synthetic@test"));
    assert_eq!(shown(kinds::SSH_AGENT_CONFIRM).as_deref(), Some("each_use"));
    // Edit the way the desktop does: every shown field sent back, the key kept.
    a.saved(Request::UpdateItem {
        item: ssh.clone(),
        base_revision: rev,
        draft: typed(
            kinds::SSH_KEY,
            "Deploy key",
            vec![
                kept(kinds::SSH_PRIVATE_KEY),
                fd(
                    Some(kinds::SSH_PUBLIC_KEY),
                    kinds::SSH_PUBLIC_KEY,
                    "ignored",
                ),
                fd(Some(kinds::SSH_COMMENT), kinds::SSH_COMMENT, "renamed"),
                fd(
                    Some(kinds::SSH_AGENT_CONFIRM),
                    kinds::SSH_AGENT_CONFIRM,
                    "per_session",
                ),
            ],
        ),
    })
    .await;
    assert_eq!(a.reveal(&ssh, kinds::SSH_FINGERPRINT).await, fp);
    assert_eq!(a.reveal(&ssh, kinds::SSH_COMMENT).await, "renamed");
    assert_eq!(
        a.reveal(&ssh, kinds::SSH_AGENT_CONFIRM).await,
        "per_session"
    );
    assert_eq!(
        a.reveal(&ssh, kinds::SSH_PRIVATE_KEY).await.trim(),
        pem.trim()
    );

    // --- purge ----------------------------------------------------------------------------
    assert_eq!(
        a.fail(Request::DeleteItem { item: card.clone() }).await,
        ErrorCode::BadRequest,
        "only from the trash"
    );
    a.call(Request::TrashItem { item: card.clone() }).await;
    assert!(matches!(
        a.call(Request::DeleteItem { item: card.clone() }).await,
        Reply::Ok
    ));
    assert!(a.items(true).await.iter().all(|i| i.id != card));
    assert_eq!(
        a.fail(Request::GetItem { item: card.clone() }).await,
        ErrorCode::NotFound
    );

    // --- import: plan → resolve → apply ----------------------------------------------------
    let csv = files.join("edge.csv");
    std::fs::write(
        &csv,
        "name,url,username,password,note,extra\n\
         Mail,https://mail.example.test/,alex,pw-imported-3,,x\n\
         Shop,https://shop.example.test/,alex,pw-shop,a note,x\n\
         Passkey,https://pk.example.test/,alex,,,x\n",
    )
    .unwrap();
    let Reply::ImportPlan(plan) = a
        .call(Request::ImportPlan {
            format: ImportFormat::EdgeCsv,
            path: csv.display().to_string(),
            vault: vault.clone(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(plan.rows, 3);
    assert_eq!(plan.extra_columns, ["extra"]);
    assert_eq!(plan.not_imported.len(), 1);
    assert_eq!(plan.not_imported[0].row, 4);
    let conflict = plan
        .entries
        .iter()
        .find(|e| e.action == "conflict")
        .unwrap();
    assert_eq!(conflict.vault_item.as_deref(), Some(mail.as_str()));
    assert_eq!(conflict.vault_item_title.as_deref(), Some("Mail"));
    assert_eq!(conflict.resolution, Some(ImportResolution::KeepVault));
    assert!(conflict.password_present);
    let shop = plan.entries.iter().find(|e| e.action == "create").unwrap();
    assert!(shop.has_notes);
    assert_eq!(shop.rows, [3]);
    // A choice for an entry that isn't a conflict is refused, and changes nothing.
    assert_eq!(
        a.fail(Request::ImportResolve {
            plan_id: plan.plan_id,
            choices: vec![ImportChoice {
                index: shop.index,
                resolution: ImportResolution::Replace,
                add_urls: false,
            }],
        })
        .await,
        ErrorCode::BadRequest
    );
    let Reply::ImportPlan(resolved) = a
        .call(Request::ImportResolve {
            plan_id: plan.plan_id,
            choices: vec![ImportChoice {
                index: conflict.index,
                resolution: ImportResolution::Replace,
                add_urls: false,
            }],
        })
        .await
    else {
        panic!()
    };
    assert_eq!(
        resolved.entries[conflict.index as usize].resolution,
        Some(ImportResolution::Replace)
    );
    let Reply::ImportApplied {
        created,
        updated,
        skipped,
    } = a
        .call(Request::ImportApply {
            plan_id: plan.plan_id,
            skip: vec![],
        })
        .await
    else {
        panic!()
    };
    assert_eq!((created, updated, skipped), (1, 1, 1));
    assert_eq!(a.reveal(&mail, "password").await, "pw-imported-3");
    let Reply::PasswordHistory(h) = a
        .call(Request::PasswordHistory { item: mail.clone() })
        .await
    else {
        panic!()
    };
    assert_eq!(h[0].reason, "imported_conflict");
    assert!(a.items(false).await.iter().any(|i| i.title == "Shop"));

    // --- import, format from the header (D117) -----------------------------------------------
    let csv = files.join("bitwarden.csv");
    std::fs::write(
        &csv,
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
         Work,1,login,Forge,,pin: 0000,0,\"https://forge.example.test/,https://git.example.test/\",alex,pw-forge,\n\
         ,,note,Memo,text,a: b,0,,,,\n",
    )
    .unwrap();
    let plan_req = |format| Request::ImportPlan {
        format,
        path: csv.display().to_string(),
        vault: vault.clone(),
    };
    assert_eq!(
        a.fail(plan_req(ImportFormat::KeePassXcCsv)).await,
        ErrorCode::BadRequest
    );
    assert_eq!(
        a.fail(plan_req(ImportFormat::Unknown)).await,
        ErrorCode::BadRequest
    );
    let Reply::ImportPlan(plan) = a.call(plan_req(ImportFormat::Auto)).await else {
        panic!()
    };
    assert_eq!(plan.format, ImportFormat::BitwardenCsv);
    assert!(plan.extra_columns.iter().any(|c| c == "folder"));
    assert_eq!(plan.entries.len(), 1);
    assert!(plan.entries[0].has_fields && !plan.entries[0].archived);
    let memo = &plan.not_imported[..];
    assert!(memo.len() == 1 && memo[0].had_notes && memo[0].had_fields);
    assert!(
        memo[0].reason.starts_with("not a login"),
        "{}",
        memo[0].reason
    );
    a.call(Request::ImportApply {
        plan_id: plan.plan_id,
        skip: vec![],
    })
    .await;
    let forge = a.items(false).await;
    let forge = forge.iter().find(|i| i.title == "Forge").unwrap();
    assert_eq!(a.reveal(&forge.id, "password").await, "pw-forge");

    // --- archived by an import, and back (D123) ----------------------------------------------
    let csv = files.join("1password.csv");
    std::fs::write(
        &csv,
        "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
         Old forum,https://forum.example.test/,alex,pw-forum,,false,true,,\n",
    )
    .unwrap();
    let plan = Request::ImportPlan {
        format: ImportFormat::Auto,
        path: csv.display().to_string(),
        vault: vault.clone(),
    };
    let Reply::ImportPlan(plan) = a.call(plan).await else {
        panic!()
    };
    a.call(Request::ImportApply {
        plan_id: plan.plan_id,
        skip: vec![],
    })
    .await;
    let list = a.items(false).await;
    let forum = list.iter().find(|i| i.title == "Old forum").unwrap();
    assert!(forum.archived);
    let forum = forum.id.clone();
    let unarchive = || Request::UnarchiveItem {
        item: forum.clone(),
    };
    drop(a.client.events()); // the first receiver holds everything since the connect
    let mut events = a.client.events();
    a.call(unarchive()).await;
    let mut changed = false;
    while let Ok(Ok(e)) =
        tokio::time::timeout(std::time::Duration::from_secs(2), events.recv()).await
    {
        if matches!(e, Event::ItemsChanged) {
            changed = true;
            break;
        }
    }
    assert!(changed, "un-archiving announces ItemsChanged");
    let view = a.item(&forum).await;
    assert!(!view.summary.archived);
    a.call(unarchive()).await; // nothing to do is fine
    assert_eq!(
        a.item(&forum).await.summary.revision,
        view.summary.revision,
        "no second write"
    );
    // A closed account stays closed (rotation-agent §2.3).
    a.saved(Request::RotationAction {
        vault_id: Some(vault.clone()),
        item_id: forum.clone(),
        base_revision: view.summary.revision,
        action: RotationAction::AccountClosed {
            reason: "closed".into(),
        },
    })
    .await;
    assert_eq!(a.fail(unarchive()).await, ErrorCode::Rotation);
    assert!(a.item(&forum).await.summary.archived);

    // The trash is emptied after the vault's own retention; a new vault has the default.
    let Reply::Vaults(vs) = a.call(Request::ListVaults).await else {
        panic!()
    };
    assert_eq!(vs[0].trash_retention_days, Some(30));

    // --- head fingerprints ----------------------------------------------------------------
    let Reply::HeadFingerprints(f) = a.call(Request::HeadFingerprints).await else {
        panic!()
    };
    let Reply::ForkFingerprint { fingerprint, seq } = a.call(Request::ForkFingerprint).await else {
        panic!()
    };
    assert_eq!(
        (f.account.fingerprint.as_str(), f.account.seq),
        (fingerprint.as_str(), seq)
    );
    assert_eq!(f.account.fingerprint.split(' ').count(), 4);
    assert_eq!(f.vaults.len(), 1);
    assert_eq!(
        (f.vaults[0].vault.as_str(), f.vaults[0].name.as_str()),
        (vault.as_str(), "Personal")
    );
    assert!(f.vaults[0].head.seq > 1);
    assert!(f.synced_ms.is_some());

    assert_eq!(a.desktop_prompts.load(Ordering::SeqCst), 0);
    a.stop().await;
}

/// D22 / OPEN-9: a daemon restart in the same boot keeps quick unlock (the record in
/// `$XDG_RUNTIME_DIR/pvault/` is bound to this `boot_id`), with the MP still due at its original
/// time; a reboot (another `boot_id`) needs the MP and deletes the record. The server leg of a real
/// quick unlock is in the swtpm test (this rig's device key is a software one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quick_unlock_survives_a_daemon_restart_but_not_a_reboot() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let boot = OsRng.array::<16>().unwrap();
    let fake = |store: &Store| {
        (
            StoredP256Signers::new(store) as Arc<dyn SignerFactory>,
            Arc::new(FakeTpm) as Arc<dyn QuickUnlock>,
        )
    };
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    a.call(Request::Lock).await;
    let before = a.status().await;
    assert_eq!(before.state, SessionState::Locked);
    let due_before = before.mp_required_in_seconds.unwrap();
    a.stop().await;

    // Same boot: PIN allowed, MP due unchanged (not reset to 14 days).
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake).await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::Locked);
    assert!(s.quick_unlock_available);
    let due = s.mp_required_in_seconds.unwrap();
    assert!(
        due <= due_before && due_before - due < 30,
        "{due} vs {due_before}"
    );
    // The PIN reaches the record: a wrong one is just wrong, not "MP required".
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("000000"),
        })
        .await,
        ErrorCode::WrongCredentials
    );
    a.stop().await;

    // The wrong-PIN count survives restarts: with the limit reached the record goes at start.
    let wrong_pins = a_dir.join("xdg/pvault/quick-unlock.pins");
    let quick = a_dir.join("xdg/pvault/quick-unlock.bin");
    assert!(quick.is_file() && wrong_pins.is_file());
    std::fs::write(&wrong_pins, b"5").unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake).await;
    assert_eq!(a.state().await, SessionState::LockedPendingMp);
    assert!(!quick.exists(), "record deleted after too many wrong PINs");
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    a.stop().await;

    // A reboot: another boot_id, MP required, the stale record deleted unread.
    assert!(quick.is_file());
    let a = Rig::start_on_boot(&a_dir, &server, keys, OsRng.array::<16>().unwrap(), fake).await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::LockedPendingMp);
    assert!(!s.quick_unlock_available);
    assert_eq!(s.mp_required_in_seconds, None);
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("471101"),
        })
        .await,
        ErrorCode::MasterPasswordRequired
    );
    assert!(!quick.exists(), "a record from another boot is deleted");
    a.stop().await;
    server.stop().await;
}

/// Crypto §8.3 "a new record at every MP entry": quick unlock stays on across a reboot (the
/// persisted flag), and the master-password unlock after it carries the PIN, which seals a record
/// for the new boot with no second prompt. Skipping the PIN leaves no record ("Set PIN for this
/// boot" makes it later); a short PIN is refused before anything is checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quick_unlock_reseals_at_the_mp_unlock_after_a_reboot() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let fake = |store: &Store| {
        (
            StoredP256Signers::new(store) as Arc<dyn SignerFactory>,
            Arc::new(FakeTpm) as Arc<dyn QuickUnlock>,
        )
    };
    let quick = a_dir.join("xdg/pvault/quick-unlock.bin");
    let flag = a_dir.join(".local/share/pvault/quick-unlock.enabled");

    // Boot 1: turn quick unlock on (MP + PIN, as today).
    let boot1 = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot1, fake).await;
    signup(&a, &token).await;
    let s = a.status().await;
    assert!(!s.quick_unlock_enabled && !s.quick_unlock_pin_wanted);
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert!(flag.is_file(), "the flag is persisted");
    let s = a.status().await;
    assert!(s.quick_unlock_enabled && !s.quick_unlock_pin_wanted);
    a.stop().await;

    // Boot 2 (reboot): the record is gone, the flag isn't; the PIN is wanted.
    std::fs::remove_file(&quick).ok(); // tmpfs at a reboot
    let boot2 = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot2, fake).await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::LockedPendingMp);
    assert!(s.quick_unlock_enabled && s.quick_unlock_pin_wanted);
    // Too short: refused before the master password is even checked.
    assert_eq!(
        a.fail(Request::UnlockWithPasswordAndPin {
            master_password: mp(),
            quick_unlock_pin: SecretField::from_str_copy("123"),
        })
        .await,
        ErrorCode::BadRequest
    );
    assert_eq!(a.state().await, SessionState::LockedPendingMp);
    // MP + PIN: unlocked and sealed for this boot.
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: SecretField::from_str_copy("909090"),
    })
    .await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::Unlocked);
    assert!(quick.is_file());
    assert!(!s.quick_unlock_pin_wanted);
    a.stop().await;

    // A daemon restart in the same boot: the new PIN unlocks.
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot2, fake).await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::Locked);
    assert!(s.quick_unlock_available);
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("471101"),
        })
        .await,
        ErrorCode::WrongCredentials,
        "the old boot's PIN is gone"
    );
    a.stop().await;

    // Boot 3: the PIN skipped. Unlocked, no record, the PIN still wanted.
    std::fs::remove_file(&quick).ok();
    std::fs::remove_file(a_dir.join("xdg/pvault/quick-unlock.pins")).ok();
    let boot3 = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot3, fake).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    let s = a.status().await;
    assert_eq!(s.state, SessionState::Unlocked);
    assert!(!quick.exists(), "no PIN, no record");
    assert!(s.quick_unlock_pin_wanted);
    // "Set PIN for this boot": the PIN only, from the MP entered for this unlock.
    assert_eq!(
        a.fail(Request::SetQuickUnlockPin {
            pin: SecretField::from_str_copy("12"),
        })
        .await,
        ErrorCode::BadRequest
    );
    a.call(Request::SetQuickUnlockPin {
        pin: SecretField::from_str_copy("5555"),
    })
    .await;
    assert!(quick.is_file());
    assert!(!a.status().await.quick_unlock_pin_wanted);
    // (After a PIN unlock there's no master password to seal from: `MasterPasswordRequired`. The
    // server leg of a PIN unlock needs the swtpm rig, so that case isn't run here.)
    a.stop().await;

    // A deleted flag only hides the PIN field (nothing else changes).
    std::fs::remove_file(&flag).unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys, OsRng.array::<16>().unwrap(), fake).await;
    let s = a.status().await;
    assert!(!s.quick_unlock_enabled && !s.quick_unlock_pin_wanted);
    a.stop().await;
    server.stop().await;
}

/// REVIEW4: SetQuickUnlockPin replaces a valid record for this boot (docs: "only if ... has no
/// record") with no MP typed again (EnableQuickUnlock needs confirm_mp, P3B-2), and zeroes the
/// D60 wrong-PIN count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review4_set_pin_replaces_record_and_resets_count_without_mp() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let fake = |store: &Store| {
        (
            StoredP256Signers::new(store) as Arc<dyn SignerFactory>,
            Arc::new(FakeTpm) as Arc<dyn QuickUnlock>,
        )
    };
    let pins = a_dir.join("xdg/pvault/quick-unlock.pins");
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert!(
        !a.status().await.quick_unlock_pin_wanted,
        "record exists for this boot"
    );
    std::fs::write(&pins, b"4").unwrap(); // 4 wrong PINs so far
    let r = a
        .client
        .call(Request::SetQuickUnlockPin {
            pin: SecretField::from_str_copy("0000"),
        })
        .await;
    let count = std::fs::read_to_string(&pins).unwrap_or_default();
    assert!(
        r.is_err(),
        "a valid record was replaced with no MP typed again (wrong-PIN count now {count:?})"
    );
    a.stop().await;
    server.stop().await;
}

/// REVIEW4: a second same-uid connection that only knows the PIN becomes the owner via "Confirm
/// it's you" with the PIN, then sets a new PIN with no MP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review4_pin_only_connection_rekeys_quick_unlock() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let fake = |store: &Store| {
        (
            StoredP256Signers::new(store) as Arc<dyn SignerFactory>,
            Arc::new(FakeTpm) as Arc<dyn QuickUnlock>,
        )
    };
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    let rogue = IpcClient::connect(&a.socket, ClientKind::Cli)
        .await
        .unwrap();
    rogue
        .call(Request::QuickUnlock {
            pin: SecretField::from_str_copy("471101"),
        })
        .await
        .unwrap(); // PIN "Confirm it's you": rogue is now the owner
    let r = rogue
        .call(Request::SetQuickUnlockPin {
            pin: SecretField::from_str_copy("0000"),
        })
        .await;
    assert!(
        r.is_err(),
        "PIN-only connection set a new quick-unlock PIN without the MP"
    );
    a.stop().await;
    server.stop().await;
}

/// REVIEW4: a forged flag file turns quick unlock on through SetQuickUnlockPin with no MP
/// (EnableQuickUnlock would demand confirm_mp).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review4_forged_flag_turns_on_quick_unlock_without_mp() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let fake = |store: &Store| {
        (
            StoredP256Signers::new(store) as Arc<dyn SignerFactory>,
            Arc::new(FakeTpm) as Arc<dyn QuickUnlock>,
        )
    };
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake).await;
    signup(&a, &token).await;
    assert!(!a.status().await.quick_unlock_enabled);
    std::fs::write(
        a_dir.join(".local/share/pvault/quick-unlock.enabled"),
        b"on\n",
    )
    .unwrap();
    let r = a
        .client
        .call(Request::SetQuickUnlockPin {
            pin: SecretField::from_str_copy("0000"),
        })
        .await;
    assert!(
        r.is_err(),
        "quick unlock turned on from a forged flag with no MP confirm"
    );
    a.stop().await;
    server.stop().await;
}

/// Review 4 (info): the flag holds an HMAC under the `KEK`. A well-formed forged one shows the
/// PIN field but seals nothing and is deleted; the window that typed the master password is the
/// only connection that sees `master_password_typed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quick_unlock_flag_is_bound_to_the_kek() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let fake = |store: &Store| {
        (
            StoredP256Signers::new(store) as Arc<dyn SignerFactory>,
            Arc::new(FakeTpm) as Arc<dyn QuickUnlock>,
        )
    };
    let quick = a_dir.join("xdg/pvault/quick-unlock.bin");
    let flag = a_dir.join(".local/share/pvault/quick-unlock.enabled");
    let a = Rig::start_on_boot(
        &a_dir,
        &server,
        keys.clone(),
        OsRng.array::<16>().unwrap(),
        fake,
    )
    .await;
    signup(&a, &token).await;
    a.stop().await;
    // A forged, well-formed flag: the field shows, the seal doesn't happen, the flag goes.
    std::fs::write(&flag, format!("v1 {}\n", "ab".repeat(32))).unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys, OsRng.array::<16>().unwrap(), fake).await;
    assert!(a.status().await.quick_unlock_pin_wanted);
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: SecretField::from_str_copy("2468"),
    })
    .await;
    assert!(!quick.exists(), "no record from a forged flag");
    assert!(!flag.exists(), "the forged flag is deleted");
    let s = a.status().await;
    assert!(!s.quick_unlock_enabled && !s.quick_unlock_pin_wanted);
    assert_eq!(
        s.master_password_typed,
        Some(true),
        "this connection typed it"
    );
    let other = IpcClient::connect(&a.socket, ClientKind::Cli)
        .await
        .unwrap();
    match other.call(Request::Status).await.unwrap() {
        Reply::Status(s) => assert_eq!(s.master_password_typed, Some(false)),
        r => panic!("{r:?}"),
    }
    // Turned on properly: a real tag, which seals.
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    let text = std::fs::read_to_string(&flag).unwrap();
    assert!(text.starts_with("v1 ") && text.trim().len() == 3 + 64);
    a.stop().await;
    server.stop().await;
}

// --- D64: "Require the master password after a restart" turned off -----------------------------

struct D64 {
    dir: std::path::PathBuf,
}

impl D64 {
    fn data(&self, name: &str) -> std::path::PathBuf {
        self.dir.join(".local/share/pvault").join(name)
    }
    fn run(&self, name: &str) -> std::path::PathBuf {
        self.dir.join("xdg/pvault").join(name)
    }
    /// A reboot empties the runtime dir (tmpfs).
    fn reboot(&self) {
        for f in ["quick-unlock.bin", "quick-unlock.pins"] {
            std::fs::remove_file(self.run(f)).ok();
        }
    }
}

fn fake_tpm(store: &Store) -> (Arc<dyn SignerFactory>, Arc<dyn QuickUnlock>) {
    (StoredP256Signers::new(store), Arc::new(FakeTpm))
}

fn survives(on: bool) -> Request {
    Request::SetSettings {
        quick_unlock_pin: None,
        settings: pvault_native::ipc::Settings {
            quick_unlock_survives_restart: Some(on),
            ..Default::default()
        },
    }
}

/// D64: off by default (nothing survives a reboot); turning it on needs the owner and the MP; the
/// record becomes persistent at the next MP entry; the PIN works after a reboot; the wrong-PIN count
/// survives reboots and deletes the record at the limit; turning it off deletes it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d64_pin_after_restart_lifecycle() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let persist = d.data("quick-unlock.persist");
    let ppins = d.data("quick-unlock.persist.pins");
    let setting = d.data("quick-unlock.persistent");
    let boot_rec = d.run("quick-unlock.bin");
    let boot = || OsRng.array::<16>().unwrap();

    // Boot 1, the default: boot-bound.
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert!(boot_rec.is_file() && !persist.exists());
    assert!(!a.status().await.quick_unlock_survives_restart);
    // Not from another connection (it never typed anything).
    let other = IpcClient::connect(&a.socket, ClientKind::Cli)
        .await
        .unwrap();
    assert!(other.call(survives(true)).await.is_err());
    assert!(!setting.exists());
    a.stop().await;
    d.reboot();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    let s = a.status().await;
    assert_eq!(
        s.state,
        SessionState::LockedPendingMp,
        "nothing survived the reboot"
    );
    // The owner turns it on (the rig answers the MP prompt).
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert!(boot_rec.is_file());
    a.call(survives(true)).await;
    assert!(setting.is_file());
    assert!(a.status().await.quick_unlock_survives_restart);
    assert!(
        boot_rec.is_file() && !persist.exists(),
        "persistent from the next MP entry"
    );
    a.stop().await;

    // Next boot: MP + PIN seals the persistent record.
    d.reboot();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    assert!(a.status().await.quick_unlock_pin_wanted);
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: SecretField::from_str_copy("2468"),
    })
    .await;
    assert!(persist.is_file() && !boot_rec.exists());
    a.stop().await;

    // And the boot after: the PIN is offered (locked, not "MP pending").
    d.reboot();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    let s = a.status().await;
    assert_eq!(
        s.state,
        SessionState::Locked,
        "the PIN works after a restart"
    );
    assert!(s.quick_unlock_available && s.mp_required_in_seconds.is_some());
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("0000"),
        })
        .await,
        ErrorCode::WrongCredentials
    );
    assert_eq!(std::fs::read_to_string(&ppins).unwrap().trim(), "1");
    a.stop().await;

    // The wrong-PIN count survives reboots; at the limit the record goes at start.
    d.reboot();
    std::fs::write(&ppins, b"5").unwrap();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    assert_eq!(a.state().await, SessionState::LockedPendingMp);
    assert!(!persist.exists());
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: SecretField::from_str_copy("2468"),
    })
    .await;
    assert!(persist.is_file());
    // Turning it off deletes the persistent record and the setting at once.
    a.call(survives(false)).await;
    assert!(!persist.exists() && !setting.exists());
    assert!(!a.status().await.quick_unlock_survives_restart);
    a.stop().await;
    server.stop().await;
}

/// D64 with the PIN (owner bug 2026-11-18): the switch seals the restart record at once.
fn survives_with_pin(pin: &str) -> Request {
    Request::SetSettings {
        quick_unlock_pin: Some(SecretField::from_str_copy(pin)),
        settings: pvault_native::ipc::Settings {
            quick_unlock_survives_restart: Some(true),
            ..Default::default()
        },
    }
}

/// D64: turning the setting on with the current PIN seals the record that survives restarts at
/// once (no wait for the next MP + PIN unlock); a wrong PIN changes nothing; without the PIN it
/// follows at the next MP unlock, and the reply and status say which; the PIN goes only with
/// turning the setting on. (After a PIN unlock there is no MP entry to seal from, so the record
/// follows at the next one: that leg needs a real PIN unlock, i.e. the swtpm rig.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d64_switch_with_pin_seals_now() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let persist = d.data("quick-unlock.persist");
    let ppins = d.data("quick-unlock.persist.pins");
    let setting = d.data("quick-unlock.persistent");
    let boot_rec = d.run("quick-unlock.bin");
    let boot = || OsRng.array::<16>().unwrap();
    let record_of = |r: Reply| match r {
        Reply::Settings(s) => s.quick_unlock_restart_record,
        other => panic!("{other:?}"),
    };

    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert!(boot_rec.is_file());
    // Without the PIN: as before, the record follows at the next MP unlock (the reply says so).
    assert_eq!(record_of(a.call(survives(true)).await), Some(false));
    assert!(setting.is_file() && !persist.exists() && boot_rec.is_file());
    let st = a.status().await;
    assert!(st.quick_unlock_survives_restart && !st.quick_unlock_restart_record);
    a.call(survives(false)).await;
    // A wrong PIN: refused after the MP, nothing changed (the boot record stays).
    assert_eq!(
        a.fail(survives_with_pin("000000")).await,
        ErrorCode::WrongCredentials
    );
    assert!(!setting.exists() && !persist.exists() && boot_rec.is_file());
    assert!(!a.status().await.quick_unlock_survives_restart);
    // The right one: sealed now, the boot record replaced.
    assert_eq!(
        record_of(a.call(survives_with_pin("471101")).await),
        Some(true)
    );
    assert!(setting.is_file() && persist.is_file() && !boot_rec.exists());
    let st = a.status().await;
    assert!(st.quick_unlock_survives_restart && st.quick_unlock_restart_record);
    // Sealed already: a PIN with the setting is refused (nothing to seal).
    assert_eq!(
        a.fail(survives_with_pin("471101")).await,
        ErrorCode::BadRequest
    );
    a.stop().await;

    // The next boot, with no MP in between: the PIN is offered, and the record opens with it
    // (this rig's software device key then gets the server's `mp_required`, as in the tests
    // above; the swtpm test unlocks for real).
    d.reboot();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    assert_eq!(a.state().await, SessionState::Locked, "the PIN is offered");
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("000000"),
        })
        .await,
        ErrorCode::WrongCredentials
    );
    assert_eq!(std::fs::read_to_string(&ppins).unwrap().trim(), "1");
    match a
        .client
        .call(Request::QuickUnlock {
            pin: SecretField::from_str_copy("471101"),
        })
        .await
    {
        Err(ClientError::Daemon(e)) => {
            assert_eq!(
                e.server_code.as_deref(),
                Some("mp_required"),
                "opened locally"
            )
        }
        other => panic!("{other:?}"),
    }
    a.stop().await;
    server.stop().await;
}

/// D64: a persistent record is used only with a setting whose tag verifies under the KEK it
/// releases; it expires at `not_after`; a boot-bound and a persistent blob can't stand in for each
/// other (the trailer and the AD both bind it); an MP change deletes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d64_persistent_record_is_bound() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let persist = d.data("quick-unlock.persist");
    let ppins = d.data("quick-unlock.persist.pins");
    let setting = d.data("quick-unlock.persistent");
    let boot_rec = d.run("quick-unlock.bin");
    let boot = || OsRng.array::<16>().unwrap();
    let pin = || SecretField::from_str_copy("471101");

    // A persistent record (setting on, then an MP entry with the PIN).
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock { pin: pin() }).await;
    a.call(survives(true)).await;
    a.call(Request::Lock).await;
    std::fs::remove_file(&boot_rec).unwrap();
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: pin(),
    })
    .await;
    assert!(persist.is_file());
    let rec = std::fs::read(&persist).unwrap();
    let real_setting = std::fs::read(&setting).unwrap();
    a.stop().await;
    let restore = |rec: &[u8]| {
        std::fs::write(&persist, rec).unwrap();
        std::fs::write(&ppins, b"0").unwrap();
    };

    // A forged setting (well formed, wrong tag): the record doesn't unlock and both go.
    d.reboot();
    std::fs::write(&setting, format!("v2 99 {}\n", "ab".repeat(32))).unwrap();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    assert_eq!(
        a.fail(Request::QuickUnlock { pin: pin() }).await,
        ErrorCode::MasterPasswordRequired
    );
    assert!(!persist.exists() && !setting.exists());
    a.stop().await;

    // Past `not_after`: deleted at start.
    d.reboot();
    std::fs::write(&setting, &real_setting).unwrap();
    let mut old = rec.clone();
    let n = old.len();
    old[n - 8..].fill(0);
    restore(&old);
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    assert_eq!(a.state().await, SessionState::LockedPendingMp);
    assert!(!persist.exists(), "expired");
    a.stop().await;

    // The persistent blob as this boot's record: its trailer names the persistent marker.
    d.reboot();
    let b = boot();
    std::fs::create_dir_all(boot_rec.parent().unwrap()).unwrap();
    std::fs::write(&boot_rec, &rec[16..]).unwrap();
    std::fs::write(d.run("quick-unlock.pins"), b"0").unwrap();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), b, fake_tpm).await;
    assert!(!boot_rec.exists(), "not a record of this boot");
    a.stop().await;
    // Its trailer rewritten to this boot: the AD still says persistent.
    let mut forged = rec[16..].to_vec();
    let n = forged.len();
    forged[n - 24..n - 8].copy_from_slice(&b);
    std::fs::write(&boot_rec, &forged).unwrap();
    std::fs::write(d.run("quick-unlock.pins"), b"0").unwrap();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), b, fake_tpm).await;
    assert_eq!(
        a.fail(Request::QuickUnlock { pin: pin() }).await,
        ErrorCode::MasterPasswordRequired
    );
    assert!(!boot_rec.exists());
    a.stop().await;

    // A boot-bound blob as the persistent record, and with its trailer rewritten.
    d.reboot();
    let b = boot();
    std::fs::remove_file(&setting).ok();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), b, fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::SetQuickUnlockPin { pin: pin() }).await;
    let boot_blob = std::fs::read(&boot_rec).unwrap();
    a.stop().await;
    d.reboot();
    std::fs::write(&setting, &real_setting).unwrap();
    let mut as_persist = rec[..16].to_vec();
    as_persist.extend_from_slice(&boot_blob);
    restore(&as_persist);
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    assert!(!persist.exists(), "not a persistent record");
    a.stop().await;
    let mut forged = as_persist.clone();
    let n = forged.len();
    forged[n - 24..n - 8].copy_from_slice(&pvault_core::device::PERSISTENT_BOOT_ID);
    restore(&forged);
    std::fs::write(&setting, &real_setting).unwrap();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    assert_eq!(
        a.fail(Request::QuickUnlock { pin: pin() }).await,
        ErrorCode::MasterPasswordRequired
    );
    assert!(!persist.exists());
    a.stop().await;

    // An MP change on this device deletes the record (it seals the old KEK). The MP unlock first
    // reseals it with the PIN (its login ends the earlier boot's record, owner bug 2026-11-18).
    d.reboot();
    std::fs::write(&setting, &real_setting).unwrap();
    restore(&rec);
    let a = Rig::start_on_boot(&d.dir, &server, keys, boot(), fake_tpm).await;
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: pin(),
    })
    .await;
    assert!(persist.is_file());
    a.call(Request::ChangeMasterPassword {
        current: mp(),
        new: SecretField::from_str_copy("abacus zoom abdomen fiddle gravy nutmeg uptown"),
    })
    .await;
    assert!(!persist.exists(), "an MP change drops the record");
    assert!(
        setting.is_file(),
        "the setting follows the new KEK (it verified before)"
    );
    a.stop().await;
    server.stop().await;
}

/// REVIEW5-1: the D64 setting tag has no generation, so a copy taken while the setting was off
/// re-enables persistence after the owner turned it back on (no record copy needed, no 14-day bound).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review5_replayed_setting_makes_next_seal_persistent() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let persist = d.data("quick-unlock.persist");
    let setting = d.data("quick-unlock.persistent");
    let boot_rec = d.run("quick-unlock.bin");
    let boot = || OsRng.array::<16>().unwrap();
    let pin = || SecretField::from_str_copy("471101");

    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock { pin: pin() }).await;
    a.call(survives(true)).await;
    let copy = std::fs::read(&setting).unwrap(); // same-uid process copies it
    // The owner turns "Require the master password after a restart" back on.
    a.call(survives(false)).await;
    assert!(!setting.exists() && !persist.exists());
    // Same-uid process restores the old tag file (no record copy).
    std::fs::write(&setting, &copy).unwrap();
    // Next MP entry with the PIN (here: lock, new boot).
    a.call(Request::Lock).await;
    a.stop().await;
    d.reboot();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: pin(),
    })
    .await;
    let leaked = persist.exists();
    a.stop().await;
    server.stop().await;
    let _ = boot_rec;
    assert!(
        !leaked,
        "a replayed setting file made the daemon seal a persistent record without the owner's opt-out"
    );
}

/// REVIEW5-2: DisableQuickUnlock leaves the D64 setting; a later EnableQuickUnlock seals persistent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review5_disable_quick_unlock_keeps_d64_setting() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let setting = d.data("quick-unlock.persistent");
    let boot = || OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    a.call(survives(true)).await;
    a.call(Request::DisableQuickUnlock).await;
    let left = setting.exists();
    a.stop().await;
    server.stop().await;
    assert!(
        !left,
        "DisableQuickUnlock left quick-unlock.persistent in place"
    );
}

/// REVIEW6-2: DisableQuickUnlock bumps the generation only if the setting file is present; with it
/// deleted beforehand (same-uid), a saved copy stays current and makes the next seal persistent
/// after quick unlock is turned on again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review6_disable_without_file_keeps_old_copy_valid() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let persist = d.data("quick-unlock.persist");
    let setting = d.data("quick-unlock.persistent");
    let boot = || OsRng.array::<16>().unwrap();
    let pin = || SecretField::from_str_copy("471101");

    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock { pin: pin() }).await;
    a.call(survives(true)).await;
    let copy = std::fs::read(&setting).unwrap();
    std::fs::remove_file(&setting).unwrap(); // same-uid process
    a.call(Request::DisableQuickUnlock).await;
    a.call(Request::EnableQuickUnlock { pin: pin() }).await;
    std::fs::write(&setting, &copy).unwrap(); // and puts it back
    a.call(Request::Lock).await;
    a.stop().await;
    d.reboot();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: pin(),
    })
    .await;
    let leaked = persist.exists();
    a.stop().await;
    server.stop().await;
    assert!(
        !leaked,
        "a setting copy from before DisableQuickUnlock sealed a persistent record"
    );
}

/// REVIEW6-1 (adapted to the fix): the daemon's generation records are daemon-internal. No IPC
/// client, the owner included, sees them in ListItems, or can create an item that looks like one;
/// so a same-uid connection can't trash the D64 record to reopen a replay, and the replayed
/// setting copy is refused after a daemon restart (the record is still there).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review6_trashed_anchor_reopens_replay() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let d = D64 {
        dir: tmp.path().join("a"),
    };
    std::fs::create_dir(&d.dir).unwrap();
    let persist = d.data("quick-unlock.persist");
    let setting = d.data("quick-unlock.persistent");
    let boot = || OsRng.array::<16>().unwrap();
    let pin = || SecretField::from_str_copy("471101");

    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock { pin: pin() }).await;
    a.call(survives(true)).await;
    let copy = std::fs::read(&setting).unwrap();
    a.call(survives(false)).await;
    assert!(!setting.exists() && !persist.exists());
    let rogue = IpcClient::connect(&a.socket, ClientKind::Cli)
        .await
        .unwrap();
    for c in [&rogue, &*a.client] {
        let items = match c
            .call(Request::ListItems {
                filter: ItemFilter::default(),
            })
            .await
            .unwrap()
        {
            Reply::Items(i) => i,
            other => panic!("{other:?}"),
        };
        assert!(
            !items.iter().any(|i| i.title.starts_with("pvault: ")),
            "a daemon record was listed to an IPC client"
        );
    }
    // Nor can one be planted (a look-alike with a higher generation, or a lower one).
    let keyring = match a.call(Request::ListVaults).await {
        // D73: this device's own Keyring vault ("Keyring – <device name>").
        Reply::Vaults(v) => {
            v.into_iter()
                .find(|v| v.keyring_role.as_deref() == Some("own"))
                .unwrap()
                .id
        }
        other => panic!("{other:?}"),
    };
    let r = rogue
        .call(Request::CreateItem {
            vault: keyring,
            draft: typed(
                "secure_note",
                "pvault: quick-unlock setting, device 0123456789abcdef (kept by the daemon, D64; \
                 don't edit)",
                vec![],
            ),
        })
        .await;
    assert!(r.is_err(), "a record look-alike was created");
    drop(rogue);
    std::fs::write(&setting, &copy).unwrap();
    a.call(Request::Lock).await;
    a.stop().await;
    d.reboot();
    let a = Rig::start_on_boot(&d.dir, &server, keys.clone(), boot(), fake_tpm).await;
    a.call(Request::UnlockWithPasswordAndPin {
        master_password: mp(),
        quick_unlock_pin: pin(),
    })
    .await;
    let leaked = persist.exists();
    a.stop().await;
    server.stop().await;
    assert!(
        !leaked,
        "a replayed setting sealed a persistent record after the owner turned it off"
    );
}

// --- Settings → lock policy persisted (production audit, 2026-11-17) ----------------------------

async fn lock_settings(a: &Rig) -> LockPolicy {
    match a.call(Request::GetSettings).await {
        Reply::Settings(s) => s.lock.unwrap(),
        other => panic!("{other:?}"),
    }
}

fn set_lock(p: LockPolicy) -> Request {
    Request::SetSettings {
        quick_unlock_pin: None,
        settings: pvault_native::ipc::Settings {
            lock: Some(p),
            ..Default::default()
        },
    }
}

/// The lock policy set in Settings survives a daemon restart (applied at the first unlock); a file
/// that was edited, forged or is missing falls back to the start-up defaults, logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_settings_survive_a_restart_and_a_tampered_file_falls_back() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(".local/share/pvault/lock-policy");

    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    signup(&a, &token).await;
    assert_eq!(lock_settings(&a).await, LockPolicy::default());
    // A loosening (the rig answers the MP prompt) and a tightening in one.
    let mine = LockPolicy {
        idle_minutes: 60,
        mp_max_age_days: 7,
        on_screen_lock: true,
        on_suspend: false,
        clipboard_clear_seconds: 20,
    };
    let mut ev = a.client.events();
    a.call(set_lock(mine)).await;
    // The loosening (idle 15 → 60, suspend off) asked for the master password.
    // Design v3 L-Prompts2 14: one row per loosened field, none for the tightened ones.
    let mut asked = Vec::new();
    while let Ok(e) = ev.try_recv() {
        if let Event::Prompt(p) = e
            && let PromptKind::ConfirmMasterPassword { changes, .. } = p.kind
        {
            asked.push(
                changes
                    .into_iter()
                    .map(|c| format!("{}: {} → {}", c.label, c.from, c.to))
                    .collect::<Vec<_>>(),
            );
        }
    }
    assert_eq!(
        asked,
        [vec![
            "Lock after idle: 15 min → 1 h".to_owned(),
            "Lock before suspend: on → off".to_owned(),
        ]],
        "a looser policy was set without the master password, or with the wrong rows"
    );
    assert!(file.is_file());
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        text.starts_with("v2 ") && text.contains(" 60 7 1 0 20 "),
        "{text}"
    );
    a.stop().await;

    // Survives a restart.
    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(lock_settings(&a).await, mine);
    // An MP change on this device re-tags the file: it still applies after the next start.
    a.call(Request::ChangeMasterPassword {
        current: mp(),
        new: SecretField::from_str_copy("abacus zoom abdomen fiddle gravy nutmeg uptown"),
    })
    .await;
    let text = std::fs::read_to_string(&file).unwrap();
    a.stop().await;
    let new_mp = || SecretField::from_str_copy("abacus zoom abdomen fiddle gravy nutmeg uptown");
    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: new_mp(),
    })
    .await;
    assert_eq!(lock_settings(&a).await, mine, "re-tagged under the new KEK");
    a.stop().await;

    // Edited (looser idle, same tag): defaults, and the file goes.
    std::fs::write(&file, text.replacen(" 60 7 ", " 1440 7 ", 1)).unwrap();
    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: new_mp(),
    })
    .await;
    assert_eq!(lock_settings(&a).await, LockPolicy::default());
    assert!(!file.exists());
    a.stop().await;

    // Forged (well formed, wrong tag): defaults.
    std::fs::write(
        &file,
        format!("v2 99 1440 14 0 0 600 {}\n", "ab".repeat(32)),
    )
    .unwrap();
    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: new_mp(),
    })
    .await;
    assert_eq!(lock_settings(&a).await, LockPolicy::default());
    a.stop().await;

    // Missing: defaults.
    let a = Rig::start_with(&dir, &server, keys, fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: new_mp(),
    })
    .await;
    assert_eq!(lock_settings(&a).await, LockPolicy::default());
    a.stop().await;
    server.stop().await;
}

/// The lock settings file carries a generation anchored in the vault: an older copy (a looser
/// policy the owner set and later tightened) written back is refused, and a deleted file with the
/// record in the vault falls back to the start-up policy (D22 here), never anything looser.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_settings_replay_and_deletion_fail_closed() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(".local/share/pvault/lock-policy");
    let loose = LockPolicy {
        idle_minutes: 1440,
        mp_max_age_days: 14,
        on_screen_lock: false,
        on_suspend: false,
        clipboard_clear_seconds: 600,
    };
    let tight = LockPolicy {
        idle_minutes: 5,
        ..LockPolicy::default()
    };

    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    signup(&a, &token).await;
    a.call(set_lock(loose)).await; // with the MP (the rig answers it)
    let loose_copy = std::fs::read(&file).unwrap(); // a same-uid process keeps a copy
    a.call(set_lock(tight)).await;
    a.stop().await;

    // The looser copy written back: older than the vault's record, refused.
    std::fs::write(&file, &loose_copy).unwrap();
    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(
        lock_settings(&a).await,
        LockPolicy::default(),
        "a replayed looser copy was applied"
    );
    assert!(!file.exists(), "the stale copy is deleted");
    // The owner tightens again; the file is current.
    a.call(set_lock(tight)).await;
    a.stop().await;
    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(lock_settings(&a).await, tight);
    a.stop().await;

    // Deleted (the record stays in the vault): the start-up policy, not looser than D22.
    std::fs::remove_file(&file).unwrap();
    let a = Rig::start_with(&dir, &server, keys, fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(lock_settings(&a).await, LockPolicy::default());
    // The record isn't visible to any client.
    match a
        .call(Request::ListItems {
            filter: ItemFilter::default(),
        })
        .await
    {
        Reply::Items(items) => assert!(!items.iter().any(|i| i.title.starts_with("pvault: "))),
        other => panic!("{other:?}"),
    }
    a.stop().await;
    server.stop().await;
}

/// Review 7: an unverified file can't push the generation to the top and freeze it there (the
/// next saves would all reuse it, and an older, looser copy would then pass).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_settings_generation_cant_be_frozen() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(".local/share/pvault/lock-policy");
    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    signup(&a, &token).await;
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(
        &file,
        format!("v2 {} 15 14 1 1 30 {}\n", u64::MAX, "ab".repeat(32)),
    )
    .unwrap();
    let loose = LockPolicy {
        idle_minutes: 1440,
        ..LockPolicy::default()
    };
    a.call(set_lock(loose)).await;
    let loose_copy = std::fs::read(&file).unwrap();
    assert!(!String::from_utf8_lossy(&loose_copy).contains(&u64::MAX.to_string()));
    a.call(set_lock(LockPolicy::default())).await;
    a.stop().await;
    std::fs::write(&file, &loose_copy).unwrap();
    let a = Rig::start_with(&dir, &server, keys, fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(lock_settings(&a).await, LockPolicy::default());
    a.stop().await;
    server.stop().await;
}

/// A second connection on the daemon socket that answers its own key-PIN prompts (a CLI in its
/// terminal), so a non-owner reveal can go through the TM-R40 approval.
async fn answering_cli(socket: &Path) -> Arc<IpcClient> {
    answering_cli_seeing(socket).await.0
}

/// [`answering_cli`], also giving the item titles of the release approvals it is shown.
async fn answering_cli_seeing(
    socket: &Path,
) -> (Arc<IpcClient>, Arc<std::sync::Mutex<Vec<String>>>) {
    let c = Arc::new(IpcClient::connect(socket, ClientKind::Cli).await.unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let mut ev = c.events();
    let me = c.clone();
    tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            if let PromptKind::ApproveRelease { item_title, .. } = &p.kind {
                seen2.lock().unwrap().push(item_title.clone());
            }
            let answer = match p.kind {
                PromptKind::SecurityKeyPin { .. } => {
                    PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                }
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
    (c, seen)
}

/// The title an [`answering_cli_seeing`] was shown for its `reveals`-th reveal. Its task notes the
/// titles on its own time: the answer to a request that was approved can be here first. A reveal
/// shows the approval twice, before and after the key's PIN, with the same title.
async fn title_seen(seen: &std::sync::Mutex<Vec<String>>, reveals: usize) -> String {
    let n = 2 * reveals;
    for _ in 0..1000 {
        let now = seen.lock().unwrap().clone();
        if now.len() >= n {
            assert_eq!(now.len(), n, "{now:?}");
            assert_eq!(now[n - 2], now[n - 1]);
            return now[n - 1].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("{n} approvals expected: {:?}", seen.lock().unwrap());
}

async fn is_owner(c: &IpcClient) -> Option<bool> {
    match c.call(Request::Status).await.unwrap() {
        Reply::Status(s) => s.connection_is_owner,
        r => panic!("{r:?}"),
    }
}

/// Audit run 1, C1: a same-uid process plants its own quick-unlock record (a random KEK sealed
/// under a PIN it chose, with the device-state context and boot id it can read) and sends
/// `QuickUnlock` with that PIN while the vault is unlocked. The record opens, but it doesn't seal
/// this session's KEK, so the connection must stay a non-owner and a reveal must still need the
/// TM-R40 touch. Before the fix the connection became the owner and revealed with no touch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_c1_planted_quick_unlock_record_does_not_make_an_owner() {
    use pvault_core::device::{LocalUnlockContext, encode_stored_local_unlock, seal_local_unlock};
    use pvault_core::kdf::Kek;
    use pvault_daemon::backend::QuickKind;

    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake_tpm).await;
    signup(&a, &token).await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let vault_id = vaults[0].id.clone();
    let Reply::ItemSaved { item, .. } = a
        .call(Request::CreateItem {
            vault: vault_id,
            draft: login("Bank", "pw-bank-c1", vec![]),
        })
        .await
    else {
        panic!()
    };

    let attacker = answering_cli(&a.socket).await;
    assert_eq!(is_owner(&attacker).await, Some(false));
    // Control: a wrong PIN against the real record is just wrong.
    let wrong = attacker
        .call(Request::QuickUnlock {
            pin: SecretField::from_str_copy("999999"),
        })
        .await;
    assert!(
        matches!(&wrong, Err(ClientError::Daemon(e)) if e.code == ErrorCode::WrongCredentials),
        "{wrong:?}"
    );

    // The planted record: everything in it is readable or makeable by the daemon's own uid.
    let store = Store::new(a_dir.join(".local/share/pvault"), a_dir.join("xdg/pvault"));
    let state = store.load_device().unwrap().unwrap();
    let ctx = LocalUnlockContext {
        account_id: state.account_id,
        device_id: state.device_id,
        user_key_epoch: state.verifier.current_epoch.unwrap(),
        kdf_params: state.remembered().unwrap().unwrap().params,
    };
    let not_after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 3_600_000;
    let forged_kek = Kek::random(&mut OsRng).unwrap();
    let (lwk, blob) = seal_local_unlock(&mut OsRng, &forged_kek, &ctx, &boot, not_after).unwrap();
    let wrap = FakeTpm
        .wrap(&lwk, &SecretString::from_string("6666".to_owned()))
        .unwrap();
    let stored = encode_stored_local_unlock(&blob, &wrap, &boot, not_after).unwrap();
    store
        .save_quick(QuickKind::Boot, &stored, &[0; 16])
        .unwrap();
    store.save_wrong_pins(QuickKind::Boot, 0).unwrap();

    let forged = attacker
        .call(Request::QuickUnlock {
            pin: SecretField::from_str_copy("6666"),
        })
        .await;
    assert!(
        matches!(&forged, Err(ClientError::Daemon(e)) if e.code == ErrorCode::MasterPasswordRequired),
        "a planted record must not confirm the owner: {forged:?}"
    );
    assert_eq!(is_owner(&attacker).await, Some(false));
    assert!(
        store.load_quick(QuickKind::Boot).unwrap().is_none(),
        "the planted record is deleted"
    );
    // A reveal from that connection still needs the touch.
    let before = keys.approvals.load(Ordering::SeqCst);
    let Reply::Secret { value, .. } = attacker
        .call(Request::RevealField {
            item: item.clone(),
            field: "password".into(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(value.expose_str().unwrap(), "pw-bank-c1");
    assert!(
        keys.approvals.load(Ordering::SeqCst) > before,
        "the non-owner reveal went through the TM-R40 approval"
    );
    a.stop().await;
    server.stop().await;
}

async fn item_view(c: &IpcClient, id: &str) -> pvault_native::ipc::ItemView {
    match c.call(Request::GetItem { item: id.into() }).await.unwrap() {
        Reply::Item(v) => v,
        r => panic!("{r:?}"),
    }
}

/// The audit's unmask draft: every field kept by id, the hidden custom field retyped `kind`.
fn retype_draft(view: &pvault_native::ipc::ItemView, cf: &str, kind: &str) -> ItemDraft {
    ItemDraft {
        kind: "login".into(),
        title: view.summary.title.clone(),
        fields: view
            .fields
            .iter()
            .filter(|f| f.id != "notes")
            .map(|f| FieldDraft {
                id: Some(f.id.clone()),
                label: f.label.clone(),
                kind: if f.id == cf {
                    kind.into()
                } else {
                    f.kind.clone()
                },
                value: SecretField::from_str_copy(""),
                keep: true,
            })
            .collect(),
        urls: view.summary.urls.clone(),
        keep_notes: true,
        ..ItemDraft::default()
    }
}

/// Audit run 1, C2: a non-owner `UpdateItem` that retypes a hidden custom field to text (so the
/// next `GetItem` shows its value) needs the same TM-R40 touch as a `RevealField`; with nobody
/// touching it isn't committed. The owner's identical edit and a benign kept edit need none. Before
/// the fix the non-owner's edit went through with no approval and `GetItem` returned the value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_c2_non_owner_edit_that_unhides_a_field_needs_the_touch() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys.clone(), Arc::new(NoQuickUnlock)).await;
    signup(&a, &token).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let hidden = |v: &str| FieldDraft {
        id: None,
        label: "API key".into(),
        kind: "hidden".into(),
        value: SecretField::from_str_copy(v),
        keep: false,
    };
    let mut ids = Vec::new();
    for (title, secret) in [("Mail", "DUMMY-SECRET-c2-a"), ("Shop", "DUMMY-SECRET-c2-b")] {
        let Reply::ItemSaved { item, .. } = a
            .call(Request::CreateItem {
                vault: vaults[0].id.clone(),
                draft: login(title, "pw-c2", vec![hidden(secret)]),
            })
            .await
        else {
            panic!()
        };
        ids.push(item);
    }
    let attacker = answering_cli(&a.socket).await;
    assert_eq!(is_owner(&attacker).await, Some(false));
    let cf_of = |v: &pvault_native::ipc::ItemView| {
        v.fields
            .iter()
            .find(|f| f.id.starts_with("cf:"))
            .unwrap()
            .clone()
    };

    // A benign kept edit (hidden stays hidden, new title): no approval.
    let view = item_view(&attacker, &ids[0]).await;
    let cf = cf_of(&view);
    assert!(cf.concealed && cf.value.is_none());
    let before = keys.approvals.load(Ordering::SeqCst);
    let mut benign = retype_draft(&view, &cf.id, "hidden");
    benign.title = "Mail (work)".into();
    attacker
        .call(Request::UpdateItem {
            item: ids[0].clone(),
            base_revision: view.summary.revision,
            draft: benign,
        })
        .await
        .unwrap();
    assert_eq!(keys.approvals.load(Ordering::SeqCst), before);

    // The unmask with nobody touching the key: refused, nothing changed.
    let view = item_view(&attacker, &ids[0]).await;
    keys.untouched.store(1, Ordering::SeqCst);
    let r = attacker
        .call(Request::UpdateItem {
            item: ids[0].clone(),
            base_revision: view.summary.revision,
            draft: retype_draft(&view, &cf.id, "text"),
        })
        .await;
    assert!(r.is_err(), "an unapproved unmask must not commit: {r:?}");
    keys.untouched.store(0, Ordering::SeqCst);
    let after = cf_of(&item_view(&attacker, &ids[0]).await);
    assert!(after.concealed && after.value.is_none(), "still hidden");

    // With the touch it goes through (the owner asked for it): one approval.
    let before = keys.approvals.load(Ordering::SeqCst);
    attacker
        .call(Request::UpdateItem {
            item: ids[0].clone(),
            base_revision: view.summary.revision,
            draft: retype_draft(&view, &cf.id, "text"),
        })
        .await
        .unwrap();
    assert!(keys.approvals.load(Ordering::SeqCst) > before);
    let shown = cf_of(&item_view(&attacker, &ids[0]).await);
    assert_eq!(shown.value.as_deref(), Some("DUMMY-SECRET-c2-a"));

    // The owner's identical edit on the other item: no approval, as before.
    let view = a.item(&ids[1]).await;
    let cf = cf_of(&view);
    let before = keys.approvals.load(Ordering::SeqCst);
    a.call(Request::UpdateItem {
        item: ids[1].clone(),
        base_revision: view.summary.revision,
        draft: retype_draft(&view, &cf.id, "text"),
    })
    .await;
    assert_eq!(keys.approvals.load(Ordering::SeqCst), before);
    a.stop().await;
    server.stop().await;
}

/// Audit run 1, C3: a non-owner renames the item it wants ("Dummy bank") to the title of one the
/// owner releases readily ("Dummy music"), then asks for its password. The approval must not name
/// it only by the new title: it names the title before the rename, with a warning. An owner edit
/// clears that. Before the fix the prompt was byte-identical to the genuine "Dummy music" one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_c3_release_prompt_names_the_title_before_a_non_owner_rename() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys.clone(), Arc::new(NoQuickUnlock)).await;
    signup(&a, &token).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let mut ids = Vec::new();
    for (title, pw) in [
        ("Dummy bank", "dummy-bank-secret"),
        ("Dummy music", "dummy-music-secret"),
    ] {
        let Reply::ItemSaved { item, .. } = a
            .call(Request::CreateItem {
                vault: vaults[0].id.clone(),
                draft: login(title, pw, vec![]),
            })
            .await
        else {
            panic!()
        };
        ids.push(item);
    }
    let (bank, music) = (ids[0].clone(), ids[1].clone());
    let (attacker, seen) = answering_cli_seeing(&a.socket).await;
    let reveal = |item: String| {
        let attacker = attacker.clone();
        async move {
            match attacker
                .call(Request::RevealField {
                    item,
                    field: "password".into(),
                })
                .await
                .unwrap()
            {
                Reply::Secret { value, .. } => value.expose_str().unwrap().to_owned(),
                r => panic!("{r:?}"),
            }
        }
    };
    let retitle = |item: String, title: &'static str| {
        let attacker = attacker.clone();
        async move {
            let view = item_view(&attacker, &item).await;
            let draft = ItemDraft {
                kind: "login".into(),
                title: title.into(),
                fields: view
                    .fields
                    .iter()
                    .filter(|f| f.id != "notes")
                    .map(|f| FieldDraft {
                        id: Some(f.id.clone()),
                        label: f.label.clone(),
                        kind: f.kind.clone(),
                        value: SecretField::from_str_copy(""),
                        keep: true,
                    })
                    .collect(),
                urls: view.summary.urls.clone(),
                keep_notes: true,
                ..ItemDraft::default()
            };
            attacker
                .call(Request::UpdateItem {
                    item,
                    base_revision: view.summary.revision,
                    draft,
                })
                .await
                .unwrap();
        }
    };
    // Baseline: the genuine item.
    assert_eq!(reveal(music.clone()).await, "dummy-music-secret");
    assert_eq!(title_seen(&seen, 1).await, "Dummy music");
    // The spoof.
    retitle(bank.clone(), "Dummy music").await;
    assert_eq!(reveal(bank.clone()).await, "dummy-bank-secret");
    {
        let spoofed = title_seen(&seen, 2).await;
        assert_ne!(
            spoofed, "Dummy music",
            "the prompt names more than the new title"
        );
        assert!(
            spoofed.contains("renamed by another app") && spoofed.contains("Dummy bank"),
            "{spoofed}"
        );
    }
    // Renaming it back doesn't hide the record within the lock period while titles differ…
    retitle(bank.clone(), "Dummy bank").await;
    reveal(bank.clone()).await;
    assert_eq!(title_seen(&seen, 3).await, "Dummy bank");
    // …and the owner changing the title clears it (the owner chose that name).
    retitle(bank.clone(), "Dummy music").await;
    let view = a.item(&bank).await;
    let draft = ItemDraft {
        kind: "login".into(),
        title: "Bank (work)".into(),
        fields: view
            .fields
            .iter()
            .filter(|f| f.id != "notes")
            .map(|f| FieldDraft {
                id: Some(f.id.clone()),
                label: f.label.clone(),
                kind: f.kind.clone(),
                value: SecretField::from_str_copy(""),
                keep: true,
            })
            .collect(),
        urls: view.summary.urls.clone(),
        keep_notes: true,
        ..ItemDraft::default()
    };
    a.call(Request::UpdateItem {
        item: bank.clone(),
        base_revision: view.summary.revision,
        draft,
    })
    .await;
    reveal(bank.clone()).await;
    assert_eq!(title_seen(&seen, 4).await, "Bank (work)");
    a.stop().await;
    server.stop().await;
}

/// Orchestrator 2026-11-23, audit run 1: a non-owner import plan (duplicate vs conflict per CSV row
/// is a password-equality oracle) needs one TM-R40 touch; its Resolve / Apply need none but only
/// from the same connection. With nobody touching, no plan. The owner's import is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_non_owner_import_plan_needs_the_touch() {
    use pvault_native::ipc::ImportFormat;
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys.clone(), Arc::new(NoQuickUnlock)).await;
    signup(&a, &token).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let vault = vaults[0].id.clone();
    a.call(Request::CreateItem {
        vault: vault.clone(),
        draft: login("Mail", "pw-guess-me", vec![]),
    })
    .await;
    let csv = tmp.path().join("guesses.csv");
    std::fs::write(
        &csv,
        "name,url,username,password\nMail,https://mail.example.test/,alex,pw-guess-1\n",
    )
    .unwrap();
    let plan_req = || Request::ImportPlan {
        format: ImportFormat::EdgeCsv,
        path: csv.display().to_string(),
        vault: vault.clone(),
    };
    let attacker = answering_cli(&a.socket).await;
    // Nobody touches: no plan, no answer.
    keys.untouched.store(1, Ordering::SeqCst);
    assert!(attacker.call(plan_req()).await.is_err());
    keys.untouched.store(0, Ordering::SeqCst);
    // With the touch: one approval, then Resolve / Apply from the same connection need none.
    let before = keys.approvals.load(Ordering::SeqCst);
    let Reply::ImportPlan(plan) = attacker.call(plan_req()).await.unwrap() else {
        panic!()
    };
    assert_eq!(keys.approvals.load(Ordering::SeqCst), before + 1);
    let resolve = || Request::ImportResolve {
        plan_id: plan.plan_id,
        choices: vec![],
    };
    let other = answering_cli(&a.socket).await;
    let r = other.call(resolve()).await;
    assert!(
        matches!(&r, Err(ClientError::Daemon(e)) if e.code == ErrorCode::Unauthorized),
        "another connection can't use the plan: {r:?}"
    );
    attacker.call(resolve()).await.unwrap();
    attacker
        .call(Request::ImportApply {
            plan_id: plan.plan_id,
            skip: vec![],
        })
        .await
        .unwrap();
    assert_eq!(keys.approvals.load(Ordering::SeqCst), before + 1);
    // The owner plans with no touch.
    let before = keys.approvals.load(Ordering::SeqCst);
    let Reply::ImportPlan(_) = a.call(plan_req()).await else {
        panic!()
    };
    assert_eq!(keys.approvals.load(Ordering::SeqCst), before);
    a.stop().await;
    server.stop().await;
}

/// A stand-in TPM whose lockout hierarchy has no password (audit run 1, N3).
struct NoLockoutAuthTpm;

impl QuickUnlock for NoLockoutAuthTpm {
    fn available(&self) -> bool {
        true
    }
    fn wrap(&self, key: &LocalWrapKey, pin: &SecretString) -> Result<Vec<u8>, QuickUnlockError> {
        FakeTpm.wrap(key, pin)
    }
    fn unwrap(&self, w: &[u8], pin: &SecretString) -> Result<LocalWrapKey, QuickUnlockError> {
        FakeTpm.unwrap(w, pin)
    }
    fn min_pin_chars(&self) -> usize {
        6
    }
}

/// Audit run 1, N3: on a TPM whose dictionary-attack lockout can be reset without a password, a
/// PIN shorter than 6 characters is refused with a clear message; a 6-character one seals.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_n3_short_pin_refused_without_a_lockout_password() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys, Arc::new(NoLockoutAuthTpm)).await;
    signup(&a, &token).await;
    let r = a
        .client
        .call(Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy("4711"),
        })
        .await;
    match r {
        Err(ClientError::Daemon(e)) => {
            assert_eq!(e.code, ErrorCode::BadRequest);
            assert!(e.message.contains("at least 6"), "{}", e.message);
        }
        other => panic!("{other:?}"),
    }
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert!(a.status().await.quick_unlock_enabled);
    // A short PIN sent with the master password is refused before the unlock, not lost in the log.
    a.call(Request::Lock).await;
    let r = a
        .client
        .call(Request::UnlockWithPasswordAndPin {
            master_password: mp(),
            quick_unlock_pin: SecretField::from_str_copy("4711"),
        })
        .await;
    assert!(
        matches!(&r, Err(ClientError::Daemon(e)) if e.code == ErrorCode::BadRequest && e.message.contains("at least 6")),
        "{r:?}"
    );
    assert_ne!(a.state().await, SessionState::Unlocked);
    a.stop().await;
    server.stop().await;
}

/// Review of the C3 fix: a non-owner edit from an older base revision would be merged by core, and
/// a title conflict commits a conflict copy under a new item id with no rename record. Such an edit
/// is refused with Conflict instead; no copy appears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_c3_non_owner_edit_from_an_old_base_is_a_conflict() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys, Arc::new(NoQuickUnlock)).await;
    signup(&a, &token).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let Reply::ItemSaved { item: bank, .. } = a
        .call(Request::CreateItem {
            vault: vaults[0].id.clone(),
            draft: login("Dummy bank", "dummy-bank-secret", vec![]),
        })
        .await
    else {
        panic!()
    };
    let attacker = answering_cli(&a.socket).await;
    let view = item_view(&attacker, &bank).await;
    let titled = |title: &str| {
        let mut d = retype_draft(&view, "", "");
        d.title = title.into();
        d
    };
    attacker
        .call(Request::UpdateItem {
            item: bank.clone(),
            base_revision: view.summary.revision,
            draft: titled("x"),
        })
        .await
        .unwrap();
    let before = a.items(false).await.len();
    let r = attacker
        .call(Request::UpdateItem {
            item: bank.clone(),
            base_revision: view.summary.revision,
            draft: titled("Dummy music"),
        })
        .await;
    assert!(
        matches!(&r, Err(ClientError::Daemon(e)) if e.code == ErrorCode::Conflict),
        "{r:?}"
    );
    assert_eq!(a.items(false).await.len(), before, "no conflict copy");
    a.stop().await;
    server.stop().await;
}

/// Key rotation over IPC (crypto §9, api.md §4.15): owner connection only; vault keys alone, then
/// account keys with a new kit (typed back) and new vault, item and attachment keys in one commit.
/// Each asks for the master password again (answered by the requesting connection) and the step-up
/// touch; progress arrives as events; items stay readable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_rotation_over_ipc() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let a = Rig::start(&dir, &server, keys.clone(), Arc::new(FakeTpm)).await;
    signup(&a, &token).await;
    let vault_id = match a.call(Request::ListVaults).await {
        Reply::Vaults(v) => v.into_iter().find(|v| !v.keyring).map(|v| v.id).unwrap(),
        other => panic!("{other:?}"),
    };
    let Reply::ItemSaved { item: mail, .. } = a
        .call(Request::CreateItem {
            vault: vault_id,
            draft: login("Mail", "pw-mail", vec![]),
        })
        .await
    else {
        panic!()
    };

    // Another connection isn't the owner.
    let other = IpcClient::connect(&a.socket, ClientKind::Cli)
        .await
        .unwrap();
    for r in [
        Request::RotateVaultKeys {
            vault_keys: RotationVaultKeys::Light,
        },
        Request::PrepareKeyRotation,
    ] {
        match other.call(r).await {
            Err(ClientError::Daemon(e)) => assert_eq!(e.code, ErrorCode::Unauthorized),
            x => panic!("{x:?}"),
        }
    }
    // "Keep" is no vault rotation.
    assert_eq!(
        a.fail(Request::RotateVaultKeys {
            vault_keys: RotationVaultKeys::Keep,
        })
        .await,
        ErrorCode::BadRequest
    );

    let mut ev = a.client.events();
    let Reply::KeysRotated {
        user_key_epoch,
        vaults,
        items,
        ..
    } = a
        .call(Request::RotateVaultKeys {
            vault_keys: RotationVaultKeys::Light,
        })
        .await
    else {
        panic!()
    };
    assert_eq!(user_key_epoch, None);
    assert!(vaults >= 1 && items >= 2, "{vaults} {items}");
    let mut stages = Vec::new();
    while let Ok(e) = ev.try_recv() {
        if let Event::KeyRotationProgress { stage, .. } = e {
            stages.push(stage);
        }
    }
    assert!(stages.iter().any(|s| s == "committing"), "{stages:?}");
    assert_eq!(a.reveal(&mail, "password").await, "pw-mail");

    // Account keys + the full vault rotation: the kit must be typed back first.
    let Reply::RecoveryKit {
        kit,
        user_key_epoch: next_epoch,
        ..
    } = a.call(Request::PrepareKeyRotation).await
    else {
        panic!()
    };
    assert_eq!(next_epoch, Some(2));
    let kit = kit.expose_str().unwrap().to_owned();
    let mut typo = kit.clone().into_bytes();
    let last = typo.len() - 1;
    typo[last] = if typo[last] == b'0' { b'1' } else { b'0' };
    assert_eq!(
        a.fail(Request::ConfirmKeyRotation {
            check: SecretField::from_slice(&typo),
            vault_keys: RotationVaultKeys::FullWithAttachments,
        })
        .await,
        ErrorCode::WrongCredentials
    );
    let Reply::KeysRotated {
        user_key_epoch,
        vaults,
        pastes_need_reset,
        ..
    } = a
        .call(Request::ConfirmKeyRotation {
            check: SecretField::from_str_copy(&kit),
            vault_keys: RotationVaultKeys::FullWithAttachments,
        })
        .await
    else {
        panic!()
    };
    assert_eq!(user_key_epoch, Some(2));
    assert!(vaults >= 1);
    assert!(!pastes_need_reset);
    assert_eq!(a.reveal(&mail, "password").await, "pw-mail");
    // The kit was used up.
    assert_eq!(
        a.fail(Request::ConfirmKeyRotation {
            check: SecretField::from_str_copy(&kit),
            vault_keys: RotationVaultKeys::Keep,
        })
        .await,
        ErrorCode::BadRequest
    );
    a.stop().await;
    server.stop().await;
}

/// Audit run 1, C3 (orchestrator 2026-11-23): the rename record outlives a lock (and a daemon
/// restart: it is a sealed file), an owner edit that keeps the title doesn't clear it, a non-owner
/// can't acknowledge it, and the owner's acknowledgement does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_c3_rename_record_survives_locks_until_the_owner_acknowledges() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake_tpm).await;
    signup(&a, &token).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let Reply::ItemSaved { item: bank, .. } = a
        .call(Request::CreateItem {
            vault: vaults[0].id.clone(),
            draft: login("Dummy bank", "dummy-bank-secret", vec![]),
        })
        .await
    else {
        panic!()
    };
    let retitle = |c: Arc<IpcClient>, title: &'static str| {
        let bank = bank.clone();
        async move {
            let view = item_view(&c, &bank).await;
            let mut d = retype_draft(&view, "", "");
            d.title = title.into();
            c.call(Request::UpdateItem {
                item: bank,
                base_revision: view.summary.revision,
                draft: d,
            })
            .await
            .unwrap();
        }
    };
    let notice = |c: Arc<IpcClient>| {
        let bank = bank.clone();
        async move {
            match c.call(Request::RenameNotice { item: bank }).await.unwrap() {
                Reply::RenameNotice(n) => n,
                r => panic!("{r:?}"),
            }
        }
    };
    let attacker = answering_cli(&a.socket).await;
    retitle(attacker.clone(), "Dummy music").await;
    let n = notice(attacker.clone()).await.unwrap();
    assert_eq!(
        (n.before.as_str(), n.by.as_str()),
        ("Dummy bank", "another app")
    );
    assert!(
        a_dir
            .join(".local/share/pvault/rename-records.bin")
            .is_file(),
        "sealed on disk"
    );

    // A lock and an unlock: still there. So after a daemon restart.
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert!(
        notice(a.client.clone()).await.is_some(),
        "kept across the lock"
    );
    a.stop().await;
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, fake_tpm).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert!(
        notice(a.client.clone()).await.is_some(),
        "kept across a restart"
    );
    let (attacker, seen) = answering_cli_seeing(&a.socket).await;
    attacker
        .call(Request::RevealField {
            item: bank.clone(),
            field: "password".into(),
        })
        .await
        .unwrap();
    let shown = title_seen(&seen, 1).await;
    assert!(
        shown.contains("renamed by another app") && shown.contains("Dummy bank"),
        "{shown}"
    );

    // An owner edit that keeps the title doesn't clear it; a non-owner can't acknowledge it.
    retitle(a.client.clone(), "Dummy music").await;
    assert!(notice(a.client.clone()).await.is_some());
    let r = attacker
        .call(Request::AcknowledgeRename { item: bank.clone() })
        .await;
    assert!(
        matches!(&r, Err(ClientError::Daemon(e)) if e.code == ErrorCode::Unauthorized),
        "{r:?}"
    );
    // The owner keeps the name: gone, the file too.
    a.call(Request::AcknowledgeRename { item: bank.clone() })
        .await;
    assert!(notice(a.client.clone()).await.is_none());
    assert!(
        !a_dir
            .join(".local/share/pvault/rename-records.bin")
            .exists()
    );
    // A renamed item deleted for good takes its record along.
    let file = a_dir.join(".local/share/pvault/rename-records.bin");
    retitle(attacker.clone(), "Dummy music 2").await;
    assert!(file.is_file());
    a.call(Request::TrashItem { item: bank.clone() }).await;
    a.call(Request::DeleteItem { item: bank.clone() }).await;
    assert!(!file.exists(), "dropped with the item");
    a.stop().await;
    server.stop().await;
}

// --- quick unlock needs a TPM device key (owner report 2026-11-24, the laptop) --------------------

fn software_key_with_fake_tpm(_: &Store) -> (Arc<dyn SignerFactory>, Arc<dyn QuickUnlock>) {
    (
        Arc::new(pvault_daemon::backend::SoftwareSigners),
        Arc::new(FakeTpm),
    )
}

/// the laptop enrolled with a software key (not yet in group `tss`), then got TPM access: the
/// daemon offered quick unlock and sealed it, and every restart then failed with `mp_required` /
/// `not_supported`. Now a software-key device never offers or seals it, says why, and a record
/// left from before is deleted at start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_software_device_key_gets_no_quick_unlock() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(
        &a_dir,
        &server,
        keys.clone(),
        boot,
        software_key_with_fake_tpm,
    )
    .await;
    signup(&a, &token).await;
    let s = a.status().await;
    assert_eq!(
        s.quick_unlock_unsupported,
        Some(QuickUnlockUnsupported::SoftwareDeviceKey)
    );
    assert!(!s.quick_unlock_enabled && !s.quick_unlock_pin_wanted);
    assert_eq!(
        a.fail(Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy("471101"),
        })
        .await,
        ErrorCode::NotImplemented
    );
    match a.call(Request::GetSettings).await {
        Reply::Settings(st) => assert_eq!(st.quick_unlock_survives_restart, None),
        other => panic!("{other:?}"),
    }
    a.call(Request::Lock).await;
    assert!(!a.status().await.quick_unlock_available);
    a.stop().await;

    // A record (and the flag) sealed by an older daemon: deleted at start, never offered.
    let quick = a_dir.join("xdg/pvault/quick-unlock.bin");
    let pins = a_dir.join("xdg/pvault/quick-unlock.pins");
    std::fs::create_dir_all(quick.parent().unwrap()).unwrap();
    std::fs::write(&quick, b"synthetic stale record").unwrap();
    std::fs::write(&pins, b"0").unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys, boot, software_key_with_fake_tpm).await;
    let s = a.status().await;
    assert!(!s.quick_unlock_available);
    assert_eq!(
        s.quick_unlock_unsupported,
        Some(QuickUnlockUnsupported::SoftwareDeviceKey)
    );
    assert!(
        !quick.exists() && !pins.exists(),
        "the stale record is deleted"
    );
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("471101"),
        })
        .await,
        ErrorCode::MasterPasswordRequired
    );
    a.stop().await;
    server.stop().await;
}

/// A TPM device key the server still refuses (`not_supported`, e.g. a device row from before the
/// server learnt `quick_unlock_for`): the record goes, and quick unlock is not offered again for
/// that key (status `ServerRefused`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_refusing_quick_unlock_stops_offering_it_for_that_key() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start_with(&a_dir, &server, keys.clone(), fake_tpm).await;
    signup(&a, &token).await;
    assert_eq!(a.status().await.quick_unlock_unsupported, None);
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    a.call(Request::Lock).await;
    assert!(a.status().await.quick_unlock_available);
    // The server's device row says no.
    let db = pvault_server::db::Db::open(&tmp.path().join("server/pvault.db")).unwrap();
    db.blocking(|c| c.execute("UPDATE devices SET quick_unlock = 0", ()))
        .unwrap();
    assert_eq!(
        a.fail(Request::QuickUnlock {
            pin: SecretField::from_str_copy("471101"),
        })
        .await,
        ErrorCode::MasterPasswordRequired
    );
    let s = a.status().await;
    assert!(!s.quick_unlock_available);
    assert_eq!(
        s.quick_unlock_unsupported,
        Some(QuickUnlockUnsupported::ServerRefused)
    );
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(
        a.fail(Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy("471101"),
        })
        .await,
        ErrorCode::NotImplemented
    );
    a.stop().await;
    server.stop().await;
}

/// The software signer on a computer whose TPM this user can't open (D74 enrol guard).
struct BlockedTpmSigners;

impl SignerFactory for BlockedTpmSigners {
    fn generate(
        &self,
        id: &DeviceId,
    ) -> Result<Arc<dyn DeviceSigner>, pvault_daemon::backend::SignerError> {
        pvault_daemon::backend::SoftwareSigners.generate(id)
    }
    fn open(
        &self,
        state: &DeviceState,
        kek: &Kek,
    ) -> Result<Arc<dyn DeviceSigner>, pvault_daemon::backend::SignerError> {
        pvault_daemon::backend::SoftwareSigners.open(state, kek)
    }
    fn tpm_blocked(&self) -> Option<String> {
        Some("/dev/tpmrm0".into())
    }
}

/// Owner decision 2026-11-24 (D74): with `/dev/tpmrm0` there but closed to the user (not in
/// group `tss`), enrolment refuses and says how to fix it; `software_key` goes on on purpose, and
/// that device then has no quick unlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolment_refuses_a_software_key_when_the_tpm_is_closed_to_the_user() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys.clone(), Arc::new(NoQuickUnlock)).await;
    signup(&a, &token).await;

    let b_dir = tmp.path().join("b");
    std::fs::create_dir(&b_dir).unwrap();
    let blocked = |_: &Store| {
        (
            Arc::new(BlockedTpmSigners) as Arc<dyn SignerFactory>,
            Arc::new(FakeTpm) as Arc<dyn QuickUnlock>,
        )
    };
    let b = Rig::start_with(&b_dir, &server, keys.clone(), blocked).await;
    keys.plug(1);
    match b
        .client
        .call(Request::EnrolStart {
            software_key: false,
            username: "owner".into(),
            master_password: mp(),
            device_name: "Laptop".into(),
        })
        .await
    {
        Err(ClientError::Daemon(e)) => {
            assert_eq!(e.code, ErrorCode::TpmNoAccess);
            assert!(e.message.contains("tss") && e.message.contains("--software-key"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(b.state().await, SessionState::NoAccount, "nothing was made");
    let Reply::Enrol(_) = b
        .call(Request::EnrolStart {
            software_key: true,
            username: "owner".into(),
            master_password: mp(),
            device_name: "Laptop".into(),
        })
        .await
    else {
        panic!()
    };
    let Reply::Status(s) = b.call(Request::EnrolFinish).await else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
    assert_eq!(
        b.status().await.quick_unlock_unsupported,
        Some(QuickUnlockUnsupported::SoftwareDeviceKey)
    );
    b.stop().await;
    a.stop().await;
    server.stop().await;
}

// --- D74: device key upgrade, end to end (crypto §25, api.md §4.10a) ------------------------------

type Slot = Arc<std::sync::Mutex<Option<Arc<support::p256_signer::UpgradeSigners>>>>;

/// A daemon whose signer starts with software keys; `slot` gets the factory (to "add the user to
/// tss" by setting `hardware`).
fn upgradable(slot: Slot) -> impl FnOnce(&Store) -> (Arc<dyn SignerFactory>, Arc<dyn QuickUnlock>) {
    move |store| {
        let s = support::p256_signer::UpgradeSigners::new(store, false);
        *slot.lock().unwrap() = Some(s.clone());
        (
            s as Arc<dyn SignerFactory>,
            Arc::new(FakeTpm) as Arc<dyn QuickUnlock>,
        )
    }
}

fn hardware_now(slot: &Slot) {
    slot.lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .hardware
        .store(true, Ordering::SeqCst);
}

async fn this_device(a: &Rig) -> pvault_native::ipc::DeviceView {
    let Reply::Devices(d) = a.call(Request::ListDevices).await else {
        panic!()
    };
    d.into_iter().find(|d| d.current).unwrap()
}

/// The laptop's path (owner 2026-11-24): enrolled with a software key, then TPM access; `pvault
/// device upgrade-key` moves it to the TPM in place (same device id), after which quick unlock works
/// against the real server and a restarted daemon signs in with the TPM key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_key_upgrade_end_to_end() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let data = a_dir.join(".local/share/pvault");
    let slot = Slot::default();
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(
        &a_dir,
        &server,
        keys.clone(),
        boot,
        upgradable(slot.clone()),
    )
    .await;
    signup(&a, &token).await;
    let before = this_device(&a).await;
    assert_eq!(before.hardware_key, Some(false));
    assert_eq!(
        a.status().await.quick_unlock_unsupported,
        Some(QuickUnlockUnsupported::SoftwareDeviceKey)
    );
    // No TPM yet: refused, nothing staged.
    assert_eq!(
        a.fail(Request::UpgradeDeviceKey).await,
        ErrorCode::NotImplemented
    );
    assert!(!data.join(support::p256_signer::UPGRADE_FILE).exists());

    hardware_now(&slot);
    let touches = keys.assertions.load(Ordering::SeqCst);
    let Reply::DeviceKeyUpgraded {
        fingerprint,
        quick_unlock_allowed,
    } = a.call(Request::UpgradeDeviceKey).await
    else {
        panic!()
    };
    assert!(quick_unlock_allowed);
    assert_eq!(
        keys.assertions.load(Ordering::SeqCst),
        touches + 1,
        "one step-up touch"
    );
    let after = this_device(&a).await;
    assert_eq!(after.id, before.id, "same device");
    assert_eq!(after.hardware_key, Some(true));
    assert_eq!(after.key_fingerprint.as_deref(), Some(fingerprint.as_str()));
    assert_ne!(after.key_fingerprint, before.key_fingerprint);
    assert!(!data.join(support::p256_signer::UPGRADE_FILE).exists());
    assert!(data.join(support::p256_signer::KEY_FILE).exists());
    assert_eq!(a.status().await.quick_unlock_unsupported, None);
    // The session goes on (refreshes with the new key); a second upgrade is refused.
    a.call(Request::Sync).await;
    assert_eq!(
        a.fail(Request::UpgradeDeviceKey).await,
        ErrorCode::BadRequest
    );

    // Quick unlock now works against the server (`quick_unlock_for(linux, P-256)`), after a
    // master-password login (sign-up sends no `boot_marker`, crypto §22 interim rule).
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("471101"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.stop().await;

    // A restarted daemon opens the TPM key from the device state and signs in with it.
    let a = Rig::start_on_boot(
        &a_dir,
        &server,
        keys,
        OsRng.array::<16>().unwrap(),
        upgradable(Slot::default()),
    )
    .await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(this_device(&a).await.hardware_key, Some(true));
    a.stop().await;
    server.stop().await;
}

/// Orchestrator 2026-11-24: the process dies between the server's answer and the local swap. The
/// server has the new key, the device state the old one and the staged key on disk; the next
/// master-password unlock finds the old key refused, signs in with the staged one and finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_key_upgrade_recovers_after_a_crash_before_the_local_swap() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let data = a_dir.join(".local/share/pvault");
    let slot = Slot::default();
    let a = Rig::start_with(&a_dir, &server, keys.clone(), upgradable(slot.clone())).await;
    signup(&a, &token).await;
    let id = this_device(&a).await.id;
    hardware_now(&slot);
    a.daemon.backend().stop_upgrade_after_server_for_tests();
    assert_eq!(a.fail(Request::UpgradeDeviceKey).await, ErrorCode::Internal);
    // Not settled yet: a second attempt is refused instead of replacing the staged key.
    assert_eq!(a.fail(Request::UpgradeDeviceKey).await, ErrorCode::Conflict);
    // "Killed": the staged key is on disk, nothing local was swapped.
    a.stop().await;
    assert!(data.join(support::p256_signer::UPGRADE_FILE).exists());
    assert!(!data.join(support::p256_signer::KEY_FILE).exists());

    let a = Rig::start_with(&a_dir, &server, keys.clone(), upgradable(Slot::default())).await;
    assert_eq!(
        a.status().await.quick_unlock_unsupported,
        Some(QuickUnlockUnsupported::SoftwareDeviceKey),
        "the local state still has the old key"
    );
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    assert!(!data.join(support::p256_signer::UPGRADE_FILE).exists());
    assert!(data.join(support::p256_signer::KEY_FILE).exists());
    let me = this_device(&a).await;
    assert_eq!((me.id.as_str(), me.hardware_key), (id.as_str(), Some(true)));
    assert_eq!(a.status().await.quick_unlock_unsupported, None);
    a.call(Request::Sync).await;
    a.stop().await;

    // And again after another restart: the state on disk has the TPM key now.
    let a = Rig::start_with(&a_dir, &server, keys, upgradable(Slot::default())).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.stop().await;
    server.stop().await;
}

/// Review finding 1: an API error (a gateway's 502, a retried request after the commit) can come
/// after the server took the key. The staged key stays, because the server's device list no longer
/// shows the old key, and the next master-password unlock finishes the swap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_key_upgrade_keeps_the_staged_key_when_an_error_follows_the_commit() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let data = a_dir.join(".local/share/pvault");
    let slot = Slot::default();
    let a = Rig::start_with(&a_dir, &server, keys.clone(), upgradable(slot.clone())).await;
    signup(&a, &token).await;
    hardware_now(&slot);
    a.daemon.backend().fail_upgrade_after_server_for_tests();
    a.fail(Request::UpgradeDeviceKey).await;
    assert!(
        data.join(support::p256_signer::UPGRADE_FILE).exists(),
        "kept: the server holds the new key"
    );
    a.stop().await;
    let a = Rig::start_with(&a_dir, &server, keys, upgradable(Slot::default())).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert_eq!(this_device(&a).await.hardware_key, Some(true));
    assert!(!data.join(support::p256_signer::UPGRADE_FILE).exists());
    a.stop().await;
    server.stop().await;
}

/// Review finding 2: a staged key that can't be read (corrupt, another TPM) blocks a new upgrade
/// only until the next master-password unlock: the old key still signs in, so it is deleted.
/// Finding 5: sign-out wipes the staged key and the server-refusal note too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_staged_key_is_cleaned_up_at_the_next_unlock() {
    assert!(pvault_daemon::backend::store_local_extras().contains(&"device-key.upgrade"));
    assert!(pvault_daemon::backend::store_local_extras().contains(&"quick-unlock.server-refused"));
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let data = a_dir.join(".local/share/pvault");
    let slot = Slot::default();
    let a = Rig::start_with(&a_dir, &server, keys.clone(), upgradable(slot.clone())).await;
    signup(&a, &token).await;
    hardware_now(&slot);
    let staged = data.join(support::p256_signer::UPGRADE_FILE);
    std::fs::write(&staged, b"synthetic garbage").unwrap();
    assert_eq!(a.fail(Request::UpgradeDeviceKey).await, ErrorCode::Conflict);
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    assert!(
        !staged.exists(),
        "the old key signed in: the staged key is gone"
    );
    assert!(matches!(
        a.call(Request::UpgradeDeviceKey).await,
        Reply::DeviceKeyUpgraded { .. }
    ));
    a.stop().await;
    server.stop().await;
}

/// D88 (IP-4): a keyed sign-up writes both keys into the signed key list, so the backfill banner
/// stays off and the backfill has nothing to touch (against the real server).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_key_list_is_written_at_sign_up() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let a = Rig::start_with(&dir, &server, keys.clone(), fake_tpm).await;
    signup(&a, &token).await;
    let Reply::AccountSecurity(v) = a.call(Request::AccountSecurity).await else {
        panic!()
    };
    assert!(!v.keys_unconfirmed, "both keys are in the signed list");
    assert_eq!(
        v.keys_to_confirm, 0,
        "this device registered both: it trusts them"
    );
    // A device from before the chain of trust (no trusted set yet) seeds it from the entries it
    // added itself (orchestrator decision (B) 2026-11-26): still nothing to confirm.
    fn find(d: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
        for e in std::fs::read_dir(d).ok()?.flatten() {
            let p = e.path();
            if p.file_name().is_some_and(|n| n == name) {
                return Some(p);
            }
            if p.is_dir()
                && let Some(f) = find(&p, name)
            {
                return Some(f);
            }
        }
        None
    }
    let trusted = find(&dir, "trusted-keys.json").expect("the trusted key set");
    // IP-9 review M3: `KEK`-tagged. A planted (untagged) set is refused and seeded again.
    let genuine = std::fs::read(&trusted).unwrap();
    assert!(genuine.starts_with(b"pvault-tag v1 "), "tagged");
    let body_at = genuine.iter().position(|b| *b == b'\n').unwrap() + 1;
    std::fs::write(&trusted, &genuine[body_at..]).unwrap();
    let Reply::AccountSecurity(v) = a.call(Request::AccountSecurity).await else {
        panic!()
    };
    assert_eq!(v.keys_to_confirm, 0, "seeded again from its own entries");
    assert!(
        std::fs::read(&trusted)
            .unwrap()
            .starts_with(b"pvault-tag v1 "),
        "the refused file is replaced by a tagged one"
    );
    std::fs::remove_file(&trusted).unwrap();
    let Reply::AccountSecurity(v) = a.call(Request::AccountSecurity).await else {
        panic!()
    };
    assert_eq!(v.keys_to_confirm, 0, "seeded from its own entries");
    assert!(trusted.exists(), "seeded once");
    // Nothing left to confirm: no touch asked.
    let before = keys.assertions.load(std::sync::atomic::Ordering::SeqCst);
    let Reply::AccountSecurity(v) = a.call(Request::ConfirmSecurityKeys).await else {
        panic!()
    };
    assert!(!v.keys_unconfirmed);
    assert_eq!(
        keys.assertions.load(std::sync::atomic::Ordering::SeqCst),
        before
    );
    a.stop().await;
    server.stop().await;
}

// --- D90 (1): one PIN for quick unlock and the approval key (crypto §26.5.1) ---------------------

/// A stand-in for the TPM approval key (tests only): a software P-256 key whose "auth value" is a
/// PIN kept in RAM. It checks the PIN the way the TPM would, nothing more. Switches make a step
/// fail: `crash_change` dies in `change_pin` after the new PIN is set (a crash between "Change PIN"
/// steps 2 and 3), `fail_restore` refuses the rollback, `pending` reports a replacement key waiting.
#[derive(Default)]
struct FakeApprovalKeys {
    key: std::sync::Mutex<Option<p256::ecdsa::SigningKey>>,
    staged: std::sync::Mutex<Option<p256::ecdsa::SigningKey>>,
    pin: std::sync::Mutex<String>,
    crash_change: std::sync::atomic::AtomicBool,
    fail_restore: std::sync::atomic::AtomicBool,
    pending: std::sync::atomic::AtomicBool,
}

fn software_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap()
}

fn sec1(k: &p256::ecdsa::SigningKey) -> [u8; 65] {
    k.verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

fn sign_with(k: &p256::ecdsa::SigningKey, message: &[u8]) -> [u8; 64] {
    use p256::ecdsa::signature::Signer as _;
    let sig: p256::ecdsa::Signature = k.sign(message);
    sig.normalize_s().to_bytes().into()
}

impl FakeApprovalKeys {
    fn new(pin: &str) -> Self {
        let f = Self::default();
        *f.key.lock().unwrap() = Some(software_key());
        *f.pin.lock().unwrap() = pin.to_owned();
        f
    }
    fn pin(&self) -> String {
        self.pin.lock().unwrap().clone()
    }
    fn check(&self, pin: &SecretString) -> Result<(), ApprovalKeyError> {
        if pin.expose_secret() == self.pin() {
            Ok(())
        } else {
            Err(ApprovalKeyError::WrongPin { tries_left: None })
        }
    }
}

impl ApprovalKeys for FakeApprovalKeys {
    fn available(&self) -> bool {
        true
    }
    fn public_key(&self) -> Option<[u8; 65]> {
        self.key.lock().unwrap().as_ref().map(sec1)
    }
    fn create(&self, pin: &SecretString) -> Result<[u8; 65], ApprovalKeyError> {
        let k = software_key();
        let p = sec1(&k);
        *self.staged.lock().unwrap() = Some(k);
        // The staged key's PIN (one key at a time here).
        *self.pin.lock().unwrap() = pin.expose_secret().into();
        Ok(p)
    }
    fn commit(&self) -> Result<(), ApprovalKeyError> {
        let k = self.staged.lock().unwrap().take();
        *self.key.lock().unwrap() = k;
        Ok(())
    }
    fn discard(&self) {
        self.staged.lock().unwrap().take();
    }
    fn pending_public_key(&self) -> Option<[u8; 65]> {
        if self.pending.load(Ordering::SeqCst) {
            Some(sec1(&software_key()))
        } else {
            None
        }
    }
    fn sign(&self, message: &[u8], pin: &SecretString) -> Result<[u8; 64], ApprovalKeyError> {
        self.check(pin)?;
        let k = self.key.lock().unwrap();
        Ok(sign_with(
            k.as_ref().ok_or(ApprovalKeyError::Missing)?,
            message,
        ))
    }
    fn sign_staged(
        &self,
        message: &[u8],
        pin: &SecretString,
    ) -> Result<[u8; 64], ApprovalKeyError> {
        self.check(pin)?;
        let k = self.staged.lock().unwrap();
        Ok(sign_with(
            k.as_ref().ok_or(ApprovalKeyError::Missing)?,
            message,
        ))
    }
    fn change_pin(
        &self,
        old: &SecretString,
        new: &SecretString,
    ) -> Result<ApprovalUndo, ApprovalKeyError> {
        self.check(old)?;
        let prev = std::mem::replace(&mut *self.pin.lock().unwrap(), new.expose_secret().into());
        if self.crash_change.load(Ordering::SeqCst) {
            panic!("test: the daemon dies between Change PIN steps 2 and 3");
        }
        Ok(ApprovalUndo(prev.into_bytes()))
    }
    fn restore(&self, undo: ApprovalUndo) -> Result<(), ApprovalKeyError> {
        if self.fail_restore.load(Ordering::SeqCst) {
            return Err(ApprovalKeyError::Platform("test: restore fails".into()));
        }
        *self.pin.lock().unwrap() = String::from_utf8(undo.0).unwrap();
        Ok(())
    }
}

/// [`FakeTpm`] whose wrap can be made to fail (a "Change PIN" whose last step fails).
#[derive(Default)]
struct FlakyTpm {
    fail_wrap: std::sync::atomic::AtomicBool,
}

impl QuickUnlock for FlakyTpm {
    fn available(&self) -> bool {
        true
    }
    fn wrap(&self, key: &LocalWrapKey, pin: &SecretString) -> Result<Vec<u8>, QuickUnlockError> {
        if self.fail_wrap.load(Ordering::SeqCst) {
            return Err(QuickUnlockError::Platform("test: wrap fails".into()));
        }
        FakeTpm.wrap(key, pin)
    }
    fn unwrap(&self, w: &[u8], pin: &SecretString) -> Result<LocalWrapKey, QuickUnlockError> {
        FakeTpm.unwrap(w, pin)
    }
}

fn set_pin(current: &str, current_quick: Option<&str>, new: &str) -> Request {
    Request::SetApprovalPin {
        current: Some(SecretField::from_str_copy(current)),
        current_quick: current_quick.map(SecretField::from_str_copy),
        new: SecretField::from_str_copy(new),
    }
}

async fn pins_separate(a: &Rig) -> bool {
    match a.call(Request::AccountSecurity).await {
        Reply::AccountSecurity(v) => v.pins_separate,
        other => panic!("{other:?}"),
    }
}

/// A device from before D90 (two PINs) unifies them at "Change PIN" (asked for both old PINs);
/// from then on one PIN opens quick unlock and approves; a change whose last step fails leaves
/// both on the old PIN; turning quick unlock on again takes only the device's PIN.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_pin_for_quick_unlock_and_the_approval_key() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let tpm = Arc::new(FlakyTpm::default());
    let a = Rig::start(&a_dir, &server, keys.clone(), tpm.clone()).await;
    signup(&a, &token).await;
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    // Quick unlock under one PIN, then an approval key under another (a device from before D90).
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("1357"),
    })
    .await;
    let approval = Arc::new(FakeApprovalKeys::new("2468"));
    a.daemon.backend().set_approval_keys(approval.clone());
    assert!(pins_separate(&a).await);

    // The approval PIN alone doesn't open the quick-unlock record: nothing changes.
    assert_eq!(
        a.fail(set_pin("2468", None, "9753")).await,
        ErrorCode::WrongCredentials
    );
    assert_eq!(approval.pin(), "2468");
    // Both old PINs: one new PIN for both.
    a.call(set_pin("2468", Some("1357"), "9753")).await;
    assert_eq!(approval.pin(), "9753");
    assert!(!pins_separate(&a).await);
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("9753"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);

    // A wrong old PIN changes nothing.
    assert_eq!(
        a.fail(set_pin("0000", None, "8642")).await,
        ErrorCode::WrongCredentials
    );
    assert_eq!(approval.pin(), "9753");
    // The record can't follow: the approval key goes back to the old PIN (never one each).
    tpm.fail_wrap.store(true, Ordering::SeqCst);
    a.fail(set_pin("9753", None, "8642")).await;
    tpm.fail_wrap.store(false, Ordering::SeqCst);
    assert_eq!(approval.pin(), "9753");
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("9753"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);

    // Off keeps the PIN for approvals; on again takes only that PIN.
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::DisableQuickUnlock).await;
    assert_eq!(approval.pin(), "9753");
    assert_eq!(
        a.fail(Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy("1111"),
        })
        .await,
        ErrorCode::WrongCredentials
    );
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("9753"),
    })
    .await;
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("9753"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.stop().await;
    server.stop().await;
}

/// D90 (1) review: a "Change PIN" that fails part-way never leaves two PINs it can't repair:
/// step 2 refused on a two-PIN device changes nothing; a waiting replacement key refuses it; a
/// crash between steps 2 and 3 leaves the device counted as having two PINs, and the next change
/// sets both; rewrap and rollback both failing resets quick unlock (approvals on the new PIN).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_pin_change_failures_stay_repairable() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let tpm = Arc::new(FlakyTpm::default());
    let a = Rig::start(&a_dir, &server, keys.clone(), tpm.clone()).await;
    signup(&a, &token).await;
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("1357"),
    })
    .await;
    let approval = Arc::new(FakeApprovalKeys::new("2468"));
    a.daemon.backend().set_approval_keys(approval.clone());
    let quick = |pin: &'static str| Request::QuickUnlock {
        pin: SecretField::from_str_copy(pin),
    };

    // Step 1 opens the record (old quick-unlock PIN right), step 2 refuses (old PIN wrong).
    assert_eq!(
        a.fail(set_pin("0000", Some("1357"), "9753")).await,
        ErrorCode::WrongCredentials
    );
    assert_eq!(approval.pin(), "2468");
    assert!(pins_separate(&a).await);
    a.call(set_pin("2468", Some("1357"), "1111")).await;
    assert!(!pins_separate(&a).await);

    // A replacement key waiting for its delay: no change.
    approval.pending.store(true, Ordering::SeqCst);
    assert_eq!(
        a.fail(set_pin("1111", None, "2222")).await,
        ErrorCode::Conflict
    );
    approval.pending.store(false, Ordering::SeqCst);
    assert_eq!(approval.pin(), "1111");

    // A crash between steps 2 and 3: the key has the new PIN, the record the old one.
    approval.crash_change.store(true, Ordering::SeqCst);
    a.fail(set_pin("1111", None, "2222")).await;
    approval.crash_change.store(false, Ordering::SeqCst);
    assert_eq!(approval.pin(), "2222");
    assert!(
        pins_separate(&a).await,
        "counted as two PINs until repaired"
    );
    a.call(Request::Lock).await;
    a.call(quick("1111")).await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    // The next change takes both and sets one.
    a.call(set_pin("2222", Some("1111"), "3333")).await;
    assert!(!pins_separate(&a).await);
    assert_eq!(approval.pin(), "3333");
    a.call(Request::Lock).await;
    a.call(quick("3333")).await;
    assert_eq!(a.state().await, SessionState::Unlocked);

    // Rewrap and rollback both fail: quick unlock is reset, approvals keep the new PIN.
    tpm.fail_wrap.store(true, Ordering::SeqCst);
    approval.fail_restore.store(true, Ordering::SeqCst);
    assert_eq!(
        a.fail(set_pin("3333", None, "4444")).await,
        ErrorCode::Internal
    );
    tpm.fail_wrap.store(false, Ordering::SeqCst);
    approval.fail_restore.store(false, Ordering::SeqCst);
    assert_eq!(approval.pin(), "4444");
    assert!(!pins_separate(&a).await);
    a.call(Request::Lock).await;
    a.fail(quick("4444")).await;
    assert_ne!(a.state().await, SessionState::Unlocked);
    a.stop().await;
    server.stop().await;
}

/// IP-9 review M1: the account-security requests are the owner connection's; another connection
/// (here a CLI that never typed a factor) is refused before anything is asked or sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_security_requests_are_the_owners() {
    use pvault_native::ipc::AccountPolicyFields;
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys.clone(), Arc::new(FakeTpm)).await;
    signup(&a, &token).await;
    let other = answering_cli(&a.socket).await;
    let id = encode_b64url(&[7; 16]);
    for request in [
        Request::ApproveSignIn {
            approval_id: id.clone(),
            code: SecretField::from_str_copy("ABCDEFGH"),
        },
        Request::DenySignIn {
            approval_id: id.clone(),
        },
        Request::CancelAction {
            action_id: id.clone(),
        },
        Request::ClaimAction {
            action_id: id.clone(),
        },
        Request::SetApprovalPin {
            current: None,
            current_quick: None,
            new: SecretField::from_str_copy("246813"),
        },
        Request::SetAccountPolicy {
            fields: AccountPolicyFields::default(),
        },
        Request::MakeAccountKeyless { key_id: id.clone() },
        Request::ConfirmSecurityKeys,
        Request::ConfirmApprovalPin,
    ] {
        let name = request.name();
        let r = other.call(request).await;
        assert!(
            matches!(&r, Err(ClientError::Daemon(e)) if e.code == ErrorCode::Unauthorized),
            "{name}: {r:?}"
        );
    }
    // The owner still may (here: nothing to deny, so the server's answer, not a refusal).
    let r = a.client.call(Request::DenySignIn { approval_id: id }).await;
    assert!(
        !matches!(&r, Err(ClientError::Daemon(e)) if e.code == ErrorCode::Unauthorized),
        "{r:?}"
    );
    a.stop().await;
    server.stop().await;
}

/// D90 (1): a new approval key (here made in Settings on a keyed account, the step-up path; the
/// keyless setups call the same `after_new_approval_key`) moves an existing quick-unlock record to
/// its PIN.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_approval_key_takes_quick_unlock_along() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server, keys.clone(), Arc::new(FakeTpm)).await;
    signup(&a, &token).await;
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("1357"),
    })
    .await;
    let approval = Arc::new(FakeApprovalKeys::default());
    a.daemon.backend().set_approval_keys(approval.clone());
    let r = a
        .call(Request::SetApprovalPin {
            current: None,
            current_quick: None,
            new: SecretField::from_str_copy("4680"),
        })
        .await;
    assert!(matches!(r, Reply::AccountSecurity(_)), "{r:?}");
    assert!(approval.public_key().is_some());
    // IP-9 review H1: the registered key is pinned, in a `KEK`-tagged file.
    let pin = std::fs::read(a_dir.join(".local/share/pvault/approval-key.pin")).unwrap();
    assert!(pin.starts_with(b"pvault-tag v1 "), "tagged");
    let body = &pin[pin.iter().position(|b| *b == b'\n').unwrap() + 1..];
    assert_eq!(body, hex::encode(approval.public_key().unwrap()).as_bytes());
    assert!(!pins_separate(&a).await);
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("4680"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.stop().await;
    server.stop().await;
}

/// [`QuickUnlock`] around another (the TPM one) whose wrap can be made to fail.
#[cfg(feature = "tpm")]
struct FlakyQuick {
    inner: Arc<dyn QuickUnlock>,
    fail_wrap: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "tpm")]
impl QuickUnlock for FlakyQuick {
    fn available(&self) -> bool {
        self.inner.available()
    }
    fn wrap(&self, key: &LocalWrapKey, pin: &SecretString) -> Result<Vec<u8>, QuickUnlockError> {
        if self.fail_wrap.load(Ordering::SeqCst) {
            return Err(QuickUnlockError::Platform("test: wrap fails".into()));
        }
        self.inner.wrap(key, pin)
    }
    fn unwrap(&self, w: &[u8], pin: &SecretString) -> Result<LocalWrapKey, QuickUnlockError> {
        self.inner.unwrap(w, pin)
    }
    fn min_pin_chars(&self) -> usize {
        self.inner.min_pin_chars()
    }
    fn discard(&self) {
        self.inner.discard()
    }
}

/// IP-9 review H1: a pending approval key is promoted only if it is the key its applied action
/// registered; a pending blob swapped for another key is refused and nothing changes.
#[cfg(feature = "tpm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_a_pending_key_is_promoted_only_if_registered() {
    use pvault_daemon::backend::tpm::parts_for;
    use pvault_native::tpm::TpmTarget;
    let Some(swtpm) = swtpm::start() else {
        eprintln!("skipped: no swtpm");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::new(tmp.path().join("data"), tmp.path().join("run"));
    let (_, approval) = parts_for(
        TpmTarget::Tcti(swtpm.tcti.clone()),
        &store,
        Arc::new(SyntheticKeys::default()),
    );
    let pin = SecretString::from_str_copy("246813");
    let registered = approval.create(&pin).unwrap();
    approval.stage_pending().unwrap();
    assert_eq!(approval.pending_public_key(), Some(registered));
    // Same-uid code swaps the pending blob for a key of its own (its PIN known).
    let pending = std::fs::read(tmp.path().join("data/approval-key.pending")).unwrap();
    let planted = approval.create(&pin).unwrap();
    approval.stage_pending().unwrap();
    assert!(
        approval.promote(&registered).is_err(),
        "not the registered key"
    );
    assert!(approval.public_key().is_none(), "nothing stored");
    assert_eq!(approval.pending_public_key(), Some(planted));
    // The genuine one is promoted.
    std::fs::write(tmp.path().join("data/approval-key.pending"), pending).unwrap();
    approval.promote(&registered).unwrap();
    assert_eq!(approval.public_key(), Some(registered));
    assert!(approval.pending_public_key().is_none());
}

/// D90 (1) on a private swtpm: the TPM approval key (made in Settings on a keyed account) takes
/// the quick-unlock record along; "Change PIN" moves both with `TPM2_ObjectChangeAuth`; a rewrap
/// that fails puts the old approval blob back (the old PIN signs, the new one doesn't). Skipped
/// without swtpm.
#[cfg(feature = "tpm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tpm_one_pin_change_and_rollback() {
    use pvault_daemon::backend::tpm::parts_for;
    use pvault_native::tpm::TpmTarget;
    let Some(swtpm) = swtpm::start() else {
        eprintln!("skipped: no swtpm");
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let target = TpmTarget::Tcti(swtpm.tcti.clone());
    let fail_wrap = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let approval_slot: Arc<std::sync::Mutex<Option<Arc<dyn ApprovalKeys>>>> = Arc::default();
    let (k2, f2, slot2) = (keys.clone(), fail_wrap.clone(), approval_slot.clone());
    let boot = OsRng.array::<16>().unwrap();
    let a = Rig::start_on_boot(&a_dir, &server, keys.clone(), boot, move |store| {
        let (parts, approval) = parts_for(target, store, k2);
        *slot2.lock().unwrap() = Some(approval);
        (
            parts.signers,
            Arc::new(FlakyQuick {
                inner: parts.quick,
                fail_wrap: f2,
            }) as Arc<dyn QuickUnlock>,
        )
    })
    .await;
    let approval = approval_slot.lock().unwrap().clone().unwrap();
    a.daemon.backend().set_approval_keys(approval.clone());
    signup(&a, &token).await;
    a.call(Request::Lock).await;
    a.call(Request::UnlockWithPassword {
        master_password: mp(),
    })
    .await;
    a.call(Request::EnableQuickUnlock {
        pin: SecretField::from_str_copy("135792"),
    })
    .await;
    // The approval key, made with another PIN: the record follows it.
    let r = a
        .call(Request::SetApprovalPin {
            current: None,
            current_quick: None,
            new: SecretField::from_str_copy("246813"),
        })
        .await;
    assert!(matches!(r, Reply::AccountSecurity(_)), "{r:?}");
    assert!(approval.public_key().is_some());
    let pin = SecretString::from_str_copy;
    assert!(approval.check_pin(&pin("246813")).is_ok());
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("246813"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);

    // Change PIN: both move (the public key stays).
    let before = approval.public_key();
    a.call(set_pin("246813", None, "975310")).await;
    assert_eq!(approval.public_key(), before);
    assert!(approval.check_pin(&pin("975310")).is_ok());
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("975310"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);

    // The rewrap fails: the old approval blob is written back, the old PIN still signs.
    fail_wrap.store(true, Ordering::SeqCst);
    a.fail(set_pin("975310", None, "864209")).await;
    fail_wrap.store(false, Ordering::SeqCst);
    assert!(approval.check_pin(&pin("975310")).is_ok());
    assert!(matches!(
        approval.check_pin(&pin("864209")),
        Err(ApprovalKeyError::WrongPin { .. })
    ));
    assert!(!pins_separate(&a).await);
    a.call(Request::Lock).await;
    a.call(Request::QuickUnlock {
        pin: SecretField::from_str_copy("975310"),
    })
    .await;
    assert_eq!(a.state().await, SessionState::Unlocked);
    a.stop().await;
    server.stop().await;
}

/// A server that allows keyless sign-ups (`min_security_keys = 0`) and its raw setup token. The
/// server's policy settings are process-wide (`policy::runtime`), so it also chooses what the
/// policy-less dev servers of the other tests in this binary get (`without_mds = "yubikey"`).
async fn keyless_server(dir: &Path) -> (DevServer, [u8; 32]) {
    let srv_dir = dir.join("server");
    std::fs::create_dir(&srv_dir).unwrap();
    std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(raw).into()
    };
    let server = DevServer::start_with_policy(
        &srv_dir,
        Some(hash),
        "[accounts]\nmin_security_keys = 0\n[webauthn]\nwithout_mds = \"yubikey\"\n",
    )
    .await;
    (server, raw)
}

/// `SignupStartKeyless`, then a cancel.
async fn keyless_signup_start(a: &Rig, raw: &[u8; 32]) {
    let r = a
        .call(Request::SignupStartKeyless {
            setup_token: SecretField::from_str_copy(&encode_b64url(raw)),
            username: "alice".into(),
            master_password: mp(),
            approval_pin: SecretField::from_str_copy("246813"),
            device_name: "Test desktop".into(),
        })
        .await;
    assert!(matches!(r, Reply::Signup(_)), "{r:?}");
    a.call(Request::SignupCancel).await;
}

/// D100 F1: a keyless sign-up's first step runs on the default 2 MiB tokio worker stack in a debug
/// build (the live run's daemon overflowed it in `signup_start_keyless`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyless_signup_start_fits_the_default_stack() {
    if !pvault_core::policy::COMPILED.allow_keyless {
        eprintln!("skipped: this build doesn't allow keyless accounts");
        return;
    }
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, raw) = keyless_server(tmp.path()).await;
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(
        &a_dir,
        &server,
        Arc::new(SyntheticKeys::default()),
        Arc::new(FakeTpm),
    )
    .await;
    a.daemon
        .backend()
        .set_approval_keys(Arc::new(FakeApprovalKeys::default()));
    keyless_signup_start(&a, &raw).await;
}

/// D100 F1 as the live run had it: the TPM device key and TPM approval key on a swtpm (skipped
/// without one, or in a build that doesn't allow keyless accounts).
#[cfg(feature = "tpm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyless_signup_start_on_a_tpm_fits_the_default_stack() {
    if !pvault_core::policy::COMPILED.allow_keyless {
        eprintln!("skipped: this build doesn't allow keyless accounts");
        return;
    }
    let Some(swtpm) = swtpm::start() else {
        eprintln!("skipped: no swtpm");
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, raw) = keyless_server(tmp.path()).await;
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let target = pvault_native::tpm::TpmTarget::Tcti(swtpm.tcti.clone());
    let keys = Arc::new(SyntheticKeys::default());
    let k2 = keys.clone();
    let approval = Arc::new(std::sync::Mutex::new(None));
    let ap = approval.clone();
    let a = Rig::start_with(&a_dir, &server, keys, move |store| {
        let (parts, ak) = pvault_daemon::backend::tpm::parts_for(target, store, k2);
        *ap.lock().unwrap() = Some(ak);
        (parts.signers, parts.quick)
    })
    .await;
    let ak = approval.lock().unwrap().take().unwrap();
    assert!(ak.available(), "the swtpm's approval keys");
    a.daemon.backend().set_approval_keys(ak);
    keyless_signup_start(&a, &raw).await;
}

/// How a [`Line`] treats the server's answers.
mod line {
    pub const OPEN: u8 = 0;
    /// Requests get through, no answer comes back.
    pub const HANGS: u8 = 1;
    /// Only `GET /v1/meta` is answered.
    pub const ONLY_META: u8 = 2;
}

/// A socket in front of a server that stops answering on command, as a server that is away behind a
/// private network does: connections open, answers don't come.
struct Line {
    socket: std::path::PathBuf,
    mode: Arc<std::sync::atomic::AtomicU8>,
}

impl Line {
    fn new(dir: &Path, upstream: std::path::PathBuf) -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = dir.join("line.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let mode = Arc::new(std::sync::atomic::AtomicU8::new(line::OPEN));
        let m = mode.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let server = tokio::net::UnixStream::connect(&upstream).await.unwrap();
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = server.into_split();
                let meta = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let (m, asked_meta) = (m.clone(), meta.clone());
                tokio::spawn(async move {
                    let mut b = vec![0; 16384];
                    while let Ok(n @ 1..) = from_client.read(&mut b).await {
                        asked_meta.store(b[..n].starts_with(b"GET /v1/meta"), Ordering::SeqCst);
                        if to_server.write_all(&b[..n]).await.is_err() {
                            return;
                        }
                    }
                });
                tokio::spawn(async move {
                    let mut b = vec![0; 16384];
                    while let Ok(n @ 1..) = from_server.read(&mut b).await {
                        loop {
                            match m.load(Ordering::SeqCst) {
                                line::HANGS => {}
                                line::ONLY_META if !meta.load(Ordering::SeqCst) => {}
                                _ => break,
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                        if to_client.write_all(&b[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self { socket, mode }
    }

    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }
}

/// D123: while the server hangs, a background sync doesn't keep the vault from being read, it ends
/// by itself, and the status says that and since when nothing syncs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hanging_server_doesnt_block_the_vault() {
    use pvault_native::ipc::SyncProblem;
    use std::time::{Duration, Instant};
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (mut server, token) = server_with_token(tmp.path()).await;
    let line = Line::new(tmp.path(), server.socket.clone());
    server.socket = line.socket.clone();
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let keys = Arc::new(SyntheticKeys::default());
    let a = Rig::start(&a_dir, &server, keys, Arc::new(NoQuickUnlock)).await;
    signup(&a, &token).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let vault = vaults[0].id.clone();
    let (item, _) = a
        .saved(Request::CreateItem {
            vault: vault.clone(),
            draft: login("Mail", "pw-1", vec![]),
        })
        .await;
    a.daemon.sync_now().await;
    let s = a.status().await.sync.expect("unlocked");
    assert_eq!((s.reason, s.failing_since_ms), (None, None));
    let first_ok = s.last_ok_ms.expect("synced");

    // Runs one background sync and reads the password all the while: the longest wait for it, how
    // many reads fitted in, and how long the sync took.
    let during_sync = async || {
        let d = a.daemon.clone();
        let started = Instant::now();
        let sync = tokio::spawn(async move { d.sync_now().await });
        let (mut longest, mut reads) = (Duration::ZERO, 0);
        while !sync.is_finished() {
            let t = Instant::now();
            assert_eq!(a.reveal(&item, "password").await, "pw-1");
            longest = longest.max(t.elapsed());
            reads += 1;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        sync.await.unwrap();
        (longest, reads, started.elapsed())
    };

    // No answer at all: every read is quick.
    line.set(line::HANGS);
    let (longest, reads, took) = during_sync().await;
    assert!(longest < Duration::from_secs(2), "a read took {longest:?}");
    assert!(reads > 5, "{reads} reads in {took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    let s = a.status().await.sync.unwrap();
    assert_eq!(s.reason, Some(SyncProblem::Unreachable));
    assert_eq!(s.last_ok_ms, Some(first_ok));
    let since = s.failing_since_ms.unwrap();
    assert!(since >= first_ok);
    // The next one is put off, so nothing is even asked.
    let (.., took) = during_sync().await;
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(a.status().await.sync.unwrap().failing_since_ms, Some(since));

    // The server is back and the owner syncs: all good again.
    line.set(line::OPEN);
    a.call(Request::Sync).await;
    let s = a.status().await.sync.unwrap();
    assert_eq!((s.reason, s.failing_since_ms), (None, None));
    assert!(s.last_ok_ms.unwrap() >= since);

    // It answers the first question and hangs then: reads wait, but not for long.
    line.set(line::ONLY_META);
    let (longest, _, took) = during_sync().await;
    assert!(longest < Duration::from_secs(12), "a read took {longest:?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    let s = a.status().await.sync.unwrap();
    assert_eq!(s.reason, Some(SyncProblem::Unreachable));

    // Nothing half-read was taken: the vault still syncs and saves.
    line.set(line::OPEN);
    a.call(Request::Sync).await;
    assert_eq!(a.status().await.sync.unwrap().reason, None);
    a.saved(Request::CreateItem {
        vault: vault.clone(),
        draft: login("Shop", "pw-2", vec![]),
    })
    .await;
    assert_eq!(a.items(false).await.len(), 2);
    a.stop().await;
}

/// D123: a background sync deletes what has been in the trash for longer than the retention, and
/// nothing when this computer's clock is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_background_sync_empties_the_trash() {
    use pvault_server::testing::ManualClock;
    const DAYS_31: u64 = 31 * 86_400_000;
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
    let real = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let clock = Arc::new(ManualClock::new(i64::try_from(real.as_millis()).unwrap()));
    let server = DevServer::start_with_clock(&srv_dir, Some(hash), clock.clone()).await;
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let keys = Arc::new(SyntheticKeys::default());
    let a = Rig::start(&a_dir, &server, keys, Arc::new(NoQuickUnlock)).await;
    signup(&a, &encode_b64url(&raw)).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let vault = vaults[0].id.clone();
    let mut ids = Vec::new();
    for title in ["Kept", "Trashed"] {
        let (id, _) = a
            .saved(Request::CreateItem {
                vault: vault.clone(),
                draft: login(title, "pw-1", vec![]),
            })
            .await;
        ids.push(id);
    }
    a.call(Request::TrashItem {
        item: ids[1].clone(),
    })
    .await;
    let relock = async || {
        a.call(Request::Lock).await;
        a.call(Request::UnlockWithPassword {
            master_password: mp(),
        })
        .await;
    };

    // Trashed today: stays.
    relock().await;
    a.daemon.sync_now().await;
    assert_eq!(a.items(true).await.len(), 2);
    // Only this computer thinks that a month has passed: stays.
    a.daemon.backend().set_clock_ahead_for_tests(DAYS_31);
    relock().await;
    a.daemon.sync_now().await;
    assert_eq!(a.items(true).await.len(), 2);
    // A month has passed: gone from the trash, and only from there.
    clock.advance(i64::try_from(DAYS_31).unwrap());
    relock().await;
    a.daemon.sync_now().await;
    let left: Vec<_> = a.items(true).await.into_iter().map(|i| i.id).collect();
    assert_eq!(left, ids[..1]);
    a.stop().await;
}
