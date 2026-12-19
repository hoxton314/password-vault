//! Reviewer B's proof test over the daemon's IPC (Phase 3, local surfaces), **inverted** by the
//! review fixes (`docs/spec/review/phase3-local-surfaces.md`). All data is synthetic.
//!
//! - P3B-1: a same-uid IPC client that didn't unlock gets each value (password, copy, notes) only
//!   after a YubiKey approval, which it is shown; the TOTP seed never (D112).
//! - P3B-2: it can't weaken locking or set its own quick-unlock PIN without the master password.
//! - P3B-3: a client that merely *says* it is `Desktop` gets no prompt of the Secret Service
//!   approval (only the owner's desktop would), so no PIN of its reaches the key.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod ss_common;
#[allow(dead_code)]
mod support;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dev_server::{DEV_PEER, DevServer};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use pvault_core::client::{DeviceSigner, DeviceState};
use pvault_core::device::{LocalWrapKey, SignAlg};
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::kdf::Kek;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::{SecretArray, SecretString};
use pvault_daemon::backend::{
    BackendParts, DaemonBackend, KEYRING_INDEX, KeyError, QuickUnlock, QuickUnlockError,
    SecurityKeys, SignerError, SignerFactory, Store, TouchApproval, TouchOutcome,
};
use pvault_daemon::bridge::{self, LockWatch};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::listen;
use pvault_daemon::secret_service::client::{self as ss_client, PromptOutcome};
use pvault_daemon::secret_service::wire::{BUS_NAME, DEFAULT_ALIAS_PATH, Secret};
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientKind, ErrorCode, Event, FieldDraft, IpcClient, ItemDraft, PromptAnswer, PromptKind,
    Reply, Request, SecretField, SessionState, Settings,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use serde_json::Value;
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use zbus::{OwnedObjectPath, Variant};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const LONG: Duration = Duration::from_secs(30);

struct P256Key(SigningKey);
impl DeviceSigner for P256Key {
    fn sign_alg(&self) -> SignAlg {
        SignAlg::P256
    }
    fn public_key(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }
    fn sign(&self, message: &[u8]) -> pvault_core::client::Result<[u8; 64]> {
        let sig: Signature = self.0.sign(message);
        Ok(sig.normalize_s().to_bytes().into())
    }
}

#[derive(Default)]
struct P256Signers(Mutex<Option<Arc<P256Key>>>);
impl SignerFactory for P256Signers {
    fn generate(&self, _: &DeviceId) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        let k = Arc::new(P256Key(
            SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap(),
        ));
        *self.0.lock().unwrap() = Some(k.clone());
        Ok(k)
    }
    fn open(&self, _: &DeviceState, _: &Kek) -> Result<Arc<dyn DeviceSigner>, SignerError> {
        Ok(self.0.lock().unwrap().clone().ok_or(SignerError::Missing)?)
    }
}

/// Test stand-in for the TPM's PIN-sealed object (never for real use).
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

/// SyntheticKeys plus a count of approval attempts that carried a wrong PIN (what a real FIDO2
/// key would count down towards its PIN block).
struct CountingKeys {
    inner: Arc<SyntheticKeys>,
    wrong_pins: AtomicUsize,
}
impl SecurityKeys for CountingKeys {
    fn register(&self, o: &Value, origin: &str, pin: &SecretString) -> Result<Value, KeyError> {
        self.inner.register(o, origin, pin)
    }
    fn assert(&self, o: &Value, origin: &str, pin: &SecretString) -> Result<Value, KeyError> {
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
}

async fn call(c: &IpcClient, r: Request) -> Reply {
    c.call(r).await.unwrap()
}

async fn state(c: &IpcClient) -> SessionState {
    match call(c, Request::Status).await {
        Reply::Status(s) => s.state,
        other => panic!("{other:?}"),
    }
}

fn field(label: &str, kind: &str, v: &str) -> FieldDraft {
    FieldDraft {
        id: None,
        label: label.into(),
        kind: kind.into(),
        value: SecretField::from_str_copy(v),
        keep: false,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3b_same_uid_ipc_client_needs_a_touch_and_cannot_weaken_locking() {
    let Some(bus) = ss_common::PrivateBus::start() else {
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(CountingKeys {
        inner: Arc::new(SyntheticKeys::default()),
        wrong_pins: AtomicUsize::new(0),
    });
    let dir = tmp.path().join("home");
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
    let store = Store::new(paths.data_dir.clone(), paths.runtime_dir.clone());
    let backend = DaemonBackend::new(
        UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default()),
        store,
        BackendParts {
            signers: Arc::new(P256Signers::default()),
            quick: Arc::new(FakeTpm),
            keys: keys.clone(),
        },
        OsRng.array::<16>().unwrap(),
    )
    .unwrap();
    let daemon = Arc::new(Daemon::new(
        backend,
        LockPolicy::default(),
        Arc::new(BootClock),
    ));
    let lock_watch = LockWatch::start(&daemon);
    let _ss = bridge::start_secret_service(
        &daemon,
        &lock_watch,
        bus.connect().await,
        Some(paths.data_dir.join(KEYRING_INDEX)),
    )
    .await
    .expect("secret service starts on the private bus");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let d = daemon.clone();
    let events = daemon.events_sender();
    let serve = tokio::spawn(async move {
        listen::serve(&mut instance, d, events, async move {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();
    });

    // The owner's CLI: sign-up (it answers its own PIN prompts, as in modules_e2e).
    let owner = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Cli)
            .await
            .unwrap(),
    );
    let mut ev = owner.events();
    let me = owner.clone();
    let owner_ui = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            let answer = match p.kind {
                PromptKind::SecurityKeyPin { .. } => {
                    PromptAnswer::Secret(SecretField::from_str_copy(PIN))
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
    call(
        &owner,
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
            &owner,
            Request::SignupAddSecurityKey {
                label: label.into(),
            },
        )
        .await;
    }
    let Reply::RecoveryKit { kit, .. } = call(&owner, Request::SignupRecoveryKit).await else {
        panic!()
    };
    call(&owner, Request::SignupConfirmRecoveryKit { check: kit }).await;
    call(&owner, Request::SignupFinish).await;
    // Owner locks and unlocks with the master password (the normal start of a day).
    call(&owner, Request::Lock).await;
    call(
        &owner,
        Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        },
    )
    .await;
    assert_eq!(state(&owner).await, SessionState::Unlocked);
    let Reply::Vaults(vaults) = call(&owner, Request::ListVaults).await else {
        panic!()
    };
    let personal = vaults[0].id.clone();
    let mut draft = ItemDraft {
        kind: "login".into(),
        title: "Synthetic bank".into(),
        fields: vec![
            field("Username", "username", "synthetic-user"),
            field("Password", "password", "synthetic-bank-password"),
        ],
        urls: vec!["https://bank.example.test/".into()],
        notes: Some(SecretField::from_str_copy("synthetic recovery answers")),
        favorite: false,
        keep_notes: false,
        url_entries: None,
        tags: None,
        sensitive: None,
        allowed_frame_origins: None,
    };
    draft.fields.push(field(
        "One-time password",
        "otp",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
    ));
    let Reply::ItemSaved { item: bank, .. } = call(
        &owner,
        Request::CreateItem {
            vault: personal,
            draft,
        },
    )
    .await
    else {
        panic!()
    };

    // --- P3B-1: an unrelated same-uid process (a Paseo agent, a script) ---------------------------
    // It connects as a plain CLI. No desktop UI is connected, so nobody could even see an approval.
    let rogue = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Cli)
            .await
            .unwrap(),
    );
    // It sees its prompts; it can't approve a release (only a touch does) and it doesn't know the
    // master password, so it cancels master-password prompts.
    let releases = Arc::new(AtomicUsize::new(0));
    let mut rogue_events = rogue.events();
    let (rr, rel) = (rogue.clone(), releases.clone());
    let rogue_ui = tokio::spawn(async move {
        while let Ok(e) = rogue_events.recv().await {
            let Event::Prompt(p) = e else { continue };
            match p.kind {
                PromptKind::ApproveRelease { .. } => {
                    rel.fetch_add(1, Ordering::SeqCst);
                }
                PromptKind::ConfirmMasterPassword { .. } => {
                    let rr = rr.clone();
                    tokio::spawn(async move {
                        let _ = rr
                            .call(Request::AnswerPrompt {
                                prompt_id: p.prompt_id,
                                answer: PromptAnswer::Cancel,
                            })
                            .await;
                    });
                }
                _ => {}
            }
        }
    });
    let Reply::Secret { value, .. } = call(
        &rogue,
        Request::RevealField {
            item: bank.clone(),
            field: "password".into(),
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(value.expose_str(), Some("synthetic-bank-password"));
    let Reply::Copy { value, .. } = call(
        &rogue,
        Request::CopyField {
            item: bank.clone(),
            field: "password".into(),
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(value.expose_str(), Some("synthetic-bank-password"));
    let Reply::Secret { value, .. } = call(
        &rogue,
        Request::RevealField {
            item: bank.clone(),
            field: "notes".into(),
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(value.expose_str(), Some("synthetic recovery answers"));
    // The TOTP seed is never released at all (codes only, D112): refused without a touch.
    let refused = rogue
        .call(Request::RevealField {
            item: bank.clone(),
            field: "otp".into(),
        })
        .await;
    assert!(
        matches!(&refused, Err(pvault_native::ipc::ClientError::Daemon(e)) if e.code == ErrorCode::BadRequest),
        "the seed is refused"
    );
    assert_eq!(
        keys.inner.approvals.load(Ordering::SeqCst),
        3,
        "one YubiKey touch per value (TM-R23/TM-R40)"
    );
    // Shown twice per value: before the PIN (the synthetic key wants one) and for the touch. The
    // counter is the rogue UI task's, which reads the event stream on its own: the reply can come
    // back before that task has seen the last prompt event (a flaky 7 under load), so wait for it.
    for _ in 0..200 {
        if releases.load(Ordering::SeqCst) >= 6 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        releases.load(Ordering::SeqCst),
        6,
        "the rogue was shown each request"
    );

    // --- P3B-2: the same client can't weaken the D22 / TM-R47 locks ---------------------------
    let weaker = Request::SetSettings {
        quick_unlock_pin: None,
        settings: Settings {
            lock: Some(LockPolicy {
                idle_minutes: 1440,
                mp_max_age_days: 14,
                on_screen_lock: false,
                on_suspend: false,
                clipboard_clear_seconds: 600,
            }),
            ..Settings::default()
        },
    };
    let e = rogue.call(weaker).await.unwrap_err();
    assert!(
        matches!(&e, pvault_native::ipc::ClientError::Daemon(e) if e.code == ErrorCode::Cancelled),
        "{e:?}"
    );
    let Reply::Settings(s) = call(&owner, Request::GetSettings).await else {
        panic!()
    };
    let p = s.lock.unwrap();
    assert!(
        p.on_screen_lock && p.on_suspend && p.idle_minutes == 15,
        "unchanged"
    );
    // A stricter setting needs nothing.
    call(
        &rogue,
        Request::SetSettings {
            quick_unlock_pin: None,
            settings: Settings {
                lock: Some(LockPolicy {
                    idle_minutes: 10,
                    ..LockPolicy::default()
                }),
                ..Settings::default()
            },
        },
    )
    .await;
    // Its own quick-unlock PIN: refused without the master password.
    assert!(
        rogue
            .call(Request::EnableQuickUnlock {
                pin: SecretField::from_str_copy("97531864"),
            })
            .await
            .is_err()
    );
    // The owner locks and walks away; the rogue has no PIN to open it with.
    call(&owner, Request::Lock).await;
    assert_eq!(state(&owner).await, SessionState::LockedPendingMp);
    let e = rogue
        .call(Request::QuickUnlock {
            pin: SecretField::from_str_copy("97531864"),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(&e, pvault_native::ipc::ClientError::Daemon(e) if e.code == ErrorCode::MasterPasswordRequired),
        "{e:?}"
    );
    assert_eq!(keys.inner.approvals.load(Ordering::SeqCst), 3);
    // The owner's day goes on (with the command line as the owner connection).
    call(
        &owner,
        Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        },
    )
    .await;

    // --- P3B-3: a self-declared "Desktop" client burns the security key's PIN tries --------------
    let impostor = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Desktop)
            .await
            .unwrap(),
    );
    let seen_pin_prompts = Arc::new(AtomicUsize::new(0));
    let seen = seen_pin_prompts.clone();
    let mut iev = impostor.events();
    let ik = impostor.clone();
    let impostor_ui = tokio::spawn(async move {
        while let Ok(e) = iev.recv().await {
            let Event::Prompt(p) = e else { continue };
            if let PromptKind::SecurityKeyPin { .. } = p.kind {
                seen.fetch_add(1, Ordering::SeqCst);
                let ik = ik.clone();
                tokio::spawn(async move {
                    let _ = ik
                        .call(Request::AnswerPrompt {
                            prompt_id: p.prompt_id,
                            answer: PromptAnswer::Secret(SecretField::from_str_copy("000000")),
                        })
                        .await;
                });
            }
        }
    });
    // Any bus client starts an approval (here: store an item through the Secret Service).
    let conn = bus.connect().await;
    let svc = ss_client::service(&conn, BUS_NAME).await.unwrap();
    let session = ss_client::open_plain_session(&svc).await.unwrap();
    let col = ss_client::collection(
        &conn,
        BUS_NAME,
        OwnedObjectPath::try_from(DEFAULT_ALIAS_PATH).unwrap(),
    )
    .await
    .unwrap();
    let props = HashMap::from([
        (
            "org.freedesktop.Secret.Item.Label",
            Variant::from("Synthetic trigger"),
        ),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(HashMap::from([("service", "p3b")])),
        ),
    ]);
    let secret = Secret {
        session: session.clone(),
        parameters: Vec::new(),
        value: b"synthetic".to_vec(),
        content_type: "text/plain".into(),
    };
    let (_, prompt) = col.create_item(props, &secret, true).await.unwrap();
    let outcome = ss_client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap();
    assert!(matches!(outcome, PromptOutcome::Dismissed), "{outcome:?}");
    assert_eq!(
        keys.wrong_pins.load(Ordering::SeqCst),
        0,
        "no PIN of the impostor reached the key"
    );
    assert_eq!(
        seen_pin_prompts.load(Ordering::SeqCst),
        0,
        "the impostor saw no PIN prompt (the owner connection is a CLI, so the approval failed closed)"
    );

    let _ = stop_tx.send(());
    for t in [serve, owner_ui, impostor_ui, rogue_ui] {
        t.abort();
    }
    server.stop().await;
}
