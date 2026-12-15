//! D61 over the daemon's real IPC, real backend and a stand-in TPM: with the vault locked, a
//! Secret Service read (an app's `Prompt()`) raises the **unlock prompt** in the daemon's prompt
//! window (an in-process client on the socket pair the daemon serves, through `serve_overlay`, as
//! the real launcher does). A wrong PIN is counted and shown in the same prompt; the right PIN
//! unlocks with no owner; the request's approval (click ignored, key PIN, synthetic touch) follows
//! in the same window and the app gets the value. Five wrong PINs drop quick unlock and the
//! prompt switches to the master password. The vault window, after the prompt unlocked, is not
//! the owner until it confirms. All data is synthetic.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod ss_common;
#[allow(dead_code)]
mod support;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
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
    BackendParts, DaemonBackend, KEYRING_INDEX, QuickUnlock, QuickUnlockError, SignerError,
    SignerFactory, Store,
};
use pvault_daemon::bridge::{self, LockWatch};
use pvault_daemon::daemon::{BootClock, Daemon, OverlayLauncher};
use pvault_daemon::listen;
use pvault_daemon::overlay::serve_overlay;
use pvault_daemon::secret_service::client::{self as ss_client, PromptOutcome};
use pvault_daemon::secret_service::wire::{BUS_NAME, DEFAULT_ALIAS_PATH, Secret};
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, IpcClient, PromptAnswer, PromptKind,
    PromptUnlockMethod, Reply, Request, SecretField, SessionState,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use tokio::sync::watch;
use zbus::{OwnedObjectPath, Variant};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const QUICK_PIN: &str = "2718";
const LONG: Duration = Duration::from_secs(30);

/// Test stand-in for the TPM's PIN-sealed object (XOR with SHA-256 of the PIN: never for real use).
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

type D = Daemon<DaemonBackend<UnixTransport>>;

/// How the synthetic prompt window answers the unlock prompt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    /// One wrong PIN, then the right one.
    WrongThenRight,
    /// Wrong PINs until the daemon asks for the master password, then the master password.
    WrongUntilMp,
}

#[derive(Default)]
struct Seen {
    /// Every prompt kind shown, in order.
    kinds: Vec<&'static str>,
    /// The unlock prompt's (method, failed, waiting) on each showing.
    unlock: Vec<(PromptUnlockMethod, u32, u32)>,
    /// What the window's own requests got (it may only answer prompts).
    refused: Vec<ErrorCode>,
}

struct InProcessWindow {
    daemon: Mutex<Weak<D>>,
    seen: Arc<Mutex<Seen>>,
    policy: Mutex<Policy>,
}

fn kind_name(k: &PromptKind) -> &'static str {
    match k {
        PromptKind::UnlockVault { .. } => "unlock",
        PromptKind::ApproveSecretAccess { .. } => "approve-secret-access",
        PromptKind::SecurityKeyPin { .. } => "pin",
        PromptKind::TouchSecurityKey { .. } => "touch",
        _ => "other",
    }
}

impl OverlayLauncher for InProcessWindow {
    fn launch(&self, conn_id: u64, stop: watch::Receiver<bool>) -> Result<(), String> {
        let daemon = self.daemon.lock().unwrap().upgrade().ok_or("no daemon")?;
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().map_err(|e| e.to_string())?;
        serve_overlay(&daemon, conn_id, ours, stop, || {})?;
        let seen = self.seen.clone();
        let policy = *self.policy.lock().unwrap();
        tokio::spawn(async move {
            theirs.set_nonblocking(true).unwrap();
            let s = tokio::net::UnixStream::from_std(theirs).unwrap();
            let client = Arc::new(
                IpcClient::connect_stream(s, ClientKind::PromptOverlay)
                    .await
                    .unwrap(),
            );
            let mut ev = client.events();
            // It is no owner and can't unlock or read on its own, even with the right PIN.
            for r in [
                Request::QuickUnlock {
                    pin: SecretField::from_str_copy(QUICK_PIN),
                },
                Request::ListItems {
                    filter: Default::default(),
                },
            ] {
                if let Err(ClientError::Daemon(e)) = client.call(r).await {
                    seen.lock().unwrap().refused.push(e.code);
                }
            }
            let closed = client.closed();
            tokio::pin!(closed);
            loop {
                let next = tokio::select! {
                    e = ev.recv() => e,
                    () = &mut closed => break,
                };
                let Ok(Event::Prompt(p)) = next else {
                    if matches!(next, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                        break;
                    }
                    continue;
                };
                seen.lock().unwrap().kinds.push(kind_name(&p.kind));
                let answer = match &p.kind {
                    PromptKind::UnlockVault {
                        method,
                        failed,
                        waiting,
                        ..
                    } => {
                        seen.lock()
                            .unwrap()
                            .unlock
                            .push((*method, *failed, *waiting));
                        match (policy, method, failed) {
                            (_, PromptUnlockMethod::MasterPassword, _) => PromptAnswer::Unlock {
                                method: PromptUnlockMethod::MasterPassword,
                                secret: SecretField::from_str_copy(MP),
                                quick_unlock_pin: None,
                            },
                            (Policy::WrongThenRight, _, 0) | (Policy::WrongUntilMp, _, _) => {
                                PromptAnswer::Unlock {
                                    method: PromptUnlockMethod::QuickUnlockPin,
                                    secret: SecretField::from_str_copy("0000"),
                                    quick_unlock_pin: None,
                                }
                            }
                            _ => PromptAnswer::Unlock {
                                method: PromptUnlockMethod::QuickUnlockPin,
                                secret: SecretField::from_str_copy(QUICK_PIN),
                                quick_unlock_pin: None,
                            },
                        }
                    }
                    PromptKind::SecurityKeyPin { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                    }
                    // A click on an approval: must be ignored (only the touch approves).
                    PromptKind::ApproveSecretAccess { .. } => PromptAnswer::Approve,
                    _ => continue,
                };
                let c = client.clone();
                tokio::spawn(async move {
                    let _ = c
                        .call(Request::AnswerPrompt {
                            prompt_id: p.prompt_id,
                            answer,
                        })
                        .await;
                });
            }
        });
        Ok(())
    }
}

async fn call(c: &IpcClient, r: Request) -> Reply {
    c.call(r).await.unwrap()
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

/// Stores an item through the Secret Service (any bus client can; it needs an approval).
#[allow(dead_code)]
async fn wait_overlay_closed(daemon: &D) {
    for _ in 0..200 {
        if daemon.prompter().overlay_connection().is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the overlay stays open");
}

async fn store_item(bus: &ss_common::PrivateBus, label: &str) -> PromptOutcome {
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
        ("org.freedesktop.Secret.Item.Label", Variant::from(label)),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(HashMap::from([("service", "overlay-test")])),
        ),
    ]);
    let secret = Secret {
        session,
        parameters: Vec::new(),
        value: b"synthetic".to_vec(),
        content_type: "text/plain".into(),
    };
    let (_, prompt) = col.create_item(props, &secret, true).await.unwrap();
    ss_client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap()
}

/// Reads the item through the Secret Service: `Unlock` (a prompt that waits for the vault, then
/// the approval), then the value.
async fn read_item(bus: &ss_common::PrivateBus, item: &OwnedObjectPath) -> Vec<u8> {
    let conn = bus.connect().await;
    let svc = ss_client::service(&conn, BUS_NAME).await.unwrap();
    let session = ss_client::open_plain_session(&svc).await.unwrap();
    let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    let outcome = ss_client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap();
    assert!(
        matches!(outcome, PromptOutcome::Completed(_)),
        "{outcome:?}"
    );
    let ip = ss_client::item(&conn, BUS_NAME, item.clone())
        .await
        .unwrap();
    ip.get_secret(&session.as_ref())
        .await
        .unwrap()
        .value
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_lookup_unlocks_in_the_prompt_then_asks_the_touch() {
    let Some(bus) = ss_common::PrivateBus::start() else {
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());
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
            keys: keys.clone(),
            quick: Arc::new(FakeTpm),
        },
        OsRng.array::<16>().unwrap(),
    )
    .unwrap();
    let daemon = Arc::new(Daemon::new(
        backend,
        LockPolicy::default(),
        Arc::new(BootClock),
    ));
    let window = Arc::new(InProcessWindow {
        daemon: Mutex::new(Arc::downgrade(&daemon)),
        seen: Arc::new(Mutex::new(Seen::default())),
        policy: Mutex::new(Policy::WrongThenRight),
    });
    daemon.set_overlay_launcher(window.clone());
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

    // The owner's vault window signs up and turns quick unlock on (its own prompts stay there).
    let vault_window = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Desktop)
            .await
            .unwrap(),
    );
    let mut ev = vault_window.events();
    let me = vault_window.clone();
    let vault_window_unlock_prompts = Arc::new(AtomicUsize::new(0));
    let vwp = vault_window_unlock_prompts.clone();
    let window_ui = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            let answer = match p.kind {
                PromptKind::SecurityKeyPin { .. } => {
                    PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                }
                PromptKind::ConfirmFingerprint { .. } => PromptAnswer::Approve,
                PromptKind::ConfirmMasterPassword { .. } => {
                    PromptAnswer::Secret(SecretField::from_str_copy(MP))
                }
                PromptKind::UnlockVault { .. } => {
                    vwp.fetch_add(1, Ordering::SeqCst);
                    continue;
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
    call(
        &vault_window,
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
            &vault_window,
            Request::SignupAddSecurityKey {
                label: label.into(),
            },
        )
        .await;
    }
    let Reply::RecoveryKit { kit, .. } = call(&vault_window, Request::SignupRecoveryKit).await
    else {
        panic!()
    };
    call(
        &vault_window,
        Request::SignupConfirmRecoveryKit { check: kit },
    )
    .await;
    call(&vault_window, Request::SignupFinish).await;
    // Quick unlock needs an MP login on this boot (the server records it), as on a real device.
    call(&vault_window, Request::Lock).await;
    call(
        &vault_window,
        Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        },
    )
    .await;
    call(
        &vault_window,
        Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy(QUICK_PIN),
        },
    )
    .await;

    // Edge stores its Safe Storage key (one approval), then the vault locks.
    let outcome = store_item(&bus, "Chromium Safe Storage (synthetic)").await;
    let PromptOutcome::Completed(v) = outcome else {
        panic!("{outcome:?}")
    };
    let item = OwnedObjectPath::try_from(v).unwrap();
    assert_eq!(keys.approvals.load(Ordering::SeqCst), 1);
    wait_overlay_closed(&daemon).await;
    call(&vault_window, Request::Lock).await;
    let Reply::Status(st) = call(&vault_window, Request::Status).await else {
        panic!()
    };
    assert_eq!(st.state, SessionState::Locked);
    assert!(st.quick_unlock_available);
    let shown = window.seen.lock().unwrap().kinds.len();

    // Locked: Edge reads it. The prompt window asks for the PIN (one wrong, then right), the
    // approval follows there, a touch approves, Edge gets the value.
    let value = read_item(&bus, &item).await;
    assert_eq!(value, b"synthetic");
    assert_eq!(
        keys.approvals.load(Ordering::SeqCst),
        2,
        "the touch came after"
    );
    {
        let seen = window.seen.lock().unwrap();
        let kinds: Vec<&str> = seen.kinds[shown..].to_vec();
        assert_eq!(kinds[0], "unlock", "{kinds:?}");
        let unlock_shown = kinds.iter().filter(|k| **k == "unlock").count();
        assert_eq!(
            unlock_shown, 2,
            "shown, then again with the wrong PIN: {kinds:?} {:?}",
            seen.unlock
        );
        let after: Vec<&str> = kinds
            .iter()
            .skip_while(|k| **k == "unlock")
            .copied()
            .collect();
        assert_eq!(after.first(), Some(&"approve-secret-access"), "{kinds:?}");
        assert_eq!(
            seen.unlock,
            vec![
                (PromptUnlockMethod::QuickUnlockPin, 0, 1),
                (PromptUnlockMethod::QuickUnlockPin, 1, 1),
            ]
        );
        assert!(
            seen.refused.iter().all(|c| *c == ErrorCode::Unauthorized) && !seen.refused.is_empty(),
            "the prompt window can't unlock or read on its own"
        );
    }
    assert_eq!(
        vault_window_unlock_prompts.load(Ordering::SeqCst),
        0,
        "the vault window never gets the unlock prompt"
    );
    assert!(
        daemon.owner().is_none(),
        "nobody is the owner after a prompt unlock"
    );
    let check = Store::new(paths.data_dir.clone(), paths.runtime_dir.clone());
    assert_eq!(
        check.load_wrong_pins(pvault_daemon::backend::QuickKind::Boot),
        Some(0),
        "the right PIN reset the count"
    );

    // The vault window isn't the owner: it gets a touch per secret until it confirms.
    let Reply::Status(st) = call(&vault_window, Request::Status).await else {
        panic!()
    };
    assert_eq!(st.state, SessionState::Unlocked);
    assert_eq!(st.connection_is_owner, Some(false));
    assert!(st.pin_confirms_owner);
    // Wrong PINs count towards the same five, one each even when sent in parallel (review M1:
    // the checks are serialized and charged before the TPM call).
    let guesses: Vec<_> = (0..3)
        .map(|i| {
            let w = vault_window.clone();
            tokio::spawn(async move {
                w.call(Request::QuickUnlock {
                    pin: SecretField::from_str_copy(&format!("99{i}9")),
                })
                .await
            })
        })
        .collect();
    for g in guesses {
        assert!(matches!(
            g.await.unwrap(),
            Err(ClientError::Daemon(e)) if e.code == ErrorCode::WrongCredentials
        ));
    }
    assert_eq!(
        check.load_wrong_pins(pvault_daemon::backend::QuickKind::Boot),
        Some(3)
    );
    assert!(daemon.owner().is_none());
    let Reply::Status(st) = call(
        &vault_window,
        Request::QuickUnlock {
            pin: SecretField::from_str_copy(QUICK_PIN),
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(st.connection_is_owner, Some(true));
    assert_eq!(
        check.load_wrong_pins(pvault_daemon::backend::QuickKind::Boot),
        Some(0)
    );

    // Five wrong PINs in the prompt: quick unlock is dropped and the prompt asks for the MP.
    call(&vault_window, Request::Lock).await;
    wait_overlay_closed(&daemon).await;
    *window.policy.lock().unwrap() = Policy::WrongUntilMp;
    let before = window.seen.lock().unwrap().unlock.len();
    let value = read_item(&bus, &item).await;
    assert_eq!(value, b"synthetic");
    {
        let seen = window.seen.lock().unwrap();
        let u = &seen.unlock[before..];
        let pins = u
            .iter()
            .filter(|(m, ..)| *m == PromptUnlockMethod::QuickUnlockPin)
            .count();
        assert_eq!(pins, 5, "five PIN tries: {:?}", u.len());
        assert_eq!(u.last().unwrap().0, PromptUnlockMethod::MasterPassword);
    }
    let Reply::Status(st) = call(&vault_window, Request::Status).await else {
        panic!()
    };
    assert_eq!(st.state, SessionState::Unlocked);
    assert!(!st.pin_confirms_owner, "quick unlock is off now");

    let _ = stop_tx.send(());
    serve.abort();
    window_ui.abort();
    server.stop().await;
}
