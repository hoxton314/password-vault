//! The prompt overlay over the daemon's real IPC: a Secret Service approval with the vault window
//! **closed** reaches an overlay the daemon "started" (here an in-process client on the socket
//! pair the daemon serves, through `pvault_daemon::overlay::serve_overlay`, exactly as the real
//! launcher does), the overlay's click doesn't approve, its PIN plus the (synthetic) touch does,
//! it can't ask for anything itself, a same-uid client that only *says* it is the overlay sees
//! nothing, and the daemon closes the overlay once its queue is empty. All data is synthetic.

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
use pvault_core::device::SignAlg;
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::kdf::Kek;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::backend::{
    BackendParts, DaemonBackend, KEYRING_INDEX, SignerError, SignerFactory, Store,
};
use pvault_daemon::bridge::{self, LockWatch};
use pvault_daemon::daemon::{BootClock, Daemon, OverlayLauncher};
use pvault_daemon::listen;
use pvault_daemon::overlay::serve_overlay;
use pvault_daemon::secret_service::client::{self as ss_client, PromptOutcome};
use pvault_daemon::secret_service::wire::{BUS_NAME, DEFAULT_ALIAS_PATH, Secret};
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, IpcClient, PromptAnswer, PromptKind, Reply, Request,
    SecretField, SessionState,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use tokio::sync::watch;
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

type D = Daemon<DaemonBackend<UnixTransport>>;

/// What the synthetic overlay saw and did.
#[derive(Default)]
struct Seen {
    /// (prompt kind, requester pid)
    prompts: Vec<(&'static str, Option<i32>)>,
    /// Answers to its own requests other than `AnswerPrompt`.
    refused: Vec<ErrorCode>,
    /// The daemon closed the overlay's connection.
    closed: bool,
}

/// How the synthetic overlay answers an approval prompt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    /// Click "approve" (must be ignored), then type the PIN when asked.
    ClickThenPin,
    /// Deny (and cancel the PIN).
    Deny,
    /// Click "approve", then type a wrong PIN.
    WrongPin,
}

/// The launcher: the real `serve_overlay` on a socket pair, and a synthetic overlay UI.
struct InProcessOverlay {
    daemon: Mutex<Weak<D>>,
    launches: AtomicUsize,
    seen: Arc<Mutex<Seen>>,
    policy: Mutex<Policy>,
}

fn kind_name(k: &PromptKind) -> &'static str {
    match k {
        PromptKind::ApproveSecretAccess { .. } => "approve-secret-access",
        PromptKind::SecurityKeyPin { .. } => "pin",
        PromptKind::PinRetriesLow { .. } => "pin-retries-low",
        PromptKind::ApproveRelease { .. } => "approve-release",
        PromptKind::ApproveSshUse { .. } => "approve-ssh",
        _ => "other",
    }
}

impl OverlayLauncher for InProcessOverlay {
    fn launch(&self, conn_id: u64, stop: watch::Receiver<bool>) -> Result<(), String> {
        self.launches.fetch_add(1, Ordering::SeqCst);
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
            // It is no owner: it can't get a secret or unlock, even with the master password.
            for r in [
                Request::ListItems {
                    filter: Default::default(),
                },
                Request::UnlockWithPassword {
                    master_password: SecretField::from_str_copy(MP),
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
                match next {
                    Ok(Event::Prompt(p)) => {
                        seen.lock()
                            .unwrap()
                            .prompts
                            .push((kind_name(&p.kind), p.requester_pid));
                        let answer = match (&p.kind, policy) {
                            // The synthetic key "touches" at once, so a denial is the PIN
                            // prompt's Cancel here.
                            (PromptKind::SecurityKeyPin { .. }, Policy::Deny) => {
                                PromptAnswer::Cancel
                            }
                            (PromptKind::SecurityKeyPin { .. }, Policy::WrongPin) => {
                                PromptAnswer::Secret(SecretField::from_str_copy("not-the-pin"))
                            }
                            (PromptKind::SecurityKeyPin { .. }, _) => {
                                PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                            }
                            (PromptKind::PinRetriesLow { .. }, _) => PromptAnswer::Approve,
                            (_, Policy::ClickThenPin | Policy::WrongPin) => PromptAnswer::Approve,
                            (_, Policy::Deny) => PromptAnswer::Deny,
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
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            seen.lock().unwrap().closed = true;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approvals_reach_the_overlay_with_the_vault_window_closed() {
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
            ..Default::default()
        },
        OsRng.array::<16>().unwrap(),
    )
    .unwrap();
    let daemon = Arc::new(Daemon::new(
        backend,
        LockPolicy::default(),
        Arc::new(BootClock),
    ));
    let overlay = Arc::new(InProcessOverlay {
        daemon: Mutex::new(Arc::downgrade(&daemon)),
        launches: AtomicUsize::new(0),
        seen: Arc::new(Mutex::new(Seen::default())),
        policy: Mutex::new(Policy::ClickThenPin),
    });
    daemon.set_overlay_launcher(overlay.clone());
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

    // The owner's vault window signs up (its own ceremonies' prompts stay in the window).
    let window = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Desktop)
            .await
            .unwrap(),
    );
    let mut ev = window.events();
    let me = window.clone();
    let window_prompts = Arc::new(AtomicUsize::new(0));
    let wp = window_prompts.clone();
    let window_ui = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            wp.fetch_add(1, Ordering::SeqCst);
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
        &window,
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
            &window,
            Request::SignupAddSecurityKey {
                label: label.into(),
            },
        )
        .await;
    }
    let Reply::RecoveryKit { kit, .. } = call(&window, Request::SignupRecoveryKit).await else {
        panic!()
    };
    call(&window, Request::SignupConfirmRecoveryKit { check: kit }).await;
    call(&window, Request::SignupFinish).await;
    assert_eq!(
        overlay.launches.load(Ordering::SeqCst),
        0,
        "the window's own ceremonies stay in the window"
    );
    let signup_prompts = window_prompts.load(Ordering::SeqCst);
    assert!(signup_prompts > 0);

    // The owner closes the vault window; the vault stays unlocked.
    window_ui.abort();
    drop(window);
    for _ in 0..100 {
        if daemon.owner().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(daemon.owner().is_none(), "the owner connection is gone");
    let other = IpcClient::connect(&paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    assert_eq!(other.welcome().status.state, SessionState::Unlocked);

    // A same-uid process that says it is the overlay, on the public socket.
    let impostor = IpcClient::connect(&paths.socket(), ClientKind::PromptOverlay)
        .await
        .unwrap();
    let mut iev = impostor.events();
    let impostor_prompts = Arc::new(AtomicUsize::new(0));
    let ip = impostor_prompts.clone();
    let impostor_ui = tokio::spawn(async move {
        while let Ok(e) = iev.recv().await {
            if matches!(e, Event::Prompt(_)) {
                ip.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    assert!(matches!(
        impostor
            .call(Request::RevealField {
                item: "x".into(),
                field: "password".into()
            })
            .await,
        Err(ClientError::Daemon(e)) if e.code == ErrorCode::Unauthorized
    ));

    // Edge (here: a bus client) stores its Safe Storage key: the approval reaches the overlay.
    let outcome = store_item(&bus, "Chromium Safe Storage (synthetic)").await;
    assert!(
        matches!(outcome, PromptOutcome::Completed(_)),
        "{outcome:?}"
    );
    assert_eq!(overlay.launches.load(Ordering::SeqCst), 1);
    assert_eq!(
        keys.approvals.load(Ordering::SeqCst),
        1,
        "one touch approved it"
    );
    {
        let seen = overlay.seen.lock().unwrap();
        let me = i32::try_from(std::process::id()).unwrap();
        // Shown, the click ignored, the PIN asked (the synthetic key wants one), shown again.
        assert_eq!(
            seen.prompts,
            vec![
                ("approve-secret-access", Some(me)),
                ("pin", Some(me)),
                ("approve-secret-access", Some(me)),
            ],
            "the caller (this process) is named in every prompt"
        );
        assert_eq!(
            seen.refused,
            vec![ErrorCode::Unauthorized, ErrorCode::Unauthorized],
            "the overlay can't list items or unlock"
        );
    }
    assert!(
        daemon.owner().is_none(),
        "the overlay never became the owner"
    );

    // The daemon closes the overlay shortly after its last prompt.
    for _ in 0..200 {
        if overlay.seen.lock().unwrap().closed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        overlay.seen.lock().unwrap().closed,
        "overlay closed when idle"
    );
    assert_eq!(daemon.prompter().overlay_connection(), None);

    // The next approval starts a new overlay; denying there dismisses the bus prompt and no touch
    // is asked.
    *overlay.policy.lock().unwrap() = Policy::Deny;
    let outcome = store_item(&bus, "Synthetic second").await;
    assert!(matches!(outcome, PromptOutcome::Dismissed), "{outcome:?}");
    assert_eq!(overlay.launches.load(Ordering::SeqCst), 2);
    assert_eq!(keys.approvals.load(Ordering::SeqCst), 1);
    assert_eq!(
        impostor_prompts.load(Ordering::SeqCst),
        0,
        "a self-declared overlay sees no prompt"
    );

    // Nobody touches in time (the key's own timeout): the approval is shown again, with its PIN
    // (one PIN try per round), and a touch in the second round completes Edge's request.
    wait_overlay_closed(&daemon).await; // the synthetic overlay keeps its policy while it runs
    *overlay.policy.lock().unwrap() = Policy::ClickThenPin;
    keys.untouched.store(1, Ordering::SeqCst);
    let shown = overlay.seen.lock().unwrap().prompts.len();
    let outcome = store_item(&bus, "Synthetic after a timeout").await;
    assert!(
        matches!(outcome, PromptOutcome::Completed(_)),
        "{outcome:?}"
    );
    assert_eq!(keys.approvals.load(Ordering::SeqCst), 2);
    {
        let seen = overlay.seen.lock().unwrap();
        let kinds: Vec<&str> = seen.prompts[shown..].iter().map(|(k, _)| *k).collect();
        assert_eq!(
            kinds,
            vec![
                "approve-secret-access",
                "pin",
                "approve-secret-access",
                "approve-secret-access",
                "pin",
                "approve-secret-access",
            ],
            "the timed-out round, then a new round"
        );
    }

    // A wrong PIN ends the request (no second PIN in a new round).
    wait_overlay_closed(&daemon).await;
    *overlay.policy.lock().unwrap() = Policy::WrongPin;
    let shown = overlay.seen.lock().unwrap().prompts.len();
    let outcome = store_item(&bus, "Synthetic wrong PIN").await;
    assert!(matches!(outcome, PromptOutcome::Dismissed), "{outcome:?}");
    assert_eq!(keys.approvals.load(Ordering::SeqCst), 2);
    {
        let seen = overlay.seen.lock().unwrap();
        let pins = seen.prompts[shown..]
            .iter()
            .filter(|(k, _)| *k == "pin")
            .count();
        assert_eq!(pins, 1, "one PIN asked, no new round after the wrong one");
    }

    let _ = stop_tx.send(());
    serve.abort();
    impostor_ui.abort();
    server.stop().await;
}
