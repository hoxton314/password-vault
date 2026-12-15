//! The whole daemon over IPC with its Secret Service and ssh-agent wired in, against a real
//! in-process `pvault-server`, synthetic YubiKeys and a private session bus:
//!
//! sign-up → lock → MP unlock → TPM-style quick unlock (a P-256 device key, so the server allows it)
//! → Secret Service store + lookup from a client proxy (one D46 approval: PIN + touch) → ssh-agent
//! identities + one signature (approval) → lock wipes the agent's cached key and locks the keyring.
//!
//! Skipped (with a note) when `dbus-daemon` is missing. All data is synthetic.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod ss_common;
mod support;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dev_server::{DEV_PEER, DevServer};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use pvault_core::client::{DeviceSigner, DeviceState, ItemEdit};
use pvault_core::device::{LocalWrapKey, SignAlg};
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::kdf::Kek;
use pvault_core::model::{
    AgentPolicy, CommonDetails, CommonOverview, ConfirmMode, Details, DetailsBody, Overview,
    OverviewBody, SshKeyDetails, SshKeyOverview,
};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::{SecretArray, SecretBytes, SecretString};
use pvault_daemon::backend::{
    BackendParts, DaemonBackend, KEYRING_INDEX, QuickUnlock, QuickUnlockError, SignerError,
    SignerFactory, Store,
};
use pvault_daemon::bridge::{self, LockWatch};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::listen;
use pvault_daemon::secret_service::client::{self as ss_client, PromptOutcome};
use pvault_daemon::secret_service::wire::{BUS_NAME, DEFAULT_ALIAS_PATH, Secret};
use pvault_daemon::ssh_agent::{AgentConfig, AgentSocket};
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientKind, Event, IpcClient, ModuleStatus, PromptAnswer, PromptKind, Reply, Request,
    SecretField, SessionState,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use signature::Verifier;
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use zbus::{OwnedObjectPath, Variant};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const QUICK_PIN: &str = "246813";
const LONG: Duration = Duration::from_secs(30);

// --- a P-256 device key (stands in for the TPM signer) --------------------------------------------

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

/// Keeps the one key in memory (a TPM keeps it in the chip; the `KEK` is not involved).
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
        let k = self.0.lock().unwrap().clone().ok_or(SignerError::Missing)?;
        Ok(k)
    }
}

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

// --- helpers ------------------------------------------------------------------------------------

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

async fn call(c: &IpcClient, r: Request) -> Reply {
    c.call(r).await.unwrap()
}

async fn state(c: &IpcClient) -> SessionState {
    match call(c, Request::Status).await {
        Reply::Status(s) => s.state,
        other => panic!("{other:?}"),
    }
}

fn s(b: &[u8]) -> Vec<u8> {
    let mut v = u32::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

async fn agent_call(c: &mut UnixStream, msg: &[u8]) -> Vec<u8> {
    c.write_all(&s(msg)).await.unwrap();
    let mut len = [0; 4];
    c.read_exact(&mut len).await.unwrap();
    let mut r = vec![0; u32::from_be_bytes(len) as usize];
    c.read_exact(&mut r).await.unwrap();
    r
}

fn plain(session: &OwnedObjectPath, value: &[u8]) -> Secret {
    Secret {
        session: session.clone(),
        parameters: Vec::new(),
        value: value.to_vec(),
        content_type: "text/plain".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signup_unlock_keyring_and_ssh_agent_with_approvals() {
    let Some(bus) = ss_common::PrivateBus::start() else {
        return;
    };
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let keys = Arc::new(SyntheticKeys::default());

    // --- the daemon, as main.rs wires it ---------------------------------------------------------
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
    let agent_path = paths.runtime_dir.join("ssh-agent.sock");
    let agent = bridge::start_ssh_agent(
        &daemon,
        &lock_watch,
        AgentSocket::bind(&paths).unwrap(),
        AgentConfig {
            known_hosts: Vec::new(),
            ..AgentConfig::default()
        },
        std::future::pending(),
    );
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

    // The CLI answers its own requests' prompts (PIN, fingerprint).
    let cli = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Cli)
            .await
            .unwrap(),
    );
    let mut ev = cli.events();
    let me = cli.clone();
    let cli_ui = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            let answer = match p.kind {
                PromptKind::SecurityKeyPin { .. } => {
                    PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                }
                PromptKind::ConfirmFingerprint { .. } => PromptAnswer::Approve,
                // Quick unlock on: the master password again (P3B-2).
                PromptKind::ConfirmMasterPassword { .. } => {
                    PromptAnswer::Secret(SecretField::from_str_copy(MP))
                }
                PromptKind::TouchSecurityKey { .. } => continue,
                other => panic!("the CLI got a prompt that isn't its own: {other:?}"),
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
    // The desktop UI gets the D46 approvals. It clicks "approve" (which must not be enough) and
    // types the key's PIN when asked; the synthetic key then "touches".
    let desktop = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Desktop)
            .await
            .unwrap(),
    );
    let approvals_seen = Arc::new(AtomicUsize::new(0));
    let seen = approvals_seen.clone();
    let mut dev = desktop.events();
    let dk = desktop.clone();
    let desktop_ui = tokio::spawn(async move {
        while let Ok(e) = dev.recv().await {
            let Event::Prompt(p) = e else { continue };
            let answer = match p.kind {
                PromptKind::ApproveSecretAccess { .. } | PromptKind::ApproveSshUse { .. } => {
                    seen.fetch_add(1, Ordering::SeqCst);
                    PromptAnswer::Approve
                }
                PromptKind::SecurityKeyPin { .. } => {
                    PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                }
                _ => continue,
            };
            let dk = dk.clone();
            tokio::spawn(async move {
                let _ = dk
                    .call(Request::AnswerPrompt {
                        prompt_id: p.prompt_id,
                        answer,
                    })
                    .await;
            });
        }
    });

    let Reply::Status(st) = call(&cli, Request::Status).await else {
        panic!()
    };
    assert_eq!(st.state, SessionState::NoAccount);
    assert_eq!(st.secret_service, ModuleStatus::Running);
    assert_eq!(st.ssh_agent, ModuleStatus::Running);

    // --- sign-up ----------------------------------------------------------------------------------
    call(
        &cli,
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
            &cli,
            Request::SignupAddSecurityKey {
                label: label.into(),
            },
        )
        .await;
    }
    let Reply::RecoveryKit {
        kit,
        recovery_gen,
        user_key_epoch,
    } = call(&cli, Request::SignupRecoveryKit).await
    else {
        panic!()
    };
    assert_eq!((recovery_gen, user_key_epoch), (Some(1), Some(1)));
    call(&cli, Request::SignupConfirmRecoveryKit { check: kit }).await;
    let Reply::Status(st) = call(&cli, Request::SignupFinish).await else {
        panic!()
    };
    assert_eq!(st.state, SessionState::Unlocked);

    // --- lock, MP unlock, quick unlock (P-256 device key: the server allows it, api.md §4.6) -----
    call(&cli, Request::Lock).await;
    assert_eq!(state(&cli).await, SessionState::LockedPendingMp);
    call(
        &cli,
        Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        },
    )
    .await;
    call(
        &cli,
        Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy(QUICK_PIN),
        },
    )
    .await;
    call(&cli, Request::Lock).await;
    let Reply::Status(st) = call(&cli, Request::Status).await else {
        panic!()
    };
    assert_eq!(st.state, SessionState::Locked);
    assert!(st.quick_unlock_available);
    call(
        &cli,
        Request::QuickUnlock {
            pin: SecretField::from_str_copy(QUICK_PIN),
        },
    )
    .await;
    assert_eq!(state(&cli).await, SessionState::Unlocked);
    let Reply::Devices(devs) = call(&cli, Request::ListDevices).await else {
        panic!()
    };
    assert_eq!(devs.len(), 1);
    // Approvals of the Secret Service and ssh-agent go to the owner connection's desktop UI only:
    // the desktop types the master password to become the owner connection.
    call(
        &desktop,
        Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        },
    )
    .await;

    // --- D73: the pre-D73 "Keyring" vault is claimed for this device -----------------------------
    {
        let vault = daemon.vault().unwrap();
        let mut c = vault.client().await;
        c.create_vault("Keyring").await.unwrap();
        vault.save(&c).unwrap();
        vault.changed(&c);
    }
    // The pending claim shows in the status (the CLI's `pvault status`, the window).
    let mut pending = false;
    for _ in 0..100 {
        let Reply::Status(st) = call(&cli, Request::Status).await else {
            panic!()
        };
        if st.keyring_claim_pending {
            pending = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        pending,
        "keyring_claim_pending after the old vault appeared"
    );
    // Any connection may list it (labels only); only the owner connection claims, with a touch.
    let Reply::KeyringClaim(r) = call(&cli, Request::KeyringClaim { dry_run: true }).await else {
        panic!()
    };
    assert!(!r.claimed && r.dry_run);
    assert_eq!((r.vault_name.as_str(), r.items.len()), ("Keyring", 0));
    let err = cli
        .call(Request::KeyringClaim { dry_run: false })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("only the connection"), "{err}");
    let before = keys.approvals.load(Ordering::SeqCst);
    let Reply::KeyringClaim(r) = call(&desktop, Request::KeyringClaim { dry_run: false }).await
    else {
        panic!()
    };
    assert!(r.claimed);
    assert_eq!(r.vault_name, format!("Keyring \u{2013} {}", r.device_name));
    assert_eq!(
        keys.approvals.load(Ordering::SeqCst),
        before + 1,
        "one touch"
    );
    let Reply::Status(st) = call(&cli, Request::Status).await else {
        panic!()
    };
    assert!(!st.keyring_claim_pending, "cleared by the claim");
    // Nothing left to claim.
    let err = cli
        .call(Request::KeyringClaim { dry_run: true })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no unclaimed"), "{err}");
    let base = keys.approvals.load(Ordering::SeqCst);

    // --- Secret Service: store and look up from a client proxy -----------------------------------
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
            Variant::from("Synthetic app token"),
        ),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(HashMap::from([
                ("service", "synthetic"),
                ("user", "tester"),
            ])),
        ),
    ]);
    let (item, prompt) = col
        .create_item(props, &plain(&session, b"synthetic-secret-1"), true)
        .await
        .unwrap();
    assert_eq!(item.as_str(), "/", "not approved yet: a prompt");
    let PromptOutcome::Completed(v) = ss_client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap()
    else {
        panic!("the approval did not complete");
    };
    let item = OwnedObjectPath::try_from(v).unwrap();
    assert_eq!(keys.approvals.load(Ordering::SeqCst), base + 1, "one touch");
    // Shown twice: before the PIN (the key needs it, like credProtect 3) and for the touch.
    assert!(approvals_seen.load(Ordering::SeqCst) >= 1);
    // The create's approval is write-only for that item (P3B-5): reading asks again.
    let (unlocked, locked) = svc
        .search_items(HashMap::from([("service", "synthetic")]))
        .await
        .unwrap();
    assert_eq!((unlocked, locked), (vec![], vec![item.clone()]));
    let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert!(matches!(
        ss_client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    assert_eq!(
        keys.approvals.load(Ordering::SeqCst),
        base + 2,
        "a second touch, to read"
    );
    let (unlocked, _) = svc
        .search_items(HashMap::from([("service", "synthetic")]))
        .await
        .unwrap();
    assert_eq!(unlocked, vec![item.clone()]);
    let ip = ss_client::item(&conn, BUS_NAME, item.clone())
        .await
        .unwrap();
    assert_eq!(
        ip.get_secret(&session.as_ref()).await.unwrap().value,
        b"synthetic-secret-1"
    );
    // It lives in this device's own Keyring vault (D73: the claimed one), as a keyring_secret.
    let Reply::Vaults(vaults) = call(&cli, Request::ListVaults).await else {
        panic!()
    };
    let keyring = vaults
        .iter()
        .find(|v| v.keyring_role.as_deref() == Some("own"))
        .unwrap();
    assert!(
        keyring.name.starts_with("Keyring \u{2013} "),
        "{}",
        keyring.name
    );
    assert_eq!(vaults.iter().filter(|v| v.keyring).count(), 1);
    assert_eq!(keyring.items, 1);
    let Reply::Items(items) = call(
        &cli,
        Request::ListItems {
            filter: pvault_native::ipc::ItemFilter {
                vault: Some(keyring.id.clone()),
                ..Default::default()
            },
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(items[0].kind, "keyring_secret");
    assert_eq!(items[0].title, "Synthetic app token");

    // --- ssh-agent: one key item, identities, one signature ---------------------------------------
    let ssh_key = PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(
        &OsRng.array::<32>().unwrap(),
    ));
    let public_line = ssh_key.public_key().to_openssh().unwrap();
    {
        let vault = daemon.vault().unwrap();
        let mut c = vault.client().await;
        let personal = c.vault_ids()[0];
        let now = pvault_daemon::backend::wall_clock_ms();
        let ov = Overview::new(
            CommonOverview::new("Synthetic deploy key", now),
            OverviewBody::SshKey(SshKeyOverview {
                key_type: "ssh-ed25519".into(),
                public_key: public_line.clone(),
                fingerprint: ssh_key.fingerprint(HashAlg::Sha256).to_string(),
                comment: None,
                agent: AgentPolicy {
                    confirm: ConfirmMode::PerSession,
                    ..AgentPolicy::default()
                },
            }),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::SshKey(SshKeyDetails {
                private_key: SecretBytes::from_vec(
                    ssh_key
                        .to_openssh(LineEnding::LF)
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                ),
                passphrase: None,
            }),
        );
        let edit = ItemEdit::new_item(personal, &ov, &det).unwrap();
        c.commit(personal, vec![edit], vec![]).await.unwrap();
    }
    let mut a = UnixStream::connect(&agent_path).await.unwrap();
    let r = agent_call(&mut a, &[11]).await;
    assert_eq!(r[0], 12, "IDENTITIES_ANSWER");
    assert_eq!(u32::from_be_bytes(r[1..5].try_into().unwrap()), 1);
    let blob = ssh_key.public_key().to_bytes().unwrap();
    let mut data = b"SSHSIG".to_vec();
    data.extend(s(b"git"));
    data.extend(s(b""));
    data.extend(s(b"sha512"));
    data.extend(s(&[7; 64]));
    let mut req = vec![13];
    req.extend(s(&blob));
    req.extend(s(&data));
    req.extend(0u32.to_be_bytes());
    let r = agent_call(&mut a, &req).await;
    assert_eq!(r[0], 14, "SIGN_RESPONSE");
    let n = u32::from_be_bytes(r[1..5].try_into().unwrap()) as usize;
    let sig = ssh_key::Signature::try_from(&r[5..5 + n]).unwrap();
    Verifier::verify(&PublicKey::from_openssh(&public_line).unwrap(), &data, &sig).unwrap();
    assert_eq!(
        keys.approvals.load(Ordering::SeqCst),
        base + 3,
        "one touch per approval"
    );
    assert_eq!(agent.cached_keys(), 1, "once per unlock: kept until lock");

    // --- D73: share the keyring item (owner + one touch) ------------------------------------------
    let before = keys.approvals.load(Ordering::SeqCst);
    let Reply::KeyringMoved {
        item: moved,
        vault: shared_id,
        source_kept,
        ..
    } = call(
        &desktop,
        Request::KeyringMove {
            item: items[0].id.clone(),
            to: "shared".into(),
        },
    )
    .await
    else {
        panic!()
    };
    assert!(!source_kept);
    assert_eq!(
        keys.approvals.load(Ordering::SeqCst),
        before + 1,
        "one touch"
    );
    let Reply::Vaults(vaults) = call(&cli, Request::ListVaults).await else {
        panic!()
    };
    let shared = vaults.iter().find(|v| v.id == shared_id).unwrap();
    assert_eq!(shared.keyring_role.as_deref(), Some("shared"));
    assert_eq!(shared.items, 1);
    let own = vaults
        .iter()
        .find(|v| v.keyring_role.as_deref() == Some("own"))
        .unwrap();
    let Reply::Items(own_items) = call(
        &cli,
        Request::ListItems {
            filter: pvault_native::ipc::ItemFilter {
                vault: Some(own.id.clone()),
                ..Default::default()
            },
        },
    )
    .await
    else {
        panic!()
    };
    assert!(
        own_items.iter().all(|i| i.kind != "keyring_secret"),
        "the old copy is in the trash: {own_items:?}"
    );
    assert_ne!(moved, items[0].id);
    // Not from the CLI (never the owner connection).
    assert!(
        cli.call(Request::KeyringMove {
            item: moved.clone(),
            to: "own".into(),
        })
        .await
        .is_err()
    );
    // The Secret Service still serves it (shared, no own item hides it), under a new path.
    let (unlocked, locked) = svc
        .search_items(HashMap::from([("service", "synthetic")]))
        .await
        .unwrap();
    let found: Vec<_> = unlocked.into_iter().chain(locked).collect();
    assert_eq!(found.len(), 1);
    assert_ne!(found[0], item);
    let item = found[0].clone();

    // --- lock wipes the cached key, and the keyring locks -----------------------------------------
    call(&cli, Request::Lock).await;
    for _ in 0..50 {
        if agent.cached_keys() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(agent.cached_keys(), 0);
    let (unlocked, locked) = svc
        .search_items(HashMap::from([("service", "synthetic")]))
        .await
        .unwrap();
    assert!(unlocked.is_empty());
    assert_eq!(locked, vec![item]);

    // --- sign out this device: self-revoke, local wipe, NoAccount ---------------------------------
    call(
        &cli,
        Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        },
    )
    .await;
    let Reply::Status(st) = call(&cli, Request::SignOutThisDevice).await else {
        panic!()
    };
    assert_eq!(st.state, SessionState::NoAccount);
    assert!(daemon.vault().is_none());
    assert!(!paths.data_dir.join("device-state.bin").exists());
    assert!(!paths.data_dir.join(KEYRING_INDEX).exists());

    let _ = stop_tx.send(());
    for t in [serve, cli_ui, desktop_ui] {
        t.abort();
    }
    server.stop().await;
}
