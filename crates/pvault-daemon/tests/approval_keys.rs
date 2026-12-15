//! Local approval keys (crypto.md §8.4) through the daemon: the first D46 approval asks the PIN
//! and makes an approval key, later ones need only a touch; the stored file is checked (an edited
//! file falls back to the PIN), a forged touch answer is refused, and a key without an approval
//! key asks the PIN again. The synthetic key plays libfido2's part. All data is synthetic.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
#[allow(dead_code)]
mod support;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dev_server::{DEV_PEER, DevServer};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::backend::{BackendParts, DaemonBackend, Store};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::listen;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientKind, ErrorCode, Event, FieldDraft, IpcClient, ItemDraft, PromptAnswer, PromptKind,
    Reply, Request, SecretField,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";

async fn call(c: &IpcClient, r: Request) -> Reply {
    c.call(r).await.unwrap()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_approval_asks_the_pin_then_touch_only() {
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
    let token = encode_b64url(&raw);

    let keys = Arc::new(SyntheticKeys::default());
    keys.approval_keys.store(true, Ordering::SeqCst);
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
    // Software keys until the D74 part at the end makes the TPM usable.
    let signers = support::p256_signer::UpgradeSigners::new(&store, false);
    let backend = DaemonBackend::new(
        UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default()),
        store,
        BackendParts {
            keys: keys.clone(),
            signers: signers.clone(),
            ..BackendParts::default()
        },
        OsRng.array::<16>().unwrap(),
    )
    .unwrap();
    let daemon = Arc::new(Daemon::new(
        backend,
        LockPolicy::default(),
        Arc::new(BootClock),
    ));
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

    // The owner's CLI answers its PIN prompts and counts them.
    let owner = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Cli)
            .await
            .unwrap(),
    );
    let pins = Arc::new(AtomicUsize::new(0));
    let mut ev = owner.events();
    let (me, p2) = (owner.clone(), pins.clone());
    let owner_ui = tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            let answer = match p.kind {
                PromptKind::SecurityKeyPin { .. } => {
                    p2.fetch_add(1, Ordering::SeqCst);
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
    let Reply::Vaults(vaults) = call(&owner, Request::ListVaults).await else {
        panic!()
    };
    let draft = ItemDraft {
        kind: "login".into(),
        title: "Synthetic shop".into(),
        fields: vec![field("Password", "password", "synthetic-shop-password")],
        urls: vec![],
        notes: None,
        favorite: false,
        keep_notes: false,
        url_entries: None,
        tags: None,
        sensitive: None,
        allowed_frame_origins: None,
    };
    let Reply::ItemSaved { item, .. } = call(
        &owner,
        Request::CreateItem {
            vault: vaults[0].id.clone(),
            draft,
        },
    )
    .await
    else {
        panic!()
    };

    // A second IPC client: each value needs a YubiKey approval.
    let other = IpcClient::connect(&paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    let reveal = || {
        other.call(Request::RevealField {
            item: item.clone(),
            field: "password".into(),
        })
    };
    let pins_before = pins.load(Ordering::SeqCst);
    let file = paths.data_dir.join("approval-keys.bin");
    assert!(!file.exists());

    // 1st: PIN + touch, and the approval key is made and stored.
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(pins.load(Ordering::SeqCst), pins_before + 1);
    assert!(file.exists(), "approval key stored");
    // 2nd and 3rd: touch only.
    for _ in 0..2 {
        assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    }
    assert_eq!(pins.load(Ordering::SeqCst), pins_before + 1, "no more PINs");
    assert_eq!(keys.touch_approvals.load(Ordering::SeqCst), 2);

    // A forged touch answer (signature over another challenge) approves nothing.
    keys.forge.store(true, Ordering::SeqCst);
    match reveal().await {
        Err(pvault_native::ipc::ClientError::Daemon(e)) => {
            assert_eq!(e.code, ErrorCode::Unauthorized)
        }
        other => panic!("forged approval: {other:?}"),
    }
    keys.forge.store(false, Ordering::SeqCst);

    // The file is KEK-tagged (IP-9 review follow-up).
    let tagged = std::fs::read(&file).unwrap();
    assert!(tagged.starts_with(b"pvault-tag v1 "), "tagged file");
    let body_at = tagged.iter().position(|&c| c == b'\n').unwrap() + 1;

    // A tampered file (body edited under the tag) is refused: back to the PIN (which writes a
    // fresh one).
    let mut b = tagged.clone();
    let n = b.len();
    b[body_at + (n - body_at) / 2] ^= 1;
    std::fs::write(&file, &b).unwrap();
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(pins.load(Ordering::SeqCst), pins_before + 2);
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(
        pins.load(Ordering::SeqCst),
        pins_before + 2,
        "touch only again"
    );

    // A planted file without the tag is refused even though its device-key signature is valid
    // (same-uid code can sign with an auth-less TPM device key): this is also what an install
    // from before the tag sees once. The PIN + touch on a server credential writes a tagged one;
    // nothing is trusted on first use.
    let current = std::fs::read(&file).unwrap();
    let at = current.iter().position(|&c| c == b'\n').unwrap() + 1;
    std::fs::write(&file, &current[at..]).unwrap();
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(
        pins.load(Ordering::SeqCst),
        pins_before + 3,
        "untagged refused"
    );
    assert!(std::fs::read(&file).unwrap().starts_with(b"pvault-tag v1 "));
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(
        pins.load(Ordering::SeqCst),
        pins_before + 3,
        "touch only again"
    );

    // A genuine body under a tag made with another `KEK` (what this device holds after an `MP`
    // change on another device: the file was tagged under the old one) fails closed: back to the
    // PIN, then a file tagged under this unlock's `KEK`.
    let current = std::fs::read(&file).unwrap();
    let at = current.iter().position(|&c| c == b'\n').unwrap() + 1;
    let old_kek = pvault_core::device::local_tags::TagKey::derive_raw(
        &OsRng.array::<32>().unwrap(),
        &[0; 16],
        &[0; 16],
    );
    std::fs::write(&file, old_kek.seal("approval-keys.bin", &current[at..])).unwrap();
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(
        pins.load(Ordering::SeqCst),
        pins_before + 4,
        "old KEK refused"
    );
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(
        pins.load(Ordering::SeqCst),
        pins_before + 4,
        "touch only again"
    );

    // The other registered key has no approval key yet: PIN once, then touch only.
    keys.plug(0);
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(pins.load(Ordering::SeqCst), pins_before + 5);
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(pins.load(Ordering::SeqCst), pins_before + 5);

    // D74: the device key moves to the TPM; the approval keys are re-signed with the new key, so
    // approvals stay one touch (no PIN) afterwards.
    signers.hardware.store(true, Ordering::SeqCst);
    let old_file = std::fs::read(&file).unwrap();
    assert!(matches!(
        call(&owner, Request::UpgradeDeviceKey).await,
        Reply::DeviceKeyUpgraded { .. }
    ));
    assert_ne!(std::fs::read(&file).unwrap(), old_file, "re-signed");
    let pins_now = pins.load(Ordering::SeqCst);
    let touches = keys.touch_approvals.load(Ordering::SeqCst);
    assert!(matches!(reveal().await.unwrap(), Reply::Secret { .. }));
    assert_eq!(
        pins.load(Ordering::SeqCst),
        pins_now,
        "touch only after the upgrade"
    );
    assert_eq!(keys.touch_approvals.load(Ordering::SeqCst), touches + 1);

    let _ = stop_tx.send(());
    let _ = serve.await;
    owner_ui.abort();
}
