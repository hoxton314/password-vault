//! Account recovery (api.md §4.12, D34) end to end over the daemon's IPC socket, against a real
//! in-process `pvault-server` whose clock the test moves past the 24 h wait:
//!
//! sign-up on device A → device B begins a recovery with the kit → A sees it and cancels it → B
//! abandons and begins again → an early claim is refused → 24 h later B claims, sees the head A
//! wrote, sets a new master password, types the new kit back → B is unlocked and has A's item →
//! the old kit no longer starts a recovery. Synthetic data only.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use dev_server::{DEV_PEER, DevServer};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::backend::{BackendParts, DaemonBackend, NoQuickUnlock, SoftwareSigners, Store};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::listen;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, FieldDraft, IpcClient, ItemDraft, ItemFilter,
    PromptAnswer, PromptKind, Reply, Request, SecretField, SessionState,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use pvault_server::testing::ManualClock;
use support::authenticator::{PIN, SyntheticKeys, trust_ca};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const MP2: &str = "uptown nutmeg gravy fiddle abdomen zoom abacus";
const HOUR_MS: i64 = 3_600_000;

struct Rig {
    paths: Paths,
    _daemon: Arc<Daemon<DaemonBackend<UnixTransport>>>,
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
        _daemon: daemon,
        _stop: tx,
    }
}

/// A connection that answers its own PIN and fingerprint prompts, as the CLI does.
async fn connect(paths: &Paths) -> Arc<IpcClient> {
    let c = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Cli)
            .await
            .unwrap(),
    );
    let me = Arc::downgrade(&c);
    let mut ev = c.events();
    tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            let answer = match p.kind {
                PromptKind::SecurityKeyPin { .. } => {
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
    c
}

async fn fail(c: &IpcClient, r: Request) -> (ErrorCode, Option<String>) {
    match c.call(r).await {
        Err(ClientError::Daemon(e)) => (e.code, e.server_code),
        other => panic!("expected a daemon error, got {other:?}"),
    }
}

async fn recovery(c: &IpcClient) -> pvault_native::ipc::RecoveryView {
    match c.call(Request::RecoveryStatus).await.unwrap() {
        Reply::Recovery(v) => v,
        other => panic!("{other:?}"),
    }
}

fn begin(kit: &str, gen_: u32) -> Request {
    Request::RecoveryBegin {
        software_key: false,
        username: "owner".into(),
        kit: SecretField::from_str_copy(kit),
        recovery_gen: gen_,
        device_name: "Recovered laptop".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_begin_cancel_wait_claim_finish_over_ipc() {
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
    let now = i64::try_from(pvault_daemon::backend::wall_clock_ms()).unwrap();
    let clock = Arc::new(ManualClock::new(now));
    let server = DevServer::start_with_clock(&srv_dir, Some(hash), clock.clone()).await;
    let keys = Arc::new(SyntheticKeys::default());

    // --- device A: sign-up, one item ----------------------------------------------------------
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a_rig = start(&a_dir, &server, keys.clone()).await;
    let a = connect(&a_rig.paths).await;
    a.call(Request::SignupStart {
        software_key: false,
        setup_token: SecretField::from_str_copy(&encode_b64url(&raw)),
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
    let Reply::RecoveryKit {
        kit, recovery_gen, ..
    } = a.call(Request::SignupRecoveryKit).await.unwrap()
    else {
        panic!()
    };
    let kit = kit.expose_str().unwrap().to_owned();
    let kit_gen = recovery_gen.unwrap();
    a.call(Request::SignupConfirmRecoveryKit {
        check: SecretField::from_str_copy(&kit),
    })
    .await
    .unwrap();
    a.call(Request::SignupFinish).await.unwrap();
    let Reply::Vaults(v) = a.call(Request::ListVaults).await.unwrap() else {
        panic!()
    };
    let draft = ItemDraft {
        kind: "login".into(),
        title: "Mail".into(),
        fields: vec![FieldDraft {
            id: None,
            label: "Password".into(),
            kind: "password".into(),
            value: SecretField::from_str_copy("synthetic-mail-pw"),
            keep: false,
        }],
        ..ItemDraft::default()
    };
    a.call(Request::CreateItem {
        vault: v[0].id.clone(),
        draft,
    })
    .await
    .unwrap();
    let Reply::ForkFingerprint { seq: a_seq, .. } = a.call(Request::ForkFingerprint).await.unwrap()
    else {
        panic!()
    };

    // --- device B: no account; begin, A cancels ---------------------------------------------
    let b_dir = tmp.path().join("b");
    std::fs::create_dir(&b_dir).unwrap();
    let b_rig = start(&b_dir, &server, Arc::new(SyntheticKeys::default())).await;
    let b = connect(&b_rig.paths).await;
    assert_eq!(
        fail(&b, begin("PV1-0000-0000", kit_gen)).await.0,
        ErrorCode::WrongCredentials,
        "a wrong kit doesn't start anything"
    );
    let Reply::Recovery(view) = b.call(begin(&kit, kit_gen)).await.unwrap() else {
        panic!()
    };
    let own = view.own.expect("B's own recovery");
    assert_eq!(own.state, "pending");
    assert_eq!(own.device_name.as_deref(), Some("Recovered laptop"));
    assert!(own.not_before_ms >= now + 24 * HOUR_MS);
    assert!(
        fail(&b, begin(&kit, kit_gen)).await.0 == ErrorCode::BadRequest,
        "one recovery per device at a time"
    );
    // The account (A, after a sync) sees it and cancels it with a key touch.
    a.call(Request::Sync).await.unwrap();
    let seen = recovery(&a).await.account_pending.expect("A sees it");
    assert_eq!(seen.recovery_id, own.recovery_id);
    let approvals = keys.assertions.load(std::sync::atomic::Ordering::SeqCst);
    a.call(Request::CancelAccountRecovery).await.unwrap();
    assert!(keys.assertions.load(std::sync::atomic::Ordering::SeqCst) > approvals);
    a.call(Request::Sync).await.unwrap();
    assert!(recovery(&a).await.account_pending.is_none());
    // B's cancelled recovery can't be claimed, even after the wait.
    clock.advance(24 * HOUR_MS + 60_000);
    let (code, server_code) = fail(
        &b,
        Request::RecoveryClaim {
            kit: SecretField::from_str_copy(&kit),
        },
    )
    .await;
    assert_eq!(code, ErrorCode::Server, "{server_code:?}");
    b.call(Request::RecoveryAbandon).await.unwrap();
    assert!(recovery(&b).await.own.is_none());

    // --- B again: too early, then claim after 24 h --------------------------------------------
    let Reply::Recovery(view) = b.call(begin(&kit, kit_gen)).await.unwrap() else {
        panic!()
    };
    let own = view.own.unwrap();
    assert_eq!(
        fail(
            &b,
            Request::RecoveryClaim {
                kit: SecretField::from_str_copy(&kit),
            },
        )
        .await
        .0,
        ErrorCode::Server,
        "the 24 h cool-down"
    );
    // Steps after the claim need a claim.
    assert_eq!(
        fail(
            &b,
            Request::RecoverySetPassword {
                new_master_password: SecretField::from_str_copy(MP2),
            },
        )
        .await
        .0,
        ErrorCode::BadRequest
    );
    clock.set(own.not_before_ms + 60_000);
    let Reply::RecoveryClaimed(head) = b
        .call(Request::RecoveryClaim {
            kit: SecretField::from_str_copy(&kit),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    // CR-3: the head shown is the one A wrote last.
    assert_eq!(head.seq, a_seq);
    assert!(head.claim_until_ms.is_some());
    // Another connection can't continue B's claimed recovery.
    let intruder = connect(&b_rig.paths).await;
    assert_eq!(
        fail(&intruder, Request::RecoveryAbandon).await.0,
        ErrorCode::Unauthorized
    );
    // A weak new master password is refused; the claim survives it.
    assert_eq!(
        fail(
            &b,
            Request::RecoverySetPassword {
                new_master_password: SecretField::from_str_copy("password1"),
            },
        )
        .await
        .0,
        ErrorCode::BadRequest
    );
    let Reply::RecoveryKit {
        kit: new_kit,
        recovery_gen: new_gen,
        ..
    } = b
        .call(Request::RecoverySetPassword {
            new_master_password: SecretField::from_str_copy(MP2),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let new_kit = new_kit.expose_str().unwrap().to_owned();
    assert_ne!(new_kit, kit);
    assert_eq!(new_gen, Some(kit_gen + 1));
    // The old kit typed back is not the new kit.
    assert_eq!(
        fail(
            &b,
            Request::RecoveryConfirmKit {
                check: SecretField::from_str_copy(&kit),
            },
        )
        .await
        .0,
        ErrorCode::WrongCredentials
    );
    let Reply::Status(st) = b
        .call(Request::RecoveryConfirmKit {
            check: SecretField::from_str_copy(&new_kit),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(st.state, SessionState::Unlocked);
    assert_eq!(st.username.as_deref(), Some("owner"));
    assert!(recovery(&b).await.own.is_none());

    // --- B has the vault; the new MP unlocks it, the old kit is dead --------------------------
    let Reply::Items(items) = b
        .call(Request::ListItems {
            filter: ItemFilter::default(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let mail = items.iter().find(|i| i.title == "Mail").expect("A's item");
    let Reply::Secret { value, .. } = b
        .call(Request::RevealField {
            item: mail.id.clone(),
            field: "password".into(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(value.expose_str(), Some("synthetic-mail-pw"));
    b.call(Request::Lock).await.unwrap();
    assert_eq!(
        fail(
            &b,
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy(MP),
            },
        )
        .await
        .0,
        ErrorCode::WrongCredentials
    );
    b.call(Request::UnlockWithPassword {
        master_password: SecretField::from_str_copy(MP2),
    })
    .await
    .unwrap();
    // A third device can't start a recovery with the old kit (the generation moved on).
    let c_dir = tmp.path().join("c");
    std::fs::create_dir(&c_dir).unwrap();
    let c_rig = start(&c_dir, &server, Arc::new(SyntheticKeys::default())).await;
    let c = connect(&c_rig.paths).await;
    assert!(c.call(begin(&kit, kit_gen)).await.is_err());
    drop((a, b, c, intruder));
    server.stop().await;
}
