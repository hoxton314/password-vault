//! Phase 6 over the daemon's IPC (`docs/PHASE6-IPC.md` §1, §2, §4), against a real in-process
//! `pvault-server` whose HIBP proxy talks to a local fake upstream (never the real API):
//!
//! owner gating → flag an item into the queue (revision checked) → `RotationGenerate` fails closed
//! while the upstream is down (nothing saved) → saves a candidate once it is up (the reply is the
//! acknowledged revision, no password) → the §4 unconfirmed rule → refused transitions come back as
//! `ErrorCode::Rotation` → confirm → confirming a D24 sensitive login's candidate needs the re-auth
//! (review 2 M-1) → health report and a full HIBP check driven by
//! `Daemon::tick` → daily goal, bulk, plan, open, learned URL.
//!
//! Not covered here: "a breached candidate is generated again". The fake upstream would have to
//! answer with the candidate's SHA-1 suffix, which nobody outside the daemon knows (by design).

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use dev_server::{DEV_PEER, DevServer};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::backend::{BackendParts, DaemonBackend, NoQuickUnlock, SoftwareSigners, Store};
use pvault_daemon::daemon::{BootClock, Daemon};
use pvault_daemon::listen;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, FieldDraft, GeneratorPolicyView, HealthCheckState,
    IpcClient, ItemDraft, PromptAnswer, PromptKind, Reply, Request, RotationAction,
    RotationEntryView, RotationPlanStep, RotationQueueView, RotationTarget, SecretField,
    SessionState,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use support::authenticator::{PIN, SyntheticKeys, trust_ca};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const OLD_PW: &str = "fake-old-password-1";

/// A fake HIBP range upstream: every prefix answers an empty range (no breach), or `500` while
/// `down` is set. Counts the range requests.
struct Upstream {
    down: AtomicBool,
    hits: AtomicUsize,
}

async fn fake_upstream() -> (String, Arc<Upstream>) {
    let u = Arc::new(Upstream {
        down: AtomicBool::new(false),
        hits: AtomicUsize::new(0),
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let u2 = u.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let u = u2.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                u.hits.fetch_add(1, Ordering::SeqCst);
                let resp: &[u8] = if u.down.load(Ordering::SeqCst) {
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = s.write_all(resp).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (format!("http://{addr}/range/"), u)
}

struct Rig {
    owner: Arc<IpcClient>,
    /// Re-auth prompts answered (D24), and whether they are refused (cancelled) instead.
    reauths: Arc<AtomicUsize>,
    refuse_reauth: Arc<AtomicBool>,
    daemon: Arc<Daemon<DaemonBackend<UnixTransport>>>,
    paths: Paths,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

impl Rig {
    async fn start(dir: &Path, server: &DevServer) -> Self {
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
                keys: Arc::new(SyntheticKeys::default()),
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
        let serve = tokio::spawn(async move {
            listen::serve(&mut instance, d, events, async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        let owner = Arc::new(
            IpcClient::connect(&paths.socket(), ClientKind::Desktop)
                .await
                .unwrap(),
        );
        let mut ev = owner.events();
        let me = owner.clone();
        let reauths = Arc::new(AtomicUsize::new(0));
        let refuse_reauth = Arc::new(AtomicBool::new(false));
        let (count, refuse) = (reauths.clone(), refuse_reauth.clone());
        let answerer = tokio::spawn(async move {
            while let Ok(e) = ev.recv().await {
                let Event::Prompt(p) = e else { continue };
                let answer = match p.kind {
                    PromptKind::SecurityKeyPin { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                    }
                    PromptKind::Reauthenticate { .. } => {
                        count.fetch_add(1, Ordering::SeqCst);
                        if refuse.load(Ordering::SeqCst) {
                            PromptAnswer::Cancel
                        } else {
                            PromptAnswer::Secret(SecretField::from_str_copy(MP))
                        }
                    }
                    PromptKind::ConfirmMasterPassword { .. } => {
                        PromptAnswer::Secret(SecretField::from_str_copy(MP))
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
        Self {
            owner,
            reauths,
            refuse_reauth,
            daemon,
            paths,
            tasks: vec![serve, answerer],
            _shutdown: tx,
        }
    }

    async fn call(&self, r: Request) -> Reply {
        self.owner.call(r).await.unwrap()
    }

    async fn fail(&self, r: Request) -> (ErrorCode, String) {
        match self.owner.call(r).await {
            Err(ClientError::Daemon(e)) => (e.code, e.message),
            other => panic!("expected a daemon error, got {other:?}"),
        }
    }

    async fn queue(&self) -> RotationQueueView {
        match self
            .call(Request::RotationQueue {
                vault_id: None,
                day_start_ms: 0,
            })
            .await
        {
            Reply::RotationQueue(q) => q,
            other => panic!("{other:?}"),
        }
    }

    async fn entry(&self, item: &str) -> RotationEntryView {
        let q = self.queue().await;
        q.ready
            .iter()
            .chain(&q.waiting)
            .chain(&q.needs_you)
            .find(|e| e.item_id == item)
            .cloned()
            .unwrap_or_else(|| panic!("{item} not in the queue"))
    }

    async fn act(&self, item: &str, rev: u64, action: RotationAction) -> Result<u64, ClientError> {
        match self
            .owner
            .call(Request::RotationAction {
                vault_id: None,
                item_id: item.into(),
                base_revision: rev,
                action,
            })
            .await?
        {
            Reply::ItemSaved { revision, .. } | Reply::RotationChangeUrlSaved { revision, .. } => {
                Ok(revision)
            }
            other => panic!("{other:?}"),
        }
    }

    async fn stop(mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
            let _ = t.await;
        }
    }
}

fn code_of(r: Result<u64, ClientError>) -> (ErrorCode, String) {
    match r {
        Err(ClientError::Daemon(e)) => (e.code, e.message),
        other => panic!("expected a daemon error, got {other:?}"),
    }
}

async fn signup(a: &Rig, token: &str) {
    a.call(Request::SignupStart {
        software_key: false,
        setup_token: SecretField::from_str_copy(token),
        username: "owner".into(),
        master_password: SecretField::from_str_copy(MP),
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

fn login(title: &str, url: &str) -> ItemDraft {
    ItemDraft {
        kind: "login".into(),
        title: title.into(),
        fields: vec![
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
                value: SecretField::from_str_copy(OLD_PW),
                keep: false,
            },
        ],
        urls: vec![url.into()],
        ..ItemDraft::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_queue_generate_and_health_over_ipc() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (base, upstream) = fake_upstream().await;
    let srv_dir = tmp.path().join("server");
    std::fs::create_dir(&srv_dir).unwrap();
    std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(raw).into()
    };
    let server = DevServer::start_with_hibp(&srv_dir, Some(hash), &base).await;
    let a_dir = tmp.path().join("a");
    std::fs::create_dir(&a_dir).unwrap();
    let a = Rig::start(&a_dir, &server).await;
    signup(&a, &encode_b64url(&raw)).await;
    let Reply::Vaults(vaults) = a.call(Request::ListVaults).await else {
        panic!()
    };
    let vault = vaults[0].id.clone();
    let Reply::ItemSaved { item, revision } = a
        .call(Request::CreateItem {
            vault: vault.clone(),
            draft: login("Shop", "https://shop.example.test/login"),
        })
        .await
    else {
        panic!()
    };

    // --- owner gating ------------------------------------------------------------------------
    let other = IpcClient::connect(&a.paths.socket(), ClientKind::Desktop)
        .await
        .unwrap();
    for r in [
        Request::RotationQueue {
            vault_id: None,
            day_start_ms: 0,
        },
        Request::HealthReport { vault_id: None },
        Request::RotationGenerate {
            vault_id: None,
            item_id: item.clone(),
            base_revision: revision,
            origin: None,
        },
    ] {
        match other.call(r).await {
            Err(ClientError::Daemon(e)) => assert_eq!(e.code, ErrorCode::Unauthorized),
            x => panic!("a non-owner connection got {x:?}"),
        }
    }

    // --- into the queue (revision checked) ----------------------------------------------------
    let q = a.queue().await;
    assert_eq!(q.vault_id, vault);
    assert!(q.ready.is_empty());
    let flag = || RotationAction::Flag {
        reason: "manual".into(),
    };
    assert_eq!(
        code_of(a.act(&item, revision + 7, flag()).await).0,
        ErrorCode::Conflict
    );
    assert_eq!(
        code_of(
            a.act(
                &item,
                revision,
                RotationAction::Flag {
                    reason: "imported".into()
                }
            )
            .await
        )
        .0,
        ErrorCode::BadRequest
    );
    let rev = a.act(&item, revision, flag()).await.unwrap();
    let e = a.entry(&item).await;
    assert_eq!((e.state.as_str(), e.revision), ("pending", rev));
    assert_eq!(e.vault_id, vault);
    assert!(!e.has_candidate && !e.unconfirmed);

    // --- generate fails closed while the HIBP upstream is down ---------------------------------
    upstream.down.store(true, Ordering::SeqCst);
    let (code, _) = a
        .fail(Request::RotationGenerate {
            vault_id: None,
            item_id: item.clone(),
            base_revision: rev,
            origin: None,
        })
        .await;
    assert_eq!(code, ErrorCode::Network);
    let e = a.entry(&item).await;
    assert!(!e.has_candidate, "nothing saved");
    assert_eq!(e.state, "in_progress", "the attempt was started");
    assert_ne!(e.sub_step.as_deref(), Some("candidate_saved"));

    // --- and saves once it is up ------------------------------------------------------------
    upstream.down.store(false, Ordering::SeqCst);
    let before = upstream.hits.load(Ordering::SeqCst);
    let Reply::RotationCandidate(cand) = a
        .call(Request::RotationGenerate {
            vault_id: None,
            item_id: item.clone(),
            base_revision: e.revision,
            origin: None,
        })
        .await
    else {
        panic!()
    };
    assert!(
        upstream.hits.load(Ordering::SeqCst) > before,
        "the candidate was checked"
    );
    assert_eq!(cand.item_id, item);
    assert_eq!(cand.vault_id, vault);
    assert_eq!(cand.policy_source, "default");
    assert_eq!(cand.override_status, "absent");
    assert!(cand.length >= 12 && cand.entropy_bits >= 64.0);
    let e = a.entry(&item).await;
    assert_eq!(e.revision, cand.revision, "the acknowledged revision");
    assert!(e.has_candidate);
    assert_eq!(e.sub_step.as_deref(), Some("candidate_saved"));
    // Started by this daemon, at candidate_saved: not shown as unconfirmed (§4).
    assert!(!e.unconfirmed);
    assert!(a.queue().await.unconfirmed.is_empty());
    // The password is unchanged (the candidate is not the password yet), and no reply carried it.
    let Reply::Secret { value, .. } = a
        .call(Request::RevealField {
            item: item.clone(),
            field: "password".into(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(value.expose_str().unwrap(), OLD_PW);

    // --- refused transitions are ErrorCode::Rotation with the core code ------------------------
    let (code, msg) = a
        .fail(Request::RotationGenerate {
            vault_id: None,
            item_id: item.clone(),
            base_revision: e.revision,
            origin: None,
        })
        .await;
    assert_eq!(
        (code, msg.as_str()),
        (ErrorCode::Rotation, "wrong_rotation_state")
    );
    let rev = a
        .act(
            &item,
            e.revision,
            RotationAction::SetSubStep {
                sub_step: "verifying".into(),
            },
        )
        .await
        .unwrap();
    let q = a.queue().await;
    assert_eq!(q.unconfirmed, vec![item.clone()], "verifying: shown (§4)");
    let (code, msg) = code_of(a.act(&item, rev, RotationAction::Abandon).await);
    assert_eq!(
        (code, msg.as_str()),
        (ErrorCode::Rotation, "unresolved_candidate")
    );

    // --- confirm -------------------------------------------------------------------------------
    let rev = a.act(&item, rev, RotationAction::Confirm).await.unwrap();
    let q = a.queue().await;
    assert!(q.ready.iter().all(|e| e.item_id != item));
    assert_eq!(q.progress.rotated, 1);
    let Reply::Secret { value, .. } = a
        .call(Request::RevealField {
            item: item.clone(),
            field: "password".into(),
        })
        .await
    else {
        panic!()
    };
    assert_ne!(value.expose_str().unwrap(), OLD_PW);

    // --- D24: confirming the candidate of a sensitive login needs the re-auth (review 2 M-1) ----
    let mut draft = login("Bank", "https://bank.example.test/");
    draft.sensitive = Some(true);
    let Reply::ItemSaved {
        item: bank,
        revision: brev,
    } = a
        .call(Request::CreateItem {
            vault: vault.clone(),
            draft,
        })
        .await
    else {
        panic!()
    };
    let brev = a.act(&bank, brev, flag()).await.unwrap();
    let Reply::RotationCandidate(bc) = a
        .call(Request::RotationGenerate {
            vault_id: None,
            item_id: bank.clone(),
            base_revision: brev,
            origin: None,
        })
        .await
    else {
        panic!()
    };
    a.refuse_reauth.store(true, Ordering::SeqCst);
    let asked = a.reauths.load(Ordering::SeqCst);
    for action in [
        RotationAction::Confirm,
        RotationAction::ResolveUnconfirmed {
            works: "candidate".into(),
        },
    ] {
        let r = a.act(&bank, bc.revision, action).await;
        assert!(r.is_err(), "refused re-auth: nothing changes");
    }
    assert_eq!(
        a.reauths.load(Ordering::SeqCst),
        asked + 2,
        "asked both times"
    );
    assert!(a.entry(&bank).await.has_candidate, "still only a candidate");
    a.refuse_reauth.store(false, Ordering::SeqCst);
    let brev = a
        .act(&bank, bc.revision, RotationAction::Confirm)
        .await
        .unwrap();
    assert_eq!(a.reauths.load(Ordering::SeqCst), asked + 3);
    // Non-password actions on it ask nothing.
    let asked = a.reauths.load(Ordering::SeqCst);
    let brev = a.act(&bank, brev, flag()).await.unwrap();
    assert_eq!(a.reauths.load(Ordering::SeqCst), asked);

    // --- Q8: a candidate typed by hand (D24 gate, HIBP, no floor, `weak`) -------------------------
    let typed = |pw: &str, rev: u64| Request::RotationSaveTypedCandidate {
        vault_id: None,
        item_id: bank.clone(),
        base_revision: rev,
        password: SecretField::from_str_copy(pw),
    };
    a.refuse_reauth.store(true, Ordering::SeqCst);
    let asked = a.reauths.load(Ordering::SeqCst);
    let (code, _) = a.fail(typed("fake-typed-1", brev)).await;
    assert_ne!(code, ErrorCode::Rotation, "refused at the re-auth");
    assert_eq!(a.reauths.load(Ordering::SeqCst), asked + 1);
    a.refuse_reauth.store(false, Ordering::SeqCst);
    assert_eq!(
        a.fail(typed("", brev)).await,
        (ErrorCode::Rotation, "empty_password".into())
    );
    upstream.down.store(true, Ordering::SeqCst);
    assert_eq!(
        a.fail(typed("fake-typed-1", brev)).await.0,
        ErrorCode::Network,
        "fails closed"
    );
    upstream.down.store(false, Ordering::SeqCst);
    let e = a.entry(&bank).await;
    assert!(!e.has_candidate, "nothing saved");
    let before = upstream.hits.load(Ordering::SeqCst);
    let Reply::RotationCandidate(tc) = a.call(typed("fake-typed-1", e.revision)).await else {
        panic!()
    };
    assert!(
        upstream.hits.load(Ordering::SeqCst) > before,
        "HIBP-checked"
    );
    assert_eq!(tc.policy_source, "typed");
    assert_eq!(tc.length, "fake-typed-1".len() as u64);
    assert_eq!(tc.weak, tc.entropy_bits < 60.0);
    assert!(
        tc.weak,
        "a short typed password is weak, and still saved (no floor)"
    );
    let e = a.entry(&bank).await;
    assert!(e.has_candidate);
    assert_eq!(e.revision, tc.revision, "the acknowledged revision");

    // --- health: a full check driven by Daemon::tick -------------------------------------------
    let Reply::Health(h) = a.call(Request::HealthReport { vault_id: None }).await else {
        panic!()
    };
    assert_eq!(h.vault_id, vault);
    assert_eq!(h.counts.logins, 2);
    assert!(h.cards.is_empty());
    // form-fill.md §15: a card past its expiry month is listed, one far from it isn't.
    for (title, year) in [("Old card", "2020"), ("New card", "9999")] {
        let field = |kind: &str, value: &str| FieldDraft {
            id: None,
            label: kind.into(),
            kind: kind.into(),
            value: SecretField::from_str_copy(value),
            keep: false,
        };
        a.call(Request::CreateItem {
            vault: vault.clone(),
            draft: ItemDraft {
                kind: "card".into(),
                title: title.into(),
                fields: vec![
                    field("number", "4111111111111234"),
                    field("exp_month", "8"),
                    field("exp_year", year),
                ],
                ..ItemDraft::default()
            },
        })
        .await;
    }
    let Reply::Health(h) = a.call(Request::HealthReport { vault_id: None }).await else {
        panic!()
    };
    assert_eq!(h.counts.logins, 2, "cards aren't counted");
    let cards: Vec<_> = h
        .cards
        .iter()
        .map(|c| {
            (
                c.title.as_str(),
                c.last4.as_str(),
                c.exp_month,
                c.exp_year,
                c.expired,
            )
        })
        .collect();
    assert_eq!(cards, [("Old card", "1234", 8, 2020, true)]);
    a.call(Request::HealthCheckNow { vault_id: None }).await;
    let mut done = None;
    for _ in 0..200 {
        a.daemon.tick();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let Reply::Health(h) = a.call(Request::HealthReport { vault_id: None }).await else {
            panic!()
        };
        if h.checked_at.is_some() && h.check == HealthCheckState::Idle {
            done = Some(h);
            break;
        }
    }
    let h = done.expect("the HIBP check finished");
    assert_eq!(
        h.counts.breach_unchecked, 1,
        "every login was checked but the D24 sensitive one"
    );
    assert_eq!(h.counts.breached, 0);

    // --- daily goal, bulk, plan, open, learned URL ----------------------------------------------
    assert_eq!(
        a.fail(Request::SetRotationDailyGoal {
            vault_id: None,
            goal: 0
        })
        .await
        .0,
        ErrorCode::BadRequest
    );
    a.call(Request::SetRotationDailyGoal {
        vault_id: None,
        goal: 7,
    })
    .await;
    assert_eq!(a.queue().await.progress.daily_goal, 7);
    let rev = a.act(&item, rev, flag()).await.unwrap();
    let Reply::RotationBulkResult { saved, failed } = a
        .call(Request::RotationBulk {
            vault_id: None,
            items: vec![
                RotationTarget {
                    item_id: item.clone(),
                    base_revision: rev,
                },
                RotationTarget {
                    item_id: item.clone(),
                    base_revision: rev,
                },
            ],
            action: RotationAction::Skip {
                snooze: "week".into(),
            },
        })
        .await
    else {
        panic!()
    };
    assert_eq!(saved.len(), 1);
    assert_eq!(failed.len(), 1);
    assert_eq!(
        failed[0].code, "conflict",
        "the second saw a stale revision"
    );
    assert_eq!(
        a.fail(Request::RotationBulk {
            vault_id: None,
            items: vec![],
            action: RotationAction::Confirm,
        })
        .await
        .0,
        ErrorCode::BadRequest
    );
    let e = a.entry(&item).await;
    assert_eq!(e.state, "skipped");
    let Reply::RotationPlan { steps } = a
        .call(Request::RotationDiscoveryPlan {
            vault_id: None,
            item_id: item.clone(),
        })
        .await
    else {
        panic!()
    };
    assert!(steps.iter().any(|s| matches!(
        s,
        RotationPlanStep::WellKnown { url, .. }
            if url == "https://shop.example.test/.well-known/change-password"
    )));
    // No paired extension connected: "Open" says so.
    assert_eq!(
        a.fail(Request::RotationOpen {
            vault_id: None,
            item_id: item.clone(),
            step: None,
        })
        .await
        .0,
        ErrorCode::ExtensionNotConnected
    );
    let Reply::RotationChangeUrlSaved {
        other_host,
        revision,
        ..
    } = a
        .call(Request::RotationAction {
            vault_id: None,
            item_id: item.clone(),
            base_revision: e.revision,
            action: RotationAction::SetChangeUrl(Some("https://account.other.test/pw".into())),
        })
        .await
    else {
        panic!()
    };
    assert!(other_host);
    // The plan reports where Open would start: the learned URL, with `other_host` (the desktop
    // warns before opening it, review of the extension's Phase 6 work).
    let learned = |steps: Vec<RotationPlanStep>| {
        steps.into_iter().find_map(|s| match s {
            RotationPlanStep::Learned { url, other_host } => Some((url, other_host)),
            _ => None,
        })
    };
    let Reply::RotationPlan { steps } = a
        .call(Request::RotationDiscoveryPlan {
            vault_id: None,
            item_id: item.clone(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(
        learned(steps),
        Some(("https://account.other.test/pw".to_owned(), true))
    );
    let Reply::RotationChangeUrlSaved { other_host, .. } = a
        .call(Request::RotationAction {
            vault_id: None,
            item_id: item.clone(),
            base_revision: revision,
            action: RotationAction::SetChangeUrl(Some("https://shop.example.test/pw".into())),
        })
        .await
    else {
        panic!()
    };
    assert!(!other_host);
    let Reply::RotationPlan { steps } = a
        .call(Request::RotationDiscoveryPlan {
            vault_id: None,
            item_id: item.clone(),
        })
        .await
    else {
        panic!()
    };
    assert_eq!(
        learned(steps),
        Some(("https://shop.example.test/pw".to_owned(), false))
    );

    // --- SetGeneratorPolicy: core `policy_from_json`, as the NM / WASM kind (PHASE6-IPC §3) ---------
    let mut rev = a.entry(&item).await.revision;
    let view = |required: &[&str], max_length: Option<u64>, max_consecutive: Option<u64>| {
        RotationAction::SetGeneratorPolicy(Some(GeneratorPolicyView {
            required: required.iter().map(|s| (*s).to_owned()).collect(),
            allowed: None,
            min_length: None,
            max_length,
            max_consecutive,
        }))
    };
    // Maps the generator can't build (under its 12-character floor, a set outside printable ASCII,
    // an empty set, max_consecutive 0, more than 8 sets): refused, nothing stored.
    for bad in [
        view(&[], Some(8), None),
        view(&["é"], None, None),
        view(&[""], None, None),
        view(&[], None, Some(0)),
        view(&["a"; 9], None, None),
    ] {
        let (code, msg) = code_of(a.act(&item, rev, bad.clone()).await);
        assert_eq!(
            (code, msg.as_str()),
            (ErrorCode::Rotation, "invalid_generator_policy"),
            "{bad:?}"
        );
    }
    assert_eq!(a.entry(&item).await.revision, rev, "nothing stored");
    // The panel's presets pass ("At most 16 characters" = `{"max_length": 16}`, "Letters and digits
    // only"), and `None` clears.
    for good in [
        view(&[], Some(16), None),
        RotationAction::SetGeneratorPolicy(None),
        view(
            &[
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "abcdefghijklmnopqrstuvwxyz",
                "0123456789",
            ],
            None,
            None,
        ),
    ] {
        rev = a.act(&item, rev, good).await.unwrap();
    }

    // --- a password changed by hand is off the list (D123) ----------------------------------------
    let e = a.entry(&item).await;
    let edit = async |rev: u64, title: &str, password: &str| {
        let mut draft = login(title, "https://shop.example.test/");
        draft.fields[1].value = SecretField::from_str_copy(password);
        match a
            .call(Request::UpdateItem {
                item: item.clone(),
                base_revision: rev,
                draft,
            })
            .await
        {
            Reply::ItemSaved { revision, .. } => revision,
            other => panic!("{other:?}"),
        }
    };
    let rev = edit(e.revision, "Shop", "fake-by-hand-1").await;
    let listed = async || {
        let q = a.queue().await;
        (q.ready.iter().chain(&q.waiting).chain(&q.needs_you)).any(|e| e.item_id == item)
    };
    assert!(!listed().await, "done");
    // Flagged again, an edit that leaves the password alone changes nothing about it.
    let rev = a.act(&item, rev, flag()).await.unwrap();
    let rev = edit(rev, "Shop (renamed)", "fake-by-hand-1").await;
    assert_eq!(a.entry(&item).await.state, "pending");
    drop(a.owner.events()); // whatever came until now
    let mut events = a.owner.events();
    edit(rev, "Shop (renamed)", "fake-by-hand-2").await;
    assert!(!listed().await, "done again");
    tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(events.recv().await.unwrap(), Event::RotationChanged { .. }) {}
    })
    .await
    .expect("the queue's views are told");

    // --- after a lock nobody is the owner: refused ------------------------------------------------
    a.call(Request::Lock).await;
    assert_eq!(
        a.fail(Request::RotationQueue {
            vault_id: None,
            day_start_ms: 0
        })
        .await
        .0,
        ErrorCode::Unauthorized
    );
    a.stop().await;
    server.stop().await;
}
