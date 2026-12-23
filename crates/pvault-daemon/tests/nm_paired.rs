//! D65: the paired browser extension, end to end over the daemon's IPC socket against a real
//! in-process `pvault-server`. A **fake native-messaging peer** (an IPC client of kind
//! `NativeMessaging` sending protocol v2 JSON as `NmMessage`, as `pvault-nm-host` relays it)
//! holds a P-256 key like the extension's WebCrypto key; the owner's desktop connection answers
//! the prompts (no prompt overlay here, so approvals go to the owner's window).
//!
//! - pairing: happy path (v2.2: `paired` is provisional, the prompt shows code 2, `pair_confirm`
//!   stores); refused when denied, after three wrong codes, without a touch, while locked; code 2
//!   abandoned (`pair_abort`, the owner's Cancel, the confirmation timeout), counted by the limit;
//! - authentication: unpaired key, bad signature (connection closed), a replayed `auth_finish` on a
//!   new connection, `auth_finish` without `auth_begin`, requests before authentication;
//! - paired requests: match, search, fill values, scoped copy and TOTP (`origin_mismatch` for
//!   another site), D24 still prompting (and `reauth_required` when refused), save and update
//!   round trip with the password history, writable vaults;
//! - lock follow: the `Locked` event reaches the peer, values are refused while locked,
//!   `unlock_request` asks for the unlock;
//! - removal: live session gets `PairingRemoved` and is closed, the key is no longer paired.
//! - the daemon-wide pairing limit: 3 failed pairings a minute (abandoned, bad reveal, …, from
//!   any connection), then a 5-minute cool-down (`pair_refused`, `cooldown`) that ends on time and
//!   is cleared by a successful pairing; its log lines carry no code or nonce.
//! - `allow_frame_origin` through the request layer (and refused for an item that doesn't match the
//!   frame, or a same-origin frame); passkeys create → get for the paired peer verified by `webauthn-rs`
//!   as the relying party, with the per-use master-password prompt approved and refused (UV only
//!   after it), D24; a D63 record in the Keyring vault never shows in match, search or candidates and
//!   can't be used.
//! - the account theme: `status` carries `theme`; `set_theme` (paired) and `SetTheme` (the owner
//!   window) commit it, `StateChanged` and the cache file follow; unknown ids, other connections
//!   and a locked vault are refused; the cache is what a daemon starts with (untrusted: parsed).
//! - `open_app`: paired only, through the tray's launch seam, one per 2 s per connection (`busy`),
//!   works while locked, answers `ok` and nothing else.
//!
//! Synthetic data only.

#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;
mod support;
use support::p256_signer::StoredP256Signers;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dev_server::{DEV_PEER, DevServer};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use pvault_core::device::LocalWrapKey;
use pvault_core::encoding::{decode_b64url, encode_b64url};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::{SecretArray, SecretString};
use pvault_daemon::backend::{
    BackendParts, DaemonBackend, FingerprintEvent, FingerprintReader, NoQuickUnlock, QuickKind,
    QuickUnlock, QuickUnlockError, Store,
};
use pvault_daemon::daemon::{BootClock, Clock, Daemon};
use pvault_daemon::listen;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, FieldDraft, IpcClient, ItemDraft, PairStage,
    PromptAnswer, PromptKind, PromptUnlockMethod, Reply, Request, SecretField, SessionState,
    UrlEntryView,
};
use pvault_native::paths::Paths;
use pvault_native::transport::{TransportOptions, UnixTransport};
use serde_json::{Value, json};
use sha2::Digest as _;
use support::authenticator::{PIN, SyntheticKeys, trust_ca};

const MP: &str = "abacus zoom abdomen fiddle gravy nutmeg uptown";
const USER: &str = "synthetic-user";
const PASSWORD: &str = "synthetic-Pw-1";
const BANK_PW: &str = "synthetic-Bank-2";
const TOTP_URI: &str = "otpauth://totp/Forge:synthetic?secret=JBSWY3DPEHPK3PXP&issuer=Forge";

type D = Daemon<DaemonBackend<Hooked>>;

/// [`Hooked::mode`]: vault commits go through.
const COMMIT_PASS: u8 = 0;
/// Vault commits never answer.
const COMMIT_HANG: u8 = 1;
/// Vault commits fail (a transport error).
const COMMIT_FAIL: u8 = 2;

/// The backend's transport: the dev server's, with vault commits that can be made to hang or fail
/// (final review M1: a passkey's `last_used_at` write must not hold up the sign-in).
#[derive(Clone)]
struct Hooked {
    inner: UnixTransport,
    mode: Arc<std::sync::atomic::AtomicU8>,
}

impl pvault_core::client::Transport for Hooked {
    async fn send(
        &self,
        req: pvault_core::client::Request,
    ) -> Result<pvault_core::client::Response, pvault_core::client::TransportError> {
        let commit = req.method == pvault_core::client::Method::Post
            && req.path.starts_with("/v1/vaults/")
            && req.path.ends_with("/commit");
        if commit {
            match self.mode.load(Ordering::SeqCst) {
                COMMIT_HANG => std::future::pending::<()>().await,
                COMMIT_FAIL => return Err(pvault_core::client::TransportError::Timeout),
                _ => {}
            }
        }
        self.inner.send(req).await
    }
}

// --- the daemon -------------------------------------------------------------------------------

struct Rig {
    paths: Paths,
    _daemon: Arc<D>,
    _stop: tokio::sync::oneshot::Sender<()>,
    /// The pairing limit's clock.
    clock: Arc<TestClock>,
    /// What vault commits do ([`COMMIT_PASS`], [`COMMIT_HANG`], [`COMMIT_FAIL`]).
    commits: Arc<std::sync::atomic::AtomicU8>,
    keys: Arc<SyntheticKeys>,
    /// D114: started only in a build with `PVAULT_POLICY_APPROVAL=touch_or_biometric`.
    finger: Arc<FakeFinger>,
}

/// A fingerprint reader: it waits for a finger, or matches at once while `matches` is set.
#[derive(Default)]
struct FakeFinger {
    matches: AtomicBool,
    started: Mutex<Vec<tokio::sync::mpsc::UnboundedSender<FingerprintEvent>>>,
}

impl FakeFinger {
    fn starts(&self) -> usize {
        self.started.lock().unwrap().len()
    }
}

impl FingerprintReader for FakeFinger {
    fn start(&self) -> tokio::sync::mpsc::UnboundedReceiver<FingerprintEvent> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let _ = tx.send(FingerprintEvent::Ready);
        if self.matches.load(Ordering::SeqCst) {
            let _ = tx.send(FingerprintEvent::Match(std::time::Instant::now()));
        }
        self.started.lock().unwrap().push(tx);
        rx
    }
}

/// The boot clock, moved forward by the test (the pairing limit's cool-down).
#[derive(Default)]
struct TestClock(std::sync::atomic::AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        BootClock.now_ms() + self.0.load(Ordering::SeqCst)
    }
}

impl TestClock {
    fn advance(&self, d: Duration) {
        self.0
            .fetch_add(u64::try_from(d.as_millis()).unwrap(), Ordering::SeqCst);
    }
}

async fn start(dir: &Path, server: &DevServer, keys: Arc<SyntheticKeys>) -> Rig {
    start_with(dir, server, keys, Arc::new(NoQuickUnlock), PAIR_TIMEOUT).await
}

/// The pairing timeout of the test daemons (code and touch; the code-2 confirmation again).
const PAIR_TIMEOUT: Duration = Duration::from_secs(20);

async fn start_with(
    dir: &Path,
    server: &DevServer,
    keys: Arc<SyntheticKeys>,
    quick: Arc<dyn QuickUnlock>,
    pair_timeout: Duration,
) -> Rig {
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
    let commits = Arc::new(std::sync::atomic::AtomicU8::new(COMMIT_PASS));
    let backend = DaemonBackend::new(
        Hooked {
            inner: transport.clone(),
            mode: commits.clone(),
        },
        store.clone(),
        BackendParts {
            signers: StoredP256Signers::new(&store),
            quick,
            keys: keys.clone(),
        },
        OsRng.array::<16>().unwrap(),
    )
    .unwrap();
    let finger = Arc::new(FakeFinger::default());
    backend.set_fingerprint_reader(finger.clone());
    let daemon = Arc::new(Daemon::new(
        backend,
        LockPolicy::default(),
        Arc::new(BootClock),
    ));
    daemon.set_theme_cache(pvault_daemon::theme_cache::ThemeCache::new(
        paths.data_dir.clone(),
    ));
    let clock = Arc::new(TestClock::default());
    pvault_daemon::nm::install_with_clock(&daemon, &paths.data_dir, pair_timeout, clock.clone());
    // D72: the paste service, on the real socket, with an in-memory clipboard.
    pvault_daemon::paste::PasteService::install(
        &daemon,
        pvault_daemon::paste::PasteParts {
            dialer: Arc::new(pvault_daemon::paste::socket::TransportDialer::Unix(
                transport,
            )),
            clipboard: Arc::new(pvault_daemon::paste::clip::MemClipboard::default()),
            notifier: Arc::new(pvault_daemon::paste::notify::RecordingNotifier::default()),
            actions: None,
        },
    );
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
        clock,
        commits,
        keys,
        finger,
    }
}

// --- the owner's window -------------------------------------------------------------------------

/// What the owner's window does with prompts.
#[derive(Default)]
struct OwnerUi {
    /// What the owner types into the pairing prompt: unset (`None`) until the extension shows the
    /// code; then `Some(None)` denies, `Some(Some(code))` types it.
    code: Arc<Mutex<Option<Option<String>>>>,
    /// Types the master password for a D24 prompt (else cancels).
    reauth: AtomicBool,
    /// Every pairing prompt seen.
    pair_prompts: Mutex<Vec<PromptKind>>,
    /// v2.2: the ids of the code-2 prompts seen, by the pairing's short id.
    code2_prompts: Mutex<Vec<(String, u64)>>,
    /// v2.2: the owner presses Cancel on the code-2 prompt.
    cancel_code2: AtomicBool,
    /// D24 prompts seen.
    reauths: std::sync::atomic::AtomicUsize,
    /// D66: the answers to the next verify prompts, in order (none left: cancel).
    verify: Mutex<std::collections::VecDeque<PromptAnswer>>,
    /// D114: the owner types nothing into verify prompts (they use the reader).
    leave_verify: AtomicBool,
    /// D66: every verify prompt seen.
    verify_prompts: Mutex<Vec<PromptKind>>,
    /// Review D65A-2: while set, a D24 prompt is answered only once it is cleared.
    hold_reauth: Arc<AtomicBool>,
    /// The purpose text of every master-password prompt (`None` for a `Reauthenticate`).
    mp_purposes: Mutex<Vec<Option<String>>>,
}

fn purpose_of(k: &PromptKind) -> Option<String> {
    match k {
        PromptKind::ConfirmMasterPassword { purpose, .. }
        | PromptKind::VerifyUser { purpose, .. } => Some(purpose.clone()),
        _ => None,
    }
}

async fn owner_connection(paths: &Paths) -> (Arc<IpcClient>, Arc<OwnerUi>) {
    let c = Arc::new(
        IpcClient::connect(&paths.socket(), ClientKind::Desktop)
            .await
            .unwrap(),
    );
    let st = Arc::new(OwnerUi::default());
    let (me, st2) = (Arc::downgrade(&c), st.clone());
    let mut ev = c.events();
    tokio::spawn(async move {
        while let Ok(e) = ev.recv().await {
            let Event::Prompt(p) = e else { continue };
            // On screen (the reader starts on that, D114); again when only its note changed.
            if pvault_native::ipc::prompt_ui::confirms_shown(&p.kind)
                && let Some(me) = me.upgrade()
            {
                let (prompt_id, kind) = (p.prompt_id, p.kind.clone());
                tokio::spawn(async move {
                    let _ = me.call(Request::PromptShown { prompt_id, kind }).await;
                });
            }
            let answer = match &p.kind {
                PromptKind::SecurityKeyPin { .. } => {
                    PromptAnswer::Secret(SecretField::from_str_copy(PIN))
                }
                PromptKind::ConfirmFingerprint { .. } => PromptAnswer::Approve,
                PromptKind::PairBrowser { stage, .. } => {
                    st2.pair_prompts.lock().unwrap().push(p.kind.clone());
                    match stage {
                        PairStage::EnterCode => {
                            // The owner reads the code off the browser: wait until it shows one.
                            let code = st2.code.clone();
                            let Some(me) = me.upgrade() else { return };
                            tokio::spawn(async move {
                                let typed = loop {
                                    if let Some(t) = code.lock().unwrap().clone() {
                                        break t;
                                    }
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                };
                                let answer = match typed {
                                    Some(c) => PromptAnswer::Secret(SecretField::from_str_copy(&c)),
                                    None => PromptAnswer::Deny,
                                };
                                let _ = me
                                    .call(Request::AnswerPrompt {
                                        prompt_id: p.prompt_id,
                                        answer,
                                    })
                                    .await;
                            });
                            continue;
                        }
                        // v2.2: code 2 is for the browser; the owner may only cancel here.
                        PairStage::ShowCode => {
                            if let PromptKind::PairBrowser { pairing_short, .. } = &p.kind {
                                st2.code2_prompts
                                    .lock()
                                    .unwrap()
                                    .push((pairing_short.clone(), p.prompt_id));
                            }
                            if !st2.cancel_code2.load(Ordering::SeqCst) {
                                continue;
                            }
                            PromptAnswer::Cancel
                        }
                        // The touch prompt needs no answer: the key decides.
                        _ => continue,
                    }
                }
                // D66: the scripted answers first; without any, like the master-password prompt
                // (no quick-unlock record: the daemon asks for the master password here).
                PromptKind::VerifyUser { .. } if st2.leave_verify.load(Ordering::SeqCst) => {
                    continue;
                }
                PromptKind::VerifyUser { .. } => {
                    // The same prompt again: only the reader's note changed (D114).
                    if p.fingerprint.is_some() {
                        continue;
                    }
                    st2.verify_prompts.lock().unwrap().push(p.kind.clone());
                    let scripted = st2.verify.lock().unwrap().pop_front();
                    match scripted {
                        Some(a) => a,
                        None => {
                            st2.reauths.fetch_add(1, Ordering::SeqCst);
                            if st2.reauth.load(Ordering::SeqCst) {
                                PromptAnswer::Unlock {
                                    method: PromptUnlockMethod::MasterPassword,
                                    secret: SecretField::from_str_copy(MP),
                                    quick_unlock_pin: None,
                                }
                            } else {
                                PromptAnswer::Cancel
                            }
                        }
                    }
                }
                PromptKind::Reauthenticate { .. } | PromptKind::ConfirmMasterPassword { .. }
                    if st2.hold_reauth.load(Ordering::SeqCst) =>
                {
                    st2.mp_purposes.lock().unwrap().push(purpose_of(&p.kind));
                    // Review D65A-2: the owner answers later (after removing the pairing).
                    st2.reauths.fetch_add(1, Ordering::SeqCst);
                    let hold = st2.hold_reauth.clone();
                    let Some(me) = me.upgrade() else { return };
                    tokio::spawn(async move {
                        while hold.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        let _ = me
                            .call(Request::AnswerPrompt {
                                prompt_id: p.prompt_id,
                                answer: PromptAnswer::Secret(SecretField::from_str_copy(MP)),
                            })
                            .await;
                    });
                    continue;
                }
                PromptKind::Reauthenticate { .. } | PromptKind::ConfirmMasterPassword { .. } => {
                    st2.mp_purposes.lock().unwrap().push(purpose_of(&p.kind));
                    st2.reauths.fetch_add(1, Ordering::SeqCst);
                    if st2.reauth.load(Ordering::SeqCst) {
                        PromptAnswer::Secret(SecretField::from_str_copy(MP))
                    } else {
                        PromptAnswer::Cancel
                    }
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
    (c, st)
}

// --- the fake extension (protocol v2, as the host relays it) ------------------------------------

/// The extension's key: WebCrypto ECDSA P-256 in the real extension.
struct ExtKey(SigningKey);

impl ExtKey {
    fn new() -> Self {
        loop {
            if let Ok(k) = SigningKey::from_slice(&OsRng.array::<32>().unwrap()) {
                return Self(k);
            }
        }
    }
    fn public(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }
    /// 64-byte P1363 `r ‖ s`, as WebCrypto signs.
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let s: Signature = self.0.sign(msg);
        s.to_bytes().to_vec()
    }
}

/// `label ‖ 0x00 ‖ fields`.
fn signed(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = label.to_vec();
    m.push(0);
    for p in parts {
        m.extend_from_slice(p);
    }
    m
}

/// The pairing code as the extension computes it (independently of the daemon's code; v2.1:
/// over both nonces).
fn code(
    ext_key: &[u8],
    daemon_key: &[u8],
    pairing_id: &[u8],
    daemon_nonce: &[u8],
    ext_nonce: &[u8],
) -> String {
    code_with(
        b"pvault/v1/nm-pair",
        &[ext_key, daemon_key, pairing_id, daemon_nonce, ext_nonce],
    )
}

/// Code 2 (v2.2) as the extension computes it: same fields, its own label.
fn code2(
    ext_key: &[u8],
    daemon_key: &[u8],
    pairing_id: &[u8],
    daemon_nonce: &[u8],
    ext_nonce: &[u8],
) -> String {
    code_with(
        b"pvault/v1/nm-pair-d2e",
        &[ext_key, daemon_key, pairing_id, daemon_nonce, ext_nonce],
    )
}

fn code_with(label: &[u8], parts: &[&[u8]]) -> String {
    const A: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let h = sha2::Sha256::digest(signed(label, parts));
    // 6 characters = the first 30 bits.
    let v = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) >> 2;
    (0..6)
        .map(|i| char::from(A[((v >> (25 - 5 * i)) & 31) as usize]))
        .collect()
}

fn b(v: &Value) -> Vec<u8> {
    decode_b64url(v.as_str().expect("a base64url string")).unwrap()
}

async fn nm(c: &IpcClient, v: Value) -> Value {
    match nm_try(c, v).await {
        Ok(v) => v,
        Err(e) => panic!("{e:?}"),
    }
}

async fn nm_try(c: &IpcClient, v: Value) -> Result<Value, ClientError> {
    match c
        .call(Request::NmMessage {
            message: SecretField::from_slice(&serde_json::to_vec(&v).unwrap()),
        })
        .await?
    {
        Reply::NmMessage { message } => Ok(serde_json::from_slice(message.expose()).unwrap()),
        other => panic!("{other:?}"),
    }
}

fn code_of(v: &Value) -> &str {
    assert_eq!(v["type"], "error", "{v}");
    v["code"].as_str().unwrap()
}

async fn peer(paths: &Paths) -> IpcClient {
    IpcClient::connect(&paths.socket(), ClientKind::NativeMessaging)
        .await
        .unwrap()
}

/// hello → the daemon key.
async fn hello(c: &IpcClient) -> Vec<u8> {
    let w = nm(c, json!({"type":"hello","id":1,"protocol":2})).await;
    assert_eq!(w["type"], "welcome");
    assert_eq!(w["protocol"], 2);
    let k = b(&w["daemon_key"]);
    assert_eq!((k.len(), k[0]), (65, 4));
    k
}

/// The extension's commitment to its pairing nonce (v2.1).
fn commit(ext_nonce: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(signed(b"pvault/v1/nm-pair-commit", &[ext_nonce])).to_vec()
}

/// One pairing attempt (v2.1: commit, reveal); the owner types `typed(code)`. Returns the decision
/// message; a `paired` one has had its `daemon_sig` checked with `daemon_key`, the code 2 its
/// prompt shows was checked, and it was confirmed (v2.2: `pair_confirm` → `ok`, stored).
async fn pair(
    c: &IpcClient,
    owner: &OwnerUi,
    key: &ExtKey,
    daemon_key: &[u8],
    typed: impl Fn(&str) -> Option<String>,
) -> Value {
    let p = pair_provisional(c, owner, key, daemon_key, typed).await;
    if p.decision["type"] == "paired" {
        let ok = nm(
            c,
            json!({"type":"pair_confirm","id":"c","pairing_id":p.decision["pairing_id"]}),
        )
        .await;
        assert_eq!(ok, json!({"type":"ok","id":"c"}));
    }
    p.decision
}

/// A pairing up to `paired` (v2.2: provisional, not stored yet).
struct Provisional {
    /// `paired` or the refusal.
    decision: Value,
    /// Code 2 as the extension computes it (checked against the prompt's when `paired`).
    code2: String,
    /// The daemon's code-2 prompt, when `paired`.
    prompt_id: Option<u64>,
}

/// [`pair`] up to `paired`, without confirming.
async fn pair_provisional(
    c: &IpcClient,
    owner: &OwnerUi,
    key: &ExtKey,
    daemon_key: &[u8],
    typed: impl Fn(&str) -> Option<String>,
) -> Provisional {
    *owner.code.lock().unwrap() = None;
    let ext_nonce = OsRng.array::<32>().unwrap();
    let p = nm(
        c,
        json!({"type":"pair_begin","id":"p","ext_key":encode_b64url(&key.public()),"label":"Edge on Windows","commit":encode_b64url(&commit(&ext_nonce))}),
    )
    .await;
    assert_eq!(p["type"], "pair_pending", "{p}");
    let (pid, nonce) = (b(&p["pairing_id"]), b(&p["daemon_nonce"]));
    assert_eq!((pid.len(), nonce.len()), (16, 32));
    let r = nm(
        c,
        json!({"type":"pair_reveal","id":"r","pairing_id":p["pairing_id"],"ext_nonce":encode_b64url(&ext_nonce)}),
    )
    .await;
    assert_eq!(r, json!({"type":"ok","id":"r"}));
    let shown_code = code(&key.public(), daemon_key, &pid, &nonce, &ext_nonce);
    *owner.code.lock().unwrap() = Some(typed(&shown_code));
    let d = nm(
        c,
        json!({"type":"pair_wait","id":"p","pairing_id":p["pairing_id"]}),
    )
    .await;
    let want = code2(&key.public(), daemon_key, &pid, &nonce, &ext_nonce);
    let mut prompt_id = None;
    if d["type"] == "paired" {
        check_paired_sig(&d, &key.public(), daemon_key, &pid, &nonce, &ext_nonce);
        // The daemon's prompt now shows code 2, which the owner types into the extension.
        let short = hex::encode(&pid[..4]);
        let id = code2_prompt(owner, &short).await;
        let shown = owner
            .pair_prompts
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find_map(|k| match k {
                PromptKind::PairBrowser {
                    stage: PairStage::ShowCode,
                    pairing_short,
                    code,
                    ..
                } if *pairing_short == short => code.clone(),
                _ => None,
            });
        assert_eq!(
            shown.as_deref(),
            Some(want.as_str()),
            "the prompt shows code 2"
        );
        assert_ne!(want, shown_code, "code 2 is not code 1");
        prompt_id = Some(id);
    }
    Provisional {
        decision: d,
        code2: want,
        prompt_id,
    }
}

/// The id of the code-2 prompt of the pairing `short` (waits up to 2 s for it).
async fn code2_prompt(owner: &OwnerUi, short: &str) -> u64 {
    for _ in 0..200 {
        if let Some((_, id)) = owner
            .code2_prompts
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(s, _)| s == short)
        {
            return *id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no code-2 prompt for {short}");
}

/// The extension's check of `paired` (v2.1): `daemon_sig` over the transcript with `daemon_key`.
fn check_paired_sig(
    d: &Value,
    ext_key: &[u8],
    daemon_key: &[u8],
    pid: &[u8],
    daemon_nonce: &[u8],
    ext_nonce: &[u8],
) {
    use p256::ecdsa::signature::Verifier as _;
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(daemon_key).unwrap();
    let sig = Signature::from_slice(&b(&d["daemon_sig"])).unwrap();
    let msg = signed(
        b"pvault/v1/nm-paired",
        &[ext_key, daemon_key, pid, daemon_nonce, ext_nonce],
    );
    vk.verify(&msg, &sig)
        .expect("paired: the daemon's signature verifies with the key from welcome");
    let mut other = ext_nonce.to_vec();
    other[0] ^= 1;
    assert!(
        vk.verify(
            &signed(
                b"pvault/v1/nm-paired",
                &[ext_key, daemon_key, pid, daemon_nonce, &other],
            ),
            &sig
        )
        .is_err(),
        "the signature covers the ext nonce"
    );
}

/// auth_begin + auth_finish. Returns the challenge and the answer.
async fn auth(c: &IpcClient, key: &ExtKey, daemon_key: &[u8], pairing_id: &[u8]) -> (Value, Value) {
    let (ch, done, _, _) = auth_with(c, key, daemon_key, pairing_id).await;
    (ch, done)
}

/// [`auth`], also returning the ext nonce and signature sent (for the replay check).
async fn auth_with(
    c: &IpcClient,
    key: &ExtKey,
    daemon_key: &[u8],
    pairing_id: &[u8],
) -> (Value, Value, [u8; 32], Vec<u8>) {
    let ext_nonce = OsRng.array::<32>().unwrap();
    let ch = nm(
        c,
        json!({"type":"auth_begin","id":2,"pairing_id":encode_b64url(pairing_id),"ext_nonce":encode_b64url(&ext_nonce)}),
    )
    .await;
    if ch["type"] != "auth_challenge" {
        return (ch.clone(), ch, ext_nonce, Vec::new());
    }
    let dn = b(&ch["daemon_nonce"]);
    // The extension checks the daemon's signature with the pinned key first.
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(daemon_key).unwrap();
    let sig = Signature::from_slice(&b(&ch["daemon_sig"])).unwrap();
    use p256::ecdsa::signature::Verifier as _;
    vk.verify(
        &signed(b"pvault/v1/nm-auth/daemon", &[pairing_id, &ext_nonce, &dn]),
        &sig,
    )
    .expect("the daemon's signature verifies with the pinned key");
    let ext_sig = key.sign(&signed(
        b"pvault/v1/nm-auth/ext",
        &[pairing_id, &ext_nonce, &dn],
    ));
    let done = nm(
        c,
        json!({"type":"auth_finish","id":3,"ext_sig":encode_b64url(&ext_sig)}),
    )
    .await;
    (ch, done, ext_nonce, ext_sig)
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

fn login(title: &str, url: &str, pw: &str, otp: Option<&str>, sensitive: bool) -> ItemDraft {
    let mut fields = vec![
        field("Username", "username", USER),
        field("Password", "password", pw),
    ];
    if let Some(o) = otp {
        fields.push(field("One-time code", "otp", o));
    }
    ItemDraft {
        kind: "login".into(),
        title: title.into(),
        fields,
        url_entries: Some(vec![UrlEntryView {
            value: url.into(),
            mode: "host".into(),
            cert_sha256: vec![],
        }]),
        sensitive: Some(sensitive),
        ..ItemDraft::default()
    }
}

async fn wait_for(ev: &mut tokio::sync::broadcast::Receiver<Event>, f: impl Fn(&Event) -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(e) = ev.recv().await
                && f(&e)
            {
                return;
            }
        }
    })
    .await
    .expect("event in time");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65_pairing_auth_paired_requests_lock_follow_and_removal() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let srv_dir = tmp.path().join("server");
    std::fs::create_dir(&srv_dir).unwrap();
    std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = sha2::Sha256::digest(raw).into();
    let server = DevServer::start(&srv_dir, Some(hash)).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let rig = start(&dir, &server, keys.clone()).await;

    // Sign-up on the owner's desktop connection, and three logins.
    let (owner, ui) = owner_connection(&rig.paths).await;
    owner
        .call(Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(&encode_b64url(&raw)),
            username: "owner".into(),
            master_password: SecretField::from_str_copy(MP),
            device_name: String::new(),
        })
        .await
        .unwrap();
    for label in ["Keychain", "Safe"] {
        owner
            .call(Request::SignupAddSecurityKey {
                label: label.into(),
            })
            .await
            .unwrap();
    }
    let Reply::RecoveryKit { kit, .. } = owner.call(Request::SignupRecoveryKit).await.unwrap()
    else {
        panic!()
    };
    owner
        .call(Request::SignupConfirmRecoveryKit { check: kit })
        .await
        .unwrap();
    owner.call(Request::SignupFinish).await.unwrap();
    let Reply::Vaults(v) = owner.call(Request::ListVaults).await.unwrap() else {
        panic!()
    };
    let vault = v[0].id.clone();
    let mut ids = Vec::new();
    for d in [
        login(
            "Forge",
            "https://forge.test/",
            PASSWORD,
            Some(TOTP_URI),
            false,
        ),
        login("Bank", "https://bank.test/", BANK_PW, None, true),
    ] {
        let Reply::ItemSaved { item, .. } = owner
            .call(Request::CreateItem {
                vault: vault.clone(),
                draft: d,
            })
            .await
            .unwrap()
        else {
            panic!()
        };
        ids.push(item);
    }
    let (forge, bank) = (ids[0].clone(), ids[1].clone());

    // --- 0. Who may send what.
    let cli = IpcClient::connect(&rig.paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    let e = cli
        .call(Request::NmMessage {
            message: SecretField::from_slice(br#"{"type":"hello","protocol":2}"#),
        })
        .await
        .unwrap_err();
    assert!(matches!(e, ClientError::Daemon(ref e) if e.code == ErrorCode::Unauthorized));
    let e = cli.call(Request::ListPairedBrowsers).await.unwrap_err();
    assert!(
        matches!(e, ClientError::Daemon(ref e) if e.code == ErrorCode::Unauthorized),
        "the list is the owner's"
    );

    // --- 1. Hello; nothing paired works before authentication.
    let a = peer(&rig.paths).await;
    let dk = hello(&a).await;
    assert_eq!(
        code_of(&nm(&a, json!({"type":"hello","id":1,"protocol":1})).await),
        "version_mismatch"
    );
    for kind in ["match", "fill_values", "status", "lock", "unlock_request"] {
        assert_eq!(
            code_of(&nm(&a, json!({"type":kind,"id":9,"url":"https://forge.test/"})).await),
            "not_authenticated",
            "{kind} before auth"
        );
    }
    assert_eq!(
        code_of(&nm(&a, json!({"type":"auth_finish","id":3,"ext_sig":"AA"})).await),
        "not_authenticated",
        "auth_finish without auth_begin"
    );
    let ext = ExtKey::new();
    let (unpaired, _) = auth(&a, &ext, &dk, &[7; 16]).await;
    assert_eq!(code_of(&unpaired), "not_paired");

    // --- 2. Pairing refusals: denied, three wrong codes, no touch.
    let r = pair(&a, &ui, &ext, &dk, |_| None).await;
    assert_eq!(
        (code_of(&r), r["details"]["reason"].as_str()),
        ("pair_refused", Some("denied"))
    );
    ui.pair_prompts.lock().unwrap().clear();
    let r = pair(&a, &ui, &ext, &dk, |_| Some("ZZZZZZ".into())).await;
    assert_eq!(r["details"]["reason"], "wrong_code", "{r}");
    {
        let seen = ui.pair_prompts.lock().unwrap();
        let left: Vec<(u8, bool)> = seen
            .iter()
            .map(|k| match k {
                PromptKind::PairBrowser {
                    attempts_left,
                    error,
                    label,
                    ..
                } => {
                    assert_eq!(
                        label, "Edge on Windows",
                        "the label as the extension sent it"
                    );
                    (*attempts_left, error.is_some())
                }
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(left, vec![(3, false), (2, true), (1, true)]);
    }
    let approvals = keys.approvals.load(Ordering::SeqCst);
    keys.untouched.store(1, Ordering::SeqCst);
    let r = pair(&a, &ui, &ext, &dk, |c| Some(c.to_lowercase())).await;
    assert_eq!(r["details"]["reason"], "no_touch", "{r}");
    keys.untouched.store(0, Ordering::SeqCst);
    let Reply::PairedBrowsers(list) = owner.call(Request::ListPairedBrowsers).await.unwrap() else {
        panic!()
    };
    assert!(list.is_empty(), "nothing pinned by a refused pairing");

    // --- 3. Pairing: the owner types the code (any case), then touches. The three refusals above
    // count toward the daemon-wide limit (a 4th pairing within the minute is refused, tested in
    // `d65_pairing_limit`): move past its window and any cool-down.
    rig.clock.advance(Duration::from_secs(6 * 60));
    ui.pair_prompts.lock().unwrap().clear();
    let r = pair(&a, &ui, &ext, &dk, |c| Some(c.to_lowercase())).await;
    assert_eq!(r["type"], "paired", "{r}");
    assert!(keys.approvals.load(Ordering::SeqCst) > approvals, "a touch");
    assert!(
        ui.pair_prompts.lock().unwrap().iter().any(|k| matches!(
            k,
            PromptKind::PairBrowser {
                stage: PairStage::Touch,
                ..
            }
        )),
        "the touch prompt"
    );
    let pid = b(&r["pairing_id"]);
    let Reply::PairedBrowsers(list) = owner.call(Request::ListPairedBrowsers).await.unwrap() else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, encode_b64url(&pid));
    assert_eq!(list[0].key_fingerprint.len(), 19);
    let file = rig.paths.data_dir.join("paired-browsers.json");
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(rig.paths.data_dir.join("nm-daemon.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // --- 4. Authentication: a bad signature closes the connection; a replayed finish fails.
    let bad = peer(&rig.paths).await;
    hello(&bad).await;
    let (_, done) = auth(&bad, &ExtKey::new(), &dk, &pid).await;
    assert_eq!(code_of(&done), "auth_failed");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        nm_try(&bad, json!({"type":"status","id":1})).await.is_err(),
        "the daemon closed the connection"
    );

    let (ch, done, a_nonce, a_sig) = auth_with(&a, &ext, &dk, &pid).await;
    assert_eq!(done["type"], "authenticated", "{done}");
    assert_eq!(done["state"], "unlocked");
    let replay = peer(&rig.paths).await;
    hello(&replay).await;
    // The captured auth_begin of connection `a` (same ext nonce) …
    let ch2 = nm(
        &replay,
        json!({"type":"auth_begin","id":2,"pairing_id":encode_b64url(&pid),"ext_nonce":encode_b64url(&a_nonce)}),
    )
    .await;
    assert_ne!(
        ch2["daemon_nonce"], ch["daemon_nonce"],
        "fresh per connection"
    );
    // … then its captured auth_finish.
    let r = nm(
        &replay,
        json!({"type":"auth_finish","id":3,"ext_sig":encode_b64url(&a_sig)}),
    )
    .await;
    assert_eq!(code_of(&r), "auth_failed", "a replayed auth_finish");

    // --- 5. Paired requests.
    let st = nm(&a, json!({"type":"status","id":"s"})).await;
    assert_eq!(
        st,
        json!({"type":"status","id":"s","state":"unlocked","theme":"graphite"})
    );
    let m = nm(
        &a,
        json!({"type":"match","id":4,"url":"https://forge.test/login","top_url":null}),
    )
    .await;
    let matches = m["result"]["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1, "{m}");
    assert_eq!(matches[0]["item_id"], forge.as_str());
    assert_eq!(matches[0]["has_totp"], true);
    assert!(matches[0].get("password").is_none(), "metadata only");
    let s = nm(&a, json!({"type":"search","id":5,"query":"ban"})).await;
    assert_eq!(s["result"][0]["item_id"], bank.as_str());
    assert_eq!(s["result"][0]["sensitive"], true);

    let fill = json!({"type":"fill_values","id":6,"vault_id":vault,"item_id":forge,"url":"https://forge.test/login","top_url":null});
    let f = nm(&a, fill.clone()).await;
    assert_eq!(
        f["result"],
        json!({"username":USER,"password":PASSWORD}),
        "no touch for a fill"
    );
    let mut other = fill.clone();
    other["url"] = json!("https://evil.test/login");
    assert_eq!(code_of(&nm(&a, other).await), "no_match");
    let mut http = fill.clone();
    http["url"] = json!("http://forge.test/login");
    assert_eq!(code_of(&nm(&a, http).await), "no_match", "D39");

    let copy = json!({"type":"copy_value","id":7,"vault_id":vault,"item_id":forge,"field":"password","url":"https://forge.test/","top_url":null});
    assert_eq!(nm(&a, copy.clone()).await["result"], PASSWORD);
    let mut elsewhere = copy.clone();
    elsewhere["url"] = json!("https://other.test/");
    assert_eq!(code_of(&nm(&a, elsewhere).await), "origin_mismatch");
    let t = nm(
        &a,
        json!({"type":"totp","id":8,"vault_id":vault,"item_id":forge,"url":"https://forge.test/"}),
    )
    .await;
    assert_eq!(t["result"]["code"].as_str().unwrap().len(), 6, "{t}");
    assert_eq!(t["result"]["period"], 30);
    let t = nm(
        &a,
        json!({"type":"totp","id":8,"vault_id":vault,"item_id":forge,"url":"https://other.test/"}),
    )
    .await;
    assert_eq!(code_of(&t), "origin_mismatch");

    // D116 (form-fill §13.5): with `approve` the owner's touch in the desktop's prompt decides; the
    // username needs none; a fill never goes that way.
    let touches = || keys.approvals.load(Ordering::SeqCst);
    let mut anyway = copy.clone();
    anyway["url"] = json!("https://other.test/");
    anyway["approve"] = json!(true);
    let before = touches();
    assert_eq!(nm(&a, anyway.clone()).await["result"], PASSWORD);
    assert_eq!(touches(), before + 1, "one touch");
    let mut user = anyway.clone();
    user["field"] = json!("username");
    assert_eq!(nm(&a, user).await["result"], USER);
    let mut same_page = copy.clone();
    same_page["approve"] = json!(true);
    assert_eq!(nm(&a, same_page).await["result"], PASSWORD);
    assert_eq!(touches(), before + 1, "no touch for a username or a match");
    let t = nm(
        &a,
        json!({"type":"totp","id":8,"vault_id":vault,"item_id":forge,"url":"https://other.test/","approve":true}),
    )
    .await;
    assert_eq!(t["result"]["code"].as_str().unwrap().len(), 6, "{t}");
    assert_eq!(touches(), before + 2);
    keys.untouched.store(1, Ordering::SeqCst);
    assert_eq!(
        code_of(&nm(&a, anyway).await),
        "origin_mismatch",
        "no touch"
    );
    keys.untouched.store(0, Ordering::SeqCst);
    let mut fill_anyway = fill.clone();
    fill_anyway["url"] = json!("https://other.test/");
    fill_anyway["approve"] = json!(true);
    assert_eq!(code_of(&nm(&a, fill_anyway).await), "no_match");

    // D115 "Never here".
    let join = "https://signup.test/join";
    let save = |id: i32| json!({"type":"find_for_save","id":id,"url":join,"username":USER,"password":"new-Pw-1"});
    assert_eq!(nm(&a, save(1)).await["result"], json!({"action":"new"}));
    let set = |on: bool| json!({"type":"set_never_save","id":2,"url":join,"on":on});
    assert_eq!(nm(&a, set(true)).await["result"], json!({"changed":true}));
    assert_eq!(nm(&a, set(true)).await["result"], json!({"changed":false}));
    assert_eq!(nm(&a, save(3)).await["result"], json!({"action":"never"}));
    let q = nm(&a, json!({"type":"never_save","id":4,"url":join})).await;
    assert_eq!(q["result"], json!({"never":true}));
    assert_eq!(nm(&a, set(false)).await["result"], json!({"changed":true}));
    let bad = nm(
        &a,
        json!({"type":"set_never_save","id":5,"url":"about:blank","on":true}),
    )
    .await;
    assert_eq!(code_of(&bad), "bad_url");

    // D24: a sensitive item asks for the master password in the owner's prompt.
    let bank_fill = json!({"type":"fill_values","id":9,"vault_id":vault,"item_id":bank,"url":"https://bank.test/","top_url":null});
    ui.reauth.store(false, Ordering::SeqCst);
    assert_eq!(code_of(&nm(&a, bank_fill.clone()).await), "reauth_required");
    ui.reauth.store(true, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    assert_eq!(nm(&a, bank_fill).await["result"]["password"], BANK_PW);
    assert!(ui.reauths.load(Ordering::SeqCst) > before, "D24 prompted");

    // Save and update round trip.
    let wv = nm(&a, json!({"type":"writable_vaults","id":10})).await;
    assert_eq!(wv["result"][0]["vault_id"], vault.as_str());
    let fs = nm(
        &a,
        json!({"type":"find_for_save","id":11,"url":"https://forge.test/x","username":USER,"password":PASSWORD}),
    )
    .await;
    assert_eq!(fs["result"], json!({"action":"same"}));
    let fs = nm(
        &a,
        json!({"type":"find_for_save","id":12,"url":"https://forge.test/x","username":USER,"password":"new-Pw-9"}),
    )
    .await;
    assert_eq!(fs["result"]["action"], "update");
    assert_eq!(fs["result"]["item_id"], forge.as_str());
    assert_eq!(fs["result"]["username"], USER);
    assert!(fs["result"]["title"].is_string());
    // No username (a change-password form): the page's only login is the one.
    for user in [json!(""), Value::Null] {
        let fs = nm(
            &a,
            json!({"type":"find_for_save","id":12,"url":"https://forge.test/x","username":user,"password":"new-Pw-9","candidates":true}),
        )
        .await;
        assert_eq!(fs["result"]["action"], "update", "{fs}");
        assert_eq!(fs["result"]["item_id"], forge.as_str());
        assert_eq!(fs["result"]["username"], USER);
        let fs = nm(
            &a,
            json!({"type":"find_for_save","id":12,"url":"https://forge.test/x","username":user,"password":PASSWORD,"candidates":true}),
        )
        .await;
        assert_eq!(fs["result"], json!({"action":"same"}));
    }
    // A browser that can't ask which login it is for gets the old answer; one that can, and a page
    // without logins: an empty list.
    let nameless = |url: &str, candidates: bool| json!({"type":"find_for_save","id":12,"url":url,"username":"","password":"new-Pw-9","candidates":candidates});
    let r = nm(&a, nameless("https://forge.test/x", false)).await;
    assert_eq!(r["result"], json!({"action":"new"}));
    let r = nm(&a, nameless("https://nothing-here.test/", true)).await;
    assert_eq!(r["result"], json!({"action":"new","candidates":[]}));
    let up = nm(
        &a,
        json!({"type":"update_password","id":13,"vault_id":vault,"item_id":forge,"url":"https://forge.test/x","password":"new-Pw-9"}),
    )
    .await;
    assert_eq!(up["type"], "ok", "{up}");
    let Reply::Secret { value, .. } = owner
        .call(Request::RevealField {
            item: forge.clone(),
            field: "password".into(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(value.expose_str(), Some("new-Pw-9"));
    let Reply::PasswordHistory(h) = owner
        .call(Request::PasswordHistory {
            item: forge.clone(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(h.len(), 1, "the old password went into the history");
    assert_eq!(
        nm(&a, json!({"type":"totp","id":14,"vault_id":vault,"item_id":forge,"url":"https://forge.test/"})).await["type"],
        "result",
        "the TOTP was kept"
    );
    let saved = nm(
        &a,
        json!({"type":"save_login","id":15,"url":"https://new.test/signup?token=x","username":"u2","password":"pw-New-3","title":null}),
    )
    .await;
    let new_item = saved["result"]["item_id"].as_str().unwrap().to_owned();
    let Reply::Item(item) = owner
        .call(Request::GetItem {
            item: new_item.clone(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(item.summary.title, "new.test");
    assert_eq!(item.summary.url_entries[0].value, "https://new.test/");
    assert_eq!(item.summary.url_entries[0].mode, "host");
    let f = nm(
        &a,
        json!({"type":"fill_values","id":16,"vault_id":vault,"item_id":new_item,"url":"https://new.test/login"}),
    )
    .await;
    assert_eq!(f["result"]["password"], "pw-New-3");
    // Two logins on one page and no username: the browser gets the list, or names the one it filled.
    let second = nm(
        &a,
        json!({"type":"save_login","id":15,"url":"https://new.test/","username":"u3","password":"pw-New-4","title":"Second"}),
    )
    .await["result"]["item_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ask = |user: &str, pw: &str, item: Option<&str>| {
        let mut q = json!({"type":"find_for_save","id":16,"url":"https://new.test/account","username":user,"password":pw,"candidates":true});
        if let Some(i) = item {
            q["vault_id"] = json!(vault);
            q["item_id"] = json!(i);
        }
        q
    };
    let r = nm(&a, ask("", "pw-New-5", None)).await["result"].clone();
    assert_eq!(r["action"], "new", "{r}");
    let list = r["candidates"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    let two = list
        .iter()
        .find(|c| c["item_id"] == second.as_str())
        .unwrap();
    assert_eq!(
        two,
        &json!({"vault_id":vault,"item_id":second,"title":"Second","username":"u3","sensitive":false})
    );
    let same = json!({"action":"same"});
    assert_eq!(nm(&a, ask("", "pw-New-4", None)).await["result"], same);
    for user in ["", "u3"] {
        let r = nm(&a, ask(user, "pw-New-5", Some(&second))).await["result"].clone();
        assert_eq!(r["action"], "update", "{r}");
        assert_eq!(r["item_id"], second.as_str());
    }
    assert_eq!(
        nm(&a, ask("", "pw-New-4", Some(&second))).await["result"],
        same
    );
    // Another username, or a login of another page: the name is not taken.
    let r = nm(&a, ask("u2", "pw-New-5", Some(&second))).await["result"].clone();
    assert_eq!(r["item_id"], new_item.as_str(), "{r}");
    let r = nm(&a, ask("", "pw-New-5", Some(&forge))).await["result"].clone();
    assert_eq!(r["action"], "new", "{r}");
    assert_eq!(
        nm(&a, ask("u4", "pw-New-5", None)).await["result"],
        json!({"action":"new"})
    );
    for k in ["allow_frame_origin", "passkey_get"] {
        assert_eq!(
            code_of(&nm(&a, json!({"type":k,"id":17})).await),
            "bad_request",
            "{k} without its fields"
        );
    }

    // --- 6. Lock follow.
    let mut ev = a.events();
    owner.call(Request::Lock).await.unwrap();
    wait_for(&mut ev, |e| matches!(e, Event::Locked { .. })).await;
    assert_eq!(code_of(&nm(&a, fill.clone()).await), "locked");
    assert_eq!(
        code_of(
            &nm(
                &a,
                json!({"type":"match","id":18,"url":"https://forge.test/"})
            )
            .await
        ),
        "locked"
    );
    assert_eq!(
        nm(&a, json!({"type":"status","id":19})).await["state"],
        "locked_pending_mp",
        "no quick unlock in this rig"
    );
    let mut owner_ev = owner.events();
    assert_eq!(
        nm(&a, json!({"type":"unlock_request","id":20})).await["type"],
        "ok"
    );
    // No prompt window in this test: the vault windows are asked to show their unlock screen.
    wait_for(&mut owner_ev, |e| {
        matches!(e, Event::UnlockRequested { .. })
    })
    .await;
    let r = nm(
        &a,
        json!({"type":"pair_begin","id":"p","ext_key":encode_b64url(&ext.public()),"label":"Edge on Linux"}),
    )
    .await;
    assert_eq!(code_of(&r), "locked", "pairing needs the vault unlocked");
    owner
        .call(Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        })
        .await
        .unwrap();
    wait_for(&mut ev, |e| matches!(e, Event::Unlocked)).await;
    assert_eq!(nm(&a, fill.clone()).await["result"]["username"], USER);

    // --- 7. Removal: the live session is told and closed; the key no longer authenticates.
    let mut ev = a.events();
    owner
        .call(Request::RemovePairedBrowser {
            id: encode_b64url(&pid),
        })
        .await
        .unwrap();
    wait_for(&mut ev, |e| matches!(e, Event::PairingRemoved { .. })).await;
    assert_eq!(
        code_of(&nm(&a, fill.clone()).await),
        "not_authenticated",
        "rights end at once"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(nm_try(&a, fill.clone()).await.is_err(), "closed");
    let c = peer(&rig.paths).await;
    hello(&c).await;
    let (r, _) = auth(&c, &ext, &dk, &pid).await;
    assert_eq!(code_of(&r), "not_paired");
    assert!(matches!(
        owner
            .call(Request::RemovePairedBrowser {
                id: encode_b64url(&pid)
            })
            .await,
        Err(ClientError::Daemon(ref e)) if e.code == ErrorCode::NotFound
    ));

    // --- 8. The same over the real host (`pvault-nm-host`'s bridge, browser framing): pair again
    // (the host asks for the decision itself), authenticate, fill.
    let (mut to_host, host_in) = tokio::io::duplex(1 << 20);
    let (host_out, mut from_host) = tokio::io::duplex(1 << 21);
    let id = "abcdefghijklmnopabcdefghijklmnop";
    let socket = rig.paths.socket();
    tokio::spawn(async move {
        let cfg = pvault_nm_host::config::HostConfig {
            allowed_extension_ids: vec![id.into()],
        };
        let _ = pvault_nm_host::bridge::serve(
            host_in,
            host_out,
            &format!("chrome-extension://{id}/"),
            &cfg,
            &pvault_nm_host::bridge::SocketConnector(socket),
        )
        .await;
    });
    let mut send = async |v: Value| {
        pvault_nm_host::frame::write_message(&mut to_host, &serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
    };
    let mut recv = async || -> Value {
        let m = tokio::time::timeout(
            Duration::from_secs(20),
            pvault_nm_host::frame::read_message(&mut from_host),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        serde_json::from_slice(&m).unwrap()
    };
    send(json!({"type":"hello","id":1,"protocol":2})).await;
    let w = recv().await;
    assert_eq!(w["type"], "welcome", "{w}");
    assert_eq!(b(&w["daemon_key"]), dk, "the same daemon key");
    let ext2 = ExtKey::new();
    *ui.code.lock().unwrap() = None;
    let pair_nonce = OsRng.array::<32>().unwrap();
    send(
        json!({"type":"pair_begin","id":2,"ext_key":encode_b64url(&ext2.public()),"label":"Edge on Linux","commit":encode_b64url(&commit(&pair_nonce))}),
    )
    .await;
    let p = recv().await;
    assert_eq!(p["type"], "pair_pending", "{p}");
    // The host relays `pair_reveal` like any request.
    send(json!({"type":"pair_reveal","id":3,"pairing_id":p["pairing_id"],"ext_nonce":encode_b64url(&pair_nonce)})).await;
    assert_eq!(recv().await, json!({"type":"ok","id":3}));
    let shown = code(
        &ext2.public(),
        &dk,
        &b(&p["pairing_id"]),
        &b(&p["daemon_nonce"]),
        &pair_nonce,
    );
    *ui.code.lock().unwrap() = Some(Some(shown));
    let d = recv().await;
    assert_eq!(
        (d["type"].as_str(), d["id"].as_u64()),
        (Some("paired"), Some(2)),
        "{d}"
    );
    let pid2 = b(&d["pairing_id"]);
    check_paired_sig(
        &d,
        &ext2.public(),
        &dk,
        &pid2,
        &b(&p["daemon_nonce"]),
        &pair_nonce,
    );
    // v2.2: the owner types code 2 into the extension; the host relays `pair_confirm` too.
    send(json!({"type":"pair_confirm","id":7,"pairing_id":d["pairing_id"]})).await;
    assert_eq!(recv().await, json!({"type":"ok","id":7}));
    let ext_nonce = OsRng.array::<32>().unwrap();
    send(json!({"type":"auth_begin","id":4,"pairing_id":encode_b64url(&pid2),"ext_nonce":encode_b64url(&ext_nonce)})).await;
    let ch = recv().await;
    let sig = ext2.sign(&signed(
        b"pvault/v1/nm-auth/ext",
        &[&pid2, &ext_nonce, &b(&ch["daemon_nonce"])],
    ));
    send(json!({"type":"auth_finish","id":5,"ext_sig":encode_b64url(&sig)})).await;
    assert_eq!(recv().await["type"], "authenticated");
    let mut f = fill.clone();
    f["id"] = json!(6);
    send(f).await;
    assert_eq!(recv().await["result"]["username"], USER);
}

// --- allow_frame_origin, passkeys, the daemon's own records -------------------------------------

/// A signed-up daemon with one paired, authenticated extension connection.
struct Paired {
    _tmp: tempfile::TempDir,
    _server: DevServer,
    rig: Rig,
    owner: Arc<IpcClient>,
    ui: Arc<OwnerUi>,
    peer: IpcClient,
    vault: String,
}

async fn signed_up_and_paired() -> Paired {
    signed_up_and_paired_with(Arc::new(NoQuickUnlock)).await
}

async fn signed_up_and_paired_with(quick: Arc<dyn QuickUnlock>) -> Paired {
    signed_up_and_paired_full(quick, PAIR_TIMEOUT).await
}

async fn signed_up_and_paired_full(quick: Arc<dyn QuickUnlock>, pair_timeout: Duration) -> Paired {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let srv_dir = tmp.path().join("server");
    std::fs::create_dir(&srv_dir).unwrap();
    std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = sha2::Sha256::digest(raw).into();
    let server = DevServer::start(&srv_dir, Some(hash)).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let rig = start_with(&dir, &server, keys, quick, pair_timeout).await;
    let (owner, ui) = owner_connection(&rig.paths).await;
    owner
        .call(Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(&encode_b64url(&raw)),
            username: "owner".into(),
            master_password: SecretField::from_str_copy(MP),
            device_name: String::new(),
        })
        .await
        .unwrap();
    for label in ["Keychain", "Safe"] {
        owner
            .call(Request::SignupAddSecurityKey {
                label: label.into(),
            })
            .await
            .unwrap();
    }
    let Reply::RecoveryKit { kit, .. } = owner.call(Request::SignupRecoveryKit).await.unwrap()
    else {
        panic!()
    };
    owner
        .call(Request::SignupConfirmRecoveryKit { check: kit })
        .await
        .unwrap();
    owner.call(Request::SignupFinish).await.unwrap();
    let Reply::Vaults(v) = owner.call(Request::ListVaults).await.unwrap() else {
        panic!()
    };
    let vault = v[0].id.clone();
    let peer = peer(&rig.paths).await;
    let dk = hello(&peer).await;
    let ext = ExtKey::new();
    let r = pair(&peer, &ui, &ext, &dk, |c| Some(c.to_owned())).await;
    assert_eq!(r["type"], "paired", "{r}");
    let (_, done) = auth(&peer, &ext, &dk, &b(&r["pairing_id"])).await;
    assert_eq!(done["type"], "authenticated", "{done}");
    Paired {
        _tmp: tmp,
        _server: server,
        rig,
        owner,
        ui,
        peer,
        vault,
    }
}

async fn create(owner: &IpcClient, vault: &str, draft: ItemDraft) -> String {
    let Reply::ItemSaved { item, .. } = owner
        .call(Request::CreateItem {
            vault: vault.to_owned(),
            draft,
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    item
}

const PK_FRAME: &str = "https://pk.test/signup";

fn rp() -> webauthn_rs::prelude::Webauthn {
    let origin = webauthn_rs::prelude::Url::parse("https://pk.test").unwrap();
    webauthn_rs::prelude::WebauthnBuilder::new("pk.test", &origin)
        .unwrap()
        .build()
        .unwrap()
}

/// The `publicKey` member of a webauthn-rs challenge, as the page's options JSON.
fn public_key<S: serde::Serialize>(ccr: &S) -> String {
    serde_json::to_value(ccr).unwrap()["publicKey"].to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65_allow_frame_origin_passkeys_and_daemon_records() {
    use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential, Uuid};
    let p = signed_up_and_paired().await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let pay = create(
        owner,
        &vault,
        login("Pay", "https://pay.test/", PASSWORD, None, false),
    )
    .await;
    let forge = create(
        owner,
        &vault,
        login("Forge", "https://forge.test/", PASSWORD, None, false),
    )
    .await;

    // --- 1. allow_frame_origin through the request layer (D49, url-matching.md §7.1).
    let frame = "https://pay.test/frame";
    let top = "https://www.shop.test/cart";
    let m = nm(a, json!({"type":"match","id":1,"url":frame,"top_url":top})).await;
    assert_eq!(m["result"]["matches"][0]["item_id"], pay.as_str(), "{m}");
    assert_eq!(m["result"]["matches"][0]["flags"]["copy_only"], true);
    let fill = json!({"type":"fill_values","id":2,"vault_id":vault,"item_id":pay,"url":frame,"top_url":top});
    assert_eq!(code_of(&nm(a, fill.clone()).await), "copy_only");
    // Refused: an item that doesn't match the frame; a frame of the top page's own origin.
    let allow = |item: &str, frame: &str, top: &str| json!({"type":"allow_frame_origin","id":3,"vault_id":vault,"item_id":item,"frame_url":frame,"top_url":top});
    assert_eq!(code_of(&nm(a, allow(&forge, frame, top)).await), "no_match");
    assert_eq!(
        code_of(&nm(a, allow(&pay, "https://pay.test/f", "https://pay.test/x")).await),
        "not_cross_origin"
    );
    let r = nm(a, allow(&pay, frame, top)).await;
    assert_eq!(r["type"], "ok", "{r}");
    let m = nm(a, json!({"type":"match","id":4,"url":frame,"top_url":top})).await;
    assert_eq!(
        m["result"]["matches"][0]["flags"]["copy_only"], false,
        "{m}"
    );
    assert_eq!(nm(a, fill).await["result"]["password"], PASSWORD);
    // Idempotent; the rest of the item is untouched.
    assert_eq!(nm(a, allow(&pay, frame, top)).await["type"], "ok");
    let Reply::Secret { value, .. } = owner
        .call(Request::RevealField {
            item: pay.clone(),
            field: "password".into(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(value.expose_str(), Some(PASSWORD));
    let Reply::PasswordHistory(h) = owner
        .call(Request::PasswordHistory { item: pay.clone() })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(h.is_empty());

    // --- 2. Passkeys for the paired peer: create → get, verified by webauthn-rs as the RP. Every
    // use asks for the master password in the daemon's prompt (C2).
    let rp = rp();
    let user = Uuid::from_bytes([42; 16]);
    let (ccr, reg) = rp
        .start_passkey_registration(user, "alex", "Alex", None)
        .unwrap();
    let opts = public_key(&ccr);
    let pre = nm(
        a,
        json!({"type":"passkey_create_preflight","id":10,"options_json":opts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[]}),
    )
    .await;
    assert_eq!(pre["result"]["rp_id"], "pk.test", "{pre}");
    assert_eq!(pre["result"]["target"]["action"], "new");
    assert!(
        pre["result"]["target"]["vaults"].is_null(),
        "one writable vault"
    );
    let prepare = |rid: &str, frame: &str| json!({"type":"passkey_create_prepare","id":11,"options_json":opts,"frame_url":frame,"top_url":null,"ancestor_origins":[],"vault_id":null,"request_id":rid,"uv":true});
    // TM-R26: another site.
    assert_eq!(
        code_of(
            &nm(
                a,
                prepare("r0000000000000000000000000000000", "https://evil.test/")
            )
            .await
        ),
        "passkey_rp_id_mismatch"
    );
    // The prompt refused: no passkey, `reauth_required`.
    ui.reauth.store(false, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    let rid = "r1111111111111111111111111111111";
    assert_eq!(
        code_of(&nm(a, prepare(rid, PK_FRAME)).await),
        "reauth_required"
    );
    assert!(ui.reauths.load(Ordering::SeqCst) > before, "asked");
    assert_eq!(
        code_of(
            &nm(
                a,
                json!({"type":"passkey_create_commit","id":12,"request_id":rid})
            )
            .await
        ),
        "no_request",
        "nothing was prepared"
    );
    ui.reauth.store(true, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    let r = nm(a, prepare(rid, PK_FRAME)).await;
    assert_eq!(r["type"], "result", "{r}");
    assert_eq!(ui.reauths.load(Ordering::SeqCst), before + 1, "one prompt");
    // Another connection can't commit it (kept per connection).
    let owner_commit = owner
        .call(Request::PasskeyCreateCommit {
            request_id: rid.into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(owner_commit, ClientError::Daemon(ref e) if e.code == ErrorCode::NotFound),
        "{owner_commit:?}"
    );
    let out = nm(
        a,
        json!({"type":"passkey_create_commit","id":13,"request_id":rid}),
    )
    .await;
    let reg_cred: RegisterPublicKeyCredential =
        serde_json::from_value(out["result"]["credential"].clone()).unwrap();
    // webauthn-rs requires UV for a passkey registration: it was set (after the prompt).
    let passkey = rp.finish_passkey_registration(&reg_cred, &reg).unwrap();
    let pk_item = out["result"]["item_id"].as_str().unwrap().to_owned();
    assert_eq!(out["result"]["vault_id"], vault.as_str());
    // A repeated commit answers the same.
    let again = nm(
        a,
        json!({"type":"passkey_create_commit","id":14,"request_id":rid}),
    )
    .await;
    assert_eq!(again["result"], out["result"]);
    let Reply::Item(it) = owner
        .call(Request::GetItem {
            item: pk_item.clone(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(it.summary.title, "pk.test");

    let (rcr, auth_state) = rp
        .start_passkey_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let gopts = public_key(&rcr);
    let cands = nm(
        a,
        json!({"type":"passkey_get_candidates","id":15,"options_json":gopts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[]}),
    )
    .await;
    let list = cands["result"]["candidates"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{cands}");
    assert_eq!(list[0]["item_id"], pk_item.as_str());
    let cred_id = list[0]["credential_id"].as_str().unwrap().to_owned();
    let get = |opts: &str, item: &str, frame: &str| json!({"type":"passkey_get","id":16,"options_json":opts,"vault_id":vault,"item_id":item,"credential_id":cred_id,"frame_url":frame,"top_url":null,"ancestor_origins":[],"uv":false});
    assert_eq!(
        code_of(&nm(a, get(&gopts, &forge, PK_FRAME)).await),
        "no_match",
        "another item"
    );
    ui.reauth.store(false, Ordering::SeqCst);
    assert_eq!(
        code_of(&nm(a, get(&gopts, &pk_item, PK_FRAME)).await),
        "reauth_required",
        "refused prompt: no assertion"
    );
    ui.reauth.store(true, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    let g = nm(a, get(&gopts, &pk_item, PK_FRAME)).await;
    assert_eq!(
        ui.reauths.load(Ordering::SeqCst),
        before + 1,
        "asked per use"
    );
    let pkc: PublicKeyCredential =
        serde_json::from_str(g["result"].as_str().expect("the credential JSON string")).unwrap();
    let result = rp.finish_passkey_authentication(&pkc, &auth_state).unwrap();
    assert!(result.user_verified());
    assert_eq!(result.counter(), 0);
    // "preferred" UV from the page: the paired peer is still verified per use, so UV = 1.
    let preferred = json!({"challenge":"AAECAwQFBgcICQoLDA0ODw","rpId":"pk.test","userVerification":"preferred"}).to_string();
    let before = ui.reauths.load(Ordering::SeqCst);
    let g = nm(a, get(&preferred, &pk_item, "https://login.pk.test/")).await;
    assert_eq!(
        ui.reauths.load(Ordering::SeqCst),
        before + 1,
        "asked per use"
    );
    let cred: Value = serde_json::from_str(g["result"].as_str().unwrap()).unwrap();
    let ad = decode_b64url(cred["response"]["authenticatorData"].as_str().unwrap()).unwrap();
    assert_eq!(ad[32], 0x01 | 0x04 | 0x08 | 0x10, "UP, UV, BE, BS");
    // Discard drops a prepared create.
    let rid2 = "r2222222222222222222222222222222";
    let (ccr2, _) = rp
        .start_passkey_registration(Uuid::from_bytes([7; 16]), "ann", "Ann", None)
        .unwrap();
    let opts2 = public_key(&ccr2);
    let r = nm(
        a,
        json!({"type":"passkey_create_prepare","id":17,"options_json":opts2,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"vault_id":null,"request_id":rid2}),
    )
    .await;
    assert_eq!(r["type"], "result", "{r}");
    assert_eq!(
        nm(
            a,
            json!({"type":"passkey_create_discard","id":18,"request_id":rid2})
        )
        .await["type"],
        "result"
    );
    assert_eq!(
        code_of(
            &nm(
                a,
                json!({"type":"passkey_create_commit","id":19,"request_id":rid2})
            )
            .await
        ),
        "no_request"
    );

    // Only the owner connection may send the passkey requests over IPC.
    let cli = IpcClient::connect(&p.rig.paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    let e = cli
        .call(Request::PasskeyCandidates {
            caller: pvault_native::ipc::PasskeyCaller {
                frame_url: PK_FRAME.into(),
                ..Default::default()
            },
            options_json: gopts.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(e, ClientError::Daemon(ref e) if e.code == ErrorCode::Unauthorized));

    // --- 3. D24: a sensitive login's passkey: the per-use prompt is the re-auth too.
    let base = owner_item(owner, &pk_item).await;
    let mut draft = ItemDraft {
        kind: base.summary.kind.clone(),
        title: base.summary.title.clone(),
        urls: base.summary.urls.clone(),
        keep_notes: true,
        sensitive: Some(true),
        ..ItemDraft::default()
    };
    draft.fields = base
        .fields
        .iter()
        .map(|f| FieldDraft {
            id: Some(f.id.clone()),
            label: f.label.clone(),
            kind: f.kind.clone(),
            value: SecretField::from_str_copy(""),
            keep: true,
        })
        .collect();
    owner
        .call(Request::UpdateItem {
            item: pk_item.clone(),
            base_revision: base.summary.revision,
            draft,
        })
        .await
        .unwrap();
    let cands = nm(
        a,
        json!({"type":"passkey_get_candidates","id":20,"options_json":gopts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[]}),
    )
    .await;
    assert_eq!(cands["result"]["candidates"][0]["sensitive"], true);
    ui.reauth.store(false, Ordering::SeqCst);
    assert_eq!(
        code_of(&nm(a, get(&preferred, &pk_item, PK_FRAME)).await),
        "reauth_required"
    );
    ui.reauth.store(true, Ordering::SeqCst);
    assert_eq!(
        nm(a, get(&preferred, &pk_item, PK_FRAME)).await["type"],
        "result"
    );

    // --- 4. The daemon's own records (D63/D64, review 6) never reach the paired peer.
    let record = {
        let daemon = &p.rig._daemon;
        let v = daemon.vault().expect("unlocked");
        let mut c = v.client().await;
        let kv = c.create_vault("Keyring").await.unwrap();
        let ov = pvault_core::model::Overview::new(
            pvault_core::model::CommonOverview::new(
                "pvault: remembered keyring apps, device 0123456789abcdef (kept by the daemon, \
                 D63; don't edit)",
                1,
            ),
            pvault_core::model::OverviewBody::SecureNote,
        );
        let det = pvault_core::model::Details::new(
            pvault_core::model::CommonDetails::default(),
            pvault_core::model::DetailsBody::SecureNote(pvault_core::model::SecureNoteDetails {
                body: pvault_core::secret::SecretString::from_str_copy("generation 1\n"),
            }),
        );
        let edit = pvault_core::client::ItemEdit::new_item(kv, &ov, &det).unwrap();
        let id = edit.item_id;
        c.commit(kv, vec![edit], vec![]).await.unwrap();
        (kv.to_b64url(), id.to_b64url())
    };
    let s = nm(a, json!({"type":"search","id":30,"query":""})).await;
    let ids: Vec<&str> = s["result"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["item_id"].as_str().unwrap())
        .collect();
    assert!(!ids.contains(&record.1.as_str()), "{s}");
    for q in ["pvault", "keyring"] {
        assert_eq!(
            nm(a, json!({"type":"search","id":31,"query":q})).await["result"],
            json!([])
        );
    }
    let m = nm(a, json!({"type":"match","id":32,"url":"https://pk.test/"})).await;
    assert!(!m.to_string().contains(&record.1), "{m}");
    let c = nm(
        a,
        json!({"type":"passkey_get_candidates","id":33,"options_json":gopts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[]}),
    )
    .await;
    assert!(!c.to_string().contains(&record.1), "{c}");
    for (k, extra) in [
        ("fill_values", json!({"url":"https://pk.test/"})),
        (
            "copy_value",
            json!({"url":"https://pk.test/","field":"password"}),
        ),
        ("totp", json!({"url":"https://pk.test/"})),
        (
            "update_password",
            json!({"url":"https://pk.test/","password":"x-Pw-1"}),
        ),
        (
            "allow_frame_origin",
            json!({"frame_url":frame,"top_url":top}),
        ),
    ] {
        let mut msg = json!({"type":k,"id":34,"vault_id":record.0,"item_id":record.1});
        for (key, v) in extra.as_object().unwrap() {
            msg[key] = v.clone();
        }
        let code = code_of(&nm(a, msg).await).to_owned();
        assert!(
            ["no_match", "origin_mismatch", "unknown_item"].contains(&code.as_str()),
            "{k}: {code}"
        );
    }
    let mut msg = get(&gopts, &record.1, PK_FRAME);
    msg["vault_id"] = json!(record.0);
    assert_eq!(
        code_of(&nm(a, msg).await),
        "unknown_item",
        "located: not found"
    );
    // The lead's D65 decision: the verification prompts of a paired request name the browser and
    // the page origin (purpose text only).
    let verifies = ui.verify_prompts.lock().unwrap().clone();
    assert!(!verifies.is_empty());
    for k in &verifies {
        let purpose = purpose_of(k).unwrap();
        let (_, who) = purpose.split_once(", for ").expect(&purpose);
        assert!(
            who.starts_with("the browser \"Edge on Windows\" on https://")
                && who.ends_with("pk.test"),
            "{purpose}"
        );
    }
}

async fn owner_item(owner: &IpcClient, item: &str) -> pvault_native::ipc::ItemView {
    let Reply::Item(v) = owner
        .call(Request::GetItem { item: item.into() })
        .await
        .unwrap()
    else {
        panic!()
    };
    v
}

// --- D66: passkey user verification with the quick-unlock PIN ------------------------------------

/// A stand-in for the TPM (tests only, as in `backend_ipc.rs`): the "wrap" is the key XOR
/// SHA-256(PIN), exactly what crypto §8.3 forbids for real use. It exercises the daemon's glue; a
/// wrong PIN is `WrongPin` like the TPM's `PolicyAuthValue` failure.
struct FakeTpm;

impl FakeTpm {
    fn pad(pin: &SecretString) -> [u8; 32] {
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

const QUICK_PIN: &str = "4711";

fn with_pin(pin: &str) -> PromptAnswer {
    PromptAnswer::Unlock {
        method: PromptUnlockMethod::QuickUnlockPin,
        secret: SecretField::from_str_copy(pin),
        quick_unlock_pin: None,
    }
}

fn with_mp() -> PromptAnswer {
    PromptAnswer::Unlock {
        method: PromptUnlockMethod::MasterPassword,
        secret: SecretField::from_str_copy(MP),
        quick_unlock_pin: None,
    }
}

/// The verify prompts seen since `from`: (method, attempts left, error).
fn verifies(ui: &OwnerUi, from: usize) -> Vec<(PromptUnlockMethod, Option<u32>, Option<String>)> {
    ui.verify_prompts.lock().unwrap()[from..]
        .iter()
        .map(|k| match k {
            PromptKind::VerifyUser {
                method,
                attempts_left,
                error,
                ..
            } => (*method, *attempts_left, error.clone()),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn script(ui: &OwnerUi, answers: Vec<PromptAnswer>) -> usize {
    let mut q = ui.verify.lock().unwrap();
    q.clear();
    q.extend(answers);
    ui.verify_prompts.lock().unwrap().len()
}

/// The assertion's authenticator-data flags byte.
fn flags(g: &Value) -> u8 {
    let cred: Value = serde_json::from_str(g["result"].as_str().expect("a credential")).unwrap();
    decode_b64url(cred["response"]["authenticatorData"].as_str().unwrap()).unwrap()[32]
}

const UV: u8 = 0x04;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d66_passkey_verify_with_the_quick_unlock_pin() {
    use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential, Uuid};
    let p = signed_up_and_paired_with(Arc::new(FakeTpm)).await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let store = Store::new(
        p.rig.paths.data_dir.clone(),
        p.rig.paths.runtime_dir.clone(),
    );
    // Quick unlock on (the owner confirms with the master password): a record for this boot.
    ui.reauth.store(true, Ordering::SeqCst);
    owner
        .call(Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy(QUICK_PIN),
        })
        .await
        .unwrap();
    let record = store.load_quick(QuickKind::Boot).unwrap().expect("sealed");
    assert_eq!(store.load_wrong_pins(QuickKind::Boot), Some(0));
    // The D24 / C2 master-password prompts are counted from here; none may come for a PIN use.
    let reauths = ui.reauths.load(Ordering::SeqCst);

    // --- 1. Create with the right PIN: UV = 1 (webauthn-rs requires UV for a passkey).
    let rp = rp();
    let (ccr, reg) = rp
        .start_passkey_registration(Uuid::from_bytes([66; 16]), "alex", "Alex", None)
        .unwrap();
    let opts = public_key(&ccr);
    let from = script(ui, vec![with_pin(QUICK_PIN)]);
    let rid = "r6666666666666666666666666666666";
    let r = nm(
        a,
        json!({"type":"passkey_create_prepare","id":1,"options_json":opts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"vault_id":null,"request_id":rid}),
    )
    .await;
    assert_eq!(r["type"], "result", "{r}");
    assert_eq!(
        verifies(ui, from),
        vec![(PromptUnlockMethod::QuickUnlockPin, Some(5), None)],
        "one PIN prompt, 5 tries"
    );
    let out = nm(
        a,
        json!({"type":"passkey_create_commit","id":2,"request_id":rid}),
    )
    .await;
    let reg_cred: RegisterPublicKeyCredential =
        serde_json::from_value(out["result"]["credential"].clone()).unwrap();
    let passkey = rp.finish_passkey_registration(&reg_cred, &reg).unwrap();
    let pk_item = out["result"]["item_id"].as_str().unwrap().to_owned();

    // --- 2. Assert with the right PIN: UV = 1, verified by webauthn-rs.
    let (rcr, auth_state) = rp
        .start_passkey_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let gopts = public_key(&rcr);
    let cands = nm(
        a,
        json!({"type":"passkey_get_candidates","id":3,"options_json":gopts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[]}),
    )
    .await;
    let cred_id = cands["result"]["candidates"][0]["credential_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let get = || json!({"type":"passkey_get","id":4,"options_json":gopts,"vault_id":vault,"item_id":pk_item,"credential_id":cred_id,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"uv":false});
    let from = script(ui, vec![with_pin(QUICK_PIN)]);
    let g = nm(a, get()).await;
    let pkc: PublicKeyCredential = serde_json::from_str(g["result"].as_str().unwrap()).unwrap();
    assert!(
        rp.finish_passkey_authentication(&pkc, &auth_state)
            .unwrap()
            .user_verified()
    );
    assert_eq!(verifies(ui, from).len(), 1);

    // --- 3. A wrong PIN counts (persisted +1) and gives no UV; refusing the next prompt ends it.
    let from = script(ui, vec![with_pin("0000"), PromptAnswer::Cancel]);
    assert_eq!(code_of(&nm(a, get()).await), "reauth_required");
    assert_eq!(store.load_wrong_pins(QuickKind::Boot), Some(1), "counted");
    assert_eq!(
        verifies(ui, from),
        vec![
            (PromptUnlockMethod::QuickUnlockPin, Some(5), None),
            (
                PromptUnlockMethod::QuickUnlockPin,
                Some(4),
                Some("Wrong PIN.".into())
            ),
        ]
    );
    // Wrong, then right: UV = 1, and the right PIN resets the count (as an unlock does).
    let from = script(ui, vec![with_pin("0000"), with_pin(QUICK_PIN)]);
    let g = nm(a, get()).await;
    assert_eq!(flags(&g) & UV, UV, "{g}");
    assert_eq!(verifies(ui, from).len(), 2);
    assert_eq!(store.load_wrong_pins(QuickKind::Boot), Some(0), "reset");

    // --- 4. Nothing else changed: still unlocked, the same owner connection, the same record,
    // which still unlocks with the same PIN (below, after a lock).
    let Reply::Status(s) = owner.call(Request::Status).await.unwrap() else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
    let st = nm(a, json!({"type":"status","id":5})).await;
    assert_eq!(st["state"], "unlocked", "{st}");
    // Still the owner connection: only it may send the passkey requests over IPC.
    owner
        .call(Request::PasskeyCandidates {
            caller: pvault_native::ipc::PasskeyCaller {
                frame_url: PK_FRAME.into(),
                ..Default::default()
            },
            options_json: gopts.clone(),
        })
        .await
        .expect("still the owner");
    assert_eq!(
        store.load_quick(QuickKind::Boot).unwrap().as_deref(),
        Some(record.as_slice()),
        "not resealed"
    );
    assert_eq!(
        ui.reauths.load(Ordering::SeqCst),
        reauths,
        "no master-password prompt for a PIN use"
    );

    // --- 5. D24: a sensitive login's passkey asks for the master password, never the PIN.
    let set_sensitive = |on: bool| {
        let pk_item = pk_item.clone();
        async move {
            let base = owner_item(owner, &pk_item).await;
            let draft = ItemDraft {
                kind: base.summary.kind.clone(),
                title: base.summary.title.clone(),
                urls: base.summary.urls.clone(),
                keep_notes: true,
                sensitive: Some(on),
                fields: base
                    .fields
                    .iter()
                    .map(|f| FieldDraft {
                        id: Some(f.id.clone()),
                        label: f.label.clone(),
                        kind: f.kind.clone(),
                        value: SecretField::from_str_copy(""),
                        keep: true,
                    })
                    .collect(),
                ..ItemDraft::default()
            };
            owner
                .call(Request::UpdateItem {
                    item: pk_item,
                    base_revision: base.summary.revision,
                    draft,
                })
                .await
                .unwrap();
        }
    };
    set_sensitive(true).await;
    let from = script(ui, vec![with_pin(QUICK_PIN)]);
    let before = ui.reauths.load(Ordering::SeqCst);
    let g = nm(a, get()).await;
    assert_eq!(flags(&g) & UV, UV, "{g}");
    assert!(verifies(ui, from).is_empty(), "no PIN prompt for D24");
    assert_eq!(
        ui.reauths.load(Ordering::SeqCst),
        before + 1,
        "the master password"
    );
    // Refused: no assertion.
    ui.reauth.store(false, Ordering::SeqCst);
    assert_eq!(code_of(&nm(a, get()).await), "reauth_required");
    ui.reauth.store(true, Ordering::SeqCst);
    set_sensitive(false).await;
    script(ui, vec![]);

    // --- 6. At the limit: the fifth wrong PIN in a row deletes the record, then the master password
    // is asked and works.
    let mut answers: Vec<PromptAnswer> = (0..5).map(|_| with_pin("0000")).collect();
    answers.push(with_mp());
    let from = script(ui, answers);
    let g = nm(a, get()).await;
    assert_eq!(flags(&g) & UV, UV, "{g}");
    let seen = verifies(ui, from);
    assert_eq!(seen.len(), 6, "{seen:?}");
    assert_eq!(
        seen.iter().map(|s| s.1).collect::<Vec<_>>(),
        vec![Some(5), Some(4), Some(3), Some(2), Some(1), None]
    );
    assert_eq!(seen[5].0, PromptUnlockMethod::MasterPassword);
    assert!(
        seen[5]
            .2
            .as_deref()
            .unwrap_or("")
            .contains("master password"),
        "{seen:?}"
    );
    assert!(
        store.load_quick(QuickKind::Boot).unwrap().is_none(),
        "record deleted"
    );

    // --- 7. No record: the master password from the start (here answered as a plain secret).
    let from = script(
        ui,
        vec![PromptAnswer::Secret(SecretField::from_str_copy(MP))],
    );
    let g = nm(a, get()).await;
    assert_eq!(flags(&g) & UV, UV, "{g}");
    assert_eq!(
        verifies(ui, from),
        vec![(PromptUnlockMethod::MasterPassword, None, None)]
    );
    // A PIN answer while only the master password is accepted is not checked; MP then works.
    let from = script(ui, vec![with_pin(QUICK_PIN), with_mp()]);
    let g = nm(a, get()).await;
    assert_eq!(flags(&g) & UV, UV, "{g}");
    assert_eq!(verifies(ui, from).len(), 2);
    let Reply::Status(s) = owner.call(Request::Status).await.unwrap() else {
        panic!()
    };
    assert_eq!(s.state, SessionState::Unlocked);
}

/// D114 (`docs/spec/fingerprint.md`): where the policy takes a fingerprint, a match verifies a
/// passkey use beside the PIN, without touching the PIN record, and approves a release with no
/// security key plugged in. Pairing, D24 items and ID numbers never offer it. In a build with the
/// default policy (`touch`) the reader is never started at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d114_a_fingerprint_counts_only_where_the_policy_and_the_use_allow_it() {
    use pvault_core::policy::{Approval, COMPILED};
    use webauthn_rs::prelude::Uuid;
    let allowed = COMPILED.approval == Approval::TouchOrBiometric;
    let p = signed_up_and_paired_with(Arc::new(FakeTpm)).await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let finger = &p.rig.finger;
    assert_eq!(finger.starts(), 0, "a pairing is approved with a touch");
    let store = Store::new(
        p.rig.paths.data_dir.clone(),
        p.rig.paths.runtime_dir.clone(),
    );
    ui.reauth.store(true, Ordering::SeqCst);
    owner
        .call(Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy(QUICK_PIN),
        })
        .await
        .unwrap();

    // A passkey, made with the PIN (the reader waits, nobody uses it).
    let rp = rp();
    let (ccr, _reg) = rp
        .start_passkey_registration(Uuid::from_bytes([14; 16]), "alex", "Alex", None)
        .unwrap();
    let rid = "r1141141141141141141141141141141";
    script(ui, vec![with_pin(QUICK_PIN)]);
    let r = nm(
        a,
        json!({"type":"passkey_create_prepare","id":1,"options_json":public_key(&ccr),"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"vault_id":null,"request_id":rid}),
    )
    .await;
    assert_eq!(r["type"], "result", "{r}");
    let out = nm(
        a,
        json!({"type":"passkey_create_commit","id":2,"request_id":rid}),
    )
    .await;
    let pk_item = out["result"]["item_id"].as_str().unwrap().to_owned();
    let cred: Value =
        serde_json::from_str(out["result"]["credential"].as_str().unwrap_or("null")).unwrap();
    let cred_id = cred["id"]
        .as_str()
        .or_else(|| out["result"]["credential"]["id"].as_str())
        .expect("a credential id")
        .to_owned();
    let gopts = json!({"challenge": encode_b64url(&[7; 32]), "rpId": "pk.test", "userVerification": "required"}).to_string();
    let get = || json!({"type":"passkey_get","id":3,"options_json":gopts,"vault_id":vault,"item_id":pk_item,"credential_id":cred_id,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"uv":false});

    // One wrong PIN is on the record.
    script(ui, vec![with_pin("0000"), PromptAnswer::Cancel]);
    assert_eq!(code_of(&nm(a, get()).await), "reauth_required");
    assert_eq!(store.load_wrong_pins(QuickKind::Boot), Some(1));
    let record = store.load_quick(QuickKind::Boot).unwrap();

    if allowed {
        // Offered beside the PIN; the prompts before were answered sooner than the reader starts.
        assert_eq!(finger.starts(), 0);
        ui.leave_verify.store(true, Ordering::SeqCst);
        finger.matches.store(true, Ordering::SeqCst);
        let g = nm(a, get()).await;
        assert_eq!(flags(&g) & UV, UV, "{g}");
        assert_eq!(finger.starts(), 1);
        ui.leave_verify.store(false, Ordering::SeqCst);
    } else {
        finger.matches.store(true, Ordering::SeqCst);
        script(ui, vec![PromptAnswer::Cancel]);
        assert_eq!(code_of(&nm(a, get()).await), "reauth_required");
        assert_eq!(finger.starts(), 0, "policy `touch`");
    }
    assert_eq!(
        store.load_wrong_pins(QuickKind::Boot),
        Some(1),
        "a match doesn't touch the PIN record"
    );
    assert_eq!(store.load_quick(QuickKind::Boot).unwrap(), record);

    // An ID number keeps the PIN, whatever the reader would say.
    let jan = create(owner, &vault, identity("Jan", false)).await;
    let starts = finger.starts();
    let idv = json!({"type":"identity_id_value","id":4,"vault_id":vault,"item_id":jan,"url":"https://gov.test/","top_url":null,"field":"national_id"});
    script(ui, vec![]);
    ui.reauth.store(false, Ordering::SeqCst);
    assert_eq!(code_of(&nm(a, idv).await), "reauth_required");
    // So does a sensitive item its master password (D24).
    let hidden = create(owner, &vault, identity("Hidden", true)).await;
    let sv = json!({"type":"identity_values","id":5,"vault_id":vault,"item_id":hidden,"url":"https://shop.test/","top_url":null});
    assert_eq!(code_of(&nm(a, sv).await), "reauth_required");
    assert_eq!(finger.starts(), starts);

    // A release to another client, with no security key plugged in.
    p.rig.keys.plug(99);
    let item = owner_item(owner, &jan).await;
    let other = IpcClient::connect(&p.rig.paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    let reveal = other.call(Request::RevealField {
        item: jan.clone(),
        field: item.fields[0].id.clone(),
    });
    let r = tokio::time::timeout(Duration::from_secs(3), reveal).await;
    if allowed {
        assert!(matches!(r, Ok(Ok(Reply::Secret { .. }))), "{r:?}");
        assert_eq!(finger.starts(), starts + 1);
    } else {
        assert!(r.is_err(), "it waits for a key: {r:?}");
        assert_eq!(finger.starts(), 0);
    }
    assert!(
        finger
            .started
            .lock()
            .unwrap()
            .iter()
            .all(|tx| tx.is_closed()),
        "the reader is always released"
    );
}

/// D66: the verify-only check leaves the record usable: after PIN verifications (one wrong), the
/// same PIN still unlocks the vault after a lock (the right-PIN reset; no reseal, no lockout).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d66_verify_leaves_the_record_for_unlock() {
    let p = signed_up_and_paired_with(Arc::new(FakeTpm)).await;
    let (a, owner, ui) = (&p.peer, &p.owner, &p.ui);
    let store = Store::new(
        p.rig.paths.data_dir.clone(),
        p.rig.paths.runtime_dir.clone(),
    );
    ui.reauth.store(true, Ordering::SeqCst);
    owner
        .call(Request::EnableQuickUnlock {
            pin: SecretField::from_str_copy(QUICK_PIN),
        })
        .await
        .unwrap();
    let record = store.load_quick(QuickKind::Boot).unwrap().expect("sealed");
    // A passkey create verified with the PIN (one wrong first).
    let rp = rp();
    let (ccr, _) = rp
        .start_passkey_registration(
            webauthn_rs::prelude::Uuid::from_bytes([6; 16]),
            "x",
            "X",
            None,
        )
        .unwrap();
    let from = script(ui, vec![with_pin("9999"), with_pin(QUICK_PIN)]);
    let r = nm(
        a,
        json!({"type":"passkey_create_prepare","id":1,"options_json":public_key(&ccr),"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"vault_id":null,"request_id":"r7777777777777777777777777777777"}),
    )
    .await;
    assert_eq!(r["type"], "result", "{r}");
    assert_eq!(verifies(ui, from).len(), 2);
    assert_eq!(
        store.load_quick(QuickKind::Boot).unwrap().as_deref(),
        Some(record.as_slice())
    );
    // Lock, then the PIN opens the record (the local blob: KEK unsealed, device key opened); the
    // server then refuses a software device key (api.md §4.6, see `backend_ipc.rs`), which proves
    // the record still opened with the PIN rather than `WrongCredentials`.
    owner.call(Request::Lock).await.unwrap();
    match owner
        .call(Request::QuickUnlock {
            pin: SecretField::from_str_copy(QUICK_PIN),
        })
        .await
    {
        Err(ClientError::Daemon(e)) => {
            assert_eq!(e.code, ErrorCode::MasterPasswordRequired, "{e:?}");
            assert_eq!(e.server_code.as_deref(), Some("mp_required"));
        }
        other => panic!("{other:?}"),
    }
}

// --- Review D65A-2: a removal ends a request already in flight ----------------------------------

/// A paired fill of a D24 sensitive login waits on the owner's master-password prompt; the owner
/// removes the pairing meanwhile. Fixed: the request is cancelled at once (its prompt closes, no
/// answer needed) and nothing reaches the removed browser's connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65a_2_removal_does_not_cancel_a_request_in_flight() {
    let p = signed_up_and_paired().await;
    let (owner, ui, vault) = (p.owner.clone(), p.ui.clone(), p.vault.clone());
    let bank = create(
        &owner,
        &vault,
        login("Bank", "https://bank.test/", BANK_PW, None, true),
    )
    .await;
    let peer = Arc::new(p.peer);
    let mut peer_events = peer.events();
    let mut owner_events = owner.events();
    ui.hold_reauth.store(true, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    let (pc, vault2, bank2) = (peer.clone(), vault.clone(), bank.clone());
    let fill = tokio::spawn(async move {
        nm_try(
            &pc,
            json!({"type":"fill_values","id":"f","vault_id":vault2,"item_id":bank2,"url":"https://bank.test/login?token=SECRET#frag"}),
        )
        .await
    });
    // The D24 prompt is open; it names the browser and the page's origin (no path or query).
    tokio::time::timeout(Duration::from_secs(10), async {
        while ui.reauths.load(Ordering::SeqCst) == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the D24 prompt");
    let purpose = ui.mp_purposes.lock().unwrap().last().cloned().flatten();
    assert_eq!(
        purpose.as_deref(),
        Some(
            "use the sensitive item \"Bank\", for the browser \"Edge on Windows\" on https://bank.test"
        )
    );
    let prompt_id = loop {
        match tokio::time::timeout(Duration::from_secs(10), owner_events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            Event::Prompt(pr) if matches!(pr.kind, PromptKind::ConfirmMasterPassword { .. }) => {
                break pr.prompt_id;
            }
            _ => {}
        }
    };
    // The owner removes the browser, and doesn't answer the prompt.
    let Reply::PairedBrowsers(list) = owner.call(Request::ListPairedBrowsers).await.unwrap() else {
        panic!()
    };
    owner
        .call(Request::RemovePairedBrowser {
            id: list[0].id.clone(),
        })
        .await
        .unwrap();
    wait_for(&mut peer_events, |e| {
        matches!(e, Event::PairingRemoved { .. })
    })
    .await;
    // The request ends at once: its prompt closes, and the reply is a refusal (or the connection
    // is gone), never the password.
    wait_for(
        &mut owner_events,
        |e| matches!(e, Event::PromptClosed { prompt_id: id } if *id == prompt_id),
    )
    .await;
    let r = tokio::time::timeout(Duration::from_secs(5), fill)
        .await
        .expect("the fill ends without an answer to the prompt")
        .unwrap();
    // `Err`: the connection closed before the reply went out.
    if let Ok(v) = r {
        assert_eq!(code_of(&v), "not_authenticated", "{v}");
    }
    // A late answer reaches nothing.
    ui.hold_reauth.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
}

// --- Pairing v2.1 (commit then reveal) -----------------------------------------------------------

/// A reveal that doesn't open the commitment ends the pairing (`bad_reveal`) before any prompt; a
/// second reveal and a reveal for another pairing are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65_pairing_bad_reveal() {
    let p = signed_up_and_paired().await;
    let (owner, ui) = (p.owner.clone(), p.ui.clone());
    let c = peer(&p.rig.paths).await;
    hello(&c).await;
    let ext = ExtKey::new();
    let prompts_before = ui.pair_prompts.lock().unwrap().len();
    // Missing commitment.
    let r = nm(
        &c,
        json!({"type":"pair_begin","id":"p","ext_key":encode_b64url(&ext.public()),"label":"Edge on Linux"}),
    )
    .await;
    assert_eq!(code_of(&r), "bad_request", "{r}");
    let nonce = OsRng.array::<32>().unwrap();
    let p1 = nm(
        &c,
        json!({"type":"pair_begin","id":"p","ext_key":encode_b64url(&ext.public()),"label":"Edge on Linux","commit":encode_b64url(&commit(&nonce))}),
    )
    .await;
    assert_eq!(p1["type"], "pair_pending", "{p1}");
    // No prompt before the reveal.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ui.pair_prompts.lock().unwrap().len(), prompts_before);
    let other = OsRng.array::<16>().unwrap();
    let r = nm(
        &c,
        json!({"type":"pair_reveal","id":"r","pairing_id":encode_b64url(&other),"ext_nonce":encode_b64url(&nonce)}),
    )
    .await;
    assert_eq!(code_of(&r), "unknown_pairing");
    let mut wrong = nonce;
    wrong[0] ^= 1;
    let r = nm(
        &c,
        json!({"type":"pair_reveal","id":"r","pairing_id":p1["pairing_id"],"ext_nonce":encode_b64url(&wrong)}),
    )
    .await;
    assert_eq!(code_of(&r), "pair_refused", "{r}");
    assert_eq!(r["details"]["reason"], "bad_reveal");
    let r = nm(
        &c,
        json!({"type":"pair_reveal","id":"r","pairing_id":p1["pairing_id"],"ext_nonce":encode_b64url(&nonce)}),
    )
    .await;
    assert_eq!(code_of(&r), "bad_request", "one reveal only: {r}");
    let d = nm(
        &c,
        json!({"type":"pair_wait","id":"p","pairing_id":p1["pairing_id"]}),
    )
    .await;
    assert_eq!(code_of(&d), "pair_refused", "{d}");
    assert_eq!(d["details"]["reason"], "bad_reveal");
    assert_eq!(
        d["message"],
        "the revealed nonce does not match the commitment"
    );
    assert_eq!(
        ui.pair_prompts.lock().unwrap().len(),
        prompts_before,
        "no prompt for a bad reveal"
    );
    let Reply::PairedBrowsers(list) = owner.call(Request::ListPairedBrowsers).await.unwrap() else {
        panic!()
    };
    assert_eq!(list.len(), 1, "only the first pairing");
}

// --- Fill parity with the standalone extension, frame allowances on D24 items --------------------

/// Paired `fill_values` allows exactly what standalone `fillValues` allows: a sibling only with
/// `allow_sibling` (review D65A-5, reversed by the lead). A frame allowance on a D24 sensitive item
/// needs the master password, in a prompt naming the browser and the frame's origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65_sibling_fill_and_sensitive_frame_allowance() {
    let p = signed_up_and_paired().await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let sib = create(
        owner,
        &vault,
        login("Sib", "https://www.sib.test/", PASSWORD, None, false),
    )
    .await;
    let fill = |allow: bool| json!({"type":"fill_values","id":1,"vault_id":vault,"item_id":sib,"url":"https://login.sib.test/","top_url":null,"allow_sibling":allow});
    assert_eq!(code_of(&nm(a, fill(false)).await), "no_match");
    let r = nm(a, fill(true)).await;
    assert_eq!(r["result"]["password"], PASSWORD, "{r}");
    // copy_value never serves a sibling.
    assert_eq!(
        code_of(
            &nm(
                a,
                json!({"type":"copy_value","id":2,"vault_id":vault,"item_id":sib,"field":"password","url":"https://login.sib.test/"})
            )
            .await
        ),
        "origin_mismatch"
    );

    let pay = create(
        owner,
        &vault,
        login("Pay", "https://pay.test/", BANK_PW, None, true),
    )
    .await;
    let (frame, top) = ("https://pay.test/frame", "https://www.shop.test/cart");
    let allow = json!({"type":"allow_frame_origin","id":3,"vault_id":vault,"item_id":pay,"frame_url":frame,"top_url":top});
    ui.reauth.store(false, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    assert_eq!(code_of(&nm(a, allow.clone()).await), "reauth_required");
    assert!(ui.reauths.load(Ordering::SeqCst) > before, "asked");
    let m = nm(a, json!({"type":"match","id":4,"url":frame,"top_url":top})).await;
    assert_eq!(
        m["result"]["matches"][0]["flags"]["copy_only"], true,
        "unchanged: {m}"
    );
    ui.reauth.store(true, Ordering::SeqCst);
    assert_eq!(nm(a, allow).await["type"], "ok");
    let purpose = ui.mp_purposes.lock().unwrap().last().cloned().flatten();
    assert_eq!(
        purpose.as_deref(),
        Some(
            "let the frame https://pay.test fill a sensitive login, for the browser \"Edge on Windows\" on https://pay.test"
        )
    );
    let m = nm(a, json!({"type":"match","id":5,"url":frame,"top_url":top})).await;
    assert_eq!(
        m["result"]["matches"][0]["flags"]["copy_only"], false,
        "{m}"
    );
}

// --- The daemon-wide pairing limit (TM-R42 implementation note, crypto §8.5) ----------------------

/// Everything the daemon logs while the test binary runs (a global subscriber: the daemon's tasks
/// run on several threads).
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn capture_logs() -> LogBuf {
    static LOGS: std::sync::OnceLock<LogBuf> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let buf = LogBuf::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        tracing::subscriber::set_global_default(sub).unwrap();
        buf
    })
    .clone()
}

/// `pair_begin` as the extension sends it. Returns the answer and the committed nonce.
async fn begin(c: &IpcClient, ext: &ExtKey, label: &str) -> (Value, [u8; 32]) {
    let nonce = OsRng.array::<32>().unwrap();
    let r = nm(
        c,
        json!({"type":"pair_begin","id":"p","ext_key":encode_b64url(&ext.public()),"label":label,"commit":encode_b64url(&commit(&nonce))}),
    )
    .await;
    (r, nonce)
}

/// A pending pairing ended by a reveal that doesn't open the commitment; the host's `pair_wait`
/// collects it.
async fn bad_reveal(c: &IpcClient, pending: &Value) {
    let rv = nm(
        c,
        json!({"type":"pair_reveal","id":"r","pairing_id":pending["pairing_id"],"ext_nonce":encode_b64url(&[0u8; 32])}),
    )
    .await;
    assert_eq!(rv["details"]["reason"], "bad_reveal", "{rv}");
    let d = nm(
        c,
        json!({"type":"pair_wait","id":"p","pairing_id":pending["pairing_id"]}),
    )
    .await;
    assert_eq!(d["details"]["reason"], "bad_reveal", "{d}");
}

/// What must never be logged for one pairing attempt, and its short id (which is).
fn secrets_of(ext: &ExtKey, dk: &[u8], pending: &Value, nonce: &[u8]) -> (Vec<String>, String) {
    let (pid, dn) = (b(&pending["pairing_id"]), b(&pending["daemon_nonce"]));
    (
        vec![
            encode_b64url(&pid),
            encode_b64url(&dn),
            hex::encode(&dn),
            encode_b64url(nonce),
            hex::encode(nonce),
            encode_b64url(&commit(nonce)),
            code(&ext.public(), dk, &pid, &dn, nonce),
        ],
        hex::encode(&pid[..4]),
    )
}

async fn cooldown(owner: &IpcClient) -> Option<u64> {
    let Reply::PairingCooldown { remaining_s } =
        owner.call(Request::PairingCooldown).await.unwrap()
    else {
        panic!()
    };
    remaining_s
}

/// 3 failed pairings within a minute (abandoned before the reveal, a bad reveal, abandoned after
/// the reveal), each from its own connection: the 4th `pair_begin` (from yet another one) is
/// refused at once with `cooldown`, for 5 minutes; the owner sees it (`PairingCooldown`, a
/// `PairedBrowsersChanged`). Then it works again, and a successful pairing clears the count. No
/// log line carries a code, a nonce, a commitment or a whole pairing id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65_pairing_limit() {
    let logs = capture_logs();
    let p = signed_up_and_paired().await;
    let (owner, ui, clock) = (p.owner.clone(), p.ui.clone(), p.rig.clock.clone());
    let ext = ExtKey::new();
    const LABEL: &str = "Chromium on Linux";
    let mut secrets: Vec<String> = Vec::new();
    let mut shorts: Vec<(String, &str)> = Vec::new();
    assert_eq!(cooldown(&owner).await, None);
    let mut owner_ev = owner.events();

    // 1. Abandoned before the reveal: the connection closes.
    let c = peer(&p.rig.paths).await;
    let dk = hello(&c).await;
    let (r, nonce) = begin(&c, &ext, LABEL).await;
    assert_eq!(r["type"], "pair_pending", "{r}");
    let (s, short) = secrets_of(&ext, &dk, &r, &nonce);
    secrets.extend(s);
    shorts.push((short, "abandoned"));
    drop(c);
    // 2. A bad reveal. The daemon ends the abandoned pairing when it sees the connection close:
    // until then a new one is `busy` (not counted).
    let c = peer(&p.rig.paths).await;
    hello(&c).await;
    let (mut r, mut nonce) = begin(&c, &ext, LABEL).await;
    for _ in 0..100 {
        if r["code"] != "busy" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        (r, nonce) = begin(&c, &ext, LABEL).await;
    }
    assert_eq!(r["type"], "pair_pending", "{r}");
    let (s, short) = secrets_of(&ext, &dk, &r, &nonce);
    secrets.extend(s);
    shorts.push((short, "bad_reveal"));
    bad_reveal(&c, &r).await;
    // 3. Abandoned after a good reveal, while the owner's prompt waits for the code.
    let c = peer(&p.rig.paths).await;
    hello(&c).await;
    *ui.code.lock().unwrap() = None;
    let prompts = ui.pair_prompts.lock().unwrap().len();
    let (r, nonce) = begin(&c, &ext, LABEL).await;
    assert_eq!(r["type"], "pair_pending", "{r}");
    let (s, short) = secrets_of(&ext, &dk, &r, &nonce);
    secrets.extend(s);
    shorts.push((short, "abandoned"));
    let rv = nm(
        &c,
        json!({"type":"pair_reveal","id":"r","pairing_id":r["pairing_id"],"ext_nonce":encode_b64url(&nonce)}),
    )
    .await;
    assert_eq!(rv["type"], "ok", "{rv}");
    for _ in 0..200 {
        if ui.pair_prompts.lock().unwrap().len() > prompts {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        ui.pair_prompts.lock().unwrap().len() > prompts,
        "the prompt"
    );
    drop(c);
    tokio::time::sleep(Duration::from_millis(300)).await;
    *ui.code.lock().unwrap() = Some(None);
    assert_eq!(cooldown(&owner).await, None, "3 failures are allowed");

    // 4. The 4th, from another connection: refused at once, the cool-down starts.
    let c = peer(&p.rig.paths).await;
    hello(&c).await;
    let (r, _) = begin(&c, &ext, LABEL).await;
    assert_eq!(code_of(&r), "pair_refused", "{r}");
    assert_eq!(r["details"]["reason"], "cooldown");
    assert_eq!(r["details"]["retry_after_s"], 300);
    assert_eq!(
        r["message"],
        "too many pairing attempts; try again in 5 min"
    );
    wait_for(&mut owner_ev, |e| matches!(e, Event::PairedBrowsersChanged)).await;
    assert_eq!(cooldown(&owner).await, Some(300));
    // Still refused 4 minutes on, from any connection; the refusals don't extend it.
    clock.advance(Duration::from_secs(4 * 60));
    let c2 = peer(&p.rig.paths).await;
    hello(&c2).await;
    let (r, _) = begin(&c2, &ext, LABEL).await;
    assert_eq!(r["details"]["reason"], "cooldown", "{r}");
    assert_eq!(r["details"]["retry_after_s"], 60);
    assert_eq!(
        r["message"],
        "too many pairing attempts; try again in 1 min"
    );
    assert_eq!(cooldown(&owner).await, Some(60));

    // 5. Over after 5 minutes: two failures, a success (which clears the count), two more
    // failures, and the next attempt is still allowed (4 in the minute without the reset).
    clock.advance(Duration::from_secs(60));
    assert_eq!(cooldown(&owner).await, None);
    for _ in 0..2 {
        let (r, nonce) = begin(&c2, &ext, LABEL).await;
        assert_eq!(r["type"], "pair_pending", "{r}");
        let (s, short) = secrets_of(&ext, &dk, &r, &nonce);
        secrets.extend(s);
        shorts.push((short, "bad_reveal"));
        bad_reveal(&c2, &r).await;
    }
    let ok = pair(&c, &ui, &ExtKey::new(), &dk, |c| Some(c.to_owned())).await;
    assert_eq!(ok["type"], "paired", "{ok}");
    for _ in 0..2 {
        let (r, nonce) = begin(&c2, &ext, LABEL).await;
        assert_eq!(r["type"], "pair_pending", "{r}");
        let (s, short) = secrets_of(&ext, &dk, &r, &nonce);
        secrets.extend(s);
        shorts.push((short, "bad_reveal"));
        bad_reveal(&c2, &r).await;
    }
    let (r, _) = begin(&c2, &ext, LABEL).await;
    assert_eq!(
        r["type"], "pair_pending",
        "the success reset the count: {r}"
    );
    drop(c2);
    // The last failure is recorded by the aborted attempt's task after `c2` closes; poll for it
    // (bounded) instead of a fixed sleep, which flaked under a loaded full-workspace test run.
    let want_last = shorts
        .last()
        .map(|(short, reason)| format!("nm: pairing \"{LABEL}\" ({short}) refused: {reason}"));
    for _ in 0..200 {
        let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        if want_last.as_ref().is_none_or(|w| text.contains(w.as_str())) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The log: each failure with its reason, label and short id; no code, nonce or whole id.
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    for (short, reason) in &shorts {
        let want = format!("nm: pairing \"{LABEL}\" ({short}) refused: {reason}");
        assert!(text.contains(&want), "{want} is logged");
    }
    assert!(text.contains(&format!(
        "nm: pairing asked by \"{LABEL}\" refused: cooldown (300s left)"
    )));
    for s in &secrets {
        assert!(!text.contains(s.as_str()), "a code or nonce in the log");
    }
}

/// Review D65C-1 (regression; the reviewer's proof, inverted): a relay that abandons each attempt
/// by closing its connection and immediately sends `pair_begin` on other, already open
/// connections must not race the aborted attempt's failure record. The pending entry stays until
/// the aborted task is gone (its `Attempt` has recorded the failure by then), so those
/// `pair_begin`s are `busy` until the count is right: never more than `MAX_FAILS` (3) attempts
/// before the cool-down, in any trial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65c_1_limit_abort_race() {
    let p = signed_up_and_paired().await;
    let clock = p.rig.clock.clone();
    let ext = ExtKey::new();
    let mut max_allowed = 0usize;
    let mut over = 0usize;
    let trials = 200;
    for _ in 0..trials {
        // Any cool-down and window from the previous trial are over.
        clock.advance(Duration::from_secs(10 * 60));
        let mut allowed = 0usize;
        let mut a = peer(&p.rig.paths).await;
        hello(&a).await;
        let (r, _) = begin(&a, &ext, "Chrome on Linux").await;
        assert_eq!(r["type"], "pair_pending", "{r}");
        allowed += 1;
        loop {
            let mut bs = Vec::new();
            for _ in 0..8 {
                let b = peer(&p.rig.paths).await;
                hello(&b).await;
                bs.push(Arc::new(b));
            }
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let pk = ext.public();
            let mut tasks = Vec::new();
            for b in &bs {
                let (b, stop, pk) = (b.clone(), stop.clone(), pk.clone());
                tasks.push(tokio::spawn(async move {
                    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                        let nonce = OsRng.array::<32>().unwrap();
                        let r = nm(&b, json!({"type":"pair_begin","id":"p","ext_key":encode_b64url(&pk),"label":"Chrome on Linux","commit":encode_b64url(&commit(&nonce))})).await;
                        if r["type"] == "error" && r["code"] == "busy" {
                            continue;
                        }
                        stop.store(true, std::sync::atomic::Ordering::SeqCst);
                        return Some(r);
                    }
                    None
                }));
            }
            tokio::task::yield_now().await;
            drop(a); // abandon before the reveal
            let mut won = None;
            let mut cool = false;
            for (i, t) in tasks.into_iter().enumerate() {
                if let Some(r) = t.await.unwrap() {
                    if r["type"] == "pair_pending" {
                        allowed += 1;
                        won = Some(i);
                    } else {
                        assert_eq!(r["details"]["reason"], "cooldown", "{r}");
                        cool = true;
                    }
                }
            }
            match won {
                Some(i) if !cool && allowed <= 10 => {
                    let keep = bs.swap_remove(i);
                    drop(bs);
                    a = Arc::try_unwrap(keep).ok().unwrap();
                }
                _ => break,
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        max_allowed = max_allowed.max(allowed);
        if allowed > 3 {
            over += 1;
        }
    }
    eprintln!("D65C-1: {over}/{trials} trials allowed more than 3 attempts (max {max_allowed})");
    assert_eq!(
        over, 0,
        "the race let a 4th attempt through (max {max_allowed})"
    );
    assert_eq!(max_allowed, 3);
}

/// The prompt `id` closes (the owner's window hears `PromptClosed`).
async fn closed(ev: &mut tokio::sync::broadcast::Receiver<Event>, id: u64) {
    wait_for(
        ev,
        |e| matches!(e, Event::PromptClosed { prompt_id } if *prompt_id == id),
    )
    .await;
}

async fn paired_count(owner: &IpcClient) -> usize {
    let Reply::PairedBrowsers(list) = owner.call(Request::ListPairedBrowsers).await.unwrap() else {
        panic!()
    };
    list.len()
}

/// Pairing v2.2 (review D65C-3) through the real daemon: `paired` is provisional (nothing
/// stored, the prompt shows code 2 = the extension's own computation); `pair_confirm` before
/// `paired` or from another connection does nothing; `pair_confirm` stores it and closes the
/// prompt. A wrong code 2 in the browser (`pair_abort`) and the owner's Cancel on the code-2
/// prompt end it unstored, close the prompt and count toward the limit (3 aborts, then the
/// cool-down).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65_pairing_v22_code2() {
    let p = signed_up_and_paired().await;
    let (owner, ui, clock) = (p.owner.clone(), p.ui.clone(), p.rig.clock.clone());
    assert_eq!(paired_count(&owner).await, 1);
    let mut ev = owner.events();
    let c = peer(&p.rig.paths).await;
    let dk = hello(&c).await;
    let other = peer(&p.rig.paths).await;
    hello(&other).await;

    // Confirm before `paired`: refused, and it doesn't skip anything.
    let ext = ExtKey::new();
    let (r, _) = begin(&c, &ext, "Brave on Linux").await;
    assert_eq!(r["type"], "pair_pending", "{r}");
    let early = nm(
        &c,
        json!({"type":"pair_confirm","id":"c","pairing_id":r["pairing_id"]}),
    )
    .await;
    assert_eq!(code_of(&early), "bad_request", "{early}");
    // Abort before `paired`: abandons it (as a closed connection would).
    let ab = nm(
        &c,
        json!({"type":"pair_abort","id":"a","pairing_id":r["pairing_id"]}),
    )
    .await;
    assert_eq!(ab, json!({"type":"ok","id":"a"}));
    let r = nm(
        &c,
        json!({"type":"pair_reveal","id":"r","pairing_id":r["pairing_id"],"ext_nonce":encode_b64url(&[0u8; 32])}),
    )
    .await;
    assert_eq!(r["type"], "error", "abandoned: {r}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    clock.advance(Duration::from_secs(6 * 60));

    // Provisional: nothing stored; another connection can't confirm it.
    let pv = pair_provisional(&c, &ui, &ext, &dk, |c| Some(c.to_owned())).await;
    assert_eq!(pv.decision["type"], "paired", "{}", pv.decision);
    assert_eq!(pv.code2.len(), 6);
    assert_eq!(
        paired_count(&owner).await,
        1,
        "not stored before pair_confirm"
    );
    let r = nm(
        &other,
        json!({"type":"pair_confirm","id":"c","pairing_id":pv.decision["pairing_id"]}),
    )
    .await;
    assert_eq!(code_of(&r), "unknown_pairing", "{r}");
    // One pairing at a time: still busy.
    let (r, _) = begin(&other, &ExtKey::new(), "Brave on Linux").await;
    assert_eq!(code_of(&r), "busy", "{r}");
    let ok = nm(
        &c,
        json!({"type":"pair_confirm","id":"c","pairing_id":pv.decision["pairing_id"]}),
    )
    .await;
    assert_eq!(ok, json!({"type":"ok","id":"c"}));
    closed(&mut ev, pv.prompt_id.unwrap()).await;
    assert_eq!(paired_count(&owner).await, 2, "stored on pair_confirm");
    let again = nm(
        &c,
        json!({"type":"pair_confirm","id":"c","pairing_id":pv.decision["pairing_id"]}),
    )
    .await;
    assert_eq!(code_of(&again), "unknown_pairing", "used up: {again}");
    // The new pairing authenticates.
    let (_, done) = auth(&other, &ext, &dk, &b(&pv.decision["pairing_id"])).await;
    assert_eq!(done["type"], "authenticated", "{done}");

    // The owner's Cancel on the code-2 prompt: the extension's confirm is refused (`denied`).
    ui.cancel_code2.store(true, Ordering::SeqCst);
    let pv = pair_provisional(&c, &ui, &ExtKey::new(), &dk, |c| Some(c.to_owned())).await;
    assert_eq!(pv.decision["type"], "paired", "{}", pv.decision);
    closed(&mut ev, pv.prompt_id.unwrap()).await;
    let r = nm(
        &c,
        json!({"type":"pair_confirm","id":"c","pairing_id":pv.decision["pairing_id"]}),
    )
    .await;
    assert_eq!(
        (code_of(&r), r["details"]["reason"].as_str()),
        ("pair_refused", Some("denied"))
    );
    ui.cancel_code2.store(false, Ordering::SeqCst);
    assert_eq!(paired_count(&owner).await, 2);
    clock.advance(Duration::from_secs(6 * 60));

    // A wrong code 2 in the browser: `pair_abort`, the prompt closes, nothing stored; three of
    // them start the cool-down.
    for _ in 0..3 {
        let pv = pair_provisional(&c, &ui, &ExtKey::new(), &dk, |c| Some(c.to_owned())).await;
        assert_eq!(pv.decision["type"], "paired", "{}", pv.decision);
        let r = nm(
            &c,
            json!({"type":"pair_abort","id":"a","pairing_id":pv.decision["pairing_id"]}),
        )
        .await;
        assert_eq!(r, json!({"type":"ok","id":"a"}));
        closed(&mut ev, pv.prompt_id.unwrap()).await;
        let r = nm(
            &c,
            json!({"type":"pair_confirm","id":"c","pairing_id":pv.decision["pairing_id"]}),
        )
        .await;
        assert_eq!(code_of(&r), "unknown_pairing", "aborted for good: {r}");
    }
    assert_eq!(paired_count(&owner).await, 2);
    let (r, _) = begin(&c, &ExtKey::new(), "Brave on Linux").await;
    assert_eq!(r["details"]["reason"], "cooldown", "{r}");
}

/// Pairing v2.2: no `pair_confirm` within the timeout after `paired` → abandoned: the prompt
/// closes, nothing is stored, a late confirm is refused (`timeout`), and it counts (logged).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65_pairing_v22_confirm_timeout() {
    let logs = capture_logs();
    let p = signed_up_and_paired_full(Arc::new(NoQuickUnlock), Duration::from_secs(3)).await;
    let (owner, ui) = (p.owner.clone(), p.ui.clone());
    let mut ev = owner.events();
    let c = peer(&p.rig.paths).await;
    let dk = hello(&c).await;
    let pv = pair_provisional(&c, &ui, &ExtKey::new(), &dk, |c| Some(c.to_owned())).await;
    assert_eq!(pv.decision["type"], "paired", "{}", pv.decision);
    let short = hex::encode(&b(&pv.decision["pairing_id"])[..4]);
    closed(&mut ev, pv.prompt_id.unwrap()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r = nm(
        &c,
        json!({"type":"pair_confirm","id":"c","pairing_id":pv.decision["pairing_id"]}),
    )
    .await;
    assert_eq!(
        (code_of(&r), r["details"]["reason"].as_str()),
        ("pair_refused", Some("timeout")),
        "{r}"
    );
    assert_eq!(paired_count(&owner).await, 1);
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains(&format!(
            "({short}) refused: timeout (1 failed in the last minute)"
        )),
        "counted"
    );
}

/// Review D65D-1 (regression; was the proof): a shadowing host with its own key `D'` learns the
/// extension's expected code 2 as soon as the extension reveals its nonce (it chose every other
/// input). It used to open a pairing on the REAL daemon whose free-text `label` carried that
/// code, so a genuine Password Vault window showed the fake host's code 2. Now `pair_begin`
/// accepts only `<browser> on <system>` from the extension's fixed set: anything else is
/// `bad_request`, raises no prompt, counts toward the pairing limit and is logged without its
/// text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d65d_1_label_carries_fake_code2() {
    let logs = capture_logs();
    let p = signed_up_and_paired().await;
    let (owner, ui, clock) = (p.owner.clone(), p.ui.clone(), p.rig.clock.clone());
    // --- the extension <-> fake host side (simulated: the fake host knows every input) ---
    let ext = ExtKey::new(); // the extension's E (public part is all the host sees)
    let fake_daemon = ExtKey::new(); // D', the fake host's own P-256 key
    let fake_pid = [7u8; 16];
    let fake_dn = [9u8; 32];
    let ext_nonce = OsRng.array::<32>().unwrap(); // revealed by the extension to the fake host
    let want = code2(
        &ext.public(),
        &fake_daemon.public(),
        &fake_pid,
        &fake_dn,
        &ext_nonce,
    );
    // --- the fake host tries to open a pairing on the real daemon, label = the code 2 it needs ---
    let c = peer(&p.rig.paths).await;
    hello(&c).await;
    *ui.code.lock().unwrap() = None;
    ui.pair_prompts.lock().unwrap().clear();
    assert_eq!(cooldown(&owner).await, None);
    let label = format!("Code for your browser: {want}");
    let (r, _) = begin(&c, &ExtKey::new(), &label).await;
    assert_eq!(code_of(&r), "bad_request", "{r}");
    // Other labels the extension never makes: refused the same way.
    let (r, _) = begin(&c, &ExtKey::new(), "Chrome on \u{202e}Linux").await;
    assert_eq!(code_of(&r), "bad_request", "{r}");
    let nonce = OsRng.array::<32>().unwrap();
    let r = nm(
        &c,
        json!({"type":"pair_begin","id":"p","ext_key":encode_b64url(&ExtKey::new().public()),"commit":encode_b64url(&commit(&nonce))}),
    )
    .await;
    assert_eq!(code_of(&r), "bad_request", "no label: {r}");
    // Each counted like a pairing that ended without `paired`: the 4th begin starts the cool-down.
    let (r, _) = begin(&c, &ExtKey::new(), "Edge on Linux").await;
    assert_eq!(
        (code_of(&r), r["details"]["reason"].as_str()),
        ("pair_refused", Some("cooldown")),
        "{r}"
    );
    assert_eq!(cooldown(&owner).await, Some(300));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        ui.pair_prompts.lock().unwrap().is_empty(),
        "no prompt for a refused label"
    );
    // Once the cool-down is over, every label from the set pairs as before and is what the
    // prompt shows.
    clock.advance(Duration::from_secs(5 * 60));
    let (r, nonce) = begin(&c, &ExtKey::new(), "Brave on ChromeOS").await;
    assert_eq!(r["type"], "pair_pending", "{r}");
    let rv = nm(
        &c,
        json!({"type":"pair_reveal","id":"r","pairing_id":r["pairing_id"],"ext_nonce":encode_b64url(&nonce)}),
    )
    .await;
    assert_eq!(rv["type"], "ok", "{rv}");
    let mut shown = None;
    for _ in 0..200 {
        shown = ui
            .pair_prompts
            .lock()
            .unwrap()
            .iter()
            .find_map(|k| match k {
                PromptKind::PairBrowser {
                    stage: PairStage::EnterCode,
                    label,
                    ..
                } => Some(label.clone()),
                _ => None,
            });
        if shown.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(shown.as_deref(), Some("Brave on ChromeOS"));
    drop(c);
    // Logged without the label's text.
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("nm: pairing refused: bad_request (the label is not one the extension makes")
    );
    assert!(!text.contains(&want), "the fake code is not logged");
    assert!(!text.contains("Code for your browser"));
}

// --- Phase 6: the rotation kinds (docs/PHASE6-IPC.md §3, §4) ------------------------------------

/// A fake HIBP range upstream: every prefix answers an empty range (no breach).
async fn hibp_upstream() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });
    format!("http://{addr}/range/")
}

/// [`signed_up_and_paired`] with the server's HIBP proxy on a fake upstream; also the extension
/// key, the daemon key and the pairing id (for a second connection of the same browser).
async fn signed_up_and_paired_hibp() -> (Paired, ExtKey, Vec<u8>, Vec<u8>) {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let srv_dir = tmp.path().join("server");
    std::fs::create_dir(&srv_dir).unwrap();
    std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = sha2::Sha256::digest(raw).into();
    let server = DevServer::start_with_hibp(&srv_dir, Some(hash), &hibp_upstream().await).await;
    let keys = Arc::new(SyntheticKeys::default());
    let dir = tmp.path().join("a");
    std::fs::create_dir(&dir).unwrap();
    let rig = start_with(&dir, &server, keys, Arc::new(NoQuickUnlock), PAIR_TIMEOUT).await;
    let (owner, ui) = owner_connection(&rig.paths).await;
    owner
        .call(Request::SignupStart {
            software_key: false,
            setup_token: SecretField::from_str_copy(&encode_b64url(&raw)),
            username: "owner".into(),
            master_password: SecretField::from_str_copy(MP),
            device_name: String::new(),
        })
        .await
        .unwrap();
    for label in ["Keychain", "Safe"] {
        owner
            .call(Request::SignupAddSecurityKey {
                label: label.into(),
            })
            .await
            .unwrap();
    }
    let Reply::RecoveryKit { kit, .. } = owner.call(Request::SignupRecoveryKit).await.unwrap()
    else {
        panic!()
    };
    owner
        .call(Request::SignupConfirmRecoveryKit { check: kit })
        .await
        .unwrap();
    owner.call(Request::SignupFinish).await.unwrap();
    let Reply::Vaults(v) = owner.call(Request::ListVaults).await.unwrap() else {
        panic!()
    };
    let vault = v[0].id.clone();
    let peer = peer(&rig.paths).await;
    let dk = hello(&peer).await;
    let ext = ExtKey::new();
    let r = pair(&peer, &ui, &ext, &dk, |c| Some(c.to_owned())).await;
    assert_eq!(r["type"], "paired", "{r}");
    let pid = b(&r["pairing_id"]);
    let (_, done) = auth(&peer, &ext, &dk, &pid).await;
    assert_eq!(done["type"], "authenticated", "{done}");
    (
        Paired {
            _tmp: tmp,
            _server: server,
            rig,
            owner,
            ui,
            peer,
            vault,
        },
        ext,
        dk,
        pid,
    )
}

/// Flags `item` into the queue from the owner's window.
async fn flag(owner: &IpcClient, item: &str) {
    let Reply::Item(view) = owner
        .call(Request::GetItem {
            item: item.to_owned(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    owner
        .call(Request::RotationAction {
            vault_id: None,
            item_id: item.to_owned(),
            base_revision: view.summary.revision,
            action: pvault_native::ipc::RotationAction::Flag {
                reason: "manual".into(),
            },
        })
        .await
        .unwrap();
}

fn rotation_of(m: &Value, item: &str) -> Value {
    m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["item_id"] == item)
        .unwrap_or_else(|| panic!("{item} not matched: {m}"))["rotation"]
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p6_rotation_kinds_for_the_paired_extension() {
    let (p, ext, dk, pid) = signed_up_and_paired_hibp().await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let shop = create(
        owner,
        &vault,
        login(
            "Shop",
            "https://shop.example.test/login",
            PASSWORD,
            None,
            false,
        ),
    )
    .await;
    flag(owner, &shop).await;
    let ids = json!({"vault_id": vault, "item_id": shop});
    let with = |kind: &str, extra: Value| {
        let mut v = ids.clone();
        v["type"] = kind.into();
        v["id"] = 1.into();
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    const PAGE: &str = "https://shop.example.test/account/password";
    const ELSEWHERE: &str = "https://evil.example.test/account/password";

    // An unauthenticated connection gets nothing.
    let stranger = peer(&p.rig.paths).await;
    hello(&stranger).await;
    let r = nm(&stranger, json!({"type": "rotation_queue", "id": 1})).await;
    assert_eq!(code_of(&r), "not_authenticated");

    // The queue (core's shared view: metadata only).
    let q = nm(
        a,
        json!({"type": "rotation_queue", "id": 1, "day_start_ms": 0}),
    )
    .await;
    assert_eq!(q["result"]["vault_id"], vault, "{q}");
    assert_eq!(q["result"]["ready"][0]["item_id"], shop, "{q}");
    assert!(!q.to_string().contains(PASSWORD));
    let m = nm(a, json!({"type": "match", "id": 1, "url": PAGE})).await;
    assert_eq!(
        rotation_of(&m["result"], &shop),
        json!({"in_progress": false, "unconfirmed": false})
    );

    // The desktop's "Open" reaches the paired connection only, then rotation_current finds it.
    let mut ev = a.events();
    owner
        .call(Request::RotationOpen {
            vault_id: None,
            item_id: shop.clone(),
            step: None,
        })
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Event::RotationOpen { .. }) = ev.recv().await {
                return;
            }
        }
    })
    .await;
    assert!(got.is_ok(), "rotation_open pushed");
    let cur = nm(a, json!({"type": "rotation_current", "id": 1, "url": PAGE})).await;
    assert_eq!(cur["result"]["item_id"], shop, "{cur}");
    assert!(cur["result"]["plan"]["steps"].is_array());
    let cur = nm(
        a,
        json!({"type": "rotation_current", "id": 1, "url": ELSEWHERE}),
    )
    .await;
    assert!(cur["result"].is_null(), "not on another site: {cur}");

    // Start, then generate: only on a page the item matches by its own rules.
    let s = nm(a, with("rotation_start", json!({}))).await;
    assert!(s["result"]["attempt_id"].is_string(), "{s}");
    // Review 2 L-4: a `copy_only` frame of the item is not "this tab's" rotation.
    let cur = nm(
        a,
        json!({"type": "rotation_current", "id": 1, "url": PAGE, "top_url": ELSEWHERE}),
    )
    .await;
    assert!(cur["result"].is_null(), "not in a foreign frame: {cur}");
    let r = nm(
        a,
        with(
            "rotation_record_discovery",
            json!({"found_by": "well_known", "locating_ms": 1200}),
        ),
    )
    .await;
    assert_eq!(r["type"], "ok", "{r}");
    let r = nm(a, with("rotation_generate", json!({"url": ELSEWHERE}))).await;
    assert_eq!(code_of(&r), "no_match");
    let g = nm(
        a,
        with(
            "rotation_generate",
            json!({"url": PAGE, "page_hints": {"passwordrules": "required: upper; required: digit; minlength: 20;"}}),
        ),
    )
    .await;
    assert_eq!(g["type"], "result", "{g}");
    assert!(g["result"]["revision"].as_u64().unwrap() > 0);
    assert_eq!(g["result"]["policy_source"], "page", "{g}");
    assert!(g["result"].get("password").is_none() && g["result"].get("candidate").is_none());

    // Fill values: the fill_values checks, then current + candidate.
    let r = nm(a, with("rotation_fill_values", json!({"url": ELSEWHERE}))).await;
    assert_eq!(code_of(&r), "no_match");
    let f = nm(a, with("rotation_fill_values", json!({"url": PAGE}))).await;
    let res = &f["result"];
    assert_eq!(res["username"], USER, "{f}");
    assert_eq!(res["current"], PASSWORD);
    let candidate = res["candidate"].as_str().unwrap().to_owned();
    assert!(candidate.len() >= 20 && candidate != PASSWORD);
    // Review 2 M-3: never a sibling for rotation_fill_values, even with allow_sibling (fill_values
    // which:candidate keeps the ordinary sibling rule).
    const SIBLING: &str = "https://login.example.test/password";
    let r = nm(
        a,
        with(
            "rotation_fill_values",
            json!({"url": SIBLING, "allow_sibling": true}),
        ),
    )
    .await;
    assert_eq!(code_of(&r), "no_match", "{r}");
    let f = nm(
        a,
        with(
            "fill_values",
            json!({"url": SIBLING, "allow_sibling": true, "which": "candidate"}),
        ),
    )
    .await;
    assert_eq!(f["result"]["password"], candidate.as_str(), "{f}");
    // fill_values which: candidate / bogus.
    let f = nm(
        a,
        with("fill_values", json!({"url": PAGE, "which": "candidate"})),
    )
    .await;
    assert_eq!(f["result"]["password"], candidate.as_str());
    let f = nm(
        a,
        with("fill_values", json!({"url": PAGE, "which": "both"})),
    )
    .await;
    assert_eq!(code_of(&f), "bad_request");
    let m = nm(a, json!({"type": "match", "id": 1, "url": PAGE})).await;
    assert_eq!(
        rotation_of(&m["result"], &shop),
        json!({"in_progress": true, "unconfirmed": false})
    );

    // Submitted: now unconfirmed (§4), and leaving needs a resolution.
    assert_eq!(
        nm(a, with("rotation_submitted", json!({}))).await["type"],
        "ok"
    );
    let m = nm(a, json!({"type": "match", "id": 1, "url": PAGE})).await;
    assert_eq!(rotation_of(&m["result"], &shop)["unconfirmed"], true);
    let r = nm(a, with("rotation_outcome", json!({"outcome": "abandon"}))).await;
    assert_eq!(code_of(&r), "unresolved_candidate");
    let r = nm(a, with("rotation_outcome", json!({"outcome": "rotated"}))).await;
    assert_eq!(r["type"], "ok", "{r}");
    let f = nm(a, with("fill_values", json!({"url": PAGE}))).await;
    assert_eq!(f["result"]["password"], candidate.as_str(), "promoted");
    let r = nm(a, with("rotation_fill_values", json!({"url": PAGE}))).await;
    assert_eq!(code_of(&r), "no_candidate");
    let r = nm(
        a,
        with("fill_values", json!({"url": PAGE, "which": "candidate"})),
    )
    .await;
    assert_eq!(code_of(&r), "no_candidate");

    // The learned URL: another host is allowed but flagged (it never widens fills).
    let l = nm(
        a,
        with(
            "rotation_learn_url",
            json!({"url": "https://id.other.test/pw"}),
        ),
    )
    .await;
    assert_eq!(l["result"], json!({"other_host": true}), "{l}");
    let l = nm(a, with("rotation_learn_url", json!({"url": PAGE}))).await;
    assert_eq!(l["result"], json!({"other_host": false}), "{l}");

    // D24: a sensitive item asks for the master password in the daemon's prompt.
    let bank = create(
        owner,
        &vault,
        login("Bank", "https://bank.example.test/", BANK_PW, None, true),
    )
    .await;
    flag(owner, &bank).await;
    let bids = |kind: &str, url: &str| json!({"type": kind, "id": 1, "vault_id": vault, "item_id": bank, "url": url});
    const BANK_PAGE: &str = "https://bank.example.test/security";
    assert_eq!(
        nm(a, bids("rotation_start", BANK_PAGE)).await["type"],
        "result"
    );
    assert_eq!(
        nm(a, bids("rotation_generate", BANK_PAGE)).await["type"],
        "result"
    );
    ui.reauth.store(false, Ordering::SeqCst);
    let r = nm(a, bids("rotation_fill_values", BANK_PAGE)).await;
    assert_eq!(code_of(&r), "reauth_required");
    ui.reauth.store(true, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    let f = nm(a, bids("rotation_fill_values", BANK_PAGE)).await;
    assert!(f["result"]["candidate"].is_string(), "{f}");
    assert!(
        ui.reauths.load(Ordering::SeqCst) > before,
        "the prompt was shown"
    );

    // Review 2 M-1: making the candidate the password of a sensitive login needs the master
    // password too (rotated; resolve with works: candidate), as update_password.
    assert_eq!(
        nm(a, bids("rotation_submitted", BANK_PAGE)).await["type"],
        "ok"
    );
    let outcome = |o: Value| {
        let mut v = bids("rotation_outcome", BANK_PAGE);
        for (k, x) in o.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    ui.reauth.store(false, Ordering::SeqCst);
    let r = nm(a, outcome(json!({"outcome": "rotated"}))).await;
    assert_eq!(code_of(&r), "reauth_required", "{r}");
    let r = nm(
        a,
        outcome(json!({"outcome": "resolve", "works": "candidate"})),
    )
    .await;
    assert_eq!(code_of(&r), "reauth_required", "{r}");
    ui.reauth.store(true, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    let r = nm(a, outcome(json!({"outcome": "rotated"}))).await;
    assert_eq!(r["type"], "ok", "{r}");
    assert!(ui.reauths.load(Ordering::SeqCst) > before);

    // Q8: a password typed by hand in the side panel becomes the candidate: the page check of
    // rotation_generate, the D24 master password for a sensitive login, then HIBP and the save.
    const TYPED: &str = "fake-typed-password-1";
    flag(owner, &bank).await;
    let typed = |url: &str, pw: &str| {
        let mut v = bids("rotation_save_typed", url);
        v["password"] = pw.into();
        v
    };
    let r = nm(a, typed("https://evil.example.test/", TYPED)).await;
    assert_eq!(code_of(&r), "no_match", "{r}");
    let r = nm(a, typed(BANK_PAGE, "")).await;
    assert_eq!(code_of(&r), "empty_password", "{r}");
    ui.reauth.store(false, Ordering::SeqCst);
    let r = nm(a, typed(BANK_PAGE, TYPED)).await;
    assert_eq!(code_of(&r), "reauth_required", "{r}");
    ui.reauth.store(true, Ordering::SeqCst);
    let t = nm(a, typed(BANK_PAGE, TYPED)).await;
    assert_eq!(t["type"], "result", "{t}");
    let res = &t["result"];
    assert_eq!(res["policy_source"], "typed", "{t}");
    assert_eq!(res["length"], TYPED.len());
    assert_eq!(
        res["weak"].as_bool().unwrap(),
        res["entropy_bits"].as_f64().unwrap() < 60.0
    );
    assert!(!t.to_string().contains(TYPED), "never the password");
    let f = nm(a, bids("rotation_fill_values", BANK_PAGE)).await;
    assert_eq!(f["result"]["candidate"], TYPED, "{f}");
    let r = nm(a, typed(BANK_PAGE, TYPED)).await;
    assert_eq!(
        code_of(&r),
        "wrong_rotation_state",
        "one candidate per attempt: {r}"
    );

    // Review 2 M-2: "started here" is per connection. A second connection of the same browser
    // starts and generates; while it is open the item isn't unconfirmed, once it closes it is.
    let mail = create(
        owner,
        &vault,
        login("Mail", "https://mail.example.test/", PASSWORD, None, false),
    )
    .await;
    flag(owner, &mail).await;
    const MAIL_PAGE: &str = "https://mail.example.test/settings/password";
    let mids = |kind: &str| json!({"type": kind, "id": 1, "vault_id": vault, "item_id": mail, "url": MAIL_PAGE});
    let a2 = peer(&p.rig.paths).await;
    assert_eq!(hello(&a2).await, dk);
    let (_, done) = auth(&a2, &ext, &dk, &pid).await;
    assert_eq!(done["type"], "authenticated", "{done}");
    assert_eq!(nm(&a2, mids("rotation_start")).await["type"], "result");
    assert_eq!(nm(&a2, mids("rotation_generate")).await["type"], "result");
    let flags = |m: &Value| rotation_of(&m["result"], &mail);
    let m = nm(a, json!({"type": "match", "id": 1, "url": MAIL_PAGE})).await;
    assert_eq!(
        flags(&m),
        json!({"in_progress": true, "unconfirmed": false}),
        "started by a live connection"
    );
    drop(a2);
    let shown = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let m = nm(a, json!({"type": "match", "id": 1, "url": MAIL_PAGE})).await;
            if flags(&m)["unconfirmed"] == true {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        shown.is_ok(),
        "unconfirmed once the starting connection closed"
    );
    let q = nm(
        a,
        json!({"type": "rotation_queue", "id": 1, "day_start_ms": 0}),
    )
    .await;
    assert_eq!(q["result"]["unconfirmed"], json!([mail]), "{q}");
}

// --- open_app (extension board, lead's decision 6, 2026-11-18) ------------------------------------

/// The tray's launch seam: counts the window opens; everything else is unused here.
#[derive(Default)]
struct FakeHooks {
    opens: std::sync::atomic::AtomicUsize,
}

impl pvault_daemon::daemon::PanelHooks for FakeHooks {
    fn copy(&self, _value: SecretField, _clear_after_seconds: u32) -> Result<u32, String> {
        Err("not in this test".into())
    }
    fn clear_clipboard(&self) -> Result<(), String> {
        Ok(())
    }
    fn open_app(&self) {
        self.opens.fetch_add(1, Ordering::SeqCst);
    }
    fn show_prompt(&self) -> Result<(), String> {
        Ok(())
    }
}

impl FakeHooks {
    /// The opens so far, once the launcher's blocking task had time to run.
    async fn settled(&self, want: usize) -> usize {
        for _ in 0..200 {
            if self.opens.load(Ordering::SeqCst) >= want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Long enough for a stray extra launch to show up.
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.opens.load(Ordering::SeqCst)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_app_paired_only_rate_limited_and_while_locked() {
    let logs = capture_logs();
    let p = signed_up_and_paired().await;
    let hooks = Arc::new(FakeHooks::default());
    p.rig._daemon.set_panel_hooks(hooks.clone());

    // Unauthenticated: refused, nothing launched.
    let other = peer(&p.rig.paths).await;
    hello(&other).await;
    let r = nm(&other, json!({"type":"open_app","id":1})).await;
    assert_eq!(code_of(&r), "not_authenticated", "{r}");
    assert_eq!(hooks.settled(1).await, 0);

    // Paired and unlocked: exactly `ok`, one launch through the seam.
    let r = nm(&p.peer, json!({"type":"open_app","id":"o1"})).await;
    assert_eq!(r, json!({"type":"ok","id":"o1"}));
    assert_eq!(hooks.settled(1).await, 1);

    // Again within 2 s: `busy`, no launch.
    let r = nm(&p.peer, json!({"type":"open_app","id":"o2"})).await;
    assert_eq!(code_of(&r), "busy", "{r}");
    assert_eq!(hooks.settled(2).await, 1);

    // After the interval: allowed again.
    p.rig.clock.advance(pvault_daemon::nm::OPEN_APP_INTERVAL);
    let r = nm(&p.peer, json!({"type":"open_app","id":"o3"})).await;
    assert_eq!(r, json!({"type":"ok","id":"o3"}));
    assert_eq!(hooks.settled(2).await, 2);

    // Locked: still opens the window (that's where the owner unlocks), while values are refused.
    p.owner.call(Request::Lock).await.unwrap();
    let r = nm(&p.peer, json!({"type":"search","id":"s","query":""})).await;
    assert_eq!(code_of(&r), "locked", "{r}");
    p.rig.clock.advance(pvault_daemon::nm::OPEN_APP_INTERVAL);
    let r = nm(&p.peer, json!({"type":"open_app","id":"o4"})).await;
    assert_eq!(r, json!({"type":"ok","id":"o4"}));
    assert_eq!(hooks.settled(3).await, 3);

    // The log names the browser and the pairing, nothing else.
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("nm: open_app"))
        .collect();
    assert!(lines.len() >= 3, "{lines:?}");
    for l in &lines {
        let tail = l.split("nm: open_app").nth(1).unwrap();
        assert!(
            tail.starts_with(" from \"Edge on Windows\" (") && tail.ends_with(')'),
            "{l}"
        );
        assert!(!l.contains(MP) && !l.contains(PASSWORD), "{l}");
    }
}

// --- Phase 6: rotation_pending_open (docs/PHASE6-IPC.md §3) -------------------------------------

/// The desktop's "Open" for `item` at plan `step`, and its `rotation_open` push to `ev`'s peer.
async fn open_on_desktop(
    owner: &IpcClient,
    ev: &mut tokio::sync::broadcast::Receiver<Event>,
    item: &str,
    step: Option<u32>,
) {
    owner
        .call(Request::RotationOpen {
            vault_id: None,
            item_id: item.to_owned(),
            step,
        })
        .await
        .unwrap();
    wait_for(ev, |e| matches!(e, Event::RotationOpen { .. })).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p6_rotation_pending_open_is_taken_once() {
    let p = signed_up_and_paired().await;
    let (a, owner, vault) = (&p.peer, &p.owner, p.vault.clone());
    let shop = create(
        owner,
        &vault,
        login(
            "Shop",
            "https://shop.example.test/login",
            PASSWORD,
            None,
            false,
        ),
    )
    .await;
    flag(owner, &shop).await;
    let plain_site = create(
        owner,
        &vault,
        login("Plain", "https://plain.test/login", PASSWORD, None, false),
    )
    .await;
    let mut no_url = login("No site", "https://x.test/", PASSWORD, None, false);
    no_url.url_entries = Some(vec![]);
    let no_url = create(owner, &vault, no_url).await;
    let pending = json!({"type": "rotation_pending_open", "id": 7});

    // Unauthenticated: refused.
    let stranger = peer(&p.rig.paths).await;
    hello(&stranger).await;
    let r = nm(&stranger, pending.clone()).await;
    assert_eq!(code_of(&r), "not_authenticated", "{r}");

    // Nothing pending.
    let r = nm(a, pending.clone()).await;
    assert_eq!(r, json!({"type": "result", "id": 7, "result": null}));

    // "Open" at the well-known step: that https URL on the item's own host, once.
    let mut ev = a.events();
    open_on_desktop(owner, &mut ev, &shop, Some(0)).await;
    let r = nm(a, pending.clone()).await;
    assert_eq!(
        r,
        json!({"type": "result", "id": 7, "result": {
            "vault_id": vault,
            "item_id": shop,
            "url": "https://shop.example.test/.well-known/change-password",
        }})
    );
    assert!(!r.to_string().contains(PASSWORD) && !r.to_string().contains(USER));
    let r = nm(a, pending.clone()).await;
    assert!(r["result"].is_null(), "taken: {r}");
    // rotation_current on the opened tab still prefers the desktop's target.
    let cur = nm(
        a,
        json!({"type": "rotation_current", "id": 1,
               "url": "https://shop.example.test/.well-known/change-password"}),
    )
    .await;
    assert_eq!(cur["result"]["item_id"], shop, "{cur}");

    // The heuristics step of a subdomain: its registrable domain's root.
    open_on_desktop(owner, &mut ev, &shop, Some(1)).await;
    let r = nm(a, pending.clone()).await;
    assert_eq!(r["result"]["url"], "https://example.test/", "{r}");

    // The learned change URL (step 0 once learned).
    let r = nm(
        a,
        json!({"type": "rotation_learn_url", "id": 1, "vault_id": vault, "item_id": shop,
               "url": "https://shop.example.test/settings/pw"}),
    )
    .await;
    assert_eq!(r["result"]["other_host"], false, "{r}");
    open_on_desktop(owner, &mut ev, &shop, Some(0)).await;
    let r = nm(a, pending.clone()).await;
    assert_eq!(
        r["result"]["url"], "https://shop.example.test/settings/pw",
        "{r}"
    );

    // Fallback: heuristics without a root URL, no step, a step past the plan → the item's site.
    for step in [Some(1), None, Some(99)] {
        open_on_desktop(owner, &mut ev, &plain_site, step).await;
        let r = nm(a, pending.clone()).await;
        assert_eq!(r["result"]["item_id"], plain_site, "{r}");
        assert_eq!(r["result"]["url"], "https://plain.test/", "{step:?}: {r}");
    }

    // No site at all: the target, with `url: null`.
    open_on_desktop(owner, &mut ev, &no_url, Some(0)).await;
    let r = nm(a, pending.clone()).await;
    assert_eq!(r["result"]["item_id"], no_url, "{r}");
    assert!(r["result"]["url"].is_null(), "{r}");

    // Locked: refused like the other rotation kinds.
    open_on_desktop(owner, &mut ev, &shop, Some(0)).await;
    owner.call(Request::Lock).await.unwrap();
    let r = nm(a, pending.clone()).await;
    assert_eq!(code_of(&r), "locked", "{r}");
}

// --- Phase 6: rotation_set_generator_policy (docs/PHASE6-IPC.md §3) -----------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p6_rotation_set_generator_policy_from_the_panel() {
    let (p, ext, dk, pid) = signed_up_and_paired_hibp().await;
    let (a, owner, vault) = (&p.peer, &p.owner, p.vault.clone());
    let shop = create(
        owner,
        &vault,
        login(
            "Shop",
            "https://shop.example.test/login",
            PASSWORD,
            None,
            false,
        ),
    )
    .await;
    flag(owner, &shop).await;
    const PAGE: &str = "https://shop.example.test/account/password";
    let alnum = json!({"required": [
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"
    ]});
    let set = |policy: Value| {
        json!({"type": "rotation_set_generator_policy", "id": 3, "vault_id": vault,
               "item_id": shop, "policy": policy})
    };
    let ids = json!({"vault_id": vault, "item_id": shop});
    let with = |kind: &str, extra: Value| {
        let mut v = ids.clone();
        v["type"] = kind.into();
        v["id"] = 1.into();
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };

    // Unauthenticated: refused.
    let stranger = peer(&p.rig.paths).await;
    hello(&stranger).await;
    let r = nm(&stranger, set(alnum.clone())).await;
    assert_eq!(code_of(&r), "not_authenticated", "{r}");

    // Not started yet: refused.
    let r = nm(a, set(alnum.clone())).await;
    assert_eq!(code_of(&r), "not_started_here", "{r}");
    let s = nm(a, with("rotation_start", json!({}))).await;
    assert!(s["result"]["attempt_id"].is_string(), "{s}");

    // Another connection of the same browser didn't start it: refused.
    let a2 = peer(&p.rig.paths).await;
    assert_eq!(hello(&a2).await, dk);
    let (_, done) = auth(&a2, &ext, &dk, &pid).await;
    assert_eq!(done["type"], "authenticated", "{done}");
    let r = nm(&a2, set(alnum.clone())).await;
    assert_eq!(code_of(&r), "not_started_here", "{r}");
    // Lead decision 5: the desktop's open target for this item (what `rotation_current` offers this
    // connection) is enough, on any paired connection; another item's target is not.
    let other = create(
        owner,
        &vault,
        login(
            "Other",
            "https://other.example.test/login",
            PASSWORD,
            None,
            false,
        ),
    )
    .await;
    let mut ev = a2.events();
    open_on_desktop(owner, &mut ev, &other, Some(0)).await;
    let r = nm(&a2, set(alnum.clone())).await;
    assert_eq!(
        code_of(&r),
        "not_started_here",
        "another item's target: {r}"
    );
    open_on_desktop(owner, &mut ev, &shop, Some(0)).await;
    let r = nm(&a2, set(json!({"max_length": 16}))).await;
    assert_eq!(r, json!({"type": "ok", "id": 3}), "the open target");
    let r = nm(&a2, set(Value::Null)).await;
    assert_eq!(r, json!({"type": "ok", "id": 3}));
    // The target ends (another one replaces it): refused again on a2, still fine on `a`.
    open_on_desktop(owner, &mut ev, &other, Some(0)).await;
    let r = nm(&a2, set(alnum.clone())).await;
    assert_eq!(code_of(&r), "not_started_here", "{r}");

    // Invalid maps (core refuses them), and a missing `policy`: bad_request, nothing stored.
    for bad in [
        json!("alphanumeric"),
        json!({"max_length": 8}),
        json!({"required": ["é"]}),
        json!({"max_consecutive": 0}),
        json!({"max_len": 16}),
    ] {
        let r = nm(a, set(bad.clone())).await;
        assert_eq!(code_of(&r), "bad_request", "{bad}: {r}");
    }
    let mut missing = set(Value::Null);
    missing.as_object_mut().unwrap().remove("policy");
    assert_eq!(code_of(&nm(a, missing).await), "bad_request");

    // Both panel presets: stored as the item override, which the generator then uses.
    let r = nm(a, set(json!({"max_length": 16}))).await;
    assert_eq!(r, json!({"type": "ok", "id": 3}));
    // `null` clears it.
    let r = nm(a, set(Value::Null)).await;
    assert_eq!(r, json!({"type": "ok", "id": 3}));
    let r = nm(a, set(alnum.clone())).await;
    assert_eq!(r, json!({"type": "ok", "id": 3}));
    assert!(!r.to_string().contains(PASSWORD));
    let g = nm(a, with("rotation_generate", json!({"url": PAGE}))).await;
    assert_eq!(g["result"]["policy_source"], "item_override", "{g}");
    assert_eq!(g["result"]["override_status"], "valid", "{g}");
}

// --- the account theme ---------------------------------------------------------------------------

async fn status_theme(c: &IpcClient) -> Option<String> {
    let Reply::Status(s) = c.call(Request::Status).await.unwrap() else {
        panic!()
    };
    s.theme
}

/// `status.theme`, `set_theme` from the paired extension and `SetTheme` from the owner window: the
/// vault, the cache file and `StateChanged` follow; unknown ids, other connections and a locked
/// vault are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn theme_status_set_theme_and_cache() {
    let p = signed_up_and_paired().await;
    let (owner, peer) = (p.owner.clone(), &p.peer);
    let cache = p.rig.paths.data_dir.join("theme");
    let st = nm(peer, json!({"type":"status","id":1})).await;
    assert_eq!(st["theme"], "graphite", "{st}");
    assert_eq!(status_theme(&owner).await.as_deref(), Some("graphite"));

    // The paired extension: an unknown id, a missing one, then Signal (and once more: unchanged).
    let r = nm(peer, json!({"type":"set_theme","id":2,"theme":"solarized"})).await;
    assert_eq!(code_of(&r), "unknown_value");
    let r = nm(peer, json!({"type":"set_theme","id":3})).await;
    assert_eq!(code_of(&r), "bad_request");
    let mut ev = owner.events();
    let r = nm(peer, json!({"type":"set_theme","id":4,"theme":"signal"})).await;
    assert_eq!(r, json!({"type":"set_theme","id":4,"changed":true}));
    wait_for(
        &mut ev,
        |e| matches!(e, Event::StateChanged(s) if s.theme.as_deref() == Some("signal")),
    )
    .await;
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), "signal");
    assert_eq!(status_theme(&owner).await.as_deref(), Some("signal"));
    let st = nm(peer, json!({"type":"status","id":5})).await;
    assert_eq!(st["theme"], "signal");
    let r = nm(peer, json!({"type":"set_theme","id":6,"theme":"signal"})).await;
    assert_eq!(r["changed"], false, "{r}");
    // Kreatura (2026-11-25) is a known id too; then back to Signal for the steps below.
    let r = nm(peer, json!({"type":"set_theme","id":60,"theme":"kreatura"})).await;
    assert_eq!(r, json!({"type":"set_theme","id":60,"changed":true}));
    wait_for(
        &mut ev,
        |e| matches!(e, Event::StateChanged(s) if s.theme.as_deref() == Some("kreatura")),
    )
    .await;
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), "kreatura");
    let st = nm(peer, json!({"type":"status","id":61})).await;
    assert_eq!(st["theme"], "kreatura");
    let r = nm(peer, json!({"type":"set_theme","id":62,"theme":"Kreatura"})).await;
    assert_eq!(code_of(&r), "unknown_value");
    let r = nm(peer, json!({"type":"set_theme","id":63,"theme":"signal"})).await;
    assert_eq!(r["changed"], true, "{r}");
    wait_for(
        &mut ev,
        |e| matches!(e, Event::StateChanged(s) if s.theme.as_deref() == Some("signal")),
    )
    .await;

    // The owner window: unknown id refused; graphite back; another connection may not.
    let e = owner
        .call(Request::SetTheme {
            theme: "Signal".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(e, ClientError::Daemon(ref e) if e.code == ErrorCode::BadRequest),
        "{e:?}"
    );
    let other = IpcClient::connect(&p.rig.paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    let e = other
        .call(Request::SetTheme {
            theme: "graphite".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(e, ClientError::Daemon(ref e) if e.code == ErrorCode::Unauthorized),
        "{e:?}"
    );
    assert_eq!(status_theme(&other).await.as_deref(), Some("signal"));
    owner
        .call(Request::SetTheme {
            theme: "graphite".into(),
        })
        .await
        .unwrap();
    assert_eq!(status_theme(&other).await.as_deref(), Some("graphite"));
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), "graphite");

    // Signal again, then locked: the status keeps it (the cache), and nothing can change it.
    owner
        .call(Request::SetTheme {
            theme: "signal".into(),
        })
        .await
        .unwrap();
    owner.call(Request::Lock).await.unwrap();
    assert_eq!(status_theme(&other).await.as_deref(), Some("signal"));
    let st = nm(peer, json!({"type":"status","id":7})).await;
    assert_ne!(st["state"], "unlocked", "{st}");
    assert_eq!(st["theme"], "signal", "{st}");
    let r = nm(peer, json!({"type":"set_theme","id":8,"theme":"graphite"})).await;
    assert_eq!(code_of(&r), "locked");
    let e = owner
        .call(Request::SetTheme {
            theme: "graphite".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(e, ClientError::Daemon(ref e) if e.code == ErrorCode::Locked),
        "{e:?}"
    );
}

/// Every status a client sees while locking and unlocking carries the theme (the cache, then the
/// vault's): a `StateChanged` without one was drawn as graphite for a moment (owner report
/// 2026-11-19: with Signal, the window flashed graphite between Enter and the vault).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn theme_never_missing_through_lock_and_unlock() {
    let p = signed_up_and_paired().await;
    let owner = p.owner.clone();
    owner
        .call(Request::SetTheme {
            theme: "signal".into(),
        })
        .await
        .unwrap();
    let mut ev = owner.events();
    owner.call(Request::Lock).await.unwrap();
    assert_eq!(status_theme(&owner).await.as_deref(), Some("signal"));
    owner
        .call(Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy(MP),
        })
        .await
        .unwrap();
    assert_eq!(status_theme(&owner).await.as_deref(), Some("signal"));
    // The client's event stream may coalesce states; every one it delivers must carry the theme.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match ev.recv().await {
                Ok(Event::StateChanged(s)) => {
                    assert_eq!(s.theme.as_deref(), Some("signal"), "{:?}", s.state);
                    if s.state == SessionState::Unlocked {
                        return;
                    }
                }
                Ok(_) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
    })
    .await
    .expect("unlocked in time");
}

/// A daemon starts with the cached theme; the cache is untrusted (only an exact id counts).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn theme_cache_is_read_at_start_and_parsed() {
    trust_ca();
    for (cached, want) in [
        (&b"signal"[..], "signal"),
        (b"signal\n", "signal"),
        (b"kreatura", "kreatura"),
        (b"Signal", "graphite"),
        (b"solarized", "graphite"),
        (b"\xff\xfe", "graphite"),
        (&[b's'; 4096][..], "graphite"),
        (&[b' '; 33][..], "graphite"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let srv_dir = tmp.path().join("server");
        std::fs::create_dir(&srv_dir).unwrap();
        std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let server = DevServer::start(&srv_dir, None).await;
        let dir = tmp.path().join("a");
        let data = dir.join(".local/share/pvault");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("theme"), cached).unwrap();
        let rig = start(&dir, &server, Arc::new(SyntheticKeys::default())).await;
        assert_eq!(rig.paths.data_dir, data, "the data dir the daemon reads");
        let c = IpcClient::connect(&rig.paths.socket(), ClientKind::Cli)
            .await
            .unwrap();
        assert_eq!(status_theme(&c).await.as_deref(), Some(want), "{cached:?}");
    }
}

/// Signing this device out takes the theme with the account: the cache file goes and the status
/// is back to the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn theme_cache_goes_with_a_sign_out() {
    let p = signed_up_and_paired().await;
    let owner = p.owner.clone();
    let cache = p.rig.paths.data_dir.join("theme");
    owner
        .call(Request::SetTheme {
            theme: "signal".into(),
        })
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), "signal");
    owner.call(Request::SignOutThisDevice).await.unwrap();
    assert!(!cache.exists(), "the cache is deleted");
    let other = IpcClient::connect(&p.rig.paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    let Reply::Status(s) = other.call(Request::Status).await.unwrap() else {
        panic!()
    };
    assert_eq!(s.state, SessionState::NoAccount);
    assert_eq!(s.theme.as_deref(), Some("graphite"));
}

// --- item icons ----------------------------------------------------------------------------------

/// A 16×16 opaque PNG of one colour (a favicon as the browser's cache hands it out).
fn favicon(r: u8) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, 16, 16);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        let px: Vec<u8> = (0..16 * 16).flat_map(|_| [r, 40, 80, 255]).collect();
        w.write_image_data(&px).unwrap();
    }
    out
}

fn set_icon(id: u64, vault: &str, item: &str, page: &str, png: &[u8]) -> Value {
    json!({
        "type": "set_item_icon", "id": id, "vault_id": vault, "item_id": item,
        "page_url": page, "png": encode_b64url(png),
    })
}

async fn summary_icon(owner: &IpcClient, item: &str) -> Option<String> {
    let Reply::Items(list) = owner
        .call(Request::ListItems {
            filter: Default::default(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    list.into_iter().find(|i| i.id == item).unwrap().icon
}

/// Item icons through the paired extension (`set_item_icon`, `item_icons`) and the owner window
/// (`ItemIcons`, `RemoveItemIcon`): the host rule, the size bound before decoding, the PNG check,
/// the 30-day no-op, the per-connection rate limit, refusals logged by code only (no host), and
/// everything refused while locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn item_icons_set_list_remove_rate_limit_and_lock() {
    let logs = capture_logs();
    let p = signed_up_and_paired().await;
    let (owner, peer, vault) = (p.owner.clone(), &p.peer, p.vault.clone());
    let mail = create(
        &owner,
        &vault,
        login("Mail", "https://mail.icons.test", PASSWORD, None, false),
    )
    .await;
    let bank = create(
        &owner,
        &vault,
        login("Bank", "https://bank.icons.test", BANK_PW, None, true),
    )
    .await;
    let wiki = create(
        &owner,
        &vault,
        login("Wiki", "https://wiki.icons.test", PASSWORD, None, false),
    )
    .await;
    assert_eq!(summary_icon(&owner, &mail).await, None);

    // Written once; the same again within the minute is refused by the rate limit, which is
    // checked before the PNG is decoded.
    let r = nm(
        peer,
        set_icon(
            1,
            &vault,
            &mail,
            "https://mail.icons.test/inbox?x=1",
            &favicon(200),
        ),
    )
    .await;
    assert_eq!(r, json!({"type":"result","id":1,"result":{"written":true}}));
    let r = nm(
        peer,
        set_icon(2, &vault, &mail, "https://mail.icons.test/", &favicon(10)),
    )
    .await;
    assert_eq!(code_of(&r), "icon_rate_limited");
    let key = summary_icon(&owner, &mail).await.expect("a key");
    assert_eq!(key.len(), 64);

    // A sensitive item takes one too, with no prompt.
    let prompts = p.ui.reauths.load(Ordering::SeqCst) + p.ui.verify_prompts.lock().unwrap().len();
    let r = nm(
        peer,
        set_icon(
            3,
            &vault,
            &bank,
            "https://bank.icons.test/login",
            &favicon(30),
        ),
    )
    .await;
    assert_eq!(r["result"]["written"], true, "{r}");
    assert_eq!(
        p.ui.reauths.load(Ordering::SeqCst) + p.ui.verify_prompts.lock().unwrap().len(),
        prompts
    );

    // Refusals: another host, http, not a PNG, too large before decoding, unknown and
    // mismatched ids, missing fields.
    let r = nm(
        peer,
        set_icon(4, &vault, &wiki, "https://evil-icons.test/", &favicon(1)),
    )
    .await;
    assert_eq!(code_of(&r), "icon_host_mismatch");
    let r = nm(
        peer,
        set_icon(5, &vault, &wiki, "http://wiki.icons.test/", &favicon(1)),
    )
    .await;
    assert_eq!(code_of(&r), "icon_not_https");
    let r = nm(
        peer,
        set_icon(6, &vault, &wiki, "https://wiki.icons.test/", b"GIF89a"),
    )
    .await;
    assert_eq!(code_of(&r), "icon_not_png");
    let big = "A".repeat(pvault_daemon::nm::MAX_ICON_B64 + 4);
    let mut m = set_icon(7, &vault, &mail, "https://mail.icons.test/", b"");
    m["png"] = json!(big);
    assert_eq!(code_of(&nm(peer, m).await), "icon_too_large");
    let r = nm(
        peer,
        set_icon(8, &vault, &vault, "https://mail.icons.test/", &favicon(1)),
    )
    .await;
    assert_eq!(code_of(&r), "unknown_item");
    let r = nm(
        peer,
        json!({"type":"set_item_icon","id":9,"vault_id":vault,"item_id":mail}),
    )
    .await;
    assert_eq!(code_of(&r), "bad_request");

    // Pixels: the owner window (any list connection) and the paired extension.
    let refs = vec![
        pvault_native::ipc::ItemRef {
            vault: vault.clone(),
            id: mail.clone(),
        },
        pvault_native::ipc::ItemRef {
            vault: vault.clone(),
            id: bank.clone(),
        },
    ];
    let Reply::ItemIcons(icons) = owner
        .call(Request::ItemIcons {
            items: refs.clone(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(icons.len(), 2);
    let m = icons.iter().find(|i| i.id == mail).unwrap();
    assert_eq!(m.key, key);
    assert_eq!((m.width, m.height), (64, 64));
    assert_eq!(&m.rgba.as_bytes()[..4], &[200, 40, 80, 255]);
    let too_many = vec![refs[0].clone(); pvault_native::ipc::MAX_ICON_BATCH + 1];
    let e = owner
        .call(Request::ItemIcons { items: too_many })
        .await
        .unwrap_err();
    assert!(
        matches!(e, ClientError::Daemon(ref e) if e.code == ErrorCode::BadRequest),
        "{e:?}"
    );
    let r = nm(
        peer,
        json!({"type":"item_icons","id":10,"items":[
            {"vault_id": vault, "item_id": mail},
            {"vault_id": vault, "item_id": "AAAAAAAAAAAAAAAAAAAAAA"},
        ]}),
    )
    .await;
    let list = r["result"]["icons"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{r}");
    assert_eq!(list[0]["item_id"], mail);
    assert_eq!(b(&list[0]["rgba"]).len(), 64 * 64 * 4);
    assert_eq!(
        (list[0]["width"].as_u64(), list[0]["height"].as_u64()),
        (Some(64), Some(64))
    );
    let many: Vec<Value> = (0..41)
        .map(|_| json!({"vault_id": vault, "item_id": mail}))
        .collect();
    let r = nm(peer, json!({"type":"item_icons","id":11,"items":many})).await;
    assert_eq!(code_of(&r), "bad_request");

    // Remove (the editor's "Remove icon"), then a new write within the minute is rate limited.
    owner
        .call(Request::RemoveItemIcon { item: mail.clone() })
        .await
        .unwrap();
    assert_eq!(summary_icon(&owner, &mail).await, None);
    owner
        .call(Request::RemoveItemIcon { item: mail.clone() })
        .await
        .unwrap();
    let r = nm(
        peer,
        set_icon(12, &vault, &mail, "https://mail.icons.test/", &favicon(77)),
    )
    .await;
    assert_eq!(code_of(&r), "icon_rate_limited");
    // Even garbage is refused by the limit first: nothing is decoded within the minute.
    let r = nm(
        peer,
        set_icon(13, &vault, &mail, "https://mail.icons.test/", b"GIF89a"),
    )
    .await;
    assert_eq!(code_of(&r), "icon_rate_limited");

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("set_item_icon refused icon_host_mismatch"),
        "{text}"
    );
    assert!(text.contains("set_item_icon refused icon_rate_limited"));
    assert!(!text.contains("icons.test"), "a host in the log");

    // Locked: both refused.
    owner.call(Request::Lock).await.unwrap();
    let r = nm(
        peer,
        set_icon(14, &vault, &bank, "https://bank.icons.test/", &favicon(5)),
    )
    .await;
    assert_eq!(code_of(&r), "locked");
    let r = nm(
        peer,
        json!({"type":"item_icons","id":15,"items":[{"vault_id":vault,"item_id":mail}]}),
    )
    .await;
    assert_eq!(code_of(&r), "locked");
}

// --- F2: field corrections (form-fill §10.6) ------------------------------------------------------

fn anchor_json() -> Value {
    json!({"label":"numer klienta","ordinal":0,"count":2,"input_type":"text","intent":"login","name":"nik","id":""})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f2_field_corrections_add_list_remove() {
    let p = signed_up_and_paired().await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    // A D24 sensitive login: teaching never prompts.
    let bank = create(
        owner,
        &vault,
        login("Bank", "https://bank.test/", BANK_PW, None, true),
    )
    .await;
    let sib = create(
        owner,
        &vault,
        login("Sib", "https://www.sib.test/", PASSWORD, None, false),
    )
    .await;
    let teach = |id: u64, item: &str, url: &str, kind: &str| json!({"type":"add_field_correction","id":id,"vault_id":vault,"item_id":item,"url":url,"top_url":null,"anchor":anchor_json(),"kind":kind});
    let reauths = ui.reauths.load(Ordering::SeqCst);
    let r = nm(a, teach(1, &bank, "https://bank.test/login", "username")).await;
    assert_eq!(r["type"], "ok", "{r}");
    assert_eq!(
        ui.reauths.load(Ordering::SeqCst),
        reauths,
        "no prompt (D24 too)"
    );

    // Match rows carry it on that host only.
    let m = nm(
        a,
        json!({"type":"match","id":2,"url":"https://bank.test/login"}),
    )
    .await;
    let fc = &m["result"]["matches"][0]["field_corrections"];
    assert_eq!(fc[0]["kind"], "username", "{m}");
    assert_eq!(fc[0]["field"]["label"], "numer klienta");
    let cid = fc[0]["id"].as_str().unwrap().to_owned();

    // Re-teaching the same field replaces; the item view lists it.
    assert_eq!(
        nm(a, teach(3, &bank, "https://bank.test/login", "ignore")).await["type"],
        "ok"
    );
    let v = owner_item(owner, &bank).await;
    assert_eq!(v.field_corrections.len(), 1);
    assert_eq!(v.field_corrections[0].kind, "ignore");
    assert_eq!(v.field_corrections[0].host, "bank.test");
    assert_eq!(
        v.field_corrections[0].id, cid,
        "same element replaced in place"
    );

    // Refusals by code.
    assert_eq!(
        code_of(&nm(a, teach(4, &bank, "http://bank.test/login", "otp")).await),
        "not_https"
    );
    assert_eq!(
        code_of(&nm(a, teach(5, &sib, "https://login.sib.test/", "otp")).await),
        "no_match",
        "a sibling is not a match"
    );
    assert_eq!(
        code_of(&nm(a, teach(6, &bank, "https://bank.test/login", "password")).await),
        "bad_anchor"
    );
    let mut bad = teach(7, &bank, "https://bank.test/login", "otp");
    bad["anchor"]["count"] = json!(0);
    assert_eq!(code_of(&nm(a, bad).await), "bad_anchor");

    // Remove.
    let r = nm(
        a,
        json!({"type":"remove_field_correction","id":8,"vault_id":vault,"item_id":bank,"correction_id":cid}),
    )
    .await;
    assert_eq!(r["type"], "ok", "{r}");
    assert!(owner_item(owner, &bank).await.field_corrections.is_empty());
    let m = nm(
        a,
        json!({"type":"match","id":9,"url":"https://bank.test/login"}),
    )
    .await;
    assert!(
        m["result"]["matches"][0].get("field_corrections").is_none(),
        "{m}"
    );

    // 10 writes a minute per connection (2 used above).
    let mut last = Value::Null;
    for n in 0..9u64 {
        let mut t = teach(10 + n, &bank, "https://bank.test/login", "otp");
        t["anchor"]["ordinal"] = json!(n % 2);
        t["anchor"]["label"] = json!(format!("pole {n}"));
        last = nm(a, t).await;
    }
    assert_eq!(code_of(&last), "rate_limited", "{last}");
}

// --- F3 identities (form-fill.md §11.8) -----------------------------------------------------------

fn identity(title: &str, sensitive: bool) -> ItemDraft {
    use pvault_native::ipc::kinds as k;
    ItemDraft {
        kind: k::IDENTITY.into(),
        title: title.into(),
        fields: vec![
            field("Given name", k::ID_GIVEN_NAME, "Jan"),
            field("Family name", k::ID_FAMILY_NAME, "Kowalski"),
            field("E-mail", k::ID_EMAIL, "jan@example.test"),
            field("Phone", k::ID_PHONE, "+48 600 100 200"),
            field("Street", k::ID_ADDRESS_LINE1, "ul. Marszałkowska 10/5"),
            field("City", k::ID_CITY, "Warszawa"),
            field("Postcode", k::ID_POSTAL_CODE, "00-950"),
            field("Country", k::ID_COUNTRY, "PL"),
            field("PESEL", k::ID_NATIONAL_ID, "90010112345"),
        ],
        sensitive: Some(sensitive),
        ..ItemDraft::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f3_identity_kinds() {
    let p = signed_up_and_paired_with(Arc::new(FakeTpm)).await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let jan = create(owner, &vault, identity("Jan", false)).await;
    let secret_one = create(owner, &vault, identity("Hidden", true)).await;

    // Rows: no secret values; the sensitive identity shows no city or kinds.
    let r = nm(
        a,
        json!({"type":"identities","id":1,"url":"https://shop.test/checkout","top_url":null}),
    )
    .await;
    let rows = r["result"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{r}");
    let row = rows.iter().find(|x| x["item_id"] == jan.as_str()).unwrap();
    assert_eq!(row["city"], "Warszawa");
    assert!(row["kinds"].as_array().unwrap().contains(&json!("street")));
    assert!(!r.to_string().contains("90010112345"));
    let hidden = rows
        .iter()
        .find(|x| x["item_id"] == secret_one.as_str())
        .unwrap();
    assert_eq!(hidden["sensitive"], true);
    assert!(hidden["city"].is_null());
    // http pages get nothing (§11.6).
    let r = nm(
        a,
        json!({"type":"identities","id":2,"url":"http://shop.test/","top_url":null}),
    )
    .await;
    assert_eq!(code_of(&r), "not_https");

    // Values: never an ID number.
    let v = nm(
        a,
        json!({"type":"identity_values","id":3,"vault_id":vault,"item_id":jan,"url":"https://shop.test/","top_url":null}),
    )
    .await;
    assert_eq!(v["result"]["line1"], "ul. Marszałkowska 10/5", "{v}");
    assert_eq!(v["result"]["phones"][0], "+48 600 100 200");
    assert!(!v.to_string().contains("90010112345"), "§11.3");
    // D24: the sensitive identity's values only after the master password.
    ui.reauth.store(false, Ordering::SeqCst);
    let sv = json!({"type":"identity_values","id":4,"vault_id":vault,"item_id":secret_one,"url":"https://shop.test/","top_url":null});
    assert_eq!(code_of(&nm(a, sv.clone()).await), "reauth_required");
    ui.reauth.store(true, Ordering::SeqCst);
    assert_eq!(nm(a, sv).await["result"]["city"], "Warszawa");

    // An ID number: a user verification every time (no quick unlock here → the master password).
    let idv = json!({"type":"identity_id_value","id":5,"vault_id":vault,"item_id":jan,"url":"https://gov.test/","top_url":null,"field":"national_id"});
    let from = script(ui, vec![with_mp()]);
    assert_eq!(nm(a, idv.clone()).await["result"]["value"], "90010112345");
    assert_eq!(verifies(ui, from).len(), 1, "one verify prompt");
    let from = script(ui, vec![with_mp()]);
    assert_eq!(nm(a, idv.clone()).await["result"]["value"], "90010112345");
    assert_eq!(verifies(ui, from).len(), 1, "again for the second value");
    script(ui, vec![]);
    ui.reauth.store(false, Ordering::SeqCst);
    assert_eq!(
        code_of(&nm(a, idv).await),
        "reauth_required",
        "a refused prompt"
    );
    ui.reauth.store(true, Ordering::SeqCst);
    let r = nm(
        a,
        json!({"type":"identity_id_value","id":6,"vault_id":vault,"item_id":jan,"url":"https://gov.test/","field":"given_name"}),
    )
    .await;
    assert_eq!(code_of(&r), "bad_field");

    // Save offers: same address + a new phone → update; a stranger → new.
    let cap = json!({"given_name":"Jan","family_name":"Kowalski","email":"jan@example.test","phone":"+48 700 000 000","line1":"Marszałkowska 10 m. 5","city":"Warszawa","postal_code":"00-950","country":"PL"});
    let o = nm(
        a,
        json!({"type":"identity_save_offer","id":7,"url":"https://shop.test/","captured":cap}),
    )
    .await;
    assert_eq!(o["result"]["kind"], "update", "{o}");
    let upd = &o["result"]["update"];
    let target = upd["item_id"].as_str().unwrap().to_owned();
    assert_eq!(upd["changes"][0]["key"], "phone");
    if target == secret_one {
        assert!(
            upd["changes"][0]["old"].is_null(),
            "no old values of a sensitive identity"
        );
    }
    let r = nm(
        a,
        json!({"type":"update_identity","id":8,"vault_id":vault,"item_id":jan,"url":"https://shop.test/","captured":cap,"accepted":["phone"]}),
    )
    .await;
    assert_eq!(r["type"], "ok", "{r}");
    let v = nm(
        a,
        json!({"type":"identity_values","id":9,"vault_id":vault,"item_id":jan,"url":"https://shop.test/"}),
    )
    .await;
    assert_eq!(v["result"]["phones"].as_array().unwrap().len(), 2);
    let stranger = json!({"given_name":"Ewa","family_name":"Nowak","line1":"Długa 3","city":"Kraków","postal_code":"31-042","country":"PL"});
    let o = nm(
        a,
        json!({"type":"identity_save_offer","id":10,"url":"https://shop.test/","captured":stranger}),
    )
    .await;
    assert_eq!(o["result"]["kind"], "new");
    assert_eq!(o["result"]["new_title"], "Ewa Nowak");
    let s = nm(
        a,
        json!({"type":"save_identity","id":11,"url":"https://shop.test/","captured":stranger}),
    )
    .await;
    assert_eq!(s["result"]["vault_id"], vault.as_str(), "{s}");
    let r = nm(
        a,
        json!({"type":"identities","id":12,"url":"https://shop.test/"}),
    )
    .await;
    assert_eq!(r["result"].as_array().unwrap().len(), 3);
    // A capture with no address is refused.
    let s = nm(
        a,
        json!({"type":"save_identity","id":13,"url":"https://shop.test/","captured":{"given_name":"X"}}),
    )
    .await;
    assert_eq!(code_of(&s), "no_address");
}

// --- F5 form recipes (form-fill.md §14.4) ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f5_recipe_kinds() {
    let p = signed_up_and_paired_with(Arc::new(FakeTpm)).await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let jan = create(owner, &vault, identity("Jan", false)).await;
    let hidden = create(owner, &vault, identity("Hidden", true)).await;
    let page = "https://parcel.test/send";
    let record = json!({"groups":[{"form":true,"headings":["Paczka"],"fields":[
        {"input_type":"text","label":"Kod paczkomatu","label_source":"label_for","visible":true,"name":"locker"},
        {"input_type":"text","label":"Miasto","label_source":"label_for","visible":true,"name":"city"},
        {"input_type":"password","label":"Hasło","label_source":"label_for","visible":true}]}],"buttons":[]});
    let values = json!([
        {"group":0,"field":0,"value":"WAW01A"},
        {"group":0,"field":1,"value":"Warszawa"},
    ]);

    // Which saved item a value came from: the identity's city; never the sensitive one.
    let r = nm(
        a,
        json!({"type":"recipe_links","id":1,"url":page,"top_url":null,"form":{"record":record,"values":values}}),
    )
    .await;
    let links = r["result"].as_array().unwrap();
    assert!(links[0].is_null(), "{r}");
    assert_eq!(links[1]["item_id"], jan.as_str());
    assert_eq!(links[1]["field"], "city");
    assert!(!r.to_string().contains(&hidden));

    let anchor = |label: &str, ordinal: u32| json!({"label":label,"ordinal":ordinal,"count":3,"input_type":"text","intent":"unknown","name":"","id":""});
    let link = |item: &str| json!({"link":{"vault_id":vault,"item_id":item,"field":"city"}});
    let save = |id: u32, url: &str, site_only: bool, fields: Value| {
        json!({"type":"save_recipe","id":id,"url":url,"top_url":null,
            "recipe":{"title":"Parcel","site_only":site_only,"fields":fields}})
    };
    let good = json!([
        {"field":anchor("kod paczkomatu",0),"value":{"text":"WAW01A"}},
        {"field":anchor("miasto",1),"value":link(&jan)},
    ]);
    for (url, fields, code) in [
        ("http://parcel.test/", good.clone(), "not_https"),
        (page, json!([]), "no_fields"),
        (
            page,
            json!([{"field":anchor("haslo",0),"value":{"text":"x"}}]),
            "bad_field",
        ),
        (
            page,
            json!([{"field":anchor("miasto",1),"value":link(&hidden)}]),
            "bad_link",
        ),
        (page, json!([{"nope":1}]), "malformed"),
    ] {
        assert_eq!(code_of(&nm(a, save(2, url, true, fields)).await), code);
    }
    let r = nm(a, save(3, page, true, good)).await;
    let recipe = r["result"]["item_id"].as_str().unwrap().to_owned();
    assert_eq!(r["result"]["vault_id"], vault.as_str());

    // Offered on its host only, without values.
    let list = |id: u32, url: &str| json!({"type":"recipes","id":id,"url":url,"top_url":null});
    let r = nm(a, list(4, page)).await;
    let row = &r["result"][0];
    assert_eq!(
        (&row["title"], &row["site"], &row["field_count"]),
        (&json!("Parcel"), &json!("parcel.test"), &json!(2)),
        "{r}"
    );
    assert!(!r.to_string().contains("WAW01A"));
    let r = nm(a, list(5, "https://other.test/")).await;
    assert_eq!(r["result"], json!([]));
    assert_eq!(
        code_of(&nm(a, list(6, "http://parcel.test/")).await),
        "not_https"
    );

    // Values, the link resolved; another host is refused.
    let get = |id: u32, url: &str| json!({"type":"recipe_values","id":id,"vault_id":vault,"item_id":recipe,"url":url,"top_url":null});
    let r = nm(a, get(7, page)).await;
    assert_eq!(r["result"][0]["text"], "WAW01A", "{r}");
    assert_eq!(r["result"][1]["identity"]["as"], "city");
    assert_eq!(r["result"][1]["identity"]["values"]["city"], "Warszawa");
    assert!(
        !r.to_string().contains("Marszałkowska"),
        "only what is linked"
    );
    let r = nm(a, get(8, "https://other.test/")).await;
    assert_eq!(code_of(&r), "origin_mismatch");

    // The daemon's view of the item: the literal concealed, the link in words.
    let Reply::Item(v) = owner
        .call(Request::GetItem {
            item: recipe.clone(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(v.summary.kind, "form_recipe");
    assert!(
        v.fields
            .iter()
            .all(|f| f.value.as_deref() != Some("WAW01A"))
    );

    // D24: a sensitive recipe's values only after the master password in the desktop prompt.
    let draft = ItemDraft {
        kind: v.summary.kind.clone(),
        title: v.summary.title.clone(),
        fields: v
            .fields
            .iter()
            .map(|f| FieldDraft {
                id: Some(f.id.clone()),
                keep: true,
                ..field(&f.label, &f.kind, "")
            })
            .collect(),
        sensitive: Some(true),
        ..ItemDraft::default()
    };
    owner
        .call(Request::UpdateItem {
            item: recipe.clone(),
            base_revision: v.summary.revision,
            draft,
        })
        .await
        .unwrap();
    ui.reauth.store(false, Ordering::SeqCst);
    assert_eq!(code_of(&nm(a, get(9, page)).await), "reauth_required");
    ui.reauth.store(true, Ordering::SeqCst);
    assert_eq!(nm(a, get(10, page)).await["result"][0]["text"], "WAW01A");

    // The linked identity goes to the trash: the row says so and fills nothing.
    owner
        .call(Request::TrashItem { item: jan.clone() })
        .await
        .unwrap();
    let r = nm(a, get(11, page)).await;
    assert_eq!(r["result"][1]["skip"], "link_gone", "{r}");
}

// --- D122 form fill templates (form-fill.md §16.5) ------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d122_templates() {
    use pvault_native::ipc::kinds as k;
    let p = signed_up_and_paired_with(Arc::new(FakeTpm)).await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let mut work = identity("Work", false);
    work.fields.extend([
        field("Customer number", k::CUSTOM_TEXT, "K-77"),
        field("Hasło", k::CUSTOM_TEXT, "DUMMY-own-password"),
        field("Note", k::CUSTOM_HIDDEN, "DUMMY-own-hidden"),
        field("", k::RECIPE_SITE, "https://WWW.shop.test/checkout"),
    ]);
    let work = create(owner, &vault, work).await;
    let home = create(owner, &vault, identity("Home", false)).await;
    let hidden = create(owner, &vault, identity("Hidden", true)).await;
    let anchor = json!({"label":"kod paczkomatu","ordinal":0,"count":2,"input_type":"text","intent":"unknown","name":"","id":""});
    let r = nm(
        a,
        json!({"type":"save_recipe","id":1,"url":"https://shop.test/send","top_url":null,
            "recipe":{"title":"Parcel","site_only":true,"fields":[{"field":anchor,"value":{"text":"WAW01A"}}]}}),
    )
    .await;
    let saved = r["result"]["item_id"].as_str().unwrap().to_owned();

    // One list, this site's first; labels and anchors, no values.
    let list = |id: u32, url: &str| json!({"type":"templates","id":id,"url":url,"top_url":null});
    let r = nm(a, list(2, "https://shop.test/x")).await;
    let rows = r["result"].as_array().unwrap();
    let titles: Vec<&str> = rows.iter().filter_map(|x| x["title"].as_str()).collect();
    assert_eq!(titles, ["Parcel", "Work", "Hidden", "Home"], "{r}");
    assert_eq!(rows[0]["saved"], true);
    assert_eq!(rows[0]["anchors"][0]["label"], "kod paczkomatu");
    assert_eq!(rows[1]["site"], "www.shop.test");
    assert_eq!(rows[1]["labels"], json!(["Customer number"]));
    assert_eq!(rows[1]["city"], "Warszawa");
    assert_eq!(
        (&rows[2]["labels"], &rows[2]["kinds"]),
        (&json!([]), &json!([]))
    );
    for secret in ["K-77", "DUMMY", "WAW01A", "Marszałkowska", "90010112345"] {
        assert!(!r.to_string().contains(secret), "{secret}");
    }
    // Another site: only what works everywhere, also in the older message.
    let r = nm(a, list(3, "https://other.test/")).await;
    assert_eq!(r["result"].as_array().unwrap().len(), 2, "{r}");
    let r = nm(
        a,
        json!({"type":"identities","id":4,"url":"https://other.test/","top_url":null}),
    )
    .await;
    assert_eq!(r["result"].as_array().unwrap().len(), 2, "{r}");
    assert_eq!(
        code_of(&nm(a, list(5, "http://shop.test/")).await),
        "not_https"
    );

    // Values: both kinds of fields, never an ID number, a password or a hidden field.
    let get = |id: u32, kind: &str, item: &str, url: &str| json!({"type":kind,"id":id,"vault_id":vault,"item_id":item,"url":url,"top_url":null});
    let v = nm(a, get(6, "template_values", &work, "https://shop.test/")).await;
    assert_eq!(v["result"]["values"]["city"], "Warszawa", "{v}");
    let own = v["result"]["own"].as_array().unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(
        (&own[0]["label"], &own[0]["text"]),
        (&json!("Customer number"), &json!("K-77"))
    );
    assert!(!v.to_string().contains("DUMMY") && !v.to_string().contains("90010112345"));
    let v = nm(a, get(7, "template_values", &saved, "https://shop.test/")).await;
    assert_eq!(v["result"]["rows"][0]["text"], "WAW01A", "{v}");
    // The site holds for every message that gives values out.
    for (item, kind) in [
        (&work, "template_values"),
        (&saved, "template_values"),
        (&work, "identity_values"),
    ] {
        let r = nm(a, get(8, kind, item, "https://other.test/")).await;
        assert_eq!(code_of(&r), "origin_mismatch", "{kind}");
    }
    let mut id = get(9, "identity_id_value", &work, "https://other.test/");
    id["field"] = json!("national_id");
    assert_eq!(code_of(&nm(a, id).await), "origin_mismatch");

    // D24: a sensitive template only after the master password.
    ui.reauth.store(false, Ordering::SeqCst);
    let sv = get(10, "template_values", &hidden, "https://shop.test/");
    assert_eq!(code_of(&nm(a, sv.clone()).await), "reauth_required");
    ui.reauth.store(true, Ordering::SeqCst);
    assert_eq!(nm(a, sv).await["result"]["values"]["city"], "Warszawa");

    // An edit without the site makes it work everywhere.
    let Reply::Item(v) = owner
        .call(Request::GetItem { item: work.clone() })
        .await
        .unwrap()
    else {
        panic!()
    };
    let site = v.fields.iter().find(|f| f.id == "site").unwrap();
    assert_eq!(site.value.as_deref(), Some("www.shop.test"));
    let draft = |fields: Vec<FieldDraft>| ItemDraft {
        fields,
        ..identity("Work", false)
    };
    let bad = owner
        .call(Request::UpdateItem {
            item: work.clone(),
            base_revision: v.summary.revision,
            draft: draft(vec![field("", k::RECIPE_SITE, "two words")]),
        })
        .await;
    assert!(bad.is_err());
    owner
        .call(Request::UpdateItem {
            item: work.clone(),
            base_revision: v.summary.revision,
            draft: draft(vec![field("City", k::ID_COMPANY, "ACME")]),
        })
        .await
        .unwrap();
    let r = nm(a, get(11, "template_values", &work, "https://other.test/")).await;
    assert_eq!(r["result"]["values"]["company"], "ACME", "{r}");
    let _ = home;
}

// --- F4 cards (form-fill.md §12.8) ----------------------------------------------------------------

fn card(title: &str, number: &str, sensitive: bool) -> ItemDraft {
    use pvault_native::ipc::kinds as k;
    ItemDraft {
        kind: k::CARD.into(),
        title: title.into(),
        fields: vec![
            field("Number", k::CARD_NUMBER, number),
            field("Brand", k::CARD_BRAND, "visa"),
            field("Cardholder", k::CARD_HOLDER, "Jan Kowalski"),
            field("Month", k::CARD_EXP_MONTH, "8"),
            field("Year", k::CARD_EXP_YEAR, "2028"),
            field("CVV", k::CARD_CVV, "123"),
            field("PIN", k::CARD_PIN, "9876"),
        ],
        sensitive: Some(sensitive),
        ..ItemDraft::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f4_card_kinds() {
    let p = signed_up_and_paired_with(Arc::new(FakeTpm)).await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    let visa = create(owner, &vault, card("Visa", "4242 4242 4242 4242", false)).await;
    let secret_one = create(owner, &vault, card("Hidden", "5555555555554444", true)).await;

    // Rows: overview facts only, never the number, CVV or PIN.
    let r = nm(
        a,
        json!({"type":"cards","id":1,"url":"https://shop.test/pay","top_url":null}),
    )
    .await;
    let rows = r["result"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{r}");
    let row = rows.iter().find(|x| x["item_id"] == visa.as_str()).unwrap();
    assert_eq!(row["last4"], "4242");
    assert_eq!(row["number_len"], 16);
    assert_eq!(row["number_ok"], true);
    assert_eq!(row["has_cvv"], true);
    let txt = r.to_string();
    assert!(!txt.contains("42424242") && !txt.contains("\"123\"") && !txt.contains("9876"));
    // http pages get nothing.
    let r = nm(
        a,
        json!({"type":"cards","id":2,"url":"http://shop.test/","top_url":null}),
    )
    .await;
    assert_eq!(code_of(&r), "not_https");

    // Values: a user verification every time, only the asked kinds, never the card's PIN.
    let cv = json!({"type":"card_values","id":3,"vault_id":vault,"item_id":visa,"url":"https://shop.test/","top_url":null,"fields":["number","expiry"]});
    let from = script(ui, vec![with_mp()]);
    let v = nm(a, cv.clone()).await;
    assert_eq!(v["result"]["number"], "4242 4242 4242 4242", "{v}");
    assert_eq!(v["result"]["exp_month"], 8);
    assert_eq!(v["result"]["cvv"], "", "not asked");
    assert!(!v.to_string().contains("9876"));
    assert_eq!(verifies(ui, from).len(), 1, "one verify prompt");
    let from = script(ui, vec![with_mp()]);
    assert_eq!(nm(a, cv.clone()).await["result"]["exp_year"], 2028);
    assert_eq!(verifies(ui, from).len(), 1, "again for the second fill");
    script(ui, vec![]);
    ui.reauth.store(false, Ordering::SeqCst);
    assert_eq!(
        code_of(&nm(a, cv).await),
        "reauth_required",
        "a refused prompt"
    );
    ui.reauth.store(true, Ordering::SeqCst);
    for bad in [json!(["pin"]), json!(["valid_from"]), json!([])] {
        let r = nm(
            a,
            json!({"type":"card_values","id":4,"vault_id":vault,"item_id":visa,"url":"https://shop.test/","fields":bad}),
        )
        .await;
        assert_eq!(code_of(&r), "bad_field", "{r}");
    }
    // D24: the sensitive card's values only after the master password.
    ui.reauth.store(false, Ordering::SeqCst);
    let sv = json!({"type":"card_values","id":5,"vault_id":vault,"item_id":secret_one,"url":"https://shop.test/","fields":["cvv"]});
    assert_eq!(code_of(&nm(a, sv.clone()).await), "reauth_required");
    ui.reauth.store(true, Ordering::SeqCst);
    assert_eq!(nm(a, sv).await["result"]["cvv"], "123");

    // Save offers: same number + a new expiry → update; another number → new.
    let cap = json!({"number":"4242424242424242","exp_month":9,"exp_year":2030,"cardholder":"Jan Kowalski","cvv":"","brand":"visa"});
    let o = nm(
        a,
        json!({"type":"card_save_offer","id":6,"url":"https://shop.test/","captured":cap}),
    )
    .await;
    assert_eq!(o["result"]["kind"], "update", "{o}");
    assert_eq!(o["result"]["item_id"], visa.as_str());
    assert_eq!(o["result"]["changes"][0]["key"], "expiry");
    assert!(!o.to_string().contains("4242424242"));
    let r = nm(
        a,
        json!({"type":"update_card","id":7,"vault_id":vault,"item_id":visa,"url":"https://shop.test/","captured":cap,"accepted":["expiry"]}),
    )
    .await;
    assert_eq!(r["type"], "ok", "{r}");
    let r = nm(a, json!({"type":"cards","id":8,"url":"https://shop.test/"})).await;
    let row = r["result"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["item_id"] == visa.as_str())
        .unwrap()
        .clone();
    assert_eq!(
        (row["exp_month"].clone(), row["exp_year"].clone()),
        (json!(9), json!(2030))
    );
    let fresh = json!({"number":"378282246310005","exp_month":1,"exp_year":2031,"cardholder":"","cvv":"1234","brand":"amex"});
    let o = nm(
        a,
        json!({"type":"card_save_offer","id":9,"url":"https://shop.test/","captured":fresh}),
    )
    .await;
    assert_eq!(o["result"]["kind"], "new");
    assert_eq!(o["result"]["new_title"], "Amex •••• 0005");
    let s = nm(
        a,
        json!({"type":"save_card","id":10,"url":"https://shop.test/","captured":fresh,"save_cvv":false}),
    )
    .await;
    assert_eq!(s["result"]["vault_id"], vault.as_str(), "{s}");
    let r = nm(
        a,
        json!({"type":"cards","id":11,"url":"https://shop.test/"}),
    )
    .await;
    let amex = r["result"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["last4"] == "0005")
        .unwrap()
        .clone();
    assert_eq!(amex["has_cvv"], false, "the CVV only when ticked");
    // What the desktop app shows for it (its item view and editor read the same IPC view).
    let view = owner_item(owner, s["result"]["item_id"].as_str().unwrap()).await;
    assert_eq!(view.summary.kind, "card");
    assert_eq!(view.summary.title, "Amex •••• 0005");
    assert_eq!(view.summary.subtitle.as_deref(), Some("amex •••• 0005"));
    let value = |k: &str| {
        view.fields
            .iter()
            .find(|f| f.id == k)
            .and_then(|f| f.value.clone())
    };
    assert_eq!(value("exp_month").as_deref(), Some("1"));
    assert_eq!(value("exp_year").as_deref(), Some("2031"));
    assert_eq!(value("brand").as_deref(), Some("amex"));
    let number = view.fields.iter().find(|f| f.id == "number").unwrap();
    assert!(number.concealed && number.value.is_none());
    assert!(view.fields.iter().all(|f| f.id != "cvv"));
    // An invalid capture is refused.
    let s = nm(
        a,
        json!({"type":"save_card","id":12,"url":"https://shop.test/","captured":{"number":"4242424242424241","exp_month":1,"exp_year":2030,"brand":"visa"}}),
    )
    .await;
    assert_eq!(code_of(&s), "bad_capture");
}

/// D72 (paste.md §8.5): the paired extension's paste requests through the daemon, the reveal rule,
/// `page_url` sends, take / pin / lifetime / delete; refused unauthenticated and while locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d72_paste_requests_of_the_paired_extension() {
    let p = signed_up_and_paired().await;
    for _ in 0..400 {
        if let Ok(Reply::Status(s)) = p.owner.call(Request::Status).await
            && s.paste_state == Some(pvault_native::ipc::PasteServiceState::Ready)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let r = nm(
        &p.peer,
        json!({"type":"paste_send","id":1,"text":"synthetic from the browser","lifetime":"1h"}),
    )
    .await;
    assert_eq!(r["type"], "result", "{r}");
    let plain_id = r["result"]["paste"]["paste_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        r["result"]["paste"]["preview"],
        "synthetic from the browser"
    );
    assert_eq!(r["result"]["paste"]["source"], "typed");
    // "Send this page": the URL is the text, `source: page`, a link.
    let r = nm(
        &p.peer,
        json!({"type":"paste_send","id":2,"page_url":"https://example.org/page"}),
    )
    .await;
    assert_eq!(r["result"]["paste"]["source"], "page", "{r}");
    assert_eq!(r["result"]["paste"]["link"], true);
    assert_eq!(r["result"]["paste"]["page_url"], "https://example.org/page");
    let r = nm(
        &p.peer,
        json!({"type":"paste_send","id":3,"text":"synthetic hidden","secret":true,"lifetime":"10m"}),
    )
    .await;
    let secret_id = r["result"]["paste"]["paste_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(r["result"]["paste"]["secret"], true);
    assert!(r["result"]["paste"]["preview"].is_null(), "masked");
    // Unknown lifetime.
    let r = nm(
        &p.peer,
        json!({"type":"paste_send","id":4,"text":"x","lifetime":"2h"}),
    )
    .await;
    assert_eq!(code_of(&r), "unknown_value");

    let r = nm(&p.peer, json!({"type":"paste_list","id":5})).await;
    assert_eq!(r["result"]["state"], "ready", "{r}");
    assert_eq!(r["result"]["entries"].as_array().unwrap().len(), 3);
    // The reveal rule.
    let r = nm(
        &p.peer,
        json!({"type":"paste_get","id":6,"paste_id":secret_id}),
    )
    .await;
    assert_eq!(code_of(&r), "bad_request");
    let r = nm(
        &p.peer,
        json!({"type":"paste_get","id":7,"paste_id":secret_id,"reveal":true}),
    )
    .await;
    assert_eq!(r["result"]["text"], "synthetic hidden", "{r}");
    assert_eq!(r["result"]["secret"], true);
    let r = nm(
        &p.peer,
        json!({"type":"paste_get","id":8,"paste_id":plain_id}),
    )
    .await;
    assert_eq!(r["result"]["text"], "synthetic from the browser");
    // Pin, lifetime, delete.
    let r = nm(
        &p.peer,
        json!({"type":"paste_pin","id":9,"paste_id":plain_id,"pinned":true}),
    )
    .await;
    assert_eq!(r["result"]["pinned"], true, "{r}");
    // D90 (2): "never" is refused under the test server's 366-day cap; 30 days is fine.
    let r = nm(
        &p.peer,
        json!({"type":"paste_expiry","id":10,"paste_id":plain_id,"lifetime":"never"}),
    )
    .await;
    assert_ne!(r["type"], "result", "{r}");
    let r = nm(
        &p.peer,
        json!({"type":"paste_expiry","id":10,"paste_id":plain_id,"lifetime":"30d"}),
    )
    .await;
    assert!(r["result"]["expires_at"].is_u64(), "{r}");
    let r = nm(&p.peer, json!({"type":"paste_list","id":10})).await;
    assert_eq!(r["result"]["max_lifetime_s"], 366 * 24 * 3600, "{r}");
    let r = nm(
        &p.peer,
        json!({"type":"paste_delete","id":11,"paste_id":secret_id}),
    )
    .await;
    assert_eq!(r["type"], "result", "{r}");
    // A one-time paste from the owner's window: taken by the extension.
    let Reply::PasteSent(once) = p
        .owner
        .call(Request::PasteSend {
            draft: pvault_native::ipc::PasteDraftView {
                content: pvault_native::ipc::PasteSendContent::Text(SecretField::from_str_copy(
                    "synthetic once",
                )),
                target: None,
                lifetime: None,
                secret: false,
                once: true,
                pinned: false,
                title: None,
                page_url: None,
                toast: false,
            },
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    let r = nm(
        &p.peer,
        json!({"type":"paste_take","id":12,"paste_id":once.paste.id}),
    )
    .await;
    assert_eq!(r["result"]["taken"], true, "{r}");
    assert_eq!(r["result"]["state"], "opened");

    // Targets and sender names (api.md §18.5a): the account's live devices, three fields each.
    let r = nm(&p.peer, json!({"type":"paste_devices","id":14})).await;
    assert_eq!(r["type"], "result", "{r}");
    let devs = r["result"]["devices"].as_array().unwrap();
    assert!(!devs.is_empty());
    assert!(
        devs.iter()
            .any(|d| d["device_id"] == r["result"]["device_id"]),
        "this computer is listed"
    );
    for d in devs {
        let mut keys: Vec<&String> = d.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["device_id", "name", "platform"], "{d}");
    }

    // An unauthenticated connection gets nothing.
    let stranger = peer(&p.rig.paths).await;
    hello(&stranger).await;
    let r = nm(&stranger, json!({"type":"paste_list","id":1})).await;
    assert_eq!(code_of(&r), "not_authenticated");
    // Locked: refused.
    p.owner.call(Request::Lock).await.unwrap();
    let r = nm(&p.peer, json!({"type":"paste_list","id":13})).await;
    assert_eq!(code_of(&r), "locked");
    let r = nm(&p.peer, json!({"type":"paste_devices","id":15})).await;
    assert_eq!(code_of(&r), "locked");
}

// --- Phase AP (api.md §22, D111): the authenticator and in-app passkeys over IPC ----------------

/// RFC 4226's seed (`12345678901234567890`), HOTP, next counter 5.
const HOTP_URI: &str = "otpauth://hotp/Bank:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bank&counter=5";

fn daemon_code(e: &ClientError) -> (ErrorCode, String) {
    match e {
        ClientError::Daemon(d) => (d.code, d.message.clone()),
        other => panic!("{other:?}"),
    }
}

async fn otp_list(owner: &IpcClient) -> Vec<pvault_native::ipc::OtpListEntryView> {
    let Reply::OtpList {
        entries,
        clear_after_seconds,
    } = owner.call(Request::OtpList).await.unwrap()
    else {
        panic!()
    };
    assert!(clear_after_seconds > 0, "the lock policy's clipboard time");
    entries
}

async fn hotp_next(owner: &IpcClient, item: &str) -> Result<String, ClientError> {
    match owner
        .call(Request::OtpHotpNext { item: item.into() })
        .await?
    {
        Reply::Otp { code, .. } => Ok(code.expose_str().unwrap().to_owned()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ap_codes_hotp_step_otp_add_and_migration_over_ipc() {
    use pvault_core::otp::{hotp_code, parse_otpauth_uri};
    use pvault_native::ipc::{MigrationChoiceView, MigrationRowChoice, OtpKindView};
    let p = signed_up_and_paired().await;
    let (owner, ui, vault) = (&p.owner, &p.ui, p.vault.clone());
    let forge = create(
        owner,
        &vault,
        login(
            "Forge",
            "https://forge.test/",
            PASSWORD,
            Some(TOTP_URI),
            false,
        ),
    )
    .await;
    let secret = create(
        owner,
        &vault,
        login("Zeta", "https://zeta.test/", PASSWORD, Some(TOTP_URI), true),
    )
    .await;
    let pay = create(
        owner,
        &vault,
        login("Pay", "https://pay.test/", PASSWORD, None, false),
    )
    .await;

    // --- OtpAdd: a new login from a URI (needs a vault), then the HOTP step (audit C6).
    let add = |item: Option<&str>, vault: Option<&str>, uri: &str| Request::OtpAdd {
        item: item.map(str::to_owned),
        vault: vault.map(str::to_owned),
        uri: SecretField::from_str_copy(uri),
    };
    let e = owner.call(add(None, None, HOTP_URI)).await.unwrap_err();
    assert_eq!(
        daemon_code(&e),
        (ErrorCode::BadRequest, "vault_choice_required".into())
    );
    let e = owner
        .call(add(None, Some(&vault), "otpauth://totp/x?secret=!!"))
        .await
        .unwrap_err();
    assert_eq!(daemon_code(&e).0, ErrorCode::BadRequest, "a bad URI");
    let Reply::ItemSaved { item: bank, .. } =
        owner.call(add(None, Some(&vault), HOTP_URI)).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(owner_item(owner, &bank).await.summary.title, "Bank");
    // Reading an HOTP code never steps it: `Otp` refuses (the old `NotImplemented` is gone).
    let e = owner
        .call(Request::Otp { item: bank.clone() })
        .await
        .unwrap_err();
    assert_eq!(
        daemon_code(&e),
        (ErrorCode::BadRequest, "hotp_needs_step".into())
    );
    let model = parse_otpauth_uri(HOTP_URI).unwrap().to_model();
    let want = |c: u64| hotp_code(&model, c).unwrap().expose_secret().to_owned();
    assert_eq!(want(5), "254676", "RFC 4226 vector");
    let rev = owner_item(owner, &bank).await.summary.revision;
    assert_eq!(hotp_next(owner, &bank).await.unwrap(), want(5));
    let rev2 = owner_item(owner, &bank).await.summary.revision;
    assert!(rev2 > rev, "the counter was written");
    assert_eq!(hotp_next(owner, &bank).await.unwrap(), want(6));
    // The stored counter is the next one (7): a fresh look at the item says so.
    owner.call(Request::Sync).await.unwrap();
    assert_eq!(hotp_next(owner, &bank).await.unwrap(), want(7));
    // A TOTP login has no step.
    let e = hotp_next(owner, &forge).await.unwrap_err();
    assert_eq!(daemon_code(&e), (ErrorCode::BadRequest, "not_hotp".into()));

    // --- OtpList (audit C7): sorted by title; TOTP with a code, HOTP and D24 without.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let totp = parse_otpauth_uri(TOTP_URI).unwrap();
    let list = otp_list(owner).await;
    let titles: Vec<&str> = list.iter().map(|e| e.title.as_str()).collect();
    assert_eq!(titles, ["Bank", "Forge", "Zeta"], "Pay has no otp");
    let (b, f, z) = (&list[0], &list[1], &list[2]);
    assert_eq!(b.item, bank);
    assert_eq!(b.vault, vault);
    assert_eq!(b.kind, OtpKindView::Hotp);
    assert!(b.code.is_none() && b.remaining.is_none() && b.period.is_none());
    assert_eq!(b.issuer.as_deref(), Some("Bank"));
    assert_eq!(f.kind, OtpKindView::Totp);
    assert_eq!((f.digits, f.period), (Some(6), Some(30)));
    let code = f.code.as_ref().unwrap().expose_str().unwrap().to_owned();
    assert!(
        [now - 30, now, now + 30]
            .iter()
            .any(|t| totp.code(*t).expose_secret() == code),
        "the current TOTP code"
    );
    assert!(f.remaining.is_some_and(|r| (1..=30).contains(&r)));
    assert_eq!(f.issuer.as_deref(), Some("Forge"));
    assert!(z.sensitive && z.code.is_none() && z.issuer.is_none(), "D24");
    assert_eq!(z.item, secret);

    // --- OtpAdd into an existing login; a sensitive one asks for the re-auth first.
    let Reply::ItemSaved { item, .. } = owner.call(add(Some(&pay), None, TOTP_URI)).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(item, pay);
    assert!(
        otp_list(owner)
            .await
            .iter()
            .any(|e| e.item == pay && e.code.is_some())
    );
    ui.reauth.store(false, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    assert!(
        owner
            .call(add(Some(&secret), None, HOTP_URI))
            .await
            .is_err()
    );
    assert_eq!(ui.reauths.load(Ordering::SeqCst), before + 1, "asked");
    ui.reauth.store(true, Ordering::SeqCst);

    // --- Only the owner connection (and the trusted tray panel for OtpList).
    let cli = IpcClient::connect(&p.rig.paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    for r in [
        Request::OtpList,
        Request::OtpHotpNext { item: bank.clone() },
        add(Some(&pay), None, TOTP_URI),
        Request::PasskeyList { item: pay.clone() },
    ] {
        let e = cli.call(r).await.unwrap_err();
        assert_eq!(daemon_code(&e).0, ErrorCode::Unauthorized, "{e:?}");
    }

    // --- otpauth-migration:// (data-model §21.4): a 2-part export, part 1 scanned.
    use pvault_core::otp::migration::encode::{payload, uri};
    // The logins' username is the entries' account (review F3). Distinct seeds: the core refuses a seed repeated in one import (`duplicate_in_import`) and
    // finds one already in the vault (Bank holds RFC 4226's seed) as present.
    const NEW: &[u8] = b"synthetic-newsite-01";
    const PAY: &[u8] = b"synthetic-pay-seed-2";
    const FORGE: &[u8] = b"synthetic-forge-sd-3";
    const OLD: &[u8] = b"synthetic-legacy-s-4";
    // (secret, name, issuer, algorithm SHA1 = 1 / MD5 = 4, digits SIX = 1, type TOTP = 2, counter)
    let part0 = uri(&payload(
        &[
            (NEW, "new@example.com", "Newsite", 1, 1, 2, 0),
            (PAY, USER, "Pay", 1, 1, 2, 0),
            (FORGE, USER, "Forge", 1, 1, 2, 0),
            (OLD, "old", "Legacy", 4, 1, 2, 0),
        ],
        (2, 0, 77),
    ));
    let preview = |payloads: Vec<String>| Request::MigrationPreview {
        vault: vault.clone(),
        payloads: payloads
            .iter()
            .map(|s| SecretField::from_str_copy(s))
            .collect(),
    };
    let Reply::MigrationPlan(plan) = owner
        .call(preview(vec![
            part0.clone(),
            "otpauth-migration://nope".into(),
        ]))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(plan.vault, vault);
    let actions: Vec<(&str, Option<&str>)> = plan
        .rows
        .iter()
        .map(|r| (r.target.action.as_str(), r.issuer.as_deref()))
        .collect();
    // Pay has an otp now (different seed): a conflict, never overwritten; so has Forge.
    assert_eq!(
        actions,
        [
            ("new_login", Some("Newsite")),
            ("conflict", Some("Pay")),
            ("conflict", Some("Forge")),
        ]
    );
    assert_eq!(plan.rows[1].target.item.as_deref(), Some(pay.as_str()));
    assert_eq!(plan.rows[1].target.item_title.as_deref(), Some("Pay"));
    assert_eq!(plan.rows[1].target.choice, MigrationChoiceView::Skip);
    assert_eq!(plan.refused.len(), 1);
    assert_eq!(plan.refused[0].reason, "md5");
    assert_eq!(plan.missing_parts.len(), 1, "part 2 of 2 not scanned");
    assert_eq!(plan.missing_parts[0].missing, vec![1]);
    assert_eq!(plan.payload_errors.len(), 1);
    assert_eq!(plan.payload_errors[0].payload, 1);
    // No seed in the preview: its CBOR holds none of the seeds' bytes or Base32.
    let dbg = format!("{plan:?}");
    assert!(!dbg.contains("synthetic-pay-seed") && !dbg.contains("synthetic-newsite"));
    // A choice on a row that isn't a conflict is refused, and the plan stays.
    let e = owner
        .call(Request::MigrationApply {
            plan_id: plan.plan_id,
            choices: vec![MigrationRowChoice {
                row: 0,
                choice: MigrationChoiceView::NewLogin,
            }],
        })
        .await
        .unwrap_err();
    assert_eq!(daemon_code(&e).0, ErrorCode::BadRequest);
    let Reply::ImportApplied {
        created,
        updated,
        skipped,
    } = owner
        .call(Request::MigrationApply {
            plan_id: plan.plan_id,
            choices: vec![MigrationRowChoice {
                row: 2,
                choice: MigrationChoiceView::NewLogin,
            }],
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (created, updated, skipped),
        (2, 0, 1),
        "Newsite + Forge copy"
    );
    let list = otp_list(owner).await;
    assert!(
        list.iter()
            .any(|e| e.title == "Newsite" && e.code.is_some())
    );
    assert_eq!(list.iter().filter(|e| e.title == "Forge").count(), 2);
    // Pay kept its own otp: its code is still the TOTP_URI one.
    let pay_code = list.iter().find(|e| e.item == pay).unwrap();
    let c = pay_code
        .code
        .as_ref()
        .unwrap()
        .expose_str()
        .unwrap()
        .to_owned();
    assert!(
        [now - 30, now, now + 30, now + 60]
            .iter()
            .any(|t| totp.code(*t).expose_secret() == c)
    );
    // The plan is gone after the apply.
    let e = owner
        .call(Request::MigrationApply {
            plan_id: plan.plan_id,
            choices: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(daemon_code(&e).0, ErrorCode::BadRequest);
    // A plan made now finds the Newsite entry already present.
    let Reply::MigrationPlan(again) = owner.call(preview(vec![part0])).await.unwrap() else {
        panic!()
    };
    assert_eq!(again.rows[0].target.action, "already_present");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ap_passkey_list_rename_delete_and_last_used_over_ipc() {
    use webauthn_rs::prelude::{RegisterPublicKeyCredential, Uuid};
    let p = signed_up_and_paired().await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    ui.reauth.store(true, Ordering::SeqCst);
    // A passkey made through the paired extension (D65), as in the test above.
    let rp = rp();
    let (ccr, reg) = rp
        .start_passkey_registration(Uuid::from_bytes([11; 16]), "alex", "Alex", None)
        .unwrap();
    let opts = public_key(&ccr);
    let rid = "rap00000000000000000000000000000";
    let r = nm(
        a,
        json!({"type":"passkey_create_prepare","id":1,"options_json":opts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"vault_id":null,"request_id":rid}),
    )
    .await;
    assert_eq!(r["type"], "result", "{r}");
    let out = nm(
        a,
        json!({"type":"passkey_create_commit","id":2,"request_id":rid}),
    )
    .await;
    let reg_cred: RegisterPublicKeyCredential =
        serde_json::from_value(out["result"]["credential"].clone()).unwrap();
    let passkey = rp.finish_passkey_registration(&reg_cred, &reg).unwrap();
    let item = out["result"]["item_id"].as_str().unwrap().to_owned();

    // --- PasskeyList: metadata only; never used yet.
    let list = |item: String| async move {
        let Reply::Passkeys(v) = owner.call(Request::PasskeyList { item }).await.unwrap() else {
            panic!()
        };
        v
    };
    let l = list(item.clone()).await;
    assert_eq!(l.len(), 1);
    let cred = l[0].credential_id_b64.clone();
    assert_eq!(l[0].rp_id, "pk.test");
    assert_eq!(l[0].user_name, "alex");
    assert_eq!(l[0].user_display_name.as_deref(), Some("Alex"));
    assert!(l[0].label.is_none() && l[0].last_used_at.is_none());
    assert!(l[0].created_at > 0);

    // --- An assertion writes `last_used_at` (AP-D3): today's UTC day, once per day.
    let (rcr, _) = rp
        .start_passkey_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let gopts = public_key(&rcr);
    let get = || json!({"type":"passkey_get","id":3,"options_json":gopts,"vault_id":vault,"item_id":item,"credential_id":cred,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"uv":false});
    let g = nm(a, get()).await;
    assert!(g["result"].is_string(), "{g}");
    let day = 86_400_000u64;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    // Written after the answer, in the background (final review M1).
    let used = last_used(&list, &item).await.expect("written");
    assert_eq!(used % day, 0, "a UTC day");
    assert!(now - used < day);
    let rev = owner_item(owner, &item).await.summary.revision;
    assert!(nm(a, get()).await["result"].is_string());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        owner_item(owner, &item).await.summary.revision,
        rev,
        "no second write the same day"
    );

    // --- Rename sets the label only (AP-D8).
    let rename = |label: &str| Request::PasskeyRename {
        item: item.clone(),
        credential_id: cred.clone(),
        label: label.into(),
    };
    let Reply::ItemSaved { revision, .. } = owner.call(rename("  Work laptop ")).await.unwrap()
    else {
        panic!()
    };
    assert!(revision > rev);
    let l = list(item.clone()).await;
    assert_eq!(l[0].label.as_deref(), Some("Work laptop"));
    assert_eq!(l[0].user_name, "alex", "the RP's name is kept");
    let e = owner.call(rename(&"x".repeat(129))).await.unwrap_err();
    assert_eq!(
        daemon_code(&e),
        (ErrorCode::BadRequest, "passkey_label_too_long".into())
    );
    let e = owner
        .call(Request::PasskeyRename {
            item: item.clone(),
            credential_id: "AAAA".into(),
            label: "y".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(
        daemon_code(&e),
        (ErrorCode::NotFound, "passkey_no_credential".into())
    );
    owner.call(rename("")).await.unwrap();
    assert!(
        list(item.clone()).await[0].label.is_none(),
        "empty removes it"
    );

    // --- Delete: the D66 verification first (AP-D2); refused = nothing deleted.
    let delete = || Request::PasskeyDelete {
        item: item.clone(),
        credential_id: cred.clone(),
    };
    let from = script(ui, vec![PromptAnswer::Cancel]);
    assert!(owner.call(delete()).await.is_err());
    assert_eq!(verifies(ui, from).len(), 1, "verification asked");
    let purpose = match &ui.verify_prompts.lock().unwrap()[from] {
        PromptKind::VerifyUser { purpose, .. } => purpose.clone(),
        other => panic!("{other:?}"),
    };
    assert!(
        purpose.contains("pk.test") && purpose.contains("alex"),
        "{purpose}"
    );
    assert_eq!(list(item.clone()).await.len(), 1, "not deleted");
    let from = script(ui, vec![with_mp()]);
    let Reply::ItemSaved { item: same, .. } = owner.call(delete()).await.unwrap() else {
        panic!()
    };
    assert_eq!(same, item);
    assert_eq!(verifies(ui, from).len(), 1);
    assert!(
        list(item.clone()).await.is_empty(),
        "reference and secret gone"
    );
    // The extension can't use it any more.
    let cands = nm(
        a,
        json!({"type":"passkey_get_candidates","id":4,"options_json":gopts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[]}),
    )
    .await;
    assert!(cands["result"]["candidates"].as_array().unwrap().is_empty());
    let e = owner.call(delete()).await.unwrap_err();
    assert_eq!(daemon_code(&e).0, ErrorCode::NotFound);

    // Only the owner connection.
    let cli = IpcClient::connect(&p.rig.paths.socket(), ClientKind::Cli)
        .await
        .unwrap();
    for r in [
        Request::PasskeyList { item: item.clone() },
        rename("z"),
        delete(),
    ] {
        let e = cli.call(r).await.unwrap_err();
        assert_eq!(daemon_code(&e).0, ErrorCode::Unauthorized, "{e:?}");
    }
}

/// A passkey's `last_used_at` once written (the write runs after the sign-in answered), `None`
/// if it isn't within 5 s.
async fn last_used<F, Fut>(list: &F, item: &str) -> Option<u64>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Vec<pvault_native::ipc::PasskeyView>>,
{
    for _ in 0..50 {
        if let Some(t) = list(item.to_owned()).await[0].last_used_at {
            return Some(t);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

/// Final review M1: the sign-in answers before the `last_used_at` commit, which neither holds it up
/// nor fails it when it hangs or fails; other requests wait at most the write's bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ap_passkey_sign_in_answers_while_the_last_used_write_hangs_or_fails() {
    use webauthn_rs::prelude::{RegisterPublicKeyCredential, Uuid};
    let p = signed_up_and_paired().await;
    let (a, owner, ui, vault) = (&p.peer, &p.owner, &p.ui, p.vault.clone());
    ui.reauth.store(true, Ordering::SeqCst);
    let rp = rp();
    let (ccr, reg) = rp
        .start_passkey_registration(Uuid::from_bytes([12; 16]), "alex", "Alex", None)
        .unwrap();
    let opts = public_key(&ccr);
    let rid = "rap00000000000000000000000000001";
    let r = nm(
        a,
        json!({"type":"passkey_create_prepare","id":1,"options_json":opts,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"vault_id":null,"request_id":rid}),
    )
    .await;
    assert_eq!(r["type"], "result", "{r}");
    let out = nm(
        a,
        json!({"type":"passkey_create_commit","id":2,"request_id":rid}),
    )
    .await;
    let reg_cred: RegisterPublicKeyCredential =
        serde_json::from_value(out["result"]["credential"].clone()).unwrap();
    let passkey = rp.finish_passkey_registration(&reg_cred, &reg).unwrap();
    let item = out["result"]["item_id"].as_str().unwrap().to_owned();
    let list = |item: String| async move {
        let Reply::Passkeys(v) = owner.call(Request::PasskeyList { item }).await.unwrap() else {
            panic!()
        };
        v
    };
    let cred = list(item.clone()).await[0].credential_id_b64.clone();
    let (rcr, _) = rp
        .start_passkey_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let gopts = public_key(&rcr);
    let get = || json!({"type":"passkey_get","id":3,"options_json":gopts,"vault_id":vault,"item_id":item,"credential_id":cred,"frame_url":PK_FRAME,"top_url":null,"ancestor_origins":[],"uv":false});

    // A commit that never answers: the sign-in answers at once all the same.
    p.rig.commits.store(COMMIT_HANG, Ordering::SeqCst);
    let g = tokio::time::timeout(Duration::from_secs(2), nm(a, get()))
        .await
        .expect("the assertion doesn't wait for the last-used write");
    assert!(g["result"].is_string(), "{g}");
    // The hung write holds the client at most its bound (3 s), then it is given up.
    let l = tokio::time::timeout(Duration::from_secs(10), list(item.clone()))
        .await
        .expect("other requests aren't held up past the write's bound");
    assert!(l[0].last_used_at.is_none(), "not written");

    // A commit that fails: the sign-in answers, nothing is written, the vault stays unlocked.
    p.rig.commits.store(COMMIT_FAIL, Ordering::SeqCst);
    let g = tokio::time::timeout(Duration::from_secs(5), nm(a, get()))
        .await
        .unwrap();
    assert!(g["result"].is_string(), "{g}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(list(item.clone()).await[0].last_used_at.is_none());

    // Commits work again: the next sign-in records the day.
    p.rig.commits.store(COMMIT_PASS, Ordering::SeqCst);
    assert!(nm(a, get()).await["result"].is_string());
    assert!(
        last_used(&list, &item).await.is_some(),
        "written after the answer"
    );
}

/// Final review L2 and L4: `MigrationApply` writing codes into sensitive (D24) logins asks for the
/// re-auth once, before anything is written (refused: nothing written, the plan kept); only the
/// latest migration plan is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ap_migration_into_sensitive_logins_asks_once_and_keeps_only_the_latest_plan() {
    use pvault_core::otp::migration::encode::{payload, uri};
    let p = signed_up_and_paired().await;
    let (owner, ui, vault) = (&p.owner, &p.ui, p.vault.clone());
    let alpha = create(
        owner,
        &vault,
        login("Alpha", "https://alpha.test/", PASSWORD, None, true),
    )
    .await;
    let beta = create(
        owner,
        &vault,
        login("Beta", "https://beta.test/", PASSWORD, None, true),
    )
    .await;
    // (secret, name, issuer, algorithm SHA1 = 1, digits SIX = 1, type TOTP = 2, counter)
    let export = uri(&payload(
        &[
            (&b"synthetic-alpha-sd-1"[..], USER, "Alpha", 1, 1, 2, 0),
            (&b"synthetic-beta-seed-2"[..], USER, "Beta", 1, 1, 2, 0),
        ],
        (1, 0, 9),
    ));
    let preview = || Request::MigrationPreview {
        vault: vault.clone(),
        payloads: vec![SecretField::from_str_copy(&export)],
    };
    let apply = |plan_id| Request::MigrationApply {
        plan_id,
        choices: vec![],
    };
    let Reply::MigrationPlan(first) = owner.call(preview()).await.unwrap() else {
        panic!()
    };
    let Reply::MigrationPlan(plan) = owner.call(preview()).await.unwrap() else {
        panic!()
    };
    // L4: the earlier plan is gone once a newer one is made.
    let e = owner.call(apply(first.plan_id)).await.unwrap_err();
    assert_eq!(daemon_code(&e).0, ErrorCode::BadRequest);
    let targets: Vec<(&str, Option<&str>)> = plan
        .rows
        .iter()
        .map(|r| (r.target.action.as_str(), r.target.item.as_deref()))
        .collect();
    assert_eq!(
        targets,
        [
            ("add_to", Some(alpha.as_str())),
            ("add_to", Some(beta.as_str()))
        ]
    );
    let coded = |list: Vec<pvault_native::ipc::OtpListEntryView>| {
        list.into_iter()
            .filter(|e| e.item == alpha || e.item == beta)
            .count()
    };

    // L2: refused re-auth: nothing written, the plan stays.
    ui.reauth.store(false, Ordering::SeqCst);
    let before = ui.reauths.load(Ordering::SeqCst);
    assert!(owner.call(apply(plan.plan_id)).await.is_err());
    assert_eq!(ui.reauths.load(Ordering::SeqCst), before + 1, "asked");
    assert_eq!(coded(otp_list(owner).await), 0, "nothing written");

    // Confirmed: asked once for both logins, both written.
    ui.reauth.store(true, Ordering::SeqCst);
    let Reply::ImportApplied {
        created,
        updated,
        skipped,
    } = owner.call(apply(plan.plan_id)).await.unwrap()
    else {
        panic!()
    };
    assert_eq!((created, updated, skipped), (0, 2, 0));
    assert_eq!(
        ui.reauths.load(Ordering::SeqCst),
        before + 2,
        "once more, not per login"
    );
    assert_eq!(coded(otp_list(owner).await), 2);
}
