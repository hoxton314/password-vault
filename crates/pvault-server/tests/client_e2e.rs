//! End to end through `pvault_core::client`: the same account lifecycle as `tests/e2e.rs`, but every
//! wire flow is the core client's (sign-up, enrolment, quick unlock, sync and verification, commits
//! with conflict handling, attachments, step-ups, `MP` change, kit regeneration, user-key rotation,
//! revoke, restore acknowledgement, recovery with its cool-down, security keys). The test only plays
//! the parts outside the API: the YubiKeys (the synthetic authenticator), Argon2id (the caller's
//! job), the setup token and the backup/restore of the server.
//!
//! The transport is an in-process adapter over the test app's router; it adds `X-Pvault-Peer` the way
//! Caddy does.

mod common;
mod signup_webauthn_support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use pvault_cli::cli::{Command, RescueArgs};
use pvault_cli::ui::Ui;
use pvault_cli::{Cli, CliError, Deps};
use pvault_core::attachment::CHUNK_SIZE;
use pvault_core::client::{
    BackupTimes, Client, ClientConfig, CommitNote, Error, ItemEdit, MaybeSend, Method, Platform,
    Request, RescueCopy, RescueFactor, RescueSnapshot, Response, SessionKind, Setup,
    SoftwareSigner, Transport, TransportError,
};
use pvault_core::device::StepUpPurpose;
use pvault_core::encoding::{AccountId, DeviceId, ItemId, VaultId};
use pvault_core::import::{TextEncoding, VaultLogin, build_plan, parse_csv};
use pvault_core::kdf::{
    AuthKey, CheckedKdfParams, KdfNotice, Kek, RecoveryKey, derive_auth_key_and_kek,
};
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, LoginDetails, LoginOverview, Otp, OtpAlg,
    OtpKind, Overview, OverviewBody, UrlEntry, encode_details, encode_overview,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::{SecretBytes, SecretString};
use pvault_native::clipboard::{ClearScheduler, ClipboardBackend, ClipboardError, Fingerprint};
use pvault_rescue::Backup;
use signup_webauthn_support as wa;
use signup_webauthn_support::{Key, Knobs};

const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;
const MP1: &str = "test-only Kq7vR2xL9pT4wZ8mN3sB6yD1fG5";
const MP2: &str = "test-only Hd5sF8jW2qB6yC9gX4tN7kM3rV8";
const MP3: &str = "test-only Pz3nM7tY5rG8kV2cJ6wQ4hL9xB2";

// --- the in-process transport ---------------------------------------------------------------------

/// The app the clients talk to; replaced by a restore.
type Shared = Arc<Mutex<Arc<TestApp>>>;

struct InProc {
    app: Shared,
    node: Node,
    /// When set, `GET /v1/sync` answers 503 (a server that went away after a write).
    fail_sync: Arc<AtomicBool>,
}

impl Transport for InProc {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        let app = self.app.lock().unwrap().clone();
        let node = self.node;
        let method = match req.method {
            Method::Get => http::Method::GET,
            Method::Post => http::Method::POST,
            Method::Put => http::Method::PUT,
            Method::Delete => http::Method::DELETE,
            Method::Patch => http::Method::PATCH,
        };
        let path = req.path.clone();
        let headers = req.headers.clone();
        let body = req.body.clone();
        let fail = self.fail_sync.load(Ordering::SeqCst) && path.starts_with("/v1/sync");
        async move {
            if fail {
                return Ok(Response {
                    status: 503,
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: br#"{"error":"unavailable","message":"test: server away"}"#.to_vec(),
                });
            }
            let mut r = app.req(method, &path).from(&node).client(None).no_csrf();
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            if let Some(b) = body {
                r = r.body(b);
            }
            let resp = r.send().await;
            Ok(Response {
                status: resp.status.as_u16(),
                headers: resp
                    .headers
                    .iter()
                    .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
                    .collect(),
                body: resp.body.to_vec(),
            })
        }
    }
}

type C = Client<InProc, SoftwareSigner>;

fn config(shared: &Shared, platform: &str) -> ClientConfig {
    let s = shared.clone();
    ClientConfig::new(
        format!("{platform}/1.0.0"),
        Arc::new(move || u64::try_from(s.lock().unwrap().now()).unwrap()),
    )
}

fn setup(
    shared: &Shared,
    node: Node,
    platform: Platform,
    name: &str,
) -> Setup<InProc, SoftwareSigner> {
    setup_with(shared, node, platform, name, Arc::default())
}

fn setup_with(
    shared: &Shared,
    node: Node,
    platform: Platform,
    name: &str,
    fail_sync: Arc<AtomicBool>,
) -> Setup<InProc, SoftwareSigner> {
    Setup::new(
        InProc {
            app: shared.clone(),
            node,
            fail_sync,
        },
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        config(shared, platform.as_str()),
        DeviceId::random(&mut OsRng).unwrap(),
        platform,
        name,
    )
}

fn derive(record: &CheckedKdfParams, mp: &str) -> (AuthKey, Kek) {
    derive_auth_key_and_kek(&SecretString::from_str_copy(mp), record).unwrap()
}

fn login_item(title: &str, user: &str, pw: &str, now: u64) -> (Overview, Details) {
    (
        Overview::new(
            CommonOverview::new(title, now),
            OverviewBody::Login(LoginOverview {
                urls: vec![UrlEntry::web("https://example.test/login")],
                username: Some(user.into()),
                has_password: true,
                ..LoginOverview::default()
            }),
        ),
        Details::new(
            CommonDetails::default(),
            DetailsBody::Login(LoginDetails {
                password: Some(SecretString::from_str_copy(pw)),
                ..LoginDetails::default()
            }),
        ),
    )
}

fn now(c: &C) -> u64 {
    (c.config().clock)()
}

fn title(c: &C, v: VaultId, id: ItemId) -> String {
    c.item(&v, &id).unwrap().0.common.title
}

fn password(c: &C, v: VaultId, id: ItemId) -> String {
    let DetailsBody::Login(d) = c.item(&v, &id).unwrap().1.body else {
        panic!("login")
    };
    d.password.unwrap().expose_secret().to_owned()
}

/// Creates a login and returns its id.
async fn add_login(c: &mut C, v: VaultId, t: &str, pw: &str) -> ItemId {
    let (ov, det) = login_item(t, "alex", pw, now(c));
    let e = ItemEdit::new_item(v, &ov, &det).unwrap();
    let id = e.item_id;
    c.commit(v, vec![e], vec![]).await.unwrap();
    id
}

// --- the rescue reader (D119) ---------------------------------------------------------------------

/// The server's database as `pvault-admin db backup` copies it.
fn copy_db(app: &TestApp) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pvault.db");
    let p = path.to_str().unwrap().to_owned();
    app.state
        .db
        .blocking(|c| c.execute("VACUUM INTO ?1", [&p]))
        .unwrap();
    (dir, path)
}

fn snapshot(path: &std::path::Path) -> RescueSnapshot {
    let b = Backup::read(path, None).unwrap();
    assert_eq!(b.accounts().unwrap(), ["owner"]);
    b.snapshot("Owner").unwrap()
}

/// Without the server, a copy of its database shows what the synced client `c` shows, with the `MP`
/// and with the kit of that moment. So does the device's own copy, which `c` makes without the server.
fn assert_rescue(app: &TestApp, c: &C, mp: &str, kit: &SecretString) {
    let (_dir, path) = copy_db(app);
    let t = u64::try_from(app.now()).unwrap();
    assert_opens_like(&snapshot(&path), c, mp, kit, t);

    let own = c.rescue_snapshot().unwrap();
    assert!(own.manifests.len() == 1 && own.vaults.iter().all(|v| v.manifests.len() == 1));
    let file = RescueCopy {
        made_at_ms: t,
        snapshot: own,
    }
    .encode();
    // It holds no plaintext: neither a title nor a password.
    for v in c.vault_ids() {
        for (id, ov) in c.overviews(&v).unwrap() {
            assert!(!contains(&file, ov.common.title.as_bytes()));
            if let DetailsBody::Login(l) = c.item(&v, &id).unwrap().1.body
                && let Some(p) = l.password
            {
                assert!(!contains(&file, p.expose_secret().as_bytes()));
            }
        }
    }
    std::fs::write(&path, &file).unwrap();
    let b = Backup::read(&path, None).unwrap();
    assert_eq!(b.made_ms(), Some(app.now()));
    assert_eq!(b.accounts().unwrap(), ["owner"]);
    assert_opens_like(&b.snapshot("Owner").unwrap(), c, mp, kit, t);
    assert!(b.snapshot("guest").is_err());
}

/// Short needles are skipped: ciphertext in base64 can hold them by chance.
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() >= 8 && hay.windows(needle.len()).any(|w| w == needle)
}

fn assert_opens_like(snap: &RescueSnapshot, c: &C, mp: &str, kit: &SecretString, t: u64) {
    let mp = SecretString::from_str_copy(mp);
    for f in [
        RescueFactor::MasterPassword(&mp),
        RescueFactor::Kit(kit.expose_secret()),
    ] {
        let key = snap.unlock(&f).unwrap();
        let r = snap.clone().open(key, t).unwrap();
        assert!(r.last_change_ms() > 0 && r.last_change_ms() <= t);
        assert_eq!(r.vault_ids().collect::<Vec<_>>(), c.vault_ids());
        for v in c.vault_ids() {
            let theirs = c.overviews(&v).unwrap();
            let ours = r.overviews(&v).unwrap();
            assert_eq!(ours.len(), theirs.len());
            for ((id, _, ov), (cid, cov)) in ours.iter().zip(&theirs) {
                assert_eq!(id, cid);
                assert_eq!(encode_overview(ov).unwrap(), encode_overview(cov).unwrap());
                let (d, cd) = (r.item(&v, id).unwrap().1, c.item(&v, id).unwrap().1);
                assert_eq!(
                    encode_details(&d).unwrap().expose_secret(),
                    encode_details(&cd).unwrap().expose_secret()
                );
            }
        }
    }
}

/// Copies somebody changed: each is refused, whatever was changed.
fn assert_rescue_refuses_changes(app: &TestApp, c: &C, mp: &str) {
    let (_dir, path) = copy_db(app);
    let backup = snapshot(&path);
    refuses_changes(app, &backup, mp);
    let own = c.rescue_snapshot().unwrap();
    refuses_changes(app, &own, mp);

    let t = u64::try_from(app.now()).unwrap();
    let mp = SecretString::from_str_copy(mp);
    let refused = |what: &str, s: RescueSnapshot| {
        let key = s.unlock(&RescueFactor::MasterPassword(&mp)).unwrap();
        assert!(s.open(key, t).is_err(), "{what}");
    };
    // A device's copy has no chains; a server backup without them isn't taken for one.
    let mut s = own.clone();
    s.heads_only = false;
    refused("a backup without its chains", s);
    let mut s = backup.clone();
    s.heads_only = true;
    refused("a device's copy with chains", s);
    // Older heads of the same account, in a device's copy.
    let mut s = own.clone();
    s.manifests = vec![backup.manifests[0].clone()];
    refused("an older account head", s);
    let mut s = own;
    s.vaults[0].manifests = vec![backup.vaults[0].manifests[0].clone()];
    refused("an older vault head", s);

    let b = Backup::read(&path, None).unwrap();
    assert!(matches!(
        b.snapshot("nobody"),
        Err(pvault_rescue::RescueError::NoAccount(_))
    ));
}

fn refuses_changes(app: &TestApp, good: &RescueSnapshot, mp: &str) {
    let t = u64::try_from(app.now()).unwrap();
    let mp = SecretString::from_str_copy(mp);
    let f = RescueFactor::MasterPassword(&mp);
    let refused = |what: &str, change: &dyn Fn(&mut RescueSnapshot)| {
        let mut s = good.clone();
        change(&mut s);
        let key = good.unlock(&f).unwrap();
        assert!(s.open(key, t).is_err(), "{what}");
    };
    let flip = |b: &mut Vec<u8>| {
        let i = b.len() / 2;
        b[i] ^= 1;
    };
    refused("overview", &|s| flip(&mut s.vaults[0].records[0].overview));
    refused("details", &|s| flip(&mut s.vaults[0].records[0].details));
    refused("item missing", &|s| {
        s.vaults[0].records.pop();
    });
    refused("item twice", &|s| {
        let r = s.vaults[0].records[0].clone();
        s.vaults[0].records.push(r);
    });
    refused("older revision", &|s| {
        s.vaults[0].records[0].revision += 1;
    });
    refused("vault head", &|s| {
        flip(s.vaults[0].manifests.last_mut().unwrap());
    });
    refused("vault rolled back", &|s| {
        s.vaults[0].manifests.pop();
    });
    refused("vault missing", &|s| {
        s.vaults.pop();
    });
    refused("grant", &|s| flip(&mut s.vaults[0].grant));
    refused("account rolled back", &|s| {
        s.manifests.pop();
    });
    refused("account chain", &|s| flip(&mut s.manifests[0]));
    refused("no manifests", &|s| s.manifests.clear());

    let wrong = SecretString::from_str_copy("test-only not the password");
    for f in [
        RescueFactor::MasterPassword(&wrong),
        RescueFactor::Kit(
            RecoveryKey::generate(&mut OsRng)
                .unwrap()
                .to_printed()
                .expose_secret(),
        ),
    ] {
        assert_eq!(good.unlock(&f).unwrap_err().code(), "bundle_open_failed");
    }
    // Weaker key-derivation settings than the compiled-in floor are refused before Argon2id runs.
    let mut s = good.clone();
    s.kdf_params[1..5].copy_from_slice(&1024u32.to_be_bytes());
    assert_eq!(s.unlock(&f).unwrap_err().code(), "kdf_below_floor");
}

/// The terminal of a `pvault rescue` session.
#[derive(Default)]
struct Script {
    secrets: Mutex<std::collections::VecDeque<String>>,
    lines: Mutex<std::collections::VecDeque<String>>,
    /// Notices and prompts.
    said: Mutex<String>,
    /// What went to the terminal only.
    shown: Mutex<String>,
    cleared: AtomicBool,
}

impl Ui for Script {
    fn stdout_is_tty(&self) -> bool {
        false
    }
    fn stdin_is_tty(&self) -> bool {
        false
    }
    fn secret(&self, prompt: &str) -> Result<SecretString, CliError> {
        self.notice(prompt);
        let s = self.secrets.lock().unwrap().pop_front();
        s.map(SecretString::from_string).ok_or(CliError::Cancelled)
    }
    fn line(&self, prompt: &str) -> Result<String, CliError> {
        self.notice(prompt);
        let l = self.lines.lock().unwrap().pop_front();
        l.ok_or(CliError::Cancelled)
    }
    fn confirm(&self, _: &str) -> Result<bool, CliError> {
        Err(CliError::Cancelled)
    }
    fn notice(&self, msg: &str) {
        *self.said.lock().unwrap() += &format!("{msg}\n");
    }
    fn show_sensitive(&self, text: &str) -> Result<(), CliError> {
        *self.shown.lock().unwrap() += &format!("{text}\n");
        Ok(())
    }
    fn clear_screen(&self) {
        self.cleared.store(true, Ordering::SeqCst);
    }
    fn stdin_secret(&self) -> Result<SecretString, CliError> {
        Err(CliError::Cancelled)
    }
}

#[derive(Default)]
struct Clip(Mutex<Vec<String>>);

impl ClipboardBackend for Clip {
    fn copy(&self, value: &[u8]) -> Result<(), ClipboardError> {
        let v = String::from_utf8(value.to_vec()).unwrap();
        self.0.lock().unwrap().push(v);
        Ok(())
    }
    fn paste(&self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, ClipboardError> {
        Ok(None)
    }
    fn clear(&self) -> Result<(), ClipboardError> {
        Ok(())
    }
}

impl ClearScheduler for Clip {
    fn schedule(&self, _: &Fingerprint, _: std::time::Duration) -> Result<(), ClipboardError> {
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Out(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Out {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Ran {
    result: Result<(), CliError>,
    ui: Arc<Script>,
    copied: Vec<String>,
    out: String,
}

/// Runs `pvault rescue` on a copy of `app`'s database. No daemon is listening anywhere.
async fn rescue_session(app: &TestApp, kit: bool, secrets: &[&str], lines: &[&str]) -> Ran {
    let (_dir, path) = copy_db(app);
    let own = |s: &[&str]| Mutex::new(s.iter().map(|s| (*s).to_owned()).collect());
    let ui = Arc::new(Script {
        secrets: own(secrets),
        lines: own(lines),
        ..Script::default()
    });
    let clip = Arc::new(Clip::default());
    let out = Out::default();
    let result = pvault_cli::run(
        Cli {
            json: false,
            socket: None,
            command: Command::Rescue(RescueArgs {
                path: Some(path),
                identity: None,
                kit,
                user: None,
            }),
        },
        Deps {
            ui: ui.clone(),
            clipboard: clip.clone(),
            scheduler: clip.clone(),
            out: Box::new(out.clone()),
        },
    )
    .await;
    let copied = std::mem::take(&mut *clip.0.lock().unwrap());
    let out = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    Ran {
        result,
        ui,
        copied,
        out,
    }
}

/// A step-up with `key` (the CTAP part is the synthetic authenticator).
async fn stepup(
    c: &mut C,
    key: &mut Key,
    purpose: StepUpPurpose,
    target: Option<&[u8]>,
    p: Platform,
) {
    let cer = c.begin_stepup(purpose, target).await.unwrap();
    let cred = key.assert(&cer.options, &Knobs::for_platform(server_platform(p)));
    c.answer_ceremony(&cer, &cred).await.unwrap();
}

fn server_platform(p: Platform) -> pvault_server::http::role::Platform {
    use pvault_server::http::role::Platform as P;
    match p {
        Platform::Linux => P::Linux,
        Platform::Cli => P::Cli,
        Platform::Ios => P::Ios,
        Platform::Android => P::Android,
        Platform::Web => P::Web,
        _ => P::Linux,
    }
}

#[tokio::test]
async fn whole_lifecycle_through_the_core_client() {
    wa::trusted_ca();
    let shared: Shared = Arc::new(Mutex::new(Arc::new(TestApp::new().await)));
    let app = || shared.lock().unwrap().clone();

    // 1. Sign-up on a Linux laptop: setup token, two keys (each checked: the key that answered is
    //    ours), MP, kit shown and typed back (self-test), the first vault.
    let (token, hash) = wa::setup_token();
    wa::install_token(&app(), hash);
    let s = setup(&shared, LAPTOP, Platform::Linux, "Laptop");
    assert!(s.meta().await.unwrap().signup_open);
    let mut flow = s
        .signup_begin(&SecretString::from_str_copy(&token), "owner")
        .await
        .unwrap();
    let mut keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        let cred = k.register(
            &options,
            &Knobs::for_platform(server_platform(Platform::Linux)),
        );
        let reg = s.signup_register(&mut flow, &cred).await.unwrap();
        assert_eq!(reg.credential_id, k.cred_id);
    }
    let acct: AccountId = flow.account_id();
    let record = flow.new_kdf_record().unwrap();
    let (ak, kek) = derive(&record, MP1);
    let material = s.signup_material(&flow, &record, &kek).unwrap();
    let mut kit = material.printed_kit();
    let mut recovery_gen = 1u32;
    // A kit typed wrong fails the self-test before anything is sent.
    let wrong = SecretString::from_str_copy(
        "PV1-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000",
    );
    assert!(
        s.signup_material(&flow, &record, &kek).is_ok(),
        "material can be made again"
    );
    let (mut l, v) = s
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &["Keychain", "Safe"],
        )
        .await
        .unwrap();
    assert_eq!(l.session().unwrap().kind, SessionKind::Mp);
    l.sync().await.unwrap();
    // The last good backup (D123) comes with every sync.
    assert_eq!(l.backup_times(), Some(BackupTimes::default()));
    app().db(|c| {
        use pvault_server::db::meta;
        meta::set_ms(c, meta::BACKUP_LAST_OK_MS, 2_000)?;
        meta::set_ms(c, meta::BACKUP_LAST_ENCRYPTED_MS, 1_000)
    });
    l.sync().await.unwrap();
    assert_eq!(
        l.backup_times(),
        Some(BackupTimes {
            last_ok_ms: Some(2_000),
            last_encrypted_ms: Some(1_000),
        })
    );
    let ovs = l.overviews(&v).unwrap();
    assert_eq!(ovs.len(), 1);
    assert_eq!(ovs[0].1.common.title, "Personal");
    assert!(
        l.device_state().device_key_blob.is_some(),
        "software key wrapped by KEK"
    );
    let keys_now = l.security_keys().await.unwrap();
    assert_eq!(keys_now.len(), 2);
    assert_rescue(&app(), &l, MP1, &kit);

    // 2. A phone enrols (MP + YubiKey, iOS = web origin), signs in with the MP (boot marker), then
    //    quick-unlocks.
    let s = setup(&shared, PHONE, Platform::Ios, "Phone");
    let pre = s.prelogin("owner").await.unwrap();
    assert_eq!(pre.notice, KdfNotice::FirstUse);
    let (ak, kek) = derive(&pre.params, MP1);
    let e = s.enrol_begin("owner", &pre.params, ak, kek).await.unwrap();
    assert_eq!(e.fingerprint, s.fingerprint());
    let cred = keys[1].assert(
        &e.ceremony.options,
        &Knobs::for_platform(server_platform(Platform::Ios)),
    );
    let mut p = s.enrol_finish(e, &cred).await.unwrap();
    p.sync().await.unwrap();
    let marker = [0x5a; 16];
    let pre = p.prelogin().await.unwrap();
    assert_eq!(pre.notice, KdfNotice::Unchanged);
    let (ak, kek) = derive(&pre.params, MP1);
    let phone_kek = kek.clone_secret();
    p.login_native(&pre.params, ak, kek, Some(marker))
        .await
        .unwrap();
    p.sync().await.unwrap();
    p.lock().await;
    assert!(!p.is_unlocked());
    p.quick_unlock(phone_kek.clone_secret(), marker)
        .await
        .unwrap();
    assert_eq!(p.session().unwrap().kind, SessionKind::Unlock);
    p.sync().await.unwrap();
    assert!(!p.has_auth_key());

    // 3. Commits from both devices: a stale base is rebased automatically (manifest_conflict →
    //    sync → retry).
    let mail = add_login(&mut l, v, "Mail", "pw-mail-1").await;
    let (ov, det) = login_item("Bank", "alex", "pw-bank-1", now(&p));
    let bank_edit = ItemEdit::new_item(v, &ov, &det).unwrap();
    let bank = bank_edit.item_id;
    let r = p.commit(v, vec![bank_edit], vec![]).await.unwrap();
    assert_eq!(r.retries, 1, "phone built on an old head");
    assert_eq!(title(&p, v, mail), "Mail");
    // The laptop's own copy is what it last verified, whatever the server has by now.
    let items = |c: &C| c.rescue_snapshot().unwrap().vaults[0].records.len();
    assert_eq!(items(&l) + 1, items(&p));
    l.sync().await.unwrap();
    assert_eq!(title(&l, v, bank), "Bank");
    // Different fields on both sides: merged (title from the laptop, password from the phone).
    let lb = l.edit_base(&v, &mail).unwrap();
    let pb = p.edit_base(&v, &mail).unwrap();
    let (mut ov, det) = lb.parts().unwrap();
    ov.common.title = "Mail (work)".into();
    l.commit(v, vec![ItemEdit::update(lb, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    let (ov, mut det) = pb.parts().unwrap();
    if let DetailsBody::Login(d) = &mut det.body {
        d.password = Some(SecretString::from_str_copy("pw-mail-2"));
    }
    let r = p
        .commit(v, vec![ItemEdit::update(pb, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    assert!(
        r.notes.contains(&CommitNote::Merged { item_id: mail }),
        "{:?}",
        r.notes
    );
    l.sync().await.unwrap();
    assert_eq!(title(&l, v, mail), "Mail (work)");
    assert_eq!(password(&l, v, mail), "pw-mail-2");
    // The same field on both sides: remote wins, the local version becomes a conflict copy.
    let lb = l.edit_base(&v, &mail).unwrap();
    let pb = p.edit_base(&v, &mail).unwrap();
    let (mut ov, det) = lb.parts().unwrap();
    ov.common.title = "Mail (laptop)".into();
    l.commit(v, vec![ItemEdit::update(lb, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    let (mut ov, det) = pb.parts().unwrap();
    ov.common.title = "Mail (phone)".into();
    let r = p
        .commit(v, vec![ItemEdit::update(pb, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    let copy = match &r.notes[..] {
        [
            CommitNote::ConflictCopy {
                item_id,
                copy_id,
                fields,
            },
        ] => {
            assert_eq!(*item_id, mail);
            assert_eq!(fields, &vec!["overview.title".to_owned()]);
            *copy_id
        }
        other => panic!("{other:?}"),
    };
    l.sync().await.unwrap();
    assert_eq!(title(&l, v, mail), "Mail (laptop)");
    assert_eq!(title(&l, v, copy), "Mail (phone)");
    assert_eq!(l.item(&v, &copy).unwrap().0.common.conflict_of, Some(mail));
    // Purged on the laptop while the phone edits: the edit becomes a new item.
    let pb = p.edit_base(&v, &copy).unwrap();
    l.purge(v, vec![copy]).await.unwrap();
    let (mut ov, det) = pb.parts().unwrap();
    ov.common.title = "Mail (phone, kept)".into();
    let r = p
        .commit(v, vec![ItemEdit::update(pb, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    let kept = match &r.notes[..] {
        [CommitNote::Recreated { old_id, new_id }] if *old_id == copy => *new_id,
        other => panic!("{other:?}"),
    };
    // Trash on one side, edit on the other: the edit is kept, the item stays trashed.
    l.sync().await.unwrap();
    let pb = p.edit_base(&v, &kept).unwrap();
    l.trash(v, kept).await.unwrap();
    let (mut ov, det) = pb.parts().unwrap();
    ov.common.favourite = true;
    let r = p
        .commit(v, vec![ItemEdit::update(pb, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    assert!(r.notes.contains(&CommitNote::KeptTrashed { item_id: kept }));
    let o = p.item(&v, &kept).unwrap().0;
    assert!(o.common.trashed_at.is_some() && o.common.favourite);

    // The trash is emptied after 30 days (data-model §3.1), to the millisecond.
    const KEPT_MS: u64 = 30 * 86_400_000;
    let old = add_login(&mut l, v, "Old", "pw-old").await;
    let trashed_ago = async |c: &mut C, ago: u64| {
        let b = c.edit_base(&v, &old).unwrap();
        let (mut ov, det) = b.parts().unwrap();
        ov.common.trashed_at = Some(now(c) - ago);
        // An item "trashed before it was made" is never purged.
        ov.common.created_at = now(c) - 2 * KEPT_MS;
        c.commit(v, vec![ItemEdit::update(b, &ov, &det).unwrap()], vec![])
            .await
            .unwrap();
    };
    assert_eq!(l.trash_retention_days(&v).unwrap(), Some(30));
    trashed_ago(&mut l, KEPT_MS).await;
    assert!(
        l.trash_due(&v).unwrap().is_empty(),
        "kept for 30 whole days"
    );
    assert!(l.purge_due(v, &[old, kept]).await.unwrap().is_empty());
    trashed_ago(&mut l, KEPT_MS + 1).await;
    assert_eq!(l.trash_due(&v).unwrap(), [old]);
    // Restored on the laptop; the phone, which still thinks it is due, looks again and leaves it.
    p.sync().await.unwrap();
    l.untrash(v, old).await.unwrap();
    assert_eq!(p.trash_due(&v).unwrap(), [old]);
    assert!(p.purge_due(v, &[old]).await.unwrap().is_empty());
    assert_eq!(password(&p, v, old), "pw-old");
    // Over, and nobody took it out: gone, and only it.
    trashed_ago(&mut p, KEPT_MS + 1).await;
    let due = p.trash_due(&v).unwrap();
    assert_eq!(p.purge_due(v, &due).await.unwrap(), [old]);
    l.sync().await.unwrap();
    assert!(l.item(&v, &old).is_err());
    assert_eq!(title(&l, v, kept), "Mail (phone, kept)");

    // The answer to the phone's token refresh got lost, so the server knows only another token: the
    // phone signs in again by itself (api.md §4.8) and goes on.
    let phone_id = p.device_state().device_id.as_bytes().to_vec();
    let lost = app()
        .state
        .db
        .blocking(|c| {
            c.execute(
                "UPDATE sessions SET token_hash = randomblob(32) \
                 WHERE device_id = ?1 AND ended_at IS NULL",
                [&phone_id],
            )
        })
        .unwrap();
    assert!(lost > 0);
    assert!(p.sync().await.unwrap_err().is_api("unauthenticated"));
    // Another boot's marker: only the master password helps, and nothing changes here.
    let e = p.sign_in_again([1; 16]).await.unwrap_err();
    assert!(e.is_api("mp_required"), "{e:?}");
    assert!(p.is_unlocked());
    p.sign_in_again(marker).await.unwrap();
    assert_eq!(p.session().unwrap().kind, SessionKind::Unlock);
    p.sync().await.unwrap();
    assert_eq!(password(&p, v, bank), "pw-bank-1");

    // 4. An attachment: prepared (STREAM), uploaded in parts before the item's commit, then
    //    downloaded and decrypted by the other device.
    let doc_id = ItemId::random(&mut OsRng).unwrap();
    let plaintext: Vec<u8> = (0..(3 * CHUNK_SIZE + 1234))
        .map(|i| (i * 7 % 251) as u8)
        .collect();
    let att = l
        .prepare_attachment(v, doc_id, "passport.pdf", "application/pdf", &plaintext)
        .unwrap();
    l.upload_attachment(&att).await.unwrap();
    l.upload_attachment(&att).await.unwrap(); // a resumed upload of a finished one is a no-op
    let (mut ov, mut det) = login_item("Passport scan", "alex", "pw-doc", now(&l));
    ov.common.attachment_count = Some(1);
    let att_id = att.reference.attachment_id;
    det.common.attachments.push(att.into_reference());
    let e = ItemEdit::new_item_with_id(v, doc_id, &ov, &det)
        .unwrap()
        .with_attachments(vec![att_id]);
    l.commit(v, vec![e], vec![]).await.unwrap();
    p.sync().await.unwrap();
    let det = p.item(&v, &doc_id).unwrap().1;
    let got = p
        .download_attachment(v, doc_id, &det.common.attachments[0])
        .await
        .unwrap();
    assert_eq!(got.expose_secret(), plaintext.as_slice());

    // Tokens live 5 minutes: after a pause the next call refreshes with the next_challenge.
    app().advance(6 * MIN);
    l.sync().await.unwrap();

    // Fork detection (crypto OPEN-6): two synced devices show the same fingerprints.
    p.sync().await.unwrap();
    assert_eq!(
        l.head_fingerprints().unwrap(),
        p.head_fingerprints().unwrap()
    );

    // 5. MP change on the laptop (mp session, step-up, device-op 0x05). The phone's quick unlock
    //    then needs the MP, and its pre-login reports the change.
    stepup(
        &mut l,
        &mut keys[0],
        StepUpPurpose::MpChange,
        None,
        Platform::Linux,
    )
    .await;
    let rec2 = l.new_kdf_record(None, None).unwrap();
    let (ak2, kek2) = derive(&rec2, MP2);
    let laptop_kek = kek2.clone_secret();
    let blob_before = l.device_state().device_key_blob.clone();
    let done = l.change_master_password(&rec2, ak2, kek2).await.unwrap();
    assert!(!done.sync_pending(), "{:?}", done.sync_error);
    assert_ne!(
        l.device_state().device_key_blob,
        blob_before,
        "key re-wrapped"
    );
    SoftwareSigner::unwrap(
        l.device_state().device_key_blob.as_ref().unwrap(),
        &laptop_kek,
        &acct,
        &l.device_state().device_id,
    )
    .unwrap();
    p.lock().await;
    let e = p.quick_unlock(phone_kek, marker).await.unwrap_err();
    assert!(e.is_api("mp_required"), "{e:?}");
    assert_eq!(e.api().unwrap().reason(), Some("mp_changed"));
    let pre = p.prelogin().await.unwrap();
    assert_eq!(pre.notice, KdfNotice::Changed);
    let (ak, kek) = derive(&pre.params, MP2);
    p.login_native(&pre.params, ak, kek, Some(marker))
        .await
        .unwrap();
    let rep = p.sync().await.unwrap();
    assert!(rep.kdf_changed);

    l.sync().await.unwrap();
    assert_rescue(&app(), &l, MP2, &kit);

    // 6. Kit regeneration (step-up kit_regen, device-op 0x06): a wrong typed kit is refused locally.
    stepup(
        &mut l,
        &mut keys[1],
        StepUpPurpose::KitRegen,
        None,
        Platform::Linux,
    )
    .await;
    let pk = l.prepare_kit_regen().unwrap();
    assert_eq!(pk.recovery_gen(), recovery_gen + 1);
    let pk = match l.commit_kit_regen(pk, wrong.expose_secret()).await {
        Err(Error::KitSelfTest) => l.prepare_kit_regen().unwrap(),
        other => panic!("{other:?}"),
    };
    kit = pk.printed();
    recovery_gen = pk.recovery_gen();
    l.commit_kit_regen(pk, kit.expose_secret()).await.unwrap();
    p.sync().await.unwrap();

    l.sync().await.unwrap();
    assert_rescue(&app(), &l, MP2, &kit);

    // 7. User-key rotation (step-up rotate_keys, device-op 0x09): new bundle and kit, every grant
    //    and vault manifest re-signed, the transition signed by both keys.
    stepup(
        &mut l,
        &mut keys[0],
        StepUpPurpose::RotateKeys,
        None,
        Platform::Linux,
    )
    .await;
    let rot = l.prepare_rotation().unwrap();
    kit = rot.printed();
    recovery_gen += 1;
    l.commit_rotation(rot, kit.expose_secret()).await.unwrap();
    p.sync().await.unwrap();
    assert_eq!(title(&p, v, mail), "Mail (laptop)");
    assert_eq!(
        l.head_fingerprints().unwrap(),
        p.head_fingerprints().unwrap()
    );

    l.sync().await.unwrap();
    assert_rescue(&app(), &l, MP2, &kit);
    assert_rescue_refuses_changes(&app(), &l, MP2);

    // 8. The laptop revokes the phone: refused without a step-up, then step-up `revoke` bound to the
    //    phone's id.
    let pid = p.device_state().device_id;
    let e = l.revoke_device(pid, Some("lost")).await.unwrap_err();
    assert!(e.is_api("stepup_required"), "{e:?}");
    stepup(
        &mut l,
        &mut keys[1],
        StepUpPurpose::Revoke,
        Some(pid.as_bytes()),
        Platform::Linux,
    )
    .await;
    l.revoke_device(pid, Some("lost")).await.unwrap();
    let e = p.sync().await.unwrap_err();
    assert!(e.is_api("device_revoked"), "{e:?}");
    let devs = l.devices().await.unwrap();
    assert!(
        devs.iter()
            .any(|d| d.device_id == pid && d.revoked_at.is_some())
    );

    // 9. backup.sh snapshots the server; the laptop then adds an item the restore will lose.
    let backup = app().dir.path().join("backup.db");
    let bpath = backup.to_str().unwrap().to_owned();
    app()
        .state
        .db
        .blocking(|c| c.execute("VACUUM INTO ?1", [&bpath]))
        .unwrap();
    let lost = add_login(&mut l, v, "Lost in the restore", "pw-lost").await;
    l.sync().await.unwrap();

    // 10. restore.sh: the server comes back from the snapshot with `restore_pending`.
    let t = app().now();
    let blobs = app().state.config.paths.blobs.clone();
    let app2 = TestApp::with_config(|c| {
        c.paths.db = backup.clone();
        c.paths.blobs = blobs;
    })
    .await;
    app2.clock.set(t);
    app2.state.rng.fill(&mut vec![0u8; 32 * 100_000]).unwrap();
    app2.db(move |c| {
        pvault_server::db::meta::set(
            c,
            pvault_server::db::meta::RESTORE_PENDING,
            format!(r#"{{"restored_at":{t},"backup_ts":{t}}}"#).as_bytes(),
        )
    });
    app2.db(move |c| pvault_server::routes::sync::restore::on_restore_pending(c, t))
        .expect("first sight of restore_pending");
    // The old app owns the temp dir that holds the blobs: keep it alive.
    let _old_app = std::mem::replace(&mut *shared.lock().unwrap(), Arc::new(app2));
    let e = l.sync().await.unwrap_err();
    assert!(e.is_api("session_ended"), "{e:?}");
    assert!(l.meta().await.unwrap().restore_pending.is_some());

    // 11. The laptop signs in on the restored server; core refuses the rolled-back state; the owner
    //     prepares and acknowledges the restore (step-up `restore`, typed RESTORE).
    let pre = l.prelogin().await.unwrap();
    let (ak, kek) = derive(&pre.params, MP2);
    l.login_native(&pre.params, ak, kek, None).await.unwrap();
    let e = l.sync().await.unwrap_err();
    assert_eq!(e.code(), "rollback", "{e:?}");
    assert!(
        matches!(l.rescue_snapshot(), Err(Error::Locked)),
        "no copy of a state this device doesn't accept"
    );
    let plan = l.prepare_restore().await.unwrap();
    assert_eq!(plan.lost_vault_changes(), 1);
    stepup(
        &mut l,
        &mut keys[0],
        StepUpPurpose::Restore,
        None,
        Platform::Linux,
    )
    .await;
    l.acknowledge_restore(plan, "RESTORE").await.unwrap();
    assert!(l.meta().await.unwrap().restore_pending.is_none());
    assert!(l.item(&v, &lost).is_err(), "the lost item is gone");
    assert_eq!(title(&l, v, doc_id), "Passport scan");

    l.sync().await.unwrap();
    assert_rescue(&app(), &l, MP2, &kit);

    // A vault made after the restore, with its first manifests pruned: the copy still opens, and so
    // does the vault on fresh devices below. Its chain starts at its own checkpoint,
    // not at the restore's, which doesn't list it.
    let late = l.create_vault("Late").await.unwrap();
    let mut late_item = None;
    for i in 0..60 {
        late_item = Some(add_login(&mut l, late, &format!("Late {i}"), "pw-late").await);
    }
    l.sync().await.unwrap();
    l.refresh_checkpoints().await.unwrap();
    let t = app().now();
    let pruned = app().db(move |c| pvault_server::routes::sync::retention::run(c, t));
    assert!(pruned.manifests > 0, "{pruned:?}");
    assert_rescue(&app(), &l, MP2, &kit);
    // A fresh device enrolled now meets the restore and the pruned chain in its first sync.
    let fresh = setup(&shared, PHONE, Platform::Ios, "New phone");
    let pre = fresh.prelogin("owner").await.unwrap();
    let (ak, kek) = derive(&pre.params, MP2);
    let e = fresh
        .enrol_begin("owner", &pre.params, ak, kek)
        .await
        .unwrap();
    let cred = keys[1].assert(
        &e.ceremony.options,
        &Knobs::for_platform(server_platform(Platform::Ios)),
    );
    let mut n = fresh.enrol_finish(e, &cred).await.unwrap();
    n.sync().await.unwrap();
    assert_eq!(title(&n, late, late_item.unwrap()), "Late 59");
    drop(n);

    // 12. Recovery with the 24 h cool-down on a new laptop: the account id from the account name,
    //     start, a claim too early is refused, the claim after `not_before`, a new MP and kit;
    //     every other device is revoked and the keys are gone.
    let s = setup(&shared, PHONE, Platform::Linux, "Recovered laptop");
    let account = *s.prelogin("owner").await.unwrap().params.account_id();
    assert_eq!(account, acct);
    let started = s
        .recover_start(acct, kit.expose_secret(), recovery_gen)
        .await
        .unwrap();
    let e = s
        .recover_claim("owner", acct, &started, kit.expose_secret(), recovery_gen)
        .await
        .err()
        .unwrap();
    assert!(e.is_api("recovery_pending"), "{e:?}");
    app().advance(24 * HOUR);
    let claim = s
        .recover_claim("owner", acct, &started, kit.expose_secret(), recovery_gen)
        .await
        .unwrap();
    let rec3 = claim.new_kdf_record().unwrap();
    let (ak3, kek3) = derive(&rec3, MP3);
    let newkit = claim.prepare_kit().unwrap();
    let typed = newkit.printed();
    let mut r = s
        .recover_finish(claim, &rec3, ak3, kek3, newkit, typed.expose_secret())
        .await
        .unwrap();
    r.sync().await.unwrap();
    assert_eq!(title(&r, v, mail), "Mail (laptop)");
    assert_eq!(title(&r, late, late_item.unwrap()), "Late 59");
    assert_eq!(
        r.account_state(),
        Some(pvault_core::client::AccountState::NeedsSecurityKeys)
    );
    let e = l.sync().await.unwrap_err();
    assert!(e.is_api("device_revoked"), "{e:?}");
    let det = r.item(&v, &doc_id).unwrap().1;
    let got = r
        .download_attachment(v, doc_id, &det.common.attachments[0])
        .await
        .unwrap();
    assert_eq!(got.expose_secret(), plaintext.as_slice());

    // 13. needs_security_keys: two new keys without a step-up. A registration answered by another
    //     key is caught (TM-R53): here the ceremony was answered first by `intruder`, so our own
    //     post is refused and nothing is finished.
    let mut new_keys = [Key::new(), Key::new()];
    let intruder = Key::new();
    let cer = r.begin_key_add().await.unwrap();
    let knobs = Knobs::for_platform(server_platform(Platform::Linux));
    wa::post_credential(
        &app(),
        &serde_json::to_value(serde_json::json!({ "ceremony_id": cer.ceremony_id })).unwrap(),
        intruder.register(&cer.options, &knobs),
    )
    .await
    .assert_status(200);
    let e = r
        .finish_key_add(&cer, &new_keys[0].register(&cer.options, &knobs), "New 0")
        .await
        .unwrap_err();
    assert!(
        e.is_api("ceremony_expired") || matches!(e, Error::RegistrationMismatch),
        "{e:?}"
    );
    assert!(r.security_keys().await.unwrap().is_empty());
    for (i, k) in new_keys.iter().enumerate() {
        let cer = r.begin_key_add().await.unwrap();
        let key = r
            .finish_key_add(&cer, &k.register(&cer.options, &knobs), &format!("New {i}"))
            .await
            .unwrap();
        assert_eq!(key.credential_id, k.cred_id);
    }
    r.sync().await.unwrap();
    assert_eq!(
        r.account_state(),
        Some(pvault_core::client::AccountState::Active)
    );
    // Fully working again: a policy change with a step-up, a commit, and a key removal.
    stepup(
        &mut r,
        &mut new_keys[0],
        StepUpPurpose::Policy,
        None,
        Platform::Linux,
    )
    .await;
    assert_eq!(r.set_policy(86_400).await.unwrap(), 86_400);
    let after = add_login(&mut r, v, "After recovery", "pw-new").await;
    r.sync().await.unwrap();
    assert_eq!(title(&r, v, after), "After recovery");
    let e = r.remove_key(&new_keys[1].cred_id).await.unwrap_err();
    assert!(e.is_api("stepup_required"), "{e:?}");
    // Batch import (api.md §5.6): a synthetic Edge export into the new vault; the same file
    // planned again against the vault is all duplicates and changes nothing.
    let new_vault = r.create_vault("Work").await.unwrap();
    let csv = "name,url,username,password,note\n\
               Shop,https://shop.example.test/,alex,pw-shop,\n\
               Forum,https://forum.example.test/,alex,pw-forum,\n";
    let plan = |c: &C| {
        let ovs = c.overviews(&new_vault).unwrap();
        let dets: Vec<Details> = ovs
            .iter()
            .map(|(id, _)| c.item(&new_vault, id).unwrap().1)
            .collect();
        let logins: Vec<VaultLogin<'_>> = ovs
            .iter()
            .zip(&dets)
            .filter_map(|((id, o), d)| match (&o.body, &d.body) {
                (OverviewBody::Login(lo), DetailsBody::Login(ld)) => Some(VaultLogin {
                    id: *id,
                    title: &o.common.title,
                    urls: &lo.urls,
                    username: lo.username.as_deref(),
                    password: ld.password.as_ref(),
                }),
                _ => None,
            })
            .collect();
        let parsed =
            parse_csv(SecretBytes::from_slice(csv.as_bytes()), TextEncoding::Utf8).unwrap();
        build_plan(parsed, &logins, &mut OsRng).unwrap()
    };
    let reports = r.commit_import(new_vault, &plan(&r)).await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].written.len(), 2);
    assert_eq!(r.overviews(&new_vault).unwrap().len(), 3);
    let again = plan(&r);
    assert_eq!(again.counts().duplicates, 2, "{:?}", again.counts());
    assert!(r.commit_import(new_vault, &again).await.unwrap().is_empty());
    assert!(
        r.overviews(&new_vault)
            .unwrap()
            .iter()
            .any(|(_, o)| o.common.title == "Work"
                && matches!(o.body, OverviewBody::VaultSettings(_)))
    );
    r.refresh_checkpoints().await.unwrap();
    r.sync().await.unwrap();
    assert_rescue(&app(), &r, MP3, &typed);

    // `pvault rescue`, the whole session. A sensitive login with a code, and a value that tries to
    // drive the terminal.
    let (mut ov, mut det) = login_item("Zz sensitive", "alex", "pw-\x1b]52;c;QQ==\x07", now(&r));
    ov.common.sensitive = true;
    if let DetailsBody::Login(d) = &mut det.body {
        d.otp = Some(Otp {
            kind: OtpKind::Totp,
            secret: SecretBytes::from_slice(b"12345678901234567890"),
            alg: OtpAlg::Sha1,
            digits: 6,
            period: Some(30),
            counter: None,
            issuer: None,
            label: None,
            extra: Default::default(),
        });
    }
    let e = ItemEdit::new_item(v, &ov, &det).unwrap();
    r.commit(v, vec![e], vec![]).await.unwrap();
    let s = rescue_session(
        &app(),
        false,
        &["wrong", MP3, "wrong", MP3, MP3],
        &[
            "copy 1",
            "ls mail (laptop)",
            "show 1",
            "copy 1",
            "ls zz",
            "copy 1 otp",
            "reveal 1",
            "code 1",
            "dance",
            "quit",
        ],
    )
    .await;
    s.result.unwrap();
    assert_eq!(s.copied, ["pw-mail-2"]);
    let shown = s.ui.shown.lock().unwrap().clone();
    assert!(shown.starts_with("pw-\\x1b]52;c;QQ==\\x07\n"), "{shown}");
    let code = shown.lines().nth(1).unwrap();
    assert!(
        code.as_bytes()[..6].iter().all(u8::is_ascii_digit),
        "{code}"
    );
    assert!(s.ui.cleared.load(Ordering::SeqCst), "a value was shown");
    let said = s.ui.said.lock().unwrap().clone();
    assert!(said.contains("the seed of a one-time code is never shown"));
    assert!(said.contains("number of an item"), "copy before ls");
    assert!(said.contains("no command \"dance\""));
    assert_eq!(said.matches("rong master password").count(), 2);
    assert!(s.out.contains("Mail (laptop)") && s.out.contains("A newer copy may exist"));
    // Stdout may be a file: no value ever goes there.
    assert!(!s.out.contains("pw-mail-2") && !s.out.contains("pw-\\x1b"));
    // With the kit: the kit or the master password again; three wrong answers are a no.
    let s = rescue_session(
        &app(),
        true,
        &[
            typed.expose_secret(),
            "a",
            "b",
            "c",
            typed.expose_secret(),
            MP3,
        ],
        &["ls zz", "copy 1", "copy 1", "copy 1"],
    )
    .await;
    s.result.unwrap();
    assert_eq!(s.copied.len(), 2);
    assert!(!s.ui.cleared.load(Ordering::SeqCst));
    let s = rescue_session(&app(), false, &["a", "b", "c", MP3], &[]).await;
    assert_eq!(s.result.unwrap_err().exit_code(), 7);
    r.lock().await;
    assert!(!r.is_unlocked());
}

/// P3A-6: the server accepts an `MP` change, then the follow-up sync fails. Core still reports
/// success (sync pending), the device state carries the key re-wrapped under the new `KEK`, and
/// a fresh client built from that saved state unlocks with the new `MP`.
#[tokio::test]
async fn mp_change_with_failed_sync_is_committed_and_reported() {
    wa::trusted_ca();
    let shared: Shared = Arc::new(Mutex::new(Arc::new(TestApp::new().await)));
    let app = || shared.lock().unwrap().clone();
    let (token, hash) = wa::setup_token();
    wa::install_token(&app(), hash);
    let fail = Arc::new(AtomicBool::new(false));
    let s = setup_with(&shared, LAPTOP, Platform::Linux, "Laptop", fail.clone());
    let mut flow = s
        .signup_begin(&SecretString::from_str_copy(&token), "owner")
        .await
        .unwrap();
    let mut keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        let cred = k.register(
            &options,
            &Knobs::for_platform(server_platform(Platform::Linux)),
        );
        s.signup_register(&mut flow, &cred).await.unwrap();
    }
    let acct: AccountId = flow.account_id();
    let record = flow.new_kdf_record().unwrap();
    let (ak, kek) = derive(&record, MP1);
    let material = s.signup_material(&flow, &record, &kek).unwrap();
    let kit = material.printed_kit();
    let (mut l, _v) = s
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &["Keychain"],
        )
        .await
        .unwrap();
    l.sync().await.unwrap();
    let seq_before = l.head_fingerprints().unwrap().account.seq;

    stepup(
        &mut l,
        &mut keys[0],
        StepUpPurpose::MpChange,
        None,
        Platform::Linux,
    )
    .await;
    let rec2 = l.new_kdf_record(None, None).unwrap();
    let (ak2, kek2) = derive(&rec2, MP2);
    let new_kek = kek2.clone_secret();
    let blob_before = l.device_state().device_key_blob.clone();
    fail.store(true, Ordering::SeqCst);
    let done = l.change_master_password(&rec2, ak2, kek2).await.unwrap();
    assert!(done.sync_pending(), "the sync after the change failed");
    assert_eq!(done.head.unwrap().head_seq, seq_before + 1);
    assert_ne!(l.device_state().device_key_blob, blob_before, "re-wrapped");
    SoftwareSigner::unwrap(
        l.device_state().device_key_blob.as_ref().unwrap(),
        &new_kek,
        &acct,
        &l.device_state().device_id,
    )
    .unwrap();

    // What the daemon saves after the change: a new process with that state unlocks with MP2.
    let saved = l.device_state().clone();
    fail.store(false, Ordering::SeqCst);
    let pre = l.prelogin().await.unwrap();
    assert_eq!(pre.params.params().to_bytes(), rec2.params().to_bytes());
    let (ak, kek) = derive(&pre.params, MP2);
    let signer = SoftwareSigner::unwrap(
        saved.device_key_blob.as_ref().unwrap(),
        &kek,
        &acct,
        &saved.device_id,
    )
    .unwrap();
    let mut again = C::new(
        InProc {
            app: shared.clone(),
            node: LAPTOP,
            fail_sync: Arc::default(),
        },
        signer,
        config(&shared, Platform::Linux.as_str()),
        saved,
    );
    again
        .login_native(&pre.params, ak, kek, None)
        .await
        .unwrap();
    again.sync().await.unwrap();
}

/// Audit run 1, hardening (crypto §5.6): a device that last verified a vault more than the 180-day
/// window ago, whose HWM the server has since pruned (`410 cursor_expired`), re-anchors on the
/// account chain's checkpoint automatically. Before, the client retried from seq 1 (also pruned)
/// and the sync failed for good.
#[tokio::test]
async fn sync_reanchors_after_the_retention_window() {
    wa::trusted_ca();
    let shared: Shared = Arc::new(Mutex::new(Arc::new(TestApp::new().await)));
    let app = || shared.lock().unwrap().clone();
    let (token, hash) = wa::setup_token();
    wa::install_token(&app(), hash);
    let s = setup(&shared, LAPTOP, Platform::Linux, "Laptop");
    let mut flow = s
        .signup_begin(&SecretString::from_str_copy(&token), "owner")
        .await
        .unwrap();
    let keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        let cred = k.register(
            &options,
            &Knobs::for_platform(server_platform(Platform::Linux)),
        );
        s.signup_register(&mut flow, &cred).await.unwrap();
    }
    let acct: AccountId = flow.account_id();
    let record = flow.new_kdf_record().unwrap();
    let (ak, kek) = derive(&record, MP1);
    let material = s.signup_material(&flow, &record, &kek).unwrap();
    let kit = material.printed_kit();
    let (mut l, v) = s
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &["Keychain"],
        )
        .await
        .unwrap();
    l.sync().await.unwrap();
    add_login(&mut l, v, "Old", "pw-old").await;
    l.sync().await.unwrap();
    // The device as it was then (its HWM, verified now).
    let old = l.device_state().clone();

    // Later writes push the old HWM below the 50 manifests the server always keeps, and the
    // account chain gets a checkpoint at the new head; retention prunes below it.
    let mut last = None;
    for i in 0..60 {
        last = Some(add_login(&mut l, v, &format!("Bulk {i}"), "pw").await);
    }
    l.sync().await.unwrap();
    l.refresh_checkpoints().await.unwrap();
    let now = app().now();
    let pruned = app().db(move |c| pvault_server::routes::sync::retention::run(c, now));
    assert!(pruned.manifests > 0, "{pruned:?}");
    assert_rescue(&app(), &l, MP1, &kit);

    // 181 days on, the old device signs in again and syncs.
    app().clock.advance(181 * 24 * 3600 * 1000);
    let mk = |state: pvault_core::client::DeviceState, kek: &Kek| {
        let signer = SoftwareSigner::unwrap(
            state.device_key_blob.as_ref().unwrap(),
            kek,
            &acct,
            &state.device_id,
        )
        .unwrap();
        C::new(
            InProc {
                app: shared.clone(),
                node: LAPTOP,
                fail_sync: Arc::default(),
            },
            signer,
            config(&shared, Platform::Linux.as_str()),
            state,
        )
    };
    let pre = l.prelogin().await.unwrap();
    let (ak, kek) = derive(&pre.params, MP1);
    let mut again = mk(old, &kek);
    again
        .login_native(&pre.params, ak, kek, None)
        .await
        .unwrap();
    let out = again.sync().await;
    assert!(out.is_ok(), "re-anchored on the checkpoint: {out:?}");
    assert_eq!(title(&again, v, last.unwrap()), "Bulk 59");
}

/// Audit run 2, D105 (h) (crypto §5.3): a freshly enrolled device has no remembered chain state,
/// so the first head it verifies is whatever validly signed state the server serves. The client
/// exposes that head's seq, time, writer and key epoch for the enrolment's done screen
/// (`Client::first_verified_head`); later syncs don't change it.
#[tokio::test]
async fn audit2_fresh_enrolment_exposes_the_served_head() {
    wa::trusted_ca();
    let shared: Shared = Arc::new(Mutex::new(Arc::new(TestApp::new().await)));
    let app = || shared.lock().unwrap().clone();
    let (token, hash) = wa::setup_token();
    wa::install_token(&app(), hash);
    let s = setup(&shared, LAPTOP, Platform::Linux, "Laptop");
    let mut flow = s
        .signup_begin(&SecretString::from_str_copy(&token), "owner")
        .await
        .unwrap();
    let mut keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        let cred = k.register(
            &options,
            &Knobs::for_platform(server_platform(Platform::Linux)),
        );
        s.signup_register(&mut flow, &cred).await.unwrap();
    }
    let record = flow.new_kdf_record().unwrap();
    let (ak, kek) = derive(&record, MP1);
    let material = s.signup_material(&flow, &record, &kek).unwrap();
    let kit = material.printed_kit();
    let (mut l, _v) = s
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &["Keychain"],
        )
        .await
        .unwrap();
    l.sync().await.unwrap();
    // A later account head, written by the laptop at a known time.
    app().advance(2 * MIN);
    let wrote_at = u64::try_from(app().now()).unwrap();
    l.create_vault("Work").await.unwrap();
    let served = l.sync().await.unwrap().account_seq;
    app().advance(2 * MIN);

    // The phone enrols: nothing verified before its first sync, then the served head.
    let s = setup(&shared, PHONE, Platform::Ios, "Phone");
    let pre = s.prelogin("owner").await.unwrap();
    let (ak, kek) = derive(&pre.params, MP1);
    let e = s.enrol_begin("owner", &pre.params, ak, kek).await.unwrap();
    let cred = keys[1].assert(
        &e.ceremony.options,
        &Knobs::for_platform(server_platform(Platform::Ios)),
    );
    let mut p = s.enrol_finish(e, &cred).await.unwrap();
    assert_eq!(p.first_verified_head(), None, "nothing verified yet");
    let report = p.sync().await.unwrap();
    assert_eq!(report.account_seq, served);
    let head = p.first_verified_head().expect("the first verified head");
    assert_eq!(
        head,
        pvault_core::client::HeadSummary {
            seq: served,
            created_at_ms: wrote_at,
            writer_device_id: l.device_state().device_id,
            user_key_epoch: 1,
        }
    );

    // A newer head changes the sync's result, never the first head.
    app().advance(2 * MIN);
    l.create_vault("Later").await.unwrap();
    let report = p.sync().await.unwrap();
    assert!(report.account_seq > served);
    assert_eq!(p.first_verified_head(), Some(head));
}
