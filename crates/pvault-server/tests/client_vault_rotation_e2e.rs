//! Vault key rotation through `pvault_core::client` (crypto §9, api.md §4.15): light and full,
//! alone (kind 0x00) and combined with a user-key rotation (kind 0x01, the full compromise
//! response), with attachments, a commit from another device landing during the rotation, an
//! interrupted commit, and the other device picking the rotated vault up on its next sync.
//!
//! Same in-process transport as `client_e2e.rs`, plus fault injection on `rotate-keys`.

mod common;
mod signup_webauthn_support;

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use common::*;
use pvault_core::attachment::CHUNK_SIZE;
use pvault_core::client::{
    Client, ClientConfig, CommitNote, Error, ItemEdit, MaybeSend, Method, Platform, Request,
    Response, Setup, SoftwareSigner, Transport, TransportError, VaultKeyRotation,
};
use pvault_core::device::StepUpPurpose;
use pvault_core::encoding::{DeviceId, ItemId, VaultId};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::model::{
    AttachmentRef, CommonDetails, CommonOverview, Details, DetailsBody, LoginDetails,
    LoginOverview, Overview, OverviewBody, UrlEntry,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use signup_webauthn_support as wa;
use signup_webauthn_support::{Key, Knobs};

const MP: &str = "test-only Kq7vR2xL9pT4wZ8mN3sB6yD1fG5";

type Shared = Arc<Mutex<Arc<TestApp>>>;
type Hook = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What happens to the next `rotate-keys` requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The request never reaches the server.
    Before,
    /// The server commits it, the answer is lost.
    After,
}

#[derive(Default)]
struct Faults {
    rotate: Mutex<Vec<Fault>>,
    /// Runs once right before the first `rotate-keys` request is forwarded.
    hook: Mutex<Option<Hook>>,
    /// While set, every attachment download answers `404 not_found` (a file that can't be read).
    hide_downloads: std::sync::atomic::AtomicBool,
}

struct InProc {
    app: Shared,
    node: Node,
    faults: Arc<Faults>,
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
        let rotate = path == "/v1/account/rotate-keys";
        let hidden = method == http::Method::GET
            && path.starts_with("/v1/attachments/")
            && self
                .faults
                .hide_downloads
                .load(std::sync::atomic::Ordering::SeqCst);
        let (fault, hook) = if rotate {
            let f = {
                let mut q = self.faults.rotate.lock().unwrap();
                if q.is_empty() {
                    None
                } else {
                    Some(q.remove(0))
                }
            };
            (f, self.faults.hook.lock().unwrap().take())
        } else {
            (None, None)
        };
        async move {
            if hidden {
                return Ok(Response {
                    status: 404,
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: br#"{"error":{"code":"not_found","message":"test: hidden","retry_after_s":null,"details":null}}"#.to_vec(),
                });
            }
            if let Some(h) = hook {
                h.await;
            }
            if fault == Some(Fault::Before) {
                return Err(TransportError::Io("test: dropped before the server".into()));
            }
            let mut r = app.req(method, &path).from(&node).client(None).no_csrf();
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            if let Some(b) = body {
                r = r.body(b);
            }
            let resp = r.send().await;
            if fault == Some(Fault::After) {
                return Err(TransportError::Io("test: answer lost".into()));
            }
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

fn setup(
    shared: &Shared,
    node: Node,
    platform: Platform,
    faults: Arc<Faults>,
) -> Setup<InProc, SoftwareSigner> {
    let s = shared.clone();
    Setup::new(
        InProc {
            app: shared.clone(),
            node,
            faults,
        },
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        ClientConfig::new(
            format!("{}/1.0.0", platform.as_str()),
            Arc::new(move || u64::try_from(s.lock().unwrap().now()).unwrap()),
        ),
        DeviceId::random(&mut OsRng).unwrap(),
        platform,
        platform.as_str(),
    )
}

struct World {
    keys: Vec<Key>,
    laptop: C,
    phone: C,
    vault: VaultId,
    faults: Arc<Faults>,
}

fn knobs(p: Platform) -> Knobs {
    use pvault_server::http::role::Platform as P;
    Knobs::for_platform(match p {
        Platform::Ios => P::Ios,
        _ => P::Linux,
    })
}

/// A laptop (sign-up) and an enrolled phone, both synced.
async fn world() -> World {
    wa::trusted_ca();
    let shared: Shared = Arc::new(Mutex::new(Arc::new(TestApp::new().await)));
    let app = shared.lock().unwrap().clone();
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let faults = Arc::new(Faults::default());
    let s = setup(&shared, LAPTOP, Platform::Linux, faults.clone());
    let mut flow = s
        .signup_begin(&SecretString::from_str_copy(&token), "owner")
        .await
        .unwrap();
    let mut keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        s.signup_register(&mut flow, &k.register(&options, &knobs(Platform::Linux)))
            .await
            .unwrap();
    }
    let record = flow.new_kdf_record().unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&SecretString::from_str_copy(MP), &record).unwrap();
    let material = s.signup_material(&flow, &record, &kek).unwrap();
    let kit = material.printed_kit();
    let (mut laptop, vault) = s
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &[],
        )
        .await
        .unwrap();
    laptop.sync().await.unwrap();

    let s = setup(&shared, PHONE, Platform::Ios, Arc::default());
    let pre = s.prelogin("owner").await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&SecretString::from_str_copy(MP), &pre.params).unwrap();
    let e = s.enrol_begin("owner", &pre.params, ak, kek).await.unwrap();
    let cred = keys[1].assert(&e.ceremony.options, &knobs(Platform::Ios));
    let mut phone = s.enrol_finish(e, &cred).await.unwrap();
    phone.sync().await.unwrap();
    World {
        keys,
        laptop,
        phone,
        vault,
        faults,
    }
}

fn now(c: &C) -> u64 {
    (c.config().clock)()
}

fn login(title: &str, pw: &str, now: u64) -> (Overview, Details) {
    (
        Overview::new(
            CommonOverview::new(title, now),
            OverviewBody::Login(LoginOverview {
                urls: vec![UrlEntry::web("https://example.test/login")],
                username: Some("alex".into()),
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

async fn add_login(c: &mut C, v: VaultId, t: &str, pw: &str) -> ItemId {
    let (ov, det) = login(t, pw, now(c));
    let e = ItemEdit::new_item(v, &ov, &det).unwrap();
    let id = e.item_id;
    c.commit(v, vec![e], vec![]).await.unwrap();
    id
}

fn password(c: &C, v: VaultId, id: ItemId) -> String {
    let DetailsBody::Login(d) = c.item(&v, &id).unwrap().1.body else {
        panic!("login")
    };
    d.password.unwrap().expose_secret().to_owned()
}

fn title(c: &C, v: VaultId, id: ItemId) -> String {
    c.item(&v, &id).unwrap().0.common.title
}

/// `(revision, vault_key_epoch)` of every record of `v` on `c`.
fn revisions(c: &C, v: VaultId) -> Vec<(ItemId, u64, u32)> {
    c.vault(&v)
        .unwrap()
        .records
        .values()
        .map(|r| (r.item_id, r.revision, r.vault_key_epoch))
        .collect()
}

async fn stepup(laptop: &mut C, keys: &mut [Key]) {
    let cer = laptop
        .begin_stepup(StepUpPurpose::RotateKeys, None)
        .await
        .unwrap();
    let cred = keys[0].assert(&cer.options, &knobs(Platform::Linux));
    laptop.answer_ceremony(&cer, &cred).await.unwrap();
}

/// Every record moved to `epoch` at `revision + 1`, and both devices read every item.
fn check_rotated(before: &[(ItemId, u64, u32)], after: &[(ItemId, u64, u32)], epoch: u32) {
    assert_eq!(before.len(), after.len());
    for ((id, rev, _), (id2, rev2, e2)) in before.iter().zip(after) {
        assert_eq!(id, id2);
        assert_eq!(*rev2, rev + 1, "revision + 1");
        assert_eq!(*e2, epoch);
    }
}

#[tokio::test]
async fn light_rotation_reaches_the_other_device_and_stale_edits_rebase() {
    let mut w = world().await;
    let v = w.vault;
    let mail = add_login(&mut w.laptop, v, "Mail", "pw-mail").await;
    let bank = add_login(&mut w.laptop, v, "Bank", "pw-bank").await;
    w.phone.sync().await.unwrap();
    // The phone starts an edit before the rotation and sends it after.
    let base = w.phone.edit_base(&v, &bank).unwrap();
    let before = revisions(&w.laptop, v);

    // Refused without the step-up.
    let e = w
        .laptop
        .rotate_vault_keys(VaultKeyRotation::Light, None, &mut |_| {})
        .await
        .unwrap_err();
    assert!(e.is_api("stepup_required"), "{e:?}");
    stepup(&mut w.laptop, &mut w.keys).await;
    let mut seen = Vec::new();
    let r = w
        .laptop
        .rotate_vault_keys(VaultKeyRotation::Light, None, &mut |p| seen.push(p))
        .await
        .unwrap();
    assert_eq!(r.vaults, vec![(v, 2)]);
    assert_eq!(r.items, before.len());
    assert_eq!(r.retries, 0);
    assert!(!seen.is_empty());
    assert_eq!(w.laptop.vault(&v).unwrap().key_epoch, 2);
    check_rotated(&before, &revisions(&w.laptop, v), 2);
    // The device's own rescue copy can be made at once (it is opened by the reader's code there).
    w.laptop.rescue_snapshot().unwrap();
    assert_eq!(password(&w.laptop, v, mail), "pw-mail");

    // A stale writer (still on the old epoch, not synced) gets a conflict, syncs onto the new key
    // and writes there.
    let (ov, det) = login("New", "pw-new", now(&w.phone));
    let fresh = ItemEdit::new_item(v, &ov, &det).unwrap();
    let fresh_id = fresh.item_id;
    let c = w.phone.commit(v, vec![fresh], vec![]).await.unwrap();
    assert_eq!(c.retries, 1, "built on the pre-rotation head");
    assert_eq!(
        w.phone.vault(&v).unwrap().records[&fresh_id].vault_key_epoch,
        2
    );

    // The other device picked the new epoch up on that sync, with nothing lost.
    assert_eq!(w.phone.vault(&v).unwrap().key_epoch, 2);
    assert_eq!(password(&w.phone, v, bank), "pw-bank");
    w.laptop.sync().await.unwrap();
    assert_eq!(revisions(&w.phone, v), revisions(&w.laptop, v));

    // Its edit, started at the old epoch, is merged and sealed under the new key.
    let (mut ov, det) = base.parts().unwrap();
    ov.common.title = "Bank (phone)".into();
    let c = w
        .phone
        .commit(v, vec![ItemEdit::update(base, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    assert!(
        c.notes.contains(&CommitNote::Merged { item_id: bank }),
        "{:?}",
        c.notes
    );
    let rec = &w.phone.vault(&v).unwrap().records[&bank];
    assert_eq!(rec.vault_key_epoch, 2);
    w.laptop.sync().await.unwrap();
    assert_eq!(title(&w.laptop, v, bank), "Bank (phone)");
    assert_eq!(password(&w.laptop, v, bank), "pw-bank");

    // A second rotation goes to epoch 3 (a fresh step-up each time).
    stepup(&mut w.laptop, &mut w.keys).await;
    let r = w
        .laptop
        .rotate_vault_keys(VaultKeyRotation::Light, None, &mut |_| {})
        .await
        .unwrap();
    assert_eq!(r.vaults, vec![(v, 3)]);
    w.phone.sync().await.unwrap();
    assert_eq!(title(&w.phone, v, bank), "Bank (phone)");
}

/// The attachment reference with another key (to show the old key opens nothing new).
fn with_key(r: AttachmentRef, other: AttachmentRef) -> AttachmentRef {
    AttachmentRef {
        key: other.key,
        ..r
    }
}

#[tokio::test]
async fn full_rotation_reencrypts_items_and_attachments() {
    let mut w = world().await;
    let v = w.vault;
    let doc = ItemId::random(&mut OsRng).unwrap();
    let plaintext: Vec<u8> = (0..(2 * CHUNK_SIZE + 77))
        .map(|i| (i % 253) as u8)
        .collect();
    let att = w
        .laptop
        .prepare_attachment(v, doc, "scan.pdf", "application/pdf", &plaintext)
        .unwrap();
    w.laptop.upload_attachment(&att).await.unwrap();
    let old_id = att.reference.attachment_id;
    let (mut ov, mut det) = login("Passport", "pw-doc", now(&w.laptop));
    ov.common.attachment_count = Some(1);
    det.common.attachments.push(att.into_reference());
    let e = ItemEdit::new_item_with_id(v, doc, &ov, &det)
        .unwrap()
        .with_attachments(vec![old_id]);
    w.laptop.commit(v, vec![e], vec![]).await.unwrap();
    w.phone.sync().await.unwrap();
    let old_ref = w
        .phone
        .item(&v, &doc)
        .unwrap()
        .1
        .common
        .attachments
        .remove(0);
    let before = revisions(&w.laptop, v);

    stepup(&mut w.laptop, &mut w.keys).await;
    let r = w
        .laptop
        .rotate_vault_keys(
            VaultKeyRotation::Full { attachments: true },
            None,
            &mut |_| {},
        )
        .await
        .unwrap();
    assert_eq!(r.attachments, 1);
    assert_eq!(r.attachments_skipped, 0);
    check_rotated(&before, &revisions(&w.laptop, v), 2);

    w.phone.sync().await.unwrap();
    let (ov, mut det) = w.phone.item(&v, &doc).unwrap();
    assert_eq!(ov.common.attachment_count, Some(1));
    let new_ref = det.common.attachments.remove(0);
    assert_ne!(new_ref.attachment_id, old_id, "a new blob");
    assert_ne!(new_ref.key.expose_secret(), old_ref.key.expose_secret());
    assert_eq!(new_ref.name, "scan.pdf");
    let got = w.phone.download_attachment(v, doc, &new_ref).await.unwrap();
    assert_eq!(got.expose_secret(), plaintext.as_slice());
    // The old AttachmentKey opens nothing written by the rotation.
    let e = w
        .phone
        .download_attachment(v, doc, &with_key(new_ref, old_ref))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Core(_)), "{e:?}");
    assert_eq!(password(&w.phone, v, doc), "pw-doc");
}

#[tokio::test]
async fn full_compromise_rotation_changes_user_and_vault_keys_in_one_commit() {
    let mut w = world().await;
    let v = w.vault;
    let mail = add_login(&mut w.laptop, v, "Mail", "pw-mail").await;
    w.phone.sync().await.unwrap();
    let before = revisions(&w.laptop, v);

    stepup(&mut w.laptop, &mut w.keys).await;
    let rot = w.laptop.prepare_rotation().unwrap();
    let kit = rot.printed();
    let r = w
        .laptop
        .commit_rotation_with(
            rot,
            kit.expose_secret(),
            VaultKeyRotation::Full { attachments: true },
            None,
            &mut |_| {},
        )
        .await
        .unwrap();
    assert!(!r.pastes_need_reset());
    assert_eq!(w.laptop.device_state().verifier.current_epoch, Some(2));
    assert_eq!(w.laptop.device_state().verifier.epoch_keys.len(), 2);
    assert_eq!(w.laptop.vault(&v).unwrap().key_epoch, 2);
    check_rotated(&before, &revisions(&w.laptop, v), 2);

    w.phone.sync().await.unwrap();
    assert_eq!(w.phone.device_state().verifier.current_epoch, Some(2));
    assert_eq!(w.phone.vault(&v).unwrap().key_epoch, 2);
    assert_eq!(password(&w.phone, v, mail), "pw-mail");
    // Writes after it work on both devices.
    add_login(&mut w.phone, v, "After", "pw-after").await;
    w.laptop.sync().await.unwrap();
}

#[tokio::test]
async fn a_commit_landing_during_the_rotation_is_kept() {
    let mut w = world().await;
    let v = w.vault;
    let bank = add_login(&mut w.laptop, v, "Bank", "pw-bank").await;
    w.phone.sync().await.unwrap();

    // The phone edits the item between the laptop's sync and its rotate-keys request.
    let mut phone = w.phone;
    let (tx, rx) = tokio::sync::oneshot::channel();
    *w.faults.hook.lock().unwrap() = Some(Box::pin(async move {
        let b = phone.edit_base(&v, &bank).unwrap();
        let (ov, det) = b.parts().unwrap();
        let DetailsBody::Login(mut d) = det.body else {
            panic!("login")
        };
        d.password = Some(SecretString::from_str_copy("pw-bank-2"));
        let det = Details::new(det.common, DetailsBody::Login(d));
        phone
            .commit(v, vec![ItemEdit::update(b, &ov, &det).unwrap()], vec![])
            .await
            .unwrap();
        let _ = tx.send(phone);
    }));
    stepup(&mut w.laptop, &mut w.keys).await;
    let r = w
        .laptop
        .rotate_vault_keys(
            VaultKeyRotation::Full { attachments: false },
            None,
            &mut |_| {},
        )
        .await
        .unwrap();
    let mut phone = rx.await.unwrap();
    assert_eq!(r.retries, 1, "rebuilt on the phone's commit");
    assert_eq!(
        password(&w.laptop, v, bank),
        "pw-bank-2",
        "the edit survived"
    );
    assert_eq!(
        w.laptop.vault(&v).unwrap().records[&bank].vault_key_epoch,
        2
    );
    phone.sync().await.unwrap();
    assert_eq!(password(&phone, v, bank), "pw-bank-2");
}

#[tokio::test]
async fn an_interrupted_rotation_leaves_one_consistent_state() {
    let mut w = world().await;
    let v = w.vault;
    let mail = add_login(&mut w.laptop, v, "Mail", "pw-mail").await;
    let before = revisions(&w.laptop, v);

    // Lost before the server (both tries): nothing changed, run it again.
    stepup(&mut w.laptop, &mut w.keys).await;
    *w.faults.rotate.lock().unwrap() = vec![Fault::Before, Fault::Before];
    let e = w
        .laptop
        .rotate_vault_keys(VaultKeyRotation::Light, None, &mut |_| {})
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Transport(_)), "{e:?}");
    w.laptop.sync().await.unwrap();
    assert_eq!(w.laptop.vault(&v).unwrap().key_epoch, 1);
    assert_eq!(revisions(&w.laptop, v), before);
    // The step-up was never used: the rerun goes through.
    w.laptop
        .rotate_vault_keys(VaultKeyRotation::Light, None, &mut |_| {})
        .await
        .unwrap();
    assert_eq!(w.laptop.vault(&v).unwrap().key_epoch, 2);

    // Committed, the answer lost on the first try: the resend (same Idempotency-Key) gets the
    // stored answer.
    stepup(&mut w.laptop, &mut w.keys).await;
    *w.faults.rotate.lock().unwrap() = vec![Fault::After];
    let r = w
        .laptop
        .rotate_vault_keys(
            VaultKeyRotation::Full { attachments: false },
            None,
            &mut |_| {},
        )
        .await
        .unwrap();
    assert_eq!(r.vaults, vec![(v, 3)]);

    // Committed, both answers lost: the client errs, the next sync shows the rotated vault.
    stepup(&mut w.laptop, &mut w.keys).await;
    *w.faults.rotate.lock().unwrap() = vec![Fault::After, Fault::After];
    w.laptop
        .rotate_vault_keys(VaultKeyRotation::Light, None, &mut |_| {})
        .await
        .unwrap_err();
    w.laptop.sync().await.unwrap();
    assert_eq!(w.laptop.vault(&v).unwrap().key_epoch, 4);
    assert_eq!(password(&w.laptop, v, mail), "pw-mail");
    w.phone.sync().await.unwrap();
    assert_eq!(w.phone.vault(&v).unwrap().key_epoch, 4);
    assert_eq!(password(&w.phone, v, mail), "pw-mail");
}

#[tokio::test]
async fn a_user_key_rotation_elsewhere_voids_a_prepared_one() {
    let mut w = world().await;
    let v = w.vault;
    let mail = add_login(&mut w.laptop, v, "Mail", "pw-mail").await;
    w.phone.sync().await.unwrap();
    // The laptop prepares; the phone rotates the user keys first.
    let rot = w.laptop.prepare_rotation().unwrap();
    let kit = rot.printed();
    let cer = w
        .phone
        .begin_stepup(StepUpPurpose::RotateKeys, None)
        .await
        .unwrap();
    let cred = w.keys[1].assert(&cer.options, &knobs(Platform::Ios));
    w.phone.answer_ceremony(&cer, &cred).await.unwrap();
    let prot = w.phone.prepare_rotation().unwrap();
    let pkit = prot.printed();
    w.phone
        .commit_rotation(prot, pkit.expose_secret())
        .await
        .unwrap();

    // The laptop's prepared bundle is for epoch 2, which is taken: refused, nothing written.
    stepup(&mut w.laptop, &mut w.keys).await;
    let e = w
        .laptop
        .commit_rotation_with(
            rot,
            kit.expose_secret(),
            VaultKeyRotation::Light,
            None,
            &mut |_| {},
        )
        .await
        .unwrap_err();
    assert_eq!(e, Error::ConflictRetriesExhausted);
    w.laptop.sync().await.unwrap();
    assert_eq!(w.laptop.device_state().verifier.current_epoch, Some(2));
    assert_eq!(w.laptop.vault(&v).unwrap().key_epoch, 1);
    assert_eq!(password(&w.laptop, v, mail), "pw-mail");
    // Prepared again, it goes through.
    let rot = w.laptop.prepare_rotation().unwrap();
    let kit = rot.printed();
    w.laptop
        .commit_rotation_with(
            rot,
            kit.expose_secret(),
            VaultKeyRotation::Light,
            None,
            &mut |_| {},
        )
        .await
        .unwrap();
    assert_eq!(w.laptop.device_state().verifier.current_epoch, Some(3));
    w.phone.sync().await.unwrap();
    assert_eq!(password(&w.phone, v, mail), "pw-mail");
}

#[tokio::test]
async fn attachments_prepared_before_the_step_up_and_a_broken_one_is_skipped() {
    let mut w = world().await;
    let v = w.vault;
    // A good attachment.
    let good = ItemId::random(&mut OsRng).unwrap();
    let att = w
        .laptop
        .prepare_attachment(v, good, "a.txt", "text/plain", b"hello attachment")
        .unwrap();
    w.laptop.upload_attachment(&att).await.unwrap();
    let good_att = att.reference.attachment_id;
    let (mut ov, mut det) = login("Good", "pw-good", now(&w.laptop));
    ov.common.attachment_count = Some(1);
    det.common.attachments.push(att.into_reference());
    let e = ItemEdit::new_item_with_id(v, good, &ov, &det)
        .unwrap()
        .with_attachments(vec![good_att]);
    w.laptop.commit(v, vec![e], vec![]).await.unwrap();
    // A broken one: its blob was never uploaded (gone from the server).
    let broken = ItemId::random(&mut OsRng).unwrap();
    let lost = w
        .laptop
        .prepare_attachment(v, broken, "b.txt", "text/plain", b"never uploaded")
        .unwrap();
    let (mut ov, mut det) = login("Broken", "pw-broken", now(&w.laptop));
    ov.common.attachment_count = Some(1);
    det.common.attachments.push(lost.into_reference());
    let e = ItemEdit::new_item_with_id(v, broken, &ov, &det).unwrap();
    w.laptop.commit(v, vec![e], vec![]).await.unwrap();

    // The slow part first, then the step-up, then the commit.
    let prepared = w
        .laptop
        .prepare_rotation_attachments(&mut |_| {})
        .await
        .unwrap();
    assert_eq!((prepared.count(), prepared.skipped()), (1, 1));
    stepup(&mut w.laptop, &mut w.keys).await;
    let r = w
        .laptop
        .rotate_vault_keys(
            VaultKeyRotation::Full { attachments: true },
            Some(prepared),
            &mut |_| {},
        )
        .await
        .unwrap();
    assert_eq!((r.attachments, r.attachments_skipped), (1, 1));
    w.phone.sync().await.unwrap();
    let (_, mut det) = w.phone.item(&v, &good).unwrap();
    let new_ref = det.common.attachments.remove(0);
    assert_ne!(new_ref.attachment_id, good_att);
    let got = w
        .phone
        .download_attachment(v, good, &new_ref)
        .await
        .unwrap();
    assert_eq!(got.expose_secret(), b"hello attachment");
    // The broken item rotated too (new keys), its reference unchanged.
    assert_eq!(password(&w.phone, v, broken), "pw-broken");
    assert_eq!(
        w.phone.vault(&v).unwrap().records[&broken].vault_key_epoch,
        2
    );
}

/// OC-15 / crypto §24 G11: the skipped item is named (vault, item, file names), and "Retry these"
/// re-encrypts it later with an ordinary item put (no step-up), leaving nothing skipped.
#[tokio::test]
async fn skipped_attachments_are_named_and_a_retry_reencrypts_them() {
    let mut w = world().await;
    let v = w.vault;
    let item = ItemId::random(&mut OsRng).unwrap();
    let att = w
        .laptop
        .prepare_attachment(v, item, "scan.pdf", "application/pdf", b"synthetic scan")
        .unwrap();
    w.laptop.upload_attachment(&att).await.unwrap();
    let old_id = att.reference.attachment_id;
    let (mut ov, mut det) = login("Scanned", "pw-scan", now(&w.laptop));
    ov.common.attachment_count = Some(1);
    det.common.attachments.push(att.into_reference());
    let e = ItemEdit::new_item_with_id(v, item, &ov, &det)
        .unwrap()
        .with_attachments(vec![old_id]);
    w.laptop.commit(v, vec![e], vec![]).await.unwrap();

    // The file can't be read during the rotation: the item keeps its old attachment key, named.
    w.faults
        .hide_downloads
        .store(true, std::sync::atomic::Ordering::SeqCst);
    stepup(&mut w.laptop, &mut w.keys).await;
    let r = w
        .laptop
        .rotate_vault_keys(
            VaultKeyRotation::Full { attachments: true },
            None,
            &mut |_| {},
        )
        .await
        .unwrap();
    assert_eq!(r.attachments_skipped, 1);
    assert_eq!(r.skipped_items.len(), 1);
    let s = &r.skipped_items[0];
    assert_eq!((s.vault_id, s.item_id), (v, item));
    assert_eq!(s.attachment_names, vec!["scan.pdf".to_string()]);
    let rev = w.laptop.vault(&v).unwrap().records[&item].revision;

    // Still unreadable: the retry names it again and writes nothing.
    let again = w
        .laptop
        .retry_rotation_attachments(&[(v, item)], &mut |_| {})
        .await
        .unwrap();
    assert_eq!((again.items, again.attachments), (0, 0));
    assert_eq!(again.skipped_items, r.skipped_items);
    assert_eq!(w.laptop.vault(&v).unwrap().records[&item].revision, rev);

    // Readable again: "Retry these" re-encrypts it, without a step-up, and nothing is left.
    w.faults
        .hide_downloads
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let done = w
        .laptop
        .retry_rotation_attachments(&[(v, item)], &mut |_| {})
        .await
        .unwrap();
    assert_eq!((done.items, done.attachments, done.retries), (1, 1, 0));
    assert!(done.skipped_items.is_empty());
    let rec = &w.laptop.vault(&v).unwrap().records[&item];
    assert_eq!((rec.revision, rec.vault_key_epoch), (rev + 1, 2));
    w.phone.sync().await.unwrap();
    let (_, mut det) = w.phone.item(&v, &item).unwrap();
    let new_ref = det.common.attachments.remove(0);
    assert_ne!(new_ref.attachment_id, old_id, "a new attachment id and key");
    assert_eq!(new_ref.name, "scan.pdf");
    let got = w
        .phone
        .download_attachment(v, item, &new_ref)
        .await
        .unwrap();
    assert_eq!(got.expose_secret(), b"synthetic scan");
    assert_eq!(password(&w.phone, v, item), "pw-scan");
}
