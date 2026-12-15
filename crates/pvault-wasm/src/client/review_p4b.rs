//! Phase 4 review B (docs/spec/review/phase4-extension-b.md): the reviewer's proof tests, turned into
//! regression tests that assert the fixed behaviour (names keep their `p4b<n>` prefix). A child of
//! `e2e`, so it reuses its in-process server helpers.

use std::sync::{Arc, Mutex};

use pvault_core::client::{
    DeviceSigner, DeviceState, ItemEdit, MaybeSend, Request, Response, Transport, TransportError,
};
use pvault_core::device::{SignAlg, StepUpPurpose};
use pvault_core::encoding::{AccountId, decode_b64url, encode_b64url};
use pvault_core::model::{FrameOriginEntry, OverviewBody};

use super::*;

const MP2: &str = "test-only Hd5sF8jW2qB6yC9gX4tN7kM3rV8";

fn inproc(app: &Arc<TestApp>) -> InProc {
    InProc {
        app: app.clone(),
        node: LAPTOP,
    }
}

/// Enrols the extension (as the lifecycle test does) and returns its session.
async fn enrol(app: &Arc<TestApp>, keys: &mut [Key]) -> Session<InProc> {
    let e = Enrolling::begin(
        inproc(app),
        config(app, "extension"),
        "owner",
        secret(MP),
        "Edge",
        None,
        ext_signer(),
    )
    .await
    .unwrap();
    let cer = json(&e.ceremony_json());
    let cred = keys[0].assert(&cer["options"], &Knobs::ok(wa::EXT));
    e.finish(&cred.to_string()).await.unwrap()
}

/// Marks `item` sensitive from the laptop (D24) and syncs the extension.
async fn make_sensitive(
    laptop: &mut Client<InProc, SoftwareSigner>,
    s: &mut Session<InProc>,
    v: VaultId,
    item: ItemId,
) {
    let base = laptop.edit_base(&v, &item).unwrap();
    let (mut ov, det) = base.parts().unwrap();
    ov.common.sensitive = true;
    laptop
        .commit(v, vec![ItemEdit::update(base, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    s.sync().await.unwrap();
}

/// Changes the account's KDF record from the laptop (step-up, device-op `0x05`), with `new_mp` as
/// the master password (the same one = an honest re-salt).
async fn change_mp(laptop: &mut Client<InProc, SoftwareSigner>, key: &mut Key, new_mp: &str) {
    let cer = laptop
        .begin_stepup(StepUpPurpose::MpChange, None)
        .await
        .unwrap();
    let cred = key.assert(&cer.options, &Knobs::ok(wa::LINUX));
    laptop.answer_ceremony(&cer, &cred).await.unwrap();
    let rec = laptop.new_kdf_record(None, None).unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&secret(new_mp), &rec).unwrap();
    let done = laptop.change_master_password(&rec, ak, kek).await.unwrap();
    assert!(!done.sync_pending());
}

/// A transport that changes the pre-login answer (what a hostile or compromised server can send) and
/// records every path it was asked for.
#[derive(Clone)]
struct Tamper {
    inner: InProc,
    paths: Arc<Mutex<Vec<String>>>,
}

impl Transport for Tamper {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        let inner = self.inner.clone();
        let paths = self.paths.clone();
        async move {
            let path = req.path.clone();
            paths.lock().unwrap().push(path.clone());
            let mut r = inner.send(req).await?;
            if path == "/v1/prelogin" && r.status == 200 {
                let mut v: Value = serde_json::from_slice(&r.body).unwrap();
                let mut p = decode_b64url(v["kdf_params"].as_str().unwrap()).unwrap();
                let n = p.len();
                p[n - 1] ^= 1; // last salt byte
                v["kdf_params"] = Value::String(encode_b64url(&p));
                r.body = serde_json::to_vec(&v).unwrap();
            }
            Ok(r)
        }
    }
}

/// P4B-1 (fixed): a pre-login answer with another record (one salt bit) and the **right** `MP` never
/// sends the extension to enrolment. The login is tried with the served record; the server refuses it:
/// `kdf_changed_mp_refused`, nothing reset.
#[tokio::test]
async fn p4b1_tampered_prelogin_never_forces_reenrolment() {
    let app = Arc::new(wa::app_with_extension().await);
    let (_laptop, _v, _item, mut keys) = signup(&app).await;
    let s = enrol(&app, &mut keys).await;
    let st = decode_state(&s.device_state()).unwrap();
    assert!(st.remembered_kdf.is_some());
    s.lock().await;

    let paths = Arc::new(Mutex::new(Vec::new()));
    let t = Tamper {
        inner: inproc(&app),
        paths: paths.clone(),
    };
    let r = Session::unlock(
        t,
        config(&app, "extension"),
        st.clone(),
        ext_signer(),
        secret(MP),
    )
    .await;
    assert_eq!(
        r.err(),
        Some("kdf_changed_mp_refused"),
        "right MP, tampered record"
    );
    assert!(
        paths.lock().unwrap().len() > 1,
        "the login was tried, not decided on the pre-login alone"
    );

    // The untampered server still unlocks with the same state and MP.
    assert!(
        Session::unlock(
            inproc(&app),
            config(&app, "extension"),
            st,
            ext_signer(),
            secret(MP)
        )
        .await
        .is_ok()
    );
}

/// P4B-1 (fixed): an honest re-salt on another device (same `MP`) unlocks the extension without
/// re-enrolling; the first sync accepts the signed change and remembers the new record.
#[tokio::test]
async fn p4b1_honest_resalt_unlocks_without_reenrolment() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, _v, _item, mut keys) = signup(&app).await;
    let s = enrol(&app, &mut keys).await;
    let st = decode_state(&s.device_state()).unwrap();
    s.lock().await;
    change_mp(&mut laptop, &mut keys[0], MP).await;
    let s = Session::unlock(
        inproc(&app),
        config(&app, "extension"),
        st.clone(),
        ext_signer(),
        secret(MP),
    )
    .await
    .unwrap();
    let after = decode_state(&s.device_state()).unwrap();
    assert_ne!(after.remembered_kdf, st.remembered_kdf, "the signed change");
    assert_eq!(
        after.remembered_kdf,
        laptop.device_state().remembered_kdf,
        "the account's new record"
    );
}

/// P4B-1 / OPEN-11: an `MP` change on another device no longer needs a re-enrolment (the WebCrypto
/// key doesn't depend on the `MP`): the old `MP` is `kdf_changed_mp_refused`, the new one unlocks and
/// the first sync takes the signed change.
#[tokio::test]
async fn p4b1_mp_change_elsewhere_unlocks_with_the_new_mp() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, _v, _item, mut keys) = signup(&app).await;
    let s = enrol(&app, &mut keys).await;
    let st = decode_state(&s.device_state()).unwrap();
    s.lock().await;
    change_mp(&mut laptop, &mut keys[0], MP2).await;
    let r = Session::unlock(
        inproc(&app),
        config(&app, "extension"),
        st.clone(),
        ext_signer(),
        secret(MP),
    )
    .await;
    assert_eq!(r.err(), Some("kdf_changed_mp_refused"));
    let s = Session::unlock(
        inproc(&app),
        config(&app, "extension"),
        st,
        ext_signer(),
        secret(MP2),
    )
    .await
    .unwrap();
    let after = decode_state(&s.device_state()).unwrap();
    assert_eq!(after.remembered_kdf, laptop.device_state().remembered_kdf);
}

/// A device state from Phase 4's first build (Ed25519 seed wrapped by `KEK` in the state, the
/// `SoftwareSigner` path): `st` turned into one.
fn software_key_state(st: &DeviceState) -> DeviceState {
    let mut old = st.clone();
    let k = SoftwareSigner::generate(&mut OsRng).unwrap();
    let kek = pvault_core::kdf::Kek::random(&mut OsRng).unwrap();
    old.sign_alg = SignAlg::Ed25519.code();
    old.sign_pk = k.public_key();
    old.device_key_blob = Some(
        k.wrap(&mut OsRng, &kek, &old.account_id, &old.device_id)
            .unwrap()
            .to_vec(),
    );
    old
}

/// Option (a), project lead 2026-11-17: an old `SoftwareSigner` state is refused at unlock with
/// `reenrol_required` before anything is sent. Enrolling again **with that state** and a fresh
/// WebCrypto key keeps its account and HWMs and checks the served record against the remembered one
/// (P4B-1); another account's state is refused.
#[tokio::test]
async fn old_software_key_state_reenrols_with_carry_over() {
    let app = Arc::new(wa::app_with_extension().await);
    let (laptop, _v, _item, mut keys) = signup(&app).await;
    let s = enrol(&app, &mut keys).await;
    let st = software_key_state(&decode_state(&s.device_state()).unwrap());
    s.lock().await;
    let st = decode_state(&st.encode()).unwrap();

    let paths = Arc::new(Mutex::new(Vec::new()));
    let t = Recorder {
        inner: inproc(&app),
        paths: paths.clone(),
    };
    let r = Session::unlock(
        t,
        config(&app, "extension"),
        st.clone(),
        ext_signer(),
        secret(MP),
    )
    .await;
    assert_eq!(r.err(), Some("reenrol_required"));
    assert!(
        paths.lock().unwrap().is_empty(),
        "refused before any request"
    );

    // Another account's state is refused before anything is sent to enrol/begin.
    let mut foreign = st.clone();
    foreign.account_id = AccountId::from_bytes([7; 16]);
    let err = Enrolling::begin(
        inproc(&app),
        config(&app, "extension"),
        "owner",
        secret(MP),
        "Edge",
        Some(foreign),
        signer(test_keys::ed25519()),
    )
    .await
    .err();
    assert_eq!(err, Some("account_id_changed"));

    // The re-enrolment with the stored state and a fresh key.
    let fresh = test_keys::p256(false);
    let e = Enrolling::begin(
        inproc(&app),
        config(&app, "extension"),
        "owner",
        secret(MP),
        "Edge",
        Some(st.clone()),
        signer(fresh.clone()),
    )
    .await
    .unwrap();
    let cer = json(&e.ceremony_json());
    let cred = keys[0].assert(&cer["options"], &Knobs::ok(wa::EXT));
    let s = e.finish(&cred.to_string()).await.unwrap();
    assert_eq!(
        s.first_verified_head_json(),
        None,
        "the state was carried over: not a fresh device (D105 (h))"
    );
    let new = decode_state(&s.device_state()).unwrap();
    assert_ne!(new.device_id, st.device_id, "a new device");
    assert_eq!(new.account_id, st.account_id);
    assert_eq!(new.device_key_blob, None);
    assert_eq!((new.sign_alg, &new.sign_pk), (fresh.0, &fresh.1));
    assert!(
        new.verifier.account.unwrap().seq >= st.verifier.account.unwrap().seq,
        "the HWM carried over"
    );
    assert_eq!(new.remembered_kdf, laptop.device_state().remembered_kdf);
    s.lock().await;
    assert!(
        Session::unlock(
            inproc(&app),
            config(&app, "extension"),
            new,
            signer(fresh),
            secret(MP)
        )
        .await
        .is_ok()
    );
}

/// Lead decision 2026-11-17: the D49 "Allow" on a sensitive (D24) item needs the item's fresh re-auth
/// grant, which it uses up; a non-sensitive item doesn't.
#[tokio::test]
async fn allow_frame_origin_on_a_sensitive_item_needs_the_mp() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let mut s = enrol(&app, &mut keys).await;
    make_sensitive(&mut laptop, &mut s, v, item).await;
    let (frame, top) = ("https://example.test/f", "https://shop.test/");
    assert_eq!(
        s.allow_frame_origin(v, item, frame, top).await.err(),
        Some("reauth_required")
    );
    s.reauthenticate(v, item, secret(MP)).unwrap();
    s.allow_frame_origin(v, item, frame, top).await.unwrap();
    // Already allowed: nothing to change, no grant needed.
    s.allow_frame_origin(v, item, frame, top).await.unwrap();
    // Another frame origin needs a fresh grant again (the last one was used up).
    assert_eq!(
        s.allow_frame_origin(v, item, "https://example.test/f", "https://other.test/")
            .await
            .err(),
        Some("reauth_required")
    );
}

/// Review D65B-4 (fixed): once unlock refused an old-kind state, the extension strips its `KEK`-wrapped
/// seed (no offline `MP` oracle in a copied profile). The stripped state is still refused at unlock
/// and still carries the account, the remembered record and the HWMs into a re-enrolment.
#[tokio::test]
async fn d65b4_stripped_old_state_keeps_carry_over() {
    let app = Arc::new(wa::app_with_extension().await);
    let (laptop, _v, _item, mut keys) = signup(&app).await;
    let s = enrol(&app, &mut keys).await;
    let current = s.device_state();
    let st = software_key_state(&decode_state(&current).unwrap());
    s.lock().await;
    // A current (WebCrypto) state is left alone.
    assert_eq!(strip_legacy_key(&current), Ok(None));
    let stripped = strip_legacy_key(&st.encode())
        .unwrap()
        .expect("old kind is stripped");
    let stripped = decode_state(&stripped).unwrap();
    assert_eq!(stripped.device_key_blob, None);
    let mut same = st.clone();
    same.device_key_blob = None;
    assert_eq!(stripped, same, "only the wrapped seed goes");
    assert_eq!(strip_legacy_key(&stripped.encode()), Ok(None), "idempotent");

    let r = Session::unlock(
        inproc(&app),
        config(&app, "extension"),
        stripped.clone(),
        ext_signer(),
        secret(MP),
    )
    .await;
    assert_eq!(r.err(), Some("reenrol_required"));

    let fresh = test_keys::p256(false);
    let e = Enrolling::begin(
        inproc(&app),
        config(&app, "extension"),
        "owner",
        secret(MP),
        "Edge",
        Some(stripped.clone()),
        signer(fresh),
    )
    .await
    .unwrap();
    let cer = json(&e.ceremony_json());
    let cred = keys[0].assert(&cer["options"], &Knobs::ok(wa::EXT));
    let s = e.finish(&cred.to_string()).await.unwrap();
    let new = decode_state(&s.device_state()).unwrap();
    assert_eq!(new.account_id, st.account_id);
    assert!(new.verifier.account.unwrap().seq >= st.verifier.account.unwrap().seq);
    assert_eq!(new.remembered_kdf, laptop.device_state().remembered_kdf);
    s.lock().await;
}

/// P4B-2 (fixed): `findForSave` never compares a submitted password with a **sensitive** item's: every
/// guess (the right one included) is `update` with `sensitive: true`, and the update needs the re-auth.
#[tokio::test]
async fn p4b2_find_for_save_is_no_oracle_for_sensitive_items() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let mut s = enrol(&app, &mut keys).await;
    make_sensitive(&mut laptop, &mut s, v, item).await;
    let url = "https://example.test/login";
    for guess in ["guess-1", "123456", "synthetic-pw-1"] {
        let d = json(&s.find_for_save(url, "alex", &secret(guess)).unwrap());
        assert_eq!(d["action"], "update", "{guess}");
        assert_eq!(d["sensitive"], true);
        assert_eq!(d["item_id"], item.to_b64url());
    }
    assert_eq!(
        s.update_password(v, item, url, secret("new-pw"))
            .await
            .err(),
        Some("reauth_required")
    );
    s.reauthenticate(v, item, secret(MP)).unwrap();
    s.update_password(v, item, url, secret("new-pw"))
        .await
        .unwrap();
}

/// P4B-3 (fixed): both writes check the item against the context. An allowance for a frame the item
/// doesn't match is `no_match`; so is a password update for a page the item doesn't match.
#[tokio::test]
async fn p4b3_writes_check_the_item_against_the_context() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let mut s = enrol(&app, &mut keys).await;
    // The item is for example.test; the frame is evil.test (no match, not even a sibling).
    assert_eq!(
        s.allow_frame_origin(v, item, "https://evil.test/", "https://top.test/")
            .await
            .err(),
        Some("no_match")
    );
    assert_eq!(
        s.update_password(v, item, "https://evil.test/", secret("x"))
            .await
            .err(),
        Some("no_match")
    );
    make_sensitive(&mut laptop, &mut s, v, item).await;
    assert_eq!(
        s.update_password(v, item, "https://example.test/", secret("x"))
            .await
            .err(),
        Some("reauth_required")
    );
    laptop.sync().await.unwrap();
    let (ov, det) = login_details(&laptop, v, item);
    let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
        panic!("login");
    };
    assert!(
        !lo.allowed_frame_origins
            .iter()
            .any(|e| matches!(e, FrameOriginEntry::Valid(a) if a.origin == "https://evil.test"))
    );
    assert_eq!(
        ld.password.as_ref().unwrap().expose_secret(),
        "synthetic-pw-1"
    );
}

/// P4B-4 (fixed): the D24 grant lasts 60 s: unused for longer (here across a sync) it is gone.
#[tokio::test]
async fn p4b4_reauth_grant_expires() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let mut s = enrol(&app, &mut keys).await;
    make_sensitive(&mut laptop, &mut s, v, item).await;
    let url = "https://example.test/";
    s.reauthenticate(v, item, secret(MP)).unwrap();
    s.sync().await.unwrap();
    app.advance(61_000);
    assert_eq!(
        s.fill_values(v, item, url, None, false).err(),
        Some("reauth_required")
    );
    s.reauthenticate(v, item, secret(MP)).unwrap();
    app.advance(30_000);
    let f = json(&s.fill_values(v, item, url, None, false).unwrap());
    assert_eq!(f["password"], "synthetic-pw-1");
}

/// P4B-5 (fixed): with two writable vaults (one backdated) nothing is chosen for the owner: a save
/// without a vault is `vault_choice_required`, the picker lists both, and the picked one is used.
#[tokio::test]
async fn p4b5_save_vault_is_never_chosen_by_a_claimed_date() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, _item, mut keys) = signup(&app).await;
    let other = laptop.create_vault("Other").await.unwrap();
    let settings = laptop
        .overviews(&other)
        .unwrap()
        .into_iter()
        .find(|(_, o)| matches!(o.body, OverviewBody::VaultSettings(_)))
        .map(|(i, _)| i)
        .expect("settings item");
    let base = laptop.edit_base(&other, &settings).unwrap();
    let (mut ov, det) = base.parts().unwrap();
    ov.common.created_at = 1;
    laptop
        .commit(
            other,
            vec![ItemEdit::update(base, &ov, &det).unwrap()],
            vec![],
        )
        .await
        .unwrap();
    let mut s = enrol(&app, &mut keys).await;
    let url = "https://new.example.test/";
    assert_eq!(
        s.save_login(url, "me", secret("pw-x"), None, None)
            .await
            .err(),
        Some("vault_choice_required")
    );
    let vaults = json(&s.writable_vaults().unwrap());
    assert_eq!(vaults.as_array().unwrap().len(), 2);
    let saved = json(
        &s.save_login(url, "me", secret("pw-x"), None, Some(v))
            .await
            .unwrap(),
    );
    assert_eq!(saved["vault_id"], v.to_b64url());
}

/// Owner bug 2026-11-18: the daemon's Keyring vault next to the personal vault doesn't make a save
/// ask for a vault; the picker still lists it and it can be named.
#[tokio::test]
async fn save_vault_skips_the_keyring_vault() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, _item, mut keys) = signup(&app).await;
    let k = laptop
        .create_vault(pvault_core::client::KEYRING_VAULT_NAME)
        .await
        .unwrap();
    let mut s = enrol(&app, &mut keys).await;
    let url = "https://new.example.test/";
    let saved = json(
        &s.save_login(url, "me", secret("pw-x"), None, None)
            .await
            .unwrap(),
    );
    assert_eq!(saved["vault_id"], v.to_b64url());
    assert_eq!(
        json(&s.writable_vaults().unwrap())
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let saved = json(
        &s.save_login(url, "me2", secret("pw-y"), None, Some(k))
            .await
            .unwrap(),
    );
    assert_eq!(saved["vault_id"], k.to_b64url());
}

/// Records every path, changes nothing.
#[derive(Clone)]
struct Recorder {
    inner: InProc,
    paths: Arc<Mutex<Vec<String>>>,
}

impl Transport for Recorder {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        self.paths.lock().unwrap().push(req.path.clone());
        self.inner.send(req)
    }
}

/// P4B-6 (fixed for `reauthenticate`): the third wrong `MP` in a row makes the session refuse every
/// re-auth, the right `MP` included, until a new unlock. A right one in between resets the count.
#[tokio::test]
async fn p4b6_reauthenticate_takes_three_tries() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let mut s = enrol(&app, &mut keys).await;
    make_sensitive(&mut laptop, &mut s, v, item).await;
    let wrong = |i: u32| secret(&format!("guess-{i}"));
    for round in 0..2 {
        for i in 0..2 {
            assert_eq!(
                s.reauthenticate(v, item, wrong(i)).err(),
                Some("invalid_credentials"),
                "round {round}"
            );
        }
        if round == 0 {
            s.reauthenticate(v, item, secret(MP)).unwrap();
        }
    }
    assert_eq!(
        s.reauthenticate(v, item, wrong(9)).err(),
        Some("reauth_locked")
    );
    assert_eq!(
        s.reauthenticate(v, item, secret(MP)).err(),
        Some("reauth_locked")
    );
    let st = decode_state(&s.device_state()).unwrap();
    s.lock().await;
    let mut s = Session::unlock(
        inproc(&app),
        config(&app, "extension"),
        st,
        ext_signer(),
        secret(MP),
    )
    .await
    .unwrap();
    s.reauthenticate(v, item, secret(MP)).unwrap();
}

/// P4B-6 residual removed (OPEN-11, crypto §21): nothing stored in the browser checks the `MP`, so
/// every unlock guess goes to the server's login (rate limit, alerts) and is refused there.
#[tokio::test]
async fn p4b6_unlock_guesses_go_to_the_server() {
    let app = Arc::new(wa::app_with_extension().await);
    let (_laptop, _v, _item, mut keys) = signup(&app).await;
    let s = enrol(&app, &mut keys).await;
    let st = decode_state(&s.device_state()).unwrap();
    s.lock().await;
    let paths = Arc::new(Mutex::new(Vec::new()));
    let t = Recorder {
        inner: inproc(&app),
        paths: paths.clone(),
    };
    for i in 0..3 {
        let r = Session::unlock(
            t.clone(),
            config(&app, "extension"),
            st.clone(),
            ext_signer(),
            secret(&format!("guess-{i}")),
        )
        .await;
        assert_eq!(r.err(), Some("invalid_credentials"));
    }
    let logins = paths
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/v1/auth/login")
        .count();
    assert_eq!(logins, 3, "each guess was judged by the server");
}

/// Concern C4 (fixed): `manualFillValues` fills a picked login into an unrelated https top page, but
/// never into an http page or a cross-origin frame, and a sensitive one only with the grant.
#[tokio::test]
async fn p4b_c4_manual_fill_has_a_binding_level_gate() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let mut s = enrol(&app, &mut keys).await;
    let f = json(
        &s.manual_fill_values(v, item, "https://other.test/login", None)
            .unwrap(),
    );
    assert_eq!(f["password"], "synthetic-pw-1");
    assert!(
        s.manual_fill_values(v, item, "https://other.test/f", Some("https://other.test/"))
            .is_ok(),
        "same-origin frame"
    );
    for (url, top) in [
        ("http://other.test/", None),
        ("https://pay.test/", Some("https://other.test/")),
        ("https://other.test/", Some("http://other.test/")),
        ("not a url", None),
    ] {
        assert_eq!(
            s.manual_fill_values(v, item, url, top).err(),
            Some("manual_fill_not_allowed"),
            "{url} in {top:?}"
        );
    }
    make_sensitive(&mut laptop, &mut s, v, item).await;
    assert_eq!(
        s.manual_fill_values(v, item, "https://other.test/", None)
            .err(),
        Some("reauth_required")
    );
    s.reauthenticate(v, item, secret(MP)).unwrap();
    assert!(
        s.manual_fill_values(v, item, "https://other.test/", None)
            .is_ok()
    );
}
