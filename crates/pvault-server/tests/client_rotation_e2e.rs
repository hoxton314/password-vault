//! The rotation queue through `pvault_core::client` (rotation-agent.md §2.3, §2.6; api.md §5.6):
//! two devices of one account race to save a candidate on the same item. The server's revision CAS
//! plus the core merge make the second save fail with `candidate_not_saved` (so its caller never
//! fills), the first device's candidate survives and is confirmed.
//!
//! Same in-process transport as `client_e2e.rs` (copied, without the sync-failure switch).

mod common;
mod signup_webauthn_support;

use std::sync::{Arc, Mutex};

use common::*;
use pvault_core::client::{
    Client, ClientConfig, ItemEdit, MaybeSend, Method, Platform, Request, Response, Setup,
    SoftwareSigner, Transport, TransportError,
};
use pvault_core::encoding::{DeviceId, ItemId, VaultId};
use pvault_core::generator::generate_password;
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, HistoryReason, LoginDetails,
    LoginOverview, Overview, OverviewBody, RotationReason, RotationState, SubStep, UrlEntry,
};
use pvault_core::rng::OsRng;
use pvault_core::rotation::{QueueContext, build_queue, progress, resolve_for_item};
use pvault_core::secret::SecretString;
use signup_webauthn_support as wa;
use signup_webauthn_support::{Key, Knobs};

const MP: &str = "test-only Kq7vR2xL9pT4wZ8mN3sB6yD1fG5";

type Shared = Arc<Mutex<Arc<TestApp>>>;

struct InProc {
    app: Shared,
    node: Node,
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
        async move {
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

fn setup(
    shared: &Shared,
    node: Node,
    platform: Platform,
    name: &str,
) -> Setup<InProc, SoftwareSigner> {
    let s = shared.clone();
    Setup::new(
        InProc {
            app: shared.clone(),
            node,
        },
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        ClientConfig::new(
            format!("{}/1.0.0", platform.as_str()),
            Arc::new(move || u64::try_from(s.lock().unwrap().now()).unwrap()),
        ),
        DeviceId::random(&mut OsRng).unwrap(),
        platform,
        name,
    )
}

fn server_platform(p: Platform) -> pvault_server::http::role::Platform {
    use pvault_server::http::role::Platform as P;
    match p {
        Platform::Ios => P::Ios,
        _ => P::Linux,
    }
}

fn login(c: &C, v: VaultId, id: ItemId) -> (LoginOverview, LoginDetails) {
    let (ov, det) = c.item(&v, &id).unwrap();
    match (ov.body, det.body) {
        (OverviewBody::Login(o), DetailsBody::Login(d)) => (o, d),
        _ => panic!("login"),
    }
}

/// A fresh candidate under the item's policy (the HIBP check is the caller's, skipped here).
fn candidate(c: &C, v: VaultId, id: ItemId) -> SecretString {
    let (lo, _) = login(c, v, id);
    let p = resolve_for_item(&lo, None).unwrap();
    generate_password(&mut OsRng, &p.policy).unwrap().secret
}

/// A fresh server, the laptop signed up (personal vault `v`), the phone enrolled and signed in; both
/// synced.
async fn two_devices() -> (C, C, VaultId) {
    wa::trusted_ca();
    let shared: Shared = Arc::new(Mutex::new(Arc::new(TestApp::new().await)));
    let app = || shared.lock().unwrap().clone();

    // Laptop signs up, phone enrols and signs in.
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
    let (ak, kek) = derive_auth_key_and_kek(&SecretString::from_str_copy(MP), &record).unwrap();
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

    let ps = setup(&shared, PHONE, Platform::Ios, "Phone");
    let pre = ps.prelogin("owner").await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&SecretString::from_str_copy(MP), &pre.params).unwrap();
    let e = ps.enrol_begin("owner", &pre.params, ak, kek).await.unwrap();
    let cred = keys[1].assert(
        &e.ceremony.options,
        &Knobs::for_platform(server_platform(Platform::Ios)),
    );
    let mut p = ps.enrol_finish(e, &cred).await.unwrap();
    p.sync().await.unwrap();
    let pre = p.prelogin().await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&SecretString::from_str_copy(MP), &pre.params).unwrap();
    p.login_native(&pre.params, ak, kek, None).await.unwrap();
    p.sync().await.unwrap();
    (l, p, v)
}

/// A login with a password, queued by hand from the laptop, `in_progress` at `signing_in`. Returns
/// the item id and the open attempt's id.
async fn started_item(l: &mut C, v: VaultId) -> (ItemId, pvault_core::model::AttemptId) {
    let now = (l.config().clock)();
    let ov = Overview::new(
        CommonOverview::new("Bank", now),
        OverviewBody::Login(LoginOverview {
            urls: vec![UrlEntry::web("https://bank.example.test/login")],
            username: Some("alex".into()),
            has_password: true,
            ..LoginOverview::default()
        }),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::Login(LoginDetails {
            password: Some(SecretString::from_str_copy("synthetic-old-pw")),
            ..LoginDetails::default()
        }),
    );
    let edit = ItemEdit::new_item(v, &ov, &det).unwrap();
    let id = edit.item_id;
    l.commit(v, vec![edit], vec![]).await.unwrap();
    l.rotation_flag(v, id, RotationReason::Manual)
        .await
        .unwrap();
    let (attempt, _) = l.rotation_start(v, id).await.unwrap();
    l.rotation_set_sub_step(v, id, SubStep::SigningIn)
        .await
        .unwrap();
    (id, attempt)
}

#[tokio::test]
async fn two_devices_race_a_candidate() {
    let (mut l, mut p, v) = two_devices().await;
    let (id, attempt) = started_item(&mut l, v).await;

    // Both devices hold the same base; the laptop saves first.
    p.sync().await.unwrap();
    let a = candidate(&l, v, id);
    let a_copy = a.clone_secret();
    l.rotation_save_candidate(v, id, a, "https://bank.example.test")
        .await
        .unwrap();
    let (lo, ld) = login(&l, v, id);
    let r = lo.rotation.unwrap();
    assert_eq!(
        (r.state, r.sub_step),
        (RotationState::InProgress, Some(SubStep::CandidateSaved))
    );
    let c = ld.rotation_secret.unwrap().candidate.unwrap();
    assert_eq!(c.attempt_id, attempt);
    assert_eq!(c.password, a_copy);

    // The phone, on the stale base, saves a different candidate: refused, it must not fill.
    let b = candidate(&p, v, id);
    let b_copy = b.clone_secret();
    let err = p
        .rotation_save_candidate(v, id, b, "https://bank.example.test")
        .await
        .unwrap_err();
    assert_eq!(err.code(), "candidate_not_saved", "{err:?}");
    // The laptop's candidate won; the phone's is in history as unused.
    l.sync().await.unwrap();
    let (_, ld) = login(&l, v, id);
    assert_eq!(
        ld.rotation_secret
            .as_ref()
            .unwrap()
            .candidate
            .as_ref()
            .unwrap()
            .password,
        a_copy
    );
    assert!(
        ld.history
            .iter()
            .any(|h| h.password == b_copy && h.reason == HistoryReason::UnusedCandidate)
    );

    // Submit, confirm: the candidate becomes the password, the old one goes to history.
    l.rotation_set_sub_step(v, id, SubStep::Submitted)
        .await
        .unwrap();
    l.rotation_confirm(v, id).await.unwrap();
    let (lo, ld) = login(&l, v, id);
    assert_eq!(lo.rotation.as_ref().unwrap().state, RotationState::Rotated);
    assert_eq!(ld.password.as_ref(), Some(&a_copy));
    assert_eq!(ld.history[0].reason, HistoryReason::Rotated);
    assert_eq!(ld.history[0].password.expose_secret(), "synthetic-old-pw");

    // The queue is empty again, progress counts one rotation.
    let ovs = l.overviews(&v).unwrap();
    let refs: Vec<(ItemId, &Overview)> = ovs.iter().map(|(i, o)| (*i, o)).collect();
    let q = build_queue(&refs, &QueueContext::default(), (l.config().clock)());
    assert!(q.ready.is_empty() && q.waiting.is_empty() && q.needs_you.is_empty());
    let pr = progress(&refs, &[], None, 0);
    assert_eq!((pr.rotated, pr.total, pr.rotated_today), (1, 1, 1));
}

/// Security review 1 (2026-11-18): the laptop abandons while the phone, on the stale base, saves a
/// candidate. A per-field merge would keep the laptop's `pending` and the phone's candidate (a
/// stray candidate no transition clears); `has_candidate ⇒ in_progress` makes it an invalid merge,
/// so the server keeps the laptop's record and the phone's version becomes a conflict copy.
#[tokio::test]
async fn abandon_racing_a_candidate_leaves_no_stray() {
    let (mut l, mut p, v) = two_devices().await;
    let (id, _) = started_item(&mut l, v).await;
    p.sync().await.unwrap();

    l.rotation_abandon(v, id).await.unwrap();
    let b = candidate(&p, v, id);
    let err = p
        .rotation_save_candidate(v, id, b, "https://bank.example.test")
        .await
        .unwrap_err();
    assert_eq!(err.code(), "candidate_not_saved", "{err:?}");

    l.sync().await.unwrap();
    let (lo, ld) = login(&l, v, id);
    let r = lo.rotation.as_ref().unwrap();
    assert_eq!(r.state, RotationState::Pending);
    assert!(!r.has_candidate);
    assert!(
        ld.rotation_secret
            .as_ref()
            .is_none_or(|s| s.candidate.is_none())
    );
    // The phone's candidate is in the conflict copy, still `in_progress` (a valid item).
    let copies: Vec<ItemId> = l
        .overviews(&v)
        .unwrap()
        .into_iter()
        .filter(|(_, o)| o.common.conflict_of == Some(id))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(copies.len(), 1);
    let (co, cd) = login(&l, v, copies[0]);
    pvault_core::model::check_login_invariants(&co, &cd).unwrap();
    let cr = co.rotation.unwrap();
    assert_eq!(cr.state, RotationState::InProgress);
    assert!(cr.has_candidate);
}

fn decoy_key(c: &C, v: VaultId) -> Option<[u8; 32]> {
    c.hibp_decoy_key(&v).unwrap().map(|k| *k.expose_secret())
}

/// Security review 1 (2026-11-18): two devices racing `ensure_hibp_decoy_key` on a vault without a
/// key end up with one key; no `vault_settings` conflict copy carries another (data-model §2.9,
/// set once).
#[tokio::test]
async fn two_devices_race_the_hibp_decoy_key() {
    // The personal vault without a key (as created before Phase 6), next to the Keyring vault. No
    // other vault holds a key, so creating one is allowed.
    let (mut l, mut p, v, _) = pre_phase6_with_keyring().await;
    assert_eq!(decoy_key(&l, v), None);
    assert_eq!(decoy_key(&p, v), None);

    // Both ensure from the same base; the phone's commit hits the laptop's and is merged.
    assert!(l.ensure_hibp_decoy_key(v).await.unwrap().is_some());
    let rep = p.ensure_hibp_decoy_key(v).await.unwrap().unwrap();
    use pvault_core::client::CommitNote;
    // The phone's commit went through the merge, without a conflict copy.
    assert!(
        rep.notes
            .iter()
            .any(|n| matches!(n, CommitNote::Merged { .. })),
        "{:?}",
        rep.notes
    );
    l.sync().await.unwrap();
    p.sync().await.unwrap();
    let k = decoy_key(&l, v).expect("a key");
    assert_eq!(decoy_key(&p, v), Some(k));

    // No vault_settings conflict copy carries a different key.
    let settings = pvault_core::model::ItemType::VaultSettings;
    for (i, o) in l.overviews(&v).unwrap() {
        if o.item_type() != settings {
            continue;
        }
        let (_, d) = l.item(&v, &i).unwrap();
        if let DetailsBody::VaultSettings(s) = d.body {
            assert!(
                s.hibp_decoy_key
                    .as_ref()
                    .is_none_or(|x| *x.expose_secret() == k),
                "a settings item with another key"
            );
        }
    }

    // Done once: repeated ensures change nothing.
    assert!(l.ensure_hibp_decoy_key(v).await.unwrap().is_none());
    assert!(p.ensure_hibp_decoy_key(v).await.unwrap().is_none());
    assert_eq!(decoy_key(&p, v), Some(k));
}

/// The account theme (data-model §2.9 `vault_settings.theme`): set on one device, read on the other
/// after a sync; unchanged sets don't commit; a concurrent change merges (§5.5) to one value both
/// devices agree on.
#[tokio::test]
async fn theme_syncs_between_devices() {
    use pvault_core::theme::Theme;
    let (mut l, mut p, v) = two_devices().await;
    assert_eq!(l.personal_vault_id().unwrap(), v);
    assert_eq!(l.theme().unwrap(), Theme::Graphite);
    assert_eq!(l.theme_value().unwrap(), None);
    // A settings item without a theme is a known value (graphite), not "not known yet".
    assert_eq!(l.theme_known().unwrap(), Some(Theme::Graphite));

    assert!(l.set_theme(Theme::Signal).await.unwrap().is_some());
    assert!(l.set_theme(Theme::Signal).await.unwrap().is_none());
    assert_eq!(l.theme().unwrap(), Theme::Signal);
    p.sync().await.unwrap();
    assert_eq!(p.theme().unwrap(), Theme::Signal);
    assert_eq!(p.theme_value().unwrap().as_deref(), Some("signal"));
    assert_eq!(p.theme_known().unwrap(), Some(Theme::Signal));

    // Kreatura (2026-11-25) syncs the same way.
    assert!(l.set_theme(Theme::Kreatura).await.unwrap().is_some());
    p.sync().await.unwrap();
    assert_eq!(p.theme().unwrap(), Theme::Kreatura);
    assert_eq!(p.theme_value().unwrap().as_deref(), Some("kreatura"));

    // Both change from the same base: the laptop's write lands first and wins.
    assert!(l.set_theme(Theme::Graphite).await.unwrap().is_some());
    p.set_theme(Theme::Signal).await.unwrap();
    l.sync().await.unwrap();
    p.sync().await.unwrap();
    assert_eq!(l.theme().unwrap(), p.theme().unwrap());
    assert_eq!(l.theme().unwrap(), Theme::Graphite);
}

/// D115 (data-model §22.1): the "Never here" list syncs, changes from the same base both stay, and
/// no conflict copy of the settings item appears.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn never_save_syncs_between_devices() {
    let (mut l, mut p, v) = two_devices().await;
    assert!(l.never_save_hosts().unwrap().is_empty());
    assert!(!l.is_never_save("https://a.test/"));
    p.sync().await.unwrap();
    assert!(
        l.set_never_save("https://A.test/login?x=1", true)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        l.set_never_save("https://a.test/", true)
            .await
            .unwrap()
            .is_none()
    );
    // The phone doesn't know about it yet.
    assert!(
        p.set_never_save("https://b.test/", true)
            .await
            .unwrap()
            .is_some()
    );
    l.sync().await.unwrap();
    p.sync().await.unwrap();
    for c in [&l, &p] {
        assert_eq!(c.never_save_hosts().unwrap(), ["a.test", "b.test"]);
        assert!(c.is_never_save("http://a.test:8080/x"));
        assert!(!c.is_never_save("https://sub.a.test/"));
        assert!(!c.is_never_save("chrome://settings"));
    }
    let settings = pvault_core::model::ItemType::VaultSettings;
    let n = l
        .overviews(&v)
        .unwrap()
        .iter()
        .filter(|(_, o)| o.item_type() == settings)
        .count();
    assert_eq!(n, 1, "no conflict copy");
    assert!(
        p.set_never_save("https://a.test/", false)
            .await
            .unwrap()
            .is_some()
    );
    l.sync().await.unwrap();
    assert_eq!(l.never_save_hosts().unwrap(), ["b.test"]);
    let e = l.set_never_save("about:blank", true).await.unwrap_err();
    assert_eq!(e.code(), "bad_url");
}

/// Edits the canonical `vault_settings` item of `v` and commits it.
async fn edit_settings(
    l: &mut C,
    v: VaultId,
    f: impl FnOnce(&mut pvault_core::model::Overview, &mut pvault_core::model::Details),
) {
    let settings = pvault_core::model::ItemType::VaultSettings;
    let id = l
        .overviews(&v)
        .unwrap()
        .into_iter()
        .find(|(_, o)| o.item_type() == settings)
        .map(|(i, _)| i)
        .unwrap();
    let base = l.edit_base(&v, &id).unwrap();
    let (mut ov, mut det) = base.parts().unwrap();
    f(&mut ov, &mut det);
    let edit = ItemEdit::update(base, &ov, &det).unwrap();
    l.commit(v, vec![edit], vec![]).await.unwrap();
}

/// The owner's account shape (owner bug 2026-11-18): the sign-up vault "Personal" from before
/// Phase 6 (no `hibp_decoy_key`) next to the daemon's "Keyring" vault (D63/D64, `create_vault`,
/// no key either). Returns the laptop, the phone, the personal vault and the Keyring vault.
async fn pre_phase6_with_keyring() -> (C, C, VaultId, VaultId) {
    let (mut l, mut p, v) = two_devices().await;
    // Drop the key the sign-up gave the vault, as an account signed up before Phase 6 has none.
    edit_settings(&mut l, v, |_, det| {
        let DetailsBody::VaultSettings(s) = &mut det.body else {
            panic!("vault_settings");
        };
        s.hibp_decoy_key = None;
    })
    .await;
    // The daemon's name (`pvault_core::client::KEYRING_VAULT_NAME`), as the owner's vault has it.
    let k = l.create_vault("Keyring").await.unwrap();
    l.sync().await.unwrap();
    p.sync().await.unwrap();
    for c in [&l, &p] {
        assert_eq!(decoy_key(c, v), None);
        assert_eq!(decoy_key(c, k), None);
        assert!(c.is_keyring_vault(&k).unwrap());
        assert!(!c.is_keyring_vault(&v).unwrap());
    }
    (l, p, v, k)
}

/// Owner bug 2026-11-18: with a pre-Phase-6 personal vault and the Keyring vault, the theme could
/// be neither read nor saved ("Couldn't save the theme"): the Keyring vault made the personal
/// vault ambiguous.
#[tokio::test]
async fn theme_with_keyring_vault_and_old_personal_vault() {
    use pvault_core::theme::Theme;
    let (mut l, mut p, v, _) = pre_phase6_with_keyring().await;
    assert_eq!(l.personal_vault_id().unwrap(), v);
    assert!(l.set_theme(Theme::Signal).await.unwrap().is_some());
    assert_eq!(l.theme_value().unwrap().as_deref(), Some("signal"));
    p.sync().await.unwrap();
    assert_eq!(p.theme().unwrap(), Theme::Signal);
}

/// Owner bug 2026-11-18: the HIBP check never started (`unknown_vault`); the decoy key is created
/// once, in the personal vault, never in the Keyring vault.
#[tokio::test]
async fn hibp_decoy_key_goes_to_personal_vault_not_keyring() {
    let (mut l, mut p, v, k) = pre_phase6_with_keyring().await;
    let pv = l.personal_vault_id().unwrap();
    assert_eq!(pv, v);
    assert!(l.ensure_hibp_decoy_key(pv).await.unwrap().is_some());
    let key = decoy_key(&l, v).expect("a key in the personal vault");
    assert_eq!(decoy_key(&l, k), None);
    p.sync().await.unwrap();
    assert_eq!(p.personal_vault_id().unwrap(), v);
    assert_eq!(decoy_key(&p, v), Some(key));
    assert_eq!(decoy_key(&p, k), None);
}

/// Owner bug 2026-11-18 (same cause): a new passkey with no vault named goes to the personal
/// vault, not `vault_choice_required` because of the Keyring vault; the Keyring vault can still
/// be named.
#[tokio::test]
async fn passkey_default_vault_skips_keyring() {
    use pvault_core::client::{PasskeyCreate, PasskeyTarget};
    let (mut l, _p, v, k) = pre_phase6_with_keyring().await;
    assert_eq!(l.passkey_vault(None).unwrap(), v);
    assert_eq!(l.passkey_vault(Some(k)).unwrap(), k);
    let created = l
        .passkey_create(PasskeyCreate {
            rp_id: "example.com",
            user_handle: b"user-1",
            user_name: "alice@example.com",
            display_name: None,
            client_data_hash: &[7; 32],
            algs: &[],
            exclude: &[],
            target: PasskeyTarget::NewLogin(None),
            uv: true,
            reauth: false,
            login_url: None,
            title: None,
        })
        .await
        .unwrap();
    assert_eq!(created.vault_id, v);
}

/// Two owned vaults besides the Keyring vault and none with a decoy key: still the owner's choice.
#[tokio::test]
async fn personal_vault_still_ambiguous_without_keyring() {
    use pvault_core::client::PersonalVaultError;
    let (mut l, _p, _v, _k) = pre_phase6_with_keyring().await;
    l.create_vault("Work").await.unwrap();
    l.sync().await.unwrap();
    assert_eq!(
        l.personal_vault_id(),
        Err(PersonalVaultError::VaultChoiceRequired)
    );
    assert_eq!(
        l.set_theme(pvault_core::theme::Theme::Signal)
            .await
            .unwrap_err()
            .code(),
        "vault_choice_required"
    );
}

/// CR-9 outranks the name (orchestrator 2026-11-18): a Keyring vault that already holds the
/// account's decoy key is the personal vault, no other vault gets a second key, and the HIBP
/// check's key stays readable.
#[tokio::test]
async fn keyring_vault_with_the_decoy_key_is_personal() {
    let (mut l, mut p, v, k) = pre_phase6_with_keyring().await;
    // The key ended up in the Keyring vault (no other vault had one, so it's allowed).
    assert!(l.ensure_hibp_decoy_key(k).await.unwrap().is_some());
    let key = decoy_key(&l, k).unwrap();
    assert_eq!(
        l.ensure_hibp_decoy_key(v).await.unwrap_err().code(),
        "hibp_decoy_key_elsewhere"
    );
    l.create_vault("Work").await.unwrap();
    l.sync().await.unwrap();
    p.sync().await.unwrap();
    for c in [&mut l, &mut p] {
        let pv = c.personal_vault_id().unwrap();
        assert_eq!(pv, k);
        // What the HIBP start does: no new key, the existing one is used.
        assert!(c.ensure_hibp_decoy_key(pv).await.unwrap().is_none());
        assert_eq!(decoy_key(c, pv), Some(key));
        assert_eq!(decoy_key(c, v), None);
    }
}

/// Review (2026-11-18): the keyed personal vault retitled "Keyring" stays the personal vault, and
/// no other vault can get a second decoy key (`ensure_hibp_decoy_key` fails closed).
#[tokio::test]
async fn retitled_personal_vault_gets_no_second_decoy_key() {
    let (mut l, mut p, v) = two_devices().await;
    let key = decoy_key(&l, v).expect("sign-up key");
    let w = l.create_vault("Work").await.unwrap();
    l.sync().await.unwrap();
    edit_settings(&mut l, v, |ov, _| ov.common.title = "Keyring".into()).await;
    l.sync().await.unwrap();
    p.sync().await.unwrap();
    assert!(l.is_keyring_vault(&v).unwrap());
    for c in [&mut l, &mut p] {
        assert_eq!(c.personal_vault_id().unwrap(), v);
        assert!(c.ensure_hibp_decoy_key(v).await.unwrap().is_none());
        assert_eq!(
            c.ensure_hibp_decoy_key(w).await.unwrap_err().code(),
            "hibp_decoy_key_elsewhere"
        );
        assert_eq!(decoy_key(c, w), None);
        assert_eq!(decoy_key(c, v), Some(key));
    }
}

/// A new item's default vault (logins, passkeys) skips the Keyring vault; it stays nameable.
#[tokio::test]
async fn default_vault_candidates_skip_keyring() {
    let (mut l, _p, v, k) = pre_phase6_with_keyring().await;
    assert_eq!(l.default_vault_candidates([k, v]).unwrap(), vec![v]);
    assert_eq!(
        l.default_vault_candidates([k]).unwrap(),
        Vec::<VaultId>::new()
    );
    let w = l.create_vault("Work").await.unwrap();
    l.sync().await.unwrap();
    assert_eq!(l.default_vault_candidates([v, k, w]).unwrap(), vec![v, w]);
}

/// Item icons (data-model §2.4 `icon`, §17): the host rule, the refresh rule, sync to the other
/// device, removal, and a concurrent write merging without a conflict copy (api.md §5.5).
#[tokio::test]
async fn item_icon_set_sync_remove_and_race() {
    use pvault_core::client::CommitNote;
    use pvault_core::icon::{REFRESH_AFTER_MS, decode_stored};
    let (mut l, mut p, v) = two_devices().await;
    let now = (l.config().clock)();
    let ov = Overview::new(
        CommonOverview::new("Mail", now),
        OverviewBody::Login(LoginOverview {
            urls: vec![UrlEntry::web("https://mail.example.test/login")],
            username: Some("alex".into()),
            ..LoginOverview::default()
        }),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::Login(LoginDetails::default()),
    );
    let edit = ItemEdit::new_item(v, &ov, &det).unwrap();
    let id = edit.item_id;
    l.commit(v, vec![edit], vec![]).await.unwrap();
    let page = "https://mail.example.test/inbox";
    let red = tiny_png([255, 0, 0]);
    let code = |r: Result<_, pvault_core::client::Error>| r.err().map(|e| e.code());

    assert!(l.item_icon_wanted(&id, page, now));
    assert!(!l.item_icon_wanted(&id, "https://evil.example.test/", now));
    assert!(!l.item_icon_wanted(&id, "http://mail.example.test/", now));
    assert_eq!(
        code(
            l.set_item_icon(id, "http://mail.example.test/", &red, now)
                .await
        ),
        Some("icon_not_https")
    );
    assert_eq!(
        code(
            l.set_item_icon(id, "https://example.test/", &red, now)
                .await
        ),
        Some("icon_host_mismatch")
    );
    assert_eq!(
        code(l.set_item_icon(id, page, b"<svg/>", now).await),
        Some("icon_not_png")
    );
    assert_eq!(
        code(
            l.set_item_icon(ItemId::random(&mut OsRng).unwrap(), page, &red, now)
                .await
        ),
        Some("unknown_item")
    );

    // Written once; a second fill writes nothing while the icon is younger than 30 days.
    assert!(
        l.set_item_icon(id, page, &red, now)
            .await
            .unwrap()
            .is_some()
    );
    let rev = l.vault(&v).unwrap().records[&id].revision;
    assert!(!l.item_icon_wanted(&id, page, now + 1));
    assert!(
        l.set_item_icon(id, page, &tiny_png([0, 0, 255]), now + 1)
            .await
            .unwrap()
            .is_none()
    );
    // Older than 30 days: the same bytes still write nothing, new bytes replace it.
    let later = now + REFRESH_AFTER_MS;
    assert!(l.item_icon_wanted(&id, page, later));
    assert!(
        l.set_item_icon(id, page, &red, later)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(l.vault(&v).unwrap().records[&id].revision, rev);

    // The phone sees it after a sync, with the page host.
    p.sync().await.unwrap();
    let (lo, _) = login(&p, v, id);
    let icon = lo.valid_icon().unwrap();
    assert_eq!(icon.host, "mail.example.test");
    assert_eq!(icon.captured_at, now);
    let px = decode_stored(&icon.png).unwrap();
    assert_eq!(&px.rgba()[..4], &[255, 0, 0, 255]);
    // The icon write didn't touch the item's updated_at.
    let (pov, _) = p.item(&v, &id).unwrap();
    assert_eq!(pov.common.updated_at, now);

    // Removed (an ordinary edit), then nothing to remove.
    assert!(p.remove_item_icon(id).await.unwrap().is_some());
    assert!(p.remove_item_icon(id).await.unwrap().is_none());
    assert!(login(&p, v, id).0.icon.is_none());

    // A race: the laptop (not synced, still holding red) sets blue, the phone sets green first. The
    // laptop's commit merges: the remote icon wins, no conflict copy.
    assert!(
        p.set_item_icon(id, page, &tiny_png([0, 255, 0]), now)
            .await
            .unwrap()
            .is_some()
    );
    let r = l
        .set_item_icon(id, page, &tiny_png([0, 0, 255]), later)
        .await
        .unwrap()
        .unwrap();
    assert!(r.retries > 0);
    assert!(
        !r.notes
            .iter()
            .any(|n| matches!(n, CommitNote::ConflictCopy { .. }))
    );
    p.sync().await.unwrap();
    for c in [&l, &p] {
        let (lo, _) = login(c, v, id);
        let px = decode_stored(&lo.valid_icon().unwrap().png).unwrap();
        assert_eq!(&px.rgba()[..4], &[0, 255, 0, 255]);
    }

    // Trashed: refused.
    l.trash(v, id).await.unwrap();
    assert_eq!(
        code(l.set_item_icon(id, page, &red, later * 2).await),
        Some("icon_item_trashed")
    );
}
