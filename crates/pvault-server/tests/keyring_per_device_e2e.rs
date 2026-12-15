//! D73 (data-model §19): one Keyring vault per Linux device plus a shared one, through
//! `pvault_core::client` on two devices of one account (the desktop and a laptop). Covers the claim of
//! the pre-D73 "Keyring" vault, the set-once binding, what each device's Secret Service exposes
//! (own wins a clash, shared seen by both), and the default/personal vault rules. Every value is
//! synthetic.
//!
//! Same in-process transport as `client_rotation_e2e.rs` (copied).

mod common;
mod signup_webauthn_support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use common::*;
use pvault_core::client::{
    Client, ClientConfig, ItemEdit, KeyringRole, MaybeSend, Method, Platform, Request, Response,
    Setup, SoftwareSigner, Transport, TransportError, keyring_vault_title,
};
use pvault_core::encoding::{DeviceId, ItemId, VaultId};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, KeyringSecretDetails,
    KeyringSecretOverview, Overview, OverviewBody,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::{SecretBytes, SecretString};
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

async fn two_devices() -> (C, C, VaultId) {
    wa::trusted_ca();
    let shared: Shared = Arc::new(Mutex::new(Arc::new(TestApp::new().await)));
    let app = || shared.lock().unwrap().clone();

    // Laptop signs up, phone enrols and signs in.
    let (token, hash) = wa::setup_token();
    wa::install_token(&app(), hash);
    let s = setup(&shared, LAPTOP, Platform::Linux, "desktop");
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

    let ps = setup(&shared, PHONE, Platform::Linux, "laptop");
    let pre = ps.prelogin("owner").await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&SecretString::from_str_copy(MP), &pre.params).unwrap();
    let e = ps.enrol_begin("owner", &pre.params, ak, kek).await.unwrap();
    let cred = keys[1].assert(
        &e.ceremony.options,
        &Knobs::for_platform(server_platform(Platform::Linux)),
    );
    let mut p = ps.enrol_finish(e, &cred).await.unwrap();
    p.sync().await.unwrap();
    let pre = p.prelogin().await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&SecretString::from_str_copy(MP), &pre.params).unwrap();
    p.login_native(&pre.params, ak, kek, None).await.unwrap();
    p.sync().await.unwrap();
    (l, p, v)
}

fn attrs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// A `keyring_secret` the way the daemon's Secret Service writes one.
async fn add_secret(
    c: &mut C,
    v: VaultId,
    label: &str,
    a: &[(&str, &str)],
    secret: &[u8],
) -> ItemId {
    let now = (c.config().clock)();
    let ov = Overview::new(
        CommonOverview::new(label, now),
        OverviewBody::KeyringSecret(KeyringSecretOverview {
            attributes: attrs(a),
        }),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::KeyringSecret(KeyringSecretDetails {
            secret: SecretBytes::from_slice(secret),
            content_type: "text/plain".into(),
        }),
    );
    let edit = ItemEdit::new_item(v, &ov, &det).unwrap();
    let id = edit.item_id;
    c.commit(v, vec![edit], vec![]).await.unwrap();
    id
}

/// What `c`'s Secret Service would answer a lookup by `a` with (the first exposed match), and from
/// which vault.
fn lookup(c: &C, a: &[(&str, &str)]) -> Option<(Vec<u8>, bool)> {
    let l = c.keyring_layout().unwrap();
    let want = attrs(a);
    c.keyring_exposed(&l)
        .unwrap()
        .into_iter()
        .find(
            |e| matches!(&e.overview.body, OverviewBody::KeyringSecret(k) if k.attributes == want),
        )
        .map(|e| {
            let (_, det) = c.item(&e.vault, &e.id).unwrap();
            let DetailsBody::KeyringSecret(d) = det.body else {
                panic!("keyring_secret");
            };
            (d.secret.expose_secret().to_vec(), e.shared)
        })
}

fn title(c: &C, v: VaultId) -> String {
    c.overviews(&v)
        .unwrap()
        .into_iter()
        .find(|(_, o)| matches!(o.body, OverviewBody::VaultSettings(_)))
        .map(|(_, o)| o.common.title)
        .unwrap()
}

const CHROMIUM: &[(&str, &str)] = &[
    ("application", "chromium"),
    ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
];

/// The owner's situation on 2026-11-24, then D73: the desktop's pre-D73 "Keyring" vault holds its own
/// "Chromium Safe Storage"; the laptop can't make its own vault until the desktop claims; after the
/// claim each device has its own vault with its own key under the same label and attributes, and
/// each one's Secret Service returns its own. A shared item is seen by both; an own item with the
/// same attributes hides it.
#[tokio::test]
async fn each_device_gets_its_own_keyring() {
    let (mut pc, mut tp, personal) = two_devices().await;
    let me_pc = pc.device_state().device_id;
    let me_tp = tp.device_state().device_id;

    // Before D73: the daemon's vault named "Keyring" (core KEYRING_VAULT_NAME), the desktop's key in it.
    let legacy = pc.create_vault("Keyring").await.unwrap();
    add_secret(
        &mut pc,
        legacy,
        "Chromium Safe Storage",
        CHROMIUM,
        b"synthetic-desktop-key",
    )
    .await;
    tp.sync().await.unwrap();
    for c in [&pc, &tp] {
        assert_eq!(c.keyring_role(&legacy).unwrap(), Some(KeyringRole::Legacy));
        let l = c.keyring_layout().unwrap();
        assert_eq!(l.legacy, vec![legacy]);
        assert_eq!(l.own, None);
        // The legacy vault is never exposed: nothing is served until the claim.
        assert!(c.keyring_exposed(&l).unwrap().is_empty());
        assert!(c.is_keyring_vault(&legacy).unwrap());
    }
    // §19.4: no own vault while the old one is unclaimed.
    assert_eq!(
        tp.create_own_keyring_vault().await.unwrap_err().code(),
        "protocol"
    );

    // the desktop claims; the laptop can't claim it afterwards.
    pc.claim_keyring_vault(legacy).await.unwrap();
    tp.sync().await.unwrap();
    for c in [&pc, &tp] {
        assert_eq!(
            c.keyring_role(&legacy).unwrap(),
            Some(KeyringRole::Device(me_pc))
        );
        assert_eq!(title(c, legacy), keyring_vault_title("desktop"));
        assert_eq!(title(c, legacy), "Keyring \u{2013} desktop");
    }
    assert_eq!(
        pc.claim_keyring_vault(legacy).await.unwrap_err().code(),
        "protocol"
    );
    assert_eq!(
        tp.claim_keyring_vault(legacy).await.unwrap_err().code(),
        "protocol"
    );
    assert_eq!(pc.keyring_layout().unwrap().own, Some(legacy));
    assert_eq!(tp.keyring_layout().unwrap().own, None);
    assert_eq!(
        pc.create_own_keyring_vault().await.unwrap_err().code(),
        "protocol"
    );

    // the laptop now gets its own vault, and its import puts its own key there: no clash.
    let tpv = tp.create_own_keyring_vault().await.unwrap();
    assert_eq!(
        tp.keyring_role(&tpv).unwrap(),
        Some(KeyringRole::Device(me_tp))
    );
    assert_eq!(title(&tp, tpv), "Keyring \u{2013} laptop");
    add_secret(
        &mut tp,
        tpv,
        "Chromium Safe Storage",
        CHROMIUM,
        b"synthetic-laptop-key",
    )
    .await;
    pc.sync().await.unwrap();
    assert_eq!(
        pc.keyring_role(&tpv).unwrap(),
        Some(KeyringRole::Device(me_tp))
    );
    assert_eq!(pc.keyring_layout().unwrap().device_vault(&me_tp), Some(tpv));

    // Each device's Secret Service returns its own key.
    assert_eq!(
        lookup(&pc, CHROMIUM),
        Some((b"synthetic-desktop-key".to_vec(), false))
    );
    assert_eq!(
        lookup(&tp, CHROMIUM),
        Some((b"synthetic-laptop-key".to_vec(), false))
    );
    // Neither sees the other's vault.
    for (c, other) in [(&pc, tpv), (&tp, legacy)] {
        let l = c.keyring_layout().unwrap();
        assert!(
            c.keyring_exposed(&l)
                .unwrap()
                .iter()
                .all(|e| e.vault != other)
        );
    }

    // A shared vault: an item there is seen by both; the same attributes as an own item → hidden.
    let shared = pc.ensure_shared_keyring_vault().await.unwrap();
    assert_eq!(
        pc.ensure_shared_keyring_vault().await.unwrap(),
        shared,
        "one shared vault"
    );
    assert_eq!(
        title(&pc, shared),
        "Keyring \u{2013} shared",
        "never the legacy title"
    );
    let wifi: &[(&str, &str)] = &[("service", "synthetic-wifi")];
    add_secret(&mut pc, shared, "Wi-Fi", wifi, b"synthetic-wifi-pass").await;
    add_secret(
        &mut pc,
        shared,
        "Chromium Safe Storage",
        CHROMIUM,
        b"synthetic-shared-key",
    )
    .await;
    tp.sync().await.unwrap();
    for c in [&pc, &tp] {
        assert_eq!(c.keyring_role(&shared).unwrap(), Some(KeyringRole::Shared));
        assert_eq!(c.keyring_layout().unwrap().shared, Some(shared));
        assert_eq!(
            lookup(c, wifi),
            Some((b"synthetic-wifi-pass".to_vec(), true))
        );
        let l = c.keyring_layout().unwrap();
        let n = c
            .keyring_exposed(&l)
            .unwrap()
            .iter()
            .filter(|e| matches!(&e.overview.body, OverviewBody::KeyringSecret(k) if k.attributes == attrs(CHROMIUM)))
            .count();
        assert_eq!(n, 1, "own wins the clash, the shared copy is hidden");
    }
    assert_eq!(lookup(&pc, CHROMIUM).unwrap().0, b"synthetic-desktop-key");
    assert_eq!(lookup(&tp, CHROMIUM).unwrap().0, b"synthetic-laptop-key");
    // The label doesn't matter for a clash, only the attribute map: another label still hides.
    add_secret(
        &mut pc,
        shared,
        "Wi-Fi (renamed)",
        &[("service", "synthetic-wifi"), ("x", "1")],
        b"synthetic-other",
    )
    .await;
    tp.sync().await.unwrap();
    assert_eq!(lookup(&tp, wifi).unwrap().0, b"synthetic-wifi-pass");

    // No Keyring vault is ever a default vault or the personal vault by its name.
    for c in [&pc, &tp] {
        assert_eq!(c.personal_vault_id().unwrap(), personal);
        let all = c.vault_ids();
        assert_eq!(c.default_vault_candidates(all).unwrap(), vec![personal]);
    }
}

/// The binding is set once: two devices claiming the legacy vault at the same moment end with one
/// owner (the first written); the loser sees the vault as another device's and can make its own.
#[tokio::test]
async fn racing_claims_keep_the_first() {
    let (mut pc, mut tp, _) = two_devices().await;
    let legacy = pc.create_vault("Keyring").await.unwrap();
    tp.sync().await.unwrap();
    pc.claim_keyring_vault(legacy).await.unwrap();
    // the laptop hasn't synced: its claim is based on the old state; the commit merges.
    let r = tp.claim_keyring_vault(legacy).await;
    tp.sync().await.unwrap();
    pc.sync().await.unwrap();
    let me_pc = pc.device_state().device_id;
    for c in [&pc, &tp] {
        assert_eq!(
            c.keyring_role(&legacy).unwrap(),
            Some(KeyringRole::Device(me_pc)),
            "{r:?}"
        );
    }
    assert_eq!(tp.keyring_layout().unwrap().own, None);
    let own = tp.create_own_keyring_vault().await.unwrap();
    assert_ne!(own, legacy);
}

/// A rename of the device renames its own vault (cosmetic; the binding is the device id).
#[tokio::test]
async fn own_vault_follows_the_device_name() {
    let (mut pc, _tp, _) = two_devices().await;
    let v = pc.create_own_keyring_vault().await.unwrap();
    assert!(
        pc.rename_own_keyring_vault("desktop")
            .await
            .unwrap()
            .is_none()
    );
    let me = pc.device_state().device_id;
    let d = pc.rename_device(me, "desktop-2").await.unwrap();
    assert!(
        pc.rename_own_keyring_vault(&d.name)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(title(&pc, v), "Keyring \u{2013} desktop-2");
    assert_eq!(pc.keyring_role(&v).unwrap(), Some(KeyringRole::Device(me)));
}
