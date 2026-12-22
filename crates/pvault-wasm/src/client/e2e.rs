//! The extension's flows end to end, natively: the binding's inner functions ([`Enrolling`],
//! [`Session`]) against the real server in-process, with the server's own test harness and synthetic
//! YubiKeys (included by path in `lib.rs`). A Linux laptop signs up through the core client; the
//! extension enrols as its own `extension` device with the pinned origin, unlocks with the `MP`
//! alone, matches, fills, saves, updates, allows a frame, locks, unlocks again and signs out. The
//! wasm32 build of the same code differs only in its transport (the JS `send` function).

use std::sync::Arc;

use pvault_core::client::{
    Client, ClientConfig, ItemEdit, MaybeSend, Method, Platform, Request, Response, Setup,
    SoftwareSigner, Transport, TransportError,
};
use pvault_core::encoding::{DeviceId, ItemId, VaultId};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, FrameOriginEntry, HistoryReason,
    LoginDetails, LoginOverview, Overview, OverviewBody, UrlEntry,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use serde_json::Value;

use super::session::{Enrolling, Session, decode_state, strip_legacy_key};
use super::signer::test_keys::{self, signer};
use super::signer::{ExtSigner, SignCallback};
use crate::common::{LAPTOP, Node, TestApp, tiny_png};
use crate::signup_webauthn_support as wa;
use crate::signup_webauthn_support::{Key, Knobs};

const MP: &str = "test-only Kq7vR2xL9pT4wZ8mN3sB6yD1fG5";

#[derive(Clone)]
struct InProc {
    app: Arc<TestApp>,
    node: Node,
}

impl Transport for InProc {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        let app = self.app.clone();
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

fn config(app: &Arc<TestApp>, platform: &str) -> ClientConfig {
    let a = app.clone();
    ClientConfig::new(
        format!("{platform}/0.4.0"),
        Arc::new(move || u64::try_from(a.now()).unwrap()),
    )
}

fn secret(s: &str) -> SecretString {
    SecretString::from_str_copy(s)
}

fn json(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

/// This "browser's" WebCrypto device key (Ed25519), shared by the tests that don't care which key
/// signs. The lifecycle test also runs with a P-256 key that answers high-S.
fn ext_key() -> (u8, Vec<u8>, SignCallback) {
    static KEY: std::sync::LazyLock<(u8, Vec<u8>, SignCallback)> =
        std::sync::LazyLock::new(test_keys::ed25519);
    KEY.clone()
}

fn ext_signer() -> ExtSigner {
    signer(ext_key())
}

/// Signs up `owner` on a Linux laptop (two synthetic keys) and adds a login for `example.test`.
async fn signup(app: &Arc<TestApp>) -> (Client<InProc, SoftwareSigner>, VaultId, ItemId, Vec<Key>) {
    let (token, hash) = wa::setup_token();
    wa::install_token(app, hash);
    let t = InProc {
        app: app.clone(),
        node: LAPTOP,
    };
    let s = Setup::new(
        t,
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        config(app, "linux"),
        DeviceId::random(&mut OsRng).unwrap(),
        Platform::Linux,
        "Laptop",
    );
    let mut flow = s.signup_begin(&secret(&token), "owner").await.unwrap();
    let keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        let cred = k.register(&options, &Knobs::ok(wa::LINUX));
        s.signup_register(&mut flow, &cred).await.unwrap();
    }
    let record = flow.new_kdf_record().unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&secret(MP), &record).unwrap();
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
            &["A", "B"],
        )
        .await
        .unwrap();
    l.sync().await.unwrap();
    let now = (l.config().clock)();
    let ov = Overview::new(
        CommonOverview::new("Example", now),
        OverviewBody::Login(LoginOverview {
            urls: vec![UrlEntry::web("https://example.test/login")],
            username: Some("alex".into()),
            has_password: true,
            ..LoginOverview::default()
        }),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::Login(LoginDetails {
            password: Some(secret("synthetic-pw-1")),
            ..LoginDetails::default()
        }),
    );
    let e = ItemEdit::new_item(v, &ov, &det).unwrap();
    let id = e.item_id;
    l.commit(v, vec![e], vec![]).await.unwrap();
    (l, v, id, keys)
}

fn login_details(c: &Client<InProc, SoftwareSigner>, v: VaultId, i: ItemId) -> (Overview, Details) {
    c.item(&v, &i).unwrap()
}

#[tokio::test]
async fn extension_lifecycle_ed25519() {
    lifecycle(test_keys::ed25519()).await;
}

/// crypto §8.1: P-256 where Ed25519 is missing. The key answers high-S (as WebCrypto may); the binding
/// normalises, so the server (which refuses high-S) accepts every signature.
#[tokio::test]
async fn extension_lifecycle_p256_high_s() {
    lifecycle(test_keys::p256(true)).await;
}

async fn lifecycle(key: (u8, Vec<u8>, SignCallback)) {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let ext = || InProc {
        app: app.clone(),
        node: LAPTOP,
    };
    let (vs, is) = (v.to_b64url(), item.to_b64url());

    // Enrolment: wrong MP first, then the right one, YubiKey assertion with the extension origin.
    let err = Enrolling::begin(
        ext(),
        config(&app, "extension"),
        "owner",
        secret("wrong"),
        "Edge",
        None,
        signer(key.clone()),
    )
    .await
    .err();
    assert_eq!(err, Some("invalid_credentials"));
    let e = Enrolling::begin(
        ext(),
        config(&app, "extension"),
        "owner",
        secret(MP),
        "Edge",
        None,
        signer(key.clone()),
    )
    .await
    .unwrap();
    assert_eq!(e.fingerprint().len(), 19);
    let cer = json(&e.ceremony_json());
    assert_eq!(cer["kind"], "enrol");
    assert!(cer["ceremony_id"].is_string() && cer["expires_at"].is_i64());
    let cred = keys[0].assert(&cer["options"], &Knobs::ok(wa::EXT));
    let mut s = e.finish(&cred.to_string()).await.unwrap();
    assert_eq!(s.username(), "owner");
    // D105 (h), crypto §5.3: a fresh browser shows the head it accepted first.
    let head = json(&s.first_verified_head_json().expect("a fresh device"));
    assert_eq!(
        head["writer_device_id"],
        laptop.device_state().device_id.to_b64url()
    );
    assert!(head["seq"].as_u64().unwrap() >= 1 && head["created_at_ms"].as_u64().unwrap() > 0);
    assert_eq!(head["user_key_epoch"], 1);
    let state = s.device_state();
    let decoded = decode_state(&state).unwrap();
    assert!(decoded.remembered_kdf.is_some(), "first sync ran");
    assert_eq!(
        decoded.device_key_blob, None,
        "no key material in the state"
    );
    assert_eq!((decoded.sign_alg, &decoded.sign_pk), (key.0, &key.1));

    // Matching and fill.
    let m = json(&s.match_web("https://example.test/login?x=1", None).unwrap());
    assert_eq!(m["matches"][0]["item_id"], is);
    assert_eq!(m["matches"][0]["vault_id"], vs);
    assert_eq!(m["matches"][0]["username"], "alex");
    let f = json(
        &s.fill_values(v, item, "https://example.test/", None, false)
            .unwrap(),
    );
    assert_eq!(f["password"], "synthetic-pw-1");
    assert_eq!(f["username"], "alex");
    assert_eq!(
        s.fill_values(v, item, "http://example.test/", None, false)
            .err(),
        Some("no_match"),
        "D39"
    );
    assert_eq!(
        s.fill_values(v, item, "https://evil.test/", None, false)
            .err(),
        Some("no_match")
    );
    let framed = ("https://example.test/f", Some("https://shop.test/"));
    assert_eq!(
        s.fill_values(v, item, framed.0, framed.1, false).err(),
        Some("copy_only"),
        "D49"
    );
    assert_eq!(
        s.copy_value(v, item, "password").unwrap().as_str(),
        "synthetic-pw-1"
    );
    assert_eq!(s.copy_value(v, item, "username").unwrap().as_str(), "alex");
    assert_eq!(s.copy_value(v, item, "x").err(), Some("bad_field"));
    assert_eq!(s.totp(v, item).err(), Some("no_totp"));
    let found = json(&s.search("examp").unwrap());
    assert_eq!(found[0]["hosts"][0], "example.test");

    // The account theme (data-model §2.9): the extension writes it, the laptop reads it after a sync.
    assert_eq!(s.theme().unwrap().as_deref(), Some("graphite"));
    assert_eq!(s.set_theme("light").await.err(), Some("unknown_value"));
    assert_eq!(s.set_theme("signal").await, Ok(true));
    assert_eq!(s.set_theme("signal").await, Ok(false));
    assert_eq!(s.theme().unwrap().as_deref(), Some("signal"));
    laptop.sync().await.unwrap();
    assert_eq!(laptop.theme().unwrap(), pvault_core::theme::Theme::Signal);
    assert_eq!(crate::theme_from_cache(Some("signal".into())), "signal");
    assert_eq!(crate::theme_from_cache(Some("kreatura".into())), "kreatura");
    assert_eq!(crate::theme_from_cache(Some("Kreatura".into())), "graphite");
    assert_eq!(crate::theme_from_cache(Some("<b>".into())), "graphite");
    assert_eq!(crate::theme_from_cache(None), "graphite");

    // "Never here" (D115): a new login isn't offered there, an update still is; other hosts too.
    let new = "https://signup.test/join";
    let pw = SecretString::from_str_copy("synthetic-new-1");
    macro_rules! action {
        ($url:expr, $user:expr) => {
            json(&s.find_for_save($url, $user, &pw).unwrap())["action"].clone()
        };
    }
    assert_eq!(action!(new, "alex"), "new");
    assert_eq!(s.set_never_save("about:blank", true).await, Err("bad_url"));
    assert_eq!(s.set_never_save(new, true).await, Ok(true));
    assert_eq!(s.set_never_save(new, true).await, Ok(false));
    assert!(s.is_never_save("http://signup.test/"));
    assert!(!s.is_never_save("https://www.signup.test/"));
    assert_eq!(action!(new, "alex"), "never");
    assert_eq!(
        s.set_never_save("https://example.test/", true).await,
        Ok(true)
    );
    assert_eq!(action!("https://example.test/", "alex"), "update");
    assert_eq!(action!("https://example.test/", "someone"), "never");
    laptop.sync().await.unwrap();
    assert!(laptop.is_never_save(new));
    assert_eq!(s.set_never_save(new, false).await, Ok(true));
    assert_eq!(
        s.set_never_save("https://example.test/", false).await,
        Ok(true)
    );
    assert_eq!(action!(new, "alex"), "new");

    // F5 recipes (form-fill.md §14): made from a form on one host, offered there only, filled with the
    // login's user name as it is now.
    let page = "https://example.test/visit";
    let form = r#"{"record":{"groups":[{"form":true,"headings":["Wizyta"],"fields":[
        {"input_type":"text","label":"Numer pacjenta","label_source":"label_for","visible":true,"name":"pat"},
        {"input_type":"text","label":"Konto","label_source":"label_for","visible":true,"name":"acc"}]}],"buttons":[]},
        "values":[{"group":0,"field":0,"value":"P-77"},{"group":0,"field":1,"value":"alex"}]}"#;
    let draft = json(&pvault_core::formfill::recipe::recipe_draft_json(form).unwrap());
    assert_eq!(draft.as_array().map(Vec::len), Some(2));
    // A label that reads like a card number is cut, even when it is a clinic's.
    let card = form.replace("Numer pacjenta", "Nr karty pacjenta");
    let cut = json(&pvault_core::formfill::recipe::recipe_draft_json(&card).unwrap());
    assert_eq!(cut.as_array().map(Vec::len), Some(1));
    let links = json(&s.recipe_links(page, None, form).unwrap());
    assert_eq!(links[0], Value::Null);
    assert_eq!(links[1]["field"], "username");
    assert_eq!(links[1]["item_id"], is);
    let recipe = serde_json::json!({"title":"","site_only":true,"fields":[
        {"field":draft[0]["anchor"],"value":{"text":draft[0]["value"]}},
        {"field":draft[1]["anchor"],"value":{"link":{"vault_id":vs,"item_id":is,"field":"username"}}},
    ]})
    .to_string();
    assert_eq!(
        s.save_recipe("http://example.test/visit", None, &recipe, None)
            .await
            .err(),
        Some("not_https")
    );
    let saved = json(&s.save_recipe(page, None, &recipe, None).await.unwrap());
    let r = json(&s.recipes(page, None).unwrap());
    assert_eq!(r[0]["title"], "Form on example.test");
    assert_eq!(r[0]["item_id"], saved["item_id"]);
    assert_eq!(
        json(&s.recipes("https://www.example.test/", None).unwrap()),
        serde_json::json!([])
    );
    let rid = ItemId::from_b64url(saved["item_id"].as_str().unwrap()).unwrap();
    let rows = json(&s.recipe_values(v, rid, page, None).unwrap());
    assert_eq!(
        (&rows[0]["text"], &rows[1]["text"]),
        (&"P-77".into(), &"alex".into())
    );
    assert_eq!(
        s.recipe_values(v, rid, "https://other.test/", None).err(),
        Some("origin_mismatch")
    );
    laptop.sync().await.unwrap();
    assert_eq!(laptop.recipe_rows(page, None).unwrap().len(), 1);

    // Item icons (data-model §17): the extension writes one after a fill, rate-limited in Rust.
    let page = "https://example.test/inbox";
    assert!(s.icon_wanted(&v, &item, page));
    assert!(!s.icon_wanted(&v, &item, "https://other.test/"));
    assert!(!s.icon_wanted(&v, &item, "http://example.test/"));
    assert_eq!(
        s.set_item_icon(&v, item, page, b"GIF89a").await.err(),
        Some("icon_not_png")
    );
    assert_eq!(
        s.set_item_icon(&v, item, "https://other.test/", &tiny_png([1, 2, 3]))
            .await
            .err(),
        Some("icon_host_mismatch")
    );
    assert_eq!(s.item_icon(&v, &item), Ok(None));
    assert_eq!(json(&s.search("examp").unwrap())[0]["icon"], Value::Null);
    assert_eq!(
        s.set_item_icon(&v, item, page, &tiny_png([1, 2, 3])).await,
        Ok(true)
    );
    // Younger than 30 days: nothing to write. A second try within the minute is refused by the
    // rate limit before its PNG is decoded.
    assert!(!s.icon_wanted(&v, &item, page));
    assert_eq!(
        s.set_item_icon(&v, item, page, &tiny_png([9, 9, 9])).await,
        Err("icon_rate_limited")
    );
    let rgba = s.item_icon(&v, &item).unwrap().unwrap();
    assert_eq!(rgba.len(), 16384);
    assert_eq!(&rgba[..4], &[1, 2, 3, 255]);
    assert_eq!(
        crate::icon_decode_native(&tiny_png([1, 2, 3])),
        Err("icon_bad_stored")
    );
    let icon_key = json(&s.search("examp").unwrap())[0]["icon"].clone();
    assert_eq!(icon_key.as_str().map(str::len), Some(64));
    laptop.sync().await.unwrap();
    assert!(laptop.item_icon_pixels(&v, &item).unwrap().is_some());
    // Removed, then set again within a minute: the per-item limit refuses it.
    assert_eq!(s.remove_item_icon(&v, item).await, Ok(true));
    assert_eq!(s.remove_item_icon(&v, item).await, Ok(false));
    assert_eq!(
        s.set_item_icon(&v, item, page, &tiny_png([4, 5, 6])).await,
        Err("icon_rate_limited")
    );
    assert_eq!(s.item_icon(&v, &item), Ok(None));

    // F2 "teach this field" (form-fill.md §10): written by the extension, synced, on the match rows
    // of that host only, and applied by `classifyForm` with the worker's sets.
    let rec = r#"{"groups":[{"form":true,"headings":["Logowanie"],"fields":[
        {"input_type":"text","label":"Numer klienta","label_source":"label_for","visible":true,"name":"nik"},
        {"input_type":"password","label":"Hasło","label_source":"label_for","visible":true}]}],"buttons":[]}"#;
    let anchor = pvault_core::formfill::anchor_json(rec, 0, 0).unwrap();
    assert_eq!(
        s.add_field_correction(
            v,
            item,
            "http://example.test/login",
            None,
            &anchor,
            "username"
        )
        .await,
        Err("not_https")
    );
    assert_eq!(
        s.add_field_correction(v, item, "https://other.test/", None, &anchor, "username")
            .await,
        Err("no_match")
    );
    assert_eq!(
        s.add_field_correction(v, item, page, None, &anchor, "password")
            .await,
        Err("bad_anchor")
    );
    assert_eq!(
        s.add_field_correction(v, item, page, None, "{}", "username")
            .await,
        Err("bad_anchor")
    );
    s.add_field_correction(v, item, page, None, &anchor, "username")
        .await
        .unwrap();
    let rows = json(&s.match_web(page, None).unwrap());
    let fc = rows["matches"][0]["field_corrections"].clone();
    assert_eq!(fc[0]["kind"], "username");
    assert!(
        json(&s.match_web("https://www.example.test/", None).unwrap())["matches"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m.get("field_corrections").is_none()),
        "another host"
    );
    let sets = Value::Array(vec![fc.clone()]).to_string();
    let out = json(&pvault_core::formfill::classify_corrected_json(rec, &sets).unwrap());
    assert_eq!(out["groups"][0]["fields"][0]["corrected"], true);
    assert_eq!(out["groups"][0]["fields"][0]["type"], "username");
    laptop.sync().await.unwrap();
    let (lov, _) = login_details(&laptop, v, item);
    let OverviewBody::Login(llo) = &lov.body else {
        unreachable!()
    };
    assert_eq!(llo.corrections().count(), 1, "synced");
    let cid = fc[0]["id"].as_str().unwrap();
    assert_eq!(s.remove_field_correction(v, item, cid).await, Ok(true));
    assert_eq!(s.remove_field_correction(v, item, cid).await, Ok(false));
    assert!(
        json(&s.match_web(page, None).unwrap())["matches"][0]
            .get("field_corrections")
            .is_none()
    );

    // D49 allowance from the confirm sheet: then the framed fill works.
    s.allow_frame_origin(v, item, "https://example.test", framed.1.unwrap())
        .await
        .unwrap();
    s.allow_frame_origin(
        v,
        item,
        "https://example.test:443",
        "https://www.shop.test/",
    )
    .await
    .unwrap();
    assert!(
        s.fill_values(v, item, framed.0, framed.1, false).is_ok(),
        "allowed frame"
    );
    assert_eq!(
        s.allow_frame_origin(v, item, "https://example.test", "https://example.test/x")
            .await
            .err(),
        Some("not_cross_origin")
    );

    // Save detection, save, update (history).
    let pw = secret("synthetic-pw-1");
    assert_eq!(
        json(
            &s.find_for_save("https://example.test/", "alex", &pw)
                .unwrap()
        )["action"],
        "same"
    );
    let upd = json(
        &s.find_for_save("https://example.test/", "alex", &secret("other"))
            .unwrap(),
    );
    assert_eq!(upd["action"], "update");
    assert_eq!(upd["item_id"], is);
    assert_eq!(
        json(
            &s.find_for_save("https://example.test/", "someone", &pw)
                .unwrap()
        )["action"],
        "new"
    );
    s.update_password(v, item, "https://example.test/", secret("synthetic-pw-2"))
        .await
        .unwrap();
    let saved = json(
        &s.save_login(
            "https://new.example.test/sign-in?token=x",
            "me",
            secret("synthetic-pw-3"),
            None,
            None,
        )
        .await
        .unwrap(),
    );
    assert_eq!(saved["vault_id"], vs);
    let new_id = ItemId::from_b64url(saved["item_id"].as_str().unwrap()).unwrap();

    laptop.sync().await.unwrap();
    let (ov, det) = login_details(&laptop, v, item);
    let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
        panic!("login");
    };
    assert_eq!(
        ld.password.as_ref().unwrap().expose_secret(),
        "synthetic-pw-2"
    );
    assert_eq!(
        ld.history[0].password.expose_secret(),
        "synthetic-pw-1",
        "old password kept"
    );
    assert_eq!(ld.history[0].reason, HistoryReason::Edited);
    let origins: Vec<(String, String)> = lo
        .allowed_frame_origins
        .iter()
        .map(|e| match e {
            FrameOriginEntry::Valid(a) => (a.origin.clone(), a.top.clone()),
            FrameOriginEntry::Raw(_) => panic!("raw"),
        })
        .collect();
    assert_eq!(
        origins,
        [("https://example.test".to_owned(), "shop.test".to_owned())],
        "the same allowance twice is one entry"
    );
    let (ov, _) = login_details(&laptop, v, new_id);
    assert_eq!(ov.common.title, "new.example.test");
    let OverviewBody::Login(lo) = &ov.body else {
        panic!("login");
    };
    assert_eq!(lo.urls, [UrlEntry::web("https://new.example.test/")], "D7");

    // D24: a sensitive item needs the MP again, once per use.
    let base = laptop.edit_base(&v, &item).unwrap();
    let (mut ov, det) = base.parts().unwrap();
    ov.common.sensitive = true;
    laptop
        .commit(v, vec![ItemEdit::update(base, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    s.sync().await.unwrap();
    assert_eq!(
        s.fill_values(v, item, "https://example.test/", None, false)
            .err(),
        Some("reauth_required")
    );
    assert_eq!(
        s.reauthenticate(v, item, secret("wrong")).err(),
        Some("invalid_credentials")
    );
    s.reauthenticate(v, item, secret(MP)).unwrap();
    assert_eq!(
        s.copy_value(v, new_id, "password").unwrap().as_str(),
        "synthetic-pw-3",
        "not sensitive"
    );
    assert!(
        s.fill_values(v, item, "https://example.test/", None, false)
            .is_ok()
    );
    assert_eq!(
        s.copy_value(v, item, "password").err(),
        Some("reauth_required"),
        "one use"
    );

    // Lock, then unlock from the stored state with the MP alone.
    let state = s.device_state();
    s.lock().await;
    let st = decode_state(&state).unwrap();
    // Another key than the registered one (IndexedDB lost or replaced): set up again.
    assert_eq!(
        Session::unlock(
            ext(),
            config(&app, "extension"),
            st.clone(),
            signer(test_keys::p256(false)),
            secret(MP)
        )
        .await
        .err(),
        Some("reenrol_required")
    );
    assert_eq!(
        Session::unlock(
            ext(),
            config(&app, "extension"),
            st.clone(),
            signer(key.clone()),
            secret("wrong")
        )
        .await
        .err(),
        Some("invalid_credentials")
    );
    let s = Session::unlock(
        ext(),
        config(&app, "extension"),
        st.clone(),
        signer(key.clone()),
        secret(MP),
    )
    .await
    .unwrap();
    assert!(
        json(&s.match_web("https://example.test/", None).unwrap())["matches"][0]["sensitive"]
            == true
    );

    // Sign out revokes the device; the stored state is then useless.
    s.sign_out().await.unwrap();
    let devices = laptop.devices().await.unwrap();
    assert!(
        devices
            .iter()
            .any(|d| d.platform == "extension" && d.revoked_at.is_some()),
        "revoked"
    );
    assert_eq!(
        Session::unlock(
            ext(),
            config(&app, "extension"),
            st,
            signer(key.clone()),
            secret(MP)
        )
        .await
        .err(),
        Some("device_revoked")
    );
}

// Phase 4 review B proof tests (docs/spec/review/phase4-extension-b.md).
#[path = "review_p4b.rs"]
mod review_p4b;

// The passkey provider with webauthn-rs as the relying party.
#[path = "e2e_passkey.rs"]
mod e2e_passkey;

// Phase 6: rotation queue and vault health (docs/PHASE6-IPC.md §5).
#[path = "e2e_rotation.rs"]
mod e2e_rotation;

// Phase 4 passkey review C proof tests (docs/spec/review/phase4-passkeys-c.md).
#[path = "review_p4c.rs"]
mod review_p4c;

// D72 pastes (paste.md §8.6): the paste API of both browser sessions.
#[path = "e2e_paste.rs"]
mod e2e_paste;

// Phase AP final review: the core's HOTP step and migration commits against the server.
#[path = "e2e_authenticator.rs"]
mod e2e_authenticator;
