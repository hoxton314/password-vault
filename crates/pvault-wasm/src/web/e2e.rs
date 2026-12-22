//! The web viewer's flows end to end, natively: the binding's inner functions ([`Enrolling`],
//! [`LoggingIn`], [`Session`]) against the real server in-process, with the server's own test
//! harness and synthetic YubiKeys (included by path in `lib.rs`). A Linux laptop signs up and seeds
//! items of several kinds; the viewer enrols as a `web` device with the web origin, reads, copies,
//! refreshes with the cookie, locks, signs in again with the `login` ceremony and signs out. The
//! transport plays the browser's cookie jar (`__Host-pvault`) and records every request, so the tests
//! check the viewer never calls anything but its read-only set (D38, api.md §4.16) and never sends an
//! `Authorization` header.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pvault_core::client::{
    Client, ClientConfig, DeviceState, ItemEdit, MaybeSend, Method, Platform, Request, Response,
    Setup, SoftwareSigner, Transport, TransportError,
};
use pvault_core::device::StepUpPurpose;
use pvault_core::encoding::{DeviceId, ItemId, VaultId};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::model::{
    Address, CardDetails, CardOverview, CommonDetails, CommonOverview, CustomField, CustomFieldId,
    Details, DetailsBody, Extra, FieldKind, IdentityDetails, IdentityOverview, LoginDetails,
    LoginOverview, Otp, OtpAlg, OtpKind, Overview, OverviewBody, SecureNoteDetails, UrlEntry,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::{SecretBytes, SecretString};
use serde_json::Value;

use super::session::{
    Enrolling, LoggingIn, NATIVE_REANCHOR_REQUIRED, Session, decode_state, map_error,
};
use crate::client::signer::SignCallback;
use crate::client::signer::test_keys::{self, signer};
use crate::common::{LAPTOP, Node, TestApp, tiny_png};
use crate::signup_webauthn_support as wa;
use crate::signup_webauthn_support::{Key, Knobs};

const MP: &str = "test-only Kq7vR2xL9pT4wZ8mN3sB6yD1fG5";
const COOKIE: &str = "__Host-pvault";

/// One request as the server saw it.
#[derive(Clone, Debug)]
struct Seen {
    method: Method,
    path: String,
    authorization: bool,
}

/// The browser: the server in-process, a cookie jar for `__Host-pvault`, a request log.
#[derive(Clone)]
struct Browser {
    app: Arc<TestApp>,
    node: Node,
    jar: Arc<Mutex<Option<String>>>,
    log: Arc<Mutex<Vec<Seen>>>,
    /// Adds a `token` to every session object the server sends (review W5: a session that isn't
    /// cookie-only must be refused).
    inject_token: Arc<AtomicBool>,
}

impl Browser {
    fn new(app: &Arc<TestApp>) -> Self {
        Self {
            app: app.clone(),
            node: LAPTOP,
            jar: Arc::default(),
            log: Arc::default(),
            inject_token: Arc::default(),
        }
    }

    fn inject_token(&self, on: bool) {
        self.inject_token.store(on, Ordering::SeqCst);
    }

    fn cookie(&self) -> Option<String> {
        self.jar.lock().unwrap().clone()
    }

    fn seen(&self) -> Vec<Seen> {
        self.log.lock().unwrap().clone()
    }

    fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }
}

impl Transport for Browser {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        let b = self.clone();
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
        b.log.lock().unwrap().push(Seen {
            method: req.method,
            path: req.path.clone(),
            authorization: headers.iter().any(|(k, _)| k == "authorization"),
        });
        async move {
            let cookie = b.cookie();
            let mut r = b
                .app
                .req(method, &path)
                .from(&b.node)
                .client(None)
                .no_csrf();
            for (k, v) in &headers {
                r = r.header(k, v);
            }
            if let Some(c) = &cookie {
                r = r.cookie(c);
            }
            if let Some(body) = body {
                r = r.body(body);
            }
            let resp = r.send().await;
            for v in resp.headers.get_all(http::header::SET_COOKIE) {
                let v = v.to_str().unwrap();
                assert!(
                    v.ends_with("; Secure; HttpOnly; SameSite=Strict; Path=/"),
                    "cookie attributes: {v}"
                );
                let value = v
                    .split(';')
                    .next()
                    .unwrap()
                    .strip_prefix(&format!("{COOKIE}="))
                    .unwrap();
                *b.jar.lock().unwrap() = if value.is_empty() || v.contains("Max-Age=0") {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            let mut body = resp.body.to_vec();
            if b.inject_token.load(Ordering::SeqCst)
                && let Ok(mut v) = serde_json::from_slice::<Value>(&body)
                && let Some(s) = v.get_mut("session").and_then(Value::as_object_mut)
            {
                s.insert("token".into(), "synthetic-injected-token".into());
                body = serde_json::to_vec(&v).unwrap();
            }
            Ok(Response {
                status: resp.status.as_u16(),
                headers: resp
                    .headers
                    .iter()
                    .filter(|(k, _)| *k != http::header::CONTENT_LENGTH)
                    .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
                    .collect(),
                body,
            })
        }
    }
}

fn config(app: &Arc<TestApp>, platform: &str) -> ClientConfig {
    let a = app.clone();
    ClientConfig::new(
        format!("{platform}/0.5.0"),
        Arc::new(move || u64::try_from(a.now()).unwrap()),
    )
}

fn secret(s: &str) -> SecretString {
    SecretString::from_str_copy(s)
}

fn json(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

/// RFC 6238's SHA-1 test seed.
const TOTP_SEED: &[u8] = b"12345678901234567890";

/// What the laptop seeded.
struct Seeded {
    vault: VaultId,
    login: ItemId,
    sensitive: ItemId,
    note: ItemId,
    card: ItemId,
    identity: ItemId,
    trashed: ItemId,
    custom: CustomFieldId,
}

fn login_item(
    title: &str,
    sensitive: bool,
    custom: CustomFieldId,
    now: u64,
) -> (Overview, Details) {
    let mut common = CommonOverview::new(title, now);
    common.sensitive = sensitive;
    let ov = Overview::new(
        common,
        OverviewBody::Login(LoginOverview {
            urls: vec![UrlEntry::web("https://example.test/login")],
            username: Some("alex".into()),
            has_password: true,
            otp_kind: Some(OtpKind::Totp),
            ..LoginOverview::default()
        }),
    );
    let det = Details::new(
        CommonDetails {
            notes: Some(secret("synthetic-login-notes")),
            custom_fields: vec![CustomField {
                id: custom,
                label: "Recovery word".into(),
                kind: FieldKind::Text,
                value: secret("synthetic-custom-value"),
                extra: Extra::default(),
            }],
            ..CommonDetails::default()
        },
        DetailsBody::Login(LoginDetails {
            password: Some(secret(if sensitive {
                "synthetic-sensitive-pw"
            } else {
                "synthetic-pw-1"
            })),
            otp: Some(Otp {
                kind: OtpKind::Totp,
                secret: SecretBytes::from_slice(TOTP_SEED),
                alg: OtpAlg::Sha1,
                digits: 6,
                period: Some(30),
                counter: None,
                issuer: None,
                label: None,
                extra: Extra::default(),
            }),
            ..LoginDetails::default()
        }),
    );
    (ov, det)
}

fn note_item(title: &str, body: &str, now: u64) -> (Overview, Details) {
    (
        Overview::new(CommonOverview::new(title, now), OverviewBody::SecureNote),
        Details::new(
            CommonDetails::default(),
            DetailsBody::SecureNote(SecureNoteDetails { body: secret(body) }),
        ),
    )
}

fn card_item(now: u64) -> (Overview, Details) {
    let det = CardDetails {
        number: secret("4111 1111 1111 1111"),
        cvv: Some(secret("123")),
        pin: None,
        valid_from: None,
    };
    (
        Overview::new(
            CommonOverview::new("Visa", now),
            OverviewBody::Card(CardOverview {
                brand: "visa".into(),
                last4: det.last4(),
                cardholder: Some("I. Synthetic".into()),
                exp_month: Some(12),
                exp_year: Some(2031),
            }),
        ),
        Details::new(CommonDetails::default(), DetailsBody::Card(det)),
    )
}

fn identity_item(now: u64) -> (Overview, Details) {
    (
        Overview::new(
            CommonOverview::new("Me", now),
            OverviewBody::Identity(IdentityOverview {
                display_name: Some("Alex Synthetic".into()),
                email: Some("alex@example.test".into()),
                site: None,
            }),
        ),
        Details::new(
            CommonDetails::default(),
            DetailsBody::Identity(IdentityDetails {
                given_name: Some(secret("Alex")),
                emails: vec![secret("alex@example.test"), secret("second@example.test")],
                address: Some(Address {
                    line1: secret("1 Synthetic St"),
                    line2: None,
                    city: secret("Testville"),
                    region: None,
                    postal_code: secret("00-000"),
                    country: "PL".into(),
                    extra: Extra::default(),
                }),
                ..IdentityDetails::default()
            }),
        ),
    )
}

/// Signs up `owner` on a Linux laptop (two synthetic keys) and adds one item of each kind.
async fn signup(app: &Arc<TestApp>) -> (Client<Browser, SoftwareSigner>, Seeded, Vec<Key>) {
    let (token, hash) = wa::setup_token();
    wa::install_token(app, hash);
    let laptop = Browser::new(app);
    let s = Setup::new(
        laptop.clone(),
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
    let custom = CustomFieldId::random(&mut OsRng).unwrap();
    let mut gone = note_item("Gone", "synthetic-trashed", now);
    gone.0.common.trashed_at = Some(now);
    let mut edits = Vec::new();
    let mut ids = Vec::new();
    for (ov, det) in [
        login_item("Example", false, custom, now),
        login_item("Bank", true, custom, now),
        note_item("Wifi", "synthetic-note-body", now),
        card_item(now),
        identity_item(now),
        gone,
    ] {
        let e = ItemEdit::new_item(v, &ov, &det).unwrap();
        ids.push(e.item_id);
        edits.push(e);
    }
    l.commit(v, edits, vec![]).await.unwrap();
    // An icon on "Example" (data-model §17), written by the native client.
    l.set_item_icon(ids[0], "https://example.test/", &tiny_png([7, 8, 9]), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(laptop.cookie(), None, "no cookie for a native session");
    let seeded = Seeded {
        vault: v,
        login: ids[0],
        sensitive: ids[1],
        note: ids[2],
        card: ids[3],
        identity: ids[4],
        trashed: ids[5],
        custom,
    };
    (l, seeded, keys)
}

/// The routes a web viewer may call (D38, api.md §4.16): reads, its own enrolment and sign-in, its
/// session. Nothing else must ever appear.
fn allowed(s: &Seen) -> bool {
    let p = s.path.split('?').next().unwrap();
    let parts: Vec<&str> = p.trim_start_matches('/').split('/').collect();
    matches!(
        (s.method, parts.as_slice()),
        (Method::Get, ["v1", "meta" | "sync"])
            | (Method::Get, ["v1", "vaults", _, "items" | "manifests"])
            | (Method::Post, ["v1", "prelogin"])
            | (Method::Post, ["v1", "auth", "challenge" | "login"])
            | (Method::Post, ["v1", "enrol", "begin" | "finish"])
            | (Method::Post, ["v1", "session", "refresh" | "end"])
            | (Method::Post, ["v1", "ceremonies", _])
    )
}

fn assert_read_only(b: &Browser) {
    let seen = b.seen();
    assert!(!seen.is_empty());
    for s in &seen {
        assert!(allowed(s), "the viewer called {:?} {}", s.method, s.path);
        assert!(!s.authorization, "no Authorization header: {}", s.path);
    }
}

type WebKey = (u8, Vec<u8>, SignCallback);

/// First sign-in on a profile: enrolment as `web` with the web origin.
async fn enrol(
    b: &Browser,
    app: &Arc<TestApp>,
    key: &WebKey,
    yk: &mut Key,
    previous: Option<DeviceState>,
) -> Session<Browser> {
    let e = Enrolling::begin(
        b.clone(),
        config(app, "web"),
        "owner",
        secret(MP),
        "Firefox",
        previous,
        signer(key.clone()),
    )
    .await
    .unwrap();
    assert_eq!(e.fingerprint().len(), 19);
    let cer = json(&e.ceremony_json());
    assert_eq!(cer["kind"], "enrol");
    let cred = yk.assert(&cer["options"], &Knobs::ok(wa::WEB));
    e.finish(&cred.to_string()).await.unwrap()
}

/// A later sign-in: challenge + `login` ceremony, then the login.
async fn login(
    b: &Browser,
    app: &Arc<TestApp>,
    state: &[u8],
    key: &WebKey,
    yk: &mut Key,
    mp: &str,
) -> Result<Session<Browser>, &'static str> {
    let l = LoggingIn::begin(
        b.clone(),
        config(app, "web"),
        decode_state(state).unwrap(),
        signer(key.clone()),
        secret(mp),
    )
    .await?;
    let cer = json(&l.ceremony_json());
    assert_eq!(cer["kind"], "login");
    assert!(cer["ceremony_id"].is_string() && cer["expires_at"].is_i64());
    let cred = yk.assert(&cer["options"], &Knobs::ok(wa::WEB));
    l.finish(&cred.to_string()).await
}

fn field_ids(item: &Value) -> Vec<String> {
    item["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn web_lifecycle_ed25519() {
    lifecycle(test_keys::ed25519()).await;
}

/// crypto §8.1: P-256 where Ed25519 is missing; a high-S answer is normalised by the signer.
#[tokio::test]
async fn web_lifecycle_p256_high_s() {
    lifecycle(test_keys::p256(true)).await;
}

#[allow(clippy::too_many_lines)] // one story, end to end
async fn lifecycle(key: WebKey) {
    let app = Arc::new(wa::app().await);
    let (_laptop, sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);

    // Enrolment: a wrong MP is refused at enrol/begin.
    let err = Enrolling::begin(
        b.clone(),
        config(&app, "web"),
        "owner",
        secret("wrong"),
        "Firefox",
        None,
        signer(key.clone()),
    )
    .await
    .err();
    assert_eq!(err, Some("invalid_credentials"));
    let mut s = enrol(&b, &app, &key, &mut keys[0], None).await;
    assert!(b.cookie().is_some(), "the session is the cookie");
    let sj = json(&s.session_json().unwrap());
    assert_eq!(sj["kind"], "web");
    assert_eq!(sj["account_state"], "active");
    assert_eq!(
        s.absolute_expires_at().unwrap() - app.now(),
        12 * 3600 * 1000,
        "web session: 12 h"
    );
    assert!(s.token_expires_at().unwrap() <= app.now() + 5 * 60 * 1000);
    let state = s.device_state();
    let decoded = decode_state(&state).unwrap();
    assert_eq!(decoded.platform, Platform::Web);
    assert!(decoded.remembered_kdf.is_some(), "first sync ran");
    assert_eq!(decoded.device_key_blob, None, "no key material");
    assert_eq!((decoded.sign_alg, &decoded.sign_pk), (key.0, &key.1));

    // The list: every kind, not the trashed one, no secret.
    let list = json(&s.search("").unwrap());
    let col = |k: &str| -> Vec<String> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|x| x[k].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(col("title"), ["Bank", "Example", "Me", "Visa", "Wifi"]);
    assert_eq!(
        col("type"),
        ["login", "login", "identity", "card", "secure_note"]
    );
    assert_eq!(list[1]["hosts"][0], "example.test");
    assert_eq!(list[1]["has_totp"], true);
    assert_eq!(list[0]["sensitive"], true);
    assert_eq!(list[3]["subtitle"], "visa •••• 1111");
    // Icons: a key in the row, pixels decoded by the core on request (read-only, D38).
    assert_eq!(list[1]["icon"].as_str().map(str::len), Some(64));
    assert_eq!(list[0]["icon"], Value::Null);
    assert_eq!(list[2]["icon"], Value::Null);
    let rgba = s.item_icon(&sd.vault, &sd.login).unwrap().unwrap();
    assert_eq!(&rgba[..4], &[7, 8, 9, 255]);
    assert_eq!(s.item_icon(&sd.vault, &sd.note), Ok(None));
    assert_eq!(json(&s.search("TESTV").unwrap()), serde_json::json!([]));
    assert_eq!(json(&s.search("alex syn").unwrap())[0]["title"], "Me");
    assert_eq!(
        json(&s.search("example.t").unwrap())
            .as_array()
            .unwrap()
            .len(),
        2,
        "the two logins, by host"
    );

    // Details: field lists, no details value anywhere in the JSON.
    let v = sd.vault;
    for (item, kind) in [
        (sd.login, "login"),
        (sd.sensitive, "login"),
        (sd.note, "secure_note"),
        (sd.card, "card"),
        (sd.identity, "identity"),
    ] {
        let text = s.item(&v, &item).unwrap();
        for secret_text in [
            "synthetic-pw-1",
            "synthetic-sensitive-pw",
            "synthetic-login-notes",
            "synthetic-custom-value",
            "synthetic-note-body",
            "4111 1111",
            "\"123\"",
            "Testville",
            "second@example",
        ] {
            assert!(
                !text.contains(secret_text),
                "{kind}: {secret_text} in {text}"
            );
        }
        assert_eq!(json(&text)["type"], kind);
    }
    let d = json(&s.item(&v, &sd.login).unwrap());
    let cf = format!("cf:{}", sd.custom.to_b64url());
    assert_eq!(
        field_ids(&d),
        ["username", "password", "otp", "notes", cf.as_str()]
    );
    assert_eq!(d["fields"][0]["value"], "alex");
    assert_eq!(d["fields"][1]["concealed"], true);
    assert_eq!(d["fields"][1]["value"], Value::Null);
    assert_eq!(d["urls"][0], "https://example.test/login");
    assert_eq!(d["has_totp"], true);
    assert_eq!(
        field_ids(&json(&s.item(&v, &sd.card).unwrap())),
        [
            "cardholder",
            "number",
            "exp_month",
            "exp_year",
            "cvv",
            "brand"
        ]
    );
    assert_eq!(
        field_ids(&json(&s.item(&v, &sd.identity).unwrap())),
        [
            "display_name",
            "given_name",
            "email",
            "email:1",
            "address_line1",
            "city",
            "postal_code",
            "country"
        ]
    );
    assert_eq!(s.item(&v, &sd.trashed).err(), Some("unknown_item"));

    // Values on demand.
    let cv = |s: &mut Session<Browser>, item, f: &str| {
        s.copy_value(v, item, f).map(|z| z.as_str().to_owned())
    };
    assert_eq!(cv(&mut s, sd.login, "password").unwrap(), "synthetic-pw-1");
    assert_eq!(cv(&mut s, sd.login, "username").unwrap(), "alex");
    assert_eq!(
        cv(&mut s, sd.login, "notes").unwrap(),
        "synthetic-login-notes"
    );
    assert_eq!(cv(&mut s, sd.login, &cf).unwrap(), "synthetic-custom-value");
    let code = cv(&mut s, sd.login, "otp").unwrap();
    assert!(code.len() == 6 && code.bytes().all(|c| c.is_ascii_digit()));
    let t = json(&s.totp(v, sd.login).unwrap());
    assert_eq!(t["code"], code.as_str());
    assert_eq!(t["period"], 30);
    assert_eq!(cv(&mut s, sd.note, "body").unwrap(), "synthetic-note-body");
    assert_eq!(
        cv(&mut s, sd.card, "number").unwrap(),
        "4111 1111 1111 1111"
    );
    assert_eq!(cv(&mut s, sd.card, "cvv").unwrap(), "123");
    assert_eq!(
        cv(&mut s, sd.identity, "email:1").unwrap(),
        "second@example.test"
    );
    assert_eq!(cv(&mut s, sd.identity, "country").unwrap(), "PL");
    assert_eq!(cv(&mut s, sd.card, "pin").err(), Some("no_such_field"));
    assert_eq!(cv(&mut s, sd.card, "otp").err(), Some("no_such_field"));
    assert_eq!(s.totp(v, sd.note).err(), Some("no_totp"));
    assert_eq!(cv(&mut s, sd.trashed, "body").err(), Some("unknown_item"));

    // D24: a sensitive item's concealed values need the MP again, one use, 60 s.
    assert_eq!(cv(&mut s, sd.sensitive, "username").unwrap(), "alex");
    assert_eq!(
        cv(&mut s, sd.sensitive, "password").err(),
        Some("reauth_required")
    );
    assert_eq!(s.totp(v, sd.sensitive).err(), Some("reauth_required"));
    assert_eq!(
        s.reauthenticate(v, sd.sensitive, secret("wrong")).err(),
        Some("invalid_credentials")
    );
    s.reauthenticate(v, sd.sensitive, secret(MP)).unwrap();
    assert_eq!(
        cv(&mut s, sd.login, "password").unwrap(),
        "synthetic-pw-1",
        "a plain item doesn't touch the grant"
    );
    assert_eq!(
        cv(&mut s, sd.sensitive, "password").unwrap(),
        "synthetic-sensitive-pw"
    );
    assert_eq!(
        cv(&mut s, sd.sensitive, "password").err(),
        Some("reauth_required"),
        "one use"
    );
    s.reauthenticate(v, sd.sensitive, secret(MP)).unwrap();
    app.advance(61_000);
    assert_eq!(
        cv(&mut s, sd.sensitive, "password").err(),
        Some("reauth_required"),
        "60 s"
    );

    // Refresh with the cookie: a new token, the old one dies at once.
    let before = b.cookie().unwrap();
    app.advance(4 * 60_000);
    s.ensure_fresh().await.unwrap();
    let after = b.cookie().unwrap();
    assert_ne!(before, after, "refreshed");
    assert!(s.token_expires_at().unwrap() > app.now() + 4 * 60_000);
    s.refresh().await.unwrap();
    let after2 = b.cookie().unwrap();
    assert_ne!(after, after2);
    s.sync().await.unwrap();
    for old in [&before, &after] {
        app.req(http::Method::GET, "/v1/sync")
            .from(&LAPTOP)
            .cookie(old)
            .send()
            .await
            .assert_status(401);
    }
    // A bearer token is refused for a web session (api.md §4.16).
    app.req(http::Method::GET, "/v1/sync")
        .from(&LAPTOP)
        .bearer(&after2)
        .send()
        .await
        .assert_error(401, "unauthenticated");

    // Lock: session/end, the cookie is expired and dead.
    let state = s.device_state();
    s.lock().await;
    assert_eq!(b.cookie(), None, "lock expires the cookie");
    app.req(http::Method::GET, "/v1/sync")
        .from(&LAPTOP)
        .cookie(&after2)
        .send()
        .await
        .assert_status(401);

    // Sign in again: MP + YubiKey (the login ceremony), then a sync.
    let mut s = login(&b, &app, &state, &key, &mut keys[1], MP)
        .await
        .unwrap();
    assert!(b.cookie().is_some());
    assert_eq!(cv(&mut s, sd.login, "password").unwrap(), "synthetic-pw-1");
    let state = s.device_state();

    // Sign out: session/end (logout); the device stays enrolled.
    s.sign_out().await;
    assert_eq!(b.cookie(), None);
    let s = login(&b, &app, &state, &key, &mut keys[0], MP)
        .await
        .unwrap();

    // A wrong MP is refused at the login, after the touch.
    let state = s.device_state();
    s.lock().await;
    assert_eq!(
        login(&b, &app, &state, &key, &mut keys[0], "wrong")
            .await
            .err(),
        Some("invalid_credentials")
    );
    assert_eq!(b.cookie(), None);

    assert_read_only(&b);
}

/// The login ceremony must be answered from the web origin: another origin is refused and no
/// session starts.
#[tokio::test]
async fn login_needs_the_web_origin() {
    let app = Arc::new(wa::app().await);
    let (_laptop, _sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);
    let key = test_keys::ed25519();
    let s = enrol(&b, &app, &key, &mut keys[0], None).await;
    let state = s.device_state();
    s.lock().await;
    let l = LoggingIn::begin(
        b.clone(),
        config(&app, "web"),
        decode_state(&state).unwrap(),
        signer(key.clone()),
        secret(MP),
    )
    .await
    .unwrap();
    let cer = json(&l.ceremony_json());
    let cred = keys[1].assert(&cer["options"], &Knobs::ok(wa::LINUX));
    assert_eq!(
        l.finish(&cred.to_string()).await.err(),
        Some("webauthn_failed")
    );
    assert_eq!(b.cookie(), None);
    assert_read_only(&b);
}

/// §4.3: when the profile's storage was cleared, its device revoked, or the key in IndexedDB isn't
/// the registered one, the viewer enrols again (same MP + one touch).
#[tokio::test]
async fn reenrol_after_storage_loss_or_revoke() {
    let app = Arc::new(wa::app().await);
    let (mut laptop, sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);
    let key = test_keys::ed25519();
    let s = enrol(&b, &app, &key, &mut keys[0], None).await;
    let state = s.device_state();
    let device_id = decode_state(&state).unwrap().device_id;
    s.lock().await;

    // The key in IndexedDB is another one: refused before any request.
    b.clear_log();
    let other = test_keys::ed25519();
    let err = LoggingIn::begin(
        b.clone(),
        config(&app, "web"),
        decode_state(&state).unwrap(),
        signer(other.clone()),
        secret(MP),
    )
    .await
    .err();
    assert_eq!(err, Some("reenrol_required"));
    assert!(b.seen().is_empty(), "no request");

    // Storage cleared: a fresh key and no state enrol a new device.
    let fresh = Browser::new(&app);
    let mut s2 = enrol(&fresh, &app, &other, &mut keys[1], None).await;
    assert_ne!(
        decode_state(&s2.device_state()).unwrap().device_id,
        device_id
    );
    assert_eq!(
        s2.copy_value(sd.vault, sd.login, "password")
            .unwrap()
            .as_str(),
        "synthetic-pw-1"
    );
    s2.lock().await;

    // The first device is revoked from the laptop (step-up `revoke`).
    laptop.sync().await.unwrap();
    let c = laptop
        .begin_stepup(StepUpPurpose::Revoke, Some(device_id.as_bytes()))
        .await
        .unwrap();
    let cred = keys[0].assert(&c.options, &Knobs::ok(wa::LINUX));
    laptop.answer_ceremony(&c, &cred).await.unwrap();
    laptop.revoke_device(device_id, None).await.unwrap();

    // Its next sign-in gets no ceremony: re-enrol, carrying the stored state over.
    let err = LoggingIn::begin(
        b.clone(),
        config(&app, "web"),
        decode_state(&state).unwrap(),
        signer(key.clone()),
        secret(MP),
    )
    .await
    .err();
    assert_eq!(err, Some("reenrol_required"));
    let previous = decode_state(&state).unwrap();
    let new_key = test_keys::ed25519();
    let s3 = enrol(&b, &app, &new_key, &mut keys[0], Some(previous.clone())).await;
    let st = decode_state(&s3.device_state()).unwrap();
    assert_ne!(st.device_id, device_id);
    assert_eq!(st.remembered_kdf, previous.remembered_kdf);
    assert!(
        st.verifier.account.unwrap().seq >= previous.verifier.account.unwrap().seq,
        "HWMs carried over"
    );
    s3.lock().await;
    assert_read_only(&b);
    assert_read_only(&fresh);
}

/// "Forget this browser" (api.md §4.10 logout, owner 2026-11-18): the viewer revokes its own device
/// (no step-up), its session ends, and a later sign-in with the same stored state and key is told to
/// enrol again. The only request beyond the read-only set is the revoke of its **own** device.
#[tokio::test]
async fn forget_device_revokes_itself() {
    let app = Arc::new(wa::app().await);
    let (_laptop, sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);
    let key = test_keys::ed25519();
    let mut s = enrol(&b, &app, &key, &mut keys[0], None).await;
    assert_eq!(
        s.copy_value(sd.vault, sd.login, "password")
            .unwrap()
            .as_str(),
        "synthetic-pw-1"
    );
    let state = s.device_state();
    let device_id = decode_state(&state).unwrap().device_id;
    b.clear_log();

    s.forget_device().await.unwrap();
    let own = format!("/v1/devices/{device_id}/revoke");
    let seen = b.seen();
    assert!(
        seen.iter()
            .any(|r| r.method == Method::Post && r.path == own),
        "revoked its own device"
    );
    for r in &seen {
        assert!(
            allowed(r) || (r.method == Method::Post && r.path == own),
            "the viewer called {:?} {}",
            r.method,
            r.path
        );
        assert!(!r.authorization, "no Authorization header: {}", r.path);
    }

    // The same browser state and key: the device is revoked, so the next sign-in must enrol again.
    let err = LoggingIn::begin(
        b.clone(),
        config(&app, "web"),
        decode_state(&state).unwrap(),
        signer(key.clone()),
        secret(MP),
    )
    .await
    .err();
    assert_eq!(err, Some("reenrol_required"));

    // A wiped browser (no state, fresh key) enrols as a new device.
    let fresh = Browser::new(&app);
    let s2 = enrol(&fresh, &app, &test_keys::ed25519(), &mut keys[1], None).await;
    assert_ne!(
        decode_state(&s2.device_state()).unwrap().device_id,
        device_id
    );
    s2.lock().await;
    assert_read_only(&fresh);
}

fn ends_session(seen: &[Seen]) -> bool {
    seen.iter()
        .any(|r| r.method == Method::Post && r.path == "/v1/session/end")
}

/// Review W2: "forget this browser" drops this session's `KEK` and every vault key before the revoke
/// goes out; the revoke needs only the session and the device key.
#[tokio::test]
async fn forget_revokes_with_no_key_in_memory() {
    let app = Arc::new(wa::app().await);
    let (_laptop, _sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);
    let key = test_keys::ed25519();
    let s = enrol(&b, &app, &key, &mut keys[0], None).await;
    let state = s.device_state();
    let mut client = s.into_forgetting();
    assert!(!client.is_unlocked(), "vault keys dropped");
    assert!(!client.has_auth_key(), "AuthKey dropped");
    assert!(
        client.session().is_some(),
        "the session stays for the revoke"
    );
    client.logout().await.unwrap();
    let err = LoggingIn::begin(
        b.clone(),
        config(&app, "web"),
        decode_state(&state).unwrap(),
        signer(key),
        secret(MP),
    )
    .await
    .err();
    assert_eq!(err, Some("reenrol_required"), "the device is revoked");
}

/// Review W3: a ceremony past its `expires_at` is refused before anything is sent (and the keys of
/// the enrolment or sign-in are dropped with it).
#[tokio::test]
async fn expired_ceremonies_are_refused_locally() {
    let app = Arc::new(wa::app().await);
    let (_laptop, _sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);
    let key = test_keys::ed25519();

    let e = Enrolling::begin(
        b.clone(),
        config(&app, "web"),
        "owner",
        secret(MP),
        "Firefox",
        None,
        signer(key.clone()),
    )
    .await
    .unwrap();
    let cer = json(&e.ceremony_json());
    let cred = keys[0].assert(&cer["options"], &Knobs::ok(wa::WEB));
    app.advance(cer["expires_at"].as_i64().unwrap() - app.now());
    b.clear_log();
    assert_eq!(
        e.finish(&cred.to_string()).await.err(),
        Some("ceremony_expired")
    );
    assert!(b.seen().is_empty(), "nothing sent");
    assert_eq!(b.cookie(), None);

    // A sign-in of an enrolled profile, the same way.
    let s = enrol(&b, &app, &key, &mut keys[0], None).await;
    let state = s.device_state();
    s.lock().await;
    let l = LoggingIn::begin(
        b.clone(),
        config(&app, "web"),
        decode_state(&state).unwrap(),
        signer(key),
        secret(MP),
    )
    .await
    .unwrap();
    let cer = json(&l.ceremony_json());
    let cred = keys[1].assert(&cer["options"], &Knobs::ok(wa::WEB));
    app.advance(cer["expires_at"].as_i64().unwrap() - app.now() + 1);
    b.clear_log();
    assert_eq!(
        l.finish(&cred.to_string()).await.err(),
        Some("ceremony_expired")
    );
    assert!(b.seen().is_empty(), "nothing sent");
}

/// Review W4: when the client refuses what the server already created at `enrol/finish` (here the
/// carried-over state is of another account), that session is ended before the error.
#[tokio::test]
async fn refused_enrolment_session_is_ended() {
    let app = Arc::new(wa::app().await);
    let (_laptop, _sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);
    let key = test_keys::ed25519();
    let s = enrol(&b, &app, &key, &mut keys[0], None).await;
    let mut previous = decode_state(&s.device_state()).unwrap();
    s.lock().await;
    previous.verifier.account_id = pvault_core::encoding::AccountId::random(&mut OsRng).unwrap();

    let e = Enrolling::begin(
        b.clone(),
        config(&app, "web"),
        "owner",
        secret(MP),
        "Firefox",
        Some(previous),
        signer(test_keys::ed25519()),
    )
    .await
    .unwrap();
    let cer = json(&e.ceremony_json());
    let cred = keys[1].assert(&cer["options"], &Knobs::ok(wa::WEB));
    b.clear_log();
    assert_eq!(
        e.finish(&cred.to_string()).await.err(),
        Some("account_id_changed")
    );
    let seen = b.seen();
    assert!(
        seen.iter()
            .any(|r| r.method == Method::Post && r.path == "/v1/enrol/finish"),
        "the server created a session"
    );
    assert!(ends_session(&seen), "and the viewer ended it");
    assert_eq!(b.cookie(), None, "cookie expired");
    assert_read_only(&b);
}

/// Review W4 + W5: a session object with a token (the viewer's session is the cookie only) is
/// refused at sign-in and at refresh; either way the session is ended on the server and the keys
/// dropped.
#[tokio::test]
async fn sessions_with_a_token_are_refused_and_ended() {
    let app = Arc::new(wa::app().await);
    let (_laptop, sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);
    let key = test_keys::ed25519();
    let s = enrol(&b, &app, &key, &mut keys[0], None).await;
    let state = s.device_state();
    s.lock().await;

    // Sign-in: auth/login answers with a token.
    b.inject_token(true);
    b.clear_log();
    let err = login(&b, &app, &state, &key, &mut keys[0], MP).await.err();
    assert_eq!(err, Some("unexpected_token"));
    let seen = b.seen();
    assert!(
        seen.iter()
            .any(|r| r.method == Method::Post && r.path == "/v1/auth/login")
    );
    assert!(ends_session(&seen), "the refused session is ended");
    assert_eq!(b.cookie(), None, "cookie expired");
    assert_read_only(&b);

    // Refresh: the new session object carries a token.
    b.inject_token(false);
    let mut s = login(&b, &app, &state, &key, &mut keys[0], MP)
        .await
        .unwrap();
    b.inject_token(true);
    b.clear_log();
    assert_eq!(s.refresh().await.err(), Some("unexpected_token"));
    assert!(ends_session(&b.seen()), "ended");
    assert_eq!(b.cookie(), None, "cookie expired");
    assert_read_only(&b);
    b.inject_token(false);
    assert!(s.sync().await.is_err(), "nothing works after it");
    assert!(s.copy_value(sd.vault, sd.login, "password").is_err());
    assert_eq!(
        s.reauthenticate(sd.vault, sd.sensitive, secret(MP)).err(),
        Some("locked"),
        "the session's KEK is gone"
    );
}

/// Review W6: an item a newer version saved (data-model §1.2 rule 3) is listed and shown, but gives
/// no value, as the extension refuses to fill it.
#[tokio::test]
async fn newer_version_items_give_no_value() {
    let app = Arc::new(wa::app().await);
    let (mut laptop, sd, mut keys) = signup(&app).await;
    let overview = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pvault-core/tests/data/model/login_overview_min_reader_2.cbor"
    ))
    .unwrap();
    let now = (laptop.config().clock)();
    let (_, det) = login_item("Newer", false, sd.custom, now);
    let plain = pvault_core::client::ItemPlain {
        item_type: pvault_core::model::ItemType::Login,
        overview,
        details: pvault_core::model::encode_details(&det).unwrap(),
    };
    let e = ItemEdit::new_item_raw(sd.vault, plain).unwrap();
    let newer = e.item_id;
    laptop.sync().await.unwrap();
    laptop.commit(sd.vault, vec![e], vec![]).await.unwrap();

    let b = Browser::new(&app);
    let mut s = enrol(&b, &app, &test_keys::ed25519(), &mut keys[0], None).await;
    let item = json(&s.item(&sd.vault, &newer).unwrap());
    assert_eq!(item["newer_version"], true);
    for f in ["username", "password", "otp", "no_such"] {
        assert_eq!(
            s.copy_value(sd.vault, newer, f).err(),
            Some("newer_version"),
            "{f}"
        );
    }
    assert_eq!(s.totp(sd.vault, newer).err(), Some("newer_version"));
    // Other items are unaffected.
    assert!(s.copy_value(sd.vault, sd.login, "password").is_ok());
    s.lock().await;
}

/// AP-D4 (api.md §22): `otpList()` is TOTP codes only (no HOTP, nothing archived or trashed), a
/// sensitive login listed without a code until re-auth; `passkeys` is a read-only list. Nothing is
/// written (the viewer's read-only route set).
#[tokio::test]
async fn codes_list_and_passkeys_read_only() {
    let app = Arc::new(wa::app().await);
    let (mut laptop, sd, mut keys) = signup(&app).await;
    let now = (laptop.config().clock)();
    let (mut hov, mut hdet) = login_item("Counter", false, sd.custom, now);
    if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut hov.body, &mut hdet.body) {
        lo.otp_kind = Some(OtpKind::Hotp);
        let o = ld.otp.as_mut().unwrap();
        o.kind = OtpKind::Hotp;
        o.period = None;
        o.counter = Some(0);
    }
    let mut archived = login_item("Archived", false, sd.custom, now);
    archived.0.common.archived_at = Some(now);
    let edits = vec![
        ItemEdit::new_item(sd.vault, &hov, &hdet).unwrap(),
        ItemEdit::new_item(sd.vault, &archived.0, &archived.1).unwrap(),
    ];
    let hotp = edits[0].item_id;
    laptop.sync().await.unwrap();
    laptop.commit(sd.vault, edits, vec![]).await.unwrap();

    let b = Browser::new(&app);
    let mut s = enrol(&b, &app, &test_keys::ed25519(), &mut keys[0], None).await;
    b.clear_log();
    let list = json(&s.otp_list().unwrap());
    let rows = list.as_array().unwrap();
    let titles: Vec<&str> = rows.iter().map(|r| r["title"].as_str().unwrap()).collect();
    assert_eq!(
        titles,
        ["Bank", "Example"],
        "TOTP only, no archived/trashed"
    );
    assert!(rows.iter().all(|r| r["item_id"] != hotp.to_b64url()));
    let (bank, example) = (&rows[0], &rows[1]);
    assert_eq!(bank["sensitive"], true);
    assert!(
        bank["code"].is_null() && bank["remaining_s"].is_null(),
        "D24"
    );
    assert_eq!(example["item_id"], sd.login.to_b64url());
    assert_eq!(example["vault_id"], sd.vault.to_b64url());
    assert_eq!(example["period"], 30);
    assert_eq!(example["digits"], 6);
    let t = json(&s.totp(sd.vault, sd.login).unwrap());
    assert_eq!(example["code"], t["code"], "the same code as the item's");
    let left = example["remaining_s"].as_u64().unwrap();
    assert!((1..=30).contains(&left));
    // The sensitive code still comes only through re-auth.
    s.reauthenticate(sd.vault, sd.sensitive, secret(MP))
        .unwrap();
    assert!(json(&s.totp(sd.vault, sd.sensitive).unwrap())["code"].is_string());
    assert!(
        json(&s.otp_list().unwrap())[0]["code"].is_null(),
        "the list never fetches a D24 code"
    );

    // Passkeys: read only, metadata; none here.
    assert_eq!(s.passkeys(&sd.vault, &sd.login).unwrap(), "[]");
    assert_eq!(s.passkeys(&sd.vault, &sd.note).unwrap(), "[]");
    assert_eq!(
        s.passkeys(&sd.vault, &sd.trashed).err(),
        Some("unknown_item")
    );
    assert!(b.seen().is_empty(), "local reads, no server call");
    s.lock().await;
}

/// A stored state of another platform, or one with a `KEK`-wrapped key, isn't a web state.
#[test]
fn only_web_states_decode() {
    use pvault_core::device::SignAlg;
    use pvault_core::encoding::AccountId;
    let s = |p| {
        DeviceState::new(
            "owner",
            AccountId::random(&mut OsRng).unwrap(),
            DeviceId::random(&mut OsRng).unwrap(),
            p,
            "x",
            SignAlg::Ed25519,
            vec![1; 32],
        )
    };
    assert!(decode_state(&s(Platform::Web).encode()).is_ok());
    assert_eq!(
        decode_state(&s(Platform::Extension).encode()).err(),
        Some("bad_device_state")
    );
    let mut blob = s(Platform::Web);
    blob.device_key_blob = Some(vec![0; 64]);
    assert_eq!(decode_state(&blob.encode()).err(), Some("bad_device_state"));
    assert_eq!(decode_state(b"junk").err(), Some("bad_device_state"));
}

/// §4.16: a vault that would need a manual re-anchor fails closed with its own code.
#[test]
fn manual_reanchor_is_native_only() {
    use pvault_core::client::Error;
    use pvault_core::manifest::ManifestError;
    assert_eq!(
        map_error(Error::from(ManifestError::ChainUnavailable)),
        NATIVE_REANCHOR_REQUIRED
    );
    assert_eq!(map_error(Error::from(ManifestError::Rollback)), "rollback");
}

/// D72 P6: the viewer reads and writes pastes with its cookie session (never items): it creates
/// the root, sends (the vault match marks a vault password Secret), lists, reads what the laptop
/// sent and deletes. Its socket is authenticated by the cookie, so there is no auth message. Every
/// request beyond the read-only set is a paste route, and none carries an `Authorization` header.
#[tokio::test]
async fn pastes_with_the_cookie_session() {
    use crate::client::pastes;
    use pvault_core::client::{DraftContent, PasteDraft};

    let app = Arc::new(wa::app().await);
    let (mut laptop, _sd, mut keys) = signup(&app).await;
    let b = Browser::new(&app);
    let mut s = enrol(&b, &app, &test_keys::ed25519(), &mut keys[0], None).await;
    let (c, ram) = s.paste_parts();
    assert_eq!(pastes::ensure_root(c).await.unwrap(), 1);
    let d = pastes::draft(
        &serde_json::json!({
            "file": null, "secret": false, "once": false, "pinned": false,
            "lifetime_ms": 3_600_000, "lifetime_chosen": false, "target": null,
            "auto_secret": true,
        })
        .to_string(),
        SecretBytes::from_slice(b"synthetic-pw-1"),
    )
    .unwrap();
    let prepared = json(&pastes::prepare(c, ram, d).unwrap());
    assert_eq!(prepared["auto_secret"], true, "matched a vault password");
    let sent = json(
        &pastes::upload(c, ram, prepared["paste_id"].as_str().unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(sent["secret"], true);
    assert_eq!(sent["one_time"], true);

    laptop.ensure_paste_root().await.unwrap();
    let p = laptop
        .prepare_paste(PasteDraft::new(DraftContent::Text(secret(
            "from the laptop",
        ))))
        .unwrap();
    let theirs = laptop.upload_paste(&p).await.unwrap().paste_id.to_b64url();
    let list = json(&pastes::list(c).await.unwrap());
    let e = list["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["paste_id"] == theirs.as_str())
        .unwrap();
    assert_eq!(e["preview"], "from the laptop");
    assert_eq!(
        json(&pastes::text(c, &theirs, false).await.unwrap())["text"],
        "from the laptop"
    );
    pastes::delete(c, &theirs).await.unwrap();
    assert_eq!(pastes::ws_auth_message(c).err(), Some("not_signed_in"));
    // The web role may list the paste devices (api §18.5a), not `/v1/devices`.
    let devs = json(&pastes::devices(c).await.unwrap());
    assert_eq!(devs["devices"].as_array().unwrap().len(), 2);

    for r in b.seen() {
        let p = r.path.split('?').next().unwrap();
        assert!(
            allowed(&r)
                || p == "/v1/paste-root"
                || p == "/v1/paste-devices"
                || p.starts_with("/v1/pastes"),
            "the viewer called {:?} {}",
            r.method,
            r.path
        );
        assert!(!r.authorization, "no Authorization header: {}", r.path);
    }
    s.lock().await;
}
