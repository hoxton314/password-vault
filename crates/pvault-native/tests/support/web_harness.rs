//! The web viewer e2e harness (Phase 5, `web/`): a dev server that serves the built viewer
//! (`[outbound] static_dir`) with the default `web_origin = https://vault.example.com`, the plain
//! HTTP front of the extension harness (plays Caddy, sets `X-Pvault-Peer`), and a synthetic account
//! signed up as a `linux` device with two synthetic YubiKeys (D18), seeded with items of several
//! kinds. The viewer then enrols itself as a `web` device in the browser (api.md §4.4) and signs in
//! with `MP` + YubiKey (§4.3). Shared by `examples/web-harness.rs` and `tests/web_harness.rs`.
//! **Test only**: fake gate, synthetic secrets.
//!
//! **The cookie.** The server sets `__Host-pvault=<token>; Secure; HttpOnly; SameSite=Strict;
//! Path=/` on `enrol/finish`, `auth/login` and `session/refresh`, and expires it (`Max-Age=0`) on
//! `session/end` and on a session `401`. The front passes `Set-Cookie` and `Cookie` through
//! unchanged. Plain HTTP here is fine for the server (it never looks at the scheme); the browser sees
//! the page at `https://vault.example.com` (Playwright routes that origin to this front), so the
//! `Secure` / `__Host-` rules are met there. See the example's docs for what the e2e must do.

#![allow(dead_code)] // each includer uses a different part

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use pvault_core::client::{
    Client, ItemEdit, PasskeyCreate, PasskeyTarget, Platform, Setup, SoftwareSigner,
};
use pvault_core::encoding::{DeviceId, ItemId, VaultId, encode_b64url};
use pvault_core::generator::{PassphraseOptions, generate_passphrase};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::model::{
    Address, CardDetails, CardOverview, CommonDetails, CommonOverview, CustomField, CustomFieldId,
    Details, DetailsBody, Extra, FieldKind, IdentityDetails, IdentityOverview,
    KeyringSecretDetails, KeyringSecretOverview, Overview, OverviewBody, SecureNoteDetails,
};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::{SecretBytes, SecretString};
use pvault_native::transport::{TransportOptions, UnixTransport};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::authenticator::{self, Key, LINUX_ORIGIN, RP_ID};
use super::dev_server::{DEV_PEER, DevServer};
use super::ext_harness::{
    SeedLogin, SeedUrl, b64_std, client_config, proxy, seed_item, write_private,
};

/// The synthetic account.
pub const USERNAME: &str = "web-owner";
/// The web origin the server accepts for `web` ceremonies (its default `web_origin`).
pub const WEB_ORIGIN: &str = pvault_core::client::WEB_ORIGIN;
/// The seeded TOTP: RFC 6238's SHA-1 test seed (base32 of `12345678901234567890`), 6 digits, 30 s.
pub const TOTP_URI: &str =
    "otpauth://totp/Example:alex?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

/// What to start.
pub struct Options {
    /// Private working dir (database, sockets, `mp`).
    pub dir: PathBuf,
    /// TCP port on 127.0.0.1 (0 = any free one).
    pub port: u16,
    /// The built viewer (served at `/`, `/assets/*`, `/ceremony`).
    pub static_dir: PathBuf,
    /// Where `state.json` goes.
    pub out: PathBuf,
}

/// A running harness.
pub struct Harness {
    /// The bound TCP port.
    pub port: u16,
    /// `state.json`.
    pub state_path: PathBuf,
    /// The synthetic account's username.
    pub username: String,
    server: Option<DevServer>,
    proxy_stop: Option<tokio::sync::oneshot::Sender<()>>,
    proxy: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

fn secret(s: &str) -> SecretString {
    SecretString::from_str_copy(s)
}

/// One seeded item: its parts and what `state.json` says about it (synthetic values only).
struct Seed {
    key: &'static str,
    ov: Overview,
    det: Details,
    expect: Value,
}

fn login(
    title: &str,
    password: &str,
    totp: bool,
    sensitive: bool,
    now: u64,
) -> Result<Seed, String> {
    let (mut ov, mut det) = seed_item(
        &SeedLogin {
            title: title.into(),
            username: "alice".into(),
            password: password.into(),
            urls: vec![SeedUrl {
                mode: None,
                value: "https://example.test/login".into(),
            }],
            totp_uri: totp.then(|| TOTP_URI.to_owned()),
            allowed_frame_origins: Vec::new(),
        },
        now,
    )?;
    ov.common.sensitive = sensitive;
    det.common.notes = Some(secret("synthetic login notes"));
    Ok(Seed {
        key: if sensitive {
            "sensitive_login"
        } else {
            "login"
        },
        ov,
        det,
        expect: json!({
            "type": "login", "title": title, "username": "alice", "password": password,
            "notes": "synthetic login notes", "has_totp": totp, "sensitive": sensitive,
        }),
    })
}

fn seeds(now: u64) -> Result<Vec<Seed>, String> {
    let mut out = vec![
        login("Example", "synthetic-pw-1", true, false, now)?,
        login("Bank", "synthetic-sensitive-pw", false, true, now)?,
    ];
    // A login with a custom field.
    let mut with_cf = login("Forum", "synthetic-pw-forum", false, false, now)?;
    let cf = CustomFieldId::random(&mut OsRng).map_err(|e| format!("rng: {e:?}"))?;
    with_cf.det.common.custom_fields.push(CustomField {
        id: cf,
        label: "Security answer".into(),
        kind: FieldKind::Hidden,
        value: secret("synthetic-answer"),
        extra: Extra::default(),
    });
    with_cf.key = "login_custom_field";
    with_cf.expect["custom_field"] =
        json!({ "id": format!("cf:{}", cf.to_b64url()), "value": "synthetic-answer" });
    out.push(with_cf);
    out.push(Seed {
        key: "secure_note",
        ov: Overview::new(CommonOverview::new("Wifi", now), OverviewBody::SecureNote),
        det: Details::new(
            CommonDetails::default(),
            DetailsBody::SecureNote(SecureNoteDetails {
                body: secret("synthetic note body\nsecond line"),
            }),
        ),
        expect: json!({ "type": "secure_note", "title": "Wifi", "body": "synthetic note body\nsecond line" }),
    });
    let card = CardDetails {
        number: secret("4111 1111 1111 1111"),
        cvv: Some(secret("123")),
        pin: Some(secret("9876")),
        valid_from: None,
    };
    out.push(Seed {
        key: "card",
        ov: Overview::new(
            CommonOverview::new("Visa", now),
            OverviewBody::Card(CardOverview {
                brand: "visa".into(),
                last4: card.last4(),
                cardholder: Some("I. Synthetic".into()),
                exp_month: Some(12),
                exp_year: Some(2031),
            }),
        ),
        det: Details::new(CommonDetails::default(), DetailsBody::Card(card)),
        expect: json!({
            "type": "card", "title": "Visa", "number": "4111 1111 1111 1111", "cvv": "123",
            "pin": "9876", "cardholder": "I. Synthetic",
        }),
    });
    out.push(Seed {
        key: "identity",
        ov: Overview::new(
            CommonOverview::new("Me", now),
            OverviewBody::Identity(IdentityOverview {
                display_name: Some("Alice Example".into()),
                email: Some("alice@example.test".into()),
                site: None,
            }),
        ),
        det: Details::new(
            CommonDetails::default(),
            DetailsBody::Identity(IdentityDetails {
                given_name: Some(secret("Alice")),
                family_name: Some(secret("Synthetic")),
                emails: vec![secret("alice@example.test")],
                phones: vec![secret("+48 000 000 000")],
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
        expect: json!({
            "type": "identity", "title": "Me", "email": "alice@example.test",
            "phone": "+48 000 000 000", "city": "Testville",
        }),
    });
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert("service".to_owned(), "synthetic-app".to_owned());
    out.push(Seed {
        key: "keyring_secret",
        ov: Overview::new(
            CommonOverview::new("App token", now),
            OverviewBody::KeyringSecret(KeyringSecretOverview { attributes }),
        ),
        det: Details::new(
            CommonDetails::default(),
            DetailsBody::KeyringSecret(KeyringSecretDetails {
                secret: SecretBytes::from_slice(b"synthetic-keyring-secret"),
                content_type: "text/plain".into(),
            }),
        ),
        expect: json!({ "type": "keyring_secret", "title": "App token", "secret": "synthetic-keyring-secret" }),
    });
    let mut gone = Overview::new(
        CommonOverview::new("Trashed note", now),
        OverviewBody::SecureNote,
    );
    gone.common.trashed_at = Some(now);
    out.push(Seed {
        key: "trashed",
        ov: gone,
        det: Details::new(
            CommonDetails::default(),
            DetailsBody::SecureNote(SecureNoteDetails {
                body: secret("synthetic trashed"),
            }),
        ),
        expect: json!({ "type": "secure_note", "title": "Trashed note", "trashed": true }),
    });
    Ok(out)
}

/// Starts everything, writes `<dir>/mp` and `state.json` (both 0600). The TCP front is listening
/// when this returns.
pub async fn start(opts: Options) -> Result<Harness, String> {
    std::fs::create_dir_all(&opts.dir).map_err(|e| format!("{}: {e}", opts.dir.display()))?;
    let static_dir = opts
        .static_dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", opts.static_dir.display()))?;

    // The test CA first: the relying party copies the CA list when the server builds it.
    authenticator::trust_ca();
    let raw = Zeroizing::new(OsRng.array::<32>().map_err(|e| format!("rng: {e:?}"))?);
    let token = SecretString::from_str_copy(&encode_b64url(raw.as_ref()));
    let hash: [u8; 32] = Sha256::digest(raw.as_ref()).into();
    let server = DevServer::start_full(
        &opts.dir.join("server"),
        Some(hash),
        Arc::new(pvault_server::clock::SystemClock),
        None,
        Some(&static_dir),
    )
    .await;

    // The account: a fresh 7-word MP (D56 default), never printed.
    let mp = generate_passphrase(&mut OsRng, &PassphraseOptions::default())
        .map_err(|e| format!("passphrase: {e:?}"))?
        .secret;
    let mp_file = opts.dir.join("mp");
    let _ = std::fs::remove_file(&mp_file);
    write_private(&mp_file, mp.expose_secret().as_bytes())?;
    let username = USERNAME.to_owned();

    let transport = UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default());
    let setup = Setup::new(
        transport,
        SoftwareSigner::generate(&mut OsRng).map_err(|e| format!("signer: {e:?}"))?,
        client_config("linux/0.0.0"),
        DeviceId::random(&mut OsRng).map_err(|e| format!("rng: {e:?}"))?,
        Platform::Linux,
        "web-harness",
    );
    let mut flow = setup
        .signup_begin(&token, &username)
        .await
        .map_err(|e| format!("signup begin: {e}"))?;
    let keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow
            .ceremony
            .as_ref()
            .ok_or("sign-up expired")?
            .options
            .clone();
        setup
            .signup_register(&mut flow, &k.register(&options, LINUX_ORIGIN))
            .await
            .map_err(|e| format!("signup register: {e}"))?;
    }
    let account_id = flow.account_id();
    let record = flow
        .new_kdf_record()
        .map_err(|e| format!("kdf record: {e}"))?;
    let (ak, kek) = {
        let mp = mp.clone_secret();
        let record = record.clone();
        tokio::task::spawn_blocking(move || derive_auth_key_and_kek(&mp, &record))
            .await
            .map_err(|e| format!("kdf: {e}"))?
            .map_err(|e| format!("kdf: {e:?}"))?
    };
    let material = setup
        .signup_material(&flow, &record, &kek)
        .map_err(|e| format!("signup material: {e}"))?;
    let kit = material.printed_kit();
    let (mut client, vault): (Client<_, _>, VaultId) = setup
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &["YubiKey A", "YubiKey B"],
        )
        .await
        .map_err(|e| format!("signup finish: {e}"))?;
    drop(kit);
    client
        .sync()
        .await
        .map_err(|e| format!("first sync: {e}"))?;

    // Seed.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let mut edits = Vec::new();
    let mut items = serde_json::Map::new();
    for s in seeds(now)? {
        let e =
            ItemEdit::new_item(vault, &s.ov, &s.det).map_err(|e| format!("seed {}: {e}", s.key))?;
        let mut expect = s.expect;
        expect["item_id"] = json!(e.item_id.to_b64url());
        items.insert(s.key.to_owned(), expect);
        edits.push(e);
    }
    client
        .commit(vault, edits, vec![])
        .await
        .map_err(|e| format!("seed commit: {e}"))?;
    // Two passkeys in the login with the custom field: a renamed one with a sign-in recorded, and one
    // as the site made it. The viewer shows them read only (AP-D4).
    let forum = items
        .get("login_custom_field")
        .and_then(|i| ItemId::from_b64url(i["item_id"].as_str()?).ok())
        .ok_or("the forum login's id")?;
    let mut passkeys = Vec::new();
    for (handle, user, label) in [
        (b"synthetic-user-1", "alice", Some("Work laptop")),
        (b"synthetic-user-2", "alice-admin", None),
    ] {
        let made = client
            .passkey_create(PasskeyCreate {
                rp_id: "example.test",
                user_handle: handle,
                user_name: user,
                display_name: None,
                client_data_hash: &[7; 32],
                algs: &[],
                exclude: &[],
                target: PasskeyTarget::Item(vault, forum),
                uv: true,
                reauth: false,
                login_url: None,
                title: None,
            })
            .await
            .map_err(|e| format!("seed passkey: {e}"))?;
        if let Some(label) = label {
            client
                .passkey_rename(vault, forum, &made.credential_id, label, false)
                .await
                .map_err(|e| format!("seed passkey label: {e}"))?;
            client
                .passkey_record_use(vault, forum, &made.credential_id)
                .await
                .map_err(|e| format!("seed passkey use: {e}"))?;
        }
        passkeys.push(json!({
            "credential_id": encode_b64url(&made.credential_id), "rp_id": "example.test",
            "user_name": user, "label": label,
        }));
    }
    items["login_custom_field"]["passkeys"] = json!(passkeys);
    client.lock().await;

    // The TCP front (loopback only).
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
        .await
        .map_err(|e| format!("bind 127.0.0.1:{}: {e}", opts.port))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local addr: {e}"))?
        .port();
    let app = Router::new()
        .fallback(proxy)
        .with_state(Arc::new(server.socket.clone()));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
    });

    let state = json!({
        "api_base": format!("http://127.0.0.1:{port}"),
        "web_origin": WEB_ORIGIN,
        "username": username,
        "mp_file": mp_file,
        "account_id": account_id.to_b64url(),
        "vault_id": vault.to_b64url(),
        "totp_uri": TOTP_URI,
        "items": items,
        "credentials": keys.iter().map(|k| json!({
            "credential_id": k.id_b64(),
            "private_key_pkcs8": b64_std(&Zeroizing::new(k.pkcs8_der())),
            "user_handle": encode_b64url(account_id.as_bytes()),
            "rp_id": RP_ID,
            "sign_count": k.counter,
        })).collect::<Vec<_>>(),
    });
    let text = Zeroizing::new(serde_json::to_vec_pretty(&state).map_err(|e| e.to_string())?);
    let _ = std::fs::remove_file(&opts.out);
    write_private(&opts.out, &text)?;

    Ok(Harness {
        port,
        state_path: opts.out,
        username,
        server: Some(server),
        proxy_stop: Some(tx),
        proxy: Some(proxy_task),
    })
}

/// An item id from `state.json`'s `items`.
pub fn item_id(state: &Value, key: &str) -> Option<ItemId> {
    ItemId::from_b64url(state["items"][key]["item_id"].as_str()?).ok()
}

impl Harness {
    /// Stops the front, then the server. Leaves every file in place (the caller owns the dir).
    pub async fn stop(mut self) {
        if let Some(tx) = self.proxy_stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.proxy.take() {
            let _ = t.await;
        }
        if let Some(s) = self.server.take() {
            s.stop().await;
        }
    }
}
