//! The extension e2e harness (Phase 4): a dev server that accepts the extension's origin, a plain
//! HTTP/1.1 front on `127.0.0.1:<port>` that plays Caddy (sets `X-Pvault-Peer`), a synthetic account
//! signed up as a `linux` device with two synthetic YubiKeys (D18), seeded logins, and a `state.json`
//! the Playwright tests read. Shared by `examples/ext-harness.rs` and `tests/ext_harness.rs`.
//! **Test only**: fake gate, synthetic secrets.

#![allow(dead_code)] // each includer uses a different part

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Request as AxumRequest, State};
use axum::response::{IntoResponse, Response as AxumResponse};
use hyper_util::rt::TokioIo;
use pvault_core::client::{
    Client, ClientConfig, DraftContent, ItemEdit, MAX_PUTS_PER_COMMIT, PasteDraft, Platform, Setup,
    SoftwareSigner,
};
use pvault_core::encoding::{DeviceId, VaultId, encode_b64url};
use pvault_core::generator::{PassphraseOptions, generate_passphrase};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::model::{
    Address, AllowedFrameOrigin, CommonDetails, CommonOverview, Details, DetailsBody, Extra,
    FrameOriginEntry, IdentityDetails, IdentityOverview, LoginDetails, LoginOverview, Otp, OtpAlg,
    OtpKind, Overview, OverviewBody, UrlEntry, WebEntry, WebMode,
};
use pvault_core::otp::{OtpAlgorithm, parse_otpauth_uri};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::{SecretBytes, SecretString};
use pvault_native::transport::{TransportOptions, UnixTransport};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::authenticator::{self, Key, LINUX_ORIGIN, RP_ID};
use super::dev_server::{DEV_PEER, DevServer};

/// Request headers the front never forwards: hop-by-hop ones, `Host` (set to the RP ID like Caddy's
/// upstream request), and `X-Pvault-Peer` (only the front sets it, api.md §1.2).
const DROP_REQUEST: &[&str] = &[
    "host",
    "x-pvault-peer",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
];
/// Response headers the front drops (hop-by-hop).
const DROP_RESPONSE: &[&str] = &["connection", "keep-alive", "transfer-encoding", "trailer"];

/// The client header of the harness's own (Linux) device.
const CLIENT_HEADER: &str = "linux/0.0.0";
/// The synthetic account (each harness has its own server).
pub const USERNAME: &str = "e2e-owner";
/// Vault name made at sign-up.
pub const VAULT_NAME: &str = "Personal";

/// One login of `--seed`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedLogin {
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// Password (synthetic).
    pub password: String,
    /// URL rules.
    #[serde(default)]
    pub urls: Vec<SeedUrl>,
    /// `otpauth://` URI.
    #[serde(default)]
    pub totp_uri: Option<String>,
    /// D49 frame origins.
    #[serde(default)]
    pub allowed_frame_origins: Vec<SeedFrame>,
}

/// A web URL rule (`mode` = url-matching.md §5 name, default `host`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedUrl {
    /// `host`, `host+port`, `domain`, `prefix`, `regex`, `never`.
    #[serde(default)]
    pub mode: Option<String>,
    /// The URL or pattern.
    pub value: String,
}

/// An `allowed_frame_origins` element.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedFrame {
    /// Frame origin.
    pub origin: String,
    /// Top registrable domain.
    pub top: String,
}

/// One entry of `--seed`: a login (no `type`), or an identity (`"type": "identity"`, F3).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum SeedEntry {
    /// An identity (form-fill.md §11, F3 e2e).
    Identity(Box<SeedIdentity>),
    /// A login.
    Login(SeedLogin),
}

impl SeedEntry {
    /// The title.
    pub fn title(&self) -> &str {
        match self {
            SeedEntry::Identity(i) => &i.title,
            SeedEntry::Login(l) => &l.title,
        }
    }
}

/// `"type": "identity"`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityTag {
    /// The only value.
    Identity,
}

/// One identity of `--seed` (synthetic values only). Every value optional but the title.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedIdentity {
    /// `"identity"`.
    #[serde(rename = "type")]
    pub kind: IdentityTag,
    /// Title.
    pub title: String,
    /// D24.
    #[serde(default)]
    pub sensitive: bool,
    /// Given name.
    #[serde(default)]
    pub given_name: String,
    /// Family name.
    #[serde(default)]
    pub family_name: String,
    /// E-mails.
    #[serde(default)]
    pub emails: Vec<String>,
    /// Phones.
    #[serde(default)]
    pub phones: Vec<String>,
    /// Address.
    #[serde(default)]
    pub address: Option<SeedAddress>,
    /// Company.
    #[serde(default)]
    pub company: String,
    /// ISO birth date.
    #[serde(default)]
    pub birth_date: String,
    /// National id.
    #[serde(default)]
    pub national_id: String,
    /// Passport number.
    #[serde(default)]
    pub passport_no: String,
    /// Driving licence number.
    #[serde(default)]
    pub licence_no: String,
}

/// An identity's address.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedAddress {
    /// Line 1.
    pub line1: String,
    /// Line 2.
    #[serde(default)]
    pub line2: String,
    /// City.
    pub city: String,
    /// Region.
    #[serde(default)]
    pub region: String,
    /// Postcode.
    pub postal_code: String,
    /// ISO 3166-1 alpha-2.
    pub country: String,
}

fn opt_secret(s: &str) -> Option<SecretString> {
    (!s.is_empty()).then(|| SecretString::from_str_copy(s))
}

/// The overview and details of a seeded identity.
pub fn seed_identity(s: &SeedIdentity, now: u64) -> (Overview, Details) {
    let name = format!("{} {}", s.given_name, s.family_name)
        .trim()
        .to_owned();
    let mut common = CommonOverview::new(&s.title, now);
    common.sensitive = s.sensitive;
    let ov = Overview::new(
        common,
        OverviewBody::Identity(IdentityOverview {
            display_name: (!name.is_empty()).then_some(name),
            email: s.emails.first().cloned(),
            site: None,
        }),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::Identity(IdentityDetails {
            given_name: opt_secret(&s.given_name),
            family_name: opt_secret(&s.family_name),
            emails: s
                .emails
                .iter()
                .map(|e| SecretString::from_str_copy(e))
                .collect(),
            phones: s
                .phones
                .iter()
                .map(|e| SecretString::from_str_copy(e))
                .collect(),
            address: s.address.as_ref().map(|a| Address {
                line1: SecretString::from_str_copy(&a.line1),
                line2: opt_secret(&a.line2),
                city: SecretString::from_str_copy(&a.city),
                region: opt_secret(&a.region),
                postal_code: SecretString::from_str_copy(&a.postal_code),
                country: a.country.clone(),
                extra: Extra::default(),
            }),
            company: opt_secret(&s.company),
            birth_date: opt_secret(&s.birth_date),
            national_id: opt_secret(&s.national_id),
            passport_no: opt_secret(&s.passport_no),
            licence_no: opt_secret(&s.licence_no),
            ..IdentityDetails::default()
        }),
    );
    (ov, det)
}

/// Reads a seed file.
pub fn read_seed(path: &Path) -> Result<Vec<SeedEntry>, String> {
    let text = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// What to start.
pub struct Options {
    /// Private working dir (database, sockets, `mp`).
    pub dir: PathBuf,
    /// TCP port on 127.0.0.1 (0 = any free one).
    pub port: u16,
    /// The extension id (`chrome-extension://<id>` becomes the extension origin).
    pub extension_id: String,
    /// Logins (and F3 identities) to seed.
    pub seed: Vec<SeedEntry>,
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

/// Checks the id is a Chromium extension id (32 letters a–p).
pub fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Base64 (standard alphabet, padded): what CDP's `binary` type and `privateKey` take.
pub fn b64_std(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(char::from(A[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Writes `bytes` to a new file `path`, mode 0600.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A core-client config for `client_header` on the system clock.
pub fn client_config(client_header: &str) -> ClientConfig {
    ClientConfig::new(client_header, Arc::new(now_ms))
}

fn model_otp(uri: &str) -> Result<Otp, String> {
    let cfg = parse_otpauth_uri(uri).map_err(|e| format!("totp_uri: {e:?}"))?;
    let (kind, period, counter) = match cfg.kind {
        pvault_core::otp::OtpKind::Totp { period } => {
            (OtpKind::Totp, Some(u64::from(period.get())), None)
        }
        pvault_core::otp::OtpKind::Hotp { counter } => (OtpKind::Hotp, None, Some(counter)),
    };
    Ok(Otp {
        kind,
        secret: SecretBytes::from_slice(cfg.secret.expose_secret()),
        alg: match cfg.algorithm {
            OtpAlgorithm::Sha1 => OtpAlg::Sha1,
            OtpAlgorithm::Sha256 => OtpAlg::Sha256,
            OtpAlgorithm::Sha512 => OtpAlg::Sha512,
        },
        digits: u64::from(cfg.digits.get()),
        period,
        counter,
        issuer: cfg.issuer.clone(),
        label: cfg.label.clone(),
        extra: Extra::default(),
    })
}

/// The overview and details of a seeded login.
pub fn seed_item(s: &SeedLogin, now: u64) -> Result<(Overview, Details), String> {
    let otp = s.totp_uri.as_deref().map(model_otp).transpose()?;
    let urls = s
        .urls
        .iter()
        .map(|u| {
            UrlEntry::Web(WebEntry {
                value: u.value.clone(),
                mode: u.mode.clone().map(WebMode::parse).unwrap_or(WebMode::Host),
                extra: Extra::default(),
            })
        })
        .collect();
    let frames = s
        .allowed_frame_origins
        .iter()
        .map(|f| {
            FrameOriginEntry::Valid(AllowedFrameOrigin {
                origin: f.origin.clone(),
                top: f.top.clone(),
                extra: Extra::default(),
            })
        })
        .collect();
    let ov = Overview::new(
        CommonOverview::new(&s.title, now),
        OverviewBody::Login(LoginOverview {
            urls,
            username: Some(s.username.clone()),
            has_password: true,
            password_updated_at: Some(now),
            otp_kind: otp.as_ref().map(|o| o.kind.clone()),
            allowed_frame_origins: frames,
            ..LoginOverview::default()
        }),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::Login(LoginDetails {
            password: Some(SecretString::from_str_copy(&s.password)),
            otp,
            ..LoginDetails::default()
        }),
    );
    Ok((ov, det))
}

/// Starts everything, writes `<dir>/mp` and `state.json`. The TCP front is listening when this
/// returns.
pub async fn start(opts: Options) -> Result<Harness, String> {
    if !valid_extension_id(&opts.extension_id) {
        return Err("--extension-id: 32 letters a-p".into());
    }
    let origin = format!("chrome-extension://{}", opts.extension_id);
    std::fs::create_dir_all(&opts.dir).map_err(|e| format!("{}: {e}", opts.dir.display()))?;

    // The test CA first: the relying party copies the CA list when the server builds it.
    authenticator::trust_ca();
    let raw = Zeroizing::new(OsRng.array::<32>().map_err(|e| format!("rng: {e:?}"))?);
    let token = SecretString::from_str_copy(&encode_b64url(raw.as_ref()));
    let hash: [u8; 32] = Sha256::digest(raw.as_ref()).into();
    let server = DevServer::start_with(
        &opts.dir.join("server"),
        Some(hash),
        Arc::new(pvault_server::clock::SystemClock),
        Some(&origin),
    )
    .await;

    // The account: a fresh 7-word MP (D56 default), never printed.
    let mp = generate_passphrase(&mut OsRng, &PassphraseOptions::default())
        .map_err(|e| format!("passphrase: {e:?}"))?
        .secret;
    let mp_file = opts.dir.join("mp");
    write_private(&mp_file, mp.expose_secret().as_bytes())?;
    let username = USERNAME.to_owned();

    let transport = UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default());
    let setup = Setup::new(
        transport,
        SoftwareSigner::generate(&mut OsRng).map_err(|e| format!("signer: {e:?}"))?,
        client_config(CLIENT_HEADER),
        DeviceId::random(&mut OsRng).map_err(|e| format!("rng: {e:?}"))?,
        Platform::Linux,
        "ext-harness",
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
        let cred = k.register(&options, LINUX_ORIGIN);
        setup
            .signup_register(&mut flow, &cred)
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
            VAULT_NAME,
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
    let now = now_ms();
    let mut edits = Vec::new();
    for s in &opts.seed {
        let (ov, det) = match s {
            SeedEntry::Login(l) => seed_item(l, now)?,
            SeedEntry::Identity(i) => seed_identity(i, now),
        };
        edits.push(
            ItemEdit::new_item(vault, &ov, &det)
                .map_err(|e| format!("seed {:?}: {e}", s.title()))?,
        );
    }
    while !edits.is_empty() {
        let rest = edits.split_off(edits.len().min(MAX_PUTS_PER_COMMIT));
        let batch = std::mem::replace(&mut edits, rest);
        client
            .commit(vault, batch, vec![])
            .await
            .map_err(|e| format!("seed commit: {e}"))?;
    }
    client.lock().await;
    // D72: the harness's own (Linux) device stays as the "other device" of the paste tests
    // (`/__harness/paste/*`), signing in again with the MP when asked.
    let peer = Peer {
        client,
        mp: mp.clone_secret(),
    };

    // The TCP front (loopback only).
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
        .await
        .map_err(|e| format!("bind 127.0.0.1:{}: {e}", opts.port))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local addr: {e}"))?
        .port();
    let app = Router::new()
        .route("/__harness/paste/send", axum::routing::post(peer_send))
        .route("/__harness/paste/list", axum::routing::get(peer_list))
        .route("/__harness/paste/take/{id}", axum::routing::post(peer_take))
        .fallback(front_proxy)
        .with_state(Arc::new(Front {
            socket: server.socket.clone(),
            peer: tokio::sync::Mutex::new(peer),
        }));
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
        "username": username,
        "mp_file": mp_file,
        "account_id": account_id.to_b64url(),
        "vault_id": vault.to_b64url(),
        "extension_origin": origin,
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

/// The TCP front's state: the server socket and the paste peer.
pub struct Front {
    socket: PathBuf,
    peer: tokio::sync::Mutex<Peer>,
}

/// D72 (test only): the harness's Linux device as the extension's "other device" for pastes.
pub struct Peer {
    client: Client<UnixTransport, SoftwareSigner>,
    mp: SecretString,
}

type PeerResult = Result<AxumResponse, (http::StatusCode, String)>;

fn json_ok(v: &serde_json::Value) -> PeerResult {
    Ok((
        [(http::header::CONTENT_TYPE, "application/json")],
        v.to_string(),
    )
        .into_response())
}

fn peer_err(e: impl std::fmt::Display) -> (http::StatusCode, String) {
    (http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

impl Peer {
    /// Signs in again with the MP when locked (Argon2id off the runtime), then refreshes, syncs and
    /// opens the paste root.
    async fn ready(&mut self) -> Result<(), (http::StatusCode, String)> {
        if !self.client.is_unlocked() {
            let pre = self.client.prelogin().await.map_err(peer_err)?;
            let params = pre.params.clone();
            let mp = self.mp.clone_secret();
            let (ak, kek) =
                tokio::task::spawn_blocking(move || derive_auth_key_and_kek(&mp, &params))
                    .await
                    .map_err(peer_err)?
                    .map_err(|e| peer_err(format!("{e:?}")))?;
            self.client
                .login_native(&pre.params, ak, kek, None)
                .await
                .map_err(peer_err)?;
        }
        self.client.ensure_fresh().await.map_err(peer_err)?;
        self.client.sync().await.map_err(peer_err)?;
        self.client.ensure_paste_root().await.map_err(peer_err)?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct PeerSend {
    text: String,
    #[serde(default)]
    secret: bool,
    #[serde(default)]
    once: bool,
    /// Targeted at the newest live `extension` device.
    #[serde(default)]
    to_extension: bool,
}

/// `POST /__harness/paste/send {text, secret?, once?, to_extension?}` → `{paste_id}`.
async fn peer_send(State(f): State<Arc<Front>>, body: axum::body::Bytes) -> PeerResult {
    let b: PeerSend = serde_json::from_slice(&body)
        .map_err(|e| (http::StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut p = f.peer.lock().await;
    p.ready().await?;
    let target = if b.to_extension {
        let devices = p.client.devices().await.map_err(peer_err)?;
        let d = devices
            .into_iter()
            .filter(|d| d.platform == "extension" && d.revoked_at.is_none())
            .max_by_key(|d| d.enrolled_at)
            .ok_or_else(|| peer_err("no extension device"))?;
        Some(d.device_id)
    } else {
        None
    };
    let mut d = PasteDraft::new(DraftContent::Text(SecretString::from_str_copy(&b.text)));
    d.secret = b.secret;
    d.once = b.once;
    d.target = target;
    if b.secret && !b.once {
        d.lifetime_chosen = true;
    }
    let prepared = p.client.prepare_paste(d).map_err(peer_err)?;
    let h = p.client.upload_paste(&prepared).await.map_err(peer_err)?;
    json_ok(&json!({ "paste_id": h.paste_id.to_b64url() }))
}

/// `GET /__harness/paste/list` → `{entries: [{paste_id, one_time, pinned, sender_device_id, text}]}`
/// (`text` null for a one-time paste or a file). Synthetic test data only.
async fn peer_list(State(f): State<Arc<Front>>) -> PeerResult {
    let mut p = f.peer.lock().await;
    p.ready().await?;
    let list = p.client.list_pastes().await.map_err(peer_err)?;
    for id in list.to_fetch() {
        let _ = p.client.open_paste(id).await;
    }
    let entries: Vec<serde_json::Value> = list
        .entries
        .iter()
        .map(|e| {
            let text = p
                .client
                .cached_paste(&e.header.paste_id)
                .and_then(|x| x.body.text_value().map(str::to_owned));
            let secret = p
                .client
                .cached_paste(&e.header.paste_id)
                .map(|x| x.body.secret);
            json!({
                "paste_id": e.header.paste_id.to_b64url(),
                "one_time": e.header.burn,
                "pinned": e.header.pinned,
                "sender_device_id": e.header.sender_device_id.to_b64url(),
                "secret": secret,
                "text": text,
            })
        })
        .collect();
    json_ok(&json!({ "entries": entries }))
}

/// `POST /__harness/paste/take/{id}` → `{text}`.
async fn peer_take(State(f): State<Arc<Front>>, AxumPath(id): AxumPath<String>) -> PeerResult {
    let mut p = f.peer.lock().await;
    p.ready().await?;
    p.client.list_pastes().await.map_err(peer_err)?;
    let id =
        pvault_core::paste::PasteId::from_b64url(&id).map_err(|e| peer_err(format!("{e:?}")))?;
    let t = p.client.take_paste(id).await.map_err(peer_err)?;
    json_ok(&json!({ "text": t.body.text_value() }))
}

/// Forwards one request to `server.sock` over HTTP/1.1, the way Caddy does: `Host` = the RP ID,
/// `X-Pvault-Peer` = the dev peer (any incoming one dropped). Bodies are streamed both ways; a
/// WebSocket upgrade (D72 `/v1/ws`) is passed through and the two upgraded connections joined.
pub async fn proxy(State(socket): State<Arc<PathBuf>>, req: AxumRequest) -> AxumResponse {
    proxy_to(&socket, req).await
}

/// [`proxy`] for the extension harness's front (with the paste peer, D72).
async fn front_proxy(State(front): State<Arc<Front>>, req: AxumRequest) -> AxumResponse {
    proxy_to(&front.socket, req).await
}

async fn proxy_to(socket: &Path, req: AxumRequest) -> AxumResponse {
    match forward(socket, req).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ext-harness: proxy: {e}");
            (
                http::StatusCode::BAD_GATEWAY,
                "ext-harness: upstream error\n",
            )
                .into_response()
        }
    }
}

async fn forward(socket: &Path, req: AxumRequest) -> Result<AxumResponse, String> {
    let (mut parts, body) = req.into_parts();
    let upgrade = parts
        .headers
        .get(http::header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let client_upgrade = if upgrade {
        parts.extensions.remove::<hyper::upgrade::OnUpgrade>()
    } else {
        None
    };
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let mut b = http::Request::builder()
        .method(parts.method)
        .uri(path)
        .version(http::Version::HTTP_11);
    for (name, value) in &parts.headers {
        let keep_for_upgrade =
            upgrade && (name == http::header::UPGRADE || name == http::header::CONNECTION);
        if !DROP_REQUEST.contains(&name.as_str()) || keep_for_upgrade {
            b = b.header(name, value);
        }
    }
    let up = b
        .header(http::header::HOST, RP_ID)
        .header("x-pvault-peer", DEV_PEER)
        .body(body)
        .map_err(|e| e.to_string())?;
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| e.to_string())?;
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn.with_upgrades());
    let mut resp = tx.send_request(up).await.map_err(|e| e.to_string())?;
    if resp.status() == http::StatusCode::SWITCHING_PROTOCOLS {
        let Some(client_side) = client_upgrade else {
            return Err("upgrade without a client connection".into());
        };
        let server_side = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            if let (Ok(c), Ok(s)) = (client_side.await, server_side.await) {
                let _ =
                    tokio::io::copy_bidirectional(&mut TokioIo::new(c), &mut TokioIo::new(s)).await;
            }
        });
        let (parts, _) = resp.into_parts();
        return Ok(AxumResponse::from_parts(parts, Body::empty()));
    }
    let (mut parts, incoming) = resp.into_parts();
    for h in DROP_RESPONSE {
        parts.headers.remove(*h);
    }
    Ok(AxumResponse::from_parts(parts, Body::new(incoming)))
}
