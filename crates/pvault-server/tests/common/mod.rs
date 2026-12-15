//! Integration-test harness for `pvault-server` (every `tests/*.rs` does `mod common;`).
//!
//! - [`TestApp::new`] builds the real routers in-process with a temp DB, a temp blob dir, a fake
//!   whois source ([`FakeWhois`]) behind the real gate policy, a manual clock and a seeded RNG.
//! - Requests: `app.req(Method::POST, "/v1/…").json(…).bearer(&session).send().await`. Every request
//!   gets `X-Pvault-Peer` (the caller node, default [`PHONE`]), `Pvault-Client: linux/1.0.0` and
//!   `Pvault-Csrf: 1` unless turned off; device-op headers come from [`Req::device_op`].
//! - Synthetic data made with `pvault-core`: [`TestApp::seed_account`] (real `UserKeyBundle`,
//!   `AuthHash`, bundles, signed `AccountManifest` seq 1), [`TestApp::seed_device`] (Ed25519
//!   `DeviceSignKP`), [`TestApp::login`] (a session row + token), [`TestApp::challenge`],
//!   [`TestApp::grant_stepup`].
//! - Nodes: [`PHONE`] and [`LAPTOP`] are listed in `clients.conf`; [`MAC`] is the owner's but
//!   unlisted; [`SELF_NODE`] is Self; [`COWORKER`] has another login; [`TAGGED`] is tagged.

#![allow(dead_code)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use pvault_core::device::{
    DeviceLoginMessage, DeviceOpMessage, OpCode, OpTarget, Purpose, SessionId, SignAlg,
    StepUpPurpose,
};
use pvault_core::encoding::{AccountId, DeviceId, encode_b64url};
use pvault_core::kdf::server::{auth_hash, recovery_auth_hash};
use pvault_core::kdf::{AuthKey, KdfParams, Kek, RecoveryAuthKey, RecoveryWrapKey};
use pvault_core::keys::{BundleKekAd, BundleRecoveryAd, UserKeyBundle};
use pvault_core::manifest::{
    AccountManifest, AccountManifestBody, AccountManifestKind, BundleBlobs, sign_account_manifest,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretArray;
use pvault_core::sig::Ed25519Seed;
use pvault_server::AppState;
use pvault_server::blobs::BlobStore;
use pvault_server::config::Config;
use pvault_server::db::Db;
use pvault_server::db::accounts::{self, AccountRow, AccountState, DEFAULT_MP_MAX_AGE_S};
use pvault_server::db::devices::{self, DeviceRow};
use pvault_server::db::sessions::SessionKind;
use pvault_server::gate::{ClientsList, Gate};
use pvault_server::http::role::Platform;
use pvault_server::testing::{FakeWhois, ManualClock, SeededRng};
use pvault_whois::WhoisReply;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

/// The owner's Tailscale login in tests.
pub const OWNER: &str = "owner@example.test";
/// Start time of every test (2027-01-15).
pub const T0: i64 = 1_800_000_000_000;
/// `Pvault-Client` sent by default.
pub const CLIENT: &str = "linux/1.0.0";

/// A tailnet node as the fake whois knows it.
#[derive(Debug, Clone, Copy)]
pub struct Node {
    /// Tailnet IP.
    pub ip: &'static str,
    /// StableID.
    pub stable_id: &'static str,
    /// Short name.
    pub name: &'static str,
    /// Login.
    pub login: &'static str,
    /// Tagged.
    pub tagged: bool,
    /// Self.
    pub is_self: bool,
}

impl Node {
    /// The IP.
    pub fn addr(&self) -> IpAddr {
        self.ip.parse().unwrap()
    }

    /// The whois reply for it.
    pub fn reply(&self) -> WhoisReply {
        WhoisReply {
            login: self.login.into(),
            node_stable_id: self.stable_id.into(),
            node_name: self.name.into(),
            tagged: self.tagged,
            sharee: false,
            is_self: self.is_self,
        }
    }
}

/// Listed vault client (the default caller).
pub const PHONE: Node = Node {
    ip: "100.100.1.1",
    stable_id: "nPHONE1CNTRL",
    name: "iphone",
    login: OWNER,
    tagged: false,
    is_self: false,
};
/// Second listed vault client.
pub const LAPTOP: Node = Node {
    ip: "fd7a:115c:a1e0::2",
    stable_id: "nLAPTOP1CNTRL",
    name: "laptop",
    login: OWNER,
    tagged: false,
    is_self: false,
};
/// The owner's node that is **not** in clients.conf.
pub const MAC: Node = Node {
    ip: "100.100.1.9",
    stable_id: "nMAC1CNTRL",
    name: "mac-mini",
    login: OWNER,
    tagged: false,
    is_self: false,
};
/// the server itself (listed, to prove `self` is refused anyway).
pub const SELF_NODE: Node = Node {
    ip: "100.64.0.10",
    stable_id: "nSELF0CNTRL",
    name: "server",
    login: OWNER,
    tagged: false,
    is_self: true,
};
/// Another login (listed, to prove the login is checked anyway).
pub const COWORKER: Node = Node {
    ip: "100.100.2.1",
    stable_id: "nCOWORK1CNTRL",
    name: "laptop",
    login: "coworker@example.test",
    tagged: false,
    is_self: false,
};
/// A tagged node (listed).
pub const TAGGED: Node = Node {
    ip: "100.100.3.1",
    stable_id: "nTAG1CNTRL",
    name: "ci",
    login: OWNER,
    tagged: true,
    is_self: false,
};

/// The `clients.conf` of every test app.
pub fn default_clients() -> ClientsList {
    ClientsList::from_pairs([
        (PHONE.stable_id, PHONE.name),
        (LAPTOP.stable_id, LAPTOP.name),
        (SELF_NODE.stable_id, SELF_NODE.name),
        (COWORKER.stable_id, COWORKER.name),
        (TAGGED.stable_id, TAGGED.name),
    ])
}

/// A config pointing into `dir` (sockets unused in-process).
pub fn test_config(dir: &std::path::Path) -> Config {
    let text = format!(
        r#"
[paths]
db = "{d}/pvault.db"
blobs = "{d}/blobs"
clients_conf = "{d}/clients.conf"
[listen]
server_socket = "{d}/srv/server.sock"
health_socket = "{d}/hl/health.sock"
caddy_gid = 0
[whois]
socket = "{d}/wh/whois.sock"
shim_uid = 0
self_ip = "100.64.0.10"
[server]
rp_id = "{rp}"
owner_login = "{OWNER}"
min_free_bytes = 1
[webauthn]
web_origin = "{origin}"
"#,
        d = dir.display(),
        rp = pvault_core::client::RP_ID,
        origin = pvault_core::client::WEB_ORIGIN,
    );
    Config::from_toml(&text).unwrap()
}

/// The in-process app.
pub struct TestApp {
    /// Shared state (DB, clock, gate, …).
    pub state: AppState,
    /// `server.sock` router.
    pub api: Router,
    /// `health.sock` router.
    pub health: Router,
    /// The clock (starts at [`T0`]).
    pub clock: Arc<ManualClock>,
    /// The fake whois (all [`Node`] constants registered).
    pub whois: Arc<FakeWhois>,
    /// Temp dir (DB, blobs); removed on drop.
    pub dir: tempfile::TempDir,
}

impl TestApp {
    /// A fresh app with the default config.
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    /// A fresh app; `f` may change the config first (e.g. `min_client`).
    pub async fn with_config(f: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path());
        f(&mut config);
        let db = Db::open(&config.paths.db).unwrap();
        let blobs = BlobStore::open(&config.paths.blobs).unwrap();
        let clock = Arc::new(ManualClock::new(T0));
        let whois = Arc::new(FakeWhois::default());
        for n in [PHONE, LAPTOP, MAC, SELF_NODE, COWORKER, TAGGED] {
            whois.set(n.addr(), n.reply());
        }
        let gate = Gate::with_clients(
            whois.clone(),
            OWNER.into(),
            Some(default_clients()),
            clock.clone(),
        );
        let rng = Arc::new(SeededRng::new([42; 32]));
        db.blocking(|c| {
            pvault_server::db::run_tx(
                c,
                |c| pvault_server::db::meta::ensure_startup_rows(c, [7; 32], None),
                false,
            )
        })
        .unwrap();
        let state = AppState::new(config, db, blobs, gate, clock.clone(), rng);
        Self {
            api: pvault_server::app::api_router(state.clone()),
            health: pvault_server::app::health_router(state.clone()),
            state,
            clock,
            whois,
            dir,
        }
    }

    /// Adds test-only routes under the full `server.sock` middleware (for plumbing tests).
    pub fn mount(&mut self, extra: Router<AppState>) {
        self.api = pvault_server::app::api_router_with(self.state.clone(), extra);
    }

    /// Now, ms.
    pub fn now(&self) -> i64 {
        self.state.now()
    }

    /// Moves the clock.
    pub fn advance(&self, ms: i64) {
        self.clock.advance(ms);
    }

    /// Synchronous DB access (inside one transaction, committed if `f` returns `Ok`).
    pub fn db<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> pvault_server::ApiResult<T>) -> T {
        self.state
            .db
            .blocking(|c| pvault_server::db::run_tx(c, f, false))
            .unwrap()
    }

    /// A request builder with the default headers.
    pub fn req(&self, method: Method, path: &str) -> Req<'_> {
        Req {
            app: self,
            method,
            path: path.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            peer: Some(PHONE.ip.to_owned()),
            client: Some(CLIENT.to_owned()),
            csrf: true,
            health: false,
        }
    }

    /// A request on the health router (no default headers).
    pub fn health_req(&self, path: &str) -> Req<'_> {
        Req {
            app: self,
            method: Method::GET,
            path: path.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            peer: None,
            client: None,
            csrf: false,
            health: true,
        }
    }

    /// Sends a raw request to the API router.
    pub async fn send_raw(&self, req: Request<Body>) -> TestResponse {
        TestResponse::from(self.api.clone().oneshot(req).await.unwrap()).await
    }

    // --- synthetic data -------------------------------------------------------------------------

    /// A complete account made with pvault-core: random `AuthKey` / `RecoveryAuthKey` (their hashes
    /// stored), a real `UserKeyBundle` sealed under a random `KEK` and `RecoveryWrapKey`, default
    /// `KdfParams`, and a signed `AccountManifest` seq 1 with no vaults (written by `writer`).
    pub fn seed_account(&self, username: &str, writer: DeviceId) -> TestAccount {
        let mut rng = OsRng;
        let account_id = AccountId::random(&mut rng).unwrap();
        let auth_key = AuthKey::random(&mut rng).unwrap();
        let recovery_auth_key = RecoveryAuthKey::random(&mut rng).unwrap();
        let kek = Kek::random(&mut rng).unwrap();
        let rwk = RecoveryWrapKey::random(&mut rng).unwrap();
        let kdf_params = KdfParams::default_with_fresh_salt(&mut rng).unwrap();
        let bundle = UserKeyBundle::generate(&mut rng).unwrap();
        let bundle_kek = bundle
            .seal_kek(
                &kek,
                &BundleKekAd {
                    account_id,
                    user_key_epoch: 1,
                    kdf_params,
                },
                &mut rng,
            )
            .unwrap();
        let bundle_recovery = bundle
            .seal_recovery(
                &rwk,
                &BundleRecoveryAd {
                    account_id,
                    user_key_epoch: 1,
                    recovery_gen: 1,
                },
                &mut rng,
            )
            .unwrap();
        let pks = bundle.public_keys();
        let body = AccountManifestBody {
            kind: AccountManifestKind::Normal,
            account_id,
            seq: 1,
            prev_hash: [0; 32],
            user_key_epoch: 1,
            recovery_gen: 1,
            kdf_params: kdf_params.to_bytes(),
            user_kem_pk: Box::new(*pks.kem.as_bytes()),
            user_ed25519_pk: pks.sign.to_bytes(),
            bundle_kek_hash: Sha256::digest(bundle_kek).into(),
            bundle_recovery_hash: Sha256::digest(bundle_recovery).into(),
            writer_device_id: writer,
            created_at_ms: self.now() as u64,
            abandoned: None,
            vaults: vec![],
        };
        let head = sign_account_manifest(
            &body,
            bundle.user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &bundle_kek,
                bundle_recovery: &bundle_recovery,
            },
        )
        .unwrap();
        let row = AccountRow {
            account_id,
            username: username.to_owned(),
            created_at: self.now(),
            kdf_params: kdf_params.to_bytes(),
            auth_hash: auth_hash(&auth_key, &mut rng).unwrap(),
            recovery_auth_hash: recovery_auth_hash(&recovery_auth_key, &mut rng).unwrap(),
            recovery_gen: 1,
            user_key_epoch: 1,
            user_kem_pk: pks.kem.as_bytes().to_vec(),
            user_ed25519_pk: pks.sign.to_bytes(),
            bundle_kek: bundle_kek.to_vec(),
            bundle_recovery: bundle_recovery.to_vec(),
            state: AccountState::Active,
            mp_max_age_s: DEFAULT_MP_MAX_AGE_S,
            mp_changed_at: self.now(),
            kit_generated_at: self.now(),
        };
        let now = self.now();
        let (bytes, hash) = (head.bytes().to_vec(), *head.hash());
        let ed = pks.sign.to_bytes();
        self.db(move |c| {
            accounts::insert(c, &row)?;
            pvault_server::db::manifests::insert_account_manifest(
                c,
                &account_id,
                1,
                0,
                1,
                &bytes,
                &hash,
                &writer,
                now,
            )?;
            accounts::insert_epoch_key(c, &account_id, 1, &ed, 1)?;
            pvault_server::db::meta::set(c, pvault_server::db::meta::SIGNUP_CLOSED, b"1")
        });
        TestAccount {
            account_id,
            username: username.to_owned(),
            auth_key,
            recovery_auth_key,
            kek,
            recovery_wrap_key: rwk,
            kdf_params,
            bundle,
            head,
        }
    }

    /// An account plus its first device (platform `linux`) and an `mp` session from [`PHONE`].
    pub fn seed_account_with_device(
        &self,
        username: &str,
    ) -> (TestAccount, TestDevice, TestSession) {
        let dev = TestDevice::new(Platform::Linux);
        let acct = self.seed_account(username, dev.device_id);
        self.seed_device(&acct, &dev);
        let s = self.login(&acct, &dev, SessionKind::Mp, &PHONE);
        (acct, dev, s)
    }

    /// Enrols `dev` in `acct` (a `devices` row with `last_mp_login_at = now`, enrolled from [`PHONE`]).
    pub fn seed_device(&self, acct: &TestAccount, dev: &TestDevice) {
        let row = DeviceRow {
            device_id: dev.device_id,
            account_id: acct.account_id,
            name: format!("{} device", dev.platform.as_str()),
            platform: dev.platform,
            sign_alg: SignAlg::Ed25519,
            sign_pk: dev.sign_pk.to_vec(),
            quick_unlock: matches!(dev.platform, Platform::Ios | Platform::Android),
            enrolled_at: self.now(),
            enrolled_with_credential: None,
            enrolled_node: PHONE.stable_id.into(),
            last_seen_at: None,
            last_seen_node: None,
            last_mp_login_at: Some(self.now()),
            boot_marker: None,
            revoked_at: None,
            revoked_by: None,
            revoke_reason: None,
            enrolled_origin: match dev.platform {
                Platform::Linux | Platform::Cli => "https://linux.pvault.invalid".into(),
                Platform::Extension => "chrome-extension://testextensionid".into(),
                _ => pvault_core::client::WEB_ORIGIN.into(),
            },
        };
        self.db(move |c| devices::insert(c, &row));
    }

    /// Opens a session of `kind` for `dev` bound to `node` (directly in the DB, as login would).
    pub fn login(
        &self,
        acct: &TestAccount,
        dev: &TestDevice,
        kind: SessionKind,
        node: &Node,
    ) -> TestSession {
        let now = self.now();
        let new = pvault_server::auth::session::NewSession {
            account_id: acct.account_id,
            device_id: dev.device_id,
            kind,
            node_stable_id: node.stable_id.into(),
            absolute_expires_at: pvault_server::auth::session::absolute_expiry(
                kind,
                now,
                now,
                DEFAULT_MP_MAX_AGE_S,
            ),
            account_state: AccountState::Active,
        };
        let rng = self.state.rng.clone();
        let issued =
            self.db(move |c| pvault_server::auth::session::create(c, rng.as_ref(), now, &new));
        TestSession {
            session_id: issued.session_id,
            token: issued.token().to_owned(),
            kind,
            next_challenge: issued.next_challenge.challenge,
        }
    }

    /// Issues a challenge for `(account, device, purpose)`.
    pub fn challenge(&self, account: AccountId, device: DeviceId, purpose: Purpose) -> [u8; 32] {
        let now = self.now();
        let rng = self.state.rng.clone();
        self.db(move |c| {
            pvault_server::auth::challenge::issue(c, rng.as_ref(), now, &account, &device, purpose)
        })
        .challenge
    }

    /// Records a verified step-up on `session` now (as the ceremony POST would).
    pub fn grant_stepup(
        &self,
        session: &TestSession,
        purpose: StepUpPurpose,
        target: Option<Vec<u8>>,
    ) {
        let now = self.now();
        let sid = session.session_id;
        self.db(move |c| {
            pvault_server::auth::stepup::record(c, &sid, purpose, target.as_deref(), b"cred-1", now)
        });
    }
}

/// A synthetic account (secrets generated with pvault-core in the test).
pub struct TestAccount {
    /// Id.
    pub account_id: AccountId,
    /// Username.
    pub username: String,
    /// `AuthKey` (its `AuthHash` is stored).
    pub auth_key: AuthKey,
    /// `RecoveryAuthKey` (its hash is stored).
    pub recovery_auth_key: RecoveryAuthKey,
    /// `KEK` that seals `bundle_kek`.
    pub kek: Kek,
    /// `RecoveryWrapKey` that seals `bundle_recovery`.
    pub recovery_wrap_key: RecoveryWrapKey,
    /// The stored `KdfParams`.
    pub kdf_params: KdfParams,
    /// The user key bundle (sign later manifests with `bundle.user_sign_kp()`).
    pub bundle: UserKeyBundle,
    /// The stored `AccountManifest` seq 1.
    pub head: AccountManifest,
}

impl TestAccount {
    /// `auth_key` as base64url (for request bodies).
    pub fn auth_key_b64(&self) -> String {
        encode_b64url(self.auth_key.expose_secret())
    }
}

/// A synthetic device with an Ed25519 `DeviceSignKP`.
pub struct TestDevice {
    /// Id.
    pub device_id: DeviceId,
    /// Platform (decides the role).
    pub platform: Platform,
    /// Signing seed.
    pub seed: Ed25519Seed,
    /// Public key.
    pub sign_pk: [u8; 32],
}

impl TestDevice {
    /// A fresh device of `platform`.
    pub fn new(platform: Platform) -> Self {
        let mut rng = OsRng;
        let seed = Ed25519Seed::random(&mut rng).unwrap();
        let sign_pk = seed.public_key().unwrap().to_bytes();
        Self {
            device_id: DeviceId::random(&mut rng).unwrap(),
            platform,
            seed,
            sign_pk,
        }
    }

    /// A device-login signature (crypto §8.1). `auth_key` for login/signup/recover only.
    pub fn sign_login(
        &self,
        purpose: Purpose,
        challenge: [u8; 32],
        account: AccountId,
        auth_key: Option<&AuthKey>,
    ) -> [u8; 64] {
        DeviceLoginMessage::new(
            SignAlg::Ed25519,
            purpose,
            challenge,
            account,
            self.device_id,
            auth_key,
        )
        .unwrap()
        .sign(&self.seed)
        .unwrap()
    }

    /// A device-op signature over `body`.
    pub fn sign_op(
        &self,
        op: OpCode,
        challenge: [u8; 32],
        account: AccountId,
        target: OpTarget,
        body: &[u8],
    ) -> [u8; 64] {
        DeviceOpMessage::new(
            SignAlg::Ed25519,
            op,
            challenge,
            account,
            self.device_id,
            target,
            body,
        )
        .unwrap()
        .sign(&self.seed)
        .unwrap()
    }
}

/// A session opened by [`TestApp::login`].
pub struct TestSession {
    /// Id.
    pub session_id: SessionId,
    /// Token `pvs1.…` (bearer, or cookie value for `web`).
    pub token: String,
    /// Kind.
    pub kind: SessionKind,
    /// The `next_challenge` (purpose `refresh`).
    pub next_challenge: [u8; 32],
}

/// A request being built.
pub struct Req<'a> {
    app: &'a TestApp,
    method: Method,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    peer: Option<String>,
    client: Option<String>,
    csrf: bool,
    health: bool,
}

impl<'a> Req<'a> {
    /// Adds a header.
    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_owned(), v.to_owned()));
        self
    }

    /// JSON body (sets `Content-Type`).
    pub fn json(mut self, v: &Value) -> Self {
        self.body = serde_json::to_vec(v).unwrap();
        self.header("content-type", "application/json")
    }

    /// Raw body.
    pub fn body(mut self, b: impl Into<Vec<u8>>) -> Self {
        self.body = b.into();
        self
    }

    /// `Authorization: Bearer <token>` (or the cookie for a `web` session).
    pub fn session(self, s: &TestSession) -> Self {
        if s.kind == SessionKind::Web {
            self.cookie(&s.token)
        } else {
            self.bearer(&s.token)
        }
    }

    /// `Authorization: Bearer <token>`.
    pub fn bearer(self, token: &str) -> Self {
        let v = format!("Bearer {token}");
        self.header("authorization", &v)
    }

    /// `Cookie: __Host-pvault=<token>`.
    pub fn cookie(self, token: &str) -> Self {
        let v = format!("__Host-pvault={token}");
        self.header("cookie", &v)
    }

    /// Calls from `node` (sets `X-Pvault-Peer`).
    pub fn from(mut self, node: &Node) -> Self {
        self.peer = Some(node.ip.to_owned());
        self
    }

    /// Raw `X-Pvault-Peer` value (`None` = no header).
    pub fn peer(mut self, v: Option<&str>) -> Self {
        self.peer = v.map(str::to_owned);
        self
    }

    /// `Pvault-Client` value (`None` = no header).
    pub fn client(mut self, v: Option<&str>) -> Self {
        self.client = v.map(str::to_owned);
        self
    }

    /// Drops `Pvault-Csrf`.
    pub fn no_csrf(mut self) -> Self {
        self.csrf = false;
        self
    }

    /// `Idempotency-Key` (22 chars base64url).
    pub fn idem(self, key: &str) -> Self {
        self.header("idempotency-key", key)
    }

    /// Signs the **current body** as device op `op` with `dev` (fresh `op` challenge issued for it)
    /// and adds `Pvault-Challenge` / `Pvault-Device-Sig`. Set the body first.
    pub fn device_op(
        self,
        dev: &TestDevice,
        account: AccountId,
        op: OpCode,
        target: OpTarget,
    ) -> Self {
        let ch = self.app.challenge(account, dev.device_id, Purpose::Op);
        let sig = dev.sign_op(op, ch, account, target, &self.body);
        self.device_op_raw(&ch, &sig)
    }

    /// Adds the device-op headers as given.
    pub fn device_op_raw(self, challenge: &[u8], sig: &[u8]) -> Self {
        let (c, s) = (encode_b64url(challenge), encode_b64url(sig));
        self.header("pvault-challenge", &c)
            .header("pvault-device-sig", &s)
    }

    /// The `http::Request`.
    pub fn build(self) -> Request<Body> {
        let mut b = Request::builder().method(self.method).uri(&self.path);
        if let Some(p) = &self.peer {
            b = b.header("x-pvault-peer", p);
        }
        if let Some(c) = &self.client {
            b = b.header("pvault-client", c);
        }
        if self.csrf {
            b = b.header("pvault-csrf", "1");
        }
        for (k, v) in &self.headers {
            b = b.header(k, v);
        }
        b.body(Body::from(self.body)).unwrap()
    }

    /// Sends it through the router in-process.
    pub async fn send(self) -> TestResponse {
        let router = if self.health {
            self.app.health.clone()
        } else {
            self.app.api.clone()
        };
        let req = self.build();
        TestResponse::from(router.oneshot(req).await.unwrap()).await
    }
}

/// A buffered response.
#[derive(Debug)]
pub struct TestResponse {
    /// Status.
    pub status: StatusCode,
    /// Headers.
    pub headers: HeaderMap,
    /// Body.
    pub body: Bytes,
}

impl TestResponse {
    /// Buffers a response.
    pub async fn from(r: axum::response::Response) -> Self {
        let (parts, body) = r.into_parts();
        Self {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.unwrap().to_bytes(),
        }
    }

    /// The body as JSON.
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| panic!("not JSON: {:?}", self.body))
    }

    /// `error.code`, if the body is an API error.
    pub fn code(&self) -> Option<String> {
        serde_json::from_slice::<Value>(&self.body)
            .ok()?
            .pointer("/error/code")?
            .as_str()
            .map(str::to_owned)
    }

    /// Asserts status and `error.code`.
    #[track_caller]
    pub fn assert_error(&self, status: u16, code: &str) {
        assert_eq!(
            self.status.as_u16(),
            status,
            "body: {:?}",
            String::from_utf8_lossy(&self.body)
        );
        assert_eq!(
            self.code().as_deref(),
            Some(code),
            "body: {:?}",
            String::from_utf8_lossy(&self.body)
        );
    }

    /// Asserts a status.
    #[track_caller]
    pub fn assert_status(&self, status: u16) {
        assert_eq!(
            self.status.as_u16(),
            status,
            "body: {:?}",
            String::from_utf8_lossy(&self.body)
        );
    }
}

/// A random 22-character idempotency key.
pub fn idem_key() -> String {
    let mut rng = OsRng;
    encode_b64url(&pvault_core::encoding::random_uuid_v4(&mut rng).unwrap())
}

/// An `AuthKey` from fixed bytes (wrong-key tests).
pub fn auth_key_from(bytes: [u8; 32]) -> AuthKey {
    AuthKey::from_secret(SecretArray::from_array(bytes))
}

/// A 2×2 PNG of one opaque colour, built by hand (stored deflate block): a synthetic favicon for the
/// item-icon tests (data-model §17).
pub fn tiny_png(rgb: [u8; 3]) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for b in bytes {
            crc ^= u32::from(*b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }
    // Two rows: filter byte 0, then two RGBA pixels.
    let row = [0, rgb[0], rgb[1], rgb[2], 255, rgb[0], rgb[1], rgb[2], 255];
    let raw = [row, row].concat();
    let (mut a, mut b) = (1u32, 0u32);
    for x in &raw {
        a = (a + u32::from(*x)) % 65521;
        b = (b + a) % 65521;
    }
    let len = raw.len() as u16;
    let mut z = vec![0x78, 0x01, 0x01];
    z.extend_from_slice(&len.to_le_bytes());
    z.extend_from_slice(&(!len).to_le_bytes());
    z.extend_from_slice(&raw);
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    chunk(&mut png, b"IHDR", &[0, 0, 0, 2, 0, 0, 0, 2, 8, 6, 0, 0, 0]);
    chunk(&mut png, b"IDAT", &z);
    chunk(&mut png, b"IEND", &[]);
    png
}
