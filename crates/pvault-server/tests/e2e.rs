//! End to end: a client built only from `pvault-core` (key derivation, bundles, grants, the item
//! envelope, attachments, manifests, device signatures) drives the real router through the account's
//! whole life. Every WebAuthn step uses the synthetic authenticator of `signup_webauthn_support`; every
//! response the client accepts goes through core's verification (`verify_sync`, `check_prelogin`,
//! `open_vault_key_grant`, the envelope, the attachment STREAM) before it is used.
//!
//! The test touches the database directly only where a person or a deploy script would act outside
//! the API: installing the setup token (`setup.sh`), and the backup/restore of the server
//! (`backup.sh` / `restore.sh`, which also sets `restore_pending`).

mod common;
mod signup_webauthn_support;

use std::collections::BTreeMap;

use common::*;
use http::Method;
use pvault_core::attachment::{
    AttachmentContext, CHUNK_SIZE, decrypt_attachment, encrypt_attachment, generate_attachment_key,
};
use pvault_core::device::{OpCode, OpTarget, Purpose, SessionId};
use pvault_core::encoding::{
    AccountId, AttachmentId, ItemId, VaultId, decode_b64url, decode_b64url_array, encode_b64url,
};
use pvault_core::envelope::{
    ItemContext, Part, generate_item_key, open_part, seal_item, unwrap_item_key,
};
use pvault_core::kdf::{
    AuthKey, DEFAULT_M_KIB, DEFAULT_T, KdfNotice, KdfParams, Kek, RecoveryKey, RememberedKdf,
    check_prelogin, confirm_after_unlock, derive_auth_key_and_kek, new_record_for_signup_or_change,
};
use pvault_core::keys::{
    BundleKekAd, BundleRecoveryAd, GrantContext, UserKeyBundle, VaultKey, open_vault_key_grant,
    seal_vault_key_grant,
};
use pvault_core::manifest::{
    AccountManifest, AccountManifestBody, AccountManifestKind, AccountVaultEntry, BundleBlobs,
    HeadBinding, HeadKeys, ItemRecordRef, SyncInput, SyncOutcome, VaultItemEntry, VaultManifest,
    VaultManifestBody, VaultSyncInput, VerifierState, check_account_head, prepare_restore,
    record_hash, sign_account_manifest, sign_key_transition, sign_vault_manifest,
    verify_account_chain, verify_sync,
};
use pvault_core::model::{
    AttachmentRef, CommonDetails, CommonOverview, Details, DetailsBody, Extra, ItemType,
    LoginDetails, LoginOverview, Overview, OverviewBody, UrlEntry, VaultSettingsDetails,
    VaultSettingsOverview, decode_details, decode_overview, encode_details, encode_overview,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::role::Platform;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use signup_webauthn_support as wa;
use signup_webauthn_support::{Key, Knobs};

const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;
/// The recovery cool-down (api.md §4.12).
const NOT_BEFORE: i64 = 24 * HOUR;
const VAULT_SETTINGS: u16 = 0x0101;
const LOGIN: u16 = 0x0001;
/// Attachment upload part size (api.md §6).
const PART: usize = 8 << 20;

fn b64(b: &[u8]) -> String {
    encode_b64url(b)
}

fn unb64(v: &Value) -> Vec<u8> {
    decode_b64url(v.as_str().expect("base64url string")).expect("base64url")
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    decode_b64url_array::<N>(v.as_str().expect("base64url string")).expect("base64url")
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn mp(s: &str) -> SecretString {
    SecretString::from_str_copy(s)
}

// --- the client ------------------------------------------------------------------------------------

/// An item record as the client holds it (ciphertext as served).
#[derive(Clone, Debug)]
struct Rec {
    vault_id: VaultId,
    item_id: ItemId,
    item_type: u16,
    revision: u64,
    epoch: u32,
    wik: [u8; 72],
    overview: Vec<u8>,
    details: Vec<u8>,
}

impl Rec {
    fn as_ref(&self) -> ItemRecordRef<'_> {
        ItemRecordRef {
            vault_id: self.vault_id,
            item_id: self.item_id,
            item_type: self.item_type,
            revision: self.revision,
            vault_key_epoch: self.epoch,
            wrapped_item_key: &self.wik,
            overview: &self.overview,
            details: &self.details,
        }
    }

    fn hash(&self) -> [u8; 32] {
        record_hash(&self.as_ref()).unwrap()
    }

    fn ctx(&self) -> ItemContext {
        ItemContext {
            vault_id: self.vault_id,
            item_id: self.item_id,
            item_type: self.item_type,
            revision: self.revision,
            vault_key_epoch: self.epoch,
        }
    }

    fn json(&self, attachments: &[AttachmentId]) -> Value {
        json!({
            "record": {
                "vault_id": self.vault_id, "item_id": self.item_id, "item_type": self.item_type,
                "revision": self.revision, "vault_key_epoch": self.epoch,
                "wrapped_item_key": b64(&self.wik), "overview": b64(&self.overview),
                "details": b64(&self.details),
            },
            "attachment_ids": attachments,
        })
    }

    fn from_json(v: &Value) -> Self {
        Self {
            vault_id: serde_json::from_value(v["vault_id"].clone()).unwrap(),
            item_id: serde_json::from_value(v["item_id"].clone()).unwrap(),
            item_type: u16::try_from(v["item_type"].as_u64().unwrap()).unwrap(),
            revision: v["revision"].as_u64().unwrap(),
            epoch: u32::try_from(v["vault_key_epoch"].as_u64().unwrap()).unwrap(),
            wik: arr::<72>(&v["wrapped_item_key"]),
            overview: unb64(&v["overview"]),
            details: unb64(&v["details"]),
        }
    }
}

/// Plain item content the client seals.
struct Plain {
    item_type: u16,
    title: String,
    username: Option<String>,
    password: Option<String>,
    attachments: Vec<AttachmentRef>,
}

impl Plain {
    fn settings(name: &str) -> Self {
        Self {
            item_type: VAULT_SETTINGS,
            title: name.into(),
            username: None,
            password: None,
            attachments: Vec::new(),
        }
    }

    fn login(title: &str, user: &str, pw: &str) -> Self {
        Self {
            item_type: LOGIN,
            title: title.into(),
            username: Some(user.into()),
            password: Some(pw.into()),
            attachments: Vec::new(),
        }
    }

    fn parts(self, now: u64) -> (Vec<u8>, Vec<u8>) {
        let mut common = CommonOverview::new(self.title, now);
        if !self.attachments.is_empty() {
            common.attachment_count = Some(self.attachments.len() as u64);
        }
        let (ob, db) = match self.item_type {
            VAULT_SETTINGS => (
                OverviewBody::VaultSettings(VaultSettingsOverview::default()),
                DetailsBody::VaultSettings(VaultSettingsDetails::default()),
            ),
            _ => (
                OverviewBody::Login(LoginOverview {
                    urls: vec![UrlEntry::web("https://example.test/login")],
                    username: self.username,
                    has_password: self.password.is_some(),
                    ..LoginOverview::default()
                }),
                DetailsBody::Login(LoginDetails {
                    password: self.password.as_deref().map(SecretString::from_str_copy),
                    ..LoginDetails::default()
                }),
            ),
        };
        let ov = encode_overview(&Overview::new(common, ob)).unwrap();
        let de = encode_details(&Details::new(
            CommonDetails {
                attachments: self.attachments,
                ..CommonDetails::default()
            },
            db,
        ))
        .unwrap();
        (ov, de.expose_secret().to_vec())
    }
}

/// What the client knows about one vault, all of it verified.
struct Vault {
    key: VaultKey,
    key_epoch: u32,
    head: VaultManifest,
    records: BTreeMap<ItemId, Rec>,
}

/// One device's client: its own keys and verifier state, talking to the router like an app would.
struct Client {
    name: &'static str,
    dev: TestDevice,
    node: Node,
    account_id: AccountId,
    username: String,
    session: Option<TestSession>,
    state: VerifierState,
    remembered: Option<RememberedKdf>,
    /// Record, KEK and `AuthKey` of the last MP login (kept in memory while the app is unlocked).
    login: Option<(KdfParams, Kek, AuthKey)>,
    bundle: Option<UserKeyBundle>,
    vaults: BTreeMap<VaultId, Vault>,
    boot_marker: [u8; 16],
}

impl Client {
    fn new(name: &'static str, platform: Platform, node: Node, account_id: AccountId) -> Self {
        Self {
            name,
            dev: TestDevice::new(platform),
            node,
            account_id,
            username: "owner".into(),
            session: None,
            state: VerifierState::new(account_id),
            remembered: None,
            login: None,
            bundle: None,
            vaults: BTreeMap::new(),
            boot_marker: [0x5a; 16],
        }
    }

    fn platform(&self) -> Platform {
        self.dev.platform
    }

    fn s(&self) -> &TestSession {
        self.session.as_ref().expect("signed in")
    }

    fn bundle(&self) -> &UserKeyBundle {
        self.bundle.as_ref().expect("bundle open")
    }

    fn epoch(&self) -> u32 {
        self.state.current_epoch.expect("verified head")
    }

    fn now(app: &TestApp) -> u64 {
        u64::try_from(app.now()).unwrap()
    }

    fn req<'a>(&self, app: &'a TestApp, method: Method, path: &str) -> Req<'a> {
        app.req(method, path).from(&self.node)
    }

    fn sreq<'a>(&self, app: &'a TestApp, method: Method, path: &str) -> Req<'a> {
        self.req(app, method, path).session(self.s())
    }

    async fn get(&self, app: &TestApp, path: &str) -> TestResponse {
        self.sreq(app, Method::GET, path).send().await
    }

    /// `POST /v1/auth/challenge` (purpose `login` / `unlock` / `op`).
    async fn challenge(&self, app: &TestApp, purpose: &str) -> Value {
        let mut r = self
            .req(app, Method::POST, "/v1/auth/challenge")
            .json(&json!({
                "account_id": self.account_id, "device_id": self.dev.device_id, "purpose": purpose,
            }));
        if purpose == "op" {
            r = r.session(self.s());
        }
        let r = r.send().await;
        r.assert_status(200);
        r.json()
    }

    /// A device-op request: an `op` challenge from the API, the signature over the exact body.
    async fn op(
        &self,
        app: &TestApp,
        method: Method,
        path: &str,
        body: &Value,
        op: OpCode,
        target: OpTarget,
    ) -> TestResponse {
        let ch = arr::<32>(&self.challenge(app, "op").await["challenge"]);
        let bytes = serde_json::to_vec(body).unwrap();
        let sig = self.dev.sign_op(op, ch, self.account_id, target, &bytes);
        self.sreq(app, method, path)
            .idem(&idem_key())
            .header("content-type", "application/json")
            .body(bytes)
            .device_op_raw(&ch, &sig)
            .send()
            .await
    }

    /// Takes the `session` of a response (the cookie for a `web` one).
    fn take_session(&mut self, r: &TestResponse) {
        r.assert_status(200);
        let s = &r.json()["session"];
        let kind = match s["kind"].as_str().unwrap() {
            "mp" => SessionKind::Mp,
            "unlock" => SessionKind::Unlock,
            "web" => SessionKind::Web,
            "recovery" => SessionKind::Recovery,
            k => panic!("session kind {k}"),
        };
        let token = if kind == SessionKind::Web {
            assert!(
                s.get("token").is_none(),
                "a web session's token is cookie-only"
            );
            let c = r.headers["set-cookie"].to_str().unwrap();
            c.strip_prefix("__Host-pvault=")
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        } else {
            s["token"].as_str().unwrap().to_owned()
        };
        self.session = Some(TestSession {
            session_id: SessionId::from_bytes(arr::<16>(&s["session_id"])),
            token,
            kind,
            next_challenge: arr::<32>(&s["next_challenge"]),
        });
    }

    /// `POST /v1/session/refresh` with the `next_challenge` (a token lives 5 min).
    async fn refresh(&mut self, app: &TestApp) {
        let ch = self.s().next_challenge;
        let sig = self
            .dev
            .sign_login(Purpose::Refresh, ch, self.account_id, None);
        let r = self
            .sreq(app, Method::POST, "/v1/session/refresh")
            .json(&json!({ "challenge": b64(&ch), "device_sig": b64(&sig) }))
            .send()
            .await;
        self.take_session(&r);
    }

    /// `prelogin` → core's pre-login check (before Argon2id) → `AuthKey` + `KEK`.
    async fn derive(
        &mut self,
        app: &TestApp,
        password: &str,
    ) -> (AuthKey, KdfParams, Kek, KdfNotice) {
        let r = self
            .req(app, Method::POST, "/v1/prelogin")
            .json(&json!({ "username": self.username }))
            .send()
            .await;
        r.assert_status(200);
        let j = r.json();
        let account: AccountId = serde_json::from_value(j["account_id"].clone()).unwrap();
        assert_eq!(account, self.account_id);
        let checked = check_prelogin(&account, &unb64(&j["kdf_params"]), self.remembered.as_ref())
            .expect("pre-login record passes core's checks");
        let (ak, kek) = derive_auth_key_and_kek(&mp(password), &checked.params).unwrap();
        (ak, *checked.params.params(), kek, checked.notice)
    }

    /// The MP login of an enrolled device (api.md §4.3); for a web device with its YubiKey ceremony.
    async fn login_mp(
        &mut self,
        app: &TestApp,
        password: &str,
        key: Option<&mut Key>,
    ) -> KdfNotice {
        let (ak, kdf, kek, notice) = self.derive(app, password).await;
        let c = self.challenge(app, "login").await;
        let ch = arr::<32>(&c["challenge"]);
        let sig = self
            .dev
            .sign_login(Purpose::Login, ch, self.account_id, Some(&ak));
        let mut body = json!({
            "account_id": self.account_id, "device_id": self.dev.device_id, "challenge": b64(&ch),
            "auth_key": b64(ak.expose_secret()), "device_sig": b64(&sig),
        });
        if self.platform() == Platform::Web {
            let cer = &c["ceremony"];
            assert_eq!(cer["kind"], "login");
            let key = key.expect("a web login needs a security key");
            let cred = key.assert(&cer["options"], &Knobs::for_platform(Platform::Web));
            wa::post_credential(app, cer, cred).await.assert_status(200);
            body["ceremony_id"] = cer["ceremony_id"].clone();
        } else {
            assert!(c.get("ceremony").is_none());
            body["boot_marker"] = json!(b64(&self.boot_marker));
        }
        let r = self
            .req(app, Method::POST, "/v1/auth/login")
            .json(&body)
            .send()
            .await;
        self.take_session(&r);
        self.login = Some((kdf, kek, ak));
        notice
    }

    /// Quick unlock (api.md §4.6): no `AuthKey`, the device key and the boot marker.
    async fn unlock(&mut self, app: &TestApp) -> TestResponse {
        let ch = arr::<32>(&self.challenge(app, "unlock").await["challenge"]);
        let sig = self
            .dev
            .sign_login(Purpose::Unlock, ch, self.account_id, None);
        self.req(app, Method::POST, "/v1/auth/unlock")
            .json(&json!({
                "account_id": self.account_id, "device_id": self.dev.device_id,
                "challenge": b64(&ch), "device_sig": b64(&sig), "boot_marker": b64(&self.boot_marker),
            }))
            .send()
            .await
    }

    /// The device's `device` object (sign-up, enrolment, recovery).
    fn device_json(&self) -> Value {
        wa::device_json(&self.dev, self.name)
    }

    /// Enrolment (api.md §4.4): MP → `AuthKey`, a YubiKey assertion, the device's signature.
    async fn enrol(&mut self, app: &TestApp, password: &str, key: &mut Key) {
        let (ak, kdf, kek, notice) = self.derive(app, password).await;
        assert_eq!(notice, KdfNotice::FirstUse);
        let r = self
            .req(app, Method::POST, "/v1/enrol/begin")
            .json(&json!({
                "account_id": self.account_id, "auth_key": b64(ak.expose_secret()),
                "device": self.device_json(),
            }))
            .send()
            .await;
        r.assert_status(200);
        let b = r.json();
        let cred = key.assert(
            &b["ceremony"]["options"],
            &Knobs::for_platform(self.platform()),
        );
        wa::post_credential(app, &b["ceremony"], cred)
            .await
            .assert_status(200);
        let ch = arr::<32>(&b["challenge"]);
        let sig = self
            .dev
            .sign_login(Purpose::Enrol, ch, self.account_id, None);
        let r = self
            .req(app, Method::POST, "/v1/enrol/finish")
            .json(&json!({
                "ceremony_id": b["ceremony"]["ceremony_id"], "challenge": b64(&ch),
                "device_sig": b64(&sig),
            }))
            .send()
            .await;
        self.take_session(&r);
        self.login = Some((kdf, kek, ak));
    }

    /// A step-up (api.md §4.9): `stepup/begin`, the YubiKey assertion on the ceremony.
    async fn stepup(&self, app: &TestApp, key: &mut Key, purpose: &str, target: Option<&[u8]>) {
        let mut body = json!({ "purpose": purpose });
        if let Some(t) = target {
            body["target"] = json!(b64(t));
        }
        let r = self
            .sreq(app, Method::POST, "/v1/stepup/begin")
            .json(&body)
            .send()
            .await;
        r.assert_status(200);
        let c = r.json()["ceremony"].clone();
        assert_eq!(c["kind"], "stepup");
        let cred = key.assert(&c["options"], &Knobs::for_platform(self.platform()));
        wa::post_credential(app, &c, cred).await.assert_status(200);
    }

    // --- sync and verification --------------------------------------------------------------------

    /// `GET /v1/sync` + every vault's manifests and item delta, all verified with `verify_sync`; then
    /// the bundle, the grants and every item are opened. Panics if core refuses what was served.
    async fn sync(&mut self, app: &TestApp) -> SyncOutcome {
        let name = self.name;
        self.try_sync(app)
            .await
            .unwrap_or_else(|e| panic!("{name}: core refuses the served sync: {e}"))
    }

    /// [`Self::sync`], returning core's refusal (its `code()`) instead of panicking.
    async fn try_sync(&mut self, app: &TestApp) -> Result<SyncOutcome, &'static str> {
        let after = self.state.account.map_or(0, |p| p.seq);
        let mut path = format!("/v1/sync?account_after={after}");
        if let Some(p) = self.state.account {
            path.push_str(&format!("&account_after_hash={}", b64(&p.hash)));
        }
        let r = self.get(app, &path).await;
        r.assert_status(200);
        let j = r.json();
        // A restore (kind 0x02) in the served chain resets each vault HWM to its checkpoint (crypto
        // §5.5): the vault chain is read after that checkpoint, every item in full.
        let restore = j["account"]["chain"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| AccountManifest::decode(&unb64(m)).ok())
            .rfind(|m| m.body().kind == AccountManifestKind::Restore);
        let mode = match restore {
            Some(r) => Mode::AfterRestore(
                r.body()
                    .vaults
                    .iter()
                    .filter_map(|v| v.checkpoint.map(|c| (v.vault_id, c.seq)))
                    .collect(),
            ),
            None => Mode::Delta,
        };
        let f = self.fetch(app, &j, &mode).await;
        self.open_bundle(&f);
        let pks = self.bundle().public_keys();
        let kdf = self.login.as_ref().map(|l| l.0);
        let now = Self::now(app);
        let state = self.state.clone();
        let out = f
            .with_input(HeadKeys::from(&pks), kdf.as_ref(), now, |i| {
                verify_sync(&state, i)
            })
            .map_err(|e| e.code())?;
        self.accept(f, &out);
        Ok(out)
    }

    /// Everything one sync reads: `/v1/sync` (`j`), then per vault the manifests and items `mode`
    /// asks for.
    async fn fetch(&self, app: &TestApp, j: &Value, mode: &Mode) -> Fetched {
        let acct = &j["account"];
        // A vault this device has no HWM for (a fresh enrolment, a recovery) can only be verified from
        // seq 1 or from the newest checkpoint of the verified account chain (crypto §5.6/§5.7), and
        // retention keeps the chain from that checkpoint, not necessarily from seq 1 (api.md §5.2).
        // The checkpoint comes from a pre-pass of the core's account-chain check over what was served;
        // `verify_sync` below repeats it and decides.
        let anchors: BTreeMap<VaultId, u64> = {
            let chain: Vec<Vec<u8>> = acct["chain"]
                .as_array()
                .unwrap()
                .iter()
                .map(unb64)
                .collect();
            let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
            verify_account_chain(&self.state, &refs, &unb64(&acct["head"]))
                .map(|o| {
                    o.state
                        .vaults
                        .iter()
                        .filter_map(|(id, vs)| vs.checkpoint.map(|c| (*id, c.seq)))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut vaults = Vec::new();
        for v in j["vaults"].as_array().unwrap() {
            let id: VaultId = serde_json::from_value(v["vault_id"].clone()).unwrap();
            let hwm_now = self.state.vaults.get(&id).and_then(|s| s.hwm);
            let (mut hwm, mut since) = match (mode, hwm_now) {
                (Mode::Delta, Some(p)) => (p.seq, p.seq),
                (Mode::Delta, None) => (anchors.get(&id).copied().unwrap_or(0), 0),
                (Mode::Full, _) => (0, 0),
                (Mode::AfterRestore(cps), _) => (cps.get(&id).copied().unwrap_or(0), 0),
            };
            // A delta cursor the server can't serve (`410 cursor_expired`: above its head, or below
            // its purged tombstones) means a full fetch; the verification then decides.
            let (chain, records, head) = 'vault: loop {
                // Manifests come in pages (api.md §5.2): the same `after`, then `page`.
                let mut chain: Vec<Vec<u8>> = Vec::new();
                let mut mpage: Option<String> = None;
                loop {
                    let mut p = format!("/v1/vaults/{id}/manifests?after={hwm}");
                    if let Some(pg) = &mpage {
                        p.push_str(&format!("&page={pg}"));
                    }
                    let m = self.get(app, &p).await;
                    if m.status == 410 && hwm > 0 {
                        (hwm, since) = (0, 0);
                        continue 'vault;
                    }
                    m.assert_status(200);
                    let mj = m.json();
                    chain.extend(mj["manifests"].as_array().unwrap().iter().map(unb64));
                    match mj.get("next_page").and_then(Value::as_str) {
                        Some(n) => mpage = Some(n.to_owned()),
                        None => break,
                    }
                }
                let mut records = match self.vaults.get(&id) {
                    Some(v) if since > 0 => v.records.clone(),
                    _ => BTreeMap::new(),
                };
                let mut page: Option<String> = None;
                loop {
                    let mut p = format!("/v1/vaults/{id}/items?since={since}");
                    if let Some(pg) = &page {
                        p.push_str(&format!("&page={pg}"));
                    }
                    let r = self.get(app, &p).await;
                    if r.status == 410 && since > 0 {
                        (hwm, since) = (0, 0);
                        continue 'vault;
                    }
                    r.assert_status(200);
                    let it = r.json();
                    for rec in it["items"].as_array().unwrap() {
                        let rec = Rec::from_json(rec);
                        assert_eq!(rec.vault_id, id);
                        records.insert(rec.item_id, rec);
                    }
                    for d in it["deleted"].as_array().unwrap() {
                        let d: ItemId = serde_json::from_value(d.clone()).unwrap();
                        records.remove(&d);
                    }
                    match it.get("next_page").and_then(Value::as_str) {
                        Some(n) => page = Some(n.to_owned()),
                        None => break 'vault (chain, records, unb64(&it["head"])),
                    }
                }
            };
            vaults.push(Fetched1 {
                id,
                grant: unb64(&v["grant"]),
                chain,
                head,
                records,
            });
        }
        Fetched {
            chain: acct["chain"]
                .as_array()
                .unwrap()
                .iter()
                .map(unb64)
                .collect(),
            head: unb64(&acct["head"]),
            user_key_epoch: u32::try_from(acct["user_key_epoch"].as_u64().unwrap()).unwrap(),
            bundle_kek: unb64(&acct["bundle_kek"]),
            bundle_recovery: unb64(&acct["bundle_recovery"]),
            vaults,
        }
    }

    /// After an MP login the bundle is opened from `bundle_kek` with this device's KEK (the AD binds
    /// the epoch and the record; `verify_sync` then checks the head commits to the same blob).
    fn open_bundle(&mut self, f: &Fetched) {
        if let Some((kdf, kek, _)) = &self.login {
            let b = UserKeyBundle::open_kek(
                &f.bundle_kek,
                kek,
                &BundleKekAd {
                    account_id: self.account_id,
                    user_key_epoch: f.user_key_epoch,
                    kdf_params: *kdf,
                },
            )
            .expect("bundle_kek opens with this device's KEK");
            self.bundle = Some(b);
        }
    }

    /// Takes a verified sync: the KDF record confirmed against the head (crypto §2.3), each grant
    /// opened only through the verified head's entry, every item decrypted and decoded.
    fn accept(&mut self, f: Fetched, out: &SyncOutcome) {
        if let Some((kdf, _, _)) = &self.login {
            let used = check_prelogin(&self.account_id, &kdf.to_bytes(), None)
                .unwrap()
                .params;
            let head_params = KdfParams::from_bytes(&out.account_head.body().kdf_params).unwrap();
            let since: Vec<KdfParams> = out
                .verified_account
                .iter()
                .map(|m| KdfParams::from_bytes(&m.body().kdf_params).unwrap())
                .collect();
            self.remembered = Some(
                confirm_after_unlock(&used, &head_params, self.remembered.as_ref(), &since)
                    .expect("KDF record confirmed by the verified head"),
            );
        }
        let mut vaults = BTreeMap::new();
        for v in f.vaults {
            let verified = out.grant(&v.id).expect("vault listed in the verified head");
            let key = open_vault_key_grant(
                &v.grant,
                &verified,
                self.bundle().user_kp(),
                &GrantContext {
                    vault_id: v.id,
                    recipient_account_id: self.account_id,
                    vault_key_epoch: verified.vault_key_epoch(),
                },
            )
            .expect("grant opens");
            let vault = Vault {
                key,
                key_epoch: verified.vault_key_epoch(),
                head: out.vault_heads[&v.id].clone(),
                records: v.records,
            };
            for r in vault.records.values() {
                open(&vault, r);
            }
            vaults.insert(v.id, vault);
        }
        self.vaults = vaults;
        self.state = out.state.clone();
    }

    // --- writes -----------------------------------------------------------------------------------

    /// Seals a new item (revision 1) or the next revision of `item_id`.
    fn seal(&self, app: &TestApp, vault_id: VaultId, item_id: Option<ItemId>, plain: Plain) -> Rec {
        let v = &self.vaults[&vault_id];
        let (item_id, revision) = match item_id {
            Some(id) => (id, v.records[&id].revision + 1),
            None => (ItemId::random(&mut OsRng).unwrap(), 1),
        };
        seal_rec(
            &v.key,
            v.key_epoch,
            vault_id,
            item_id,
            revision,
            plain,
            Self::now(app),
        )
    }

    /// The next manifest of `vault_id` with `puts` applied and `deletes` removed.
    fn next_vault_manifest(
        &self,
        app: &TestApp,
        vault_id: VaultId,
        puts: &[Rec],
        deletes: &[ItemId],
    ) -> VaultManifest {
        let v = &self.vaults[&vault_id];
        let mut items = v.records.clone();
        for d in deletes {
            items.remove(d);
        }
        for p in puts {
            items.insert(p.item_id, p.clone());
        }
        sign_vault_manifest(
            &VaultManifestBody {
                vault_id,
                seq: v.head.body().seq + 1,
                prev_hash: *v.head.hash(),
                vault_key_epoch: v.key_epoch,
                signer_epoch: self.epoch(),
                writer_device_id: self.dev.device_id,
                created_at_ms: Self::now(app),
                items: entries(items.values()),
            },
            self.bundle().user_sign_kp(),
        )
        .unwrap()
    }

    /// `POST /v1/vaults/{id}/commit` built on this device's verified head.
    async fn commit(
        &self,
        app: &TestApp,
        vault_id: VaultId,
        puts: &[(Rec, Vec<AttachmentId>)],
        deletes: &[ItemId],
    ) -> TestResponse {
        let recs: Vec<Rec> = puts.iter().map(|p| p.0.clone()).collect();
        let m = self.next_vault_manifest(app, vault_id, &recs, deletes);
        self.sreq(app, Method::POST, &format!("/v1/vaults/{vault_id}/commit"))
            .idem(&idem_key())
            .json(&json!({
                "base_seq": self.vaults[&vault_id].head.body().seq,
                "manifest": b64(m.bytes()),
                "puts": puts.iter().map(|(r, a)| r.json(a)).collect::<Vec<_>>(),
                "deletes": deletes,
            }))
            .send()
            .await
    }

    /// Seals and commits one new item, and on success moves this device's copy of the vault to the
    /// new head (the next sync verifies the delta from the old HWM).
    async fn commit_and_apply(&mut self, app: &TestApp, vault_id: VaultId, plain: Plain) {
        let rec = self.seal(app, vault_id, None, plain);
        let m = self.next_vault_manifest(app, vault_id, std::slice::from_ref(&rec), &[]);
        self.commit(app, vault_id, &[(rec.clone(), vec![])], &[])
            .await
            .assert_status(200);
        let v = self.vaults.get_mut(&vault_id).unwrap();
        v.head = m;
        v.records.insert(rec.item_id, rec);
    }

    /// A kind 0x00 `account/commit` that refreshes every vault's checkpoint to this device's verified
    /// head (crypto §5.1 "should refresh"; api.md §5.3).
    async fn refresh_checkpoints(&self, app: &TestApp) {
        let r = self.get(app, "/v1/sync").await;
        let j = r.json();
        let head = AccountManifest::decode(&unb64(&j["account"]["head"])).unwrap();
        assert_eq!(head.point(), self.state.account.unwrap());
        let mut body = AccountManifestBody::successor(&head, self.dev.device_id, Self::now(app));
        for e in &mut body.vaults {
            e.checkpoint = Some(self.vaults[&e.vault_id].head.point());
        }
        let m = sign_account_manifest(
            &body,
            self.bundle().user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &unb64(&j["account"]["bundle_kek"]),
                bundle_recovery: &unb64(&j["account"]["bundle_recovery"]),
            },
        )
        .unwrap();
        self.op(
            app,
            Method::POST,
            "/v1/account/commit",
            &json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()),
                     "vault_creates": [], "vault_deletes": [] }),
            OpCode::AccountCommit,
            OpTarget::None,
        )
        .await
        .assert_status(200);
    }

    /// The verified account head (from the state; the bytes come with the last sync).
    async fn head(&self, app: &TestApp) -> AccountManifest {
        let r = self.get(app, "/v1/sync").await;
        let m = AccountManifest::decode(&unb64(&r.json()["account"]["head"])).unwrap();
        assert_eq!(
            m.point(),
            self.state.account.unwrap(),
            "head is the verified one"
        );
        m
    }

    /// Opens a decrypted item.
    fn item(&self, vault_id: VaultId, item_id: ItemId) -> (Overview, Details) {
        let v = &self.vaults[&vault_id];
        open(v, &v.records[&item_id])
    }

    fn title(&self, vault_id: VaultId, item_id: ItemId) -> String {
        self.item(vault_id, item_id).0.common.title
    }
}

/// What a sync reads per vault.
enum Mode {
    /// Manifests after this device's vault HWM, items since it.
    Delta,
    /// Everything (what a fresh device reads; `prepare_restore`'s input).
    Full,
    /// Manifests after each vault's restore checkpoint, every item.
    AfterRestore(BTreeMap<VaultId, u64>),
}

/// One vault as read in a sync.
struct Fetched1 {
    id: VaultId,
    grant: Vec<u8>,
    chain: Vec<Vec<u8>>,
    head: Vec<u8>,
    records: BTreeMap<ItemId, Rec>,
}

/// One sync as read.
struct Fetched {
    chain: Vec<Vec<u8>>,
    head: Vec<u8>,
    user_key_epoch: u32,
    bundle_kek: Vec<u8>,
    bundle_recovery: Vec<u8>,
    vaults: Vec<Fetched1>,
}

impl Fetched {
    /// Runs `f` on the core `SyncInput` of what was read.
    fn with_input<T>(
        &self,
        public_keys: HeadKeys<'_>,
        kdf: Option<&KdfParams>,
        now_ms: u64,
        f: impl FnOnce(&SyncInput<'_>) -> T,
    ) -> T {
        let chain: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
        let chains: Vec<Vec<&[u8]>> = self
            .vaults
            .iter()
            .map(|v| v.chain.iter().map(Vec::as_slice).collect())
            .collect();
        let records: Vec<Vec<ItemRecordRef<'_>>> = self
            .vaults
            .iter()
            .map(|v| v.records.values().map(Rec::as_ref).collect())
            .collect();
        let vaults: Vec<VaultSyncInput<'_>> = self
            .vaults
            .iter()
            .enumerate()
            .map(|(i, v)| VaultSyncInput {
                vault_id: v.id,
                grant: &v.grant,
                chain: &chains[i],
                head: &v.head,
                records: &records[i],
            })
            .collect();
        f(&SyncInput {
            account_chain: &chain,
            account_head: &self.head,
            bundle_kek: &self.bundle_kek,
            bundle_recovery: &self.bundle_recovery,
            public_keys,
            kdf_params: kdf,
            vaults: &vaults,
            now_ms,
        })
    }
}

fn entries<'a>(recs: impl Iterator<Item = &'a Rec>) -> Vec<VaultItemEntry> {
    recs.map(|r| VaultItemEntry {
        item_id: r.item_id,
        revision: r.revision,
        record_hash: r.hash(),
    })
    .collect()
}

#[allow(clippy::too_many_arguments)]
fn seal_rec(
    key: &VaultKey,
    epoch: u32,
    vault_id: VaultId,
    item_id: ItemId,
    revision: u64,
    plain: Plain,
    now: u64,
) -> Rec {
    let item_type = plain.item_type;
    let ctx = ItemContext {
        vault_id,
        item_id,
        item_type,
        revision,
        vault_key_epoch: epoch,
    };
    let (ov, de) = plain.parts(now);
    let ik = generate_item_key(&mut OsRng).unwrap();
    let sealed = seal_item(key, &ctx, &ik, &ov, &de, &mut OsRng).unwrap();
    Rec {
        vault_id,
        item_id,
        item_type,
        revision,
        epoch,
        wik: sealed.wrapped_item_key,
        overview: sealed.overview,
        details: sealed.details,
    }
}

/// Decrypts and decodes a record (core envelope + model); panics if anything fails to verify.
fn open(v: &Vault, r: &Rec) -> (Overview, Details) {
    let ctx = r.ctx();
    let ik = unwrap_item_key(&v.key, &ctx, &r.wik).expect("item key unwraps");
    let ov = open_part(&ik, Part::Overview, &ctx, &r.overview).expect("overview opens");
    let de = open_part(&ik, Part::Details, &ctx, &r.details).expect("details open");
    let t = ItemType::from_u16(r.item_type);
    (
        decode_overview(t, ov.expose_secret()).expect("overview decodes"),
        decode_details(t, de.expose_secret()).expect("details decode"),
    )
}

// --- the lifecycle ---------------------------------------------------------------------------------

const MP1: &str = "correct horse battery staple violin quarry 1";
const MP2: &str = "orbit tundra pastel juniper wobble canvas 2";
const MP3: &str = "glacier mosaic thimble rustic lantern opal 3";

/// What the owner keeps outside the server: the security keys and the printed kit.
struct Owner {
    keys: Vec<Key>,
    kit: RecoveryKey,
    recovery_gen: u32,
}

/// Sign-up (api.md §3) on a Linux laptop: setup token, two keys, a real `UserKeyBundle`, the first
/// vault with its `vault_settings` item sealed with core's envelope and a real HPKE grant.
async fn signup(app: &TestApp) -> (Client, Owner, VaultId) {
    let (token, hash) = wa::setup_token();
    wa::install_token(app, hash); // setup.sh
    let account_id = AccountId::random(&mut OsRng).unwrap();
    let mut l = Client::new("Laptop", Platform::Linux, LAPTOP, account_id);

    let r = l
        .req(app, Method::POST, "/v1/signup/begin")
        .json(&json!({
            "setup_token": token, "account_id": account_id, "username": l.username,
            "device": l.device_json(),
        }))
        .send()
        .await;
    r.assert_status(200);
    let b = r.json();
    let challenge = arr::<32>(&b["challenge"]);
    let mut ceremony = b["ceremony"].clone();
    let keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let cred = k.register(&ceremony["options"], &Knobs::for_platform(Platform::Linux));
        let r = wa::post_credential(app, &ceremony, cred).await;
        r.assert_status(200);
        ceremony = r.json()["next"].clone();
    }

    // Client-side key material (crypto §2, §3, §7).
    let checked =
        new_record_for_signup_or_change(&account_id, DEFAULT_M_KIB, DEFAULT_T, None, &mut OsRng)
            .unwrap();
    let kdf = *checked.params();
    let (ak, kek) = derive_auth_key_and_kek(&mp(MP1), &checked).unwrap();
    let bundle = UserKeyBundle::generate(&mut OsRng).unwrap();
    let kit = RecoveryKey::generate(&mut OsRng).unwrap();
    let bundle_kek = bundle
        .seal_kek(
            &kek,
            &BundleKekAd {
                account_id,
                user_key_epoch: 1,
                kdf_params: kdf,
            },
            &mut OsRng,
        )
        .unwrap();
    let bundle_recovery = bundle
        .seal_recovery(
            &kit.wrap_key(&account_id, 1),
            &BundleRecoveryAd {
                account_id,
                user_key_epoch: 1,
                recovery_gen: 1,
            },
            &mut OsRng,
        )
        .unwrap();
    let pks = bundle.public_keys();
    let vault_id = VaultId::random(&mut OsRng).unwrap();
    let vk = VaultKey::random(&mut OsRng).unwrap();
    let grant = seal_vault_key_grant(
        &vk,
        &pks.kem,
        &GrantContext {
            vault_id,
            recipient_account_id: account_id,
            vault_key_epoch: 1,
        },
        &mut OsRng,
    )
    .unwrap();
    let settings = seal_rec(
        &vk,
        1,
        vault_id,
        ItemId::random(&mut OsRng).unwrap(),
        1,
        Plain::settings("Personal"),
        Client::now(app),
    );
    let vm = sign_vault_manifest(
        &VaultManifestBody {
            vault_id,
            seq: 1,
            prev_hash: [0; 32],
            vault_key_epoch: 1,
            signer_epoch: 1,
            writer_device_id: l.dev.device_id,
            created_at_ms: Client::now(app),
            items: entries([&settings].into_iter()),
        },
        bundle.user_sign_kp(),
    )
    .unwrap();
    let am = sign_account_manifest(
        &AccountManifestBody {
            kind: AccountManifestKind::Normal,
            account_id,
            seq: 1,
            prev_hash: [0; 32],
            user_key_epoch: 1,
            recovery_gen: 1,
            kdf_params: kdf.to_bytes(),
            user_kem_pk: Box::new(*pks.kem.as_bytes()),
            user_ed25519_pk: pks.sign.to_bytes(),
            bundle_kek_hash: sha(&bundle_kek),
            bundle_recovery_hash: sha(&bundle_recovery),
            writer_device_id: l.dev.device_id,
            created_at_ms: Client::now(app),
            abandoned: None,
            vaults: vec![AccountVaultEntry {
                vault_id,
                vault_key_epoch: 1,
                grant_hash: grant.hash(),
                checkpoint: None,
            }],
        },
        bundle.user_sign_kp(),
        &BundleBlobs {
            bundle_kek: &bundle_kek,
            bundle_recovery: &bundle_recovery,
        },
    )
    .unwrap();
    let sig = l
        .dev
        .sign_login(Purpose::Signup, challenge, account_id, Some(&ak));
    let r = l
        .req(app, Method::POST, "/v1/signup/finish")
        .json(&json!({
            "signup_id": b["signup_id"], "setup_token": token,
            "kdf_params": b64(&kdf.to_bytes()), "auth_key": b64(ak.expose_secret()),
            "recovery_auth_key": b64(kit.auth_key(&account_id, 1).expose_secret()),
            "bundle_kek": b64(&bundle_kek), "bundle_recovery": b64(&bundle_recovery),
            "user_kem_pk": b64(pks.kem.as_bytes()), "user_ed25519_pk": b64(&pks.sign.to_bytes()),
            "account_manifest": b64(am.bytes()),
            "vault": {
                "vault_id": vault_id, "grant": b64(grant.as_bytes()), "vault_manifest": b64(vm.bytes()),
                "puts": [settings.json(&[])],
            },
            "key_nicknames": [{ "credential_id": keys[0].id_b64(), "nickname": "Keychain" },
                              { "credential_id": keys[1].id_b64(), "nickname": "Safe" }],
            "challenge": b64(&challenge), "device_sig": b64(&sig),
        }))
        .send()
        .await;
    l.take_session(&r);
    assert_eq!(l.s().kind, SessionKind::Mp);
    l.login = Some((kdf, kek, ak));
    (
        l,
        Owner {
            keys,
            kit,
            recovery_gen: 1,
        },
        vault_id,
    )
}

#[tokio::test]
async fn whole_lifecycle() {
    wa::trusted_ca();
    let app = TestApp::new().await;

    // 1. Sign-up, then the first sync verifies from a fresh state and every item decrypts.
    let (mut l, mut owner, v) = signup(&app).await;
    let out = l.sync(&app).await;
    assert_eq!(out.account_head.body().seq, 1);
    let settings_id = *l.vaults[&v].records.keys().next().unwrap();
    assert_eq!(l.title(v, settings_id), "Personal");
    assert!(matches!(
        l.item(v, settings_id).0.body,
        OverviewBody::VaultSettings(_)
    ));
    let acct = l.account_id;

    // 2. A second device: MP login = enrolment with a YubiKey (iOS: web origin), then an MP login
    //    that stores the boot marker, then a quick unlock.
    let mut p = Client::new("Phone", Platform::Ios, PHONE, acct);
    p.enrol(&app, MP1, &mut owner.keys[1]).await;
    p.sync(&app).await;
    assert_eq!(p.title(v, settings_id), "Personal");
    assert_eq!(p.login_mp(&app, MP1, None).await, KdfNotice::Unchanged);
    let r = p.unlock(&app).await;
    p.take_session(&r);
    assert_eq!(p.s().kind, SessionKind::Unlock);
    p.sync(&app).await;

    // 3. Vault commits from both devices, with a stale base and an item conflict.
    let a = l.seal(&app, v, None, Plain::login("Mail", "alex", "pw-mail-1"));
    l.commit(&app, v, &[(a.clone(), vec![])], &[])
        .await
        .assert_status(200);
    l.sync(&app).await;
    // The phone still builds on seq 1: 409 manifest_conflict with the server's head.
    let b = p.seal(&app, v, None, Plain::login("Bank", "alex", "pw-bank-1"));
    let r = p.commit(&app, v, &[(b.clone(), vec![])], &[]).await;
    r.assert_error(409, "manifest_conflict");
    assert_eq!(r.json()["error"]["details"]["head_seq"], 2);
    // Sync (verified), rebuild on the new head, commit.
    p.sync(&app).await;
    assert_eq!(p.title(v, a.item_id), "Mail");
    p.commit(&app, v, &[(b.clone(), vec![])], &[])
        .await
        .assert_status(200);
    p.sync(&app).await;
    l.sync(&app).await;
    assert_eq!(l.title(v, b.item_id), "Bank");
    // Both edit "Mail"; the laptop wins the race.
    let la = l.seal(
        &app,
        v,
        Some(a.item_id),
        Plain::login("Mail (work)", "alex", "pw-mail-2"),
    );
    let pa = p.seal(
        &app,
        v,
        Some(a.item_id),
        Plain::login("Mail (home)", "alex", "pw-mail-2"),
    );
    l.commit(&app, v, &[(la, vec![])], &[])
        .await
        .assert_status(200);
    p.commit(&app, v, &[(pa.clone(), vec![])], &[])
        .await
        .assert_error(409, "manifest_conflict");
    p.sync(&app).await;
    assert_eq!(p.title(v, a.item_id), "Mail (work)");
    // On the new head but still at revision 2: 409 item_conflict with the server's revision.
    let r = p.commit(&app, v, &[(pa, vec![])], &[]).await;
    r.assert_error(409, "item_conflict");
    assert_eq!(
        r.json()["error"]["details"]["items"][0]["server_revision"],
        2
    );
    // The merge, at revision 3.
    let merged = p.seal(
        &app,
        v,
        Some(a.item_id),
        Plain::login("Mail (merged)", "alex", "pw-mail-2"),
    );
    assert_eq!(merged.revision, 3);
    p.commit(&app, v, &[(merged, vec![])], &[])
        .await
        .assert_status(200);
    l.sync(&app).await;
    p.sync(&app).await;
    for c in [&l, &p] {
        assert_eq!(c.title(v, a.item_id), "Mail (merged)");
        let DetailsBody::Login(d) = c.item(v, a.item_id).1.body else {
            panic!("login details")
        };
        assert_eq!(d.password.unwrap().expose_secret(), "pw-mail-2");
        assert_eq!(c.vaults[&v].head.body().seq, 5);
    }

    // 4. An attachment: STREAM-encrypted with core, uploaded in parts, linked by the item's commit,
    //    downloaded by the other device and decrypted with the key from the item's details.
    let doc_id = ItemId::random(&mut OsRng).unwrap();
    let att = AttachmentId::random(&mut OsRng).unwrap();
    let plaintext: Vec<u8> = (0..(3 * CHUNK_SIZE + 1234))
        .map(|i| (i * 7 % 251) as u8)
        .collect();
    let akey = generate_attachment_key(&mut OsRng).unwrap();
    let actx = AttachmentContext {
        vault_id: v,
        item_id: doc_id,
        attachment_id: att,
    };
    let (blob, summary) = encrypt_attachment(&akey, &actx, &plaintext, &mut OsRng).unwrap();
    l.sreq(&app, Method::POST, &format!("/v1/vaults/{v}/attachments"))
        .idem(&idem_key())
        .json(&json!({ "attachment_id": att, "item_id": doc_id, "size": blob.len() }))
        .send()
        .await
        .assert_status(201);
    for (n, part) in blob.chunks(PART).enumerate() {
        l.sreq(
            &app,
            Method::PUT,
            &format!("/v1/attachments/{att}/parts/{n}"),
        )
        .header("content-type", "application/octet-stream")
        .body(part.to_vec())
        .send()
        .await
        .assert_status(200);
    }
    l.sreq(
        &app,
        Method::POST,
        &format!("/v1/attachments/{att}/complete"),
    )
    .json(&json!({ "blob_hash": b64(&summary.blob_hash) }))
    .send()
    .await
    .assert_status(200);
    let mut doc = Plain::login("Passport scan", "alex", "pw-doc");
    doc.attachments.push(AttachmentRef {
        attachment_id: att,
        name: "passport.pdf".into(),
        mime: "application/pdf".into(),
        size: summary.plaintext_len,
        chunk_size: u64::from(summary.chunk_size),
        blob_hash: summary.blob_hash,
        key: akey,
        added_at: Client::now(&app),
        extra: Extra::default(),
    });
    let doc = seal_rec(
        &l.vaults[&v].key,
        l.vaults[&v].key_epoch,
        v,
        doc_id,
        1,
        doc,
        Client::now(&app),
    );
    l.commit(&app, v, &[(doc, vec![att])], &[])
        .await
        .assert_status(200);
    p.sync(&app).await;
    let (ov, det) = p.item(v, doc_id);
    assert_eq!(ov.common.attachment_count, Some(1));
    let aref = &det.common.attachments[0];
    let r = p.get(&app, &format!("/v1/attachments/{att}")).await;
    r.assert_status(200);
    let got = decrypt_attachment(
        &aref.key,
        &AttachmentContext {
            vault_id: v,
            item_id: doc_id,
            attachment_id: aref.attachment_id,
        },
        u32::try_from(aref.chunk_size).unwrap(),
        &r.body,
        &aref.blob_hash,
    )
    .expect("downloaded blob decrypts");
    assert_eq!(got.expose_secret(), plaintext.as_slice());
    l.sync(&app).await;

    // Tokens live 5 min: after a pause the laptop refreshes with its `next_challenge` (api.md §4.8).
    app.advance(6 * MIN);
    l.get(&app, "/v1/session")
        .await
        .assert_error(401, "session_expired");
    l.refresh(&app).await;

    // 5. MP change on the laptop (mp session, step-up `mp_change`, device-op 0x05): new record and KEK,
    //    `bundle_kek` re-sealed, the manifest commits to both.
    l.stepup(&app, &mut owner.keys[0], "mp_change", None).await;
    let (old_kdf, _, old_ak) = l
        .login
        .as_ref()
        .map(|(k, _, a)| (*k, (), a.clone_secret()))
        .unwrap();
    let checked = new_record_for_signup_or_change(
        &acct,
        DEFAULT_M_KIB,
        DEFAULT_T,
        Some(&old_kdf),
        &mut OsRng,
    )
    .unwrap();
    let kdf2 = *checked.params();
    let (ak2, kek2) = derive_auth_key_and_kek(&mp(MP2), &checked).unwrap();
    let head = l.head(&app).await;
    let epoch = l.epoch();
    let bundle_kek2 = l
        .bundle()
        .seal_kek(
            &kek2,
            &BundleKekAd {
                account_id: acct,
                user_key_epoch: epoch,
                kdf_params: kdf2,
            },
            &mut OsRng,
        )
        .unwrap();
    let served_recovery =
        unb64(&l.get(&app, "/v1/sync").await.json()["account"]["bundle_recovery"]);
    let mut body = AccountManifestBody::successor(&head, l.dev.device_id, Client::now(&app));
    body.kdf_params = kdf2.to_bytes();
    body.bundle_kek_hash = sha(&bundle_kek2);
    let m = sign_account_manifest(
        &body,
        l.bundle().user_sign_kp(),
        &BundleBlobs {
            bundle_kek: &bundle_kek2,
            bundle_recovery: &served_recovery,
        },
    )
    .unwrap();
    let r = l
        .op(
            &app,
            Method::POST,
            "/v1/account/password",
            &json!({
                "current_auth_key": b64(old_ak.expose_secret()), "kdf_params": b64(&kdf2.to_bytes()),
                "auth_key": b64(ak2.expose_secret()), "bundle_kek": b64(&bundle_kek2),
                "account_manifest": b64(m.bytes()),
            }),
            OpCode::AccountPassword,
            OpTarget::None,
        )
        .await;
    r.assert_status(200);
    l.login = Some((kdf2, kek2, ak2));
    l.sync(&app).await;
    // The phone's quick unlock now needs the MP; its MP login sees the changed record.
    let r = p.unlock(&app).await;
    r.assert_error(401, "mp_required");
    assert_eq!(r.json()["error"]["details"]["reason"], "mp_changed");
    assert_eq!(p.login_mp(&app, MP2, None).await, KdfNotice::Changed);
    p.sync(&app).await;

    // 6. Recovery-kit regeneration (step-up `kit_regen`, device-op 0x06): `recovery_gen + 1`.
    l.stepup(&app, &mut owner.keys[1], "kit_regen", None).await;
    let kit2 = RecoveryKey::generate(&mut OsRng).unwrap();
    let gen2 = owner.recovery_gen + 1;
    let head = l.head(&app).await;
    let bundle_recovery2 = l
        .bundle()
        .seal_recovery(
            &kit2.wrap_key(&acct, gen2),
            &BundleRecoveryAd {
                account_id: acct,
                user_key_epoch: epoch,
                recovery_gen: gen2,
            },
            &mut OsRng,
        )
        .unwrap();
    let served_kek = unb64(&l.get(&app, "/v1/sync").await.json()["account"]["bundle_kek"]);
    let mut body = AccountManifestBody::successor(&head, l.dev.device_id, Client::now(&app));
    body.recovery_gen = gen2;
    body.bundle_recovery_hash = sha(&bundle_recovery2);
    let m = sign_account_manifest(
        &body,
        l.bundle().user_sign_kp(),
        &BundleBlobs {
            bundle_kek: &served_kek,
            bundle_recovery: &bundle_recovery2,
        },
    )
    .unwrap();
    let ak = l.login.as_ref().unwrap().2.clone_secret();
    l.op(
        &app,
        Method::POST,
        "/v1/account/recovery-kit",
        &json!({
            "auth_key": b64(ak.expose_secret()),
            "recovery_auth_key": b64(kit2.auth_key(&acct, gen2).expose_secret()),
            "bundle_recovery": b64(&bundle_recovery2), "account_manifest": b64(m.bytes()),
        }),
        OpCode::RecoveryKit,
        OpTarget::None,
    )
    .await
    .assert_status(200);
    owner.kit = kit2;
    owner.recovery_gen = gen2;
    l.sync(&app).await;
    p.sync(&app).await;

    // 7. User-key rotation (step-up `rotate_keys`, device-op 0x09): a new bundle at epoch + 1, a new
    //    kit, every grant re-sealed to the new KEM key, every vault manifest signed by the new key,
    //    the transition manifest signed by both keys.
    l.stepup(&app, &mut owner.keys[0], "rotate_keys", None)
        .await;
    let next = UserKeyBundle::generate(&mut OsRng).unwrap();
    let npk = next.public_keys();
    let new_epoch = epoch + 1;
    let kit3 = RecoveryKey::generate(&mut OsRng).unwrap();
    let gen3 = gen2 + 1;
    let (kdf_now, kek_now, ak_now) = {
        let (k, e, a) = l.login.as_ref().unwrap();
        (*k, e.clone_secret(), a.clone_secret())
    };
    let bundle_kek3 = next
        .seal_kek(
            &kek_now,
            &BundleKekAd {
                account_id: acct,
                user_key_epoch: new_epoch,
                kdf_params: kdf_now,
            },
            &mut OsRng,
        )
        .unwrap();
    let bundle_recovery3 = next
        .seal_recovery(
            &kit3.wrap_key(&acct, gen3),
            &BundleRecoveryAd {
                account_id: acct,
                user_key_epoch: new_epoch,
                recovery_gen: gen3,
            },
            &mut OsRng,
        )
        .unwrap();
    let head = l.head(&app).await;
    let mut body = AccountManifestBody::successor(&head, l.dev.device_id, Client::now(&app));
    body.kind = AccountManifestKind::KeyTransition;
    body.user_key_epoch = new_epoch;
    body.recovery_gen = gen3;
    *body.user_kem_pk = *npk.kem.as_bytes();
    body.user_ed25519_pk = npk.sign.to_bytes();
    body.bundle_kek_hash = sha(&bundle_kek3);
    body.bundle_recovery_hash = sha(&bundle_recovery3);
    body.vaults.clear();
    let mut rotated = Vec::new();
    for (id, vault) in &l.vaults {
        let grant = seal_vault_key_grant(
            &vault.key,
            &npk.kem,
            &GrantContext {
                vault_id: *id,
                recipient_account_id: acct,
                vault_key_epoch: vault.key_epoch,
            },
            &mut OsRng,
        )
        .unwrap();
        let vm = sign_vault_manifest(
            &VaultManifestBody {
                vault_id: *id,
                seq: vault.head.body().seq + 1,
                prev_hash: *vault.head.hash(),
                vault_key_epoch: vault.key_epoch,
                signer_epoch: new_epoch,
                writer_device_id: l.dev.device_id,
                created_at_ms: Client::now(&app),
                items: entries(vault.records.values()),
            },
            next.user_sign_kp(),
        )
        .unwrap();
        body.vaults.push(AccountVaultEntry {
            vault_id: *id,
            vault_key_epoch: vault.key_epoch,
            grant_hash: grant.hash(),
            checkpoint: Some(vm.point()),
        });
        rotated.push(json!({
            "vault_id": id, "base_seq": vault.head.body().seq, "manifest": b64(vm.bytes()),
            "grant": b64(grant.as_bytes()), "puts": [],
        }));
    }
    let tm = sign_key_transition(
        &body,
        next.user_sign_kp(),
        l.bundle().user_sign_kp(),
        &BundleBlobs {
            bundle_kek: &bundle_kek3,
            bundle_recovery: &bundle_recovery3,
        },
    )
    .unwrap();
    let r = l
        .op(
            &app,
            Method::POST,
            "/v1/account/rotate-keys",
            &json!({
                "auth_key": b64(ak_now.expose_secret()), "base_seq": head.body().seq,
                "account_manifest": b64(tm.bytes()), "bundle_kek": b64(&bundle_kek3),
                "bundle_recovery": b64(&bundle_recovery3),
                "recovery_auth_key": b64(kit3.auth_key(&acct, gen3).expose_secret()),
                "vaults": rotated,
            }),
            OpCode::RotateKeys,
            OpTarget::None,
        )
        .await;
    r.assert_status(200);
    owner.kit = kit3;
    owner.recovery_gen = gen3;
    l.sync(&app).await;
    assert_eq!(l.epoch(), new_epoch);
    p.sync(&app).await;
    assert_eq!(p.epoch(), new_epoch);
    assert_eq!(p.title(v, a.item_id), "Mail (merged)");

    // 8. The web viewer: enrolled once, then every sign-in is MP + YubiKey (D43), session in a cookie.
    let mut w = Client::new("Web viewer", Platform::Web, LAPTOP, acct);
    w.enrol(&app, MP2, &mut owner.keys[0]).await;
    w.sync(&app).await;
    assert_eq!(
        w.login_mp(&app, MP2, Some(&mut owner.keys[1])).await,
        KdfNotice::Unchanged
    );
    assert_eq!(w.s().kind, SessionKind::Web);
    w.sync(&app).await;
    assert_eq!(w.title(v, b.item_id), "Bank");
    let r = w.get(&app, "/v1/session").await;
    assert_eq!(r.json()["role"], "web");
    // Account operations stay with the native apps (§4.16).
    w.op(
        &app,
        Method::POST,
        "/v1/account/policy",
        &json!({ "auth_key": b64(ak_now.expose_secret()), "mp_max_age_s": 86_400 }),
        OpCode::AccountPolicy,
        OpTarget::None,
    )
    .await
    .assert_error(403, "native_app_required");

    // 9. The laptop revokes the phone: step-up `revoke` bound to the phone's id, device-op 0x01.
    let pid = p.dev.device_id;
    let path = format!("/v1/devices/{pid}/revoke");
    l.op(
        &app,
        Method::POST,
        &path,
        &json!({}),
        OpCode::RevokeDevice,
        OpTarget::Device(pid),
    )
    .await
    .assert_error(403, "stepup_required");
    l.stepup(&app, &mut owner.keys[1], "revoke", Some(pid.as_bytes()))
        .await;
    let r = l
        .op(
            &app,
            Method::POST,
            &path,
            &json!({ "reason": "lost" }),
            OpCode::RevokeDevice,
            OpTarget::Device(pid),
        )
        .await;
    r.assert_status(204);
    p.get(&app, "/v1/sync")
        .await
        .assert_error(401, "device_revoked");
    let devs = l.get(&app, "/v1/devices").await.json();
    let phone = devs
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == json!(pid))
        .unwrap()
        .clone();
    assert!(phone["revoked_at"].is_i64());

    // 10. backup.sh snapshots the server; afterwards the laptop adds an item the restore will lose.
    let backup = app.dir.path().join("backup.db");
    let bpath = backup.to_str().unwrap().to_owned();
    app.state
        .db
        .blocking(|c| c.execute("VACUUM INTO ?1", [&bpath]))
        .unwrap();
    let lost = l.seal(
        &app,
        v,
        None,
        Plain::login("Lost in the restore", "alex", "pw-lost"),
    );
    l.commit(&app, v, &[(lost.clone(), vec![])], &[])
        .await
        .assert_status(200);
    l.sync(&app).await;
    let laptop_vault_hwm = l.vaults[&v].head.body().seq;

    // 11. restore.sh: the server comes back from the snapshot, with `restore_pending` set.
    let now = app.now();
    let blobs = app.state.config.paths.blobs.clone();
    let app2 = TestApp::with_config(|c| {
        c.paths.db = backup.clone();
        c.paths.blobs = blobs;
    })
    .await;
    app2.clock.set(now);
    // The test server's RNG is seeded (same seed for every TestApp): move the restarted instance past
    // everything the first one drew, or it would re-issue the same challenge and session ids. A real
    // server draws from the OS.
    app2.state.rng.fill(&mut vec![0u8; 32 * 100_000]).unwrap();
    app2.db(move |c| {
        pvault_server::db::meta::set(
            c,
            pvault_server::db::meta::RESTORE_PENDING,
            format!(r#"{{"restored_at":{now},"backup_ts":{now}}}"#).as_bytes(),
        )
    });
    // The restarted server reacts before it serves (`main.rs` start-up hook): every session from the
    // backup ends, quick unlock is off, an alert is queued.
    let handled = app2
        .db(move |c| pvault_server::routes::sync::restore::on_restore_pending(c, now))
        .expect("first sight of restore_pending");
    assert!(handled.sessions > 0);
    let app = app2;
    l.get(&app, "/v1/sync")
        .await
        .assert_error(401, "session_ended");
    let meta = app.req(Method::GET, "/v1/meta").send().await;
    assert!(
        meta.json()["restore_pending"].is_object(),
        "{:?}",
        meta.json()
    );

    // 12. Meanwhile someone with the kit starts a recovery on a new laptop; after the cool-down it is
    //     claimed, but `recover/finish` writes nothing on top of an unacknowledged restore.
    let mut r_dev = Client::new("Recovered laptop", Platform::Linux, PHONE, acct);
    let start = |c: &Client, rid: Option<&Value>| {
        let mut b = json!({
            "account_id": acct,
            "recovery_auth_key": b64(owner.kit.auth_key(&acct, owner.recovery_gen).expose_secret()),
            "device": c.device_json(),
        });
        if let Some(rid) = rid {
            b["recovery_id"] = rid.clone();
        }
        b
    };
    let r = r_dev
        .req(&app, Method::POST, "/v1/recover/start")
        .json(&start(&r_dev, None))
        .send()
        .await;
    r.assert_status(202);
    let rid = r.json()["recovery_id"].clone();
    app.advance(NOT_BEFORE);
    let claim = r_dev
        .req(&app, Method::POST, "/v1/recover/start")
        .json(&start(&r_dev, Some(&rid)))
        .send()
        .await;
    r_dev.take_session(&claim);
    assert_eq!(r_dev.s().kind, SessionKind::Recovery);
    let finish = recovery_finish(&mut r_dev, &app, &owner, &claim.json(), MP3);
    let r = r_dev
        .sreq(&app, Method::POST, "/v1/recover/finish")
        .json(&finish.0)
        .send()
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(r.json()["error"]["details"]["reason"], "restore_pending");

    // 13. The owner's laptop signs in on the restored server. Its verified state is ahead of what is
    //     served, so core refuses the sync; the restore (crypto §5.5) is prepared from a full fresh
    //     read, confirmed, stepped up and committed as a kind 0x02 manifest.
    l.login_mp(&app, MP2, None).await;
    let refused = l
        .try_sync(&app)
        .await
        .expect_err("a rolled-back server is refused");
    assert_eq!(refused, "rollback", "core's refusal of the restored server");
    let j = l.get(&app, "/v1/sync").await.json();
    let f = l.fetch(&app, &j, &Mode::Full).await;
    let pks = l.bundle().public_keys();
    let kdf_now = l.login.as_ref().unwrap().0;
    let plan = f
        .with_input(
            HeadKeys::from(&pks),
            Some(&kdf_now),
            Client::now(&app),
            |i| prepare_restore(&l.state, i),
        )
        .expect("core prepares the restore");
    assert_eq!(plan.lost_vault_changes(), 1);
    let body = plan
        .manifest_body(l.dev.device_id, Client::now(&app), "RESTORE")
        .unwrap();
    let rm = sign_account_manifest(
        &body,
        l.bundle().user_sign_kp(),
        &BundleBlobs {
            bundle_kek: &f.bundle_kek,
            bundle_recovery: &f.bundle_recovery,
        },
    )
    .unwrap();
    // An ordinary vault commit is refused while the flag is set.
    let r = l
        .commit(
            &app,
            v,
            &[(l.seal(&app, v, None, Plain::login("x", "y", "z")), vec![])],
            &[],
        )
        .await;
    r.assert_error(403, "forbidden");
    l.stepup(&app, &mut owner.keys[0], "restore", None).await;
    let ak = l.login.as_ref().unwrap().2.clone_secret();
    let r = l
        .op(
            &app,
            Method::POST,
            "/v1/account/commit",
            &json!({
                "base_seq": rm.body().seq - 1, "account_manifest": b64(rm.bytes()),
                "vault_creates": [], "vault_deletes": [], "auth_key": b64(ak.expose_secret()),
            }),
            OpCode::AccountCommit,
            OpTarget::None,
        )
        .await;
    r.assert_status(200);
    let meta = app.req(Method::GET, "/v1/meta").send().await;
    assert_eq!(meta.json()["restore_pending"], Value::Null);
    // The laptop's own state accepts the served chain through the restore manifest.
    l.sync(&app).await;
    assert!(l.vaults[&v].head.body().seq < laptop_vault_hwm);
    assert!(
        !l.vaults[&v].records.contains_key(&lost.item_id),
        "lost item gone"
    );
    assert_eq!(l.title(v, doc_id), "Passport scan");

    // 14. The acknowledgement superseded the recovery that was opened while the restore was pending
    //     (review finding 2): claiming it again is refused. A new recovery (new cool-down) is claimed
    //     and finished on the new head: every other device is revoked, the keys are gone, the account
    //     needs security keys.
    let r = r_dev
        .req(&app, Method::POST, "/v1/recover/start")
        .json(&start(&r_dev, Some(&rid)))
        .send()
        .await;
    r.assert_error(409, "recovery_cancelled");
    assert_eq!(r.json()["error"]["details"]["reason"], "superseded");
    let r = r_dev
        .req(&app, Method::POST, "/v1/recover/start")
        .json(&start(&r_dev, None))
        .send()
        .await;
    r.assert_status(202);
    let rid = r.json()["recovery_id"].clone();
    app.advance(NOT_BEFORE);
    let claim = r_dev
        .req(&app, Method::POST, "/v1/recover/start")
        .json(&start(&r_dev, Some(&rid)))
        .send()
        .await;
    r_dev.take_session(&claim);
    let (finish, ak3, kdf3, kek3) = recovery_finish(&mut r_dev, &app, &owner, &claim.json(), MP3);
    let r = r_dev
        .sreq(&app, Method::POST, "/v1/recover/finish")
        .json(&finish)
        .send()
        .await;
    r_dev.take_session(&r);
    assert_eq!(r_dev.s().kind, SessionKind::Mp);
    assert_eq!(r.json()["session"]["account_state"], "needs_security_keys");
    owner.recovery_gen += 1;
    r_dev.login = Some((kdf3, kek3, ak3.clone_secret()));
    r_dev.sync(&app).await;
    assert_eq!(r_dev.title(v, a.item_id), "Mail (merged)");
    l.get(&app, "/v1/sync")
        .await
        .assert_error(401, "device_revoked");
    w.get(&app, "/v1/sync")
        .await
        .assert_error(401, "device_revoked");
    // The attachment survived the restore and the recovery.
    let (_, det) = r_dev.item(v, doc_id);
    let aref = &det.common.attachments[0];
    let blob = r_dev.get(&app, &format!("/v1/attachments/{att}")).await;
    blob.assert_status(200);
    let got = decrypt_attachment(
        &aref.key,
        &AttachmentContext {
            vault_id: v,
            item_id: doc_id,
            attachment_id: att,
        },
        u32::try_from(aref.chunk_size).unwrap(),
        &blob.body,
        &aref.blob_hash,
    )
    .unwrap();
    assert_eq!(got.expose_secret(), plaintext.as_slice());

    // 15. needs_security_keys (api.md §4.7): device list yes, step-ups no; two new keys (no step-up)
    //     make the account active again.
    r_dev.get(&app, "/v1/devices").await.assert_status(200);
    let r = r_dev
        .sreq(&app, Method::POST, "/v1/stepup/begin")
        .json(&json!({ "purpose": "policy" }))
        .send()
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "needs_security_keys"
    );
    let mut new_keys = [Key::new(), Key::new()];
    for (i, k) in new_keys.iter().enumerate() {
        let r = r_dev
            .op(
                &app,
                Method::POST,
                "/v1/security-keys/begin",
                &json!({ "auth_key": b64(ak3.expose_secret()) }),
                OpCode::SecurityKeyBegin,
                OpTarget::None,
            )
            .await;
        r.assert_status(200);
        let c = r.json()["ceremony"].clone();
        let cred = k.register(&c["options"], &Knobs::for_platform(Platform::Linux));
        wa::post_credential(&app, &c, cred).await.assert_status(200);
        r_dev
            .op(
                &app,
                Method::POST,
                "/v1/security-keys/finish",
                &json!({ "ceremony_id": c["ceremony_id"], "nickname": format!("New {i}") }),
                OpCode::SecurityKeyFinish,
                OpTarget::None,
            )
            .await
            .assert_status(200);
    }
    let r = r_dev.get(&app, "/v1/session").await;
    assert_eq!(r.json()["account_state"], "active");
    // Fully working again: a step-up with a new key, then a commit.
    r_dev.stepup(&app, &mut new_keys[0], "policy", None).await;
    let n = r_dev.seal(
        &app,
        v,
        None,
        Plain::login("After recovery", "alex", "pw-new"),
    );
    r_dev
        .commit(&app, v, &[(n.clone(), vec![])], &[])
        .await
        .assert_status(200);
    r_dev.sync(&app).await;
    assert_eq!(r_dev.title(v, n.item_id), "After recovery");

    // 16. Retention (review finding 1): 60 commits, a checkpoint refresh, 60 more, the daily pass
    //     prunes the vault chain; then a freshly enrolled device verifies the vault with the core.
    //     Its account chain crosses the restore of step 13, so the core sets its vault HWM to the
    //     restore's checkpoint (with no last-verified time: no re-anchor past it), and the server
    //     keeps the chain from there; without a restore it would anchor at the head's checkpoint
    //     (`tests/sync.rs` `retention_keeps_the_chain_from_the_head_checkpoint`).
    for i in 0..60 {
        r_dev
            .commit_and_apply(&app, v, Plain::login(&format!("Bulk {i}"), "alex", "pw"))
            .await;
    }
    r_dev.sync(&app).await;
    r_dev.refresh_checkpoints(&app).await;
    for i in 60..120 {
        r_dev
            .commit_and_apply(&app, v, Plain::login(&format!("Bulk {i}"), "alex", "pw"))
            .await;
    }
    r_dev.sync(&app).await;
    let cp = r_dev
        .head(&app)
        .await
        .body()
        .vault(&v)
        .unwrap()
        .checkpoint
        .unwrap();
    assert!(cp.seq > 60);
    let now = app.now();
    let pruned = app.db(move |c| pvault_server::routes::sync::retention::run(c, now));
    assert!(pruned.manifests > 0, "{pruned:?}");
    r_dev
        .get(&app, &format!("/v1/vaults/{v}/manifests?after=0"))
        .await
        .assert_error(410, "cursor_expired");
    r_dev
        .get(&app, &format!("/v1/vaults/{v}/manifests?after={}", cp.seq))
        .await
        .assert_status(200);
    let mut t = Client::new("Tablet", Platform::Ios, PHONE, acct);
    t.enrol(&app, MP3, &mut new_keys[1]).await;
    let out = t.sync(&app).await;
    assert_eq!(
        out.vault_heads[&v].body().seq,
        r_dev.vaults[&v].head.body().seq
    );
    assert_eq!(t.title(v, n.item_id), "After recovery");
    assert_eq!(t.vaults[&v].records.len(), r_dev.vaults[&v].records.len());
}

/// The recovering client after a claim (crypto §7.3): the bundle from `bundle_recovery` with the kit,
/// the served account chain verified from a fresh state and the head bound to that bundle, then a new
/// MP, KEK and kit, the successor manifest and the `recover/finish` body with its device signature.
fn recovery_finish(
    c: &mut Client,
    app: &TestApp,
    owner: &Owner,
    claim: &Value,
    password: &str,
) -> (Value, AuthKey, KdfParams, Kek) {
    let acct = c.account_id;
    let epoch = u32::try_from(claim["user_key_epoch"].as_u64().unwrap()).unwrap();
    let rgen = u32::try_from(claim["recovery_gen"].as_u64().unwrap()).unwrap();
    assert_eq!(rgen, owner.recovery_gen);
    let bundle_recovery = unb64(&claim["bundle_recovery"]);
    let bundle = UserKeyBundle::open_recovery(
        &bundle_recovery,
        &owner.kit.wrap_key(&acct, rgen),
        &BundleRecoveryAd {
            account_id: acct,
            user_key_epoch: epoch,
            recovery_gen: rgen,
        },
    )
    .expect("the kit opens bundle_recovery");
    let chain: Vec<Vec<u8>> = claim["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(unb64)
        .collect();
    let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let out = verify_account_chain(&VerifierState::new(acct), &refs, refs[refs.len() - 1])
        .expect("served account chain verifies");
    let pks = bundle.public_keys();
    check_account_head(
        &out.head,
        &HeadBinding {
            bundle_kek: None,
            bundle_recovery: Some(&bundle_recovery),
            public_keys: HeadKeys::from(&pks),
            kdf_params: None,
        },
    )
    .expect("head bound to the recovered bundle");
    assert_eq!(
        claim["head_seq"].as_u64().unwrap(),
        out.head.body().seq,
        "claim head"
    );
    let current = KdfParams::from_bytes(&out.head.body().kdf_params).unwrap();
    let checked = new_record_for_signup_or_change(
        &acct,
        DEFAULT_M_KIB,
        DEFAULT_T,
        Some(&current),
        &mut OsRng,
    )
    .unwrap();
    let kdf = *checked.params();
    let (ak, kek) = derive_auth_key_and_kek(&mp(password), &checked).unwrap();
    let kit = RecoveryKey::generate(&mut OsRng).unwrap();
    let bundle_kek = bundle
        .seal_kek(
            &kek,
            &BundleKekAd {
                account_id: acct,
                user_key_epoch: epoch,
                kdf_params: kdf,
            },
            &mut OsRng,
        )
        .unwrap();
    let new_recovery = bundle
        .seal_recovery(
            &kit.wrap_key(&acct, rgen + 1),
            &BundleRecoveryAd {
                account_id: acct,
                user_key_epoch: epoch,
                recovery_gen: rgen + 1,
            },
            &mut OsRng,
        )
        .unwrap();
    let mut body = AccountManifestBody::successor(&out.head, c.dev.device_id, Client::now(app));
    body.recovery_gen = rgen + 1;
    body.kdf_params = kdf.to_bytes();
    body.bundle_kek_hash = sha(&bundle_kek);
    body.bundle_recovery_hash = sha(&new_recovery);
    let m = sign_account_manifest(
        &body,
        bundle.user_sign_kp(),
        &BundleBlobs {
            bundle_kek: &bundle_kek,
            bundle_recovery: &new_recovery,
        },
    )
    .unwrap();
    let ch = arr::<32>(&claim["challenge"]);
    let sig = c.dev.sign_login(Purpose::Recover, ch, acct, Some(&ak));
    c.bundle = Some(bundle);
    (
        json!({
            "recovery_id": claim["recovery_id"], "kdf_params": b64(&kdf.to_bytes()),
            "auth_key": b64(ak.expose_secret()), "bundle_kek": b64(&bundle_kek),
            "recovery_auth_key": b64(kit.auth_key(&acct, rgen + 1).expose_secret()),
            "bundle_recovery": b64(&new_recovery), "account_manifest": b64(m.bytes()),
            "challenge": b64(&ch), "device_sig": b64(&sig),
        }),
        ak,
        kdf,
        kek,
    )
}
