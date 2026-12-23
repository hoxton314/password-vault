//! Client paste flows against an in-memory server that follows api.md §18 (root grant, create /
//! parts / complete with resume, list, get, take, blob, update, delete): root creation, the `409
//! paste_root_exists` race, planted and stale grants, text and file pastes, one-time takes and
//! replays, tampered headers, expiry, pin / lifetime / delete, auto-Secret and the match set's
//! stale / rebuild / lock behaviour.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::client::state::{AccountView, SessionToken, VaultView};
use crate::client::transport::{Request, Response, TransportError};
use crate::client::{
    AccountState, ClientConfig, DeviceState, Platform, SessionKind, SoftwareSigner,
};
use crate::device::{SessionId, SignAlg};
use crate::encoding::{AccountId, ItemId, decode_b64url, encode_b64url};
use crate::keys::VaultKey;
use crate::manifest::{
    AccountManifestBody, AccountManifestKind, BundleBlobs, VaultItemEntry, VaultManifestBody,
    VerifierState, record_hash, sign_account_manifest, sign_vault_manifest,
};
use crate::model::{LoginDetails, LoginOverview};
use crate::paste::{PasteRootContext, SECRET_LIFETIME_MS};
use crate::secret::SecretArray;

const ACCT: AccountId = AccountId::from_bytes([0xa1; 16]);
const DEV: DeviceId = DeviceId::from_bytes([0xd1; 16]);
const VAULT: VaultId = VaultId::from_bytes([0x51; 16]);
const T0: u64 = 1_780_000_000_000;
const TOKEN: &str = "pvs1.synthetic.token";

fn block_on<F: core::future::Future>(f: F) -> F::Output {
    let mut f = Box::pin(f);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    loop {
        if let core::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

// --- the in-memory server -------------------------------------------------------------------------

struct Row {
    header: PasteHeader,
    record: Vec<u8>,
    blob: Vec<u8>,
}

#[derive(Default)]
struct Srv {
    now: u64,
    device: Option<DeviceId>,
    root: Option<Value>,
    /// Installed by the first `PUT /v1/paste-root`, which then answers 409 (another device won).
    race_root: Option<Value>,
    rows: BTreeMap<PasteId, Row>,
    taken_blobs: BTreeMap<PasteId, Vec<u8>>,
    seq: u64,
    log: Vec<String>,
    bodies: Vec<Value>,
    /// Fails this part number once with a broken connection.
    fail_part: Option<usize>,
    /// Rewrites JSON answers (`"METHOD /path"`, body): a misbehaving server.
    mutate: Option<Mutator>,
}

type Mutator = Box<dyn Fn(&str, &mut Value) + Send>;

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Srv>>);

fn resp(status: u16, body: Value) -> Response {
    Response {
        status,
        headers: Vec::new(),
        body: serde_json::to_vec(&body).unwrap(),
    }
}

fn err(status: u16, code: &str) -> Response {
    resp(status, json!({ "error": { "code": code, "message": "" } }))
}

fn header_json(h: &PasteHeader) -> Value {
    serde_json::to_value(h).unwrap()
}

impl Fake {
    fn srv(&self) -> std::sync::MutexGuard<'_, Srv> {
        self.0.lock().unwrap()
    }

    fn handle(&self, req: &Request) -> Result<Response, TransportError> {
        let mut s = self.srv();
        let path = req.path.split('?').next().unwrap_or_default().to_owned();
        s.log.push(format!("{} {path}", req.method.as_str()));
        let body: Value = req
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        if !body.is_null() {
            s.bodies.push(body.clone());
        }
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let id = |i: usize| PasteId::from_b64url(parts[i]).unwrap();
        let now = s.now;
        Ok(match (req.method, parts.as_slice()) {
            (Method::Post, ["v1", "session", "end"]) => resp(200, json!({})),
            (Method::Get, ["v1", "paste-root"]) => match &s.root {
                Some(r) => resp(200, r.clone()),
                None => err(404, "not_found"),
            },
            (Method::Put, ["v1", "paste-root"]) => {
                if let Some(r) = s.race_root.take() {
                    s.root = Some(r);
                }
                let new_epoch = body["paste_root_epoch"].as_u64().unwrap();
                let stored = s
                    .root
                    .as_ref()
                    .map(|r| r["paste_root_epoch"].as_u64().unwrap());
                match stored {
                    None if new_epoch > 65_536 || new_epoch == u64::from(u32::MAX) => {
                        err(400, "bad_request")
                    }
                    None if new_epoch >= 1 => {
                        s.root = Some(body);
                        resp(204, Value::Null)
                    }
                    Some(e) if new_epoch > e + 65_536 || new_epoch == u64::from(u32::MAX) => {
                        err(400, "bad_request")
                    }
                    Some(e) if new_epoch > e => {
                        s.root = Some(body);
                        s.rows.clear();
                        s.seq += 1;
                        resp(204, Value::Null)
                    }
                    _ => err(409, "paste_root_exists"),
                }
            }
            (Method::Post, ["v1", "pastes"]) => {
                let pid = PasteId::from_b64url(body["paste_id"].as_str().unwrap()).unwrap();
                let record = decode_b64url(body["record"].as_str().unwrap()).unwrap();
                if let Some(row) = s.rows.get(&pid) {
                    assert_eq!(row.record, record, "a resume repeats identical fields");
                    let r =
                        json!({ "header": header_json(&row.header), "received": row.blob.len() });
                    return Ok(resp(200, r));
                }
                let root_epoch = s.root.as_ref().map(|r| r["paste_root_epoch"].clone());
                if Some(&body["paste_root_epoch"]) != root_epoch.as_ref() {
                    return Ok(err(409, "paste_root_epoch"));
                }
                let blob_size = body["blob_size"].as_u64();
                let header = PasteHeader {
                    paste_id: pid,
                    sender_device_id: s.device.unwrap(),
                    target_device_id: body["target_device_id"]
                        .as_str()
                        .map(|t| DeviceId::from_b64url(t).unwrap()),
                    paste_root_epoch: body["paste_root_epoch"].as_u64().unwrap() as u32,
                    client_created_at: body["client_created_at"].as_u64().unwrap(),
                    created_at: blob_size.is_none().then_some(now),
                    expires_at: body["expires_at"].as_u64(),
                    burn: body["burn"].as_bool().unwrap(),
                    pinned: body["pinned"].as_bool().unwrap(),
                    record_size: record.len() as u64,
                    blob_size,
                    taken: false,
                };
                let r = match blob_size {
                    None => {
                        s.seq += 1;
                        json!({ "header": header_json(&header) })
                    }
                    Some(_) => json!({ "header": header_json(&header), "received": 0 }),
                };
                s.rows.insert(
                    pid,
                    Row {
                        header,
                        record,
                        blob: Vec::new(),
                    },
                );
                resp(201, r)
            }
            (Method::Put, ["v1", "pastes", _, "parts", n]) => {
                let n: usize = n.parse().unwrap();
                if s.fail_part == Some(n) {
                    s.fail_part = None;
                    return Err(TransportError::Io("synthetic break".into()));
                }
                let pid = id(2);
                let row = s.rows.get_mut(&pid).unwrap();
                assert_eq!(row.blob.len(), n * PART_SIZE, "parts arrive in order");
                row.blob.extend_from_slice(req.body.as_deref().unwrap());
                resp(200, json!({ "received": row.blob.len() }))
            }
            (Method::Post, ["v1", "pastes", _, "complete"]) => {
                let pid = id(2);
                let hash = decode_b64url(body["blob_hash"].as_str().unwrap()).unwrap();
                let row = s.rows.get_mut(&pid).unwrap();
                if Sha256::digest(&row.blob).as_slice() != hash.as_slice()
                    || Some(row.blob.len() as u64) != row.header.blob_size
                {
                    return Ok(err(400, "blob_invalid"));
                }
                row.header.created_at = Some(now);
                let h = header_json(&row.header);
                s.seq += 1;
                resp(200, json!({ "header": h }))
            }
            (Method::Get, ["v1", "pastes"]) => {
                // Deliberately unsorted: the client sorts.
                let list: Vec<Value> = s
                    .rows
                    .values()
                    .filter(|r| r.header.created_at.is_some())
                    .map(|r| header_json(&r.header))
                    .collect();
                resp(200, json!({ "seq": s.seq, "pastes": list }))
            }
            (Method::Get, ["v1", "pastes", _]) => match s.rows.get(&id(2)) {
                Some(r) if r.header.burn => err(409, "paste_one_time"),
                Some(r) if r.header.created_at.is_some() => resp(
                    200,
                    json!({ "header": header_json(&r.header), "record": encode_b64url(&r.record) }),
                ),
                _ => err(404, "not_found"),
            },
            (Method::Post, ["v1", "pastes", _, "take"]) => {
                let pid = id(2);
                match s.rows.get(&pid) {
                    None => err(404, "not_found"),
                    Some(r) if !r.header.burn => err(409, "paste_not_one_time"),
                    Some(_) => {
                        let mut r = s.rows.remove(&pid).unwrap();
                        r.header.taken = true;
                        s.taken_blobs.insert(pid, r.blob.clone());
                        s.seq += 1;
                        resp(
                            200,
                            json!({ "header": header_json(&r.header), "record": encode_b64url(&r.record) }),
                        )
                    }
                }
            }
            (Method::Get, ["v1", "pastes", _, "blob"]) => {
                let pid = id(2);
                let blob = s
                    .rows
                    .get(&pid)
                    .map(|r| r.blob.clone())
                    .or_else(|| s.taken_blobs.get(&pid).cloned());
                match blob {
                    Some(b) => Response {
                        status: 200,
                        headers: Vec::new(),
                        body: b,
                    },
                    None => err(404, "not_found"),
                }
            }
            (Method::Patch, ["v1", "pastes", _]) => {
                let pid = id(2);
                let Some(row) = s.rows.get_mut(&pid) else {
                    return Ok(err(404, "not_found"));
                };
                if let Some(p) = body.get("pinned") {
                    row.header.pinned = p.as_bool().unwrap();
                }
                if let Some(e) = body.get("expires_at") {
                    row.header.expires_at = e.as_u64();
                }
                let h = header_json(&row.header);
                s.seq += 1;
                resp(200, json!({ "header": h }))
            }
            (Method::Delete, ["v1", "pastes", _]) => match s.rows.remove(&id(2)) {
                Some(_) => {
                    s.seq += 1;
                    resp(204, Value::Null)
                }
                None => err(404, "not_found"),
            },
            _ => err(404, "not_found"),
        })
    }
}

impl Transport for Fake {
    async fn send(&self, req: Request) -> core::result::Result<Response, TransportError> {
        let mut r = self.handle(&req)?;
        let s = self.srv();
        if let Some(m) = &s.mutate
            && let Ok(mut v) = serde_json::from_slice::<Value>(&r.body)
        {
            let path = req.path.split('?').next().unwrap_or_default();
            m(&format!("{} {path}", req.method.as_str()), &mut v);
            r.body = serde_json::to_vec(&v).unwrap();
        }
        Ok(r)
    }
}

// --- an unlocked client ---------------------------------------------------------------------------

struct Owner {
    bundle_seeds: ([u8; 32], [u8; 32]),
    user_key_epoch: u32,
    /// Epoch keys the device has verified (epoch → Ed25519 public key).
    epoch_keys: BTreeMap<u32, [u8; 32]>,
}

impl Owner {
    fn new(n: u8) -> Self {
        let o = Self {
            bundle_seeds: ([n; 32], [n.wrapping_add(1); 32]),
            user_key_epoch: 1,
            epoch_keys: BTreeMap::new(),
        };
        let pk = o.bundle().public_keys().sign.to_bytes();
        Self {
            epoch_keys: BTreeMap::from([(1, pk)]),
            ..o
        }
    }

    fn bundle(&self) -> UserKeyBundle {
        UserKeyBundle::from_seeds(
            SecretArray::from_array(self.bundle_seeds.0),
            SecretArray::from_array(self.bundle_seeds.1),
        )
    }
}

fn vault_view(
    bundle: &UserKeyBundle,
    items: Vec<(ItemId, Overview, Details)>,
    seq: u64,
) -> VaultView {
    let key = VaultKey::from_secret(SecretArray::from_array([0x5a; 32]));
    let mut records = BTreeMap::new();
    for (id, ov, det) in items {
        let plain = crate::client::ItemPlain::from_parts(&ov, &det).unwrap();
        let r = crate::client::items::seal_plain(&key, 1, VAULT, id, 1, &plain).unwrap();
        records.insert(id, r);
    }
    let entries = records
        .values()
        .map(|r| VaultItemEntry {
            item_id: r.item_id,
            revision: r.revision,
            record_hash: record_hash(&r.as_ref()).unwrap(),
        })
        .collect();
    let head = sign_vault_manifest(
        &VaultManifestBody {
            vault_id: VAULT,
            seq,
            prev_hash: [0; 32],
            vault_key_epoch: 1,
            signer_epoch: 1,
            writer_device_id: DEV,
            created_at_ms: 1,
            items: entries,
        },
        bundle.user_sign_kp(),
    )
    .unwrap();
    VaultView {
        key,
        key_epoch: 1,
        role: "owner".into(),
        grant: Vec::new(),
        head,
        records,
    }
}

fn login(password: &str) -> (ItemId, Overview, Details) {
    let ov = Overview::new(
        CommonOverview::new("Synthetic", 1),
        OverviewBody::Login(LoginOverview::default()),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::Login(LoginDetails {
            password: Some(SecretString::from_str_copy(password)),
            ..LoginDetails::default()
        }),
    );
    (ItemId::random(&mut OsRng).unwrap(), ov, det)
}

struct Clock(Arc<AtomicU64>);

fn client(
    fake: &Fake,
    owner: &Owner,
    device: DeviceId,
    items: Vec<(ItemId, Overview, Details)>,
) -> (Client<Fake, SoftwareSigner>, Clock) {
    let now = Arc::new(AtomicU64::new(T0));
    let c2 = now.clone();
    let cfg = ClientConfig::new("linux/0.0.0", Arc::new(move || c2.load(Ordering::SeqCst)));
    {
        let mut s = fake.srv();
        s.now = T0;
        s.device = Some(device);
    }
    let signer = SoftwareSigner::generate(&mut OsRng).unwrap();
    let mut state = DeviceState::new(
        "owner",
        ACCT,
        device,
        Platform::Linux,
        "Laptop",
        SignAlg::Ed25519,
        signer.public_key(),
    );
    state.verifier.current_epoch = Some(owner.user_key_epoch);
    state.verifier.epoch_keys = owner.epoch_keys.clone();
    let mut c = Client::new(fake.clone(), signer, cfg, state);
    let bundle = owner.bundle();
    let pks = bundle.public_keys();
    let blobs = BundleBlobs {
        bundle_kek: &[0x0b; 105],
        bundle_recovery: &[0x0c; 105],
    };
    let head = sign_account_manifest(
        &AccountManifestBody {
            kind: AccountManifestKind::Normal,
            account_id: ACCT,
            seq: 1,
            prev_hash: [0; 32],
            user_key_epoch: owner.user_key_epoch,
            recovery_gen: 1,
            kdf_params: [0x01; crate::kdf::KDF_PARAMS_LEN],
            user_kem_pk: Box::new(*pks.kem.as_bytes()),
            user_ed25519_pk: pks.sign.to_bytes(),
            bundle_kek_hash: Sha256::digest([0x0b; 105]).into(),
            bundle_recovery_hash: Sha256::digest([0x0c; 105]).into(),
            writer_device_id: DEV,
            created_at_ms: 1,
            abandoned: None,
            vaults: Vec::new(),
        },
        bundle.user_sign_kp(),
        &blobs,
    )
    .unwrap();
    let vault = vault_view(&bundle, items, 1);
    c.session = Some(SessionToken {
        session_id: SessionId::from_bytes([0x5e; 16]),
        token: Some(SecretString::from_str_copy(TOKEN)),
        kind: SessionKind::Mp,
        token_expires_at: i64::MAX,
        absolute_expires_at: i64::MAX,
        next_challenge: [0; 32],
        account_state: AccountState::Active,
    });
    c.account = Some(AccountView {
        bundle,
        head,
        bundle_kek: vec![0x0b; 105],
        bundle_recovery: vec![0x0c; 105],
        user_key_epoch: owner.user_key_epoch,
        state: AccountState::Active,
        mp_max_age_s: 0,
        recovery: None,
        security_key_count: 2,
        backup: None,
        vaults: BTreeMap::from([(VAULT, vault)]),
    });
    (c, Clock(now))
}

fn text_draft(text: &str) -> PasteDraft {
    PasteDraft {
        source: Some(PasteSource::Typed),
        lifetime_chosen: true,
        ..PasteDraft::new(DraftContent::Text(SecretString::from_str_copy(text)))
    }
}

fn send_text(c: &mut Client<Fake, SoftwareSigner>, text: &str) -> PasteHeader {
    let p = c.prepare_paste(text_draft(text)).unwrap();
    block_on(c.upload_paste(&p)).unwrap()
}

fn code_of(e: &Error) -> &'static str {
    e.code()
}

// --- root -----------------------------------------------------------------------------------------

#[test]
fn root_is_created_once_and_reused_by_another_device() {
    let fake = Fake::default();
    let owner = Owner::new(1);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    assert!(matches!(
        block_on(a.paste_root_status()).unwrap(),
        PasteRootStatus::Missing
    ));
    assert_eq!(block_on(a.ensure_paste_root()).unwrap(), 1);
    assert_eq!(
        fake.srv()
            .log
            .iter()
            .filter(|l| *l == "PUT /v1/paste-root")
            .count(),
        1
    );
    // The stored grant is the signed, 1168 B shape of api §18.3.
    let stored = fake.srv().root.clone().unwrap();
    assert_eq!(
        decode_b64url(stored["grant"].as_str().unwrap())
            .unwrap()
            .len(),
        1168
    );
    assert_eq!(
        decode_b64url(stored["sig"].as_str().unwrap())
            .unwrap()
            .len(),
        64
    );
    let sent = send_text(&mut a, "synthetic cross-device text");

    // Device B (same account keys) verifies and opens the same root, so it reads A's paste.
    let dev_b = DeviceId::from_bytes([0xd2; 16]);
    let (mut b, _) = client(&fake, &owner, dev_b, vec![]);
    assert_eq!(block_on(b.ensure_paste_root()).unwrap(), 1);
    assert_eq!(
        fake.srv()
            .log
            .iter()
            .filter(|l| *l == "PUT /v1/paste-root")
            .count(),
        1
    );
    let list = block_on(b.list_pastes()).unwrap();
    assert_eq!(list.to_fetch(), vec![sent.paste_id]);
    let p = block_on(b.open_paste(sent.paste_id)).unwrap();
    assert_eq!(p.body.text_value(), Some("synthetic cross-device text"));
    assert_eq!(
        p.header.sender_device_id, DEV,
        "sender comes from the AD-bound header"
    );
}

#[test]
fn concurrent_creation_loses_with_409_and_uses_the_stored_root() {
    let fake = Fake::default();
    let owner = Owner::new(2);
    let bundle = owner.bundle();
    // Another device's root, with a key the test knows.
    let theirs = PasteRootKey::from_secret(SecretArray::from_array([0x77; 32]));
    let g = seal_paste_root(
        &theirs,
        &PasteRootContext {
            account_id: ACCT,
            user_key_epoch: 1,
            paste_root_epoch: 1,
        },
        bundle.user_kp().public_key(),
        bundle.user_sign_kp(),
        &mut OsRng,
    )
    .unwrap();
    fake.srv().race_root = Some(serde_json::to_value(PasteRootWire::from(&g)).unwrap());
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    assert_eq!(block_on(a.ensure_paste_root()).unwrap(), 1);
    let log = fake.srv().log.clone();
    assert_eq!(
        log,
        [
            "GET /v1/paste-root",
            "PUT /v1/paste-root",
            "GET /v1/paste-root"
        ]
    );
    // The loser dropped its own key: it now holds the stored one.
    assert_eq!(a.paste.root.as_ref().unwrap().key, theirs);
}

#[test]
fn planted_root_is_refused_and_never_written_under() {
    let fake = Fake::default();
    let owner = Owner::new(3);
    let bundle = owner.bundle();
    // Sealed to the owner (anyone can), signed by another key.
    let attacker = Owner::new(9).bundle();
    let g = seal_paste_root(
        &PasteRootKey::from_secret(SecretArray::from_array([0x66; 32])),
        &PasteRootContext {
            account_id: ACCT,
            user_key_epoch: 1,
            paste_root_epoch: 1,
        },
        bundle.user_kp().public_key(),
        attacker.user_sign_kp(),
        &mut OsRng,
    )
    .unwrap();
    fake.srv().root = Some(serde_json::to_value(PasteRootWire::from(&g)).unwrap());
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    let e = block_on(a.ensure_paste_root()).unwrap_err();
    assert_eq!(code_of(&e), "paste_root_signature_invalid");
    assert!(a.paste.root.is_none());
    let e = a.prepare_paste(text_draft("never sealed")).unwrap_err();
    assert_eq!(code_of(&e), "paste_root_not_open");
    assert!(
        !fake
            .srv()
            .log
            .iter()
            .any(|l| l.starts_with("PUT") || l.starts_with("POST"))
    );
}

#[test]
fn root_of_an_older_user_epoch_needs_a_reset() {
    let fake = Fake::default();
    let old = Owner::new(4);
    let mut owner = Owner::new(5);
    owner.user_key_epoch = 2;
    owner.epoch_keys = BTreeMap::from([
        (1, old.bundle().public_keys().sign.to_bytes()),
        (2, owner.bundle().public_keys().sign.to_bytes()),
    ]);
    let ob = old.bundle();
    let g = seal_paste_root(
        &PasteRootKey::from_secret(SecretArray::from_array([0x55; 32])),
        &PasteRootContext {
            account_id: ACCT,
            user_key_epoch: 1,
            paste_root_epoch: 3,
        },
        ob.user_kp().public_key(),
        ob.user_sign_kp(),
        &mut OsRng,
    )
    .unwrap();
    fake.srv().root = Some(serde_json::to_value(PasteRootWire::from(&g)).unwrap());
    let (mut c, _) = client(&fake, &owner, DEV, vec![]);
    assert_eq!(
        block_on(c.paste_root_status()).unwrap(),
        PasteRootStatus::NeedsReset {
            paste_root_epoch: 3,
            user_key_epoch: 1
        }
    );
    assert_eq!(
        code_of(&block_on(c.ensure_paste_root()).unwrap_err()),
        "paste_root_stale_epoch"
    );
    assert_eq!(block_on(c.reset_paste_root()).unwrap(), 4);
    let stored = fake.srv().root.clone().unwrap();
    assert_eq!(
        (
            stored["paste_root_epoch"].as_u64(),
            stored["user_key_epoch"].as_u64()
        ),
        (Some(4), Some(2))
    );
    assert_eq!(
        block_on(c.paste_root_status()).unwrap(),
        PasteRootStatus::Ready {
            paste_root_epoch: 4,
            user_key_epoch: 2
        }
    );
}

#[test]
fn rotation_carries_the_same_root_to_the_next_keys() {
    let fake = Fake::default();
    let owner = Owner::new(6);
    let (mut c, _) = client(&fake, &owner, DEV, vec![]);
    assert_eq!(
        c.paste_root_for_rotation(&Owner::new(7).bundle(), 2),
        None,
        "no root open: nothing to carry"
    );
    block_on(c.ensure_paste_root()).unwrap();
    let next = Owner::new(7).bundle();
    let wire = c.paste_root_for_rotation(&next, 2).unwrap();
    assert_eq!((wire.user_key_epoch, wire.paste_root_epoch), (2, 1));
    let mut st = VerifierState::new(ACCT);
    st.current_epoch = Some(2);
    st.epoch_keys = BTreeMap::from([
        (1, owner.bundle().public_keys().sign.to_bytes()),
        (2, next.public_keys().sign.to_bytes()),
    ]);
    let v = verify_paste_root(&wire.grant().unwrap(), &ACCT, &st).unwrap();
    let key = open_paste_root(&v, next.user_kp()).unwrap();
    assert_eq!(
        key,
        c.paste.root.as_ref().unwrap().key,
        "same PasteRootKey, new epoch"
    );
    assert!(
        serde_json::to_string(&wire)
            .unwrap()
            .contains("\"paste_root_epoch\":1")
    );
    assert!(!format!("{wire:?}").contains("grant:"));
    c.paste_after_rotation();
    assert!(!c.paste.root_is_open());
}

// --- sending and reading --------------------------------------------------------------------------

#[test]
fn text_paste_round_trip_and_save_to_vault() {
    let fake = Fake::default();
    let owner = Owner::new(10);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let mut d = text_draft("synthetic secret text");
    d.secret = true;
    d.title = Some("Synthetic title".into());
    d.target = Some(DeviceId::from_bytes([0xd2; 16]));
    let p = a.prepare_paste(d).unwrap();
    assert!(
        !format!("{p:?}").contains("synthetic"),
        "Debug: ids and sizes only"
    );
    let h = block_on(a.upload_paste(&p)).unwrap();
    assert_eq!(h.created_at, Some(T0));
    assert_eq!(h.target_device_id, Some(DeviceId::from_bytes([0xd2; 16])));
    assert_eq!(h.expires_at, Some(T0 + crate::paste::DEFAULT_LIFETIME_MS));
    let create = fake.srv().bodies[1].clone();
    assert!(create.get("blob_size").is_none(), "no blob: field absent");
    assert_eq!(create["burn"], false);
    // The sender's own paste is in its list at once, opened.
    let list = block_on(a.list_pastes()).unwrap();
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].state, PasteState::Opened);
    assert!(list.to_fetch().is_empty());
    let cached = a.cached_paste(&h.paste_id).unwrap();
    assert_eq!(cached.body.text_value(), Some("synthetic secret text"));
    assert!(!format!("{cached:?}").contains("synthetic"));
    // Save to vault: a secure note that keeps the Secret flag as `sensitive`.
    let (ov, det) = note_parts(cached, T0, DEV).unwrap();
    assert!(ov.common.sensitive);
    assert_eq!(ov.common.title, "Synthetic title");
    assert!(
        matches!(&det.body, DetailsBody::SecureNote(n) if n.body.expose_secret() == "synthetic secret text")
    );
    assert!(a.paste_to_note(&h.paste_id, VAULT).is_ok());
    assert_eq!(
        code_of(
            &a.paste_to_note(&h.paste_id, VaultId::from_bytes([9; 16]))
                .unwrap_err()
        ),
        "unknown_vault"
    );
    // The socket's first message carries the session token.
    assert_eq!(
        &*a.paste_ws_auth_message().unwrap(),
        r#"{"t":"auth","token":"pvs1.synthetic.token"}"#
    );
}

#[test]
fn file_paste_upload_resumes_and_downloads() {
    let fake = Fake::default();
    let owner = Owner::new(11);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let bytes: Vec<u8> = (0..PART_SIZE + 70_000).map(|i| (i % 253) as u8).collect();
    let mut d = text_draft("");
    d.content = DraftContent::File {
        name: "synthetic.bin".into(),
        mime: "application/octet-stream".into(),
        bytes: SecretBytes::from_slice(&bytes),
        width: None,
        height: None,
    };
    let p = a.prepare_paste(d).unwrap();
    fake.srv().fail_part = Some(1);
    let e = block_on(a.upload_paste(&p)).unwrap_err();
    assert_eq!(code_of(&e), "transport_io");
    assert!(
        fake.srv()
            .rows
            .values()
            .all(|r| r.header.created_at.is_none()),
        "invisible while uploading"
    );
    fake.srv().log.clear();
    let h = block_on(a.upload_paste(&p)).unwrap();
    let id = h.paste_id;
    assert_eq!(
        fake.srv().log,
        [
            "POST /v1/pastes".to_owned(),
            format!("PUT /v1/pastes/{id}/parts/1"),
            format!("POST /v1/pastes/{id}/complete"),
        ],
        "the resume sends only the missing part"
    );
    assert_eq!(h.blob_size, crate::attachment::blob_len(bytes.len() as u64));

    let (mut b, _) = client(&fake, &owner, DeviceId::from_bytes([0xd2; 16]), vec![]);
    block_on(b.ensure_paste_root()).unwrap();
    block_on(b.list_pastes()).unwrap();
    let opened = block_on(b.open_paste(id)).unwrap();
    assert_eq!(opened.body.file_value().unwrap().name, "synthetic.bin");
    assert_eq!(
        block_on(b.download_paste_file(id)).unwrap().expose_secret(),
        bytes.as_slice()
    );
    // A modified blob never releases plaintext.
    fake.srv().rows.get_mut(&id).unwrap().blob[100] ^= 1;
    assert_eq!(
        code_of(&block_on(b.download_paste_file(id)).unwrap_err()),
        "decrypt_failed"
    );
    // A text paste has no file. (The fake server attributes creates to its current device.)
    fake.srv().device = Some(DEV);
    let t = send_text(&mut a, "plain");
    block_on(b.list_pastes()).unwrap();
    block_on(b.open_paste(t.paste_id)).unwrap();
    assert_eq!(
        code_of(&block_on(b.download_paste_file(t.paste_id)).unwrap_err()),
        "paste_not_file"
    );
    // The limit is checked before encryption.
    let mut d = text_draft("");
    d.content = DraftContent::File {
        name: "big".into(),
        mime: "x".into(),
        bytes: SecretBytes::from_slice(&[0; 2048]),
        width: None,
        height: None,
    };
    d.max_file_bytes = Some(1024);
    assert_eq!(
        code_of(&a.prepare_paste(d).unwrap_err()),
        "paste_file_too_large"
    );
}

#[test]
fn one_time_paste_is_taken_once_and_replays_are_ignored() {
    let fake = Fake::default();
    let owner = Owner::new(12);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let mut d = text_draft("synthetic one-time");
    d.once = true;
    let p = a.prepare_paste(d).unwrap();
    let h = block_on(a.upload_paste(&p)).unwrap();
    assert!(h.burn);
    let id = h.paste_id;
    let saved = {
        let s = fake.srv();
        let r = &s.rows[&id];
        (r.header.clone(), r.record.clone())
    };

    let (mut b, _) = client(&fake, &owner, DeviceId::from_bytes([0xd2; 16]), vec![]);
    block_on(b.ensure_paste_root()).unwrap();
    let list = block_on(b.list_pastes()).unwrap();
    assert!(
        list.to_fetch().is_empty(),
        "one-time pastes are only taken on an action"
    );
    fake.srv().log.clear();
    assert_eq!(
        code_of(&block_on(b.open_paste(id)).unwrap_err()),
        "paste_one_time"
    );
    assert!(
        fake.srv().log.is_empty(),
        "refused without asking the server"
    );
    let p = block_on(b.take_paste(id)).unwrap();
    assert_eq!(p.body.text_value(), Some("synthetic one-time"));
    assert!(p.header.taken);
    assert!(fake.srv().rows.is_empty(), "deleted by the take");
    // Taking again is served from RAM; another device gets 404.
    block_on(b.take_paste(id)).unwrap();
    let (mut c, _) = client(&fake, &owner, DeviceId::from_bytes([0xd3; 16]), vec![]);
    block_on(c.ensure_paste_root()).unwrap();
    assert_eq!(
        code_of(&block_on(c.take_paste(id)).unwrap_err()),
        "not_found"
    );
    // The taker still lists it (taken), and a replay of the burnt paste by the server is ignored.
    fake.srv().rows.insert(
        id,
        Row {
            header: saved.0,
            record: saved.1,
            blob: Vec::new(),
        },
    );
    let list = block_on(b.list_pastes()).unwrap();
    assert_eq!(list.entries.len(), 1);
    assert!(list.entries[0].header.taken);
    // Deleting a taken paste only forgets it here.
    fake.srv().log.clear();
    block_on(b.delete_paste(id)).unwrap();
    assert!(fake.srv().log.is_empty());
    assert!(block_on(b.list_pastes()).unwrap().entries.is_empty());
    assert_eq!(
        code_of(&block_on(b.take_paste(id)).unwrap_err()),
        "paste_gone"
    );
}

#[test]
fn tampered_headers_and_other_root_epochs_are_unreadable() {
    let fake = Fake::default();
    let owner = Owner::new(13);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let h1 = send_text(&mut a, "one");
    let h2 = send_text(&mut a, "two");
    let h3 = send_text(&mut a, "three");
    {
        let mut s = fake.srv();
        s.rows
            .get_mut(&h1.paste_id)
            .unwrap()
            .header
            .sender_device_id = DeviceId::from_bytes([0xee; 16]);
        s.rows
            .get_mut(&h2.paste_id)
            .unwrap()
            .header
            .paste_root_epoch = 2;
        s.rows
            .get_mut(&h3.paste_id)
            .unwrap()
            .header
            .target_device_id = Some(DEV);
    }
    let (mut b, _) = client(&fake, &owner, DeviceId::from_bytes([0xd2; 16]), vec![]);
    block_on(b.ensure_paste_root()).unwrap();
    let list = block_on(b.list_pastes()).unwrap();
    let state = |id: &PasteId| {
        list.entries
            .iter()
            .find(|e| e.header.paste_id == *id)
            .unwrap()
            .state
    };
    assert_eq!(
        state(&h2.paste_id),
        PasteState::Unreadable("paste_root_epoch_mismatch")
    );
    assert_eq!(
        code_of(&block_on(b.open_paste(h1.paste_id)).unwrap_err()),
        "decrypt_failed"
    );
    assert_eq!(
        code_of(&block_on(b.open_paste(h2.paste_id)).unwrap_err()),
        "paste_root_epoch_mismatch"
    );
    assert_eq!(
        code_of(&block_on(b.open_paste(h3.paste_id)).unwrap_err()),
        "decrypt_failed"
    );
    let list = block_on(b.list_pastes()).unwrap();
    assert!(
        list.entries
            .iter()
            .all(|e| matches!(e.state, PasteState::Unreadable(_)))
    );
    assert!(list.to_fetch().is_empty());
}

#[test]
fn expired_pastes_are_ignored_by_the_device_clock() {
    let fake = Fake::default();
    let owner = Owner::new(14);
    let (mut a, clock) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let mut d = text_draft("short-lived");
    d.lifetime_ms = Some(60_000);
    let p = a.prepare_paste(d).unwrap();
    let h = block_on(a.upload_paste(&p)).unwrap();
    let (mut b, bclock) = client(&fake, &owner, DeviceId::from_bytes([0xd2; 16]), vec![]);
    block_on(b.ensure_paste_root()).unwrap();
    assert_eq!(block_on(b.list_pastes()).unwrap().entries.len(), 1);
    // Within the 2 min grace it still shows; after it, it doesn't (the server hasn't GC'd it yet).
    bclock.0.store(
        T0 + 60_000 + crate::paste::EXPIRY_GRACE_MS,
        Ordering::SeqCst,
    );
    assert_eq!(block_on(b.list_pastes()).unwrap().entries.len(), 1);
    bclock.0.store(
        T0 + 60_000 + crate::paste::EXPIRY_GRACE_MS + 1,
        Ordering::SeqCst,
    );
    assert!(block_on(b.list_pastes()).unwrap().entries.is_empty());
    assert_eq!(
        code_of(&block_on(b.open_paste(h.paste_id)).unwrap_err()),
        "paste_expired"
    );
    let _ = clock;
    // Lifetimes outside 60 s – 366 days are refused.
    let mut d = text_draft("x");
    d.lifetime_ms = Some(59_999);
    assert_eq!(
        code_of(&a.prepare_paste(d).unwrap_err()),
        "paste_invalid_lifetime"
    );
}

#[test]
fn pin_lifetime_delete_and_list_order() {
    let fake = Fake::default();
    let owner = Owner::new(15);
    let (mut a, clock) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let old = send_text(&mut a, "older");
    clock.0.store(T0 + 5, Ordering::SeqCst);
    fake.srv().now = T0 + 5;
    let new = send_text(&mut a, "newer");
    let order = |c: &mut Client<Fake, SoftwareSigner>| -> Vec<PasteId> {
        block_on(c.list_pastes())
            .unwrap()
            .entries
            .iter()
            .map(|e| e.header.paste_id)
            .collect()
    };
    assert_eq!(order(&mut a), [new.paste_id, old.paste_id]);
    let h = block_on(a.set_paste_pinned(old.paste_id, true)).unwrap();
    assert!(h.pinned);
    assert!(a.cached_paste(&old.paste_id).unwrap().header.pinned);
    assert_eq!(order(&mut a), [old.paste_id, new.paste_id]);
    // "Keep forever" sends an explicit null.
    let h = block_on(a.set_paste_expiry(new.paste_id, None)).unwrap();
    assert_eq!(h.expires_at, None);
    let last = fake.srv().bodies.last().cloned().unwrap();
    assert!(last.get("expires_at").is_some_and(Value::is_null));
    let h = block_on(a.set_paste_expiry(new.paste_id, Some(3_600_000))).unwrap();
    assert_eq!(h.expires_at, Some(T0 + 5 + 3_600_000));
    assert_eq!(
        code_of(&block_on(a.set_paste_expiry(new.paste_id, Some(1))).unwrap_err()),
        "paste_invalid_lifetime"
    );
    block_on(a.delete_paste(old.paste_id)).unwrap();
    assert_eq!(order(&mut a), [new.paste_id]);
    assert!(a.cached_paste(&old.paste_id).is_none());
    assert_eq!(
        code_of(&block_on(a.open_paste(old.paste_id)).unwrap_err()),
        "paste_gone"
    );
}

// --- auto-Secret and the match set ----------------------------------------------------------------

#[test]
fn auto_secret_marks_matching_text_and_the_set_follows_changes_and_lock() {
    let fake = Fake::default();
    let owner = Owner::new(16);
    let (mut a, _) = client(&fake, &owner, DEV, vec![login("vault-password-synthetic")]);
    block_on(a.ensure_paste_root()).unwrap();
    assert!(!a.vault_match_set_ready(), "built lazily");
    let mut d = text_draft("  vault-password-synthetic \n");
    d.auto_secret = true;
    d.lifetime_chosen = false;
    d.lifetime_ms = Some(crate::paste::DEFAULT_LIFETIME_MS);
    let p = a.prepare_paste(d).unwrap();
    assert!(p.auto_secret_applied);
    assert!(p.one_time());
    assert_eq!(p.lifetime_ms(), Some(SECRET_LIFETIME_MS));
    assert_eq!(p.expires_at(), None, "computed when the upload starts");
    assert!(a.vault_match_set_ready());
    let h = block_on(a.upload_paste(&p)).unwrap();
    assert!(h.burn);
    assert!(a.cached_paste(&h.paste_id).unwrap().body.secret);
    // A lifetime the user chose is kept; a non-matching text stays a normal paste.
    let mut d = text_draft("vault-password-synthetic");
    d.auto_secret = true;
    let p = a.prepare_paste(d).unwrap();
    assert!(p.auto_secret_applied && !p.one_time());
    let mut d = text_draft("something else entirely");
    d.auto_secret = true;
    assert!(!a.prepare_paste(d).unwrap().auto_secret_applied);

    // A sync or commit that changed items makes the set stale; the next check rebuilds it.
    let key_before = a.paste.matcher.as_ref().map(|(m, _)| format!("{m:?}"));
    assert!(!a.matches_vault_secret("new-secret-after-sync").unwrap());
    let bundle = owner.bundle();
    a.account.as_mut().unwrap().vaults.insert(
        VAULT,
        vault_view(
            &bundle,
            vec![
                login("vault-password-synthetic"),
                login("new-secret-after-sync"),
            ],
            2,
        ),
    );
    assert!(!a.vault_match_set_ready());
    assert!(a.matches_vault_secret("new-secret-after-sync").unwrap());
    assert!(a.vault_match_set_ready());
    assert_ne!(
        key_before,
        a.paste.matcher.as_ref().map(|(m, _)| format!("{m:?}")),
        "rebuilt"
    );

    // Lock drops the set, the root and every opened paste.
    block_on(a.lock());
    assert!(a.paste.matcher.is_none() && a.paste.root.is_none() && a.paste.opened.is_empty());
    assert!(a.cached_paste(&h.paste_id).is_none());
    assert_eq!(code_of(&a.matches_vault_secret("x").unwrap_err()), "locked");
    assert_eq!(
        code_of(&a.paste_ws_auth_message().unwrap_err()),
        "not_signed_in"
    );
}

#[test]
fn forget_and_drop_keys_also_drop_paste_state() {
    let fake = Fake::default();
    let owner = Owner::new(17);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    send_text(&mut a, "x-synthetic");
    a.drop_keys_keep_session();
    assert!(!a.paste.root_is_open() && a.paste.opened.is_empty());
    let (mut b, _) = client(&fake, &owner, DEV, vec![]);
    block_on(b.ensure_paste_root()).unwrap();
    b.forget_secrets();
    assert!(!b.paste.root_is_open());
}

// --- review fixes: HWM, bound header fields, `taken`, expiry, upload-time lifetime ---------------

fn root_json(owner: &Owner, user_key_epoch: u32, paste_root_epoch: u32, key: u8) -> Value {
    let b = owner.bundle();
    let g = seal_paste_root(
        &PasteRootKey::from_secret(SecretArray::from_array([key; 32])),
        &PasteRootContext {
            account_id: ACCT,
            user_key_epoch,
            paste_root_epoch,
        },
        b.user_kp().public_key(),
        b.user_sign_kp(),
        &mut OsRng,
    )
    .unwrap();
    serde_json::to_value(PasteRootWire::from(&g)).unwrap()
}

#[test]
fn an_older_root_than_the_hwm_is_refused_without_locking() {
    let fake = Fake::default();
    let owner = Owner::new(20);
    let old = root_json(&owner, 1, 1, 0x11);
    fake.srv().root = Some(root_json(&owner, 1, 2, 0x22));
    let (mut b, _) = client(&fake, &owner, DEV, vec![]);
    assert_eq!(
        b.device_state().verifier.paste_root_epoch,
        None,
        "fresh device"
    );
    assert_eq!(block_on(b.ensure_paste_root()).unwrap(), 2);
    assert_eq!(
        b.device_state().verifier.paste_root_epoch,
        Some(2),
        "HWM raised"
    );
    // The HWM survives the persisted device state.
    let st = DeviceState::decode(&b.device_state().encode()).unwrap();
    assert_eq!(st.verifier.paste_root_epoch, Some(2));

    // The server serves the old grant again.
    fake.srv().root = Some(old.clone());
    let e = block_on(b.paste_root_status()).unwrap_err();
    assert_eq!(code_of(&e), "paste_root_rollback");
    assert!(
        e.is_rollback_detected(),
        "the manifest-rollback alert class"
    );
    assert!(!b.paste.root_is_open());
    assert!(b.is_unlocked(), "not locked");
    assert_eq!(
        b.device_state().verifier.paste_root_epoch,
        Some(2),
        "HWM kept"
    );
    fake.srv().log.clear();
    assert_eq!(
        code_of(&b.prepare_paste(text_draft("never sealed")).unwrap_err()),
        "paste_root_not_open"
    );
    assert_eq!(
        code_of(&block_on(b.ensure_paste_root()).unwrap_err()),
        "paste_root_rollback"
    );
    assert!(
        !fake
            .srv()
            .log
            .iter()
            .any(|l| l.starts_with("PUT") || l.starts_with("POST"))
    );
    // A missing root (a restore to before any root) is re-created above the HWM, never below it.
    fake.srv().root = None;
    fake.srv().bodies.clear();
    assert_eq!(block_on(b.ensure_paste_root()).unwrap(), 3);
    assert_eq!(fake.srv().bodies[0]["paste_root_epoch"], 3);
    let saved = fake.srv().root.take();
    assert!(saved.is_some());

    // A fresh device trusts its first grant, even the old one (§5.3 residual).
    fake.srv().root = Some(old);
    let (mut fresh, _) = client(&fake, &owner, DeviceId::from_bytes([0xd5; 16]), vec![]);
    assert_eq!(block_on(fresh.ensure_paste_root()).unwrap(), 1);
}

#[test]
fn a_reset_raises_the_hwm() {
    let fake = Fake::default();
    let owner = Owner::new(21);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    assert_eq!(a.device_state().verifier.paste_root_epoch, Some(1));
    assert_eq!(block_on(a.reset_paste_root()).unwrap(), 2);
    assert_eq!(a.device_state().verifier.paste_root_epoch, Some(2));
}

#[test]
fn bound_header_fields_never_change_silently() {
    type Change = fn(&mut Value);
    let changes: [(&str, Change); 5] = [
        ("sender", |h| {
            h["sender_device_id"] = json!(DeviceId::from_bytes([0xee; 16]))
        }),
        ("target", |h| {
            h["target_device_id"] = json!(DeviceId::from_bytes([0xee; 16]))
        }),
        ("time", |h| {
            h["client_created_at"] = json!(h["client_created_at"].as_u64().unwrap() + 1)
        }),
        ("one-time", |h| h["burn"] = json!(true)),
        ("root epoch", |h| h["paste_root_epoch"] = json!(2)),
    ];
    for (what, change) in changes {
        let fake = Fake::default();
        let owner = Owner::new(22);
        let (mut a, _) = client(&fake, &owner, DEV, vec![]);
        block_on(a.ensure_paste_root()).unwrap();
        let h = send_text(&mut a, "bound-fields");
        let id = h.paste_id;
        // Unbound metadata is taken.
        fake.srv().rows.get_mut(&id).unwrap().header.pinned = true;
        let list = block_on(a.list_pastes()).unwrap();
        assert_eq!(list.entries[0].state, PasteState::Opened);
        assert!(a.cached_paste(&id).unwrap().header.pinned);
        // A bound field changes: unreadable, plaintext dropped.
        fake.srv().mutate = Some(Box::new(move |route, v| {
            if route == "GET /v1/pastes" {
                for p in v["pastes"].as_array_mut().unwrap() {
                    change(p);
                }
            }
        }));
        let list = block_on(a.list_pastes()).unwrap();
        let e = list
            .entries
            .iter()
            .find(|e| e.header.paste_id == id)
            .unwrap();
        let want = if what == "root epoch" {
            "paste_root_epoch_mismatch"
        } else {
            "paste_header_changed"
        };
        assert!(
            matches!(e.state, PasteState::Unreadable(c) if c == want || c == "paste_header_changed"),
            "{what}: {:?}",
            e.state
        );
        assert!(a.cached_paste(&id).is_none(), "{what}");
    }
}

#[test]
fn update_and_upload_answers_are_checked_too() {
    let fake = Fake::default();
    let owner = Owner::new(23);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let h = send_text(&mut a, "patched");
    fake.srv().mutate = Some(Box::new(|route, v| {
        if route.starts_with("PATCH ") {
            v["header"]["burn"] = json!(true);
        }
    }));
    let e = block_on(a.set_paste_pinned(h.paste_id, true)).unwrap_err();
    assert_eq!(code_of(&e), "paste_header_changed");
    assert!(a.cached_paste(&h.paste_id).is_none());

    // The sender's own paste: the answer must carry the fields it was sealed with.
    fake.srv().mutate = Some(Box::new(|route, v| {
        if route == "POST /v1/pastes" {
            v["header"]["sender_device_id"] = json!(DeviceId::from_bytes([0xee; 16]));
        }
    }));
    let p = a.prepare_paste(text_draft("own")).unwrap();
    assert_eq!(
        code_of(&block_on(a.upload_paste(&p)).unwrap_err()),
        "paste_header_changed"
    );
    assert!(a.cached_paste(&p.paste_id).is_none());
}

#[test]
fn spoofed_taken_is_ignored() {
    let fake = Fake::default();
    let owner = Owner::new(24);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let normal = send_text(&mut a, "normal");
    fake.srv().mutate = Some(Box::new(|route, v| {
        if route == "GET /v1/pastes" {
            for p in v["pastes"].as_array_mut().unwrap() {
                p["taken"] = json!(true);
            }
        } else if let Some(h) = v.get_mut("header") {
            h["taken"] = json!(true);
        }
    }));
    let (mut b, _) = client(&fake, &owner, DeviceId::from_bytes([0xd2; 16]), vec![]);
    block_on(b.ensure_paste_root()).unwrap();
    let list = block_on(b.list_pastes()).unwrap();
    assert!(list.entries.iter().all(|e| !e.header.taken));
    let p = block_on(b.open_paste(normal.paste_id)).unwrap();
    assert!(!p.header.taken);
    // A "taken" paste would survive lists and deletes would skip the server: it doesn't.
    fake.srv().rows.clear();
    assert!(block_on(b.list_pastes()).unwrap().entries.is_empty());
    // A take answer for a paste that isn't one-time is refused.
    fake.srv().device = Some(DEV);
    let h2 = send_text(&mut a, "not one-time");
    fake.srv().mutate = Some(Box::new(|route, v| {
        if route.ends_with("/take") {
            v["header"]["burn"] = json!(false);
        }
    }));
    {
        let mut s = fake.srv();
        s.rows.get_mut(&h2.paste_id).unwrap().header.burn = true;
    }
    assert_eq!(
        code_of(&block_on(b.take_paste(h2.paste_id)).unwrap_err()),
        "paste_not_one_time"
    );
    assert!(b.cached_paste(&h2.paste_id).is_none());
}

#[test]
fn take_and_download_check_expiry() {
    let fake = Fake::default();
    let owner = Owner::new(25);
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let mut d = text_draft("expiring one-time");
    d.once = true;
    d.lifetime_ms = Some(60_000);
    let p = a.prepare_paste(d).unwrap();
    let once = block_on(a.upload_paste(&p)).unwrap();
    let mut d = text_draft("");
    d.content = DraftContent::File {
        name: "f".into(),
        mime: "x".into(),
        bytes: SecretBytes::from_slice(&[7; 100]),
        width: None,
        height: None,
    };
    d.lifetime_ms = Some(60_000);
    let p = a.prepare_paste(d).unwrap();
    let file = block_on(a.upload_paste(&p)).unwrap();
    let (mut b, clock) = client(&fake, &owner, DeviceId::from_bytes([0xd2; 16]), vec![]);
    block_on(b.ensure_paste_root()).unwrap();
    block_on(b.list_pastes()).unwrap();
    block_on(b.open_paste(file.paste_id)).unwrap();
    clock.0.store(
        T0 + 60_000 + crate::paste::EXPIRY_GRACE_MS + 1,
        Ordering::SeqCst,
    );
    assert_eq!(
        code_of(&block_on(b.download_paste_file(file.paste_id)).unwrap_err()),
        "paste_expired"
    );
    // Known expired from the list: refused before asking the server.
    fake.srv().log.clear();
    assert_eq!(
        code_of(&block_on(b.take_paste(once.paste_id)).unwrap_err()),
        "paste_expired"
    );
    assert!(fake.srv().log.is_empty());
    // Unknown locally: the take answer's expiry is checked.
    let (mut c, cclock) = client(&fake, &owner, DeviceId::from_bytes([0xd3; 16]), vec![]);
    block_on(c.ensure_paste_root()).unwrap();
    cclock.0.store(
        T0 + 60_000 + crate::paste::EXPIRY_GRACE_MS + 1,
        Ordering::SeqCst,
    );
    assert_eq!(
        code_of(&block_on(c.take_paste(once.paste_id)).unwrap_err()),
        "paste_expired"
    );
    assert!(c.cached_paste(&once.paste_id).is_none());
}

#[test]
fn expires_at_is_computed_at_upload_and_kept_on_resume() {
    let fake = Fake::default();
    let owner = Owner::new(26);
    let (mut a, clock) = client(&fake, &owner, DEV, vec![]);
    block_on(a.ensure_paste_root()).unwrap();
    let mut d = text_draft("");
    d.content = DraftContent::File {
        name: "f".into(),
        mime: "x".into(),
        bytes: SecretBytes::from_slice(&vec![1; PART_SIZE + 10]),
        width: None,
        height: None,
    };
    d.lifetime_ms = Some(60_000);
    let p = a.prepare_paste(d).unwrap();
    // A slow start: 5 minutes after prepare.
    clock.0.store(T0 + 300_000, Ordering::SeqCst);
    fake.srv().fail_part = Some(1);
    assert!(block_on(a.upload_paste(&p)).is_err());
    assert_eq!(p.expires_at(), Some(Some(T0 + 300_000 + 60_000)));
    clock.0.store(T0 + 330_000, Ordering::SeqCst);
    let h = block_on(a.upload_paste(&p)).unwrap();
    assert_eq!(
        h.expires_at,
        Some(T0 + 360_000),
        "the resume repeats the same value"
    );
}

#[test]
fn new_types_debug_without_content() {
    let mut d = text_draft("draft-secret-text");
    d.title = Some("draft-title".into());
    d.page_url = Some("https://draft.example/".into());
    let s = format!("{d:?}");
    assert!(
        !s.contains("draft-secret") && !s.contains("draft-title") && !s.contains("draft.example")
    );
}

#[test]
fn a_reset_goes_past_the_hwm_of_a_restored_server() {
    let fake = Fake::default();
    let owner = Owner::new(27);
    fake.srv().root = Some(root_json(&owner, 1, 5, 0x51));
    let (mut a, _) = client(&fake, &owner, DEV, vec![]);
    assert_eq!(block_on(a.ensure_paste_root()).unwrap(), 5);
    // The server is restored to an older root.
    fake.srv().root = Some(root_json(&owner, 1, 3, 0x31));
    assert_eq!(
        code_of(&block_on(a.paste_root_status()).unwrap_err()),
        "paste_root_rollback"
    );
    assert_eq!(
        block_on(a.reset_paste_root()).unwrap(),
        6,
        "max(stored 3, HWM 5) + 1"
    );
    assert_eq!(a.device_state().verifier.paste_root_epoch, Some(6));
    send_text(&mut a, "after the restore");
    // An epoch the server won't take is refused before sending.
    fake.srv().root = Some(root_json(&owner, 1, 1, 0x11));
    a.device.verifier.paste_root_epoch = Some(70_000);
    fake.srv().log.clear();
    assert_eq!(
        code_of(&block_on(a.reset_paste_root()).unwrap_err()),
        "paste_root_epoch_out_of_range"
    );
    assert!(!fake.srv().log.iter().any(|l| l.starts_with("PUT")));
}
