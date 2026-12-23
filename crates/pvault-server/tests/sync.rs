//! Sync feature (api.md §8 rows 24–28, 32–35) through the real router: account operations, vault and
//! account commits (incl. restore and key rotation), reads, retention. Manifests are built and signed
//! with `pvault-core` in the tests; every secret is generated here.

mod common;

use std::collections::BTreeMap;

use common::*;
use http::Method;
use pvault_core::device::{OpCode, OpTarget, StepUpPurpose};
use pvault_core::encoding::{ItemId, VaultId, encode_b64url};
use pvault_core::kdf::server::{verify_auth_hash, verify_recovery_auth_hash};
use pvault_core::kdf::{AuthKey, KdfParams, RecoveryAuthKey};
use pvault_core::keys::{UserKeyBundle, UserSignKp};
use pvault_core::manifest::{
    AccountManifest, AccountManifestBody, AccountManifestKind, AccountVaultEntry, BundleBlobs,
    ChainPoint, ItemRecordRef, VaultItemEntry, VaultManifest, VaultManifestBody, record_hash,
    sign_account_manifest, sign_key_transition, sign_vault_manifest,
};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_server::db::sessions::SessionKind;
use pvault_server::db::{accounts, manifests, meta};
use pvault_server::http::role::Platform;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const VAULT_SETTINGS: u16 = 0x0101;
const LOGIN: u16 = 0x0001;
const DAY: i64 = 24 * 3600 * 1000;

fn rand<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.try_fill(&mut b).unwrap();
    b
}

fn rand_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    OsRng.try_fill(&mut b).unwrap();
    b
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn b64(b: &[u8]) -> String {
    encode_b64url(b)
}

/// A synthetic item record (ciphertext is random bytes: the server never opens it).
#[derive(Clone)]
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
    fn new(vault_id: VaultId, item_type: u16, epoch: u32) -> Self {
        Self {
            vault_id,
            item_id: ItemId::random(&mut OsRng).unwrap(),
            item_type,
            revision: 1,
            epoch,
            wik: rand(),
            overview: rand_vec(296),
            details: rand_vec(552),
        }
    }

    fn hash(&self) -> [u8; 32] {
        record_hash(&ItemRecordRef {
            vault_id: self.vault_id,
            item_id: self.item_id,
            item_type: self.item_type,
            revision: self.revision,
            vault_key_epoch: self.epoch,
            wrapped_item_key: &self.wik,
            overview: &self.overview,
            details: &self.details,
        })
        .unwrap()
    }

    /// The next revision (an edit).
    fn edited(&self) -> Self {
        let mut r = self.clone();
        r.revision += 1;
        r.overview = rand_vec(296);
        r
    }

    fn json(&self) -> Value {
        json!({ "record": {
            "vault_id": self.vault_id, "item_id": self.item_id, "item_type": self.item_type,
            "revision": self.revision, "vault_key_epoch": self.epoch,
            "wrapped_item_key": b64(&self.wik), "overview": b64(&self.overview),
            "details": b64(&self.details),
        }})
    }
}

#[derive(Clone)]
struct VaultModel {
    id: VaultId,
    epoch: u32,
    grant: Vec<u8>,
    head: VaultManifest,
    items: BTreeMap<ItemId, Rec>,
}

/// An account with one native device and an `mp` session, plus a model of its vaults.
struct World {
    app: TestApp,
    acct: TestAccount,
    dev: TestDevice,
    s: TestSession,
    /// Signing keys of epochs 2.. (epoch 1 is `acct.bundle`).
    rotated: Vec<UserKeyBundle>,
    vaults: BTreeMap<VaultId, VaultModel>,
}

impl World {
    async fn new() -> Self {
        let app = TestApp::new().await;
        let (acct, dev, s) = app.seed_account_with_device("alex");
        Self {
            app,
            acct,
            dev,
            s,
            rotated: Vec::new(),
            vaults: BTreeMap::new(),
        }
    }

    fn epoch(&self) -> u32 {
        1 + self.rotated.len() as u32
    }

    fn key(&self) -> &UserSignKp {
        self.rotated
            .last()
            .unwrap_or(&self.acct.bundle)
            .user_sign_kp()
    }

    fn head(&self) -> AccountManifest {
        let id = self.acct.account_id;
        let row = self
            .app
            .db(move |c| manifests::account_head(c, &id))
            .unwrap();
        AccountManifest::decode(&row.manifest).unwrap()
    }

    fn blobs(&self) -> (Vec<u8>, Vec<u8>) {
        let id = self.acct.account_id;
        let a = self.app.db(move |c| accounts::get(c, &id)).unwrap();
        (a.bundle_kek, a.bundle_recovery)
    }

    fn next_body(&self) -> AccountManifestBody {
        AccountManifestBody::successor(&self.head(), self.dev.device_id, self.app.now() as u64)
    }

    fn sign(&self, body: &AccountManifestBody) -> AccountManifest {
        let (k, r) = self.blobs();
        sign_account_manifest(
            body,
            self.key(),
            &BundleBlobs {
                bundle_kek: &k,
                bundle_recovery: &r,
            },
        )
        .unwrap()
    }

    /// The next vault manifest of `v` listing `items`, signed by the current epoch's key.
    fn vault_manifest(&self, v: &VaultModel, items: &BTreeMap<ItemId, Rec>) -> VaultManifest {
        let body = VaultManifestBody {
            vault_id: v.id,
            seq: v.head.body().seq + 1,
            prev_hash: *v.head.hash(),
            vault_key_epoch: v.epoch,
            signer_epoch: self.epoch(),
            writer_device_id: self.dev.device_id,
            created_at_ms: self.app.now() as u64,
            items: entries(items),
        };
        sign_vault_manifest(&body, self.key()).unwrap()
    }

    fn post(&self, path: &str, body: &Value, op: OpCode) -> Req<'_> {
        self.app
            .req(Method::POST, path)
            .session(&self.s)
            .idem(&idem_key())
            .json(body)
            .device_op(&self.dev, self.acct.account_id, op, OpTarget::None)
    }

    /// Creates a vault (with its `vault_settings` item) through `account/commit`.
    async fn create_vault(&mut self) -> VaultId {
        let (body, model) = self.create_vault_body(true);
        let r = self
            .post("/v1/account/commit", &body, OpCode::AccountCommit)
            .send()
            .await;
        r.assert_status(200);
        self.vaults.insert(model.id, model.clone());
        model.id
    }

    fn create_vault_body(&self, with_settings: bool) -> (Value, VaultModel) {
        let id = VaultId::random(&mut OsRng).unwrap();
        let settings = Rec::new(id, if with_settings { VAULT_SETTINGS } else { LOGIN }, 1);
        let items: BTreeMap<_, _> = [(settings.item_id, settings.clone())].into();
        let vm = sign_vault_manifest(
            &VaultManifestBody {
                vault_id: id,
                seq: 1,
                prev_hash: [0; 32],
                vault_key_epoch: 1,
                signer_epoch: self.epoch(),
                writer_device_id: self.dev.device_id,
                created_at_ms: self.app.now() as u64,
                items: entries(&items),
            },
            self.key(),
        )
        .unwrap();
        let grant = rand_vec(1168);
        let mut body = self.next_body();
        body.vaults.push(AccountVaultEntry {
            vault_id: id,
            vault_key_epoch: 1,
            grant_hash: sha(&grant),
            checkpoint: Some(vm.point()),
        });
        body.vaults.sort_by_key(|v| v.vault_id);
        let m = self.sign(&body);
        let req = json!({
            "base_seq": m.body().seq - 1,
            "account_manifest": b64(m.bytes()),
            "vault_creates": [{
                "vault_id": id, "grant": b64(&grant), "vault_manifest": b64(vm.bytes()),
                "puts": [settings.json()],
            }],
            "vault_deletes": [],
        });
        let model = VaultModel {
            id,
            epoch: 1,
            grant,
            head: vm,
            items,
        };
        (req, model)
    }

    /// A vault commit body: `puts` and `deletes` applied to the model.
    fn commit_body(&self, id: VaultId, puts: &[Rec], deletes: &[ItemId]) -> (Value, VaultModel) {
        let mut v = self.vaults[&id].clone();
        for d in deletes {
            v.items.remove(d);
        }
        for p in puts {
            v.items.insert(p.item_id, p.clone());
        }
        let m = self.vault_manifest(&self.vaults[&id], &v.items);
        let body = json!({
            "base_seq": self.vaults[&id].head.body().seq,
            "manifest": b64(m.bytes()),
            "puts": puts.iter().map(Rec::json).collect::<Vec<_>>(),
            "deletes": deletes,
        });
        v.head = m;
        (body, v)
    }

    fn commit_req(&self, id: VaultId, body: &Value) -> Req<'_> {
        self.app
            .req(
                Method::POST,
                &format!("/v1/vaults/{}/commit", id.to_b64url()),
            )
            .session(&self.s)
            .idem(&idem_key())
            .json(body)
    }

    /// Commits and, on success, updates the model.
    async fn commit(&mut self, id: VaultId, puts: &[Rec], deletes: &[ItemId]) -> TestResponse {
        let (body, model) = self.commit_body(id, puts, deletes);
        let r = self.commit_req(id, &body).send().await;
        if r.status == 200 {
            assert_eq!(r.json()["head_seq"], model.head.body().seq);
            assert_eq!(r.json()["head_hash"], b64(model.head.hash()));
            self.vaults.insert(id, model);
        }
        r
    }

    fn new_item(&self, id: VaultId) -> Rec {
        Rec::new(id, LOGIN, self.vaults[&id].epoch)
    }

    fn session(&self, platform: Platform, kind: SessionKind) -> (TestDevice, TestSession) {
        let d = TestDevice::new(platform);
        self.app.seed_device(&self.acct, &d);
        let s = self.app.login(&self.acct, &d, kind, &PHONE);
        (d, s)
    }

    async fn get(&self, path: &str) -> TestResponse {
        self.app
            .req(Method::GET, path)
            .session(&self.s)
            .send()
            .await
    }
}

fn entries(items: &BTreeMap<ItemId, Rec>) -> Vec<VaultItemEntry> {
    items
        .values()
        .map(|r| VaultItemEntry {
            item_id: r.item_id,
            revision: r.revision,
            record_hash: r.hash(),
        })
        .collect()
}

fn vpath(id: VaultId, rest: &str) -> String {
    format!("/v1/vaults/{}/{rest}", id.to_b64url())
}

fn reason(r: &TestResponse) -> String {
    r.json()["error"]["details"]["reason"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

// --- vault commits (row 35) -------------------------------------------------------------------------

#[tokio::test]
async fn vault_create_commit_and_read_back() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let a = w.new_item(v);
    let b = w.new_item(v);
    w.commit(v, &[a.clone(), b.clone()], &[])
        .await
        .assert_status(200);
    let a2 = a.edited();
    w.commit(v, std::slice::from_ref(&a2), &[b.item_id])
        .await
        .assert_status(200);

    // GET /v1/sync lists the vault with its head and grant.
    let r = w.get("/v1/sync").await;
    r.assert_status(200);
    let j = r.json();
    let vm = &w.vaults[&v];
    assert_eq!(j["vaults"][0]["vault_id"], json!(v));
    assert_eq!(j["vaults"][0]["role"], "owner");
    assert_eq!(j["vaults"][0]["head_seq"], 3);
    assert_eq!(j["vaults"][0]["head_hash"], b64(vm.head.hash()));
    assert_eq!(j["vaults"][0]["grant"], b64(&vm.grant));
    assert_eq!(j["account"]["chain"].as_array().unwrap().len(), 2);
    assert_eq!(j["account"]["head"], b64(w.head().bytes()));
    let events = j["events"].as_array().unwrap();
    assert_eq!(events.last().unwrap()["kind"], "vault_created");

    // Full fetch: the live items only; delta from seq 2: a2 changed, b deleted.
    let r = w.get(&vpath(v, "items?since=0")).await;
    r.assert_status(200);
    let j = r.json();
    assert_eq!(j["head_seq"], 3);
    assert_eq!(j["head"], b64(vm.head.bytes()));
    assert_eq!(j["items"].as_array().unwrap().len(), 2);
    assert!(j["deleted"].as_array().unwrap().is_empty());
    assert!(j.get("next_page").is_none());
    let r = w.get(&vpath(v, "items?since=2")).await.json();
    assert_eq!(r["items"].as_array().unwrap().len(), 1);
    assert_eq!(r["items"][0]["revision"], 2);
    assert_eq!(r["items"][0]["overview"], b64(&a2.overview));
    assert_eq!(r["deleted"], json!([b.item_id]));
    // A device verifies the served records against the head with the core.
    let served = w.get(&vpath(v, "items?since=0")).await.json();
    let recs: Vec<Rec> = served["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            w.vaults[&v].items[&serde_json::from_value::<ItemId>(i["item_id"].clone()).unwrap()]
                .clone()
        })
        .collect();
    let refs: Vec<ItemRecordRef<'_>> = recs
        .iter()
        .map(|r| ItemRecordRef {
            vault_id: r.vault_id,
            item_id: r.item_id,
            item_type: r.item_type,
            revision: r.revision,
            vault_key_epoch: r.epoch,
            wrapped_item_key: &r.wik,
            overview: &r.overview,
            details: &r.details,
        })
        .collect();
    pvault_core::manifest::check_vault_items(&w.vaults[&v].head, &refs).unwrap();

    // Manifests after 1: seq 2 and 3.
    let r = w.get(&vpath(v, "manifests?after=1")).await.json();
    assert_eq!(r["manifests"].as_array().unwrap().len(), 2);
    assert_eq!(r["manifests"][1], b64(w.vaults[&v].head.bytes()));
}

#[tokio::test]
async fn vault_commit_conflicts() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let a = w.new_item(v);
    w.commit(v, std::slice::from_ref(&a), &[])
        .await
        .assert_status(200);

    // Stale base: built on seq 1 while the head is 2.
    let mut stale = w.commit_body(v, &[w.new_item(v)], &[]).0;
    stale["base_seq"] = json!(1);
    let r = w.commit_req(v, &stale).send().await;
    r.assert_error(409, "manifest_conflict");
    assert_eq!(r.json()["error"]["details"]["head_seq"], 2);

    // Revision not stored + 1.
    let mut skip = a.edited();
    skip.revision = 3;
    let r = w.commit(v, &[skip], &[]).await;
    r.assert_error(409, "item_conflict");
    assert_eq!(
        r.json()["error"]["details"]["items"][0]["server_revision"],
        1
    );
    // A new item must start at revision 1.
    let mut fresh = w.new_item(v);
    fresh.revision = 2;
    w.commit(v, &[fresh], &[])
        .await
        .assert_error(409, "item_conflict");

    // Delete, then a put to the tombstone and a second delete.
    w.commit(v, &[], &[a.item_id]).await.assert_status(200);
    w.commit(v, &[a.edited().edited()], &[])
        .await
        .assert_error(409, "item_deleted");
    // (the model no longer has `a`; build the delete body by hand)
    let m = w.vault_manifest(&w.vaults[&v], &w.vaults[&v].items);
    let body =
        json!({ "base_seq": 3, "manifest": b64(m.bytes()), "puts": [], "deletes": [a.item_id] });
    w.commit_req(v, &body)
        .send()
        .await
        .assert_error(409, "item_deleted");
    // Unknown item delete → 404.
    let body = json!({ "base_seq": 3, "manifest": b64(m.bytes()), "puts": [],
                       "deletes": [ItemId::random(&mut OsRng).unwrap()] });
    w.commit_req(v, &body)
        .send()
        .await
        .assert_error(404, "not_found");
}

#[tokio::test]
async fn vault_commit_manifest_checks() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let a = w.new_item(v);
    let b = w.new_item(v);

    // Fork: right seq, another prev_hash.
    let vm = w.vaults[&v].clone();
    let mut items = vm.items.clone();
    items.insert(a.item_id, a.clone());
    let forked = sign_vault_manifest(
        &VaultManifestBody {
            vault_id: v,
            seq: 2,
            prev_hash: [7; 32],
            vault_key_epoch: 1,
            signer_epoch: 1,
            writer_device_id: w.dev.device_id,
            created_at_ms: 0,
            items: entries(&items),
        },
        w.key(),
    )
    .unwrap();
    let body = json!({ "base_seq": 1, "manifest": b64(forked.bytes()), "puts": [a.json()], "deletes": [] });
    let r = w.commit_req(v, &body).send().await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "not_next");

    // Skips a seq.
    let mut skip = forked.body().clone();
    skip.seq = 3;
    skip.prev_hash = *vm.head.hash();
    let m = sign_vault_manifest(&skip, w.key()).unwrap();
    let body =
        json!({ "base_seq": 1, "manifest": b64(m.bytes()), "puts": [a.json()], "deletes": [] });
    w.commit_req(v, &body)
        .send()
        .await
        .assert_error(422, "manifest_invalid");

    // Wrong signer epoch (2 is unknown to the account).
    let mut wrong = forked.body().clone();
    wrong.prev_hash = *vm.head.hash();
    wrong.signer_epoch = 2;
    let m = sign_vault_manifest(&wrong, w.key()).unwrap();
    let body =
        json!({ "base_seq": 1, "manifest": b64(m.bytes()), "puts": [a.json()], "deletes": [] });
    let r = w.commit_req(v, &body).send().await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "unknown_epoch");

    // Signed by another key.
    let other = UserKeyBundle::generate(&mut OsRng).unwrap();
    wrong.signer_epoch = 1;
    let m = sign_vault_manifest(&wrong, other.user_sign_kp()).unwrap();
    let body =
        json!({ "base_seq": 1, "manifest": b64(m.bytes()), "puts": [a.json()], "deletes": [] });
    let r = w.commit_req(v, &body).send().await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "bad_signature");

    // Missing record: the manifest lists b, which isn't put.
    let mut listed = vm.items.clone();
    listed.insert(a.item_id, a.clone());
    listed.insert(b.item_id, b.clone());
    let m = w.vault_manifest(&vm, &listed);
    let body =
        json!({ "base_seq": 1, "manifest": b64(m.bytes()), "puts": [a.json()], "deletes": [] });
    let r = w.commit_req(v, &body).send().await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "item_list");
    // Extra record: b is put but not listed.
    let mut listed = vm.items.clone();
    listed.insert(a.item_id, a.clone());
    let m = w.vault_manifest(&vm, &listed);
    let body = json!({ "base_seq": 1, "manifest": b64(m.bytes()), "puts": [a.json(), b.json()], "deletes": [] });
    let r = w.commit_req(v, &body).send().await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "item_list");
    // A record whose bytes differ from the hash the manifest lists.
    let mut tampered = a.clone();
    tampered.details = rand_vec(552);
    let body = json!({ "base_seq": 1, "manifest": b64(m.bytes()), "puts": [tampered.json()], "deletes": [] });
    w.commit_req(v, &body)
        .send()
        .await
        .assert_error(422, "manifest_invalid");
    // Another vault's manifest.
    let v2 = w.create_vault().await;
    let m2 = w.vault_manifest(&w.vaults[&v2], &w.vaults[&v2].items);
    let body = json!({ "base_seq": 1, "manifest": b64(m2.bytes()), "puts": [], "deletes": [] });
    let r = w.commit_req(v, &body).send().await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "wrong_chain");
    // Garbage.
    let body = json!({ "base_seq": 1, "manifest": b64(b"nope"), "puts": [], "deletes": [] });
    w.commit_req(v, &body)
        .send()
        .await
        .assert_error(422, "manifest_invalid");
    // Nothing was written.
    let j = w.get(&vpath(v, "items?since=0")).await.json();
    assert_eq!(j["head_seq"], 1);
}

#[tokio::test]
async fn vault_commit_limits() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    // Oversize parts.
    let mut big = w.new_item(v);
    big.overview = vec![0; 64 * 1024 + 1];
    w.commit(v, &[big], &[])
        .await
        .assert_error(413, "too_large");
    let mut big = w.new_item(v);
    big.details = vec![0; 1024 * 1024 + 1];
    w.commit(v, &[big], &[])
        .await
        .assert_error(413, "too_large");
    // More than 200 puts.
    let many: Vec<Rec> = (0..201).map(|_| w.new_item(v)).collect();
    w.commit(v, &many, &[]).await.assert_error(413, "too_large");
    // Exactly 200 is fine.
    w.commit(v, &many[..200], &[]).await.assert_status(200);
    // Duplicate item in one commit.
    let a = w.new_item(v);
    let (mut body, _) = w.commit_body(v, std::slice::from_ref(&a), &[]);
    body["puts"] = json!([a.json(), a.json()]);
    w.commit_req(v, &body)
        .send()
        .await
        .assert_error(400, "bad_request");
    // Unknown field.
    let (mut body, _) = w.commit_body(v, std::slice::from_ref(&a), &[]);
    body["extra"] = json!(1);
    w.commit_req(v, &body)
        .send()
        .await
        .assert_error(400, "bad_request");
    // Wrong vault_key_epoch on a record.
    let mut e2 = w.new_item(v);
    e2.epoch = 2;
    let r = w.commit(v, &[e2], &[]).await;
    r.assert_error(422, "manifest_invalid");
    // An attachment that doesn't exist.
    let (mut body, _) = w.commit_body(v, std::slice::from_ref(&a), &[]);
    body["puts"][0]["attachment_ids"] = json!([b64(&rand::<16>())]);
    w.commit_req(v, &body)
        .send()
        .await
        .assert_error(400, "bad_request");
}

/// Review finding 3: an absent `attachment_ids` leaves the item's attachments alone; an explicit list
/// (`[]` included) replaces them; an orphan of a live item can be listed again and waits 7 days in GC.
#[tokio::test]
async fn attachment_ids_absent_means_unchanged() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let x = w.new_item(v);
    let att = pvault_core::encoding::AttachmentId::random(&mut OsRng).unwrap();
    let (ab, vb, ib, now) = (
        *att.as_bytes(),
        *v.as_bytes(),
        *x.item_id.as_bytes(),
        w.app.now(),
    );
    w.app.db(move |c| {
        c.execute(
            "INSERT INTO attachments (attachment_id, vault_id, item_id, size, state, received, created_at, completed_at)
             VALUES (?1, ?2, ?3, 100, 'complete', 100, ?4, ?4)",
            rusqlite::params![&ab[..], &vb[..], &ib[..], now],
        )?;
        Ok(())
    });
    let state = |w: &World| -> String {
        w.app.db(move |c| {
            Ok(c.query_row(
                "SELECT state FROM attachments WHERE attachment_id = ?1",
                [&ab[..]],
                |r| r.get(0),
            )?)
        })
    };
    let put = |w: &World, rec: &Rec, ids: Option<Value>| {
        let (mut body, model) = w.commit_body(v, std::slice::from_ref(rec), &[]);
        match ids {
            Some(ids) => body["puts"][0]["attachment_ids"] = ids,
            None => assert!(body["puts"][0].get("attachment_ids").is_none()),
        }
        (body, model)
    };
    // rev 1 lists it → linked.
    let (body, model) = put(&w, &x, Some(json!([att])));
    w.commit_req(v, &body).send().await.assert_status(200);
    w.vaults.insert(v, model);
    assert_eq!(state(&w), "linked");
    // rev 2 without the field (a rotation step, an older client) → unchanged.
    let x2 = x.edited();
    let (body, model) = put(&w, &x2, None);
    w.commit_req(v, &body).send().await.assert_status(200);
    w.vaults.insert(v, model);
    assert_eq!(state(&w), "linked");
    // `null` is not a list.
    let x3 = x2.edited();
    let (body, _) = put(&w, &x3, Some(Value::Null));
    w.commit_req(v, &body).send().await.assert_status(400);
    // rev 3 with `[]` → orphan.
    let (body, model) = put(&w, &x3, Some(json!([])));
    w.commit_req(v, &body).send().await.assert_status(200);
    w.vaults.insert(v, model);
    assert_eq!(state(&w), "orphan");
    // rev 4 lists it again → linked.
    let x4 = x3.edited();
    let (body, model) = put(&w, &x4, Some(json!([att])));
    w.commit_req(v, &body).send().await.assert_status(200);
    w.vaults.insert(v, model);
    assert_eq!(state(&w), "linked");
    // Orphaned again; the item is live, so GC keeps it past 24 h, up to 7 days.
    let x5 = x4.edited();
    let (body, model) = put(&w, &x5, Some(json!([])));
    w.commit_req(v, &body).send().await.assert_status(200);
    w.vaults.insert(v, model);
    w.app.advance(2 * DAY);
    pvault_server::routes::misc::attachments::gc(w.app.state.clone()).await;
    assert_eq!(state(&w), "orphan");
    w.app.advance(6 * DAY);
    pvault_server::routes::misc::attachments::gc(w.app.state.clone()).await;
    let gone: bool = w.app.db(move |c| {
        Ok(c.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM attachments WHERE attachment_id = ?1)",
            [&ab[..]],
            |r| r.get(0),
        )?)
    });
    assert!(gone);
}

#[tokio::test]
async fn vault_commit_roles_and_access() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    // Web viewer: native_app_required.
    let (_d, web) = w.session(Platform::Web, SessionKind::Web);
    let (body, _) = w.commit_body(v, &[w.new_item(v)], &[]);
    let r = w
        .app
        .req(Method::POST, &vpath(v, "commit"))
        .session(&web)
        .idem(&idem_key())
        .json(&body)
        .send()
        .await;
    r.assert_error(403, "native_app_required");
    // Extension and an unlock session may write.
    let (_d, ext) = w.session(Platform::Extension, SessionKind::Mp);
    let (body, model) = w.commit_body(v, &[w.new_item(v)], &[]);
    w.app
        .req(Method::POST, &vpath(v, "commit"))
        .session(&ext)
        .idem(&idem_key())
        .json(&body)
        .send()
        .await
        .assert_status(200);
    w.vaults.insert(v, model);
    let (_d, unlock) = w.session(Platform::Ios, SessionKind::Unlock);
    let (body, model) = w.commit_body(v, &[w.new_item(v)], &[]);
    w.app
        .req(Method::POST, &vpath(v, "commit"))
        .session(&unlock)
        .idem(&idem_key())
        .json(&body)
        .send()
        .await
        .assert_status(200);
    w.vaults.insert(v, model);
    // A read-only member can't.
    let (vid, aid) = (v, w.acct.account_id);
    w.app.db(move |c| {
        c.execute(
            "UPDATE vault_grants SET role = 'read' WHERE vault_id = ?1 AND account_id = ?2",
            rusqlite::params![&vid.as_bytes()[..], &aid.as_bytes()[..]],
        )?;
        Ok(())
    });
    let r = w.commit(v, &[w.new_item(v)], &[]).await;
    r.assert_error(403, "forbidden");
    // Another account's vault (or an unknown id) is 404, for writes and reads.
    let other = World::new().await;
    let (body, _) = w.commit_body(v, &[w.new_item(v)], &[]);
    other
        .app
        .req(Method::POST, &vpath(v, "commit"))
        .session(&other.s)
        .idem(&idem_key())
        .json(&body)
        .send()
        .await
        .assert_error(404, "not_found");
    let unknown = VaultId::random(&mut OsRng).unwrap();
    w.get(&vpath(unknown, "items"))
        .await
        .assert_error(404, "not_found");
    w.get(&vpath(unknown, "manifests"))
        .await
        .assert_error(404, "not_found");
}

#[tokio::test]
async fn vault_commit_idempotent_replay() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let (body, model) = w.commit_body(v, &[w.new_item(v)], &[]);
    let key = idem_key();
    let send = |b: &Value| {
        w.app
            .req(Method::POST, &vpath(v, "commit"))
            .session(&w.s)
            .idem(&key)
            .json(b)
            .send()
    };
    let r1 = send(&body).await;
    r1.assert_status(200);
    let r2 = send(&body).await;
    r2.assert_status(200);
    assert_eq!(r1.body, r2.body);
    assert_eq!(r2.headers["pvault-idempotent-replay"], "1");
    w.vaults.insert(v, model);
    let j = w.get(&vpath(v, "manifests?after=0")).await.json();
    assert_eq!(j["manifests"].as_array().unwrap().len(), 2);
    // Same key, different body.
    let (other, _) = w.commit_body(v, &[w.new_item(v)], &[]);
    send(&other).await.assert_error(422, "idempotency_mismatch");
    // No key at all.
    w.app
        .req(Method::POST, &vpath(v, "commit"))
        .session(&w.s)
        .json(&other)
        .send()
        .await
        .assert_error(400, "bad_request");
    // Without a key a replay of the same body is a stale base.
    let k2 = idem_key();
    let first = w
        .app
        .req(Method::POST, &vpath(v, "commit"))
        .session(&w.s)
        .idem(&k2)
        .json(&other)
        .send()
        .await;
    first.assert_status(200);
    w.app
        .req(Method::POST, &vpath(v, "commit"))
        .session(&w.s)
        .idem(&idem_key())
        .json(&other)
        .send()
        .await
        .assert_error(409, "manifest_conflict");
}

// --- account/commit (row 27) ------------------------------------------------------------------------

#[tokio::test]
async fn account_commit_vault_create_and_delete() {
    let mut w = World::new().await;
    // A create without its vault_settings item.
    let (body, _) = w.create_vault_body(false);
    let r = w
        .post("/v1/account/commit", &body, OpCode::AccountCommit)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "vault_settings");
    // Missing idempotency key / device-op signature.
    let (body, _) = w.create_vault_body(true);
    w.app
        .req(Method::POST, "/v1/account/commit")
        .session(&w.s)
        .json(&body)
        .device_op(
            &w.dev,
            w.acct.account_id,
            OpCode::AccountCommit,
            OpTarget::None,
        )
        .send()
        .await
        .assert_error(400, "bad_request");
    w.app
        .req(Method::POST, "/v1/account/commit")
        .session(&w.s)
        .idem(&idem_key())
        .json(&body)
        .send()
        .await
        .assert_error(401, "signature_invalid");
    // Extension: native only.
    let (ed, es) = w.session(Platform::Extension, SessionKind::Mp);
    w.app
        .req(Method::POST, "/v1/account/commit")
        .session(&es)
        .idem(&idem_key())
        .json(&body)
        .device_op(
            &ed,
            w.acct.account_id,
            OpCode::AccountCommit,
            OpTarget::None,
        )
        .send()
        .await
        .assert_error(403, "native_app_required");

    let v = w.create_vault().await;
    let v2 = w.create_vault().await;
    // Stale base.
    let (body, _) = w.create_vault_body(true);
    let mut stale = body.clone();
    stale["base_seq"] = json!(1);
    w.post("/v1/account/commit", &stale, OpCode::AccountCommit)
        .send()
        .await
        .assert_error(409, "manifest_conflict");
    // Grant hash that doesn't match the uploaded grant.
    let mut bad_grant = body.clone();
    bad_grant["vault_creates"][0]["grant"] = json!(b64(&rand_vec(1168)));
    let r = w
        .post("/v1/account/commit", &bad_grant, OpCode::AccountCommit)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "grant_hash");
    // A manifest that drops a vault without deleting it.
    let mut body = w.next_body();
    body.vaults.retain(|e| e.vault_id != v2);
    let m = w.sign(&body);
    let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) });
    let r = w
        .post("/v1/account/commit", &req, OpCode::AccountCommit)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "vault_list");
    // Bundle hash that isn't the stored blob's.
    let mut body = w.next_body();
    body.bundle_kek_hash = [1; 32];
    let m = sign_account_manifest(
        &body,
        w.key(),
        &BundleBlobs {
            bundle_kek: &[0; 105],
            bundle_recovery: &w.blobs().1,
        },
    );
    assert!(m.is_err(), "the core refuses to sign mismatching blobs");
    // Kind 0x01 through account/commit.
    let next = UserKeyBundle::generate(&mut OsRng).unwrap();
    let mut body = w.next_body();
    body.kind = AccountManifestKind::KeyTransition;
    body.user_key_epoch = 2;
    body.recovery_gen = 2;
    body.user_ed25519_pk = next.public_keys().sign.to_bytes();
    for e in &mut body.vaults {
        e.checkpoint = Some(w.vaults[&e.vault_id].head.point());
    }
    let (k, r) = w.blobs();
    let m = sign_key_transition(
        &body,
        next.user_sign_kp(),
        w.key(),
        &BundleBlobs {
            bundle_kek: &k,
            bundle_recovery: &r,
        },
    )
    .unwrap();
    let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) });
    let r = w
        .post("/v1/account/commit", &req, OpCode::AccountCommit)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    // A checkpoint naming a vault manifest that doesn't exist.
    let mut body = w.next_body();
    body.vaults[0].checkpoint = Some(ChainPoint {
        seq: 1,
        hash: [5; 32],
    });
    let m = w.sign(&body);
    let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) });
    let r = w
        .post("/v1/account/commit", &req, OpCode::AccountCommit)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "checkpoint");
    // A checkpoint refresh to a stored head is fine.
    let a = w.new_item(v);
    w.commit(v, &[a], &[]).await.assert_status(200);
    let mut body = w.next_body();
    for e in &mut body.vaults {
        e.checkpoint = Some(w.vaults[&e.vault_id].head.point());
    }
    let m = w.sign(&body);
    let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) });
    w.post("/v1/account/commit", &req, OpCode::AccountCommit)
        .send()
        .await
        .assert_status(200);
    // Delete v2: gone from sync, reads 404, commits 404.
    let mut body = w.next_body();
    body.vaults.retain(|e| e.vault_id != v2);
    let m = w.sign(&body);
    let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()), "vault_deletes": [v2] });
    w.post("/v1/account/commit", &req, OpCode::AccountCommit)
        .send()
        .await
        .assert_status(200);
    let j = w.get("/v1/sync").await.json();
    assert_eq!(j["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(
        j["events"].as_array().unwrap().last().unwrap()["kind"],
        "vault_deleted"
    );
    w.get(&vpath(v2, "items"))
        .await
        .assert_error(404, "not_found");
    // Re-creating a vault with a used id.
    let (mut body, _) = w.create_vault_body(true);
    body["vault_creates"][0]["vault_id"] = json!(v2);
    let r = w
        .post("/v1/account/commit", &body, OpCode::AccountCommit)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    // auth_key on a normal commit is refused.
    let mut body = w.next_body();
    body.created_at_ms += 1;
    let m = w.sign(&body);
    let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()),
                      "auth_key": w.acct.auth_key_b64() });
    w.post("/v1/account/commit", &req, OpCode::AccountCommit)
        .send()
        .await
        .assert_error(400, "bad_request");
}

fn set_restore_pending(app: &TestApp) {
    app.db(|c| {
        meta::set(
            c,
            meta::RESTORE_PENDING,
            br#"{"restored_at":1,"backup_ts":1}"#,
        )
    });
}

impl World {
    fn restore_body(&self) -> Value {
        let mut body = self.next_body();
        body.kind = AccountManifestKind::Restore;
        body.abandoned = Some(ChainPoint {
            seq: body.seq + 10,
            hash: [3; 32],
        });
        for e in &mut body.vaults {
            e.checkpoint = Some(self.vaults[&e.vault_id].head.point());
        }
        let m = self.sign(&body);
        json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()),
                "auth_key": self.acct.auth_key_b64() })
    }
}

#[tokio::test]
async fn restore_commit() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);

    // Without the flag: forbidden (even with the step-up).
    w.app.grant_stepup(&w.s, StepUpPurpose::Restore, None);
    let r = w
        .post(
            "/v1/account/commit",
            &w.restore_body(),
            OpCode::AccountCommit,
        )
        .send()
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(reason(&r), "no_restore_pending");

    set_restore_pending(&w.app);
    // Kind 0x00 and vault commits are refused while the flag is set.
    let mut body = w.next_body();
    body.created_at_ms += 1;
    let m = w.sign(&body);
    let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) });
    let r = w
        .post("/v1/account/commit", &req, OpCode::AccountCommit)
        .send()
        .await;
    r.assert_error(403, "forbidden");
    assert_eq!(reason(&r), "restore_pending");
    let r = w.commit(v, &[w.new_item(v)], &[]).await;
    r.assert_error(403, "forbidden");

    // Restore without the auth_key, with a wrong one, from an unlock session, without the step-up.
    let mut no_ak = w.restore_body();
    no_ak.as_object_mut().unwrap().remove("auth_key");
    w.post("/v1/account/commit", &no_ak, OpCode::AccountCommit)
        .send()
        .await
        .assert_error(400, "bad_request");
    let mut wrong = w.restore_body();
    wrong["auth_key"] = json!(b64(&[9; 32]));
    w.post("/v1/account/commit", &wrong, OpCode::AccountCommit)
        .send()
        .await
        .assert_error(401, "invalid_credentials");
    let (ud, us) = w.session(Platform::Linux, SessionKind::Unlock);
    w.app
        .req(Method::POST, "/v1/account/commit")
        .session(&us)
        .idem(&idem_key())
        .json(&w.restore_body())
        .device_op(
            &ud,
            w.acct.account_id,
            OpCode::AccountCommit,
            OpTarget::None,
        )
        .send()
        .await
        .assert_error(403, "forbidden");
    let w_s2 = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    let r = w
        .app
        .req(Method::POST, "/v1/account/commit")
        .session(&w_s2)
        .idem(&idem_key())
        .json(&w.restore_body())
        .device_op(
            &w.dev,
            w.acct.account_id,
            OpCode::AccountCommit,
            OpTarget::None,
        )
        .send()
        .await;
    r.assert_error(403, "stepup_required");
    assert_eq!(r.json()["error"]["details"]["purpose"], "restore");
    // A checkpoint that isn't the restored head.
    let mut body = w.next_body();
    body.kind = AccountManifestKind::Restore;
    body.abandoned = Some(ChainPoint {
        seq: 9,
        hash: [3; 32],
    });
    for e in &mut body.vaults {
        e.checkpoint = Some(ChainPoint {
            seq: 1,
            hash: *w.vaults[&e.vault_id].head.hash(),
        });
    }
    let m = w.sign(&body);
    let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()),
                      "auth_key": w.acct.auth_key_b64() });
    let r = w
        .post("/v1/account/commit", &req, OpCode::AccountCommit)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");

    // The real restore: accepted, flag cleared, event + push.
    w.app.grant_stepup(&w.s, StepUpPurpose::Restore, None);
    let r = w
        .post(
            "/v1/account/commit",
            &w.restore_body(),
            OpCode::AccountCommit,
        )
        .send()
        .await;
    r.assert_status(200);
    assert!(w.app.db(meta::restore_pending).is_none());
    // The step-up was consumed.
    let s = w.app.db({
        let sid = w.s.session_id;
        move |c| pvault_server::auth::stepup::current(c, &sid)
    });
    assert!(s.is_none());
    // A second restore is refused (flag cleared), and normal writes work again.
    w.app.grant_stepup(&w.s, StepUpPurpose::Restore, None);
    w.post(
        "/v1/account/commit",
        &w.restore_body(),
        OpCode::AccountCommit,
    )
    .send()
    .await
    .assert_error(403, "forbidden");
    w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    let pushes: i64 = w.app.db(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM push_outbox WHERE message LIKE '%restore%'",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(pushes, 1);

    // GET /v1/sync from a device whose HWM is above the restored head: the chain from the restore.
    let head_seq = w.head().body().seq;
    let j = w
        .get(&format!(
            "/v1/sync?account_after={}&account_after_hash={}",
            head_seq + 5,
            b64(&[1; 32])
        ))
        .await
        .json();
    assert_eq!(j["account"]["chain_from_restore"], true);
    let chain = j["account"]["chain"].as_array().unwrap();
    let first = AccountManifest::decode(
        &pvault_core::encoding::decode_b64url(chain[0].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(first.body().kind, AccountManifestKind::Restore);
    // A matching HWM gets just what's after it.
    let j = w
        .get(&format!(
            "/v1/sync?account_after={}&account_after_hash={}",
            head_seq,
            b64(w.head().hash())
        ))
        .await
        .json();
    assert_eq!(j["account"]["chain_from_restore"], false);
    assert!(j["account"]["chain"].as_array().unwrap().is_empty());
    assert!(
        j["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "restore_acknowledged")
    );
}

fn seed_open_recovery(w: &World) {
    let (acct, now) = (*w.acct.account_id.as_bytes(), w.app.now());
    w.app.db(move |c| {
        c.execute(
            "INSERT INTO recoveries (recovery_id, account_id, state, started_at, not_before, claim_until,
                 recovery_gen, device_id, device_name, platform, sign_alg, sign_pk, started_node,
                 started_node_name)
             VALUES (?1, ?2, 'pending', ?3, ?3 + 86400000, ?3 + 172800000,
                 (SELECT recovery_gen FROM accounts WHERE account_id = ?2), ?4, 'thief', 'linux', 1,
                 ?5, 'nodeX', 'somewhere')",
            rusqlite::params![&rand::<16>()[..], &acct[..], now, &rand::<16>()[..], &[7u8; 32][..]],
        )?;
        Ok(())
    });
}

fn open_recoveries(w: &World) -> i64 {
    w.app.db(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM recoveries WHERE state IN ('pending', 'claimed')",
            [],
            |r| r.get(0),
        )?)
    })
}

/// Review findings 2 and 8: when the server first sees `restore_pending` (start-up, then the
/// one-minute job), it ends every session, turns quick unlock off, supersedes an open recovery, and
/// records an audit row, an account event and one Pushover alert, once per flag value. The kind 0x02
/// acknowledgement clears both flags and supersedes a recovery opened meanwhile.
#[tokio::test]
async fn restore_pending_reaction() {
    use pvault_server::routes::sync::restore::{RestoreHandled, on_restore_pending};
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let (d2, s2) = w.session(Platform::Ios, SessionKind::Mp);
    let d2id = d2.device_id;
    w.app
        .db(move |c| pvault_server::db::devices::set_mp_login(c, &d2id, 5, None));
    seed_open_recovery(&w);
    assert_eq!(open_recoveries(&w), 1);
    let now = w.app.now();
    assert_eq!(w.app.db(move |c| on_restore_pending(c, now)), None);

    set_restore_pending(&w.app);
    let r = w.app.db(move |c| on_restore_pending(c, now)).unwrap();
    assert!(r.sessions >= 2, "{r:?}");
    assert_eq!(r.recoveries, 1);
    assert_eq!(open_recoveries(&w), 0);
    let mp_logins: i64 = w.app.db(|c| {
        Ok(c.query_row(
            "SELECT COUNT(*) FROM devices WHERE last_mp_login_at IS NOT NULL",
            [],
            |r| r.get(0),
        )?)
    });
    assert_eq!(mp_logins, 0);
    // Every pre-restore session is over.
    w.get("/v1/sync").await.assert_error(401, "session_ended");
    w.app
        .req(Method::GET, "/v1/sync")
        .session(&s2)
        .send()
        .await
        .assert_error(401, "session_ended");
    // Idempotent: a new session survives the job's next runs.
    w.s = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    assert_eq!(w.app.db(move |c| on_restore_pending(c, now)), None);
    for job in pvault_server::routes::sync::jobs() {
        if job.name == "restore-pending" {
            (job.run)(w.app.state.clone()).await;
        }
    }
    let j = w.get("/v1/sync").await.json();
    assert!(
        j["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "restore_pending" && e["detail"]["backup_ts"] == 1)
    );
    let (pushes, audits): (i64, i64) = w.app.db(|c| {
        Ok((
            c.query_row(
                "SELECT COUNT(*) FROM push_outbox WHERE title LIKE '%restored from backup%'",
                [],
                |r| r.get(0),
            )?,
            c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event = 'restore_pending'",
                [],
                |r| r.get(0),
            )?,
        ))
    });
    assert_eq!((pushes, audits), (1, 1));

    // A recovery started after the restore is superseded by the acknowledgement.
    seed_open_recovery(&w);
    w.app.grant_stepup(&w.s, StepUpPurpose::Restore, None);
    w.post(
        "/v1/account/commit",
        &w.restore_body(),
        OpCode::AccountCommit,
    )
    .send()
    .await
    .assert_status(200);
    assert_eq!(open_recoveries(&w), 0);
    assert!(w.app.db(meta::restore_pending).is_none());
    assert!(w.app.db(|c| meta::get(c, meta::RESTORE_HANDLED)).is_none());
    // A later restore (new flag value) is handled again.
    w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    w.app.db(|c| {
        meta::set(
            c,
            meta::RESTORE_PENDING,
            br#"{"restored_at":2,"backup_ts":2}"#,
        )
    });
    let r = w.app.db(move |c| on_restore_pending(c, now)).unwrap();
    assert_ne!(r, RestoreHandled::default());
}

// --- account/password (row 24) ----------------------------------------------------------------------

impl World {
    fn password_body(&self, kdf: &KdfParams, new_key: &AuthKey, current: &str) -> Value {
        let new_kek = rand_vec(105);
        let mut body = self.next_body();
        body.kdf_params = kdf.to_bytes();
        body.bundle_kek_hash = sha(&new_kek);
        let (_, r) = self.blobs();
        let m = sign_account_manifest(
            &body,
            self.key(),
            &BundleBlobs {
                bundle_kek: &new_kek,
                bundle_recovery: &r,
            },
        )
        .unwrap();
        json!({
            "current_auth_key": current,
            "kdf_params": b64(&kdf.to_bytes()),
            "auth_key": b64(new_key.expose_secret()),
            "bundle_kek": b64(&new_kek),
            "account_manifest": b64(m.bytes()),
        })
    }
}

#[tokio::test]
async fn password_change() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let (other_dev, other_s) = w.session(Platform::Ios, SessionKind::Mp);
    let kdf = KdfParams::default_with_fresh_salt(&mut OsRng).unwrap();
    let new_key = AuthKey::random(&mut OsRng).unwrap();
    let body = w.password_body(&kdf, &new_key, &w.acct.auth_key_b64());

    // No step-up.
    let r = w
        .post("/v1/account/password", &body, OpCode::AccountPassword)
        .send()
        .await;
    r.assert_error(403, "stepup_required");
    assert_eq!(r.json()["error"]["details"]["purpose"], "mp_change");
    // A step-up for another purpose.
    w.app.grant_stepup(&w.s, StepUpPurpose::Policy, None);
    w.post("/v1/account/password", &body, OpCode::AccountPassword)
        .send()
        .await
        .assert_error(403, "stepup_required");
    // An unlock session.
    let (ud, us) = w.session(Platform::Linux, SessionKind::Unlock);
    w.app.grant_stepup(&us, StepUpPurpose::MpChange, None);
    w.app
        .req(Method::POST, "/v1/account/password")
        .session(&us)
        .idem(&idem_key())
        .json(&body)
        .device_op(
            &ud,
            w.acct.account_id,
            OpCode::AccountPassword,
            OpTarget::None,
        )
        .send()
        .await
        .assert_error(403, "forbidden");
    // Wrong current AuthKey (counts as a failure; the step-up survives).
    w.app.grant_stepup(&w.s, StepUpPurpose::MpChange, None);
    let wrong = w.password_body(&kdf, &new_key, &b64(&[1; 32]));
    w.post("/v1/account/password", &wrong, OpCode::AccountPassword)
        .send()
        .await
        .assert_error(401, "invalid_credentials");
    // Below the KDF floor.
    let weak = KdfParams::new(1024, 1, rand());
    let b = w.password_body(&weak, &new_key, &w.acct.auth_key_b64());
    w.post("/v1/account/password", &b, OpCode::AccountPassword)
        .send()
        .await
        .assert_error(422, "kdf_below_floor");
    // Manifest whose kdf_params differ from the body's.
    let mut b = w.password_body(&kdf, &new_key, &w.acct.auth_key_b64());
    b["kdf_params"] = json!(b64(&KdfParams::default_with_fresh_salt(&mut OsRng)
        .unwrap()
        .to_bytes()));
    let r = w
        .post("/v1/account/password", &b, OpCode::AccountPassword)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "kdf_params");
    // Manifest whose bundle hash isn't the uploaded blob's.
    let mut b = w.password_body(&kdf, &new_key, &w.acct.auth_key_b64());
    b["bundle_kek"] = json!(b64(&rand_vec(105)));
    let r = w
        .post("/v1/account/password", &b, OpCode::AccountPassword)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "bundle_kek_hash");
    // Built on an older head.
    let old = w.password_body(&kdf, &new_key, &w.acct.auth_key_b64());
    w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    let mut body = w.next_body();
    body.vaults[0].checkpoint = Some(w.vaults[&v].head.point());
    let m = w.sign(&body);
    w.post(
        "/v1/account/commit",
        &json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) }),
        OpCode::AccountCommit,
    )
    .send()
    .await
    .assert_status(200);
    w.post("/v1/account/password", &old, OpCode::AccountPassword)
        .send()
        .await
        .assert_error(409, "manifest_conflict");

    // Success, then an idempotent replay of the exact request (same key, signature and body).
    let body = w.password_body(&kdf, &new_key, &w.acct.auth_key_b64());
    let bytes = serde_json::to_vec(&body).unwrap();
    let ch = w.app.challenge(
        w.acct.account_id,
        w.dev.device_id,
        pvault_core::device::Purpose::Op,
    );
    let sig = w.dev.sign_op(
        OpCode::AccountPassword,
        ch,
        w.acct.account_id,
        OpTarget::None,
        &bytes,
    );
    let key = idem_key();
    let send = || {
        w.app
            .req(Method::POST, "/v1/account/password")
            .session(&w.s)
            .idem(&key)
            .header("content-type", "application/json")
            .body(bytes.clone())
            .device_op_raw(&ch, &sig)
            .send()
    };
    let r = send().await;
    r.assert_status(200);
    let replay = send().await;
    replay.assert_status(200);
    assert_eq!(replay.body, r.body);
    assert_eq!(replay.headers["pvault-idempotent-replay"], "1");
    assert_eq!(r.json()["head_seq"], w.head().body().seq);
    let id = w.acct.account_id;
    let a = w.app.db(move |c| accounts::get(c, &id)).unwrap();
    assert_eq!(a.kdf_params, kdf.to_bytes());
    verify_auth_hash(&new_key, &a.auth_hash).unwrap();
    assert!(verify_auth_hash(&w.acct.auth_key, &a.auth_hash).is_err());
    // This session continues, the other one ended with mp_changed; quick unlock on others needs the MP.
    w.get("/v1/sync").await.assert_status(200);
    let r = w
        .app
        .req(Method::GET, "/v1/sync")
        .session(&other_s)
        .send()
        .await;
    r.assert_error(401, "session_ended");
    assert_eq!(r.json()["error"]["details"]["reason"], "mp_changed");
    let od = other_dev.device_id;
    let last: Option<i64> = w.app.db(move |c| {
        Ok(c.query_row(
            "SELECT last_mp_login_at FROM devices WHERE device_id = ?1",
            [&od.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(last, None);
    let ev = w.get("/v1/sync?events_after=0").await.json();
    assert!(
        ev["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "mp_changed")
    );
}

// --- account/recovery-kit (row 25) ------------------------------------------------------------------

#[tokio::test]
async fn recovery_kit_regeneration() {
    let w = World::new().await;
    let new_rak = RecoveryAuthKey::random(&mut OsRng).unwrap();
    let make = |gen_bump: u32| {
        let new_rec = rand_vec(105);
        let mut body = w.next_body();
        body.recovery_gen += gen_bump;
        body.bundle_recovery_hash = sha(&new_rec);
        let (k, _) = w.blobs();
        let m = sign_account_manifest(
            &body,
            w.key(),
            &BundleBlobs {
                bundle_kek: &k,
                bundle_recovery: &new_rec,
            },
        )
        .unwrap();
        json!({
            "auth_key": w.acct.auth_key_b64(),
            "recovery_auth_key": b64(new_rak.expose_secret()),
            "bundle_recovery": b64(&new_rec),
            "account_manifest": b64(m.bytes()),
        })
    };
    // An open recovery that the regeneration must supersede.
    let aid = w.acct.account_id;
    let now = w.app.now();
    w.app.db(move |c| {
        c.execute(
            "INSERT INTO recoveries (recovery_id, account_id, state, started_at, not_before, claim_until,
                                     recovery_gen, device_id, device_name, platform, sign_alg, sign_pk,
                                     started_node, started_node_name)
             VALUES (?1, ?2, 'pending', ?3, ?3 + 86400000, ?3 + 345600000, 1, ?4, 'x', 'linux', 1, ?5, 'n', 'n')",
            rusqlite::params![&[5u8; 16][..], &aid.as_bytes()[..], now, &[6u8; 16][..], &[0u8; 32][..]],
        )?;
        Ok(())
    });
    assert_eq!(
        w.get("/v1/sync").await.json()["account"]["recovery"]["state"],
        "pending"
    );

    w.post("/v1/account/recovery-kit", &make(1), OpCode::RecoveryKit)
        .send()
        .await
        .assert_error(403, "stepup_required");
    w.app.grant_stepup(&w.s, StepUpPurpose::KitRegen, None);
    // recovery_gen not bumped / bumped twice.
    for bump in [0, 2] {
        let r = w
            .post("/v1/account/recovery-kit", &make(bump), OpCode::RecoveryKit)
            .send()
            .await;
        r.assert_error(422, "manifest_invalid");
        assert_eq!(reason(&r), "recovery_gen");
    }
    // Web viewer can't.
    let (wd, ws) = w.session(Platform::Web, SessionKind::Web);
    w.app
        .req(Method::POST, "/v1/account/recovery-kit")
        .session(&ws)
        .idem(&idem_key())
        .json(&make(1))
        .device_op(&wd, w.acct.account_id, OpCode::RecoveryKit, OpTarget::None)
        .send()
        .await
        .assert_error(403, "native_app_required");

    let r = w
        .post("/v1/account/recovery-kit", &make(1), OpCode::RecoveryKit)
        .send()
        .await;
    r.assert_status(200);
    let a = w.app.db(move |c| accounts::get(c, &aid)).unwrap();
    assert_eq!(a.recovery_gen, 2);
    verify_recovery_auth_hash(&new_rak, &a.recovery_auth_hash).unwrap();
    let j = w.get("/v1/sync").await.json();
    assert_eq!(j["account"]["recovery"], Value::Null);
    assert_eq!(j["account"]["recovery_gen"], 2);
    let kinds: Vec<_> = j["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].clone())
        .collect();
    assert!(kinds.contains(&json!("recovery_superseded")));
    assert!(kinds.contains(&json!("kit_regenerated")));
    let state: String = w
        .app
        .db(|c| Ok(c.query_row("SELECT state FROM recoveries", [], |r| r.get(0))?));
    assert_eq!(state, "superseded");
}

// --- account/policy (row 26) ------------------------------------------------------------------------

#[tokio::test]
async fn policy_change() {
    let w = World::new().await;
    let body = |v: i64| json!({ "auth_key": w.acct.auth_key_b64(), "mp_max_age_s": v });
    w.app.grant_stepup(&w.s, StepUpPurpose::Policy, None);
    for bad in [3599, 30 * 24 * 3600 + 1] {
        w.post("/v1/account/policy", &body(bad), OpCode::AccountPolicy)
            .send()
            .await
            .assert_error(400, "bad_request");
    }
    let (ud, us) = w.session(Platform::Linux, SessionKind::Unlock);
    w.app.grant_stepup(&us, StepUpPurpose::Policy, None);
    w.app
        .req(Method::POST, "/v1/account/policy")
        .session(&us)
        .idem(&idem_key())
        .json(&body(7200))
        .device_op(
            &ud,
            w.acct.account_id,
            OpCode::AccountPolicy,
            OpTarget::None,
        )
        .send()
        .await
        .assert_error(403, "forbidden");
    w.post(
        "/v1/account/policy",
        &json!({ "auth_key": b64(&[2; 32]), "mp_max_age_s": 7200 }),
        OpCode::AccountPolicy,
    )
    .send()
    .await
    .assert_error(401, "invalid_credentials");
    let r = w
        .post("/v1/account/policy", &body(7200), OpCode::AccountPolicy)
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json(), json!({ "mp_max_age_s": 7200 }));
    // Consumed: a second change needs a new step-up.
    w.post("/v1/account/policy", &body(3600), OpCode::AccountPolicy)
        .send()
        .await
        .assert_error(403, "stepup_required");
    // Open sessions now end 2 h after the device's last MP login.
    let sid = w.s.session_id;
    let abs: i64 = w.app.db(move |c| {
        Ok(c.query_row(
            "SELECT absolute_expires_at FROM sessions WHERE session_id = ?1",
            [&sid.as_bytes()[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(abs, T0 + 7_200_000);
    let j = w.get("/v1/sync").await.json();
    assert_eq!(j["account"]["mp_max_age_s"], 7200);
    assert!(
        j["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "policy_changed")
    );
}

// --- account/rotate-keys (row 28) -------------------------------------------------------------------

impl World {
    /// A user-key rotation body: new keys, new blobs and kit, one vault manifest per vault (every item
    /// re-put at revision + 1), signed by the new key at the new epoch, or by the old key at the old
    /// epoch when `signer_old_key`.
    fn rotation(
        &self,
        next: &UserKeyBundle,
        signer_old_key: bool,
        rak: &RecoveryAuthKey,
    ) -> (Value, BTreeMap<VaultId, VaultModel>) {
        let new_epoch = self.epoch() + 1;
        let (new_kek, new_rec) = (rand_vec(105), rand_vec(105));
        let mut models = BTreeMap::new();
        let mut vaults_json = Vec::new();
        let mut body = self.next_body();
        body.kind = AccountManifestKind::KeyTransition;
        body.user_key_epoch = new_epoch;
        body.recovery_gen += 1;
        *body.user_kem_pk = *next.public_keys().kem.as_bytes();
        body.user_ed25519_pk = next.public_keys().sign.to_bytes();
        body.bundle_kek_hash = sha(&new_kek);
        body.bundle_recovery_hash = sha(&new_rec);
        body.vaults.clear();
        for v in self.vaults.values() {
            let mut m = v.clone();
            // Re-encrypt every item (revision + 1), as a careful client would.
            let puts: Vec<Rec> = v.items.values().map(Rec::edited).collect();
            for p in &puts {
                m.items.insert(p.item_id, p.clone());
            }
            let vb = VaultManifestBody {
                vault_id: v.id,
                seq: v.head.body().seq + 1,
                prev_hash: *v.head.hash(),
                vault_key_epoch: v.epoch,
                signer_epoch: if signer_old_key {
                    self.epoch()
                } else {
                    new_epoch
                },
                writer_device_id: self.dev.device_id,
                created_at_ms: 0,
                items: entries(&m.items),
            };
            let key = if signer_old_key {
                self.key()
            } else {
                next.user_sign_kp()
            };
            m.head = sign_vault_manifest(&vb, key).unwrap();
            m.grant = rand_vec(1168);
            body.vaults.push(AccountVaultEntry {
                vault_id: v.id,
                vault_key_epoch: v.epoch,
                grant_hash: sha(&m.grant),
                checkpoint: Some(m.head.point()),
            });
            vaults_json.push(json!({
                "vault_id": v.id, "base_seq": v.head.body().seq, "manifest": b64(m.head.bytes()),
                "grant": b64(&m.grant), "puts": puts.iter().map(Rec::json).collect::<Vec<_>>(),
            }));
            models.insert(v.id, m);
        }
        body.vaults.sort_by_key(|v| v.vault_id);
        let am = sign_key_transition(
            &body,
            next.user_sign_kp(),
            self.key(),
            &BundleBlobs {
                bundle_kek: &new_kek,
                bundle_recovery: &new_rec,
            },
        )
        .unwrap();
        let req = json!({
            "auth_key": self.acct.auth_key_b64(),
            "base_seq": am.body().seq - 1,
            "account_manifest": b64(am.bytes()),
            "bundle_kek": b64(&new_kek),
            "bundle_recovery": b64(&new_rec),
            "recovery_auth_key": b64(rak.expose_secret()),
            "vaults": vaults_json,
        });
        (req, models)
    }
}

#[tokio::test]
async fn rotate_user_keys() {
    let mut w = World::new().await;
    let v1 = w.create_vault().await;
    let v2 = w.create_vault().await;
    let a = w.new_item(v1);
    w.commit(v1, &[a], &[]).await.assert_status(200);
    let next = UserKeyBundle::generate(&mut OsRng).unwrap();
    let rak = RecoveryAuthKey::random(&mut OsRng).unwrap();

    let (body, rotated_models) = w.rotation(&next, false, &rak);
    w.post("/v1/account/rotate-keys", &body, OpCode::RotateKeys)
        .send()
        .await
        .assert_error(403, "stepup_required");
    w.app.grant_stepup(&w.s, StepUpPurpose::RotateKeys, None);
    // Vault manifests signed with the old epoch key.
    let (old_signed, _) = w.rotation(&next, true, &rak);
    let r = w
        .post("/v1/account/rotate-keys", &old_signed, OpCode::RotateKeys)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "stale_epoch");
    // A vault missing from the rotation.
    let mut missing = body.clone();
    missing["vaults"].as_array_mut().unwrap().remove(1);
    let r = w
        .post("/v1/account/rotate-keys", &missing, OpCode::RotateKeys)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "vault_list");
    // Without the new kit.
    let mut no_kit = body.clone();
    no_kit.as_object_mut().unwrap().remove("recovery_auth_key");
    w.post("/v1/account/rotate-keys", &no_kit, OpCode::RotateKeys)
        .send()
        .await
        .assert_error(400, "bad_request");
    // Stale vault base.
    let mut stale = body.clone();
    stale["vaults"][0]["base_seq"] = json!(0);
    let r = w
        .post("/v1/account/rotate-keys", &stale, OpCode::RotateKeys)
        .send()
        .await;
    r.assert_error(409, "manifest_conflict");

    let r = w
        .post("/v1/account/rotate-keys", &body, OpCode::RotateKeys)
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(r.json()["vaults"].as_array().unwrap().len(), 2);
    w.vaults = rotated_models;
    w.rotated.push(next);

    let aid = w.acct.account_id;
    let acc = w.app.db(move |c| accounts::get(c, &aid)).unwrap();
    assert_eq!(acc.user_key_epoch, 2);
    assert_eq!(acc.recovery_gen, 2);
    assert_eq!(
        acc.user_ed25519_pk,
        w.rotated[0].public_keys().sign.to_bytes()
    );
    verify_recovery_auth_hash(&rak, &acc.recovery_auth_hash).unwrap();
    assert!(w.app.db(move |c| accounts::epoch_key(c, &aid, 2)).is_some());

    // Later commits must be signed with the new epoch; an epoch-1 manifest is stale.
    let mut items = w.vaults[&v2].items.clone();
    let b = w.new_item(v2);
    items.insert(b.item_id, b.clone());
    let old_body = VaultManifestBody {
        vault_id: v2,
        seq: w.vaults[&v2].head.body().seq + 1,
        prev_hash: *w.vaults[&v2].head.hash(),
        vault_key_epoch: 1,
        signer_epoch: 1,
        writer_device_id: w.dev.device_id,
        created_at_ms: 0,
        items: entries(&items),
    };
    let m = sign_vault_manifest(&old_body, w.acct.bundle.user_sign_kp()).unwrap();
    let req = json!({ "base_seq": old_body.seq - 1, "manifest": b64(m.bytes()), "puts": [b.json()], "deletes": [] });
    let r = w.commit_req(v2, &req).send().await;
    r.assert_error(422, "manifest_invalid");
    // The stored head is already signed at epoch 2, so the core reports the decrease first.
    assert_eq!(reason(&r), "epoch_decreased");
    w.commit(v2, &[b], &[]).await.assert_status(200);
    // Account manifests too: the old key can't sign a kind 0x00 any more.
    let mut body = w.next_body();
    body.user_ed25519_pk = w.acct.bundle.public_keys().sign.to_bytes();
    body.user_key_epoch = 1;
    let (k, rr) = w.blobs();
    let m = sign_account_manifest(
        &body,
        w.acct.bundle.user_sign_kp(),
        &BundleBlobs {
            bundle_kek: &k,
            bundle_recovery: &rr,
        },
    )
    .unwrap();
    let r = w
        .post(
            "/v1/account/commit",
            &json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) }),
            OpCode::AccountCommit,
        )
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "stale_epoch");
    // A new vault is signed at epoch 2.
    w.create_vault().await;
}

#[tokio::test]
async fn rotate_vault_key_only() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let a = w.new_item(v);
    w.commit(v, std::slice::from_ref(&a), &[])
        .await
        .assert_status(200);
    w.app.grant_stepup(&w.s, StepUpPurpose::RotateKeys, None);
    let build = |rewrap_all: bool| {
        let old = &w.vaults[&v];
        let mut m = old.clone();
        m.epoch = 2;
        let puts: Vec<Rec> = old
            .items
            .values()
            .filter(|r| rewrap_all || r.item_type != LOGIN)
            .map(|r| {
                let mut q = r.edited();
                q.epoch = 2;
                q
            })
            .collect();
        for p in &puts {
            m.items.insert(p.item_id, p.clone());
        }
        let vb = VaultManifestBody {
            vault_id: v,
            seq: old.head.body().seq + 1,
            prev_hash: *old.head.hash(),
            vault_key_epoch: 2,
            signer_epoch: 1,
            writer_device_id: w.dev.device_id,
            created_at_ms: 0,
            items: entries(&m.items),
        };
        m.head = sign_vault_manifest(&vb, w.key()).unwrap();
        m.grant = rand_vec(1168);
        let mut body = w.next_body();
        body.vaults[0].vault_key_epoch = 2;
        body.vaults[0].grant_hash = sha(&m.grant);
        body.vaults[0].checkpoint = Some(m.head.point());
        let am = w.sign(&body);
        json!({
            "auth_key": w.acct.auth_key_b64(),
            "base_seq": am.body().seq - 1,
            "account_manifest": b64(am.bytes()),
            "vaults": [{ "vault_id": v, "base_seq": old.head.body().seq, "manifest": b64(m.head.bytes()),
                         "grant": b64(&m.grant), "puts": puts.iter().map(Rec::json).collect::<Vec<_>>() }],
        })
    };
    let r = w
        .post("/v1/account/rotate-keys", &build(false), OpCode::RotateKeys)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "items_not_rewrapped");
    // Bundles on a vault-key-only rotation are refused.
    let mut with_kit = build(true);
    with_kit["bundle_kek"] = json!(b64(&rand_vec(105)));
    w.post("/v1/account/rotate-keys", &with_kit, OpCode::RotateKeys)
        .send()
        .await
        .assert_error(400, "bad_request");
    w.post("/v1/account/rotate-keys", &build(true), OpCode::RotateKeys)
        .send()
        .await
        .assert_status(200);
    let j = w.get("/v1/sync").await.json();
    assert_eq!(j["vaults"][0]["vault_key_epoch"], 2);
    assert_eq!(j["account"]["user_key_epoch"], 1);
    let items = w.get(&vpath(v, "items")).await.json();
    assert!(
        items["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["vault_key_epoch"] == 2)
    );
}

impl World {
    /// A kind 0x00 vault-key rotation of `v` to `epoch`: every item re-put at revision + 1 and
    /// `epoch`, a new grant, the account entry moved to it. Returns the body and the vault model.
    fn vault_key_rotation(&self, v: VaultId, epoch: u32) -> (Value, VaultModel) {
        let old = &self.vaults[&v];
        let mut m = old.clone();
        m.epoch = epoch;
        let puts: Vec<Rec> = old
            .items
            .values()
            .map(|r| {
                let mut q = r.edited();
                q.epoch = epoch;
                q
            })
            .collect();
        for p in &puts {
            m.items.insert(p.item_id, p.clone());
        }
        let vb = VaultManifestBody {
            vault_id: v,
            seq: old.head.body().seq + 1,
            prev_hash: *old.head.hash(),
            vault_key_epoch: epoch,
            signer_epoch: self.epoch(),
            writer_device_id: self.dev.device_id,
            created_at_ms: 0,
            items: entries(&m.items),
        };
        m.head = sign_vault_manifest(&vb, self.key()).unwrap();
        m.grant = rand_vec(1168);
        let mut body = self.next_body();
        let e = body.vaults.iter_mut().find(|e| e.vault_id == v).unwrap();
        e.vault_key_epoch = epoch;
        e.grant_hash = sha(&m.grant);
        e.checkpoint = Some(m.head.point());
        let am = self.sign(&body);
        let req = json!({
            "auth_key": self.acct.auth_key_b64(),
            "base_seq": am.body().seq - 1,
            "account_manifest": b64(am.bytes()),
            "vaults": [{ "vault_id": v, "base_seq": old.head.body().seq, "manifest": b64(m.head.bytes()),
                         "grant": b64(&m.grant), "puts": puts.iter().map(Rec::json).collect::<Vec<_>>() }],
        });
        (req, m)
    }
}

/// crypto §9 / api.md §4.15: a vault-key rotation moves the epoch by exactly one; skips, downgrades
/// and replays are refused, and writers still on the old epoch are refused once it moved.
#[tokio::test]
async fn rotate_vault_key_epoch_rules() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let a = w.new_item(v);
    w.commit(v, std::slice::from_ref(&a), &[])
        .await
        .assert_status(200);
    w.app.grant_stepup(&w.s, StepUpPurpose::RotateKeys, None);

    // Skip: current + 2.
    let (skip, _) = w.vault_key_rotation(v, 3);
    let r = w
        .post("/v1/account/rotate-keys", &skip, OpCode::RotateKeys)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "vault_key_epoch");

    // The real rotation to 2.
    let (ok, model) = w.vault_key_rotation(v, 2);
    w.post("/v1/account/rotate-keys", &ok, OpCode::RotateKeys)
        .send()
        .await
        .assert_status(200);
    let stale = w.vaults.insert(v, model).unwrap();

    // Replay of the same body (a new request): its bases are gone.
    w.app.grant_stepup(&w.s, StepUpPurpose::RotateKeys, None);
    w.post("/v1/account/rotate-keys", &ok, OpCode::RotateKeys)
        .send()
        .await
        .assert_error(409, "manifest_conflict");

    // Downgrade: back to epoch 1 on the current head.
    let (down, _) = w.vault_key_rotation(v, 1);
    let r = w
        .post("/v1/account/rotate-keys", &down, OpCode::RotateKeys)
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "vault_key_epoch");

    // A writer still on epoch 1, built on the pre-rotation head: the CAS refuses it first.
    let mut old = w.vaults.insert(v, stale).unwrap();
    let b = w.new_item(v);
    w.commit(v, std::slice::from_ref(&b), &[])
        .await
        .assert_error(409, "manifest_conflict");
    // On the current head but at the old epoch (manifest or record): refused.
    old.epoch = 1;
    w.vaults.insert(v, old);
    let r = w.commit(v, std::slice::from_ref(&b), &[]).await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "vault_key_epoch");
    w.vaults.get_mut(&v).unwrap().epoch = 2;
    let r = w.commit(v, std::slice::from_ref(&b), &[]).await;
    r.assert_error(422, "manifest_invalid");
    assert_eq!(reason(&r), "record_vault_key_epoch");
    let mut b2 = b;
    b2.epoch = 2;
    w.commit(v, &[b2], &[]).await.assert_status(200);

    // An ordinary account commit can't move the epoch (grant changes go through rotate-keys).
    let mut body = w.next_body();
    body.vaults[0].vault_key_epoch = 3;
    let am = w.sign(&body);
    let r = w
        .post(
            "/v1/account/commit",
            &json!({ "base_seq": am.body().seq - 1, "account_manifest": b64(am.bytes()) }),
            OpCode::AccountCommit,
        )
        .send()
        .await;
    r.assert_error(422, "manifest_invalid");
}

// --- reads (rows 32–34) -----------------------------------------------------------------------------

#[tokio::test]
async fn sync_reads_for_every_role_and_chain_rules() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let head = w.head();
    // Web viewer, extension, recovery-restricted state: all may read.
    for (p, k) in [
        (Platform::Web, SessionKind::Web),
        (Platform::Extension, SessionKind::Mp),
    ] {
        let (_d, s) = w.session(p, k);
        let r = w.app.req(Method::GET, "/v1/sync").session(&s).send().await;
        r.assert_status(200);
        assert_eq!(r.json()["account"]["bundle_kek"], b64(&w.blobs().0));
        w.app
            .req(Method::GET, &vpath(v, "items"))
            .session(&s)
            .send()
            .await
            .assert_status(200);
    }
    // Chain after seq 1 with the right hash: just seq 2.
    let first = w.app.db({
        let id = w.acct.account_id;
        move |c| manifests::account_at(c, &id, 1)
    });
    let j = w
        .get(&format!(
            "/v1/sync?account_after=1&account_after_hash={}",
            b64(&first.unwrap().hash)
        ))
        .await
        .json();
    assert_eq!(j["account"]["chain"], json!([b64(head.bytes())]));
    // A hash that doesn't match and no restore: from seq 1.
    let j = w
        .get(&format!(
            "/v1/sync?account_after=1&account_after_hash={}",
            b64(&[0; 32])
        ))
        .await
        .json();
    assert_eq!(j["account"]["chain"].as_array().unwrap().len(), 2);
    assert_eq!(j["account"]["chain_from_restore"], false);
    // Bad query values.
    w.get("/v1/sync?account_after=x")
        .await
        .assert_error(400, "bad_request");
    w.get("/v1/sync?account_after_hash=AAAA")
        .await
        .assert_error(400, "bad_request");
    w.get("/v1/sync?nope=1")
        .await
        .assert_error(400, "bad_request");
    // events_after paginates.
    let j = w.get("/v1/sync").await.json();
    let last = j["events"].as_array().unwrap().last().unwrap()["id"]
        .as_i64()
        .unwrap();
    let j = w.get(&format!("/v1/sync?events_after={last}")).await.json();
    assert!(j["events"].as_array().unwrap().is_empty());
    assert_eq!(j["security_key_count"], 0);
    // The last good backup (D123): nothing recorded, then what the backup script recorded.
    assert_eq!(
        j["backup"],
        json!({ "last_ok_ms": null, "last_encrypted_ms": null })
    );
    w.app.db(|c| {
        use pvault_server::db::meta;
        meta::set_ms(c, meta::BACKUP_LAST_OK_MS, 2_000)?;
        meta::set_ms(c, meta::BACKUP_LAST_ENCRYPTED_MS, 1_000)
    });
    let b = w.get("/v1/sync").await.json()["backup"].clone();
    assert_eq!(
        b,
        json!({ "last_ok_ms": 2_000, "last_encrypted_ms": 1_000 })
    );
    assert_eq!(j["server_time"], w.app.now());
    // Unauthenticated.
    w.app
        .req(Method::GET, "/v1/sync")
        .send()
        .await
        .assert_error(401, "unauthenticated");
}

#[tokio::test]
async fn items_paging() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    for _ in 0..3 {
        let puts: Vec<Rec> = (0..200).map(|_| w.new_item(v)).collect();
        w.commit(v, &puts, &[]).await.assert_status(200);
    }
    // 601 items: pages of 500 + 101, in (changed_seq, item_id) order.
    let p1 = w.get(&vpath(v, "items?since=0")).await.json();
    assert_eq!(p1["items"].as_array().unwrap().len(), 500);
    let next = p1["next_page"].as_str().unwrap().to_owned();
    let p2 = w
        .get(&vpath(v, &format!("items?since=0&page={next}")))
        .await
        .json();
    assert_eq!(p2["items"].as_array().unwrap().len(), 101);
    assert!(p2.get("next_page").is_none());
    let mut ids: Vec<Value> = p1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["item_id"].clone())
        .collect();
    ids.extend(
        p2["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["item_id"].clone()),
    );
    ids.sort_by_key(|v| v.to_string());
    ids.dedup();
    assert_eq!(ids.len(), 601);
    // Delta: only the last commit's 200.
    let d = w.get(&vpath(v, "items?since=3")).await.json();
    assert_eq!(d["items"].as_array().unwrap().len(), 200);
    // Bad cursors.
    w.get(&vpath(v, "items?page=AAAA"))
        .await
        .assert_error(400, "bad_request");
    // A cursor above the head (restored server) → full refetch.
    w.get(&vpath(v, "items?since=99"))
        .await
        .assert_error(410, "cursor_expired");
}

/// Review finding 4: `manifests` is paged (≤ 100 per page and a byte budget); the device keeps its
/// `after` and passes `page`; only `after` becomes its recorded HWM; a fresh device verifies the
/// concatenated pages with the core.
#[tokio::test]
async fn manifests_are_paged() {
    use pvault_core::manifest::{VerifierState, verify_account_chain, verify_vault_chain};
    use pvault_server::routes::sync::read::MANIFESTS_PAGE;
    let mut w = World::new().await;
    let v = w.create_vault().await;
    for _ in 0..MANIFESTS_PAGE + 5 {
        w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    }
    let head = w.vaults[&v].head.body().seq;
    let first = w.get(&vpath(v, "manifests?after=0")).await.json();
    let p1 = first["manifests"].as_array().unwrap().clone();
    assert_eq!(p1.len(), MANIFESTS_PAGE);
    let next = first["next_page"].as_str().unwrap().to_owned();
    let second = w
        .get(&vpath(v, &format!("manifests?after=0&page={next}")))
        .await
        .json();
    let p2 = second["manifests"].as_array().unwrap().clone();
    assert_eq!(p1.len() + p2.len(), head as usize);
    assert!(second.get("next_page").is_none());
    // The HWM recorded is `after`, never the page cursor.
    let (dev, vid) = (*w.dev.device_id.as_bytes(), *v.as_bytes());
    let hwm: i64 = w.app.db(move |c| {
        Ok(c.query_row(
            "SELECT after_seq FROM device_vault_hwm WHERE device_id = ?1 AND vault_id = ?2",
            rusqlite::params![&dev[..], &vid[..]],
            |r| r.get(0),
        )?)
    });
    assert_eq!(hwm, 0);
    // A fresh device verifies the whole chain.
    let j = w.get("/v1/sync?account_after=0").await.json();
    let chain: Vec<Vec<u8>> = j["account"]["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| pvault_core::encoding::decode_b64url(x.as_str().unwrap()).unwrap())
        .collect();
    let refs: Vec<&[u8]> = chain.iter().map(|c| &c[..]).collect();
    let ahead =
        pvault_core::encoding::decode_b64url(j["account"]["head"].as_str().unwrap()).unwrap();
    let st = verify_account_chain(&VerifierState::new(w.acct.account_id), &refs, &ahead)
        .unwrap()
        .state;
    let all: Vec<Vec<u8>> = p1
        .iter()
        .chain(p2.iter())
        .map(|x| pvault_core::encoding::decode_b64url(x.as_str().unwrap()).unwrap())
        .collect();
    let srefs: Vec<&[u8]> = all.iter().map(|c| &c[..]).collect();
    verify_vault_chain(
        &st,
        &v,
        &srefs,
        w.vaults[&v].head.bytes(),
        w.app.now() as u64,
    )
    .unwrap();
    // Bad cursors: malformed, or below `after`.
    w.get(&vpath(v, "manifests?after=0&page=AAAA"))
        .await
        .assert_error(400, "bad_request");
    let below = b64(&3i64.to_be_bytes());
    w.get(&vpath(v, &format!("manifests?after=5&page={below}")))
        .await
        .assert_error(400, "bad_request");
    // At or above the head: empty.
    let j = w
        .get(&vpath(v, &format!("manifests?after={head}")))
        .await
        .json();
    assert!(j["manifests"].as_array().unwrap().is_empty());
}

// --- retention (data-model §5.2) --------------------------------------------------------------------

impl World {
    /// A kind 0x00 `account/commit` that only refreshes every vault's checkpoint to its current head
    /// (crypto §5.1 "should refresh").
    async fn refresh_checkpoints(&mut self) {
        let mut body = self.next_body();
        for e in &mut body.vaults {
            e.checkpoint = Some(self.vaults[&e.vault_id].head.point());
        }
        let m = self.sign(&body);
        let req = json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) });
        self.post("/v1/account/commit", &req, OpCode::AccountCommit)
            .send()
            .await
            .assert_status(200);
    }

    fn retention(&self) -> pvault_server::routes::sync::retention::RetentionReport {
        let now = self.app.now();
        self.app
            .db(move |c| pvault_server::routes::sync::retention::run(c, now))
    }
}

#[tokio::test]
async fn retention_prunes_manifests_and_tombstones() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let a = w.new_item(v);
    w.commit(v, std::slice::from_ref(&a), &[])
        .await
        .assert_status(200); // seq 2
    w.commit(v, &[], &[a.item_id]).await.assert_status(200); // seq 3: tombstone
    for _ in 0..57 {
        w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    }
    // head = 60, and the account head's checkpoint moves to it (it would otherwise pin seq 1).
    w.refresh_checkpoints().await;
    // The device's HWM pins seq 5.
    w.get(&vpath(v, "manifests?after=5"))
        .await
        .assert_status(200);
    let r = w.retention();
    assert_eq!(r.manifests, 4); // seqs 1–4
    assert_eq!(r.tombstones, 0);
    w.get(&vpath(v, "manifests?after=4"))
        .await
        .assert_status(200);
    w.get(&vpath(v, "manifests?after=3"))
        .await
        .assert_error(410, "cursor_expired");

    // 181 days later the tombstone is due. The device is still seen (this session), so its last
    // recorded HWM (5) still pins the chain, although its HWM row itself is 181 days old.
    w.app.advance(181 * DAY);
    let s = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    w.s = s;
    w.get("/v1/sync").await.assert_status(200);
    let r = w.retention();
    assert_eq!(r.manifests, 0);
    assert_eq!(r.tombstones, 1);
    // The device moves its HWM to 10: seqs 5–9 go.
    let j = w.get(&vpath(v, "manifests?after=10")).await.json();
    assert_eq!(j["manifests"].as_array().unwrap().len(), 50);
    assert_eq!(w.retention().manifests, 5);
    w.get(&vpath(v, "manifests?after=9"))
        .await
        .assert_status(200);
    w.get(&vpath(v, "manifests?after=8"))
        .await
        .assert_error(410, "cursor_expired");
    // A delta from before the purged tombstone is incomplete → 410; from after it, fine.
    w.get(&vpath(v, "items?since=2"))
        .await
        .assert_error(410, "cursor_expired");
    w.get(&vpath(v, "items?since=3")).await.assert_status(200);
    w.get(&vpath(v, "items?since=0")).await.assert_status(200);
    // A revoked device's HWM doesn't pin anything.
    let (rd, rs) = w.session(Platform::Ios, SessionKind::Mp);
    w.app
        .req(Method::GET, &vpath(v, "manifests?after=10"))
        .session(&rs)
        .send()
        .await
        .assert_status(200);
    for _ in 0..3 {
        w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    }
    // The owner's device moved on; only the soon-revoked device still pins seq 10.
    w.get(&vpath(v, "manifests?after=13"))
        .await
        .assert_status(200);
    let rid = rd.device_id;
    let now = w.app.now();
    assert_eq!(w.retention().manifests, 0);
    w.app.db(move |c| {
        pvault_server::db::devices::revoke(
            c,
            &rid,
            now,
            None,
            pvault_server::db::devices::RevokeReason::User,
        )
    });
    // Now the owner's HWM (13) is the pin: seqs 10–12 go.
    assert_eq!(w.retention().manifests, 3);
}

/// Review finding 1 (HIGH): retention never prunes below the vault's checkpoint in the account head,
/// so a device with no vault HWM (fresh enrolment, recovery, re-enrolment) can always verify the
/// vault through the core, from seq 1 or from that checkpoint.
#[tokio::test]
async fn retention_keeps_the_chain_from_the_head_checkpoint() {
    use pvault_core::manifest::{VerifierState, verify_account_chain, verify_vault_chain};
    let mut w = World::new().await;
    let v = w.create_vault().await;
    for _ in 0..60 {
        w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    }
    let head_seq = w.vaults[&v].head.body().seq;
    assert_eq!(head_seq, 61);
    // The owner's only device keeps up (its HWM pin sits just below the head).
    w.get(&vpath(v, &format!("manifests?after={}", head_seq - 1)))
        .await
        .assert_status(200);

    // A fresh device: verify the account chain from seq 1, then the vault from what the server keeps.
    async fn fresh_device_verifies(w: &World, v: VaultId) -> u64 {
        let j = w.get("/v1/sync?account_after=0").await.json();
        let chain: Vec<Vec<u8>> = j["account"]["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| pvault_core::encoding::decode_b64url(x.as_str().unwrap()).unwrap())
            .collect();
        let refs: Vec<&[u8]> = chain.iter().map(|c| &c[..]).collect();
        let head =
            pvault_core::encoding::decode_b64url(j["account"]["head"].as_str().unwrap()).unwrap();
        let st = verify_account_chain(&VerifierState::new(w.acct.account_id), &refs, &head)
            .expect("account chain")
            .state;
        // No vault HWM: start from the newest checkpoint the verified chain holds (or seq 1).
        let after = st.vaults[&v].checkpoint.map_or(0, |c| c.seq);
        let served: Vec<Vec<u8>> = w
            .get(&vpath(v, &format!("manifests?after={after}")))
            .await
            .json()["manifests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| pvault_core::encoding::decode_b64url(x.as_str().unwrap()).unwrap())
            .collect();
        let srefs: Vec<&[u8]> = served.iter().map(|c| &c[..]).collect();
        let vhead = w.vaults[&v].head.bytes().to_vec();
        let out = verify_vault_chain(&st, &v, &srefs, &vhead, w.app.now() as u64)
            .expect("fresh device verifies the retained vault chain");
        assert_eq!(out.head.body().seq, w.vaults[&v].head.body().seq);
        after
    }

    // The head's checkpoint is still seq 1 (no account write refreshed it): nothing is pruned.
    assert_eq!(
        w.head().body().vault(&v).unwrap().checkpoint.unwrap().seq,
        1
    );
    let r = w.retention();
    assert_eq!(r.manifests, 0);
    assert_eq!(r.no_checkpoint, 0);
    assert_eq!(fresh_device_verifies(&w, v).await, 1);

    // A checkpoint refresh at seq 61, then 30 more commits: retention keeps everything from 61 on
    // that the pins allow (head − 49 = 42 would be the old bound; the checkpoint 61 is above it).
    w.refresh_checkpoints().await;
    for _ in 0..30 {
        w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    }
    w.get(&vpath(v, "manifests?after=90"))
        .await
        .assert_status(200);
    let r = w.retention();
    assert_eq!(r.manifests, 41); // seqs 1–41: keep the last 50 (42–91)
    assert_eq!(fresh_device_verifies(&w, v).await, 61);

    // Another refresh at 91 and 60 more commits: the old bound (head − 49 = 102) would cut the chain
    // above the checkpoint; now everything from the checkpoint (91) on stays.
    w.refresh_checkpoints().await;
    for _ in 0..60 {
        w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    }
    let head_seq = w.vaults[&v].head.body().seq;
    w.get(&vpath(v, &format!("manifests?after={}", head_seq - 1)))
        .await
        .assert_status(200);
    let r = w.retention();
    assert_eq!(r.manifests, 91 - 42); // seqs 42–90
    w.get(&vpath(v, "manifests?after=90"))
        .await
        .assert_status(200);
    w.get(&vpath(v, "manifests?after=89"))
        .await
        .assert_error(410, "cursor_expired");
    assert_eq!(fresh_device_verifies(&w, v).await, 91);

    // A vault whose checkpoint is absent from the head is never pruned.
    let v2 = w.create_vault().await;
    let mut body = w.next_body();
    for e in &mut body.vaults {
        e.checkpoint = (e.vault_id != v2).then(|| w.vaults[&e.vault_id].head.point());
    }
    let m = w.sign(&body);
    w.post(
        "/v1/account/commit",
        &json!({ "base_seq": m.body().seq - 1, "account_manifest": b64(m.bytes()) }),
        OpCode::AccountCommit,
    )
    .send()
    .await
    .assert_status(200);
    for _ in 0..55 {
        w.commit(v2, &[w.new_item(v2)], &[])
            .await
            .assert_status(200);
    }
    let r = w.retention();
    assert_eq!(r.no_checkpoint, 1);
    assert_eq!(r.manifests, 0);
    w.get(&vpath(v2, "manifests?after=0"))
        .await
        .assert_status(200);
}

/// Review finding 5: a device's HWM pin follows the device (`devices.last_seen_at`), not only its last
/// `manifests?after=` call, and lasts 190 days, ten more than the device's own 180-day window.
#[tokio::test]
async fn retention_pin_follows_the_device_with_a_margin() {
    let mut w = World::new().await;
    let v = w.create_vault().await;
    for _ in 0..59 {
        w.commit(v, &[w.new_item(v)], &[]).await.assert_status(200);
    }
    w.refresh_checkpoints().await; // checkpoint = head 60
    // A second device reads manifests once (HWM 3), then only syncs without reading manifests.
    let (d2, s2) = w.session(Platform::Ios, SessionKind::Mp);
    w.app
        .req(Method::GET, &vpath(v, "manifests?after=3"))
        .session(&s2)
        .send()
        .await
        .assert_status(200);
    w.get(&vpath(v, "manifests?after=59"))
        .await
        .assert_status(200);
    assert_eq!(w.retention().manifests, 2); // seqs 1–2
    // 185 days on, device 2 has kept syncing (its HWM row is 185 days old): still pinned.
    w.app.advance(185 * DAY);
    let s2 = w.app.login(&w.acct, &d2, SessionKind::Mp, &PHONE);
    w.app.advance(61_000); // the session's first request after a minute updates `last_seen_at`
    w.app
        .req(Method::GET, "/v1/sync")
        .session(&s2)
        .send()
        .await
        .assert_status(200);
    w.s = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    w.get(&vpath(v, "manifests?after=59"))
        .await
        .assert_status(200);
    assert_eq!(w.retention().manifests, 0);
    // Device 2 then goes silent. 185 days later (inside 190) it still pins…
    w.app.advance(185 * DAY);
    w.s = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    w.get(&vpath(v, "manifests?after=59"))
        .await
        .assert_status(200);
    assert_eq!(w.retention().manifests, 0);
    // …and after 191 days it doesn't: keep the last 50 (11–60), and its HWM row is dropped.
    w.app.advance(6 * DAY);
    w.s = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    w.get(&vpath(v, "manifests?after=59"))
        .await
        .assert_status(200);
    assert_eq!(w.retention().manifests, 8);
    let rows: i64 = w
        .app
        .db(|c| Ok(c.query_row("SELECT COUNT(*) FROM device_vault_hwm", [], |r| r.get(0))?));
    assert_eq!(rows, 1);
}

#[tokio::test]
async fn job_is_registered() {
    let jobs = pvault_server::routes::sync::jobs();
    let names: Vec<_> = jobs.iter().map(|j| j.name).collect();
    assert_eq!(names, ["sync-retention", "restore-pending"]);
    let app = TestApp::new().await;
    for j in &jobs {
        (j.run)(app.state.clone()).await;
    }
}

/// Keyless `policy` claim finished by the `vault_settings` write (api.md §19.1 row 26, orchestrator
/// decision 2026-11-25): the commit declares `action_id` + `params_hash`; the server compares the
/// declared hash with the action's (it can't see the record) and consumes the action.
#[tokio::test]
async fn policy_claim_on_the_vault_settings_write() {
    use pvault_server::db::actions::{self, ActionRow, Kind, State};
    let mut w = World::new().await;
    let v = w.create_vault().await;
    let now = w.app.now();
    let hash = [0x5A; 32];
    let action_id: [u8; 16] = OsRng.array::<16>().unwrap();
    let row = ActionRow {
        action_id,
        account_id: w.acct.account_id,
        kind: Kind::Policy,
        target: None,
        params: Some(json!({ "params_hash": encode_b64url(&hash) })),
        state: State::Ready,
        started_at: now - 2,
        not_before: now - 1,
        claim_until: Some(now + 3_600_000),
        started_by_device: w.dev.device_id,
        started_by_session: w.s.session_id,
        started_peer: "test".into(),
        reminder_sent_at: None,
        ended_at: None,
        ended_by_device: None,
        end_reason: None,
    };
    // A claim kind exists only on a keyless account (finishing one on a keyed account is refused,
    // IP-9 review M1).
    let aid = w.acct.account_id;
    w.app.db(move |c| {
        pvault_server::keyless::set_mode(
            c,
            &aid,
            pvault_server::keyless::Mode::Keyless,
            Some(24 * 3600),
        )?;
        actions::insert(c, &row)
    });
    let state_of = |w: &World| {
        let acct = w.acct.account_id;
        w.app
            .db(move |c| actions::get(c, &acct, &action_id))
            .unwrap()
            .state
    };
    let mut settings = w.vaults[&v]
        .items
        .values()
        .find(|r| r.item_type == VAULT_SETTINGS)
        .unwrap()
        .clone();
    settings.revision += 1;
    let with = |w: &World, puts: &[Rec], h: Option<&[u8; 32]>, id: Option<&[u8; 16]>| {
        let (mut body, model) = w.commit_body(v, puts, &[]);
        if let Some(id) = id {
            body["action_id"] = json!(encode_b64url(id));
        }
        if let Some(h) = h {
            body["params_hash"] = json!(encode_b64url(h));
        }
        (body, model)
    };
    // action_id without params_hash, and on a commit that doesn't write vault_settings: 400.
    let (b, _) = with(&w, &[settings.clone()], None, Some(&action_id));
    w.commit_req(v, &b)
        .send()
        .await
        .assert_error(400, "bad_request");
    let (b, _) = with(&w, &[w.new_item(v)], Some(&hash), Some(&action_id));
    w.commit_req(v, &b)
        .send()
        .await
        .assert_error(400, "bad_request");
    // A different declared hash: 409, the action stays ready.
    let (b, _) = with(&w, &[settings.clone()], Some(&[0x11; 32]), Some(&action_id));
    w.commit_req(v, &b)
        .send()
        .await
        .assert_error(409, "action_params_mismatch");
    assert_eq!(state_of(&w), State::Ready);
    // An unknown action: 404.
    let (b, _) = with(&w, &[settings.clone()], Some(&hash), Some(&[9; 16]));
    w.commit_req(v, &b)
        .send()
        .await
        .assert_error(404, "not_found");
    // The matching write: accepted, the action finished, and it can't be used twice.
    let (b, model) = with(&w, &[settings.clone()], Some(&hash), Some(&action_id));
    w.commit_req(v, &b).send().await.assert_status(200);
    w.vaults.insert(v, model);
    assert_eq!(state_of(&w), State::Finished);
    settings.revision += 1;
    let (b, _) = with(&w, &[settings.clone()], Some(&hash), Some(&action_id));
    w.commit_req(v, &b)
        .send()
        .await
        .assert_error(409, "action_cancelled");
    // A write without action_id is accepted (the server can't tell whether it loosens anything;
    // other devices check `loosened_by_action`).
    w.commit(v, &[settings], &[]).await.assert_status(200);
}
