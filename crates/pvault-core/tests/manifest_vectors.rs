//! crypto.md §13: `manifest.json`, `manifest-epoch.json`, `manifest-restore.json`.
//!
//! Expected values come from `tests/vectors/gen/manifest_gen.py` (Python `cryptography` Ed25519 and
//! `hashlib`, written from the spec). The scenario vectors drive the device-side state machine through
//! a list of steps; every step but the last must succeed, the vector's error applies to the last one,
//! and the state is serialised and reloaded between steps (D31: it is what platforms persist). The
//! expected state pins every persisted field: account HWM, epoch, `recovery_gen`, `epoch_keys`,
//! `transitions`, `last_restore`, the restore notice, and per vault the HWM, `signer_epoch`, checkpoint
//! and `last_verified_ms`.

mod common;

use std::collections::BTreeMap;

use common::{Vector, VectorFile, assert_hex_eq, decode_hex, to_hex};
use pvault_core::encoding::{AccountId, DeviceId, ItemId, VaultId};
use pvault_core::envelope::WRAPPED_ITEM_KEY_LEN;
use pvault_core::kdf::{KDF_PARAMS_LEN, KdfParams, Kek};
use pvault_core::keys::{UserSignKp, XWING_PK_LEN as USER_KEM_PK_LEN};
use pvault_core::manifest::{
    AccountManifest, AccountManifestBody, AccountManifestKind, AccountVaultEntry, BundleBlobs,
    ChainEvent, ChainPoint, HeadKeys, ItemRecordRef, ManifestError, ManualReanchorConfirmation,
    SyncInput, VaultItemEntry, VaultManifest, VaultManifestBody, VaultSyncInput,
    VaultVerifierState, VerifierState, manual_vault_reanchor, prepare_restore, record_hash,
    sign_account_manifest, sign_key_transition, sign_vault_manifest, vault_reanchor_point,
    verify_sync,
};
use pvault_core::secret::SecretArray;
use pvault_core::sig::Ed25519PublicKey;
use serde_json::Value;

// --- JSON helpers -----------------------------------------------------------------------------------

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn hx(v: &Value) -> Vec<u8> {
    decode_hex(s(v), "vector")
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    let b = hx(v);
    b.clone()
        .try_into()
        .unwrap_or_else(|_| panic!("expected {N} bytes, got {}", b.len()))
}

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

fn num32(v: &Value) -> u32 {
    u32::try_from(num(v)).expect("u32")
}

fn point(v: &Value) -> Option<ChainPoint> {
    if v.is_null() {
        None
    } else {
        Some(ChainPoint {
            seq: num(&v["seq"]),
            hash: arr(&v["hash"]),
        })
    }
}

fn vault_id(v: &Value) -> VaultId {
    VaultId::from_bytes(arr(v))
}

fn seed(v: &Value) -> UserSignKp {
    UserSignKp::from_seed(SecretArray::from_array(arr(v)))
}

fn kek(v: &Value) -> Kek {
    Kek::from_secret(SecretArray::from_array(arr(v)))
}

fn account_body(f: &Value) -> AccountManifestBody {
    let kind = match num(&f["kind"]) {
        0 => AccountManifestKind::Normal,
        1 => AccountManifestKind::KeyTransition,
        2 => AccountManifestKind::Restore,
        k => panic!("kind {k}"),
    };
    let kem: [u8; USER_KEM_PK_LEN] = arr(&f["user_kem_pk"]);
    AccountManifestBody {
        kind,
        account_id: AccountId::from_bytes(arr(&f["account_id"])),
        seq: num(&f["seq"]),
        prev_hash: arr(&f["prev_hash"]),
        user_key_epoch: num32(&f["user_key_epoch"]),
        recovery_gen: num32(&f["recovery_gen"]),
        kdf_params: arr::<KDF_PARAMS_LEN>(&f["kdf_params"]),
        user_kem_pk: Box::new(kem),
        user_ed25519_pk: arr(&f["user_ed25519_pk"]),
        bundle_kek_hash: arr(&f["bundle_kek_hash"]),
        bundle_recovery_hash: arr(&f["bundle_recovery_hash"]),
        writer_device_id: DeviceId::from_bytes(arr(&f["writer_device_id"])),
        created_at_ms: num(&f["created_at_ms"]),
        abandoned: point(&f["abandoned"]),
        vaults: f["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| AccountVaultEntry {
                vault_id: vault_id(&v["vault_id"]),
                vault_key_epoch: num32(&v["vault_key_epoch"]),
                grant_hash: arr(&v["grant_hash"]),
                checkpoint: point(&v["checkpoint"]),
            })
            .collect(),
    }
}

fn vault_body(f: &Value) -> VaultManifestBody {
    VaultManifestBody {
        vault_id: vault_id(&f["vault_id"]),
        seq: num(&f["seq"]),
        prev_hash: arr(&f["prev_hash"]),
        vault_key_epoch: num32(&f["vault_key_epoch"]),
        signer_epoch: num32(&f["signer_epoch"]),
        writer_device_id: DeviceId::from_bytes(arr(&f["writer_device_id"])),
        created_at_ms: num(&f["created_at_ms"]),
        items: f["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| VaultItemEntry {
                item_id: ItemId::from_bytes(arr(&i["item_id"])),
                revision: num(&i["revision"]),
                record_hash: arr(&i["record_hash"]),
            })
            .collect(),
    }
}

/// An item record with owned bytes.
struct Rec {
    vault_id: VaultId,
    item_id: ItemId,
    item_type: u16,
    revision: u64,
    vault_key_epoch: u32,
    wik: [u8; WRAPPED_ITEM_KEY_LEN],
    overview: Vec<u8>,
    details: Vec<u8>,
}

impl Rec {
    fn from_json(r: &Value) -> Self {
        Self {
            vault_id: vault_id(&r["vault_id"]),
            item_id: ItemId::from_bytes(arr(&r["item_id"])),
            item_type: u16::try_from(num(&r["item_type"])).unwrap(),
            revision: num(&r["revision"]),
            vault_key_epoch: num32(&r["vault_key_epoch"]),
            wik: arr(&r["wrapped_item_key"]),
            overview: hx(&r["overview"]),
            details: hx(&r["details"]),
        }
    }

    fn as_ref(&self) -> ItemRecordRef<'_> {
        ItemRecordRef {
            vault_id: self.vault_id,
            item_id: self.item_id,
            item_type: self.item_type,
            revision: self.revision,
            vault_key_epoch: self.vault_key_epoch,
            wrapped_item_key: &self.wik,
            overview: &self.overview,
            details: &self.details,
        }
    }
}

// --- sync steps -------------------------------------------------------------------------------------

struct OwnedVault {
    vault_id: VaultId,
    grant: Vec<u8>,
    chain: Vec<Vec<u8>>,
    head: Vec<u8>,
    records: Vec<Rec>,
}

struct OwnedSync {
    chain: Vec<Vec<u8>>,
    head: Vec<u8>,
    bundle_kek: Vec<u8>,
    bundle_recovery: Vec<u8>,
    ed_pk: Ed25519PublicKey,
    kem_pk: Box<[u8; USER_KEM_PK_LEN]>,
    kdf: Option<KdfParams>,
    vaults: Vec<OwnedVault>,
    now_ms: u64,
}

fn last_or(v: &Value, key: &str, chain: &[Vec<u8>]) -> Vec<u8> {
    match v.get(key) {
        Some(h) if !h.is_null() => hx(h),
        _ => chain.last().cloned().expect("no head and an empty chain"),
    }
}

impl OwnedSync {
    fn from_json(step: &Value) -> Self {
        let chain: Vec<Vec<u8>> = step["account_chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(hx)
            .collect();
        let head = last_or(step, "account_head", &chain);
        let kem_pk = match step.get("user_kem_pk") {
            Some(k) => Box::new(arr(k)),
            // Omitted = the head's own key (vector-format convenience, see the generator). A head
            // that doesn't decode fails verification before the key is compared.
            None => AccountManifest::decode(&head)
                .map(|m| m.body().user_kem_pk.clone())
                .unwrap_or_else(|_| Box::new([0; USER_KEM_PK_LEN])),
        };
        let vaults = step["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                let chain: Vec<Vec<u8>> = v["chain"].as_array().unwrap().iter().map(hx).collect();
                OwnedVault {
                    vault_id: vault_id(&v["vault_id"]),
                    grant: hx(&v["grant"]),
                    head: last_or(v, "head", &chain),
                    chain,
                    records: v["records"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(Rec::from_json)
                        .collect(),
                }
            })
            .collect();
        Self {
            chain,
            head,
            bundle_kek: hx(&step["bundle_kek"]),
            bundle_recovery: hx(&step["bundle_recovery"]),
            ed_pk: Ed25519PublicKey::from_bytes(&arr(&step["user_ed25519_pk"])).unwrap(),
            kem_pk,
            kdf: match &step["kdf_params"] {
                Value::Null => None,
                k => Some(KdfParams::from_bytes(&hx(k)).unwrap()),
            },
            vaults,
            now_ms: num(&step["now_ms"]),
        }
    }

    /// Builds the borrowed input and runs `f` on it.
    fn with_input<T>(&self, f: impl FnOnce(&SyncInput<'_>) -> T) -> T {
        let chain: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
        let vchains: Vec<Vec<&[u8]>> = self
            .vaults
            .iter()
            .map(|v| v.chain.iter().map(Vec::as_slice).collect())
            .collect();
        let vrecs: Vec<Vec<ItemRecordRef<'_>>> = self
            .vaults
            .iter()
            .map(|v| v.records.iter().map(Rec::as_ref).collect())
            .collect();
        let vaults: Vec<VaultSyncInput<'_>> = self
            .vaults
            .iter()
            .enumerate()
            .map(|(i, v)| VaultSyncInput {
                vault_id: v.vault_id,
                grant: &v.grant,
                chain: &vchains[i],
                head: &v.head,
                records: &vrecs[i],
            })
            .collect();
        let input = SyncInput {
            account_chain: &chain,
            account_head: &self.head,
            bundle_kek: &self.bundle_kek,
            bundle_recovery: &self.bundle_recovery,
            public_keys: HeadKeys {
                user_kem_pk: &self.kem_pk,
                user_ed25519_pk: self.ed_pk,
            },
            kdf_params: self.kdf.as_ref(),
            vaults: &vaults,
            now_ms: self.now_ms,
        };
        f(&input)
    }
}

fn event_string(e: &ChainEvent) -> String {
    let reanchor = |kind: &str, r: &pvault_core::manifest::ReanchorEvent| {
        format!(
            "{kind}:{}:{}:{}",
            to_hex(r.vault_id.as_bytes()),
            r.from_seq,
            r.to_seq
        )
    };
    match e {
        ChainEvent::KeyTransition { seq, new_epoch } => format!("key_transition:{seq}:{new_epoch}"),
        ChainEvent::Restore(n) => format!("restore:{}:{}", n.seq, n.regressed),
        ChainEvent::VaultReanchored(r) if r.manual => reanchor("manual_reanchor", r),
        ChainEvent::VaultReanchored(r) => reanchor("reanchor", r),
        ChainEvent::VaultForkSuspect(r) => reanchor("fork_suspect", r),
    }
}

fn opt_num(v: &Value) -> Option<u64> {
    if v.is_null() { None } else { Some(num(v)) }
}

fn opt_num32(v: &Value) -> Option<u32> {
    opt_num(v).map(|n| u32::try_from(n).expect("u32"))
}

fn vault_key(v: &str) -> VaultId {
    VaultId::from_bytes(arr(&Value::String(v.to_owned())))
}

/// `{vault_hex: {"hwm", "signer_epoch", "checkpoint", "last_verified_ms"}}`.
fn vaults_from_json(v: &Value) -> BTreeMap<VaultId, VaultVerifierState> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(id, vs)| {
            (
                vault_key(id),
                VaultVerifierState {
                    hwm: point(&vs["hwm"]),
                    signer_epoch: opt_num32(&vs["signer_epoch"]),
                    checkpoint: point(&vs["checkpoint"]),
                    last_verified_ms: opt_num(&vs["last_verified_ms"]),
                },
            )
        })
        .collect()
}

/// `{epoch: {vault_hex: point}}`.
fn transitions_from_json(v: &Value) -> BTreeMap<u32, BTreeMap<VaultId, ChainPoint>> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(e, t)| {
            let m = t
                .as_object()
                .unwrap()
                .iter()
                .map(|(v, p)| (vault_key(v), point(p).unwrap()))
                .collect();
            (e.parse().unwrap(), m)
        })
        .collect()
}

fn epoch_keys_from_json(v: &Value) -> BTreeMap<u32, [u8; 32]> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(e, k)| (e.parse().unwrap(), arr(k)))
        .collect()
}

fn state_from_json(account_id: AccountId, st: &Value) -> VerifierState {
    let mut out = VerifierState::new(account_id);
    out.account = point(&st["account"]);
    out.current_epoch = Some(num32(&st["current_epoch"]));
    out.recovery_gen = opt_num32(&st["recovery_gen"]);
    out.epoch_keys = epoch_keys_from_json(&st["epoch_keys"]);
    out.transitions = transitions_from_json(&st["transitions"]);
    out.vaults = vaults_from_json(&st["vaults"]);
    out.last_restore = point(&st["last_restore"]);
    out
}

struct Plan {
    restored_seq: u64,
    lost_changes: u64,
    lost_vault_changes: u64,
    body: Vec<u8>,
    manifest: Vec<u8>,
}

struct Ctx {
    state: VerifierState,
    events: Vec<String>,
    plan: Option<Plan>,
}

fn run_step(ctx: &mut Ctx, step: &Value) -> Result<(), ManifestError> {
    match step.get("op").and_then(Value::as_str).unwrap_or("sync") {
        "sync" => {
            let sync = OwnedSync::from_json(step);
            let out = sync.with_input(|input| verify_sync(&ctx.state, input))?;
            ctx.events.extend(out.events.iter().map(event_string));
            ctx.state = out.state;
        }
        "state" => ctx.state = state_from_json(ctx.state.account_id, step),
        "reanchor_point" => {
            let after = vault_reanchor_point(
                &ctx.state,
                &vault_id(&step["vault_id"]),
                num(&step["now_ms"]),
            )?;
            if let Some(want) = step.get("expect_after") {
                assert_eq!(after, num(want), "reanchor point");
            }
        }
        "manual_reanchor" => {
            let confirm = ManualReanchorConfirmation::from_kek_check(
                &kek(&step["session_kek"]),
                &kek(&step["rederived_kek"]),
            )?;
            let (st, ev) = manual_vault_reanchor(
                &ctx.state,
                &vault_id(&step["vault_id"]),
                &hx(&step["head"]),
                &confirm,
                num(&step["now_ms"]),
            )?;
            ctx.events
                .push(event_string(&ChainEvent::VaultReanchored(ev)));
            ctx.state = st;
        }
        "prepare_restore" => {
            let restored = OwnedSync::from_json(&step["restored"]);
            let plan = restored.with_input(|input| prepare_restore(&ctx.state, input))?;
            let body = plan.manifest_body(
                DeviceId::from_bytes(arr(&step["writer_device_id"])),
                num(&step["created_at_ms"]),
                s(&step["confirmation"]),
            )?;
            let signed = sign_account_manifest(
                &body,
                &seed(&step["seed"]),
                &BundleBlobs {
                    bundle_kek: &restored.bundle_kek,
                    bundle_recovery: &restored.bundle_recovery,
                },
            )?;
            ctx.plan = Some(Plan {
                restored_seq: plan.restored_head().body().seq,
                lost_changes: plan.lost_changes(),
                lost_vault_changes: plan.lost_vault_changes(),
                body: body.encode()?,
                manifest: signed.bytes().to_vec(),
            });
        }
        op => panic!("unknown step op {op}"),
    }
    Ok(())
}

fn run_scenario(v: &Vector) {
    let account_id = AccountId::from_bytes(v.input_array("account_id"));
    let steps = v.input_json("steps").as_array().unwrap();
    let mut ctx = Ctx {
        state: VerifierState::new(account_id),
        events: Vec::new(),
        plan: None,
    };
    for (i, step) in steps.iter().enumerate() {
        let before = ctx.state.clone();
        let r = run_step(&mut ctx, step);
        let last = i + 1 == steps.len();
        match (&r, last, v.error.as_deref()) {
            (Ok(()), _, None) | (Ok(()), false, Some(_)) => {}
            (Err(e), true, Some(code)) => {
                assert_eq!(e.code(), code, "{}: step {i}: got {e:?}", v.name);
                assert_eq!(
                    ctx.state, before,
                    "{}: a failed step changed the state",
                    v.name
                );
                return;
            }
            (Err(e), _, _) => panic!("{}: step {i} failed: {e:?} ({})", v.name, e.code()),
            (Ok(()), true, Some(code)) => panic!("{}: expected error {code}, got Ok", v.name),
        }
        // D31: what the platform persists must reload to the same state.
        let json = serde_json::to_string(&ctx.state).unwrap();
        let back: VerifierState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ctx.state, "{}: state serde round trip", v.name);
        ctx.state = back;
    }

    let exp = v.expected_json("account");
    let st = &ctx.state;
    assert_eq!(st.account, point(exp), "{}: account HWM", v.name);
    assert_eq!(
        st.current_epoch,
        Some(num32(v.expected_json("current_epoch"))),
        "{}: current epoch",
        v.name
    );
    assert_eq!(
        st.recovery_gen,
        opt_num32(v.expected_json("recovery_gen")),
        "{}: recovery_gen",
        v.name
    );
    assert_eq!(
        st.epoch_keys,
        epoch_keys_from_json(v.expected_json("epoch_keys")),
        "{}: epoch_keys",
        v.name
    );
    assert_eq!(
        st.transitions,
        transitions_from_json(v.expected_json("transitions")),
        "{}: transitions",
        v.name
    );
    assert_eq!(
        st.last_restore,
        point(v.expected_json("last_restore")),
        "{}: last_restore",
        v.name
    );
    assert_eq!(
        st.vaults,
        vaults_from_json(v.expected_json("vaults")),
        "{}: vault states (HWM, signer_epoch, checkpoint, last_verified_ms)",
        v.name
    );
    match v.expected_json("restore_notice") {
        Value::Null => assert_eq!(st.restore_notice, None, "{}: restore notice", v.name),
        n => {
            let got = st
                .restore_notice
                .unwrap_or_else(|| panic!("{}: no restore notice", v.name));
            assert_eq!(got.seq, num(&n["seq"]), "{}", v.name);
            assert_eq!(
                got.regressed,
                n["regressed"].as_bool().unwrap(),
                "{}",
                v.name
            );
            assert_eq!(
                got.writer_device_id.as_bytes(),
                &arr::<16>(&n["writer_device_id"])
            );
            assert_eq!(got.created_at_ms, num(&n["created_at_ms"]), "{}", v.name);
        }
    }
    let events: Vec<String> = v
        .expected_json("events")
        .as_array()
        .unwrap()
        .iter()
        .map(|e| s(e).to_owned())
        .collect();
    assert_eq!(ctx.events, events, "{}: events", v.name);
    if v.has_expected("restore_plan") {
        let p = v.expected_json("restore_plan");
        let plan = ctx.plan.as_ref().expect("no plan");
        assert_eq!(plan.restored_seq, num(&p["restored_seq"]), "{}", v.name);
        assert_eq!(plan.lost_changes, num(&p["lost_changes"]), "{}", v.name);
        assert_eq!(
            plan.lost_vault_changes,
            num(&p["lost_vault_changes"]),
            "{}",
            v.name
        );
        assert_hex_eq(&plan.body, s(&p["body"]), &v.name);
        assert_hex_eq(&plan.manifest, s(&p["manifest"]), &v.name);
    }
}

// --- construction vectors ---------------------------------------------------------------------------

/// `(signed body, whole manifest, manifest hash)`.
type Signed = (Vec<u8>, Vec<u8>, [u8; 32]);

fn check_signed(v: &Vector, r: Result<Signed, ManifestError>) {
    match v.error.as_deref() {
        None => {
            let (body, manifest, hash) = r.unwrap_or_else(|e| panic!("{}: {e:?}", v.name));
            assert_hex_eq(&body, v.expected_str("body"), &v.name);
            assert_hex_eq(&manifest, v.expected_str("manifest"), &v.name);
            assert_hex_eq(&hash, v.expected_str("hash"), &v.name);
        }
        Some(code) => {
            let e = r
                .err()
                .unwrap_or_else(|| panic!("{}: expected {code}", v.name));
            assert_eq!(e.code(), code, "{}: {e:?}", v.name);
        }
    }
}

fn run_vector(v: &Vector) {
    match v.input_str("op") {
        "record_hash" => {
            let rec = Rec::from_json(v.input_json("record"));
            let h = record_hash(&rec.as_ref()).unwrap();
            assert_hex_eq(&h, v.expected_str("record_hash"), &v.name);
            // The preimage is in the vector for readers; it must hash to the same value.
            use sha2::Digest;
            let pre: [u8; 32] = sha2::Sha256::digest(v.expected_hex("preimage")).into();
            assert_eq!(pre, h, "{}: preimage", v.name);
        }
        "account_manifest" => {
            let body = account_body(v.input_json("fields"));
            let (kek, rec) = (v.input_hex("bundle_kek"), v.input_hex("bundle_recovery"));
            let r = sign_account_manifest(
                &body,
                &UserSignKp::from_seed(SecretArray::from_array(v.input_array("seed"))),
                &BundleBlobs {
                    bundle_kek: &kek,
                    bundle_recovery: &rec,
                },
            );
            if let Ok(m) = &r {
                let parsed = AccountManifest::decode(m.bytes()).unwrap();
                assert_eq!(parsed.body(), &body, "{}: decode round trip", v.name);
                assert_eq!(parsed.hash(), m.hash());
            }
            check_signed(
                v,
                r.map(|m| (m.signed_body().to_vec(), m.bytes().to_vec(), *m.hash())),
            );
        }
        "key_transition" => {
            let body = account_body(v.input_json("fields"));
            let (kek, rec) = (v.input_hex("bundle_kek"), v.input_hex("bundle_recovery"));
            let r = sign_key_transition(
                &body,
                &UserSignKp::from_seed(SecretArray::from_array(v.input_array("new_seed"))),
                &UserSignKp::from_seed(SecretArray::from_array(v.input_array("prev_seed"))),
                &BundleBlobs {
                    bundle_kek: &kek,
                    bundle_recovery: &rec,
                },
            );
            if let Ok(m) = &r {
                assert_hex_eq(m.sig(), v.expected_str("sig"), &v.name);
                assert_hex_eq(m.sig_prev().unwrap(), v.expected_str("sig_prev"), &v.name);
                assert_eq!(AccountManifest::decode(m.bytes()).unwrap().body(), &body);
            }
            check_signed(
                v,
                r.map(|m| (m.signed_body().to_vec(), m.bytes().to_vec(), *m.hash())),
            );
        }
        "vault_manifest" => {
            let body = vault_body(v.input_json("fields"));
            let seed = UserSignKp::from_seed(SecretArray::from_array(v.input_array("seed")));
            let r = sign_vault_manifest(&body, &seed);
            if let Ok(m) = &r {
                assert_eq!(VaultManifest::decode(m.bytes()).unwrap().body(), &body);
            }
            check_signed(
                v,
                r.map(|m| (m.signed_body().to_vec(), m.bytes().to_vec(), *m.hash())),
            );
        }
        "scenario" => run_scenario(v),
        op => panic!("{}: unknown op {op}", v.name),
    }
}

fn run_file(name: &str, spec: &str) -> VectorFile {
    let file = VectorFile::load(name);
    file.check_header(name, spec);
    for v in &file.vectors {
        run_vector(v);
    }
    file
}

/// Every negative case crypto.md §13 lists for a file must have a vector with that error code.
fn require_codes(file: &VectorFile, codes: &[&str]) {
    for code in codes {
        assert!(
            file.negative().any(|v| v.error.as_deref() == Some(*code)),
            "{}: no vector for {code}",
            file.construction
        );
    }
}

#[test]
fn manifest_json() {
    let f = run_file("manifest", "crypto.md §5.1–§5.3, §5.6");
    require_codes(
        &f,
        &[
            "malformed",
            "rollback",
            "fork",
            "chain_gap",
            "item_missing",
            "item_unlisted",
            "unsorted",
            "duplicate",
            "bundle_hash_mismatch",
            "chain_unavailable",
            "recovery_gen_decreased",
        ],
    );
}

#[test]
fn manifest_epoch_json() {
    let f = run_file("manifest-epoch", "crypto.md §5.4");
    require_codes(
        &f,
        &[
            "bad_prev_signature",
            "bad_signature",
            "stale_epoch",
            "epoch_jump",
            "recovery_gen_not_bumped",
        ],
    );
}

#[test]
fn manifest_restore_json() {
    let f = run_file("manifest-restore", "crypto.md §5.5");
    require_codes(
        &f,
        &[
            "restore_below_hwm",
            "restore_unknown_epoch",
            "restore_replayed",
            "restore_not_needed",
        ],
    );
}
