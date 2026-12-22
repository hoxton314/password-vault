//! Unit tests: strict decoding, `verify_strict` edge cases, state persistence and the helpers. The
//! state machine itself is driven by the §13 vectors in `tests/manifest_vectors.rs`.

use super::*;
use crate::encoding::{AccountId, DeviceId, ItemId, SIG_LEN, VaultId};
use crate::kdf::KDF_PARAMS_LEN;
use crate::keys::{UserSignKp, XWING_PK_LEN as USER_KEM_PK_LEN};
use crate::secret::SecretArray;

const ACCOUNT: AccountId = AccountId::from_bytes([0xa1; 16]);
const DEVICE: DeviceId = DeviceId::from_bytes([0xd1; 16]);
const VAULT: VaultId = VaultId::from_bytes([0x51; 16]);

fn seed(n: u8) -> UserSignKp {
    UserSignKp::from_seed(SecretArray::from_array([n; 32]))
}

fn kek(n: u8) -> crate::kdf::Kek {
    crate::kdf::Kek::from_secret(SecretArray::from_array([n; 32]))
}

/// Device clock of an ordinary sync in these tests (ms since the Unix epoch).
const T_SYNC: u64 = 1_780_000_000_000;
const DAY: u64 = 86_400_000;

const KEK_BLOB: &[u8] = &[0x0b; 105];
const REC_BLOB: &[u8] = &[0x0c; 105];

fn blobs() -> BundleBlobs<'static> {
    BundleBlobs {
        bundle_kek: KEK_BLOB,
        bundle_recovery: REC_BLOB,
    }
}

fn genesis_body() -> AccountManifestBody {
    AccountManifestBody {
        kind: AccountManifestKind::Normal,
        account_id: ACCOUNT,
        seq: 1,
        prev_hash: [0; 32],
        user_key_epoch: 1,
        recovery_gen: 1,
        kdf_params: [0x01; KDF_PARAMS_LEN],
        user_kem_pk: Box::new([0x4b; USER_KEM_PK_LEN]),
        user_ed25519_pk: seed(1).public_key().to_bytes(),
        bundle_kek_hash: sha256(KEK_BLOB),
        bundle_recovery_hash: sha256(REC_BLOB),
        writer_device_id: DEVICE,
        created_at_ms: 1,
        abandoned: None,
        vaults: vec![AccountVaultEntry {
            vault_id: VAULT,
            vault_key_epoch: 1,
            grant_hash: sha256(b"grant"),
            checkpoint: None,
        }],
    }
}

fn vault_genesis() -> VaultManifestBody {
    VaultManifestBody {
        vault_id: VAULT,
        seq: 1,
        prev_hash: [0; 32],
        vault_key_epoch: 1,
        signer_epoch: 1,
        writer_device_id: DEVICE,
        created_at_ms: 1,
        items: vec![VaultItemEntry {
            item_id: ItemId::from_bytes([0x17; 16]),
            revision: 1,
            record_hash: [0x99; 32],
        }],
    }
}

/// Signs `body` with seed 1 without the structural checks, to build hostile bytes.
fn raw_signed(body: &[u8]) -> Vec<u8> {
    let mut out = body.to_vec();
    out.extend_from_slice(&seed(1).sign(body));
    out
}

fn malformed(r: Result<impl core::fmt::Debug, ManifestError>) -> &'static str {
    r.map(|_| ()).unwrap_err().code()
}

#[test]
fn account_manifest_round_trip_and_layout() {
    let body = genesis_body();
    let m = sign_account_manifest(&body, &seed(1), &blobs()).unwrap();
    // tag (27) + fmt + kind + id + seq + prev + epoch + gen + kdf + kem + ed + 2 hashes + device
    // + created + abandoned (8 + 32) + count + one vault (92), then the signature.
    let fixed = 27 + 1 + 1 + 16 + 8 + 32 + 4 + 4 + 29 + 1216 + 32 + 32 + 32 + 16 + 8 + 8 + 32 + 4;
    assert_eq!(m.signed_body().len(), fixed + 92);
    assert_eq!(m.bytes().len(), fixed + 92 + SIG_LEN);
    assert_eq!(m.hash(), &sha256(m.bytes()));
    let parsed = AccountManifest::decode(m.bytes()).unwrap();
    assert_eq!(parsed, m);
    assert_eq!(parsed.sig_prev(), None);
}

#[test]
fn account_decode_is_strict() {
    let m = sign_account_manifest(&genesis_body(), &seed(1), &blobs()).unwrap();
    let mut extra = m.bytes().to_vec();
    extra.push(0);
    assert_eq!(malformed(AccountManifest::decode(&extra)), "malformed");
    assert_eq!(
        malformed(AccountManifest::decode(&m.bytes()[..m.bytes().len() - 1])),
        "malformed"
    );

    let tag_len = crate::encoding::tags::ACCOUNT_MANIFEST.len();
    let body = m.signed_body().to_vec();
    let edit = |at: usize, bytes: &[u8]| {
        let mut b = body.clone();
        b[at..at + bytes.len()].copy_from_slice(bytes);
        AccountManifest::decode(&raw_signed(&b))
    };
    assert_eq!(malformed(edit(tag_len, &[2])), "malformed", "fmt 2");
    assert_eq!(malformed(edit(tag_len + 1, &[3])), "malformed", "kind 3");
    let seq_at = tag_len + 2 + 16;
    assert_eq!(malformed(edit(seq_at, &[0; 8])), "malformed", "seq 0");
    assert_eq!(
        malformed(edit(seq_at + 8, &[1])),
        "malformed",
        "seq 1 with prev_hash"
    );
    assert_eq!(
        malformed(edit(seq_at + 40, &[0; 4])),
        "malformed",
        "epoch 0"
    );
    let abandoned_at = body.len() - 4 - 92 - 40;
    assert_eq!(
        malformed(edit(abandoned_at, &7u64.to_be_bytes())),
        "malformed",
        "abandoned on a normal manifest"
    );
    let cp_hash_at = body.len() - 32;
    assert_eq!(
        malformed(edit(cp_hash_at, &[1])),
        "malformed",
        "checkpoint hash without seq"
    );
    // A vault manifest is not an account manifest.
    let v = sign_vault_manifest(&vault_genesis(), &seed(1)).unwrap();
    assert_eq!(malformed(AccountManifest::decode(v.bytes())), "malformed");

    // A kind 0x02 with a zero abandoned_* and a kind 0x01 without sig_prev.
    let mut b = body.clone();
    b[tag_len + 1] = 2;
    assert_eq!(
        malformed(AccountManifest::decode(&raw_signed(&b))),
        "malformed"
    );
    b[tag_len + 1] = 1;
    assert_eq!(
        malformed(AccountManifest::decode(&raw_signed(&b))),
        "malformed"
    );
}

#[test]
fn vault_decode_is_strict() {
    let v = sign_vault_manifest(&vault_genesis(), &seed(1)).unwrap();
    assert_eq!(VaultManifest::decode(v.bytes()).unwrap(), v);
    let mut extra = v.bytes().to_vec();
    extra.push(0);
    assert_eq!(malformed(VaultManifest::decode(&extra)), "malformed");
    let mut b = vault_genesis();
    b.signer_epoch = 0;
    assert_eq!(malformed(sign_vault_manifest(&b, &seed(1))), "malformed");
    let mut b = vault_genesis();
    b.seq = 0;
    assert_eq!(malformed(sign_vault_manifest(&b, &seed(1))), "malformed");
}

#[test]
fn verify_strict_rejects_malleable_and_small_order() {
    let msg = b"pvault manifest test";
    let pk = seed(1).public_key().to_bytes();
    let good = seed(1).sign(msg);
    assert!(sig::verify(&pk, msg, &good));

    // S + L (RFC 8032 §5.1.7: S must be < L).
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut malleable = good;
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(malleable[32 + i]) + u16::from(L[i]) + carry;
        malleable[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0, "S + L < 2^256");
    assert!(!sig::verify(&pk, msg, &malleable));

    // Identity point as public key (small order) and as R.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(!sig::verify(&identity, msg, &good));
    let mut small_r = good;
    small_r[..32].copy_from_slice(&identity);
    assert!(!sig::verify(&pk, msg, &small_r));
    // Not a point at all.
    assert!(!sig::verify(&[0xff; 32], msg, &good));
    // A non-canonical public key encoding (y ≥ p), which `verify_strict` alone would decode: refused
    // by the shared verifier (crate::sig) the manifests go through.
    let mut non_canonical = [0xff; 32];
    non_canonical[0] = 0xf0;
    non_canonical[31] = 0x7f;
    assert_eq!(
        crate::sig::Ed25519PublicKey::from_bytes(&non_canonical),
        Err(crate::sig::SigError::NonCanonicalPublicKey)
    );
    assert!(!sig::verify(&non_canonical, msg, &good));
}

#[test]
fn signing_refusals() {
    let mut b = genesis_body();
    b.kind = AccountManifestKind::KeyTransition;
    assert_eq!(
        malformed(sign_account_manifest(&b, &seed(1), &blobs())),
        "wrong_kind"
    );
    assert_eq!(
        malformed(sign_key_transition(
            &genesis_body(),
            &seed(2),
            &seed(1),
            &blobs()
        )),
        "wrong_kind"
    );
    let mut b = genesis_body();
    b.kind = AccountManifestKind::Restore;
    b.abandoned = Some(ChainPoint {
        seq: 9,
        hash: [9; 32],
    });
    assert_eq!(
        malformed(sign_account_manifest(&b, &seed(1), &blobs())),
        "missing_checkpoint"
    );
    let mut b = genesis_body();
    b.vaults[0].checkpoint = Some(ChainPoint {
        seq: 0,
        hash: [1; 32],
    });
    assert_eq!(
        malformed(sign_account_manifest(&b, &seed(1), &blobs())),
        "malformed"
    );
}

/// Builds a one-vault account at seq 1 and its vault at seq 1, verified by a fresh device.
fn synced() -> (VerifierState, AccountManifest, VaultManifest) {
    let mut body = genesis_body();
    let v = sign_vault_manifest(
        &VaultManifestBody {
            items: vec![],
            ..vault_genesis()
        },
        &seed(1),
    )
    .unwrap();
    body.vaults[0].checkpoint = Some(v.point());
    let a = sign_account_manifest(&body, &seed(1), &blobs()).unwrap();
    let out = verify_account_chain(&VerifierState::new(ACCOUNT), &[a.bytes()], a.bytes()).unwrap();
    let vout = verify_vault_chain(&out.state, &VAULT, &[v.bytes()], v.bytes(), T_SYNC).unwrap();
    let mut st = out.state;
    st.vaults.insert(VAULT, vout.state);
    (st, a, v)
}

#[test]
fn state_persists_as_json_with_base64url_hashes() {
    let (st, a, _) = synced();
    let json = serde_json::to_value(&st).unwrap();
    assert_eq!(
        json["account"]["hash"],
        crate::encoding::encode_b64url(a.hash())
    );
    assert_eq!(
        json["epoch_keys"]["1"],
        crate::encoding::encode_b64url(&seed(1).public_key().to_bytes())
    );
    let back: VerifierState = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(back, st);
    assert_eq!(json["version"], 3);
    assert!(json["paste_root_epoch"].is_null());
    let mut bad = json.clone();
    bad["unexpected"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<VerifierState>(bad).is_err());
    let mut newer = json.clone();
    newer["version"] = 4.into();
    assert!(serde_json::from_value::<VerifierState>(newer).is_err());
    let mut missing = json;
    missing.as_object_mut().unwrap().remove("version");
    assert!(serde_json::from_value::<VerifierState>(missing).is_err());
}

#[test]
fn state_persists_as_versioned_cbor() {
    use crate::persist::PersistError;
    let (st, _, _) = synced();
    let bytes = st.encode();
    assert_eq!(VerifierState::decode(&bytes), Ok(st.clone()));

    // A newer state, with a field this core doesn't know: refused as newer, not as malformed.
    let mut v: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
    let map = v.as_map_mut().unwrap();
    for (k, val) in map.iter_mut() {
        if k.as_text() == Some("version") {
            *val = ciborium::Value::Integer(7.into());
        }
    }
    map.push(("new_field".into(), ciborium::Value::Bool(true)));
    let mut newer = Vec::new();
    ciborium::into_writer(&v, &mut newer).unwrap();
    assert_eq!(
        VerifierState::decode(&newer),
        Err(PersistError::NewerVersion {
            found: 7,
            supported: VERIFIER_STATE_VERSION
        })
    );

    // Same version with an unknown field, no version, garbage: malformed.
    let mut v: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
    v.as_map_mut()
        .unwrap()
        .push(("new_field".into(), ciborium::Value::Bool(true)));
    let mut extra = Vec::new();
    ciborium::into_writer(&v, &mut extra).unwrap();
    assert!(matches!(
        VerifierState::decode(&extra),
        Err(PersistError::Malformed(_))
    ));
    let mut v: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
    v.as_map_mut()
        .unwrap()
        .retain(|(k, _)| k.as_text() != Some("version"));
    let mut unversioned = Vec::new();
    ciborium::into_writer(&v, &mut unversioned).unwrap();
    assert!(matches!(
        VerifierState::decode(&unversioned),
        Err(PersistError::Malformed(_))
    ));
    assert!(VerifierState::decode(b"\xff").is_err());
}

#[test]
fn head_binding_for_recovery_checks_only_what_was_served() {
    let (_, a, _) = synced();
    let kem = [0x4b; USER_KEM_PK_LEN];
    let keys = HeadKeys {
        user_kem_pk: &kem,
        user_ed25519_pk: seed(1).public_key(),
    };
    let only_recovery = HeadBinding {
        bundle_kek: None,
        bundle_recovery: Some(REC_BLOB),
        public_keys: keys,
        kdf_params: None,
    };
    check_account_head(&a, &only_recovery).unwrap();
    let wrong = HeadBinding {
        bundle_recovery: Some(KEK_BLOB),
        ..only_recovery
    };
    assert_eq!(
        check_account_head(&a, &wrong).unwrap_err(),
        ManifestError::BundleHashMismatch
    );
    let other_kem = [0x4c; USER_KEM_PK_LEN];
    let other_kem = HeadBinding {
        public_keys: HeadKeys {
            user_kem_pk: &other_kem,
            ..keys
        },
        ..only_recovery
    };
    assert_eq!(
        check_account_head(&a, &other_kem).unwrap_err(),
        ManifestError::HeadKeyMismatch
    );
    let other_sign = HeadBinding {
        public_keys: HeadKeys {
            user_ed25519_pk: seed(2).public_key(),
            ..keys
        },
        ..only_recovery
    };
    assert_eq!(
        check_account_head(&a, &other_sign).unwrap_err(),
        ManifestError::HeadKeyMismatch
    );
}

#[test]
fn account_chain_has_no_reanchor_path() {
    // §5.6: a missing link in the account chain fails closed even with checkpoints everywhere.
    let (st, a, _) = synced();
    let b2 = AccountManifestBody::successor(&a, DEVICE, 2);
    let m2 = sign_account_manifest(&b2, &seed(1), &blobs()).unwrap();
    let b3 = AccountManifestBody::successor(&m2, DEVICE, 3);
    let m3 = sign_account_manifest(&b3, &seed(1), &blobs()).unwrap();
    assert_eq!(
        verify_account_chain(&st, &[m3.bytes()], m3.bytes()).unwrap_err(),
        ManifestError::ChainGap
    );
    let ok = verify_account_chain(&st, &[m2.bytes(), m3.bytes()], m3.bytes()).unwrap();
    assert_eq!(ok.state.account, Some(m3.point()));
    assert_eq!(ok.verified.len(), 2);
}

#[test]
fn manual_reanchor_respects_checkpoints() {
    let (st, _, v1) = synced();
    let confirm = ManualReanchorConfirmation::from_kek_check(&kek(7), &kek(7)).unwrap();
    // A vault head below the newest checkpoint is refused even on the manual path.
    let mut st_cp = st.clone();
    st_cp.vaults.get_mut(&VAULT).unwrap().checkpoint = Some(ChainPoint {
        seq: 5,
        hash: [5; 32],
    });
    let v2 = sign_vault_manifest(&VaultManifestBody::successor(&v1, DEVICE, 9), &seed(1)).unwrap();
    assert_eq!(
        manual_vault_reanchor(&st_cp, &VAULT, v2.bytes(), &confirm, T_SYNC).unwrap_err(),
        ManifestError::Rollback
    );
    let (after, ev) = manual_vault_reanchor(&st, &VAULT, v2.bytes(), &confirm, T_SYNC + 5).unwrap();
    assert_eq!(after.vaults[&VAULT].hwm, Some(v2.point()));
    assert_eq!(after.vaults[&VAULT].last_verified_ms, Some(T_SYNC + 5));
    assert_eq!((ev.from_seq, ev.to_seq, ev.manual), (1, 2, true));
    assert!(ManualReanchorConfirmation::from_kek_check(&kek(7), &kek(8)).is_err());
}

#[test]
fn successor_chains() {
    let (_, a, v) = synced();
    let b = AccountManifestBody::successor(&a, DEVICE, 5);
    assert_eq!(
        (b.seq, b.prev_hash, b.kind),
        (2, *a.hash(), AccountManifestKind::Normal)
    );
    let vb = VaultManifestBody::successor(&v, DEVICE, 5);
    assert_eq!((vb.seq, vb.prev_hash), (2, *v.hash()));
}

#[test]
fn error_codes_are_distinct() {
    use ManifestError::*;
    let all = [
        Malformed("x"),
        Encoding(crate::encoding::EncodingError::Unsorted),
        Encoding(crate::encoding::EncodingError::Duplicate),
        BadSignature,
        BadPrevSignature,
        WrongChain,
        KeyMismatch,
        StaleEpoch,
        EpochMismatch,
        EpochJump,
        UnknownEpoch,
        EpochDecreased,
        VaultKeyEpochDecreased,
        VaultEpochMismatch,
        EpochKeyConflict,
        MissingCheckpoint,
        Rollback,
        Fork,
        ChainGap,
        ChainUnavailable,
        HeadMismatch,
        CheckpointMismatch,
        BundleHashMismatch,
        HeadKeyMismatch,
        KdfMismatch,
        GrantHashMismatch,
        VaultUnlisted,
        VaultMissing,
        ItemMissing,
        ItemUnlisted,
        ItemRevisionMismatch,
        ItemHashMismatch,
        ItemVaultMismatch,
        DuplicateItem,
        RestoreUnknownEpoch,
        RestoreBelowHwm,
        RestoreReplayed,
        RestoreNotNeeded,
        RestoreNotConfirmed,
        ReanchorRefused,
        WrongKind,
        RecoveryGenDecreased,
        RecoveryGenNotBumped,
    ];
    let codes: std::collections::BTreeSet<_> = all.iter().map(ManifestError::code).collect();
    assert_eq!(codes.len(), all.len());
}

// --- security-review regressions (2026-11-12) -------------------------------------------------------

const DEV_B: DeviceId = DeviceId::from_bytes([0xd2; 16]);

fn item(n: u8, rev: u64, tag: u8) -> VaultItemEntry {
    VaultItemEntry {
        item_id: ItemId::from_bytes([n; 16]),
        revision: rev,
        record_hash: [tag; 32],
    }
}

fn vnext(prev: &VaultManifest, dev: DeviceId, items: Vec<VaultItemEntry>) -> VaultManifest {
    let mut b = VaultManifestBody::successor(prev, dev, prev.body().created_at_ms + 1);
    b.items = items;
    sign_vault_manifest(&b, &seed(1)).unwrap()
}

fn genesis() -> AccountManifest {
    sign_account_manifest(&genesis_body(), &seed(1), &blobs()).unwrap()
}

/// Review finding 1 (MEDIUM): a server forks vault V; device B's ordinary account write puts the
/// checkpoint on B's branch; device A is then served the vault at that checkpoint (410 for its HWM, or
/// head = checkpoint). Before the fix A re-anchored silently and its own write X2 disappeared.
#[test]
fn vault_fork_behind_checkpoint_fails_closed_inside_retention() {
    let a1 = genesis();
    let v1 = sign_vault_manifest(&vault_genesis(), &seed(1)).unwrap();
    let acc =
        verify_account_chain(&VerifierState::new(ACCOUNT), &[a1.bytes()], a1.bytes()).unwrap();
    let mut st = acc.state;
    // Device A writes X2 and verifies it at T_SYNC.
    let x2 = vnext(&v1, DEVICE, vec![item(0x17, 2, 0xaa)]);
    let out =
        verify_vault_chain(&st, &VAULT, &[v1.bytes(), x2.bytes()], x2.bytes(), T_SYNC).unwrap();
    st.vaults.insert(VAULT, out.state);
    // B sees the chain without X2, writes Y2, Y3, then an account write naming Y3.
    let y2 = vnext(&v1, DEV_B, vec![item(0x17, 2, 0xbb)]);
    let y3 = vnext(&y2, DEV_B, vec![item(0x17, 3, 0xbc)]);
    let y4 = vnext(&y3, DEV_B, vec![item(0x17, 4, 0xbd)]);
    let mut b2 = AccountManifestBody::successor(&a1, DEV_B, 5);
    b2.vaults[0].checkpoint = Some(y3.point());
    let a2 = sign_account_manifest(&b2, &seed(1), &blobs()).unwrap();
    let st2 = verify_account_chain(&st, &[a2.bytes()], a2.bytes())
        .unwrap()
        .state;

    let tomorrow = T_SYNC + DAY;
    // From the HWM: a fork.
    assert_eq!(
        verify_vault_chain(&st2, &VAULT, &[y3.bytes()], y3.bytes(), tomorrow).unwrap_err(),
        ManifestError::Fork
    );
    // At the checkpoint (head = checkpoint, or the chain after it): chain_unavailable, no re-anchor.
    assert_eq!(
        verify_vault_chain(&st2, &VAULT, &[], y3.bytes(), tomorrow).unwrap_err(),
        ManifestError::ChainUnavailable
    );
    assert_eq!(
        verify_vault_chain(&st2, &VAULT, &[y4.bytes()], y4.bytes(), tomorrow).unwrap_err(),
        ManifestError::ChainUnavailable
    );
    assert_eq!(
        vault_reanchor_point(&st2, &VAULT, tomorrow).unwrap_err(),
        ManifestError::ChainUnavailable
    );
    // Exactly at the window edge it still fails closed; one ms past it the re-anchor is allowed.
    let edge = T_SYNC + VAULT_RETENTION_MS;
    assert_eq!(
        verify_vault_chain(&st2, &VAULT, &[], y3.bytes(), edge).unwrap_err(),
        ManifestError::ChainUnavailable
    );
    let late = edge + 1;
    assert_eq!(vault_reanchor_point(&st2, &VAULT, late), Ok(3));
    let out = verify_vault_chain(&st2, &VAULT, &[], y3.bytes(), late).unwrap();
    assert!(out.fork_suspect, "a re-anchor that skips a HWM must warn");
    assert_eq!(out.state.hwm, Some(y3.point()));
    assert_eq!(out.state.last_verified_ms, Some(late));
    // Unknown last-verified time (state migrated from v1) or a clock that moved back: fail closed.
    let mut unknown = st2.clone();
    unknown.vaults.get_mut(&VAULT).unwrap().last_verified_ms = None;
    assert_eq!(
        verify_vault_chain(&unknown, &VAULT, &[], y3.bytes(), late).unwrap_err(),
        ManifestError::ChainUnavailable
    );
    assert_eq!(
        verify_vault_chain(&st2, &VAULT, &[], y3.bytes(), T_SYNC - 1).unwrap_err(),
        ManifestError::ChainUnavailable
    );
    // A device without a HWM for the vault has nothing of its own to lose: no warning.
    let mut fresh = st2.clone();
    fresh.vaults.get_mut(&VAULT).unwrap().hwm = None;
    let out = verify_vault_chain(&fresh, &VAULT, &[], y3.bytes(), tomorrow).unwrap();
    assert!(out.reanchored.is_some() && !out.fork_suspect);
}

#[test]
fn verify_sync_reports_fork_suspect_after_reanchor() {
    let (st, a1, v1) = synced();
    let v2 = vnext(&v1, DEV_B, vec![]);
    let v3 = vnext(&v2, DEV_B, vec![]);
    let mut b2 = AccountManifestBody::successor(&a1, DEV_B, 5);
    b2.vaults[0].checkpoint = Some(v3.point());
    let a2 = sign_account_manifest(&b2, &seed(1), &blobs()).unwrap();
    let kem = [0x4b; USER_KEM_PK_LEN];
    let vaults = [VaultSyncInput {
        vault_id: VAULT,
        grant: b"grant",
        chain: &[],
        head: v3.bytes(),
        records: &[],
    }];
    let input = |now_ms| SyncInput {
        account_chain: &[],
        account_head: a2.bytes(),
        bundle_kek: KEK_BLOB,
        bundle_recovery: REC_BLOB,
        public_keys: HeadKeys {
            user_kem_pk: &kem,
            user_ed25519_pk: seed(1).public_key(),
        },
        kdf_params: None,
        vaults: &vaults,
        now_ms,
    };
    let chain = [a2.bytes()];
    let late = T_SYNC + VAULT_RETENTION_MS + DAY;
    let with_chain = |now_ms| SyncInput {
        account_chain: &chain,
        ..input(now_ms)
    };
    assert_eq!(
        verify_sync(&st, &with_chain(T_SYNC + DAY)).unwrap_err(),
        ManifestError::ChainUnavailable
    );
    let out = verify_sync(&st, &with_chain(late)).unwrap();
    let ev = ReanchorEvent {
        vault_id: VAULT,
        from_seq: 1,
        to_seq: 3,
        manual: false,
    };
    assert_eq!(
        out.events,
        vec![
            ChainEvent::VaultReanchored(ev),
            ChainEvent::VaultForkSuspect(ev)
        ]
    );
    // The verified grant entry comes out of the outcome, and only for listed vaults.
    let g = out.grant(&VAULT).unwrap();
    assert_eq!(
        (g.vault_id(), g.vault_key_epoch(), g.grant_hash()),
        (&VAULT, 1, &sha256(b"grant"))
    );
    assert_eq!(out.grant(&VaultId::from_bytes([0x52; 16])), None);
}

/// Review finding 3 (LOW): §3.3 "every manifest refuses 0" for `recovery_gen`, and writers must not
/// use `vault_key_epoch` 0.
#[test]
fn zero_generations_and_vault_key_epochs_are_refused() {
    let mut body = genesis_body();
    body.recovery_gen = 0;
    assert_eq!(
        malformed(sign_account_manifest(&body, &seed(1), &blobs())),
        "malformed"
    );
    let mut body = genesis_body();
    body.vaults[0].vault_key_epoch = 0;
    assert_eq!(
        malformed(sign_account_manifest(&body, &seed(1), &blobs())),
        "malformed"
    );
    let vb = VaultManifestBody {
        vault_key_epoch: 0,
        ..vault_genesis()
    };
    assert_eq!(malformed(sign_vault_manifest(&vb, &seed(1))), "malformed");

    // The same fields on the wire, validly signed: refused by decode.
    let m = genesis();
    let tag_len = crate::encoding::tags::ACCOUNT_MANIFEST.len();
    let gen_at = tag_len + 2 + 16 + 8 + 32 + 4;
    let mut b = m.signed_body().to_vec();
    b[gen_at..gen_at + 4].copy_from_slice(&[0; 4]);
    assert_eq!(
        malformed(AccountManifest::decode(&raw_signed(&b))),
        "malformed"
    );
    let vke_at = m.signed_body().len() - 92 + 16;
    let mut b = m.signed_body().to_vec();
    b[vke_at..vke_at + 4].copy_from_slice(&[0; 4]);
    assert_eq!(
        malformed(AccountManifest::decode(&raw_signed(&b))),
        "malformed"
    );
    let v = sign_vault_manifest(&vault_genesis(), &seed(1)).unwrap();
    let vtag = crate::encoding::tags::VAULT_MANIFEST.len();
    let mut b = v.signed_body().to_vec();
    let at = vtag + 1 + 16 + 8 + 32;
    b[at..at + 4].copy_from_slice(&[0; 4]);
    assert_eq!(
        malformed(VaultManifest::decode(&raw_signed(&b))),
        "malformed"
    );
}

#[test]
fn recovery_gen_never_decreases_and_transitions_bump_it() {
    let a1 = genesis();
    let fresh = VerifierState::new(ACCOUNT);
    // Kit regeneration (kind 0x00, +1), then back to 1: refused.
    let mut b2 = AccountManifestBody::successor(&a1, DEVICE, 2);
    b2.recovery_gen = 2;
    let a2 = sign_account_manifest(&b2, &seed(1), &blobs()).unwrap();
    let mut b3 = AccountManifestBody::successor(&a2, DEVICE, 3);
    b3.recovery_gen = 1;
    let a3 = sign_account_manifest(&b3, &seed(1), &blobs()).unwrap();
    let ok = verify_account_chain(&fresh, &[a1.bytes(), a2.bytes()], a2.bytes()).unwrap();
    assert_eq!(ok.state.recovery_gen, Some(2));
    assert_eq!(
        verify_account_chain(&ok.state, &[a3.bytes()], a3.bytes()).unwrap_err(),
        ManifestError::RecoveryGenDecreased
    );
    // A kind 0x01 transition must set recovery_gen to exactly the previous + 1.
    let transition = |rg: u32| {
        let mut b = AccountManifestBody::successor(&a2, DEVICE, 4);
        b.kind = AccountManifestKind::KeyTransition;
        b.user_key_epoch = 2;
        b.user_ed25519_pk = seed(2).public_key().to_bytes();
        b.recovery_gen = rg;
        b.vaults[0].checkpoint = Some(ChainPoint {
            seq: 1,
            hash: [7; 32],
        });
        sign_key_transition(&b, &seed(2), &seed(1), &blobs()).unwrap()
    };
    for (rg, want) in [
        (1, Err(ManifestError::RecoveryGenDecreased)),
        (2, Err(ManifestError::RecoveryGenNotBumped)),
        (4, Err(ManifestError::RecoveryGenNotBumped)),
        (3, Ok(Some(3))),
    ] {
        let t = transition(rg);
        let got =
            verify_account_chain(&ok.state, &[t.bytes()], t.bytes()).map(|o| o.state.recovery_gen);
        assert_eq!(got, want, "transition to recovery_gen {rg}");
    }
}

/// Review finding 2 (MEDIUM, availability): only vault chains moved since the backup. The owner's
/// device must be able to plan the restore, and the other devices accept it through the linked path.
#[test]
fn restore_after_vault_only_commits() {
    use super::record::ItemRecordRef;
    let wik = [0x33u8; 72];
    let rec = |rev: u64, ov: &'static [u8]| ItemRecordRef {
        vault_id: VAULT,
        item_id: ItemId::from_bytes([0x17; 16]),
        item_type: 1,
        revision: rev,
        vault_key_epoch: 1,
        wrapped_item_key: &wik,
        overview: ov,
        details: b"d",
    };
    let (r1, r2) = (rec(1, b"o1"), rec(2, b"o2"));
    let entry = |r: &ItemRecordRef<'_>| VaultItemEntry {
        item_id: r.item_id,
        revision: r.revision,
        record_hash: record_hash(r).unwrap(),
    };
    let v1 = sign_vault_manifest(
        &VaultManifestBody {
            items: vec![entry(&r1)],
            ..vault_genesis()
        },
        &seed(1),
    )
    .unwrap(); // in last night's backup
    let v2 = vnext(&v1, DEVICE, vec![entry(&r2)]); // today's item edit, a vault-only commit
    let a1 = genesis();
    let kem = [0x4b; USER_KEM_PK_LEN];
    let keys = HeadKeys {
        user_kem_pk: &kem,
        user_ed25519_pk: seed(1).public_key(),
    };
    let chain_a = [a1.bytes()];
    let input = |vaults| SyncInput {
        account_chain: &chain_a,
        account_head: a1.bytes(),
        bundle_kek: KEK_BLOB,
        bundle_recovery: REC_BLOB,
        public_keys: keys,
        kdf_params: None,
        vaults,
        now_ms: T_SYNC,
    };
    let today_v = [VaultSyncInput {
        vault_id: VAULT,
        grant: b"grant",
        chain: &[v1.bytes(), v2.bytes()],
        head: v2.bytes(),
        records: &[r2],
    }];
    let st = verify_sync(&VerifierState::new(ACCOUNT), &input(&today_v))
        .unwrap()
        .state;
    let restored_v = [VaultSyncInput {
        vault_id: VAULT,
        grant: b"grant",
        chain: &[v1.bytes()],
        head: v1.bytes(),
        records: &[r1],
    }];
    let restored = input(&restored_v);
    // Before the restore manifest every device refuses the restored vault.
    let unchanged_v = [VaultSyncInput {
        chain: &[],
        ..restored_v[0]
    }];
    let normal = SyncInput {
        account_chain: &[],
        vaults: &unchanged_v,
        ..restored
    };
    assert_eq!(
        verify_sync(&st, &normal).unwrap_err(),
        ManifestError::Rollback
    );
    // The owner's device can plan it now (it couldn't: restore_not_needed).
    let plan = prepare_restore(&st, &restored).unwrap();
    assert_eq!((plan.lost_changes(), plan.lost_vault_changes()), (0, 1));
    let body = plan.manifest_body(DEVICE, 9, "RESTORE").unwrap();
    assert_eq!(body.abandoned, Some(a1.point()));
    assert_eq!(body.vaults[0].checkpoint, Some(v1.point()));
    let r = sign_account_manifest(&body, &seed(1), &blobs()).unwrap();
    // Another device with the same history accepts it through the linked path, flagged regressed.
    let rchain = [r.bytes()];
    let fixed = SyncInput {
        account_chain: &rchain,
        account_head: r.bytes(),
        ..normal
    };
    let out = verify_sync(&st, &fixed).unwrap();
    assert_eq!(out.state.vaults[&VAULT].hwm, Some(v1.point()));
    assert_eq!(out.state.last_restore, Some(r.point()));
    assert!(out.state.restore_notice.unwrap().regressed);
    // Once past it, the same chain served again can't roll the device back (here abandoned_seq 1 is
    // below the new HWM; `manifest-restore.json` `restore_linked_then_replayed` covers the
    // `last_restore` check with abandoned_seq above it).
    let b2 = AccountManifestBody::successor(&r, DEVICE, 10);
    let a2 = sign_account_manifest(&b2, &seed(1), &blobs()).unwrap();
    let later = verify_account_chain(&out.state, &[a2.bytes()], a2.bytes())
        .unwrap()
        .state;
    assert!(verify_sync(&later, &fixed).is_err());
    // Same seq, other hash: also a reason to restore.
    let v2b = vnext(&v1, DEV_B, vec![entry(&r2)]);
    assert_ne!(v2b.hash(), v2.hash());
    let off_v = [VaultSyncInput {
        vault_id: VAULT,
        grant: b"grant",
        chain: &[v1.bytes(), v2b.bytes()],
        head: v2b.bytes(),
        records: &[r2],
    }];
    let plan = prepare_restore(&st, &input(&off_v)).unwrap();
    assert_eq!(plan.lost_vault_changes(), 0);
    // A restored state that extends every HWM: not needed.
    assert_eq!(
        prepare_restore(&st, &input(&today_v)).unwrap_err(),
        ManifestError::RestoreNotNeeded
    );
}

#[test]
fn version_1_state_migrates_with_unknown_new_fields() {
    let (st, _, _) = synced();
    // Build the v1 form: no recovery_gen, no last_verified_ms, version 1.
    let mut v: ciborium::Value = ciborium::from_reader(&st.encode()[..]).unwrap();
    let map = v.as_map_mut().unwrap();
    map.retain(|(k, _)| {
        k.as_text() != Some("recovery_gen") && k.as_text() != Some("paste_root_epoch")
    });
    for (k, val) in map.iter_mut() {
        match k.as_text() {
            Some("version") => *val = ciborium::Value::Integer(1.into()),
            Some("vaults") => {
                for (_, vs) in val.as_map_mut().unwrap().iter_mut() {
                    vs.as_map_mut()
                        .unwrap()
                        .retain(|(k, _)| k.as_text() != Some("last_verified_ms"));
                }
            }
            _ => {}
        }
    }
    let mut v1 = Vec::new();
    ciborium::into_writer(&v, &mut v1).unwrap();
    let migrated = VerifierState::decode(&v1).unwrap();
    assert_eq!(migrated.version, VERIFIER_STATE_VERSION);
    assert_eq!(migrated.recovery_gen, None);
    assert_eq!(migrated.vaults[&VAULT].last_verified_ms, None);
    let mut expect = st.clone();
    expect.recovery_gen = None;
    expect.vaults.get_mut(&VAULT).unwrap().last_verified_ms = None;
    assert_eq!(migrated, expect);
    // A v1 record with a v2 field is malformed, not silently migrated.
    let mut v: ciborium::Value = ciborium::from_reader(&v1[..]).unwrap();
    v.as_map_mut()
        .unwrap()
        .push(("recovery_gen".into(), ciborium::Value::Integer(1.into())));
    let mut bad = Vec::new();
    ciborium::into_writer(&v, &mut bad).unwrap();
    assert!(matches!(
        VerifierState::decode(&bad),
        Err(crate::persist::PersistError::Malformed(_))
    ));
}

#[test]
fn version_2_state_migrates_without_a_paste_root_hwm() {
    let (mut st, _, _) = synced();
    st.paste_root_epoch = Some(4);
    // A v3 state round-trips with its paste-root HWM.
    assert_eq!(VerifierState::decode(&st.encode()).unwrap(), st);
    // The v2 form: no paste_root_epoch, version 2.
    let mut v: ciborium::Value = ciborium::from_reader(&st.encode()[..]).unwrap();
    let map = v.as_map_mut().unwrap();
    map.retain(|(k, _)| k.as_text() != Some("paste_root_epoch"));
    for (k, val) in map.iter_mut() {
        if k.as_text() == Some("version") {
            *val = ciborium::Value::Integer(2.into());
        }
    }
    let mut v2 = Vec::new();
    ciborium::into_writer(&v, &mut v2).unwrap();
    let migrated = VerifierState::decode(&v2).unwrap();
    let mut expect = st.clone();
    expect.paste_root_epoch = None;
    assert_eq!(migrated, expect);
    // A v2 record that carries the v3 field is malformed.
    let mut v: ciborium::Value = ciborium::from_reader(&v2[..]).unwrap();
    v.as_map_mut().unwrap().push((
        "paste_root_epoch".into(),
        ciborium::Value::Integer(1.into()),
    ));
    let mut bad = Vec::new();
    ciborium::into_writer(&v, &mut bad).unwrap();
    assert!(matches!(
        VerifierState::decode(&bad),
        Err(crate::persist::PersistError::Malformed(_))
    ));
}

/// §5.7 (orchestrator 2026-11-22, audit run 1 / crypto §9): a vault's `vault_key_epoch` never
/// decreases along the vault chain or along the account chain's entries.
#[test]
fn vault_key_epoch_never_decreases() {
    let a1 = genesis();
    let v1 = sign_vault_manifest(&vault_genesis(), &seed(1)).unwrap();
    let st = verify_account_chain(&VerifierState::new(ACCOUNT), &[a1.bytes()], a1.bytes())
        .unwrap()
        .state;
    let at = |prev: &VaultManifest, e: u32| {
        let mut b = VaultManifestBody::successor(prev, DEVICE, prev.body().created_at_ms + 1);
        b.vault_key_epoch = e;
        sign_vault_manifest(&b, &seed(1)).unwrap()
    };
    // Vault chain: 1 → 2 is fine, 2 → 1 is refused.
    let v2 = at(&v1, 2);
    verify_vault_chain(&st, &VAULT, &[v1.bytes(), v2.bytes()], v2.bytes(), T_SYNC).unwrap();
    let v3 = at(&v2, 1);
    assert_eq!(
        verify_vault_chain(
            &st,
            &VAULT,
            &[v1.bytes(), v2.bytes(), v3.bytes()],
            v3.bytes(),
            T_SYNC
        )
        .unwrap_err(),
        ManifestError::VaultKeyEpochDecreased
    );
    // Account chain entries: 1 → 2 → 1 is refused.
    let entry_at = |prev: &AccountManifest, e: u32| {
        let mut b = AccountManifestBody::successor(prev, DEVICE, 5);
        b.vaults[0].vault_key_epoch = e;
        sign_account_manifest(&b, &seed(1), &blobs()).unwrap()
    };
    let a2 = entry_at(&a1, 2);
    let a3 = entry_at(&a2, 1);
    verify_account_chain(&st, &[a2.bytes()], a2.bytes()).unwrap();
    assert_eq!(
        verify_account_chain(&st, &[a2.bytes(), a3.bytes()], a3.bytes()).unwrap_err(),
        ManifestError::VaultKeyEpochDecreased
    );
}

// --- a device's own rescue copy: heads without chains ------------------------------------------------

/// What [`verify_heads`] says about these two heads.
fn heads(a: &AccountManifest, v: &VaultManifest) -> Result<SyncOutcome, ManifestError> {
    heads_with(a, v, &seed(1), b"grant")
}

fn heads_with(
    a: &AccountManifest,
    v: &VaultManifest,
    bundle_key: &UserSignKp,
    grant: &[u8],
) -> Result<SyncOutcome, ManifestError> {
    let kem = [0x4b; USER_KEM_PK_LEN];
    verify_heads(
        ACCOUNT,
        &SyncInput {
            account_chain: &[],
            account_head: a.bytes(),
            bundle_kek: KEK_BLOB,
            bundle_recovery: REC_BLOB,
            public_keys: HeadKeys {
                user_kem_pk: &kem,
                user_ed25519_pk: bundle_key.public_key(),
            },
            kdf_params: None,
            vaults: &[VaultSyncInput {
                vault_id: VAULT,
                grant,
                chain: &[],
                head: v.bytes(),
                records: &[],
            }],
            now_ms: T_SYNC,
        },
    )
}

#[test]
fn heads_verify_without_their_chains() {
    let (_, a1, v1) = synced();
    let v2 = vnext(&v1, DEVICE, vec![]);
    let v3 = vnext(&v2, DEVICE, vec![]);
    let mut b = AccountManifestBody::successor(&a1, DEVICE, 5);
    b.vaults[0].checkpoint = Some(v2.point());
    let a2 = sign_account_manifest(&b, &seed(1), &blobs()).unwrap();

    // The checkpoint itself and anything after it.
    for v in [&v2, &v3] {
        let out = heads(&a2, v).unwrap();
        assert_eq!(out.vault_heads[&VAULT], *v);
        assert_eq!(out.account_head, a2);
        assert!(out.grant(&VAULT).is_some());
    }
    // Before it, and another manifest in its place.
    assert_eq!(heads(&a2, &v1).unwrap_err(), ManifestError::Rollback);
    let fork = vnext(&v1, DEV_B, vec![]);
    assert_eq!(
        heads(&a2, &fork).unwrap_err(),
        ManifestError::CheckpointMismatch
    );
    // An item the copy doesn't have.
    let more = vnext(&v3, DEVICE, vec![item(0x17, 1, 0xaa)]);
    assert_eq!(heads(&a2, &more).unwrap_err(), ManifestError::ItemMissing);
}

#[test]
fn heads_of_others_are_refused() {
    let (_, a1, v1) = synced();
    // Another key than the bundle's, however well signed.
    assert_eq!(
        heads_with(&a1, &v1, &seed(2), b"grant").unwrap_err(),
        ManifestError::HeadKeyMismatch
    );
    assert_eq!(
        heads_with(&a1, &v1, &seed(1), b"other").unwrap_err(),
        ManifestError::GrantHashMismatch
    );
    // A signature of another key, on either head.
    let mut b = genesis_body();
    b.vaults[0].checkpoint = Some(v1.point());
    let mut forged = a1.signed_body().to_vec();
    forged.extend_from_slice(&seed(2).sign(a1.signed_body()));
    let forged = AccountManifest::decode(&forged).unwrap();
    assert_eq!(
        heads(&forged, &v1).unwrap_err(),
        ManifestError::BadSignature
    );
    let v = VaultManifestBody::successor(&v1, DEVICE, 2);
    let forged = sign_vault_manifest(&v, &seed(2)).unwrap();
    assert_eq!(
        heads(&a1, &forged).unwrap_err(),
        ManifestError::BadSignature
    );
    // Another account, another vault.
    b.account_id = AccountId::from_bytes([0xa2; 16]);
    let other = sign_account_manifest(&b, &seed(1), &blobs()).unwrap();
    assert_eq!(heads(&other, &v1).unwrap_err(), ManifestError::WrongChain);
    let mut v = v1.body().clone();
    v.vault_id = VaultId::from_bytes([0x52; 16]);
    let other = sign_vault_manifest(&v, &seed(1)).unwrap();
    assert_eq!(heads(&a1, &other).unwrap_err(), ManifestError::WrongChain);
}

/// Without the chain no older key is known, so a head of an earlier epoch is refused.
#[test]
fn heads_must_be_of_the_current_epoch() {
    let mut b = genesis_body();
    b.user_key_epoch = 2;
    let a = sign_account_manifest(&b, &seed(1), &blobs()).unwrap();
    let mut v = vault_genesis();
    v.items.clear();
    let old = sign_vault_manifest(&v, &seed(1)).unwrap();
    assert!(matches!(
        heads(&a, &old).unwrap_err(),
        ManifestError::UnknownEpoch | ManifestError::StaleEpoch
    ));
    v.signer_epoch = 2;
    let now = sign_vault_manifest(&v, &seed(1)).unwrap();
    assert!(heads(&a, &now).is_ok());
}
