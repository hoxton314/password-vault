//! `AccountManifest` (crypto.md §5.1): encoding, decoding and signing for kinds 0x00, 0x01, 0x02.

use super::state::ChainPoint;
use super::{ManifestError, ZERO_HASH, sha256};
use crate::encoding::{AccountId, Decoder, DeviceId, Encoder, FMT_V1, SIG_LEN, VaultId, tags};
use crate::kdf::KDF_PARAMS_LEN;
use crate::keys::{UserSignKp, XWING_PK_LEN as USER_KEM_PK_LEN};

/// Encoded size of one vault entry: `vault_id ‖ vault_key_epoch ‖ grant_hash ‖ checkpoint_seq ‖
/// checkpoint_hash`.
const VAULT_ENTRY_LEN: usize = 16 + 4 + 32 + 8 + 32;

/// Account manifest kind (crypto.md §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountManifestKind {
    /// `0x00`: every ordinary account change.
    Normal,
    /// `0x01`: user-key epoch transition, signed by the new key and the previous epoch's key (§5.4).
    KeyTransition,
    /// `0x02`: restore from backup, abandons a newer head (§5.5).
    Restore,
}

impl AccountManifestKind {
    /// The wire byte.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Normal => 0x00,
            Self::KeyTransition => 0x01,
            Self::Restore => 0x02,
        }
    }

    /// Parses the wire byte; unknown kinds are refused.
    pub fn from_byte(b: u8) -> Result<Self, ManifestError> {
        match b {
            0x00 => Ok(Self::Normal),
            0x01 => Ok(Self::KeyTransition),
            0x02 => Ok(Self::Restore),
            _ => Err(ManifestError::Malformed("unknown account manifest kind")),
        }
    }
}

/// One vault in an `AccountManifest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountVaultEntry {
    /// `vault_id`; the list is sorted by it, unique.
    pub vault_id: VaultId,
    /// Current `vault_key_epoch` of the vault, from 1 (§3.3).
    pub vault_key_epoch: u32,
    /// `SHA-256(grant)` of this user's HPKE grant (§3.3).
    pub grant_hash: [u8; 32],
    /// `checkpoint_seq` / `checkpoint_hash`: a verified head of the vault's chain, or `None`
    /// (encoded as seq 0 and a zero hash). Required on kinds 0x01 and 0x02.
    pub checkpoint: Option<ChainPoint>,
}

/// The signed part of an `AccountManifest` (crypto.md §5.1), without the domain tag and `fmt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountManifestBody {
    /// Kind.
    pub kind: AccountManifestKind,
    /// `account_id`.
    pub account_id: AccountId,
    /// `seq`, from 1.
    pub seq: u64,
    /// `SHA-256` of the previous manifest; zeros for seq 1.
    pub prev_hash: [u8; 32],
    /// `user_key_epoch`, from 1.
    pub user_key_epoch: u32,
    /// `recovery_gen`, from 1 (§3.3); never decreases along the chain, +1 on a key transition (§5.4).
    pub recovery_gen: u32,
    /// Canonical `KdfParams` (29 B, §2.2). Validated by the KDF module, carried as bytes here.
    pub kdf_params: [u8; KDF_PARAMS_LEN],
    /// X-Wing public key (1216 B).
    pub user_kem_pk: Box<[u8; USER_KEM_PK_LEN]>,
    /// Ed25519 public key of this epoch's `UserSignKP`.
    pub user_ed25519_pk: [u8; 32],
    /// `SHA-256(bundle_kek)` (CR-8).
    pub bundle_kek_hash: [u8; 32],
    /// `SHA-256(bundle_recovery)` (CR-8).
    pub bundle_recovery_hash: [u8; 32],
    /// Informational: which device wrote it.
    pub writer_device_id: DeviceId,
    /// Informational: when (ms since the Unix epoch, writer's clock).
    pub created_at_ms: u64,
    /// `abandoned_seq` / `abandoned_hash`: the restoring device's account HWM. `Some` exactly on
    /// kind 0x02 (zeros on the wire otherwise).
    pub abandoned: Option<ChainPoint>,
    /// Vaults, sorted ascending by `vault_id`, unique.
    pub vaults: Vec<AccountVaultEntry>,
}

impl AccountManifestBody {
    /// The signed message: `"pvault/v1/account-manifest"\0 ‖ fmt ‖ kind ‖ … ‖ vault list`.
    /// Refuses an unsorted or duplicate vault list and the field combinations
    /// [`AccountManifest::decode`] would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, ManifestError> {
        self.check_structure()?;
        let mut e = Encoder::with_capacity(
            tags::ACCOUNT_MANIFEST.len() + 1500 + self.vaults.len() * VAULT_ENTRY_LEN,
        );
        let abandoned = self.abandoned.unwrap_or(ChainPoint {
            seq: 0,
            hash: ZERO_HASH,
        });
        e.tag(tags::ACCOUNT_MANIFEST)
            .u8(FMT_V1)
            .u8(self.kind.to_byte())
            .id(&self.account_id)
            .u64(self.seq)
            .fixed(&self.prev_hash)
            .u32(self.user_key_epoch)
            .u32(self.recovery_gen)
            .fixed(&self.kdf_params)
            .fixed(&self.user_kem_pk[..])
            .fixed(&self.user_ed25519_pk)
            .fixed(&self.bundle_kek_hash)
            .fixed(&self.bundle_recovery_hash)
            .id(&self.writer_device_id)
            .u64(self.created_at_ms)
            .u64(abandoned.seq)
            .fixed(&abandoned.hash)
            .list(
                &self.vaults,
                |v| v.vault_id,
                |e, v| {
                    let cp = v.checkpoint.unwrap_or(ChainPoint {
                        seq: 0,
                        hash: ZERO_HASH,
                    });
                    e.id(&v.vault_id)
                        .u32(v.vault_key_epoch)
                        .fixed(&v.grant_hash)
                        .u64(cp.seq)
                        .fixed(&cp.hash);
                },
            );
        Ok(e.finish()?)
    }

    /// The vault entry for `vault_id`, if listed.
    pub fn vault(&self, vault_id: &VaultId) -> Option<&AccountVaultEntry> {
        self.vaults
            .binary_search_by(|v| v.vault_id.cmp(vault_id))
            .ok()
            .map(|i| &self.vaults[i])
    }

    /// A kind 0x00 successor of `prev`: same keys, params, bundles and vaults, `seq + 1`,
    /// `prev_hash` chained. The caller changes what its commit changes.
    pub fn successor(
        prev: &AccountManifest,
        writer_device_id: DeviceId,
        created_at_ms: u64,
    ) -> Self {
        let mut next = prev.body().clone();
        next.kind = AccountManifestKind::Normal;
        next.seq = prev.body().seq.saturating_add(1);
        next.prev_hash = *prev.hash();
        next.writer_device_id = writer_device_id;
        next.created_at_ms = created_at_ms;
        next.abandoned = None;
        next
    }

    fn check_structure(&self) -> Result<(), ManifestError> {
        check_common(self.seq, &self.prev_hash, self.user_key_epoch)?;
        if self.recovery_gen == 0 {
            return Err(ManifestError::Malformed("recovery_gen 0"));
        }
        match (self.kind, self.abandoned) {
            (AccountManifestKind::Restore, Some(a)) if a.seq >= 1 => {}
            (AccountManifestKind::Restore, _) => {
                return Err(ManifestError::Malformed("restore without abandoned_seq"));
            }
            (_, None) => {}
            (_, Some(_)) => {
                return Err(ManifestError::Malformed(
                    "abandoned_* on a non-restore manifest",
                ));
            }
        }
        for v in &self.vaults {
            if v.vault_key_epoch == 0 {
                return Err(ManifestError::Malformed("vault_key_epoch 0"));
            }
            if let Some(cp) = v.checkpoint
                && cp.seq == 0
            {
                return Err(ManifestError::Malformed("checkpoint with seq 0"));
            }
        }
        Ok(())
    }

    /// Kinds 0x01 and 0x02 must name a checkpoint for every vault (§5.1, §5.4, §5.5).
    pub(super) fn check_checkpoints_complete(&self) -> Result<(), ManifestError> {
        if self.kind != AccountManifestKind::Normal
            && self.vaults.iter().any(|v| v.checkpoint.is_none())
        {
            return Err(ManifestError::MissingCheckpoint);
        }
        Ok(())
    }

    fn decode_body(d: &mut Decoder<'_>) -> Result<Self, ManifestError> {
        d.tag(tags::ACCOUNT_MANIFEST)?;
        d.fmt_v1()?;
        let kind = AccountManifestKind::from_byte(d.u8()?)?;
        let account_id: AccountId = d.id()?;
        let seq = d.u64()?;
        let prev_hash = d.array::<32>()?;
        let user_key_epoch = d.u32()?;
        let recovery_gen = d.u32()?;
        let kdf_params = d.array::<KDF_PARAMS_LEN>()?;
        let mut user_kem_pk = Box::new([0u8; USER_KEM_PK_LEN]);
        user_kem_pk.copy_from_slice(d.fixed(USER_KEM_PK_LEN)?);
        let user_ed25519_pk = d.array::<32>()?;
        let bundle_kek_hash = d.array::<32>()?;
        let bundle_recovery_hash = d.array::<32>()?;
        let writer_device_id: DeviceId = d.id()?;
        let created_at_ms = d.u64()?;
        let abandoned_seq = d.u64()?;
        let abandoned_hash = d.array::<32>()?;
        let vaults = d.list(
            VAULT_ENTRY_LEN,
            |d| {
                let vault_id: VaultId = d.id()?;
                let vault_key_epoch = d.u32()?;
                let grant_hash = d.array::<32>()?;
                let cp_seq = d.u64()?;
                let cp_hash = d.array::<32>()?;
                Ok((vault_id, vault_key_epoch, grant_hash, cp_seq, cp_hash))
            },
            |v| v.0,
        )?;
        let vaults = vaults
            .into_iter()
            .map(|(vault_id, vault_key_epoch, grant_hash, cp_seq, cp_hash)| {
                Ok(AccountVaultEntry {
                    vault_id,
                    vault_key_epoch,
                    grant_hash,
                    checkpoint: optional_point(cp_seq, cp_hash, "checkpoint")?,
                })
            })
            .collect::<Result<Vec<_>, ManifestError>>()?;
        let body = Self {
            kind,
            account_id,
            seq,
            prev_hash,
            user_key_epoch,
            recovery_gen,
            kdf_params,
            user_kem_pk,
            user_ed25519_pk,
            bundle_kek_hash,
            bundle_recovery_hash,
            writer_device_id,
            created_at_ms,
            abandoned: optional_point(abandoned_seq, abandoned_hash, "abandoned")?,
            vaults,
        };
        body.check_structure()?;
        Ok(body)
    }
}

/// `(seq, hash)` with seq 0 meaning "absent", in which case the hash must be zero.
pub(super) fn optional_point(
    seq: u64,
    hash: [u8; 32],
    what: &'static str,
) -> Result<Option<ChainPoint>, ManifestError> {
    match (seq, hash == ZERO_HASH) {
        (0, true) => Ok(None),
        (0, false) => Err(ManifestError::Malformed(match what {
            "checkpoint" => "checkpoint hash without a seq",
            _ => "abandoned hash without a seq",
        })),
        _ => Ok(Some(ChainPoint { seq, hash })),
    }
}

/// Rules every manifest shares: seq ≥ 1, seq 1 has a zero `prev_hash`, epochs start at 1 (§3.3; the
/// callers also check `recovery_gen` and `vault_key_epoch`).
pub(super) fn check_common(
    seq: u64,
    prev_hash: &[u8; 32],
    epoch: u32,
) -> Result<(), ManifestError> {
    if seq == 0 {
        return Err(ManifestError::Malformed("seq 0"));
    }
    if seq == 1 && *prev_hash != ZERO_HASH {
        return Err(ManifestError::Malformed("seq 1 with a prev_hash"));
    }
    if epoch == 0 {
        return Err(ManifestError::Malformed("epoch 0"));
    }
    Ok(())
}

/// A parsed `AccountManifest`: `body ‖ sig ‖ [sig_prev]`. Parsing checks the encoding only; the
/// signatures are checked by verification ([`verify_account_chain`](super::verify_account_chain)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountManifest {
    body: AccountManifestBody,
    bytes: Vec<u8>,
    body_len: usize,
    sig: [u8; SIG_LEN],
    sig_prev: Option<[u8; SIG_LEN]>,
    hash: [u8; 32],
}

impl AccountManifest {
    /// Parses served bytes. `sig_prev` is present exactly on kind 0x01; trailing bytes are refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        let mut d = Decoder::new(bytes);
        let body = AccountManifestBody::decode_body(&mut d)?;
        let body_len = d.position();
        let sig = d.array::<SIG_LEN>()?;
        let sig_prev = match body.kind {
            AccountManifestKind::KeyTransition => Some(d.array::<SIG_LEN>()?),
            _ => None,
        };
        d.finish()?;
        Ok(Self {
            body,
            bytes: bytes.to_vec(),
            body_len,
            sig,
            sig_prev,
            hash: sha256(bytes),
        })
    }

    fn assemble(
        body: AccountManifestBody,
        signed: Vec<u8>,
        sig: [u8; SIG_LEN],
        sig_prev: Option<[u8; SIG_LEN]>,
    ) -> Self {
        let body_len = signed.len();
        let mut bytes = signed;
        bytes.extend_from_slice(&sig);
        if let Some(p) = &sig_prev {
            bytes.extend_from_slice(p);
        }
        let hash = sha256(&bytes);
        Self {
            body,
            bytes,
            body_len,
            sig,
            sig_prev,
            hash,
        }
    }

    /// The parsed body.
    pub fn body(&self) -> &AccountManifestBody {
        &self.body
    }

    /// The whole manifest as served (body and every signature).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The signed message (the encoded body, starting with the domain tag).
    pub fn signed_body(&self) -> &[u8] {
        &self.bytes[..self.body_len]
    }

    /// `sig`, by the body's `user_ed25519_pk`.
    pub fn sig(&self) -> &[u8; SIG_LEN] {
        &self.sig
    }

    /// `sig_prev`, by the previous epoch's key (kind 0x01 only).
    pub fn sig_prev(&self) -> Option<&[u8; SIG_LEN]> {
        self.sig_prev.as_ref()
    }

    /// `SHA-256(manifest)`: the next `prev_hash`, HWM and checkpoint hash.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// This manifest as a chain position.
    pub fn point(&self) -> ChainPoint {
        ChainPoint {
            seq: self.body.seq,
            hash: self.hash,
        }
    }
}

/// The served or uploaded bundle blobs (105 B each, §3.2) that a head commits to by hash.
#[derive(Debug, Clone, Copy)]
pub struct BundleBlobs<'a> {
    /// `bundle_kek`.
    pub bundle_kek: &'a [u8],
    /// `bundle_recovery`.
    pub bundle_recovery: &'a [u8],
}

impl BundleBlobs<'_> {
    /// Both `bundle_*_hash` of `body` equal the blobs' SHA-256 (CR-8).
    pub(super) fn check(&self, body: &AccountManifestBody) -> Result<(), ManifestError> {
        if sha256(self.bundle_kek) != body.bundle_kek_hash
            || sha256(self.bundle_recovery) != body.bundle_recovery_hash
        {
            return Err(ManifestError::BundleHashMismatch);
        }
        Ok(())
    }
}

/// Signs a kind 0x00 (normal) or 0x02 (restore) manifest with the current epoch's `UserSignKP`.
///
/// Refuses (fail closed, §5.1 write rule): a `bundle_*_hash` that differs from the blobs the device
/// uploaded or verified; a key pair whose public key isn't the body's `user_ed25519_pk`; a restore
/// without a checkpoint for every vault; kind 0x01 (use [`sign_key_transition`]).
pub fn sign_account_manifest(
    body: &AccountManifestBody,
    key: &UserSignKp,
    blobs: &BundleBlobs<'_>,
) -> Result<AccountManifest, ManifestError> {
    if body.kind == AccountManifestKind::KeyTransition {
        return Err(ManifestError::WrongKind);
    }
    let signed = body.encode()?;
    body.check_checkpoints_complete()?;
    blobs.check(body)?;
    if key.public_key().to_bytes() != body.user_ed25519_pk {
        return Err(ManifestError::KeyMismatch);
    }
    let sig = key.sign(&signed);
    Ok(AccountManifest::assemble(body.clone(), signed, sig, None))
}

/// Signs a kind 0x01 key transition (§5.4): `sig` by the new epoch's `UserSignKP`, whose public key
/// must be the body's `user_ed25519_pk`, and `sig_prev` by the previous epoch's, both over the same
/// body. Every vault must carry a checkpoint (the vault heads the rotation made). The previous key
/// must not be the new one.
pub fn sign_key_transition(
    body: &AccountManifestBody,
    new_key: &UserSignKp,
    prev_key: &UserSignKp,
    blobs: &BundleBlobs<'_>,
) -> Result<AccountManifest, ManifestError> {
    if body.kind != AccountManifestKind::KeyTransition {
        return Err(ManifestError::WrongKind);
    }
    let signed = body.encode()?;
    body.check_checkpoints_complete()?;
    blobs.check(body)?;
    let new_pk = new_key.public_key();
    if new_pk.to_bytes() != body.user_ed25519_pk || prev_key.public_key() == new_pk {
        return Err(ManifestError::KeyMismatch);
    }
    let sig = new_key.sign(&signed);
    let sig_prev = prev_key.sign(&signed);
    Ok(AccountManifest::assemble(
        body.clone(),
        signed,
        sig,
        Some(sig_prev),
    ))
}
