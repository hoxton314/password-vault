//! The `KdfParams` record (crypto.md §2.2) and the client's downgrade protection (§2.3).

use unicode_normalization::UnicodeNormalization;

use crate::encoding::{AccountId, Decoder, Encoder, ID_LEN};
use crate::persist::{PersistError, check_version};
use crate::rng::{RngError, SecureRng};

/// `alg` byte for Argon2id, version 0x13 (crypto.md §2.2). The only v1 value.
pub const ALG_ARGON2ID: u8 = 0x01;
/// Argon2id lanes. **Must be 1** in v1 (crypto.md §2.2: WASM is single-threaded).
pub const KDF_P: u32 = 1;
/// Salt length (crypto.md §2.2).
pub const SALT_LEN: usize = 16;
/// Length of the canonical record `alg ‖ m_kib ‖ t ‖ p ‖ salt` (crypto.md §2.2).
pub const KDF_PARAMS_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN;

/// Compiled-in floor on memory, KiB (crypto.md §2.3: 64 MiB). Changed only by a release.
pub const FLOOR_M_KIB: u32 = 65_536;
/// Compiled-in floor on iterations (crypto.md §2.3).
pub const FLOOR_T: u32 = 3;
/// Compiled-in ceiling on memory, KiB (crypto.md §2.3: 256 MiB, below iOS Safari's WASM limit).
pub const CEILING_M_KIB: u32 = 262_144;
/// Compiled-in ceiling on iterations (crypto.md §2.3).
pub const CEILING_T: u32 = 10;

const fn max_u32(a: u32, b: u32) -> u32 {
    if a > b { a } else { b }
}

/// The floor this build applies, KiB: [`FLOOR_M_KIB`] raised by the profile's
/// `PVAULT_POLICY_KDF_MIN` (install-policy.md §3.2 option 10; Strict = 64 MiB, the invariant floor).
pub const POLICY_FLOOR_M_KIB: u32 =
    max_u32(FLOOR_M_KIB, crate::policy::COMPILED.kdf_min.m_mib * 1024);
/// The iteration floor this build applies: [`FLOOR_T`] raised by `PVAULT_POLICY_KDF_MIN`.
pub const POLICY_FLOOR_T: u32 = max_u32(FLOOR_T, crate::policy::COMPILED.kdf_min.t);

/// Default memory for new records, KiB. `OPEN-1`: the v1 freeze is pending the Phase 1 measurements;
/// this is the research recommendation (64 MiB), raised to [`POLICY_FLOOR_M_KIB`] when the profile's
/// KDF floor is higher. Must never be below [`FLOOR_M_KIB`].
pub const DEFAULT_M_KIB: u32 = max_u32(65_536, POLICY_FLOOR_M_KIB);
/// Default iterations for new records. `OPEN-1`, as [`DEFAULT_M_KIB`]. Must never be below [`FLOOR_T`].
pub const DEFAULT_T: u32 = max_u32(3, POLICY_FLOOR_T);

const _: () = assert!(DEFAULT_M_KIB >= FLOOR_M_KIB && DEFAULT_T >= FLOOR_T);
const _: () = assert!(DEFAULT_M_KIB <= CEILING_M_KIB && DEFAULT_T <= CEILING_T);
const _: () = assert!(POLICY_FLOOR_M_KIB <= CEILING_M_KIB && POLICY_FLOOR_T <= CEILING_T);

/// Version of the persisted [`RememberedKdf`] record ([`crate::persist`] policy).
pub const REMEMBERED_VERSION: u32 = 1;
/// Length of a persisted [`RememberedKdf`]: `version u32 ‖ account_id (16) ‖ KdfParams (29)`.
pub const REMEMBERED_LEN: usize = 4 + ID_LEN + KDF_PARAMS_LEN;

/// A `KdfParams` check failed, or the derivation did. Each variant has a stable [`code`](Self::code)
/// (the names crypto.md §2.3 uses).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KdfError {
    /// Format: `alg != 0x01`, `p != 1`, or not exactly 29 bytes.
    #[error("unsupported key-derivation settings")]
    Unsupported,
    /// `m_kib` or `t` below the compiled-in floor. No override (crypto.md §2.3).
    #[error("key-derivation settings below the minimum")]
    BelowFloor,
    /// `m_kib` or `t` above the compiled-in ceiling.
    #[error("key-derivation settings above the maximum")]
    AboveCeiling,
    /// The server named a different `account_id` than the one remembered. No override: only
    /// "forget this server" clears it.
    #[error("the server returned a different account id for this username")]
    AccountIdChanged,
    /// `m_kib` or `t` lower than the remembered record's.
    #[error("key-derivation settings weaker than last time")]
    Downgraded,
    /// After unlock: the record used isn't the one in the verified `AccountManifest` head, or a change
    /// from the remembered record isn't a signed change in the verified chain. Lock and alert.
    #[error("key-derivation settings don't match the signed account state")]
    Mismatch,
    /// Argon2id's working memory couldn't be allocated.
    #[error("not enough memory for the key derivation")]
    OutOfMemory,
    /// `argon2` rejected an input it should have accepted (a bug, never a user error).
    #[error("internal key-derivation error")]
    Internal,
    /// The RNG failed while drawing a salt.
    #[error(transparent)]
    Rng(#[from] RngError),
    /// A new master password (sign-up, `MP` change, recovery) doesn't meet the strength rule of its
    /// record ([`CheckedKdfParams::new_mp_min_bits`]: D33/D56 against the effective `mp_min_bits`,
    /// install-policy §3.2 option 7). Nothing was derived.
    #[error("the master password does not meet the strength rule")]
    WeakMasterPassword,
}

impl KdfError {
    /// Stable error code (crypto.md §2.3; vectors in `argon2id.json`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsupported => "kdf_unsupported",
            Self::BelowFloor => "kdf_below_floor",
            Self::AboveCeiling => "kdf_above_ceiling",
            Self::AccountIdChanged => "account_id_changed",
            Self::Downgraded => "kdf_downgraded",
            Self::Mismatch => "kdf_mismatch",
            Self::OutOfMemory => "kdf_out_of_memory",
            Self::Internal => "kdf_internal",
            Self::Rng(_) => "rng_failed",
            Self::WeakMasterPassword => "weak_master_password",
        }
    }
}

/// The per-account Argon2id record (crypto.md §2.2). `alg` is always Argon2id v0x13 and `p` always 1:
/// a record with anything else can't be represented, only refused by [`from_bytes`](Self::from_bytes).
///
/// Holding a `KdfParams` says nothing about its strength; derivations take a [`CheckedKdfParams`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KdfParams {
    m_kib: u32,
    t: u32,
    salt: [u8; SALT_LEN],
}

impl KdfParams {
    /// A record with the given memory (KiB), iterations and salt. Not checked against the floor or
    /// ceiling; see [`check_bounds`](Self::check_bounds).
    pub const fn new(m_kib: u32, t: u32, salt: [u8; SALT_LEN]) -> Self {
        Self { m_kib, t, salt }
    }

    /// A new record with the given cost and a fresh salt (sign-up, `MP` change, upgrade). Draws one
    /// 16-byte salt.
    pub fn with_fresh_salt<R: SecureRng>(
        m_kib: u32,
        t: u32,
        rng: &mut R,
    ) -> Result<Self, RngError> {
        Ok(Self::new(m_kib, t, rng.array::<SALT_LEN>()?))
    }

    /// A new record at [`DEFAULT_M_KIB`] / [`DEFAULT_T`] with a fresh salt. Draws one 16-byte salt.
    pub fn default_with_fresh_salt<R: SecureRng>(rng: &mut R) -> Result<Self, RngError> {
        Self::with_fresh_salt(DEFAULT_M_KIB, DEFAULT_T, rng)
    }

    /// `alg`: always [`ALG_ARGON2ID`].
    pub const fn alg(&self) -> u8 {
        ALG_ARGON2ID
    }

    /// Memory in KiB.
    pub const fn m_kib(&self) -> u32 {
        self.m_kib
    }

    /// Iterations.
    pub const fn t(&self) -> u32 {
        self.t
    }

    /// Lanes: always [`KDF_P`] = 1.
    pub const fn p(&self) -> u32 {
        KDF_P
    }

    /// The salt.
    pub const fn salt(&self) -> &[u8; SALT_LEN] {
        &self.salt
    }

    /// Canonical bytes `alg ‖ m_kib ‖ t ‖ p ‖ salt` (29 B, big-endian; crypto.md §2.2). This is what
    /// travels at pre-login (base64url) and is bound into `bundle_kek`'s AD and the `AccountManifest`.
    pub fn to_bytes(&self) -> [u8; KDF_PARAMS_LEN] {
        let mut e = Encoder::with_capacity(KDF_PARAMS_LEN);
        e.u8(ALG_ARGON2ID)
            .u32(self.m_kib)
            .u32(self.t)
            .u32(KDF_P)
            .fixed(&self.salt);
        let v = e
            .finish()
            .unwrap_or_else(|_| unreachable!("fixed-width fields"));
        <[u8; KDF_PARAMS_LEN]>::try_from(v.as_slice())
            .unwrap_or_else(|_| unreachable!("29 bytes written"))
    }

    /// Parses the canonical 29 bytes. The format check of crypto.md §2.3: `alg == 0x01`, `p == 1`,
    /// exactly 29 bytes, else [`KdfError::Unsupported`]. Cost bounds are checked separately.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KdfError> {
        if bytes.len() != KDF_PARAMS_LEN {
            return Err(KdfError::Unsupported);
        }
        let mut d = Decoder::new(bytes);
        let parsed = (|| {
            let alg = d.u8()?;
            let m_kib = d.u32()?;
            let t = d.u32()?;
            let p = d.u32()?;
            let salt = d.array::<SALT_LEN>()?;
            d.finish()?;
            Ok::<_, crate::encoding::EncodingError>((alg, m_kib, t, p, salt))
        })();
        match parsed {
            Ok((ALG_ARGON2ID, m_kib, t, KDF_P, salt)) => Ok(Self::new(m_kib, t, salt)),
            _ => Err(KdfError::Unsupported),
        }
    }

    /// The compiled-in floor and ceiling (crypto.md §2.3): [`FLOOR_M_KIB`] ≤ `m_kib` ≤
    /// [`CEILING_M_KIB`] and [`FLOOR_T`] ≤ `t` ≤ [`CEILING_T`]. The server runs the same check as
    /// defence in depth on sign-up and `MP` change (api.md `422 kdf_below_floor`). The profile's
    /// raised floor ([`POLICY_FLOOR_M_KIB`], install-policy §3.2 option 10) applies to the records
    /// this device **makes** ([`new_record_for_signup_or_change`]) only: an existing account below
    /// it must still sign in to reach the `MP` change that upgrades its record.
    pub fn check_bounds(&self) -> Result<(), KdfError> {
        if self.m_kib < FLOOR_M_KIB || self.t < FLOOR_T {
            return Err(KdfError::BelowFloor);
        }
        if self.m_kib > CEILING_M_KIB || self.t > CEILING_T {
            return Err(KdfError::AboveCeiling);
        }
        Ok(())
    }

    /// Whether this record's cost is at least `other`'s in both `m_kib` and `t`.
    fn at_least(&self, other: &Self) -> bool {
        self.m_kib >= other.m_kib && self.t >= other.t
    }
}

/// A `KdfParams` record that passed the checks of crypto.md §2.3, bound to the `account_id` it was
/// checked for. Only [`check_prelogin`] (a server-supplied record) and
/// [`new_record_for_signup_or_change`] (a record this device makes, with a salt it draws itself) make
/// one, so Argon2id never runs on unchecked parameters.
///
/// A record the client flows make for a **new** master password (sign-up, `MP` change, recovery:
/// `new_kdf_record` of [`crate::client::SignupFlow`], [`crate::client::Client`],
/// [`crate::client::RecoveryClaim`]) also carries the strength rule that password must meet: the
/// effective `mp_min_bits` (install-policy §3.2 option 7: the compiled anchor raised by the signed
/// account policy) and the account name as a known word. Every derivation with such a record checks
/// it first ([`crate::kdf::derive_master_key`] → [`KdfError::WeakMasterPassword`]), and the flows
/// refuse a record without it, so no client can set a weaker password (IP-9 review M1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedKdfParams {
    account_id: AccountId,
    params: KdfParams,
    new_mp: Option<NewMpRule>,
}

/// The strength rule of a record made for a new master password (see [`CheckedKdfParams`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NewMpRule {
    /// The effective floor, bits (never under [`crate::strength::MIN_MP_BITS`]).
    min_bits: u32,
    /// Words an attacker knows (the account name).
    user_inputs: Vec<String>,
}

impl CheckedKdfParams {
    /// The record.
    pub fn params(&self) -> &KdfParams {
        &self.params
    }

    /// The account the record was checked for (used as HKDF `info` in the auth-key split).
    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The strength floor a new master password must meet with this record (bits; the effective
    /// `mp_min_bits`), `None` for a record that isn't for a new password (pre-login, or one made by
    /// [`new_record_for_signup_or_change`] directly).
    pub fn new_mp_min_bits(&self) -> Option<u32> {
        self.new_mp.as_ref().map(|r| r.min_bits)
    }

    /// The strength check of `mp` as the new master password for this record (D33/D56 against
    /// [`new_mp_min_bits`](Self::new_mp_min_bits), the account name as a known word): what the
    /// derivation enforces, for the client's message before it starts Argon2id. `None` for a record
    /// without the rule.
    pub fn new_mp_strength(
        &self,
        mp: &crate::secret::SecretString,
    ) -> Option<crate::strength::MpStrength> {
        let r = self.new_mp.as_ref()?;
        let inputs: Vec<&str> = r.user_inputs.iter().map(String::as_str).collect();
        Some(crate::strength::estimate_master_password_min(
            mp,
            &inputs,
            f64::from(r.min_bits),
        ))
    }

    /// Attaches the new-password rule: the floor (raised to the compiled one, never lowered) and
    /// the account name. Only the client flows call this.
    pub(crate) fn with_new_mp_rule(mut self, min_bits: u32, username: &str) -> Self {
        let min_bits = min_bits.max(crate::strength::compiled_min_bits_u32());
        let username = username.trim();
        let user_inputs = if username.is_empty() {
            Vec::new()
        } else {
            vec![username.to_owned()]
        };
        self.new_mp = Some(NewMpRule {
            min_bits,
            user_inputs,
        });
        self
    }
}

/// What the device remembers per `(server_origin, username)` (crypto.md §2.3, D31): the `account_id`
/// and the last `KdfParams` it unlocked with. Non-secret; must persist on the device. Update it only
/// with the value [`confirm_after_unlock`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RememberedKdf {
    /// The account id the server gave for this username the first time.
    pub account_id: AccountId,
    /// The record of the last successful unlock.
    pub params: KdfParams,
}

impl RememberedKdf {
    /// Persisted form: `version u32 (`[`REMEMBERED_VERSION`]`) ‖ account_id (16) ‖ KdfParams (29)`,
    /// big-endian.
    pub fn to_bytes(&self) -> [u8; REMEMBERED_LEN] {
        let mut out = [0u8; REMEMBERED_LEN];
        out[..4].copy_from_slice(&REMEMBERED_VERSION.to_be_bytes());
        out[4..4 + ID_LEN].copy_from_slice(self.account_id.as_bytes());
        out[4 + ID_LEN..].copy_from_slice(&self.params.to_bytes());
        out
    }

    /// Parses the persisted form under the [`crate::persist`] policy: a record from a newer core is
    /// [`PersistError::NewerVersion`] (keep it, don't replace it with a fresh one).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PersistError> {
        let (version, rest) = bytes
            .split_first_chunk::<4>()
            .ok_or(PersistError::Malformed("remembered KDF record truncated"))?;
        check_version(u32::from_be_bytes(*version), REMEMBERED_VERSION)?;
        if bytes.len() != REMEMBERED_LEN {
            return Err(PersistError::Malformed("remembered KDF record length"));
        }
        let (id, params) = rest.split_at(ID_LEN);
        let id = <[u8; ID_LEN]>::try_from(id)
            .map_err(|_| PersistError::Malformed("remembered KDF record length"))?;
        Ok(Self {
            account_id: AccountId::from_bytes(id),
            params: KdfParams::from_bytes(params)
                .map_err(|_| PersistError::Malformed("remembered KdfParams"))?,
        })
    }
}

/// The username part of the remembered-record key (crypto.md §2.3): NFC, then lower-case, then NFC
/// again (lower-casing can produce a non-NFC sequence). No trimming.
pub fn normalize_username(username: &str) -> String {
    let lower: String = username.nfc().collect::<String>().to_lowercase();
    lower.nfc().collect()
}

/// What the UI should say after a successful pre-login check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfNotice {
    /// Nothing remembered for this server and username (fresh device): only the floor protects it.
    FirstUse,
    /// Same record as last time.
    Unchanged,
    /// Salt or cost changed (and not lower): show "Your master password or its settings changed on
    /// another device" (crypto.md §2.3).
    Changed,
}

/// Result of [`check_prelogin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreloginCheck {
    /// The record, cleared for Argon2id.
    pub params: CheckedKdfParams,
    /// What to tell the user.
    pub notice: KdfNotice,
}

/// The pre-login check of crypto.md §2.3, run on the server's `{account_id, kdf_params}` **before**
/// Argon2id and before anything is sent. In the table's order: format, floor, ceiling, then (if a
/// record is remembered) `account_id`, then cost not lower than remembered.
pub fn check_prelogin(
    account_id: &AccountId,
    kdf_params: &[u8],
    remembered: Option<&RememberedKdf>,
) -> Result<PreloginCheck, KdfError> {
    let params = KdfParams::from_bytes(kdf_params)?;
    params.check_bounds()?;
    let notice = match remembered {
        None => KdfNotice::FirstUse,
        Some(r) => {
            if r.account_id != *account_id {
                return Err(KdfError::AccountIdChanged);
            }
            if !params.at_least(&r.params) {
                return Err(KdfError::Downgraded);
            }
            if params == r.params {
                KdfNotice::Unchanged
            } else {
                KdfNotice::Changed
            }
        }
    };
    Ok(PreloginCheck {
        params: CheckedKdfParams {
            account_id: *account_id,
            params,
            new_mp: None,
        },
        notice,
    })
}

/// Makes and clears a **new** record on this device: sign-up (`current = None`), `MP` change and
/// `KdfParams` upgrade (`current` = the account's present record; crypto.md §9: never below it). Floor
/// and ceiling as in §2.3. Draws one 16-byte salt (crypto.md §2.2: a fresh salt at sign-up and at every
/// `MP` change), so it can't be handed a record that came from the server: a server-supplied record
/// (pre-login) goes through [`check_prelogin`] and the remembered record, never through this.
///
/// The §9 rule "never above the lowest per-platform ceiling of any enrolled device" needs the device
/// list and per-platform ceilings, which this module doesn't hold; the caller checks it.
pub fn new_record_for_signup_or_change<R: SecureRng>(
    account_id: &AccountId,
    m_kib: u32,
    t: u32,
    current: Option<&KdfParams>,
    rng: &mut R,
) -> Result<CheckedKdfParams, KdfError> {
    let params = KdfParams::with_fresh_salt(m_kib, t, rng)?;
    params.check_bounds()?;
    // The profile's raised floor (install-policy §3.2 option 10) for records this device makes.
    if params.m_kib < POLICY_FLOOR_M_KIB || params.t < POLICY_FLOOR_T {
        return Err(KdfError::BelowFloor);
    }
    if let Some(c) = current
        && !params.at_least(c)
    {
        return Err(KdfError::Downgraded);
    }
    Ok(CheckedKdfParams {
        account_id: *account_id,
        params,
        new_mp: None,
    })
}

/// The "after unlock" row of crypto.md §2.3. Call it once the bundle opened and the `AccountManifest`
/// chain verified (§5.1):
///
/// - `head_params`: the `KdfParams` in the verified head. Must equal the record used.
/// - `signed_since_hwm`: the `KdfParams` of each verified manifest after the device's HWM up to the
///   head. If the record used differs from the remembered one, it must appear there (the signed
///   change to exactly this record).
///
/// Returns the record to persist. On `Err(Mismatch)` the client locks and alerts.
pub fn confirm_after_unlock(
    used: &CheckedKdfParams,
    head_params: &KdfParams,
    remembered: Option<&RememberedKdf>,
    signed_since_hwm: &[KdfParams],
) -> Result<RememberedKdf, KdfError> {
    if used.params != *head_params {
        return Err(KdfError::Mismatch);
    }
    if let Some(r) = remembered {
        if r.account_id != used.account_id {
            return Err(KdfError::Mismatch);
        }
        if r.params != used.params && !signed_since_hwm.contains(&used.params) {
            return Err(KdfError::Mismatch);
        }
    }
    Ok(RememberedKdf {
        account_id: used.account_id,
        params: used.params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: AccountId = AccountId::from_bytes([0x11; 16]);
    const OTHER_ID: AccountId = AccountId::from_bytes([0x22; 16]);

    fn rec(m: u32, t: u32, salt: u8) -> KdfParams {
        KdfParams::new(m, t, [salt; SALT_LEN])
    }

    #[test]
    fn remembered_record_is_versioned() {
        let r = RememberedKdf {
            account_id: ID,
            params: rec(65_536, 3, 7),
        };
        let b = r.to_bytes();
        assert_eq!(&b[..4], &[0, 0, 0, 1]);
        assert_eq!(RememberedKdf::from_bytes(&b), Ok(r));
        let mut newer = b;
        newer[3] = 2;
        assert_eq!(
            RememberedKdf::from_bytes(&newer),
            Err(PersistError::NewerVersion {
                found: 2,
                supported: 1
            })
        );
        // A newer record may be longer; the version decides first.
        let mut longer = newer.to_vec();
        longer.push(0);
        assert_eq!(
            RememberedKdf::from_bytes(&longer).unwrap_err().code(),
            "state_newer_version"
        );
        let mut zero = b;
        zero[3] = 0;
        assert!(matches!(
            RememberedKdf::from_bytes(&zero),
            Err(PersistError::Malformed(_))
        ));
        assert!(RememberedKdf::from_bytes(&b[..REMEMBERED_LEN - 1]).is_err());
        assert!(RememberedKdf::from_bytes(&[]).is_err());
    }

    #[test]
    fn canonical_bytes_round_trip() {
        let p = rec(65_536, 3, 0xab);
        let b = p.to_bytes();
        assert_eq!(&b[..13], &[1, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1]);
        assert_eq!(KdfParams::from_bytes(&b), Ok(p));
        let mut bad = b;
        bad[0] = 2;
        assert_eq!(KdfParams::from_bytes(&bad), Err(KdfError::Unsupported));
        bad = b;
        bad[12] = 2;
        assert_eq!(KdfParams::from_bytes(&bad), Err(KdfError::Unsupported));
        assert_eq!(KdfParams::from_bytes(&b[..28]), Err(KdfError::Unsupported));
    }

    #[test]
    fn bounds() {
        assert_eq!(rec(FLOOR_M_KIB, FLOOR_T, 0).check_bounds(), Ok(()));
        assert_eq!(rec(CEILING_M_KIB, CEILING_T, 0).check_bounds(), Ok(()));
        assert_eq!(
            rec(FLOOR_M_KIB - 1, 3, 0).check_bounds(),
            Err(KdfError::BelowFloor)
        );
        assert_eq!(
            rec(FLOOR_M_KIB, 2, 0).check_bounds(),
            Err(KdfError::BelowFloor)
        );
        assert_eq!(
            rec(CEILING_M_KIB + 1, 3, 0).check_bounds(),
            Err(KdfError::AboveCeiling)
        );
        assert_eq!(
            rec(FLOOR_M_KIB, CEILING_T + 1, 0).check_bounds(),
            Err(KdfError::AboveCeiling)
        );
    }

    #[test]
    fn prelogin_rules() {
        let r = RememberedKdf {
            account_id: ID,
            params: rec(131_072, 4, 1),
        };
        let same = rec(131_072, 4, 1).to_bytes();
        assert_eq!(
            check_prelogin(&ID, &same, Some(&r)).unwrap().notice,
            KdfNotice::Unchanged
        );
        assert_eq!(
            check_prelogin(&ID, &same, None).unwrap().notice,
            KdfNotice::FirstUse
        );
        let new_salt = rec(131_072, 4, 2).to_bytes();
        assert_eq!(
            check_prelogin(&ID, &new_salt, Some(&r)).unwrap().notice,
            KdfNotice::Changed
        );
        assert_eq!(
            check_prelogin(&OTHER_ID, &same, Some(&r)).unwrap_err(),
            KdfError::AccountIdChanged
        );
        assert_eq!(
            check_prelogin(&ID, &rec(65_536, 4, 1).to_bytes(), Some(&r)).unwrap_err(),
            KdfError::Downgraded
        );
        assert_eq!(
            check_prelogin(&ID, &rec(262_144, 3, 1).to_bytes(), Some(&r)).unwrap_err(),
            KdfError::Downgraded,
            "more memory doesn't excuse fewer iterations"
        );
    }

    #[test]
    fn after_unlock() {
        let old = RememberedKdf {
            account_id: ID,
            params: rec(65_536, 3, 1),
        };
        let used = check_prelogin(&ID, &rec(65_536, 3, 2).to_bytes(), Some(&old))
            .unwrap()
            .params;
        let new = *used.params();
        assert_eq!(
            confirm_after_unlock(&used, &rec(65_536, 3, 3), Some(&old), &[new]),
            Err(KdfError::Mismatch),
            "head carries a different record"
        );
        assert_eq!(
            confirm_after_unlock(&used, &new, Some(&old), &[]),
            Err(KdfError::Mismatch),
            "no signed change since the HWM"
        );
        let saved = confirm_after_unlock(&used, &new, Some(&old), &[old.params, new]).unwrap();
        assert_eq!(saved.params, new);
        assert_eq!(RememberedKdf::from_bytes(&saved.to_bytes()), Ok(saved));
        assert!(confirm_after_unlock(&used, &new, None, &[]).is_ok());
    }

    #[test]
    fn new_record_never_lower() {
        use crate::rng::FixedRng;
        let cur = rec(131_072, 4, 1);
        let mut rng = FixedRng::new([[9u8; SALT_LEN]]);
        let made = new_record_for_signup_or_change(&ID, 131_072, 4, Some(&cur), &mut rng).unwrap();
        assert_eq!(
            made.params(),
            &rec(131_072, 4, 9),
            "salt drawn from the RNG"
        );
        let mut rng = FixedRng::new([[9u8; SALT_LEN]]);
        assert_eq!(
            new_record_for_signup_or_change(&ID, 65_536, 4, Some(&cur), &mut rng),
            Err(KdfError::Downgraded)
        );
        let mut rng = FixedRng::new([[9u8; SALT_LEN]]);
        assert_eq!(
            new_record_for_signup_or_change(&ID, 1024, 1, None, &mut rng),
            Err(KdfError::BelowFloor)
        );
    }

    #[test]
    fn username_key() {
        assert_eq!(normalize_username("Ole\u{0301}"), "ol\u{e9}");
        assert_eq!(normalize_username("OL\u{c9}"), "ol\u{e9}");
        assert_eq!(normalize_username(" Alex "), " alex ");
    }
}
