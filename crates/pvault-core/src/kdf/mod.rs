//! Password KDF and key derivations: Argon2id `KdfParams` checks, `MK` → `AuthKey`/`KEK`, recovery-key
//! derivations and printed encoding (crypto.md §2, §2.1–§2.4, §7.1–§7.4, §11).
//!
//! Client flow at sign-in (crypto.md §2.3, §2.4):
//!
//! 1. [`check_prelogin`] the `{account_id, kdf_params}` from `POST /v1/prelogin` against the device's
//!    [`RememberedKdf`]. This runs **before** any hashing; it is the only way to get a
//!    [`CheckedKdfParams`] for a server-supplied record, and every derivation needs one.
//! 2. [`derive_auth_key_and_kek`]: `MK = Argon2id(NFC(MP), salt, KdfParams)`, then HKDF-Expand to
//!    [`AuthKey`] and [`Kek`]. `MK` is zeroized inside.
//! 3. After the bundle opened and the `AccountManifest` chain verified, [`confirm_after_unlock`] gives
//!    the [`RememberedKdf`] to persist.
//!
//! Sign-up, `MP` change and `KdfParams` upgrade make their record with
//! [`new_record_for_signup_or_change`] instead of step 1: it draws the salt itself, so it never sees a
//! server-supplied record. [`check_prelogin`] is the only path for one.
//!
//! Server side: [`server`] holds `AuthHash` / `RecoveryAuthHash` (Argon2id 19 MiB / t=2 / p=1, no pepper,
//! D32, OPEN-3).
//!
//! Recovery kit: [`RecoveryKey`] (generation, derivations, printed string and QR payload, parsing) and
//! [`kit_self_test`] (crypto.md §7), which opens `bundle_recovery` through
//! [`UserKeyBundle::open_recovery`](crate::keys::UserKeyBundle::open_recovery).
//!
//! The role types cross into other modules: [`Kek`] and [`RecoveryWrapKey`] wrap the user key bundle
//! ([`crate::keys`]), [`Kek`] and [`KdfParams`] bind the device-local unlock blob ([`crate::device`]),
//! [`AuthKey`] is hashed into device-login messages, and [`KdfParams`] goes into the bundle's AD.
//!
//! Owner: the `kdf` Phase 1 module agent.

mod argon;
mod decoy;
mod derive;
mod params;
mod recovery;
pub mod server;

pub use decoy::{DECOY_SECRET_LEN, PreloginDecoy, prelogin_decoy};
#[cfg(any(test, feature = "test-vectors"))]
pub use derive::derive_master_key_unchecked;
pub use derive::{MasterKey, derive_auth_key_and_kek, derive_master_key, normalize_mp};
pub use params::{
    ALG_ARGON2ID, CEILING_M_KIB, CEILING_T, CheckedKdfParams, DEFAULT_M_KIB, DEFAULT_T,
    FLOOR_M_KIB, FLOOR_T, KDF_P, KDF_PARAMS_LEN, KdfError, KdfNotice, KdfParams,
    POLICY_FLOOR_M_KIB, POLICY_FLOOR_T, PreloginCheck, REMEMBERED_LEN, REMEMBERED_VERSION,
    RememberedKdf, SALT_LEN, check_prelogin, confirm_after_unlock, new_record_for_signup_or_change,
    normalize_username,
};
pub use recovery::{
    KitSelfTestError, PRINTED_LEN, PRINTED_PREFIX, QR_ECC_LEVEL, RecoveryKey, RecoveryKitError,
    kit_self_test, kit_self_test_with,
};

crate::secret::secret_key_newtype!(
    /// `AuthKey` (crypto.md §2.4): `HKDF-Expand(MK, "pvault/v1/auth-key"\0 ‖ account_id)`. Sent to the
    /// server at login; the server stores only `AuthHash` ([`server::auth_hash`]). A replayable
    /// credential (CR-22): never log it.
    pub struct AuthKey(32);
);

crate::secret::secret_key_newtype!(
    /// `KEK` (crypto.md §2.4): `HKDF-Expand(MK, "pvault/v1/kek"\0 ‖ account_id)`. Wraps the user key
    /// bundle; never leaves the device.
    pub struct Kek(32);
);

crate::secret::secret_key_newtype!(
    /// `RecoveryWrapKey` (crypto.md §7.1): wraps `bundle_recovery`. In RAM only during recovery,
    /// kit regeneration and the kit self-test.
    pub struct RecoveryWrapKey(32);
);

crate::secret::secret_key_newtype!(
    /// `RecoveryAuthKey` (crypto.md §7.1): sent at `recover/start`; the server stores only
    /// `RecoveryAuthHash` ([`server::recovery_auth_hash`]).
    pub struct RecoveryAuthKey(32);
);
