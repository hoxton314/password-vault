//! `DeviceUnlockKey` in the TPM and the quick-unlock record (crypto §8.3, "Linux, TPM 2.0").
//!
//! Why `PolicyAuthValue` rather than a plain `userWithAuth` auth value: both make the TPM check the
//! PIN by HMAC and both count wrong PINs in the DA counter (the object is not `noDA`). The spec names
//! `PolicyAuthValue`; with `userWithAuth` clear, the PIN is the **only** way to use the object, and
//! the policy can grow later (e.g. `PolicyPCR`, OPEN-8) without changing the object's shape. Never
//! `PolicyPassword`: that sends the PIN in clear.

use pvault_core::device::{
    BOOT_ID_LEN, LocalUnlockContext, LocalWrapKey, StoredLocalUnlock, encode_stored_local_unlock,
    seal_local_unlock,
};
use pvault_core::kdf::Kek;
use pvault_core::rng::OsRng;
use pvault_core::secret::{SecretArray, SecretBytes};
use sha2::{Digest as _, Sha256};
use tss_esapi::Context;
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::constants::{SessionType, Tss2ResponseCodeKind};
use tss_esapi::handles::{KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Auth, Digest, KeyedHashScheme, Public, PublicBuilder, PublicKeyedHashParameters, SensitiveData,
};

use super::{
    BlobKind, TpmError, TpmTarget, check_srk, create_srk, da_status_of, decode_blob, encode_blob,
    kind, load_error, salted_session, srk_name,
};

/// Shortest accepted PIN, in bytes.
pub const MIN_PIN_LEN: usize = 4;
/// Longest accepted PIN, in bytes: a TPM auth value is at most the name-hash size (SHA-256, 32 B).
pub const MAX_PIN_LEN: usize = 32;

/// `TPM_CC_PolicyAuthValue`.
const TPM_CC_POLICY_AUTH_VALUE: u32 = 0x0000_016B;

/// The local unlock PIN as the TPM auth value: 4–32 bytes as typed (UTF-8), no NUL (the TPM strips
/// trailing zero bytes from auth values, so a NUL would make two PINs equal). Zeroized on drop.
pub struct UnlockPin(SecretBytes);

impl UnlockPin {
    /// Checks the length and copies the PIN.
    pub fn new(pin: &[u8]) -> Result<Self, TpmError> {
        if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&pin.len()) || pin.contains(&0) {
            return Err(TpmError::PinFormat);
        }
        Ok(Self(SecretBytes::from_slice(pin)))
    }

    pub(crate) fn auth(&self) -> Result<Auth, TpmError> {
        let mut v = Vec::with_capacity(self.0.len());
        v.extend_from_slice(self.0.expose_secret());
        // `Auth` keeps its bytes in `Zeroizing`; the TPM2B copy inside ESYS is wiped by tss-esapi.
        Auth::try_from(v).map_err(|e| TpmError::tss("auth", e))
    }
}

impl core::fmt::Debug for UnlockPin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnlockPin(..)")
    }
}

/// The policy digest of a policy that is just `TPM2_PolicyAuthValue` (TPM 2.0 Part 3 §23.17):
/// `SHA-256(0³² ‖ TPM_CC_PolicyAuthValue)`.
#[doc(hidden)]
pub fn policy_auth_value_digest() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8; 32]);
    h.update(TPM_CC_POLICY_AUTH_VALUE.to_be_bytes());
    h.finalize().into()
}

/// The sealed object's template: a keyed-hash data object, bound to this TPM and parent, usable only
/// through its policy (`userWithAuth` clear), DA-protected (`noDA` clear).
fn sealed_template() -> Result<Public, tss_esapi::Error> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(false)
        .with_no_da(false)
        .build()?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_auth_policy(Digest::try_from(policy_auth_value_digest().to_vec())?)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
}

fn check_sealed_template(public: &Public) -> Result<(), TpmError> {
    let expected = sealed_template().map_err(|e| TpmError::tss("sealed_template", e))?;
    let same = public.object_attributes() == expected.object_attributes()
        && public.name_hashing_algorithm() == expected.name_hashing_algorithm()
        && public.auth_policy() == expected.auth_policy()
        && matches!(public, Public::KeyedHash { parameters, .. }
            if matches!(&expected, Public::KeyedHash { parameters: p, .. } if p == parameters));
    if same {
        Ok(())
    } else {
        Err(TpmError::Malformed("unlock key template"))
    }
}

fn flush_session(ctx: &mut Context, session: AuthSession) {
    let handle: ObjectHandle = SessionHandle::from(session).into();
    let _ = ctx.flush_context(handle);
}

/// The `DeviceUnlockKey`: wraps and unwraps a `LocalWrapKey` under a PIN (crypto §8.3). Each call
/// opens its own TPM connection; seal ~ one `TPM2_Create`, unseal ~ `Load` + policy + `Unseal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmUnlockKey {
    target: TpmTarget,
}

impl TpmUnlockKey {
    /// Uses `target`.
    pub fn new(target: TpmTarget) -> Self {
        Self { target }
    }

    /// Seals `key` with `pin`: returns `platform_wrap` (our blob around `TPM2_Create`'s output).
    /// The SRK isn't checked against an earlier pin (trust on first use); prefer
    /// [`seal_pinned`](Self::seal_pinned).
    pub fn seal(&self, key: &LocalWrapKey, pin: &UnlockPin) -> Result<Vec<u8>, TpmError> {
        self.seal_pinned(key, pin, None)
    }

    /// [`seal`](Self::seal), but first checks the SRK's name against `srk_name` (the signer's,
    /// [`super::TpmSigner::srk_name`]); a different SRK is [`TpmError::KeyUnusable`] and nothing
    /// is sent under a salted session.
    pub fn seal_pinned(
        &self,
        key: &LocalWrapKey,
        pin: &UnlockPin,
        srk_name: Option<&[u8]>,
    ) -> Result<Vec<u8>, TpmError> {
        let mut ctx = self.target.open()?;
        let srk = create_srk(&mut ctx)?;
        let out =
            check_srk(&mut ctx, srk, srk_name).and_then(|()| seal_under(&mut ctx, srk, key, pin));
        let _ = ctx.flush_context(srk.into());
        out
    }

    /// Unseals with `pin`. Errors: [`TpmError::WrongPin`] (the DA counter went up),
    /// [`TpmError::LockedOut`] (use the master password), [`TpmError::KeyUnusable`] (TPM cleared).
    pub fn unseal(&self, platform_wrap: &[u8], pin: &UnlockPin) -> Result<LocalWrapKey, TpmError> {
        let b = decode_blob(BlobKind::Unlock, platform_wrap)?;
        check_sealed_template(&b.public)?;
        let mut ctx = self.target.open()?;
        let srk = create_srk(&mut ctx)?;
        // The pin is checked before the salted policy session that carries the PIN's HMAC and
        // brings back the LocalWrapKey.
        let loaded = check_srk(&mut ctx, srk, b.srk_name.as_deref()).and_then(|()| {
            ctx.execute_with_session(Some(AuthSession::Password), |c| {
                c.load(srk, b.private, b.public)
            })
            .map_err(load_error)
        });
        let out = match loaded {
            Ok(obj) => {
                let out = unseal_loaded(&mut ctx, srk, obj, pin);
                let _ = ctx.flush_context(obj.into());
                out
            }
            Err(e) => Err(e),
        };
        let _ = ctx.flush_context(srk.into());
        out
    }
}

fn seal_under(
    ctx: &mut Context,
    srk: KeyHandle,
    key: &LocalWrapKey,
    pin: &UnlockPin,
) -> Result<Vec<u8>, TpmError> {
    let template = sealed_template().map_err(|e| TpmError::tss("sealed_template", e))?;
    let mut data = Vec::with_capacity(32);
    data.extend_from_slice(key.expose_secret());
    let data = SensitiveData::try_from(data).map_err(|e| TpmError::tss("sensitive", e))?;
    let auth = pin.auth()?;
    // inSensitive (PIN + key) is the first command parameter: the salted session encrypts it.
    let session = salted_session(ctx, srk, SessionType::Hmac)?;
    let created = ctx.execute_with_session(Some(session), |c| {
        c.create(srk, template, Some(auth), Some(data), None, None)
    });
    flush_session(ctx, session);
    let created = created.map_err(|e| TpmError::tss("create", e))?;
    let name = srk_name(ctx, srk)?;
    encode_blob(
        BlobKind::Unlock,
        &created.out_public,
        &created.out_private,
        &name,
    )
}

fn unseal_loaded(
    ctx: &mut Context,
    srk: KeyHandle,
    obj: KeyHandle,
    pin: &UnlockPin,
) -> Result<LocalWrapKey, TpmError> {
    ctx.tr_set_auth(obj.into(), pin.auth()?)
        .map_err(|e| TpmError::tss("set_auth", e))?;
    // A policy session salted with the SRK: PolicyAuthValue makes the PIN part of the session's HMAC
    // key, and the encrypt attribute protects outData (the LocalWrapKey) on the way back.
    let session = salted_session(ctx, srk, SessionType::Policy)?;
    let result = PolicySession::try_from(session)
        .map_err(|e| TpmError::tss("policy_session", e))
        .and_then(|policy| {
            ctx.policy_auth_value(policy)
                .map_err(|e| TpmError::tss("policy_auth_value", e))
        })
        .and_then(|()| {
            ctx.execute_with_session(Some(session), |c| c.unseal(obj.into()))
                .map_err(|e| unseal_error(ctx, e))
        });
    flush_session(ctx, session);
    let data = result?;
    let arr = SecretArray::<32>::from_slice(data.value())
        .map_err(|_| TpmError::Malformed("unsealed length"))?;
    Ok(LocalWrapKey::from_secret(arr))
}

/// Maps an unseal failure. The DA state is read after the failure, so `tries_left` already counts it.
fn unseal_error(ctx: &mut Context, e: tss_esapi::Error) -> TpmError {
    match kind(e) {
        Some(Tss2ResponseCodeKind::AuthFail) => TpmError::WrongPin {
            tries_left: da_status_of(ctx).ok().map(|d| d.tries_left()),
        },
        Some(Tss2ResponseCodeKind::Lockout) => TpmError::LockedOut {
            interval_s: da_status_of(ctx).ok().map(|d| d.interval_s),
        },
        _ => TpmError::tss("unseal", e),
    }
}

/// Seals `KEK` for quick unlock at an `MP` entry (crypto §8.3): a fresh `LocalWrapKey` seals `KEK`
/// (core), the TPM seals the `LocalWrapKey` under `pin`, and the result is `stored`, to be written
/// to `$XDG_RUNTIME_DIR/pvault/` (mode 0600). `boot_id` is [`super::current_boot_id`];
/// `not_after_ms` the local copy of the D22 limit.
pub fn seal_quick_unlock(
    target: &TpmTarget,
    kek: &Kek,
    ctx: &LocalUnlockContext,
    pin: &UnlockPin,
    boot_id: &[u8; BOOT_ID_LEN],
    not_after_ms: u64,
) -> Result<Vec<u8>, TpmError> {
    seal_quick_unlock_pinned(target, None, kek, ctx, pin, boot_id, not_after_ms)
}

/// [`seal_quick_unlock`] with the SRK checked against `srk_name` first (P3A-12): pass the device
/// signer's [`super::TpmSigner::srk_name`], pinned at enrolment, so an SRK swapped in since then
/// never receives the PIN and the `LocalWrapKey`. `None` = no check (a pre-pin signer blob).
pub fn seal_quick_unlock_pinned(
    target: &TpmTarget,
    srk_name: Option<&[u8]>,
    kek: &Kek,
    ctx: &LocalUnlockContext,
    pin: &UnlockPin,
    boot_id: &[u8; BOOT_ID_LEN],
    not_after_ms: u64,
) -> Result<Vec<u8>, TpmError> {
    let (wrap_key, local_blob) = seal_local_unlock(&mut OsRng, kek, ctx, boot_id, not_after_ms)?;
    let platform_wrap = TpmUnlockKey::new(target.clone()).seal_pinned(&wrap_key, pin, srk_name)?;
    Ok(encode_stored_local_unlock(
        &local_blob,
        &platform_wrap,
        boot_id,
        not_after_ms,
    )?)
}

/// Opens `stored` with `pin` and returns `KEK` (crypto §8.3). Core's policy checks (same boot, not
/// expired) run before the TPM is asked anything. On an error with
/// [`TpmError::discards_quick_unlock`] the caller deletes `stored`.
///
/// Wrong PINs: every one costs a TPM DA try ([`TpmError::WrongPin`] says how many the TPM has left).
/// The caller should also delete `stored` after a few wrong PINs in a row (e.g. 5), so a short PIN
/// isn't the only thing standing between a same-uid process and `KEK` for the TPM's whole DA budget.
/// [`TpmError::LockedOut`] means the TPM's lockout is on: say "too many wrong PINs, use your master
/// password".
pub fn open_quick_unlock(
    target: &TpmTarget,
    stored: &[u8],
    ctx: &LocalUnlockContext,
    pin: &UnlockPin,
    boot_id: &[u8; BOOT_ID_LEN],
    now_ms: u64,
) -> Result<Kek, TpmError> {
    let parsed = StoredLocalUnlock::parse(stored, boot_id, now_ms)?;
    let key = TpmUnlockKey::new(target.clone()).unseal(parsed.platform_wrap(), pin)?;
    Ok(parsed.open(&key, ctx)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_rules() {
        assert!(UnlockPin::new(b"123").is_err());
        assert!(UnlockPin::new(b"1234").is_ok());
        assert!(UnlockPin::new(&[b'1'; 32]).is_ok());
        assert!(UnlockPin::new(&[b'1'; 33]).is_err());
        assert!(UnlockPin::new(b"12\x0034").is_err());
        assert_eq!(
            format!("{:?}", UnlockPin::new(b"1234").unwrap()),
            "UnlockPin(..)"
        );
    }

    #[test]
    fn policy_digest_known_value() {
        // tpm2-tools: `tpm2_policyauthvalue` on a fresh SHA-256 trial session.
        let hex: String = policy_auth_value_digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e"
        );
    }

    #[test]
    fn sealed_template_round_trips_the_check() {
        check_sealed_template(&sealed_template().unwrap()).unwrap();
        assert!(check_sealed_template(&super::super::srk_template().unwrap()).is_err());
    }
}
