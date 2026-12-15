//! TPM 2.0 device keys and quick unlock on Linux (crypto §8.1, §8.3; threat-model OPEN-10).
//!
//! Two things live in the TPM, both as ordinary objects under the storage root key (SRK):
//!
//! - [`TpmSigner`]: the `DeviceSignKP` (ECDSA P-256). The TPM makes the key and signs with it; the
//!   private part leaves the TPM only encrypted by the SRK, so the key blob in
//!   `~/.local/share/pvault/` works on this TPM only. No auth value: any process that can open the TPM
//!   and read the blob can ask for signatures, but none can copy the key (§8.1).
//! - [`TpmUnlockKey`]: the `DeviceUnlockKey` of quick unlock. A sealed data object holding the 32 B
//!   `LocalWrapKey`, whose policy is `PolicyAuthValue` and whose auth value is the local unlock PIN.
//!   The object is not `noDA`, so every wrong PIN counts towards the TPM's dictionary-attack lockout.
//!   [`seal_quick_unlock`] / [`open_quick_unlock`] put it together with core's local blob (§8.3).
//!
//! The SRK is the standard TCG ECC P-256 storage key template, re-created with `TPM2_CreatePrimary`
//! on each use (it is derived from the owner seed, so it is the same key every time). Nothing is made
//! persistent in the TPM, and nothing needs root.
//!
//! Every key blob records the SRK's name at creation (P3A-12). Before a blob is loaded or a salted
//! session is started, the freshly re-created SRK's name must match it; otherwise the blob is
//! [`TpmError::KeyUnusable`]. That pins the salt key: an interposer on a discrete TPM's bus can't
//! substitute its own SRK public key later. The pin is trust on first use: it can't catch an
//! interposer that was already there when the signer was made. [`seal_quick_unlock_pinned`] seals
//! a new quick-unlock key against the signer's pinned SRK, so a seal is covered too.
//!
//! The PIN and the `LocalWrapKey` never cross the bus in clear: seal and unseal run in a session
//! salted with the SRK (ECDH), with parameter encryption (AES-128-CFB) on the command (`TPM2_Create`'s
//! `inSensitive`) and on the response (`TPM2_Unseal`'s `outData`). `PolicyAuthValue` proves the PIN by
//! HMAC, never by sending it. This matters for a discrete TPM on the LPC/SPI bus; for a firmware TPM
//! (AMD fTPM, Intel PTT) it costs nothing.
//!
//! Detection: [`probe`] tells "no TPM" and "no access" (`/dev/tpmrm0` absent or `EACCES`; alice must
//! be in group `tss`) apart from a TPM that works. On either of the first two the caller falls back to
//! the software signer and MP-only unlock.

#![allow(clippy::module_name_repetitions)]

mod approval;
mod attest;
pub mod ekcert;
mod signer;
mod unlock;

pub use approval::TpmApprovalKey;
pub use attest::{AttestationKey, EkAlg, EkInfo, TpmCertifyOut, read_ek};
pub use signer::TpmSigner;
#[doc(hidden)]
pub use unlock::policy_auth_value_digest as unlock_policy_digest;
pub use unlock::{
    MAX_PIN_LEN, MIN_PIN_LEN, TpmUnlockKey, UnlockPin, open_quick_unlock, seal_quick_unlock,
    seal_quick_unlock_pinned,
};

use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use pvault_core::device::{BOOT_ID_LEN, DeviceError};
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::{CapabilityType, PropertyTag, SessionType, Tss2ResponseCodeKind};
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    CapabilityData, EccParameter, EccPoint, Public, PublicBuilder, PublicEccParametersBuilder,
    SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::DeviceConfig;
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::{Context, TctiNameConf};

/// The kernel's TPM resource manager device, the default target.
pub const DEFAULT_DEVICE: &str = "/dev/tpmrm0";

/// Which TPM to talk to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmTarget {
    /// A character device, normally [`DEFAULT_DEVICE`] (the in-kernel resource manager). Never
    /// `/dev/tpm0`: without the resource manager, two processes would trample each other's objects.
    Device(PathBuf),
    /// A TCTI configuration string for tests and tools, e.g. `swtpm:host=127.0.0.1,port=2321`.
    Tcti(String),
}

impl Default for TpmTarget {
    fn default() -> Self {
        Self::Device(PathBuf::from(DEFAULT_DEVICE))
    }
}

impl TpmTarget {
    fn tcti(&self) -> Result<TctiNameConf, TpmError> {
        match self {
            Self::Device(path) => {
                let path = path.to_str().ok_or(TpmError::Malformed("device path"))?;
                DeviceConfig::from_str(path)
                    .map(TctiNameConf::Device)
                    .map_err(|e| TpmError::tss("tcti", e))
            }
            Self::Tcti(conf) => TctiNameConf::from_str(conf).map_err(|e| TpmError::tss("tcti", e)),
        }
    }

    /// Opens an ESAPI context. For a device, checks the node first so a missing TPM and a missing
    /// `tss` group membership come back as [`TpmError::Absent`] / [`TpmError::NoAccess`].
    pub(crate) fn open(&self) -> Result<Context, TpmError> {
        if let Self::Device(path) = self {
            check_device(path)?;
        }
        Context::new(self.tcti()?).map_err(|e| TpmError::tss("open", e))
    }
}

fn check_device(path: &Path) -> Result<(), TpmError> {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(TpmError::Absent(path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err(TpmError::NoAccess(path.to_path_buf()))
        }
        Err(e) => Err(TpmError::Io(e.kind())),
    }
}

/// Everything the TPM layer can fail with. Never carries the PIN or key material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TpmError {
    /// No TPM device node: use the software signer and MP-only unlock.
    #[error("no TPM at {0}")]
    Absent(PathBuf),
    /// The device exists but this user can't open it (not in group `tss`): same fallback.
    #[error("no access to {0} (is the user in group `tss`?)")]
    NoAccess(PathBuf),
    /// The PIN is wrong. The TPM's lockout counter went up by one. `tries_left` is how many more
    /// wrong PINs the TPM takes before its lockout (if the TPM reports it).
    #[error("wrong PIN")]
    WrongPin {
        /// `max_tries - counter` after this failure.
        tries_left: Option<u32>,
    },
    /// The TPM is in dictionary-attack lockout: no PIN is checked until it recovers (one try back
    /// every `interval_s`). Quick unlock is unusable until then: unlock with the master password.
    #[error("the TPM is locked out after too many wrong PINs; unlock with the master password")]
    LockedOut {
        /// Seconds per recovered try (`TPM_PT_LOCKOUT_INTERVAL`).
        interval_s: Option<u32>,
    },
    /// The TPM refuses the key blob: it was made by another TPM, or this TPM was cleared (new owner
    /// seed, new SRK). The blob is dead: for the signer, enrol again; for quick unlock, use the MP.
    #[error("the TPM can't use this key blob (other TPM, or the TPM was cleared)")]
    KeyUnusable,
    /// The owner hierarchy has a password, so the SRK can't be created without it.
    #[error("the TPM owner hierarchy has a password; pvault can't create its storage key")]
    OwnerAuthSet,
    /// The PIN is outside [`MIN_PIN_LEN`]..=[`MAX_PIN_LEN`] bytes or contains a NUL.
    #[error("the PIN must be {MIN_PIN_LEN} to {MAX_PIN_LEN} bytes and contain no NUL")]
    PinFormat,
    /// A blob or a TPM answer that doesn't have the expected shape. Names the field, not its content.
    #[error("malformed TPM data: {0}")]
    Malformed(&'static str),
    /// Core's local-blob checks: `StaleBootId` / `Expired` (delete the blob unread), `DecryptFailed`
    /// (wrong account/device/epoch/KdfParams, or a tampered blob).
    #[error(transparent)]
    Local(#[from] DeviceError),
    /// Reading `/proc/sys/kernel/random/boot_id` or opening the device failed.
    #[error("I/O error: {0}")]
    Io(io::ErrorKind),
    /// Any other TSS / TPM error, with the step it happened in.
    #[error("TPM error in {op}: {detail}")]
    Tss {
        /// The step (`create_primary`, `sign`, …).
        op: &'static str,
        /// The TSS error text (a response code, never data).
        detail: String,
    },
}

impl TpmError {
    pub(crate) fn tss(op: &'static str, e: tss_esapi::Error) -> Self {
        Self::Tss {
            op,
            detail: e.to_string(),
        }
    }

    /// Stable snake_case code for logs and IPC.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Absent(_) => "tpm_absent",
            Self::NoAccess(_) => "tpm_no_access",
            Self::WrongPin { .. } => "wrong_pin",
            Self::LockedOut { .. } => "tpm_locked_out",
            Self::KeyUnusable => "tpm_key_unusable",
            Self::OwnerAuthSet => "tpm_owner_auth_set",
            Self::PinFormat => "pin_format",
            Self::Malformed(_) => "tpm_malformed",
            Self::Local(e) => e.code(),
            Self::Io(_) => "io",
            Self::Tss { .. } => "tpm_error",
        }
    }

    /// Whether there is no usable TPM at all, so the caller should use the software fallback.
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Absent(_) | Self::NoAccess(_))
    }

    /// Whether a quick-unlock record that produced this error must be deleted, after which the next
    /// unlock needs the master password. A wrong PIN keeps it (the caller counts attempts, see
    /// [`open_quick_unlock`]); a lockout keeps it too (it works again after the TPM recovers).
    pub fn discards_quick_unlock(&self) -> bool {
        matches!(
            self,
            Self::KeyUnusable
                | Self::Malformed(_)
                | Self::Local(
                    DeviceError::StaleBootId
                        | DeviceError::Expired
                        | DeviceError::DecryptFailed
                        | DeviceError::Malformed(_)
                )
        )
    }
}

// --- TPM information and dictionary-attack state ---------------------------------------------------

/// The TPM's dictionary-attack (DA) state (TPM 2.0 Part 1 §19.8). Applies to every object without
/// `noDA`, here the quick-unlock key: each wrong PIN adds one to `counter`; at `max_tries` the TPM
/// refuses all DA-protected authorisations; `counter` drops by one every `interval_s`. Only the
/// lockout hierarchy (`TPM2_DictionaryAttackLockReset`) resets it at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaStatus {
    /// `TPM_PT_LOCKOUT_COUNTER`.
    pub counter: u32,
    /// `TPM_PT_MAX_AUTH_FAIL`.
    pub max_tries: u32,
    /// `TPM_PT_LOCKOUT_INTERVAL`, seconds per recovered try.
    pub interval_s: u32,
    /// `TPM_PT_LOCKOUT_RECOVERY`, seconds before the lockout hierarchy may try again after its own
    /// failure.
    pub recovery_s: u32,
    /// `TPMA_PERMANENT.inLockout`.
    pub in_lockout: bool,
    /// `TPMA_PERMANENT.ownerAuthSet`: the owner hierarchy has a password (the SRK can't be made).
    pub owner_auth_set: bool,
    /// `TPMA_PERMANENT.lockoutAuthSet`.
    pub lockout_auth_set: bool,
}

impl DaStatus {
    /// Wrong PINs the TPM still takes before lockout.
    pub fn tries_left(&self) -> u32 {
        self.max_tries.saturating_sub(self.counter)
    }
}

/// What [`probe`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmInfo {
    /// `TPM_PT_MANUFACTURER` as text (`"AMD"`, `"INTC"`, `"IBM"` for swtpm, …).
    pub manufacturer: String,
    /// `TPM_PT_FIRMWARE_VERSION_1`, `_2`.
    pub firmware: (u32, u32),
    /// Dictionary-attack state.
    pub da: DaStatus,
}

/// Checks that a TPM is there, that this user may use it and that it answers. Errors that mean "use
/// the software fallback" satisfy [`TpmError::is_unavailable`]. Does not touch the DA counter.
pub fn probe(target: &TpmTarget) -> Result<TpmInfo, TpmError> {
    let mut ctx = target.open()?;
    let manufacturer = ctx
        .get_tpm_property(PropertyTag::Manufacturer)
        .map_err(|e| TpmError::tss("get_capability", e))?
        .unwrap_or(0);
    let fw1 = ctx
        .get_tpm_property(PropertyTag::FirmwareVersion1)
        .map_err(|e| TpmError::tss("get_capability", e))?
        .unwrap_or(0);
    let fw2 = ctx
        .get_tpm_property(PropertyTag::FirmwareVersion2)
        .map_err(|e| TpmError::tss("get_capability", e))?
        .unwrap_or(0);
    let manufacturer = manufacturer
        .to_be_bytes()
        .iter()
        .filter(|b| b.is_ascii_graphic())
        .map(|&b| char::from(b))
        .collect();
    Ok(TpmInfo {
        manufacturer,
        firmware: (fw1, fw2),
        da: da_status_of(&mut ctx)?,
    })
}

/// The current DA state (read fresh: `Context::get_tpm_property` caches, this doesn't).
pub fn da_status(target: &TpmTarget) -> Result<DaStatus, TpmError> {
    da_status_of(&mut target.open()?)
}

pub(crate) fn da_status_of(ctx: &mut Context) -> Result<DaStatus, TpmError> {
    // TPM_PT_PERMANENT (0x200) .. TPM_PT_LOCKOUT_RECOVERY (0x211) in one call.
    let (caps, _) = ctx
        .execute_without_session(|c| {
            c.get_capability(
                CapabilityType::TpmProperties,
                PropertyTag::Permanent as u32,
                0x12,
            )
        })
        .map_err(|e| TpmError::tss("get_capability", e))?;
    let CapabilityData::TpmProperties(props) = caps else {
        return Err(TpmError::Malformed("capability"));
    };
    let get = |tag| props.find(tag).map(|p| p.value());
    let permanent = get(PropertyTag::Permanent).unwrap_or(0);
    Ok(DaStatus {
        counter: get(PropertyTag::LockoutCounter).ok_or(TpmError::Malformed("lockout counter"))?,
        max_tries: get(PropertyTag::MaxAuthFail).ok_or(TpmError::Malformed("max auth fail"))?,
        interval_s: get(PropertyTag::LockoutInterval).unwrap_or(0),
        recovery_s: get(PropertyTag::LockoutRecovery).unwrap_or(0),
        owner_auth_set: permanent & (1 << 0) != 0,
        lockout_auth_set: permanent & (1 << 2) != 0,
        in_lockout: permanent & (1 << 9) != 0,
    })
}

// --- SRK, sessions, blobs ------------------------------------------------------------------------

/// The TCG standard ECC P-256 SRK template ("TCG TPM v2.0 Provisioning Guidance" §7.5.1, the
/// template tpm2-tools and Windows also use): restricted decryption key, AES-128-CFB, `noDA`, empty
/// auth and policy, `unique` = two 32 B zero coordinates.
fn srk_template() -> Result<Public, tss_esapi::Error> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_restricted(true)
        .with_decrypt(true)
        .build()?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(
            PublicEccParametersBuilder::new_restricted_decryption_key(
                SymmetricDefinitionObject::AES_128_CFB,
                EccCurve::NistP256,
            )
            .build()?,
        )
        .with_ecc_unique_identifier(EccPoint::new(
            EccParameter::try_from(vec![0u8; 32])?,
            EccParameter::try_from(vec![0u8; 32])?,
        ))
        .build()
}

/// Creates (re-derives) the SRK. Flush it with `ctx.flush_context(handle.into())` when done.
pub(crate) fn create_srk(ctx: &mut Context) -> Result<KeyHandle, TpmError> {
    let template = srk_template().map_err(|e| TpmError::tss("srk_template", e))?;
    ctx.execute_with_session(Some(AuthSession::Password), |c| {
        c.create_primary(Hierarchy::Owner, template, None, None, None, None)
    })
    .map(|r| r.key_handle)
    .map_err(|e| match kind(e) {
        Some(Tss2ResponseCodeKind::AuthFail | Tss2ResponseCodeKind::BadAuth) => {
            TpmError::OwnerAuthSet
        }
        _ => TpmError::tss("create_primary", e),
    })
}

/// Starts a session salted with the SRK (`tpm_key` = SRK: the salt goes to the TPM under ECDH, so a
/// bus observer can't derive the session key) with AES-128-CFB parameter encryption both ways.
pub(crate) fn salted_session(
    ctx: &mut Context,
    srk: KeyHandle,
    kind: SessionType,
) -> Result<AuthSession, TpmError> {
    let session = ctx
        .start_auth_session(
            Some(srk),
            None,
            None,
            kind,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|e| TpmError::tss("start_auth_session", e))?
        .ok_or(TpmError::Malformed("session"))?;
    let (attrs, mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .build();
    ctx.tr_sess_set_attributes(session, attrs, mask)
        .map_err(|e| TpmError::tss("session_attributes", e))?;
    Ok(session)
}

/// The response-code kind of a TSS error, if it came from the TPM.
pub(crate) fn kind(e: tss_esapi::Error) -> Option<Tss2ResponseCodeKind> {
    match e {
        tss_esapi::Error::Tss2Error(rc) => rc.kind(),
        tss_esapi::Error::WrapperError(_) => None,
    }
}

/// Maps a `TPM2_Load` failure: integrity / bad-key errors mean the blob belongs to another SRK.
pub(crate) fn load_error(e: tss_esapi::Error) -> TpmError {
    match kind(e) {
        Some(
            Tss2ResponseCodeKind::Integrity
            | Tss2ResponseCodeKind::Key
            | Tss2ResponseCodeKind::KeySize
            | Tss2ResponseCodeKind::Size
            | Tss2ResponseCodeKind::Value,
        ) => TpmError::KeyUnusable,
        _ => TpmError::tss("load", e),
    }
}

/// The SRK's TPM name (`nameAlg ‖ H(TPMT_PUBLIC)`) as ESYS computed it from `TPM2_CreatePrimary`'s
/// `outPublic`: the same public key ESYS encrypts a session salt to.
pub(crate) fn srk_name(ctx: &mut Context, srk: KeyHandle) -> Result<Vec<u8>, TpmError> {
    ctx.tr_get_name(srk.into())
        .map(|n| n.value().to_vec())
        .map_err(|e| TpmError::tss("tr_get_name", e))
}

/// Checks the SRK against the name pinned in a key blob (P3A-12). A different SRK means this TPM was
/// cleared (new owner seed: the blob can't load anyway) or someone between us and a discrete TPM
/// answered `TPM2_CreatePrimary` with their own key so they could read the salt. Either way the
/// blob is unusable here, so it is [`TpmError::KeyUnusable`], checked before any salted session.
pub(crate) fn check_srk(
    ctx: &mut Context,
    srk: KeyHandle,
    pinned: Option<&[u8]>,
) -> Result<(), TpmError> {
    match pinned {
        Some(pinned) if srk_name(ctx, srk)? != pinned => Err(TpmError::KeyUnusable),
        _ => Ok(()),
    }
}

/// Version 1 blobs (before P3A-12) carry no SRK name; they are still read, without the check.
const BLOB_MAGIC_V1: &[u8; 6] = b"pvtpm\x01";
const BLOB_MAGIC_V2: &[u8; 6] = b"pvtpm\x02";

/// What a key blob holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum BlobKind {
    Signer = 1,
    Unlock = 2,
    Approval = 3,
}

/// A parsed key blob.
pub(crate) struct Blob {
    pub public: Public,
    pub private: tss_esapi::structures::Private,
    /// The SRK's name when the object was created; `None` in a version 1 blob.
    pub srk_name: Option<Vec<u8>>,
}

/// `"pvtpm" 0x02 ‖ kind u8 ‖ len u16 ‖ TPMT_PUBLIC ‖ len u16 ‖ TPM2B_PRIVATE buffer ‖ len u16 ‖
/// SRK name` (lengths big-endian). The private part is the TPM's own encryption under the SRK:
/// useless off this TPM. Version 1 is the same without the SRK name.
pub(crate) fn encode_blob(
    kind: BlobKind,
    public: &Public,
    private: &tss_esapi::structures::Private,
    srk_name: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let public = public
        .marshall()
        .map_err(|e| TpmError::tss("marshall", e))?;
    let private = private.value();
    let mut out =
        Vec::with_capacity(BLOB_MAGIC_V2.len() + 7 + public.len() + private.len() + srk_name.len());
    out.extend_from_slice(BLOB_MAGIC_V2);
    out.push(kind as u8);
    for part in [&public[..], private, srk_name] {
        let len = u16::try_from(part.len()).map_err(|_| TpmError::Malformed("blob part"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// Parses [`encode_blob`]'s output (version 1 or 2).
pub(crate) fn decode_blob(kind: BlobKind, blob: &[u8]) -> Result<Blob, TpmError> {
    let (v2, rest) = if let Some(rest) = blob.strip_prefix(BLOB_MAGIC_V2) {
        (true, rest)
    } else if let Some(rest) = blob.strip_prefix(BLOB_MAGIC_V1) {
        (false, rest)
    } else {
        return Err(TpmError::Malformed("blob header"));
    };
    let (&k, mut rest) = rest
        .split_first()
        .ok_or(TpmError::Malformed("blob header"))?;
    if k != kind as u8 {
        return Err(TpmError::Malformed("blob kind"));
    }
    let mut take = || -> Result<&[u8], TpmError> {
        if rest.len() < 2 {
            return Err(TpmError::Malformed("blob length"));
        }
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        let part = rest
            .get(2..2 + len)
            .ok_or(TpmError::Malformed("blob length"))?;
        rest = &rest[2 + len..];
        Ok(part)
    };
    let public = take()?;
    let private = take()?;
    let srk_name = if v2 {
        let name = take()?;
        // nameAlg (2 B) + a digest: never empty in a blob we wrote.
        if name.len() < 3 {
            return Err(TpmError::Malformed("blob srk name"));
        }
        Some(name.to_vec())
    } else {
        None
    };
    if !rest.is_empty() {
        return Err(TpmError::Malformed("blob trailing bytes"));
    }
    let public = Public::unmarshall(public).map_err(|_| TpmError::Malformed("blob public"))?;
    let private = tss_esapi::structures::Private::try_from(private)
        .map_err(|_| TpmError::Malformed("blob private"))?;
    Ok(Blob {
        public,
        private,
        srk_name,
    })
}

// --- boot id ---------------------------------------------------------------------------------------

/// This boot's id (`/proc/sys/kernel/random/boot_id`, a UUID) as 16 raw bytes (crypto §8.3).
pub fn current_boot_id() -> Result<[u8; BOOT_ID_LEN], TpmError> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| TpmError::Io(e.kind()))?;
    parse_boot_id(&text)
}

fn parse_boot_id(text: &str) -> Result<[u8; BOOT_ID_LEN], TpmError> {
    let hex: Vec<u8> = text.trim().bytes().filter(|&b| b != b'-').collect();
    if hex.len() != 2 * BOOT_ID_LEN {
        return Err(TpmError::Malformed("boot_id"));
    }
    let mut out = [0u8; BOOT_ID_LEN];
    for (o, pair) in out.iter_mut().zip(hex.chunks(2)) {
        let s = std::str::from_utf8(pair).map_err(|_| TpmError::Malformed("boot_id"))?;
        *o = u8::from_str_radix(s, 16).map_err(|_| TpmError::Malformed("boot_id"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_id_parses_the_kernel_format() {
        let id = parse_boot_id("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n").unwrap();
        assert_eq!(id[0], 0x0f);
        assert_eq!(id[15], 0xf0);
        assert!(parse_boot_id("0f1e").is_err());
        assert!(parse_boot_id("zz1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").is_err());
        // The running kernel's own value parses.
        assert!(current_boot_id().is_ok());
    }

    #[test]
    fn blob_round_trip_and_refusals() {
        let public = srk_template().unwrap();
        let private = tss_esapi::structures::Private::try_from(vec![7u8; 40]).unwrap();
        let name = [0x00, 0x0b, 9, 9, 9];
        let blob = encode_blob(BlobKind::Signer, &public, &private, &name).unwrap();
        let b = decode_blob(BlobKind::Signer, &blob).unwrap();
        assert_eq!(b.public, public);
        assert_eq!(b.private.value(), private.value());
        assert_eq!(b.srk_name.as_deref(), Some(&name[..]));
        // A version 1 blob (no SRK name) still parses, without a pin.
        let marshalled = public.marshall().unwrap();
        let mut v1 = b"pvtpm\x01\x01".to_vec();
        for part in [&marshalled[..], private.value()] {
            v1.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
            v1.extend_from_slice(part);
        }
        let b1 = decode_blob(BlobKind::Signer, &v1).unwrap();
        assert_eq!(b1.public, public);
        assert!(b1.srk_name.is_none());
        // An empty SRK name in a version 2 blob is refused.
        assert!(
            encode_blob(BlobKind::Signer, &public, &private, &[])
                .map(|b| decode_blob(BlobKind::Signer, &b).is_err())
                .unwrap()
        );
        assert!(matches!(
            decode_blob(BlobKind::Unlock, &blob),
            Err(TpmError::Malformed("blob kind"))
        ));
        let mut long = blob.clone();
        long.push(0);
        assert!(decode_blob(BlobKind::Signer, &long).is_err());
        assert!(decode_blob(BlobKind::Signer, &blob[..blob.len() - 1]).is_err());
        assert!(decode_blob(BlobKind::Signer, b"pvtpm").is_err());
    }

    #[test]
    fn missing_device_is_absent() {
        let t = TpmTarget::Device(PathBuf::from("/nonexistent/tpmrm0"));
        let e = probe(&t).unwrap_err();
        assert!(matches!(e, TpmError::Absent(_)), "{e}");
        assert!(e.is_unavailable());
    }
}
