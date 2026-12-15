//! TPM device keys and quick unlock through NCrypt's **Microsoft Platform Crypto Provider** (PCP),
//! the Windows analog of `pvault_native::tpm` (crypto §8.1, §8.3; D6, D42, D60).
//!
//! Two kinds of PCP key, both **per user** (no `NCRYPT_MACHINE_KEY_FLAG`), non-exportable (no
//! export policy is set; PCP keys can't be exported in clear anyway), made inside the TPM:
//!
//! - `DeviceSignKP`: ECDSA P-256 (`BCRYPT_ECDSA_P256_ALGORITHM`), no usage auth, named
//!   [`sign_key_name`] from the device id. The data dir keeps a [`DeviceKeyRef`] (version + name)
//!   where Linux keeps its TPM key blob (`device-key.tpm`), so the sign-out wipe deletes it too.
//!   Signatures come back as P1363 `r ‖ s` and are normalised to low-S ([`normalize_low_s`]).
//! - `DeviceUnlockKey`: RSA-2048, **usage auth = the quick-unlock PIN** (`NCRYPT_PIN_PROPERTY`),
//!   named [`quick_key_name`] from 16 random bytes. It wraps the 32 B `LocalWrapKey` with
//!   RSA-OAEP-SHA-256; encryption is a public-key operation (no PIN), decryption needs the PIN and
//!   is checked by the TPM, which counts wrong ones in its dictionary-attack (DA) counter. The
//!   `platform_wrap` bytes are a [`QuickWrap`] (version + key name + ciphertext, parsed strictly).
//!
//! **Dictionary-attack limits on Windows are not Linux's** (P9B-2). Windows provisions the TPM's DA
//! parameters itself: 32 failures, then one try back every **10 minutes** (Windows 10 1607 and
//! later, Windows 11), not the 2 hours D60's argument assumes for the desktop's fTPM under Linux. And
//! Windows keeps the TPM owner / lockout authorisation, so an administrator on the machine can reset
//! the lockout counter. The daemon's 5-wrong-PINs record deletion (D60) is unchanged, but direct
//! TPM guessing is much cheaper here, so `pvault-winsvc` requires a PIN of at least **6**
//! characters on Windows (SPEC-DEVIATION, owner to confirm); [`MIN_PIN_CHARS`] below is the
//! format's floor, not the policy.
//!
//! Why RSA-OAEP and not a sealed object like Linux: NCrypt has no "seal" operation for user keys;
//! an asymmetric decryption key whose private half needs the PIN gives the same property (the
//! `LocalWrapKey` comes back only after the TPM accepted the PIN). Its cost is the key generation:
//! RSA-2048 keygen inside a TPM takes from ~1 s to tens of seconds on slow discrete TPMs, so a new
//! key is made only when the user turns quick unlock on (`EnableQuickUnlock`, which is also the
//! only time the backend wraps), on a blocking thread; `examples/tpm-check.rs` measures it.
//!
//! How PCP takes the PIN programmatically: `NCryptSetProperty(NCRYPT_PIN_PROPERTY, <UTF-16 PIN,
//! NUL-terminated>)` on the key handle, before `NCryptFinalizeKey` (sets the key's usage auth) and
//! before `NCryptDecrypt` (proves it). PCP hashes the string (SHA-256 for a PIN set this way) into
//! the TPM auth value; with no UI policy on the key (never set here) and `NCRYPT_SILENT_FLAG` on
//! every call, PCP never shows a prompt. Sources: Microsoft Learn "Key Storage Property
//! Identifiers" (`NCRYPT_PIN_PROPERTY`: "the password for a password-protected key… can only be
//! set"), and the pcpcrypto Go library's notes on PCP passwords
//! (<https://pkg.go.dev/github.com/ElMostafaIdrassi/pcpcrypto>: a password set via
//! `NCRYPT_PIN_PROPERTY` is hashed with SHA-256; a non-UI-compatible key is only usable by
//! setting `NCRYPT_PIN_PROPERTY` or `NCRYPT_PCP_USAGEAUTH_PROPERTY`).
//!
//! Everything in this file is pure (and tested on Linux): HRESULT classification, the PCP
//! platform-type string, the `BCRYPT_ECCPUBLIC_BLOB` layout, low-S normalisation, key names and
//! the two on-disk formats. The Win32 calls are in `pcp` (Windows only).

#[cfg(windows)]
mod pcp;
#[cfg(windows)]
pub use pcp::{QuickKey, SignKey, delete_key, list_keys, probe};

use zeroize::Zeroizing;

// --- HRESULTs ------------------------------------------------------------------------------------

/// The HRESULTs this module names (`winerror.h`; the same values as `windows-sys`'s
/// `Win32::Foundation`, checked by a Windows test). Kept here as `u32` so the classification is
/// tested on Linux.
#[allow(missing_docs)]
pub mod hr {
    pub const NTE_BAD_DATA: u32 = 0x8009_0005;
    pub const NTE_NO_KEY: u32 = 0x8009_000D;
    pub const NTE_NOT_FOUND: u32 = 0x8009_0011;
    pub const NTE_BAD_KEYSET: u32 = 0x8009_0016;
    pub const NTE_PROV_DLL_NOT_FOUND: u32 = 0x8009_001E;
    pub const NTE_NOT_SUPPORTED: u32 = 0x8009_0029;
    pub const NTE_NO_MORE_ITEMS: u32 = 0x8009_002A;
    pub const NTE_DEVICE_NOT_READY: u32 = 0x8009_0030;
    pub const NTE_INCORRECT_PASSWORD: u32 = 0x8009_0033;
    pub const NTE_DEVICE_NOT_FOUND: u32 = 0x8009_0035;
    pub const SCARD_W_WRONG_CHV: u32 = 0x8010_006B;
    pub const SCARD_W_CHV_BLOCKED: u32 = 0x8010_006C;
    /// TPM 1.2 `TPM_E_AUTHFAIL`.
    pub const TPM_E_AUTHFAIL: u32 = 0x8028_0001;
    /// TPM 1.2 `TPM_E_DEFEND_LOCK_RUNNING` (DA lockout).
    pub const TPM_E_DEFEND_LOCK_RUNNING: u32 = 0x8028_0803;
    pub const TPM_20_E_VALUE: u32 = 0x8028_0084;
    pub const TPM_20_E_AUTH_FAIL: u32 = 0x8028_008E;
    pub const TPM_20_E_SIZE: u32 = 0x8028_0095;
    pub const TPM_20_E_KEY: u32 = 0x8028_009C;
    pub const TPM_20_E_INTEGRITY: u32 = 0x8028_009F;
    pub const TPM_20_E_BAD_AUTH: u32 = 0x8028_00A2;
    pub const TPM_20_E_BINDING: u32 = 0x8028_00A5;
    pub const TPM_20_E_LOCKOUT: u32 = 0x8028_0921;
    pub const TBS_E_SERVICE_NOT_RUNNING: u32 = 0x8028_4008;
    pub const TBS_E_TPM_NOT_FOUND: u32 = 0x8028_400F;
    pub const TBS_E_SERVICE_DISABLED: u32 = 0x8028_4010;
    pub const TPM_E_PCP_DEVICE_NOT_READY: u32 = 0x8029_0401;
    pub const TPM_E_PCP_AUTHENTICATION_FAILED: u32 = 0x8029_0408;
    pub const TPM_E_PCP_AUTHENTICATION_IGNORED: u32 = 0x8029_0409;
    pub const TPM_E_PCP_VALIDATION_FAILED: u32 = 0x8029_040C;
    pub const TPM_E_PCP_WRONG_PARENT: u32 = 0x8029_040E;
    pub const TPM_E_LOCKED_OUT: u32 = 0x8029_041B;
    pub const TPM_E_VERSION_NOT_SUPPORTED: u32 = 0x8029_041D;
    pub const TPM_E_PCP_KEY_HANDLE_INVALIDATED: u32 = 0x8029_0422;
}

/// What an NCrypt / TPM failure means for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HrKind {
    /// The PIN (usage auth) was wrong; the TPM counted it against its DA lockout.
    WrongPin,
    /// The TPM is in DA lockout: no PIN is checked until it recovers.
    LockedOut,
    /// No key by that name (deleted, or never made for this user).
    KeyMissing,
    /// The key exists but can't be used: the TPM was cleared (new storage root), the key file
    /// belongs to another TPM, or the ciphertext / key file was damaged.
    KeyUnusable,
    /// No usable TPM / PCP on this machine.
    NoTpm,
    /// Anything else.
    Other,
}

/// The TPM 2.0 response code inside a `TPM_20_E_*` HRESULT (`0x80280000 | TPM_RC`), with the
/// handle / session / parameter number of a format-1 code removed (TPM 2.0 Part 2 §6.6: bit 7 =
/// format 1, bits 6 and 8–11 = which handle/session/parameter), so `TPM_RC_AUTH_FAIL` on session
/// 1 (`0x98E`) and on session 2 (`0xA8E`) both become `0x08E`. Other HRESULTs are unchanged.
pub fn normalize_tpm20(hr: u32) -> u32 {
    if hr & 0xFFFF_F000 != 0x8028_0000 {
        return hr;
    }
    let rc = hr & 0xFFF;
    if rc & 0x080 != 0 {
        0x8028_0000 | 0x080 | (rc & 0x03F)
    } else {
        hr
    }
}

/// Classifies an HRESULT from PCP (see [`HrKind`]). The mapping:
///
/// | Kind | HRESULTs |
/// |---|---|
/// | `WrongPin` | `TPM_E_PCP_AUTHENTICATION_FAILED`, `TPM_20_E_AUTH_FAIL` (DA-counted), `TPM_20_E_BAD_AUTH` (`noDA` key), `TPM_E_AUTHFAIL` (1.2), `NTE_INCORRECT_PASSWORD`, `SCARD_W_WRONG_CHV` |
/// | `LockedOut` | `TPM_E_PCP_AUTHENTICATION_IGNORED`, `TPM_20_E_LOCKOUT`, `TPM_E_LOCKED_OUT`, `TPM_E_DEFEND_LOCK_RUNNING`, `SCARD_W_CHV_BLOCKED` |
/// | `KeyMissing` | `NTE_BAD_KEYSET`, `NTE_NO_KEY`, `NTE_NOT_FOUND` |
/// | `KeyUnusable` | `TPM_20_E_INTEGRITY` / `_BINDING` / `_KEY` (key blob not loadable under this TPM's storage root: cleared or another TPM), `TPM_E_PCP_WRONG_PARENT`, `TPM_E_PCP_KEY_HANDLE_INVALIDATED`, `TPM_E_PCP_VALIDATION_FAILED`, `TPM_20_E_VALUE` / `_SIZE` and `NTE_BAD_DATA` (ciphertext that doesn't decrypt) |
/// | `NoTpm` | `TBS_E_TPM_NOT_FOUND`, `TBS_E_SERVICE_NOT_RUNNING`, `TBS_E_SERVICE_DISABLED`, `NTE_DEVICE_NOT_READY`, `NTE_DEVICE_NOT_FOUND`, `TPM_E_PCP_DEVICE_NOT_READY`, `NTE_PROV_DLL_NOT_FOUND`, `TPM_E_VERSION_NOT_SUPPORTED` (TPM 1.2) |
///
/// `TPM_20_E_*` codes are compared after [`normalize_tpm20`].
pub fn classify(raw: u32) -> HrKind {
    use hr::*;
    match normalize_tpm20(raw) {
        TPM_E_PCP_AUTHENTICATION_FAILED
        | TPM_20_E_AUTH_FAIL
        | TPM_20_E_BAD_AUTH
        | TPM_E_AUTHFAIL
        | NTE_INCORRECT_PASSWORD
        | SCARD_W_WRONG_CHV => HrKind::WrongPin,
        TPM_E_PCP_AUTHENTICATION_IGNORED
        | TPM_20_E_LOCKOUT
        | TPM_E_LOCKED_OUT
        | TPM_E_DEFEND_LOCK_RUNNING
        | SCARD_W_CHV_BLOCKED => HrKind::LockedOut,
        NTE_BAD_KEYSET | NTE_NO_KEY | NTE_NOT_FOUND => HrKind::KeyMissing,
        TPM_20_E_INTEGRITY
        | TPM_20_E_BINDING
        | TPM_20_E_KEY
        | TPM_E_PCP_WRONG_PARENT
        | TPM_E_PCP_KEY_HANDLE_INVALIDATED
        | TPM_E_PCP_VALIDATION_FAILED
        | TPM_20_E_VALUE
        | TPM_20_E_SIZE
        | NTE_BAD_DATA => HrKind::KeyUnusable,
        TBS_E_TPM_NOT_FOUND
        | TBS_E_SERVICE_NOT_RUNNING
        | TBS_E_SERVICE_DISABLED
        | NTE_DEVICE_NOT_READY
        | NTE_DEVICE_NOT_FOUND
        | TPM_E_PCP_DEVICE_NOT_READY
        | NTE_PROV_DLL_NOT_FOUND
        | TPM_E_VERSION_NOT_SUPPORTED => HrKind::NoTpm,
        _ => HrKind::Other,
    }
}

/// An NCrypt call failed. Carries the call and its HRESULT, never key material or the PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{op}: HRESULT 0x{hr:08X}")]
pub struct NcryptError {
    /// Which call (`NCryptDecrypt`, …) or local check failed.
    pub op: &'static str,
    /// The HRESULT, as unsigned.
    pub hr: u32,
}

impl NcryptError {
    /// [`classify`] of the HRESULT.
    pub fn kind(&self) -> HrKind {
        classify(self.hr)
    }

    /// A malformed answer from the provider (an `NTE_BAD_DATA`-like local failure).
    pub fn malformed(op: &'static str) -> Self {
        Self {
            op,
            hr: 0x8009_0005,
        }
    }
}

// --- probe ----------------------------------------------------------------------------------------

/// The TPM spec version in PCP's `PCP_PLATFORM_TYPE` property, e.g.
/// `"TPM-Version:2.0 -Level:0-Revision:1.38-VendorID:'AMD '-Firmware:…"` → `(2, 0)`.
pub fn parse_tpm_version(platform_type: &str) -> Option<(u8, u8)> {
    let rest = &platform_type[platform_type.find("TPM-Version:")? + "TPM-Version:".len()..];
    let ver: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let (major, minor) = ver.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// What `probe` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmInfo {
    /// PCP's `PCP_PLATFORM_TYPE` string (version, vendor, firmware; not secret).
    pub platform_type: String,
}

// --- ECDSA ---------------------------------------------------------------------------------------

/// `BCRYPT_ECDSA_PUBLIC_P256_MAGIC` ("ECS1").
pub const ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;

/// A `BCRYPT_ECCPUBLIC_BLOB` for P-256 (`BCRYPT_ECCKEY_BLOB { dwMagic, cbKey = 32 }` ‖ X ‖ Y, all
/// little-endian header, big-endian coordinates) → the 65 B uncompressed SEC1 point, which must be
/// on the curve.
pub fn ecc_public_blob_to_sec1(blob: &[u8]) -> Option<[u8; 65]> {
    if blob.len() != 8 + 64 {
        return None;
    }
    let magic = u32::from_le_bytes(blob[0..4].try_into().ok()?);
    let cb = u32::from_le_bytes(blob[4..8].try_into().ok()?);
    if magic != ECDSA_PUBLIC_P256_MAGIC || cb != 32 {
        return None;
    }
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..].copy_from_slice(&blob[8..]);
    p256::PublicKey::from_sec1_bytes(&out).ok()?;
    Some(out)
}

/// Normalises a P1363 `r ‖ s` ECDSA P-256 signature to low-S (crypto §8.1: verifiers reject high-S).
/// `None` if it isn't a valid signature encoding (zero or out-of-range scalars).
pub fn normalize_low_s(raw: &[u8; 64]) -> Option<[u8; 64]> {
    let sig = p256::ecdsa::Signature::from_slice(raw).ok()?.normalize_s();
    let mut out = [0u8; 64];
    out.copy_from_slice(&sig.to_bytes());
    Some(out)
}

// --- names ---------------------------------------------------------------------------------------

/// Prefix of every PCP key this client makes (per user).
pub const KEY_PREFIX: &str = "PasswordVault-";
/// Prefix of `DeviceSignKP` keys.
pub const SIGN_PREFIX: &str = "PasswordVault-sign-";
/// Prefix of quick-unlock (`DeviceUnlockKey`) keys.
pub const QUICK_PREFIX: &str = "PasswordVault-quick-";

fn hex32(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The `DeviceSignKP`'s PCP key name: `PasswordVault-sign-<device id, 32 lowercase hex>`. One key
/// per device; a re-enrolment gets a new device id, so a new name.
pub fn sign_key_name(device_id: &[u8; 16]) -> String {
    format!("{SIGN_PREFIX}{}", hex32(device_id))
}

/// A quick-unlock key's PCP name: `PasswordVault-quick-<16 random bytes, hex>`, new per wrap.
pub fn quick_key_name(random: &[u8; 16]) -> String {
    format!("{QUICK_PREFIX}{}", hex32(random))
}

/// Whether `name` is one of our signing-key names.
pub fn is_sign_key_name(name: &str) -> bool {
    name.strip_prefix(SIGN_PREFIX).is_some_and(is_hex32)
}

/// Whether `name` is one of our quick-unlock key names.
pub fn is_quick_key_name(name: &str) -> bool {
    name.strip_prefix(QUICK_PREFIX).is_some_and(is_hex32)
}

// --- on-disk formats -----------------------------------------------------------------------------

/// Length of a quick-unlock ciphertext (RSA-2048).
pub const QUICK_CT_LEN: usize = 256;
const FORMAT_V1: u8 = 1;

/// Why a stored blob was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed {0}")]
pub struct FormatError(pub &'static str);

/// The quick unlock's `platform_wrap` bytes (crypto §8.3):
///
/// ```text
/// 0x01 ‖ name_len (u8) ‖ key name (ASCII, `PasswordVault-quick-<32 hex>`) ‖ RSA-OAEP ciphertext (256 B)
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickWrap {
    /// The PCP key that decrypts it.
    pub key_name: String,
    /// RSA-OAEP-SHA-256(`LocalWrapKey`).
    pub ciphertext: [u8; QUICK_CT_LEN],
}

impl QuickWrap {
    /// The bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(2 + self.key_name.len() + QUICK_CT_LEN);
        v.push(FORMAT_V1);
        v.push(self.key_name.len() as u8);
        v.extend_from_slice(self.key_name.as_bytes());
        v.extend_from_slice(&self.ciphertext);
        v
    }

    /// Parses strictly: version 1, a valid quick-key name, exactly 256 B of ciphertext. Empty and
    /// trailing bytes are refused.
    pub fn parse(b: &[u8]) -> Result<Self, FormatError> {
        let (&ver, rest) = b.split_first().ok_or(FormatError("quick wrap: empty"))?;
        if ver != FORMAT_V1 {
            return Err(FormatError("quick wrap: version"));
        }
        let (name, rest) = take_name(rest, "quick wrap: name")?;
        if !is_quick_key_name(name) {
            return Err(FormatError("quick wrap: name"));
        }
        let ciphertext: [u8; QUICK_CT_LEN] = rest
            .try_into()
            .map_err(|_| FormatError("quick wrap: ciphertext length"))?;
        Ok(Self {
            key_name: name.to_owned(),
            ciphertext,
        })
    }
}

/// The data-dir file naming this device's PCP signing key (where Linux keeps its TPM key blob):
///
/// ```text
/// 0x01 ‖ name_len (u8) ‖ key name (ASCII, `PasswordVault-sign-<32 hex>`)
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeyRef {
    /// The PCP key name.
    pub key_name: String,
}

impl DeviceKeyRef {
    /// The bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![FORMAT_V1, self.key_name.len() as u8];
        v.extend_from_slice(self.key_name.as_bytes());
        v
    }

    /// Parses strictly (version 1, a valid signing-key name, nothing after it).
    pub fn parse(b: &[u8]) -> Result<Self, FormatError> {
        let (&ver, rest) = b.split_first().ok_or(FormatError("device key: empty"))?;
        if ver != FORMAT_V1 {
            return Err(FormatError("device key: version"));
        }
        let (name, rest) = take_name(rest, "device key: name")?;
        if !rest.is_empty() || !is_sign_key_name(name) {
            return Err(FormatError("device key: name"));
        }
        Ok(Self {
            key_name: name.to_owned(),
        })
    }
}

fn take_name<'a>(b: &'a [u8], what: &'static str) -> Result<(&'a str, &'a [u8]), FormatError> {
    let (&len, rest) = b.split_first().ok_or(FormatError(what))?;
    let len = usize::from(len);
    if rest.len() < len {
        return Err(FormatError(what));
    }
    let (name, rest) = rest.split_at(len);
    let name = std::str::from_utf8(name).map_err(|_| FormatError(what))?;
    Ok((name, rest))
}

// --- PIN -----------------------------------------------------------------------------------------

/// Shortest PIN this format takes, in characters (D60's 4; `pvault-winsvc` asks for 6 on Windows,
/// see the module docs).
pub const MIN_PIN_CHARS: usize = 4;
/// Longest PIN, in characters (PCP hashes it, so this is only a sanity bound).
pub const MAX_PIN_CHARS: usize = 128;

/// The quick-unlock PIN as PCP takes it: UTF-16, NUL-terminated (`NCRYPT_PIN_PROPERTY`), wiped on
/// drop. 4–128 characters, no NUL.
pub struct Pin(Zeroizing<Vec<u16>>);

impl Pin {
    /// Checks and converts `pin`.
    pub fn new(pin: &str) -> Result<Self, FormatError> {
        let n = pin.chars().count();
        if !(MIN_PIN_CHARS..=MAX_PIN_CHARS).contains(&n) || pin.contains('\0') {
            return Err(FormatError("PIN: 4 to 128 characters, no NUL"));
        }
        let mut w = Zeroizing::new(Vec::with_capacity(pin.len() + 1));
        w.extend(pin.encode_utf16());
        w.push(0);
        Ok(Self(w))
    }

    /// The UTF-16 code units including the NUL, as bytes for `NCryptSetProperty`.
    pub fn as_property_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.iter().flat_map(|u| u.to_le_bytes()).collect())
    }
}

impl core::fmt::Debug for Pin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pin(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hresult_mapping() {
        use hr::*;
        assert_eq!(classify(TPM_E_PCP_AUTHENTICATION_FAILED), HrKind::WrongPin);
        assert_eq!(classify(TPM_20_E_AUTH_FAIL), HrKind::WrongPin);
        // TPM_RC_AUTH_FAIL + TPM_RC_S + TPM_RC_1 (session 1): 0x98E.
        assert_eq!(classify(0x8028_098E), HrKind::WrongPin);
        assert_eq!(classify(0x8028_0A8E), HrKind::WrongPin);
        assert_eq!(classify(TPM_20_E_BAD_AUTH), HrKind::WrongPin);
        assert_eq!(
            classify(TPM_E_PCP_AUTHENTICATION_IGNORED),
            HrKind::LockedOut
        );
        assert_eq!(classify(TPM_20_E_LOCKOUT), HrKind::LockedOut);
        assert_eq!(classify(TPM_E_LOCKED_OUT), HrKind::LockedOut);
        assert_eq!(classify(NTE_BAD_KEYSET), HrKind::KeyMissing);
        // TPM_RC_INTEGRITY on parameter 1 (TPM2_Load's inPrivate): 0x1DF.
        assert_eq!(classify(0x8028_01DF), HrKind::KeyUnusable);
        assert_eq!(classify(TPM_E_PCP_WRONG_PARENT), HrKind::KeyUnusable);
        assert_eq!(classify(NTE_BAD_DATA), HrKind::KeyUnusable);
        assert_eq!(classify(TBS_E_TPM_NOT_FOUND), HrKind::NoTpm);
        assert_eq!(classify(TPM_E_VERSION_NOT_SUPPORTED), HrKind::NoTpm);
        assert_eq!(classify(0x8007_0005), HrKind::Other);
        // TPM 1.2 codes (no format-1 bit) and TBS codes are left alone.
        assert_eq!(normalize_tpm20(TPM_E_AUTHFAIL), TPM_E_AUTHFAIL);
        assert_eq!(normalize_tpm20(TBS_E_TPM_NOT_FOUND), TBS_E_TPM_NOT_FOUND);
        assert_eq!(normalize_tpm20(TPM_20_E_LOCKOUT), TPM_20_E_LOCKOUT);
        let e = NcryptError {
            op: "NCryptDecrypt",
            hr: TPM_20_E_LOCKOUT,
        };
        assert_eq!(e.to_string(), "NCryptDecrypt: HRESULT 0x80280921");
        assert_eq!(e.kind(), HrKind::LockedOut);
    }

    #[test]
    fn platform_type_version() {
        assert_eq!(
            parse_tpm_version(
                "TPM-Version:2.0 -Level:0-Revision:1.38-VendorID:'AMD '-Firmware:3.87.0.5"
            ),
            Some((2, 0))
        );
        assert_eq!(
            parse_tpm_version("TPM-Version:1.2 -Level:2-Revision:116"),
            Some((1, 2))
        );
        assert_eq!(parse_tpm_version("garbage"), None);
        assert_eq!(parse_tpm_version("TPM-Version:"), None);
    }

    fn test_key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap()
    }

    #[test]
    fn ecc_blob() {
        let pk = test_key().verifying_key().to_sec1_point(false);
        let pk = pk.as_bytes();
        assert_eq!(pk.len(), 65);
        let mut blob = Vec::new();
        blob.extend_from_slice(&ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
        blob.extend_from_slice(&32u32.to_le_bytes());
        blob.extend_from_slice(&pk[1..]);
        assert_eq!(ecc_public_blob_to_sec1(&blob).unwrap()[..], pk[..]);
        // Wrong magic, wrong size, point off the curve.
        let mut bad = blob.clone();
        bad[0] ^= 1;
        assert!(ecc_public_blob_to_sec1(&bad).is_none());
        assert!(ecc_public_blob_to_sec1(&blob[..71]).is_none());
        let mut off = blob.clone();
        off[71] ^= 1;
        assert!(ecc_public_blob_to_sec1(&off).is_none());
    }

    #[test]
    fn low_s() {
        use p256::ecdsa::signature::{Signer, Verifier};
        let sk = test_key();
        let sig: p256::ecdsa::Signature = sk.sign(b"message");
        let low = sig.normalize_s();
        let (r, s) = low.split_scalars();
        let high = p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
        assert_ne!(high, low);
        let high_bytes: [u8; 64] = high.to_bytes().into();
        let low_bytes: [u8; 64] = low.to_bytes().into();
        assert_eq!(normalize_low_s(&high_bytes).unwrap(), low_bytes);
        assert_eq!(normalize_low_s(&low_bytes).unwrap(), low_bytes);
        let n = p256::ecdsa::Signature::from_slice(&normalize_low_s(&high_bytes).unwrap()).unwrap();
        sk.verifying_key().verify(b"message", &n).unwrap();
        assert!(normalize_low_s(&[0u8; 64]).is_none());
    }

    #[test]
    fn names() {
        let id = [0xabu8; 16];
        let n = sign_key_name(&id);
        assert_eq!(n, format!("PasswordVault-sign-{}", "ab".repeat(16)));
        assert!(is_sign_key_name(&n));
        assert!(!is_quick_key_name(&n));
        let q = quick_key_name(&[1u8; 16]);
        assert!(is_quick_key_name(&q));
        assert!(!is_sign_key_name(&q));
        assert!(!is_quick_key_name("PasswordVault-quick-ABAB"));
        assert!(!is_sign_key_name(&format!(
            "{SIGN_PREFIX}{}",
            "AB".repeat(16)
        )));
        assert!(!is_sign_key_name("other-key"));
    }

    #[test]
    fn quick_wrap_round_trip_and_strict() {
        let w = QuickWrap {
            key_name: quick_key_name(&[9u8; 16]),
            ciphertext: [0x5a; QUICK_CT_LEN],
        };
        let b = w.encode();
        assert_eq!(b.len(), 2 + 52 + 256);
        assert_eq!(QuickWrap::parse(&b).unwrap(), w);
        assert!(
            QuickWrap::parse(&[]).is_err(),
            "empty refused (crypto §8.3)"
        );
        let mut v2 = b.clone();
        v2[0] = 2;
        assert!(QuickWrap::parse(&v2).is_err());
        assert!(QuickWrap::parse(&b[..b.len() - 1]).is_err());
        let mut long = b.clone();
        long.push(0);
        assert!(QuickWrap::parse(&long).is_err());
        let mut name = b.clone();
        name[1] = 51;
        assert!(QuickWrap::parse(&name).is_err());
        let mut other = DeviceKeyRef {
            key_name: sign_key_name(&[1; 16]),
        }
        .encode();
        other.extend_from_slice(&[0; QUICK_CT_LEN]);
        assert!(QuickWrap::parse(&other).is_err(), "a signing key's name");
    }

    #[test]
    fn device_key_ref() {
        let r = DeviceKeyRef {
            key_name: sign_key_name(&[3; 16]),
        };
        assert_eq!(DeviceKeyRef::parse(&r.encode()).unwrap(), r);
        assert!(DeviceKeyRef::parse(&[]).is_err());
        let mut extra = r.encode();
        extra.push(0);
        assert!(DeviceKeyRef::parse(&extra).is_err());
        let q = DeviceKeyRef {
            key_name: quick_key_name(&[3; 16]),
        };
        assert!(DeviceKeyRef::parse(&q.encode()).is_err());
    }

    #[test]
    fn pin() {
        assert!(Pin::new("123").is_err());
        assert!(Pin::new("12\u{0}4").is_err());
        assert!(Pin::new(&"1".repeat(129)).is_err());
        let p = Pin::new("1234").unwrap();
        assert_eq!(
            &p.as_property_bytes()[..],
            &[b'1', 0, b'2', 0, b'3', 0, b'4', 0, 0, 0]
        );
        assert_eq!(format!("{p:?}"), "Pin(..)");
        // Characters, not bytes: four non-ASCII characters are enough.
        assert!(Pin::new("ąęść").is_ok());
    }
}
