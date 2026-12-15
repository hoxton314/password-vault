//! Security-key ceremonies on Windows through `webauthn.dll` (api.md §2, §4.5; D46, D52, D58;
//! crypto.md §8.4). The Windows counterpart of `pvault_native::ctap` (libfido2 on Linux).
//!
//! Since Windows 10 1903 an ordinary process can't open FIDO HID devices; the WebAuthn API in
//! `webauthn.dll` does the CTAP2 exchange and shows Windows' own dialog, which **asks the PIN and
//! the touch itself**. Our process never sees the PIN, never counts retries and never picks among
//! several plugged-in keys (the dialog does all three).
//!
//! What stays the same as on Linux, so the server sees the same thing from both:
//!
//! - **`clientDataJSON` is ours**: written in the WebAuthn order (`type`, `challenge`, `origin`,
//!   `crossOrigin: false`) with the origin label `https://windows.pvault.invalid`
//!   (core `Platform::Windows.ceremony_origin()`) and handed to `webauthn.dll`, which
//!   hashes exactly those bytes (`WEBAUTHN_CLIENT_DATA`, SHA-256).
//! - **Registrations**: UV required, cross-platform attachment, `rk` not required, attestation
//!   `direct` (the server's D58 AAGUID allowlist needs it), credProtect 3 **required**
//!   (`bRequireCredProtect`: Windows refuses a key that can't apply it) and checked again here in
//!   the returned authData (D52 "enforce"), COSE ES256 then EdDSA (only those the server offers).
//! - **Before returning anything** the answer is checked like Linux does: `rpIdHash` =
//!   SHA-256(RP id), UP and UV flags, the credential is one we asked for (assertions) and the
//!   attestationObject carries the same authData. `clientExtensionResults` is `{}`.
//! - **Approval touches** (crypto §8.4): a UP-only assertion (UV discouraged) under
//!   `pvault-approval.invalid` with `clientDataHash = SHA-256("pvault/v1/approval-touch"\0 ‖
//!   challenge)`. `webauthn.dll` takes client data *bytes* and hashes them, so we pass that preimage
//!   itself ([`approval_client_data`]) instead of JSON. The PIN fallback is the same over a server
//!   credential with UV required, plus a credProtect-2 approval key made on the same key.
//!
//! The pure parts here ([`request`], [`response`], [`classify_hresult`]) build on every target and
//! are unit-tested on Linux; `win` (Windows only) loads `webauthn.dll` and makes the calls.

pub mod request;
pub mod response;

#[cfg(windows)]
mod win;

pub use request::{
    Attestation, CreateRequest, EDDSA, ES256, GetRequest, UserVerification, approval_client_data,
    approval_key_request, approval_pin_request, approval_touch_request, client_data_json,
    create_request, get_request,
};
pub use response::{
    ApprovalKeyOut, AssertionOut, AuthData, MakeCredentialOut, approval_key, assertion_json,
    check_approval_pin, check_approval_touch, registration_json,
};
#[cfg(windows)]
pub use win::{API_VERSION_REQUIRED, api_version, cancel_current, get_assertion, make_credential};

/// How long Windows' dialog waits (a hint to `webauthn.dll`; it may use its own). Matches the
/// daemon's touch and approval timeouts, which now cover typing the PIN too.
pub const TIMEOUT_MS: u32 = 60_000;

/// Why a ceremony failed. Never carries the PIN (we never see it) or key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebAuthnError {
    /// `webauthn.dll` is missing or too old for what we need (credProtect: API version 2).
    #[error("Windows security key support unavailable: {0}")]
    Unavailable(String),
    /// No security key (Windows reports no device).
    #[error("no security key found")]
    NoDevice,
    /// The user closed Windows' dialog, or it timed out (Windows doesn't tell the two apart).
    #[error("security key: cancelled or timed out")]
    Cancelled,
    /// The key holds none of the credentials asked for.
    #[error("this security key holds none of the account's credentials")]
    NoCredentials,
    /// A registration on a key that already holds one of the excluded credentials.
    #[error("this security key is already registered to the account")]
    AlreadyRegistered,
    /// The key or Windows lacks something we need (credProtect, ES256, …).
    #[error("security key not supported: {0}")]
    Unsupported(String),
    /// The server's options can't be used.
    #[error("bad ceremony options: {0}")]
    BadOptions(&'static str),
    /// `webauthn.dll` refused a parameter (`NTE_INVALID_PARAMETER`; its error name).
    #[error("security key: Windows refused the request ({0})")]
    InvalidParameter(String),
    /// The answer doesn't check out.
    #[error("security key: {0}")]
    Device(String),
    /// Any other `webauthn.dll` failure (its error name and the HRESULT).
    #[error("security key: {0}")]
    Other(String),
}

// HRESULTs `webauthn.dll` answers with (winerror.h). As i32, the type of `HRESULT`.
const fn hr(v: u32) -> i32 {
    v as i32
}
/// `NTE_USER_CANCELLED`: dialog closed, or timed out.
pub const NTE_USER_CANCELLED: i32 = hr(0x8009_0036);
/// `HRESULT_FROM_WIN32(ERROR_CANCELLED)`.
pub const E_CANCELLED: i32 = hr(0x8007_04C7);
/// `HRESULT_FROM_WIN32(ERROR_TIMEOUT)`.
pub const E_TIMEOUT: i32 = hr(0x8007_05B4);
/// `NTE_NOT_FOUND`: no matching credential.
pub const NTE_NOT_FOUND: i32 = hr(0x8009_0011);
/// `NTE_NO_KEY`.
pub const NTE_NO_KEY: i32 = hr(0x8009_000D);
/// `NTE_EXISTS`: excluded credential present (InvalidStateError).
pub const NTE_EXISTS: i32 = hr(0x8009_000F);
/// `NTE_INVALID_PARAMETER`.
pub const NTE_INVALID_PARAMETER: i32 = hr(0x8009_0027);
/// `NTE_DEVICE_NOT_FOUND`.
pub const NTE_DEVICE_NOT_FOUND: i32 = hr(0x8009_0035);
/// `NTE_NOT_SUPPORTED`.
pub const NTE_NOT_SUPPORTED: i32 = hr(0x8009_0029);

/// A failed `webauthn.dll` call's HRESULT → [`WebAuthnError`]. `name` = `WebAuthNGetErrorName(hr)`
/// (e.g. `"NotAllowedError"`), for the text of the catch-all cases.
pub fn classify_hresult(hr: i32, name: &str) -> WebAuthnError {
    let text = || format!("{name} (0x{:08X})", hr as u32);
    match hr {
        NTE_USER_CANCELLED | E_CANCELLED | E_TIMEOUT => WebAuthnError::Cancelled,
        NTE_NOT_FOUND | NTE_NO_KEY => WebAuthnError::NoCredentials,
        NTE_EXISTS => WebAuthnError::AlreadyRegistered,
        NTE_DEVICE_NOT_FOUND => WebAuthnError::NoDevice,
        NTE_INVALID_PARAMETER => WebAuthnError::InvalidParameter(text()),
        NTE_NOT_SUPPORTED => WebAuthnError::Unsupported(text()),
        _ => WebAuthnError::Other(text()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hresults() {
        assert_eq!(
            classify_hresult(NTE_USER_CANCELLED, "NotAllowedError"),
            WebAuthnError::Cancelled
        );
        assert_eq!(classify_hresult(E_CANCELLED, ""), WebAuthnError::Cancelled);
        assert_eq!(
            classify_hresult(NTE_NOT_FOUND, ""),
            WebAuthnError::NoCredentials
        );
        assert_eq!(
            classify_hresult(NTE_NO_KEY, ""),
            WebAuthnError::NoCredentials
        );
        assert_eq!(
            classify_hresult(NTE_EXISTS, "InvalidStateError"),
            WebAuthnError::AlreadyRegistered
        );
        assert_eq!(
            classify_hresult(NTE_DEVICE_NOT_FOUND, ""),
            WebAuthnError::NoDevice
        );
        assert_eq!(
            classify_hresult(NTE_INVALID_PARAMETER, "TypeError"),
            WebAuthnError::InvalidParameter("TypeError (0x80090027)".into())
        );
        assert_eq!(
            classify_hresult(hr(0x8000_4005), "UnknownError"),
            WebAuthnError::Other("UnknownError (0x80004005)".into())
        );
    }
}
