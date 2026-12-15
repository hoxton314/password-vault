//! The `webauthn.dll` calls (Windows only).
//!
//! **Loading.** `webauthn.dll` is loaded at run time from System32 (`LoadLibraryExW` with
//! `LOAD_LIBRARY_SEARCH_SYSTEM32`) instead of being an import of the exe: Windows builds without it
//! (before 10 1903) still start pvault-winsvc, and get a clear "unavailable" for security keys.
//! The library stays loaded for the life of the process.
//!
//! **API version.** credProtect is an extension from API version 2 (webauthn.h:
//! `WEBAUTHN_API_VERSION_2`, "Added Extensions: WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT"),
//! passed as a `WEBAUTHN_CRED_PROTECT_EXTENSION_IN { dwCredProtect, bRequireCredProtect }` in the
//! options' `Extensions` (there is no credProtect field in the options struct itself). Below
//! version 2 we refuse every ceremony. The option structs are filled at the version the baseline
//! API (1) already defines: `MAKE_CREDENTIAL_OPTIONS` version 3 (`pExcludeCredentialList`) and
//! `GET_ASSERTION_OPTIONS` version 4 (`pAllowCredentialList`); Windows reads only the fields of the
//! version we name, and windows-sys 0.61's structs are the later, larger layout (version 7), so
//! the prefix we fill is the same memory.
//!
//! **Window.** `webauthn.dll` wants a parent `HWND` for its dialog. pvault-winsvc has no window,
//! so it passes `GetForegroundWindow()` (as python-fido2's Windows client does): normally the
//! desktop app or the browser the user just clicked in. The dialog itself is drawn by Windows
//! (not in our process), so the foreground-lock rules for background processes shouldn't keep it
//! behind other windows; this is on the owner's Windows test list.
//!
//! **Cancellation.** Each ceremony takes a fresh id from `WebAuthNGetCancellationId` and passes
//! it as the options' `pCancellationId` (make-credential options version 2+, get-assertion
//! version 3+, both below the versions we fill). While the call blocks, the id is kept in a
//! process-wide slot; [`cancel_current`] calls `WebAuthNCancelCurrentOperation` on it, so Windows
//! closes its dialog when the daemon gives up (timeout, the user denied in our UI, the requester
//! went away) instead of leaving it up for the rest of its own timeout. One slot is enough: the
//! daemon runs one security-key call at a time, and Windows shows one WebAuthn dialog at a time.
//!
//! **Answers.** The attestation / assertion Windows returns may be an older (smaller) version of
//! the struct than windows-sys' layout, so no reference to the whole struct is formed: `dwVersion`
//! is read first, then only fields that version defines, each through a raw field pointer.
//!
//! **Phones (hybrid).** webauthn.h has no way to turn hybrid off before `PublicKeyCredentialHints`
//! (options version 8, not in windows-sys 0.61). Assertions list their credentials with
//! `dwTransports = USB` (they were registered over USB), which keeps Windows from offering a phone
//! for them; a registration may still offer "iPhone, iPad or Android device", but D58's AAGUID
//! allowlist on the server refuses anything that isn't a YubiKey 5, and our authData checks
//! (credProtect 3, UV) apply whatever answered.

use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_API_VERSION_2, WEBAUTHN_ASSERTION, WEBAUTHN_ASSERTION_VERSION_1,
    WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
    WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
    WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_COSE_CREDENTIAL_PARAMETER,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION, WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    WEBAUTHN_CRED_PROTECT_EXTENSION_IN, WEBAUTHN_CREDENTIAL_ATTESTATION,
    WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3, WEBAUTHN_CREDENTIAL_EX,
    WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_LIST,
    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_CTAP_TRANSPORT_USB, WEBAUTHN_EXTENSION,
    WEBAUTHN_EXTENSIONS, WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT,
    WEBAUTHN_HASH_ALGORITHM_SHA_256, WEBAUTHN_RP_ENTITY_INFORMATION,
    WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION, WEBAUTHN_USER_ENTITY_INFORMATION,
    WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use windows_sys::core::{GUID, HRESULT, PCWSTR};

use super::request::{Attestation, CreateRequest, GetRequest, UserVerification};
use super::response::{AssertionOut, MakeCredentialOut};
use super::{TIMEOUT_MS, WebAuthnError, classify_hresult};
use crate::wide::{from_wide_ptr, to_wide};

/// The lowest `WebAuthNGetApiVersionNumber()` we accept: credProtect (D52 needs it).
pub const API_VERSION_REQUIRED: u32 = WEBAUTHN_API_VERSION_2;

type GetApiVersionFn = unsafe extern "system" fn() -> u32;
type MakeCredentialFn = unsafe extern "system" fn(
    HWND,
    *const WEBAUTHN_RP_ENTITY_INFORMATION,
    *const WEBAUTHN_USER_ENTITY_INFORMATION,
    *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
) -> HRESULT;
type GetAssertionFn = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT;
type FreeAttestationFn = unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_ATTESTATION);
type FreeAssertionFn = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);
type ErrorNameFn = unsafe extern "system" fn(HRESULT) -> PCWSTR;
type GetCancellationIdFn = unsafe extern "system" fn(*mut GUID) -> HRESULT;
type CancelCurrentOperationFn = unsafe extern "system" fn(*const GUID) -> HRESULT;

/// The entry points we use, resolved once.
struct Api {
    version: u32,
    make_credential: MakeCredentialFn,
    get_assertion: GetAssertionFn,
    free_attestation: FreeAttestationFn,
    free_assertion: FreeAssertionFn,
    error_name: ErrorNameFn,
    /// Both since API version 1; optional all the same (no cancellation if missing).
    get_cancellation_id: Option<GetCancellationIdFn>,
    cancel_current_operation: Option<CancelCurrentOperationFn>,
}

/// Resolves `name` (NUL-terminated) in `module` as a function pointer of type `$ty`.
macro_rules! sym {
    ($module:expr, $name:literal, $ty:ty) => {{
        // SAFETY: `$module` is a loaded module handle and the name is a NUL-terminated literal.
        let p = unsafe { GetProcAddress($module, concat!($name, "\0").as_ptr()) };
        match p {
            // SAFETY: the export `$name` of webauthn.dll has exactly the signature `$ty`
            // (webauthn.h, mirrored by windows-sys); both are plain `extern "system"` fn pointers.
            Some(f) => {
                Ok(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f) })
            }
            None => Err(format!("webauthn.dll has no {}", $name)),
        }
    }};
}

fn load() -> Result<Api, String> {
    let name = to_wide("webauthn.dll");
    // SAFETY: `name` is NUL-terminated and alive for the call; no file handle; System32 only.
    let module = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err("webauthn.dll is not available (Windows 10 1903 or later is needed)".into());
    }
    let get_version: GetApiVersionFn =
        sym!(module, "WebAuthNGetApiVersionNumber", GetApiVersionFn)?;
    // SAFETY: no arguments; returns a number.
    let version = unsafe { get_version() };
    Ok(Api {
        version,
        make_credential: sym!(
            module,
            "WebAuthNAuthenticatorMakeCredential",
            MakeCredentialFn
        )?,
        get_assertion: sym!(module, "WebAuthNAuthenticatorGetAssertion", GetAssertionFn)?,
        free_attestation: sym!(
            module,
            "WebAuthNFreeCredentialAttestation",
            FreeAttestationFn
        )?,
        free_assertion: sym!(module, "WebAuthNFreeAssertion", FreeAssertionFn)?,
        error_name: sym!(module, "WebAuthNGetErrorName", ErrorNameFn)?,
        get_cancellation_id: sym!(module, "WebAuthNGetCancellationId", GetCancellationIdFn).ok(),
        cancel_current_operation: sym!(
            module,
            "WebAuthNCancelCurrentOperation",
            CancelCurrentOperationFn
        )
        .ok(),
    })
}

/// The cancellation id of the ceremony now blocking in `webauthn.dll`, if any.
static RUNNING: Mutex<Option<GUID>> = Mutex::new(None);

/// A ceremony's cancellation id, registered in [`RUNNING`] for the life of the call.
struct Cancellation {
    id: GUID,
}

impl Cancellation {
    /// A fresh id, registered; `None` if `webauthn.dll` can't give one (the call then simply
    /// can't be cancelled).
    fn start(api: &Api) -> Option<Self> {
        let get = api.get_cancellation_id?;
        let mut id = GUID::from_u128(0);
        // SAFETY: `id` is a valid, writable GUID for the call.
        if unsafe { get(&mut id) } < 0 {
            return None;
        }
        *RUNNING.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
        Some(Self { id })
    }
}

impl Drop for Cancellation {
    fn drop(&mut self) {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        if running.as_ref().is_some_and(|g| guid_eq(g, &self.id)) {
            *running = None;
        }
    }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Closes Windows' dialog of the ceremony now running (`WebAuthNCancelCurrentOperation`), which
/// then returns "cancelled". Does nothing when none runs. Callable from any thread.
pub fn cancel_current() {
    let Some(id) = *RUNNING.lock().unwrap_or_else(|e| e.into_inner()) else {
        return;
    };
    let Some(cancel) = API
        .get()
        .and_then(|a| a.as_ref().ok())
        .and_then(|a| a.cancel_current_operation)
    else {
        return;
    };
    // SAFETY: `id` is a valid GUID for the call; cancelling an id that already finished is
    // harmless (the call answers an error, ignored).
    let hr = unsafe { cancel(&id) };
    tracing::debug!(hr, "WebAuthNCancelCurrentOperation");
}

static API: OnceLock<Result<Api, String>> = OnceLock::new();

/// The loaded API, if it is new enough.
fn api() -> Result<&'static Api, WebAuthnError> {
    let api = API
        .get_or_init(load)
        .as_ref()
        .map_err(|e| WebAuthnError::Unavailable(e.clone()))?;
    if api.version < API_VERSION_REQUIRED {
        return Err(WebAuthnError::Unavailable(format!(
            "this Windows has WebAuthn API version {}; credProtect needs version {API_VERSION_REQUIRED} \
             (Windows 10 2004 or later)",
            api.version
        )));
    }
    Ok(api)
}

/// `WebAuthNGetApiVersionNumber()`, or why `webauthn.dll` can't be used.
pub fn api_version() -> Result<u32, WebAuthnError> {
    match API.get_or_init(load) {
        Ok(a) => Ok(a.version),
        Err(e) => Err(WebAuthnError::Unavailable(e.clone())),
    }
}

impl Api {
    fn error(&self, hr: HRESULT) -> WebAuthnError {
        // SAFETY: WebAuthNGetErrorName takes any HRESULT and returns a static NUL-terminated
        // string (or null), which from_wide_ptr handles.
        let name = unsafe { from_wide_ptr((self.error_name)(hr)) };
        classify_hresult(hr, &name)
    }
}

/// Copies `n` bytes at `p` (empty for null / 0).
///
/// # Safety
/// `p` must be null or point to `n` readable bytes.
unsafe fn copy_bytes(p: *const u8, n: u32) -> Vec<u8> {
    if p.is_null() || n == 0 {
        return Vec::new();
    }
    // SAFETY: the caller guarantees `n` readable bytes at `p`.
    unsafe { std::slice::from_raw_parts(p, n as usize) }.to_vec()
}

fn len_u32(n: usize, what: &'static str) -> Result<u32, WebAuthnError> {
    u32::try_from(n).map_err(|_| WebAuthnError::BadOptions(what))
}

/// A `WEBAUTHN_CREDENTIAL_LIST` over owned ids. The pointers point into the vectors' heap
/// buffers, which never change after construction, so moving the struct keeps them valid.
struct CredList {
    _ids: Vec<Vec<u8>>,
    _creds: Vec<WEBAUTHN_CREDENTIAL_EX>,
    _ptrs: Vec<*mut WEBAUTHN_CREDENTIAL_EX>,
    list: WEBAUTHN_CREDENTIAL_LIST,
}

impl CredList {
    fn new(ids: &[Vec<u8>], transports: u32) -> Result<Self, WebAuthnError> {
        let mut ids = ids.to_vec();
        let mut creds = ids
            .iter_mut()
            .map(|id| {
                Ok(WEBAUTHN_CREDENTIAL_EX {
                    dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
                    cbId: len_u32(id.len(), "credential id")?,
                    pbId: id.as_mut_ptr(),
                    pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                    dwTransports: transports,
                })
            })
            .collect::<Result<Vec<_>, WebAuthnError>>()?;
        let mut ptrs: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
            creds.iter_mut().map(std::ptr::from_mut).collect();
        let list = WEBAUTHN_CREDENTIAL_LIST {
            cCredentials: len_u32(ptrs.len(), "credential list")?,
            ppCredentials: ptrs.as_mut_ptr(),
        };
        Ok(Self {
            _ids: ids,
            _creds: creds,
            _ptrs: ptrs,
            list,
        })
    }
}

/// `WEBAUTHN_CLIENT_DATA` over `bytes` (SHA-256: `webauthn.dll` hashes the bytes as given).
fn client_data(bytes: &mut [u8]) -> Result<WEBAUTHN_CLIENT_DATA, WebAuthnError> {
    Ok(WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: len_u32(bytes.len(), "client data")?,
        pbClientDataJSON: bytes.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    })
}

fn uv(u: UserVerification) -> u32 {
    match u {
        UserVerification::Required => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        UserVerification::Discouraged => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
    }
}

fn parent_window() -> HWND {
    // SAFETY: no arguments; may return null (then Windows centres the dialog on the screen).
    unsafe { GetForegroundWindow() }
}

/// Frees a `WEBAUTHN_CREDENTIAL_ATTESTATION` on drop.
struct AttestationGuard(&'static Api, *mut WEBAUTHN_CREDENTIAL_ATTESTATION);
impl Drop for AttestationGuard {
    fn drop(&mut self) {
        // SAFETY: the pointer came from WebAuthNAuthenticatorMakeCredential and is freed once.
        unsafe { (self.0.free_attestation)(self.1) };
    }
}

/// Frees a `WEBAUTHN_ASSERTION` on drop.
struct AssertionGuard(&'static Api, *mut WEBAUTHN_ASSERTION);
impl Drop for AssertionGuard {
    fn drop(&mut self) {
        // SAFETY: the pointer came from WebAuthNAuthenticatorGetAssertion and is freed once.
        unsafe { (self.0.free_assertion)(self.1) };
    }
}

/// Whether the NUL-terminated `p` equals the NUL-terminated `q`.
///
/// # Safety
/// Both must be null or NUL-terminated UTF-16 strings.
unsafe fn wide_eq(p: PCWSTR, q: PCWSTR) -> bool {
    !p.is_null()
        && !q.is_null()
        // SAFETY: the caller guarantees both are NUL-terminated.
        && unsafe { from_wide_ptr(p) == from_wide_ptr(q) }
}

/// `WebAuthNAuthenticatorMakeCredential` for `req`. Blocks while Windows' dialog is up (PIN and
/// touch are asked there). The answer is copied out but **not checked**: see
/// [`registration_json`](super::registration_json) / [`approval_key`](super::approval_key).
pub fn make_credential(req: &CreateRequest) -> Result<MakeCredentialOut, WebAuthnError> {
    let api = api()?;
    let rp_id = to_wide(&req.rp_id);
    let rp_name = to_wide(&req.rp_name);
    let user_name = to_wide(&req.user_name);
    let user_display = to_wide(&req.user_display);
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: rp_id.as_ptr(),
        pwszName: rp_name.as_ptr(),
        pwszIcon: std::ptr::null(),
    };
    let mut user_id = req.user_id.clone();
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: len_u32(user_id.len(), "user.id")?,
        pbId: user_id.as_mut_ptr(),
        pwszName: user_name.as_ptr(),
        pwszIcon: std::ptr::null(),
        pwszDisplayName: user_display.as_ptr(),
    };
    let mut params: Vec<WEBAUTHN_COSE_CREDENTIAL_PARAMETER> = req
        .algs
        .iter()
        .map(|a| WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: *a,
        })
        .collect();
    let cose = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: len_u32(params.len(), "algorithms")?,
        pCredentialParameters: params.as_mut_ptr(),
    };
    let mut cd_bytes = req.client_data.clone();
    let cd = client_data(&mut cd_bytes)?;
    // credProtect, required: Windows fails the call rather than make a credential without it.
    let mut cred_protect = WEBAUTHN_CRED_PROTECT_EXTENSION_IN {
        dwCredProtect: u32::from(req.cred_protect),
        bRequireCredProtect: 1,
    };
    let mut ext = [WEBAUTHN_EXTENSION {
        pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT,
        cbExtension: len_u32(size_of::<WEBAUTHN_CRED_PROTECT_EXTENSION_IN>(), "extension")?,
        pvExtension: std::ptr::from_mut(&mut cred_protect).cast::<c_void>(),
    }];
    // No transport filter on exclusion: a key holding one must be found however it is attached.
    let mut exclude = CredList::new(&req.exclude, 0)?;
    let mut opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        Extensions: WEBAUTHN_EXTENSIONS {
            cExtensions: 1,
            pExtensions: ext.as_mut_ptr(),
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        bRequireResidentKey: 0,
        dwUserVerificationRequirement: uv(req.uv),
        dwAttestationConveyancePreference: match req.attestation {
            Attestation::Direct => WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
            Attestation::None => WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        },
        ..Default::default()
    };
    if !req.exclude.is_empty() {
        opts.pExcludeCredentialList = std::ptr::from_mut(&mut exclude.list);
    }
    let mut cancellation = Cancellation::start(api);
    if let Some(c) = cancellation.as_mut() {
        opts.pCancellationId = std::ptr::from_mut(&mut c.id);
    }
    let mut out: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = std::ptr::null_mut();
    // SAFETY: every pointer refers to a local that outlives the call (strings, ids, params,
    // client data, extension, exclude list); `out` is a valid out-pointer. The structs are filled
    // up to the versions named in their `dwVersion`, the rest zeroed.
    let hr =
        unsafe { (api.make_credential)(parent_window(), &rp, &user, &cose, &cd, &opts, &mut out) };
    drop(cancellation);
    if hr < 0 || out.is_null() {
        return Err(api.error(hr));
    }
    let guard = AttestationGuard(api, out);
    let a = guard.1;
    // SAFETY: `a` is non-null and valid until the guard frees it at the end of this function;
    // every version of the struct starts with `dwVersion`. No reference to the whole struct is
    // made (it may be an older, smaller version than windows-sys' layout).
    let version = unsafe { std::ptr::addr_of!((*a).dwVersion).read_unaligned() };
    if version < WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3 {
        return Err(WebAuthnError::Unsupported(format!(
            "webauthn.dll answered attestation version {version}"
        )));
    }
    // SAFETY: version 3 defines every field read below (webauthn.h: `Extensions` from version 2);
    // each is read through a raw field pointer into the buffer Windows owns.
    let (exts, format, auth, att_obj, cred_id) = unsafe {
        (
            std::ptr::addr_of!((*a).Extensions).read_unaligned(),
            std::ptr::addr_of!((*a).pwszFormatType).read_unaligned(),
            (
                std::ptr::addr_of!((*a).pbAuthenticatorData).read_unaligned(),
                std::ptr::addr_of!((*a).cbAuthenticatorData).read_unaligned(),
            ),
            (
                std::ptr::addr_of!((*a).pbAttestationObject).read_unaligned(),
                std::ptr::addr_of!((*a).cbAttestationObject).read_unaligned(),
            ),
            (
                std::ptr::addr_of!((*a).pbCredentialId).read_unaligned(),
                std::ptr::addr_of!((*a).cbCredentialId).read_unaligned(),
            ),
        )
    };
    let mut cred_protect_out = None;
    if !exts.pExtensions.is_null() {
        for i in 0..exts.cExtensions as usize {
            // SAFETY: `pExtensions` points to `cExtensions` entries owned by the attestation.
            let e = unsafe { &*exts.pExtensions.add(i) };
            // SAFETY: both identifiers are NUL-terminated wide strings (ours is a constant).
            let is_cp = unsafe {
                wide_eq(
                    e.pwszExtensionIdentifier,
                    WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT,
                )
            };
            if is_cp && e.cbExtension as usize == size_of::<u32>() && !e.pvExtension.is_null() {
                // SAFETY: webauthn.h: the credProtect output is one DWORD at pvExtension.
                cred_protect_out = Some(unsafe { e.pvExtension.cast::<u32>().read_unaligned() });
            }
        }
    }
    // SAFETY: each (pointer, length) pair describes a buffer owned by the attestation
    // (webauthn.h), alive until the guard drops.
    let out = unsafe {
        MakeCredentialOut {
            format: from_wide_ptr(format),
            auth_data: copy_bytes(auth.0, auth.1),
            attestation_object: copy_bytes(att_obj.0, att_obj.1),
            credential_id: copy_bytes(cred_id.0, cred_id.1),
            cred_protect: cred_protect_out,
        }
    };
    drop(guard);
    Ok(out)
}

/// `WebAuthNAuthenticatorGetAssertion` for `req`. Blocks while Windows' dialog is up. The answer
/// is copied out but **not checked** (see [`assertion_json`](super::assertion_json) and the
/// approval checks).
pub fn get_assertion(req: &GetRequest) -> Result<AssertionOut, WebAuthnError> {
    let api = api()?;
    let rp_id = to_wide(&req.rp_id);
    let mut cd_bytes = req.client_data.clone();
    let cd = client_data(&mut cd_bytes)?;
    // USB: they were registered over USB; it also keeps Windows from offering a phone (hybrid).
    let mut allow = CredList::new(&req.allow, WEBAUTHN_CTAP_TRANSPORT_USB)?;
    let mut opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: uv(req.uv),
        pAllowCredentialList: std::ptr::from_mut(&mut allow.list),
        ..Default::default()
    };
    let mut cancellation = Cancellation::start(api);
    if let Some(c) = cancellation.as_mut() {
        opts.pCancellationId = std::ptr::from_mut(&mut c.id);
    }
    let mut out: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
    // SAFETY: every pointer refers to a local that outlives the call; `out` is a valid
    // out-pointer; the options are filled up to version 4, the rest zeroed.
    let hr = unsafe { (api.get_assertion)(parent_window(), rp_id.as_ptr(), &cd, &opts, &mut out) };
    drop(cancellation);
    if hr < 0 || out.is_null() {
        return Err(api.error(hr));
    }
    let guard = AssertionGuard(api, out);
    let a = guard.1;
    // SAFETY: `a` is non-null and valid until the guard frees it; every version starts with
    // `dwVersion`; no reference to the whole (possibly smaller) struct is made.
    let version = unsafe { std::ptr::addr_of!((*a).dwVersion).read_unaligned() };
    if version < WEBAUTHN_ASSERTION_VERSION_1 {
        return Err(WebAuthnError::Unsupported(format!(
            "webauthn.dll answered assertion version {version}"
        )));
    }
    // SAFETY: version 1 defines every field read here; each is read through a raw field pointer
    // and each (pointer, length) pair describes a buffer owned by the assertion (webauthn.h).
    let out = unsafe {
        let field =
            |p: *const *mut u8, n: *const u32| copy_bytes(p.read_unaligned(), n.read_unaligned());
        let cred = std::ptr::addr_of!((*a).Credential).read_unaligned();
        let user = field(
            std::ptr::addr_of!((*a).pbUserId),
            std::ptr::addr_of!((*a).cbUserId),
        );
        AssertionOut {
            credential_id: copy_bytes(cred.pbId, cred.cbId),
            auth_data: field(
                std::ptr::addr_of!((*a).pbAuthenticatorData),
                std::ptr::addr_of!((*a).cbAuthenticatorData),
            ),
            signature: field(
                std::ptr::addr_of!((*a).pbSignature),
                std::ptr::addr_of!((*a).cbSignature),
            ),
            user_handle: (!user.is_empty()).then_some(user),
        }
    };
    drop(guard);
    Ok(out)
}
