//! Process hardening for the Windows client (the analog of Linux's TM-R19: no core dumps, no
//! ptrace by the user's other processes).
//!
//! What [`harden_process`] does, each step best effort (the result says what took):
//!
//! 1. **DLL search**: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`: later
//!    `LoadLibrary` calls (webauthn.dll, ncrypt, …) only look in System32, so no DLL planted next to
//!    the exe or in the current directory is picked up.
//! 2. **Mitigation policies** (`SetProcessMitigationPolicy`): extension points off (AppInit DLLs,
//!    legacy IMEs, `SetWindowsHookEx` DLL injection); image loads only from local, non-low-integrity
//!    files, System32 first; strict handle checks (an invalid handle use raises instead of hitting a
//!    recycled handle); optionally **arbitrary code guard** (`ProhibitDynamicCode`: no new executable
//!    memory). The daemon has no JIT and no GPU, so it turns that on; the desktop (wgpu) must not.
//! 3. **No crash dumps with secrets**: `SetErrorMode` (no fault dialogs), `WerSetFlags(NOHEAP |
//!    NO_UI)` (a report Windows Error Reporting still makes carries no heap), an unhandled-exception
//!    filter that terminates the process at once (WER never sees ordinary crashes), and
//!    `WerAddExcludedApplication(<exe name>, per-user)`, which also covers fail-fast exits
//!    (Rust's `abort`), which bypass exception filters. An administrator's `LocalDumps` policy in
//!    HKLM can still capture dumps; that's outside the user's control and the threat model.
//!
//! **Not done, on purpose:** a DACL on our process object denying `PROCESS_VM_READ` to the user's
//! other processes. The user owns the process object and can rewrite its DACL (`WRITE_DAC` is
//! implied for the owner), and an elevated process of the same user has `SeDebugPrivilege`; so it
//! wouldn't stop same-user code, which Linux doesn't claim to stop either (TM-R40). Real isolation
//! would need a separate account or a protected process, neither of which fits a per-user app.

use windows_sys::Win32::System::Diagnostics::Debug::{
    EXCEPTION_POINTERS, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
    SetErrorMode, SetUnhandledExceptionFilter,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI, WerAddExcludedApplication,
    WerSetFlags,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, PROCESS_MITIGATION_POLICY, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, ProcessStrictHandleCheckPolicy,
    SetProcessMitigationPolicy, TerminateProcess,
};

/// What [`harden_process`] managed to apply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hardening {
    /// DLL search restricted to System32.
    pub dll_search_system32: bool,
    /// Extension points (AppInit DLLs, hooks, legacy IMEs) disabled.
    pub extension_points_disabled: bool,
    /// Image loads only from local, non-low-integrity files, System32 first.
    pub image_load_policy: bool,
    /// Strict handle checks.
    pub strict_handles: bool,
    /// Arbitrary code guard (only when asked for).
    pub dynamic_code_prohibited: bool,
    /// Crash reporting: no UI, no heap in reports, exception filter installed.
    pub crash_reporting_limited: bool,
    /// The exe is on the user's WER exclusion list.
    pub wer_excluded: bool,
}

/// Exit code when the crash filter ends the process.
const CRASH_EXIT: u32 = 0xC000_0409;

unsafe extern "system" fn terminate_on_crash(_info: *const EXCEPTION_POINTERS) -> i32 {
    // SAFETY: terminating the current process (pseudo handle) has no preconditions; it does not
    // return.
    unsafe { TerminateProcess(GetCurrentProcess(), CRASH_EXIT) };
    1 // EXCEPTION_EXECUTE_HANDLER, never reached
}

fn set_policy(policy: PROCESS_MITIGATION_POLICY, flags: u32) -> bool {
    // SAFETY: every policy used here is a single-DWORD flags union; we pass a pointer to a u32
    // alive for the call and its size.
    unsafe {
        SetProcessMitigationPolicy(
            policy,
            (&flags as *const u32).cast(),
            std::mem::size_of::<u32>(),
        ) != 0
    }
}

/// Hardens the current process (see the module docs). Call it first thing in `main`, before other
/// threads start. `prohibit_dynamic_code`: turn on arbitrary code guard (never in a process that
/// renders with the GPU or loads a JIT).
pub fn harden_process(prohibit_dynamic_code: bool) -> Hardening {
    let mut h = Hardening {
        // SAFETY: plain flag argument.
        dll_search_system32: unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } != 0,
        // PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY: DisableExtensionPoints = bit 0.
        extension_points_disabled: set_policy(ProcessExtensionPointDisablePolicy, 0b1),
        // PROCESS_MITIGATION_IMAGE_LOAD_POLICY: NoRemoteImages, NoLowMandatoryLabelImages,
        // PreferSystem32Images = bits 0..2.
        image_load_policy: set_policy(ProcessImageLoadPolicy, 0b111),
        // PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY: RaiseExceptionOnInvalidHandleReference,
        // HandleExceptionsPermanentlyEnabled = bits 0..1.
        strict_handles: set_policy(ProcessStrictHandleCheckPolicy, 0b11),
        ..Hardening::default()
    };
    if prohibit_dynamic_code {
        // PROCESS_MITIGATION_DYNAMIC_CODE_POLICY: ProhibitDynamicCode = bit 0.
        h.dynamic_code_prohibited = set_policy(ProcessDynamicCodePolicy, 0b1);
    }
    // SAFETY: flag arguments only; the filter is a valid `extern "system"` function for the
    // lifetime of the process.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        SetUnhandledExceptionFilter(Some(terminate_on_crash));
        h.crash_reporting_limited =
            WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_NO_UI) >= 0;
    }
    if let Some(name) = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_owned()))
    {
        let w = crate::wide::to_wide(&name);
        // SAFETY: `w` is NUL-terminated UTF-16 alive for the call; FALSE = this user only (HKCU,
        // no admin needed).
        h.wer_excluded = unsafe { WerAddExcludedApplication(w.as_ptr(), 0) } >= 0;
    }
    h
}
