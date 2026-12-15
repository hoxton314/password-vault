//! Token queries: a process's user SID, integrity level, AppContainer / restricted flags and image
//! path (the pipe checks, `crate::peer`) and our logon session (the boot id).
//!
//! Processes are opened with `PROCESS_QUERY_LIMITED_INFORMATION` only and their tokens with
//! `TOKEN_QUERY`; nothing here impersonates anyone.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsTokenRestricted, PSID,
    TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER,
    TokenIntegrityLevel, TokenIsAppContainer, TokenStatistics, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use crate::peer::TokenFacts;

fn open_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is a valid process handle (the current-process pseudo handle or one we
    // own for the call); `token` is a valid out pointer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `token` is a new handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// A token information class into an 8-aligned buffer.
fn token_info(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: a size query: null buffer with length 0, `len` a valid out pointer.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            std::ptr::null_mut(),
            0,
            &mut len,
        )
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` holds at least `len` bytes, 8-aligned, alive for the call.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// A SID as its string form (`S-1-5-21-…`).
pub(crate) fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut p: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` points to a valid SID (inside a TOKEN_USER buffer the caller keeps alive);
    // `p` is a valid out pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call returned a NUL-terminated string allocated with LocalAlloc.
    let s = unsafe { crate::wide::from_wide_ptr(p) };
    // SAFETY: `p` came from LocalAlloc (per ConvertSidToStringSidW's contract) and is freed once.
    unsafe { LocalFree(p as HLOCAL) };
    Ok(s)
}

fn token_user_sid(token: &OwnedHandle) -> io::Result<String> {
    let buf = token_info(token, TokenUser)?;
    // SAFETY: the buffer starts with a TOKEN_USER (the call wrote one) and is 8-aligned; its SID
    // pointer points into the same buffer, which lives until the end of this function.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    sid_to_string(user.User.Sid)
}

/// The string SID of our own process token's user (`S-1-5-21-…`).
pub fn own_sid() -> io::Result<String> {
    // SAFETY: GetCurrentProcess returns a pseudo handle; no preconditions.
    let me = unsafe { GetCurrentProcess() };
    token_user_sid(&open_token(me)?)
}

/// The string SID of process `pid`'s token user. Fails if the process is gone or can't be opened
/// with `PROCESS_QUERY_LIMITED_INFORMATION` (protected processes, another user's elevated ones).
pub fn process_sid(pid: u32) -> io::Result<String> {
    // SAFETY: no pointer arguments; a null return is checked.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcess succeeded, so `h` is a new handle we own.
    let process = unsafe { OwnedHandle::from_raw_handle(h) };
    token_user_sid(&open_token(process.as_raw_handle())?)
}

/// The last sub-authority of the token's integrity label SID (the RID: `0x2000` medium, …).
fn token_integrity_rid(token: &OwnedHandle) -> io::Result<u32> {
    let buf = token_info(token, TokenIntegrityLevel)?;
    // SAFETY: the buffer starts with a TOKEN_MANDATORY_LABEL the call wrote, 8-aligned; its SID
    // pointer points into the same buffer, alive until the end of this function.
    let label = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = label.Label.Sid;
    // SAFETY: `sid` is a valid SID (see above); the call returns a pointer into it.
    let count = unsafe { GetSidSubAuthorityCount(sid) };
    if count.is_null() {
        return Err(io::Error::other("integrity label without sub-authorities"));
    }
    // SAFETY: `count` points to the SID's sub-authority count byte.
    let n = u32::from(unsafe { *count });
    if n == 0 {
        return Err(io::Error::other("integrity label without sub-authorities"));
    }
    // SAFETY: index `n - 1` is within the SID's `n` sub-authorities.
    let rid = unsafe { GetSidSubAuthority(sid, n - 1) };
    if rid.is_null() {
        return Err(io::Error::other("integrity label RID"));
    }
    // SAFETY: `rid` points to a u32 inside the buffer.
    Ok(unsafe { *rid })
}

fn token_facts(token: &OwnedHandle) -> io::Result<TokenFacts> {
    let ac = token_info(token, TokenIsAppContainer)?;
    // SAFETY: plain token handle we own, opened with TOKEN_QUERY.
    let restricted = unsafe { IsTokenRestricted(token.as_raw_handle()) } != 0;
    Ok(TokenFacts {
        sid: token_user_sid(token)?,
        integrity_rid: token_integrity_rid(token)?,
        // TokenIsAppContainer is one DWORD (non-zero = AppContainer); the buffer is u64s, so
        // take the low 32 bits of the first one (little-endian).
        app_container: ac.first().is_some_and(|v| (*v as u32) != 0),
        restricted,
    })
}

/// Our own token's [`TokenFacts`].
pub fn own_facts() -> io::Result<TokenFacts> {
    // SAFETY: as in `own_sid`.
    let me = unsafe { GetCurrentProcess() };
    token_facts(&open_token(me)?)
}

/// Process `pid`'s [`TokenFacts`] and its image path (`QueryFullProcessImageNameW`, Win32 form;
/// `None` if Windows won't say). One process handle for both.
pub fn process_facts(pid: u32) -> io::Result<(TokenFacts, Option<std::path::PathBuf>)> {
    // SAFETY: no pointer arguments; a null return is checked.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcess succeeded, so `h` is a new handle we own.
    let process = unsafe { OwnedHandle::from_raw_handle(h) };
    let facts = token_facts(&open_token(process.as_raw_handle())?)?;
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` u16s, alive for the call; `len` is a valid in/out pointer; the
    // process handle has PROCESS_QUERY_LIMITED_INFORMATION, which this call needs.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            buf.as_mut_ptr(),
            &mut len,
        )
    } != 0;
    let image = ok.then(|| {
        use std::os::windows::ffi::OsStringExt;
        std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]))
    });
    Ok((facts, image))
}

/// Our token's logon session id (`TOKEN_STATISTICS.AuthenticationId`) as a u64.
pub fn own_logon_luid() -> io::Result<u64> {
    // SAFETY: as in `own_sid`.
    let me = unsafe { GetCurrentProcess() };
    let buf = token_info(&open_token(me)?, TokenStatistics)?;
    // SAFETY: the buffer starts with a TOKEN_STATISTICS the call wrote, 8-aligned.
    let stats = unsafe { &*buf.as_ptr().cast::<TOKEN_STATISTICS>() };
    let luid = stats.AuthenticationId;
    Ok((u64::from(luid.HighPart as u32) << 32) | u64::from(luid.LowPart))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_sid_is_a_sid_and_matches_our_pid() {
        let sid = own_sid().unwrap();
        assert!(crate::sddl::is_sid_string(&sid), "{sid}");
        assert_eq!(process_sid(std::process::id()).unwrap(), sid);
        assert!(own_logon_luid().unwrap() != 0);
        let me = own_facts().unwrap();
        assert_eq!(me.sid, sid);
        assert!(me.integrity_rid >= crate::peer::MEDIUM_RID, "{me:?}");
        assert!(!me.app_container && !me.restricted);
        let (them, image) = process_facts(std::process::id()).unwrap();
        assert_eq!(them, me);
        assert_eq!(
            std::fs::canonicalize(image.unwrap()).unwrap(),
            std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
        );
    }
}
