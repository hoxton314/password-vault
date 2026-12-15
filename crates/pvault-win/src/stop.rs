//! `pvault-winsvc --stop`: a per-user named event the running process waits on.
//!
//! **Name** `Local\pvault-winsvc-<SID>-stop`: `Local\` is the caller's session namespace, the SID
//! makes it per user. **DACL** the same as the pipe's ([`crate::sddl::pipe_sddl`]): protected, one
//! entry granting the user. Only the running `pvault-winsvc` creates it (after it won the pipe, so
//! one per user); `--stop` opens it with `EVENT_MODIFY_STATE` and sets it.
//!
//! If the name exists already when the daemon starts, the daemon uses that event only if it is
//! owned by this user and has no integrity label below medium (audit run 1, hardening): a
//! lower-integrity process of the same user (one the pipe's label already keeps out) mustn't be
//! able to pre-create it and stop the daemon at will. A medium-integrity squatter can only stop the
//! daemon, which same-user code can do anyway. If the event can't be used, `--stop` doesn't work
//! (logged) and the daemon runs on.

/// The event's name for the user with string SID `sid` (`None` for a bad SID).
pub fn stop_event_name(sid: &str) -> Option<String> {
    crate::sddl::is_sid_string(sid).then(|| format!(r"Local\pvault-winsvc-{sid}-stop"))
}

#[cfg(windows)]
pub use imp::{StopEvent, signal_running};

#[cfg(windows)]
mod imp {
    use std::io;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError, HANDLE, HLOCAL,
        LocalFree, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        ACE_HEADER, ACL, GetAce, GetSidSubAuthority, GetSidSubAuthorityCount,
        LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SYSTEM_MANDATORY_LABEL_ACE,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, ResetEvent, SetEvent,
        WaitForSingleObject,
    };

    use super::stop_event_name;
    use crate::pipe::SecurityDescriptor;
    use crate::wide::to_wide;

    fn own_name() -> io::Result<String> {
        let sid = crate::token::own_sid()?;
        stop_event_name(&sid).ok_or_else(|| io::Error::other("own SID is not a SID string"))
    }

    /// The running daemon's stop event (manual reset, starts unset).
    #[derive(Debug)]
    pub struct StopEvent(HANDLE);

    // SAFETY: an event handle may be waited on and set from any thread.
    unsafe impl Send for StopEvent {}
    // SAFETY: as above; the handle is only closed in Drop.
    unsafe impl Sync for StopEvent {}

    impl StopEvent {
        /// Creates (or opens) the event with the user-only DACL.
        pub fn create() -> io::Result<Self> {
            let sid = crate::token::own_sid()?;
            let name = stop_event_name(&sid)
                .ok_or_else(|| io::Error::other("own SID is not a SID string"))?;
            let sddl = crate::sddl::pipe_sddl(&sid)
                .ok_or_else(|| io::Error::other("own SID is not a SID string"))?;
            let sd = SecurityDescriptor::from_sddl(&sddl)?;
            let sa = sd.attributes();
            let w = to_wide(&name);
            // SAFETY: `sa` and its descriptor (`sd`) live across the call; `w` is NUL-terminated.
            let h = unsafe { CreateEventW(&sa, 1, 0, w.as_ptr()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: no arguments; read right after the call that set it.
            if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS
                && let Err(e) = check_existing(h, &sid)
            {
                // SAFETY: `h` is the handle just returned, closed once.
                unsafe { CloseHandle(h) };
                return Err(e);
            }
            // An event that existed already (made by a same-user process) may be set: start unset.
            // SAFETY: `h` is the event handle just returned.
            unsafe { ResetEvent(h) };
            Ok(Self(h))
        }

        /// Blocks this thread until the event is set (`--stop`). Run it on a thread of its own.
        pub fn wait(&self) -> io::Result<()> {
            // SAFETY: `self.0` is a valid event handle for the life of `self`.
            let r = unsafe { WaitForSingleObject(self.0, INFINITE) };
            if r == WAIT_OBJECT_0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        /// Sets the event (wakes [`wait`](Self::wait); used on the daemon's own exit paths).
        pub fn set(&self) {
            // SAFETY: valid handle, see above.
            unsafe { SetEvent(self.0) };
        }
    }

    /// The type of a mandatory label ACE (`SYSTEM_MANDATORY_LABEL_ACE_TYPE`).
    const MANDATORY_LABEL_ACE: u8 = 0x11;
    /// `SECURITY_MANDATORY_MEDIUM_RID`.
    const MEDIUM_RID: u32 = 0x2000;

    /// An event that existed before the daemon created it: usable only if owned by `own_sid` and
    /// not labelled below medium integrity (module docs).
    fn check_existing(h: HANDLE, own_sid: &str) -> io::Result<()> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `h` is a valid event handle opened with full access (READ_CONTROL included);
        // the out pointers are valid; `sd` receives a LocalAlloc'd descriptor freed below.
        let r = unsafe {
            GetSecurityInfo(
                h,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sacl,
                &mut sd,
            )
        };
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        let verdict = (|| {
            if owner.is_null() || crate::token::sid_to_string(owner)? != own_sid {
                return Err(io::Error::other(
                    "the stop event exists already and isn't this user's",
                ));
            }
            if sacl.is_null() {
                return Ok(());
            }
            // SAFETY: `sacl` points into `sd`, alive until it is freed below.
            let count = unsafe { (*sacl).AceCount };
            for i in 0..u32::from(count) {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                // SAFETY: `i` < AceCount; `ace` is a valid out pointer into the same ACL.
                if unsafe { GetAce(sacl, i, &mut ace) } == 0 || ace.is_null() {
                    continue;
                }
                // SAFETY: every ACE starts with an ACE_HEADER.
                let header = unsafe { &*ace.cast::<ACE_HEADER>() };
                if header.AceType != MANDATORY_LABEL_ACE {
                    continue;
                }
                let label = ace.cast::<SYSTEM_MANDATORY_LABEL_ACE>();
                // SAFETY: a mandatory label ACE's SID starts at `SidStart`, inside the ACE.
                let sid: PSID = unsafe { std::ptr::addr_of_mut!((*label).SidStart) }.cast();
                // SAFETY: `sid` is a valid SID (see above); the result points into it.
                let n = unsafe { GetSidSubAuthorityCount(sid) };
                if n.is_null() {
                    continue;
                }
                // SAFETY: `n` points to the SID's sub-authority count.
                let n = u32::from(unsafe { *n });
                if n == 0 {
                    continue;
                }
                // SAFETY: index `n - 1` is within the SID's sub-authorities.
                let rid = unsafe { GetSidSubAuthority(sid, n - 1) };
                // SAFETY: `rid` (checked non-null) points to a u32 inside the SID.
                if !rid.is_null() && unsafe { *rid } < MEDIUM_RID {
                    return Err(io::Error::other(
                        "the stop event exists already with a low integrity label",
                    ));
                }
            }
            Ok(())
        })();
        // SAFETY: `sd` came from GetSecurityInfo (LocalAlloc) and is freed once.
        unsafe { LocalFree(sd as HLOCAL) };
        verdict
    }

    impl Drop for StopEvent {
        fn drop(&mut self) {
            // SAFETY: created by CreateEventW, closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Asks the running daemon of this user (this session) to stop. `Ok(false)`: none runs.
    pub fn signal_running() -> io::Result<bool> {
        let w = to_wide(own_name()?);
        // SAFETY: `w` is NUL-terminated and outlives the call; a null return is checked.
        let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, w.as_ptr()) };
        if h.is_null() {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
                return Ok(false);
            }
            return Err(e);
        }
        // SAFETY: `h` was just opened with EVENT_MODIFY_STATE; closed exactly once below.
        let ok = unsafe { SetEvent(h) } != 0;
        let err = (!ok).then(io::Error::last_os_error);
        // SAFETY: as above.
        unsafe { CloseHandle(h) };
        match err {
            Some(e) => Err(e),
            None => Ok(true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name() {
        let sid = "S-1-5-21-1004336348-1177238915-682003330-1001";
        assert_eq!(
            stop_event_name(sid).unwrap(),
            format!(r"Local\pvault-winsvc-{sid}-stop")
        );
        assert!(stop_event_name(r"x\..\Global\y").is_none());
    }

    /// Creates the event, signals it through the public opener, sees the wait return.
    #[cfg(windows)]
    #[test]
    #[ignore = "would stop a pvault-winsvc running in this session"]
    fn stop_round_trip() {
        let ev = std::sync::Arc::new(StopEvent::create().unwrap());
        let e = ev.clone();
        let waiter = std::thread::spawn(move || e.wait());
        assert!(signal_running().unwrap());
        waiter.join().unwrap().unwrap();
    }
}
