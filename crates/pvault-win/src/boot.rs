//! The 16-byte `boot_id` of crypto §8.3 (api.md `boot_marker`) on Windows.
//!
//! Linux reads `/proc/sys/kernel/random/boot_id`, a random UUID per boot, and keeps the
//! quick-unlock record on a tmpfs that a logout also clears. Windows has neither, so the id is
//!
//! ```text
//! SHA-256("pvault-win boot id v1" || BootId (u32 LE) || logon session LUID (u64 LE))[..16]
//! ```
//!
//! - `BootId`: the DWORD at `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory
//!   Management\PrefetchParameters\BootId`, which Windows increments on every boot.
//! - The logon session LUID (`TOKEN_STATISTICS.AuthenticationId` of our own token): a new one at
//!   every logon, so logging off invalidates a quick-unlock record like Linux's tmpfs does. LUIDs
//!   restart each boot, which is why `BootId` is hashed with it.
//!
//! The system boot time is **not** hashed: Win32 only derives it as wall clock minus interrupt
//! time, which moves with every clock adjustment (NTP), so one boot could hash two ways.
//!
//! Both inputs are readable by any process of the user; the id is a binding, not a secret (Linux's
//! is world-readable too).

use sha2::{Digest, Sha256};

/// The length of a boot id (`pvault_core::device::BOOT_ID_LEN`).
pub const BOOT_ID_LEN: usize = 16;

const DOMAIN: &[u8] = b"pvault-win boot id v1";

/// The boot id for a boot counter and a logon session LUID (see the module docs).
pub fn boot_id_from(boot_count: u32, logon_luid: u64) -> [u8; BOOT_ID_LEN] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(boot_count.to_le_bytes());
    h.update(logon_luid.to_le_bytes());
    let d = h.finalize();
    let mut out = [0u8; BOOT_ID_LEN];
    out.copy_from_slice(&d[..BOOT_ID_LEN]);
    out
}

/// This boot's and logon session's id.
#[cfg(windows)]
pub fn read_boot_id() -> std::io::Result<[u8; BOOT_ID_LEN]> {
    Ok(boot_id_from(
        read_boot_count()?,
        crate::token::own_logon_luid()?,
    ))
}

/// `PrefetchParameters\BootId` from the registry.
#[cfg(windows)]
pub fn read_boot_count() -> std::io::Result<u32> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };
    let key = crate::wide::to_wide(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
    );
    let value = crate::wide::to_wide("BootId");
    let mut data = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: both names are NUL-terminated UTF-16 buffers alive for the call; `data`/`size` are
    // valid out pointers and `size` says how big `data` is; the type pointer may be null.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_input_bound() {
        let a = boot_id_from(41, 0x1234_5678_9abc);
        assert_eq!(a, boot_id_from(41, 0x1234_5678_9abc));
        assert_ne!(a, boot_id_from(42, 0x1234_5678_9abc), "a reboot changes it");
        assert_ne!(
            a,
            boot_id_from(41, 0x1234_5678_9abd),
            "a new logon changes it"
        );
        // Field order matters: (1, 0) and (0, 1) must differ.
        assert_ne!(boot_id_from(1, 0), boot_id_from(0, 1));
    }

    #[test]
    fn vector() {
        // SHA-256("pvault-win boot id v1" || 01 00 00 00 || 02 00 00 00 00 00 00 00)[..16].
        let mut h = Sha256::new();
        h.update(b"pvault-win boot id v1\x01\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00");
        assert_eq!(boot_id_from(1, 2)[..], h.finalize()[..16]);
    }
}
