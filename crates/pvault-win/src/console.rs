//! The console for `pvault`'s prompts: the Windows counterpart of opening `/dev/tty`.
//!
//! [`Console::open`] opens `CONIN$` and `CONOUT$`, the console of the process even when stdin or
//! stdout are redirected (so `--password-stdin` and a prompt can coexist, as on Linux). Reading
//! uses `ReadConsoleW` (UTF-16, so non-ASCII passwords arrive intact whatever the console code
//! page) and hands out UTF-8 bytes; writing uses `WriteConsoleW`.
//!
//! [`Console::no_echo`] switches the input to the equivalent of the Linux prompt's raw mode:
//! `ENABLE_LINE_INPUT`, `ENABLE_ECHO_INPUT` and `ENABLE_PROCESSED_INPUT` off, so each key arrives
//! at once, nothing is echoed, Ctrl+C arrives as byte 0x03 (the prompt cancels on it) and
//! Backspace as 0x08. The previous mode comes back when the guard drops, and also from a console
//! control handler if the process is ended by Ctrl+Break or the console window closing while the
//! prompt runs (the console keeps the mode after the process exits otherwise).
//!
//! [`computer_name`]: the DNS host name (`GetComputerNameExW(ComputerNameDnsHostname)`), the
//! default device name.

use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, ReadConsoleW, SetConsoleCtrlHandler,
    SetConsoleMode, WriteConsoleW,
};
use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW};
use zeroize::{Zeroize, Zeroizing};

use crate::wide::to_wide;

fn open(name: &str) -> io::Result<OwnedHandle> {
    let w = to_wide(name);
    // SAFETY: `w` is NUL-terminated UTF-16 alive for the call; no security attributes or
    // template.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW succeeded, so `h` is a new handle nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn get_mode(h: HANDLE) -> io::Result<CONSOLE_MODE> {
    let mut mode: CONSOLE_MODE = 0;
    // SAFETY: `h` is a console handle we own; `mode` is a valid out pointer.
    if unsafe { GetConsoleMode(h, &mut mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mode)
}

fn set_mode(h: HANDLE, mode: CONSOLE_MODE) -> io::Result<()> {
    // SAFETY: `h` is a console handle we own.
    if unsafe { SetConsoleMode(h, mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The process's console (input and output), opened for prompts.
pub struct Console {
    input: OwnedHandle,
    output: OwnedHandle,
    /// The output mode before we turned on VT processing (restored on drop).
    saved_output_mode: Option<CONSOLE_MODE>,
    /// UTF-8 bytes read from the console and not handed out yet (wiped as they go).
    pending: Mutex<Pending>,
}

impl std::fmt::Debug for Console {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Console(..)")
    }
}

struct Pending {
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl Console {
    /// Opens `CONIN$` / `CONOUT$`. Fails when the process has no console (started detached, or
    /// from a GUI without one).
    pub fn open() -> io::Result<Self> {
        let input = open("CONIN$")?;
        let output = open("CONOUT$")?;
        // Both must really be consoles.
        get_mode(input.as_raw_handle())?;
        let out_mode = get_mode(output.as_raw_handle())?;
        // VT sequences (the CLI clears the screen after showing the recovery kit). Windows
        // Terminal has them on already; classic conhost needs the flag.
        let saved_output_mode = if out_mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0 {
            set_mode(
                output.as_raw_handle(),
                out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
            )
            .ok()
            .map(|()| out_mode)
        } else {
            None
        };
        Ok(Self {
            input,
            output,
            saved_output_mode,
            pending: Mutex::new(Pending {
                // 64 UTF-16 units decode to at most 192 bytes: no reallocation (which would leave a copy).
                buf: Zeroizing::new(Vec::with_capacity(256)),
                pos: 0,
            }),
        })
    }

    /// Turns echo, line editing and Ctrl+C processing off until the guard drops (module docs).
    pub fn no_echo(&self) -> io::Result<NoEcho<'_>> {
        let h = self.input.as_raw_handle();
        let saved = get_mode(h)?;
        let raw = saved & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
        CtrlRestore::arm(h, saved);
        if let Err(e) = set_mode(h, raw) {
            CtrlRestore::disarm();
            return Err(e);
        }
        Ok(NoEcho {
            console: self,
            saved,
        })
    }

    /// Reads UTF-8 bytes (at least one unless the console reports end of input).
    fn read_bytes(&self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if p.pos >= p.buf.len() {
            p.buf.zeroize();
            p.buf.clear();
            p.pos = 0;
            let mut units = [0u16; 64];
            let mut got = 0u32;
            // SAFETY: `units` is writable for its length, which we pass; `got` is a valid out
            // pointer; no input-control struct.
            let ok = unsafe {
                ReadConsoleW(
                    self.input.as_raw_handle(),
                    units.as_mut_ptr().cast(),
                    units.len() as u32,
                    &mut got,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                units.zeroize();
                return Err(io::Error::last_os_error());
            }
            let mut tmp = [0u8; 4];
            for c in char::decode_utf16(units[..got as usize].iter().copied()) {
                let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
                p.buf.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
            }
            tmp.zeroize();
            units.zeroize();
            if p.buf.is_empty() {
                return Ok(0);
            }
        }
        let n = out.len().min(p.buf.len() - p.pos);
        let start = p.pos;
        out[..n].copy_from_slice(&p.buf[start..start + n]);
        p.pos += n;
        Ok(n)
    }

    fn write_str_lossy(&self, bytes: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(bytes);
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut done = 0usize;
        while done < units.len() {
            let mut wrote = 0u32;
            let chunk = (units.len() - done).min(8192);
            // SAFETY: `units[done..done + chunk]` is readable; `wrote` is a valid out pointer.
            let ok = unsafe {
                WriteConsoleW(
                    self.output.as_raw_handle(),
                    units[done..].as_ptr().cast(),
                    chunk as u32,
                    &mut wrote,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if wrote == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            done += wrote as usize;
        }
        Ok(bytes.len())
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        if let Some(m) = self.saved_output_mode {
            let _ = set_mode(self.output.as_raw_handle(), m);
        }
    }
}

impl Read for &Console {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_bytes(buf)
    }
}

impl Read for Console {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_bytes(buf)
    }
}

impl Write for &Console {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_str_lossy(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for Console {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_str_lossy(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// While alive, the console input has echo, line input and Ctrl+C processing off.
pub struct NoEcho<'a> {
    console: &'a Console,
    saved: CONSOLE_MODE,
}

impl std::fmt::Debug for NoEcho<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NoEcho(..)")
    }
}

impl Drop for NoEcho<'_> {
    fn drop(&mut self) {
        let _ = set_mode(self.console.input.as_raw_handle(), self.saved);
        CtrlRestore::disarm();
    }
}

/// Restores the console input mode from a console control handler (Ctrl+Break, closing the
/// window, logoff) while a [`NoEcho`] is alive. The handler returns FALSE, so the default
/// handler still ends the process.
struct CtrlRestore;

static ARMED: AtomicBool = AtomicBool::new(false);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static SAVED_MODE: AtomicU32 = AtomicU32::new(0);
static INPUT: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());

unsafe extern "system" fn on_ctrl(_ctrl_type: u32) -> i32 {
    if ARMED.swap(false, Ordering::SeqCst) {
        let h = INPUT.load(Ordering::SeqCst);
        if !h.is_null() {
            // SAFETY: `h` is the console input handle a live `NoEcho` borrows (it is disarmed
            // before the handle can close). A failure is ignored: the process ends anyway.
            unsafe { SetConsoleMode(h, SAVED_MODE.load(Ordering::SeqCst)) };
        }
    }
    0 // FALSE: let the next handler (the default: exit) run
}

impl CtrlRestore {
    fn arm(h: HANDLE, saved: CONSOLE_MODE) {
        SAVED_MODE.store(saved, Ordering::SeqCst);
        INPUT.store(h, Ordering::SeqCst);
        ARMED.store(true, Ordering::SeqCst);
        if !INSTALLED.swap(true, Ordering::SeqCst) {
            // SAFETY: `on_ctrl` matches PHANDLER_ROUTINE and only touches the statics above.
            unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
        }
    }

    fn disarm() {
        ARMED.store(false, Ordering::SeqCst);
        INPUT.store(std::ptr::null_mut(), Ordering::SeqCst);
    }
}

/// This computer's DNS host name (`GetComputerNameExW(ComputerNameDnsHostname)`), or `None`.
pub fn computer_name() -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is writable for `len` u16s; `len` is a valid in/out pointer.
    if unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
    let s = s.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    #[test]
    fn computer_name_is_known() {
        assert!(super::computer_name().is_some_and(|n| !n.is_empty()));
    }
}
