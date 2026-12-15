//! The Windows clipboard for copied secrets (D22: cleared after 30 s).
//!
//! [`copy_private`] puts the text on the clipboard as `CF_UNICODETEXT` together with three
//! registered formats that Windows and well-behaved clipboard tools honour
//! ([Microsoft: "Cloud clipboard and clipboard history formats"](https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats#cloud-clipboard-and-clipboard-history-formats)):
//!
//! - `ExcludeClipboardContentFromMonitorProcessing` (any data): clipboard monitors and history
//!   tools that follow the convention ignore this content.
//! - `CanIncludeInClipboardHistory` = DWORD 0: not kept in Win+V clipboard history.
//! - `CanUploadToCloudClipboard` = DWORD 0: not synced to the user's other devices.
//!
//! [`clear_if_unchanged`] empties the clipboard only if it still holds our copy: the
//! `GetClipboardSequenceNumber` recorded right after the copy must be unchanged (nobody set the
//! clipboard since) and, when the caller passes it, the text must still be equal. Before emptying,
//! our process's copy of the data is overwritten with zeros (best effort: the copy inside
//! `win32k` is the system's and is freed by `EmptyClipboard`, not wiped).
//!
//! The clipboard is opened with a hidden message-only window as owner: with a null owner,
//! `EmptyClipboard` sets the owner to null and `SetClipboardData` may fail
//! ([OpenClipboard](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openclipboard)).
//! Another program holding the clipboard open is retried for about half a second.

use std::io;
use std::time::Duration;

use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE};
use zeroize::Zeroizing;

use crate::wide::to_wide;

/// `CF_UNICODETEXT` (`Win32_System_Ole`, spelled out to avoid that feature).
const CF_UNICODETEXT: u32 = 13;

/// How often and how long to retry `OpenClipboard` while another program holds it.
const OPEN_TRIES: u32 = 25;
const OPEN_PAUSE: Duration = Duration::from_millis(20);

/// The registered formats that keep a copy out of monitors, Win+V history and cloud sync.
pub const EXCLUDE_FROM_MONITORS: &str = "ExcludeClipboardContentFromMonitorProcessing";
/// See [`EXCLUDE_FROM_MONITORS`].
pub const CAN_INCLUDE_IN_HISTORY: &str = "CanIncludeInClipboardHistory";
/// See [`EXCLUDE_FROM_MONITORS`].
pub const CAN_UPLOAD_TO_CLOUD: &str = "CanUploadToCloudClipboard";

/// What [`copy_private`] left on the clipboard: the sequence number to check before clearing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copied {
    /// `GetClipboardSequenceNumber` right after the copy.
    pub sequence: u32,
}

/// The current text on the clipboard ([`read_text`]).
#[derive(Debug)]
pub enum Text {
    /// No text on the clipboard.
    None,
    /// Longer than the limit the caller gave (so not ours); not read.
    TooLong,
    /// The text, UTF-8, wiped on drop.
    Some(Zeroizing<String>),
}

/// A hidden message-only window: the clipboard owner while we write.
struct OwnerWindow(HWND);

impl OwnerWindow {
    fn new() -> io::Result<Self> {
        let class = to_wide("STATIC");
        // SAFETY: `class` is a NUL-terminated UTF-16 string alive for the call; the system class
        // STATIC needs no registration; HWND_MESSAGE makes a message-only window; the other
        // pointers may be null.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(hwnd))
    }
}

impl Drop for OwnerWindow {
    fn drop(&mut self) {
        // SAFETY: a window this thread created and destroys once.
        unsafe { DestroyWindow(self.0) };
    }
}

/// The clipboard, open; closed on drop.
struct Open;

impl Open {
    fn new(owner: HWND) -> io::Result<Self> {
        let mut last = io::Error::other("clipboard busy");
        for _ in 0..OPEN_TRIES {
            // SAFETY: `owner` is null or a window of this thread.
            if unsafe { OpenClipboard(owner) } != 0 {
                return Ok(Self);
            }
            last = io::Error::last_os_error();
            std::thread::sleep(OPEN_PAUSE);
        }
        Err(last)
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: we opened the clipboard on this thread.
        unsafe { CloseClipboard() };
    }
}

fn register(name: &str) -> io::Result<u32> {
    let w = to_wide(name);
    // SAFETY: `w` is NUL-terminated UTF-16 alive for the call.
    let f = unsafe { RegisterClipboardFormatW(w.as_ptr()) };
    if f == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

/// Zeroes the bytes of a global memory block (best effort: nothing happens if it can't be locked).
fn zero_global(h: HGLOBAL) {
    // SAFETY: `h` is a valid global memory handle; GlobalLock returns null or a pointer to
    // GlobalSize(h) writable bytes, which we write and then unlock.
    unsafe {
        let p = GlobalLock(h);
        if !p.is_null() {
            let n = GlobalSize(h);
            std::ptr::write_bytes(p.cast::<u8>(), 0, n);
            GlobalUnlock(h);
        }
    }
}

/// Puts `data` on the open clipboard as `format`. On failure the block is wiped and freed.
fn set(format: u32, data: &[u8]) -> io::Result<()> {
    // SAFETY: plain allocation; a null return is checked. A zero-size moveable block would be
    // "discarded", so always allocate at least one byte.
    let h = unsafe { GlobalAlloc(GMEM_MOVEABLE, data.len().max(1)) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `h` is a fresh block of at least `data.len()` bytes; the lock gives a pointer to
    // it, `data` doesn't overlap it, and the block is unlocked before it is handed over.
    unsafe {
        let p = GlobalLock(h);
        if p.is_null() {
            let e = io::Error::last_os_error();
            GlobalFree(h);
            return Err(e);
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), p.cast::<u8>(), data.len());
        GlobalUnlock(h);
    }
    // SAFETY: the clipboard is open by us; on success the system owns `h` (we must not free it).
    if unsafe { SetClipboardData(format, h as HANDLE) }.is_null() {
        let e = io::Error::last_os_error();
        zero_global(h);
        // SAFETY: SetClipboardData failed, so `h` is still ours; freed once.
        unsafe { GlobalFree(h) };
        return Err(e);
    }
    Ok(())
}

/// Copies `text` with the three privacy formats (module docs). Returns the clipboard's sequence
/// number to pass to [`clear_if_unchanged`].
pub fn copy_private(text: &str) -> io::Result<Copied> {
    let mut wide: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(text.len() + 1));
    wide.extend(text.encode_utf16());
    wide.push(0);
    // SAFETY: reinterpreting an initialised u16 slice as twice as many bytes (u8 has no
    // alignment requirement); the slice borrows `wide`, which outlives it.
    let bytes = unsafe { std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2) };
    let exclude = register(EXCLUDE_FROM_MONITORS)?;
    let history = register(CAN_INCLUDE_IN_HISTORY)?;
    let cloud = register(CAN_UPLOAD_TO_CLOUD)?;
    let owner = OwnerWindow::new()?;
    {
        let _open = Open::new(owner.0)?;
        // SAFETY: the clipboard is open by us.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(io::Error::last_os_error());
        }
        let r = set(exclude, &0u32.to_le_bytes())
            .and_then(|()| set(history, &0u32.to_le_bytes()))
            .and_then(|()| set(cloud, &0u32.to_le_bytes()))
            .and_then(|()| set(CF_UNICODETEXT, bytes));
        if let Err(e) = r {
            // Never leave the text there without the privacy formats.
            // SAFETY: the clipboard is still open by us.
            unsafe { EmptyClipboard() };
            return Err(e);
        }
    }
    drop(owner);
    // Read after CloseClipboard; any later change (by anyone) moves it on.
    // SAFETY: no arguments.
    let sequence = unsafe { GetClipboardSequenceNumber() };
    Ok(Copied { sequence })
}

/// Compares the open clipboard's text with `expected` without copying it out.
fn text_equals(expected: &str) -> bool {
    // SAFETY: the clipboard is open by the caller; a null handle is checked.
    let h = unsafe { GetClipboardData(CF_UNICODETEXT) };
    if h.is_null() {
        return false;
    }
    // SAFETY: `h` is the clipboard's global block; locked for the read and unlocked after. We
    // read at most GlobalSize(h) / 2 u16s.
    unsafe {
        let p = GlobalLock(h as HGLOBAL).cast::<u16>();
        if p.is_null() {
            return false;
        }
        let units = GlobalSize(h as HGLOBAL) / 2;
        let have = std::slice::from_raw_parts(p, units);
        let end = have.iter().position(|&c| c == 0).unwrap_or(units);
        let eq = have[..end].iter().copied().eq(expected.encode_utf16());
        GlobalUnlock(h as HGLOBAL);
        eq
    }
}

/// Empties the clipboard if it still holds the copy described by `copied` (its sequence number is
/// unchanged and, if given, its text equals `expected`). `Ok(true)`: cleared.
pub fn clear_if_unchanged(copied: Copied, expected: Option<&str>) -> io::Result<bool> {
    // SAFETY: no arguments.
    if unsafe { GetClipboardSequenceNumber() } != copied.sequence {
        return Ok(false);
    }
    let _open = Open::new(std::ptr::null_mut())?;
    // Checked again with the clipboard open: nobody can change it now.
    // SAFETY: no arguments.
    if unsafe { GetClipboardSequenceNumber() } != copied.sequence {
        return Ok(false);
    }
    if let Some(e) = expected
        && !text_equals(e)
    {
        return Ok(false);
    }
    wipe_and_empty()?;
    Ok(true)
}

/// Wipes this process's copy of the text (best effort) and empties the open clipboard.
fn wipe_and_empty() -> io::Result<()> {
    // SAFETY: the clipboard is open by the caller.
    let h = unsafe { GetClipboardData(CF_UNICODETEXT) };
    if !h.is_null() {
        zero_global(h as HGLOBAL);
    }
    // SAFETY: the clipboard is open by the caller.
    if unsafe { EmptyClipboard() } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Empties the clipboard, whatever it holds (wiping our process's copy of its text first).
pub fn clear() -> io::Result<()> {
    let _open = Open::new(std::ptr::null_mut())?;
    wipe_and_empty()
}

/// Reads the clipboard's text as UTF-8; text longer than `max_bytes` (UTF-8) is reported as
/// [`Text::TooLong`] without being copied out.
pub fn read_text(max_bytes: usize) -> io::Result<Text> {
    let _open = Open::new(std::ptr::null_mut())?;
    // SAFETY: the clipboard is open by us; a null handle is checked.
    let h = unsafe { GetClipboardData(CF_UNICODETEXT) };
    if h.is_null() {
        return Ok(Text::None);
    }
    // SAFETY: as in `text_equals`: the block is locked while read, at most GlobalSize / 2 u16s.
    unsafe {
        let p = GlobalLock(h as HGLOBAL).cast::<u16>();
        if p.is_null() {
            return Ok(Text::None);
        }
        let units = GlobalSize(h as HGLOBAL) / 2;
        let have = std::slice::from_raw_parts(p, units);
        let end = have.iter().position(|&c| c == 0).unwrap_or(units);
        // Capacity reserved up front so the string never reallocates (and leaves a copy behind).
        let mut out = Zeroizing::new(String::with_capacity(max_bytes.min(end.saturating_mul(3))));
        let mut too_long = false;
        for c in char::decode_utf16(have[..end].iter().copied()) {
            let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
            if out.len() + c.len_utf8() > max_bytes {
                too_long = true;
                break;
            }
            out.push(c);
        }
        GlobalUnlock(h as HGLOBAL);
        if too_long {
            return Ok(Text::TooLong);
        }
        if out.is_empty() {
            return Ok(Text::None);
        }
        Ok(Text::Some(out))
    }
}

/// The clipboard's current sequence number.
pub fn sequence_number() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetClipboardSequenceNumber() }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Touches the real clipboard of the session running the tests.
    #[test]
    fn copy_then_clear_only_our_copy() {
        let c = copy_private("pvault-synthetic-test").unwrap();
        match read_text(1024).unwrap() {
            Text::Some(s) => assert_eq!(s.as_str(), "pvault-synthetic-test"),
            other => panic!("{other:?}"),
        }
        assert!(!clear_if_unchanged(c, Some("other")).unwrap());
        assert!(clear_if_unchanged(c, Some("pvault-synthetic-test")).unwrap());
        assert!(matches!(read_text(1024).unwrap(), Text::None));

        let c = copy_private("first").unwrap();
        let _ = copy_private("second").unwrap();
        assert!(
            !clear_if_unchanged(c, None).unwrap(),
            "a newer copy is left"
        );
        assert!(matches!(read_text(3).unwrap(), Text::TooLong));
        clear().unwrap();
    }
}
