//! Copy a secret, then clear it after the policy's time (D22: 30 s) — but only if the clipboard
//! still holds our value (the user may have copied something else meanwhile).
//!
//! A secret goes **only** through the platform's sensitive-clipboard path (TM-R24, OC-6):
//!
//! - **Linux: Wayland data-control** (`wl-clipboard-rs`). It offers
//!   `x-kde-passwordManagerHint: secret` next to the text, which clipboard managers that honour it
//!   (KDE Klipper; `cliphist` through wl-clipboard's `CLIPBOARD_STATE=sensitive`) keep out of their
//!   history, and it can read the clipboard back for the "still ours?" check without window focus.
//!   Hyprland implements the protocol (`wlr-data-control` / `ext-data-control`). The value is
//!   served from memory by a thread of this process; it is gone when the window exits.
//! - **Windows: the Win32 clipboard with the privacy formats** (`pvault_win::clipboard`, below).
//!
//! When that path is unavailable (Linux: no `WAYLAND_DISPLAY`, or a compositor without
//! data-control such as GNOME; any platform: the offer fails), the copy **fails visibly** and
//! nothing is copied. There is no fallback to the toolkit's plain clipboard: a secret there reaches
//! every clipboard manager and history (OC-6, owner 2026-11-25; Windows did this since P9A-1). The
//! next copy tries the private path again, so one failure never sticks.
//!
//! The copied value is kept (wiped on drop) until it is cleared or replaced, for the comparison.
//! Comparing a hash instead would not reduce exposure: the serving thread holds the value anyway.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use iced::Task;
use pvault_native::ipc::SecretField;
use zeroize::Zeroizing;

use crate::widgets::Toast;
use pvault_ui::Tone;

/// A value handed to the blocking copy; emptied on success, dropped (wiped) on failure.
#[derive(Clone)]
pub struct Slot(Arc<Mutex<Option<SecretField>>>);

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Slot(..)")
    }
}

impl Slot {
    fn new(value: SecretField) -> Self {
        Self(Arc::new(Mutex::new(Some(value))))
    }

    fn take(&self) -> Option<SecretField> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Clipboard messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// The private copy finished (`Err`: nothing was copied; the reason is for the log only).
    Copied(u64, Result<(), String>),
    /// Time to clear copy `id`.
    ClearDue(u64),
    /// Copy `id` was checked and cleared (`true`) or had been replaced (`false`).
    Cleared(u64, bool),
}

struct Held {
    id: u64,
    value: Zeroizing<Vec<u8>>,
    clear_after_seconds: u32,
}

/// What the user is told when a secret couldn't be copied privately.
#[cfg(unix)]
pub const COPY_FAILED: &str = "Couldn't copy: this desktop has no private clipboard (Wayland \
     data-control, which keeps secrets out of clipboard managers), or it refused the copy. \
     Nothing was copied.";
/// What the user is told when a secret couldn't be copied privately.
#[cfg(windows)]
pub const COPY_FAILED: &str =
    "Couldn't copy: the clipboard is busy or unavailable. Nothing was copied; try again.";

/// The clipboard state.
#[derive(Default)]
pub struct Clipboard {
    next: u64,
    held: Option<Held>,
    /// No private clipboard in this session (Linux without `WAYLAND_DISPLAY`): every copy fails
    /// visibly. Set from the environment (or by tests), never by a failed copy.
    pub unavailable: bool,
}

impl Clipboard {
    /// A clipboard that checks the environment for the private path.
    pub fn from_env() -> Self {
        Self {
            #[cfg(unix)]
            unavailable: std::env::var_os("WAYLAND_DISPLAY").is_none(),
            // Windows: the Win32 clipboard is always there.
            #[cfg(windows)]
            unavailable: false,
            ..Self::default()
        }
    }

    /// Whether a copied value is waiting to be cleared.
    #[cfg(test)]
    pub fn holds_value(&self) -> bool {
        self.held.is_some()
    }

    /// Copies `value` through the private path and schedules the clear. If the path is
    /// unavailable, the returned task reports the failure at once and nothing is copied.
    pub fn copy(&mut self, value: SecretField, clear_after_seconds: u32) -> Task<Msg> {
        self.next += 1;
        let id = self.next;
        if self.unavailable {
            // Nothing is held: there is nothing to clear. The old copy (if any) stays held so
            // its own clear still runs.
            drop(value);
            return Task::done(Msg::Copied(
                id,
                Err("no private clipboard in this session".into()),
            ));
        }
        self.held = Some(Held {
            id,
            value: Zeroizing::new(value.expose().to_vec()),
            clear_after_seconds,
        });
        let slot = Slot::new(value);
        let write = Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let r = wayland::copy(&slot);
                    // Success emptied the slot; on failure the value is dropped (wiped) here,
                    // never kept for another clipboard.
                    drop(slot.take());
                    r
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
            },
            move |r| Msg::Copied(id, r),
        );
        let timer = Task::perform(
            async move { tokio::time::sleep(Duration::from_secs(u64::from(clear_after_seconds))).await },
            move |()| Msg::ClearDue(id),
        );
        Task::batch([write, timer])
    }

    /// Clears now if the clipboard still holds our value (the vault locked).
    pub fn clear_now(&mut self) -> Task<Msg> {
        match &self.held {
            Some(h) => self.check_and_clear(h.id),
            None => Task::none(),
        }
    }

    /// Handles a clipboard message. May return a toast for the user.
    pub fn update(&mut self, msg: Msg) -> (Task<Msg>, Option<Toast>) {
        match msg {
            Msg::Copied(id, Ok(())) => {
                let secs = self.held.as_ref().map_or(30, |h| h.clear_after_seconds);
                let toast = (self.current(id)).then(|| Toast {
                    tone: Tone::Safe,
                    text: format!("Copied. The clipboard clears in {secs} s."),
                });
                (Task::none(), toast)
            }
            Msg::Copied(id, Err(why)) => {
                tracing::warn!(error = %why, "private clipboard copy failed; nothing copied");
                // A late failure of an older copy says nothing about the newer one.
                if id != self.next {
                    return (Task::none(), None);
                }
                if self.current(id) {
                    self.held = None;
                }
                (Task::none(), Some(Toast::danger(COPY_FAILED)))
            }
            Msg::ClearDue(id) => (self.check_and_clear(id), None),
            Msg::Cleared(id, cleared) => {
                if self.current(id) {
                    self.held = None;
                }
                let toast = cleared.then(|| Toast::info("Clipboard cleared."));
                (Task::none(), toast)
            }
        }
    }

    fn current(&self, id: u64) -> bool {
        self.held.as_ref().is_some_and(|h| h.id == id)
    }

    fn check_and_clear(&mut self, id: u64) -> Task<Msg> {
        let Some(h) = self.held.as_ref().filter(|h| h.id == id) else {
            return Task::none();
        };
        let expected = h.value.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || wayland::clear_if(&expected))
                    .await
                    .unwrap_or(false)
            },
            move |cleared| Msg::Cleared(id, cleared),
        )
    }
}

/// `pvault-desktop --clipboard-test [seconds]`: the Wayland path without a window or daemon, for
/// the desktop checklist. Copies a synthetic value (sensitive), waits, then clears it only if it is
/// still there. Prints what happened; never a real secret.
#[cfg(unix)]
pub fn selftest(seconds: u64) -> Result<(), String> {
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return Err("WAYLAND_DISPLAY is not set: run this inside the Hyprland session".into());
    }
    let value = format!("pvault-clipboard-test-{}", std::process::id());
    let slot = Slot::new(SecretField::from_str_copy(&value));
    wayland::copy(&slot)?;
    println!(
        "Copied a test value with x-kde-passwordManagerHint=secret. Check now:\n  \
         wl-paste --list-types   (should list x-kde-passwordManagerHint)\n  \
         wl-paste                (prints {value})\n  \
         cliphist list | head    (should NOT contain it)\n\
         Copy something else within {seconds} s to check that it is left alone."
    );
    std::thread::sleep(Duration::from_secs(seconds));
    if wayland::clear_if(value.as_bytes()) {
        println!("Cleared after {seconds} s (it was still ours).");
    } else {
        println!("Not cleared: the clipboard holds something else now (or data-control failed).");
    }
    Ok(())
}

/// `pvault-desktop --clipboard-test [seconds]` on Windows: copies a synthetic value with the
/// privacy formats, waits, then clears it only if it is still there.
#[cfg(windows)]
pub fn selftest(seconds: u64) -> Result<(), String> {
    let value = format!("pvault-clipboard-test-{}", std::process::id());
    let slot = Slot::new(SecretField::from_str_copy(&value));
    wayland::copy(&slot)?;
    println!(
        "Copied a test value with CanIncludeInClipboardHistory=0, CanUploadToCloudClipboard=0 and \
         ExcludeClipboardContentFromMonitorProcessing. Check now:\n  \
         Ctrl+V in Notepad   (pastes {value})\n  \
         Win+V               (clipboard history should NOT list it)\n\
         Copy something else within {seconds} s to check that it is left alone."
    );
    std::thread::sleep(Duration::from_secs(seconds));
    if wayland::clear_if(value.as_bytes()) {
        println!("Cleared after {seconds} s (it was still ours).");
    } else {
        println!("Not cleared: the clipboard holds something else now (or the clipboard failed).");
    }
    Ok(())
}

/// Windows (Phase 9): the "Wayland" backend slot is the Win32 clipboard (`pvault_win::clipboard`):
/// the value goes out as `CF_UNICODETEXT` with `ExcludeClipboardContentFromMonitorProcessing`,
/// `CanIncludeInClipboardHistory = 0` and `CanUploadToCloudClipboard = 0`, so it stays out of
/// Win+V history, cloud sync and clipboard monitors that honour them. The clear checks the
/// clipboard sequence number recorded at copy time *and* the text, so anything copied since is
/// left alone. A failure is retried for about three seconds, then reported; it never falls back to
/// the toolkit clipboard (which has none of those formats, P9A-1).
#[cfg(windows)]
mod wayland {
    use std::sync::Mutex;

    use pvault_win::clipboard::{Copied, clear_if_unchanged, copy_private};

    use super::Slot;

    /// The last copy's sequence number (one held value at a time, like `Clipboard::held`).
    static LAST: Mutex<Option<Copied>> = Mutex::new(None);

    /// Rounds of `copy_private` (each retries `OpenClipboard` for about half a second) before a
    /// copy fails: another program may hold the clipboard for a while (P9A-1: no fallback here).
    const ROUNDS: u32 = 4;
    const PAUSE: std::time::Duration = std::time::Duration::from_millis(250);

    /// Copies the slot's value (and empties the slot on success).
    pub(super) fn copy(slot: &Slot) -> Result<(), String> {
        let copied = {
            let guard = slot.0.lock().unwrap_or_else(|e| e.into_inner());
            let Some(v) = guard.as_ref() else {
                return Ok(());
            };
            let text = std::str::from_utf8(v.expose()).map_err(|_| "not text".to_string())?;
            let mut round = 1;
            loop {
                match copy_private(text) {
                    Ok(c) => break c,
                    Err(e) if round >= ROUNDS => return Err(e.to_string()),
                    Err(_) => {
                        round += 1;
                        std::thread::sleep(PAUSE);
                    }
                }
            }
        };
        *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(copied);
        slot.take();
        Ok(())
    }

    /// Clears the clipboard if it still holds our copy of exactly `expected`. `true` if it cleared.
    pub(super) fn clear_if(expected: &[u8]) -> bool {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        let (Some(copied), Ok(text)) = (*last, std::str::from_utf8(expected)) else {
            return false;
        };
        let cleared = clear_if_unchanged(copied, Some(text)).unwrap_or(false);
        *last = None;
        cleared
    }
}

// --- reading an image (Phase AP, TM-R63/R64) -------------------------------------------------

/// Why no image came off the clipboard: a code the screen turns into a sentence.
pub type ImageError = &'static str;

/// The SHA-256 of an image read off the clipboard, kept for the "clear the clipboard if unchanged"
/// offer after an import (TM-R64): the image itself is not kept.
pub type ImageHash = [u8; 32];

/// The hash [`clear_image_if`] compares.
pub fn image_hash(bytes: &[u8]) -> ImageHash {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// Reads a PNG or JPEG image from the clipboard, at most `max` bytes. Only on the owner's explicit
/// "paste image" (TM-R63: never by itself). Blocking: run it off the UI thread. Errors:
/// `clipboard_no_image`, `clipboard_image_too_large`, `clipboard_unavailable`.
#[cfg(unix)]
pub fn read_image(max: usize) -> Result<Zeroizing<Vec<u8>>, ImageError> {
    wayland::read_image(max)
}

/// No clipboard image reading on this platform yet (Windows: the image file only).
#[cfg(not(unix))]
pub fn read_image(_max: usize) -> Result<Zeroizing<Vec<u8>>, ImageError> {
    Err("clipboard_unavailable")
}

/// Clears the clipboard if it still holds the image with `hash` (TM-R64). `true` if it cleared.
/// Blocking.
#[cfg(unix)]
pub fn clear_image_if(hash: &ImageHash, max: usize) -> bool {
    match wayland::read_image(max) {
        Ok(b) if image_hash(&b) == *hash => wayland::clear(),
        _ => false,
    }
}

/// No clipboard image on this platform.
#[cfg(not(unix))]
pub fn clear_image_if(_hash: &ImageHash, _max: usize) -> bool {
    false
}

#[cfg(unix)]
mod wayland {
    use std::io::Read;

    use wl_clipboard_rs::{copy, paste};
    use zeroize::Zeroizing;

    use super::Slot;

    /// Copies the slot's value (and empties the slot on success).
    pub(super) fn copy(slot: &Slot) -> Result<(), String> {
        let bytes: Box<[u8]> = {
            let guard = slot.0.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(v) => v.expose().into(),
                None => return Ok(()),
            }
        };
        let mut opts = copy::Options::new();
        opts.clipboard(copy::ClipboardType::Regular)
            .seat(copy::Seat::All)
            .trim_newline(false)
            .sensitive(true);
        // `copy` takes ownership of the bytes into its serving thread (an `Arc<[u8]>`, not a temp
        // file); they are freed, unwiped, when the selection is replaced. Out of our hands.
        opts.copy(copy::Source::Bytes(bytes), copy::MimeType::Text)
            .map_err(|e| e.to_string())?;
        slot.take();
        Ok(())
    }

    /// The image types read, in order.
    const IMAGE_TYPES: [&str; 3] = ["image/png", "image/jpeg", "image/jpg"];

    /// Reads the first PNG/JPEG offer, at most `max` bytes.
    pub(super) fn read_image(max: usize) -> Result<Zeroizing<Vec<u8>>, super::ImageError> {
        let mut reachable = false;
        for mime in IMAGE_TYPES {
            match paste::get_contents(
                paste::ClipboardType::Regular,
                paste::Seat::Unspecified,
                paste::MimeType::Specific(mime),
            ) {
                Ok((pipe, _)) => {
                    let mut got = Zeroizing::new(Vec::new());
                    pipe.take(max as u64 + 1)
                        .read_to_end(&mut got)
                        .map_err(|_| "clipboard_unavailable")?;
                    if got.len() > max {
                        return Err("clipboard_image_too_large");
                    }
                    if got.is_empty() {
                        return Err("clipboard_no_image");
                    }
                    return Ok(got);
                }
                Err(paste::Error::NoMimeType | paste::Error::ClipboardEmpty) => reachable = true,
                Err(_) => {}
            }
        }
        Err(if reachable {
            "clipboard_no_image"
        } else {
            "clipboard_unavailable"
        })
    }

    /// Clears the regular clipboard.
    pub(super) fn clear() -> bool {
        copy::clear(copy::ClipboardType::Regular, copy::Seat::All).is_ok()
    }

    /// Clears the clipboard if it holds exactly `expected`. `true` if it cleared.
    pub(super) fn clear_if(expected: &[u8]) -> bool {
        let Ok((pipe, _mime)) = paste::get_contents(
            paste::ClipboardType::Regular,
            paste::Seat::Unspecified,
            paste::MimeType::Text,
        ) else {
            return false;
        };
        let mut got = Zeroizing::new(Vec::with_capacity(expected.len() + 1));
        // Read at most one byte more than ours: anything longer isn't ours.
        if pipe
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut got)
            .is_err()
        {
            return false;
        }
        if got.as_slice() != expected {
            return false;
        }
        copy::clear(copy::ClipboardType::Regular, copy::Seat::All).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_only_its_own_copy() {
        let mut c = Clipboard::default();
        let _ = c.copy(SecretField::from_str_copy("synthetic-secret"), 30);
        assert!(c.holds_value());
        // The clipboard held something else by then: no toast, nothing held any more.
        let (_, toast) = c.update(Msg::Cleared(1, false));
        assert!(toast.is_none());
        assert!(!c.holds_value());
    }

    #[test]
    fn a_newer_copy_is_not_cleared_by_the_older_timer() {
        let mut c = Clipboard::default();
        let _ = c.copy(SecretField::from_str_copy("one"), 30);
        let _ = c.copy(SecretField::from_str_copy("two"), 30);
        let (_, _) = c.update(Msg::Cleared(1, true));
        assert!(c.holds_value(), "copy 2 is still held");
        let _ = c.update(Msg::ClearDue(1));
        assert!(c.holds_value());
        let (_, toast) = c.update(Msg::Cleared(2, true));
        assert!(toast.is_some());
        assert!(!c.holds_value());
    }

    /// OC-6 / TM-R24 (every platform since 2026-11-25): a failed private copy copies nothing,
    /// says so, and the next copy tries the private path again.
    #[test]
    fn a_failed_private_copy_copies_nothing_and_is_not_sticky() {
        let mut c = Clipboard::default();
        let _ = c.copy(SecretField::from_str_copy("first"), 30);
        let (task, toast) = c.update(Msg::Copied(1, Err("no data-control".into())));
        assert_eq!(toast.as_ref().map(|t| t.tone), Some(Tone::Danger));
        assert_eq!(toast.map(|t| t.text), Some(COPY_FAILED.to_string()));
        assert_eq!(task.units(), 0, "no fallback write is scheduled");
        assert!(!c.holds_value(), "nothing was copied, nothing to clear");
        assert!(
            !c.unavailable,
            "one failure never marks the path unavailable"
        );
        let _ = c.copy(SecretField::from_str_copy("second-secret"), 30);
        assert!(
            c.holds_value(),
            "the next copy goes to the private path again"
        );
        // A late failure of an older copy doesn't touch the newer one.
        let (_, toast) = c.update(Msg::Copied(1, Err("late".into())));
        assert!(toast.is_none());
        assert!(c.holds_value());
        let (_, toast) = c.update(Msg::Copied(2, Ok(())));
        assert_eq!(toast.map(|t| t.tone), Some(Tone::Safe));
    }

    /// OC-6: with no private clipboard at all (Linux without Wayland, e.g. X11), every copy fails
    /// visibly and nothing is ever held or written.
    #[test]
    fn no_private_clipboard_refuses_every_copy() {
        let mut c = Clipboard {
            unavailable: true,
            ..Clipboard::default()
        };
        for id in 1..=2 {
            let task = c.copy(SecretField::from_str_copy("synthetic"), 30);
            assert_eq!(
                task.units(),
                1,
                "only the failure report, no write and no timer"
            );
            assert!(!c.holds_value());
            let (_, toast) = c.update(Msg::Copied(id, Err("no private clipboard".into())));
            assert_eq!(toast.map(|t| t.tone), Some(Tone::Danger));
        }
    }
}
