//! The clipboard as Paste uses it (paste.md §5.3, §7): copies marked sensitive, reading what is
//! offered (text, a PNG, the password-manager hint), and `wl-paste --watch` while unlocked. Behind
//! [`PasteClipboard`] so the rules are tested with a double; the real one is [`WlPasteClipboard`].
//!
//! `wl-copy` / `wl-paste` come from `/usr/bin` or `/bin` only (the clipboard module's
//! [`tool_path`]), with the graphical session's variables ([`crate::session_env`]): the daemon's
//! own environment may lack `WAYLAND_DISPLAY`.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use pvault_native::clipboard::{
    ClipboardError, Fingerprint, PASSWORD_HINT_MIME, PNG_MIME, TEXT_MIME, tool_path, wl_clear,
    wl_copy_typed, wl_list_types, wl_read_type,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// The text types read, in order (§7.2).
pub const TEXT_TYPES: [&str; 3] = ["text/plain;charset=utf-8", "text/plain", "UTF8_STRING"];
/// The longest text read: the paste body limit (data-model §18.3) less room for the body's fields.
pub const MAX_TEXT: usize = 1_000_000;

/// What the clipboard holds.
pub enum ClipContent {
    /// Text bytes (UTF-8 as offered).
    Text(Zeroizing<Vec<u8>>),
    /// A PNG image.
    Png(Zeroizing<Vec<u8>>),
}

impl ClipContent {
    /// The bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Text(b) | Self::Png(b) => b,
        }
    }
}

/// The clipboard now ([`PasteClipboard::read`]).
pub struct ClipOffer {
    /// The offer carries `x-kde-passwordManagerHint: secret` (§7.3 rule 2).
    pub hint_secret: bool,
    /// The types offered when it was read (review L1: compared again after the read).
    pub types: Vec<String>,
    /// The content.
    pub content: ClipContent,
}

/// What to read.
#[derive(Debug, Clone, Copy)]
pub struct ReadWant {
    /// Take a PNG when one is offered (clipboard sync, images on).
    pub image_first: bool,
    /// Take a PNG at all ("Send clipboard": text, else an image).
    pub images: bool,
    /// The largest image.
    pub max_image: usize,
}

/// The clipboard (blocking calls: the service runs them on a blocking thread).
pub trait PasteClipboard: Send + Sync + 'static {
    /// Puts `bytes` on the clipboard as `mime`, marked sensitive (TM-R24).
    fn write(&self, mime: &'static str, bytes: &[u8]) -> Result<(), String>;
    /// Clears the clipboard if it still holds the value behind `fp` (read as `mime`).
    fn clear_if(&self, mime: &'static str, fp: &Fingerprint) -> Result<(), String>;
    /// Reads the clipboard now; `Ok(None)` when it is empty or offers nothing wanted.
    fn read(&self, want: ReadWant) -> Result<Option<ClipOffer>, String>;
    /// The offer now without its content (review L1): the types offered and whether the
    /// password-manager hint says `secret`.
    fn offer(&self) -> Result<(Vec<String>, bool), String>;
    /// Starts watching: each change sends whether `wl-paste` reported `CLIPBOARD_STATE=sensitive`.
    /// Watching stops when the returned handle is dropped.
    fn watch(&self, tx: mpsc::Sender<bool>) -> Result<Box<dyn Send + Sync>, String>;
}

/// The image types Paste puts on the clipboard, by the bytes (paste.md §10: never by the field).
pub fn sniff_image(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(PNG_MIME)
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// `wl-copy` / `wl-paste` with the session's variables.
#[derive(Debug, Default)]
pub struct WlPasteClipboard;

fn env() -> Result<impl Fn(&mut Command), String> {
    let env = crate::session_env::current();
    if let Some(why) = crate::session_env::missing_wayland(&env) {
        return Err(why);
    }
    Ok(move |c: &mut Command| env.apply(c))
}

fn cerr(e: ClipboardError) -> String {
    e.to_string()
}

impl PasteClipboard for WlPasteClipboard {
    fn write(&self, mime: &'static str, bytes: &[u8]) -> Result<(), String> {
        let prepare = env()?;
        wl_copy_typed(mime, bytes, &prepare).map_err(cerr)
    }

    fn clear_if(&self, mime: &'static str, fp: &Fingerprint) -> Result<(), String> {
        let prepare = env()?;
        let max = if mime == TEXT_MIME {
            MAX_TEXT
        } else {
            crate::paste::sync::MAX_IMAGE
        };
        let read_as = if mime == TEXT_MIME {
            "text/plain"
        } else {
            mime
        };
        match wl_read_type(read_as, max, &prepare) {
            Ok(Some(v)) if fp.matches(&v) => wl_clear(&prepare).map_err(cerr),
            Ok(_) | Err(ClipboardError::TooLarge) => Ok(()),
            Err(e) => Err(cerr(e)),
        }
    }

    fn read(&self, want: ReadWant) -> Result<Option<ClipOffer>, String> {
        let prepare = env()?;
        let types = wl_list_types(&prepare).map_err(cerr)?;
        if types.is_empty() {
            return Ok(None);
        }
        let hint_secret = types.iter().any(|t| t == PASSWORD_HINT_MIME)
            && wl_read_type(PASSWORD_HINT_MIME, 64, &prepare)
                .ok()
                .flatten()
                .is_some_and(|v| v.as_slice().trim_ascii() == b"secret");
        let png = want.images && types.iter().any(|t| t == PNG_MIME);
        let text = TEXT_TYPES
            .iter()
            .find(|t| types.iter().any(|o| o == *t))
            .copied();
        let read_png = || -> Result<Option<ClipContent>, String> {
            match wl_read_type(PNG_MIME, want.max_image, &prepare) {
                Ok(Some(b)) => Ok(Some(ClipContent::Png(b))),
                Ok(None) => Ok(None),
                Err(ClipboardError::TooLarge) => Err("the image is too large".into()),
                Err(e) => Err(cerr(e)),
            }
        };
        let read_text = |t: &str| -> Result<Option<ClipContent>, String> {
            match wl_read_type(t, MAX_TEXT, &prepare) {
                Ok(Some(b)) => Ok(Some(ClipContent::Text(b))),
                Ok(None) => Ok(None),
                Err(ClipboardError::TooLarge) => Err("the text is too large".into()),
                Err(e) => Err(cerr(e)),
            }
        };
        let content = match (png, text) {
            (true, _) if want.image_first => read_png()?,
            (_, Some(t)) => read_text(t)?,
            (true, None) => read_png()?,
            (false, None) => None,
        };
        Ok(content.map(|content| ClipOffer {
            hint_secret,
            types,
            content,
        }))
    }

    fn offer(&self) -> Result<(Vec<String>, bool), String> {
        let prepare = env()?;
        let types = wl_list_types(&prepare).map_err(cerr)?;
        let hint = types.iter().any(|t| t == PASSWORD_HINT_MIME)
            && wl_read_type(PASSWORD_HINT_MIME, 64, &prepare)
                .ok()
                .flatten()
                .is_some_and(|v| v.as_slice().trim_ascii() == b"secret");
        Ok((types, hint))
    }

    fn watch(&self, tx: mpsc::Sender<bool>) -> Result<Box<dyn Send + Sync>, String> {
        let env = crate::session_env::current();
        if let Some(why) = crate::session_env::missing_wayland(&env) {
            return Err(why);
        }
        let sh = tool_path("sh").map_err(cerr)?;
        let cat = tool_path("cat").map_err(cerr)?;
        let mut cmd = Command::new(tool_path("wl-paste").map_err(cerr)?);
        // Per change: drain the content (so the source never sees a broken pipe), then print the
        // state wl-paste reports (`data`, `sensitive`, `nil`, `clear`). No content reaches us here;
        // the service reads what it needs afterwards.
        cmd.arg("--watch")
            .arg(sh)
            .arg("-c")
            .arg("\"$1\" >/dev/null; printf '%s\\n' \"${CLIPBOARD_STATE:-data}\"")
            .arg("pvault-clipboard-watch")
            .arg(cat)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        env.apply(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| format!("wl-paste --watch: {e}"))?;
        let out = child
            .stdout
            .take()
            .ok_or_else(|| "wl-paste --watch: no output".to_owned())?;
        std::thread::Builder::new()
            .name("pvault-clipboard-watch".into())
            .spawn(move || {
                for line in BufReader::new(out).lines() {
                    let Ok(line) = line else { break };
                    let sensitive = match line.trim() {
                        "sensitive" => true,
                        "data" => false,
                        // Emptied (`nil`, `clear`): nothing to send.
                        _ => continue,
                    };
                    if tx.blocking_send(sensitive).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Box::new(Watching(Arc::new(Mutex::new(child)))))
    }
}

/// Kills `wl-paste --watch` when dropped (its output then ends, and the reader thread with it).
struct Watching(Arc<Mutex<Child>>);

impl Drop for Watching {
    fn drop(&mut self) {
        let child = self.0.clone();
        std::thread::spawn(move || {
            let mut c = child.lock().unwrap_or_else(|e| e.into_inner());
            let _ = c.kill();
            let _ = c.wait();
        });
    }
}

/// An in-memory clipboard (tests and tools without Wayland): what [`PasteClipboard`] does, in RAM.
#[derive(Default)]
pub struct MemClipboard {
    /// What it holds: (type, bytes, password-manager hint).
    pub content: Mutex<Option<(String, Vec<u8>, bool)>>,
    /// Every write: (type, bytes).
    pub writes: Mutex<Vec<(String, Vec<u8>)>>,
    /// How many clears took the content off.
    pub clears: Mutex<u32>,
    /// Each write takes this long (ms; tests of a lock during a copy).
    pub write_delay_ms: std::sync::atomic::AtomicU64,
    /// The next [`PasteClipboard::offer`] answers this instead (tests of an offer that changes
    /// between the read and the re-check, review L1).
    pub next_offer: Mutex<Option<(Vec<String>, bool)>>,
    /// How many [`PasteClipboard::read`]s ran (tests: sync's start snapshot is taken).
    reads: std::sync::atomic::AtomicUsize,
    watcher: Mutex<Option<mpsc::Sender<bool>>>,
    watching: Arc<std::sync::atomic::AtomicBool>,
}

impl MemClipboard {
    /// Another app copies: the content changes and the watcher (if any) reports it.
    pub async fn external(&self, mime: &str, bytes: &[u8], hint: bool, sensitive: bool) {
        *lock(&self.content) = Some((mime.to_owned(), bytes.to_vec(), hint));
        let tx = lock(&self.watcher).clone();
        if let Some(tx) = tx {
            let _ = tx.send(sensitive).await;
        }
    }

    /// Whether a watcher runs now.
    pub fn watching(&self) -> bool {
        self.watching.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many reads ran so far. Sync registers its watcher first and then reads the content it
    /// must never send, so a test that copies right after [`Self::watching`] turns true can race
    /// that read; it waits for a read after the watcher instead.
    pub fn reads(&self) -> usize {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct MemWatch(Arc<std::sync::atomic::AtomicBool>);

impl Drop for MemWatch {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl PasteClipboard for MemClipboard {
    fn write(&self, mime: &'static str, bytes: &[u8]) -> Result<(), String> {
        let delay = self
            .write_delay_ms
            .load(std::sync::atomic::Ordering::SeqCst);
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        lock(&self.writes).push((mime.to_owned(), bytes.to_vec()));
        // The daemon's own copies are marked sensitive (`wl-copy --sensitive` sets the hint).
        *lock(&self.content) = Some((mime.to_owned(), bytes.to_vec(), true));
        let tx = lock(&self.watcher).clone();
        if let Some(tx) = tx {
            let _ = tx.try_send(true);
        }
        Ok(())
    }
    fn clear_if(&self, _mime: &'static str, fp: &Fingerprint) -> Result<(), String> {
        let mut c = lock(&self.content);
        if c.as_ref().is_some_and(|(_, b, _)| fp.matches(b)) {
            *c = None;
            *lock(&self.clears) += 1;
        }
        Ok(())
    }
    fn read(&self, want: ReadWant) -> Result<Option<ClipOffer>, String> {
        let c = lock(&self.content);
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let Some((mime, b, hint)) = c.as_ref() else {
            return Ok(None);
        };
        let content = if mime == PNG_MIME {
            if !want.images {
                return Ok(None);
            }
            if b.len() > want.max_image {
                return Err("the image is too large".into());
            }
            ClipContent::Png(Zeroizing::new(b.clone()))
        } else {
            ClipContent::Text(Zeroizing::new(b.clone()))
        };
        Ok(Some(ClipOffer {
            hint_secret: *hint,
            types: vec![mime.clone()],
            content,
        }))
    }
    fn offer(&self) -> Result<(Vec<String>, bool), String> {
        if let Some(o) = lock(&self.next_offer).take() {
            return Ok(o);
        }
        Ok(match lock(&self.content).as_ref() {
            Some((mime, _, hint)) => (vec![mime.clone()], *hint),
            None => (Vec::new(), false),
        })
    }
    fn watch(&self, tx: mpsc::Sender<bool>) -> Result<Box<dyn Send + Sync>, String> {
        *lock(&self.watcher) = Some(tx);
        self.watching
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(Box::new(MemWatch(self.watching.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn images_by_their_bytes() {
        assert_eq!(sniff_image(b"\x89PNG\r\n\x1a\nrest"), Some(PNG_MIME));
        assert_eq!(sniff_image(&[0xff, 0xd8, 0xff, 0xe0]), Some("image/jpeg"));
        assert_eq!(sniff_image(b"GIF89a.."), Some("image/gif"));
        assert_eq!(sniff_image(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(sniff_image(b"<svg xmlns="), None);
        assert_eq!(sniff_image(b""), None);
    }
}
