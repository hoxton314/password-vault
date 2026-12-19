//! Reading a one-time-code QR from an image the owner picked (crypto §27, TM-R63, audit C1/C2):
//! an image file from the file dialog, or the clipboard's image on an explicit "paste image". Never
//! a watched folder, never the clipboard by itself (AP-D7).
//!
//! The decode is the core's ([`pvault_core::qr::decode_otp_qr`], feature `qr`), in **this** process:
//! the daemon only ever gets the resulting `otpauth://` / `otpauth-migration://` URIs. It runs on a
//! thread of its own, never on the UI thread, with a time limit: a hostile image that makes the
//! decoder hang or panic leaves the window responsive (the screen shows a spinner and Cancel; a
//! panic or the time limit ends in a code, never the payload). A thread that hangs is abandoned
//! (Rust threads can't be killed); its result, if it ever comes, is dropped.
//!
//! Nothing here writes the image or a payload anywhere or logs them (TM-R64): the bytes are read
//! into a wiped buffer, decoded and dropped; the payloads travel as [`SecretInput`]s.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pvault_core::qr::{MAX_IMAGE_BYTES, decode_otp_qr};
use zeroize::Zeroizing;

use crate::clipboard::{self, ImageHash};
use crate::secret_input::SecretInput;

/// How long one decode may take before the screen gives up on it.
pub const DECODE_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the image came from.
#[derive(Clone, PartialEq, Eq)]
pub enum Source {
    /// An image file (its path, for the "delete the image" reminder, TM-R64).
    File(String),
    /// The clipboard's image (its hash, for the "clear the clipboard if unchanged" offer).
    Clipboard(ImageHash),
}

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(p) => write!(f, "File({p})"),
            Self::Clipboard(_) => f.write_str("Clipboard(..)"),
        }
    }
}

/// What an image held: the one-time-code payloads (hold seeds), in the order found.
#[derive(Debug, Clone)]
pub struct Decoded {
    /// `otpauth://…` and `otpauth-migration://…` URIs.
    pub payloads: Vec<SecretInput>,
    /// Where the image came from.
    pub source: Source,
}

impl Decoded {
    /// The `otpauth-migration://` payloads.
    pub fn migration(&self) -> Vec<SecretInput> {
        self.payloads
            .iter()
            .filter(|p| is_migration(p.expose()))
            .cloned()
            .collect()
    }

    /// The plain `otpauth://` payloads.
    pub fn single(&self) -> Vec<SecretInput> {
        self.payloads
            .iter()
            .filter(|p| !is_migration(p.expose()))
            .cloned()
            .collect()
    }
}

/// Whether a payload is an `otpauth-migration://` export (scheme case-insensitive).
pub fn is_migration(p: &str) -> bool {
    const P: &str = "otpauth-migration://";
    p.trim_start()
        .get(..P.len())
        .is_some_and(|h| h.eq_ignore_ascii_case(P))
}

/// What to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// This image file.
    File(String),
    /// The clipboard's image.
    Clipboard,
}

/// Worker threads alive (an abandoned one that still hangs counts): at most one at a time, so
/// hostile images can't pile up threads.
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// Frees the worker slot when the thread ends (also by a panic).
struct Slot;

impl Drop for Slot {
    fn drop(&mut self) {
        LIVE.store(0, Ordering::SeqCst);
    }
}

/// Runs `job` on the one worker thread with the [`DECODE_TIMEOUT`] deadline. `Err` codes:
/// `qr_busy` (an earlier read is still running), `qr_decode_failed` (no thread, or it panicked),
/// `qr_decode_timeout`.
async fn on_worker<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, &'static str> + Send + 'static,
) -> Result<T, String> {
    if LIVE
        .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("qr_busy".into());
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name("pvault-qr".into())
        .spawn(move || {
            let slot = Slot;
            let r = job();
            // Free before answering: a read right after this one must not find it taken (a
            // panic frees it while unwinding).
            drop(slot);
            let _ = tx.send(r);
        });
    if spawned.is_err() {
        LIVE.store(0, Ordering::SeqCst);
        return Err("qr_decode_failed".into());
    }
    match tokio::time::timeout(DECODE_TIMEOUT, rx).await {
        Ok(Ok(r)) => r.map_err(str::to_owned),
        // The thread ended without an answer: it panicked.
        Ok(Err(_)) => Err("qr_decode_failed".into()),
        Err(_) => Err("qr_decode_timeout".into()),
    }
}

/// Reads and decodes `input` on the worker thread; `Err` is a code (`qr_*`, `clipboard_*`,
/// `image_unreadable`, `qr_busy`, `qr_decode_failed`, `qr_decode_timeout`).
pub async fn read(input: Input) -> Result<Decoded, String> {
    on_worker(move || read_blocking(&input)).await
}

/// Clears the clipboard if it still holds the image with `hash` (TM-R64), on the worker thread
/// with the same deadline. `false` if it didn't (changed, busy, timed out).
pub async fn clear_clipboard(hash: ImageHash) -> bool {
    on_worker(move || Ok(clipboard::clear_image_if(&hash, MAX_IMAGE_BYTES)))
        .await
        .unwrap_or(false)
}

fn read_blocking(input: &Input) -> Result<Decoded, &'static str> {
    let (bytes, source) = match input {
        Input::File(path) => (read_file(path)?, Source::File(path.clone())),
        Input::Clipboard => {
            let b = clipboard::read_image(MAX_IMAGE_BYTES)?;
            let h = clipboard::image_hash(&b);
            (b, Source::Clipboard(h))
        }
    };
    let found = decode_otp_qr(&bytes).map_err(|e| e.code())?;
    drop(bytes);
    Ok(Decoded {
        payloads: found
            .iter()
            .map(|p| SecretInput::new(p.expose_secret().to_owned()))
            .collect(),
        source,
    })
}

/// The file, at most one byte over the core's limit (which then refuses it).
fn read_file(path: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| "image_unreadable")?;
    let mut b = Zeroizing::new(Vec::new());
    f.take(MAX_IMAGE_BYTES as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| "image_unreadable")?;
    Ok(b)
}

/// The sentence for a code from [`read`] (or a core QR code). Never echoes a payload.
pub fn error_text(code: &str) -> String {
    match code {
        "qr_image_too_large" | "clipboard_image_too_large" => {
            "The image is too large (8 MiB at most).".into()
        }
        "qr_unsupported_format" => "Only PNG and JPEG images are read.".into(),
        "qr_image_dimensions" => {
            "The image is too big (4096 × 4096 pixels, 16 million in all, at most).".into()
        }
        "qr_image_undecodable" => "The image doesn't open: it may be damaged.".into(),
        "qr_not_found" => "No QR code could be read in the image. Try a sharper or larger \
                           screenshot of just the code."
            .into(),
        "qr_too_complex" => {
            "This image is too complex to read safely. Crop it to just the QR code and try again."
                .into()
        }
        "qr_not_otp" => "The QR code in the image isn't a one-time-code QR.".into(),
        "clipboard_no_image" => "The clipboard holds no PNG or JPEG image.".into(),
        "clipboard_unavailable" => {
            "Can't read the clipboard here. Save the image to a file and choose it instead.".into()
        }
        "image_unreadable" => "That file can't be read.".into(),
        "qr_decode_timeout" => "Couldn't read this image: it took too long and was stopped.".into(),
        "qr_busy" => "An earlier image is still being read (or got stuck). Wait a moment and try \
                      again; if it stays stuck, restart the app."
            .into(),
        "qr_decode_failed" => "The image couldn't be read (qr_decode_failed).".into(),
        other => format!("The image couldn't be read ({other})."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic `otpauth://` QR as a PNG (the `qrcode` crate draws it; `png` writes it).
    fn qr_png(text: &str) -> Vec<u8> {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let img = code
            .render::<char>()
            .quiet_zone(true)
            .module_dimensions(1, 1)
            .build();
        let lines: Vec<&str> = img.lines().collect();
        let scale = 6usize;
        let h = lines.len() * scale;
        let w = lines[0].chars().count() * scale;
        let mut px = vec![255u8; w * h];
        for (y, l) in lines.iter().enumerate() {
            for (x, c) in l.chars().enumerate() {
                if c != ' ' {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            px[(y * scale + dy) * w + x * scale + dx] = 0;
                        }
                    }
                }
            }
        }
        let mut out = Vec::new();
        {
            let mut e = png::Encoder::new(&mut out, w as u32, h as u32);
            e.set_color(png::ColorType::Grayscale);
            e.set_depth(png::BitDepth::Eight);
            e.write_header().unwrap().write_image_data(&px).unwrap();
        }
        out
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    #[test]
    fn reads_a_file_off_the_ui_thread() {
        let _g = serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("code.png");
        let uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        std::fs::write(&path, qr_png(uri)).unwrap();
        let p = path.to_string_lossy().into_owned();
        let d = rt().block_on(read(Input::File(p.clone()))).unwrap();
        assert_eq!(d.payloads.len(), 1);
        assert_eq!(d.payloads[0].expose(), uri);
        assert_eq!(d.source, Source::File(p));
        assert_eq!(d.single().len(), 1);
        assert!(d.migration().is_empty());
        // The debug form names no payload.
        assert!(!format!("{d:?}").contains("JBSWY3DP"));
    }

    #[test]
    fn refusals_are_codes() {
        let _g = serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.gif");
        std::fs::write(&path, b"GIF89a synthetic").unwrap();
        let e = rt()
            .block_on(read(Input::File(path.to_string_lossy().into_owned())))
            .unwrap_err();
        assert_eq!(e, "qr_unsupported_format");
        let e = rt()
            .block_on(read(Input::File("/nonexistent/synthetic.png".into())))
            .unwrap_err();
        assert_eq!(e, "image_unreadable");
        let path = dir.path().join("t.png");
        std::fs::write(&path, qr_png("https://example.com/")).unwrap();
        let e = rt()
            .block_on(read(Input::File(path.to_string_lossy().into_owned())))
            .unwrap_err();
        assert_eq!(e, "qr_not_otp");
        assert!(!error_text("qr_not_otp").contains("example.com"));
    }

    /// The worker slot is global: these tests take turns.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn one_worker_at_a_time() {
        let _g = serial();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        rt().block_on(async move {
            let first = tokio::spawn(on_worker(move || {
                go_rx.recv().ok();
                Ok(())
            }));
            while LIVE.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(on_worker(|| Ok(())).await.unwrap_err(), "qr_busy");
            go_tx.send(()).unwrap();
            first.await.unwrap().unwrap();
        });
        while LIVE.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
        // A panicking job frees the slot too.
        let e = rt().block_on(on_worker::<()>(|| panic!("synthetic")));
        assert_eq!(e.unwrap_err(), "qr_decode_failed");
        while LIVE.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
        assert!(rt().block_on(on_worker(|| Ok(1))).is_ok());
    }

    #[test]
    fn migration_payloads_are_told_apart() {
        assert!(is_migration("otpauth-migration://offline?data=AA"));
        assert!(is_migration("OTPAUTH-MIGRATION://offline?data=AA"));
        assert!(!is_migration("otpauth://totp/x?secret=AA"));
    }
}
