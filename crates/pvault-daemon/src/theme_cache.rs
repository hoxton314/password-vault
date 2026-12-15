//! The device-local cache of the account's UI theme (data-model §2.9): the file `theme` in the data
//! dir, holding just the id of the last synced theme, for the screens before an unlock.
//!
//! Non-secret, and **untrusted when read**: at most [`MAX`] bytes are read, never through a
//! symlink, only from a regular file; anything odd (missing, too long, not UTF-8, not a known id)
//! is graphite ([`Theme::parse`]). It only ever picks the colour tokens.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pvault_core::theme::Theme;

/// The file name in the data dir.
pub const FILE: &str = "theme";

/// The most bytes a theme id has here; a longer file is not a theme id.
pub const MAX: u64 = 32;

/// The cache in `data_dir`.
#[derive(Debug, Clone)]
pub struct ThemeCache {
    dir: PathBuf,
}

impl ThemeCache {
    /// The cache file in `data_dir`.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: data_dir.into(),
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// The cached theme: graphite for anything but a short regular file with a known id.
    pub fn read(&self) -> Theme {
        Theme::parse(read_bounded(&self.path()).as_deref().map(str::trim))
    }

    /// Writes `theme` (atomic, mode 0600, never through a symlink). Errors are logged.
    pub fn write(&self, theme: Theme) {
        if !self.dir.is_dir() {
            return;
        }
        if let Err(e) = write_atomic(&self.dir, &self.path(), theme.as_str().as_bytes()) {
            tracing::warn!(error = %e, "theme cache not written");
        }
    }

    /// Deletes the cache (sign-out: the next account starts with the default).
    pub fn remove(&self) {
        match fs::remove_file(self.path()) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(error = %e, "theme cache not removed"),
        }
    }
}

/// At most [`MAX`] bytes of `path` as UTF-8, if it is a regular file reached without a symlink.
fn read_bounded(path: &Path) -> Option<String> {
    // The name itself must not be a symlink (O_NOFOLLOW below says the same on Linux).
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX {
        return None;
    }
    let f = open_nofollow(path).ok()?;
    // What was opened is a regular file (not swapped in for a FIFO or device meanwhile).
    if !f.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(MAX + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX {
        return None;
    }
    String::from_utf8(buf).ok()
}

#[cfg(unix)]
fn open_nofollow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
}

/// Windows: the `symlink_metadata` check above refuses a symlink or junction at the name.
#[cfg(not(unix))]
fn open_nofollow(path: &Path) -> io::Result<File> {
    File::open(path)
}

fn write_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{FILE}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_a_short_known_id() {
        let d = tempfile::tempdir().unwrap();
        let c = ThemeCache::new(d.path());
        assert_eq!(c.read(), Theme::Graphite, "missing");
        c.write(Theme::Signal);
        assert_eq!(fs::read_to_string(d.path().join(FILE)).unwrap(), "signal");
        assert_eq!(c.read(), Theme::Signal);
        for (bytes, want) in [
            (&b"signal\n"[..], Theme::Signal),
            (b"kreatura", Theme::Kreatura),
            (b"kreatura\n", Theme::Kreatura),
            (b"Kreatura", Theme::Graphite),
            (b"Signal", Theme::Graphite),
            (b"\xff\xfe", Theme::Graphite),
            (&[b' '; 40][..], Theme::Graphite),
        ] {
            fs::write(d.path().join(FILE), bytes).unwrap();
            assert_eq!(c.read(), want, "{bytes:?}");
        }
        c.remove();
        assert!(!d.path().join(FILE).exists());
        assert_eq!(c.read(), Theme::Graphite);
        c.remove();
    }

    #[cfg(unix)]
    #[test]
    fn never_follows_a_symlink_or_reads_a_special_file() {
        let d = tempfile::tempdir().unwrap();
        let c = ThemeCache::new(d.path());
        let target = d.path().join("elsewhere");
        fs::write(&target, "signal").unwrap();
        std::os::unix::fs::symlink(&target, d.path().join(FILE)).unwrap();
        assert_eq!(c.read(), Theme::Graphite, "a symlink is not read");
        fs::remove_file(d.path().join(FILE)).unwrap();
        std::os::unix::fs::symlink("/dev/zero", d.path().join(FILE)).unwrap();
        assert_eq!(c.read(), Theme::Graphite, "nor a device behind one");
        fs::remove_file(d.path().join(FILE)).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            d.path().join(FILE),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert_eq!(c.read(), Theme::Graphite, "a FIFO is not opened");
        // A write replaces whatever is at the name (the rename), never writing through it.
        c.write(Theme::Signal);
        assert_eq!(c.read(), Theme::Signal);
        assert_eq!(fs::read_to_string(&target).unwrap(), "signal");
    }
}
