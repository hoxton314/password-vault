//! From a file on disk to the database's bytes, or a device's own copy, in memory.

use std::fs::File;
use std::io::{BufReader, Cursor, Read};
use std::path::{Component, Path};
use std::process::{Child, Command, Stdio};

use pvault_core::client::{RESCUE_COPY_MAGIC, RESCUE_COPY_MAX_BYTES, RescueCopy};
use pvault_core::persist::PersistError;

use crate::{RescueError, Result};

/// The largest database read into memory. Items are small (attachments are separate files, which the
/// reader skips), so a real one is far below this.
pub const MAX_DB_BYTES: u64 = 1 << 30;
/// The largest `backup.json`.
const MAX_INFO_BYTES: u64 = 64 * 1024;

const DB_NAME: &str = "pvault.db";
const INFO_NAME: &str = "backup.json";

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const ZSTD_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
const AGE_MAGIC: &[u8] = b"age-encryption.org/";
const AGE_ARMOR: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";

/// What a copy holds.
pub(crate) enum Source {
    /// The server's database.
    Database(Vec<u8>),
    /// One account, written by a device.
    Device(Box<RescueCopy>),
}

/// A backup in memory, and when the copy says it was made.
pub struct Backup {
    pub(crate) source: Source,
    made_ms: Option<i64>,
    unmerged: bool,
}

impl std::fmt::Debug for Backup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (what, bytes) = match &self.source {
            Source::Database(db) => ("database", Some(db.len())),
            Source::Device(_) => ("device copy", None),
        };
        f.debug_struct("Backup")
            .field("source", &what)
            .field("db_bytes", &bytes)
            .field("made_ms", &self.made_ms)
            .finish()
    }
}

impl Backup {
    /// Reads `path`: an age-encrypted archive (`identity` is then needed; the `age` program runs and
    /// may ask for a passphrase, a PIN or a touch on the terminal), a decrypted `.tar.zst`, a snapshot
    /// directory, a `pvault.db`, or a device's own copy (encrypted or decrypted).
    pub fn read(path: &Path, identity: Option<&Path>) -> Result<Self> {
        if path.is_dir() {
            let db = File::open(path.join(DB_NAME))
                .map_err(|_| RescueError::NotABackup("the directory has no pvault.db"))?;
            let db = read_capped(db, MAX_DB_BYTES)?;
            let info = File::open(path.join(INFO_NAME))
                .ok()
                .and_then(|f| read_capped(f, MAX_INFO_BYTES).ok());
            let mut b = Self::from_db(db, info.as_deref().and_then(made_from_info))?;
            b.unmerged = has_wal(&path.join(DB_NAME));
            return Ok(b);
        }
        let mut file =
            File::open(path).map_err(|e| RescueError::Io(format!("{}: {e}", path.display())))?;
        let mut head = Vec::new();
        file.by_ref().take(64).read_to_end(&mut head)?;
        if head.starts_with(SQLITE_MAGIC) {
            let made = file.metadata().ok().and_then(|m| mtime_ms(&m));
            let mut b = Self::from_db(read_capped(File::open(path)?, MAX_DB_BYTES)?, made)?;
            b.unmerged = has_wal(path);
            return Ok(b);
        }
        if head.starts_with(ZSTD_MAGIC) {
            return Self::from_archive(BufReader::new(File::open(path)?));
        }
        if head.starts_with(RESCUE_COPY_MAGIC) {
            return Self::from_device_copy(File::open(path)?);
        }
        if head.starts_with(AGE_MAGIC) || head.starts_with(AGE_ARMOR) {
            let identity = identity.ok_or(RescueError::IdentityNeeded)?;
            return Self::from_age(path, identity);
        }
        Err(RescueError::NotABackup("unknown file format"))
    }

    /// Whether this is a device's own copy, not a backup of the server. It is checked without the chains
    /// (`docs/spec/rescue.md` §4); the file itself decides which of the two it is, so show it.
    pub fn is_device_copy(&self) -> bool {
        matches!(self.source, Source::Device(_))
    }

    /// When the copy was made (ms), as the copy says: `backup.json`, else the database file's time;
    /// a device's copy says it itself.
    /// Not signed.
    pub fn made_ms(&self) -> Option<i64> {
        self.made_ms
    }

    /// The database has a write-ahead log next to it (a file taken from a server that stopped, not a
    /// backup): the newest changes are in that log and aren't read.
    pub fn has_unmerged_changes(&self) -> bool {
        self.unmerged
    }

    fn from_db(db: Vec<u8>, made_ms: Option<i64>) -> Result<Self> {
        if !db.starts_with(SQLITE_MAGIC) {
            return Err(RescueError::NotABackup("pvault.db is not a database"));
        }
        Ok(Self {
            source: Source::Database(db),
            made_ms,
            unmerged: false,
        })
    }

    /// A device's own copy, to the end of `src`.
    fn from_device_copy(src: impl Read) -> Result<Self> {
        let bytes = read_capped(
            src,
            u64::try_from(RESCUE_COPY_MAX_BYTES).unwrap_or(u64::MAX),
        )?;
        let copy = RescueCopy::decode(&bytes).map_err(|e| match e {
            PersistError::NewerVersion { .. } => RescueError::NewerVersion,
            PersistError::Malformed(why) => RescueError::NotABackup(why),
        })?;
        Ok(Self {
            made_ms: i64::try_from(copy.made_at_ms).ok().filter(is_a_time),
            source: Source::Device(Box::new(copy)),
            unmerged: false,
        })
    }

    /// What `age` decrypted: a device's own copy, or the server's archive.
    fn from_decrypted(mut src: impl Read) -> Result<Self> {
        let mut head = Vec::new();
        src.by_ref()
            .take(u64::try_from(RESCUE_COPY_MAGIC.len()).unwrap_or(u64::MAX))
            .read_to_end(&mut head)?;
        let device = head == RESCUE_COPY_MAGIC;
        let src = Cursor::new(head).chain(src);
        if device {
            Self::from_device_copy(src)
        } else {
            Self::from_archive(src)
        }
    }

    /// Runs `age -d`. The program, not a library: it finds the plugins (`age-plugin-yubikey`) and asks
    /// for what they need on the terminal. What it prints is a database or a device's copy, in which
    /// every item is still encrypted.
    fn from_age(path: &Path, identity: &Path) -> Result<Self> {
        let mut child = Command::new(age_program())
            .arg("--decrypt")
            .arg("--identity")
            .arg(identity)
            .arg("--")
            .arg(path)
            .env("PATH", age_path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => RescueError::AgeMissing,
                _ => RescueError::Io(e.to_string()),
            })?;
        let Some(out) = child.stdout.take() else {
            stop(&mut child);
            return Err(RescueError::Io("no pipe from age".into()));
        };
        // The pipe closes when the reader is dropped here: an `age` that is still writing ends.
        let read = Self::from_decrypted(BufReader::with_capacity(256 * 1024, out));
        match read {
            // Read to the end: `age` must agree that this was all of it.
            Ok(b) if matches!(b.source, Source::Device(_)) => match child.wait() {
                Ok(status) if status.success() => Ok(b),
                Ok(_) => Err(RescueError::AgeFailed),
                Err(io) => Err(io.into()),
            },
            Ok(b) => {
                stop(&mut child);
                Ok(b)
            }
            // The archive ended early: `age` failing is the reason, if it did.
            Err(e) => match child.wait() {
                Ok(status) if status.success() => Err(e),
                Ok(status) if status.code().is_none() => Err(e),
                Ok(_) => Err(RescueError::AgeFailed),
                Err(io) => Err(io.into()),
            },
        }
    }

    /// The database out of `.tar.zst`; stops reading once it has it (attachments may follow).
    fn from_archive(src: impl Read) -> Result<Self> {
        let zst = ruzstd::decoding::StreamingDecoder::new(src)
            .map_err(|_| RescueError::NotABackup("the archive can't be decompressed"))?;
        let mut tar = tar::Archive::new(zst);
        let mut made = None;
        // Raw: `tar` would read long-name and PAX records whole, whatever size they claim. The two names
        // read here never need them.
        for entry in tar.entries()?.raw(true) {
            let mut entry = entry?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            if is_top_level(&entry.path()?, INFO_NAME) {
                let info = read_capped(&mut entry, MAX_INFO_BYTES)?;
                made = made_from_info(&info);
            } else if is_top_level(&entry.path()?, DB_NAME) {
                let mtime = entry.header().mtime().ok();
                let size = entry.size();
                if size > MAX_DB_BYTES {
                    return Err(RescueError::TooLarge);
                }
                let db = read_capped(&mut entry, MAX_DB_BYTES)?;
                // `tar` ends an entry quietly where the archive ends.
                if u64::try_from(db.len()).ok() != Some(size) {
                    return Err(RescueError::NotABackup("the archive ends inside pvault.db"));
                }
                let fallback = mtime
                    .and_then(|s| i64::try_from(s).ok()?.checked_mul(1000))
                    .filter(is_a_time);
                return Self::from_db(db, made.or(fallback));
            }
        }
        Err(RescueError::NotABackup("the archive has no pvault.db"))
    }
}

/// `age` where only an administrator can install it, before `$PATH` (Homebrew, a user's own copy).
/// The program is trusted with the identity file, which may be the key of every backup, and with the
/// archive's content.
fn age_program() -> std::path::PathBuf {
    pvault_native::rescue_copy::age_programs()
        .into_iter()
        .find(|p| p.is_file())
        .unwrap_or_else(|| "age".into())
}

/// The `PATH` of `age`, for its plugins: the same folders first, then this process's own.
fn age_path() -> std::ffi::OsString {
    let own = std::env::var_os("PATH").unwrap_or_default();
    let dirs = pvault_native::rescue_copy::age_dirs();
    std::env::join_paths(dirs.into_iter().chain(std::env::split_paths(&own))).unwrap_or(own)
}

/// Ends `age` when nothing more is read from it.
fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// `name` or `./name`.
fn is_top_level(path: &Path, name: &str) -> bool {
    let mut parts = path.components().filter(|c| *c != Component::CurDir);
    matches!((parts.next(), parts.next()), (Some(Component::Normal(n)), None) if n == name)
}

/// Reads to the end; more than `max` bytes is [`RescueError::TooLarge`].
fn read_capped(src: impl Read, max: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    src.take(max + 1).read_to_end(&mut out)?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max {
        return Err(RescueError::TooLarge);
    }
    Ok(out)
}

/// `backup_ts`, if it is a time in the years 1970 to 9999 (it isn't signed).
fn made_from_info(json: &[u8]) -> Option<i64> {
    serde_json::from_slice::<serde_json::Value>(json)
        .ok()?
        .get("backup_ts")?
        .as_i64()
        .filter(is_a_time)
}

/// In the years 1970 to 9999.
fn is_a_time(ms: &i64) -> bool {
    (0..253_402_300_800_000).contains(ms)
}

/// A non-empty `<path>-wal`.
fn has_wal(path: &Path) -> bool {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    std::fs::metadata(wal).is_ok_and(|m| m.len() > 0)
}

fn mtime_ms(m: &std::fs::Metadata) -> Option<i64> {
    let t = m
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(t.as_millis()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_top_level_names_count() {
        assert!(is_top_level(Path::new("./pvault.db"), DB_NAME));
        assert!(is_top_level(Path::new("pvault.db"), DB_NAME));
        assert!(!is_top_level(Path::new("blobs/pvault.db"), DB_NAME));
        assert!(!is_top_level(Path::new("../pvault.db"), DB_NAME));
        assert!(!is_top_level(Path::new("/pvault.db"), DB_NAME));
    }

    #[test]
    fn capped() {
        assert_eq!(read_capped(&b"abc"[..], 3).unwrap(), b"abc");
        assert!(matches!(
            read_capped(&b"abcd"[..], 3),
            Err(RescueError::TooLarge)
        ));
    }

    #[test]
    fn unknown_and_encrypted_files() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("x");
        std::fs::write(&f, b"hello").unwrap();
        assert!(matches!(
            Backup::read(&f, None),
            Err(RescueError::NotABackup(_))
        ));
        std::fs::write(&f, b"age-encryption.org/v1\n").unwrap();
        assert!(matches!(
            Backup::read(&f, None),
            Err(RescueError::IdentityNeeded)
        ));
        std::fs::write(&f, [ZSTD_MAGIC, b"rubbish"].concat()).unwrap();
        assert!(Backup::read(&f, None).is_err());
    }
}
