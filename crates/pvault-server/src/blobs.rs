//! The attachment blob store (data-model §5.3): `blobs/<first 2 hex>/<id hex>` (final) and
//! `blobs/tmp/<id hex>.part` (uploading). Files mode 0600, directories 0700, owned by the server uid.
//! Contents are the crypto §6 STREAM blob, byte for byte; the server never parses more than the magic.
//!
//! Every write that makes a file visible under its final name goes through a temp file + `fsync` +
//! `rename` + directory `fsync` ([`BlobStore::promote`], [`BlobStore::write_atomic`]), so a crash leaves
//! either the old state or the complete new file. All methods are blocking: call them from
//! `spawn_blocking`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The blob directory.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

fn hex(id: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in id {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn mkdir_0700(p: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(p) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
        // Explicit, whatever the umask.
        Ok(()) => fs::set_permissions(p, fs::Permissions::from_mode(0o700)),
    }
}

fn sync_dir(p: &Path) -> io::Result<()> {
    File::open(p)?.sync_all()
}

impl BlobStore {
    /// Opens (creating `root` and `root/tmp` with mode 0700 if missing).
    pub fn open(root: &Path) -> io::Result<Self> {
        mkdir_0700(root)?;
        mkdir_0700(&root.join("tmp"))?;
        Ok(Self {
            root: root.to_owned(),
        })
    }

    /// A store at `root` without touching the filesystem (every operation fails until the
    /// directories exist). Only for [`crate::state::AppState::new`]'s fallback.
    pub fn unopened(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
        }
    }

    /// The root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Final path of an attachment.
    pub fn final_path(&self, id: &[u8; 16]) -> PathBuf {
        let h = hex(id);
        self.root.join(&h[..2]).join(h)
    }

    /// Upload path of an attachment.
    pub fn part_path(&self, id: &[u8; 16]) -> PathBuf {
        self.root.join("tmp").join(format!("{}.part", hex(id)))
    }

    /// Appends `bytes` to the upload file (created 0600 if missing) and `fsync`s it. Returns the new
    /// length. The caller enforces part order and sizes.
    pub fn append_part(&self, id: &[u8; 16], bytes: &[u8]) -> io::Result<u64> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(self.part_path(id))?;
        f.write_all(bytes)?;
        f.sync_data()?;
        Ok(f.metadata()?.len())
    }

    /// Length of the upload file (0 if none).
    pub fn part_len(&self, id: &[u8; 16]) -> io::Result<u64> {
        match fs::metadata(self.part_path(id)) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    /// Truncates the upload file to `len` (drops a partly written part after a crash).
    pub fn truncate_part(&self, id: &[u8; 16], len: u64) -> io::Result<()> {
        let f = OpenOptions::new().write(true).open(self.part_path(id))?;
        f.set_len(len)?;
        f.sync_data()
    }

    /// Opens the upload file for reading (hashing on completion).
    pub fn open_part(&self, id: &[u8; 16]) -> io::Result<File> {
        File::open(self.part_path(id))
    }

    /// Moves the finished upload to its final path atomically (fsync file, rename, fsync both dirs).
    pub fn promote(&self, id: &[u8; 16]) -> io::Result<()> {
        let part = self.part_path(id);
        File::open(&part)?.sync_all()?;
        let dst = self.final_path(id);
        let dir = dst.parent().ok_or_else(|| io::Error::other("no parent"))?;
        mkdir_0700(dir)?;
        fs::rename(&part, &dst)?;
        sync_dir(dir)?;
        sync_dir(&self.root.join("tmp"))
    }

    /// Writes a whole blob under its final name atomically (temp file in `tmp/`, then rename).
    pub fn write_atomic(&self, id: &[u8; 16], bytes: &[u8]) -> io::Result<()> {
        let tmp = self.root.join("tmp").join(format!("{}.atomic", hex(id)));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        let dst = self.final_path(id);
        let dir = dst.parent().ok_or_else(|| io::Error::other("no parent"))?;
        mkdir_0700(dir)?;
        fs::rename(&tmp, &dst)?;
        sync_dir(dir)
    }

    /// Opens a final blob for reading (download).
    pub fn open_blob(&self, id: &[u8; 16]) -> io::Result<File> {
        File::open(self.final_path(id))
    }

    /// Deletes a final blob (missing is fine).
    pub fn remove_blob(&self, id: &[u8; 16]) -> io::Result<()> {
        ignore_missing(fs::remove_file(self.final_path(id)))
    }

    /// Deletes an upload file (missing is fine).
    pub fn remove_part(&self, id: &[u8; 16]) -> io::Result<()> {
        ignore_missing(fs::remove_file(self.part_path(id)))
    }

    /// `/readyz`: creates, syncs and removes a probe file in `tmp/`.
    pub fn check_writable(&self) -> io::Result<()> {
        let p = self.root.join("tmp").join(".readyz-probe");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&p)?;
            f.write_all(b"ok")?;
            f.sync_all()?;
        }
        fs::remove_file(&p)
    }

    /// Free bytes for an unprivileged user on the blob filesystem (`/readyz`'s disk check).
    pub fn free_bytes(&self) -> io::Result<u64> {
        let st = rustix::fs::statvfs(&self.root).map_err(io::Error::from)?;
        Ok(st.f_bavail.saturating_mul(st.f_frsize))
    }
}

fn ignore_missing(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn upload_and_promote() {
        let tmp = tempfile::tempdir().unwrap();
        let s = BlobStore::open(&tmp.path().join("blobs")).unwrap();
        let id = [0xab; 16];
        assert_eq!(s.part_len(&id).unwrap(), 0);
        assert_eq!(s.append_part(&id, b"PVA1").unwrap(), 4);
        assert_eq!(s.append_part(&id, b"rest").unwrap(), 8);
        s.truncate_part(&id, 6).unwrap();
        assert_eq!(s.part_len(&id).unwrap(), 6);
        s.promote(&id).unwrap();
        let p = s.final_path(&id);
        assert!(p.ends_with("ab/abababababababababababababababab"));
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut buf = Vec::new();
        s.open_blob(&id).unwrap().read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"PVA1re");
        s.remove_blob(&id).unwrap();
        s.remove_blob(&id).unwrap();
        s.write_atomic(&id, b"xyz").unwrap();
        assert_eq!(fs::read(s.final_path(&id)).unwrap(), b"xyz");
        s.check_writable().unwrap();
        assert!(s.free_bytes().unwrap() > 0);
    }
}
