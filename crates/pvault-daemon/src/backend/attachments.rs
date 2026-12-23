//! Attachments (api.md §6, crypto §6) behind IPC: add a file, save one to a new file, remove one.
//!
//! The daemon reads and writes the paths the user picked in a client (same uid). Files are opened
//! with `O_NOFOLLOW`; a saved file is created new (`O_CREAT | O_EXCL`, never overwritten) with mode
//! 0600. Saving counts as a reveal: it goes through [`Vault::reveal`] (field `attachment:<id>`), so
//! a sensitive item asks for the master password first (D24).
//!
//! Progress goes to the requesting connection only, as [`Event::AttachmentProgress`]. The core
//! encrypts and uploads (or downloads and decrypts) a file in one call, so there are two events:
//! `done = 0` before and `done = total` after.

use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::path::{Component, Path};

use pvault_core::client::{ItemEdit, Transport};
use pvault_core::encoding::AttachmentId;
use pvault_core::model::MAX_ATTACHMENT_SIZE;
use pvault_core::secret::SecretBytes;
use pvault_native::ipc::{ErrorCode, Event, IpcError, PromptAudience};
#[cfg(unix)]
use rustix::fs::{Mode, OFlags};

use super::errors::{bad, ce, internal};
use super::vault::{Vault, locate, now_ms, parse_item};
use crate::daemon::{Prompter, request_connection};

/// A path the user picked: absolute, without `..` (a client resolves those before sending).
fn user_path(path: &str) -> Result<&Path, IpcError> {
    let p = Path::new(path);
    if !p.is_absolute() || p.components().any(|c| c == Component::ParentDir) {
        return Err(bad("the path must be absolute, without \"..\""));
    }
    if p.file_name().is_none() {
        return Err(bad("the path names no file"));
    }
    Ok(p)
}

fn io_err(p: &Path, e: std::io::Error) -> IpcError {
    bad(format!("{}: {e}", p.display()))
}

/// A MIME type from the file name (a hint for clients; `application/octet-stream` if unknown).
fn mime_of(name: &str) -> &'static str {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "txt" | "text" | "log" => "text/plain",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "json" => "application/json",
        "xml" => "application/xml",
        "html" | "htm" => "text/html",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        "7z" => "application/x-7z-compressed",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "pem" | "crt" | "cer" => "application/x-pem-file",
        "kdbx" => "application/x-keepass2",
        _ => "application/octet-stream",
    }
}

/// Sends progress to the requesting connection.
fn progress(prompts: &Prompter, transfer_id: u64, done: u64, total: u64) {
    let audience = request_connection().map_or(PromptAudience::Desktop, PromptAudience::Connection);
    prompts.emit(Event::AttachmentProgress {
        transfer_id,
        done,
        total,
        audience,
    });
}

/// Opens `p` for reading, never through a symlink.
#[cfg(unix)]
fn open_read(p: &Path) -> Result<std::fs::File, IpcError> {
    let fd: OwnedFd = rustix::fs::open(
        p,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|e| io_err(p, e.into()))?;
    Ok(std::fs::File::from(fd))
}

/// Windows: refuses a symlink or junction at the final component (checked, then opened: a
/// same-user race can swap it, which only reads a file the user can read anyway).
// TODO(phase9 feature): open with FILE_FLAG_OPEN_REPARSE_POINT through pvault-win and check the
// handle instead.
#[cfg(not(unix))]
fn open_read(p: &Path) -> Result<std::fs::File, IpcError> {
    let md = std::fs::symlink_metadata(p).map_err(|e| io_err(p, e))?;
    if md.file_type().is_symlink() {
        return Err(bad(format!("{}: is a symlink", p.display())));
    }
    std::fs::File::open(p).map_err(|e| io_err(p, e))
}

/// Reads a regular file (not through a symlink), at most [`MAX_ATTACHMENT_SIZE`] bytes.
fn read_file(p: &Path) -> Result<SecretBytes, IpcError> {
    let mut f = open_read(p)?;
    let meta = f.metadata().map_err(|e| io_err(p, e))?;
    if !meta.is_file() {
        return Err(bad(format!("{}: not a regular file", p.display())));
    }
    if meta.len() > MAX_ATTACHMENT_SIZE {
        return Err(bad("the file is over 256 MiB"));
    }
    let mut buf =
        zeroize::Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0)));
    // One byte past the limit tells a file that grew while being read.
    Read::take(&mut f, MAX_ATTACHMENT_SIZE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| io_err(p, e))?;
    if buf.len() as u64 > MAX_ATTACHMENT_SIZE {
        return Err(bad("the file is over 256 MiB"));
    }
    Ok(SecretBytes::from_vec(std::mem::take(&mut *buf)))
}

/// Creates `p` new (never an existing file, never through a symlink), mode 0600.
#[cfg(unix)]
fn create_new(p: &Path) -> Result<std::fs::File, IpcError> {
    let fd: OwnedFd = rustix::fs::open(
        p,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC
            | OFlags::NOCTTY,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| {
        if e == rustix::io::Errno::EXIST {
            bad(format!(
                "{}: the file exists, and an existing file is never replaced. Choose another name.",
                p.display()
            ))
        } else {
            io_err(p, e.into())
        }
    })?;
    Ok(std::fs::File::from(fd))
}

/// Windows: `CREATE_NEW` never opens an existing name (a symlink included), with a protected DACL
/// granting only the user (`pvault_win::private_file`, P9A-3).
#[cfg(not(unix))]
fn create_new(p: &Path) -> Result<std::fs::File, IpcError> {
    pvault_win::private_file::create_new(p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            bad(format!(
                "{}: the file exists, and an existing file is never replaced. Choose another name.",
                p.display()
            ))
        } else {
            io_err(p, e)
        }
    })
}

fn parse_attachment(s: &str) -> Result<AttachmentId, IpcError> {
    AttachmentId::from_b64url(s).map_err(|_| bad("bad attachment id"))
}

impl<T: Transport> Vault<T> {
    /// Encrypts the file at `path`, uploads it and adds it to the item. Returns the item's id and
    /// new revision.
    pub async fn add_attachment(
        &self,
        item: &str,
        path: &str,
        transfer_id: u64,
        prompts: &Prompter,
    ) -> Result<(String, u64), IpcError> {
        let id = parse_item(item)?;
        let p = user_path(path)?.to_owned();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| bad("the path names no file"))?;
        let mime = mime_of(&name);
        let pp = p.clone();
        let bytes = tokio::task::spawn_blocking(move || read_file(&pp))
            .await
            .map_err(|_| internal("reading the file failed"))??;
        let total = bytes.expose_secret().len() as u64;
        progress(prompts, transfer_id, 0, total);
        let (vault, edit, att_id) = {
            let mut c = self.client().await;
            let v = locate(&c, &id)?;
            let base = c.edit_base(&v, &id).map_err(ce)?;
            let (mut ov, mut det) = base.parts().map_err(ce)?;
            let upload = c
                .prepare_attachment(v, id, &name, mime, bytes.expose_secret())
                .map_err(ce)?;
            drop(bytes);
            if let Err(e) = c.upload_attachment(&upload).await {
                return Err(self.note_error(&c, &e).await);
            }
            let att_id = upload.reference.attachment_id;
            det.common.attachments.push(upload.into_reference());
            ov.common.attachment_count = Some(det.common.attachments.len() as u64);
            ov.common.updated_at = now_ms();
            let ids = det
                .common
                .attachments
                .iter()
                .map(|a| a.attachment_id)
                .collect();
            let edit = ItemEdit::update(base, &ov, &det)
                .map_err(ce)?
                .with_attachments(ids);
            (v, edit, att_id)
        };
        match self.commit(vault, id, vec![edit]).await {
            Ok(r) => {
                progress(prompts, transfer_id, total, total);
                Ok(r)
            }
            Err(e) => {
                // An upload no commit linked: the server would drop it after 24 h anyway.
                let mut c = self.client().await;
                if let Err(err) = c.abort_attachment(att_id).await {
                    tracing::info!(code = err.code(), "could not abort an attachment upload");
                }
                Err(e)
            }
        }
    }

    /// Downloads and decrypts an attachment into a new file `path` (mode 0600). Gated like a reveal.
    pub async fn save_attachment(
        &self,
        item: &str,
        attachment: &str,
        path: &str,
        transfer_id: u64,
        prompts: &Prompter,
    ) -> Result<(), IpcError> {
        let id = parse_item(item)?;
        let att = parse_attachment(attachment)?;
        let p = user_path(path)?.to_owned();
        // The D24 gate (and "no such attachment"), the same path as every reveal.
        self.reveal(item, &format!("attachment:{attachment}"), prompts)
            .await?;
        let mut file = create_new(&p)?;
        let r = async {
            let plain = {
                let mut c = self.client().await;
                let v = locate(&c, &id)?;
                let (_, det) = c.item(&v, &id).map_err(ce)?;
                let reference = det
                    .common
                    .attachments
                    .iter()
                    .find(|a| a.attachment_id == att)
                    .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such attachment"))?;
                progress(prompts, transfer_id, 0, reference.size);
                match c.download_attachment(v, id, reference).await {
                    Ok(p) => p,
                    Err(e) => return Err(self.note_error(&c, &e).await),
                }
            };
            let total = plain.expose_secret().len() as u64;
            file.write_all(plain.expose_secret())
                .and_then(|()| file.sync_all())
                .map_err(|e| io_err(&p, e))?;
            progress(prompts, transfer_id, total, total);
            Ok(())
        }
        .await;
        if r.is_err() {
            drop(file);
            let _ = std::fs::remove_file(&p);
        }
        r
    }

    /// Removes an attachment from an item. Returns the item's id and new revision.
    pub async fn remove_attachment(
        &self,
        item: &str,
        attachment: &str,
    ) -> Result<(String, u64), IpcError> {
        let id = parse_item(item)?;
        let att = parse_attachment(attachment)?;
        let (vault, edit) = {
            let c = self.client().await;
            let v = locate(&c, &id)?;
            let base = c.edit_base(&v, &id).map_err(ce)?;
            let (mut ov, mut det) = base.parts().map_err(ce)?;
            let before = det.common.attachments.len();
            det.common.attachments.retain(|a| a.attachment_id != att);
            if det.common.attachments.len() == before {
                return Err(IpcError::new(ErrorCode::NotFound, "no such attachment"));
            }
            let n = det.common.attachments.len() as u64;
            ov.common.attachment_count = (n > 0).then_some(n);
            ov.common.updated_at = now_ms();
            let ids = det
                .common
                .attachments
                .iter()
                .map(|a| a.attachment_id)
                .collect();
            let edit = ItemEdit::update(base, &ov, &det)
                .map_err(ce)?
                .with_attachments(ids);
            (v, edit)
        };
        self.commit(vault, id, vec![edit]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_mime() {
        assert!(user_path("relative/x").is_err());
        assert!(user_path("/tmp/../etc/x").is_err());
        assert!(user_path("/").is_err());
        assert!(user_path("/tmp/x.pdf").is_ok());
        assert_eq!(mime_of("Passport.PDF"), "application/pdf");
        assert_eq!(mime_of("noext"), "application/octet-stream");
    }

    #[test]
    fn files_are_new_private_and_not_followed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"keep").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // Never through a symlink, never over a file.
        assert!(create_new(&link).is_err());
        assert!(create_new(&target).is_err());
        assert!(read_file(&link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        let new = dir.path().join("new");
        drop(create_new(&new).unwrap());
        let mode = std::fs::metadata(&new).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0);
        assert!(read_file(dir.path()).is_err(), "a directory is refused");
    }
}
