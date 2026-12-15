//! Pastes (D72, paste.md §8.6, §8.7) for both browser clients: the extension's `VaultSession`
//! (feature `extension`) and the web viewer's `WebSession` (feature `web`). Every flow is
//! `pvault_core::client`'s (crypto §23, api §18); this module only converts arguments and answers to
//! the JSON the pages read, and keeps the sealed pastes that wait for their upload.
//!
//! - **Views carry no secret beyond what a list shows** (paste.md §5.1, the Linux daemon's
//!   `PasteSummary` shape): ids, times, flags, kind, size, title, file name, and the first
//!   [`PREVIEW_CHARS`] characters of a text that isn't Secret. A Secret paste's text, page URL and link
//!   flag are never in a view.
//! - **Content leaves only on an explicit call**: [`text`] (a Secret one only with `reveal`) and
//!   [`file`] (the decrypted bytes for "Save as" or a preview the page asked for).
//! - **Secrets in** (text, file bytes) come as `Uint8Array`s the glue wipes; the sealed paste is kept
//!   in RAM ([`PasteRam`]) until its upload succeeded or the session ends.

use std::collections::BTreeMap;

use pvault_core::client::{
    Client, DraftContent, Error, PART_SIZE, PasteDraft, PasteList, PasteListEntry, PastePlain,
    PasteRootStatus, PasteState, PreparedPaste, Transport, UploadStep,
};
use pvault_core::encoding::{DeviceId, VaultId};
use pvault_core::paste::{
    DEFAULT_MAX_FILE_BYTES, MAX_FILE_BYTES_CEILING, PasteContent, PasteHeader, PasteId,
    PasteSource, WsEvent, parse_ws_message,
};
use pvault_core::secret::{SecretBytes, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::session::{code, secret_json};
use super::signer::ExtSigner;
use super::view::to_json;
use crate::Code;

/// Characters of a text paste a list shows (the Linux daemon's `PASTE_PREVIEW_CHARS`).
pub(crate) const PREVIEW_CHARS: usize = 200;

/// Sealed pastes waiting for their upload, at most this many (a page sends one at a time).
pub(crate) const MAX_PREPARED: usize = 4;

/// The previewable image types (paste.md §10). The MIME field is only a hint for the label; a
/// preview decides by the bytes.
const IMAGE_MIMES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// Longest text that counts as a link (`page_url` is at most 8 KiB, data-model §18.1).
const MAX_LINK: usize = 8 * 1024;

/// File downloads in progress at once (each holds up to the server's file limit, encrypted).
pub(crate) const MAX_DOWNLOADS: usize = 2;

/// The sealed pastes and the blobs being downloaded, of one session (RAM only, dropped with the
/// session).
#[derive(Default)]
pub(crate) struct PasteRam {
    prepared: BTreeMap<PasteId, PreparedPaste>,
    downloads: BTreeMap<PasteId, Zeroizing<Vec<u8>>>,
}

type C<T> = Client<T, ExtSigner>;

fn ce(e: Error) -> Code {
    code(&e)
}

fn paste_id(s: &str) -> Result<PasteId, Code> {
    PasteId::from_b64url(s).map_err(|_| "bad_paste_id")
}

// --- views ----------------------------------------------------------------------------------------

/// The label kind of a file with type `mime`: `image` for the four previewable types, else `file`.
pub(crate) fn file_kind(mime: &str) -> &'static str {
    let base = mime
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if IMAGE_MIMES.contains(&base.as_str()) {
        "image"
    } else {
        "file"
    }
}

/// Whether `s` (trimmed) is one `http(s)` URL and nothing else (paste.md §10: only those get an
/// "Open" button).
pub(crate) fn is_link(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > MAX_LINK || t.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let lower = t.get(..8).unwrap_or(t).to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        t.get(8..)
    } else if lower.starts_with("http://") {
        t.get(7..)
    } else {
        return false;
    };
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
}

/// The first [`PREVIEW_CHARS`] characters of `text`, and whether it was cut.
pub(crate) fn preview(text: &str) -> (String, bool) {
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n == PREVIEW_CHARS {
            return (out, true);
        }
        out.push(c);
    }
    (out, false)
}

/// One list entry (or an answer's header) as the pages see it: the Linux daemon's summary shape
/// (`crates/pvault-daemon/src/nm/pastes.rs`), without device names (a browser can't list devices,
/// api §4.10: native apps only). No content beyond the preview of a text that isn't Secret.
pub(crate) fn summary(
    header: &PasteHeader,
    state: PasteState,
    plain: Option<&PastePlain>,
    me: DeviceId,
) -> Value {
    let mut s = json!({
        "paste_id": header.paste_id.to_b64url(),
        "sender_device_id": header.sender_device_id.to_b64url(),
        "sender_name": null,
        "from_this_device": header.sender_device_id == me,
        "target_device_id": header.target_device_id.map(|t| t.to_b64url()),
        "target_name": null,
        "to_this_device": header.target_device_id == Some(me),
        "created_at": header.created_at,
        // The sender's clock, bound in the record's AD: the input of the liveness rule
        // (`pasteIsLive`, D105 (b)).
        "client_created_at": header.client_created_at,
        "expires_at": header.expires_at,
        "pinned": header.pinned,
        "one_time": header.burn,
        "taken": header.taken,
        "state": match state {
            PasteState::NotOpened => "not_opened",
            PasteState::Opened => "opened",
            PasteState::Unreadable(_) => "unreadable",
        },
        "unreadable": match state {
            PasteState::Unreadable(c) => Some(c),
            _ => None,
        },
        "secret": null,
        "kind": null,
        "size": null,
        "title": null,
        "file_name": null,
        "mime": null,
        "preview": null,
        "preview_truncated": false,
        "page_url": null,
        "link": false,
        "source": null,
        "has_file": header.blob_size.is_some(),
    });
    let Some(p) = plain.filter(|_| state == PasteState::Opened) else {
        return s;
    };
    let b = &p.body;
    s["secret"] = json!(b.secret);
    s["source"] = json!(b.source.as_ref().map(PasteSource::as_str));
    // paste.md §6: a Secret paste is masked everywhere, its title and file name included (review
    // fix): only the kind and size show.
    if !b.secret {
        s["title"] = json!(b.title);
    }
    let mut link = false;
    match &b.content {
        PasteContent::Text(t) => {
            let text = t.expose_secret();
            s["kind"] = json!("text");
            s["size"] = json!(text.len());
            if !b.secret {
                let (pv, cut) = preview(text);
                s["preview"] = json!(pv);
                s["preview_truncated"] = json!(cut);
                link = is_link(text);
            }
        }
        PasteContent::File(f) => {
            s["kind"] = json!(file_kind(&f.mime));
            s["size"] = json!(f.size);
            if !b.secret {
                s["file_name"] = json!(f.name);
                s["mime"] = json!(f.mime);
            }
        }
    }
    if !b.secret {
        if let Some(u) = &b.page_url {
            s["page_url"] = json!(u);
            link |= is_link(u);
        }
        s["link"] = json!(link);
    }
    s
}

/// The summary of one paste as this session knows it now (an answer's header merged with the cache).
fn summary_of<T: Transport>(c: &C<T>, header: &PasteHeader) -> Value {
    let me = c.device_state().device_id;
    match c.cached_paste(&header.paste_id) {
        Some(p) => summary(&p.header, PasteState::Opened, Some(p), me),
        None => summary(header, PasteState::NotOpened, None, me),
    }
}

/// `{seq, device_id, entries: [summary]}`.
pub(crate) fn list_json<T: Transport>(c: &C<T>, list: &PasteList) -> String {
    let me = c.device_state().device_id;
    let entries: Vec<Value> = list
        .entries
        .iter()
        .map(|e: &PasteListEntry| {
            let plain = c.cached_paste(&e.header.paste_id);
            summary(&e.header, e.state, plain, me)
        })
        .collect();
    to_json(&json!({
        "seq": list.seq,
        "device_id": me.to_b64url(),
        "entries": entries,
    }))
}

// --- root -----------------------------------------------------------------------------------------

/// `{state: "missing" | "ready" | "needs_reset", paste_root_epoch, user_key_epoch}` (both `null`
/// when missing). A rollback is the error `paste_root_rollback` (raise the alert, don't lock). Persist
/// the device state afterwards (the root HWM).
pub(crate) async fn root_status<T: Transport>(c: &mut C<T>) -> Result<String, Code> {
    let v = match c.paste_root_status().await.map_err(ce)? {
        PasteRootStatus::Missing => json!({
            "state": "missing", "paste_root_epoch": null, "user_key_epoch": null,
        }),
        PasteRootStatus::Ready {
            paste_root_epoch,
            user_key_epoch,
        } => json!({
            "state": "ready", "paste_root_epoch": paste_root_epoch,
            "user_key_epoch": user_key_epoch,
        }),
        PasteRootStatus::NeedsReset {
            paste_root_epoch,
            user_key_epoch,
        } => json!({
            "state": "needs_reset", "paste_root_epoch": paste_root_epoch,
            "user_key_epoch": user_key_epoch,
        }),
    };
    Ok(to_json(&v))
}

/// Verifies and opens the root, or creates it; the root epoch.
pub(crate) async fn ensure_root<T: Transport>(c: &mut C<T>) -> Result<u32, Code> {
    c.ensure_paste_root().await.map_err(ce)
}

/// A reset at `max(stored, HWM) + 1`; the new root epoch.
pub(crate) async fn reset_root<T: Transport>(
    c: &mut C<T>,
    ram: &mut PasteRam,
) -> Result<u32, Code> {
    // Pastes sealed under the old root would be refused by the server (`paste_root_epoch`).
    ram.prepared.clear();
    c.reset_paste_root().await.map_err(ce)
}

/// The server's file limit (`GET /v1/meta` `paste_max_file_bytes`), else the default 100 MiB; never
/// above the 256 MiB ceiling (data-model §18.3).
pub(crate) async fn max_file_bytes<T: Transport>(c: &C<T>) -> Result<u64, Code> {
    let m = c.meta().await.map_err(ce)?;
    Ok(m.paste_max_file_bytes
        .unwrap_or(DEFAULT_MAX_FILE_BYTES)
        .min(MAX_FILE_BYTES_CEILING))
}

/// The server's paste lifetime cap in seconds (`GET /v1/meta` `paste_max_lifetime_s`, D90): `None` =
/// no cap (`never`, or a server before D90), when "never" may be offered.
pub(crate) async fn max_lifetime_s<T: Transport>(c: &C<T>) -> Result<Option<u64>, Code> {
    let m = c.meta().await.map_err(ce)?;
    Ok(m.paste_max_lifetime_s)
}

// --- sending --------------------------------------------------------------------------------------

/// The file part of a draft.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DraftFile {
    name: String,
    mime: String,
    #[serde(default)]
    width: Option<u64>,
    #[serde(default)]
    height: Option<u64>,
}

/// A draft as the page sends it (the composer's choices, paste.md §4); the content comes apart, as
/// wiped bytes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DraftJson {
    /// `null` = a text paste.
    #[serde(default)]
    file: Option<DraftFile>,
    secret: bool,
    once: bool,
    pinned: bool,
    /// ms from now; `null` = never expires.
    lifetime_ms: Option<u64>,
    /// The user picked the lifetime (an auto-Secret match then keeps it).
    lifetime_chosen: bool,
    /// Device id (base64url); `null` = all my devices.
    target: Option<String>,
    #[serde(default)]
    title: Option<String>,
    /// `typed`, `clipboard`, `share`, `page`, `item`, …
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    page_url: Option<String>,
    /// Mark it Secret when the text matches a vault secret (crypto §23.7, paste.md §4).
    auto_secret: bool,
    /// The server's limit (`maxFileBytes`), `null` = the default.
    #[serde(default)]
    max_file_bytes: Option<u64>,
}

/// Parses a draft and builds the core's [`PasteDraft`] around `content` (the text as UTF-8, or the
/// file's bytes).
pub(crate) fn draft(json_text: &str, content: SecretBytes) -> Result<PasteDraft, Code> {
    let d: DraftJson = serde_json::from_str(json_text).map_err(|_| "bad_draft")?;
    let content = match d.file {
        None => DraftContent::Text(SecretString::from_utf8(content).map_err(|_| "not_utf8")?),
        Some(f) => DraftContent::File {
            name: f.name,
            mime: f.mime,
            bytes: content,
            width: f.width,
            height: f.height,
        },
    };
    let target = match d.target.as_deref() {
        None => None,
        Some(t) => Some(DeviceId::from_b64url(t).map_err(|_| "bad_device_id")?),
    };
    let mut p = PasteDraft::new(content);
    p.secret = d.secret;
    p.once = d.once;
    p.pinned = d.pinned;
    p.lifetime_ms = d.lifetime_ms;
    p.lifetime_chosen = d.lifetime_chosen;
    p.target = target;
    p.title = d.title.filter(|t| !t.trim().is_empty());
    p.source = d.source.map(PasteSource::parse);
    p.page_url = d.page_url;
    p.auto_secret = d.auto_secret;
    p.max_file_bytes = d.max_file_bytes;
    Ok(p)
}

/// Seals a paste and keeps it for [`upload`]: `{paste_id, auto_secret, one_time, lifetime_ms}`.
/// `auto_secret`: the vault match marked it Secret (the composer says why, paste.md §4).
pub(crate) fn prepare<T: Transport>(
    c: &mut C<T>,
    ram: &mut PasteRam,
    draft: PasteDraft,
) -> Result<String, Code> {
    if ram.prepared.len() >= MAX_PREPARED {
        return Err("too_many_prepared");
    }
    let p = c.prepare_paste(draft).map_err(ce)?;
    let out = to_json(&json!({
        "paste_id": p.paste_id.to_b64url(),
        "auto_secret": p.auto_secret_applied,
        "one_time": p.one_time(),
        "lifetime_ms": p.lifetime_ms(),
    }));
    ram.prepared.insert(p.paste_id, p);
    Ok(out)
}

/// Uploads a prepared paste (resumable: call again after a failure); its summary once complete.
/// The sealed paste is dropped once the upload succeeded.
pub(crate) async fn upload<T: Transport>(
    c: &mut C<T>,
    ram: &mut PasteRam,
    id: &str,
) -> Result<String, Code> {
    let id = paste_id(id)?;
    let p = ram.prepared.get(&id).ok_or("unknown_paste")?;
    let header = c.upload_paste(p).await.map_err(ce)?;
    ram.prepared.remove(&id);
    Ok(to_json(&summary_of(c, &header)))
}

/// One step of an upload (review fix M2): the create, at most one 8 MiB part, or the complete, so
/// the browser's one-call-at-a-time session is free between the steps. `{done: false, sent,
/// total}` until `{done: true, paste: summary}`; the sealed paste is dropped once done.
pub(crate) async fn upload_step<T: Transport>(
    c: &mut C<T>,
    ram: &mut PasteRam,
    id: &str,
) -> Result<String, Code> {
    let id = paste_id(id)?;
    let p = ram.prepared.get(&id).ok_or("unknown_paste")?;
    match c.upload_paste_step(p, 1).await.map_err(ce)? {
        UploadStep::Sent { sent, total } => Ok(to_json(&json!({
            "done": false, "sent": sent, "total": total,
        }))),
        UploadStep::Done(header) => {
            ram.prepared.remove(&id);
            Ok(to_json(
                &json!({ "done": true, "paste": summary_of(c, &header) }),
            ))
        }
    }
}

/// Forgets a prepared paste (the page gave up on it).
pub(crate) fn drop_prepared(ram: &mut PasteRam, id: &str) -> Result<bool, Code> {
    Ok(ram.prepared.remove(&paste_id(id)?).is_some())
}

// --- reading --------------------------------------------------------------------------------------

/// `GET /v1/pastes`, then opens every readable paste this session hasn't opened yet (not one-time
/// pastes: they are only taken on a user action, paste.md §3). A paste that doesn't open shows as
/// unreadable. The list JSON ([`list_json`]).
pub(crate) async fn list<T: Transport>(c: &mut C<T>) -> Result<String, Code> {
    let first = c.list_pastes().await.map_err(ce)?;
    let mut opened_any = false;
    for id in first.to_fetch() {
        match c.open_paste(id).await {
            Ok(_) => opened_any = true,
            // A transport failure ends the round (the next list tries again); anything else marks
            // that paste unreadable (the core did) or it went away meanwhile.
            Err(Error::Transport(_)) => break,
            Err(_) => opened_any = true,
        }
    }
    if !opened_any {
        return Ok(list_json(c, &first));
    }
    // The states moved on (opened, unreadable): list again from the cache. A failure here keeps
    // the first answer.
    match c.list_pastes().await {
        Ok(l) => Ok(list_json(c, &l)),
        Err(_) => Ok(list_json(c, &first)),
    }
}

/// The account's paste `seq` at the last list.
pub(crate) fn seq<T: Transport>(c: &C<T>) -> Option<u64> {
    c.paste_seq()
}

/// Opens one paste (`GET /v1/pastes/{id}`, or the cache); its summary. One-time: `paste_one_time`.
pub(crate) async fn open<T: Transport>(c: &mut C<T>, id: &str) -> Result<String, Code> {
    let id = paste_id(id)?;
    let me = c.device_state().device_id;
    let p = c.open_paste(id).await.map_err(ce)?;
    Ok(to_json(&summary(
        &p.header,
        PasteState::Opened,
        Some(p),
        me,
    )))
}

/// **A secret.** `{paste_id, text, secret}` of a text paste (the page URL when it carries no text),
/// opened first when needed. A Secret paste only with `reveal` (`reveal_required` otherwise); a
/// one-time paste only once taken (`paste_one_time`).
pub(crate) async fn text<T: Transport>(
    c: &mut C<T>,
    id: &str,
    reveal: bool,
) -> Result<Zeroizing<String>, Code> {
    let id = paste_id(id)?;
    let p = c.open_paste(id).await.map_err(ce)?;
    text_of(p, reveal)
}

fn text_of(p: &PastePlain, reveal: bool) -> Result<Zeroizing<String>, Code> {
    let b = &p.body;
    if b.secret && !reveal {
        return Err("reveal_required");
    }
    let t = match b.text_value() {
        Some(t) if !t.is_empty() => t,
        Some(_) => b.page_url.as_deref().unwrap_or(""),
        None => return Err("paste_not_text"),
    };
    #[derive(Serialize)]
    struct Out<'a> {
        paste_id: String,
        text: &'a str,
        secret: bool,
    }
    Ok(secret_json(
        &Out {
            paste_id: p.header.paste_id.to_b64url(),
            text: t,
            secret: b.secret,
        },
        t.len(),
    ))
}

/// Takes a one-time paste (`POST …/take`); its summary (now `taken`).
pub(crate) async fn take<T: Transport>(c: &mut C<T>, id: &str) -> Result<String, Code> {
    let id = paste_id(id)?;
    let me = c.device_state().device_id;
    let p = c.take_paste(id).await.map_err(ce)?;
    Ok(to_json(&summary(
        &p.header,
        PasteState::Opened,
        Some(p),
        me,
    )))
}

/// **Content.** The decrypted bytes of an opened file paste (`GET …/blob`, every check of §23.5).
/// A Secret file only with `reveal` (`reveal_required`).
pub(crate) async fn file<T: Transport>(
    c: &mut C<T>,
    id: &str,
    reveal: bool,
) -> Result<SecretBytes, Code> {
    let id = paste_id(id)?;
    let p = c.open_paste(id).await.map_err(ce)?;
    if p.body.file_value().is_none() {
        return Err("paste_not_file");
    }
    if p.body.secret && !reveal {
        return Err("reveal_required");
    }
    c.download_paste_file(id).await.map_err(ce)
}

/// One step of a file download (review fix M2): opens the paste (a Secret one only with `reveal`),
/// then fetches the next 8 MiB of its encrypted blob into RAM, so the session is free between the
/// steps. `{done, received, total}`; once done, [`file_take`] decrypts and checks it.
pub(crate) async fn file_step<T: Transport>(
    c: &mut C<T>,
    ram: &mut PasteRam,
    id: &str,
    reveal: bool,
) -> Result<String, Code> {
    let id = paste_id(id)?;
    if !ram.downloads.contains_key(&id) {
        let p = c.open_paste(id).await.map_err(ce)?;
        if p.body.file_value().is_none() {
            return Err("paste_not_file");
        }
        if p.body.secret && !reveal {
            return Err("reveal_required");
        }
        if ram.downloads.len() >= MAX_DOWNLOADS {
            return Err("too_many_downloads");
        }
        let total = usize::try_from(c.paste_blob_size(&id).map_err(ce)?)
            .map_err(|_| "paste_file_too_large")?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(total)
            .map_err(|_| "paste_file_too_large")?;
        ram.downloads.insert(id, Zeroizing::new(buf));
    }
    let total = c.paste_blob_size(&id).map_err(ce)?;
    let have = ram.downloads.get(&id).map_or(0, |b| b.len()) as u64;
    if have < total {
        let len = (total - have).min(PART_SIZE as u64);
        let part = match c.fetch_paste_blob_range(id, have, len).await {
            Ok(p) => Zeroizing::new(p),
            Err(e) => {
                ram.downloads.remove(&id);
                return Err(ce(e));
            }
        };
        let buf = ram.downloads.get_mut(&id).ok_or("unknown_paste")?;
        // Reserved up front: no reallocation leaves an unwiped copy.
        buf.extend_from_slice(&part);
    }
    let received = ram.downloads.get(&id).map_or(0, |b| b.len()) as u64;
    Ok(to_json(&json!({
        "done": received >= total, "received": received, "total": total,
    })))
}

/// **Content.** The decrypted bytes of a finished [`file_step`] download (every check of §23.5);
/// the encrypted copy is dropped either way.
pub(crate) fn file_take<T: Transport>(
    c: &C<T>,
    ram: &mut PasteRam,
    id: &str,
) -> Result<SecretBytes, Code> {
    let id = paste_id(id)?;
    let blob = ram.downloads.remove(&id).ok_or("unknown_paste")?;
    c.decrypt_paste_blob(&id, &blob).map_err(ce)
}

/// Forgets a download in progress.
pub(crate) fn file_drop(ram: &mut PasteRam, id: &str) -> Result<bool, Code> {
    Ok(ram.downloads.remove(&paste_id(id)?).is_some())
}

// --- changing -------------------------------------------------------------------------------------

/// Pins or unpins; the summary.
pub(crate) async fn pin<T: Transport>(
    c: &mut C<T>,
    id: &str,
    pinned: bool,
) -> Result<String, Code> {
    let id = paste_id(id)?;
    let h = c.set_paste_pinned(id, pinned).await.map_err(ce)?;
    Ok(to_json(&summary_of(c, &h)))
}

/// A new lifetime from now (ms, 60 s – 366 days), `None` = never expires; the summary.
pub(crate) async fn expiry<T: Transport>(
    c: &mut C<T>,
    id: &str,
    lifetime_ms: Option<u64>,
) -> Result<String, Code> {
    let id = paste_id(id)?;
    let h = c.set_paste_expiry(id, lifetime_ms).await.map_err(ce)?;
    Ok(to_json(&summary_of(c, &h)))
}

/// Deletes a paste.
pub(crate) async fn delete<T: Transport>(c: &mut C<T>, id: &str) -> Result<(), Code> {
    let id = paste_id(id)?;
    c.delete_paste(id).await.map_err(ce)
}

/// "Save to vault" (paste.md §5.1, writers only): a new `secure_note` in `vault_id` from an opened text
/// paste; `{vault_id, item_id}`.
#[cfg_attr(not(feature = "extension"), allow(dead_code))]
pub(crate) async fn to_note<T: Transport>(
    c: &mut C<T>,
    id: &str,
    vault_id: VaultId,
) -> Result<String, Code> {
    let id = paste_id(id)?;
    c.open_paste(id).await.map_err(ce)?;
    let edit = c.paste_to_note(&id, vault_id).map_err(ce)?;
    let item_id = edit.item_id;
    c.commit(vault_id, vec![edit], vec![]).await.map_err(ce)?;
    Ok(to_json(&json!({
        "vault_id": vault_id.to_b64url(),
        "item_id": item_id.to_b64url(),
    })))
}

/// `GET /v1/paste-devices` (api.md §18.5a): `{device_id: <this device>, devices: [{device_id, name,
/// platform}]}`, the account's non-revoked devices (targets and sender names; display only).
pub(crate) async fn devices<T: Transport>(c: &C<T>) -> Result<String, Code> {
    let list = c.paste_devices().await.map_err(ce)?;
    Ok(to_json(&json!({
        "device_id": c.device_state().device_id.to_b64url(),
        "devices": list
            .iter()
            .map(|d| json!({
                "device_id": d.device_id.to_b64url(),
                "name": d.name,
                "platform": d.platform,
            }))
            .collect::<Vec<_>>(),
    })))
}

// --- matching and the socket ----------------------------------------------------------------------

/// Whether `text` equals a vault secret (crypto §23.7; exact after trimming, a hint only).
pub(crate) fn matches_vault_secret<T: Transport>(
    c: &mut C<T>,
    text: &SecretString,
) -> Result<bool, Code> {
    c.matches_vault_secret(text.expose_secret()).map_err(ce)
}

/// **A secret** (the session token): `{"t":"auth","token":…}` for the socket (api §18.5).
pub(crate) fn ws_auth_message<T: Transport>(c: &C<T>) -> Result<Zeroizing<String>, Code> {
    c.paste_ws_auth_message().map_err(ce)
}

/// One server frame as JSON: `{"t":"ready","seq","token_expires_at"}`, `{"t":"paste","seq"}`,
/// `{"t":"vault"}`, `{"t":"alive"}`, or `{"t":"ignored"}` for anything else (never an error).
pub(crate) fn ws_event_json(frame: &str) -> String {
    let v = match parse_ws_message(frame) {
        WsEvent::Ready {
            seq,
            token_expires_at,
        } => json!({ "t": "ready", "seq": seq, "token_expires_at": token_expires_at }),
        WsEvent::Paste { seq } => json!({ "t": "paste", "seq": seq }),
        WsEvent::Vault => json!({ "t": "vault" }),
        WsEvent::Alive => json!({ "t": "alive" }),
        WsEvent::Ignored => json!({ "t": "ignored" }),
    };
    to_json(&v)
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    #[test]
    fn links_are_one_http_url() {
        assert!(is_link("https://example.test/a?b"));
        assert!(is_link("  http://example.test  "));
        assert!(is_link("HTTPS://EXAMPLE.TEST/"));
        for not in [
            "",
            "https://",
            "https:///x",
            "javascript:alert(1)",
            "ftp://example.test",
            "https://a.test b",
            "see https://a.test",
            "https://a.test\nhttps://b.test",
        ] {
            assert!(!is_link(not), "{not:?}");
        }
        assert!(!is_link(&format!(
            "https://a.test/{}",
            "x".repeat(MAX_LINK)
        )));
    }

    #[test]
    fn previews_cut_at_200_characters() {
        let (p, cut) = preview("short");
        assert_eq!((p.as_str(), cut), ("short", false));
        let long = "ż".repeat(250);
        let (p, cut) = preview(&long);
        assert_eq!(p.chars().count(), PREVIEW_CHARS);
        assert!(cut);
        let exact = "a".repeat(PREVIEW_CHARS);
        assert!(!preview(&exact).1);
    }

    #[test]
    fn file_kinds_follow_the_mime_hint() {
        assert_eq!(file_kind("image/png"), "image");
        assert_eq!(file_kind("IMAGE/JPEG; q=1"), "image");
        assert_eq!(file_kind("image/svg+xml"), "file", "SVG is never previewed");
        assert_eq!(file_kind("application/pdf"), "file");
    }

    #[test]
    fn ws_events_as_json() {
        let v: Value = serde_json::from_str(&ws_event_json(
            r#"{"t":"ready","seq":4,"token_expires_at":99}"#,
        ))
        .unwrap();
        assert_eq!(v, json!({"t": "ready", "seq": 4, "token_expires_at": 99}));
        let v: Value = serde_json::from_str(&ws_event_json(r#"{"t":"paste","seq":7}"#)).unwrap();
        assert_eq!(v, json!({"t": "paste", "seq": 7}));
        let v: Value = serde_json::from_str(&ws_event_json(r#"{"t":"vault"}"#)).unwrap();
        assert_eq!(v, json!({"t": "vault"}));
        let v: Value = serde_json::from_str(&ws_event_json(r#"{"t":"alive"}"#)).unwrap();
        assert_eq!(v, json!({"t": "alive"}));
        for junk in ["", "nope", r#"{"t":"paste"}"#, r#"{"t":"x","seq":1}"#] {
            let v: Value = serde_json::from_str(&ws_event_json(junk)).unwrap();
            assert_eq!(v, json!({"t": "ignored"}), "{junk:?}");
        }
    }

    fn bytes(s: &str) -> SecretBytes {
        SecretBytes::from_slice(s.as_bytes())
    }

    #[test]
    fn drafts_parse_strictly() {
        let base = json!({
            "secret": false, "once": false, "pinned": true, "lifetime_ms": 3_600_000,
            "lifetime_chosen": true, "target": null, "title": "  ", "source": "typed",
            "page_url": null, "auto_secret": true, "max_file_bytes": null,
        });
        let d = draft(&base.to_string(), bytes("hello")).unwrap();
        assert!(matches!(&d.content, DraftContent::Text(t) if t.expose_secret() == "hello"));
        assert!(d.pinned && d.auto_secret && d.lifetime_chosen);
        assert_eq!(d.lifetime_ms, Some(3_600_000));
        assert_eq!(d.title, None, "a blank title is no title");
        assert_eq!(d.source, Some(PasteSource::Typed));

        let mut f = base.clone();
        f["file"] = json!({"name": "a.png", "mime": "image/png", "width": 2, "height": 3});
        let d = draft(&f.to_string(), SecretBytes::from_slice(&[1, 2, 3])).unwrap();
        assert!(
            matches!(&d.content, DraftContent::File { name, bytes, width: Some(2), .. } if name == "a.png" && bytes.expose_secret() == [1, 2, 3])
        );

        let mut extra = base.clone();
        extra["evil"] = json!(1);
        assert_eq!(
            draft(&extra.to_string(), bytes("x")).err(),
            Some("bad_draft")
        );
        let mut target = base.clone();
        target["target"] = json!("not an id!");
        assert_eq!(
            draft(&target.to_string(), bytes("x")).err(),
            Some("bad_device_id")
        );
        assert_eq!(
            draft(&base.to_string(), SecretBytes::from_slice(&[0xff])).err(),
            Some("not_utf8")
        );
        assert_eq!(draft("nope", bytes("x")).err(), Some("bad_draft"));
    }
}

/// The liveness rule for the pages (D105 (b); `pvault_core::paste::is_live_arrival`). Times are
/// JS numbers (Unix ms); anything that isn't a finite, non-negative number is not live.
pub(crate) fn is_live(
    via_nudge: bool,
    seen_before: bool,
    client_created_at: f64,
    unlock_started_at: f64,
    now: f64,
) -> bool {
    fn ms(v: f64) -> Option<u64> {
        // Exact for every integer a JS clock can give (below 2^53).
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        (v.is_finite() && (0.0..9_007_199_254_740_992.0).contains(&v)).then_some(v as u64)
    }
    let (Some(client_created_at), Some(unlock_started_at), Some(now)) =
        (ms(client_created_at), ms(unlock_started_at), ms(now))
    else {
        return false;
    };
    pvault_core::paste::is_live_arrival(&pvault_core::paste::LiveArrival {
        via_nudge,
        seen_before,
        client_created_at,
        unlock_started_at,
        now,
    })
}

#[cfg(test)]
mod live_tests {
    use super::is_live;

    /// The binding passes the core rule through and fails closed on values that aren't times.
    #[test]
    fn paste_is_live_binding() {
        let unlock = 1_800_000_000_000.0;
        let now = unlock + 600_000.0;
        assert!(is_live(true, false, now - 1_000.0, unlock, now));
        assert!(!is_live(false, false, now - 1_000.0, unlock, now));
        assert!(!is_live(true, true, now - 1_000.0, unlock, now));
        assert!(!is_live(true, false, now - 120_001.0, unlock, now));
        assert!(!is_live(
            true,
            false,
            unlock - 30_001.0,
            unlock,
            unlock + 1_000.0
        ));
        assert!(is_live(
            true,
            false,
            unlock - 30_000.0,
            unlock,
            unlock + 1_000.0
        ));
        for bad in [f64::NAN, f64::INFINITY, -1.0, 1e300] {
            assert!(!is_live(true, false, bad, unlock, now));
            assert!(!is_live(true, false, now, bad, now));
            assert!(!is_live(true, false, now, unlock, bad));
        }
    }
}
