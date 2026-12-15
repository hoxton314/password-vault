//! The paste body: plaintext CBOR under the `PasteKey` (data-model.md §18.1).
//!
//! ```cddl
//! PasteBody = { v: uint, ? min_reader: uint, kind: "text" / "file", ? text: tstr, ? file: PasteFile,
//!               secret: bool, ? source: "typed" / "clipboard" / "clipboard_sync" / "share" / "page"
//!               / "item", ? page_url: tstr, ? title: tstr }
//! PasteFile = { name: tstr, mime: tstr, size: uint, chunk_size: uint, blob_hash: bstr .size 32,
//!               key: bstr .size 32, ? width: uint, ? height: uint }
//! ```
//!
//! Rules: the CBOR rules of data-model §1.1 (through the model's strict layer), the §1.2 versioning
//! rules (`v = 1`, `v = 0` refused, unknown keys kept at every map level, field limits checked on
//! decode only for `v ≤ 1`, writers always), exactly one of `text` / `file` matching `kind`, and the
//! payload limit. A body that breaks them is refused whole ("unreadable paste", never partially).
//!
//! `text` and `page_url` are kept byte for byte (data-model §18.1: NFC not applied). The title and
//! the file name are display text and NFC-normalised on write, as data-model §1.1 does for titles and
//! attachment names.

use ciborium::Value;

use super::file::FileKey;
use super::{
    MAX_BODY_PAYLOAD, MAX_FILE_NAME_CHARS, MAX_MIME_CHARS, MAX_PAGE_URL_BYTES, MAX_TITLE_CHARS,
    PasteError,
};
use crate::model::{
    Extra, Fields, MapW, ModelError, PartVersion, SCHEMA_VERSION, ZVal, check_duplicates,
    decode_value, encode_value, nfc,
};
use crate::secret::{SecretBytes, SecretString};

/// Where a paste came from (data-model §18.1). Unknown values are kept verbatim (§1.2 rule 2) and
/// mean nothing beyond "some source".
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PasteSource {
    /// Typed or pasted into a composer.
    Typed,
    /// "Send clipboard".
    Clipboard,
    /// Clipboard sync (paste.md §7).
    ClipboardSync,
    /// A platform share target.
    Share,
    /// "Send this page" (with `page_url`).
    Page,
    /// From a vault item.
    Item,
    /// A value this reader doesn't know, kept verbatim.
    Unknown(String),
}

impl PasteSource {
    /// The CBOR text value.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Typed => "typed",
            Self::Clipboard => "clipboard",
            Self::ClipboardSync => "clipboard_sync",
            Self::Share => "share",
            Self::Page => "page",
            Self::Item => "item",
            Self::Unknown(s) => s,
        }
    }

    /// Parses a CBOR text value; never fails.
    pub fn parse(s: String) -> Self {
        match s.as_str() {
            "typed" => Self::Typed,
            "clipboard" => Self::Clipboard,
            "clipboard_sync" => Self::ClipboardSync,
            "share" => Self::Share,
            "page" => Self::Page,
            "item" => Self::Item,
            _ => Self::Unknown(s),
        }
    }
}

/// A file or image paste's metadata and `FileKey` (data-model §18.1, crypto §23.4). `Debug` shows
/// sizes only.
#[derive(PartialEq)]
pub struct PasteFile {
    /// File name as sent (≤ 255 chars); reduce it to its last path component before saving.
    pub name: String,
    /// MIME type as sent (≤ 255 chars): a hint, never trusted (previews sniff the bytes).
    pub mime: String,
    /// Plaintext bytes.
    pub size: u64,
    /// STREAM chunk size, 65 536.
    pub chunk_size: u64,
    /// SHA-256 of the blob.
    pub blob_hash: [u8; 32],
    /// The `FileKey`.
    pub key: FileKey,
    /// Image width, informational.
    pub width: Option<u64>,
    /// Image height, informational.
    pub height: Option<u64>,
    /// Unknown keys.
    pub extra: Extra,
}

impl core::fmt::Debug for PasteFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasteFile")
            .field("size", &self.size)
            .field("chunk_size", &self.chunk_size)
            .finish_non_exhaustive()
    }
}

/// The content of a paste: text, or one file (images are files with an image MIME type).
#[derive(PartialEq)]
pub enum PasteContent {
    /// `kind = "text"`.
    Text(SecretString),
    /// `kind = "file"`.
    File(PasteFile),
}

impl core::fmt::Debug for PasteContent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Text(t) => f.debug_struct("Text").field("len", &t.len()).finish(),
            Self::File(file) => file.fmt(f),
        }
    }
}

/// A decoded paste body. Holds secrets: no `Clone`; `Debug` shows the kind, sizes and flags only.
#[derive(PartialEq)]
pub struct PasteBody {
    /// `v` / `min_reader`.
    pub version: PartVersion,
    /// Text or file.
    pub content: PasteContent,
    /// Secret (D72 P5): masked, 30 s clear, never previewed.
    pub secret: bool,
    /// Source.
    pub source: Option<PasteSource>,
    /// "Send this page": shown as text, opened only on click (≤ 8 KiB).
    pub page_url: Option<String>,
    /// Optional label (≤ 256 chars).
    pub title: Option<String>,
    /// Unknown top-level keys.
    pub extra: Extra,
}

impl core::fmt::Debug for PasteBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasteBody")
            .field("v", &self.version.v)
            .field("content", &self.content)
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

impl PasteBody {
    /// A new text body at the current schema version.
    pub fn text(text: SecretString, secret: bool) -> Self {
        Self {
            version: PartVersion::CURRENT,
            content: PasteContent::Text(text),
            secret,
            source: None,
            page_url: None,
            title: None,
            extra: Extra::default(),
        }
    }

    /// A new file body at the current schema version.
    pub fn file(file: PasteFile, secret: bool) -> Self {
        Self {
            content: PasteContent::File(file),
            ..Self::text(SecretString::from_str_copy(""), secret)
        }
    }

    /// The text, for a text paste.
    pub fn text_value(&self) -> Option<&str> {
        match &self.content {
            PasteContent::Text(t) => Some(t.expose_secret()),
            PasteContent::File(_) => None,
        }
    }

    /// The file, for a file paste.
    pub fn file_value(&self) -> Option<&PasteFile> {
        match &self.content {
            PasteContent::File(f) => Some(f),
            PasteContent::Text(_) => None,
        }
    }

    /// §1.2 rule 3: written for a newer reader (`min_reader` above [`SCHEMA_VERSION`]). Such a body
    /// still opens; it is never re-encoded.
    pub fn needs_newer_reader(&self) -> bool {
        self.version.needs_newer_reader()
    }
}

fn invalid(field: &'static str, reason: &'static str) -> ModelError {
    ModelError::InvalidValue { field, reason }
}

fn check_limits(
    title: Option<&str>,
    page_url: Option<&str>,
    file: Option<&PasteFile>,
) -> Result<(), ModelError> {
    if title.is_some_and(|t| t.chars().count() > MAX_TITLE_CHARS) {
        return Err(invalid("title", "longer than 256 characters"));
    }
    if page_url.is_some_and(|u| u.len() > MAX_PAGE_URL_BYTES) {
        return Err(invalid("page_url", "longer than 8 KiB"));
    }
    if let Some(f) = file {
        if f.name.chars().count() > MAX_FILE_NAME_CHARS {
            return Err(invalid("name", "longer than 255 characters"));
        }
        if f.mime.chars().count() > MAX_MIME_CHARS {
            return Err(invalid("mime", "longer than 255 characters"));
        }
    }
    Ok(())
}

impl PasteFile {
    fn read(z: ZVal) -> Result<Self, ModelError> {
        let mut f = z.fields()?;
        Ok(Self {
            name: f.req("name", ZVal::text)?,
            mime: f.req("mime", ZVal::text)?,
            size: f.req("size", ZVal::uint)?,
            chunk_size: f.req("chunk_size", ZVal::uint)?,
            blob_hash: f.req("blob_hash", ZVal::fixed::<32>)?,
            key: FileKey::from_secret(f.req("key", ZVal::secret_array::<32>)?),
            width: f.opt("width", ZVal::uint)?,
            height: f.opt("height", ZVal::uint)?,
            extra: f.finish(),
        })
    }

    fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put("name", Value::Text(nfc(&self.name)));
        w.put("mime", Value::Text(self.mime.clone()));
        w.put("size", Value::Integer(self.size.into()));
        w.put("chunk_size", Value::Integer(self.chunk_size.into()));
        w.put("blob_hash", Value::Bytes(self.blob_hash.to_vec()));
        w.put("key", Value::Bytes(self.key.expose_secret().to_vec()));
        w.put_opt("width", self.width.map(|n| Value::Integer(n.into())));
        w.put_opt("height", self.height.map(|n| Value::Integer(n.into())));
        w.finish(&self.extra)
    }
}

fn read_version(f: &mut Fields) -> Result<PartVersion, ModelError> {
    let v = f.req("v", ZVal::uint)?;
    if v == 0 {
        return Err(ModelError::UnsupportedVersion);
    }
    Ok(PartVersion {
        v,
        min_reader: f.opt("min_reader", ZVal::uint)?,
    })
}

/// Encodes a body to its CBOR payload: known fields in CDDL order, then the unknown keys. Refuses a
/// body that needs a newer reader (§1.2 rule 7), a broken field limit, and a payload over
/// [`MAX_BODY_PAYLOAD`].
pub fn encode_paste_body(body: &PasteBody) -> Result<SecretBytes, PasteError> {
    if body.version.v == 0 {
        return Err(ModelError::UnsupportedVersion.into());
    }
    if body.needs_newer_reader() {
        return Err(ModelError::ReadOnly.into());
    }
    check_limits(
        body.title.as_deref(),
        body.page_url.as_deref(),
        body.file_value(),
    )?;
    let mut w = MapW::new();
    w.put("v", Value::Integer(body.version.v.into()));
    w.put_opt(
        "min_reader",
        body.version.min_reader.map(|n| Value::Integer(n.into())),
    );
    match &body.content {
        PasteContent::Text(t) => {
            w.put("kind", Value::Text("text".to_owned()));
            w.put("text", Value::Text(t.expose_secret().to_owned()));
        }
        PasteContent::File(file) => {
            w.put("kind", Value::Text("file".to_owned()));
            w.put("file", file.value());
        }
    }
    w.put("secret", Value::Bool(body.secret));
    w.put_opt(
        "source",
        body.source
            .as_ref()
            .map(|s| Value::Text(s.as_str().to_owned())),
    );
    w.put_opt(
        "page_url",
        body.page_url.as_ref().map(|u| Value::Text(u.clone())),
    );
    w.put_opt("title", body.title.as_deref().map(|t| Value::Text(nfc(t))));
    let value = ZVal::new(w.finish(&body.extra), "payload");
    check_duplicates(&value.0)?;
    let out = SecretBytes::from_vec(encode_value(&value.0)?);
    if out.len() > MAX_BODY_PAYLOAD {
        return Err(PasteError::BodyTooLarge);
    }
    Ok(out)
}

/// Decodes a body payload with every data-model §18.1 rule. Never panics on any input.
pub fn decode_paste_body(payload: &[u8]) -> Result<PasteBody, PasteError> {
    if payload.len() > MAX_BODY_PAYLOAD {
        return Err(PasteError::BodyTooLarge);
    }
    let mut f = decode_value(payload)?.fields()?;
    let version = read_version(&mut f)?;
    let strict = version.v <= SCHEMA_VERSION;
    let kind = f.req("kind", ZVal::text)?;
    let text = f.opt("text", ZVal::secret_text)?;
    let file = f.opt("file", PasteFile::read)?;
    let content = match (kind.as_str(), text, file) {
        ("text", Some(t), None) => PasteContent::Text(t),
        ("file", None, Some(file)) => PasteContent::File(file),
        ("text" | "file", _, _) => {
            return Err(invalid("kind", "exactly one of text / file must match kind").into());
        }
        _ => return Err(invalid("kind", "unknown kind").into()),
    };
    let secret = f.req("secret", ZVal::boolean)?;
    let source = f.opt("source", |z| z.text().map(PasteSource::parse))?;
    let page_url = f.opt("page_url", ZVal::text)?;
    let title = f.opt("title", ZVal::text)?;
    let body = PasteBody {
        version,
        content,
        secret,
        source,
        page_url,
        title,
        extra: f.finish(),
    };
    if strict {
        check_limits(
            body.title.as_deref(),
            body.page_url.as_deref(),
            body.file_value(),
        )?;
    }
    Ok(body)
}
