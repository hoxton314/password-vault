//! CSV importers into the rotation queue (rotation-agent.md §1, D12, D38).
//!
//! Understood are the plaintext CSV exports of Microsoft Edge / Chromium (§1.2), Apple Passwords (§1.3),
//! Bitwarden, 1Password 8, KeePassXC, KeePass 2 and Firefox (§1.3a, D117). Import runs in a native app
//! only (D38): the app reads the file through its file dialog and hands the bytes straight to this
//! module.
//!
//! The flow, in two pure steps; nothing here encrypts, uploads or writes anything:
//!
//! 1. [`parse_csv`] takes the raw file as [`SecretBytes`] and returns a [`ParsedCsv`] (§1.4: BOM,
//!    UTF-8 only unless the user picked [`TextEncoding::Windows1250`], CR / LF / CRLF, RFC 4180
//!    quoting (KeePass 2: its own backslash escapes), the 20 MiB and 50 000-row limits, format
//!    detection by header set).
//! 2. [`build_plan`] maps the rows to login items and applies §1.5's dedup and conflict rules against
//!    the logins already in the vault ([`VaultLogin`]). The result is an [`ImportPlan`]: plain data
//!    the preview screen shows (counts, per row host / username / "password present") and the user
//!    edits (a [`ConflictResolution`] per conflict, or [`ImportPlan::resolve_all_conflicts`]).
//!
//! The client then turns the plan into commits (api.md §5.6): [`PlannedLogin::to_new_item`] builds the
//! two parts of a new login (every one queued with reason `imported`, D12), and
//! [`PlanEntry::apply_to_existing`] applies a duplicate or conflict to a decrypted vault item.
//!
//! # Secrets
//!
//! - The file is taken as [`SecretBytes`] and dropped (wiped) by [`parse_csv`]. The CSV tokenizer
//!   (`csv-core`, the engine of the `csv` crate) reads from that buffer in place and writes each field
//!   into a zeroizing buffer of the file's size, so no growth reallocation leaves a copy behind. Every
//!   cell is held in a zeroizing type until it becomes a field of the plan.
//! - Passwords, notes and OTP URIs are [`SecretString`]s from the cell onwards. Titles, URLs and
//!   usernames end up as plain `String`s, as the model stores them (data-model.md §2.4).
//! - Errors ([`ImportError`]) and flags carry a row number and a [`Column`], never a cell value.
//! - Passwords are compared with a constant-time equality (§1.5). To group them without a quadratic
//!   number of comparisons, each is first bucketed by HMAC-SHA256 under a random key drawn for this
//!   plan only, and every bucket match is confirmed with the constant-time compare.
//!
//! # Row numbers
//!
//! A row number is the CSV record number with the header as row 1, which is the row a spreadsheet
//! shows. Blank lines are skipped and not counted; a record with a quoted multi-line field is one row.

// SPEC-DEVIATION: rotation-agent.md §1.1 names "the `csv` crate, RFC 4180 mode". This module uses
// `csv-core`, the `csv` crate's own parser engine (same project, same licence). The `csv` crate's
// `Reader` copies the input through an internal `BufReader` and `ByteRecord` buffers that can't be
// wiped; `csv-core` reads from our buffer and writes into ours, so every intermediate copy is zeroized
// (§1.1: "the core must zeroize its copy of the bytes").

mod apply;
mod cp1250;
mod formats;
pub mod migration;
mod plan;
mod reader;

use crate::secret::SecretBytes;
#[cfg(doc)]
use crate::secret::SecretString;

pub use apply::ApplyError;
pub use plan::{
    ConflictResolution, EXTRA_OTP_LABEL, FlagKind, HiddenOtp, ImportPlan, ImportedField,
    NOTES_SEPARATOR, NotImported, NotImportedReason, PlanCounts, PlanEntry, PlannedLogin, RowFlag,
    UNPARSED_OTP_LABEL, UNTITLED, VaultLogin, build_plan,
};
pub use reader::ParsedCsv;

/// Largest file accepted, in bytes (rotation-agent.md §1.4: 20 MiB, BOM included).
pub const MAX_FILE_BYTES: usize = 20 * 1024 * 1024;
/// Most data rows accepted, header not counted (rotation-agent.md §1.4).
pub const MAX_ROWS: usize = 50_000;

/// Longest username cell, in bytes. A longer one makes the row [`NotImportedReason::CellTooLarge`],
/// so the item's overview stays far below its 64 KiB limit (data-model.md §5.4).
pub const MAX_USERNAME_BYTES: usize = 4 * 1024;
/// Longest password cell, in bytes (details limit 1 MiB, data-model.md §5.4).
pub const MAX_PASSWORD_BYTES: usize = 64 * 1024;
/// Longest notes cell, in bytes.
pub const MAX_NOTES_BYTES: usize = 256 * 1024;
/// Longest `OTPAuth` cell, in bytes.
pub const MAX_OTP_BYTES: usize = 64 * 1024;
/// Longest Bitwarden `fields` cell (custom fields), in bytes.
pub const MAX_FIELDS_BYTES: usize = 256 * 1024;
/// Most imported custom fields one item gets. A `fields` cell with more lines keeps the rest in the
/// last field; fields of merged rows past it are dropped and flagged [`FlagKind::FieldsDropped`].
pub const MAX_FIELDS_PER_ITEM: usize = 256;
/// Most notes and custom-field text one item collects from merged rows; further notes and fields are
/// dropped and flagged [`FlagKind::NotesTruncated`] / [`FlagKind::FieldsDropped`].
pub const MAX_MERGED_NOTES_BYTES: usize = 768 * 1024;
/// Most bytes of extra OTP URIs (kept as hidden custom fields) one item collects from merged rows;
/// beyond that they are dropped and flagged [`FlagKind::OtpConflict`].
pub const MAX_HIDDEN_OTP_BYTES: usize = 128 * 1024;
/// Most URL entries on one item. Past it, rows on different hosts stay separate items (§1.5), and
/// further URIs of one row (Bitwarden) are left out and flagged [`FlagKind::UrlsDropped`].
pub const MAX_URLS_PER_ITEM: usize = 64;
/// Most bytes of URL values on one item, as for [`MAX_URLS_PER_ITEM`].
pub const MAX_URL_BYTES_PER_ITEM: usize = 32 * 1024;
/// Most cells a [`ImportError::NotUtf8`] lists.
pub const MAX_REPORTED_CELLS: usize = 100;

/// Which export a file is (rotation-agent.md §1.2–§1.3a), detected from its header row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImportFormat {
    /// Microsoft Edge (Chromium): `name,url,username,password[,note]`.
    Edge,
    /// Apple Passwords / Safari: `Title,URL,Username,Password,Notes,OTPAuth`.
    Apple,
    /// Bitwarden: `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,…`.
    Bitwarden,
    /// 1Password 8: `Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes`.
    OnePassword,
    /// KeePassXC: `Group,Title,Username,Password,URL,Notes,TOTP,…`.
    KeePassXc,
    /// KeePass 2, "KeePass CSV (1.x)": `Account,Login Name,Password,Web Site,Comments`.
    KeePass2,
    /// Firefox: `url,username,password,httpRealm,formActionOrigin,guid,…`.
    Firefox,
}

impl ImportFormat {
    /// The model's `source.kind` value (data-model.md §2.4).
    pub fn source_kind(self) -> crate::model::SourceKind {
        use crate::model::SourceKind;
        match self {
            Self::Edge => SourceKind::Edge,
            Self::Apple => SourceKind::Apple,
            Self::Bitwarden => SourceKind::Bitwarden,
            Self::OnePassword => SourceKind::OnePassword,
            Self::KeePassXc | Self::KeePass2 => SourceKind::KeePass,
            Self::Firefox => SourceKind::Firefox,
        }
    }

    /// The program's name, for people.
    pub fn name(self) -> &'static str {
        match self {
            Self::Edge => "Microsoft Edge",
            Self::Apple => "Apple Passwords",
            Self::Bitwarden => "Bitwarden",
            Self::OnePassword => "1Password",
            Self::KeePassXc => "KeePassXC",
            Self::KeePass2 => "KeePass 2",
            Self::Firefox => "Firefox",
        }
    }
}

/// How the file's bytes are decoded (rotation-agent.md §1.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TextEncoding {
    /// UTF-8, with or without a BOM. Bytes that aren't UTF-8 stop the import with
    /// [`ImportError::NotUtf8`].
    #[default]
    Utf8,
    /// Windows-1250 (Central European), only when the user picked "decode as Windows-1250" after a
    /// [`ImportError::NotUtf8`]. Every byte decodes (WHATWG `windows-1250`), so the user checks the
    /// preview of the affected rows. Never chosen silently.
    Windows1250,
}

/// A column, for errors and flags. Never carries a cell value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Column {
    /// A column the format defines, by its header as the spec writes it (`"password"`, `"OTPAuth"`).
    Named(&'static str),
    /// Any other column, by 0-based position (before the format is known, or an unknown column).
    Index(usize),
}

impl core::fmt::Display for Column {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Named(n) => write!(f, "column {n:?}"),
            Self::Index(i) => write!(f, "column {}", i + 1),
        }
    }
}

/// One cell, by row number (header = 1) and column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CellRef {
    /// Row number, header = 1.
    pub row: u32,
    /// The column.
    pub column: Column,
}

/// Why a file was refused. Carries row numbers and columns, never a cell value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ImportError {
    /// Over [`MAX_FILE_BYTES`].
    #[error("file is larger than 20 MiB")]
    TooLarge,
    /// Over [`MAX_ROWS`] data rows.
    #[error("file has more than 50000 rows")]
    TooManyRows,
    /// No header row: the file is empty, or only a BOM and blank lines.
    #[error("file is empty")]
    NoHeader,
    /// The header row is no format's column set, or fits two (§1.4 "unknown format"). Carries only the
    /// number of columns: a file without a header would otherwise echo a data row.
    #[error(
        "unknown format ({columns} columns): not a CSV export of Microsoft Edge or Chrome, Apple \
         Passwords, Bitwarden, 1Password, KeePassXC, KeePass 2 or Firefox"
    )]
    UnknownFormat {
        /// Number of header cells.
        columns: usize,
    },
    /// A column of the detected format appears twice in the header.
    #[error("{column} appears twice in the header")]
    DuplicateColumn {
        /// The repeated column.
        column: Column,
    },
    /// Some cells are not UTF-8 (§1.4). The UI says so and offers [`TextEncoding::Windows1250`] with a
    /// preview of these rows' titles. At most [`MAX_REPORTED_CELLS`] are listed.
    #[error("file is not UTF-8 ({} cells listed)", cells.len())]
    NotUtf8 {
        /// The first offending cells, in file order.
        cells: Vec<CellRef>,
        /// More cells than listed are affected.
        more: bool,
    },
    /// A row has a different number of cells from the header (often a truncated file).
    #[error("row {row} has {found} cells, the header has {expected}")]
    FieldCount {
        /// Row number.
        row: u32,
        /// Cells in the header.
        expected: usize,
        /// Cells in the row.
        found: usize,
    },
    /// The file ends inside a quoted cell (a truncated file).
    #[error("row {row}: {column} is cut off (file ends inside quotes)")]
    UnterminatedQuote {
        /// Row number.
        row: u32,
        /// The cell's column.
        column: Column,
    },
}

impl ImportError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "import_too_large",
            Self::TooManyRows => "import_too_many_rows",
            Self::NoHeader => "import_no_header",
            Self::UnknownFormat { .. } => "import_unknown_format",
            Self::DuplicateColumn { .. } => "import_duplicate_column",
            Self::NotUtf8 { .. } => "import_not_utf8",
            Self::FieldCount { .. } => "import_field_count",
            Self::UnterminatedQuote { .. } => "import_unterminated_quote",
        }
    }
}

/// Parses a CSV export of any [`ImportFormat`] (rotation-agent.md §1.2–§1.4). Takes ownership of the
/// file bytes and wipes them before returning.
pub fn parse_csv(file: SecretBytes, encoding: TextEncoding) -> Result<ParsedCsv, ImportError> {
    reader::parse(file, encoding)
}
