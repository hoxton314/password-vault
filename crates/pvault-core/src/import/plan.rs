//! Mapping, dedup and conflicts (rotation-agent.md §1.5): rows → an [`ImportPlan`].

use std::collections::HashMap;

use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use super::formats::{FormatSpec, Role};
use super::reader::{ParsedCsv, Row};
use super::{
    Column, ImportFormat, MAX_FIELDS_BYTES, MAX_FIELDS_PER_ITEM, MAX_HIDDEN_OTP_BYTES,
    MAX_MERGED_NOTES_BYTES, MAX_NOTES_BYTES, MAX_OTP_BYTES, MAX_PASSWORD_BYTES,
    MAX_URL_BYTES_PER_ITEM, MAX_URLS_PER_ITEM, MAX_USERNAME_BYTES,
};
use crate::encoding::{Encoder, ItemId};
use crate::matcher;
use crate::model::{MAX_HISTORY, MAX_TAG_CHARS, MAX_TAGS, MAX_TITLE_CHARS, UrlEntry, casefold_tag};
use crate::otp::{
    Digits, OtpAlgorithm, OtpConfig, OtpKind, Period, parse_base32_secret, parse_otpauth_uri,
};
use crate::rng::{RngError, SecureRng};
use crate::secret::{SecretKey, SecretString};

/// Label of the hidden custom field that keeps an `OTPAuth` value the TOTP parser refused
/// (rotation-agent.md §1.3: "marked 'unparsed OTP'").
pub const UNPARSED_OTP_LABEL: &str = "unparsed OTP";
/// Label of the hidden custom field that keeps a second, different OTP seed of merged rows (an item
/// holds one OTP).
pub const EXTRA_OTP_LABEL: &str = "other OTP from import";
/// Title of a row with neither a URL nor a title (§1.5).
pub const UNTITLED: &str = "Untitled";
/// Separator between notes of merged rows (§1.5: "union the notes, separated, deduplicated").
pub const NOTES_SEPARATOR: &str = "\n\n---\n\n";

// ---------------------------------------------------------------------------------------------------
// Public plan types

/// A login already in the vault, as the importer needs it for §1.5's "same key exists in the vault"
/// rows. The caller passes the decrypted logins of the target vault (not trashed ones).
#[derive(Clone, Copy, Debug)]
pub struct VaultLogin<'a> {
    /// The item.
    pub id: ItemId,
    /// Its title (the dedup key of an item without a usable URL).
    pub title: &'a str,
    /// Its URL entries.
    pub urls: &'a [UrlEntry],
    /// Its username.
    pub username: Option<&'a str>,
    /// Its password.
    pub password: Option<&'a SecretString>,
}

/// What the user decided for a row whose key exists in the vault with a different password (§1.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Keep the vault's password; the imported one goes to the item's history (`imported_conflict`).
    #[default]
    KeepVault,
    /// Use the imported password; the vault's goes to history (`imported_conflict`).
    Replace,
    /// Import the row as a separate item; the vault item is left as it is (but queued).
    KeepBoth,
}

/// Something about a row the preview must show (§1.5 "flagged").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FlagKind {
    /// Neither a URL nor a title: imported as "Untitled".
    Untitled,
    /// The URL isn't a valid http(s) URL or Android app: imported with no URL, so never autofilled.
    InvalidUrl,
    /// An `android://` or `androidapp://` URL: imported as an Android app entry with no pinned signing certificate (the
    /// export's hash is not the SHA-256 the matcher pins), so it needs a deliberate pin before use
    /// (url-matching.md §5).
    AndroidAppUnpinned,
    /// The one-time-code value didn't parse (or is Steam's); it is kept in a hidden custom field "unparsed OTP" (§1.3).
    UnparsedOtp,
    /// Merged rows had different OTP seeds; the first is the item's OTP, the others hidden fields.
    OtpConflict,
    /// An OTP value was dropped: the item already held [`MAX_HIDDEN_OTP_BYTES`] of extra OTP fields.
    OtpDropped,
    /// The title was longer than 256 characters and was cut.
    TitleTruncated,
    /// The row's note was dropped: merged notes reached [`MAX_MERGED_NOTES_BYTES`].
    NotesTruncated,
    /// The URL had userinfo (`user:password@`), which was removed: the stored URL entry (part of the
    /// overview, which is shown and searched) keeps only scheme, host, port, path, query and fragment.
    /// The preview should say so: a password in that position was in the export too.
    UrlUserinfoRemoved,
    /// URLs were left out: the item reached [`MAX_URLS_PER_ITEM`] or [`MAX_URL_BYTES_PER_ITEM`].
    UrlsDropped,
    /// A tag was cut to 64 characters, or left out because the item had 32 (data-model.md §4.3).
    TagsCut,
    /// Custom fields of a merged row were dropped: the item reached [`MAX_FIELDS_PER_ITEM`] or
    /// [`MAX_MERGED_NOTES_BYTES`].
    FieldsDropped,
    /// Another row has the same site and username and a newer password (§1.5, sources with dates):
    /// this row's password goes to the item's history.
    OlderPassword,
}

/// A flag on one source row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RowFlag {
    /// Row number, header = 1.
    pub row: u32,
    /// What.
    pub kind: FlagKind,
}

/// A hidden custom field the importer adds (the value is an OTP URI, so a secret).
#[derive(Debug)]
pub struct HiddenOtp {
    /// [`UNPARSED_OTP_LABEL`] or [`EXTRA_OTP_LABEL`].
    pub label: &'static str,
    /// The `OTPAuth` cell, trimmed.
    pub value: SecretString,
}

/// A custom field of the export (Bitwarden `fields`), stored as a **hidden** one: the export doesn't
/// say which were hidden (§1.3a).
#[derive(Debug)]
pub struct ImportedField {
    /// The field's name; may be empty.
    pub label: String,
    /// The value, as in the file.
    pub value: SecretString,
}

/// One login the import would create or merge into the vault: one row, or several merged (§1.5).
#[derive(Debug)]
pub struct PlannedLogin {
    /// Which export.
    pub format: ImportFormat,
    /// Source rows, in file order (header = 1).
    pub rows: Vec<u32>,
    /// The file's title (Apple: without a trailing ` (username)`), else the host, else [`UNTITLED`].
    /// NFC, at most 256 characters.
    pub title: String,
    /// URL entries, `host` mode (D7), values as in the file (a Bitwarden URI without a scheme gets
    /// `https://`): every URI of the first row, and one per further site of merged rows. Android apps
    /// give an unpinned Android app entry.
    pub urls: Vec<UrlEntry>,
    /// Username as in the file (not trimmed); `None` if empty.
    pub username: Option<String>,
    /// The password.
    pub password: SecretString,
    /// Older passwords of the same login in the file, newest first ([`FlagKind::OlderPassword`]): they
    /// go to the item's history. At most [`MAX_HISTORY`].
    pub older_passwords: Vec<SecretString>,
    /// Notes of all merged rows (line endings LF, trimmed, NFC, deduplicated, separated by
    /// [`NOTES_SEPARATOR`]).
    pub notes: Option<SecretString>,
    /// The item's OTP: the first `OTPAuth` value that parsed.
    pub otp: Option<OtpConfig>,
    /// The `OTPAuth` text `otp` came from (needed when merging into a vault item that has another OTP).
    pub otp_uri: Option<SecretString>,
    /// Hidden custom fields: unparsed OTP values and further OTP seeds.
    pub hidden_otps: Vec<HiddenOtp>,
    /// The export's custom fields (Bitwarden), unique by name and value.
    pub fields: Vec<ImportedField>,
    /// Tags: 1Password `Tags`, KeePassXC `Group`. Valid as stored (data-model.md §4.3).
    pub tags: Vec<String>,
    /// Archived in the source (1Password): a new item is created archived. With merged rows, only
    /// when every row was archived.
    pub archived: bool,
    /// Flags, by row.
    pub flags: Vec<RowFlag>,
    /// Set when another planned login has the same key (host, username) with a different password:
    /// "conflict in export" (§1.5). Logins with the same group id are the conflicting ones.
    pub export_conflict_group: Option<u32>,
    /// Set when other planned logins have the same username and password on another registrable
    /// domain: a reuse group (§1.5), shared with the health report.
    pub reuse_group: Option<u32>,
}

impl PlannedLogin {
    /// The TOTP seed was in the plaintext file: re-enrol 2FA after rotating (§2.7).
    pub fn totp_seed_exposed(&self) -> bool {
        self.otp.is_some() || !self.hidden_otps.is_empty()
    }

    /// Notes or custom fields were in the plaintext file: review them (§2.7).
    pub fn notes_review(&self) -> bool {
        self.notes.is_some() || !self.fields.is_empty()
    }
}

/// One outcome of the plan (§1.5).
#[derive(Debug)]
pub enum PlanEntry {
    /// A new item.
    New(PlannedLogin),
    /// The key exists in the vault with the same password: skipped as a duplicate; the vault item is
    /// still queued for rotation (and gets the import's notes, OTP and missing URLs, see
    /// [`PlanEntry::apply_to_existing`]).
    Duplicate {
        /// The vault item.
        vault_item: ItemId,
        /// What the file had.
        incoming: PlannedLogin,
    },
    /// The key exists in the vault with a different password: the user decides.
    Conflict {
        /// The vault item (the first match, in the order the vault logins were given).
        vault_item: ItemId,
        /// What the file had.
        incoming: PlannedLogin,
        /// The user's choice; [`ConflictResolution::KeepVault`] until changed.
        resolution: ConflictResolution,
        /// With [`ConflictResolution::KeepVault`] only: also add the file's URLs for sites the vault
        /// item lacks. `false` until the user ticks it in the preview: those URLs came with a
        /// different password, so adding them silently would let the vault's password be offered on
        /// sites it may never have been used on (security review 2026-11-12). [`Replace`] always
        /// adds them (the file's credential becomes the item's); [`KeepBoth`] never touches the vault
        /// item. Set in bulk with [`ImportPlan::set_conflict_url_merge`].
        ///
        /// [`Replace`]: ConflictResolution::Replace
        /// [`KeepBoth`]: ConflictResolution::KeepBoth
        add_urls: bool,
    },
}

/// Why a row is not imported as a login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotImportedReason {
    /// Empty password (Edge: "no password in export", likely passkey-only or federated sign-in;
    /// Apple: a row with no title and no URL either).
    NoPassword,
    /// A row (any format but Edge) with an empty password and a title or URL: "passkey or no password
    /// — re-create the passkey in Password Vault" (§1.3).
    PasskeyOrNoPassword,
    /// Not a login: a Bitwarden note, card or identity (§1.3a: logins only).
    NotALogin,
    /// In KeePassXC's recycle bin (§1.3a).
    InRecycleBin,
    /// Firefox's own account entry, `chrome://FirefoxAccounts` (§1.3a).
    BrowserInternal,
    /// A cell is over its limit ([`MAX_USERNAME_BYTES`], [`MAX_PASSWORD_BYTES`],
    /// [`MAX_NOTES_BYTES`], [`MAX_OTP_BYTES`], [`MAX_FIELDS_BYTES`]).
    CellTooLarge {
        /// The cell's column.
        column: Column,
    },
}

/// A row that is listed in the result instead of imported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotImported {
    /// Row number, header = 1.
    pub row: u32,
    /// Why.
    pub reason: NotImportedReason,
    /// The row had an `OTPAuth` value, which is not imported either (the UI should say so).
    pub had_otp: bool,
    /// The row had a note, which is not imported either.
    pub had_notes: bool,
    /// The row had custom fields, which are not imported either.
    pub had_fields: bool,
}

/// Counts per outcome, for the preview (§1.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlanCounts {
    /// Data rows in the file.
    pub rows: usize,
    /// New items (including conflicts resolved as [`ConflictResolution::KeepBoth`]).
    pub new_items: usize,
    /// Rows folded into another row's item (same key and password, or same registrable domain).
    pub merged_rows: usize,
    /// Duplicates of vault items.
    pub duplicates: usize,
    /// Conflicts with vault items.
    pub conflicts: usize,
    /// Rows not imported.
    pub not_imported: usize,
    /// Planned logins with at least one flag.
    pub flagged: usize,
    /// Planned logins in a "conflict in export" group.
    pub export_conflicts: usize,
    /// Reuse groups.
    pub reuse_groups: usize,
}

/// The import plan (§1.5): plain data; nothing is encrypted or written until the client commits it.
#[derive(Debug)]
pub struct ImportPlan {
    /// Which export.
    pub format: ImportFormat,
    /// Data rows in the file.
    pub rows: usize,
    /// Outcomes, in the order of each one's first row.
    pub entries: Vec<PlanEntry>,
    /// Rows not imported, in file order.
    pub not_imported: Vec<NotImported>,
    /// Columns that aren't imported, reported and ignored (§1.4).
    pub extra_columns: Vec<String>,
}

impl ImportPlan {
    /// Counts per outcome.
    pub fn counts(&self) -> PlanCounts {
        let mut c = PlanCounts {
            rows: self.rows,
            not_imported: self.not_imported.len(),
            ..PlanCounts::default()
        };
        let mut reuse = std::collections::BTreeSet::new();
        for e in &self.entries {
            let p = e.incoming();
            c.merged_rows += p.rows.len().saturating_sub(1);
            c.flagged += usize::from(!p.flags.is_empty());
            c.export_conflicts += usize::from(p.export_conflict_group.is_some());
            if let Some(g) = p.reuse_group {
                reuse.insert(g);
            }
            match e {
                PlanEntry::New(_) => c.new_items += 1,
                PlanEntry::Duplicate { .. } => c.duplicates += 1,
                PlanEntry::Conflict { resolution, .. } => {
                    c.conflicts += 1;
                    c.new_items += usize::from(*resolution == ConflictResolution::KeepBoth);
                }
            }
        }
        c.reuse_groups = reuse.len();
        c
    }

    /// Sets every conflict's resolution at once ("in bulk", §1.5).
    pub fn resolve_all_conflicts(&mut self, resolution: ConflictResolution) {
        for e in &mut self.entries {
            if let PlanEntry::Conflict { resolution: r, .. } = e {
                *r = resolution;
            }
        }
    }

    /// Sets every conflict's [`add_urls`](PlanEntry::Conflict::add_urls) at once.
    pub fn set_conflict_url_merge(&mut self, add_urls: bool) {
        for e in &mut self.entries {
            if let PlanEntry::Conflict { add_urls: a, .. } = e {
                *a = add_urls;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// Keys (§1.5: identity key = (host as normalised by the core, username))

/// The site half of a dedup key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Site {
    /// Normalised host; with `:port` on port-strict hosts, where the matcher also compares ports.
    Web(String),
    /// Android package.
    Android(String),
    /// No usable URL: keyed by title instead.
    NoUrl(String),
}

/// A URL cell or stored entry, classified.
pub(super) enum ParsedUrl {
    Empty,
    Invalid,
    Web {
        site: String,
        host: String,
        reg: Option<String>,
    },
    Android {
        package: String,
    },
}

/// Classifies a URL value: `android://<hash>@<package>/` (Chromium's form for app credentials),
/// `androidapp://<package>` (Bitwarden's) or an http(s) URL normalised by the matcher (url-matching.md
/// §4; scheme-less values read as https).
pub(super) fn classify_url(raw: &str) -> ParsedUrl {
    let v = raw.trim();
    if v.is_empty() {
        return ParsedUrl::Empty;
    }
    let android = ["android://", "androidapp://"].into_iter().find_map(|p| {
        v.get(..p.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(p))
            .then(|| &v[p.len()..])
    });
    if let Some(rest) = android {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let package = authority.rsplit_once('@').map_or(authority, |(_, p)| p);
        return if matcher::is_valid_package(package) {
            ParsedUrl::Android {
                package: package.to_owned(),
            }
        } else {
            ParsedUrl::Invalid
        };
    }
    match matcher::normalise(v, true) {
        Ok(n) => {
            let host = n.host.to_string();
            let site = if matcher::classify(&n.host).port_strict {
                format!("{host}:{}", n.effective_port())
            } else {
                host.clone()
            };
            ParsedUrl::Web {
                site,
                reg: matcher::registrable_domain(&n.host),
                host,
            }
        }
        Err(_) => ParsedUrl::Invalid,
    }
}

/// The site of a stored URL entry, for matching vault items. Regex and unknown-mode entries and inert
/// raw entries have none.
pub(super) fn entry_site(e: &UrlEntry) -> Option<Site> {
    match e {
        UrlEntry::Web(w) if w.mode.is_known() && w.mode != crate::model::WebMode::Regex => {
            match classify_url(&w.value) {
                ParsedUrl::Web { site, .. } => Some(Site::Web(site)),
                _ => None,
            }
        }
        UrlEntry::AndroidApp(a) => Some(Site::Android(a.package.clone())),
        _ => None,
    }
}

/// The username half of a dedup key: trimmed; lower-cased only when it looks like an email address
/// (§1.5), case-sensitive otherwise.
pub(super) fn user_key(username: &str) -> String {
    let t = username.trim();
    let mut parts = t.split('@');
    let email = matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(l), Some(d), None) if !l.is_empty() && !d.is_empty()
    ) && !t.chars().any(char::is_whitespace);
    if email {
        t.to_lowercase()
    } else {
        t.to_owned()
    }
}

/// Line endings to LF, trimmed, NFC; sized up front (NFC grows text at most 3×), so no reallocation
/// leaves a copy.
pub(super) fn normalise_notes(s: &str) -> Zeroizing<String> {
    let t = s.trim();
    let mut lf = Zeroizing::new(String::with_capacity(t.len()));
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            lf.push('\n');
        } else {
            lf.push(c);
        }
    }
    let mut out = Zeroizing::new(String::with_capacity(lf.len().saturating_mul(3)));
    out.extend(lf.nfc());
    out
}

// ---------------------------------------------------------------------------------------------------
// Rows → protos → merged → entries

/// A planned login while it is being merged.
struct Proto {
    rows: Vec<u32>,
    title: String,
    /// Each site with its URL entry (none for a `NoUrl` site), never empty. One row's URIs may share a
    /// site (every URI is kept); merging adds only new sites.
    sites: Vec<(Site, Option<UrlEntry>)>,
    url_bytes: usize,
    /// Registrable domains of the web sites, unique.
    regs: Vec<String>,
    user: String,
    username: Option<String>,
    password: SecretString,
    /// When the password changed, as [`changed_at`] reads it: comparable within one file only.
    changed: Option<u64>,
    /// Firefox's realms (one empty entry elsewhere).
    realms: Vec<String>,
    older: Vec<SecretString>,
    digest: [u8; 32],
    notes: Vec<(u32, SecretString)>,
    notes_bytes: usize,
    fields: Vec<(u32, ImportedField)>,
    fields_bytes: usize,
    otps: Vec<(u32, SecretString)>,
    tags: Vec<String>,
    archived: bool,
    flags: Vec<RowFlag>,
}

impl Proto {
    fn same_password(&self, other: &Proto) -> bool {
        self.digest == other.digest && bool::from(self.password.ct_eq(&other.password))
    }

    /// Folds `other` (same key or same registrable domain, same password) into `self`.
    fn absorb(&mut self, other: Proto) {
        let row = other.rows[0];
        self.rows.extend(other.rows);
        for (site, url) in other.sites {
            if self.sites.iter().any(|(s, _)| *s == site) {
                continue;
            }
            self.add_site(row, site, url);
        }
        for reg in other.regs {
            if !self.regs.contains(&reg) {
                self.regs.push(reg);
            }
        }
        for (row, note) in other.notes {
            if self.notes.iter().any(|(_, n)| bool::from(n.ct_eq(&note))) {
                continue;
            }
            if self.notes_bytes + self.fields_bytes + note.len() > MAX_MERGED_NOTES_BYTES {
                self.flags.push(RowFlag {
                    row,
                    kind: FlagKind::NotesTruncated,
                });
                continue;
            }
            self.notes_bytes += note.len();
            self.notes.push((row, note));
        }
        for (row, field) in other.fields {
            if self
                .fields
                .iter()
                .any(|(_, f)| f.label == field.label && bool::from(f.value.ct_eq(&field.value)))
            {
                continue;
            }
            let len = field_len(&field);
            if self.fields.len() >= MAX_FIELDS_PER_ITEM
                || self.notes_bytes + self.fields_bytes + len > MAX_MERGED_NOTES_BYTES
            {
                self.flags.push(RowFlag {
                    row,
                    kind: FlagKind::FieldsDropped,
                });
                continue;
            }
            self.fields_bytes += len;
            self.fields.push((row, field));
        }
        for (row, otp) in other.otps {
            if !self.otps.iter().any(|(_, o)| bool::from(o.ct_eq(&otp))) {
                self.otps.push((row, otp));
            }
        }
        for tag in other.tags {
            add_tag(&mut self.tags, &tag, row, &mut self.flags);
        }
        self.changed = self.changed.zip(other.changed).map(|(a, b)| a.max(b));
        for realm in other.realms {
            if !self.realms.contains(&realm) {
                self.realms.push(realm);
            }
        }
        self.archived &= other.archived;
        self.flags.extend(other.flags);
    }

    /// Whether `older` is this login with an older password: every site and realm of it is this one's,
    /// so nothing is offered on a site this password was not saved for.
    fn supersedes(&self, older: &Proto) -> bool {
        self.user == older.user
            && matches!((self.changed, older.changed), (Some(a), Some(b)) if a > b)
            && older
                .sites
                .iter()
                .all(|(s, _)| self.sites.iter().any(|(x, _)| x == s))
            && older.realms.iter().all(|r| self.realms.contains(r))
            && self.older.len() + older.older.len() < MAX_HISTORY
    }

    /// Folds an older login into this one: its password to the history, the rest as for merged rows.
    fn absorb_older(&mut self, mut older: Proto) {
        let changed = self.changed;
        for &row in &older.rows {
            older.flags.push(RowFlag {
                row,
                kind: FlagKind::OlderPassword,
            });
        }
        let password = std::mem::replace(&mut older.password, SecretString::from_str_copy(""));
        for p in std::iter::once(password).chain(std::mem::take(&mut older.older)) {
            if !self.older.iter().any(|o| bool::from(o.ct_eq(&p))) {
                self.older.push(p);
            }
        }
        self.absorb(older);
        self.changed = changed;
    }

    /// Adds one URL of the proto's own row. Unusable ones were flagged by the caller.
    fn add_url(&mut self, row: u32, raw: String, parsed: ParsedUrl) {
        let (site, entry, reg) = match parsed {
            ParsedUrl::Web { site, reg, .. } => {
                let value = match matcher::strip_stored_userinfo(&raw) {
                    Some(stripped) => {
                        self.flags.push(RowFlag {
                            row,
                            kind: FlagKind::UrlUserinfoRemoved,
                        });
                        stripped
                    }
                    None => raw,
                };
                (Site::Web(site), UrlEntry::web(value), reg)
            }
            ParsedUrl::Android { package } => {
                self.flags.push(RowFlag {
                    row,
                    kind: FlagKind::AndroidAppUnpinned,
                });
                let entry = UrlEntry::AndroidApp(crate::model::AndroidAppEntry {
                    package: package.clone(),
                    cert_sha256: Vec::new(),
                    extra: crate::model::Extra::default(),
                });
                (Site::Android(package), entry, None)
            }
            ParsedUrl::Empty | ParsedUrl::Invalid => return,
        };
        if self.sites.iter().any(|(_, e)| e.as_ref() == Some(&entry)) {
            return;
        }
        let before = self.sites.len();
        self.add_site(row, site, Some(entry));
        if self.sites.len() > before
            && let Some(reg) = reg
            && !self.regs.contains(&reg)
        {
            self.regs.push(reg);
        }
    }

    /// Adds a site and its URL entry, or flags it when the item has no room for another URL.
    fn add_site(&mut self, row: u32, site: Site, url: Option<UrlEntry>) {
        let len = url.as_ref().map_or(0, url_len);
        if url.is_some()
            && !self.sites.is_empty()
            && (self.url_count() >= MAX_URLS_PER_ITEM
                || self.url_bytes + len > MAX_URL_BYTES_PER_ITEM)
        {
            self.flags.push(RowFlag {
                row,
                kind: FlagKind::UrlsDropped,
            });
            return;
        }
        self.url_bytes += len;
        self.sites.push((site, url));
    }

    fn url_count(&self) -> usize {
        self.sites.iter().filter(|(_, u)| u.is_some()).count()
    }
}

fn url_len(u: &UrlEntry) -> usize {
    match u {
        UrlEntry::Web(w) => w.value.len(),
        UrlEntry::AndroidApp(a) => a.package.len(),
        UrlEntry::Raw(_) => 0,
    }
}

fn field_len(f: &ImportedField) -> usize {
    f.label.len() + f.value.len()
}

/// Adds a tag as the model stores it (data-model.md §4.3): NFC, trimmed, no case-insensitive
/// duplicates, at most 64 characters and 32 tags (flagged when that changes something).
fn add_tag(tags: &mut Vec<String>, tag: &str, row: u32, flags: &mut Vec<RowFlag>) {
    let full: String = tag.trim().nfc().collect();
    let cut: String = full.chars().take(MAX_TAG_CHARS).collect();
    let cut = cut.trim_end().to_owned();
    if cut.is_empty() || tags.iter().any(|t| casefold_tag(t) == casefold_tag(&cut)) {
        return;
    }
    let full_list = tags.len() >= MAX_TAGS;
    if full_list || cut != full {
        flags.push(RowFlag {
            row,
            kind: FlagKind::TagsCut,
        });
    }
    if !full_list {
        tags.push(cut);
    }
}

/// Splits Bitwarden's `login_uri`, its URIs joined by commas: a comma separates only where a new
/// `scheme://` follows, so commas inside a URI survive (§1.3a).
fn split_uris(cell: &str) -> Vec<&str> {
    // Only up to the next comma (no scheme has one): the whole cell is read once.
    let starts_uri = |s: &str| {
        s.split(',')
            .next()
            .unwrap_or(s)
            .split_once("://")
            .is_some_and(|(scheme, _)| {
                scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            })
    };
    let mut out = Vec::new();
    let mut start = 0;
    for (i, _) in cell.match_indices(',') {
        if starts_uri(cell[i + 1..].trim_start()) {
            out.push(&cell[start..i]);
            start = i + 1;
        }
    }
    out.push(&cell[start..]);
    out.into_iter()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .collect()
}

/// Bitwarden's `fields`: one `name: value` per line, split at the first `: `. A line without one
/// continues the value above it (or, as the first line, is a value without a name), so nothing of the
/// cell is lost; the same goes for lines past [`MAX_FIELDS_PER_ITEM`].
fn parse_fields(cell: &str) -> Vec<ImportedField> {
    // Name, and the byte range of the value in the cell (continuation lines only extend it).
    let mut out: Vec<(&str, core::ops::Range<usize>)> = Vec::new();
    let mut start = 0;
    for line in cell.split_inclusive('\n') {
        let end = start + line.len();
        let text = line.trim_end_matches(['\r', '\n']);
        let pair = match text.split_once(": ") {
            Some((name, value)) => Some((name, value.len())),
            None => text.strip_suffix(':').map(|name| (name, 0)),
        };
        let room = out.len() < MAX_FIELDS_PER_ITEM;
        match (pair, out.last_mut()) {
            (Some((name, len)), _) if room => {
                let value_end = start + text.len();
                out.push((name, value_end - len..end));
            }
            (_, Some((_, value))) => value.end = end,
            (_, None) if text.trim().is_empty() => {}
            (_, None) => out.push(("", start..end)),
        }
        start = end;
    }
    out.into_iter()
        .map(|(name, value)| ImportedField {
            label: name.trim().nfc().collect(),
            value: SecretString::from_str_copy(cell[value].trim_end_matches(['\r', '\n'])),
        })
        .filter(|f| !(f.label.is_empty() && f.value.is_empty()))
        .collect()
}

/// The tags of a row (§1.3a): 1Password's list, or KeePassXC's group path without the root group.
fn row_tags(row: &Row, flags: &mut Vec<RowFlag>) -> Vec<String> {
    let mut tags = Vec::new();
    for t in row.tags.split([';', ',']) {
        add_tag(&mut tags, t, row.row, flags);
    }
    if let Some((_root, path)) = row.group.split_once('/') {
        add_tag(&mut tags, path, row.row, flags);
    }
    tags
}

/// A row that isn't a login to import, whatever it holds (§1.3a).
fn skipped_kind(row: &Row, format: ImportFormat) -> Option<NotImportedReason> {
    match format {
        ImportFormat::Bitwarden if !row.kind.trim().eq_ignore_ascii_case("login") => {
            Some(NotImportedReason::NotALogin)
        }
        ImportFormat::KeePassXc
            if row
                .group
                .split('/')
                .any(|p| p.trim().eq_ignore_ascii_case("Recycle Bin")) =>
        {
            Some(NotImportedReason::InRecycleBin)
        }
        ImportFormat::Firefox
            if row
                .url
                .trim()
                .trim_end_matches('/')
                .eq_ignore_ascii_case("chrome://FirefoxAccounts") =>
        {
            Some(NotImportedReason::BrowserInternal)
        }
        _ => None,
    }
}

/// A one-time-code cell: an `otpauth://` URI, or in a Bitwarden file a bare Base32 seed (SHA-1, 6
/// digits, 30 s; §1.3a). `None` = keep it as "unparsed OTP" (`steam://` too).
fn parse_otp(text: &str, format: ImportFormat) -> Option<OtpConfig> {
    if format != ImportFormat::Bitwarden || text.contains("://") {
        return parse_otpauth_uri(text).ok();
    }
    Some(OtpConfig {
        kind: OtpKind::Totp {
            period: Period::default(),
        },
        secret: parse_base32_secret(text).ok()?,
        algorithm: OtpAlgorithm::Sha1,
        digits: Digits::default(),
        issuer: None,
        label: None,
    })
}

fn digest(key: &SecretKey, password: &SecretString) -> [u8; 32] {
    let mut e = Encoder::hmac_sha256(key);
    e.var(password.expose_secret().as_bytes());
    // Only fails for a field over 4 GiB, which a 64 KiB password can't be; a zero digest would still
    // be correct (every match is confirmed with the constant-time compare), only slower.
    e.finish().unwrap_or([0; 32])
}

fn not_imported(row: &Row, reason: NotImportedReason) -> NotImported {
    NotImported {
        row: row.row,
        reason,
        had_otp: !row.otp_uri.expose_secret().trim().is_empty(),
        had_notes: !row.notes.expose_secret().trim().is_empty(),
        had_fields: !row.fields.expose_secret().trim().is_empty(),
    }
}

/// `scheme://host:port` of a URL that can't be stored (`ftp://`, Firefox's `moz-proxy://`), or its text
/// up to the path when it has no scheme. Never its user name, password, path or query.
fn url_place(raw: &str) -> String {
    let (scheme, rest) = match raw.trim().split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, raw.trim()),
    };
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority).trim();
    match scheme {
        _ if host.is_empty() => String::new(),
        Some(s) => format!("{s}://{host}"),
        None => host.to_owned(),
    }
}

/// Title rule (§1.3, §1.5): the file's title (Apple's without a trailing ` (username)`), else the host
/// (or package) of the first usable URL, else what `unusable` (a URL that isn't stored) points at, so
/// that the login can still be told apart, else "Untitled". NFC, cut to 256 characters.
fn title_for(
    row: &Row,
    format: ImportFormat,
    url: &ParsedUrl,
    unusable: Option<&str>,
    flags: &mut Vec<RowFlag>,
) -> String {
    let place = unusable.map(url_place).unwrap_or_default();
    let mut t = row.title.trim();
    if format == ImportFormat::Apple {
        let user = row.username.trim();
        if !user.is_empty()
            && let Some(stripped) = t
                .strip_suffix(')')
                .and_then(|x| x.strip_suffix(user))
                .and_then(|x| x.strip_suffix(" ("))
        {
            t = stripped.trim_end();
        }
    }
    let t = if !t.is_empty() {
        t
    } else {
        match url {
            ParsedUrl::Web { host, .. } => host.as_str(),
            ParsedUrl::Android { package } => package.as_str(),
            ParsedUrl::Empty | ParsedUrl::Invalid if !place.is_empty() => place.as_str(),
            ParsedUrl::Empty | ParsedUrl::Invalid => {
                flags.push(RowFlag {
                    row: row.row,
                    kind: FlagKind::Untitled,
                });
                UNTITLED
            }
        }
    };
    let nfc: String = t.nfc().collect();
    if nfc.chars().count() > MAX_TITLE_CHARS {
        flags.push(RowFlag {
            row: row.row,
            kind: FlagKind::TitleTruncated,
        });
        nfc.chars().take(MAX_TITLE_CHARS).collect()
    } else {
        nfc
    }
}

fn row_to_proto(row: Row, format: ImportFormat, key: &SecretKey) -> Result<Proto, NotImported> {
    if let Some(reason) = skipped_kind(&row, format) {
        return Err(not_imported(&row, reason));
    }
    if row.password.is_empty() {
        let reason = if format != ImportFormat::Edge
            && (!row.title.trim().is_empty() || !row.url.trim().is_empty())
        {
            NotImportedReason::PasskeyOrNoPassword
        } else {
            NotImportedReason::NoPassword
        };
        return Err(not_imported(&row, reason));
    }
    for (len, max, role) in [
        (row.username.len(), MAX_USERNAME_BYTES, Role::Username),
        (row.password.len(), MAX_PASSWORD_BYTES, Role::Password),
        (row.notes.len(), MAX_NOTES_BYTES, Role::Notes),
        (row.otp_uri.len(), MAX_OTP_BYTES, Role::Otp),
        (row.fields.len(), MAX_FIELDS_BYTES, Role::Fields),
    ] {
        if len > max {
            let column = FormatSpec::of(format).column(role);
            return Err(not_imported(
                &row,
                NotImportedReason::CellTooLarge { column },
            ));
        }
    }

    let mut flags = Vec::new();
    let raw_urls: Vec<String> = if format == ImportFormat::Bitwarden {
        split_uris(&row.url)
            .into_iter()
            .map(|u| {
                if u.contains("://") {
                    u.to_owned()
                } else {
                    format!("https://{u}")
                }
            })
            .collect()
    } else {
        vec![row.url.trim().to_owned()]
    };
    let urls: Vec<(String, ParsedUrl)> = raw_urls
        .into_iter()
        .map(|u| {
            let parsed = classify_url(&u);
            (u, parsed)
        })
        .collect();
    if urls.iter().any(|(_, u)| matches!(u, ParsedUrl::Invalid)) {
        flags.push(RowFlag {
            row: row.row,
            kind: FlagKind::InvalidUrl,
        });
    }
    let first_usable = urls
        .iter()
        .map(|(_, u)| u)
        .find(|u| matches!(u, ParsedUrl::Web { .. } | ParsedUrl::Android { .. }))
        .unwrap_or(&ParsedUrl::Empty);
    let unusable = urls
        .iter()
        .find(|(_, u)| matches!(u, ParsedUrl::Invalid))
        .map(|(raw, _)| raw.as_str());
    let title = title_for(&row, format, first_usable, unusable, &mut flags);
    let tags = row_tags(&row, &mut flags);

    let notes = normalise_notes(row.notes.expose_secret());
    let notes: Vec<(u32, SecretString)> = if notes.is_empty() {
        Vec::new()
    } else {
        vec![(row.row, SecretString::from_str_copy(&notes))]
    };
    let otp = row.otp_uri.expose_secret().trim();
    let otps = if otp.is_empty() {
        Vec::new()
    } else {
        vec![(row.row, SecretString::from_str_copy(otp))]
    };
    let fields: Vec<(u32, ImportedField)> = parse_fields(row.fields.expose_secret())
        .into_iter()
        .map(|f| (row.row, f))
        .collect();
    let username = (!row.username.is_empty()).then(|| row.username.as_str().to_owned());
    let mut proto = Proto {
        rows: vec![row.row],
        title,
        url_bytes: 0,
        sites: Vec::new(),
        regs: Vec::new(),
        user: user_key(&row.username),
        username,
        digest: digest(key, &row.password),
        notes_bytes: notes.iter().map(|(_, n)| n.len()).sum(),
        notes,
        fields_bytes: fields.iter().map(|(_, f)| field_len(f)).sum(),
        fields,
        otps,
        tags,
        archived: row.archived.trim().eq_ignore_ascii_case("true"),
        changed: changed_at(&row.changed, format),
        realms: vec![row.realm.trim().to_owned()],
        older: Vec::new(),
        flags,
        password: row.password,
    };
    for (raw, parsed) in urls {
        proto.add_url(row.row, raw, parsed);
    }
    if proto.sites.is_empty() {
        proto.sites.push((Site::NoUrl(proto.title.clone()), None));
    }
    Ok(proto)
}

/// When the row's password changed, as a number that orders rows of the same file: Firefox's
/// milliseconds, or KeePassXC's UTC time (`2026-01-02T03:04:05Z`) as `20260102030405`. `None` when the
/// cell is empty or anything else: the row then counts as undated.
fn changed_at(cell: &str, format: ImportFormat) -> Option<u64> {
    let t = cell.trim();
    let digits = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    match format {
        ImportFormat::Firefox => digits(t).filter(|&ms| ms > 0),
        ImportFormat::KeePassXc => {
            let b = t.as_bytes();
            let shape = b.len() == 20
                && b.iter().enumerate().all(|(i, c)| match i {
                    4 | 7 => *c == b'-',
                    10 => *c == b'T',
                    13 | 16 => *c == b':',
                    19 => *c == b'Z',
                    _ => c.is_ascii_digit(),
                });
            let only: String = t.chars().filter(char::is_ascii_digit).collect();
            shape.then(|| digits(&only)).flatten()
        }
        _ => None,
    }
}

/// §1.5, same key with different passwords in a source with dates: the newest login takes the older ones
/// into its history ([`Proto::supersedes`]). A key with an undated login, or with two equally new ones,
/// is left as it is (a conflict in the export). Folded protos become `None`.
fn fold_older(protos: &mut [Option<Proto>]) {
    let mut by_key: HashMap<(Site, String, String), Vec<usize>> = HashMap::new();
    for (i, p) in protos.iter().enumerate() {
        let Some(p) = p else { continue };
        let mut keys: Vec<(Site, String, String)> = p
            .sites
            .iter()
            .flat_map(|(s, _)| {
                p.realms
                    .iter()
                    .map(|r| (s.clone(), r.clone(), p.user.clone()))
            })
            .collect();
        keys.sort_unstable();
        keys.dedup();
        for k in keys {
            by_key.entry(k).or_default().push(i);
        }
    }
    let mut groups: Vec<Vec<usize>> = by_key.into_values().filter(|g| g.len() > 1).collect();
    groups.sort_unstable();
    for g in groups {
        // Folded through another key already?
        let mut dated: Vec<(u64, usize)> = Vec::with_capacity(g.len());
        let mut undated = false;
        for i in g {
            match protos[i].as_ref().map(|p| p.changed) {
                Some(Some(t)) => dated.push((t, i)),
                Some(None) => undated = true,
                None => {}
            }
        }
        dated.sort_unstable_by(|a, b| b.cmp(a));
        let [(newest, into), rest @ ..] = dated.as_slice() else {
            continue;
        };
        if undated || rest.first().is_none_or(|(t, _)| t == newest) {
            continue;
        }
        for (_, from) in rest {
            let ok =
                matches!((&protos[*into], &protos[*from]), (Some(q), Some(p)) if q.supersedes(p));
            if ok
                && let Some(p) = protos[*from].take()
                && let Some(q) = protos[*into].as_mut()
            {
                q.absorb_older(p);
            }
        }
    }
}

/// Minimal union-find over proto indices.
fn find(parent: &mut [usize], mut i: usize) -> usize {
    while parent[i] != i {
        parent[i] = parent[parent[i]];
        i = parent[i];
    }
    i
}

/// Merges protos that share one of their `keys` and the password, when `fits` allows it. A row with
/// several URLs has several keys, so it can join protos that were separate until then: all go into the
/// first. Protos merged away become `None`.
fn merge_pass<K: Eq + std::hash::Hash>(
    protos: &mut [Option<Proto>],
    keys: impl Fn(&Proto) -> Vec<K>,
    fits: impl Fn(&Proto, &Proto) -> bool,
) {
    let mut by_key: HashMap<K, Vec<usize>> = HashMap::new();
    for i in 0..protos.len() {
        let Some(p) = protos[i].as_ref() else {
            continue;
        };
        let mut candidates: Vec<usize> = keys(p)
            .iter()
            .filter_map(|k| by_key.get(k))
            .flatten()
            .copied()
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        // The first proto that takes row i, then every other one the two now share a key with.
        let mut target: Option<usize> = None;
        for j in candidates {
            let (into, from) = match target {
                None => (j, i),
                Some(t) => (t, j),
            };
            let ok = matches!((&protos[into], &protos[from]), (Some(q), Some(p))
                if q.same_password(p) && fits(q, p));
            if ok && let Some(p) = protos[from].take() {
                if let Some(q) = protos[into].as_mut() {
                    q.absorb(p);
                }
                target = Some(into);
            }
        }
        let at = target.unwrap_or(i);
        if let Some(p) = protos[at].as_ref() {
            for k in keys(p) {
                let list = by_key.entry(k).or_default();
                if !list.contains(&at) {
                    list.push(at);
                }
            }
        }
    }
}

/// Builds the import plan from a parsed file and the vault's current logins (rotation-agent.md §1.5).
///
/// Rules, in order:
///
/// 1. Each login row with a password becomes a login (the other rows are listed in
///    [`ImportPlan::not_imported`]). Key = (site, username): the site is the host the matcher
///    normalises the URL to (with the port on port-strict hosts, where `host` mode compares ports),
///    the Android package for an Android app, or the title when there is no usable URL. A Bitwarden
///    row with several URIs has a key for each.
/// 2. Same key and same password → one item (notes unioned, OTPs kept).
/// 3. Same username and password on hosts with the same registrable domain → one item with several
///    `host`-mode URLs (up to [`MAX_URLS_PER_ITEM`] / [`MAX_URL_BYTES_PER_ITEM`]).
/// 4. Same key, different password: with dates, the newest login keeps its password and takes the older
///    ones into its history ([`FlagKind::OlderPassword`]); otherwise separate items in one
///    `export_conflict_group`.
/// 5. Same username and password left on several items (different registrable domains, or no domain)
///    → one `reuse_group`.
/// 6. Against the vault: any key in common and the same password → [`PlanEntry::Duplicate`]; any key in
///    common, different password → [`PlanEntry::Conflict`]; else [`PlanEntry::New`].
///
/// Draws one 32-byte key from `rng` for password bucketing (module docs).
pub fn build_plan<R: SecureRng + ?Sized>(
    parsed: ParsedCsv,
    vault: &[VaultLogin<'_>],
    rng: &mut R,
) -> Result<ImportPlan, RngError> {
    let key = rng.secret_array::<32>()?;
    let ParsedCsv {
        format,
        rows,
        extra_columns,
    } = parsed;
    let row_count = rows.len();

    // 1. Rows → protos.
    let mut not_imported = Vec::new();
    let mut protos: Vec<Option<Proto>> = Vec::with_capacity(rows.len());
    for row in rows {
        match row_to_proto(row, format, &key) {
            Ok(p) => protos.push(Some(p)),
            Err(n) => not_imported.push(n),
        }
    }

    // 2. Same key, same password.
    merge_pass(
        &mut protos,
        |p| {
            p.sites
                .iter()
                .map(|(s, _)| (s.clone(), p.user.clone()))
                .collect()
        },
        |_, _| true,
    );

    // 3. Same username + password, same registrable domain.
    merge_pass(
        &mut protos,
        |p| {
            p.regs
                .iter()
                .map(|r| (r.clone(), p.user.clone(), p.digest))
                .collect()
        },
        |q, p| {
            q.url_count() + p.url_count() <= MAX_URLS_PER_ITEM
                && q.url_bytes + p.url_bytes <= MAX_URL_BYTES_PER_ITEM
        },
    );

    // 4. Same key, different password: older ones to the history, if the file has dates.
    fold_older(&mut protos);
    let mut protos: Vec<Proto> = protos.into_iter().flatten().collect();
    // Order by first row (an older login's row may come before the row that took it).
    protos.sort_by_key(|p| p.rows.iter().copied().min());

    // Conflict in export: protos that still share a key.
    let mut parent: Vec<usize> = (0..protos.len()).collect();
    let mut first_with_key: HashMap<(Site, String), usize> = HashMap::new();
    for (i, p) in protos.iter().enumerate() {
        for (s, _) in &p.sites {
            match first_with_key.get(&(s.clone(), p.user.clone())) {
                Some(&j) => {
                    let (a, b) = (find(&mut parent, i), find(&mut parent, j));
                    parent[a.max(b)] = a.min(b);
                }
                None => {
                    first_with_key.insert((s.clone(), p.user.clone()), i);
                }
            }
        }
    }
    let mut conflict_group = vec![None; protos.len()];
    let mut next = 0u32;
    let mut root_ids: HashMap<usize, u32> = HashMap::new();
    let roots: Vec<usize> = (0..protos.len()).map(|i| find(&mut parent, i)).collect();
    let mut sizes: HashMap<usize, usize> = HashMap::new();
    for r in &roots {
        *sizes.entry(*r).or_default() += 1;
    }
    for (i, r) in roots.iter().enumerate() {
        if sizes[r] > 1 {
            let id = *root_ids.entry(*r).or_insert_with(|| {
                next += 1;
                next
            });
            conflict_group[i] = Some(id);
        }
    }

    // 5. Reuse groups: same username + password on more than one item.
    let mut reuse_group = vec![None; protos.len()];
    let mut by_user_pw: HashMap<(String, [u8; 32]), Vec<usize>> = HashMap::new();
    for (i, p) in protos.iter().enumerate() {
        by_user_pw
            .entry((p.user.clone(), p.digest))
            .or_default()
            .push(i);
    }
    let mut buckets: Vec<Vec<usize>> = by_user_pw.into_values().collect();
    buckets.sort_by_key(|b| b[0]);
    let mut next = 0u32;
    for bucket in buckets {
        // Confirm with the constant-time compare; a digest collision splits the bucket.
        let mut rest = bucket;
        while let Some((&first, others)) = rest.split_first() {
            let (same, differ): (Vec<usize>, Vec<usize>) = others
                .iter()
                .partition(|&&j| protos[first].same_password(&protos[j]));
            if !same.is_empty() {
                next += 1;
                for i in std::iter::once(first).chain(same) {
                    reuse_group[i] = Some(next);
                }
            }
            rest = differ;
        }
    }

    // 6. Against the vault.
    let mut vault_keys: HashMap<(Site, String), Vec<usize>> = HashMap::new();
    for (vi, v) in vault.iter().enumerate() {
        let user = user_key(v.username.unwrap_or_default());
        let mut sites: Vec<Site> = v.urls.iter().filter_map(entry_site).collect();
        if sites.is_empty() {
            sites.push(Site::NoUrl(v.title.to_owned()));
        }
        for s in sites {
            let list = vault_keys.entry((s, user.clone())).or_default();
            if !list.contains(&vi) {
                list.push(vi);
            }
        }
    }

    let mut entries = Vec::with_capacity(protos.len());
    for (i, p) in protos.into_iter().enumerate() {
        let mut matched: Vec<usize> = p
            .sites
            .iter()
            .filter_map(|(s, _)| vault_keys.get(&(s.clone(), p.user.clone())))
            .flatten()
            .copied()
            .collect();
        matched.sort_unstable();
        matched.dedup();
        let same = matched.iter().copied().find(|&vi| {
            vault[vi]
                .password
                .is_some_and(|pw| bool::from(pw.ct_eq(&p.password)))
        });
        let planned = finish(p, format, conflict_group[i], reuse_group[i]);
        entries.push(match (same, matched.first()) {
            (Some(vi), _) => PlanEntry::Duplicate {
                vault_item: vault[vi].id,
                incoming: planned,
            },
            (None, Some(&vi)) => PlanEntry::Conflict {
                vault_item: vault[vi].id,
                incoming: planned,
                resolution: ConflictResolution::default(),
                add_urls: false,
            },
            (None, None) => PlanEntry::New(planned),
        });
    }

    Ok(ImportPlan {
        format,
        rows: row_count,
        entries,
        not_imported,
        extra_columns,
    })
}

/// Joins notes and parses OTPs.
fn finish(
    p: Proto,
    format: ImportFormat,
    export_conflict_group: Option<u32>,
    reuse_group: Option<u32>,
) -> PlannedLogin {
    let mut flags = p.flags;
    let notes = if p.notes.is_empty() {
        None
    } else {
        let len = p.notes.iter().map(|(_, n)| n.len()).sum::<usize>()
            + NOTES_SEPARATOR.len() * (p.notes.len() - 1);
        let mut joined = Zeroizing::new(String::with_capacity(len));
        for (k, (_, n)) in p.notes.iter().enumerate() {
            if k > 0 {
                joined.push_str(NOTES_SEPARATOR);
            }
            joined.push_str(n.expose_secret());
        }
        Some(SecretString::from_str_copy(&joined))
    };

    let mut otp: Option<OtpConfig> = None;
    let mut otp_uri = None;
    let mut hidden = Vec::new();
    let mut hidden_bytes = 0usize;
    for (row, uri) in p.otps {
        let label = match parse_otp(uri.expose_secret(), format) {
            Some(cfg) => match &otp {
                None => {
                    otp = Some(cfg);
                    otp_uri = Some(uri);
                    continue;
                }
                Some(first) if *first == cfg => continue,
                Some(_) => {
                    flags.push(RowFlag {
                        row,
                        kind: FlagKind::OtpConflict,
                    });
                    EXTRA_OTP_LABEL
                }
            },
            None => {
                flags.push(RowFlag {
                    row,
                    kind: FlagKind::UnparsedOtp,
                });
                UNPARSED_OTP_LABEL
            }
        };
        if hidden_bytes + uri.len() > MAX_HIDDEN_OTP_BYTES {
            flags.push(RowFlag {
                row,
                kind: FlagKind::OtpDropped,
            });
            continue;
        }
        hidden_bytes += uri.len();
        hidden.push(HiddenOtp { label, value: uri });
    }
    flags.sort_by_key(|f| f.row);
    flags.dedup();
    let mut rows = p.rows;
    rows.sort_unstable();

    PlannedLogin {
        format,
        rows,
        title: p.title,
        urls: p.sites.into_iter().filter_map(|(_, u)| u).collect(),
        username: p.username,
        password: p.password,
        older_passwords: p.older,
        notes,
        otp,
        otp_uri,
        hidden_otps: hidden,
        fields: p.fields.into_iter().map(|(_, f)| f).collect(),
        tags: p.tags,
        archived: p.archived,
        flags,
        export_conflict_group,
        reuse_group,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_keys() {
        assert_eq!(user_key("  Alice@Example.COM "), "alice@example.com");
        assert_eq!(user_key("Alice"), "Alice");
        assert_eq!(user_key("a@b@c"), "a@b@c");
        assert_eq!(user_key("@x"), "@x");
        assert_eq!(user_key("Ann Smith@x"), "Ann Smith@x");
    }

    #[test]
    fn url_classes() {
        assert!(matches!(
            classify_url(" https://Login.Example.com/x "),
            ParsedUrl::Web { ref site, ref reg, .. }
                if site == "login.example.com" && reg.as_deref() == Some("example.com")
        ));
        assert!(matches!(
            classify_url("http://192.168.1.5:8080/"),
            ParsedUrl::Web { ref site, .. } if site == "192.168.1.5:8080"
        ));
        assert!(matches!(
            classify_url("android://c3ludGhldGljLWhhc2g=@com.example.app/"),
            ParsedUrl::Android { ref package } if package == "com.example.app"
        ));
        assert!(matches!(
            classify_url("android://x@not a package/"),
            ParsedUrl::Invalid
        ));
        assert!(matches!(
            classify_url("ftp://example.com/"),
            ParsedUrl::Invalid
        ));
        assert!(matches!(classify_url("  "), ParsedUrl::Empty));
        assert!(matches!(classify_url("example.org"), ParsedUrl::Web { .. }));
    }

    #[test]
    fn a_url_that_is_not_stored_still_names_the_login() {
        for (raw, place) in [
            (
                "moz-proxy://proxy.example.com:8080",
                "moz-proxy://proxy.example.com:8080",
            ),
            (
                "ftp://user:synthetic@files.example.com/a?b#c",
                "ftp://files.example.com",
            ),
            ("ftp://a@b@files.example.com", "ftp://files.example.com"),
            ("user:synthetic@host.example.com/x", "host.example.com"),
            ("ftp:///x", ""),
            ("  ", ""),
        ] {
            assert_eq!(url_place(raw), place, "{raw}");
        }
    }

    /// Every comma looks at its own part only: a cell of a crafted file is read in linear time.
    #[test]
    fn a_cell_full_of_commas_is_split_quickly() {
        let cell = format!("https://a.example.com/{}", ",x".repeat(1_000_000));
        let t = std::time::Instant::now();
        assert_eq!(split_uris(&cell).len(), 1);
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn uris_split_only_before_a_scheme() {
        for (cell, uris) in [
            ("", &[][..]),
            ("a.example.com", &["a.example.com"]),
            (
                "https://a.example.com/x,y?q=1,2,androidapp://com.example.app",
                &[
                    "https://a.example.com/x,y?q=1,2",
                    "androidapp://com.example.app",
                ],
            ),
            (
                "https://a.example.com, http://b.example.com",
                &["https://a.example.com", "http://b.example.com"],
            ),
            (",https://a.example.com", &["https://a.example.com"]),
            // What follows the comma is not a scheme.
            (
                "https://a.example.com/x,1y://z,/p?u=https://b.example.com",
                &["https://a.example.com/x,1y://z,/p?u=https://b.example.com"],
            ),
        ] {
            assert_eq!(split_uris(cell), uris, "{cell}");
        }
    }

    #[test]
    fn field_lines() {
        let of = |cell: &str| -> Vec<(String, String)> {
            parse_fields(cell)
                .into_iter()
                .map(|f| (f.label, f.value.expose_secret().to_owned()))
                .collect()
        };
        let own = |l: &[(&str, &str)]| -> Vec<(String, String)> {
            l.iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        assert_eq!(of(""), []);
        assert_eq!(
            of("PIN: 0000\r\nHint: a: b\nEmpty: "),
            own(&[("PIN", "0000"), ("Hint", "a: b"), ("Empty", "")])
        );
        assert_eq!(
            of("no name\nKey: one\ntwo\n\nthree"),
            own(&[("", "no name"), ("Key", "one\ntwo\n\nthree")])
        );
        // Lines past the limit stay in the last field.
        let many: String = (0..MAX_FIELDS_PER_ITEM + 2)
            .map(|i| format!("n{i}: v{i}\n"))
            .collect();
        let got = of(&many);
        assert_eq!(got.len(), MAX_FIELDS_PER_ITEM);
        assert_eq!(got[255].1, "v255\nn256: v256\nn257: v257");
    }

    #[test]
    fn tags_fit_the_model() {
        let mut flags = Vec::new();
        let mut tags = Vec::new();
        for t in [" Work ", "work", "", "e\u{301}"] {
            add_tag(&mut tags, t, 2, &mut flags);
        }
        assert_eq!(tags, ["Work", "\u{e9}"]);
        assert!(flags.is_empty());
        add_tag(&mut tags, &"x".repeat(65), 3, &mut flags);
        assert_eq!(tags[2].len(), 64);
        for i in 0..40 {
            add_tag(&mut tags, &format!("t{i}"), 4, &mut flags);
        }
        assert_eq!(tags.len(), MAX_TAGS);
        assert_eq!(
            flags[0],
            RowFlag {
                row: 3,
                kind: FlagKind::TagsCut
            }
        );
        assert!(flags[1..].iter().all(|f| f.row == 4));
    }

    #[test]
    fn notes_are_normalised() {
        let n = normalise_notes("  a\r\nb\rc\n  ");
        assert_eq!(&*n, "a\nb\nc");
        assert_eq!(&*normalise_notes("e\u{301}"), "\u{e9}");
    }
}
