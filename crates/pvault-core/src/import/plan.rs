//! Mapping, dedup and conflicts (rotation-agent.md §1.5): rows → an [`ImportPlan`].

use std::collections::HashMap;

use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use super::reader::{ParsedCsv, Row};
use super::{
    Column, ImportFormat, MAX_HIDDEN_OTP_BYTES, MAX_MERGED_NOTES_BYTES, MAX_NOTES_BYTES,
    MAX_OTP_BYTES, MAX_PASSWORD_BYTES, MAX_URL_BYTES_PER_ITEM, MAX_URLS_PER_ITEM,
    MAX_USERNAME_BYTES,
};
use crate::encoding::{Encoder, ItemId};
use crate::matcher;
use crate::model::{MAX_TITLE_CHARS, UrlEntry};
use crate::otp::{OtpConfig, parse_otpauth_uri};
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
    /// An `android://` URL: imported as an Android app entry with no pinned signing certificate (the
    /// export's hash is not the SHA-256 the matcher pins), so it needs a deliberate pin before use
    /// (url-matching.md §5).
    AndroidAppUnpinned,
    /// The `OTPAuth` value didn't parse; it is kept in a hidden custom field "unparsed OTP" (§1.3).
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

/// One login the import would create or merge into the vault: one row, or several merged (§1.5).
#[derive(Debug)]
pub struct PlannedLogin {
    /// Which export.
    pub format: ImportFormat,
    /// Source rows, in file order (header = 1).
    pub rows: Vec<u32>,
    /// Apple `Title` (without a trailing ` (username)`), else Edge `name`, else the host, else
    /// [`UNTITLED`]. NFC, at most 256 characters.
    pub title: String,
    /// URL entries, `host` mode (D7), values as in the file; one per site. Android rows give an
    /// unpinned Android app entry.
    pub urls: Vec<UrlEntry>,
    /// Username as in the file (not trimmed); `None` if empty.
    pub username: Option<String>,
    /// The password.
    pub password: SecretString,
    /// Notes of all merged rows (line endings LF, trimmed, NFC, deduplicated, separated by
    /// [`NOTES_SEPARATOR`]).
    pub notes: Option<SecretString>,
    /// The item's OTP: the first `OTPAuth` value that parsed.
    pub otp: Option<OtpConfig>,
    /// The `OTPAuth` text `otp` came from (needed when merging into a vault item that has another OTP).
    pub otp_uri: Option<SecretString>,
    /// Hidden custom fields: unparsed OTP values and further OTP seeds.
    pub hidden_otps: Vec<HiddenOtp>,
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

    /// Notes were in the plaintext file: review them (§2.7).
    pub fn notes_review(&self) -> bool {
        self.notes.is_some()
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
    /// Apple row with an empty password and a title or URL: "passkey or no password — re-create the
    /// passkey in Password Vault" (§1.3).
    PasskeyOrNoPassword,
    /// A cell is over its limit ([`MAX_USERNAME_BYTES`], [`MAX_PASSWORD_BYTES`],
    /// [`MAX_NOTES_BYTES`], [`MAX_OTP_BYTES`]).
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
    /// Unknown columns, reported and ignored (§1.4).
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
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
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

/// Classifies a URL value: `android://<hash>@<package>/` (Chromium's form for app credentials) or an
/// http(s) URL normalised by the matcher (url-matching.md §4; scheme-less values read as https).
pub(super) fn classify_url(raw: &str) -> ParsedUrl {
    const ANDROID: &str = "android://";
    let v = raw.trim();
    if v.is_empty() {
        return ParsedUrl::Empty;
    }
    if v.get(..ANDROID.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(ANDROID))
    {
        let rest = &v[ANDROID.len()..];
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
    /// Each site with its URL entry (none for a `NoUrl` site), unique by site.
    sites: Vec<(Site, Option<UrlEntry>)>,
    url_bytes: usize,
    reg: Option<String>,
    user: String,
    username: Option<String>,
    password: SecretString,
    digest: [u8; 32],
    notes: Vec<(u32, SecretString)>,
    notes_bytes: usize,
    otps: Vec<(u32, SecretString)>,
    flags: Vec<RowFlag>,
}

impl Proto {
    fn same_password(&self, other: &Proto) -> bool {
        self.digest == other.digest && bool::from(self.password.ct_eq(&other.password))
    }

    /// Folds `other` (same key or same registrable domain, same password) into `self`.
    fn absorb(&mut self, other: Proto) {
        self.rows.extend(other.rows);
        for (site, url) in other.sites {
            if self.sites.iter().any(|(s, _)| *s == site) {
                continue;
            }
            self.url_bytes += url.as_ref().map_or(0, url_len);
            self.sites.push((site, url));
        }
        for (row, note) in other.notes {
            if self.notes.iter().any(|(_, n)| bool::from(n.ct_eq(&note))) {
                continue;
            }
            if self.notes_bytes + note.len() > MAX_MERGED_NOTES_BYTES {
                self.flags.push(RowFlag {
                    row,
                    kind: FlagKind::NotesTruncated,
                });
                continue;
            }
            self.notes_bytes += note.len();
            self.notes.push((row, note));
        }
        for (row, otp) in other.otps {
            if !self.otps.iter().any(|(_, o)| bool::from(o.ct_eq(&otp))) {
                self.otps.push((row, otp));
            }
        }
        self.flags.extend(other.flags);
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

fn digest(key: &SecretKey, password: &SecretString) -> [u8; 32] {
    let mut e = Encoder::hmac_sha256(key);
    e.var(password.expose_secret().as_bytes());
    // Only fails for a field over 4 GiB, which a 64 KiB password can't be; a zero digest would still
    // be correct (every match is confirmed with the constant-time compare), only slower.
    e.finish().unwrap_or([0; 32])
}

/// Column names per format, for `CellTooLarge`.
fn col(format: ImportFormat, edge: &'static str, apple: &'static str) -> Column {
    Column::Named(match format {
        ImportFormat::Edge => edge,
        ImportFormat::Apple => apple,
    })
}

fn not_imported(row: &Row, reason: NotImportedReason) -> NotImported {
    NotImported {
        row: row.row,
        reason,
        had_otp: !row.otp_uri.expose_secret().trim().is_empty(),
        had_notes: !row.notes.expose_secret().trim().is_empty(),
    }
}

/// Title rule (§1.3, §1.5): Apple `Title` without a trailing ` (username)`, Edge `name`, else the host
/// (or package), else "Untitled". NFC, cut to 256 characters.
fn title_for(row: &Row, format: ImportFormat, url: &ParsedUrl, flags: &mut Vec<RowFlag>) -> String {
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
    if row.password.is_empty() {
        let reason = if format == ImportFormat::Apple
            && (!row.title.trim().is_empty() || !row.url.trim().is_empty())
        {
            NotImportedReason::PasskeyOrNoPassword
        } else {
            NotImportedReason::NoPassword
        };
        return Err(not_imported(&row, reason));
    }
    for (len, max, column) in [
        (
            row.username.len(),
            MAX_USERNAME_BYTES,
            col(format, "username", "Username"),
        ),
        (
            row.password.len(),
            MAX_PASSWORD_BYTES,
            col(format, "password", "Password"),
        ),
        (
            row.notes.len(),
            MAX_NOTES_BYTES,
            col(format, "note", "Notes"),
        ),
        (row.otp_uri.len(), MAX_OTP_BYTES, col(format, "", "OTPAuth")),
    ] {
        if len > max {
            return Err(not_imported(
                &row,
                NotImportedReason::CellTooLarge { column },
            ));
        }
    }

    let mut flags = Vec::new();
    let url = classify_url(&row.url);
    let title = title_for(&row, format, &url, &mut flags);
    let (site, entry, reg) = match &url {
        ParsedUrl::Web { site, reg, .. } => {
            let raw = row.url.trim();
            let value = match matcher::strip_stored_userinfo(raw) {
                Some(stripped) => {
                    flags.push(RowFlag {
                        row: row.row,
                        kind: FlagKind::UrlUserinfoRemoved,
                    });
                    stripped
                }
                None => raw.to_owned(),
            };
            (
                Site::Web(site.clone()),
                Some(UrlEntry::web(value)),
                reg.clone(),
            )
        }
        ParsedUrl::Android { package } => {
            flags.push(RowFlag {
                row: row.row,
                kind: FlagKind::AndroidAppUnpinned,
            });
            let entry = UrlEntry::AndroidApp(crate::model::AndroidAppEntry {
                package: package.clone(),
                cert_sha256: Vec::new(),
                extra: crate::model::Extra::default(),
            });
            (Site::Android(package.clone()), Some(entry), None)
        }
        ParsedUrl::Invalid | ParsedUrl::Empty => {
            if matches!(url, ParsedUrl::Invalid) {
                flags.push(RowFlag {
                    row: row.row,
                    kind: FlagKind::InvalidUrl,
                });
            }
            (Site::NoUrl(title.clone()), None, None)
        }
    };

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
    let username = (!row.username.is_empty()).then(|| row.username.as_str().to_owned());
    Ok(Proto {
        rows: vec![row.row],
        title,
        url_bytes: entry.as_ref().map_or(0, url_len),
        sites: vec![(site, entry)],
        reg,
        user: user_key(&row.username),
        username,
        digest: digest(key, &row.password),
        notes_bytes: notes.iter().map(|(_, n)| n.len()).sum(),
        notes,
        otps,
        flags,
        password: row.password,
    })
}

/// Minimal union-find over proto indices.
fn find(parent: &mut [usize], mut i: usize) -> usize {
    while parent[i] != i {
        parent[i] = parent[parent[i]];
        i = parent[i];
    }
    i
}

/// Builds the import plan from a parsed file and the vault's current logins (rotation-agent.md §1.5).
///
/// Rules, in order:
///
/// 1. Each row with a password becomes a login (rows without one are listed in
///    [`ImportPlan::not_imported`]). Key = (site, username): the site is the host the matcher
///    normalises the URL to (with the port on port-strict hosts, where `host` mode compares ports),
///    the Android package for `android://` rows, or the title when there is no usable URL.
/// 2. Same key and same password → one item (notes unioned, OTPs kept).
/// 3. Same username and password on hosts with the same registrable domain → one item with several
///    `host`-mode URLs (up to [`MAX_URLS_PER_ITEM`] / [`MAX_URL_BYTES_PER_ITEM`]).
/// 4. Same key, different password → separate items in one `export_conflict_group`.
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
    let mut by_key: HashMap<(Site, String), Vec<usize>> = HashMap::new();
    for i in 0..protos.len() {
        let Some(p) = protos[i].as_ref() else {
            continue;
        };
        let k = (p.sites[0].0.clone(), p.user.clone());
        let list = by_key.entry(k).or_default();
        let target = list
            .iter()
            .copied()
            .find(|&j| protos[j].as_ref().is_some_and(|q| q.same_password(p)));
        match target {
            Some(j) => {
                if let Some(p) = protos[i].take()
                    && let Some(q) = protos[j].as_mut()
                {
                    q.absorb(p);
                }
            }
            None => list.push(i),
        }
    }

    // 3. Same username + password, same registrable domain.
    let mut by_domain: HashMap<(String, String, [u8; 32]), Vec<usize>> = HashMap::new();
    for i in 0..protos.len() {
        let Some(p) = protos[i].as_ref() else {
            continue;
        };
        let Some(reg) = p.reg.clone() else { continue };
        let list = by_domain
            .entry((p.user.clone(), reg, p.digest))
            .or_default();
        let target = list.iter().copied().find(|&j| {
            protos[j].as_ref().is_some_and(|q| {
                q.same_password(p)
                    && q.url_count() + p.url_count() <= MAX_URLS_PER_ITEM
                    && q.url_bytes + p.url_bytes <= MAX_URL_BYTES_PER_ITEM
            })
        });
        match target {
            Some(j) => {
                if let Some(p) = protos[i].take()
                    && let Some(q) = protos[j].as_mut()
                {
                    q.absorb(p);
                }
            }
            None => list.push(i),
        }
    }
    let mut protos: Vec<Proto> = protos.into_iter().flatten().collect();
    // Order by first row (merges keep the target's first row, which is the earliest).
    protos.sort_by_key(|p| p.rows[0]);

    // 4. Conflict in export: protos sharing a key.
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
        let label = match parse_otpauth_uri(uri.expose_secret()) {
            Ok(cfg) => match &otp {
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
            Err(_) => {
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
        notes,
        otp,
        otp_uri,
        hidden_otps: hidden,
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
    fn notes_are_normalised() {
        let n = normalise_notes("  a\r\nb\rc\n  ");
        assert_eq!(&*n, "a\nb\nc");
        assert_eq!(&*normalise_notes("e\u{301}"), "\u{e9}");
    }
}
