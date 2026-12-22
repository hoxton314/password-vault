//! The export formats: their header sets, column mapping and detection (rotation-agent.md §1.2–§1.4).

use super::{Column, ImportFormat};

/// What a mapped column holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    Title,
    Url,
    Username,
    Password,
    Notes,
    Otp,
    /// Bitwarden `fields`: custom fields, `name: value` per line.
    Fields,
    /// Bitwarden `type`.
    Kind,
    /// KeePassXC `Group`.
    Group,
    /// 1Password `Tags`.
    Tags,
    /// 1Password `Archived`.
    Archived,
    /// When the password (Firefox) or the entry (KeePassXC) last changed (§1.5).
    Changed,
    /// Firefox `httpRealm`: two realms of one host are two accounts.
    Realm,
}

/// One format's header, names in the spec's spelling.
pub(super) struct FormatSpec {
    pub format: ImportFormat,
    /// Mapped columns. Every other column of the file is reported and ignored (§1.4).
    pub columns: &'static [(Role, &'static str)],
    /// Columns the header must have.
    required: &'static [&'static str],
    /// If not empty: at least one of these too.
    any_of: &'static [&'static str],
    /// Columns that only other formats have: with one of them the header isn't this format.
    foreign: &'static [&'static str],
}

const EDGE: FormatSpec = FormatSpec {
    format: ImportFormat::Edge,
    columns: &[
        (Role::Title, "name"),
        (Role::Url, "url"),
        (Role::Username, "username"),
        (Role::Password, "password"),
        (Role::Notes, "note"),
    ],
    required: &["name", "url", "username", "password"],
    any_of: &[],
    foreign: &["title", "notes", "otpauth"],
};

const APPLE: FormatSpec = FormatSpec {
    format: ImportFormat::Apple,
    columns: &[
        (Role::Title, "Title"),
        (Role::Url, "URL"),
        (Role::Username, "Username"),
        (Role::Password, "Password"),
        (Role::Notes, "Notes"),
        (Role::Otp, "OTPAuth"),
    ],
    required: &["Title", "URL", "Username", "Password", "Notes", "OTPAuth"],
    any_of: &[],
    foreign: &["name", "note"],
};

const BITWARDEN: FormatSpec = FormatSpec {
    format: ImportFormat::Bitwarden,
    columns: &[
        (Role::Kind, "type"),
        (Role::Title, "name"),
        (Role::Notes, "notes"),
        (Role::Fields, "fields"),
        (Role::Url, "login_uri"),
        (Role::Username, "login_username"),
        (Role::Password, "login_password"),
        (Role::Otp, "login_totp"),
    ],
    required: &[
        "type",
        "name",
        "login_uri",
        "login_username",
        "login_password",
    ],
    any_of: &[],
    foreign: &[],
};

const ONE_PASSWORD: FormatSpec = FormatSpec {
    format: ImportFormat::OnePassword,
    columns: &[
        (Role::Title, "Title"),
        (Role::Url, "Url"),
        (Role::Username, "Username"),
        (Role::Password, "Password"),
        (Role::Otp, "OTPAuth"),
        (Role::Archived, "Archived"),
        (Role::Tags, "Tags"),
        (Role::Notes, "Notes"),
    ],
    required: &["Title", "Url", "Username", "Password", "OTPAuth"],
    any_of: &["Favorite", "Archived", "Tags"],
    foreign: &["name", "note"],
};

const KEEPASSXC: FormatSpec = FormatSpec {
    format: ImportFormat::KeePassXc,
    columns: &[
        (Role::Group, "Group"),
        (Role::Title, "Title"),
        (Role::Username, "Username"),
        (Role::Password, "Password"),
        (Role::Url, "URL"),
        (Role::Notes, "Notes"),
        (Role::Otp, "TOTP"),
        (Role::Changed, "Last Modified"),
    ],
    required: &["Group", "Title", "Username", "Password", "URL"],
    any_of: &[],
    foreign: &["name", "note"],
};

const KEEPASS2: FormatSpec = FormatSpec {
    format: ImportFormat::KeePass2,
    columns: &[
        (Role::Title, "Account"),
        (Role::Username, "Login Name"),
        (Role::Password, "Password"),
        (Role::Url, "Web Site"),
        (Role::Notes, "Comments"),
    ],
    required: &["Account", "Login Name", "Password", "Web Site"],
    any_of: &[],
    foreign: &[],
};

const FIREFOX: FormatSpec = FormatSpec {
    format: ImportFormat::Firefox,
    columns: &[
        (Role::Url, "url"),
        (Role::Username, "username"),
        (Role::Password, "password"),
        (Role::Realm, "httpRealm"),
        (Role::Changed, "timePasswordChanged"),
    ],
    required: &["url", "username", "password"],
    any_of: &["httpRealm", "formActionOrigin", "guid"],
    foreign: &["title", "name"],
};

const ALL: [&FormatSpec; 7] = [
    &EDGE,
    &APPLE,
    &BITWARDEN,
    &ONE_PASSWORD,
    &KEEPASSXC,
    &KEEPASS2,
    &FIREFOX,
];

impl FormatSpec {
    pub fn of(format: ImportFormat) -> &'static Self {
        match format {
            ImportFormat::Edge => &EDGE,
            ImportFormat::Apple => &APPLE,
            ImportFormat::Bitwarden => &BITWARDEN,
            ImportFormat::OnePassword => &ONE_PASSWORD,
            ImportFormat::KeePassXc => &KEEPASSXC,
            ImportFormat::KeePass2 => &KEEPASS2,
            ImportFormat::Firefox => &FIREFOX,
        }
    }

    /// The column with `role`, for errors.
    pub fn column(&self, role: Role) -> Column {
        // A role the format lacks has an empty cell, so nothing ever reports it.
        Column::Named(
            self.columns
                .iter()
                .find(|(r, _)| *r == role)
                .map_or("", |(_, n)| n),
        )
    }

    fn matches(&self, header: &[String]) -> bool {
        let has = |n: &&str| header.iter().any(|h| h.eq_ignore_ascii_case(n));
        self.required.iter().all(has)
            && (self.any_of.is_empty() || self.any_of.iter().any(has))
            && !self.foreign.iter().any(has)
    }

    /// Which header cells this format explains (its mapped and identifying columns).
    fn explains(&self, header: &[String]) -> Vec<bool> {
        header
            .iter()
            .map(|h| {
                self.columns
                    .iter()
                    .map(|(_, n)| n)
                    .chain(self.any_of)
                    .any(|n| n.eq_ignore_ascii_case(h))
            })
            .collect()
    }
}

/// Detects the format from the trimmed header cells (§1.3a, §1.4): by name, case-insensitively, in any
/// order. When several formats fit, the more specific one wins: the one that explains every column the
/// others explain, and more (a 1Password file has Apple's six columns too). Formats that each explain
/// a column the other doesn't are ambiguous: `None`, as for a header no format fits.
pub(super) fn detect(header: &[String]) -> Option<&'static FormatSpec> {
    let fits: Vec<(&FormatSpec, Vec<bool>)> = ALL
        .into_iter()
        .filter(|s| s.matches(header))
        .map(|s| (s, s.explains(header)))
        .collect();
    let beats = |a: &[bool], b: &[bool]| a != b && a.iter().zip(b).all(|(a, b)| *a || !*b);
    fits.iter()
        .enumerate()
        .find(|(i, (_, a))| {
            fits.iter()
                .enumerate()
                .all(|(j, (_, b))| *i == j || beats(a, b))
        })
        .map(|(_, (s, _))| *s)
}
