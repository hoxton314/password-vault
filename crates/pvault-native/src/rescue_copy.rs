//! The PC's own encrypted copy of the vault (D119 phase 2, `docs/spec/rescue.md` §7): where it is, and
//! what may open it. The daemon writes it, `pvault rescue` reads it.
//!
//! It is encrypted by the `age` program to one or more **recipients** (public keys): a YubiKey through
//! `age-plugin-yubikey`, the offline backup key, or both. A YubiKey's **identity file** names the key
//! and its slot; it holds no secret, and `age` needs it to decrypt.

use std::path::{Path, PathBuf};

/// The encrypted copy, in the data dir.
pub const COPY_FILE: &str = "rescue-copy.age";
/// The identity file of the YubiKeys that open it (not secret), next to it.
pub const IDENTITY_FILE: &str = "rescue-copy.identity";
/// Most recipients of a copy.
pub const MAX_RECIPIENTS: usize = 10;

/// Longest recipient (a post-quantum one has about 2000 characters).
const MAX_RECIPIENT_CHARS: usize = 4096;
/// Longest identity file.
const MAX_IDENTITY_CHARS: usize = 64 * 1024;

const YUBIKEY_IDENTITY: &str = "AGE-PLUGIN-YUBIKEY-1";
const SECRET_KEYS: [&str; 2] = ["AGE-SECRET-KEY-", "age-secret-key-"];
/// Bech32 data characters.
const DATA_CHARS: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The copy's path under the client's data dir.
pub fn copy_path(data_dir: &Path) -> PathBuf {
    data_dir.join(COPY_FILE)
}

/// The identity file's path under the client's data dir.
pub fn identity_path(data_dir: &Path) -> PathBuf {
    data_dir.join(IDENTITY_FILE)
}

/// The folders where the `age` program and its plugins may be: only an administrator writes to them.
/// Never `$PATH`, which any program of the user can lead elsewhere.
#[cfg(not(windows))]
pub fn age_dirs() -> Vec<PathBuf> {
    ["/usr/bin", "/usr/local/bin"].map(PathBuf::from).into()
}

/// The folders where the `age` program and its plugins may be: only an administrator writes to them.
/// Never `%PATH%`, which any program of the user can lead elsewhere: `age` unpacked under
/// `Program Files`, or installed there by `winget --scope machine`. A folder whose `age` programs the user
/// could change after all is left out ([`pvault_win::known_folder::admin_only`]).
#[cfg(windows)]
pub fn age_dirs() -> Vec<PathBuf> {
    pvault_win::known_folder::program_files()
        .map(|p| [p.join("age"), p.join("WinGet").join("Links")])
        .into_iter()
        .flatten()
        .filter(|d| pvault_win::known_folder::admin_only(d, "age"))
        .collect()
}

/// Where `age` is looked for in [`age_dirs`].
pub fn age_programs() -> Vec<PathBuf> {
    let name = if cfg!(windows) { "age.exe" } else { "age" };
    age_dirs().into_iter().map(|d| d.join(name)).collect()
}

/// Why recipients or an identity file are refused. Never quotes the input: it may be a secret key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecipientError {
    /// A secret key instead of a public one.
    #[error(
        "that is a secret age key: keep it offline. Give its public recipient (`age1…`; \
         `age-keygen -y` prints it)"
    )]
    SecretKey,
    /// Not a recipient that can be used here.
    #[error("not an age recipient this program knows (age1…, age1tag1…, age1yubikey1…)")]
    Unknown,
    /// Not the output of `age-plugin-yubikey`.
    #[error("not a YubiKey identity file (write one with `age-plugin-yubikey --identity`)")]
    NotAnIdentity,
    /// No recipient in the comments of the identity file.
    #[error(
        "the identity file doesn't name the YubiKey's recipient: keep the comment lines that \
         age-plugin-yubikey writes, or give the recipient too"
    )]
    NoRecipient,
    /// Nothing given.
    #[error("give at least one recipient: a YubiKey's identity file or an age1… key")]
    None,
    /// More than [`MAX_RECIPIENTS`].
    #[error("too many recipients")]
    TooMany,
    /// age refuses such a file.
    #[error(
        "age can't combine post-quantum keys (age1pq1…, age1tagpq1…) with classic ones: use the same \
         sort for the YubiKey and the offline key"
    )]
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sort {
    Classic,
    PostQuantum,
}

/// The sort of a well-formed recipient of a known type. The checksum is left to `age`.
fn sort_of(r: &str) -> Result<Sort, RecipientError> {
    if SECRET_KEYS.iter().any(|s| r.starts_with(s)) {
        return Err(RecipientError::SecretKey);
    }
    let (kind, data) = r.rsplit_once('1').ok_or(RecipientError::Unknown)?;
    if r.len() > MAX_RECIPIENT_CHARS
        || data.len() < 32
        || !data.chars().all(|c| DATA_CHARS.contains(c))
    {
        return Err(RecipientError::Unknown);
    }
    match kind {
        "age" | "age1tag" | "age1yubikey" => Ok(Sort::Classic),
        "age1pq" | "age1tagpq" => Ok(Sort::PostQuantum),
        _ => Err(RecipientError::Unknown),
    }
}

/// Whether encrypting to `r` runs a plugin (`age-plugin-yubikey`); the other types are built into age.
pub fn needs_plugin(r: &str) -> bool {
    r.starts_with("age1yubikey1")
}

/// A YubiKey identity file, reduced to what matters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YubiKeyIdentities {
    /// One line per key, as in the file.
    lines: Vec<String>,
    /// Per key, the recipients its comments name: the built-in types before the plugin's own.
    recipients: Vec<Vec<String>>,
}

impl YubiKeyIdentities {
    /// Reads the output of `age-plugin-yubikey --identity` (or `--generate`): comment lines that name
    /// the recipient, then the identity line, per key.
    pub fn parse(text: &str) -> Result<Self, RecipientError> {
        if text.len() > MAX_IDENTITY_CHARS {
            return Err(RecipientError::NotAnIdentity);
        }
        let mut out = Self {
            lines: Vec::new(),
            recipients: Vec::new(),
        };
        let mut named = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if SECRET_KEYS.iter().any(|s| line.contains(s)) {
                return Err(RecipientError::SecretKey);
            }
            if line.starts_with('#') {
                // The labels are translated; the recipient is the last word of its line.
                named.extend(
                    line.split_whitespace()
                        .last()
                        .filter(|w| sort_of(w).is_ok())
                        .map(str::to_owned),
                );
                continue;
            }
            let data = line
                .strip_prefix(YUBIKEY_IDENTITY)
                .ok_or(RecipientError::NotAnIdentity)?;
            if data.is_empty()
                || !data
                    .chars()
                    .all(|c| DATA_CHARS.contains(c.to_ascii_lowercase()) && !c.is_lowercase())
            {
                return Err(RecipientError::NotAnIdentity);
            }
            named.sort_by_key(|r| needs_plugin(r));
            out.lines.push(line.to_owned());
            out.recipients.push(std::mem::take(&mut named));
        }
        if out.lines.is_empty() {
            return Err(RecipientError::NotAnIdentity);
        }
        Ok(out)
    }

    /// The file for `age --identity`: the identity lines alone.
    pub fn to_file(&self) -> String {
        self.lines.iter().map(|l| format!("{l}\n")).collect()
    }
}

/// The recipients of a copy: the ones given and the YubiKeys', without duplicates, all of a sort that
/// `age` takes together.
pub fn combine(
    given: &[String],
    yubikeys: Option<&YubiKeyIdentities>,
) -> Result<Vec<String>, RecipientError> {
    let mut out: Vec<String> = Vec::new();
    let mut sort = None;
    let mut add = |r: &str, out: &mut Vec<String>| {
        let s = sort_of(r)?;
        if *sort.get_or_insert(s) != s {
            return Err(RecipientError::Mixed);
        }
        if !out.iter().any(|o| o == r) {
            out.push(r.to_owned());
        }
        if out.len() > MAX_RECIPIENTS {
            return Err(RecipientError::TooMany);
        }
        Ok(s)
    };
    // The sort of the keys given, else the first one that every YubiKey has.
    let mut wanted = None;
    for r in given {
        wanted = Some(add(r.trim(), &mut out)?);
    }
    let named = yubikeys.map_or(&[][..], |y| &y.recipients);
    let has = |y: &[String], s| y.iter().any(|r| sort_of(r) == Ok(s));
    wanted = wanted.or_else(|| {
        named
            .first()?
            .iter()
            .filter_map(|r| sort_of(r).ok())
            .find(|s| named.iter().all(|y| has(y, *s)))
    });
    for named in named {
        let first = named.first().or_else(|| {
            // Unnamed in the file: fine if the recipient was given.
            given
                .first()
                .filter(|_| yubikeys.is_some_and(|y| y.lines.len() == 1))
        });
        let r = named
            .iter()
            .find(|r| wanted.is_some_and(|w| sort_of(r) == Ok(w)))
            .or(first)
            .ok_or(RecipientError::NoRecipient)?;
        wanted = Some(add(r, &mut out)?);
    }
    if out.is_empty() {
        return Err(RecipientError::None);
    }
    Ok(out)
}

/// A recipient for a person to compare: whole, or both ends of a post-quantum one.
pub fn short(r: &str) -> String {
    const ENDS: usize = 24;
    if r.len() <= 100 || !r.is_ascii() {
        return r.to_owned();
    }
    format!("{}…{}", &r[..ENDS], &r[r.len() - ENDS..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(kind: &str, c: char) -> String {
        format!("{kind}1{}", c.to_string().repeat(58))
    }

    fn file(kinds: &[&str]) -> String {
        let mut s =
            "#       Serial: 12345678, Slot: 1\n#         Name: age identity 0a0b0c0d\n".to_owned();
        for k in kinds {
            s += &format!("#    Recipient: {}\n", key(k, 'q'));
        }
        s + "AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQ\n"
    }

    #[test]
    fn known_recipients_only() {
        for (r, want) in [
            (key("age", 'q'), Ok(Sort::Classic)),
            (key("age1tag", 'q'), Ok(Sort::Classic)),
            (key("age1yubikey", 'q'), Ok(Sort::Classic)),
            (key("age1pq", 'q'), Ok(Sort::PostQuantum)),
            (key("age1tagpq", 'q'), Ok(Sort::PostQuantum)),
            (key("age1other", 'q'), Err(RecipientError::Unknown)),
            (key("age", 'b'), Err(RecipientError::Unknown)),
            ("age1qqqq".into(), Err(RecipientError::Unknown)),
            ("ssh-ed25519 AAAA".into(), Err(RecipientError::Unknown)),
            ("--output=x".into(), Err(RecipientError::Unknown)),
            (String::new(), Err(RecipientError::Unknown)),
            (
                format!("AGE-SECRET-KEY-1{}", "Q".repeat(58)),
                Err(RecipientError::SecretKey),
            ),
        ] {
            assert_eq!(sort_of(&r), want, "{r}");
        }
    }

    #[test]
    fn a_yubikey_brings_its_own_recipient() {
        let y = YubiKeyIdentities::parse(&file(&["age1yubikey", "age1tag"])).unwrap();
        // The type built into age first: encrypting then needs no plugin.
        assert_eq!(combine(&[], Some(&y)).unwrap(), [key("age1tag", 'q')]);
        assert_eq!(y.to_file(), "AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQ\n");
        let offline = key("age", 'p');
        assert_eq!(
            combine(std::slice::from_ref(&offline), Some(&y)).unwrap(),
            [offline, key("age1tag", 'q')]
        );
        // Given twice, listed once.
        assert_eq!(
            combine(&[key("age1tag", 'q')], Some(&y)).unwrap(),
            [key("age1tag", 'q')]
        );
    }

    #[test]
    fn two_yubikeys_in_one_file() {
        let two = file(&["age1tag"]) + "\n" + &file(&["age1tag"]).replace("qqqq", "pppp");
        let y = YubiKeyIdentities::parse(&two).unwrap();
        assert_eq!(combine(&[], Some(&y)).unwrap().len(), 2);
        assert_eq!(y.to_file().lines().count(), 2);
        // The first offers both sorts, the second only one: that one.
        let two =
            file(&["age1tagpq", "age1tag"]) + "\n" + &file(&["age1tag"]).replace("qqqq", "pppp");
        let y = YubiKeyIdentities::parse(&two).unwrap();
        assert_eq!(combine(&[], Some(&y)).unwrap()[0], key("age1tag", 'q'));
    }

    #[test]
    fn sorts_do_not_mix() {
        let pq = YubiKeyIdentities::parse(&file(&["age1tagpq"])).unwrap();
        assert_eq!(
            combine(&[key("age", 'q')], Some(&pq)),
            Err(RecipientError::Mixed)
        );
        assert_eq!(
            combine(&[key("age", 'q'), key("age1pq", 'q')], None),
            Err(RecipientError::Mixed)
        );
        // A key that names both sorts follows the offline key.
        let both = YubiKeyIdentities::parse(&file(&["age1tagpq", "age1tag"])).unwrap();
        assert_eq!(
            combine(&[key("age", 'q')], Some(&both)).unwrap()[1],
            key("age1tag", 'q')
        );
        assert_eq!(
            combine(&[key("age1pq", 'q')], Some(&both)).unwrap()[1],
            key("age1tagpq", 'q')
        );
    }

    #[test]
    fn refused_input() {
        assert_eq!(combine(&[], None), Err(RecipientError::None));
        let many: Vec<_> = "qpzry9x8gf2".chars().map(|c| key("age", c)).collect();
        assert_eq!(combine(&many, None), Err(RecipientError::TooMany));
        let e = |t: &str| YubiKeyIdentities::parse(t).unwrap_err();
        assert_eq!(e(""), RecipientError::NotAnIdentity);
        assert_eq!(e("# only a comment"), RecipientError::NotAnIdentity);
        assert_eq!(e("AGE-PLUGIN-OTHER-1QQQQ"), RecipientError::NotAnIdentity);
        assert_eq!(e("AGE-PLUGIN-YUBIKEY-1"), RecipientError::NotAnIdentity);
        assert_eq!(
            e(&format!("AGE-SECRET-KEY-1{}", "Q".repeat(58))),
            RecipientError::SecretKey
        );
        assert_eq!(
            e("# AGE-SECRET-KEY-1QQQQ\nAGE-PLUGIN-YUBIKEY-1QQQQ"),
            RecipientError::SecretKey
        );
        // No recipient named: refused alone, fine with the recipient given.
        let bare = YubiKeyIdentities::parse("AGE-PLUGIN-YUBIKEY-1QQQQ\n").unwrap();
        assert_eq!(combine(&[], Some(&bare)), Err(RecipientError::NoRecipient));
        assert_eq!(
            combine(&[key("age1tag", 'q')], Some(&bare)).unwrap(),
            [key("age1tag", 'q')]
        );
    }

    #[test]
    fn short_keeps_both_ends() {
        assert_eq!(short(&key("age", 'q')), key("age", 'q'));
        let long = format!("age1pq1{}xyz", "q".repeat(2000));
        assert_eq!(short(&long).chars().count(), 49);
        assert!(short(&long).ends_with("xyz"));
    }
}
