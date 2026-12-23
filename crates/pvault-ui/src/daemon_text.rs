//! Reading the daemon's prompt text for display (shared by the window's prompts and the picker's
//! overlay). Display only: these pick a short name or a word for a title; the full text the
//! daemon sent is always shown next to it, and nothing here decides anything.

/// The program's short name from a daemon description ("/usr/bin/ssh (pid 1: …)" → "ssh",
/// "firefox (/usr/lib/firefox/firefox)" → "firefox").
pub fn program_name(desc: &str) -> String {
    if desc.is_empty() || desc.starts_with("unknown") {
        return "An unknown program".into();
    }
    let first = desc.split_whitespace().next().unwrap_or(desc);
    match first.rsplit('/').next() {
        Some(base) if !base.is_empty() => base.to_owned(),
        _ => first.to_owned(),
    }
}

/// A keyring approval's `app` split into the program and, if the daemon couldn't verify it, why
/// (the daemon appends `" (unverified: <why>)"`).
pub fn split_unverified(app: &str) -> (&str, Option<&str>) {
    match app.rsplit_once(" (unverified: ") {
        Some((name, rest)) if rest.ends_with(')') => (name, Some(&rest[..rest.len() - 1])),
        _ => (app, None),
    }
}

/// The vault the daemon serves the Secret Service from (core's name, `bridge::KEYRING_VAULT`).
pub use pvault_core::client::KEYRING_VAULT_NAME;

/// D73: what the window says while `SessionStatus::keyring_claim_pending` is set.
pub const KEYRING_CLAIM_PENDING: &str = "the old Keyring vault isn't claimed yet: programs get none of their saved secrets here until you run `pvault keyring claim` on the computer it belongs to";

/// The daemon's own generation records (secure notes, one per device each, in the Keyring vault):
/// D63's "pvault: remembered keyring apps, device <16 hex> (kept by the daemon, D63; don't edit)"
/// D64's "pvault: quick-unlock setting, device <16 hex> (kept by the daemon, D64; don't edit)",
/// and the saved lock settings' "pvault: lock settings, device <16 hex> (kept by the daemon; don't
/// edit)". The UIs leave them out of item lists: they aren't the owner's, and editing one only
/// turns its setting off. Only in a Keyring vault (`keyring_vaults`, their ids, D73: every one the
/// daemon flags; empty: unknown, nothing is hidden) and only with that exact title, so a note
/// planted elsewhere can't hide. The daemon leaves them out of its lists already; this is the
/// UIs' second check.
pub fn is_system_item(kind: &str, title: &str, vault: &str, keyring_vaults: &[&str]) -> bool {
    // D63's record, D64's (the quick-unlock setting's generation, review 5), the lock and paste
    // settings'.
    const RECORDS: [(&str, &str); 4] = [
        (
            "pvault: remembered keyring apps, device ",
            " (kept by the daemon, D63; don't edit)",
        ),
        (
            "pvault: quick-unlock setting, device ",
            " (kept by the daemon, D64; don't edit)",
        ),
        (
            "pvault: lock settings, device ",
            " (kept by the daemon; don't edit)",
        ),
        (
            "pvault: paste settings, device ",
            " (kept by the daemon; don't edit)",
        ),
    ];
    let device_id =
        |id: &str| id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    kind == "secure_note"
        && keyring_vaults.contains(&vault)
        && RECORDS.iter().any(|(head, tail)| {
            title
                .strip_prefix(head)
                .and_then(|rest| rest.strip_suffix(tail))
                .is_some_and(device_id)
        })
}

/// The ids of the Keyring vaults among `(id, keyring)` pairs (`VaultSummary::keyring`, which the
/// daemon sets for every Keyring vault: own, shared, other devices', legacy; D73).
pub fn keyring_vault_ids<'a>(vaults: impl IntoIterator<Item = (&'a str, bool)>) -> Vec<&'a str> {
    vaults
        .into_iter()
        .filter(|(_, keyring)| *keyring)
        .map(|(id, _)| id)
        .collect()
}

/// A keyring approval's access sentence split into its access parts and the scope tail (D62:
/// one prompt can cover several kinds of access, "read 2 items: “a”, “b”; delete “c”; for the
/// asking connections only, …"). Splits on "; " outside the “…” quotes around item labels, so a
/// label containing "; " stays whole; the parts together are the whole sentence (only the
/// separators are dropped). The scope is the last part when it starts with "for ", or (D63) "this
/// app is remembered".
pub fn keyring_parts(access: &str) -> (Vec<&str>, Option<&str>) {
    let mut parts = Vec::new();
    let mut depth = 0u32;
    let mut parens = 0u32;
    let mut start = 0;
    let mut it = access.char_indices().peekable();
    while let Some((i, ch)) = it.next() {
        match ch {
            '\u{201c}' => depth += 1,
            '\u{201d}' => depth = depth.saturating_sub(1),
            // Brackets count only outside the quotes (a label may hold a lone one).
            '(' if depth == 0 => parens += 1,
            ')' if depth == 0 => parens = parens.saturating_sub(1),
            ';' if depth == 0 && parens == 0 && matches!(it.peek(), Some((_, ' '))) => {
                parts.push(&access[start..i]);
                start = i + 2;
                it.next();
            }
            _ => {}
        }
    }
    parts.push(&access[start..]);
    let scope = match parts.last() {
        // D63: "this app is remembered for them: …" replaces the scope when the app is remembered.
        Some(last)
            if parts.len() > 1
                && (last.starts_with("for ") || last.starts_with("this app is remembered")) =>
        {
            parts.pop()
        }
        _ => None,
    };
    (parts, scope)
}

/// The access word of one access part ("read", "write", "create", "delete", "access").
fn part_access(part: &str) -> &'static str {
    if part.starts_with("read ") {
        "read"
    } else if part.starts_with("replace ") {
        "write"
    } else if part.starts_with("create ") {
        "create"
    } else if part.starts_with("delete ") {
        "delete"
    } else {
        "access"
    }
}

/// Whether one access part covers more than one item ("read 3 items: …", "read every item …").
fn part_plural(part: &str) -> bool {
    let rest = part
        .strip_prefix("replace the secret of ")
        .or_else(|| part.split_once(' ').map(|(_, r)| r))
        .unwrap_or("");
    rest.starts_with("every item") || rest.starts_with(|c: char| c.is_ascii_digit())
}

/// The access word of a keyring approval ("read", "write", "create", "delete", "access", or
/// "several" when one prompt covers more than one kind, D62), from the daemon's access sentence.
pub fn keyring_access(access: &str) -> &'static str {
    let (parts, _) = keyring_parts(access);
    let mut kinds = parts.iter().map(|p| part_access(p));
    let first = kinds.next().unwrap_or("access");
    if kinds.all(|k| k == first) {
        first
    } else {
        "several"
    }
}

/// The verb part of a keyring approval's title (" wants to read a secret", " wants to read and
/// delete secrets").
pub fn keyring_verb(access: &str) -> String {
    let (parts, _) = keyring_parts(access);
    let mut verbs: Vec<&str> = Vec::new();
    for p in &parts {
        let v = match part_access(p) {
            "read" => "read",
            "write" => "change",
            "create" => "save",
            "delete" => "delete",
            _ => return " wants keyring access".to_owned(),
        };
        if !verbs.contains(&v) {
            verbs.push(v);
        }
    }
    let plural = parts.len() > 1 || parts.iter().any(|p| part_plural(p));
    match (verbs.as_slice(), plural) {
        ([], _) => " wants keyring access".to_owned(),
        (["save"], false) => " wants to save a new secret".to_owned(),
        (["save"], true) => " wants to save new secrets".to_owned(),
        ([v], false) => format!(" wants to {v} a secret"),
        ([v], true) => format!(" wants to {v} several secrets"),
        (vs, _) => {
            let (last, rest) = vs.split_last().unwrap_or((&"", &[]));
            format!(" wants to {} and {last} secrets", rest.join(", "))
        }
    }
}

/// "a command line (pid 5, /usr/bin/pv)" → "command line".
pub fn requester_kind(requester: &str) -> Option<String> {
    let r = requester.strip_prefix("a ")?;
    let k = r.split(" (").next().unwrap_or(r).trim();
    (!k.is_empty()).then(|| k.to_owned())
}

/// The first letter in upper case.
pub fn capitalise(s: &str) -> String {
    let mut ch = s.chars();
    match ch.next() {
        Some(f) => f.to_uppercase().chain(ch).collect(),
        None => String::new(),
    }
}

// --- D62 batches as rows (design v3, L-Prompts2 cards 3–5) ----------------------------------------

/// One row of a keyring approval's item list: an item label (without its “…” quotes), the kind
/// of access, or a part of the daemon's sentence kept whole when it isn't a plain label list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRow {
    /// The item's label, "+N more", or the part's text after the verb, verbatim.
    pub label: String,
    /// "read", "replace", "create", "delete" or "access".
    pub verb: &'static str,
    /// The daemon's "+N more" (labels it didn't name).
    pub more: bool,
}

/// The verbs the daemon starts an access part with, longest first, and their row words.
const BATCH_VERBS: [(&str, &str); 4] = [
    ("replace the secret of ", "replace"),
    ("read ", "read"),
    ("create ", "create"),
    ("delete ", "delete"),
];

fn split_verb(part: &str) -> (&'static str, &str) {
    BATCH_VERBS
        .iter()
        .find_map(|(head, word)| part.strip_prefix(head).map(|rest| (*word, rest)))
        .unwrap_or(("access", part))
}

/// A `“…”` label at the start of `s` (nested quotes counted): its inside and what follows.
fn quoted(s: &str) -> Option<(&str, &str)> {
    let inner = s.strip_prefix('\u{201c}')?;
    let mut depth = 1u32;
    for (i, ch) in inner.char_indices() {
        match ch {
            '\u{201c}' => depth += 1,
            '\u{201d}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&inner[..i], &inner[i + ch.len_utf8()..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// `“a”, “b”, +2 more` → labels and the "+N more" tail; `None` unless that is the whole text.
fn label_list(s: &str) -> Option<(Vec<&str>, Option<&str>)> {
    let mut labels = Vec::new();
    let mut rest = s;
    loop {
        if let Some(more) = rest.strip_prefix('+') {
            let n = more.strip_suffix(" more")?;
            return (n.parse::<u32>().is_ok() && !labels.is_empty())
                .then_some((labels, Some(rest)));
        }
        let (label, after) = quoted(rest)?;
        labels.push(label);
        if after.is_empty() {
            return Some((labels, None));
        }
        rest = after.strip_prefix(", ")?;
    }
}

/// How many items a split label list stands for: the labels plus the daemon's "+N more".
fn list_count(labels: &[&str], more: Option<&str>) -> Option<u32> {
    let shown = u32::try_from(labels.len()).ok()?;
    let rest = match more {
        Some(m) => m.strip_prefix('+')?.strip_suffix(" more")?.parse().ok()?,
        None => 0,
    };
    shown.checked_add(rest)
}

/// `"3 items: …"` → 3 and the list.
fn counted_list(rest: &str) -> Option<(u32, &str)> {
    let (n, list) = rest.split_once(" items: ")?;
    Some((n.parse().ok()?, list))
}

/// A keyring approval's access parts as rows (D62): each named item on its own row with its kind
/// of access, the daemon's "+N more" as a row, and any part that isn't a plain list of labels
/// ("every item in the keyring (4 items)", "“x” (it may then change only what it created)") kept
/// whole as one row. Nothing of the access parts is dropped: only the verbs move from the text to
/// [`BatchRow::verb`] and the quotes come off whole labels. The scope tail isn't a row (see
/// [`keyring_parts`]).
pub fn batch_rows(access: &str) -> Vec<BatchRow> {
    let (parts, _) = keyring_parts(access);
    let mut rows = Vec::new();
    for part in parts {
        let (verb, rest) = split_verb(part);
        // The split must add up to the count the daemon gives (a bare label is one item): a
        // label that itself contains `”, “` or `”, +N more` would otherwise become several rows
        // while the title counts one. Such a part stays one verbatim row.
        let list = match counted_list(rest) {
            Some((n, l)) => {
                label_list(l).filter(|(labels, more)| list_count(labels, *more) == Some(n))
            }
            None => label_list(rest).filter(|(labels, more)| labels.len() == 1 && more.is_none()),
        };
        match list {
            Some((labels, more)) => {
                rows.extend(labels.into_iter().map(|l| BatchRow {
                    label: l.to_owned(),
                    verb,
                    more: false,
                }));
                if let Some(m) = more {
                    rows.push(BatchRow {
                        label: m.to_owned(),
                        verb,
                        more: true,
                    });
                }
            }
            None => rows.push(BatchRow {
                label: rest.to_owned(),
                verb,
                more: false,
            }),
        }
    }
    rows
}

/// How many items a keyring approval covers, when the daemon's text says it for every part
/// ("read 3 items: …" = 3, "“x”" = 1, "every item in the keyring (4 items)" = 4).
pub fn batch_count(access: &str) -> Option<u32> {
    let (parts, _) = keyring_parts(access);
    let mut total = 0u32;
    for part in parts {
        let (_, rest) = split_verb(part);
        let n = if let Some((n, _)) = counted_list(rest) {
            n
        } else if let Some(n) = rest
            .strip_prefix("every item in the keyring (")
            .and_then(|r| r.strip_suffix(" items)"))
        {
            n.parse().ok()?
        } else if rest.starts_with('\u{201c}') || rest == "an item" {
            1
        } else {
            return None;
        };
        total = total.checked_add(n)?;
    }
    Some(total)
}

/// [`keyring_verb`] with the count when one kind of access covers several items the daemon
/// counted (" wants to read 3 secrets", " wants to save 2 new secrets").
pub fn keyring_verb_counted(access: &str) -> String {
    let n = batch_count(access).filter(|n| *n > 1);
    match (keyring_access(access), n) {
        ("read", Some(n)) => format!(" wants to read {n} secrets"),
        ("write", Some(n)) => format!(" wants to change {n} secrets"),
        ("create", Some(n)) => format!(" wants to save {n} new secrets"),
        ("delete", Some(n)) => format!(" wants to delete {n} secrets"),
        _ => keyring_verb(access),
    }
}

/// Which of `rows` the daemon added since `before` (the prompt's previous text, D62 "more
/// requests joined"): a named item with its access that wasn't there. "+N more" rows are never
/// marked. Display only.
pub fn batch_joined(before: Option<&str>, rows: &[BatchRow]) -> Vec<bool> {
    let Some(before) = before else {
        return vec![false; rows.len()];
    };
    let old = batch_rows(before);
    rows.iter()
        .map(|r| !r.more && !old.iter().any(|o| o.verb == r.verb && o.label == r.label))
        .collect()
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    const SCOPE: &str = "for the asking connections only, until they close or the vault locks";

    #[test]
    fn rows_keep_every_part() {
        let t = format!(
            "read 3 items: \u{201c}a, b\u{201d}, \u{201c}c\u{201d}, +1 more; delete \u{201c}d\u{201d}; \
             create \u{201c}e\u{201d} (it may then change only what it created); read every item \
             in the keyring (4 items); {SCOPE}"
        );
        let rows = batch_rows(&t);
        let labels: Vec<_> = rows
            .iter()
            .map(|r| (r.verb, r.label.as_str(), r.more))
            .collect();
        assert_eq!(
            labels,
            vec![
                ("read", "a, b", false),
                ("read", "c", false),
                ("read", "+1 more", true),
                ("delete", "d", false),
                (
                    "create",
                    "\u{201c}e\u{201d} (it may then change only what it created)",
                    false
                ),
                ("read", "every item in the keyring (4 items)", false),
            ]
        );
        assert_eq!(batch_count(&t), Some(3 + 1 + 1 + 4));
        assert_eq!(keyring_verb_counted(&t), keyring_verb(&t));
    }

    #[test]
    fn counts_and_titles() {
        let t = format!(
            "read 3 items: \u{201c}a\u{201d}, \u{201c}b\u{201d}, \u{201c}c\u{201d}; {SCOPE}"
        );
        assert_eq!(batch_count(&t), Some(3));
        assert_eq!(keyring_verb_counted(&t), " wants to read 3 secrets");
        let one = format!("read \u{201c}a\u{201d}; {SCOPE}");
        assert_eq!(keyring_verb_counted(&one), " wants to read a secret");
        assert_eq!(batch_count("read something odd"), None);
        // A malformed list stays whole.
        let odd = batch_rows("read 2 items: \u{201c}a\u{201d} and more");
        assert_eq!(odd.len(), 1);
        assert_eq!(odd[0].label, "2 items: \u{201c}a\u{201d} and more");
    }

    /// Security review: a label that itself contains `”, “` or `”, +N more` is not split into
    /// rows that disagree with the daemon's count; the part stays one verbatim row.
    #[test]
    fn a_label_with_list_punctuation_stays_one_row() {
        let one = format!("delete \u{201c}Bank\u{201d}, \u{201c}Mail\u{201d}; {SCOPE}");
        let rows = batch_rows(&one);
        assert_eq!(batch_count(&one), Some(1));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verb, "delete");
        assert_eq!(rows[0].label, "\u{201c}Bank\u{201d}, \u{201c}Mail\u{201d}");
        let tail = format!("read \u{201c}x\u{201d}, +5 more\u{201d}; {SCOPE}");
        let rows = batch_rows(&tail);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].more);
        assert_eq!(rows[0].label, "\u{201c}x\u{201d}, +5 more\u{201d}");
        // In a counted list: 2 items, but the labels split into 3.
        let counted = format!(
            "read 2 items: \u{201c}a\u{201d}, \u{201c}b\u{201d}, \u{201c}c\u{201d}; {SCOPE}"
        );
        let rows = batch_rows(&counted);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].label,
            "2 items: \u{201c}a\u{201d}, \u{201c}b\u{201d}, \u{201c}c\u{201d}"
        );
        // A "+N more" that doesn't add up stays whole too.
        let more = format!("read 5 items: \u{201c}a\u{201d}, +1 more; {SCOPE}");
        assert_eq!(batch_rows(&more).len(), 1);
        let ok = format!("read 5 items: \u{201c}a\u{201d}, +4 more; {SCOPE}");
        assert_eq!(batch_rows(&ok).len(), 2);
    }

    #[test]
    fn joined_rows_are_marked() {
        let before = format!("read 2 items: \u{201c}a\u{201d}, \u{201c}b\u{201d}; {SCOPE}");
        let now = format!(
            "read 3 items: \u{201c}a\u{201d}, \u{201c}b\u{201d}, \u{201c}c\u{201d}; delete \u{201c}a\u{201d}; {SCOPE}"
        );
        let rows = batch_rows(&now);
        assert_eq!(
            batch_joined(Some(&before), &rows),
            vec![false, false, true, true]
        );
        assert_eq!(batch_joined(None, &rows), vec![false; 4]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers() {
        assert_eq!(program_name("/usr/bin/ssh (pid 1: ssh x)"), "ssh");
        assert_eq!(
            program_name("firefox (/usr/lib/firefox/firefox)"),
            "firefox"
        );
        assert_eq!(program_name(""), "An unknown program");
        assert_eq!(
            split_unverified("python3 /tmp/x.py (unverified: an interpreter)"),
            ("python3 /tmp/x.py", Some("an interpreter"))
        );
        assert_eq!(split_unverified("firefox"), ("firefox", None));
        assert_eq!(keyring_verb("replace “x”"), " wants to change a secret");
        assert_eq!(keyring_access("delete “x”"), "delete");
        assert_eq!(
            keyring_verb("read “x”; for this connection only"),
            " wants to read a secret"
        );
        // D62 batches.
        let batch = "read 2 items: “a; b”, “c”; delete “d”; for the asking connections only, \
                     until they close or the vault locks";
        let (parts, scope) = keyring_parts(batch);
        assert_eq!(parts, vec!["read 2 items: “a; b”, “c”", "delete “d”"]);
        assert_eq!(
            scope,
            Some("for the asking connections only, until they close or the vault locks")
        );
        assert_eq!(keyring_access(batch), "several");
        assert_eq!(keyring_verb(batch), " wants to read and delete secrets");
        assert_eq!(
            keyring_verb("read 3 items: “a”, “b”, “c”; for x"),
            " wants to read several secrets"
        );
        assert_eq!(keyring_access("read 3 items: “a”; for x"), "read");
        assert_eq!(
            keyring_verb("replace the secret of 2 items: “a”, “b”; for x"),
            " wants to change several secrets"
        );
        assert_eq!(
            keyring_verb(
                "read “a”; replace the secret of “b”; create “c” (it may then change only what it created); for x"
            ),
            " wants to read, change and save secrets"
        );
        assert_eq!(
            keyring_verb("read every item in the keyring (4 items); for x"),
            " wants to read several secrets"
        );
        assert_eq!(keyring_parts("read “x”"), (vec!["read “x”"], None));
        let rec = "pvault: remembered keyring apps, device abababababababab (kept by the daemon, \
                   D63; don't edit)";
        let kv = &keyring_vault_ids([("v1", false), ("v2", true)])[..];
        assert_eq!(kv, ["v2"]);
        assert!(is_system_item("secure_note", rec, "v2", kv));
        let d64 = "pvault: quick-unlock setting, device abababababababab (kept by the daemon, D64; \
                   don't edit)";
        assert!(is_system_item("secure_note", d64, "v2", kv));
        assert!(!is_system_item("secure_note", d64, "v1", kv));
        let lock =
            "pvault: lock settings, device abababababababab (kept by the daemon; don't edit)";
        assert!(is_system_item("secure_note", lock, "v2", kv));
        // A note planted in another vault, or with a looser title, stays visible.
        assert!(!is_system_item("secure_note", rec, "v1", kv));
        assert!(!is_system_item("secure_note", rec, "v2", &[]));
        assert!(!is_system_item("login", rec, "v2", kv));
        for t in [
            "pvault: remembered keyring apps, device ab (kept by the daemon, D63; don't edit)",
            "pvault: remembered keyring apps, device ABABABABABABABAB (kept by the daemon, D63; \
             don't edit)",
            "pvault: remembered keyring apps, device abababababababab",
            "pvault: remembered keyring apps, device abababababababab (kept by the daemon, D63; \
             don't edit) and more",
        ] {
            assert!(!is_system_item("secure_note", t, "v2", kv), "{t}");
        }
        // D63: the remembered scope, and a reason in brackets that holds "; ".
        let (parts, scope) = keyring_parts(
            "read “a (b”; this app is remembered for them: no touch next time, also after a \
             reboot (remove it in Settings)",
        );
        assert_eq!(parts, vec!["read “a (b”"]);
        assert!(scope.is_some_and(|s| s.starts_with("this app is remembered")));
        let (parts, scope) = keyring_parts(
            "delete “x”; for the asking connections only, until they close or the keyring closes \
             (this app can't be remembered: a; b)",
        );
        assert_eq!(parts, vec!["delete “x”"]);
        assert!(scope.is_some_and(|s| s.ends_with("a; b)")));
        assert_eq!(
            requester_kind("a command line (pid 5, /usr/bin/pv)").as_deref(),
            Some("command line")
        );
        assert_eq!(requester_kind("firefox"), None);
        assert_eq!(capitalise("ssh"), "Ssh");
    }
}
