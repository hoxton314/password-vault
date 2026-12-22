//! Bitwarden, 1Password, KeePassXC, KeePass 2 and Firefox CSV exports (rotation-agent.md §1.3a, D117).
//! Every file here is synthetic and inline: made-up `example` hosts, obviously fake passwords. The
//! headers are the programs' own.

use pvault_core::encoding::ItemId;
use pvault_core::import::*;
use pvault_core::model::{
    self, CommonDetails, CommonOverview, Details, DetailsBody, FieldKind, HistoryReason, ItemType,
    LoginDetails, LoginOverview, Overview, OverviewBody, SourceKind, UrlEntry,
};
use pvault_core::otp::{OtpAlgorithm, OtpKind};
use pvault_core::rng::{FixedRng, OsRng};
use pvault_core::secret::{SecretBytes, SecretString};

const BITWARDEN: &str = "folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp";
const ONE_PASSWORD: &str = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes";
const KEEPASSXC: &str = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"";
const KEEPASS2: &str = "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"";
const FIREFOX: &str = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"";

const URI: &str = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";

fn rng() -> FixedRng {
    FixedRng::new([vec![0x42u8; 1 << 16]])
}

fn parse(text: &str) -> Result<ParsedCsv, ImportError> {
    parse_csv(SecretBytes::from_slice(text.as_bytes()), TextEncoding::Utf8)
}

/// Plans `header` plus `rows`, joined with `eol`.
fn plan_eol(header: &str, rows: &[&str], eol: &str, vault: &[VaultLogin<'_>]) -> ImportPlan {
    let mut text = header.to_owned();
    for r in rows {
        text.push_str(eol);
        text.push_str(r);
    }
    build_plan(parse(&text).unwrap(), vault, &mut rng()).unwrap()
}

fn plan(header: &str, rows: &[&str]) -> ImportPlan {
    plan_eol(header, rows, "\n", &[])
}

/// The planned login that starts at `row`.
fn at(p: &ImportPlan, row: u32) -> &PlannedLogin {
    p.entries
        .iter()
        .map(PlanEntry::incoming)
        .find(|e| e.rows[0] == row)
        .unwrap_or_else(|| panic!("no entry starting at row {row}"))
}

fn urls(p: &PlannedLogin) -> Vec<&str> {
    p.urls
        .iter()
        .map(|u| match u {
            UrlEntry::Web(w) => {
                assert_eq!(w.mode, model::WebMode::Host, "D7");
                w.value.as_str()
            }
            UrlEntry::AndroidApp(a) => {
                assert!(a.cert_sha256.is_empty(), "unpinned: never matched");
                a.package.as_str()
            }
            UrlEntry::Raw(_) => panic!("raw"),
        })
        .collect()
}

fn flags(p: &PlannedLogin) -> Vec<(u32, FlagKind)> {
    p.flags.iter().map(|f| (f.row, f.kind)).collect()
}

fn skipped(p: &ImportPlan) -> Vec<(u32, NotImportedReason)> {
    p.not_imported.iter().map(|n| (n.row, n.reason)).collect()
}

fn notes(p: &PlannedLogin) -> Option<&str> {
    p.notes.as_ref().map(SecretString::expose_secret)
}

fn fields(p: &PlannedLogin) -> Vec<(&str, &str)> {
    p.fields
        .iter()
        .map(|f| (f.label.as_str(), f.value.expose_secret()))
        .collect()
}

/// The new item's parts, checked against the model's own encoder and decoder.
fn item(p: &PlannedLogin) -> (Overview, Details) {
    let (ov, det) = p.to_new_item(1_700_000_000_000, &mut OsRng).unwrap();
    let ov_bytes = model::encode_overview(&ov).unwrap();
    let det_bytes = model::encode_details(&det).unwrap();
    assert_eq!(
        model::decode_overview(ItemType::Login, &ov_bytes).unwrap(),
        ov
    );
    assert_eq!(
        model::decode_details(ItemType::Login, det_bytes.expose_secret()).unwrap(),
        det
    );
    (ov, det)
}

fn source_kind(ov: &Overview) -> SourceKind {
    let OverviewBody::Login(l) = &ov.body else {
        panic!()
    };
    let r = l.rotation.as_ref().unwrap();
    assert!(r.needs_rotation, "D12: every imported item");
    l.source.as_ref().unwrap().kind.clone()
}

// ---------------------------------------------------------------------------------------------------
// Detection

#[test]
fn every_header_is_detected() {
    let edge = "name,url,username,password,note";
    let apple = "Title,URL,Username,Password,Notes,OTPAuth";
    for (header, format, name) in [
        (edge, ImportFormat::Edge, "Microsoft Edge"),
        (apple, ImportFormat::Apple, "Apple Passwords"),
        (BITWARDEN, ImportFormat::Bitwarden, "Bitwarden"),
        // An organisation's export has `collections` instead of `folder,favorite`.
        (
            "collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
            ImportFormat::Bitwarden,
            "Bitwarden",
        ),
        (ONE_PASSWORD, ImportFormat::OnePassword, "1Password"),
        (KEEPASSXC, ImportFormat::KeePassXc, "KeePassXC"),
        (KEEPASS2, ImportFormat::KeePass2, "KeePass 2"),
        (FIREFOX, ImportFormat::Firefox, "Firefox"),
    ] {
        // As written, in capitals, in reverse order, after a BOM: always by name.
        let mut reversed: Vec<&str> = header.split(',').collect();
        reversed.reverse();
        for h in [
            header.to_owned(),
            header.to_ascii_uppercase(),
            reversed.join(","),
            format!("\u{feff}{header}\r\n"),
        ] {
            let p = parse(&h).unwrap_or_else(|e| panic!("{h}: {e}"));
            assert_eq!(p.format(), format, "{h}");
            assert_eq!(p.format().name(), name);
        }
    }
}

#[test]
fn the_more_specific_header_wins() {
    // Apple's six columns plus one of 1Password's.
    let apple = "Title,URL,Username,Password,Notes,OTPAuth";
    for extra in ["Favorite", "Archived", "Tags"] {
        let p = parse(&format!("{apple},{extra}")).unwrap();
        assert_eq!(p.format(), ImportFormat::OnePassword, "{extra}");
    }
    let p = parse(&format!("{apple},Colour")).unwrap();
    assert_eq!(p.format(), ImportFormat::Apple);
    assert_eq!(p.extra_columns(), ["Colour"]);
    // Edge plus a column Firefox has too: `name` makes it Edge's.
    let p = parse("name,url,username,password,guid").unwrap();
    assert_eq!(p.format(), ImportFormat::Edge);
}

#[test]
fn ambiguous_and_unknown_headers_are_refused() {
    for header in [
        // Fits KeePassXC and Apple / 1Password, neither more specific.
        "Group,Title,URL,Username,Password,Notes,OTPAuth",
        "Group,Title,URL,Username,Password,OTPAuth,Tags",
        // Fits Edge and Bitwarden.
        "type,name,login_uri,login_username,login_password,url,username,password",
        // Firefox columns with another program's title.
        "title,url,username,password,guid",
        // No format.
        "url,username,password",
        "Title,Url,Username,Password,Favorite",
        "Account,Login Name,Password",
    ] {
        let e = parse(header).unwrap_err();
        let columns = header.split(',').count();
        assert_eq!(e, ImportError::UnknownFormat { columns }, "{header}");
        for program in [
            "Edge",
            "Apple",
            "Bitwarden",
            "1Password",
            "KeePass",
            "Firefox",
        ] {
            assert!(e.to_string().contains(program), "{e}");
        }
    }
    assert_eq!(
        parse(&format!("{BITWARDEN},LOGIN_URI")).unwrap_err(),
        ImportError::DuplicateColumn {
            column: Column::Named("login_uri")
        }
    );
}

// ---------------------------------------------------------------------------------------------------
// Bitwarden

#[test]
fn bitwarden_login() {
    let p = plan(
        BITWARDEN,
        &[
            "Work,1,login,Example,\"line one\nline two\",\"PIN: 0000\nHint: a: b\",0,,https://login.example.com/,alice,fake-bw-1,JBSW Y3DP EHPK 3PXP",
            ",,login,Bare host,,,0,,shop.example.org,bob,fake-bw-2,",
        ],
    );
    assert_eq!(p.format, ImportFormat::Bitwarden);
    assert_eq!(
        p.extra_columns,
        ["folder", "favorite", "reprompt", "archivedDate"]
    );
    assert!(p.not_imported.is_empty());

    let a = at(&p, 2);
    assert_eq!(a.title, "Example");
    assert_eq!(a.username.as_deref(), Some("alice"));
    assert_eq!(a.password.expose_secret(), "fake-bw-1");
    assert_eq!(notes(a), Some("line one\nline two"));
    assert_eq!(fields(a), [("PIN", "0000"), ("Hint", "a: b")]);
    assert!(a.flags.is_empty());
    let otp = a.otp.as_ref().unwrap();
    assert!(matches!(otp.kind, OtpKind::Totp { period } if period.get() == 30));
    assert_eq!((otp.algorithm, otp.digits.get()), (OtpAlgorithm::Sha1, 6));
    assert_eq!(otp.secret.expose_secret(), b"Hello!\xde\xad\xbe\xef");

    let (ov, det) = item(a);
    assert_eq!(source_kind(&ov), SourceKind::Bitwarden);
    let stored: Vec<(&str, &str)> = det
        .common
        .custom_fields
        .iter()
        .map(|f| {
            assert_eq!(f.kind, FieldKind::Hidden);
            (f.label.as_str(), f.value.expose_secret())
        })
        .collect();
    assert_eq!(stored, [("PIN", "0000"), ("Hint", "a: b")]);

    // A URI without a scheme gets https://.
    assert_eq!(urls(at(&p, 3)), ["https://shop.example.org"]);
}

#[test]
fn bitwarden_uris() {
    let p = plan(
        BITWARDEN,
        &[
            // Two sites, two addresses on one of them, an app, and commas inside a URL.
            ",,login,Many,,,0,,\"https://a.example.com/x,y?q=1,2,https://a.example.com/login,http://b.example.org,androidapp://com.example.app\",alice,fake-bw-1,",
            // One unusable URI: the others stay, the row is flagged.
            ",,login,Partly,,,0,,\"https://c.example.com,iosapp://com.example.ios\",bob,fake-bw-2,",
            ",,login,App only,,,0,,androidapp://com.example.only,carol,fake-bw-3,",
            ",,login,No address,,,0,,,dave,fake-bw-4,",
        ],
    );
    let many = at(&p, 2);
    assert_eq!(
        urls(many),
        [
            "https://a.example.com/x,y?q=1,2",
            "https://a.example.com/login",
            "http://b.example.org",
            "com.example.app"
        ]
    );
    assert_eq!(flags(many), [(2, FlagKind::AndroidAppUnpinned)]);
    let partly = at(&p, 3);
    assert_eq!(urls(partly), ["https://c.example.com"]);
    assert_eq!(flags(partly), [(3, FlagKind::InvalidUrl)]);
    assert_eq!(urls(at(&p, 4)), ["com.example.only"]);
    assert!(urls(at(&p, 5)).is_empty() && at(&p, 5).flags.is_empty());
    for e in &p.entries {
        item(e.incoming());
    }
}

/// Rows with several URIs in the dedup rules of §1.5: any URI's site is a key.
#[test]
fn bitwarden_uris_in_the_dedup_rules() {
    let p = plan(
        BITWARDEN,
        &[
            ",,login,A,,,0,,https://a.example.com,alice,fake-same,",
            ",,login,B,,,0,,https://b.example.org,alice,fake-same,",
            // Shares a site with both rows above: all three are one login.
            ",,login,C,,,0,,\"https://b.example.org,https://a.example.com,https://c.example.net\",alice,fake-same,",
            // The second URI's site with another password.
            ",,login,D,,,0,,\"https://d.example.com,https://c.example.net\",alice,fake-other,",
        ],
    );
    assert_eq!(p.entries.len(), 2);
    let a = at(&p, 2);
    assert_eq!((a.rows.as_slice(), a.title.as_str()), (&[2, 3, 4][..], "A"));
    assert_eq!(
        urls(a),
        [
            "https://a.example.com",
            "https://b.example.org",
            "https://c.example.net"
        ]
    );
    let d = at(&p, 5);
    assert!(a.export_conflict_group.is_some());
    assert_eq!(a.export_conflict_group, d.export_conflict_group);
    assert_eq!(p.counts().merged_rows, 2);
}

#[test]
fn bitwarden_too_many_uris_are_flagged() {
    let uris: Vec<String> = (0..70)
        .map(|i| format!("https://h{i}.example.com"))
        .collect();
    let row = format!(",,login,Many,,,0,,\"{}\",alice,fake-bw,", uris.join(","));
    let p = plan(BITWARDEN, &[&row]);
    let e = at(&p, 2);
    assert_eq!(e.urls.len(), MAX_URLS_PER_ITEM);
    assert_eq!(flags(e), [(2, FlagKind::UrlsDropped)]);
    item(e);
}

#[test]
fn bitwarden_other_records_and_empty_passwords_are_listed() {
    let p = plan(
        BITWARDEN,
        &[
            ",,note,Wi-Fi,the note text,PIN: 0000,0,,,,,",
            ",,card,Card,,,0,,,,,",
            ",,identity,Me,,,0,,,,,",
            ",,Login,No password,,,0,,https://a.example.com,alice,,JBSWY3DPEHPK3PXP",
        ],
    );
    assert!(p.entries.is_empty());
    assert_eq!(
        skipped(&p),
        [
            (2, NotImportedReason::NotALogin),
            (3, NotImportedReason::NotALogin),
            (4, NotImportedReason::NotALogin),
            (5, NotImportedReason::PasskeyOrNoPassword),
        ]
    );
    let had: Vec<(bool, bool, bool)> = p
        .not_imported
        .iter()
        .map(|n| (n.had_otp, n.had_notes, n.had_fields))
        .collect();
    assert_eq!(
        had,
        [
            (false, true, true),
            (false, false, false),
            (false, false, false),
            (true, false, false)
        ]
    );
    assert_eq!(p.counts().not_imported, 4);
}

// ---------------------------------------------------------------------------------------------------
// One-time codes

#[test]
fn otp_values_per_format() {
    const BARE: &str = "JBSWY3DPEHPK3PXP";
    // (cell, parses in Bitwarden, parses elsewhere)
    for (cell, bitwarden, others) in [
        (URI, true, true),
        // A bare seed only in a Bitwarden file (§1.3a).
        (BARE, true, false),
        ("steam://JBSWY3DPEHPK3PXP", false, false),
        (
            "otpauth://totp/Steam:a?secret=JBSWY3DPEHPK3PXP&encoder=steam",
            false,
            false,
        ),
        // Too short: §1.3's strict rules.
        ("JBSWY3DP", false, false),
        ("not a seed!", false, false),
    ] {
        for (format, header, row) in [
            (
                ImportFormat::Bitwarden,
                BITWARDEN,
                format!(",,login,T,,,0,,https://a.example.com,u,fake-1,{cell}"),
            ),
            (
                ImportFormat::OnePassword,
                ONE_PASSWORD,
                format!("T,https://a.example.com,u,fake-1,{cell},false,false,,"),
            ),
            (
                ImportFormat::KeePassXc,
                KEEPASSXC,
                format!("Root,T,u,fake-1,https://a.example.com,,{cell},0,,"),
            ),
        ] {
            let p = plan(header, &[&row]);
            let e = at(&p, 2);
            let ok = if format == ImportFormat::Bitwarden {
                bitwarden
            } else {
                others
            };
            assert_eq!(e.otp.is_some(), ok, "{format:?}");
            assert!(e.totp_seed_exposed());
            if ok {
                assert!(e.hidden_otps.is_empty() && e.flags.is_empty());
            } else {
                assert_eq!(flags(e), [(2, FlagKind::UnparsedOtp)]);
                assert_eq!(e.hidden_otps[0].label, UNPARSED_OTP_LABEL);
                assert_eq!(e.hidden_otps[0].value.expose_secret(), cell);
                assert!(e.notes.is_none(), "never in the notes");
            }
            item(e);
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// 1Password

#[test]
fn one_password_plan() {
    let p = plan(
        ONE_PASSWORD,
        &[
            &format!(
                "Example,\"https://login.example.com/a,b\",alice,\"fake,op\"\"1\",{URI},true,false,Work;Shared stuff;work,\"one\ntwo\""
            ),
            "Old,https://old.example.com,bob,fake-op-2,,false,true,\"a, b\",",
            "Passkey,https://pk.example.com,carol,,,false,false,,",
            "Just a password,,,fake-op-3,,false,false,,",
        ],
    );
    assert_eq!(p.format, ImportFormat::OnePassword);
    assert_eq!(p.extra_columns, ["Favorite"]);
    let a = at(&p, 2);
    assert_eq!(urls(a), ["https://login.example.com/a,b"]);
    assert_eq!(a.password.expose_secret(), "fake,op\"1");
    assert_eq!(a.tags, ["Work", "Shared stuff"]);
    assert_eq!(notes(a), Some("one\ntwo"));
    assert!(a.otp.is_some() && !a.archived);
    let (ov, _) = item(a);
    assert_eq!(source_kind(&ov), SourceKind::OnePassword);
    assert_eq!(ov.common.tags, ["Work", "Shared stuff"]);
    assert_eq!(ov.common.archived_at, None);

    let old = at(&p, 3);
    assert!(old.archived);
    assert_eq!(old.tags, ["a", "b"]);
    let (ov, _) = item(old);
    assert_eq!(ov.common.archived_at, Some(1_700_000_000_000));

    assert_eq!(skipped(&p), [(4, NotImportedReason::PasskeyOrNoPassword)]);
    assert_eq!(at(&p, 5).title, "Just a password");
    assert!(at(&p, 5).flags.is_empty());
}

#[test]
fn merged_rows_are_archived_only_together() {
    let row = |site: &str, archived: &str, tag: &str| {
        format!("T,https://{site}.example.com,u,fake-1,,false,{archived},{tag},")
    };
    let rows = [row("a", "true", "x"), row("a", "false", "y")];
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    let p = plan(ONE_PASSWORD, &rows);
    assert!(!at(&p, 2).archived);
    assert_eq!(at(&p, 2).tags, ["x", "y"]);
    let rows = [row("a", "true", ""), row("b", "TRUE", "")];
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    let p = plan(ONE_PASSWORD, &rows);
    assert_eq!(at(&p, 2).rows, [2, 3]);
    assert!(at(&p, 2).archived);
}

#[test]
fn overlong_tags_are_cut_and_flagged() {
    let long = "x".repeat(80);
    let p = plan(
        ONE_PASSWORD,
        &[&format!("T,https://a.example.com,u,fake-1,,,,{long},")],
    );
    let e = at(&p, 2);
    assert_eq!(e.tags, ["x".repeat(64)]);
    assert_eq!(flags(e), [(2, FlagKind::TagsCut)]);
    item(e);
}

// ---------------------------------------------------------------------------------------------------
// KeePass

#[test]
fn keepassxc_groups_and_recycle_bin() {
    let row = |group: &str, host: &str| {
        format!(
            "\"{group}\",\"T {host}\",\"u\",\"fake-{host}\",\"https://{host}.example.com\",\"\",\"\",\"0\",\"2026-01-01T00:00:00Z\",\"2026-01-01T00:00:00Z\""
        )
    };
    let rows = [
        row("Root", "a"),
        row("Root/Mail", "b"),
        row("Passwords/Work/Servers", "c"),
        row("Root/Recycle Bin", "d"),
        row("Root/Recycle Bin/Mail", "e"),
        row("Root/Recycle Bins", "f"),
    ];
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    let p = plan(KEEPASSXC, &rows);
    assert_eq!(p.extra_columns, ["Icon", "Created"]);
    assert!(at(&p, 2).tags.is_empty());
    assert_eq!(at(&p, 3).tags, ["Mail"]);
    assert_eq!(at(&p, 4).tags, ["Work/Servers"]);
    assert_eq!(at(&p, 7).tags, ["Recycle Bins"]);
    assert_eq!(
        skipped(&p),
        [
            (5, NotImportedReason::InRecycleBin),
            (6, NotImportedReason::InRecycleBin)
        ]
    );
    let (ov, _) = item(at(&p, 3));
    assert_eq!(source_kind(&ov), SourceKind::KeePass);
    assert_eq!(ov.common.tags, ["Mail"]);
}

/// KeePass 2 writes `\"` and `\\` inside quotes (KeePassCsv1.cs), not RFC 4180's `""`: read as RFC
/// 4180, a password with a backslash would come out wrong without any error.
#[test]
fn keepass2_backslash_escapes() {
    for eol in ["\r\n", "\n", "\r"] {
        let p = plan_eol(
            KEEPASS2,
            &[
                r#""Sample, one","al\"ice","fa\\ke\"-\\\\1\\","https://a.example.com/x,y","first
second \"quoted\"""#,
                r#""","bob","fake-2","http://b.example.com","""#,
                r#""Empty","carol","","https://c.example.com","""#,
            ],
            eol,
            &[],
        );
        assert_eq!(p.format, ImportFormat::KeePass2);
        assert_eq!(p.rows, 3);
        let a = at(&p, 2);
        assert_eq!(a.title, "Sample, one");
        assert_eq!(a.username.as_deref(), Some("al\"ice"));
        assert_eq!(a.password.expose_secret(), r#"fa\ke"-\\1\"#);
        assert_eq!(urls(a), ["https://a.example.com/x,y"]);
        assert_eq!(notes(a), Some("first\nsecond \"quoted\""));
        assert_eq!(at(&p, 3).title, "b.example.com");
        assert_eq!(skipped(&p), [(4, NotImportedReason::PasskeyOrNoPassword)]);
        assert_eq!(source_kind(&item(a).0), SourceKind::KeePass);
    }
    // Cut off inside a cell, right after an escaped quote.
    assert_eq!(
        parse(&format!("{KEEPASS2}\r\n\"T\",\"u\",\"fake\\\"")).unwrap_err(),
        ImportError::UnterminatedQuote {
            row: 2,
            column: Column::Named("Password")
        }
    );
    // Everywhere else a backslash is just a character.
    let p = plan(
        KEEPASSXC,
        &[r#""Root","T","u","fake\\1\","","","","","","""#],
    );
    assert_eq!(at(&p, 2).password.expose_secret(), r"fake\\1\");
}

// ---------------------------------------------------------------------------------------------------
// Firefox

#[test]
fn firefox_plan() {
    let p = plan_eol(
        FIREFOX,
        &[
            "\"chrome://FirefoxAccounts\",\"0123\",\"{\"\"fake\"\":1}\",\"Firefox Accounts credentials\",,\"{0}\",\"1\",\"1\",\"1\"",
            "\"https://login.example.com\",\"alice\",\"fa\"\"ke,ff-1\",,\"https://login.example.com\",\"{1}\",\"1\",\"1\",\"1\"",
            "\"http://192.0.2.1:8080\",\"admin\",\"fake-ff-2\",\"Router, admin\",,\"{2}\",\"1\",\"1\",\"1\"",
            "\"https://empty.example.com\",\"bob\",\"\",,\"\",\"{3}\",\"1\",\"1\",\"1\"",
        ],
        "\r\n",
        &[],
    );
    assert_eq!(p.format, ImportFormat::Firefox);
    assert_eq!(
        p.extra_columns,
        ["formActionOrigin", "guid", "timeCreated", "timeLastUsed"]
    );
    assert_eq!(
        skipped(&p),
        [
            (2, NotImportedReason::BrowserInternal),
            (5, NotImportedReason::PasskeyOrNoPassword)
        ]
    );
    // No title in the file: the host.
    let a = at(&p, 3);
    assert_eq!(a.title, "login.example.com");
    assert_eq!(a.password.expose_secret(), "fa\"ke,ff-1");
    assert!(a.flags.is_empty());
    assert_eq!(source_kind(&item(a).0), SourceKind::Firefox);
    // An HTTP-authentication row is an ordinary login on that origin.
    let realm = at(&p, 4);
    assert_eq!(realm.title, "192.0.2.1");
    assert_eq!(urls(realm), ["http://192.0.2.1:8080"]);
    assert!(realm.flags.is_empty());
}

/// Two realms on one host are two accounts: both are imported, flagged as a conflict in the export.
#[test]
fn firefox_same_host_keeps_both_passwords() {
    let p = plan(
        FIREFOX,
        &[
            "https://a.example.com,admin,fake-ff-1,Realm one,,{1},1,1,1",
            "https://a.example.com,admin,fake-ff-2,Realm two,,{2},1,1,2",
        ],
    );
    assert_eq!(p.entries.len(), 2);
    assert_eq!(p.counts().export_conflicts, 2);
}

/// The older passwords of an entry's login, as text.
fn older(p: &PlannedLogin) -> Vec<&str> {
    p.older_passwords
        .iter()
        .map(|s| s.expose_secret())
        .collect()
}

/// §1.5 (D121): a source with dates keeps the newest password; the older ones go to its history.
#[test]
fn the_newer_password_wins_when_the_file_has_dates() {
    let p = plan(
        FIREFOX,
        &[
            "https://a.example.com,alice,fake-old,,https://a.example.com,{1},1,9,1000",
            "https://a.example.com,alice,fake-new,,https://a.example.com,{2},1,1,3000",
            "https://a.example.com,alice,fake-mid,,https://a.example.com,{3},1,1,2000",
        ],
    );
    assert_eq!(p.entries.len(), 1);
    let l = at(&p, 2);
    assert_eq!(l.rows, [2, 3, 4]);
    assert_eq!(l.password.expose_secret(), "fake-new");
    assert_eq!(older(l), ["fake-mid", "fake-old"]);
    assert_eq!(
        flags(l),
        [(2, FlagKind::OlderPassword), (4, FlagKind::OlderPassword)]
    );
    assert_eq!(p.counts().export_conflicts, 0);
    let (_, det) = item(l);
    let DetailsBody::Login(d) = det.body else {
        panic!("not a login")
    };
    let history: Vec<&str> = d
        .history
        .iter()
        .map(|h| h.password.expose_secret())
        .collect();
    assert_eq!(history, ["fake-mid", "fake-old"]);
    assert!(!format!("{p:?}").contains("fake-"), "secret in Debug");
}

#[test]
fn keepassxc_dates_decide_and_the_older_rows_notes_and_code_stay() {
    let row = |pw: &str, notes: &str, when: &str| {
        format!(
            "\"Root\",\"Shop\",\"u\",\"{pw}\",\"https://shop.example.com\",\"{notes}\",\"\",\"0\",\"{when}\",\"2020-01-01T00:00:00Z\""
        )
    };
    let go = |a: &str, b: &str| {
        let rows = [row("fake-1", "one", a), row("fake-2", "", b)];
        plan(
            KEEPASSXC,
            &rows.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    };
    let p = go("2025-12-31T23:59:59Z", "2026-01-01T00:00:00Z");
    assert_eq!(p.entries.len(), 1);
    assert_eq!(at(&p, 2).password.expose_secret(), "fake-2");
    assert_eq!(older(at(&p, 2)), ["fake-1"]);
    assert_eq!(notes(at(&p, 2)), Some("one"));
    // Equally new, undated, or not a date the exporter writes: both stay, flagged as a conflict.
    for (a, b) in [
        ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ("", "2026-01-01T00:00:00Z"),
        ("2026-01-01T00:00:00Z", "01.02.2026 10:00"),
    ] {
        let p = go(a, b);
        assert_eq!(p.entries.len(), 2, "{a} {b}");
        assert_eq!(p.counts().export_conflicts, 2);
    }
}

/// An older login that is also used on a site the newer one isn't: its password is still needed there.
#[test]
fn an_older_login_with_another_site_stays() {
    let p = plan(
        FIREFOX,
        &[
            "https://a.example.com,alice,fake-old,,,{1},1,1,1000",
            "https://b.example.com,alice,fake-old,,,{2},1,1,1000",
            "https://a.example.com,alice,fake-new,,,{3},1,1,2000",
        ],
    );
    assert_eq!(p.entries.len(), 2);
    assert_eq!(p.counts().export_conflicts, 2);
    assert!(
        p.entries
            .iter()
            .all(|e| e.incoming().older_passwords.is_empty())
    );
}

/// The older passwords also reach the history of a vault item the login matches; a second run changes
/// nothing.
#[test]
fn older_passwords_reach_the_vault_items_history() {
    let rows = [
        "https://a.example.com,alice,fake-old,,,{1},1,1,1000",
        "https://a.example.com,alice,fake-new,,,{2},1,1,2000",
    ];
    let first = plan(FIREFOX, &rows);
    let (mut ov, mut det) = item(at(&first, 2));
    let DetailsBody::Login(d) = &mut det.body else {
        panic!("not a login")
    };
    d.history.clear();
    let (urls, username, password) = match (&ov.body, &det.body) {
        (OverviewBody::Login(o), DetailsBody::Login(d)) => (
            o.urls.clone(),
            o.username.clone(),
            d.password.as_ref().unwrap().clone_secret(),
        ),
        _ => panic!("not a login"),
    };
    let vault = [VaultLogin {
        id: ItemId::from_bytes([7; 16]),
        title: "a",
        urls: &urls,
        username: username.as_deref(),
        password: Some(&password),
    }];
    let p = plan_eol(FIREFOX, &rows, "\n", &vault);
    assert!(matches!(p.entries[..], [PlanEntry::Duplicate { .. }]));
    for changed in [true, false] {
        assert_eq!(
            p.entries[0]
                .apply_to_existing(&mut ov, &mut det, 5, &mut rng())
                .unwrap(),
            changed
        );
        let DetailsBody::Login(d) = &det.body else {
            panic!("not a login")
        };
        assert_eq!(d.password.as_ref().unwrap().expose_secret(), "fake-new");
        assert_eq!(d.history.len(), 1);
        assert_eq!(d.history[0].password.expose_secret(), "fake-old");
    }
}

// ---------------------------------------------------------------------------------------------------
// Across formats

#[test]
fn bom_line_endings_and_multi_line_notes() {
    for (header, row) in [
        (
            BITWARDEN,
            ",,login,T,\"one@two\",,0,,https://a.example.com,u,fake-1,",
        ),
        (
            ONE_PASSWORD,
            "T,https://a.example.com,u,fake-1,,,,,\"one@two\"",
        ),
        (
            KEEPASSXC,
            "Root,T,u,fake-1,https://a.example.com,\"one@two\",,,,",
        ),
        (
            KEEPASS2,
            "\"T\",\"u\",\"fake-1\",\"https://a.example.com\",\"one@two\"",
        ),
    ] {
        for eol in ["\r\n", "\n", "\r"] {
            let row = row.replace('@', eol);
            let p = plan_eol(&format!("\u{feff}{header}"), &[&row, &row], eol, &[]);
            assert_eq!((p.rows, p.entries.len()), (2, 1), "{header}");
            assert_eq!(at(&p, 2).rows, [2, 3]);
            assert_eq!(notes(at(&p, 2)), Some("one\ntwo"), "{header}");
        }
    }
}

#[test]
fn oversized_cells_name_the_formats_own_column() {
    let long = "x".repeat(MAX_FIELDS_BYTES + 1);
    let user = "u".repeat(MAX_USERNAME_BYTES + 1);
    let p = plan(
        BITWARDEN,
        &[
            &format!(",,login,T,,{long},0,,https://a.example.com,u,fake-1,"),
            &format!(",,login,T,,,0,,https://a.example.com,{user},fake-1,"),
        ],
    );
    let column = |n| NotImportedReason::CellTooLarge {
        column: Column::Named(n),
    };
    assert_eq!(
        skipped(&p),
        [(2, column("fields")), (3, column("login_username"))]
    );
    let p = plan(
        KEEPASS2,
        &[&format!(
            "\"T\",\"{user}\",\"fake-1\",\"https://a.example.com\",\"\""
        )],
    );
    assert_eq!(skipped(&p), [(2, column("Login Name"))]);
}

#[test]
fn nothing_secret_in_debug_or_errors() {
    let row = ",,login,T,secret-note,PIN: secret-field,0,,https://a.example.com,u,secret-pw,steam://SECRETSEED";
    let d = format!("{:?}", plan(BITWARDEN, &[row]));
    assert!(!d.to_ascii_lowercase().contains("secret-"), "{d}");
    assert!(!d.contains("SECRETSEED"), "{d}");
    for bad in [
        format!("{BITWARDEN}\n,,login,T,,,0,,https://a.example.com,u,\"secret-pw"),
        format!("{BITWARDEN}\n,,login,T,secret-pw"),
    ] {
        let e = parse(&bad).unwrap_err();
        assert!(!format!("{e} {e:?}").contains("secret"), "{e}");
    }
}

/// A duplicate of a vault item gets what the file has and the item lacks; applying twice changes
/// nothing the second time.
#[test]
fn duplicate_adds_fields_and_tags_but_never_archives() {
    let mut lov = LoginOverview {
        urls: vec![UrlEntry::web("https://a.example.com")],
        username: Some("u".into()),
        ..LoginOverview::default()
    };
    let mut ldet = LoginDetails::default();
    ldet.set_password(
        &mut lov,
        Some(SecretString::from_str_copy("fake-1")),
        5,
        HistoryReason::Edited,
        None,
    );
    let mut common = CommonOverview::new("Mine", 5);
    common.tags = vec!["work".into()];
    let mut ov = Overview::new(common, OverviewBody::Login(lov));
    let mut det = Details::new(CommonDetails::default(), DetailsBody::Login(ldet));
    let apply = |header: &str, row: &str, ov: &mut Overview, det: &mut Details| {
        let plan = {
            let (OverviewBody::Login(l), DetailsBody::Login(d)) = (&ov.body, &det.body) else {
                panic!()
            };
            let vault = [VaultLogin {
                id: ItemId::from_bytes([1; 16]),
                title: &ov.common.title,
                urls: &l.urls,
                username: l.username.as_deref(),
                password: d.password.as_ref(),
            }];
            plan_eol(header, &[row], "\n", &vault)
        };
        let e = &plan.entries[0];
        assert!(matches!(e, PlanEntry::Duplicate { .. }));
        let first = e.apply_to_existing(ov, det, 10, &mut rng()).unwrap();
        let again = e.apply_to_existing(ov, det, 11, &mut rng()).unwrap();
        (first, again)
    };
    assert_eq!(
        apply(
            ONE_PASSWORD,
            "T,https://a.example.com,u,fake-1,,false,true,Work;New,",
            &mut ov,
            &mut det
        ),
        (true, false)
    );
    assert_eq!(ov.common.tags, ["work", "New"]);
    assert_eq!(ov.common.archived_at, None);
    assert_eq!(
        apply(
            BITWARDEN,
            // The second URI is new to the item.
            ",,login,T,,PIN: 0000,0,,\"https://b.example.org,https://a.example.com\",u,fake-1,",
            &mut ov,
            &mut det
        ),
        (true, false)
    );
    assert_eq!(det.common.custom_fields.len(), 1);
    assert_eq!(det.common.custom_fields[0].kind, FieldKind::Hidden);
    let OverviewBody::Login(l) = &ov.body else {
        panic!()
    };
    assert_eq!(l.urls.len(), 2);
    assert!(
        l.rotation
            .as_ref()
            .unwrap()
            .subtasks
            .as_ref()
            .unwrap()
            .notes_review,
        "custom fields were in the plaintext file too"
    );
}
