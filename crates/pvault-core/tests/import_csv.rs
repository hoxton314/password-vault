//! Import parsers and the import plan (rotation-agent.md §1.2–§1.5) over the synthetic fixtures in
//! `tests/data/import/*.csv.fixture` (written by `gen_fixtures.py` there; no real export is ever used;
//! not `*.csv`, which `.gitignore` ignores so a real export can't be committed by accident).

use std::path::PathBuf;

use pvault_core::encoding::ItemId;
use pvault_core::import::*;
use pvault_core::model::{
    self, CommonDetails, CommonOverview, Details, DetailsBody, FieldKind, HistoryReason,
    HistoryVia, ItemType, LoginDetails, LoginOverview, Overview, OverviewBody, RotationReason,
    RotationState, SourceKind, UrlEntry,
};
use pvault_core::rng::FixedRng;
use pvault_core::secret::{SecretBytes, SecretString};

fn fixture(name: &str) -> SecretBytes {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/import")
        .join(format!("{name}.fixture"));
    SecretBytes::from_vec(std::fs::read(path).unwrap())
}

fn rng() -> FixedRng {
    FixedRng::new([vec![0x42u8; 1 << 16]])
}

fn plan_of(name: &str, vault: &[VaultLogin<'_>]) -> ImportPlan {
    let parsed = parse_csv(fixture(name), TextEncoding::Utf8).unwrap();
    build_plan(parsed, vault, &mut rng()).unwrap()
}

fn web_values(p: &PlannedLogin) -> Vec<&str> {
    p.urls
        .iter()
        .map(|u| match u {
            UrlEntry::Web(w) => {
                assert_eq!(
                    w.mode,
                    model::WebMode::Host,
                    "importers create host entries (D7)"
                );
                w.value.as_str()
            }
            UrlEntry::AndroidApp(a) => a.package.as_str(),
            UrlEntry::Raw(_) => "raw",
        })
        .collect()
}

fn by_first_row(plan: &ImportPlan, row: u32) -> &PlanEntry {
    plan.entries
        .iter()
        .find(|e| e.incoming().rows[0] == row)
        .unwrap_or_else(|| panic!("no entry starting at row {row}"))
}

fn flags(p: &PlannedLogin) -> Vec<(u32, FlagKind)> {
    p.flags.iter().map(|f| (f.row, f.kind)).collect()
}

// ---------------------------------------------------------------------------------------------------
// Edge

#[test]
fn edge_basic_plan() {
    let plan = plan_of("edge_basic.csv", &[]);
    assert_eq!(plan.format, ImportFormat::Edge);
    let firsts: Vec<u32> = plan.entries.iter().map(|e| e.incoming().rows[0]).collect();
    assert_eq!(firsts, [2, 3, 4, 5, 7, 8, 9, 12, 13, 14]);
    assert!(plan.entries.iter().all(|e| matches!(e, PlanEntry::New(_))));
    assert_eq!(
        plan.counts(),
        PlanCounts {
            rows: 13,
            new_items: 10,
            merged_rows: 2,
            duplicates: 0,
            conflicts: 0,
            not_imported: 1,
            flagged: 3,
            export_conflicts: 2,
            reuse_groups: 1,
        }
    );

    // Row 6: empty password.
    assert_eq!(
        plan.not_imported,
        [NotImported {
            row: 6,
            reason: NotImportedReason::NoPassword,
            had_otp: false,
            had_notes: false,
            had_fields: false
        }]
    );

    // Rows 2 + 10 (exact duplicate) + 11 (www., same registrable domain, email case-folded).
    let alice = by_first_row(&plan, 2).incoming();
    assert_eq!(alice.rows, [2, 10, 11]);
    assert_eq!(alice.title, "login.example.com");
    assert_eq!(
        web_values(alice),
        ["https://login.example.com/", "https://www.example.com/"]
    );
    assert_eq!(alice.username.as_deref(), Some("alice@example.com"));
    assert_eq!(alice.password.expose_secret(), "fake-Pass-1!");
    assert_eq!(alice.notes.as_ref().unwrap().expose_secret(), "from www");
    assert!(alice.export_conflict_group.is_some());
    assert!(alice.reuse_group.is_some());

    // Row 12: same key (email compared case-insensitively, trimmed), other password.
    let conflict = by_first_row(&plan, 12).incoming();
    assert_eq!(conflict.export_conflict_group, alice.export_conflict_group);
    assert_eq!(
        conflict.username.as_deref(),
        Some("ALICE@example.com "),
        "stored as in the file"
    );
    assert_eq!(conflict.reuse_group, None);

    // Row 13: same username + password on another registrable domain.
    let reuse = by_first_row(&plan, 13).incoming();
    assert_eq!(reuse.reuse_group, alice.reuse_group);
    assert_eq!(reuse.export_conflict_group, None);

    // Row 3: commas, doubled quotes and newlines survive.
    let bob = by_first_row(&plan, 3).incoming();
    assert_eq!(bob.password.expose_secret(), "fa,ke\"\"pw-2");
    assert_eq!(
        bob.notes.as_ref().unwrap().expose_secret(),
        "line one\nline \"two\", with comma"
    );

    // Row 4: Unicode everywhere.
    let bank = by_first_row(&plan, 4).incoming();
    assert_eq!(bank.title, "Zażółć Bank ✓");
    assert_eq!(bank.username.as_deref(), Some("użytkownik"));
    assert_eq!(bank.password.expose_secret(), "fake-hasło-ąę-3");

    // Row 5: empty username.
    assert_eq!(by_first_row(&plan, 5).incoming().username, None);

    // Row 7: android:// → unpinned Android app entry, flagged.
    let app = by_first_row(&plan, 7).incoming();
    assert!(matches!(&app.urls[..], [UrlEntry::AndroidApp(a)]
        if a.package == "com.example.app" && a.cert_sha256.is_empty()));
    assert_eq!(flags(app), [(7, FlagKind::AndroidAppUnpinned)]);

    // Row 8: no URL, no title.
    let untitled = by_first_row(&plan, 8).incoming();
    assert_eq!(untitled.title, "Untitled");
    assert!(untitled.urls.is_empty());
    assert_eq!(flags(untitled), [(8, FlagKind::Untitled)]);

    // Row 9: invalid URL → no URL, flagged.
    let files = by_first_row(&plan, 9).incoming();
    assert_eq!(files.title, "Files");
    assert!(files.urls.is_empty());
    assert_eq!(flags(files), [(9, FlagKind::InvalidUrl)]);

    // Row 14: no URL, titled: imported without a flag.
    let titled = by_first_row(&plan, 14).incoming();
    assert!(titled.urls.is_empty() && titled.flags.is_empty());
}

#[test]
fn edge_variants() {
    let p = parse_csv(fixture("edge_four_columns.csv"), TextEncoding::Utf8).unwrap();
    assert_eq!((p.format(), p.row_count()), (ImportFormat::Edge, 2));
    let plan = build_plan(p, &[], &mut rng()).unwrap();
    assert!(plan.entries.iter().all(|e| e.incoming().notes.is_none()));

    let p = parse_csv(fixture("edge_extra_column.csv"), TextEncoding::Utf8).unwrap();
    assert_eq!(p.extra_columns(), ["Favicon"]);
    let plan = build_plan(p, &[], &mut rng()).unwrap();
    assert_eq!(plan.extra_columns, ["Favicon"]);
    let c = plan.entries[0].incoming();
    assert_eq!(
        (
            c.title.as_str(),
            c.username.as_deref(),
            c.password.expose_secret()
        ),
        ("c.example.com", Some("u3"), "fake-c")
    );
    assert!(
        c.notes.is_none(),
        "unknown columns are never imported as notes"
    );
}

// ---------------------------------------------------------------------------------------------------
// Apple

#[test]
fn apple_basic_plan() {
    let plan = plan_of("apple_basic.csv", &[]);
    assert_eq!(plan.format, ImportFormat::Apple);
    let firsts: Vec<u32> = plan.entries.iter().map(|e| e.incoming().rows[0]).collect();
    assert_eq!(firsts, [2, 3, 5, 7]);
    assert_eq!(
        plan.not_imported,
        [
            NotImported {
                row: 4,
                reason: NotImportedReason::PasskeyOrNoPassword,
                had_otp: false,
                had_notes: false,
                had_fields: false
            },
            NotImported {
                row: 8,
                reason: NotImportedReason::NoPassword,
                had_otp: false,
                had_notes: false,
                had_fields: false
            },
        ]
    );

    // Rows 2 + 9: title without " (username)", OTP parsed, the second seed kept hidden.
    let a = by_first_row(&plan, 2).incoming();
    assert_eq!(a.rows, [2, 9]);
    assert_eq!(a.title, "example.com");
    assert_eq!(
        a.notes.as_ref().unwrap().expose_secret(),
        "recovery hint:\nnot a real code"
    );
    let otp = a.otp.as_ref().unwrap();
    assert_eq!(otp.issuer.as_deref(), Some("Example"));
    assert_eq!(otp.secret.expose_secret(), b"Hello!\xde\xad\xbe\xef");
    assert!(
        a.otp_uri
            .as_ref()
            .unwrap()
            .expose_secret()
            .contains("JBSWY3DPEHPK3PXP")
    );
    assert_eq!(a.hidden_otps.len(), 1);
    assert_eq!(a.hidden_otps[0].label, "other OTP from import");
    assert_eq!(flags(a), [(9, FlagKind::OtpConflict)]);
    assert!(a.totp_seed_exposed() && a.notes_review());

    // Row 3: an OTPAuth that doesn't parse is kept in a hidden field, never in notes.
    let b = by_first_row(&plan, 3).incoming();
    assert!(b.otp.is_none() && b.notes.is_none());
    assert_eq!(b.hidden_otps.len(), 1);
    assert_eq!(b.hidden_otps[0].label, "unparsed OTP");
    assert!(
        b.hidden_otps[0]
            .value
            .expose_secret()
            .starts_with("otpauth://totp/Broken")
    );
    assert_eq!(flags(b), [(3, FlagKind::UnparsedOtp)]);
    assert!(b.totp_seed_exposed());

    // Rows 5 + 6: one Apple item with two websites.
    let g = by_first_row(&plan, 5).incoming();
    assert_eq!(g.rows, [5, 6]);
    assert_eq!(
        web_values(g),
        ["https://a.example.org/", "https://b.example.org/"]
    );

    // Row 7: no URL, titled.
    let n = by_first_row(&plan, 7).incoming();
    assert_eq!((n.title.as_str(), n.urls.len()), ("Local NAS", 0));
}

#[test]
fn apple_cr_line_endings() {
    let plan = plan_of("apple_cr.csv", &[]);
    assert_eq!(plan.rows, 1);
    let p = plan.entries[0].incoming();
    assert_eq!(p.password.expose_secret(), "fake-cr");
    assert_eq!(
        p.notes.as_ref().unwrap().expose_secret(),
        "a\nb",
        "CR in a note → LF"
    );
}

#[test]
fn new_item_parts() {
    let plan = plan_of("apple_basic.csv", &[]);
    let a = by_first_row(&plan, 2).new_item().unwrap();
    let (ov, det) = a.to_new_item(1_700_000_000_000, &mut rng()).unwrap();
    let (OverviewBody::Login(lov), DetailsBody::Login(ldet)) = (&ov.body, &det.body) else {
        panic!("not a login");
    };
    assert_eq!(ov.common.title, "example.com");
    assert_eq!(ov.common.created_at, 1_700_000_000_000);
    let r = lov.rotation.as_ref().unwrap();
    assert!(r.needs_rotation);
    assert_eq!(r.reasons, [RotationReason::Imported]);
    assert_eq!(r.state, RotationState::Pending);
    let sub = r.subtasks.as_ref().unwrap();
    assert!(sub.totp_seed_exposed && sub.notes_review);
    let src = lov.source.as_ref().unwrap();
    assert_eq!(
        (&src.kind, src.imported_at),
        (&SourceKind::Apple, 1_700_000_000_000)
    );
    assert_eq!(lov.otp_kind, Some(model::OtpKind::Totp));
    assert_eq!(lov.password_updated_at, None);
    assert_eq!(
        ldet.password.as_ref().unwrap().expose_secret(),
        "fake-apple-1"
    );
    assert_eq!(ldet.otp.as_ref().unwrap().period, Some(30));
    assert_eq!(det.common.custom_fields.len(), 1);
    assert_eq!(det.common.custom_fields[0].kind, FieldKind::Hidden);
    model::check_login_invariants(lov, ldet).unwrap();

    // The parts encode and decode as the model's login.
    let ov_bytes = model::encode_overview(&ov).unwrap();
    let det_bytes = model::encode_details(&det).unwrap();
    let ov2 = model::decode_overview(ItemType::Login, &ov_bytes).unwrap();
    let det2 = model::decode_details(ItemType::Login, det_bytes.expose_secret()).unwrap();
    assert_eq!(ov2, ov);
    assert_eq!(det2, det);

    // An item with neither notes nor OTP has no sub-tasks.
    let plan = plan_of("edge_four_columns.csv", &[]);
    let (ov, _) = plan.entries[0]
        .incoming()
        .to_new_item(1, &mut rng())
        .unwrap();
    let OverviewBody::Login(lov) = &ov.body else {
        panic!()
    };
    assert_eq!(lov.rotation.as_ref().unwrap().subtasks, None);
    assert_eq!(lov.source.as_ref().unwrap().kind, SourceKind::Edge);
}

// ---------------------------------------------------------------------------------------------------
// Against the vault

struct VaultItem {
    id: ItemId,
    ov: Overview,
    det: Details,
}

fn vault_item(id: u8, url: &str, username: &str, password: &str) -> VaultItem {
    let mut lov = LoginOverview {
        urls: vec![UrlEntry::web(url)],
        username: Some(username.to_owned()),
        ..LoginOverview::default()
    };
    let mut ldet = LoginDetails::default();
    ldet.set_password(
        &mut lov,
        Some(SecretString::from_str_copy(password)),
        5,
        HistoryReason::Edited,
        None,
    );
    VaultItem {
        id: ItemId::from_bytes([id; 16]),
        ov: Overview::new(CommonOverview::new(url, 5), OverviewBody::Login(lov)),
        det: Details::new(CommonDetails::default(), DetailsBody::Login(ldet)),
    }
}

fn as_vault(items: &[VaultItem]) -> Vec<VaultLogin<'_>> {
    items
        .iter()
        .map(|v| {
            let (OverviewBody::Login(lov), DetailsBody::Login(ldet)) = (&v.ov.body, &v.det.body)
            else {
                panic!()
            };
            VaultLogin {
                id: v.id,
                title: &v.ov.common.title,
                urls: &lov.urls,
                username: lov.username.as_deref(),
                password: ldet.password.as_ref(),
            }
        })
        .collect()
}

fn login(v: &VaultItem) -> (&LoginOverview, &LoginDetails) {
    match (&v.ov.body, &v.det.body) {
        (OverviewBody::Login(a), DetailsBody::Login(b)) => (a, b),
        _ => panic!(),
    }
}

#[test]
fn vault_duplicates_and_conflicts() {
    let mut items = vec![
        vault_item(
            1,
            "https://login.example.com/",
            "alice@example.com",
            "fake-Pass-1!",
        ),
        vault_item(2, "bank.example.com", "użytkownik", "fake-other-vault"),
    ];
    let plan = plan_of("edge_basic.csv", &as_vault(&items));
    let c = plan.counts();
    assert_eq!((c.duplicates, c.conflicts, c.new_items), (1, 2, 7));

    let dup = by_first_row(&plan, 2);
    assert!(matches!(dup, PlanEntry::Duplicate { vault_item, .. } if *vault_item == items[0].id));
    assert!(dup.new_item().is_none());
    let conflict = by_first_row(&plan, 12);
    assert!(
        matches!(conflict, PlanEntry::Conflict { vault_item, resolution: ConflictResolution::KeepVault, .. } if *vault_item == items[0].id)
    );
    let bank = by_first_row(&plan, 4);
    assert_eq!(bank.vault_item(), Some(items[1].id));

    // Duplicate: queued, the www. URL and the note added; applying again changes nothing.
    let v = &mut items[0];
    assert!(
        dup.apply_to_existing(&mut v.ov, &mut v.det, 10, &mut rng())
            .unwrap()
    );
    {
        let (lov, _) = login(v);
        let r = lov.rotation.as_ref().unwrap();
        assert!(r.needs_rotation && r.reasons == [RotationReason::Imported]);
        assert_eq!(lov.urls.len(), 2);
        assert_eq!(
            v.det.common.notes.as_ref().unwrap().expose_secret(),
            "from www"
        );
        assert_eq!(v.ov.common.updated_at, 10);
    }
    assert!(
        !dup.apply_to_existing(&mut v.ov, &mut v.det, 11, &mut rng())
            .unwrap()
    );

    // Conflict, keep vault: the imported password goes to history once.
    assert!(
        conflict
            .apply_to_existing(&mut v.ov, &mut v.det, 12, &mut rng())
            .unwrap()
    );
    {
        let (_, ldet) = login(v);
        assert_eq!(
            ldet.password.as_ref().unwrap().expose_secret(),
            "fake-Pass-1!"
        );
        assert_eq!(ldet.history.len(), 1);
        assert_eq!(ldet.history[0].password.expose_secret(), "fake-Different-8");
        assert_eq!(ldet.history[0].reason, HistoryReason::ImportedConflict);
        assert_eq!(ldet.history[0].via, Some(HistoryVia::Import));
    }
    assert!(
        !conflict
            .apply_to_existing(&mut v.ov, &mut v.det, 13, &mut rng())
            .unwrap()
    );

    // New entries are not vault changes.
    assert_eq!(
        by_first_row(&plan, 3)
            .apply_to_existing(&mut v.ov, &mut v.det, 1, &mut rng())
            .unwrap_err(),
        ApplyError::NotAVaultChange
    );
}

#[test]
fn conflict_resolutions() {
    let items = [vault_item(
        2,
        "https://bank.example.com/",
        "użytkownik",
        "fake-other-vault",
    )];
    let mut plan = plan_of("edge_basic.csv", &as_vault(&items));

    plan.resolve_all_conflicts(ConflictResolution::Replace);
    let mut v = vault_item(
        2,
        "https://bank.example.com/",
        "użytkownik",
        "fake-other-vault",
    );
    by_first_row(&plan, 4)
        .apply_to_existing(&mut v.ov, &mut v.det, 20, &mut rng())
        .unwrap();
    let (lov, ldet) = login(&v);
    assert_eq!(
        ldet.password.as_ref().unwrap().expose_secret(),
        "fake-hasło-ąę-3"
    );
    assert_eq!(ldet.history[0].password.expose_secret(), "fake-other-vault");
    assert_eq!(ldet.history[0].reason, HistoryReason::ImportedConflict);
    assert_eq!(lov.password_updated_at, Some(20));
    assert!(lov.rotation.as_ref().unwrap().needs_rotation);

    plan.resolve_all_conflicts(ConflictResolution::KeepBoth);
    assert_eq!(plan.counts().new_items, 10);
    let e = by_first_row(&plan, 4);
    assert!(e.new_item().is_some());
    let mut v = vault_item(
        2,
        "https://bank.example.com/",
        "użytkownik",
        "fake-other-vault",
    );
    assert!(
        e.apply_to_existing(&mut v.ov, &mut v.det, 30, &mut rng())
            .unwrap()
    );
    let (lov, ldet) = login(&v);
    assert_eq!(
        ldet.password.as_ref().unwrap().expose_secret(),
        "fake-other-vault"
    );
    assert!(
        ldet.history.is_empty(),
        "keep both leaves the vault password alone"
    );
    assert!(lov.rotation.as_ref().unwrap().needs_rotation);
}

/// Security review 2026-11-12: on "keep vault" the file's URLs (which came with a different password)
/// are added only when the user asks for it (`add_urls`); "replace" adds them.
#[test]
fn keep_vault_adds_urls_only_on_request() {
    let fresh = || {
        vault_item(
            1,
            "https://www.example.com/",
            "alice@example.com",
            "fake-vault-other",
        )
    };
    let items = [fresh()];
    let mut plan = plan_of("edge_basic.csv", &as_vault(&items));
    // Rows 2, 10 and 11 (login. and www.example.com, same password) form one item, keyed on www.
    let entry = || {
        plan_of("edge_basic.csv", &as_vault(&items))
            .entries
            .into_iter()
            .find(|e| e.incoming().rows.contains(&11))
            .unwrap()
    };
    let e = entry();
    assert!(matches!(
        e,
        PlanEntry::Conflict {
            resolution: ConflictResolution::KeepVault,
            add_urls: false,
            ..
        }
    ));
    assert!(
        e.incoming().urls.len() >= 2,
        "{:?}",
        web_values(e.incoming())
    );

    // Default keep vault: history only, no URL added.
    let mut v = fresh();
    assert!(
        e.apply_to_existing(&mut v.ov, &mut v.det, 40, &mut rng())
            .unwrap()
    );
    let (lov, ldet) = login(&v);
    assert_eq!(lov.urls.len(), 1, "no URL from a conflicting row");
    assert_eq!(ldet.history[0].password.expose_secret(), "fake-Pass-1!");
    assert_eq!(
        ldet.password.as_ref().unwrap().expose_secret(),
        "fake-vault-other"
    );

    // Keep vault with the URL merge ticked (in bulk): the missing site is added.
    plan.set_conflict_url_merge(true);
    let e = plan
        .entries
        .iter()
        .find(|e| e.incoming().rows.contains(&11))
        .unwrap();
    assert!(matches!(e, PlanEntry::Conflict { add_urls: true, .. }));
    let mut v = fresh();
    e.apply_to_existing(&mut v.ov, &mut v.det, 41, &mut rng())
        .unwrap();
    assert_eq!(login(&v).0.urls.len(), 2);

    // Replace: the file's credential becomes the item's, with its URLs.
    let mut e = entry();
    if let PlanEntry::Conflict { resolution, .. } = &mut e {
        *resolution = ConflictResolution::Replace;
    }
    let mut v = fresh();
    e.apply_to_existing(&mut v.ov, &mut v.det, 42, &mut rng())
        .unwrap();
    assert_eq!(login(&v).0.urls.len(), 2);
}

/// Security review 2026-11-12: userinfo in a URL cell is removed before it is stored (the overview is
/// shown and searched), and the row is flagged.
#[test]
fn url_userinfo_is_stripped_and_flagged() {
    let csv = "name,url,username,password,note\n\
        site,https://alice:fake-url-pw@login.example.com/x?y#z,alice,fake-pw-1,\n\
        bare,bob@shop.example.org/signin,bob,fake-pw-2,\n\
        plain,https://plain.example.net/a@b,carol,fake-pw-3,\n";
    let parsed = parse_csv(
        SecretBytes::from_vec(csv.as_bytes().to_vec()),
        TextEncoding::Utf8,
    )
    .unwrap();
    let plan = build_plan(parsed, &[], &mut rng()).unwrap();
    let site = by_first_row(&plan, 2).incoming();
    assert_eq!(web_values(site), ["https://login.example.com/x?y#z"]);
    assert_eq!(flags(site), [(2, FlagKind::UrlUserinfoRemoved)]);
    let bare = by_first_row(&plan, 3).incoming();
    assert_eq!(web_values(bare), ["https://shop.example.org/signin"]);
    assert_eq!(flags(bare), [(3, FlagKind::UrlUserinfoRemoved)]);
    let plain = by_first_row(&plan, 4).incoming();
    assert_eq!(web_values(plain), ["https://plain.example.net/a@b"]);
    assert!(flags(plain).is_empty());
    for e in &plan.entries {
        for v in web_values(e.incoming()) {
            assert!(!v.contains("fake-url-pw"), "{v}");
        }
    }
}

#[test]
fn rotated_vault_item_is_requeued() {
    let mut v = vault_item(1, "https://a.example.com/", "u1", "fake-a");
    if let OverviewBody::Login(lov) = &mut v.ov.body {
        let mut r = model::RotationOverview::queued(vec![RotationReason::Weak]);
        r.needs_rotation = false;
        r.state = RotationState::Rotated;
        lov.rotation = Some(r);
    }
    let plan = plan_of("edge_four_columns.csv", &as_vault(std::slice::from_ref(&v)));
    let dup = by_first_row(&plan, 2);
    assert!(matches!(dup, PlanEntry::Duplicate { .. }));
    dup.apply_to_existing(&mut v.ov, &mut v.det, 9, &mut rng())
        .unwrap();
    let r = login(&v).0.rotation.as_ref().unwrap();
    assert!(r.needs_rotation);
    assert_eq!(r.state, RotationState::Pending);
    assert_eq!(r.reasons, [RotationReason::Weak, RotationReason::Imported]);
}

// ---------------------------------------------------------------------------------------------------
// File handling (§1.4)

#[test]
fn zero_rows() {
    let plan = plan_of("zero_rows.csv", &[]);
    assert_eq!((plan.rows, plan.entries.len()), (0, 0));
    assert_eq!(plan.counts(), PlanCounts::default());
}

#[test]
fn refused_files() {
    let err = parse_csv(fixture("wrong_header.csv"), TextEncoding::Utf8).unwrap_err();
    assert_eq!(err, ImportError::UnknownFormat { columns: 3 });

    assert_eq!(
        parse_csv(fixture("truncated_quote.csv"), TextEncoding::Utf8).unwrap_err(),
        ImportError::UnterminatedQuote {
            row: 2,
            column: Column::Named("note")
        }
    );
    assert_eq!(
        parse_csv(fixture("truncated_row.csv"), TextEncoding::Utf8).unwrap_err(),
        ImportError::FieldCount {
            row: 3,
            expected: 5,
            found: 2
        }
    );
    for empty in [&b""[..], b"\xef\xbb\xbf", b"\r\n\n\r"] {
        assert_eq!(
            parse_csv(SecretBytes::from_slice(empty), TextEncoding::Utf8).unwrap_err(),
            ImportError::NoHeader
        );
    }
}

#[test]
fn errors_never_carry_cell_values() {
    let mut errors = vec![
        parse_csv(fixture("wrong_header.csv"), TextEncoding::Utf8).unwrap_err(),
        parse_csv(fixture("truncated_quote.csv"), TextEncoding::Utf8).unwrap_err(),
        parse_csv(fixture("truncated_row.csv"), TextEncoding::Utf8).unwrap_err(),
        parse_csv(fixture("edge_cp1250.csv"), TextEncoding::Utf8).unwrap_err(),
    ];
    // A headerless file whose first row is data.
    errors.push(
        parse_csv(
            SecretBytes::from_slice(b"example.com,https://example.com/,u,fake-secret-header\n"),
            TextEncoding::Utf8,
        )
        .unwrap_err(),
    );
    for e in errors {
        for text in [format!("{e}"), format!("{e:?}")] {
            for value in ["fake", "example", "first line", "secret"] {
                assert!(!text.contains(value), "{text}");
            }
        }
    }
}

#[test]
fn plan_debug_has_no_secrets() {
    for f in ["edge_basic.csv", "apple_basic.csv"] {
        let d = format!("{:?}", plan_of(f, &[]));
        assert!(!d.contains("fake"), "{d}");
        assert!(
            !d.contains("JBSWY3DP") && !d.contains("recovery hint"),
            "{d}"
        );
    }
}

#[test]
fn not_utf8_then_windows_1250() {
    let err = parse_csv(fixture("edge_cp1250.csv"), TextEncoding::Utf8).unwrap_err();
    let ImportError::NotUtf8 { cells, more } = err else {
        panic!("{err:?}")
    };
    assert!(!more);
    let cols: Vec<(u32, Column)> = cells.iter().map(|c| (c.row, c.column)).collect();
    assert_eq!(
        cols,
        [
            (2, Column::Named("name")),
            (2, Column::Named("username")),
            (2, Column::Named("password")),
            (2, Column::Named("note")),
        ]
    );

    let parsed = parse_csv(fixture("edge_cp1250.csv"), TextEncoding::Windows1250).unwrap();
    let plan = build_plan(parsed, &[], &mut rng()).unwrap();
    let p = plan.entries[0].incoming();
    assert_eq!(p.title, "Łódź Poczta");
    assert_eq!(p.username.as_deref(), Some("jaźń"));
    assert_eq!(p.password.expose_secret(), "fake-żółw-1");
    assert_eq!(p.notes.as_ref().unwrap().expose_secret(), "zażółć gęślą");
}

#[test]
fn size_and_row_limits() {
    let big = SecretBytes::zeroed(MAX_FILE_BYTES + 1);
    assert_eq!(
        parse_csv(big, TextEncoding::Utf8).unwrap_err(),
        ImportError::TooLarge
    );

    let mut text = String::from("name,url,username,password\n");
    for _ in 0..MAX_ROWS {
        text.push_str(",,u,fake-p\n");
    }
    let ok = parse_csv(SecretBytes::from_slice(text.as_bytes()), TextEncoding::Utf8).unwrap();
    assert_eq!(ok.row_count(), MAX_ROWS);
    text.push_str(",,u,fake-p\n");
    assert_eq!(
        parse_csv(SecretBytes::from_slice(text.as_bytes()), TextEncoding::Utf8).unwrap_err(),
        ImportError::TooManyRows
    );
}

#[test]
fn many_rows_with_one_username_plan_quickly() {
    // Same username and the same password on 2 000 hosts of 2 000 domains: one reuse group, no
    // quadratic blow-up in the constant-time compares.
    let mut text = String::from("name,url,username,password\n");
    for i in 0..2000 {
        text.push_str(&format!(
            ",https://h{i}.example{i}.com/,same@example.com,fake-same\n"
        ));
    }
    let parsed = parse_csv(SecretBytes::from_slice(text.as_bytes()), TextEncoding::Utf8).unwrap();
    let plan = build_plan(parsed, &[], &mut rng()).unwrap();
    assert_eq!(plan.entries.len(), 2000);
    assert_eq!(plan.counts().reuse_groups, 1);

    // Same registrable domain: merged up to MAX_URLS_PER_ITEM URLs per item.
    let mut text = String::from("name,url,username,password\n");
    for i in 0..200 {
        text.push_str(&format!(
            ",https://h{i}.example.com/,same@example.com,fake-same\n"
        ));
    }
    let parsed = parse_csv(SecretBytes::from_slice(text.as_bytes()), TextEncoding::Utf8).unwrap();
    let plan = build_plan(parsed, &[], &mut rng()).unwrap();
    let sizes: Vec<usize> = plan
        .entries
        .iter()
        .map(|e| e.incoming().urls.len())
        .collect();
    assert_eq!(sizes, [64, 64, 64, 8]);
}

#[test]
fn oversized_cells_are_not_imported() {
    let mut text = String::from("name,url,username,password\n");
    text.push_str(&format!(
        "a,,{},fake-p\n",
        "u".repeat(MAX_USERNAME_BYTES + 1)
    ));
    let plan = build_plan(
        parse_csv(SecretBytes::from_slice(text.as_bytes()), TextEncoding::Utf8).unwrap(),
        &[],
        &mut rng(),
    )
    .unwrap();
    assert_eq!(
        plan.not_imported[0].reason,
        NotImportedReason::CellTooLarge {
            column: Column::Named("username")
        }
    );

    // A 300-character title is cut to 256 and flagged.
    let text = format!(
        "name,url,username,password\n{},,u,fake-p\n",
        "é".repeat(300)
    );
    let plan = build_plan(
        parse_csv(SecretBytes::from_slice(text.as_bytes()), TextEncoding::Utf8).unwrap(),
        &[],
        &mut rng(),
    )
    .unwrap();
    let p = plan.entries[0].incoming();
    assert_eq!(p.title.chars().count(), 256);
    assert_eq!(flags(p), [(2, FlagKind::TitleTruncated)]);
}
