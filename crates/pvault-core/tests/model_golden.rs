//! Golden CBOR payloads (data-model.md §1–§4). The files under `tests/data/model/` are encoded by an
//! independent implementation (Python `cbor2`, `gen_golden.py` there), never by this crate.
//!
//! - `manifest_cases`: every file decodes (or fails with the listed error code) and round-trips as
//!   the manifest says.
//! - `typed_*`: hand-built Rust values equal the decoded files, and encode to exactly their bytes.

use std::path::PathBuf;

use pvault_core::attachment::AttachmentKey;
use pvault_core::encoding::{AttachmentId, DeviceId, ItemId};
use pvault_core::model::*;
use pvault_core::secret::{SecretBytes, SecretKey, SecretString};
use serde::Deserialize;

const T0: u64 = 1_700_000_000_000;

#[derive(Deserialize)]
struct Manifest {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    file: String,
    item_type: u16,
    part: String,
    expect: String,
    roundtrip: Option<String>,
}

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/model")
}

fn load(name: &str) -> Vec<u8> {
    std::fs::read(data_dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn manifest() -> Manifest {
    serde_json::from_slice(&load("manifest.json")).expect("manifest.json")
}

fn s(x: &str) -> SecretString {
    SecretString::from_str_copy(x)
}

fn ov(t: ItemType, name: &str) -> Overview {
    decode_overview(t, &load(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn det(t: ItemType, name: &str) -> Details {
    decode_details(t, &load(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Typed value == decoded file, and encoding the typed value gives the file's bytes.
fn check_overview(name: &str, typed: &Overview) {
    let bytes = load(name);
    assert_eq!(&ov(typed.item_type(), name), typed, "{name}: decoded value");
    assert_eq!(
        encode_overview(typed).unwrap(),
        bytes,
        "{name}: encoded bytes"
    );
}

fn check_details(name: &str, typed: &Details) {
    let bytes = load(name);
    assert_eq!(
        &det(typed.item_type(), name),
        typed,
        "{name}: decoded value"
    );
    assert_eq!(
        encode_details(typed).unwrap().expose_secret(),
        &bytes[..],
        "{name}: encoded bytes"
    );
}

#[test]
fn manifest_cases() {
    let m = manifest();
    assert!(m.cases.len() > 60);
    for c in &m.cases {
        let bytes = load(&c.file);
        let t = ItemType::from_u16(c.item_type);
        let name = &c.file;
        match c.part.as_str() {
            "overview" => {
                let r = decode_overview(t, &bytes);
                if c.expect != "ok" {
                    assert_eq!(r.err().map(|e| e.code()), Some(c.expect.as_str()), "{name}");
                    continue;
                }
                let v = r.unwrap_or_else(|e| panic!("{name}: {e}"));
                let rt = c.roundtrip.as_deref().unwrap();
                match rt {
                    "identical" => assert_eq!(encode_overview(&v).unwrap(), bytes, "{name}"),
                    "value" => {
                        let again = decode_overview(t, &encode_overview(&v).unwrap()).unwrap();
                        assert_eq!(again, v, "{name}");
                    }
                    "read_only" => {
                        assert!(!v.editable() && !v.fill_eligible(), "{name}");
                        assert_eq!(encode_overview(&v), Err(ModelError::ReadOnly), "{name}");
                    }
                    other => {
                        if let Some(canon) = other.strip_prefix("canonical:") {
                            let canon_bytes = load(canon);
                            assert_eq!(encode_overview(&v).unwrap(), canon_bytes, "{name}");
                            assert_eq!(decode_overview(t, &canon_bytes).unwrap(), v, "{name}");
                        } else if let Some(code) = other.strip_prefix("encode_error:") {
                            assert_eq!(encode_overview(&v).unwrap_err().code(), code, "{name}");
                        } else {
                            panic!("{name}: unknown roundtrip {other}");
                        }
                    }
                }
            }
            "details" => {
                let r = decode_details(t, &bytes);
                if c.expect != "ok" {
                    assert_eq!(r.err().map(|e| e.code()), Some(c.expect.as_str()), "{name}");
                    continue;
                }
                let v = r.unwrap_or_else(|e| panic!("{name}: {e}"));
                let rt = c.roundtrip.as_deref().unwrap();
                match rt {
                    "identical" => assert_eq!(
                        encode_details(&v).unwrap().expose_secret(),
                        &bytes[..],
                        "{name}"
                    ),
                    "read_only" => {
                        assert_eq!(
                            encode_details(&v).err(),
                            Some(ModelError::ReadOnly),
                            "{name}"
                        )
                    }
                    other => {
                        let canon = other
                            .strip_prefix("canonical:")
                            .unwrap_or_else(|| panic!("{name}: unknown roundtrip {other}"));
                        let canon_bytes = load(canon);
                        assert_eq!(
                            encode_details(&v).unwrap().expose_secret(),
                            &canon_bytes[..],
                            "{name}"
                        );
                        assert_eq!(decode_details(t, &canon_bytes).unwrap(), v, "{name}");
                    }
                }
            }
            p => panic!("{name}: unknown part {p}"),
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// Typed values matching gen_golden.py.

fn common(title: &str) -> CommonOverview {
    let mut c = CommonOverview::new(title, T0);
    c.updated_at = T0 + 1000;
    c
}

fn login_overview() -> Overview {
    let mut c = common("Example Mail");
    c.folder_id = Some(ItemId::from_bytes([0xf0; 16]));
    c.tags = vec!["work".into(), "mail".into()];
    c.favourite = true;
    c.sensitive = true;
    c.archived_at = Some(T0 + 500);
    c.trashed_at = Some(T0 + 600);
    c.updated_by = Some(DeviceId::from_bytes([0xd1; 16]));
    c.conflict_of = Some(ItemId::from_bytes([0xc0; 16]));
    c.attachment_count = Some(1);
    let body = LoginOverview {
        urls: vec![
            UrlEntry::web("https://mail.example.test/login"),
            UrlEntry::Web(WebEntry {
                value: "example.test".into(),
                mode: WebMode::Domain,
                extra: Extra::default(),
            }),
            UrlEntry::AndroidApp(AndroidAppEntry {
                package: "test.example.mail".into(),
                cert_sha256: vec![[0xab; 32]],
                extra: Extra::default(),
            }),
        ],
        username: Some("user@example.test".into()),
        has_password: true,
        password_updated_at: Some(T0 + 900),
        otp_kind: Some(OtpKind::Totp),
        passkeys: vec![PasskeyRef {
            credential_id: vec![1, 2, 3, 4],
            rp_id: "example.test".into(),
            user_handle: vec![9; 8],
            user_name: "user@example.test".into(),
            user_display_name: Some("Synthetic User".into()),
            created_at: T0 + 100,
            label: None,
            extra: Extra::default(),
        }],
        rotation: Some(RotationOverview {
            needs_rotation: true,
            reasons: vec![RotationReason::Imported, RotationReason::Weak],
            state: RotationState::InProgress,
            sub_step: Some(SubStep::CandidateSaved),
            has_candidate: true,
            category_override: Some("email".into()),
            pinned: true,
            change_url: Some("https://mail.example.test/settings/password".into()),
            generator_policy: Some(GeneratorPolicy(vec![
                ("length".into(), ciborium::Value::Integer(20.into())),
                ("symbols".into(), ciborium::Value::Bool(false)),
            ])),
            snooze_until: Some(T0 + 100_000),
            retry_after: Some(T0 + 200_000),
            attempt_count: 2,
            closed_reason: Some(ClosedReason::Abandoned),
            last_rotated_at: Some(T0 - 10_000_000),
            subtasks: Some(RotationSubtasks {
                totp_seed_exposed: true,
                notes_review: false,
                extra: Extra::default(),
            }),
            extra: Extra::default(),
        }),
        source: Some(ImportSource {
            kind: SourceKind::Apple,
            imported_at: T0 - 1000,
            extra: Extra::default(),
        }),
        allowed_frame_origins: vec![FrameOriginEntry::Valid(AllowedFrameOrigin {
            origin: "https://auth.example-cdn.test".into(),
            top: "example.test".into(),
            extra: Extra::default(),
        })],
        // Not in the golden vector (v1 payloads predate it); round trips are in `icon::tests`.
        icon: None,
        field_corrections: vec![],
    };
    Overview::new(c, OverviewBody::Login(body))
}

fn login_details() -> Details {
    let common = CommonDetails {
        notes: Some(s("Synthetic note.\nLine two.")),
        custom_fields: vec![
            CustomField {
                id: CustomFieldId::from_bytes([0xa1; 16]),
                label: "Recovery email".into(),
                kind: FieldKind::Email,
                value: s("backup@example.test"),
                extra: Extra::default(),
            },
            CustomField {
                id: CustomFieldId::from_bytes([0xa2; 16]),
                label: "PIN".into(),
                kind: FieldKind::Hidden,
                value: s("0000"),
                extra: Extra::default(),
            },
        ],
        attachments: vec![AttachmentRef {
            attachment_id: AttachmentId::from_bytes([0xa7; 16]),
            name: "backup-codes.txt".into(),
            mime: "text/plain".into(),
            size: 1234,
            chunk_size: ATTACHMENT_CHUNK_SIZE,
            blob_hash: [0xb5; 32],
            key: AttachmentKey::from_secret(SecretKey::from_array([0x4b; 32])),
            added_at: T0 + 200,
            extra: Extra::default(),
        }],
    };
    let mut pk = vec![0x30, 0x81, 0x87];
    pk.extend([0; 8]);
    let body = LoginDetails {
        password: Some(s("synthetic-Pa55word!")),
        otp: Some(Otp {
            kind: OtpKind::Totp,
            secret: SecretBytes::from_slice(b"12345678901234567890"),
            alg: OtpAlg::Sha1,
            digits: 6,
            period: Some(30),
            counter: None,
            issuer: Some("Example".into()),
            label: Some("user@example.test".into()),
            extra: Extra::default(),
        }),
        passkey_secrets: vec![PasskeySecret {
            credential_id: vec![1, 2, 3, 4],
            alg: -7,
            private_key: SecretBytes::from_vec(pk),
            sign_count: 0,
            backup_eligible: true,
            backup_state: true,
            last_used_at: Some(T0 + 300),
            extra: Extra::default(),
        }],
        history: vec![
            HistoryEntry {
                password: s("synthetic-old-2"),
                retired_at: T0 + 800,
                reason: HistoryReason::Edited,
                via: Some(HistoryVia::Manual),
                extra: Extra::default(),
            },
            HistoryEntry {
                password: s("synthetic-old-1"),
                retired_at: T0 - 10_000_000,
                reason: HistoryReason::ImportedConflict,
                via: Some(HistoryVia::Import),
                extra: Extra::default(),
            },
        ],
        rotation_secret: Some(RotationDetails {
            candidate: Some(Candidate {
                password: s("synthetic-candidate"),
                generated_at: T0 + 50_000,
                attempt_id: AttemptId::from_bytes([0xe1; 16]),
                origin: "https://mail.example.test".into(),
                extra: Extra::default(),
            }),
            attempts: vec![
                Attempt {
                    attempt_id: AttemptId::from_bytes([0xe1; 16]),
                    started_at: T0 + 40_000,
                    ended_at: None,
                    outcome: "in_progress".into(),
                    via: AttemptVia::Manual,
                    found_by: Some(FoundBy::WellKnown),
                    locating_ms: Some(1500),
                    note: Some("synthetic note".into()),
                    extra: Extra::default(),
                },
                Attempt {
                    attempt_id: AttemptId::from_bytes([0xe0; 16]),
                    started_at: T0 - 10_000_000,
                    ended_at: Some(T0 - 9_940_000),
                    outcome: "site_broken".into(),
                    via: AttemptVia::Manual,
                    found_by: Some(FoundBy::ByHand),
                    locating_ms: None,
                    note: None,
                    extra: Extra::default(),
                },
            ],
            extra: Extra::default(),
        }),
    };
    Details::new(common, DetailsBody::Login(body))
}

#[test]
fn typed_login() {
    let o = login_overview();
    let d = login_details();
    check_overview("login_overview.cbor", &o);
    check_details("login_details.cbor", &d);

    let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&o.body, &d.body) else {
        unreachable!()
    };
    check_login_invariants(lo, ld).unwrap();
    assert!(passkeys_consistent(lo, ld));
    assert!(attachments_consistent(&o.common, &d.common));
    assert!(o.common.details_need_reauth());
    assert!(!o.fill_eligible(), "archived and trashed");

    let mut min_ov = CommonOverview::new("", 0);
    min_ov.updated_at = 0;
    check_overview(
        "login_overview_min.cbor",
        &Overview::new(min_ov, OverviewBody::Login(LoginOverview::default())),
    );
    check_details(
        "login_details_min.cbor",
        &Details::new(
            CommonDetails::default(),
            DetailsBody::Login(LoginDetails::default()),
        ),
    );
}

#[test]
fn typed_other_types() {
    check_overview(
        "secure_note_overview.cbor",
        &Overview::new(common("Synthetic note"), OverviewBody::SecureNote),
    );
    check_details(
        "secure_note_details.cbor",
        &Details::new(
            CommonDetails::default(),
            DetailsBody::SecureNote(SecureNoteDetails {
                body: s("# Heading\nSynthetic body."),
            }),
        ),
    );

    check_overview(
        "card_overview.cbor",
        &Overview::new(
            common("Synthetic Visa"),
            OverviewBody::Card(CardOverview {
                brand: "visa".into(),
                last4: "4242".into(),
                cardholder: Some("Synthetic Holder".into()),
                exp_month: Some(8),
                exp_year: Some(2028),
            }),
        ),
    );
    let card = CardDetails {
        number: s("4242 4242 4242 4242"),
        cvv: Some(s("123")),
        pin: Some(s("0000")),
        valid_from: Some("01/24".into()),
    };
    assert_eq!(card.last4(), "4242");
    check_details(
        "card_details.cbor",
        &Details::new(CommonDetails::default(), DetailsBody::Card(card)),
    );

    check_overview(
        "identity_overview.cbor",
        &Overview::new(
            common("Synthetic Person"),
            OverviewBody::Identity(IdentityOverview {
                display_name: Some("Synthetic Person".into()),
                email: Some("person@example.test".into()),
                site: None,
            }),
        ),
    );
    check_details(
        "identity_details.cbor",
        &Details::new(
            CommonDetails::default(),
            DetailsBody::Identity(IdentityDetails {
                honorific: Some(s("Dr")),
                given_name: Some(s("Synthetic")),
                middle_name: Some(s("Q")),
                family_name: Some(s("Person")),
                birth_date: Some(s("1990-01-02")),
                emails: vec![s("person@example.test"), s("alt@example.test")],
                phones: vec![s("+48 000 000 000")],
                address: Some(Address {
                    line1: s("1 Example Street"),
                    line2: Some(s("Flat 2")),
                    city: s("Exampleville"),
                    region: Some(s("Region")),
                    postal_code: s("00-000"),
                    country: "PL".into(),
                    extra: Extra::default(),
                }),
                company: Some(s("Example Corp")),
                national_id: Some(s("00000000000")),
                passport_no: Some(s("XX0000000")),
                licence_no: Some(s("L0000")),
            }),
        ),
    );

    check_overview(
        "ssh_key_overview.cbor",
        &Overview::new(
            common("Synthetic SSH key"),
            OverviewBody::SshKey(SshKeyOverview {
                key_type: "ssh-ed25519".into(),
                public_key: "ssh-ed25519 AAAAsynthetic synthetic@example.test".into(),
                fingerprint: "SHA256:synthetic".into(),
                comment: Some("synthetic@example.test".into()),
                agent: AgentPolicy::default(),
            }),
        ),
    );
    check_details(
        "ssh_key_details.cbor",
        &Details::new(
            CommonDetails::default(),
            DetailsBody::SshKey(SshKeyDetails {
                private_key: SecretBytes::from_slice(
                    b"-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----\n",
                ),
                passphrase: Some(s("synthetic-passphrase")),
            }),
        ),
    );

    check_overview(
        "folder_overview.cbor",
        &Overview::new(
            common("Work"),
            OverviewBody::Folder(FolderOverview {
                parent_id: Some(ItemId::from_bytes([0xf1; 16])),
                sort: Some(-3),
            }),
        ),
    );
    check_details(
        "folder_details.cbor",
        &Details::new(CommonDetails::default(), DetailsBody::Folder),
    );

    check_overview(
        "vault_settings_overview.cbor",
        &Overview::new(
            common("Personal"),
            OverviewBody::VaultSettings(VaultSettingsOverview {
                icon: Some("lock".into()),
                trash_retention_days: 30,
                rotation: Some(QueueSettings {
                    daily_goal: 5,
                    agent_categories: vec!["email".into()],
                    extra: Extra::default(),
                }),
                account_policy_hint: Some(ciborium::Value::Map(vec![(
                    ciborium::Value::Text("mp_max_age_s".into()),
                    ciborium::Value::Integer(1_209_600.into()),
                )])),
                theme: None,
                keyring: None,
                account_policy: None,
                never_save: None,
            }),
        ),
    );
    check_details(
        "vault_settings_details.cbor",
        &Details::new(
            CommonDetails::default(),
            DetailsBody::VaultSettings(VaultSettingsDetails {
                hibp_decoy_key: Some(SecretKey::from_array([0xdc; 32])),
            }),
        ),
    );

    check_overview(
        "rotation_log_overview.cbor",
        &Overview::new(
            common("Agent session"),
            OverviewBody::RotationLog(RotationLogOverview {
                started_at: T0,
                ended_at: Some(T0 + 60_000),
                item_count: 3,
                outcome_counts: vec![("rotated".into(), 2), ("site_broken".into(), 1)],
            }),
        ),
    );
    let d = det(ItemType::RotationLog, "rotation_log_details.cbor");
    let DetailsBody::RotationLog(log) = &d.body else {
        unreachable!()
    };
    assert_eq!(log.entries.len(), 1);
}

#[test]
fn forward_compatible_login_overview() {
    let o = ov(ItemType::Login, "login_overview_future.cbor");
    assert_eq!(o.version.v, 2);
    assert_eq!(o.version.min_reader, Some(1));
    assert!(!o.version.needs_newer_reader());
    assert!(o.editable());
    assert_eq!(o.extra.keys().collect::<Vec<_>>(), ["zz_future_top"]);
    let OverviewBody::Login(l) = &o.body else {
        unreachable!()
    };
    assert_eq!(l.urls.len(), 6);
    let UrlEntry::Web(w) = &l.urls[0] else {
        panic!()
    };
    assert_eq!(w.extra.keys().collect::<Vec<_>>(), ["future_flag"]);
    assert!(l.urls[0].may_match());
    for i in [1, 2, 4, 5] {
        assert!(matches!(l.urls[i], UrlEntry::Raw(_)), "url {i} is raw");
        assert!(!l.urls[i].may_match());
    }
    let UrlEntry::Web(w) = &l.urls[3] else {
        panic!()
    };
    assert_eq!(w.mode, WebMode::Unknown("subdomain".into()));
    assert!(!l.urls[3].may_match(), "unknown mode is inert");
    assert_eq!(l.otp_kind, Some(OtpKind::Unknown("steam".into())));
    let r = l.rotation.as_ref().unwrap();
    assert_eq!(r.state, RotationState::Unknown("waiting_for_email".into()));
    assert_eq!(
        r.reasons,
        [RotationReason::Unknown("leaked_in_2030".into())]
    );
    assert_eq!(r.extra.keys().collect::<Vec<_>>(), ["future"]);
    assert_eq!(
        l.source.as_ref().unwrap().kind,
        SourceKind::Unknown("future_app".into())
    );
    assert!(matches!(
        l.allowed_frame_origins[0],
        FrameOriginEntry::Valid(_)
    ));
    assert!(matches!(
        l.allowed_frame_origins[1],
        FrameOriginEntry::Raw(_)
    ));

    // An edit keeps every unknown key and raw element.
    let mut edited = o.clone();
    edited.common.title = "Future item".into();
    assert_eq!(
        encode_overview(&edited).unwrap(),
        load("login_overview_future.cbor")
    );
}

#[test]
fn forward_compatible_login_details() {
    let d = det(ItemType::Login, "login_details_future.cbor");
    assert_eq!(d.extra.keys().collect::<Vec<_>>(), ["secret_future"]);
    let DetailsBody::Login(l) = &d.body else {
        unreachable!()
    };
    let otp = l.otp.as_ref().unwrap();
    assert!(
        !otp.is_usable(),
        "unknown alg, 9 digits, period 0 hide the code"
    );
    assert_eq!(otp.extra.keys().collect::<Vec<_>>(), ["future"]);
    let f = &d.common.custom_fields[0];
    assert_eq!(f.kind, FieldKind::Unknown("totp-seed".into()));
    assert!(f.kind.masked_by_default());
    assert_eq!(f.extra.keys().collect::<Vec<_>>(), ["color"]);
    let h = &l.history[0];
    assert_eq!(h.reason, HistoryReason::Unknown("breach_reset".into()));
    assert_eq!(h.via, Some(HistoryVia::Unknown("browser".into())));
    let r = l.rotation_secret.as_ref().unwrap();
    assert_eq!(r.extra.keys().collect::<Vec<_>>(), ["rest"]);
    assert_eq!(r.attempts[0].via, AttemptVia::Unknown("robot".into()));
    // Debug never prints secrets, including unknown keys.
    let dbg = format!("{d:?}");
    for secret in ["\"p\"", "\"h\"", "dead", "0123456789"] {
        assert!(!dbg.contains(secret), "Debug leaks {secret}");
    }
}

#[test]
fn ssh_agent_policy_unknown_confirm_is_each_use() {
    let o = ov(ItemType::SshKey, "ssh_key_overview_future.cbor");
    let OverviewBody::SshKey(k) = &o.body else {
        unreachable!()
    };
    assert_eq!(k.agent.confirm, ConfirmMode::Unknown("per_hour".into()));
    assert_eq!(k.agent.confirm.effective(), ConfirmMode::EachUse);
    assert!(!k.agent.expose);
    assert_eq!(k.agent.extra.keys().collect::<Vec<_>>(), ["hw_only"]);
}

#[test]
fn newer_reader_and_unknown_type() {
    for f in ["login_overview_min_reader_2.cbor", "login_overview_v3.cbor"] {
        let o = ov(ItemType::Login, f);
        assert!(o.version.needs_newer_reader(), "{f}");
        assert!(!o.fill_eligible() && !o.editable(), "{f}");
    }
    let o = ov(ItemType::Unknown(0x8001), "unknown_type_overview.cbor");
    assert_eq!(o.item_type(), ItemType::Unknown(0x8001));
    assert_eq!(o.common.title, "Experimental");
    assert_eq!(o.extra.keys().collect::<Vec<_>>(), ["widget"]);
    assert!(!o.editable() && !o.fill_eligible());
    let d = det(ItemType::Unknown(0x8001), "unknown_type_details.cbor");
    assert_eq!(d.extra.keys().collect::<Vec<_>>(), ["blob"]);
    assert!(!d.fill_eligible());
}

/// Security review 2026-11-12 (data-model.md §1.2 rule 3): the details part carries its own version;
/// one that needs a newer reader is never filled, even when the overview was offered.
#[test]
fn details_needing_a_newer_reader_are_not_filled() {
    let mut d = Details::new(
        CommonDetails::default(),
        DetailsBody::Login(LoginDetails::default()),
    );
    assert!(d.fill_eligible());
    d.version = PartVersion {
        v: SCHEMA_VERSION + 1,
        min_reader: None,
    };
    assert!(!d.fill_eligible());
    d.version.min_reader = Some(SCHEMA_VERSION);
    assert!(d.fill_eligible());
    let other = Details::new(CommonDetails::default(), DetailsBody::Unknown(0x8001));
    assert!(!other.fill_eligible());
}

#[test]
fn write_side_normalisation() {
    let mut o = login_overview();
    o.common.title = "Cafe\u{301}".into(); // NFD
    o.common.tags = vec![" work ".into(), "WORK".into(), "".into(), "mail".into()];
    let bytes = encode_overview(&o).unwrap();
    let back = decode_overview(ItemType::Login, &bytes).unwrap();
    assert_eq!(back.common.title, "Caf\u{e9}");
    assert_eq!(back.common.tags, ["work", "mail"]);

    // Credentials are written byte for byte, never NFC-normalised.
    let mut d = login_details();
    let DetailsBody::Login(l) = &mut d.body else {
        unreachable!()
    };
    l.password = Some(s("pa\u{73}e\u{301}"));
    let back =
        decode_details(ItemType::Login, encode_details(&d).unwrap().expose_secret()).unwrap();
    let DetailsBody::Login(l) = &back.body else {
        unreachable!()
    };
    assert_eq!(
        l.password.as_ref().unwrap().expose_secret(),
        "pa\u{73}e\u{301}"
    );
}

#[test]
fn writer_limits() {
    let mut o = login_overview();
    o.common.title = "t".repeat(MAX_TITLE_CHARS + 1);
    assert_eq!(encode_overview(&o).unwrap_err().code(), "invalid_value");
    let mut o = login_overview();
    o.common.tags = (0..33).map(|i| format!("t{i}")).collect();
    assert_eq!(encode_overview(&o).unwrap_err().code(), "invalid_value");

    let mut o = login_overview();
    o.extra
        .insert("pad", ciborium::Value::Bytes(vec![0; MAX_OVERVIEW_PAYLOAD]));
    assert_eq!(encode_overview(&o).unwrap_err().code(), "too_large");

    // An unknown key that collides with a known field would make an unreadable payload.
    let mut o = login_overview();
    o.extra.insert("title", ciborium::Value::Null);
    assert_eq!(encode_overview(&o), Err(ModelError::DuplicateKey));

    let mut v = Overview::new(
        common("Personal"),
        OverviewBody::VaultSettings(VaultSettingsOverview::default()),
    );
    encode_overview(&v).unwrap();
    v.common.trashed_at = Some(1);
    assert_eq!(encode_overview(&v).unwrap_err().code(), "invalid_value");

    // History and attempts are capped on write, oldest (last) dropped.
    let mut d = login_details();
    let DetailsBody::Login(l) = &mut d.body else {
        unreachable!()
    };
    l.history = (0..105)
        .map(|i| HistoryEntry {
            password: s(&format!("synthetic-{i}")),
            retired_at: i,
            reason: HistoryReason::Edited,
            via: None,
            extra: Extra::default(),
        })
        .collect();
    let back =
        decode_details(ItemType::Login, encode_details(&d).unwrap().expose_secret()).unwrap();
    let DetailsBody::Login(l) = &back.body else {
        unreachable!()
    };
    assert_eq!(l.history.len(), MAX_HISTORY);
    assert_eq!(l.history[99].retired_at, 99);
}

fn keyring_overview() -> Overview {
    Overview::new(
        common("Synthetic keyring item"),
        OverviewBody::KeyringSecret(KeyringSecretOverview {
            attributes: [
                ("xdg:schema", "org.freedesktop.Secret.Generic"),
                ("username", "synthetic"),
                ("service", "example.test"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        }),
    )
}

#[test]
fn typed_keyring_secret() {
    check_overview("keyring_secret_overview.cbor", &keyring_overview());
    check_overview(
        "keyring_secret_overview_min.cbor",
        &Overview::new(
            common("Synthetic keyring item"),
            OverviewBody::KeyringSecret(KeyringSecretOverview::default()),
        ),
    );
    check_details(
        "keyring_secret_details.cbor",
        &Details::new(
            CommonDetails {
                notes: Some(s("synthetic note")),
                ..CommonDetails::default()
            },
            DetailsBody::KeyringSecret(KeyringSecretDetails {
                secret: SecretBytes::from_slice(b"\x00\xffsynthetic-secret-bytes"),
                content_type: "application/octet-stream".into(),
            }),
        ),
    );
    check_details(
        "keyring_secret_details_min.cbor",
        &Details::new(
            CommonDetails::default(),
            DetailsBody::KeyringSecret(KeyringSecretDetails::new(SecretBytes::from_slice(
                b"synthetic",
            ))),
        ),
    );

    // Secret Service items are never filled and keep caller-set times.
    let o = ov(ItemType::KeyringSecret, "keyring_secret_overview.cbor");
    assert!(!o.fill_eligible() && o.editable());
    assert_eq!((o.common.created_at, o.common.updated_at), (T0, T0 + 1000));
    let d = det(ItemType::KeyringSecret, "keyring_secret_details.cbor");
    assert!(!d.fill_eligible());
    assert_eq!(ItemType::KeyringSecret.to_u16(), 0x0006);
}

#[test]
fn keyring_secret_writer_limits() {
    let attrs = |n: usize, name: usize, value: usize| {
        let mut o = keyring_overview();
        let OverviewBody::KeyringSecret(k) = &mut o.body else {
            unreachable!()
        };
        k.attributes = (0..n)
            .map(|i| (format!("{i:0>name$}"), "v".repeat(value)))
            .collect();
        o
    };
    let max = (
        MAX_KEYRING_ATTRIBUTES,
        MAX_KEYRING_ATTRIBUTE_NAME_CHARS,
        MAX_KEYRING_ATTRIBUTE_VALUE_CHARS,
    );
    encode_overview(&attrs(max.0, 3, 1)).unwrap();
    encode_overview(&attrs(1, max.1, max.2)).unwrap();
    for o in [
        attrs(max.0 + 1, 3, 1),
        attrs(1, max.1 + 1, 1),
        attrs(1, 1, max.2 + 1),
    ] {
        assert_eq!(encode_overview(&o).unwrap_err().code(), "invalid_value");
    }

    let mut d = KeyringSecretDetails::new(SecretBytes::from_slice(b"s"));
    d.content_type = "t".repeat(MAX_KEYRING_CONTENT_TYPE_CHARS + 1);
    let d = Details::new(CommonDetails::default(), DetailsBody::KeyringSecret(d));
    assert_eq!(encode_details(&d).unwrap_err().code(), "invalid_value");

    // Attribute values are written byte for byte (no NFC): "e" + combining acute stays decomposed.
    let mut o = keyring_overview();
    let OverviewBody::KeyringSecret(k) = &mut o.body else {
        unreachable!()
    };
    k.attributes.insert("user".into(), "e\u{301}".into());
    let back = decode_overview(ItemType::KeyringSecret, &encode_overview(&o).unwrap()).unwrap();
    assert_eq!(back, o);
}

#[test]
fn keyring_secret_newer_part_reads_leniently() {
    use ciborium::Value;
    let payload = |v: u64| {
        let attrs = (0..=MAX_KEYRING_ATTRIBUTES)
            .map(|i| (Value::Text(format!("a{i}")), Value::Text("x".into())))
            .collect();
        let map = Value::Map(vec![
            (Value::Text("v".into()), Value::Integer(v.into())),
            (Value::Text("title".into()), Value::Text("t".into())),
            (Value::Text("created_at".into()), Value::Integer(0.into())),
            (Value::Text("updated_at".into()), Value::Integer(0.into())),
            (Value::Text("attributes".into()), Value::Map(attrs)),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out).unwrap();
        out
    };
    // v1: the attribute cap applies on read.
    let e = decode_overview(ItemType::KeyringSecret, &payload(1)).unwrap_err();
    assert_eq!(e.code(), "invalid_value");
    // v2 may have relaxed it: read, but the part is read-only here (§1.2 rule 3).
    let o = decode_overview(ItemType::KeyringSecret, &payload(2)).unwrap();
    let OverviewBody::KeyringSecret(k) = &o.body else {
        unreachable!()
    };
    assert_eq!(k.attributes.len(), MAX_KEYRING_ATTRIBUTES + 1);
    assert_eq!(encode_overview(&o), Err(ModelError::ReadOnly));
}

/// `vault_settings.theme` (data-model §2.9) of any CBOR type decodes, round-trips unchanged and reads
/// as the default; a text value reads as itself.
#[test]
fn vault_settings_theme_of_any_type_round_trips() {
    use pvault_core::theme::Theme;
    for (value, expect) in [
        (ciborium::Value::Text("signal".into()), Some("signal")),
        (ciborium::Value::Text("kreatura".into()), Some("kreatura")),
        (ciborium::Value::Text("Kreatura".into()), Some("Kreatura")),
        (ciborium::Value::Text("plaid".into()), Some("plaid")),
        (ciborium::Value::Integer(7.into()), None),
        (
            ciborium::Value::Map(vec![(
                ciborium::Value::Text("name".into()),
                ciborium::Value::Text("signal".into()),
            )]),
            None,
        ),
    ] {
        let o = Overview::new(
            common("Personal"),
            OverviewBody::VaultSettings(VaultSettingsOverview {
                theme: Some(value),
                ..VaultSettingsOverview::default()
            }),
        );
        let bytes = encode_overview(&o).unwrap();
        let back = decode_overview(ItemType::VaultSettings, &bytes).unwrap();
        assert_eq!(back, o);
        assert_eq!(encode_overview(&back).unwrap(), bytes);
        let OverviewBody::VaultSettings(s) = &back.body else {
            panic!("type")
        };
        assert_eq!(s.theme_text(), expect);
        let t = Theme::parse(s.theme_text());
        assert_eq!(
            t,
            match expect {
                Some("signal") => Theme::Signal,
                Some("kreatura") => Theme::Kreatura,
                _ => Theme::Graphite,
            }
        );
    }
}

fn correction(n: u8, kind: &str) -> FieldCorrectionEntry {
    FieldCorrectionEntry::Valid(FieldCorrection {
        id: CorrectionId::from_bytes([n; 16]),
        host: "login.example.test".into(),
        field: pvault_core::formfill::FieldAnchor {
            label: "numer klienta".into(),
            ordinal: 0,
            count: 2,
            input_type: "text".into(),
            intent: "login".into(),
            name: if n.is_multiple_of(2) {
                "nik".into()
            } else {
                String::new()
            },
            id: String::new(),
        },
        field_extra: Extra::default(),
        kind: kind.into(),
        created_at: 1_700_000_000_000,
        extra: Extra::default(),
    })
}

fn login_body(o: &mut Overview) -> &mut LoginOverview {
    let OverviewBody::Login(l) = &mut o.body else {
        unreachable!()
    };
    l
}

/// form-fill.md §10 / data-model §2.4: `field_corrections` round-trip, unknown kinds stay (inert), a
/// malformed element is kept raw, the encoder enforces each element's limits.
#[test]
fn field_corrections_round_trip_and_limits() {
    let mut o = login_overview();
    login_body(&mut o).field_corrections =
        vec![correction(1, "username"), correction(2, "future_kind")];
    let bytes = encode_overview(&o).unwrap();
    let back = decode_overview(ItemType::Login, &bytes).unwrap();
    assert_eq!(back, o);
    let OverviewBody::Login(l) = &back.body else {
        unreachable!()
    };
    assert_eq!(l.corrections().count(), 2);
    assert_eq!(l.corrections().nth(1).unwrap().kind, "future_kind");

    // Over-limit anchor read from the wire: kept raw, inert, written back unchanged.
    let mut bad = login_overview();
    let mut c = correction(3, "otp");
    if let FieldCorrectionEntry::Valid(v) = &mut c {
        v.field.ordinal = 5; // ≥ count
    }
    login_body(&mut bad).field_corrections = vec![c];
    assert!(encode_overview(&bad).is_err(), "writers enforce the limits");

    // A merge past the teach cap still encodes (no conflict copy); the cap is the teach rule's.
    let mut many = login_overview();
    login_body(&mut many).field_corrections = (0..33u8).map(|i| correction(i, "otp")).collect();
    assert!(encode_overview(&many).is_ok());
}

#[test]
fn field_correction_malformed_is_raw() {
    use ciborium::Value;
    let mut o = login_overview();
    login_body(&mut o).field_corrections = vec![correction(1, "username")];
    let bytes = encode_overview(&o).unwrap();
    // Re-encode with the anchor's count bumped past the limit, as a newer or broken writer might.
    let mut v: Value = ciborium::from_reader(&bytes[..]).unwrap();
    let patched = patch_count(&mut v);
    assert!(patched, "found the anchor");
    let mut out = Vec::new();
    ciborium::into_writer(&v, &mut out).unwrap();
    let back = decode_overview(ItemType::Login, &out).unwrap();
    let OverviewBody::Login(l) = &back.body else {
        unreachable!()
    };
    assert!(matches!(
        l.field_corrections[0],
        FieldCorrectionEntry::Raw(_)
    ));
    assert_eq!(l.corrections().count(), 0);
    assert_eq!(encode_overview(&back).unwrap(), out, "kept verbatim");
}

fn patch_count(v: &mut ciborium::Value) -> bool {
    use ciborium::Value;
    match v {
        Value::Map(m) => {
            for (k, val) in m.iter_mut() {
                if k.as_text() == Some("count") {
                    *val = Value::Integer(9999.into());
                    return true;
                }
                if patch_count(val) {
                    return true;
                }
            }
            false
        }
        Value::Array(a) => a.iter_mut().any(patch_count),
        _ => false,
    }
}
