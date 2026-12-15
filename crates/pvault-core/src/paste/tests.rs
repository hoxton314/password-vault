//! Unit tests of the paste module: body codec rules (data-model §18.1), AD layouts and flags
//! (crypto §23.3), the root grant's structural checks (§23.2), list order and expiry (§23.5), the
//! match set (§23.7) and the socket helpers (api §18.5). Seal/open known answers are in
//! `tests/paste_vectors.rs`.

use ciborium::Value;

use super::*;
use crate::encoding::{AccountId, DeviceId};
use crate::keys::{UserKeyBundle, UserKp};
use crate::manifest::VerifierState;
use crate::model::{
    CardDetails, CommonDetails, CustomField, CustomFieldId, Details, DetailsBody, Extra, FieldKind,
    HistoryEntry, HistoryReason, IdentityDetails, KeyringSecretDetails, LoginDetails, Otp, OtpAlg,
    OtpKind, PartVersion, SecureNoteDetails, SshKeyDetails,
};
use crate::rng::{FixedRng, OsRng};
use crate::secret::{SecretArray, SecretBytes, SecretKey, SecretString};

const ACCT: AccountId = AccountId::from_bytes([0xa1; 16]);
const DEV_A: DeviceId = DeviceId::from_bytes([0xda; 16]);
const DEV_B: DeviceId = DeviceId::from_bytes([0xdb; 16]);

fn cbor(entries: Vec<(&str, Value)>) -> Vec<u8> {
    let v = Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::Text(k.into()), v))
            .collect(),
    );
    let mut out = Vec::new();
    ciborium::into_writer(&v, &mut out).unwrap();
    out
}

fn t(s: &str) -> Value {
    Value::Text(s.into())
}

fn file_value() -> Value {
    Value::Map(vec![
        (t("name"), t("a.png")),
        (t("mime"), t("image/png")),
        (t("size"), Value::Integer(10.into())),
        (t("chunk_size"), Value::Integer(65_536.into())),
        (t("blob_hash"), Value::Bytes(vec![1; 32])),
        (t("key"), Value::Bytes(vec![2; 32])),
        (t("future"), Value::Bool(true)),
    ])
}

fn code(e: PasteError) -> &'static str {
    e.code()
}

fn dec(payload: &[u8]) -> Result<(), &'static str> {
    decode_paste_body(payload).map(|_| ()).map_err(code)
}

// --- body codec -----------------------------------------------------------------------------------

#[test]
fn body_round_trip_keeps_unknown_keys_and_text_bytes() {
    // Decomposed "é" in the text stays decomposed (no NFC on text, data-model §18.1).
    let text = "cafe\u{301} \u{1F600}  ";
    let payload = cbor(vec![
        ("v", Value::Integer(1.into())),
        ("kind", t("text")),
        ("text", t(text)),
        ("secret", Value::Bool(true)),
        ("source", t("clipboard_sync")),
        ("page_url", t("https://example.test/x")),
        ("title", t("Synthetic")),
        ("zz_future", Value::Array(vec![Value::Null])),
    ]);
    let b = decode_paste_body(&payload).unwrap();
    assert_eq!(b.text_value(), Some(text));
    assert!(b.secret);
    assert_eq!(b.source, Some(PasteSource::ClipboardSync));
    assert_eq!(b.extra.keys().collect::<Vec<_>>(), ["zz_future"]);
    let again = encode_paste_body(&b).unwrap();
    assert_eq!(again.expose_secret(), payload.as_slice());
    assert!(!format!("{b:?}").contains("cafe"), "Debug shows sizes only");

    // A file body with an unknown nested key round-trips, and Debug hides the name.
    let payload = cbor(vec![
        ("v", Value::Integer(1.into())),
        ("kind", t("file")),
        ("file", file_value()),
        ("secret", Value::Bool(false)),
        ("source", t("something-new")),
    ]);
    let b = decode_paste_body(&payload).unwrap();
    let f = b.file_value().unwrap();
    assert_eq!((f.size, f.chunk_size), (10, 65_536));
    assert_eq!(f.extra.keys().collect::<Vec<_>>(), ["future"]);
    assert_eq!(b.source, Some(PasteSource::Unknown("something-new".into())));
    assert_eq!(
        encode_paste_body(&b).unwrap().expose_secret(),
        payload.as_slice()
    );
    assert!(!format!("{b:?}").contains("a.png"));
}

#[test]
fn body_rules() {
    let base = |extra: Vec<(&str, Value)>| {
        let mut e = vec![
            ("v", Value::Integer(1.into())),
            ("secret", Value::Bool(false)),
        ];
        e.extend(extra);
        dec(&cbor(e))
    };
    assert_eq!(base(vec![("kind", t("text")), ("text", t("x"))]), Ok(()));
    // Exactly one of text / file, matching kind.
    assert_eq!(base(vec![("kind", t("text"))]), Err("invalid_value"));
    assert_eq!(
        base(vec![("kind", t("file")), ("text", t("x"))]),
        Err("invalid_value")
    );
    assert_eq!(
        base(vec![
            ("kind", t("text")),
            ("text", t("x")),
            ("file", file_value())
        ]),
        Err("invalid_value")
    );
    assert_eq!(
        base(vec![("kind", t("audio")), ("text", t("x"))]),
        Err("invalid_value")
    );
    assert_eq!(base(vec![("text", t("x"))]), Err("missing_field"));
    assert_eq!(
        base(vec![("kind", Value::Integer(1.into())), ("text", t("x"))]),
        Err("wrong_type")
    );
    // secret is required.
    assert_eq!(
        dec(&cbor(vec![
            ("v", Value::Integer(1.into())),
            ("kind", t("text")),
            ("text", t("x"))
        ])),
        Err("missing_field")
    );
    // v = 0 refused.
    assert_eq!(
        dec(&cbor(vec![
            ("v", Value::Integer(0.into())),
            ("kind", t("text")),
            ("text", t("x")),
            ("secret", Value::Bool(false))
        ])),
        Err("unsupported_version")
    );
    // CBOR rules: duplicate key, tag, trailing bytes, not a map, payload limit.
    let dup = [
        0xa4, 0x61, b'v', 0x01, 0x64, b'k', b'i', b'n', b'd', 0x64, b't', b'e', b'x', b't', 0x61,
        b'v', 0x01, 0x66, b's', b'e', b'c', b'r', b'e', b't', 0xf4,
    ];
    assert_eq!(dec(&dup), Err("duplicate_key"));
    let mut trailing = cbor(vec![("kind", t("text"))]);
    trailing.push(0);
    assert_eq!(dec(&trailing), Err("trailing_bytes"));
    assert_eq!(dec(&[0xc1, 0x00]), Err("tag_not_allowed"));
    assert_eq!(dec(&[0x80]), Err("not_a_map"));
    assert_eq!(
        dec(&vec![0u8; MAX_BODY_PAYLOAD + 1]),
        Err("paste_body_too_large")
    );
}

#[test]
fn body_field_limits_strict_only_for_v1() {
    let title = "t".repeat(MAX_TITLE_CHARS + 1);
    let with = |v: u64, key: &str, val: Value| {
        dec(&cbor(vec![
            ("v", Value::Integer(v.into())),
            ("kind", t("text")),
            ("text", t("x")),
            ("secret", Value::Bool(false)),
            (key, val),
        ]))
    };
    assert_eq!(with(1, "title", t(&title)), Err("invalid_value"));
    assert_eq!(with(1, "title", t(&"t".repeat(256))), Ok(()));
    assert_eq!(
        with(1, "page_url", t(&"u".repeat(8193))),
        Err("invalid_value")
    );
    assert_eq!(with(1, "page_url", t(&"u".repeat(8192))), Ok(()));
    // A v2 body may have relaxed them (§1.2 rule 6); it opens but is never re-encoded (rule 7).
    assert_eq!(with(2, "title", t(&title)), Ok(()));
    let mut b = decode_paste_body(&cbor(vec![
        ("v", Value::Integer(2.into())),
        ("min_reader", Value::Integer(2.into())),
        ("kind", t("text")),
        ("text", t("x")),
        ("secret", Value::Bool(false)),
    ]))
    .unwrap();
    assert!(b.needs_newer_reader());
    assert_eq!(
        encode_paste_body(&b).map(|_| ()).map_err(code),
        Err("read_only")
    );
    // Writers always enforce the limits.
    b.version = PartVersion::CURRENT;
    b.title = Some(title);
    assert_eq!(
        encode_paste_body(&b).map(|_| ()).map_err(code),
        Err("invalid_value")
    );
    let long_name = PasteFile {
        name: "n".repeat(256),
        mime: "x".into(),
        size: 0,
        chunk_size: 65_536,
        blob_hash: [0; 32],
        key: FileKey::from_secret(SecretKey::from_array([1; 32])),
        width: None,
        height: None,
        extra: Extra::default(),
    };
    assert_eq!(
        encode_paste_body(&PasteBody::file(long_name, false))
            .map(|_| ())
            .map_err(code),
        Err("invalid_value")
    );
}

#[test]
fn body_writer_nfc_on_title_and_name_only() {
    let mut b = PasteBody::text(SecretString::from_str_copy("e\u{301}"), false);
    b.title = Some("e\u{301}".into());
    b.page_url = Some("https://e\u{301}.test/".into());
    let back = decode_paste_body(encode_paste_body(&b).unwrap().expose_secret()).unwrap();
    assert_eq!(back.title.as_deref(), Some("\u{e9}"));
    assert_eq!(back.text_value(), Some("e\u{301}"));
    assert_eq!(back.page_url.as_deref(), Some("https://e\u{301}.test/"));
}

#[test]
fn body_writer_refuses_oversized_payload() {
    let big = "x".repeat(MAX_BODY_PAYLOAD);
    let b = PasteBody::text(SecretString::from_str_copy(&big), false);
    assert_eq!(
        encode_paste_body(&b).map(|_| ()).map_err(code),
        Err("paste_body_too_large")
    );
    let text = "x".repeat(MAX_BODY_PAYLOAD - 40);
    let b = PasteBody::text(SecretString::from_str_copy(&text), false);
    let n = encode_paste_body(&b).unwrap().len();
    assert!(n <= MAX_BODY_PAYLOAD, "{n}");
}

// --- record ---------------------------------------------------------------------------------------

fn ad() -> PasteAd {
    PasteAd {
        account_id: ACCT,
        paste_id: PasteId::from_bytes([0x9a; 16]),
        paste_root_epoch: 1,
        sender_device_id: DEV_A,
        client_created_at: 0x0102_0304_0506_0708,
        flags: 0,
        target_device_id: None,
    }
}

fn root() -> PasteRootKey {
    PasteRootKey::from_secret(SecretKey::from_array([7; 32]))
}

#[test]
fn ad_layouts() {
    let a = ad();
    let mut want = b"pvault/v1/paste-key\0".to_vec();
    want.extend([0xa1; 16]);
    want.extend([0x9a; 16]);
    want.extend([0, 0, 0, 1]);
    assert_eq!(a.key_wrap_ad(), want);

    let mut want = b"pvault/v1/paste/body\0\x01".to_vec();
    want.extend([0xa1; 16]);
    want.extend([0x9a; 16]);
    want.extend([0xda; 16]);
    want.extend([1, 2, 3, 4, 5, 6, 7, 8]);
    want.push(0);
    want.extend([0; 16]);
    assert_eq!(a.body_ad(), want);
    let targeted = PasteAd {
        target_device_id: Some(DEV_B),
        flags: FLAG_ONE_TIME,
        ..a
    };
    let mut tail = vec![1u8];
    tail.extend([0xdb; 16]);
    assert!(targeted.body_ad().ends_with(&tail));
    assert!(targeted.one_time());
}

#[test]
fn ad_from_header_binds_the_header_fields() {
    let h = PasteHeader {
        paste_id: PasteId::from_bytes([3; 16]),
        sender_device_id: DEV_B,
        target_device_id: Some(DEV_A),
        paste_root_epoch: 4,
        client_created_at: 99,
        created_at: Some(100),
        expires_at: None,
        burn: true,
        pinned: true,
        record_size: 400,
        blob_size: None,
        taken: false,
    };
    let a = PasteAd::from_header(ACCT, &h);
    assert_eq!(
        (
            a.paste_id,
            a.sender_device_id,
            a.target_device_id,
            a.paste_root_epoch
        ),
        (h.paste_id, DEV_B, Some(DEV_A), 4)
    );
    assert_eq!((a.client_created_at, a.flags), (99, FLAG_ONE_TIME));
    // pinned / expires_at are not bound: changing them changes nothing in the AD.
    let h2 = PasteHeader {
        pinned: false,
        expires_at: Some(5),
        ..h.clone()
    };
    assert_eq!(PasteAd::from_header(ACCT, &h2), a);
}

#[test]
fn seal_refuses_reserved_flags_and_epoch_0_without_drawing() {
    for flags in [0x02, 0x80, 0xff] {
        let mut rng = FixedRng::strict(Vec::<Vec<u8>>::new());
        let a = PasteAd { flags, ..ad() };
        assert_eq!(
            seal_paste_record(&root(), &a, b"x", &mut rng)
                .map(|_| ())
                .map_err(code),
            Err("paste_bad_flags")
        );
        assert_eq!(
            open_paste_record(&root(), &a, &[1; 400])
                .map(|_| ())
                .map_err(code),
            Err("paste_bad_flags")
        );
    }
    let a = PasteAd {
        paste_root_epoch: 0,
        ..ad()
    };
    assert_eq!(
        seal_paste_record(&root(), &a, b"x", &mut OsRng)
            .map(|_| ())
            .map_err(code),
        Err("invalid_epoch")
    );
    assert_eq!(
        seal_paste_record(&root(), &ad(), &vec![0; MAX_BODY_PAYLOAD + 1], &mut OsRng)
            .map(|_| ())
            .map_err(code),
        Err("paste_body_too_large")
    );
}

#[test]
fn record_sizes_follow_256_byte_buckets() {
    for (n, padded) in [
        (0usize, 256usize),
        (252, 256),
        (253, 512),
        (MAX_BODY_PAYLOAD, MAX_BODY_PAYLOAD + 4),
    ] {
        let rec = seal_paste_record(&root(), &ad(), &vec![b'a'; n], &mut OsRng).unwrap();
        assert_eq!(rec.len(), 1 + 72 + 24 + padded + 16, "{n}");
        assert!((MIN_RECORD_LEN..=MAX_RECORD_LEN).contains(&rec.len()));
        assert_eq!(open_paste_record(&root(), &ad(), &rec).unwrap().len(), n);
    }
    let rec = seal_paste_record(&root(), &ad(), b"", &mut OsRng).unwrap();
    let mut long = rec.clone();
    long.resize(MAX_RECORD_LEN + 1, 0);
    assert_eq!(
        open_paste_record(&root(), &ad(), &long)
            .map(|_| ())
            .map_err(code),
        Err("paste_record_malformed")
    );
}

fn small_file() -> PasteFile {
    PasteFile {
        name: "f".into(),
        mime: "x".into(),
        size: 1,
        chunk_size: 65_536,
        blob_hash: [0; 32],
        key: FileKey::from_secret(SecretKey::from_array([1; 32])),
        width: None,
        height: None,
        extra: Extra::default(),
    }
}

#[test]
fn file_body_without_blob_is_refused() {
    let rec = seal_paste(
        &root(),
        &ad(),
        &PasteBody::file(small_file(), false),
        &mut OsRng,
    )
    .unwrap();
    assert_eq!(
        open_paste(&root(), &ad(), &rec, false)
            .map(|_| ())
            .map_err(code),
        Err("paste_file_without_blob")
    );
    assert!(open_paste(&root(), &ad(), &rec, true).is_ok());
}

// --- root -----------------------------------------------------------------------------------------

fn state_for(bundle: &UserKeyBundle, epoch: u32) -> VerifierState {
    let mut s = VerifierState::new(ACCT);
    s.current_epoch = Some(epoch);
    s.epoch_keys
        .insert(epoch, bundle.public_keys().sign.to_bytes());
    s
}

#[test]
fn root_round_trip_and_redacted_debug() {
    let bundle = UserKeyBundle::generate(&mut OsRng).unwrap();
    let key = PasteRootKey::random(&mut OsRng).unwrap();
    let ctx = PasteRootContext {
        account_id: ACCT,
        user_key_epoch: 1,
        paste_root_epoch: 1,
    };
    let g = seal_paste_root(
        &key,
        &ctx,
        bundle.user_kp().public_key(),
        bundle.user_sign_kp(),
        &mut OsRng,
    )
    .unwrap();
    let v = verify_paste_root(&g, &ACCT, &state_for(&bundle, 1)).unwrap();
    assert_eq!((v.user_key_epoch(), v.paste_root_epoch()), (1, 1));
    assert_eq!(open_paste_root(&v, bundle.user_kp()).unwrap(), key);
    // Another user key pair can't open it, even with a valid signature.
    let other = UserKp::from_seed(SecretArray::from_array([3; 32]));
    assert_eq!(
        open_paste_root(&v, &other).map(|_| ()).map_err(code),
        Err("grant_open_failed")
    );
    assert_eq!(format!("{key:?}"), "PasteRootKey([REDACTED])");
    assert!(format!("{g:?}").starts_with("PasteRootGrant"));
    assert!(format!("{v:?}").starts_with("VerifiedPasteRoot"));
    // Seal refuses epoch 0 before drawing.
    let mut rng = FixedRng::strict(Vec::<Vec<u8>>::new());
    let bad = PasteRootContext {
        paste_root_epoch: 0,
        ..ctx
    };
    assert_eq!(
        seal_paste_root(
            &key,
            &bad,
            bundle.user_kp().public_key(),
            bundle.user_sign_kp(),
            &mut rng
        )
        .map(|_| ())
        .map_err(code),
        Err("invalid_epoch")
    );
}

#[test]
fn root_wire_lengths() {
    assert_eq!(
        PasteRootGrant::from_parts(1, 1, &[0; 1168], &[0; 63])
            .map(|_| ())
            .map_err(code),
        Err("grant_malformed")
    );
    assert_eq!(
        PasteRootGrant::from_parts(1, 1, &[0; 1169], &[0; 64])
            .map(|_| ())
            .map_err(code),
        Err("grant_malformed")
    );
    assert!(PasteRootGrant::from_parts(1, 1, &[0; 1168], &[0; 64]).is_ok());
}

// --- lists ----------------------------------------------------------------------------------------

fn header(id: u8, pinned: bool, created_at: Option<u64>) -> PasteHeader {
    PasteHeader {
        paste_id: PasteId::from_bytes([id; 16]),
        sender_device_id: DEV_A,
        target_device_id: None,
        paste_root_epoch: 1,
        client_created_at: 1,
        created_at,
        expires_at: None,
        burn: false,
        pinned,
        record_size: 369,
        blob_size: None,
        taken: false,
    }
}

#[test]
fn list_order_pinned_then_newest() {
    let mut hs = vec![
        header(1, false, Some(10)),
        header(2, true, Some(5)),
        header(3, false, Some(30)),
        header(4, true, Some(50)),
        header(5, false, None),
        header(6, false, Some(30)),
    ];
    sort_headers(&mut hs);
    let order: Vec<u8> = hs.iter().map(|h| h.paste_id.as_bytes()[0]).collect();
    assert_eq!(order, [4, 2, 3, 6, 1, 5]);
}

#[test]
fn expiry_grace_is_two_minutes() {
    let mut h = header(1, false, Some(1));
    assert!(!is_expired(&h, u64::MAX), "never expires");
    h.expires_at = Some(1_000_000);
    assert!(!is_expired(&h, 1_000_000 + EXPIRY_GRACE_MS));
    assert!(is_expired(&h, 1_000_000 + EXPIRY_GRACE_MS + 1));
    h.expires_at = Some(u64::MAX);
    assert!(!is_expired(&h, u64::MAX));
}

#[test]
fn header_wire_shape() {
    let j = serde_json::json!({
        "paste_id": "AAAAAAAAAAAAAAAAAAAAAA", "sender_device_id": "AQEBAQEBAQEBAQEBAQEBAQ",
        "target_device_id": null, "paste_root_epoch": 1, "client_created_at": 5, "created_at": 6,
        "expires_at": null, "burn": false, "pinned": true, "record_size": 369, "blob_size": null,
        "future": 1 });
    let h: PasteHeader = serde_json::from_value(j).unwrap();
    assert_eq!(
        (h.created_at, h.expires_at, h.taken, h.pinned),
        (Some(6), None, false, true)
    );
    let back = serde_json::to_value(&h).unwrap();
    assert!(back["expires_at"].is_null() && back["target_device_id"].is_null());
    assert_eq!(back["paste_id"], "AAAAAAAAAAAAAAAAAAAAAA");
}

// --- matching -------------------------------------------------------------------------------------

fn set_of(values: &[&str], cards: &[&str]) -> MatchSet {
    let mut b = MatchSetBuilder::new(&mut OsRng).unwrap();
    for v in values {
        b.add(v);
    }
    for c in cards {
        b.add_card_number(c);
    }
    b.finish()
}

#[test]
fn match_normalisation() {
    let s = set_of(
        &["  hunter2-synthetic\t", "abc", "p\u{e4}ss"],
        &["4111-1111 1111 1111", "12 3"],
    );
    assert_eq!(s.len(), 3, "abc and the 3-digit card are not stored");
    assert!(s.matches("hunter2-synthetic"));
    assert!(s.matches("\u{3000}hunter2-synthetic\n"));
    assert!(!s.matches("hunter2-synthetic!"), "exact after trimming");
    assert!(
        !s.matches("my hunter2-synthetic"),
        "not inside a longer text"
    );
    assert!(!s.matches("HUNTER2-SYNTHETIC"));
    assert!(!s.matches("abc"), "under 4 characters never matches");
    assert!(s.matches("p\u{e4}ss"), "4 scalar values");
    // Card candidates: 12-19 digits once spaces and dashes are removed.
    assert!(s.matches("4111111111111111"));
    assert!(s.matches(" 4111 1111 1111 1111 "));
    assert!(s.matches("4111-1111-1111-1111"));
    assert!(
        s.matches("4111\u{2010}1111\u{2013}1111\u{2212}1111"),
        "Unicode dashes"
    );
    assert!(
        s.matches("4111\u{a0}1111\u{2009}1111 1111"),
        "Unicode spaces"
    );
    assert!(
        !s.matches("4111.1111.1111.1111"),
        "other separators are not card numbers"
    );
    assert!(!s.matches("123"));
    assert!(format!("{s:?}").contains("tags: 3"));
}

#[test]
fn card_candidate_length_bounds() {
    let s = set_of(
        &[],
        &[
            "12345678901",
            "123456789012",
            "1234567890123456789",
            "12345678901234567890",
        ],
    );
    assert!(
        !s.matches("1234 5678 901"),
        "11 digits: not a card candidate"
    );
    assert!(s.matches("12345678901"), "but the plain form still matches");
    assert!(s.matches("1234 5678 9012"));
    assert!(s.matches("1234 5678 9012 3456 789"));
    assert!(!s.matches("1234 5678 9012 3456 7890"), "20 digits");
}

#[test]
fn match_keys_differ_per_build() {
    let key_a = SecretKey::from_array([1; 32]);
    let key_b = SecretKey::from_array([2; 32]);
    let a = matching::kat::entry_tag(&key_a, "secret-value", false).unwrap();
    let b = matching::kat::entry_tag(&key_b, "secret-value", false).unwrap();
    assert_ne!(a.1, b.1);
    // The builder draws exactly one 32 B key and fails cleanly without one.
    let mut rng = FixedRng::strict([[9u8; 32]]);
    let built = MatchSetBuilder::new(&mut rng).unwrap();
    assert!(rng.is_exhausted());
    assert!(built.finish().is_empty());
    let mut empty = FixedRng::strict(Vec::<Vec<u8>>::new());
    assert!(MatchSetBuilder::new(&mut empty).is_err());
}

fn s(v: &str) -> SecretString {
    SecretString::from_str_copy(v)
}

fn custom(id: u8, kind: FieldKind, value: &str) -> CustomField {
    CustomField {
        id: CustomFieldId::from_bytes([id; 16]),
        label: "L".into(),
        kind,
        value: s(value),
        extra: Extra::default(),
    }
}

fn common(fields: Vec<CustomField>) -> CommonDetails {
    CommonDetails {
        notes: Some(s("note-not-in-list")),
        custom_fields: fields,
        attachments: Vec::new(),
    }
}

fn collected(d: &Details) -> MatchSet {
    let mut b = MatchSetBuilder::new(&mut OsRng).unwrap();
    collect_match_values(d, &mut b);
    b.finish()
}

#[test]
fn match_field_list_is_exact() {
    // login: password, history, OTP secret (Base32), hidden custom field; a text custom field and
    // the notes are not in the list.
    let login = Details::new(
        common(vec![
            custom(1, FieldKind::Hidden, "hidden-field-value"),
            custom(2, FieldKind::Text, "text-field-value"),
        ]),
        DetailsBody::Login(LoginDetails {
            password: Some(s("login-password")),
            otp: Some(Otp {
                kind: OtpKind::Totp,
                secret: SecretBytes::from_slice(b"12345678901234567890"),
                alg: OtpAlg::Sha1,
                digits: 6,
                period: Some(30),
                counter: None,
                issuer: None,
                label: None,
                extra: Extra::default(),
            }),
            history: vec![HistoryEntry {
                password: s("old-password"),
                retired_at: 1,
                reason: HistoryReason::Edited,
                via: None,
                extra: Extra::default(),
            }],
            ..LoginDetails::default()
        }),
    );
    let m = collected(&login);
    for yes in [
        "login-password",
        "old-password",
        "hidden-field-value",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    ] {
        assert!(m.matches(yes), "{yes}");
    }
    for no in ["text-field-value", "note-not-in-list"] {
        assert!(!m.matches(no), "{no}");
    }
    assert_eq!(m.len(), 4);

    let card = Details::new(
        common(vec![]),
        DetailsBody::Card(CardDetails {
            number: s("4111 1111 1111 1111"),
            cvv: Some(s("1234")),
            pin: Some(s("9876")),
            valid_from: Some("01/25".into()),
        }),
    );
    let m = collected(&card);
    assert!(m.matches("4111-1111-1111-1111") && m.matches("1234") && m.matches("9876"));
    assert!(!m.matches("01/25"));
    assert_eq!(m.len(), 3);

    let ssh = Details::new(
        common(vec![]),
        DetailsBody::SshKey(SshKeyDetails {
            private_key: SecretBytes::from_slice(
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n",
            ),
            passphrase: Some(s("ssh-passphrase")),
        }),
    );
    let m = collected(&ssh);
    assert!(m.matches("-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic"));
    assert!(m.matches("ssh-passphrase"));

    let keyring_utf8 = Details::new(
        common(vec![]),
        DetailsBody::KeyringSecret(KeyringSecretDetails::new(SecretBytes::from_slice(
            b"keyring-secret",
        ))),
    );
    assert!(collected(&keyring_utf8).matches("keyring-secret"));
    let keyring_bin = Details::new(
        common(vec![]),
        DetailsBody::KeyringSecret(KeyringSecretDetails::new(SecretBytes::from_slice(&[
            0xff, 0xfe, 0xfd, 0xfc,
        ]))),
    );
    assert!(
        collected(&keyring_bin).is_empty(),
        "non-UTF-8 secrets are skipped"
    );

    let identity = Details::new(
        common(vec![]),
        DetailsBody::Identity(IdentityDetails {
            given_name: Some(s("Given-Synthetic")),
            national_id: Some(s("NAT-0001")),
            passport_no: Some(s("PASS-0002")),
            licence_no: Some(s("LIC-0003")),
            ..IdentityDetails::default()
        }),
    );
    let m = collected(&identity);
    assert!(m.matches("NAT-0001") && m.matches("PASS-0002") && m.matches("LIC-0003"));
    assert!(!m.matches("Given-Synthetic"));
    assert_eq!(m.len(), 3);

    let note = Details::new(
        common(vec![]),
        DetailsBody::SecureNote(SecureNoteDetails {
            body: s("secure-note-body"),
        }),
    );
    assert!(collected(&note).is_empty());
}

// --- socket ---------------------------------------------------------------------------------------

#[test]
fn ws_messages() {
    assert_eq!(
        &*ws_auth_message("pvs1.a.b"),
        r#"{"t":"auth","token":"pvs1.a.b"}"#
    );
    assert_eq!(&*ws_auth_message("x\"y"), r#"{"t":"auth","token":"x\"y"}"#);
    assert_eq!(
        parse_ws_message(r#"{"t":"ready","seq":7,"token_expires_at":1700000000000}"#),
        WsEvent::Ready {
            seq: 7,
            token_expires_at: 1_700_000_000_000
        }
    );
    assert_eq!(
        parse_ws_message(r#"{"t":"paste","seq":8}"#),
        WsEvent::Paste { seq: 8 }
    );
    assert_eq!(parse_ws_message(r#"{"t":"vault"}"#), WsEvent::Vault);
    assert_eq!(parse_ws_message(r#"{"t":"alive"}"#), WsEvent::Alive);
    for ignored in [
        r#"{"t":"future","x":1}"#,
        r#"{"t":"paste"}"#,
        r#"{"t":"paste","seq":-1}"#,
        r#"{"t":"ready","seq":1}"#,
        r#"{"seq":1}"#,
        "not json",
        "[]",
        "",
    ] {
        assert_eq!(parse_ws_message(ignored), WsEvent::Ignored, "{ignored}");
    }
    assert_eq!(ws::CLOSE_TOKEN_EXPIRED, 4401);
    assert_eq!(ws::CLOSE_NOT_ALLOWED, 4403);
}

#[test]
fn error_codes_are_stable() {
    assert_eq!(
        PasteError::RootSignatureInvalid.code(),
        "paste_root_signature_invalid"
    );
    assert_eq!(
        PasteError::from(crate::keys::KeysError::X25519LowOrder).code(),
        "x25519_low_order"
    );
    let e: crate::Error = PasteError::BadFlags.into();
    assert_eq!((e.module(), e.code()), ("paste", "paste_bad_flags"));
}

#[test]
fn root_hwm_refuses_older_grants() {
    let bundle = UserKeyBundle::generate(&mut OsRng).unwrap();
    let key = PasteRootKey::random(&mut OsRng).unwrap();
    let grant = |root_epoch| {
        seal_paste_root(
            &key,
            &PasteRootContext {
                account_id: ACCT,
                user_key_epoch: 1,
                paste_root_epoch: root_epoch,
            },
            bundle.user_kp().public_key(),
            bundle.user_sign_kp(),
            &mut OsRng,
        )
        .unwrap()
    };
    let mut st = state_for(&bundle, 1);
    assert_eq!(st.paste_root_epoch, None);
    let v3 = verify_paste_root(&grant(3), &ACCT, &st).unwrap();
    v3.raise_hwm(&mut st);
    assert_eq!(st.paste_root_epoch, Some(3));
    // Equal is fine, lower is a rollback; raising never lowers.
    let v3b = verify_paste_root(&grant(3), &ACCT, &st).unwrap();
    assert_eq!(
        verify_paste_root(&grant(2), &ACCT, &st)
            .map(|_| ())
            .map_err(code),
        Err("paste_root_rollback")
    );
    assert!(PasteError::RootRollback.is_rollback_detected());
    let e: crate::Error = PasteError::RootRollback.into();
    assert!(e.is_rollback_detected());
    assert!(crate::Error::from(crate::manifest::ManifestError::Rollback).is_rollback_detected());
    assert!(!crate::Error::from(PasteError::RootSignatureInvalid).is_rollback_detected());
    let mut lower = state_for(&bundle, 1);
    lower.paste_root_epoch = Some(5);
    v3b.raise_hwm(&mut lower);
    assert_eq!(lower.paste_root_epoch, Some(5));
}

#[test]
fn next_root_epoch_rule() {
    assert_eq!(next_root_epoch(None, None), Ok(1));
    assert_eq!(next_root_epoch(Some(3), None), Ok(4));
    assert_eq!(
        next_root_epoch(Some(3), Some(5)),
        Ok(6),
        "a restored server"
    );
    assert_eq!(next_root_epoch(Some(7), Some(5)), Ok(8));
    assert_eq!(next_root_epoch(None, Some(5)), Ok(6));
    assert_eq!(
        next_root_epoch(Some(1), Some(MAX_ROOT_EPOCH_JUMP)),
        Ok(MAX_ROOT_EPOCH_JUMP + 1)
    );
    assert_eq!(
        next_root_epoch(Some(1), Some(MAX_ROOT_EPOCH_JUMP + 1)).map_err(code),
        Err("paste_root_epoch_out_of_range")
    );
    assert_eq!(next_root_epoch(Some(u32::MAX - 2), None), Ok(u32::MAX - 1));
    for (stored, hwm) in [
        (Some(u32::MAX - 1), None),
        (Some(u32::MAX), None),
        (None, Some(u32::MAX - 1)),
        (None, Some(u32::MAX)),
    ] {
        assert_eq!(
            next_root_epoch(stored, hwm).map_err(code),
            Err("paste_root_epoch_out_of_range"),
            "{stored:?} {hwm:?}"
        );
    }
}

/// D105 (b), audit run 2 (crypto §23.5 check 4, paste.md §5.3): the liveness rule's vectors. A
/// paste is notified or auto-copied only through a nudge, unseen in this unlock, and with a
/// sender-bound creation time inside the unlock (30 s tolerance) and the 120 s window.
#[test]
fn live_arrival_rule() {
    const UNLOCK: u64 = 1_800_000_000_000;
    let at = |client_created_at: u64, now: u64| LiveArrival {
        via_nudge: true,
        seen_before: false,
        client_created_at,
        unlock_started_at: UNLOCK,
        now,
    };
    let now = UNLOCK + 600_000;
    // A paste made just now on another device.
    assert!(is_live_arrival(&at(now - 1_500, now)));
    // Not through a nudge (catch-up, reconnect, poll), or seen before in this unlock.
    assert!(!is_live_arrival(&LiveArrival {
        via_nudge: false,
        ..at(now - 1_500, now)
    }));
    assert!(!is_live_arrival(&LiveArrival {
        seen_before: true,
        ..at(now - 1_500, now)
    }));
    // The 120 s window by the device clock, inclusive.
    assert!(is_live_arrival(&at(now - LIVE_WINDOW_MS, now)));
    assert!(!is_live_arrival(&at(now - LIVE_WINDOW_MS - 1, now)));
    // Withheld across the lock: made before this unlock started, served after it with a nudge.
    let soon = UNLOCK + 10_000;
    assert!(is_live_arrival(&at(
        UNLOCK - LIVE_UNLOCK_TOLERANCE_MS,
        soon
    )));
    assert!(!is_live_arrival(&at(
        UNLOCK - LIVE_UNLOCK_TOLERANCE_MS - 1,
        soon
    )));
    // A replayed old paste (deleted, taken or expired long ago).
    assert!(!is_live_arrival(&at(UNLOCK - 86_400_000, now)));
    assert!(!is_live_arrival(&at(0, now)));
    // The sender's clock ahead: up to the tolerance.
    assert!(is_live_arrival(&at(now + LIVE_UNLOCK_TOLERANCE_MS, now)));
    assert!(!is_live_arrival(&at(
        now + LIVE_UNLOCK_TOLERANCE_MS + 1,
        now
    )));
    assert!(!is_live_arrival(&at(u64::MAX, now)));
    // No underflow right after the epoch.
    assert!(is_live_arrival(&LiveArrival {
        via_nudge: true,
        seen_before: false,
        client_created_at: 0,
        unlock_started_at: 0,
        now: 5,
    }));
    assert_eq!(
        (LIVE_UNLOCK_TOLERANCE_MS, LIVE_WINDOW_MS),
        (30_000, 120_000)
    );
}
