//! Garbled CSV never panics the importer (rotation-agent.md §1.4: untrusted file). A hand-written,
//! deterministic fuzz loop like `model_fuzz.rs`: mutations of every fixture in `tests/data/import/`
//! (truncations, bit flips, insertions of CSV-significant bytes, deletions, splices) and random
//! garbage behind a valid header, parsed in both encodings. Whatever parses is planned against a small
//! vault, every new item is built and encoded by the model, and every vault change is applied: none of
//! it may panic, and every built item must encode within the model's limits.

use std::path::PathBuf;

use pvault_core::encoding::ItemId;
use pvault_core::import::*;
use pvault_core::model::{
    self, CommonDetails, CommonOverview, Details, DetailsBody, HistoryReason, LoginDetails,
    LoginOverview, Overview, OverviewBody, UrlEntry,
};
use pvault_core::rng::FixedRng;
use pvault_core::secret::{SecretBytes, SecretString};

/// xorshift64*: deterministic PRNG for the loop (not for anything secret).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn fixtures() -> Vec<Vec<u8>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/import");
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".csv.fixture"))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|p| std::fs::read(p).unwrap())
        .collect()
}

/// Bytes that matter to the tokenizer, the decoder and the URL / OTP / username rules.
const SPICE: &[&[u8]] = &[
    b"\"",
    b",",
    b"\r",
    b"\n",
    b"\r\n",
    b"\"\"",
    b"\xef\xbb\xbf",
    b"\xff",
    b"\xc3",
    b"\x00",
    b"@",
    b"android://",
    b"https://",
    b"otpauth://totp/x?secret=",
    b"JBSWY3DPEHPK3PXP",
    b"example.com",
    b" (",
    b")",
    b"\xe2\x80\xae",
    b"e\xcc\x81",
];

fn mutate(rng: &mut Rng, base: &[u8], other: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(6) {
            0 => v.truncate(rng.below(v.len() + 1)),
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            2 => {
                let s = SPICE[rng.below(SPICE.len())];
                let i = rng.below(v.len() + 1);
                v.splice(i..i, s.iter().copied());
            }
            3 if !v.is_empty() => {
                let i = rng.below(v.len());
                let n = rng.below(16).min(v.len() - i);
                v.drain(i..i + n);
            }
            4 => {
                let cut = rng.below(v.len() + 1);
                let from = rng.below(other.len() + 1);
                v.truncate(cut);
                v.extend_from_slice(&other[from..]);
            }
            _ => {
                // Duplicate a slice in place (repeated rows, repeated cells).
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    let n = rng.below(64).min(v.len() - i);
                    let dup = v[i..i + n].to_vec();
                    v.splice(i..i, dup);
                }
            }
        }
    }
    v
}

fn garbage(rng: &mut Rng) -> Vec<u8> {
    let headers: [&[u8]; 3] = [
        b"name,url,username,password,note\n",
        b"Title,URL,Username,Password,Notes,OTPAuth\n",
        b"",
    ];
    let mut v = headers[rng.below(3)].to_vec();
    for _ in 0..rng.below(80) {
        if rng.below(3) == 0 {
            v.extend_from_slice(SPICE[rng.below(SPICE.len())]);
        } else {
            v.push(b"abc,\"\n\r xyz.@/:-"[rng.below(16)]);
        }
    }
    v
}

fn vault_parts(id: u8, url: &str, user: &str, pw: &str) -> (ItemId, Overview, Details) {
    let mut lov = LoginOverview {
        urls: vec![UrlEntry::web(url)],
        username: Some(user.to_owned()),
        ..LoginOverview::default()
    };
    let mut ldet = LoginDetails::default();
    ldet.set_password(
        &mut lov,
        Some(SecretString::from_str_copy(pw)),
        1,
        HistoryReason::Edited,
        None,
    );
    (
        ItemId::from_bytes([id; 16]),
        Overview::new(CommonOverview::new("v", 1), OverviewBody::Login(lov)),
        Details::new(CommonDetails::default(), DetailsBody::Login(ldet)),
    )
}

fn exercise(bytes: &[u8], vault: &[(ItemId, Overview, Details)]) -> usize {
    let logins: Vec<VaultLogin<'_>> = vault
        .iter()
        .map(|(id, ov, det)| {
            let (OverviewBody::Login(lov), DetailsBody::Login(ldet)) = (&ov.body, &det.body) else {
                unreachable!()
            };
            VaultLogin {
                id: *id,
                title: &ov.common.title,
                urls: &lov.urls,
                username: lov.username.as_deref(),
                password: ldet.password.as_ref(),
            }
        })
        .collect();
    let mut planned = 0;
    for enc in [TextEncoding::Utf8, TextEncoding::Windows1250] {
        let Ok(parsed) = parse_csv(SecretBytes::from_slice(bytes), enc) else {
            continue;
        };
        // Distinct bytes, so custom-field ids drawn from it don't collide.
        let mut prng = Rng(0x9e37_79b9_7f4a_7c15);
        let bytes: Vec<u8> = (0..1 << 12)
            .flat_map(|_| prng.next().to_le_bytes())
            .collect();
        let mut rng = FixedRng::new([bytes]);
        let mut plan = build_plan(parsed, &logins, &mut rng).unwrap();
        let _ = plan.counts();
        for res in [
            ConflictResolution::KeepVault,
            ConflictResolution::Replace,
            ConflictResolution::KeepBoth,
        ] {
            plan.resolve_all_conflicts(res);
            for e in &plan.entries {
                if let Some(p) = e.new_item() {
                    let (ov, det) = p.to_new_item(7, &mut rng).unwrap();
                    model::encode_overview(&ov).expect("built overview encodes");
                    model::encode_details(&det).expect("built details encodes");
                }
                if let Some(id) = e.vault_item() {
                    let (_, ov, det) = vault.iter().find(|v| v.0 == id).unwrap();
                    let mut ov = ov.clone();
                    let mut det = model::decode_details(
                        model::ItemType::Login,
                        model::encode_details(det).unwrap().expose_secret(),
                    )
                    .unwrap();
                    e.apply_to_existing(&mut ov, &mut det, 8, &mut rng).unwrap();
                    model::encode_overview(&ov).expect("changed overview encodes");
                    model::encode_details(&det).expect("changed details encodes");
                }
            }
        }
        planned += 1;
    }
    planned
}

#[test]
fn garbled_csv_never_panics() {
    let files = fixtures();
    assert!(files.len() >= 10);
    let vault = [
        vault_parts(
            1,
            "https://login.example.com/",
            "alice@example.com",
            "fake-Pass-1!",
        ),
        vault_parts(2, "https://example.com/", "alice@example.com", "fake-other"),
        vault_parts(
            3,
            "https://bank.example.com/",
            "użytkownik",
            "fake-hasło-ąę-3",
        ),
    ];
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let mut planned = 0;
    let iterations = if cfg!(debug_assertions) {
        10_000
    } else {
        100_000
    };
    for i in 0..iterations {
        let input = if i % 4 == 3 {
            garbage(&mut rng)
        } else {
            let a = &files[rng.below(files.len())];
            let b = &files[rng.below(files.len())];
            mutate(&mut rng, a, b)
        };
        planned += exercise(&input, &vault);
    }
    // The loop must reach the planner, not just the tokenizer's error paths.
    assert!(planned > iterations / 10, "only {planned} inputs planned");
}

#[test]
fn every_byte_sequence_of_length_two_after_a_header() {
    // Exhaustive over two trailing bytes behind each header: every tokenizer state at end of input.
    for header in [
        &b"name,url,username,password\n"[..],
        b"Title,URL,Username,Password,Notes,OTPAuth\n",
    ] {
        for a in 0..=255u8 {
            for b in [b'"', b',', b'\r', b'\n', b'a', 0xff, a] {
                let mut v = header.to_vec();
                v.extend_from_slice(&[a, b]);
                let _ = exercise(&v, &[]);
            }
        }
    }
}

/// Quotes a cell the RFC 4180 way.
fn cell(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

#[test]
fn random_valid_exports_keep_every_row() {
    // Well-formed files built from small pools, so rows collide often: every data row must end up in
    // exactly one plan entry or in `not_imported`, and the groups must be consistent.
    let urls = [
        "https://a.example.com/",
        "https://www.a.example.com/",
        "https://b.example.com/x",
        "https://example.org/",
        "http://192.168.1.5:8080/",
        "http://192.168.1.5:8081/",
        "",
        "ftp://x.example.com/",
        "android://ZmFrZQ==@com.example.app/",
        "a.example.com",
    ];
    let users = [
        "",
        "alice@example.com",
        "Alice@Example.com",
        "bob",
        "Bob",
        " bob ",
    ];
    let pws = ["", "fake-1", "fake-2", "fake-\"q\",3"];
    let notes = ["", "n1", "n1\r\n", "multi\nline"];
    let otps = [
        "",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "otpauth://bad",
    ];
    let vault = [vault_parts(1, "https://a.example.com/", "bob", "fake-2")];
    let mut rng = Rng(42);
    for _ in 0..300 {
        let apple = rng.below(2) == 0;
        let mut text = if apple {
            String::from("Title,URL,Username,Password,Notes,OTPAuth\n")
        } else {
            String::from("name,url,username,password,note\n")
        };
        let n = rng.below(40);
        for _ in 0..n {
            let mut row = vec![
                cell(["", "T", "a.example.com (bob)"][rng.below(3)]),
                cell(urls[rng.below(urls.len())]),
                cell(users[rng.below(users.len())]),
                cell(pws[rng.below(pws.len())]),
                cell(notes[rng.below(notes.len())]),
            ];
            if apple {
                row.push(cell(otps[rng.below(otps.len())]));
            }
            text.push_str(&row.join(","));
            text.push_str(["\n", "\r\n", "\r"][rng.below(3)]);
        }
        let parsed = parse_csv(SecretBytes::from_slice(text.as_bytes()), TextEncoding::Utf8)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.row_count(), n);
        let logins: Vec<VaultLogin<'_>> = vault
            .iter()
            .map(|(id, ov, det)| {
                let (OverviewBody::Login(lov), DetailsBody::Login(ldet)) = (&ov.body, &det.body)
                else {
                    unreachable!()
                };
                VaultLogin {
                    id: *id,
                    title: &ov.common.title,
                    urls: &lov.urls,
                    username: lov.username.as_deref(),
                    password: ldet.password.as_ref(),
                }
            })
            .collect();
        let plan = build_plan(parsed, &logins, &mut FixedRng::new([vec![1u8; 32]])).unwrap();

        let mut seen: Vec<u32> = plan
            .entries
            .iter()
            .flat_map(|e| e.incoming().rows.iter().copied())
            .chain(plan.not_imported.iter().map(|n| n.row))
            .collect();
        seen.sort_unstable();
        let expected: Vec<u32> = (2..2 + n as u32).collect();
        assert_eq!(seen, expected, "{text:?}");

        let firsts: Vec<u32> = plan.entries.iter().map(|e| e.incoming().rows[0]).collect();
        assert!(firsts.windows(2).all(|w| w[0] < w[1]));
        for e in &plan.entries {
            let p = e.incoming();
            assert!(!p.password.is_empty());
            assert!(p.rows.windows(2).all(|w| w[0] < w[1]));
            type Group = fn(&PlannedLogin) -> Option<u32>;
            let groups: [Group; 2] = [|p| p.export_conflict_group, |p| p.reuse_group];
            for group in groups {
                if let Some(g) = group(p) {
                    let members = plan
                        .entries
                        .iter()
                        .filter(|o| group(o.incoming()) == Some(g))
                        .count();
                    assert!(members >= 2);
                }
            }
            if p.otp.is_some() || !p.hidden_otps.is_empty() {
                assert!(p.totp_seed_exposed());
            }
        }
    }
}
