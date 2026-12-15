//! D56 on random samples (security review 2026-11-12): the pattern guard that refuses famous phrases
//! must not refuse random diceware phrases or random strings. Test data only: a fixed-seed xorshift,
//! never a password generator.

use pvault_core::secret::SecretString;
use pvault_core::strength::{MpStrength, StrengthMethod, estimate_master_password};

const EFF: &str = include_str!("../src/generator/wordlists/eff_large_wordlist.txt");

struct TestRng(u64);

impl TestRng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

fn est(s: &str) -> MpStrength {
    estimate_master_password(&SecretString::from_str_copy(s), &[])
}

fn words() -> Vec<&'static str> {
    EFF.lines().map(|l| l.split_once('\t').unwrap().1).collect()
}

fn distinct_words(rng: &mut TestRng, list: &[&'static str], n: usize) -> Vec<&'static str> {
    let mut out: Vec<&str> = Vec::new();
    while out.len() < n {
        let w = list[rng.below(list.len())];
        if !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

#[test]
fn random_seven_word_phrases_pass_six_do_not() {
    let list = words();
    let short: Vec<&str> = list.iter().copied().filter(|w| w.len() <= 4).collect();
    let mut rng = TestRng(0x5eed_d056_2026_1112);
    for i in 0..200 {
        let pool = if i % 4 == 3 { &short } else { &list };
        let ws = distinct_words(&mut rng, pool, 7);
        let mp = match i % 5 {
            0 => ws.join(" "),
            1 => ws.join("-"),
            2 => ws.join("."),
            3 => ws
                .iter()
                .map(|w| w[..1].to_ascii_uppercase() + &w[1..])
                .collect::<String>(),
            _ => ws.join("_"),
        };
        let s = est(&mp);
        assert!(s.is_accepted(), "7 words #{i}: {s:?}");
        assert_eq!(s.diceware_words, 7, "#{i}");

        // 6 of them: refused; plus a random digit: accepted (≈ 81.0) if zxcvbn rates the whole at its
        // cap, except `1`, which the Rust zxcvbn reads as a l33t "i" (4 guesses, a pattern); plus a
        // symbol: refused.
        let six = ws[..6].join(" ");
        assert!(!est(&six).is_accepted(), "6 words #{i}");
        let digit = char::from(b'0' + u8::try_from(rng.below(10)).unwrap());
        let d = est(&format!("{six} {digit}"));
        let expect = digit != '1' && d.zxcvbn_capped;
        assert_eq!(d.is_accepted(), expect, "6 words + digit #{i}: {d:?}");
        let symbol = char::from(b"!#$%&*+/?@^~"[rng.below(12)]);
        assert!(
            !est(&format!("{six}{symbol}")).is_accepted(),
            "6 words + symbol #{i}"
        );
    }
}

/// Random strings with no list word, at `zxcvbn`'s cap: the pattern guard lets (nearly) all through.
/// Measured 2026-11-12: every ASCII string of 22+ characters, 94–98% of lower-case ones. Since OC-1
/// (crypto.md §2.5, D83 Q4) a lower-case string is one letter run at 2 bits per character, so it
/// needs 40 letters; mixed ASCII strings have short runs and still pass from 22.
#[test]
fn random_strings_pass() {
    let ascii: Vec<char> = (0x20u8..0x7f).map(char::from).collect();
    let lower: Vec<char> = ('a'..='z').collect();
    let mut rng = TestRng(0x0b5e_55ed_d056_0001);
    for (pool, lens, min_pct) in [(&ascii, 22..=32usize, 99), (&lower, 40..=48usize, 90)] {
        let (mut tried, mut passed) = (0, 0);
        while tried < 150 {
            let len = lens.start() + rng.below(lens.end() - lens.start() + 1);
            let mp: String = (0..len).map(|_| pool[rng.below(pool.len())]).collect();
            let s = est(&mp);
            if s.diceware_words > 0 || !s.zxcvbn_capped {
                continue; // branch (a), or below the cap: not what this test measures
            }
            tried += 1;
            if s.is_accepted() {
                assert_eq!(s.method, StrengthMethod::Charset);
                passed += 1;
            }
        }
        assert!(
            passed * 100 >= tried * min_pct,
            "{passed} of {tried} passed"
        );
    }
}

/// OC-1: random lower-case strings of 24–39 letters, at the cap, are refused by the letter-run rule
/// alone (`letter_runs`), though their classes would give 113–183 bits.
#[test]
fn lower_case_under_forty_letters_is_refused() {
    let lower: Vec<char> = ('a'..='z').collect();
    let mut rng = TestRng(0x0c1d_83a4_2026_1125);
    let mut tried = 0;
    while tried < 60 {
        let len = 24 + rng.below(16);
        let mp: String = (0..len).map(|_| lower[rng.below(26)]).collect();
        let s = est(&mp);
        if s.diceware_words > 0 || !s.zxcvbn_capped {
            continue;
        }
        tried += 1;
        assert!(!s.is_accepted(), "{len} letters: {s:?}");
        if s.method == StrengthMethod::Charset {
            assert_eq!(s.refused.map(|r| r.code()), Some("letter_runs"));
            assert!((s.bits - 2.0 * len as f64).abs() < 1e-9);
        }
    }
}
