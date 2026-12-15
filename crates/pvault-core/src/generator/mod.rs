//! Password and passphrase generator (crypto.md §2.5 / D33: 7-word diceware for the `MP`;
//! rotation-agent.md §2.5: per-site policy for generated site passwords).
//!
//! - [`generate_password`]: random characters under a [`ResolvedPolicy`] (see [`resolve_policy`] for
//!   the per-site resolution order and the 12-character / 64-bit floor).
//! - [`generate_passphrase`]: diceware over the EFF long list (7,776 words, 12.92 bits each);
//!   [`PassphraseOptions::default`] is the `MP` default of [`MP_DICEWARE_WORDS`] = 7 words.
//!
//! **Randomness and draw order** (crypto.md §12, `rng`): every random choice is one call
//! [`uniform_index`]`(rng, n)`, which draws 4 bytes, reads them as a big-endian `u32` `x`, rejects
//! `x ≥ n · ⌊2³² / n⌋` and draws again, else returns `x mod n`. No modulo bias. With
//! `FixedRng::strict`, a vector lists one 4-byte entry per draw, rejected draws included.
//!
//! - Password: characters left to right, each `pool[uniform_index(pool.len())]` with the pool in
//!   ascending byte order. If the whole password misses a required set or breaks `max-consecutive`, it
//!   is discarded and all of it is drawn again (so the output is uniform over valid passwords).
//! - Passphrase: words left to right, each `list[uniform_index(7776)]` in dice order; a word already
//!   in the phrase is discarded and drawn again, so the words are distinct (the strength rule counts
//!   distinct words only). Entropy: log2(7776 · 7775 · …), 0.0016 bits under `n · log2 7776` for 7.

mod policy;
mod wordlist;

pub use policy::{CharSet, PageHints, PasswordRules, PolicySource, ResolvedPolicy, resolve_policy};
pub use wordlist::EFF_LARGE_LEN;
pub(crate) use wordlist::is_eff_large_word;

use zeroize::Zeroizing;

use crate::rng::{RngError, SecureRng};
use crate::secret::SecretString;

/// Default generated password length (rotation-agent.md §2.5 step 4).
pub const DEFAULT_LENGTH: usize = 24;
/// The generator never produces a shorter password, whatever the page asks (§2.5 step 2).
pub const MIN_LENGTH: usize = 12;
/// Longest generated password.
pub const MAX_LENGTH: usize = 128;
/// The generator never produces a password under this many bits of entropy (§2.5 step 2).
pub const MIN_BITS: f64 = 64.0;
/// The default symbol set (§2.5 step 4).
pub const DEFAULT_SYMBOLS: &str = "-_.!@#$%^&*+=?";
/// Words in a generated master passphrase (D33; crypto.md §2.5: 7 words ≈ 90.5 bits).
pub const MP_DICEWARE_WORDS: usize = 7;
/// Most words in one passphrase.
pub const MAX_PASSPHRASE_WORDS: usize = 32;

/// Smallest share of valid passwords among all strings over the pool that rejection sampling is
/// allowed to work with (a policy below it is [`PolicyError::Unsatisfiable`]).
const MIN_ACCEPT_FRACTION: f64 = 1e-3;
/// Whole-password redraws before giving up. At the minimum acceptance share above, the chance of
/// reaching this is below 10⁻⁸.
const MAX_ATTEMPTS: usize = 20_000;

/// A policy problem: the caller falls back to the next source or asks the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Malformed `passwordrules` text.
    #[error("malformed passwordrules")]
    BadRules,
    /// The rules can't be met with at least 12 characters and 64 bits (or within 128 characters).
    #[error("the site's password rules can't be met above the generator's floor")]
    BelowFloor,
    /// The rules leave no (or almost no) valid password: an empty required set, a one-character pool,
    /// more required sets than the length can hold.
    #[error("the password rules can't be satisfied")]
    Unsatisfiable,
}

impl PolicyError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRules => "bad_rules",
            Self::BelowFloor => "below_floor",
            Self::Unsatisfiable => "unsatisfiable",
        }
    }
}

/// Generation failed. Nothing was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GeneratorError {
    /// The RNG failed.
    #[error(transparent)]
    Rng(#[from] RngError),
    /// Passphrase word count outside 1..=[`MAX_PASSPHRASE_WORDS`].
    #[error("passphrase word count out of range")]
    BadWordCount,
    /// No valid password after the maximum number of redraws (practically unreachable).
    #[error("no valid password after the maximum number of attempts")]
    TooManyAttempts,
}

impl GeneratorError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rng(_) => "rng",
            Self::BadWordCount => "bad_word_count",
            Self::TooManyAttempts => "too_many_attempts",
        }
    }
}

/// A generated password or passphrase with its entropy.
#[derive(Debug)]
pub struct Generated {
    /// The secret.
    pub secret: SecretString,
    /// Entropy in bits: log2 of the number of equally likely outputs (an estimate when
    /// `max-consecutive` is set, see [`ResolvedPolicy::entropy_bits`]).
    pub entropy_bits: f64,
}

/// A uniform index in `0..n` (`n ≥ 1`), by rejection: draw a big-endian `u32` `x` (4 bytes), retry
/// while `x ≥ n · ⌊2³² / n⌋`, return `x mod n`.
pub fn uniform_index<R: SecureRng>(rng: &mut R, n: u32) -> Result<u32, RngError> {
    debug_assert!(n > 0);
    let n = n.max(1);
    let limit = (1u64 << 32) / u64::from(n) * u64::from(n);
    loop {
        let x = Zeroizing::new(u32::from_be_bytes(rng.array::<4>()?));
        if u64::from(*x) < limit {
            return Ok(*x % n);
        }
    }
}

/// A random password under `policy` (draw order: module docs). Uniform over the passwords the policy
/// allows.
pub fn generate_password<R: SecureRng>(
    rng: &mut R,
    policy: &ResolvedPolicy,
) -> Result<Generated, GeneratorError> {
    let pool = policy.pool().as_bytes();
    let n = u32::try_from(pool.len()).unwrap_or(u32::MAX);
    let mut buf = Zeroizing::new(String::with_capacity(policy.length()));
    for _ in 0..MAX_ATTEMPTS {
        buf.clear();
        for _ in 0..policy.length() {
            let i = Zeroizing::new(uniform_index(rng, n)? as usize);
            buf.push(char::from(pool[*i]));
        }
        if is_valid(buf.as_bytes(), policy) {
            return Ok(Generated {
                secret: SecretString::from_str_copy(&buf),
                entropy_bits: policy.entropy_bits(),
            });
        }
    }
    Err(GeneratorError::TooManyAttempts)
}

fn is_valid(pw: &[u8], policy: &ResolvedPolicy) -> bool {
    let has_all = policy
        .required()
        .iter()
        .all(|set| pw.iter().any(|&b| set.contains(b)));
    let runs_ok = policy.max_consecutive().is_none_or(|k| {
        let mut run = 0usize;
        let mut prev = None;
        pw.iter().all(|&b| {
            run = if prev == Some(b) { run + 1 } else { 1 };
            prev = Some(b);
            run <= k
        })
    });
    has_all && runs_ok
}

/// Entropy in bits of a password drawn uniformly from the valid strings of `length` over `pool` that
/// contain a character of every required set, by inclusion–exclusion:
/// `count = Σ_{S ⊆ required} (−1)^|S| f(|pool ∖ ∪S|)`, `f(m) = m^L`. With `max_consecutive` set,
/// `f(m) = m·(m−1)^(L−1)` (strings with no two equal neighbours: exact for 1, a slight
/// underestimate for larger limits). Computed relative to `N^L` so nothing overflows. `None` if the
/// valid share is under [`MIN_ACCEPT_FRACTION`].
fn charset_entropy(
    required: &[CharSet],
    pool: &CharSet,
    length: usize,
    max_consecutive: Option<usize>,
) -> Option<f64> {
    let nf = pool.len() as f64;
    let l = length as f64;
    let rel = |m: usize| -> f64 {
        let mf = m as f64;
        if max_consecutive.is_some() {
            if m == 0 {
                return 0.0;
            }
            (mf / nf) * ((mf - 1.0) / nf).powf(l - 1.0)
        } else {
            (mf / nf).powf(l)
        }
    };
    let mut fraction = 0.0;
    for mask in 0u32..(1u32 << required.len()) {
        let mut in_union = [false; 128];
        for (i, set) in required.iter().enumerate() {
            if mask & (1 << i) != 0 {
                for &b in set.as_bytes() {
                    in_union[usize::from(b & 0x7f)] = true;
                }
            }
        }
        let m = pool
            .as_bytes()
            .iter()
            .filter(|&&b| !in_union[usize::from(b & 0x7f)])
            .count();
        if mask.count_ones() % 2 == 0 {
            fraction += rel(m);
        } else {
            fraction -= rel(m);
        }
    }
    if fraction.is_nan() || fraction < MIN_ACCEPT_FRACTION {
        return None;
    }
    Some(l * nf.log2() + fraction.log2())
}

/// The separator between passphrase words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Separator {
    /// `' '`, the default (the easiest to type on a phone).
    #[default]
    Space,
    /// `'-'`.
    Hyphen,
    /// `'.'`.
    Dot,
    /// `'_'`.
    Underscore,
}

impl Separator {
    fn as_char(self) -> char {
        match self {
            Self::Space => ' ',
            Self::Hyphen => '-',
            Self::Dot => '.',
            Self::Underscore => '_',
        }
    }
}

/// Passphrase options. The default is the `MP` passphrase: 7 words, space-separated, lower case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassphraseOptions {
    /// Number of words, 1..=[`MAX_PASSPHRASE_WORDS`].
    pub words: usize,
    /// Between words.
    pub separator: Separator,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: MP_DICEWARE_WORDS,
            separator: Separator::default(),
        }
    }
}

/// Entropy of `n` distinct random words from the EFF long list: log2(7776 · 7775 · … · (7776 − n + 1)),
/// ≈ `12.925 · n` bits (7 words ≈ 90.47, 6 ≈ 77.55).
pub fn diceware_bits(words: usize) -> f64 {
    (0..words.min(EFF_LARGE_LEN))
        .map(|i| ((EFF_LARGE_LEN - i) as f64).log2())
        .sum()
}

/// A diceware passphrase from the EFF long list (draw order: module docs).
pub fn generate_passphrase<R: SecureRng>(
    rng: &mut R,
    options: &PassphraseOptions,
) -> Result<Generated, GeneratorError> {
    if !(1..=MAX_PASSPHRASE_WORDS).contains(&options.words) {
        return Err(GeneratorError::BadWordCount);
    }
    let list = wordlist::eff_large();
    let n = u32::try_from(list.len()).unwrap_or(0);
    let mut picks = Zeroizing::new(Vec::with_capacity(options.words));
    while picks.len() < options.words {
        let i = Zeroizing::new(uniform_index(rng, n)? as usize);
        if !picks.contains(&*i) {
            picks.push(*i);
        }
    }
    let len: usize = picks.iter().map(|&i| list[i].len()).sum::<usize>() + options.words - 1;
    let mut out = Zeroizing::new(String::with_capacity(len));
    for (k, &i) in picks.iter().enumerate() {
        if k > 0 {
            out.push(options.separator.as_char());
        }
        out.push_str(list[i]);
    }
    Ok(Generated {
        secret: SecretString::from_str_copy(&out),
        entropy_bits: diceware_bits(options.words),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{FixedRng, OsRng};

    #[test]
    fn uniform_index_rejects_the_biased_zone() {
        // n = 3: limit = 3 · ⌊2³²/3⌋ = 0xffff_ffff, so only 0xffff_ffff itself is rejected.
        let mut r = FixedRng::strict([vec![0xff; 4], vec![0, 0, 0, 5]]);
        assert_eq!(uniform_index(&mut r, 3).unwrap(), 2);
        assert!(r.is_exhausted());
        // n = 7776: limit = 7776 · 552336 = 4294964736 = 0xffff_f600.
        let mut r = FixedRng::strict([vec![0xff, 0xff, 0xf6, 0x00], vec![0xff, 0xff, 0xf5, 0xff]]);
        assert_eq!(uniform_index(&mut r, 7776).unwrap(), 0xffff_f5ff % 7776);
        assert!(r.is_exhausted());
        let mut r = FixedRng::strict([vec![1, 2, 3, 4]]);
        assert_eq!(uniform_index(&mut r, 1).unwrap(), 0);
    }

    #[test]
    fn passphrase_draw_order() {
        // Indices 0, 7775, 0 again (discarded), 7777 mod 7776 = 1 → abacus, zoom, abdomen.
        let mut r = FixedRng::strict([
            0u32.to_be_bytes().to_vec(),
            7775u32.to_be_bytes().to_vec(),
            7776u32.to_be_bytes().to_vec(),
            7777u32.to_be_bytes().to_vec(),
        ]);
        let opts = PassphraseOptions {
            words: 3,
            separator: Separator::Hyphen,
        };
        let g = generate_passphrase(&mut r, &opts).unwrap();
        assert_eq!(g.secret.expose_secret(), "abacus-zoom-abdomen");
        let exact = 7776f64.log2() + 7775f64.log2() + 7774f64.log2();
        assert!((g.entropy_bits - exact).abs() < 1e-9);
        assert!(r.is_exhausted());
    }

    #[test]
    fn mp_default_is_seven_words() {
        let g = generate_passphrase(&mut OsRng, &PassphraseOptions::default()).unwrap();
        assert_eq!(g.secret.expose_secret().split(' ').count(), 7);
        assert!(g.entropy_bits > 90.0 && g.entropy_bits < 90.6);
        assert!((diceware_bits(6) - 77.55).abs() < 0.01);
        for words in [0, MAX_PASSPHRASE_WORDS + 1] {
            let o = PassphraseOptions {
                words,
                ..PassphraseOptions::default()
            };
            assert_eq!(
                generate_passphrase(&mut OsRng, &o).unwrap_err(),
                GeneratorError::BadWordCount
            );
        }
    }

    #[test]
    fn rng_failure_fails_generation() {
        let mut r = FixedRng::new([vec![0; 7]]);
        let e = generate_passphrase(&mut r, &PassphraseOptions::default()).unwrap_err();
        assert_eq!(e.code(), "rng");
        let e = generate_password(&mut r, &ResolvedPolicy::default_policy()).unwrap_err();
        assert_eq!(e.code(), "rng");
    }

    #[test]
    fn default_password_meets_policy() {
        let p = ResolvedPolicy::default_policy();
        for _ in 0..200 {
            let g = generate_password(&mut OsRng, &p).unwrap();
            let s = g.secret.expose_secret().as_bytes();
            assert_eq!(s.len(), 24);
            assert!(s.iter().any(u8::is_ascii_uppercase));
            assert!(s.iter().any(u8::is_ascii_lowercase));
            assert!(s.iter().any(u8::is_ascii_digit));
            assert!(s.iter().any(|b| DEFAULT_SYMBOLS.as_bytes().contains(b)));
            assert!(s.iter().all(|b| p.pool().contains(*b)));
        }
    }

    #[test]
    fn entropy_by_inclusion_exclusion() {
        // Pool {a, b}, required {a} and {b}, length 3: 2^3 − 2 = 6 valid strings.
        let rules = PasswordRules::parse("required: [a]; required: [b]").unwrap();
        let pool = CharSet::from_chars("ab");
        let req = rules.required.clone();
        let bits = charset_entropy(&req, &pool, 3, None).unwrap();
        assert!((bits - 6f64.log2()).abs() < 1e-12);
        // No two equal neighbours over {a,b,c}, length 4: 3·2^3 = 24.
        let pool = CharSet::from_chars("abc");
        let bits = charset_entropy(&[], &pool, 4, Some(1)).unwrap();
        assert!((bits - 24f64.log2()).abs() < 1e-12);
        // Eight singleton required sets in a 12-character password over 94: tiny share → refused.
        let req: Vec<CharSet> = "abcdefgh"
            .chars()
            .map(|c| CharSet::from_chars(&c.to_string()))
            .collect();
        let pool = CharSet::ascii_printable();
        assert_eq!(charset_entropy(&req, &pool, 12, None), None);
    }

    #[test]
    fn password_rejection_sampling_draw_order() {
        // Pool "ab" (indices a=0, b=1), required [a] and [b]; 64 characters to clear the 64-bit floor.
        let rules = PasswordRules::parse("required: [a]; required: [b]; minlength: 64").unwrap();
        let p = resolve_policy(Some(&rules), None, None).unwrap();
        assert_eq!(p.length(), 64);
        // First attempt: all 'a' (invalid, no 'b'); second: 'b' then 63 × 'a'.
        let mut entries = vec![0u32.to_be_bytes().to_vec(); 64];
        entries.push(1u32.to_be_bytes().to_vec());
        entries.extend(std::iter::repeat_n(0u32.to_be_bytes().to_vec(), 63));
        let mut r = FixedRng::strict(entries);
        let g = generate_password(&mut r, &p).unwrap();
        let expected: String = std::iter::once('b')
            .chain(std::iter::repeat_n('a', 63))
            .collect();
        assert_eq!(g.secret.expose_secret(), expected);
        assert!(r.is_exhausted());
    }

    #[test]
    fn max_consecutive_is_enforced() {
        let rules = PasswordRules::parse("allowed: lower; max-consecutive: 1").unwrap();
        let p = resolve_policy(Some(&rules), None, None).unwrap();
        for _ in 0..50 {
            let g = generate_password(&mut OsRng, &p).unwrap();
            let s = g.secret.expose_secret().as_bytes();
            assert!(s.windows(2).all(|w| w[0] != w[1]));
        }
    }
}
