//! Master-password strength rule (D33 as refined by D56, TM-R15, crypto.md §2.5): sign-up, every `MP`
//! change and recovery **must** refuse an `MP` estimated below 80 bits. One estimator for every client;
//! no override exists in this API.
//!
//! `zxcvbn` 3.1.1 counts guesses in a saturating `u64`, so its estimate stops at 2^64 − 1 ≈ 10^19.27
//! ("its cap"), and it doesn't know that diceware words come from a 7,776-word list (it rates a random
//! 6-word EFF phrase far above 2^80). So D56 has two branches:
//!
//! 1. The `MP` is NFC-normalised first (the form the KDF hashes, crypto.md §2).
//! 2. **Words**: the `MP` is cut into runs of ASCII letters, also split where an upper-case letter
//!    follows a lower-case one (`AbacusZoom`); a run (lower-cased) that is a word of the
//!    EFF long list is a word; two runs joined by a single `-` are one word when the joined form is a
//!    listed hyphenated word (`t-shirt`), never two. `w` = number of **distinct** words (a repeated
//!    word adds nothing). Each is worth log2 7776 ≈ 12.92 bits ([`diceware_bits`]).
//! 3. **Rest**: the pieces of the `MP` between, before and after the words, each trimmed of the
//!    characters next to a word that are not ASCII letters or digits, concatenated. Separators and
//!    punctuation around words carry next to no secret: a trailing `!` must not lift 6 words over the
//!    line.
//! 4. **Scan** (both branches): `zxcvbn`'s estimate can't be used as a sum, because it saturates at
//!    its cap: any ~30 characters of dictionary words reach it, since it multiplies its matches'
//!    guesses (and adds 10^4 per extra match), and once it saturates its choice of match sequence is
//!    arbitrary (a famous sentence comes back as one "bruteforce" match). So the core reads a text
//!    the way an attacker who knows `zxcvbn`'s dictionaries and patterns would, without a cap: it
//!    cuts the text (its first 100 characters, like `zxcvbn`) into pieces of at most 18 characters
//!    (where `zxcvbn`'s estimate stays below 10^18, so it never saturates), has `zxcvbn` read each
//!    piece, and keeps the cut whose matches have the smallest **sum of log2(guesses)** (dynamic
//!    programming over every cut). Dictionary matches count at their rank-based guesses; `zxcvbn`'s
//!    floors apply (10 guesses for a one-character match shorter than the text, 50 for a longer one;
//!    bruteforce = max(10^length, 11 or 51)); bruteforce runs that meet at a cut are merged. The
//!    result is two numbers:
//!    - **patterns**: log2(guesses) summed over the dictionary, spatial, repeat, sequence, date and
//!      regex matches;
//!    - **random**: log2(guesses) summed over the bruteforce runs that contain a letter or digit. A
//!      bruteforce run of only spaces and punctuation (a separator) counts for nothing.
//!
//!    The **pattern guard** is `patterns ≤ random`: what `zxcvbn` recognises may not outweigh what it
//!    can't. A sentence fails it (nearly all of it is words); a random string passes it, though
//!    `zxcvbn` finds a few short words or keyboard pairs in most random strings.
//! 5. **Decision**:
//!    - (a) `w ≥ 1`: estimate = `diceware_bits(w)` + random + patterns of the rest; accepted if ≥ 80
//!      bits, `zxcvbn` on the whole `MP` is at its cap, **and**, when the words alone are under 80
//!      bits, the rest passes the pattern guard. 7 words → 90.5 bits whatever else is there; 6 words
//!      and separators → 77.5, refused; 6 words and a random digit → 77.5 + log2 11 ≈ 81.0, accepted
//!      (except `1`, which `zxcvbn` 3.1.1 reads as a l33t "i": a pattern, refused);
//!      6 words and a random symbol → the symbol is a separator, refused; 6 words and a name or a
//!      keyboard walk → refused by the guard. Every random 7-word phrase is at the cap (measured on
//!      2,400, including all-short-word phrases and every separator, 2026-11-12).
//!    - (b) `w = 0`: accepted if `zxcvbn` on the whole `MP` is at its cap, the whole `MP` passes the
//!      pattern guard, **and** length × log2(size of the character classes used) ≥ 80 bits
//!      ([`charset_bits`]). Length counts Unicode scalar values of the NFC form. The classes are
//!      ASCII lower-case letters (26), ASCII upper-case letters (26), ASCII digits (10), every other
//!      ASCII character (33: the 32 punctuation characters and space; control characters fall here
//!      too), and **any non-ASCII character, as one fifth class of size 128**. A class counts once
//!      however many of its characters appear.
//!
//!      **OC-1** (owner 2026-11-25, D81; numbers D83 Q4; hybrid rule: orchestrator 2026-11-25,
//!      IP-1 Q5, owner to confirm), [`phrase_aware_bits`]: a phrase (at least 2 whitespace-separated
//!      words of only letters, each 2+ letters, [`is_phrase`]) counts every letter (any script)
//!      2 bits and whitespace 0; anything else counts every maximal run of 5 or more letters 2 bits
//!      per character; everything else keeps log2(classes). Random strings over all four ASCII classes still pass at about
//!      22–26 characters; random lower-case strings need about 40; long phrases in a language
//!      `zxcvbn` has no dictionary for are refused unless they are over ~40 letters and pass the
//!      guard. A refusal that only this rule causes is [`WeakReason::LetterRuns`].
//!    - The floor is 80 bits or the policy's higher `mp_min_bits` (install-policy.md §3.2, D79):
//!      [`estimate_master_password_min`]; the plain functions use the build's compiled floor.
//!
//!    The "`zxcvbn` ≥ 10^24" clause of the earlier rule is retired (D56).
//!
//! What branch (b) means in practice: `zxcvbn` reaches its cap only on about 20 or more random
//! characters (measured 2026-11-12 on random strings from all four ASCII classes: 0 of 300 at 19
//! characters, 290 of 300 at 20, all at 22; lower-case only: 275 of 300 at 20). Below that its
//! estimate is a finite number under 2^64 and the `MP` is refused whatever its character classes. So
//! a 14-character random password is refused, though 14 × log2 95 ≈ 92 bits; a random lower-case
//! one needs 40 letters since OC-1 (40 × 2 = 80 bits; it was 22 before); 24 random digits are refused by the length rule
//! (≈ 79.7 bits) and 25 pass. Of the random strings at the cap, the pattern guard passed (2026-11-12,
//! 200 per row): all four ASCII classes, 194 of 194 at 20 characters and 200 of 200 at 22, 24, 28
//! and 32; letters and digits, 187 of 188 at 20 and 195+ at 22+; lower-case letters, 168 of 176 at
//! 20 and 187–197 of 200 at 22–32; lower-case with Polish letters, 193 of 193 at 20 and 197+ after.
//! A strict "no pattern at all" reading would refuse 15–20% of random ASCII strings and 55–70% of
//! lower-case ones, more the longer they are, which is why the guard compares sums.
//!
//! Limits, by construction:
//!
//! - The word count can't tell random words from chosen ones: 7 different list words picked by hand
//!   (a sentence) count as 7.
//! - The scan knows only `zxcvbn`'s dictionaries (English words, names, common passwords,
//!   keyboards, dates). A phrase in another language reads as random to the scan; since OC-1 its
//!   letters count 2 bits each, so the Polish pangram
//!   `Pchnąć w tę łódź jeża lub ośm skrzyń fig` (which passed (b) before) is refused, and such a
//!   phrase passes only past ~40 letters.
//! - `zxcvbn` (and so the scan) reads only the first 100 characters (more is never penalised, only
//!   ignored).
//! - Cost: the scan runs `zxcvbn` on up to 18 pieces per character (≤ 1,800 runs on short strings);
//!   about 20–50 ms for a 40-character `MP` natively (release build). Clients estimating as the user
//!   types should debounce.
//! - `zxcvbn` copies the password into ordinary heap strings that are not zeroized (crypto.md §11
//!   can't be met inside the crate); its results, which hold fragments, are dropped before returning.
//! - On `wasm32` the crate times itself with the JS global `performance` and reads the year from JS
//!   `Date` (for date patterns). This API exposes neither the timing nor anything derived from it.

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::generator::{MP_DICEWARE_WORDS, diceware_bits, is_eff_large_word};
use crate::secret::SecretString;

/// The D33 threshold in bits.
pub const MIN_MP_BITS: f64 = 80.0;
/// Distinct EFF list words that meet D33 on their own (7 × 12.92 ≈ 90.5 bits).
pub const MIN_MP_DICEWARE_WORDS: usize = MP_DICEWARE_WORDS;
/// Size of each character class of branch (b): ASCII lower-case, ASCII upper-case, ASCII digits, other
/// ASCII (punctuation, space, control), and any non-ASCII character.
pub const CHARSET_CLASS_SIZES: [u32; 5] = [26, 26, 10, 33, 128];

/// Which estimate [`MpStrength::bits`] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrengthMethod {
    /// List words (+ the scan of the rest).
    Diceware,
    /// No list words, refused: `zxcvbn` below its cap (`bits` = `zxcvbn`'s own estimate), or the whole
    /// `MP` failed the pattern guard (`bits` = random + patterns of its scan).
    Zxcvbn,
    /// No list words, at the cap and past the pattern guard: length × log2(size of the character
    /// classes used), D56 (b).
    Charset,
}

impl StrengthMethod {
    /// `"diceware"`, `"zxcvbn"` or `"charset"`, as used in `mp-strength.json`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Diceware => "diceware",
            Self::Zxcvbn => "zxcvbn",
            Self::Charset => "charset",
        }
    }
}

/// Why an `MP` was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakReason {
    /// Empty.
    Empty,
    /// Below 80 bits, under `zxcvbn`'s cap, or failing the pattern guard (module docs).
    TooWeak,
    /// Branch (b) only: the character classes alone would reach the minimum, but OC-1's letter-run
    /// rule (runs of 5 or more letters count 2 bits per character, crypto.md §2.5) brings it under.
    /// The UI says "long runs of letters are scored as a phrase; use the generator's 7 words or a
    /// random password".
    LetterRuns,
}

impl WeakReason {
    /// Stable code, as used in `mp-strength.json`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TooWeak => "too_weak",
            Self::LetterRuns => "letter_runs",
        }
    }
}

/// The estimate for one `MP`. Contains nothing of the password itself.
#[derive(Debug, Clone, PartialEq)]
pub struct MpStrength {
    /// `None`: the `MP` meets D33. `Some`: refused, and why.
    pub refused: Option<WeakReason>,
    /// Estimated strength in bits, for display. A refused `MP` can show 80 or more here when the pattern
    /// guard or `zxcvbn`'s cap refused it (e.g. a long famous sentence); [`Self::refused`] decides.
    pub bits: f64,
    /// The floor this estimate was judged against (80 unless the policy raised it).
    pub min_bits: f64,
    /// Where `bits` comes from.
    pub method: StrengthMethod,
    /// Distinct EFF long-list words found.
    pub diceware_words: usize,
    /// `zxcvbn`'s log10(guesses) for the whole `MP`.
    pub zxcvbn_guesses_log10: f64,
    /// `zxcvbn` hit its 2^64 − 1 ceiling on the whole `MP`: its real estimate is at least that.
    pub zxcvbn_capped: bool,
    /// `zxcvbn`'s warning, if any (English, for the UI).
    pub warning: Option<String>,
    /// `zxcvbn`'s suggestions (English, for the UI).
    pub suggestions: Vec<String>,
}

impl MpStrength {
    /// Whether the `MP` meets D33.
    pub fn is_accepted(&self) -> bool {
        self.refused.is_none()
    }
}

/// The `MP` was refused under D33.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("master password too weak: estimated {:.1} bits, at least {} required", .0.bits, .0.min_bits)]
pub struct MpTooWeak(pub MpStrength);

impl MpTooWeak {
    /// Stable error code: the [`WeakReason`] code.
    pub fn code(&self) -> &'static str {
        self.0.refused.map_or("too_weak", |r| r.code())
    }
}

struct Zx {
    log10: f64,
    capped: bool,
    warning: Option<String>,
    suggestions: Vec<String>,
}

impl Zx {
    fn bits(&self) -> f64 {
        self.log10 * core::f64::consts::LOG2_10
    }
}

fn run_zxcvbn(text: &str, user_inputs: &[&str]) -> Zx {
    if text.is_empty() {
        return Zx {
            log10: 0.0,
            capped: false,
            warning: None,
            suggestions: Vec::new(),
        };
    }
    let e = zxcvbn::zxcvbn(text, user_inputs);
    let (warning, suggestions) = match e.feedback() {
        Some(f) => (
            f.warning().map(|w| w.to_string()),
            f.suggestions().iter().map(ToString::to_string).collect(),
        ),
        None => (None, Vec::new()),
    };
    Zx {
        log10: e.guesses_log10(),
        capped: e.guesses() == u64::MAX,
        warning,
        suggestions,
    }
    // `e`, whose match list holds password fragments, is dropped here.
}

/// Longest piece [`scan`] hands to `zxcvbn` at once. `zxcvbn` rates a piece at most 10^18 (all
/// bruteforce), below its 2^64 − 1 cap, so within a piece it never saturates and picks its match
/// sequence correctly.
const SCAN_CHUNK: usize = 18;
/// `zxcvbn` reads only this many characters; [`scan`] does the same.
const ZXCVBN_MAX_CHARS: usize = 100;

/// Kind of a [`ScanMatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    /// No pattern: `zxcvbn`'s 10 guesses per character.
    Bruteforce,
    /// Dictionary, spatial, repeat, sequence, date or regex.
    Pattern,
}

/// One match of a [`Scan`]: kind, character span and log2(guesses). Holds nothing of the text.
#[derive(Debug, Clone, Copy)]
struct ScanMatch {
    kind: MatchKind,
    start: usize,
    end: usize,
    bits: f64,
    /// Bruteforce run made only of characters that are not letters or digits (a separator).
    separator: bool,
}

/// A non-saturating `zxcvbn` reading of a text (module docs, "Scan").
struct Scan {
    matches: Vec<ScanMatch>,
}

impl Scan {
    /// Sum of log2(guesses) over the pattern matches.
    fn pattern_bits(&self) -> f64 {
        self.sum(|m| m.kind == MatchKind::Pattern)
    }

    /// Sum of log2(guesses) over the bruteforce matches that are not pure separators.
    fn random_bits(&self) -> f64 {
        self.sum(|m| m.kind == MatchKind::Bruteforce && !m.separator)
    }

    fn sum(&self, keep: impl Fn(&ScanMatch) -> bool) -> f64 {
        self.matches
            .iter()
            .filter(|m| keep(m))
            .map(|m| m.bits)
            .sum()
    }
}

/// log2 of `zxcvbn`'s bruteforce guesses for `len` characters: max(10^len, 11 for one character, 51
/// for more).
fn bruteforce_bits(len: usize) -> f64 {
    let floor: f64 = if len == 1 { 11.0 } else { 51.0 };
    (len as f64 * core::f64::consts::LOG2_10).max(floor.log2())
}

/// The attacker's cheapest reading of `text` (its first [`ZXCVBN_MAX_CHARS`] characters) in `zxcvbn`'s
/// terms, without its `u64` cap (module docs, "Scan").
fn scan(text: &str, user_inputs: &[&str]) -> Scan {
    let chars: Vec<(usize, char)> = text.char_indices().take(ZXCVBN_MAX_CHARS).collect();
    let n = chars.len();
    // Byte offset of character i, for i in 0..=n (n: the end of the part read, not of `text`).
    let end = chars.last().map_or(0, |&(b, c)| b + c.len_utf8());
    let byte = |i: usize| chars.get(i).map_or(end, |c| c.0);
    let floored = |kind: MatchKind, start: usize, end: usize, guesses: u64| {
        let len = end - start;
        let bits = match kind {
            MatchKind::Bruteforce => bruteforce_bits(len),
            MatchKind::Pattern if len < n => {
                let floor: u64 = if len == 1 { 10 } else { 50 };
                (guesses.max(floor) as f64).log2()
            }
            MatchKind::Pattern => (guesses.max(1) as f64).log2(),
        };
        ScanMatch {
            kind,
            start,
            end,
            bits,
            separator: false,
        }
    };
    // best[j]: (bits of the cheapest cut of the first j characters, start of its last piece, that
    // piece's matches). Ties keep the longer last piece.
    let mut best: Vec<(f64, usize, Vec<ScanMatch>)> = Vec::with_capacity(n + 1);
    best.push((0.0, 0, Vec::new()));
    for j in 1..=n {
        let mut chosen: Option<(f64, usize, Vec<ScanMatch>)> = None;
        for i in j.saturating_sub(SCAN_CHUNK)..j {
            let e = zxcvbn::zxcvbn(&text[byte(i)..byte(j)], user_inputs);
            let ms: Vec<ScanMatch> = e
                .sequence()
                .iter()
                .map(|m| {
                    let kind = match m.pattern {
                        zxcvbn::matching::patterns::MatchPattern::BruteForce => {
                            MatchKind::Bruteforce
                        }
                        _ => MatchKind::Pattern,
                    };
                    floored(kind, i + m.i, i + m.j + 1, m.guesses.unwrap_or(1))
                })
                .collect();
            // `e`, which holds fragments of the text, is dropped here.
            let cost = best[i].0 + ms.iter().map(|m| m.bits).sum::<f64>();
            if chosen.as_ref().is_none_or(|c| cost < c.0) {
                chosen = Some((cost, i, ms));
            }
        }
        best.push(chosen.unwrap_or_default());
    }
    // Walk the chosen cut back to the start.
    let mut pieces: Vec<Vec<ScanMatch>> = Vec::new();
    let mut j = n;
    while j > 0 {
        let i = best[j].1;
        pieces.push(core::mem::take(&mut best[j].2));
        j = i;
    }
    let mut matches: Vec<ScanMatch> = Vec::new();
    for m in pieces.into_iter().rev().flatten() {
        match matches.last_mut() {
            Some(prev) if prev.kind == MatchKind::Bruteforce && m.kind == MatchKind::Bruteforce => {
                prev.end = m.end;
                prev.bits = bruteforce_bits(prev.end - prev.start);
            }
            _ => matches.push(m),
        }
    }
    for m in &mut matches {
        m.separator = m.kind == MatchKind::Bruteforce
            && chars[m.start..m.end]
                .iter()
                .all(|(_, c)| !c.is_alphanumeric());
    }
    Scan { matches }
}

/// Estimates `mp` and applies the D33 rule against **this build's** floor ([`compiled_min_bits`]).
/// `user_inputs`: words `zxcvbn` should treat as known to an attacker (the account's email or user
/// name); may be empty. A meter for a new password of an existing account uses
/// [`estimate_master_password_min`] with the effective floor (the signed account policy may raise
/// it); the floor that is enforced is the one of the new record
/// ([`crate::kdf::CheckedKdfParams::new_mp_min_bits`]).
pub fn estimate_master_password(mp: &SecretString, user_inputs: &[&str]) -> MpStrength {
    estimate_master_password_min(mp, user_inputs, compiled_min_bits())
}

/// The build's own floor: `PVAULT_POLICY_MP_MIN_BITS` (install-policy.md §3.2 option 7, 80–128,
/// raise-only; Strict = [`MIN_MP_BITS`]).
pub fn compiled_min_bits() -> f64 {
    f64::from(compiled_min_bits_u32())
}

/// [`compiled_min_bits`] as whole bits (the profile value is an integer, never under 80).
pub fn compiled_min_bits_u32() -> u32 {
    // MIN_MP_BITS is 80.0: exact as u32.
    crate::policy::COMPILED.mp_min_bits.max(MIN_MP_BITS as u32)
}

/// [`estimate_master_password`] against a raised floor: `min_bits` is the effective
/// `mp_min_bits` (install-policy.md §3.2: the compiled anchor raised by the signed account policy,
/// [`crate::policy::EffectivePolicy::mp_min_bits`]). A value under [`MIN_MP_BITS`] counts as
/// [`MIN_MP_BITS`]: the 80-bit floor is an invariant (§7).
pub fn estimate_master_password_min(
    mp: &SecretString,
    user_inputs: &[&str],
    min_bits: f64,
) -> MpStrength {
    let min_bits = if min_bits.is_finite() {
        min_bits.max(MIN_MP_BITS)
    } else {
        MIN_MP_BITS
    };
    let nfc: Zeroizing<String> = Zeroizing::new(mp.expose_secret().nfc().collect());
    let whole = run_zxcvbn(&nfc, user_inputs);
    let base = |refused, bits, method, words| MpStrength {
        refused,
        bits,
        min_bits,
        method,
        diceware_words: words,
        zxcvbn_guesses_log10: whole.log10,
        zxcvbn_capped: whole.capped,
        warning: whole.warning.clone(),
        suggestions: whole.suggestions.clone(),
    };
    if nfc.is_empty() {
        return base(Some(WeakReason::Empty), 0.0, StrengthMethod::Zxcvbn, 0);
    }

    let (words, rest) = split_words(&nfc);
    if words == 0 {
        // D56 (b): zxcvbn at its cap on the whole MP, no pattern guard failure, then the
        // character-class estimate decides.
        if !whole.capped {
            return base(
                Some(WeakReason::TooWeak),
                whole.bits(),
                StrengthMethod::Zxcvbn,
                0,
            );
        }
        let read = scan(&nfc, user_inputs);
        let (random, patterns) = (read.random_bits(), read.pattern_bits());
        if patterns > random {
            return base(
                Some(WeakReason::TooWeak),
                random + patterns,
                StrengthMethod::Zxcvbn,
                0,
            );
        }
        // OC-1 (D81, D83 Q4): runs of 5 or more letters count 2 bits per character.
        let bits = phrase_aware_bits(&nfc);
        let refused = (bits < min_bits).then(|| {
            if charset_bits(&nfc) >= min_bits {
                WeakReason::LetterRuns
            } else {
                WeakReason::TooWeak
            }
        });
        return base(refused, bits, StrengthMethod::Charset, 0);
    }
    // D56 (a): the words, plus the rest as the attacker's cheapest reading of it.
    let dice = diceware_bits(words);
    let read = scan(&rest, user_inputs);
    let (random, patterns) = (read.random_bits(), read.pattern_bits());
    let bits = dice + random + patterns;
    // Pattern guard: when the words alone fall short, the rest must be mostly random (its patterns
    // may not outweigh its random part), and zxcvbn must rate the whole MP at its cap.
    let guard = whole.capped && (dice >= min_bits || patterns <= random);
    let ok = guard && bits >= min_bits;
    let refused = (!ok).then_some(WeakReason::TooWeak);
    base(refused, bits, StrengthMethod::Diceware, words)
}

/// [`estimate_master_password`] as a gate against this build's floor: `Err` unless the `MP` meets
/// D33. The flows themselves (sign-up, `MP` change, recovery) don't rely on a caller running this:
/// their records carry the effective floor and the derivation enforces it
/// ([`crate::kdf::derive_master_key`], [`crate::kdf::KdfError::WeakMasterPassword`]).
pub fn check_master_password(
    mp: &SecretString,
    user_inputs: &[&str],
) -> Result<MpStrength, MpTooWeak> {
    check_master_password_min(mp, user_inputs, compiled_min_bits())
}

/// [`check_master_password`] against a raised floor (see [`estimate_master_password_min`]).
pub fn check_master_password_min(
    mp: &SecretString,
    user_inputs: &[&str],
    min_bits: f64,
) -> Result<MpStrength, MpTooWeak> {
    let s = estimate_master_password_min(mp, user_inputs, min_bits);
    if s.is_accepted() {
        Ok(s)
    } else {
        Err(MpTooWeak(s))
    }
}

/// Vault health (PLAN §4, D11, owner answer 2026-11-18): a stored password estimated below this many
/// bits by [`estimate_password_bits`] is reported as **weak**.
pub const WEAK_BITS: f64 = 60.0;

/// Estimated strength in bits of an arbitrary stored password (not the `MP`): `zxcvbn`'s
/// log2(guesses) for the text as stored (no normalisation; the site sees exactly these bytes).
/// `user_inputs` (e.g. the item's username) are words `zxcvbn` treats as known to an attacker.
///
/// `zxcvbn` counts guesses in a saturating `u64`, so the result stops at log2(2^64 − 1) ≈ 64 bits
/// (its cap, module docs); it never reads past the first 100 characters. Both are far from
/// [`WEAK_BITS`], so they don't change the weak verdict: anything at the cap is not weak. This is a
/// plain estimate, not the D33/D56 rule of [`estimate_master_password`] (no word count, no scan). An
/// empty password is 0 bits.
///
/// **Accepted limit (security review 1, 2026-11-18):** `zxcvbn` copies fragments of the password into
/// its match list (`token`, `matched_word`, `base_token` are plain `String`s) and frees them
/// without zeroizing; its API gives no way to wipe them. Vault health runs this for every login
/// password, so after a health pass those fragments may linger in freed heap memory until reused.
/// The same holds for the master-password estimate. A process that can read this process's memory
/// already sees the unlocked vault, so this is documented rather than worked around.
pub fn estimate_password_bits(password: &SecretString, user_inputs: &[&str]) -> f64 {
    run_zxcvbn(password.expose_secret(), user_inputs).bits()
}

/// Whether `password` is weak for vault health: [`estimate_password_bits`] `<` [`WEAK_BITS`].
pub fn is_weak_password(password: &SecretString, user_inputs: &[&str]) -> bool {
    estimate_password_bits(password, user_inputs) < WEAK_BITS
}

/// Length × log2(size of the character classes used), D56 (b): `text` is counted in Unicode scalar
/// values; the classes and their sizes are [`CHARSET_CLASS_SIZES`] (non-ASCII = one class of 128).
/// Nothing of `text` is kept.
pub fn charset_bits(text: &str) -> f64 {
    let mut used = [false; 5];
    let mut len: u32 = 0;
    for c in text.chars() {
        len = len.saturating_add(1);
        let class = match c {
            'a'..='z' => 0,
            'A'..='Z' => 1,
            '0'..='9' => 2,
            c if c.is_ascii() => 3,
            _ => 4,
        };
        used[class] = true;
    }
    let pool: u32 = used
        .iter()
        .zip(CHARSET_CLASS_SIZES)
        .filter(|(u, _)| **u)
        .map(|(_, n)| n)
        .sum();
    if pool == 0 {
        return 0.0;
    }
    f64::from(len) * f64::from(pool).log2()
}

/// Shortest run of letters that OC-1 scores as a phrase (crypto.md §2.5, D83 Q4).
pub const PHRASE_RUN_MIN: usize = 5;
/// Bits per character of a letter run of [`PHRASE_RUN_MIN`] or more (crypto.md §2.5, D83 Q4).
pub const PHRASE_RUN_BITS_PER_CHAR: f64 = 2.0;

/// Phrase mode of OC-1 (orchestrator decision 2026-11-25, IP-1 Q5, owner to confirm): split on
/// whitespace, at least 2 tokens made only of letters, each at least 2 letters long. A random
/// password that merely contains a space is not a phrase.
pub fn is_phrase(text: &str) -> bool {
    text.split_whitespace()
        .filter(|t| t.chars().count() >= 2 && t.chars().all(char::is_alphabetic))
        .take(2)
        .count()
        >= 2
}

/// Branch (b)'s estimate after OC-1 (owner 2026-11-25, D81; numbers D83 Q4; hybrid: orchestrator
/// 2026-11-25, IP-1 Q5, owner to confirm). The pool is the classes used in the whole text
/// ([`CHARSET_CLASS_SIZES`]), as in [`charset_bits`].
/// - **Phrase mode** ([`is_phrase`]): every letter (Unicode letters of any script,
///   `char::is_alphabetic`) counts [`PHRASE_RUN_BITS_PER_CHAR`], whitespace 0, every other character
///   log2(pool).
/// - **Otherwise**: every maximal run of [`PHRASE_RUN_MIN`] or more letters (case ignored for the run
///   boundary) counts [`PHRASE_RUN_BITS_PER_CHAR`] per character, every other character (whitespace
///   included, an ordinary symbol) log2(pool).
///
/// Nothing of `text` is kept.
pub fn phrase_aware_bits(text: &str) -> f64 {
    let full = charset_bits(text);
    let len = text.chars().count();
    if len == 0 {
        return 0.0;
    }
    let per_char = full / len as f64;
    if is_phrase(text) {
        let letters = text.chars().filter(|c| c.is_alphabetic()).count();
        let spaces = text.chars().filter(|c| c.is_whitespace()).count();
        return (len - letters - spaces) as f64 * per_char
            + letters as f64 * PHRASE_RUN_BITS_PER_CHAR;
    }
    let mut run_chars = 0usize;
    let mut run = 0usize;
    for c in text.chars().chain(core::iter::once(' ')) {
        if c.is_alphabetic() {
            run += 1;
        } else {
            if run >= PHRASE_RUN_MIN {
                run_chars += run;
            }
            run = 0;
        }
    }
    (len - run_chars) as f64 * per_char + run_chars as f64 * PHRASE_RUN_BITS_PER_CHAR
}

/// A run of ASCII letters: byte range in the text, lower-cased form.
struct Run {
    start: usize,
    end: usize,
    lower: Zeroizing<String>,
}

/// Distinct EFF list words in `text`, and the rest (rules 2–3 in the module docs).
fn split_words(text: &str) -> (usize, Zeroizing<String>) {
    // Runs of ASCII letters, also split where an upper-case letter follows a lower-case one
    // ("AbacusZoom" = "abacus", "zoom").
    let mut runs: Vec<Run> = Vec::new();
    let mut start: Option<usize> = None;
    let mut prev_lower = false;
    for (i, c) in text
        .char_indices()
        .chain(core::iter::once((text.len(), ' ')))
    {
        let letter = i < text.len() && c.is_ascii_alphabetic();
        let camel = letter && prev_lower && c.is_ascii_uppercase();
        if let Some(s) = start.filter(|_| !letter || camel) {
            runs.push(Run {
                start: s,
                end: i,
                lower: Zeroizing::new(text[s..i].to_ascii_lowercase()),
            });
            start = None;
        }
        if letter && start.is_none() {
            start = Some(i);
        }
        prev_lower = c.is_ascii_lowercase();
    }
    let n = runs.len();
    let joinable = |i: usize| -> bool {
        i + 1 < n && &text[runs[i].end..runs[i + 1].start] == "-" && {
            let mut j = Zeroizing::new(String::with_capacity(
                runs[i].lower.len() + runs[i + 1].lower.len() + 1,
            ));
            j.push_str(&runs[i].lower);
            j.push('-');
            j.push_str(&runs[i + 1].lower);
            is_eff_large_word(&j)
        }
    };
    // best[i] = most words in runs[i..]; join[i] = runs i and i+1 form one hyphenated word. A join is
    // taken on ties: no listed hyphenated word splits into two listed words, so a join never loses a
    // word, and it keeps "t-shirt" one word.
    let mut best = vec![0usize; n + 2];
    let mut join = vec![false; n];
    for i in (0..n).rev() {
        let single = usize::from(is_eff_large_word(&runs[i].lower)) + best[i + 1];
        let joined = if joinable(i) { 1 + best[i + 2] } else { 0 };
        join[i] = joined > 0 && joined >= single;
        best[i] = single.max(joined);
    }
    // Walk the chosen segmentation: mark word spans, collect distinct words.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut distinct: Vec<Zeroizing<String>> = Vec::new();
    let mut i = 0;
    while i < n {
        let (word, s, e, step) = if join[i] {
            let mut j = Zeroizing::new(String::new());
            j.push_str(&runs[i].lower);
            j.push('-');
            j.push_str(&runs[i + 1].lower);
            (Some(j), runs[i].start, runs[i + 1].end, 2)
        } else if is_eff_large_word(&runs[i].lower) {
            (Some(runs[i].lower.clone()), runs[i].start, runs[i].end, 1)
        } else {
            (None, 0, 0, 1)
        };
        if let Some(w) = word {
            spans.push((s, e));
            if !distinct.iter().any(|d| **d == *w) {
                distinct.push(w);
            }
        }
        i += step;
    }
    // The rest: the pieces of text outside word spans, each trimmed of the characters next to the
    // words that aren't ASCII letters or digits (so a piece of pure punctuation vanishes).
    let mut rest = Zeroizing::new(String::with_capacity(text.len()));
    let mut pos = 0;
    for &(s, e) in spans
        .iter()
        .chain(core::iter::once(&(text.len(), text.len())))
    {
        rest.push_str(text[pos..s].trim_matches(|c: char| !c.is_ascii_alphanumeric()));
        pos = e;
    }
    (distinct.len(), rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &str) -> usize {
        split_words(s).0
    }

    fn rest(s: &str) -> String {
        split_words(s).1.to_string()
    }

    fn est(s: &str) -> MpStrength {
        estimate_master_password(&SecretString::from_str_copy(s), &[])
    }

    #[test]
    fn stored_password_bits() {
        let bits = |s: &str| estimate_password_bits(&SecretString::from_str_copy(s), &[]);
        assert_eq!(bits(""), 0.0);
        // Common and short synthetic strings are weak.
        assert!(is_weak_password(
            &SecretString::from_str_copy("password123"),
            &[]
        ));
        assert!(is_weak_password(
            &SecretString::from_str_copy("Qwerty!1"),
            &[]
        ));
        // A 20-character random-looking synthetic string is at or near the cap: not weak.
        let strong = SecretString::from_str_copy("v7#Lq9!xT2mZ@r4Wk8$p");
        assert!(!is_weak_password(&strong, &[]));
        assert!(estimate_password_bits(&strong, &[]) <= 64.0 + 1e-9);
        // The username counts as known to the attacker.
        let pw = SecretString::from_str_copy("zebracorn-fixture1");
        assert!(
            estimate_password_bits(&pw, &["zebracorn-fixture1"]) < estimate_password_bits(&pw, &[])
        );
    }

    #[test]
    fn word_counting() {
        assert_eq!(words("abacus zoom abdomen"), 3);
        assert_eq!(words("Abacus-ZOOM_abdomen.7!"), 3);
        assert_eq!(
            words("abacuszoom"),
            0,
            "no guessing inside a lower-case run"
        );
        assert_eq!(words("AbacusZoomAbdomen"), 3);
        assert_eq!(words("aBACUS"), 0);
        assert_eq!(words("abacus1zoom"), 2);
        assert_eq!(words("abacus t-shirt zoom"), 3);
        assert_eq!(words("abacus-t-shirt-zoom"), 3, "t-shirt counts once");
        assert_eq!(words("abacus-drop-down-zoom"), 3, "drop-down counts once");
        assert_eq!(words("yo-yo"), 1);
        assert_eq!(words("yo yo"), 0);
        assert_eq!(words("abacus zoom abacus ZOOM"), 2, "distinct words only");
        assert_eq!(words("żabacus"), 1, "non-ASCII letters separate");
        assert_eq!(words(""), 0);
        assert_eq!(words("--"), 0);
    }

    #[test]
    fn rest_drops_words_and_separators() {
        assert_eq!(rest("abacus zoom abdomen"), "");
        assert_eq!(rest("abacus, zoom -- abdomen"), "");
        assert_eq!(rest(" abacus zoom!"), "");
        assert_eq!(rest("abacus 42 zoom"), "42");
        assert_eq!(rest("abacus Xq zoom 7"), "Xq7");
        assert_eq!(rest("Xq7#zoom"), "Xq7");
        assert_eq!(rest("a#b zoom"), "a#b");
        assert_eq!(rest("abacus-t-shirt"), "");
    }

    #[test]
    fn seven_words_pass_six_fail() {
        let seven = est("abacus zoom abdomen fiddle gravy nutmeg uptown");
        assert!(seven.is_accepted(), "{seven:?}");
        assert_eq!(seven.method, StrengthMethod::Diceware);
        assert_eq!(seven.diceware_words, 7);
        assert!((seven.bits - diceware_bits(7)).abs() < 1e-9);

        let six = est("abacus-zoom-abdomen-fiddle-gravy-nutmeg");
        assert_eq!(six.refused, Some(WeakReason::TooWeak));
        assert!(six.bits < MIN_MP_BITS);
        // Even though zxcvbn alone would rate it far above 10^24 (it is capped here at 2^64).
        assert!(six.zxcvbn_capped);
    }

    #[test]
    fn mixed_words_and_random_rest() {
        // 2 words (25.8 bits) + a 24-character random rest (zxcvbn ≥ 2^64) ≥ 80.
        let s = est("abacus zoom Xq7#mV2$Lp9!Rz4&Kw8*Tn3^");
        assert_eq!(s.diceware_words, 2);
        assert!(s.is_accepted(), "{s:?}");
        // 6 words + punctuation: 77.5, refused. 6 words + a digit: 77.5 + log2(zxcvbn("7") = 11) ≈ 81.0.
        assert!(!est("abacus zoom abdomen fiddle gravy nutmeg!").is_accepted());
        assert!(!est("(abacus zoom abdomen fiddle gravy nutmeg)").is_accepted());
        let d = est("abacus zoom abdomen fiddle gravy nutmeg 7");
        assert!(d.is_accepted() && d.bits < 82.0, "{d:?}");
    }

    #[test]
    fn patterns_are_refused() {
        let rep = est("abacus abacus abacus abacus abacus abacus abacus");
        assert_eq!(rep.diceware_words, 1);
        assert_eq!(rep.refused, Some(WeakReason::TooWeak));
        for p in [
            "password",
            "Password1!",
            "correcthorsebatterystaple",
            "qwertyuiop123",
            "password password password password password password password",
        ] {
            let s = est(p);
            assert_eq!(s.refused, Some(WeakReason::TooWeak), "{p}");
        }
        assert_eq!(est("").refused, Some(WeakReason::Empty));
    }

    #[test]
    fn user_inputs_count_as_known() {
        let mp = "zyx.synthetic.user";
        let without = est(mp);
        let with = estimate_master_password(&SecretString::from_str_copy(mp), &[mp]);
        assert!(with.zxcvbn_guesses_log10 < without.zxcvbn_guesses_log10);
    }

    #[test]
    fn nfc_before_counting() {
        let a = est("abacus zoom abdomen fiddle gravy nutmeg uptown caf\u{e9}");
        let b = est("abacus zoom abdomen fiddle gravy nutmeg uptown cafe\u{301}");
        assert_eq!(a.diceware_words, b.diceware_words);
        assert_eq!(a.bits, b.bits);
    }

    #[test]
    fn gate_has_no_bypass() {
        let err =
            check_master_password(&SecretString::from_str_copy("Tr0ub4dor&3"), &[]).unwrap_err();
        assert_eq!(err.code(), "too_weak");
        assert!(!format!("{err}").contains("Tr0ub4dor"));
        assert!(!format!("{err:?}").contains("Tr0ub4dor"));
        assert!(
            check_master_password(
                &SecretString::from_str_copy("abacus zoom abdomen fiddle gravy nutmeg uptown"),
                &[]
            )
            .is_ok()
        );
    }

    #[test]
    fn zxcvbn_caps_at_u64() {
        // The reference zxcvbn (Python 4.5.0, unbounded integers) rates this 40-character string at
        // 10^40.0 guesses; the crate stops at 2^64 − 1. No list words, at the cap: branch (b).
        let s = est("Xq7#mV2$Lp9!Rz4&Kw8*Tn3^Bc6%Hy5@Jd1(Fg0)");
        assert_eq!(s.diceware_words, 0);
        assert!(s.zxcvbn_capped);
        assert!((s.zxcvbn_guesses_log10 - 64.0 * 2f64.log10()).abs() < 1e-9);
        assert!(s.is_accepted(), "{s:?}");
        assert_eq!(s.method, StrengthMethod::Charset);
        assert!((s.bits - 40.0 * 95f64.log2()).abs() < 1e-9);
    }

    /// Security review 2026-11-12: every one of these was accepted by the first Phase 1 code, because
    /// `zxcvbn`'s estimate saturates on ~30 characters of dictionary words.
    #[test]
    fn famous_phrases_are_refused() {
        for p in [
            "the quick brown fox jumps over the lazy dog",
            "My name is Alex and this is my password",
            "Never gonna give you up never gonna let you down",
            "All your base are belong to us",
            "thequickbrownfoxjumpsoverthelazydog",
            "tobeornottobethatisthequestion",
            "Jesus loves me this I know for the Bible tells me so",
            "zażółćgęśląjaźń",
        ] {
            let s = est(p);
            assert_eq!(s.refused, Some(WeakReason::TooWeak), "{p}: {s:?}");
        }
    }

    #[test]
    fn scan_sums_without_saturating() {
        // zxcvbn alone is at its cap here and reads it as one bruteforce match.
        let p = "thequickbrownfoxjumpsoverthelazydog";
        assert!(run_zxcvbn(p, &[]).capped);
        let s = scan(p, &[]);
        assert!(s.matches.iter().all(|m| m.kind == MatchKind::Pattern));
        assert_eq!(s.random_bits(), 0.0);
        assert!(
            s.pattern_bits() > 40.0 && s.pattern_bits() < 80.0,
            "{}",
            s.pattern_bits()
        );
        // A random string: nearly all bruteforce, no cap (40 characters = 132.9 bits at most); the
        // cheapest reading finds a short incidental match or two.
        let r = scan("Xq7#mV2$Lp9!Rz4&Kw8*Tn3^Bc6%Hy5@Jd1(Fg0)", &[]);
        assert!(r.pattern_bits() < 15.0, "{}", r.pattern_bits());
        assert!(r.random_bits() > 100.0, "{}", r.random_bits());
        assert!(r.random_bits() + r.pattern_bits() <= 40.0 * core::f64::consts::LOG2_10 + 1e-9);
        // Over 100 characters: only the first 100 are read, like zxcvbn.
        let long = "Xq7#mV2$Lp9!Rz4&Kw8*".repeat(6);
        let l = scan(&long, &[]);
        assert_eq!(l.matches.last().map(|m| m.end), Some(100));
    }

    #[test]
    fn scan_separators_count_nothing() {
        let s = scan("zebra , ; -- quartz", &[]);
        assert_eq!(s.random_bits(), 0.0, "{:?}", s.matches);
        assert!(s.matches.iter().any(|m| m.separator));
        // Punctuation inside a random run is part of it.
        let r = scan("q7#m", &[]);
        assert_eq!(r.matches.len(), 1);
        assert!(!r.matches[0].separator);
    }

    #[test]
    fn rest_patterns_need_random_to_outweigh_them() {
        let six = "abacus zoom abdomen fiddle gravy nutmeg";
        // A name, a keyboard walk, a year: patterns, so the rest fails the guard.
        for tail in [" Alex", " 2wsx3edc4rfv", " 1987"] {
            let s = est(&format!("{six}{tail}"));
            assert_eq!(s.refused, Some(WeakReason::TooWeak), "{tail}: {s:?}");
        }
        // A lone symbol is a separator; a random digit counts (77.5 + log2 11).
        assert!(!est(&format!("{six} #")).is_accepted());
        assert!(est(&format!("{six} 4")).is_accepted());
        assert!(est("abacus zoom abdomen 4 fiddle gravy nutmeg").is_accepted());
        // 7 words reach 80 on their own: the guard doesn't apply.
        assert!(est(&format!("{six} uptown Alex")).is_accepted());
    }

    #[test]
    fn charset_classes() {
        assert_eq!(charset_bits(""), 0.0);
        assert!((charset_bits("abc") - 3.0 * 26f64.log2()).abs() < 1e-9);
        assert!((charset_bits("aB3 ") - 4.0 * 95f64.log2()).abs() < 1e-9);
        assert!((charset_bits("a\u{7f}") - 2.0 * 59f64.log2()).abs() < 1e-9);
        // Every non-ASCII character is one class of 128, counted per scalar value.
        assert!((charset_bits("\u{17c}\u{f3}a") - 3.0 * 154f64.log2()).abs() < 1e-9);
        assert!((charset_bits("\u{1f600}") - 7.0).abs() < 1e-9);
    }

    #[test]
    fn branch_b_needs_the_cap_and_80_bits() {
        // 14 random characters from all four classes: 92 bits by classes, but zxcvbn isn't at its
        // cap (it is only from about 20 random characters), so refused.
        let s = est("Xq7#mV2$Lp9!Rz");
        assert!(!s.zxcvbn_capped);
        assert_eq!(s.refused, Some(WeakReason::TooWeak));
        assert_eq!(s.method, StrengthMethod::Zxcvbn);
        // Keyboard walks and repeats: patterns, refused at any length.
        for p in [
            "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.",
            "Xq7#Xq7#Xq7#Xq7#Xq7#Xq7#Xq7#",
            "qwertyuiopasdfghjklzxcvbnm",
        ] {
            let s = est(p);
            assert!(!s.zxcvbn_capped, "{p}");
            assert_eq!(s.refused, Some(WeakReason::TooWeak), "{p}");
        }
    }
}
