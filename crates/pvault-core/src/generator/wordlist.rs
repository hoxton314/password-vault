//! The EFF long diceware list (provenance and licence: `wordlists/README.md`).

use std::collections::HashSet;
use std::sync::OnceLock;

/// The file as published by the EFF, unmodified.
const EFF_LARGE_TEXT: &str = include_str!("wordlists/eff_large_wordlist.txt");

/// Number of words in the EFF long list (6^5).
pub const EFF_LARGE_LEN: usize = 7776;

/// The words in dice order (`11111` first).
pub(crate) fn eff_large() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        EFF_LARGE_TEXT
            .lines()
            .filter_map(|line| line.split_once('\t').map(|(_, w)| w))
            .collect()
    })
}

/// Whether `word` (already lower-case) is on the EFF long list.
pub(crate) fn is_eff_large_word(word: &str) -> bool {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| eff_large().iter().copied().collect())
        .contains(word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Encoder;

    #[test]
    fn file_is_the_published_list() {
        let mut e = Encoder::sha256();
        e.fixed(EFF_LARGE_TEXT.as_bytes());
        let digest = e.finish().unwrap();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
        );
    }

    #[test]
    fn dice_order_and_shape() {
        let lines: Vec<&str> = EFF_LARGE_TEXT.lines().collect();
        assert_eq!(lines.len(), EFF_LARGE_LEN);
        let mut set = HashSet::new();
        for (i, line) in lines.iter().enumerate() {
            let (dice, word) = line.split_once('\t').unwrap();
            // Index i in base 6, digits 1..=6, five dice.
            let mut n = i;
            let mut expect = [b'1'; 5];
            for d in expect.iter_mut().rev() {
                *d = b'1' + u8::try_from(n % 6).unwrap();
                n /= 6;
            }
            assert_eq!(dice.as_bytes(), expect, "line {i}");
            assert!(
                (3..=9).contains(&word.len())
                    && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{word}"
            );
            assert!(set.insert(word), "duplicate {word}");
        }
        assert_eq!(eff_large().len(), EFF_LARGE_LEN);
        assert_eq!(eff_large()[0], "abacus");
        assert_eq!(eff_large()[EFF_LARGE_LEN - 1], "zoom");
        assert!(is_eff_large_word("t-shirt") && is_eff_large_word("zoom"));
        assert!(
            is_eff_large_word("password"),
            "the list has common words too"
        );
        assert!(!is_eff_large_word("Zoom") && !is_eff_large_word("qwerty"));
    }
}
