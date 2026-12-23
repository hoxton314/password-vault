//! Cleaning server-supplied text before a UI shows it (client review L6, IP-9): device names,
//! platforms, nicknames, key models, notice texts. A server (or whoever wrote the value through it)
//! must not be able to reorder what an approval screen says with bidi controls, hide characters with
//! zero-width ones, or move the cursor with terminal controls.
//!
//! Every client calls [`clean_display_text`] (FFI: `clean_display_text`; WASM: `cleanDisplayText`)
//! instead of keeping its own list.
//!
//! [`fold`] is the other helper here: one way to compare text a person types with text that is
//! stored (search boxes, sorting by title, the form classifier).

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// Whether `c` is a Unicode format or bidi character (category `Cf`, plus the line and paragraph
/// separators): invisible, and able to reorder or hide what is shown around it.
pub fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Whether `c` is removed by [`clean_display_text`]: a C0 or C1 control (U+0000–U+001F,
/// U+007F–U+009F) or an [`is_format`] character (bidi controls, zero-width and other invisible
/// format characters, the line and paragraph separators). One list for every client: the desktop,
/// CLI, Android, iOS, the extension and the web viewer (D96).
pub fn is_unsafe_display_char(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1F}' | '\u{7F}'..='\u{9F}') || is_format(c)
}

/// `s` for display: every [`is_unsafe_display_char`] removed, except that a tab, line feed,
/// carriage return, NEL (U+0085), line separator (U+2028) or paragraph separator (U+2029) becomes
/// one space (so two words a line break separated stay
/// apart). Nothing else changes: no trimming, no normalisation, other scripts and emoji stay.
pub fn clean_display_text(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\t' | '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}' => Some(' '),
            c if is_unsafe_display_char(c) => None,
            c => Some(c),
        })
        .collect()
}

/// `s` folded for searching and sorting: compatibility forms and case are the same, combining
/// marks are dropped (`ó` → `o`, `ź` → `z`), and the letters Unicode doesn't take apart lose their
/// stroke (`ł` → `l`). So "lodz" finds "Łódź", and Ł sorts with L. Everything else (spaces,
/// punctuation, digits, other scripts) stays. Never use it to decide where a password may go.
pub fn fold(s: &str) -> String {
    s.nfkc()
        .flat_map(char::to_lowercase)
        .collect::<String>()
        .nfd()
        .filter(|c| !is_combining_mark(*c))
        .map(|c| match c {
            'ł' => 'l',
            'ß' => 's',
            'ø' => 'o',
            'đ' => 'd',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_ignores_case_and_accents() {
        for (input, want) in [
            ("Łódź", "lodz"),
            ("ŻÓŁW", "zolw"),
            ("żółw", "zolw"),
            // Already decomposed text (as macOS writes it) is the same.
            ("Z\u{307}o\u{301}łw", "zolw"),
            ("zażółć gęślą jaźń", "zazolc gesla jazn"),
            ("Café Ørsted", "cafe orsted"),
            // Everything a search may contain stays.
            ("Alice@Example.com/a-b_c?d=1", "alice@example.com/a-b_c?d=1"),
            ("two  words ", "two  words "),
            ("日本 👍", "日本 👍"),
            ("", ""),
        ] {
            assert_eq!(fold(input), want, "{input:?}");
        }
    }

    #[test]
    fn removes_controls_bidi_and_zero_width() {
        // Vectors (input → output); the same table is in pvault-ffi and pvault-wasm.
        let cases: &[(&str, &str)] = &[
            ("Alice's phone", "Alice's phone"),
            ("a\u{1b}]0;x\u{7}b", "a]0;xb"),
            ("pay\u{202E}fdp.exe", "payfdp.exe"),
            ("a\u{2066}b\u{2069}c", "abc"),
            ("a\u{200B}b\u{200C}c\u{200D}d\u{2060}e\u{FEFF}f", "abcdef"),
            ("l\u{200E}r\u{200F}a\u{61C}", "lra"),
            ("x\u{202A}y\u{202B}z\u{202C}w\u{202D}", "xyzw"),
            ("c1\u{80}\u{9F}\u{7F}", "c1"),
            ("two\nlines\r\tand\u{85}nel", "two lines  and nel"),
            ("Zażółć gęślą 日本 👍", "Zażółć gęślą 日本 👍"),
            // The wider format set (D96): soft hyphen, Mongolian vowel separator, invisible
            // operators, deprecated format characters, tags; line/paragraph separators → space.
            ("ad\u{AD}min\u{180E}x", "adminx"),
            ("a\u{2061}b\u{2064}c\u{206A}d\u{206F}e", "abcde"),
            ("flag\u{E0067}\u{E007F}", "flag"),
            ("p1\u{2028}p2\u{2029}p3", "p1 p2 p3"),
            ("", ""),
        ];
        for (input, want) in cases {
            assert_eq!(clean_display_text(input), *want, "{input:?}");
        }
    }

    #[test]
    fn keeps_neighbouring_characters() {
        // The ranges' neighbours are ordinary text.
        for c in [
            ' ', '~', '\u{A0}', '\u{AC}', '\u{AE}', '\u{61B}', '\u{61D}', '\u{200A}', '\u{2010}',
            '\u{2027}', '\u{202F}', '\u{205F}', '\u{2065}', '\u{2070}', '\u{FEFE}', '\u{FF00}',
        ] {
            assert!(!is_unsafe_display_char(c), "{:x}", c as u32);
        }
    }
}
