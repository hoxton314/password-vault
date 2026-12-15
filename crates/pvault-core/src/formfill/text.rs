//! Text normalisation for the classifier (form-fill.md §6.1): NFKC, lower case, combining marks
//! removed, `ł` → `l` (no Unicode decomposition), everything that isn't a letter or digit becomes one
//! space. Attribute strings are split on camelCase and digits first (`newPassword2` → `new password 2`).

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// Normalises visible text (labels, headings, placeholders, button text).
pub(crate) fn norm(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push(' ');
    let mut space = true;
    for c in s
        .nfkc()
        .flat_map(char::to_lowercase)
        .collect::<String>()
        .nfd()
    {
        if is_combining_mark(c) {
            continue;
        }
        let c = match c {
            'ł' => 'l',
            'ß' => 's',
            'ø' => 'o',
            'đ' => 'd',
            _ => c,
        };
        if c.is_alphanumeric() {
            out.push(c);
            space = false;
        } else if !space {
            out.push(' ');
            space = true;
        }
    }
    if !space {
        out.push(' ');
    }
    out
}

/// Normalises developer strings (`name`, `id`, `class`, `aria-label`, `autocomplete`): camelCase,
/// letter/digit boundaries and separators become spaces, then [`norm`].
pub(crate) fn norm_attr(s: &str) -> String {
    let mut split = String::with_capacity(s.len() + 8);
    let mut prev: Option<char> = None;
    for c in s.chars() {
        if let Some(p) = prev {
            let camel = p.is_lowercase() && c.is_uppercase();
            let digit = (p.is_alphabetic() && c.is_ascii_digit())
                || (p.is_ascii_digit() && c.is_alphabetic());
            if camel || digit {
                split.push(' ');
            }
        }
        split.push(c);
        prev = Some(c);
    }
    norm(&split)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polish_and_case() {
        assert_eq!(norm("Hasło:"), " haslo ");
        assert_eq!(norm("  Powtórz  HASŁO * "), " powtorz haslo ");
        assert_eq!(norm("Załóż konto"), " zaloz konto ");
        assert_eq!(norm("E-mail"), " e mail ");
        assert_eq!(norm(""), " ");
        assert_eq!(norm("ＡＢＣ"), " abc ");
    }

    #[test]
    fn attrs_split() {
        assert_eq!(norm_attr("newPassword2"), " new password 2 ");
        assert_eq!(
            norm_attr("ctl00$Main$txtUserName"),
            " ctl 00 main txt user name "
        );
        assert_eq!(norm_attr("user_login-field"), " user login field ");
    }
}
