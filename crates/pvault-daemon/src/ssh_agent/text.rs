//! Cleaning requester-controlled text before it goes into a prompt (TM-R40 caveat: the prompt
//! shows text the requester chose, such as an SSHSIG namespace, a user name or a command line).

/// Replaces control, format and bidi characters with `?`, and shortens to `max` characters
/// (with `…`). The result is safe to show on one line; it is still the requester's text.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, c) in s.chars().enumerate() {
        if n >= max {
            out.push('…');
            break;
        }
        out.push(if is_unsafe(c) { '?' } else { c });
    }
    out
}

/// [`clean`], then every run of whitespace (any Unicode space, incl. wide ones) becomes one plain
/// space, `\` and `"` are escaped, and the result is put in `"` quotes (P3B-9). The requester can't
/// close the quotes or push the rest of the line out of view.
pub fn quote(s: &str, max: usize) -> String {
    let cleaned = clean(s, max);
    let mut out = String::with_capacity(cleaned.len() + 2);
    out.push('"');
    let mut space = false;
    for c in cleaned.chars() {
        if c.is_whitespace() {
            if !space {
                out.push(' ');
            }
            space = true;
            continue;
        }
        space = false;
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            // Quote look-alikes are shown escaped too.
            '\u{201c}' | '\u{201d}' | '\u{2033}' | '\u{ff02}' => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_controls_and_bidi() {
        assert_eq!(clean("git", 10), "git");
        assert_eq!(clean("a\nb\x1b[31mc", 20), "a?b?[31mc");
        assert_eq!(clean("evil\u{202E}txt", 20), "evil?txt");
        assert_eq!(clean("abcdef", 3), "abc…");
    }

    #[test]
    fn quotes_escape_and_collapse() {
        assert_eq!(quote("git", 10), "\"git\"");
        assert_eq!(quote("a\"b\\c", 10), "\"a\\\"b\\\\c\"");
        assert_eq!(quote("a \u{2003}\u{2003}  b", 20), "\"a b\"");
        assert_eq!(quote("x\u{201d}y", 10), "\"x\\u{201d}y\"");
    }
}
