//! Untrusted text on its way to a terminal or a prompt (item titles, usernames, app names, values
//! printed with `--reveal`): one cleaning rule for the CLI and the desktop (P3B-14).

/// Unicode format and bidi characters: the core's list, shared with every client's display cleaning.
pub use pvault_core::text::is_format;

/// Browsers a browser-pairing label may name (D65, review D65D-1): the extension's own list
/// (`extension/src/shared/nm-protocol.ts` `PAIR_LABEL_BROWSERS`), plus `goon`, a browser that talks
/// to the daemon itself as a `NativeMessaging` client without the extension (D98).
pub const PAIR_LABEL_BROWSERS: [&str; 5] = ["Edge", "Chrome", "Chromium", "Brave", "goon"];
/// Systems a browser-pairing label may name (`PAIR_LABEL_SYSTEMS` in the extension).
pub const PAIR_LABEL_SYSTEMS: [&str; 4] = ["Linux", "Windows", "macOS", "ChromeOS"];
/// What a pairing prompt shows for a label outside the fixed set (none reaches it from the daemon).
pub const PAIR_LABEL_UNKNOWN: &str = "Unknown browser";

/// `s` if it is exactly `<browser> on <system>` from [`PAIR_LABEL_BROWSERS`] and
/// [`PAIR_LABEL_SYSTEMS`], else `None` (review D65D-1). The label comes from an unauthenticated
/// peer, so the owner's pairing prompt shows only these 20 strings: no free text that could pass
/// for a code or an instruction.
pub fn pair_label(s: &str) -> Option<&str> {
    let (browser, system) = s.split_once(" on ")?;
    (PAIR_LABEL_BROWSERS.contains(&browser) && PAIR_LABEL_SYSTEMS.contains(&system)).then_some(s)
}

/// Untrusted text for display only: core's `clean_display_text` (D96; D100 Q2): control, bidi and
/// format characters are removed, a tab or line break becomes a space.
pub fn clean(s: &str) -> String {
    pvault_core::text::clean_display_text(s)
}

/// Escapes bytes for a terminal: printable ASCII and other printable UTF-8 stay; control, bidi and
/// format characters, and invalid UTF-8, become `\xNN` / `\u{…}`; a backslash becomes `\\`. Returns
/// the text and whether anything was escaped.
pub fn escape_for_terminal(bytes: &[u8]) -> (String, bool) {
    // Room for the worst case (one byte becomes `\\xNN`): a secret isn't left behind by a growing
    // buffer.
    let mut out = String::with_capacity(bytes.len().saturating_mul(4));
    let mut escaped = false;
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push_str("\\\\");
                escaped = true;
            } else if (c as u32) < 0x80 && c.is_control() {
                out.push_str(&format!("\\x{:02x}", c as u32));
                escaped = true;
            } else if c.is_control() || is_format(c) {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
                escaped = true;
            } else {
                out.push(c);
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
            escaped = true;
        }
    }
    (out, escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_controls_bidi_and_format() {
        assert_eq!(clean("a\u{1b}]0;x\u{7}b\n"), "a]0;xb ");
        assert_eq!(clean("pay\u{202E}fdp.exe"), "payfdp.exe");
        assert_eq!(clean("a\u{2066}b\u{200B}c\u{FEFF}"), "abc");
        assert_eq!(clean("beta\u{200B}\u{202E}device"), "betadevice");
        assert_eq!(clean("Zażółć"), "Zażółć");
    }

    #[test]
    fn escapes_terminal_output() {
        assert_eq!(escape_for_terminal(b"plain pw"), ("plain pw".into(), false));
        let (s, e) = escape_for_terminal(b"x\x1b]52;c;QQ==\x07y");
        assert!(e);
        assert_eq!(s, "x\\x1b]52;c;QQ==\\x07y");
        assert_eq!(escape_for_terminal(b"a\\b").0, "a\\\\b");
        assert_eq!(escape_for_terminal(b"\xff").0, "\\xff");
        assert_eq!(escape_for_terminal("r\u{202E}".as_bytes()).0, "r\\u{202e}");
    }

    #[test]
    fn pair_labels_only_from_the_fixed_set() {
        for b in PAIR_LABEL_BROWSERS {
            for o in PAIR_LABEL_SYSTEMS {
                let l = format!("{b} on {o}");
                assert_eq!(pair_label(&l), Some(l.as_str()));
            }
        }
        for bad in [
            "",
            "Edge",
            "Edge on this computer",
            "edge on linux",
            " Edge on Linux",
            "Edge on Linux ",
            "Edge  on Linux",
            "Edge on Linux on Linux",
            "Firefox on Linux",
            "Goon on Linux",
            "Code for your browser: 554SGJ",
            "Edge on \u{202E}Linux",
        ] {
            assert_eq!(pair_label(bad), None, "{bad:?}");
        }
    }
}
