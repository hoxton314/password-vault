//! What the owner reads has no internal numbers in it: decision ("D63"), question ("Q4") and
//! threat ("TM-R21") numbers belong in comments and documents. Looks at every string literal of
//! the window, the picker and their shared widgets; comments and test modules are left out.

use std::path::{Path, PathBuf};

/// Exact names of records written by older versions: compared with, never shown.
const RECORD_NAMES: [&str; 2] = [
    " (kept by the daemon, D63; don't edit)",
    " (kept by the daemon, D64; don't edit)",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("tests.rs") {
            out.push(p);
        }
    }
}

/// The string literals of `src` with their line numbers, up to its test module.
fn literals(src: &str) -> Vec<(usize, String)> {
    let tests = src.match_indices("#[cfg(test)]\n").find(|(at, m)| {
        let next = src[at + m.len()..].lines().next().unwrap_or_default();
        next.ends_with("mod tests {")
    });
    let src = tests.map_or(src, |(end, _)| &src[..end]);
    let c: Vec<char> = src.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let (mut out, mut i, mut line) = (Vec::new(), 0, 1);
    while i < c.len() {
        let start = i;
        match at(i) {
            '/' if at(i + 1) == '/' => {
                while i < c.len() && at(i) != '\n' {
                    i += 1;
                }
            }
            '/' if at(i + 1) == '*' => {
                i += 2;
                while i < c.len() && !(at(i) == '*' && at(i + 1) == '/') {
                    i += 1;
                }
                i += 2;
            }
            // A raw string: r"…", r#"…"#.
            'r' if matches!(at(i + 1), '"' | '#')
                && !(i > 0 && (at(i - 1).is_alphanumeric() || at(i - 1) == '_')) =>
            {
                let hashes = c[i + 1..].iter().take_while(|x| **x == '#').count();
                if at(i + 1 + hashes) == '"' {
                    let from = i + 2 + hashes;
                    let mut end = from;
                    while end < c.len()
                        && !(at(end) == '"' && (1..=hashes).all(|n| at(end + n) == '#'))
                    {
                        end += 1;
                    }
                    out.push((line, c[from..end.min(c.len())].iter().collect()));
                    i = end + 1 + hashes;
                } else {
                    i += 1;
                }
            }
            '"' => {
                i += 1;
                while i < c.len() && at(i) != '"' {
                    i += if at(i) == '\\' { 2 } else { 1 };
                }
                out.push((line, c[start + 1..i.min(c.len())].iter().collect()));
                i += 1;
            }
            // A character, not a lifetime.
            '\'' if at(i + 1) == '\\' => {
                i += 3;
                while i < c.len() && at(i) != '\'' {
                    i += 1;
                }
                i += 1;
            }
            '\'' if at(i + 2) == '\'' => i += 3,
            _ => i += 1,
        }
        line += c[start..i.min(c.len())]
            .iter()
            .filter(|x| **x == '\n')
            .count();
    }
    out
}

/// The first internal number in `text`.
fn internal_number(text: &str) -> Option<&str> {
    text.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'))
        .find(|w| {
            let digits = |s: &str, max: usize| {
                (1..=max).contains(&s.len()) && s.chars().all(|d| d.is_ascii_digit())
            };
            w.strip_prefix('D').is_some_and(|n| digits(n, 3))
                || w.strip_prefix('Q').is_some_and(|n| digits(n, 1))
                || w.strip_prefix("TM-R").is_some_and(|n| digits(n, 3))
        })
}

#[test]
fn visible_texts_have_no_internal_numbers() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for c in ["pvault-desktop", "pvault-ui", "pvault-picker"] {
        rust_files(&here.with_file_name(c).join("src"), &mut files);
    }
    let (mut seen, mut found) = (0, Vec::new());
    for f in &files {
        for (line, text) in literals(&std::fs::read_to_string(f).unwrap()) {
            seen += 1;
            if let Some(n) = internal_number(&text)
                && !RECORD_NAMES.contains(&text.as_str())
            {
                found.push(format!("{}:{line}: {n} in {text:?}", f.display()));
            }
        }
    }
    assert!(seen > 2_000, "only {seen} texts read: is the scan broken?");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_scan_reads_strings_and_nothing_else() {
    let src = "// \"D1\"\n/* \"D2\" */ let a = 'x'; let q = '\"'; let e = '\\''; fn f<'a>() {}\n\
               let s = \"see D3\"; let r = r#\"raw \"D4\"\"#; let t = \"a \\\" b\";\n\
               #[cfg(test)]\nmod tests {\n\"D5\"";
    let got = literals(src);
    assert_eq!(
        got,
        [
            (3, "see D3".to_owned()),
            (3, "raw \"D4\"".to_owned()),
            (3, "a \\\" b".to_owned())
        ]
    );
    assert_eq!(internal_number("see D3."), Some("D3"));
    assert_eq!(internal_number("(TM-R21)"), Some("TM-R21"));
    for fine in ["4D7", "RTX D", "MD5", "D1234", "QR", "Ed25519", "3D"] {
        assert_eq!(internal_number(fine), None, "{fine}");
    }
}
