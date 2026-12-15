//! Small helpers for human output.

use std::fmt::Write as _;

/// "1d 2h", "14m 3s", "45s".
pub fn duration(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// Milliseconds since the epoch as `YYYY-MM-DD HH:MM` UTC.
pub fn date_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        rem / 60 % 60
    )
}

// Howard Hinnant's days → civil date.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Left-aligned columns, two spaces apart; the last column isn't padded.
pub fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let cols = header.len();
    let mut width: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate().take(cols) {
            width[i] = width[i].max(c.chars().count());
        }
    }
    let mut out = String::new();
    let mut line = |cells: &mut dyn Iterator<Item = &str>| {
        let mut l = String::new();
        for (i, c) in cells.enumerate() {
            if i + 1 < cols {
                let _ = write!(l, "{c:<w$}  ", w = width[i]);
            } else {
                l.push_str(c);
            }
        }
        out.push_str(l.trim_end());
        out.push('\n');
    };
    line(&mut header.iter().copied());
    for r in rows {
        line(&mut r.iter().map(String::as_str));
    }
    out
}

/// Strips control, bidi and format characters from text that came from the vault or the server
/// before it goes to a terminal (a title must not move the cursor, set the window title, or reorder
/// what is shown; P3B-14). The shared rule: [`pvault_native::ipc::text::clean`].
pub fn clean(s: &str) -> String {
    pvault_native::ipc::text::clean(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration(45), "45s");
        assert_eq!(duration(843), "14m 3s");
        assert_eq!(duration(3 * 3600 + 60), "3h 1m");
        assert_eq!(duration(14 * 86_400 + 7200), "14d 2h");
    }

    #[test]
    fn dates() {
        assert_eq!(date_ms(0), "1970-01-01 00:00");
        assert_eq!(date_ms(1_763_200_800_000), "2025-11-15 10:00");
        assert_eq!(date_ms(951_782_400_000), "2000-02-29 00:00");
    }

    #[test]
    fn tables_and_cleaning() {
        let t = table(
            &["A", "B"],
            &[vec!["xx".into(), "y".into()], vec!["z".into(), "".into()]],
        );
        assert_eq!(t, "A   B\nxx  y\nz\n");
        assert_eq!(clean("a\x1b]0;x\x07b\n"), "a]0;xb ");
        assert_eq!(clean("a\u{202e}b\u{2066}c"), "abc");
    }
}
