//! What the window adds to `pvault-ui`: the [`Toast`] type screens send through
//! `Effect::Notify` (drawn by the shell with `pvault_ui::widget::toast`), and date / duration
//! formatting. Everything else a screen draws comes from `pvault_ui` directly.

use iced::Element;
use pvault_ui::Tone;
use pvault_ui::widget as ui;

/// A short message at the bottom right of the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    /// Tone.
    pub tone: Tone,
    /// Text (never a secret).
    pub text: String,
}

impl Toast {
    /// Information.
    pub fn info(text: impl Into<String>) -> Self {
        Self {
            tone: Tone::Info,
            text: text.into(),
        }
    }

    /// Done.
    pub fn safe(text: impl Into<String>) -> Self {
        Self {
            tone: Tone::Safe,
            text: text.into(),
        }
    }

    /// Failed.
    pub fn danger(text: impl Into<String>) -> Self {
        Self {
            tone: Tone::Danger,
            text: text.into(),
        }
    }
}

/// A toast in the bottom-right stack: e1, 40 px, the tone's glyph and the text.
pub fn toast_view<'a, M: 'a>(t: &'a Toast) -> Element<'a, M> {
    ui::toast(Some(t.tone), t.text.as_str(), None)
}

// --- formatting ---------------------------------------------------------------------------------

/// `ms` since the epoch as `YYYY-MM-DD HH:MM UTC`. (No tz database: UTC, labelled.)
pub fn fmt_time(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        sod / 3600,
        (sod % 3600) / 60
    )
}

/// A duration as `2 d 3 h`, `5 h 10 min`, `4 min 05 s` or `12 s`.
pub fn fmt_duration(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86_400,
        (secs % 86_400) / 3600,
        (secs % 3600) / 60,
        secs % 60,
    );
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else if m > 0 {
        format!("{m} min {s:02} s")
    } else {
        format!("{s} s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_formatting() {
        assert_eq!(fmt_time(0), "1970-01-01 00:00 UTC");
        // 2026-11-15 12:34:56 UTC
        assert_eq!(fmt_time(1_794_746_096_000), "2026-11-15 12:34 UTC");
        assert_eq!(fmt_duration(59), "59 s");
        assert_eq!(fmt_duration(65), "1 min 05 s");
        assert_eq!(fmt_duration(3 * 3600 + 120), "3 h 2 min");
        assert_eq!(fmt_duration(2 * 86_400 + 3600), "2 d 1 h");
    }
}
