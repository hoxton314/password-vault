//! Times in the system's local time zone ("Takes effect at `<local time>`", keyless banners), read by
//! [`pvault_native::localtime`].

/// `ms` (since the epoch) as `YYYY-MM-DD HH:MM` in the system's zone, with the offset
/// (`+01:00`), or `… UTC` when the zone can't be read.
pub fn local_date_ms(ms: i64) -> String {
    match pvault_native::localtime::utc_offset_at_ms(ms) {
        Some(offset) => format_with_offset(ms, offset),
        None => format!("{} UTC", crate::format::date_ms(ms)),
    }
}

/// `ms` shifted by `offset` seconds, with the offset written after it.
fn format_with_offset(ms: i64, offset: i64) -> String {
    let local = crate::format::date_ms(ms + offset * 1000);
    let sign = if offset < 0 { '-' } else { '+' };
    let a = offset.abs();
    format!("{local} {sign}{:02}:{:02}", a / 3600, a / 60 % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_are_written_after_the_time() {
        // 2025-11-15 10:00 UTC.
        let t = 1_763_200_800_000;
        assert_eq!(format_with_offset(t, 0), "2025-11-15 10:00 +00:00");
        assert_eq!(format_with_offset(t, 3600), "2025-11-15 11:00 +01:00");
        assert_eq!(
            format_with_offset(t, -(5 * 3600 + 1800)),
            "2025-11-15 04:30 -05:30"
        );
    }
}
