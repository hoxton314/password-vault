//! The system's local time zone, for times shown to the owner ("Not syncing since 14:05").
//!
//! No time-zone crate: this reads the system's zone itself, the `TZif` file (RFC 8536) named by
//! `TZ` or `/etc/localtime`, its transitions, and the POSIX `TZ` string in its footer for times
//! after the last transition. Anything unreadable falls back to UTC, and the text then says "UTC".
//! Windows has no `TZif` file: UTC there.

// Windows has no TZif file (times are shown in UTC there), so the parser is unused.
#![cfg_attr(windows, allow(dead_code))]

/// Seconds in a day.
const DAY: i64 = 86_400;

/// The offset of the system's zone at `ms` (since the epoch), in seconds east of UTC; `None` when
/// the zone can't be read.
pub fn utc_offset_at_ms(ms: i64) -> Option<i64> {
    Some(system_zone()?.offset_at(ms.div_euclid(1000)))
}

/// `ms` (since the epoch) as a short local time for a sentence: `14:05` if `now_ms` is on the same
/// day, else with the date in front (`2026-12-22 14:05`); followed by ` UTC` when the system's zone
/// can't be read.
pub fn short_time(ms: i64, now_ms: i64) -> String {
    match (utc_offset_at_ms(ms), utc_offset_at_ms(now_ms)) {
        (Some(at), Some(now)) => short_time_in(ms, at, now_ms, now),
        _ => format!("{} UTC", short_time_in(ms, 0, now_ms, 0)),
    }
}

/// [`short_time`] with the offsets (seconds east of UTC) at both times.
fn short_time_in(ms: i64, offset: i64, now_ms: i64, now_offset: i64) -> String {
    let at = ms.div_euclid(1000) + offset;
    let minutes = at.rem_euclid(DAY) / 60;
    let clock = format!("{:02}:{:02}", minutes / 60, minutes % 60);
    let day = at.div_euclid(DAY);
    if day == (now_ms.div_euclid(1000) + now_offset).div_euclid(DAY) {
        return clock;
    }
    let (y, m, d) = civil_from_days(day);
    format!("{y:04}-{m:02}-{d:02} {clock}")
}

/// The most a zone file may be: real `TZif` files are a few KiB.
const MAX_TZIF: u64 = 64 * 1024;

/// Reads a zone file: only a regular file of at most `MAX_TZIF` bytes (`TZ` may point
/// anywhere: `/dev/zero` must not allocate without bound, a FIFO must not block). Anything else
/// is "no zone".
pub fn read_zone_file(path: &std::path::Path) -> Option<Vec<u8>> {
    use std::io::Read;
    // Checked before opening: opening a FIFO for reading blocks until a writer comes.
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let f = std::fs::File::open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut b = Vec::new();
    f.take(MAX_TZIF + 1).read_to_end(&mut b).ok()?;
    (b.len() as u64 <= MAX_TZIF).then_some(b)
}

/// The system's zone, if it can be read.
#[cfg(unix)]
fn system_zone() -> Option<Zone> {
    let tz = std::env::var("TZ").ok().filter(|v| !v.is_empty());
    match tz {
        None => Zone::from_tzif(&read_zone_file(std::path::Path::new("/etc/localtime"))?),
        Some(v) => {
            let name = v.strip_prefix(':').unwrap_or(&v);
            let path = if name.starts_with('/') {
                Some(std::path::PathBuf::from(name))
            } else if !name.split('/').any(|c| c == ".." || c.is_empty()) {
                Some(std::path::Path::new("/usr/share/zoneinfo").join(name))
            } else {
                None
            };
            path.and_then(|p| read_zone_file(&p))
                .and_then(|b| Zone::from_tzif(&b))
                .or_else(|| Posix::parse(name).map(Zone::posix))
        }
    }
}

#[cfg(not(unix))]
fn system_zone() -> Option<Zone> {
    None
}

/// A zone: transitions with their offsets, the offset before the first, and the rule after the
/// last.
#[derive(Debug, Clone, PartialEq)]
pub struct Zone {
    /// `(transition time, offset from then on)`, ascending.
    transitions: Vec<(i64, i64)>,
    /// Before the first transition.
    initial: i64,
    /// After the last transition (the footer).
    rule: Option<Posix>,
}

impl Zone {
    fn posix(p: Posix) -> Self {
        Self {
            transitions: Vec::new(),
            initial: p.std_off,
            rule: Some(p),
        }
    }

    /// Parses a `TZif` file (versions 1–4; the 64-bit block when there is one).
    pub fn from_tzif(b: &[u8]) -> Option<Self> {
        let h1 = Header::read(b, 0)?;
        let mut at = 44 + h1.block_len(4);
        let (h, start, wide) = if h1.version >= b'2' {
            let h2 = Header::read(b, at)?;
            let s = at + 44;
            at = s + h2.block_len(8);
            (h2, s, true)
        } else {
            (h1, 44, false)
        };
        let tsize = if wide { 8 } else { 4 };
        let times = start;
        let idx = times + h.timecnt * tsize;
        let types = idx + h.timecnt;
        if types + h.typecnt * 6 > b.len() || h.typecnt == 0 {
            return None;
        }
        let off_of = |i: usize| -> Option<i64> {
            let o = types + i * 6;
            Some(i64::from(i32::from_be_bytes(
                b.get(o..o + 4)?.try_into().ok()?,
            )))
        };
        let mut transitions = Vec::with_capacity(h.timecnt);
        for i in 0..h.timecnt {
            let p = times + i * tsize;
            let t = if wide {
                i64::from_be_bytes(b.get(p..p + 8)?.try_into().ok()?)
            } else {
                i64::from(i32::from_be_bytes(b.get(p..p + 4)?.try_into().ok()?))
            };
            let ti = usize::from(*b.get(idx + i)?);
            if ti >= h.typecnt {
                return None;
            }
            transitions.push((t, off_of(ti)?));
        }
        let rule = if wide {
            footer(b.get(at..)?).and_then(Posix::parse)
        } else {
            None
        };
        Some(Self {
            transitions,
            initial: off_of(0)?,
            rule,
        })
    }

    /// The offset (seconds east of UTC) at `t` (seconds since the epoch).
    pub fn offset_at(&self, t: i64) -> i64 {
        match self.transitions.last() {
            None => self.rule.as_ref().map_or(self.initial, |r| r.offset_at(t)),
            Some(&(last, off)) if t >= last => self.rule.as_ref().map_or(off, |r| r.offset_at(t)),
            Some(_) => {
                let i = self.transitions.partition_point(|(x, _)| *x <= t);
                if i == 0 {
                    self.initial
                } else {
                    self.transitions[i - 1].1
                }
            }
        }
    }
}

struct Header {
    version: u8,
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

impl Header {
    fn read(b: &[u8], at: usize) -> Option<Self> {
        let h = b.get(at..at + 44)?;
        if &h[..4] != b"TZif" {
            return None;
        }
        let n = |i: usize| -> Option<usize> {
            let o = 20 + i * 4;
            usize::try_from(u32::from_be_bytes(h[o..o + 4].try_into().ok()?)).ok()
        };
        Some(Self {
            version: h[4],
            isutcnt: n(0)?,
            isstdcnt: n(1)?,
            leapcnt: n(2)?,
            timecnt: n(3)?,
            typecnt: n(4)?,
            charcnt: n(5)?,
        })
    }

    /// The data block's length with `tsize`-byte times.
    fn block_len(&self, tsize: usize) -> usize {
        self.timecnt * (tsize + 1)
            + self.typecnt * 6
            + self.charcnt
            + self.leapcnt * (tsize + 4)
            + self.isstdcnt
            + self.isutcnt
    }
}

/// The footer's TZ string (`\n…\n`).
fn footer(b: &[u8]) -> Option<&str> {
    let b = b.strip_prefix(b"\n")?;
    let end = b.iter().position(|c| *c == b'\n')?;
    std::str::from_utf8(&b[..end])
        .ok()
        .filter(|s| !s.is_empty())
}

/// A POSIX TZ string (`CET-1CEST,M3.5.0,M10.5.0/3`).
#[derive(Debug, Clone, PartialEq)]
struct Posix {
    std_off: i64,
    dst: Option<Dst>,
}

#[derive(Debug, Clone, PartialEq)]
struct Dst {
    off: i64,
    start: (Rule, i64),
    end: (Rule, i64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Rule {
    /// `Jn`: day 1–365, Feb 29 never counted.
    Julian1(i64),
    /// `n`: day 0–365, Feb 29 counted.
    Julian0(i64),
    /// `Mm.w.d`: day `d` (0 = Sunday) of week `w` (5 = last) of month `m`.
    Month(i64, i64, i64),
}

impl Posix {
    fn parse(s: &str) -> Option<Self> {
        let mut p = Cursor(s.as_bytes());
        p.name()?;
        let std_off = -p.offset()?;
        if p.0.is_empty() {
            return Some(Self { std_off, dst: None });
        }
        p.name()?;
        let off = if p.0.first().is_some_and(|c| *c != b',') {
            -p.offset()?
        } else {
            std_off + 3600
        };
        // No rule: the US default, as glibc does without a `posixrules` file.
        let (start, end) = if p.0.is_empty() {
            ((Rule::Month(3, 2, 0), 7200), (Rule::Month(11, 1, 0), 7200))
        } else {
            p.eat(b',')?;
            let start = p.rule()?;
            p.eat(b',')?;
            let end = p.rule()?;
            (start, end)
        };
        if !p.0.is_empty() {
            return None;
        }
        Some(Self {
            std_off,
            dst: Some(Dst { off, start, end }),
        })
    }

    fn offset_at(&self, t: i64) -> i64 {
        let Some(d) = &self.dst else {
            return self.std_off;
        };
        let year = civil_year((t + self.std_off).div_euclid(DAY));
        let begins = rule_day(d.start.0, year) * DAY + d.start.1 - self.std_off;
        let ends = rule_day(d.end.0, year) * DAY + d.end.1 - d.off;
        let in_dst = if begins < ends {
            t >= begins && t < ends
        } else {
            !(t >= ends && t < begins)
        };
        if in_dst { d.off } else { self.std_off }
    }
}

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn eat(&mut self, c: u8) -> Option<()> {
        let (first, rest) = self.0.split_first()?;
        (*first == c).then(|| self.0 = rest)
    }

    fn name(&mut self) -> Option<()> {
        if self.eat(b'<').is_some() {
            let end = self.0.iter().position(|c| *c == b'>')?;
            self.0 = &self.0[end + 1..];
            return Some(());
        }
        let n = self
            .0
            .iter()
            .take_while(|c| c.is_ascii_alphabetic())
            .count();
        (n >= 3).then(|| self.0 = &self.0[n..])
    }

    fn number(&mut self) -> Option<i64> {
        let n = self.0.iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 || n > 6 {
            return None;
        }
        let v = std::str::from_utf8(&self.0[..n]).ok()?.parse().ok()?;
        self.0 = &self.0[n..];
        Some(v)
    }

    /// `[+-]hh[:mm[:ss]]` in seconds.
    fn offset(&mut self) -> Option<i64> {
        let sign = if self.eat(b'-').is_some() {
            -1
        } else {
            let _ = self.eat(b'+');
            1
        };
        let mut v = self.number()? * 3600;
        if self.eat(b':').is_some() {
            v += self.number()? * 60;
            if self.eat(b':').is_some() {
                v += self.number()?;
            }
        }
        Some(sign * v)
    }

    fn rule(&mut self) -> Option<(Rule, i64)> {
        let r = if self.eat(b'J').is_some() {
            Rule::Julian1(self.number()?)
        } else if self.eat(b'M').is_some() {
            let m = self.number()?;
            self.eat(b'.')?;
            let w = self.number()?;
            self.eat(b'.')?;
            let d = self.number()?;
            if !(1..=12).contains(&m) || !(1..=5).contains(&w) || d > 6 {
                return None;
            }
            Rule::Month(m, w, d)
        } else {
            Rule::Julian0(self.number()?)
        };
        let time = if self.eat(b'/').is_some() {
            self.offset()?
        } else {
            7200
        };
        Some((r, time))
    }
}

/// Days since the epoch of a civil date (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day since the epoch (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let d = doy - (153 * mp + 2) / 5 + 1;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The year of a day since the epoch.
fn civil_year(days: i64) -> i64 {
    civil_from_days(days).0
}

fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// The day (since the epoch) a rule falls on in `year`.
fn rule_day(r: Rule, year: i64) -> i64 {
    let jan1 = days_from_civil(year, 1, 1);
    match r {
        Rule::Julian0(n) => jan1 + n,
        Rule::Julian1(n) => jan1 + n - 1 + i64::from(leap(year) && n >= 60),
        Rule::Month(m, w, d) => {
            let first = days_from_civil(year, m, 1);
            // 1970-01-01 was a Thursday (4).
            let wd_first = (first + 4).rem_euclid(7);
            let mut day = first + (d - wd_first).rem_euclid(7) + (w - 1) * 7;
            let next = if m == 12 {
                days_from_civil(year + 1, 1, 1)
            } else {
                days_from_civil(year, m + 1, 1)
            };
            while day >= next {
                day -= 7;
            }
            day
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2025-11-15 10:00 UTC.
    const T: i64 = 1_763_200_800_000;

    #[test]
    fn a_time_today_has_no_date() {
        assert_eq!(
            days_from_civil(2025, 11, 15) * DAY * 1000 + 10 * 3_600_000,
            T
        );
        let h = 3_600_000;
        assert_eq!(short_time_in(T, 0, T + 2 * h, 0), "10:00");
        assert_eq!(short_time_in(T, 3600, T + 2 * h, 3600), "11:00");
        // 13 hours later it is still the 15th in UTC, and the 16th an hour further east.
        assert_eq!(short_time_in(T, 0, T + 13 * h, 0), "10:00");
        assert_eq!(short_time_in(T, 3600, T + 13 * h, 3600), "2025-11-15 11:00");
        // West of UTC the day of the time itself moves too.
        let early = T - 9 * h;
        assert_eq!(short_time_in(early, -7200, T, -7200), "2025-11-14 23:00");
    }

    #[test]
    fn civil_dates_round_trip() {
        for (y, m, d) in [(1970, 1, 1), (2024, 2, 29), (2026, 12, 23), (2000, 3, 1)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
    }

    #[test]
    fn posix_rule_without_a_file() {
        let z = Zone::posix(Posix::parse("CET-1CEST,M3.5.0,M10.5.0/3").unwrap());
        // 2025-07-01 12:00 UTC: summer time.
        assert_eq!(z.offset_at(1_751_371_200), 7200);
        // 2025-11-15 10:00 UTC: winter time.
        assert_eq!(z.offset_at(1_763_200_800), 3600);
    }
}
