//! The owner's local midnight (`RotationQueue { day_start_ms }`, "rotated today").
//!
//! The desktop has no time-zone crate, so this reads the system's zone itself: the `TZif` file
//! (RFC 8536) named by `TZ` or `/etc/localtime`, its transitions, and the POSIX `TZ` string in its
//! footer for times after the last transition. Anything unreadable falls back to UTC (the day then
//! starts at UTC midnight: "rotated today" is a display count, nothing depends on it). Windows has
//! no `TZif` file: UTC there until the Windows build gives it the system's offset.

// Windows has no TZif file (local midnight falls back to UTC there), so the parser is unused.
#![cfg_attr(windows, allow(dead_code))]

/// Seconds in a day.
const DAY: i64 = 86_400;

/// The local midnight before `now_ms`, in ms since the epoch, given the zone's UTC offset (seconds
/// east of UTC) at any instant (seconds since the epoch). Pure; [`local_day_start_ms`] feeds it
/// the system's zone.
pub fn day_start_ms(now_ms: i64, offset_at: impl Fn(i64) -> i64) -> u64 {
    let now = now_ms.div_euclid(1000);
    let off = offset_at(now);
    let day = (now + off).div_euclid(DAY);
    let mut start = day * DAY - off;
    // A change of offset between midnight and now (DST at 02:00 or 03:00): midnight in the
    // offset that applied then.
    let off_then = offset_at(start);
    if off_then != off {
        let other = day * DAY - off_then;
        if offset_at(other) == off_then && other <= now {
            start = other;
        }
    }
    u64::try_from(start.max(0)).unwrap_or(0) * 1000
}

/// [`day_start_ms`] in the system's time zone.
pub fn local_day_start_ms(now_ms: i64) -> u64 {
    let zone = system_zone();
    day_start_ms(now_ms, |t| zone.as_ref().map_or(0, |z| z.offset_at(t)))
}

/// The local midnight before `now_ms` and the zone's offset from UTC then (ms), reading the
/// system's zone once (a screen's entry).
pub fn local_day(now_ms: i64) -> (u64, i64) {
    let zone = system_zone();
    let off = |t: i64| zone.as_ref().map_or(0, |z| z.offset_at(t));
    (
        day_start_ms(now_ms, off),
        off(now_ms.div_euclid(1000)) * 1000,
    )
}

/// The most a zone file may be: real `TZif` files are a few KiB.
const MAX_TZIF: u64 = 64 * 1024;

/// Reads a zone file: only a regular file of at most [`MAX_TZIF`] bytes (`TZ` may point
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

/// The year of a day since the epoch.
fn civil_year(days: i64) -> i64 {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    yoe + era * 400 + i64::from(m <= 2)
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

    const H: i64 = 3600;

    /// 2026-11-18 10:00 UTC.
    const NOV18_10UTC: i64 = 1_794_996_000_000;

    #[test]
    fn midnight_with_fixed_offsets() {
        assert_eq!(
            days_from_civil(2026, 11, 18) * DAY * 1000 + 10 * H * 1000,
            NOV18_10UTC
        );
        let utc_midnight = (days_from_civil(2026, 11, 18) * DAY * 1000) as u64;
        assert_eq!(day_start_ms(NOV18_10UTC, |_| 0), utc_midnight);
        // UTC+1: local midnight is 23:00 UTC the day before.
        assert_eq!(
            day_start_ms(NOV18_10UTC, |_| H),
            utc_midnight - (H as u64) * 1000
        );
        // UTC-5 at 03:00 UTC is still the 17th locally.
        let early = NOV18_10UTC - 7 * H * 1000;
        assert_eq!(
            day_start_ms(early, |_| -5 * H),
            utc_midnight - (19 * H as u64) * 1000
        );
        // Before the epoch: clamped.
        assert_eq!(day_start_ms(-5, |_| 0), 0);
    }

    #[test]
    fn midnight_on_a_dst_day() {
        // Warsaw, 2026-03-29: CET (+1) until 01:00 UTC, then CEST (+2). At 12:00 UTC the offset
        // is +2, but midnight was still in +1: 2026-03-28 23:00 UTC.
        let z = Zone::posix(Posix::parse("CET-1CEST,M3.5.0,M10.5.0/3").unwrap());
        let day = days_from_civil(2026, 3, 29);
        let noon = (day * DAY + 12 * H) * 1000;
        assert_eq!(z.offset_at(noon / 1000), 2 * H);
        assert_eq!(
            day_start_ms(noon, |t| z.offset_at(t)),
            ((day * DAY - H) * 1000) as u64
        );
    }

    #[test]
    fn posix_rules() {
        let z = Posix::parse("CET-1CEST,M3.5.0,M10.5.0/3").unwrap();
        let at = |y, m, d, h| days_from_civil(y, m, d) * DAY + h * H;
        assert_eq!(z.offset_at(at(2026, 1, 15, 12)), H);
        assert_eq!(z.offset_at(at(2026, 7, 1, 12)), 2 * H);
        // Last Sunday of March 2026 = the 29th, 01:00 UTC.
        assert_eq!(z.offset_at(at(2026, 3, 29, 0)), H);
        assert_eq!(z.offset_at(at(2026, 3, 29, 1)), 2 * H);
        // Last Sunday of October 2026 = the 25th, 01:00 UTC.
        assert_eq!(z.offset_at(at(2026, 10, 25, 0)), 2 * H);
        assert_eq!(z.offset_at(at(2026, 10, 25, 1)), H);
        // Southern hemisphere: DST across the new year.
        let s = Posix::parse("<+1030>-10:30<+11>-11,M10.1.0,M4.1.0").unwrap();
        assert_eq!(s.offset_at(at(2026, 1, 10, 0)), 11 * H);
        assert_eq!(s.offset_at(at(2026, 6, 10, 0)), 10 * H + 1800);
        assert_eq!(Posix::parse("UTC0").unwrap().offset_at(0), 0);
        assert_eq!(Posix::parse("EST5").unwrap().offset_at(0), -5 * H);
        assert_eq!(Posix::parse("<-03>3").unwrap().offset_at(0), -3 * H);
        assert!(Posix::parse("X1").is_none());
        assert!(Posix::parse("CET-1CEST,M13.5.0,M10.5.0").is_none());
        assert_eq!(
            rule_day(Rule::Julian1(60), 2024),
            days_from_civil(2024, 3, 1)
        );
        assert_eq!(
            rule_day(Rule::Julian0(59), 2024),
            days_from_civil(2024, 2, 29)
        );
    }

    /// A synthetic v2 TZif: one transition into +2, then the footer rule.
    fn tzif() -> Vec<u8> {
        fn header(b: &mut Vec<u8>, timecnt: u32, typecnt: u32, charcnt: u32) {
            b.extend_from_slice(b"TZif2");
            b.extend_from_slice(&[0; 15]);
            for n in [0, 0, 0, timecnt, typecnt, charcnt] {
                b.extend_from_slice(&n.to_be_bytes());
            }
        }
        let mut b = Vec::new();
        // v1 block: one transition at 1000, two types.
        header(&mut b, 1, 2, 4);
        b.extend_from_slice(&1000_i32.to_be_bytes());
        b.push(1);
        b.extend_from_slice(&3600_i32.to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&7200_i32.to_be_bytes());
        b.extend_from_slice(&[1, 0]);
        b.extend_from_slice(b"AB\0\0");
        // v2 block, same data with 64-bit times.
        header(&mut b, 1, 2, 4);
        b.extend_from_slice(&1000_i64.to_be_bytes());
        b.push(1);
        b.extend_from_slice(&3600_i32.to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&7200_i32.to_be_bytes());
        b.extend_from_slice(&[1, 0]);
        b.extend_from_slice(b"AB\0\0");
        b.extend_from_slice(b"\nCET-1CEST,M3.5.0,M10.5.0/3\n");
        b
    }

    #[test]
    fn zone_files_must_be_small_regular_files() {
        let d = tempfile::tempdir().unwrap();
        assert!(read_zone_file(d.path()).is_none(), "a directory");
        assert!(read_zone_file(&d.path().join("missing")).is_none());
        #[cfg(unix)]
        assert!(
            read_zone_file(std::path::Path::new("/dev/zero")).is_none(),
            "a device: not read"
        );
        let big = d.path().join("big");
        std::fs::write(&big, vec![0u8; (MAX_TZIF + 1) as usize]).unwrap();
        assert!(read_zone_file(&big).is_none(), "too big");
        let ok = d.path().join("ok");
        std::fs::write(&ok, tzif()).unwrap();
        let b = read_zone_file(&ok).unwrap();
        assert!(Zone::from_tzif(&b).is_some());
        // A FIFO is refused without blocking.
        #[cfg(unix)]
        {
            let fifo = d.path().join("fifo");
            if std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .is_ok_and(|s| s.success())
            {
                assert!(read_zone_file(&fifo).is_none());
            }
        }
    }

    #[test]
    fn tzif_files() {
        let z = Zone::from_tzif(&tzif()).unwrap();
        assert_eq!(z.offset_at(0), 3600, "before the first transition");
        // After the last transition the footer decides: January is +1.
        let jan = days_from_civil(2026, 1, 15) * DAY;
        assert_eq!(z.offset_at(jan), 3600);
        let jul = days_from_civil(2026, 7, 15) * DAY;
        assert_eq!(z.offset_at(jul), 7200);
        assert!(Zone::from_tzif(b"nope").is_none());
        let mut cut = tzif();
        cut.truncate(60);
        assert!(Zone::from_tzif(&cut).is_none());
        // The system's zone, whatever it is, gives a midnight within a day before now.
        let start = local_day_start_ms(NOV18_10UTC);
        assert!(start <= NOV18_10UTC as u64 + 14 * 3_600_000);
        assert!(start + 86_400_000 + 14 * 3_600_000 > NOV18_10UTC as u64);
    }
}
