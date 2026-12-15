//! Who is on the other end of a connection: pid → executable, command line and parent, read
//! from `/proc` when the connection is accepted. Advisory only (DC-19): a same-uid process can
//! fake all of it, so the approval factor, not this, is the boundary (TM-R40).

use super::text::clean;

/// The requesting process, as far as `/proc` tells.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientInfo {
    /// Peer pid from `SO_PEERCRED`.
    pub pid: Option<i32>,
    /// `/proc/<pid>/exe`.
    pub exe: Option<String>,
    /// `/proc/<pid>/cmdline`, arguments joined by spaces, cleaned and shortened.
    pub cmdline: Option<String>,
    /// The parent's pid and executable (e.g. `git` running `ssh`).
    pub parent: Option<(i32, Option<String>)>,
}

const CMDLINE_MAX: usize = 160;

impl ClientInfo {
    /// Reads `/proc` for `pid`. Missing pieces stay `None`.
    pub fn from_pid(pid: Option<i32>) -> Self {
        let Some(pid) = pid.filter(|p| *p > 0) else {
            return Self::default();
        };
        let parent = parent_pid(pid).map(|pp| (pp, exe(pp)));
        Self {
            pid: Some(pid),
            exe: exe(pid),
            cmdline: cmdline(pid),
            parent,
        }
    }

    /// One line for a prompt, e.g. `/usr/bin/ssh (pid 42: ssh git@host) from /usr/bin/git (pid 41)`.
    pub fn describe(&self) -> String {
        let Some(pid) = self.pid else {
            return "unknown process".into();
        };
        let mut s = self
            .exe
            .clone()
            .unwrap_or_else(|| "unknown executable".into());
        match &self.cmdline {
            Some(c) => s.push_str(&format!(" (pid {pid}: {c})")),
            None => s.push_str(&format!(" (pid {pid})")),
        }
        if let Some((pp, pexe)) = &self.parent {
            s.push_str(&format!(
                " from {} (pid {pp})",
                pexe.as_deref().unwrap_or("unknown executable")
            ));
        }
        s
    }
}

fn exe(pid: i32) -> Option<String> {
    let p = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    Some(clean(&p.to_string_lossy(), 200))
}

fn cmdline(pid: i32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let joined = raw
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(" ");
    (!joined.is_empty()).then(|| clean(&joined, CMDLINE_MAX))
}

fn parent_pid(pid: i32) -> Option<i32> {
    // Field 4 of /proc/<pid>/stat, after the parenthesised comm (which may hold spaces or ')').
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_own_process() {
        let me = ClientInfo::from_pid(Some(std::process::id() as i32));
        assert!(me.exe.is_some());
        assert!(me.cmdline.is_some());
        assert!(me.parent.is_some());
        assert!(me.describe().contains("pid"));
        assert_eq!(ClientInfo::from_pid(None).describe(), "unknown process");
    }
}
