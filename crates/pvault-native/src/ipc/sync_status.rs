//! Whether this device's sync works ([`SessionStatus::sync`](super::SessionStatus::sync), D123), and
//! the one line every UI shows when it doesn't.

use serde::{Deserialize, Serialize};

/// How the sync of the unlocked vault is doing. Times are wall-clock ms since the epoch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatus {
    /// When the last sync finished.
    #[serde(default)]
    pub last_ok_ms: Option<u64>,
    /// Since when syncs fail (the first failure after the last good one); `None` while they work.
    #[serde(default)]
    pub failing_since_ms: Option<u64>,
    /// Why, as of the last attempt; `None` while syncs work.
    #[serde(default)]
    pub reason: Option<SyncProblem>,
}

/// Why a sync failed ([`SyncStatus::reason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncProblem {
    /// No answer: no connection, or the server is off or hangs.
    Unreachable,
    /// The server doesn't accept this device's session, and signing in again needs the owner.
    Session,
    /// The server's data doesn't match what this device saw before (a suspected fork).
    Fork,
    /// The server was restored from a backup; the owner must confirm it (api.md §4.16).
    RestorePending,
    /// The server answered, with an error.
    Refused,
    /// A reason from a newer daemon.
    #[serde(other)]
    Unknown,
}

impl SyncProblem {
    /// The reason in plain words, for after a colon.
    pub fn text(self) -> &'static str {
        match self {
            Self::Unreachable => "the server can't be reached",
            Self::Session => "lock and unlock to sign in again",
            Self::Fork => "the server's data doesn't match what this computer saw before",
            Self::RestorePending => {
                "the server was restored from a backup, open the app to confirm"
            }
            Self::Refused | Self::Unknown => "the server answered with an error",
        }
    }
}

impl SyncStatus {
    /// The line for the owner while syncs fail, `None` while they work: "Not syncing since 14:05:
    /// the server can't be reached". The time is local ([`crate::localtime`]).
    pub fn problem_line(&self, now_ms: u64) -> Option<String> {
        let ms = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        let since = ms(self.failing_since_ms?);
        let why = self.reason.unwrap_or(SyncProblem::Unknown).text();
        let at = crate::localtime::short_time(since, ms(now_ms));
        Some(format!("Not syncing since {at}: {why}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::SessionStatus;

    #[test]
    fn the_line_says_since_when_and_why() {
        let mut s = SyncStatus {
            last_ok_ms: Some(1),
            ..Default::default()
        };
        assert_eq!(s.problem_line(2), None);
        s.failing_since_ms = Some(1_763_200_800_000);
        s.reason = Some(SyncProblem::Unreachable);
        let line = s.problem_line(1_763_200_860_000).unwrap();
        assert!(line.starts_with("Not syncing since "), "{line}");
        assert!(line.ends_with(": the server can't be reached"), "{line}");
        s.reason = Some(SyncProblem::Session);
        let line = s.problem_line(1_763_200_860_000).unwrap();
        assert!(
            line.ends_with(": lock and unlock to sign in again"),
            "{line}"
        );
    }

    /// Additive both ways: an older peer's status has no field, a newer daemon's reason is read.
    #[test]
    fn additive() {
        #[derive(Serialize)]
        struct Older {
            state: crate::ipc::SessionState,
        }
        let mut b = Vec::new();
        ciborium::into_writer(
            &Older {
                state: crate::ipc::SessionState::Unlocked,
            },
            &mut b,
        )
        .unwrap();
        let s: SessionStatus = ciborium::from_reader(b.as_slice()).unwrap();
        assert_eq!(s.sync, None);

        #[derive(Serialize)]
        struct Newer {
            failing_since_ms: u64,
            reason: &'static str,
        }
        let mut b = Vec::new();
        ciborium::into_writer(
            &Newer {
                failing_since_ms: 5,
                reason: "something_new",
            },
            &mut b,
        )
        .unwrap();
        let s: SyncStatus = ciborium::from_reader(b.as_slice()).unwrap();
        assert_eq!(s.reason, Some(SyncProblem::Unknown));
        assert_eq!(s.failing_since_ms, Some(5));
        let mut b = Vec::new();
        ciborium::into_writer(&SyncProblem::RestorePending, &mut b).unwrap();
        let name: String = ciborium::from_reader(b.as_slice()).unwrap();
        assert_eq!(name, "restore_pending");
    }
}
