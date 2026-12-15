//! The session state machine and the D22 lock policy (TM-R19). Pure: every method takes `now` (ms of
//! `CLOCK_BOOTTIME`, which keeps counting through suspend), so tests drive it with plain numbers.
//!
//! ```text
//!   NoAccount ──account_created──▶ Unlocked
//!   LockedPendingMp ──begin_unlock(MP)──▶ Unlocking ──finish Ok──▶ Unlocked
//!   Locked ──begin_unlock(MP or PIN)──▶ Unlocking ──finish Err──▶ (back where it came from)
//!   Unlocked ──lock(any reason) / idle / MP age──▶ Locked or LockedPendingMp
//! ```
//!
//! - After a restart the daemon starts in `LockedPendingMp`: only the MP unlocks (D22), unless this
//!   device holds a quick-unlock record valid for this boot (crypto §8.3: same `boot_id`, before
//!   `not_after`; OPEN-9: D22's "restart" is a device reboot). Then it starts `Locked` with the MP age
//!   the record carries ([`Session::resume_quick_unlock`]), so a daemon restart costs no MP and
//!   doesn't reset the "MP due" countdown.
//! - A lock goes to `Locked` (PIN allowed) if quick unlock is enrolled and the MP was typed less than
//!   `mp_max_age` ago; otherwise to `LockedPendingMp`.
//! - Locking drops the unlocked vault material `V` (core's session; its key types wipe on drop), so
//!   "lock" and "zeroize" are one step.
//! - A lock while an unlock is running (suspend mid-Argon2) wins: the unlock's result is dropped
//!   when it arrives.

use pvault_native::config::LockPolicy;
use pvault_native::ipc::{ErrorCode, IpcError, LockReason, SessionState, SessionStatus};

/// Boottime ms as a signed instant (a D64 MP entry can be before this boot).
fn ms(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

/// How an unlock is attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMethod {
    /// The master password.
    MasterPassword,
    /// TPM + PIN quick unlock (crypto §8.3).
    QuickUnlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    NoAccount,
    LockedPendingMp,
    Locked,
    Unlocking {
        method: UnlockMethod,
        ticket: u64,
        from_pending_mp: bool,
    },
    Unlocked,
}

/// Proof that this caller started the running unlock.
#[derive(Debug)]
pub struct UnlockTicket {
    id: u64,
}

/// The session. `V` = the unlocked vault material (wiped on drop).
pub struct Session<V> {
    policy: LockPolicy,
    /// The live install policy's ceilings over `policy` (IP-4): [`Session::policy`] is clamped.
    live: crate::live_policy::LivePolicy,
    phase: Phase,
    vault: Option<V>,
    username: Option<String>,
    quick_unlock_enrolled: bool,
    /// Quick unlock is turned on on this device (persisted flag; the record may be missing).
    quick_unlock_flag: bool,
    /// D64: its record survives restarts.
    quick_survives_restart: bool,
    /// D64: the record that survives restarts is sealed.
    quick_restart_record: bool,
    /// When the MP was last typed (boottime ms). `None` after a restart. Signed: a D64 record's MP
    /// entry may be before this boot (owner bug 2026-11-18).
    mp_entered_at: Option<i64>,
    /// An MP login now leaves the PIN record usable (`Backend::quick_record_outlives_mp_login`).
    quick_record_outlives_mp: bool,
    last_activity: u64,
    generation: u64,
    restore_pending: bool,
}

impl<V> std::fmt::Debug for Session<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("phase", &self.phase)
            .field("unlocked", &self.vault.is_some())
            .finish_non_exhaustive()
    }
}

impl<V> Session<V> {
    /// A fresh session after (re)start: `LockedPendingMp` if this device has an account, else
    /// `NoAccount`.
    pub fn new(policy: LockPolicy, has_account: bool, quick_unlock_enrolled: bool) -> Self {
        Self {
            policy,
            live: crate::live_policy::LivePolicy::default(),
            phase: if has_account {
                Phase::LockedPendingMp
            } else {
                Phase::NoAccount
            },
            vault: None,
            username: None,
            quick_unlock_enrolled,
            quick_unlock_flag: false,
            quick_survives_restart: false,
            quick_restart_record: false,
            mp_entered_at: None,
            quick_record_outlives_mp: quick_unlock_enrolled,
            last_activity: 0,
            generation: 0,
            restore_pending: false,
        }
    }

    /// The current policy.
    pub fn policy(&self) -> LockPolicy {
        self.live.clamp(self.policy)
    }

    /// The live install policy (IP-4): its ceilings apply from the next tick.
    pub fn set_live(&mut self, live: crate::live_policy::LivePolicy) {
        self.live = live;
    }

    /// Changes the policy (takes effect at the next tick).
    pub fn set_policy(&mut self, policy: LockPolicy) {
        self.policy = policy;
    }

    /// Records whether quick unlock is set up on this device.
    pub fn set_quick_unlock_enrolled(&mut self, enrolled: bool) {
        self.quick_unlock_enrolled = enrolled;
    }

    /// Records whether a master-password login now leaves the PIN record usable (else an MP unlock
    /// also asks for the PIN, [`SessionStatus::quick_unlock_pin_wanted`]).
    pub fn set_quick_record_outlives_mp(&mut self, outlives: bool) {
        self.quick_record_outlives_mp = outlives;
    }

    /// D64: records whether quick unlock survives restarts on this device.
    pub fn set_quick_survives_restart(&mut self, on: bool) {
        self.quick_survives_restart = on;
    }

    /// D64: whether the record that survives restarts is sealed now.
    pub fn set_quick_restart_record(&mut self, sealed: bool) {
        self.quick_restart_record = sealed;
    }

    /// Records whether quick unlock is turned on on this device (the persisted flag).
    pub fn set_quick_unlock_flag(&mut self, on: bool) {
        self.quick_unlock_flag = on;
    }

    /// Sets the username shown in the status.
    pub fn set_username(&mut self, username: Option<String>) {
        self.username = username;
    }

    /// Sets the restore-pending flag shown in the status.
    pub fn set_restore_pending(&mut self, pending: bool) {
        self.restore_pending = pending;
    }

    /// At daemon start: this device holds a quick-unlock record valid for this boot, sealed after an
    /// MP entry `mp_age_ms` ago (wall clock). A session still waiting for the MP becomes `Locked` (PIN
    /// allowed) with that MP age, unless the age is past the policy's limit, quick unlock isn't
    /// enrolled, or a restore is pending (all of which keep the MP required). For a record bound to
    /// this boot, an age longer than this boot has lasted is inconsistent and keeps the MP required
    /// too; a D64 record that survives restarts (`survives_restart`) was sealed in an earlier boot,
    /// so its MP entry is before this boot's start (owner bug 2026-11-18: that check sent every
    /// reboot to `LockedPendingMp`).
    pub fn resume_quick_unlock(&mut self, mp_age_ms: u64, now: u64, survives_restart: bool) {
        if self.phase != Phase::LockedPendingMp
            || !self.quick_unlock_enrolled
            || self.restore_pending
            || (mp_age_ms > now && !survives_restart)
        {
            return;
        }
        self.mp_entered_at = Some(ms(now).saturating_sub(ms(mp_age_ms)));
        self.phase = self.locked_phase(now);
        if self.phase == Phase::LockedPendingMp {
            self.mp_entered_at = None;
        }
    }

    fn mp_expired(&self, now: u64) -> bool {
        self.mp_entered_at
            .is_none_or(|t| ms(now).saturating_sub(t) >= ms(self.policy().mp_max_age_ms()))
    }

    fn locked_phase(&self, now: u64) -> Phase {
        if self.quick_unlock_enrolled && !self.mp_expired(now) {
            Phase::Locked
        } else {
            Phase::LockedPendingMp
        }
    }

    /// Whether the quick-unlock PIN is accepted now as proof of the owner (D61's "Confirm it's
    /// you" while unlocked): quick unlock set up and the master password not due.
    pub fn pin_allowed(&self, now: u64) -> bool {
        self.quick_unlock_enrolled && !self.mp_expired(now)
    }

    /// The unlocked vault, if unlocked.
    pub fn vault(&self) -> Option<&V> {
        match self.phase {
            Phase::Unlocked => self.vault.as_ref(),
            _ => None,
        }
    }

    /// Whether unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.phase == Phase::Unlocked
    }

    /// Starts an unlock. Refuses when one is running, when already unlocked, without an account, and
    /// a PIN when only the MP will do.
    pub fn begin_unlock(
        &mut self,
        method: UnlockMethod,
        now: u64,
    ) -> Result<UnlockTicket, IpcError> {
        // Re-evaluate first: a Locked session whose MP just aged out takes no PIN.
        self.tick(now);
        let from_pending_mp = match self.phase {
            Phase::NoAccount => {
                return Err(IpcError::new(
                    ErrorCode::BadRequest,
                    "no account on this device",
                ));
            }
            Phase::Unlocking { .. } => {
                return Err(IpcError::new(
                    ErrorCode::Busy,
                    "an unlock is already running",
                ));
            }
            Phase::Unlocked => {
                return Err(IpcError::new(ErrorCode::BadRequest, "already unlocked"));
            }
            Phase::LockedPendingMp => true,
            Phase::Locked => false,
        };
        if method == UnlockMethod::QuickUnlock && (from_pending_mp || !self.quick_unlock_enrolled) {
            return Err(IpcError::new(
                ErrorCode::MasterPasswordRequired,
                "the master password is required",
            ));
        }
        self.generation += 1;
        self.phase = Phase::Unlocking {
            method,
            ticket: self.generation,
            from_pending_mp,
        };
        Ok(UnlockTicket {
            id: self.generation,
        })
    }

    /// Ends an unlock started with `ticket`. On success the vault is kept and the session is
    /// unlocked; on failure the session goes back to where it was. If the session was locked in the
    /// meantime, a successful result is dropped (wiped) and `Locked` is returned.
    pub fn finish_unlock(
        &mut self,
        ticket: UnlockTicket,
        result: Result<V, IpcError>,
        now: u64,
    ) -> Result<(), IpcError> {
        let Phase::Unlocking {
            method,
            ticket: current,
            from_pending_mp,
        } = self.phase
        else {
            drop(result);
            return Err(IpcError::new(ErrorCode::Locked, "locked while unlocking"));
        };
        if current != ticket.id {
            drop(result);
            return Err(IpcError::new(ErrorCode::Locked, "locked while unlocking"));
        }
        match result {
            Ok(v) => {
                self.vault = Some(v);
                self.phase = Phase::Unlocked;
                self.last_activity = now;
                if method == UnlockMethod::MasterPassword {
                    self.mp_entered_at = Some(ms(now));
                }
                Ok(())
            }
            Err(e) => {
                self.phase = if from_pending_mp {
                    Phase::LockedPendingMp
                } else {
                    Phase::Locked
                };
                Err(e)
            }
        }
    }

    /// A new account was created or this device enrolled (both type the MP): unlocked from now.
    pub fn account_created(&mut self, vault: V, now: u64) {
        self.generation += 1;
        self.vault = Some(vault);
        self.phase = Phase::Unlocked;
        self.mp_entered_at = Some(ms(now));
        self.last_activity = now;
    }

    /// This device signed out or was wiped: the vault goes and the session is `NoAccount` until a
    /// sign-up, enrolment or recovery. Returns whether anything was unlocked or unlocking.
    pub fn account_removed(&mut self) -> bool {
        let was_open = matches!(self.phase, Phase::Unlocked | Phase::Unlocking { .. });
        self.vault = None;
        self.generation += 1;
        self.phase = Phase::NoAccount;
        self.mp_entered_at = None;
        self.username = None;
        self.quick_unlock_enrolled = false;
        self.quick_record_outlives_mp = false;
        self.restore_pending = false;
        was_open
    }

    /// Locks (wipes the vault). Returns whether anything was unlocked or unlocking.
    pub fn lock(&mut self, now: u64) -> bool {
        let was_open = matches!(self.phase, Phase::Unlocked | Phase::Unlocking { .. });
        // Drop first: the vault's key types wipe themselves.
        self.vault = None;
        self.generation += 1;
        if self.phase != Phase::NoAccount {
            self.phase = self.locked_phase(now);
        }
        was_open
    }

    /// The user did something.
    pub fn activity(&mut self, now: u64) {
        if self.phase == Phase::Unlocked {
            self.last_activity = self.last_activity.max(now);
        }
    }

    /// Applies the timers. Returns the lock reason if this tick locked the vault.
    pub fn tick(&mut self, now: u64) -> Option<LockReason> {
        match self.phase {
            Phase::Unlocked => {
                if self.mp_expired(now) {
                    self.lock(now);
                    Some(LockReason::MpExpired)
                } else if now.saturating_sub(self.last_activity) >= self.policy().idle_ms() {
                    self.lock(now);
                    Some(LockReason::Idle)
                } else {
                    None
                }
            }
            Phase::Locked => {
                self.phase = self.locked_phase(now);
                None
            }
            _ => None,
        }
    }

    /// The status for clients.
    pub fn status(&self, now: u64) -> SessionStatus {
        let state = match self.phase {
            Phase::NoAccount => SessionState::NoAccount,
            Phase::LockedPendingMp => SessionState::LockedPendingMp,
            Phase::Locked => SessionState::Locked,
            Phase::Unlocking { .. } => SessionState::Unlocking,
            Phase::Unlocked => SessionState::Unlocked,
        };
        let secs = |ms: u64| ms.div_ceil(1000);
        let idle_lock_in_seconds = (self.phase == Phase::Unlocked)
            .then(|| secs((self.last_activity + self.policy().idle_ms()).saturating_sub(now)));
        let mp_required_in_seconds = match (self.phase, self.mp_entered_at) {
            (Phase::NoAccount | Phase::LockedPendingMp, _) | (_, None) => None,
            (_, Some(t)) => Some(secs(
                u64::try_from(
                    t.saturating_add(ms(self.policy().mp_max_age_ms()))
                        .saturating_sub(ms(now)),
                )
                .unwrap_or(0),
            )),
        };
        SessionStatus {
            state,
            username: self.username.clone(),
            quick_unlock_available: self.phase == Phase::Locked && self.quick_unlock_enrolled,
            quick_unlock_enabled: self.quick_unlock_flag || self.quick_unlock_enrolled,
            quick_unlock_survives_restart: self.quick_survives_restart,
            quick_unlock_restart_record: self.quick_restart_record,
            // While unlocked: no record to seal with an MP entry ("Set PIN for this boot"). While
            // locked: the MP unlock should come with the PIN, also when its login would replace
            // the `boot_marker` a D64 record of an earlier boot needs (owner bug 2026-11-18).
            quick_unlock_pin_wanted: match self.phase {
                Phase::NoAccount => false,
                Phase::Unlocked => self.quick_unlock_flag && !self.quick_unlock_enrolled,
                Phase::LockedPendingMp | Phase::Locked | Phase::Unlocking { .. } => {
                    self.quick_unlock_flag && !self.quick_record_outlives_mp
                }
            },
            idle_lock_in_seconds,
            mp_required_in_seconds,
            restore_pending: self.restore_pending,
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MIN: u64 = 60_000;
    const DAY: u64 = 86_400_000;

    /// Stands in for core's session: counts drops, to prove locking wipes it.
    struct FakeVault(Arc<AtomicUsize>);
    impl Drop for FakeVault {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn session(quick: bool) -> (Session<FakeVault>, Arc<AtomicUsize>) {
        (
            Session::new(LockPolicy::default(), true, quick),
            Arc::new(AtomicUsize::new(0)),
        )
    }

    fn unlock(s: &mut Session<FakeVault>, drops: &Arc<AtomicUsize>, m: UnlockMethod, now: u64) {
        let t = s.begin_unlock(m, now).unwrap();
        s.finish_unlock(t, Ok(FakeVault(drops.clone())), now)
            .unwrap();
    }

    #[test]
    fn restart_requires_mp() {
        let (mut s, drops) = session(true);
        assert_eq!(s.status(0).state, SessionState::LockedPendingMp);
        let e = s.begin_unlock(UnlockMethod::QuickUnlock, 0).unwrap_err();
        assert_eq!(e.code, ErrorCode::MasterPasswordRequired);
        unlock(&mut s, &drops, UnlockMethod::MasterPassword, 0);
        assert!(s.vault().is_some());
        assert_eq!(s.status(0).state, SessionState::Unlocked);
    }

    #[test]
    fn restart_in_the_same_boot_resumes_quick_unlock_with_the_records_mp_age() {
        let now = 3 * DAY;
        let (mut s, drops) = session(true);
        s.resume_quick_unlock(2 * DAY, now, false);
        let st = s.status(now);
        assert_eq!(st.state, SessionState::Locked);
        assert!(st.quick_unlock_available);
        // Due 14 days after the MP entry, not 14 days after the restart.
        assert_eq!(st.mp_required_in_seconds, Some(12 * 86_400));
        unlock(&mut s, &drops, UnlockMethod::QuickUnlock, now);
        assert!(s.is_unlocked());
        assert_eq!(s.status(now).mp_required_in_seconds, Some(12 * 86_400));
        // The PIN didn't refresh the MP age: the MP is still due at its original time (MP typed at
        // day 1, due at day 15).
        s.activity(15 * DAY - MIN);
        assert_eq!(s.tick(15 * DAY - MIN), None);
        s.activity(15 * DAY);
        assert_eq!(s.tick(15 * DAY), Some(LockReason::MpExpired));
        assert_eq!(s.status(15 * DAY).state, SessionState::LockedPendingMp);
    }

    #[test]
    fn resume_refused_when_expired_unenrolled_restoring_or_inconsistent() {
        let now = 20 * DAY;
        // MP age at the limit (record expired, or a shorter policy).
        let (mut s, _) = session(true);
        s.resume_quick_unlock(14 * DAY, now, false);
        assert_eq!(s.status(now).state, SessionState::LockedPendingMp);
        assert_eq!(s.status(now).mp_required_in_seconds, None);
        let mut s: Session<FakeVault> = Session::new(
            LockPolicy {
                mp_max_age_days: 1,
                ..LockPolicy::default()
            },
            true,
            true,
        );
        s.resume_quick_unlock(2 * DAY, now, false);
        assert_eq!(s.status(now).state, SessionState::LockedPendingMp);
        // No record (different boot, deleted after wrong PINs): the backend reports nothing, and an
        // unenrolled session ignores a resume anyway.
        let (mut s, _) = session(false);
        s.resume_quick_unlock(MIN, now, false);
        assert_eq!(s.status(now).state, SessionState::LockedPendingMp);
        // A pending restore keeps the MP.
        let (mut s, _) = session(true);
        s.set_restore_pending(true);
        s.resume_quick_unlock(MIN, now, false);
        assert_eq!(s.status(now).state, SessionState::LockedPendingMp);
        // Older than this boot: inconsistent clocks, MP.
        let (mut s, _) = session(true);
        s.resume_quick_unlock(now + 1, now, false);
        assert_eq!(s.status(now).state, SessionState::LockedPendingMp);
        // No account: nothing to resume.
        let mut s: Session<FakeVault> = Session::new(LockPolicy::default(), false, true);
        s.resume_quick_unlock(MIN, now, false);
        assert_eq!(s.status(now).state, SessionState::NoAccount);
    }

    /// Owner bug 2026-11-18: a D64 record sealed a day before a reboot, a daemon started 30 s into
    /// the new boot (boottime clock). The PIN is offered, the MP is due 14 days after the entry
    /// it was sealed after, and the MP-due lock still comes on time.
    #[test]
    fn d64_record_from_an_earlier_boot_resumes_quick_unlock() {
        let now = 30_000;
        let (mut s, drops) = session(true);
        s.resume_quick_unlock(DAY, now, true);
        let st = s.status(now);
        assert_eq!(st.state, SessionState::Locked);
        assert!(st.quick_unlock_available);
        assert_eq!(st.mp_required_in_seconds, Some(13 * 86_400));
        unlock(&mut s, &drops, UnlockMethod::QuickUnlock, now);
        s.lock(now + MIN);
        assert_eq!(
            s.status(now + MIN).state,
            SessionState::Locked,
            "a lock keeps the PIN"
        );
        let due = 13 * DAY;
        s.tick(now + due - 1);
        assert_eq!(s.status(now + due - 1).state, SessionState::Locked);
        s.tick(now + due);
        assert_eq!(s.status(now + due).state, SessionState::LockedPendingMp);
        // Past the limit even across the reboot: MP.
        let (mut s, _) = session(true);
        s.resume_quick_unlock(14 * DAY, now, true);
        assert_eq!(s.status(now).state, SessionState::LockedPendingMp);
    }

    /// Locked with quick unlock on: the MP unlock asks for the PIN when its login would leave no
    /// usable record (none, or a D64 one of an earlier boot); unlocked, only without a record.
    #[test]
    fn pin_wanted_with_the_mp_when_the_login_ends_the_record() {
        let (mut s, drops) = session(true);
        s.set_quick_unlock_flag(true);
        s.resume_quick_unlock(DAY, 30_000, true);
        assert!(!s.status(30_000).quick_unlock_pin_wanted);
        s.set_quick_record_outlives_mp(false);
        let st = s.status(30_000);
        assert!(st.quick_unlock_available && st.quick_unlock_pin_wanted);
        unlock(&mut s, &drops, UnlockMethod::QuickUnlock, 30_000);
        assert!(
            !s.status(30_000).quick_unlock_pin_wanted,
            "unlocked, a record exists"
        );
        s.set_quick_unlock_enrolled(false);
        assert!(s.status(30_000).quick_unlock_pin_wanted);
    }

    #[test]
    fn idle_lock_after_15_minutes_and_activity_resets() {
        let (mut s, drops) = session(true);
        unlock(&mut s, &drops, UnlockMethod::MasterPassword, 1_000);
        assert_eq!(s.tick(1_000 + 14 * MIN), None);
        s.activity(1_000 + 14 * MIN);
        assert_eq!(
            s.status(1_000 + 14 * MIN).idle_lock_in_seconds,
            Some(15 * 60)
        );
        assert_eq!(s.tick(1_000 + 28 * MIN), None);
        assert_eq!(s.tick(1_000 + 29 * MIN), Some(LockReason::Idle));
        assert_eq!(drops.load(Ordering::SeqCst), 1, "vault wiped on lock");
        assert!(s.vault().is_none());
        // Quick unlock enrolled and MP fresh → PIN accepted.
        assert_eq!(s.status(1_000 + 29 * MIN).state, SessionState::Locked);
        assert!(s.status(1_000 + 29 * MIN).quick_unlock_available);
        unlock(&mut s, &drops, UnlockMethod::QuickUnlock, 1_000 + 30 * MIN);
        assert!(s.is_unlocked());
    }

    #[test]
    fn without_quick_unlock_every_lock_needs_mp() {
        let (mut s, drops) = session(false);
        unlock(&mut s, &drops, UnlockMethod::MasterPassword, 0);
        assert!(s.lock(5));
        assert_eq!(s.status(5).state, SessionState::LockedPendingMp);
    }

    #[test]
    fn mp_age_14_days_locks_even_when_active_and_blocks_pin() {
        let (mut s, drops) = session(true);
        unlock(&mut s, &drops, UnlockMethod::MasterPassword, 0);
        // PIN unlocks don't refresh the MP age.
        s.lock(DAY);
        unlock(&mut s, &drops, UnlockMethod::QuickUnlock, DAY);
        let mut t = DAY;
        while t + 10 * MIN < 14 * DAY {
            t += 10 * MIN;
            s.activity(t);
            if s.tick(t).is_some() {
                break;
            }
        }
        assert!(s.is_unlocked(), "still unlocked at {t}");
        s.activity(14 * DAY);
        assert_eq!(s.tick(14 * DAY), Some(LockReason::MpExpired));
        assert_eq!(s.status(14 * DAY).state, SessionState::LockedPendingMp);
        let e = s
            .begin_unlock(UnlockMethod::QuickUnlock, 14 * DAY)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::MasterPasswordRequired);
    }

    #[test]
    fn locked_session_ages_into_pending_mp() {
        let (mut s, drops) = session(true);
        unlock(&mut s, &drops, UnlockMethod::MasterPassword, 0);
        s.lock(MIN);
        assert_eq!(s.status(MIN).state, SessionState::Locked);
        s.tick(14 * DAY);
        assert_eq!(s.status(14 * DAY).state, SessionState::LockedPendingMp);
    }

    #[test]
    fn lock_during_unlock_drops_the_result() {
        let (mut s, drops) = session(true);
        let t = s.begin_unlock(UnlockMethod::MasterPassword, 0).unwrap();
        assert_eq!(s.status(0).state, SessionState::Unlocking);
        assert_eq!(
            s.begin_unlock(UnlockMethod::MasterPassword, 0)
                .unwrap_err()
                .code,
            ErrorCode::Busy
        );
        assert!(s.lock(1)); // suspend mid-Argon2
        let e = s
            .finish_unlock(t, Ok(FakeVault(drops.clone())), 2)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Locked);
        assert_eq!(drops.load(Ordering::SeqCst), 1, "late vault wiped");
        assert!(s.vault().is_none());
        assert_eq!(s.status(2).state, SessionState::LockedPendingMp);
    }

    #[test]
    fn failed_unlock_returns_to_previous_state() {
        let (mut s, drops) = session(true);
        unlock(&mut s, &drops, UnlockMethod::MasterPassword, 0);
        s.lock(1);
        let t = s.begin_unlock(UnlockMethod::QuickUnlock, 2).unwrap();
        let e = s
            .finish_unlock(t, Err(IpcError::new(ErrorCode::WrongCredentials, "x")), 3)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::WrongCredentials);
        assert_eq!(s.status(3).state, SessionState::Locked);

        let (mut s, _) = session(true);
        let t = s.begin_unlock(UnlockMethod::MasterPassword, 0).unwrap();
        let _ = s.finish_unlock(t, Err(IpcError::new(ErrorCode::WrongCredentials, "x")), 1);
        assert_eq!(s.status(1).state, SessionState::LockedPendingMp);
    }

    #[test]
    fn no_account_and_account_created() {
        let mut s: Session<FakeVault> = Session::new(LockPolicy::default(), false, false);
        let drops = Arc::new(AtomicUsize::new(0));
        assert_eq!(s.status(0).state, SessionState::NoAccount);
        assert!(s.begin_unlock(UnlockMethod::MasterPassword, 0).is_err());
        assert!(!s.lock(0));
        assert_eq!(s.status(0).state, SessionState::NoAccount);
        s.account_created(FakeVault(drops.clone()), 10);
        assert!(s.is_unlocked());
        assert_eq!(s.status(10).mp_required_in_seconds, Some(14 * 86_400));
        s.lock(20);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(s.status(20).state, SessionState::LockedPendingMp);
    }

    #[test]
    fn policy_change_applies_at_next_tick() {
        let (mut s, drops) = session(false);
        unlock(&mut s, &drops, UnlockMethod::MasterPassword, 0);
        s.set_policy(LockPolicy {
            idle_minutes: 1,
            ..LockPolicy::default()
        });
        assert_eq!(s.tick(MIN), Some(LockReason::Idle));
    }
}
