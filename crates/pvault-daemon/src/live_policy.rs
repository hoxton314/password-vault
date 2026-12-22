//! The live install policy (install-policy §1, §3; IP-4, orchestrator decision 2026-11-25): the
//! compiled anchors tightened by the **vetted** signed account policy (the record this device
//! remembers, data-model §20.1) and by stricter server values, applied to the running daemon
//! after each sync without a restart. An unvetted loosening never reaches it: only the remembered
//! record counts, and `vet_account_policy` keeps the remembered values when it refuses one.
//!
//! The lock times are **ceilings** over the user's own settings (install-policy §3.6): with
//! option 19/20 at Strict's value, the compiled value is only the default and the ceiling is
//! today's maximum; a record value (or a non-Strict compiled value) lowers it.

use pvault_core::policy::{
    AccountPolicy, Approval, CompiledPolicy, EffectivePolicy, Permit, QuickUnlock, ServerAccount,
    ServerPolicy,
};
use pvault_native::config::LockPolicy;

/// What the daemon applies now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePolicy {
    /// The idle-lock ceiling (seconds), when tighter than today's maximum.
    pub idle_ceiling_s: Option<u32>,
    /// The clipboard-clear ceiling (seconds), when tighter than today's maximum.
    pub clipboard_ceiling_s: Option<u32>,
    /// The MP re-entry ceiling (seconds; option 8 / 8a and the account's own value).
    pub mp_max_age_s: u64,
    /// The quick-unlock PIN minimum (option 17, before the platform floor).
    pub pin_min: u32,
    /// Wrong PINs before the quick-unlock record goes (option 18).
    pub pin_tries: u32,
    /// Option 16.
    pub quick_unlock: QuickUnlock,
    /// Option 9.
    pub persistent_quick_unlock: Permit,
    /// Option 11: whether a fingerprint counts beside a key touch (D114).
    pub approval: Approval,
    /// Option 12.
    pub keyring_until_reboot: Permit,
    /// Option 13.
    pub ssh_session_confirm: Permit,
    /// Option 37.
    pub ssh_agent: bool,
    /// Option 38.
    pub passkeys: bool,
    /// Option 36.
    pub paste: bool,
}

impl LivePolicy {
    /// The compiled anchors alone (no record, no server).
    pub fn compiled() -> Self {
        Self::from_sources(&pvault_core::policy::COMPILED, None, None, None)
    }

    /// From the compiled anchors, the vetted record and the server's values.
    pub fn from_sources(
        compiled: &CompiledPolicy,
        record: Option<&AccountPolicy>,
        server: Option<&ServerPolicy>,
        account: Option<&ServerAccount>,
    ) -> Self {
        let e: EffectivePolicy = pvault_core::policy::effective(compiled, record, server, account);
        let strict = CompiledPolicy::STRICT;
        // A record field counts only if `effective` applied it (looser ones are listed as ignored).
        let applied = |name: &str| !e.ignored.contains(&name);
        let ceiling = |compiled_v: u32, strict_v: u32, rec: Option<u32>, name: &str| {
            let base = (compiled_v != strict_v).then_some(compiled_v);
            let rec = rec.filter(|_| applied(name));
            match (base, rec) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        };
        Self {
            idle_ceiling_s: ceiling(
                compiled.idle_lock_s,
                strict.idle_lock_s,
                record.and_then(|r| r.idle_lock_s),
                "idle_lock_s",
            ),
            clipboard_ceiling_s: ceiling(
                compiled.clipboard_clear_s,
                strict.clipboard_clear_s,
                record.and_then(|r| r.clipboard_clear_s),
                "clipboard_clear_s",
            ),
            mp_max_age_s: e.mp_max_age_s,
            pin_min: e.pin_min,
            pin_tries: e.pin_tries,
            quick_unlock: e.quick_unlock,
            persistent_quick_unlock: e.persistent_quick_unlock,
            approval: e.approval,
            keyring_until_reboot: e.keyring_until_reboot,
            ssh_session_confirm: e.ssh_session_confirm,
            ssh_agent: e.ssh_agent,
            passkeys: e.passkeys,
            paste: e.paste,
        }
    }

    /// `p` with every value above a ceiling lowered to it.
    pub fn clamp(&self, mut p: LockPolicy) -> LockPolicy {
        if let Some(s) = self.idle_ceiling_s {
            p.idle_minutes = p.idle_minutes.min((s / 60).max(1));
        }
        if let Some(s) = self.clipboard_ceiling_s {
            p.clipboard_clear_seconds = p.clipboard_clear_seconds.min(s.max(5));
        }
        let days = u32::try_from((self.mp_max_age_s / 86_400).max(1)).unwrap_or(u32::MAX);
        p.mp_max_age_days = p.mp_max_age_days.min(days);
        p
    }
}

impl Default for LivePolicy {
    fn default() -> Self {
        Self::compiled()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(f: impl FnOnce(&mut AccountPolicy)) -> AccountPolicy {
        let mut p = AccountPolicy::default();
        f(&mut p);
        AccountPolicy::successor(None, &p)
    }

    #[test]
    fn strict_alone_changes_nothing() {
        let l = LivePolicy::from_sources(&CompiledPolicy::STRICT, None, None, None);
        let user = LockPolicy {
            idle_minutes: 600,
            clipboard_clear_seconds: 300,
            ..LockPolicy::default()
        };
        // Strict's ceilings are today's maxima: the user's 10 h and 300 s stand.
        assert_eq!(l.clamp(user), user);
        assert_eq!(l.clamp(LockPolicy::default()), LockPolicy::default());
        assert!(l.ssh_agent && l.paste && l.passkeys);
        assert_eq!(l.pin_tries, 5);
    }

    #[test]
    fn a_vetted_tightening_takes_effect_at_once() {
        let r = record(|p| {
            p.idle_lock_s = Some(300);
            p.clipboard_clear_s = Some(10);
            p.pin_tries = Some(3);
            p.features_off
                .insert(pvault_core::policy::Feature::SshAgent);
        });
        let l = LivePolicy::from_sources(&CompiledPolicy::STRICT, Some(&r), None, None);
        let p = l.clamp(LockPolicy::default());
        assert_eq!(p.idle_minutes, 5);
        assert_eq!(p.clipboard_clear_seconds, 10);
        assert_eq!(l.pin_tries, 3);
        assert!(!l.ssh_agent);
    }

    #[test]
    fn an_unvetted_loosening_is_ignored() {
        // The device remembers idle 5 min; a newer record loosens it to 60 min with no evidence.
        let remembered = record(|p| p.idle_lock_s = Some(300));
        let mut next_fields = remembered.clone();
        next_fields.idle_lock_s = Some(3600);
        let next = AccountPolicy::successor(Some(&remembered), &next_fields);
        let rem = pvault_core::policy::RememberedPolicy {
            revision: remembered.revision.unwrap_or(1),
            hash: remembered.record_hash(),
            values: remembered.clone(),
        };
        let u = AccountPolicy::check_update(Some(&rem), &next, None);
        assert!(u.alert, "an unproven loosening alerts");
        // What the daemon applies: the remembered record (vet keeps it), so 5 min stays.
        let kept = u.remember.map_or(rem.values.clone(), |r| r.values);
        let l = LivePolicy::from_sources(&CompiledPolicy::STRICT, Some(&kept), None, None);
        assert_eq!(l.clamp(LockPolicy::default()).idle_minutes, 5);
    }

    /// D114: a fingerprint counts only where the build allows it and the account doesn't refuse it.
    #[test]
    fn the_strictest_approval_option_wins() {
        let loose = CompiledPolicy {
            approval: Approval::TouchOrBiometric,
            ..CompiledPolicy::STRICT
        };
        let says = |a| record(|p| p.approval = Some(a));
        for (compiled, rec, want) in [
            (&CompiledPolicy::STRICT, None, Approval::Touch),
            (
                &CompiledPolicy::STRICT,
                Some(Approval::TouchOrBiometric),
                Approval::Touch,
            ),
            (&loose, None, Approval::TouchOrBiometric),
            (
                &loose,
                Some(Approval::TouchOrBiometric),
                Approval::TouchOrBiometric,
            ),
            (&loose, Some(Approval::Touch), Approval::Touch),
        ] {
            let l = LivePolicy::from_sources(compiled, rec.map(says).as_ref(), None, None);
            assert_eq!(l.approval, want, "{rec:?}");
        }
    }

    #[test]
    fn a_looser_record_than_the_build_is_ignored() {
        let r = record(|p| p.pin_tries = Some(10));
        let l = LivePolicy::from_sources(&CompiledPolicy::STRICT, Some(&r), None, None);
        assert_eq!(l.pin_tries, 5);
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use crate::session::Session;

    #[test]
    fn the_session_applies_a_tightening_without_a_restart() {
        let mut s: Session<()> = Session::new(LockPolicy::default(), true, false);
        assert_eq!(s.policy().idle_minutes, LockPolicy::default().idle_minutes);
        let mut r = AccountPolicy::default();
        r.idle_lock_s = Some(120);
        let r = AccountPolicy::successor(None, &r);
        s.set_live(LivePolicy::from_sources(
            &CompiledPolicy::STRICT,
            Some(&r),
            None,
            None,
        ));
        assert_eq!(s.policy().idle_minutes, 2);
        // The user's own value is kept: back to it when the ceiling goes.
        s.set_live(LivePolicy::compiled());
        assert_eq!(s.policy().idle_minutes, LockPolicy::default().idle_minutes);
    }
}
