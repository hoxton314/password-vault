//! D61: unlock from the approval prompt. When an app asks the keyring (Secret Service `Prompt()`)
//! or the ssh-agent while the vault is locked, the daemon's own prompt window (the overlay,
//! `pvault-picker --prompt-overlay` on a socket pair the daemon serves) asks for the quick-unlock
//! PIN, or the master password when the PIN isn't accepted now, instead of only opening the vault
//! window ([`crate::nudge`], which stays as the fallback when the prompt window can't open).
//!
//! The daemon runs it in [`Daemon::unlock_needed`](crate::daemon::Daemon::unlock_needed): the
//! credential travels only over the prompt's own connection (a [`PromptAnswer::Unlock`] to a
//! prompt opened with [`Prompter::open_stream`](crate::daemon::Prompter::open_stream)) into the
//! same unlock path, rate limits and TPM/MP handling as the vault window's unlock request. The
//! prompt connection never becomes the owner connection, and the unlock leaves the session with
//! **no owner** (threat-model §13, TM-R21): the request's approval (a key touch) still follows,
//! and a vault window confirms the PIN or master password before it is the owner.
//!
//! This module holds the pure part: one unlock prompt at a time, the "N apps waiting" count, and
//! the re-pop limits after a cancel (escalating per app, capped per lock period), so a prompt that
//! takes the focus can't keep popping up while the user types elsewhere (review M2).
//!
//! [`PromptAnswer::Unlock`]: pvault_native::ipc::PromptAnswer::Unlock

use std::time::Duration;

use pvault_native::ipc::{PromptKind, PromptUnlockMethod};
use tokio::time::Instant;

/// How long the unlock prompt stays up unanswered (then it closes like a cancel; the apps keep
/// waiting).
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);
/// After a cancel (Esc, Deny, the window closed, the timeout), a request from the same app doesn't
/// raise the unlock prompt again for this long; after its second cancel in a lock period
/// [`REPOP_AFTER_SECOND`], after the third not again until the vault unlocks or locks anew. Other
/// apps may raise it at once; requests that arrive while it is up only bump its count.
pub const REPOP_AFTER: Duration = Duration::from_secs(5);
/// The hold-off after an app's second cancel in a lock period.
pub const REPOP_AFTER_SECOND: Duration = Duration::from_secs(60);
/// Unlock prompts raised per lock period at most; later waits get the nudge instead.
pub const MAX_RAISES: u32 = 12;
/// Distinct apps counted (a flood of fake callers can't grow the list).
const MAX_APPS: usize = 32;
/// Cancelled apps remembered per lock period.
const MAX_CANCELLED: usize = 64;

/// The wording when the PIN isn't accepted any more (the vault window's).
pub const MP_NEEDED: &str = "The master password is needed this time (after a restart, every 14 \
                             days, or after too many PIN attempts).";

/// What a waiting request asks the unlock for.
#[derive(Debug, Clone)]
pub struct UnlockAsk {
    /// The app's short name (exe, script or Flatpak id; cleaned; a hint only). Empty = unknown.
    pub requester: String,
    /// What it wants, as a phrase after "It wants" ("to read a keyring secret").
    pub wants: String,
    /// Why the daemon couldn't verify the app, if it says so (shown as "Unverified program").
    pub unverified: Option<String>,
}

/// Runs when the prompt window can't show the unlock prompt (the unlock nudge).
pub type Fallback = Box<dyn FnOnce() + Send>;

/// How an unlock prompt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The vault is unlocked (here or elsewhere).
    Unlocked,
    /// The user cancelled or denied it, or closed the window.
    Cancelled,
    /// Nobody answered in time: like a cancel, and the waiting apps get the nudge.
    TimedOut,
    /// It was closed by the daemon (a lock, the daemon stopping): the apps still wait, so they
    /// get the nudge.
    Closed,
    /// The prompt window went away before an answer: fall back to the nudge.
    OverlayGone,
}

/// The open unlock prompt.
pub(crate) struct Active {
    pub id: u64,
    pub kind: PromptKind,
    apps: Vec<String>,
    fallback: Option<Fallback>,
}

/// What an arriving request does.
#[derive(Debug)]
pub(crate) enum Arrival {
    /// The prompt is up: its count changed (`Some`: show the new kind) or not.
    Joined(Option<(u64, PromptKind)>),
    /// This app cancelled the prompt moments ago: nothing.
    Suppressed,
    /// Too many unlock prompts this lock period: the nudge instead.
    Capped,
    /// Open a new prompt.
    Open,
}

/// One unlock prompt at a time; the re-pop limit per app and lock period.
#[derive(Default)]
pub(crate) struct Gate {
    /// The lock epoch the cancellations belong to.
    period: Option<u64>,
    pub active: Option<Active>,
    /// Per app: its last cancel and how many this lock period.
    cancelled: Vec<(String, Instant, u32)>,
    /// Prompts raised this lock period.
    raises: u32,
}

impl Gate {
    /// A request from `app` waits, in lock period `epoch`.
    /// `still_open` says whether a prompt id is still open in the prompter: a prompt closed by a
    /// lock whose task hasn't ended yet is not joined (the request would wait unseen).
    pub fn arrive(
        &mut self,
        epoch: u64,
        app: &str,
        now: Instant,
        still_open: impl Fn(u64) -> bool,
    ) -> Arrival {
        if self.period != Some(epoch) {
            self.period = Some(epoch);
            self.cancelled.clear();
            self.raises = 0;
            self.active = None;
        }
        if self.active.as_ref().is_some_and(|a| !still_open(a.id)) {
            self.active = None;
        }
        if let Some(a) = &mut self.active {
            if a.apps.iter().any(|x| x == app) || a.apps.len() >= MAX_APPS {
                return Arrival::Joined(None);
            }
            a.apps.push(app.to_owned());
            if let PromptKind::UnlockVault {
                waiting, revision, ..
            } = &mut a.kind
            {
                *waiting = u32::try_from(a.apps.len()).unwrap_or(u32::MAX);
                *revision = revision.wrapping_add(1);
            }
            return Arrival::Joined(Some((a.id, a.kind.clone())));
        }
        let held = self.cancelled.iter().any(|(a, at, n)| {
            a == app
                && match n {
                    0 => false,
                    1 => now.saturating_duration_since(*at) < REPOP_AFTER,
                    2 => now.saturating_duration_since(*at) < REPOP_AFTER_SECOND,
                    _ => true,
                }
        });
        if held {
            Arrival::Suppressed
        } else if self.raises >= MAX_RAISES {
            Arrival::Capped
        } else {
            Arrival::Open
        }
    }

    /// The prompt `id` is up for `app`.
    pub fn opened(&mut self, id: u64, app: &str, kind: PromptKind, fallback: Fallback) {
        self.raises = self.raises.saturating_add(1);
        self.active = Some(Active {
            id,
            kind,
            apps: vec![app.to_owned()],
            fallback: Some(fallback),
        });
    }

    /// The prompt `id`'s kind after `f` changed it (`None`: it isn't the open one).
    pub fn change(&mut self, id: u64, f: impl FnOnce(&mut PromptKind)) -> Option<PromptKind> {
        let a = self.active.as_mut().filter(|a| a.id == id)?;
        f(&mut a.kind);
        if let PromptKind::UnlockVault { revision, .. } = &mut a.kind {
            *revision = revision.wrapping_add(1);
        }
        Some(a.kind.clone())
    }

    /// The prompt `id` ended: returns the fallback to run (the window went away).
    pub fn finish(&mut self, id: u64, end: End, now: Instant) -> Option<Fallback> {
        let a = self.active.take_if(|a| a.id == id)?;
        match end {
            End::Unlocked => {
                self.cancelled.clear();
                self.raises = 0;
                None
            }
            End::Cancelled | End::TimedOut => {
                for app in a.apps {
                    let n = match self.cancelled.iter().position(|(x, ..)| *x == app) {
                        Some(i) => self.cancelled.remove(i).2,
                        None => 0,
                    };
                    if self.cancelled.len() < MAX_CANCELLED {
                        self.cancelled.push((app, now, n.saturating_add(1)));
                    }
                }
                if end == End::TimedOut {
                    a.fallback
                } else {
                    None
                }
            }
            End::Closed | End::OverlayGone => a.fallback,
        }
    }
}

/// A new unlock prompt for `ask`.
pub fn kind(
    ask: &UnlockAsk,
    method: PromptUnlockMethod,
    offer_quick_pin: bool,
    quick_pin_survives_restart: bool,
) -> PromptKind {
    PromptKind::UnlockVault {
        requester: if ask.requester.is_empty() {
            "An app".to_owned()
        } else {
            ask.requester.clone()
        },
        wants: ask.wants.clone(),
        unverified: ask.unverified.clone(),
        method,
        waiting: 1,
        wrong: false,
        error: None,
        failed: 0,
        revision: 0,
        offer_quick_pin,
        quick_pin_survives_restart,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(app: &str) -> UnlockAsk {
        UnlockAsk {
            requester: app.into(),
            wants: "to read a keyring secret".into(),
            unverified: None,
        }
    }

    fn waiting(k: &PromptKind) -> u32 {
        match k {
            PromptKind::UnlockVault { waiting, .. } => *waiting,
            _ => panic!(),
        }
    }

    #[test]
    fn one_prompt_counts_the_apps() {
        let now = Instant::now();
        let mut g = Gate::default();
        assert!(matches!(
            g.arrive(1, "msedge", now, |_| true),
            Arrival::Open
        ));
        g.opened(
            7,
            "msedge",
            kind(
                &ask("msedge"),
                PromptUnlockMethod::QuickUnlockPin,
                false,
                false,
            ),
            Box::new(|| {}),
        );
        // The same app again: no change.
        assert!(matches!(
            g.arrive(1, "msedge", now, |_| true),
            Arrival::Joined(None)
        ));
        let Arrival::Joined(Some((7, k))) = g.arrive(1, "ssh (git)", now, |_| true) else {
            panic!()
        };
        assert_eq!(waiting(&k), 2);
        for i in 0..100 {
            let _ = g.arrive(1, &format!("fake{i}"), now, |_| true);
        }
        assert_eq!(waiting(&g.active.as_ref().unwrap().kind), MAX_APPS as u32);
    }

    #[test]
    fn a_cancel_holds_off_the_same_apps_for_a_while() {
        let now = Instant::now();
        let mut g = Gate::default();
        assert!(matches!(g.arrive(1, "a", now, |_| true), Arrival::Open));
        g.opened(
            1,
            "a",
            kind(&ask("a"), PromptUnlockMethod::MasterPassword, false, false),
            Box::new(|| {}),
        );
        let _ = g.arrive(1, "b", now, |_| true);
        assert!(g.finish(1, End::Cancelled, now).is_none());
        assert!(g.active.is_none());
        assert!(matches!(
            g.arrive(1, "a", now + Duration::from_secs(1), |_| true),
            Arrival::Suppressed
        ));
        assert!(matches!(
            g.arrive(1, "b", now + Duration::from_secs(4), |_| true),
            Arrival::Suppressed
        ));
        assert!(
            matches!(g.arrive(1, "c", now, |_| true), Arrival::Open),
            "another app may ask"
        );
        assert!(matches!(
            g.arrive(1, "a", now + REPOP_AFTER, |_| true),
            Arrival::Open
        ));
        // A new lock period forgets the cancels.
        assert!(matches!(g.arrive(2, "b", now, |_| true), Arrival::Open));
    }

    #[test]
    fn unlock_and_close_end_it_without_a_hold_off() {
        let now = Instant::now();
        let mut g = Gate::default();
        let _ = g.arrive(1, "a", now, |_| true);
        g.opened(
            3,
            "a",
            kind(&ask(""), PromptUnlockMethod::QuickUnlockPin, false, false),
            Box::new(|| {}),
        );
        assert!(matches!(
            &g.active.as_ref().unwrap().kind,
            PromptKind::UnlockVault { requester, .. } if requester == "An app"
        ));
        // Another prompt's end changes nothing.
        assert!(g.finish(4, End::Cancelled, now).is_none());
        assert!(g.active.is_some());
        assert!(
            g.finish(3, End::Closed, now).is_some(),
            "the apps still wait: nudge"
        );
        assert!(matches!(g.arrive(1, "a", now, |_| true), Arrival::Open));
    }

    /// Review M2: the hold-off grows per app (5 s, 60 s, then not again this lock period), the
    /// raises per lock period are capped, a timeout counts as a cancel and nudges.
    #[test]
    fn hold_offs_escalate_and_raises_are_capped() {
        let t0 = Instant::now();
        let mut g = Gate::default();
        let open_cancel = |g: &mut Gate, id: u64, at: Instant, end: End| {
            assert!(matches!(g.arrive(1, "a", at, |_| true), Arrival::Open));
            g.opened(
                id,
                "a",
                kind(&ask("a"), PromptUnlockMethod::QuickUnlockPin, false, false),
                Box::new(|| {}),
            );
            g.finish(id, end, at)
        };
        assert!(open_cancel(&mut g, 1, t0, End::Cancelled).is_none());
        let t1 = t0 + REPOP_AFTER;
        assert!(
            open_cancel(&mut g, 2, t1, End::TimedOut).is_some(),
            "timeout nudges"
        );
        assert!(matches!(
            g.arrive(1, "a", t1 + Duration::from_secs(30), |_| true),
            Arrival::Suppressed
        ));
        let t2 = t1 + REPOP_AFTER_SECOND;
        assert!(open_cancel(&mut g, 3, t2, End::Cancelled).is_none());
        assert!(matches!(
            g.arrive(1, "a", t2 + Duration::from_secs(3600), |_| true),
            Arrival::Suppressed
        ));
        // The cap, across apps.
        for i in 0..MAX_RAISES {
            let app = format!("app{i}");
            match g.arrive(1, &app, t2, |_| true) {
                Arrival::Open => {
                    g.opened(
                        100 + u64::from(i),
                        &app,
                        kind(&ask(&app), PromptUnlockMethod::QuickUnlockPin, false, false),
                        Box::new(|| {}),
                    );
                    let _ = g.finish(100 + u64::from(i), End::Cancelled, t2);
                }
                Arrival::Capped => break,
                other => panic!("{other:?}"),
            }
        }
        assert!(matches!(g.arrive(1, "new", t2, |_| true), Arrival::Capped));
        // A new lock period starts over.
        assert!(matches!(g.arrive(2, "a", t2, |_| true), Arrival::Open));
    }

    /// Review L1: a prompt closed by a lock (its task not yet ended) isn't joined.
    #[test]
    fn a_closed_prompt_is_not_joined() {
        let now = Instant::now();
        let mut g = Gate::default();
        let _ = g.arrive(1, "a", now, |_| true);
        g.opened(
            3,
            "a",
            kind(&ask("a"), PromptUnlockMethod::QuickUnlockPin, false, false),
            Box::new(|| {}),
        );
        assert!(matches!(g.arrive(1, "b", now, |id| id != 3), Arrival::Open));
        assert!(g.active.is_none());
        // Its late end changes nothing.
        assert!(g.finish(3, End::Closed, now).is_none());
    }

    #[test]
    fn the_window_going_away_runs_the_fallback_once() {
        let now = Instant::now();
        let mut g = Gate::default();
        let _ = g.arrive(1, "a", now, |_| true);
        g.opened(
            3,
            "a",
            kind(&ask("a"), PromptUnlockMethod::QuickUnlockPin, false, false),
            Box::new(|| {}),
        );
        assert!(g.finish(3, End::OverlayGone, now).is_some());
        assert!(g.finish(3, End::OverlayGone, now).is_none());
    }

    #[test]
    fn changes_bump_the_revision() {
        let now = Instant::now();
        let mut g = Gate::default();
        let _ = g.arrive(1, "a", now, |_| true);
        g.opened(
            3,
            "a",
            kind(&ask("a"), PromptUnlockMethod::QuickUnlockPin, false, false),
            Box::new(|| {}),
        );
        let k = g
            .change(3, |k| {
                if let PromptKind::UnlockVault { wrong, .. } = k {
                    *wrong = true;
                }
            })
            .unwrap();
        assert!(matches!(
            k,
            PromptKind::UnlockVault {
                wrong: true,
                revision: 1,
                ..
            }
        ));
        assert!(g.change(9, |_| {}).is_none());
    }
}
