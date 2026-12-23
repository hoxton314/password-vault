//! The per-item state machine (rotation-agent.md §2.3) and the crash-safe candidate steps (§2.6
//! steps 3–8), as pure functions over an item's decoded parts.
//!
//! Each function checks the item first and changes nothing when it refuses. On success it has run
//! the data-model §3.2 invariants ([`check_login_invariants`]) again. The caller sets
//! `updated_at` / `updated_by` and commits (the `Client::rotation_*` methods do all of it).
//!
//! Rules that hold across every transition:
//!
//! - A candidate is never discarded silently: it is promoted to `password` (old password → history
//!   `rotated`) or moved to `history` (`unused_candidate`, `rejected_candidate`,
//!   `unresolved_candidate`).
//! - `in_progress` at `submitted` / `verifying` can't be left (abandon, skip, site broken, account
//!   closed) until the candidate is resolved ([`confirm_rotated`], [`reject_candidate`],
//!   [`resolve_unconfirmed`]); see [`must_resolve_before_leaving`].
//! - A candidate exists only in `in_progress` (data-model §3.2). [`skip`] and [`account_closed`]
//!   also accept an item whose candidate sits outside `in_progress` (a stray left by a two-device
//!   merge made before that invariant) and move it to history as `unused_candidate`; every other
//!   transition refuses such an item (`candidate_outside_in_progress`).
//! - Attempts are newest first, capped at [`MAX_ATTEMPTS`]; history at
//!   [`MAX_HISTORY`](crate::model::MAX_HISTORY) (both by the model).
//!
//! Choices the spec leaves open (owner to confirm): `start` also works from `site_broken` (the "only
//! manual retry" of §2.3); `skip` and `account_closed` also work from `pending`, `skipped` and
//! `site_broken` (§2.0 step 2, bulk triage); re-flagging an `account_closed` item un-archives it;
//! `account_closed` sets `needs_rotation = false` and keeps the reasons (health still shows an
//! abandoned account's leaked password); `attempt_count` counts `site_broken` outcomes (the §2.3
//! "attempts += 1"), not starts; after a rejected candidate the sub-step is `signing_in` (back to
//! generate, §2.6 step 7).

use crate::matcher::{Scheme, normalise, normalise_origin};
use crate::model::{
    Attempt, AttemptId, AttemptVia, Candidate, CandidateFate, ClosedReason, CommonOverview,
    Details, DetailsBody, Extra, FoundBy, GeneratorPolicy, HistoryVia, InvariantError,
    LoginDetails, LoginOverview, MAX_ATTEMPTS, Ms, Overview, OverviewBody, RotationOverview,
    RotationReason, RotationState, SNOOZE_NEVER, SubStep, check_login_invariants,
};
use crate::secret::SecretString;

use super::category::Category;

const DAY_MS: u64 = 86_400_000;
/// `retry_after` after a `site_broken` outcome: 7 days (§2.3).
pub const RETRY_AFTER_MS: u64 = 7 * DAY_MS;
/// Automatic retries of a `site_broken` item stop at this many attempts (§2.3).
pub const MAX_AUTO_RETRIES: u64 = 3;

/// Attempt `outcome` strings written by this module (§3.1 plus the in-flight and abandon values).
pub mod outcome {
    /// The attempt is still open.
    pub const IN_PROGRESS: &str = "in_progress";
    /// Candidate confirmed.
    pub const ROTATED: &str = "rotated";
    /// Abandoned before `submitted`.
    pub const ABANDONED: &str = "abandoned";
    /// Skipped / snoozed.
    pub const SKIPPED: &str = "skipped";
    /// The site's change flow was broken.
    pub const SITE_BROKEN: &str = "site_broken";
    /// The account was closed or abandoned.
    pub const ACCOUNT_CLOSED: &str = "account_closed";
    /// An unconfirmed change was resolved in favour of the current password (§2.6 step 8).
    pub const KEPT_CURRENT: &str = "kept_current";
}

/// A transition was refused. Nothing was changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TransitionError {
    /// The item is not a login.
    #[error("item is not a login")]
    NotALogin,
    /// The transition is not allowed from the item's current state or sub-step (§2.3).
    #[error("not allowed in the current rotation state")]
    WrongState,
    /// A candidate might be live (`submitted` / `verifying`): resolve it first (§2.6 step 8).
    #[error("the unconfirmed password change must be resolved first")]
    UnresolvedCandidate,
    /// No open attempt (start the item first).
    #[error("no open rotation attempt")]
    NoOpenAttempt,
    /// A value of an unknown kind (an unknown enum value, a reserved reason) was passed in.
    #[error("unknown or reserved value")]
    UnknownValue,
    /// A change URL that isn't a valid `https://` URL (D39).
    #[error("change URL must be a valid https URL")]
    BadChangeUrl,
    /// A candidate origin that isn't a bare `https://` origin.
    #[error("candidate origin must be an https origin")]
    BadOrigin,
    /// A generator policy map that doesn't follow data-model §3.2.
    #[error("generator policy does not follow the schema")]
    InvalidPolicy,
    /// The server did not keep this candidate (a differing remote candidate won the merge, the item
    /// was purged, or a conflict copy took it): **don't fill** (api.md §5.6, M14).
    #[error("the candidate was not saved on the server; do not fill")]
    CandidateNotSaved,
    /// A data-model §3.2 rule: `not_in_queue`, `candidate_exists`, `no_candidate`, or a broken mirror.
    #[error(transparent)]
    Invariant(#[from] InvariantError),
}

impl TransitionError {
    /// Stable snake_case code (an [`Invariant`](Self::Invariant) passes its own code through).
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotALogin => "not_a_login",
            Self::WrongState => "wrong_rotation_state",
            Self::UnresolvedCandidate => "unresolved_candidate",
            Self::NoOpenAttempt => "no_open_attempt",
            Self::UnknownValue => "unknown_value",
            Self::BadChangeUrl => "bad_change_url",
            Self::BadOrigin => "bad_candidate_origin",
            Self::InvalidPolicy => "invalid_generator_policy",
            Self::CandidateNotSaved => "candidate_not_saved",
            Self::Invariant(e) => e.code(),
        }
    }
}

type Result<T, E = TransitionError> = core::result::Result<T, E>;

/// "Skip" durations (§2.3, §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Snooze {
    /// 1 day.
    Day,
    /// 7 days.
    Week,
    /// 30 days.
    Month,
    /// Never comes back by itself ([`SNOOZE_NEVER`]).
    Never,
}

impl Snooze {
    fn until(self, now: Ms) -> Ms {
        match self {
            Self::Day => now.saturating_add(DAY_MS),
            Self::Week => now.saturating_add(7 * DAY_MS),
            Self::Month => now.saturating_add(30 * DAY_MS),
            Self::Never => SNOOZE_NEVER,
        }
    }
}

/// Which password works, when resolving an unconfirmed change (§2.6 step 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Works {
    /// The candidate works: it becomes the password, like [`confirm_rotated`].
    Candidate,
    /// The current password still works: the candidate goes to history as `unresolved_candidate`
    /// and the item goes back to `pending`.
    Current,
}

/// A rotation-card sub-task (§2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subtask {
    /// Re-enrol 2FA (the TOTP seed was in the CSV).
    TotpSeedExposed,
    /// Review the notes (they were in the CSV).
    NotesReview,
}

/// Whether an item holds an **unconfirmed password change**: a candidate that may be live on the
/// site (§2.6 step 8). The fill layer then offers both the current password and the candidate,
/// labelled, and the item shows the "Unconfirmed password change" banner.
pub fn unconfirmed_change(r: &RotationOverview) -> bool {
    r.has_candidate || r.sub_step.as_ref().is_some_and(SubStep::needs_candidate)
}

/// Whether `in_progress` at this sub-step can only be left by resolving the candidate. `submitted`
/// and `verifying` (and an unknown sub-step, read restrictively). `candidate_saved` is **not** in
/// the list (owner decision 2026-11-18): an explicit abandon / skip / close there moves the
/// candidate to history as `unused_candidate`. To make `candidate_saved` need a resolution too, add
/// it here.
pub fn must_resolve_before_leaving(sub_step: Option<&SubStep>) -> bool {
    matches!(
        sub_step,
        Some(SubStep::Submitted | SubStep::Verifying | SubStep::Unknown(_))
    )
}

struct Parts<'a> {
    common: &'a mut CommonOverview,
    ov: &'a mut LoginOverview,
    det: &'a mut LoginDetails,
}

fn run<T>(
    ov: &mut Overview,
    det: &mut Details,
    f: impl FnOnce(&mut Parts<'_>) -> Result<T>,
) -> Result<T> {
    run_with(ov, det, false, f)
}

/// [`run`] for the transitions that retire a stray candidate ([`leave`]): the item may come in
/// breaking only `has_candidate ⇒ in_progress` (a candidate left outside `in_progress` by a merge
/// from before that invariant); it must satisfy every invariant afterwards.
fn run_retiring_stray<T>(
    ov: &mut Overview,
    det: &mut Details,
    f: impl FnOnce(&mut Parts<'_>) -> Result<T>,
) -> Result<T> {
    run_with(ov, det, true, f)
}

fn run_with<T>(
    ov: &mut Overview,
    det: &mut Details,
    allow_stray_candidate: bool,
    f: impl FnOnce(&mut Parts<'_>) -> Result<T>,
) -> Result<T> {
    let OverviewBody::Login(lo) = &mut ov.body else {
        return Err(TransitionError::NotALogin);
    };
    let DetailsBody::Login(ld) = &mut det.body else {
        return Err(TransitionError::NotALogin);
    };
    match check_login_invariants(lo, ld) {
        Err(InvariantError::CandidateOutsideInProgress) if allow_stray_candidate => {}
        r => r?,
    }
    let mut p = Parts {
        common: &mut ov.common,
        ov: lo,
        det: ld,
    };
    let out = f(&mut p)?;
    check_login_invariants(p.ov, p.det)?;
    Ok(out)
}

fn rot(ov: &LoginOverview) -> Result<&RotationOverview> {
    ov.rotation
        .as_ref()
        .ok_or(TransitionError::Invariant(InvariantError::NotInQueue))
}

fn rot_mut(ov: &mut LoginOverview) -> &mut RotationOverview {
    // Every caller checked `rot` first.
    ov.rotation
        .get_or_insert_with(|| RotationOverview::queued(Vec::new()))
}

fn has_candidate(det: &LoginDetails) -> bool {
    det.rotation_secret
        .as_ref()
        .is_some_and(|r| r.candidate.is_some())
}

fn open_attempt(det: &mut LoginDetails) -> Option<&mut Attempt> {
    det.rotation_secret
        .as_mut()?
        .attempts
        .first_mut()
        .filter(|a| a.ended_at.is_none())
}

/// Opens an attempt (`via: manual`), newest first.
fn log_attempt(det: &mut LoginDetails, attempt_id: AttemptId, now: Ms) {
    let secret = det.rotation_secret.get_or_insert_with(Default::default);
    secret.attempts.insert(
        0,
        Attempt {
            attempt_id,
            started_at: now,
            ended_at: None,
            outcome: outcome::IN_PROGRESS.to_owned(),
            via: AttemptVia::Manual,
            found_by: None,
            locating_ms: None,
            note: None,
            extra: Extra::default(),
        },
    );
    secret.attempts.truncate(MAX_ATTEMPTS);
}

fn end_attempt(det: &mut LoginDetails, outcome: &str, now: Ms) {
    if let Some(a) = open_attempt(det) {
        a.ended_at = Some(now.max(a.started_at));
        a.outcome = outcome.to_owned();
    }
}

/// Checks that `in_progress` may be left (see [`must_resolve_before_leaving`]); no change.
fn check_leave(p: &Parts<'_>) -> Result<()> {
    let r = rot(p.ov)?;
    if r.state == RotationState::InProgress && must_resolve_before_leaving(r.sub_step.as_ref()) {
        return Err(TransitionError::UnresolvedCandidate);
    }
    Ok(())
}

/// Leaves the current state (after [`check_leave`]): the candidate, if any, goes to history as
/// `unused_candidate`, from any state (a stray candidate outside `in_progress`, left by a two-device
/// merge, is retired too; data-model §3.2). From `in_progress` the open attempt also ends with
/// `outcome`.
fn leave(p: &mut Parts<'_>, outcome: &str, now: Ms) -> Result<()> {
    let in_progress = rot(p.ov)?.state == RotationState::InProgress;
    if has_candidate(p.det) {
        p.det
            .retire_candidate(p.ov, CandidateFate::Unused, now, Some(HistoryVia::Manual))?;
    }
    if !in_progress {
        return Ok(());
    }
    end_attempt(p.det, outcome, now);
    rot_mut(p.ov).sub_step = None;
    Ok(())
}

/// `pending → in_progress` (§2.3 row 1): a new attempt (`attempt_id` from the caller's RNG, start
/// time, `via: manual`), sub-step `locating`. Also the manual retry of a `site_broken` item (any
/// attempt count). An attempt left open by a merge is closed as `abandoned` first.
pub fn start(ov: &mut Overview, det: &mut Details, attempt_id: AttemptId, now: Ms) -> Result<()> {
    run(ov, det, |p| {
        let r = rot(p.ov)?;
        if !matches!(r.state, RotationState::Pending | RotationState::SiteBroken) {
            return Err(TransitionError::WrongState);
        }
        if has_candidate(p.det) {
            return Err(InvariantError::CandidateExists.into());
        }
        end_attempt(p.det, outcome::ABANDONED, now);
        log_attempt(p.det, attempt_id, now);
        let r = rot_mut(p.ov);
        r.state = RotationState::InProgress;
        r.sub_step = Some(SubStep::Locating);
        r.snooze_until = None;
        r.retry_after = None;
        Ok(())
    })
}

/// Moves an `in_progress` item between sub-steps (§2.3): `locating` ⇄ `signing_in` before a
/// candidate exists; `candidate_saved → submitted` (§2.6 step 4); `candidate_saved` / `submitted →
/// verifying` (step 5). `candidate_saved` itself is set only by [`save_candidate`]; nothing goes
/// back to an earlier candidate sub-step.
pub fn set_sub_step(ov: &mut Overview, det: &mut Details, step: SubStep) -> Result<()> {
    run(ov, det, |p| {
        let r = rot(p.ov)?;
        if r.state != RotationState::InProgress {
            return Err(TransitionError::WrongState);
        }
        let cur = r.sub_step.clone();
        let ok = match &step {
            SubStep::Locating | SubStep::SigningIn => {
                matches!(cur, None | Some(SubStep::Locating | SubStep::SigningIn))
            }
            SubStep::Submitted => {
                matches!(cur, Some(SubStep::CandidateSaved | SubStep::Submitted))
            }
            SubStep::Verifying => matches!(
                cur,
                Some(SubStep::CandidateSaved | SubStep::Submitted | SubStep::Verifying)
            ),
            SubStep::CandidateSaved => false,
            SubStep::Unknown(_) => return Err(TransitionError::UnknownValue),
        };
        if !ok {
            return Err(TransitionError::WrongState);
        }
        rot_mut(p.ov).sub_step = Some(step);
        Ok(())
    })
}

/// §2.6 step 3: stores the already generated (and HIBP-checked) candidate with `generated_at = now`,
/// the open attempt's id and the change form's `origin` (a bare `https://` origin, stored
/// normalised); sub-step `candidate_saved`, `has_candidate`. Only before a candidate exists
/// (`locating` / `signing_in`). The commit carrying this must be acknowledged before any fill (M14).
pub fn save_candidate(
    ov: &mut Overview,
    det: &mut Details,
    password: SecretString,
    origin: &str,
    now: Ms,
) -> Result<()> {
    run(ov, det, |p| {
        let r = rot(p.ov)?;
        if r.state != RotationState::InProgress
            || !matches!(
                r.sub_step,
                None | Some(SubStep::Locating | SubStep::SigningIn)
            )
        {
            return Err(TransitionError::WrongState);
        }
        if has_candidate(p.det) {
            return Err(InvariantError::CandidateExists.into());
        }
        let o = normalise_origin(origin).map_err(|_| TransitionError::BadOrigin)?;
        if o.scheme != Scheme::Https {
            return Err(TransitionError::BadOrigin);
        }
        let attempt_id = open_attempt(p.det)
            .ok_or(TransitionError::NoOpenAttempt)?
            .attempt_id;
        p.det.save_candidate(
            p.ov,
            Candidate {
                password,
                generated_at: now,
                attempt_id,
                origin: o.origin_string(),
                extra: Extra::default(),
            },
        )?;
        Ok(())
    })
}

/// `in_progress → pending`, attempt abandoned (§2.3 row 2). Refused at `submitted` / `verifying`
/// ([`TransitionError::UnresolvedCandidate`]). At `candidate_saved` the candidate goes to history as
/// `unused_candidate`. Two callers reach that case: an explicit abandon in the same flow, and an
/// item found at `candidate_saved` when it is opened later (crash, closed tab), which the UI shows
/// as an unconfirmed change ([`unconfirmed_change`]) and offers abandon only as "the new password
/// was never submitted". Both use this one transition.
pub fn abandon(ov: &mut Overview, det: &mut Details, now: Ms) -> Result<()> {
    run(ov, det, |p| {
        if rot(p.ov)?.state != RotationState::InProgress {
            return Err(TransitionError::WrongState);
        }
        check_leave(p)?;
        leave(p, outcome::ABANDONED, now)?;
        rot_mut(p.ov).state = RotationState::Pending;
        Ok(())
    })
}

/// §2.6 step 6, `in_progress → rotated`: one atomic update. Old password → history `rotated`,
/// `password = candidate`, `password_updated_at`, `candidate = null`, state `rotated`,
/// `needs_rotation = false`, `last_rotated_at = now`, reasons cleared, attempt ended `rotated`.
pub fn confirm_rotated(ov: &mut Overview, det: &mut Details, now: Ms) -> Result<()> {
    run(ov, det, |p| promote(p, now))
}

fn promote(p: &mut Parts<'_>, now: Ms) -> Result<()> {
    if rot(p.ov)?.state != RotationState::InProgress {
        return Err(TransitionError::WrongState);
    }
    if !has_candidate(p.det) {
        return Err(InvariantError::NoCandidate.into());
    }
    p.det
        .promote_candidate(p.ov, now, Some(HistoryVia::Manual))?;
    end_attempt(p.det, outcome::ROTATED, now);
    set_rotated(p.ov, now);
    Ok(())
}

fn set_rotated(ov: &mut LoginOverview, now: Ms) {
    let r = rot_mut(ov);
    r.state = RotationState::Rotated;
    r.needs_rotation = false;
    r.reasons.clear();
    r.last_rotated_at = Some(now);
    r.sub_step = None;
    r.snooze_until = None;
    r.retry_after = None;
}

/// §2.6 step 7: the site rejected the candidate. It goes to history as `rejected_candidate`; the
/// item stays `in_progress` at `signing_in`, ready to generate a new one. The attempt stays open.
pub fn reject_candidate(ov: &mut Overview, det: &mut Details, now: Ms) -> Result<()> {
    run(ov, det, |p| {
        if rot(p.ov)?.state != RotationState::InProgress {
            return Err(TransitionError::WrongState);
        }
        if !has_candidate(p.det) {
            return Err(InvariantError::NoCandidate.into());
        }
        p.det
            .retire_candidate(p.ov, CandidateFate::Rejected, now, Some(HistoryVia::Manual))?;
        rot_mut(p.ov).sub_step = Some(SubStep::SigningIn);
        Ok(())
    })
}

/// §2.6 step 8: the owner tried one password and says which works. [`Works::Candidate`] = the
/// confirm of step 6. [`Works::Current`] = the candidate goes to history as `unresolved_candidate`,
/// the attempt ends `kept_current`, the item goes back to `pending` (still flagged).
pub fn resolve_unconfirmed(
    ov: &mut Overview,
    det: &mut Details,
    works: Works,
    now: Ms,
) -> Result<()> {
    run(ov, det, |p| match works {
        Works::Candidate => promote(p, now),
        Works::Current => {
            if rot(p.ov)?.state != RotationState::InProgress {
                return Err(TransitionError::WrongState);
            }
            if !has_candidate(p.det) {
                return Err(InvariantError::NoCandidate.into());
            }
            p.det.retire_candidate(
                p.ov,
                CandidateFate::Unresolved,
                now,
                Some(HistoryVia::Manual),
            )?;
            end_attempt(p.det, outcome::KEPT_CURRENT, now);
            let r = rot_mut(p.ov);
            r.state = RotationState::Pending;
            r.sub_step = None;
            Ok(())
        }
    })
}

/// "Skip" (§2.3, §3.1): state `skipped`, `snooze_until` = now + 1 / 7 / 30 days or
/// [`SNOOZE_NEVER`]. From `in_progress` (the candidate rule of [`abandon`] applies, including its
/// two `candidate_saved` cases), and in bulk triage from `pending`, `skipped` (a new snooze) and
/// `site_broken` (§2.0 step 2). Stays flagged. A stray candidate on a `pending` / `skipped` /
/// `site_broken` item (left by a two-device merge) goes to history as `unused_candidate`.
pub fn skip(ov: &mut Overview, det: &mut Details, snooze: Snooze, now: Ms) -> Result<()> {
    run_retiring_stray(ov, det, |p| {
        if !matches!(
            rot(p.ov)?.state,
            RotationState::Pending
                | RotationState::InProgress
                | RotationState::Skipped
                | RotationState::SiteBroken
        ) {
            return Err(TransitionError::WrongState);
        }
        check_leave(p)?;
        leave(p, outcome::SKIPPED, now)?;
        let r = rot_mut(p.ov);
        r.state = RotationState::Skipped;
        r.snooze_until = Some(snooze.until(now));
        r.retry_after = None;
        r.sub_step = None;
        Ok(())
    })
}

/// `in_progress → site_broken` (§2.3): `retry_after` = now + 7 days, `attempt_count += 1`. The
/// candidate rule of [`abandon`] applies.
pub fn site_broken(ov: &mut Overview, det: &mut Details, now: Ms) -> Result<()> {
    run(ov, det, |p| {
        if rot(p.ov)?.state != RotationState::InProgress {
            return Err(TransitionError::WrongState);
        }
        check_leave(p)?;
        leave(p, outcome::SITE_BROKEN, now)?;
        let r = rot_mut(p.ov);
        r.state = RotationState::SiteBroken;
        r.retry_after = Some(now.saturating_add(RETRY_AFTER_MS));
        r.attempt_count = r.attempt_count.saturating_add(1);
        r.snooze_until = None;
        Ok(())
    })
}

/// `account_closed` (§2.3, §3.1): sub-reason `closed` or `abandoned`, the item is **archived**
/// (`archived_at = now`, never filled, data-model §3.1), `needs_rotation = false`; the reasons are
/// kept (health shows an abandoned account with its leaked password). From `in_progress` (the
/// candidate rule of [`abandon`] applies, including its two `candidate_saved` cases), and in bulk
/// triage from `pending`, `skipped` and `site_broken`, where a stray candidate (left by a two-device
/// merge) goes to history as `unused_candidate`. The password stays in place and in history.
pub fn account_closed(
    ov: &mut Overview,
    det: &mut Details,
    reason: ClosedReason,
    now: Ms,
) -> Result<()> {
    if !reason.is_known() {
        return Err(TransitionError::UnknownValue);
    }
    run_retiring_stray(ov, det, |p| {
        if !matches!(
            rot(p.ov)?.state,
            RotationState::Pending
                | RotationState::InProgress
                | RotationState::Skipped
                | RotationState::SiteBroken
        ) {
            return Err(TransitionError::WrongState);
        }
        check_leave(p)?;
        leave(p, outcome::ACCOUNT_CLOSED, now)?;
        let r = rot_mut(p.ov);
        r.state = RotationState::AccountClosed;
        r.closed_reason = Some(reason);
        r.needs_rotation = false;
        r.sub_step = None;
        r.snooze_until = None;
        r.retry_after = None;
        if p.common.archived_at.is_none() {
            p.common.archived_at = Some(now);
        }
        Ok(())
    })
}

/// The timed transitions (§2.3): `skipped → pending` once `snooze_until` has passed (never for
/// [`SNOOZE_NEVER`]); `site_broken → pending` once `retry_after` has passed and `attempt_count <
/// 3`. Returns whether anything changed. The queue view already treats a due item as ready without
/// this write ([`build_queue`](super::build_queue)).
pub fn apply_due(ov: &mut Overview, det: &mut Details, now: Ms) -> Result<bool> {
    run(ov, det, |p| {
        let r = rot(p.ov)?;
        let due = match r.state {
            RotationState::Skipped => r.snooze_until.is_none_or(|t| t != SNOOZE_NEVER && t <= now),
            RotationState::SiteBroken => {
                r.attempt_count < MAX_AUTO_RETRIES && r.retry_after.is_none_or(|t| t <= now)
            }
            _ => false,
        };
        if due {
            let r = rot_mut(p.ov);
            r.state = RotationState::Pending;
            r.snooze_until = None;
            r.retry_after = None;
        }
        Ok(due)
    })
}

/// Queues the item with `reason` (health's "Add to rotation queue", a manual flag; §3.2):
///
/// - no rotation block → a new `pending` entry;
/// - `rotated` / `account_closed` → re-flag (§2.3 last row): `pending`, `needs_rotation`, the reason
///   added; from `account_closed` also `closed_reason` cleared and **un-archived** (owner to
///   confirm: an archived item is not listed in the queue);
/// - any other state → `needs_rotation` and the reason added, state unchanged.
///
/// `agent_exposure` is reserved (D50) and refused, as are unknown reasons.
pub fn flag(ov: &mut Overview, det: &mut Details, reason: RotationReason, _now: Ms) -> Result<()> {
    if !reason.is_known() || reason == RotationReason::AgentExposure {
        return Err(TransitionError::UnknownValue);
    }
    run(ov, det, |p| {
        let Some(r) = p.ov.rotation.as_mut() else {
            p.ov.rotation = Some(RotationOverview::queued(vec![reason]));
            return Ok(());
        };
        match r.state {
            RotationState::Rotated | RotationState::AccountClosed => {
                if r.state == RotationState::AccountClosed {
                    p.common.archived_at = None;
                }
                r.state = RotationState::Pending;
                r.closed_reason = None;
                r.sub_step = None;
                r.snooze_until = None;
                r.retry_after = None;
            }
            _ => {}
        }
        r.needs_rotation = true;
        if !r.reasons.contains(&reason) {
            r.reasons.push(reason);
        }
        Ok(())
    })
}

/// Takes the item out of the archive (`archived_at`, data-model §3.1; D123). Returns whether
/// anything changed. An item archived because its account was closed is refused
/// ([`TransitionError::WrongState`]): `account_closed` is terminal, only a re-flag ([`flag`]) leaves
/// it, and that un-archives too (§2.3).
pub fn unarchive(ov: &mut Overview) -> Result<bool> {
    if ov.common.archived_at.is_none() {
        return Ok(false);
    }
    if let OverviewBody::Login(l) = &ov.body
        && (l.rotation.as_ref()).is_some_and(|r| r.state == RotationState::AccountClosed)
    {
        return Err(TransitionError::WrongState);
    }
    ov.common.archived_at = None;
    Ok(true)
}

/// The owner changed the login's password by hand (D123, §2.3): call it once the new password is in
/// place and the old one is in the history (a normal edit, "update password" in the browser; never
/// an import or a merge). Returns whether the entry changed.
///
/// - `pending`, `skipped`, `site_broken`, and `in_progress` with no candidate that may be live →
///   `rotated`, as [`confirm_rotated`]; an unused candidate goes to history (`unused_candidate`).
/// - The new password **is** the candidate → that change is confirmed, at any sub-step.
/// - Another password at `submitted` / `verifying` → nothing: the candidate still has to be resolved.
/// - Not in the queue, `rotated`, `account_closed`, or the password was only removed → nothing.
///
/// An entry that breaks the data-model §3.2 rules is left as it is: the edit itself still counts.
/// `attempt_id` is for the logged attempt when none is open.
pub fn password_changed(
    ov: &mut Overview,
    det: &mut Details,
    attempt_id: AttemptId,
    now: Ms,
) -> bool {
    if let OverviewBody::Login(l) = &ov.body
        && !l.rotation.as_ref().is_some_and(|r| {
            matches!(
                r.state,
                RotationState::Pending
                    | RotationState::InProgress
                    | RotationState::Skipped
                    | RotationState::SiteBroken
            )
        })
    {
        return false;
    }
    run_retiring_stray(ov, det, |p| {
        let Some(new) = &p.det.password else {
            return Ok(false);
        };
        let candidate = (p.det.rotation_secret.as_ref()).and_then(|r| r.candidate.as_ref());
        if candidate.is_some_and(|c| c.password == *new) {
            // The candidate is the password already: nothing more to keep of it.
            p.det
                .promote_candidate(p.ov, now, Some(HistoryVia::Manual))?;
        } else {
            if check_leave(p).is_err() {
                return Ok(false);
            }
            if has_candidate(p.det) {
                p.det.retire_candidate(
                    p.ov,
                    CandidateFate::Unused,
                    now,
                    Some(HistoryVia::Manual),
                )?;
            }
        }
        if open_attempt(p.det).is_none() {
            log_attempt(p.det, attempt_id, now);
        }
        end_attempt(p.det, outcome::ROTATED, now);
        set_rotated(p.ov, now);
        Ok(true)
    })
    .unwrap_or(false)
}

fn edit_block(
    ov: &mut Overview,
    det: &mut Details,
    f: impl FnOnce(&mut RotationOverview) -> Result<()>,
) -> Result<()> {
    run(ov, det, |p| {
        rot(p.ov)?;
        f(rot_mut(p.ov))
    })
}

/// Pins (tier 0, "root" accounts) or unpins the item (§2.2).
pub fn pin(ov: &mut Overview, det: &mut Details, pinned: bool) -> Result<()> {
    edit_block(ov, det, |r| {
        r.pinned = pinned;
        Ok(())
    })
}

/// Sets or clears the category override (§2.2 step 1).
pub fn set_category_override(
    ov: &mut Overview,
    det: &mut Details,
    category: Option<Category>,
) -> Result<()> {
    edit_block(ov, det, |r| {
        r.category_override = category.map(|c| c.as_str().to_owned());
        Ok(())
    })
}

/// Stores (or clears) the learned change-password URL (§2.4 step 1). It must be an `https://` URL
/// (D39); it is stored in its normalised form. It may be on another host than the item's: it is
/// only navigated to, and fills there still need an owner-listed URL (M2).
pub fn set_change_url(ov: &mut Overview, det: &mut Details, url: Option<&str>) -> Result<()> {
    let value = match url {
        Some(u) => {
            let n = normalise(u, false).map_err(|_| TransitionError::BadChangeUrl)?;
            if n.scheme != Scheme::Https {
                return Err(TransitionError::BadChangeUrl);
            }
            Some(n.canonical())
        }
        None => None,
    };
    edit_block(ov, det, |r| {
        r.change_url = value;
        Ok(())
    })
}

/// Sets (or clears) the per-item generator policy (§2.5 step 1, data-model §3.2). A map that
/// doesn't follow the schema is refused here (an invalid stored map is ignored when generating).
/// Use [`policy_from_rules`](super::policy_from_rules) to save a preset.
pub fn set_generator_policy(
    ov: &mut Overview,
    det: &mut Details,
    policy: Option<GeneratorPolicy>,
) -> Result<()> {
    if let Some(gp) = &policy {
        super::policy::rules_from_policy(gp).map_err(|_| TransitionError::InvalidPolicy)?;
    }
    edit_block(ov, det, |r| {
        r.generator_policy = policy;
        Ok(())
    })
}

/// Marks a §2.7 sub-task done or dismissed (its flag becomes false).
pub fn dismiss_subtask(ov: &mut Overview, det: &mut Details, which: Subtask) -> Result<()> {
    edit_block(ov, det, |r| {
        if let Some(s) = r.subtasks.as_mut() {
            match which {
                Subtask::TotpSeedExposed => s.totp_seed_exposed = false,
                Subtask::NotesReview => s.notes_review = false,
            }
        }
        Ok(())
    })
}

/// Records on the open attempt how the change page was found and how long `locating` took (§2.4
/// "Measure this step", D50).
pub fn record_discovery(
    ov: &mut Overview,
    det: &mut Details,
    found_by: FoundBy,
    locating_ms: Option<u64>,
) -> Result<()> {
    if !found_by.is_known() {
        return Err(TransitionError::UnknownValue);
    }
    run(ov, det, |p| {
        rot(p.ov)?;
        let a = open_attempt(p.det).ok_or(TransitionError::NoOpenAttempt)?;
        a.found_by = Some(found_by);
        a.locating_ms = locating_ms;
        Ok(())
    })
}

#[cfg(test)]
mod tests;
