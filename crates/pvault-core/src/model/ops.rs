//! Core-enforced rules that span fields or parts (data-model.md §2.4 history, §3.2 rotation invariants,
//! §2.9 single `vault_settings`, §4.2 folder cycles). Times are passed in.

use std::collections::BTreeMap;

use super::common::{CommonDetails, CommonOverview};
use super::enums::{CandidateFate, HistoryReason, HistoryVia, RotationState, SubStep};
use super::login::{HistoryEntry, LoginDetails, LoginOverview};
use super::rotation::{Candidate, RotationDetails};
use super::{Extra, MAX_HISTORY, Ms};
use crate::encoding::ItemId;
use crate::secret::SecretString;

/// A cross-field or cross-part rule is broken, or an operation is not allowed in the current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvariantError {
    /// `rotation.has_candidate` ≠ (`rotation_secret.candidate` present).
    #[error("has_candidate does not mirror the stored candidate")]
    HasCandidateMismatch,
    /// `sub_step` is `candidate_saved`, `submitted` or `verifying` without a candidate.
    #[error("sub_step needs a candidate")]
    SubStepWithoutCandidate,
    /// A candidate is stored while the queue `state` isn't `in_progress` (e.g. a two-device merge kept
    /// one side's candidate and the other side's state).
    #[error("a candidate is stored outside in_progress")]
    CandidateOutsideInProgress,
    /// `has_password` ≠ (`password` present).
    #[error("has_password does not mirror the password")]
    HasPasswordMismatch,
    /// `otp_kind` ≠ `otp.kind`.
    #[error("otp_kind does not mirror the OTP")]
    OtpKindMismatch,
    /// The item has no rotation block in its overview.
    #[error("item is not in the rotation queue")]
    NotInQueue,
    /// A candidate is already saved; it must be promoted or retired first.
    #[error("a candidate is already saved")]
    CandidateExists,
    /// No candidate is saved.
    #[error("no candidate saved")]
    NoCandidate,
}

impl InvariantError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::HasCandidateMismatch => "has_candidate_mismatch",
            Self::SubStepWithoutCandidate => "sub_step_without_candidate",
            Self::CandidateOutsideInProgress => "candidate_outside_in_progress",
            Self::HasPasswordMismatch => "has_password_mismatch",
            Self::OtpKindMismatch => "otp_kind_mismatch",
            Self::NotInQueue => "not_in_queue",
            Self::CandidateExists => "candidate_exists",
            Self::NoCandidate => "no_candidate",
        }
    }
}

/// Checks the mirrors between a login's two parts: `has_password`, `otp_kind`, `has_candidate`, and the
/// rules `sub_step ∈ {candidate_saved, submitted, verifying} ⇒ has_candidate` and `has_candidate ⇒
/// state = in_progress` (data-model.md §3.2).
/// Passkeys are checked separately ([`passkeys_consistent`]) because a mismatch is shown as an error,
/// not refused.
pub fn check_login_invariants(
    ov: &LoginOverview,
    det: &LoginDetails,
) -> Result<(), InvariantError> {
    if ov.has_password != det.password.is_some() {
        return Err(InvariantError::HasPasswordMismatch);
    }
    if ov.otp_kind.as_ref() != det.otp.as_ref().map(|o| &o.kind) {
        return Err(InvariantError::OtpKindMismatch);
    }
    let has = det
        .rotation_secret
        .as_ref()
        .is_some_and(|r| r.candidate.is_some());
    match &ov.rotation {
        Some(r) => {
            if r.has_candidate != has {
                return Err(InvariantError::HasCandidateMismatch);
            }
            if r.sub_step.as_ref().is_some_and(SubStep::needs_candidate) && !r.has_candidate {
                return Err(InvariantError::SubStepWithoutCandidate);
            }
            if r.has_candidate && r.state != RotationState::InProgress {
                return Err(InvariantError::CandidateOutsideInProgress);
            }
        }
        None if has => return Err(InvariantError::HasCandidateMismatch),
        None => {}
    }
    Ok(())
}

/// Whether the overview's `passkeys` and the details' `passkey_secrets` have the same `credential_id`
/// set, with no duplicates. A mismatch makes the passkeys unusable and is shown as an error, never
/// silently fixed (data-model.md §2.4).
pub fn passkeys_consistent(ov: &LoginOverview, det: &LoginDetails) -> bool {
    let mut a: Vec<&[u8]> = ov
        .passkeys
        .iter()
        .map(|p| p.credential_id.as_slice())
        .collect();
    let mut b: Vec<&[u8]> = det
        .passkey_secrets
        .iter()
        .map(|p| p.credential_id.as_slice())
        .collect();
    a.sort_unstable();
    b.sort_unstable();
    let unique = a.windows(2).all(|w| w[0] != w[1]);
    unique && a == b
}

/// Whether the overview's `attachment_count` (absent = 0) matches the details' attachment list.
pub fn attachments_consistent(ov: &CommonOverview, det: &CommonDetails) -> bool {
    usize::try_from(ov.attachment_count.unwrap_or(0)).ok() == Some(det.attachments.len())
}

/// The one `vault_settings` item to keep when a vault has several (a client bug or a merge): the
/// lowest `item_id`, compared bytewise, among those that are neither a conflict copy (`conflict_of`
/// set) nor trashed; the others are trashed (data-model.md §2.9). Input: each `vault_settings` item's
/// id and common overview. `None` if no item qualifies.
pub fn canonical_vault_settings<'a>(
    items: impl IntoIterator<Item = (ItemId, &'a CommonOverview)>,
) -> Option<ItemId> {
    items
        .into_iter()
        .filter(|(_, c)| c.conflict_of.is_none() && !c.is_trashed())
        .map(|(id, _)| id)
        .min()
}

/// Effective parent of each folder (data-model.md §4.2): a folder on a `parent_id` cycle (including
/// its own parent) is shown at the top level, and so is one whose parent is not a known folder. Other
/// folders keep their parent, even if it sits on a cycle. Input: `(folder item_id, parent_id)`; for a
/// repeated id the last entry wins. Linear time.
pub fn effective_folder_parents(
    folders: &[(ItemId, Option<ItemId>)],
) -> BTreeMap<ItemId, Option<ItemId>> {
    let parent: BTreeMap<ItemId, Option<ItemId>> = folders.iter().copied().collect();
    let mut out: BTreeMap<ItemId, Option<ItemId>> = BTreeMap::new();
    // 0 = unvisited, 1 = on the current path, 2 = done.
    let mut state: BTreeMap<ItemId, u8> = BTreeMap::new();
    for &start in parent.keys() {
        if state.contains_key(&start) {
            continue;
        }
        let mut path: Vec<ItemId> = Vec::new();
        let mut cur = Some(start);
        while let Some(id) = cur {
            match state.get(&id) {
                Some(1) => {
                    // A cycle: everything on the path from `id` onwards.
                    let at = path.iter().position(|p| *p == id).unwrap_or(0);
                    for p in &path[at..] {
                        out.insert(*p, None);
                    }
                    break;
                }
                Some(_) => break,
                None => {}
            }
            if !parent.contains_key(&id) {
                break;
            }
            state.insert(id, 1);
            path.push(id);
            cur = parent[&id];
        }
        for p in path {
            state.insert(p, 2);
            out.entry(p)
                .or_insert_with(|| parent[&p].filter(|q| parent.contains_key(q)));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------

fn push_history(det: &mut LoginDetails, entry: HistoryEntry) {
    det.history.insert(0, entry);
    det.history.truncate(MAX_HISTORY);
}

fn clear_candidate_sub_step(ov: &mut LoginOverview) {
    if let Some(r) = ov.rotation.as_mut() {
        r.has_candidate = false;
        if r.sub_step.as_ref().is_some_and(SubStep::needs_candidate) {
            r.sub_step = None;
        }
    }
}

impl LoginDetails {
    /// Sets (or with `None` clears) the password. If it differs from the current one (constant-time
    /// compare), the old value is pushed to `history` with `reason` / `via` (newest first, capped at
    /// [`MAX_HISTORY`]), and `has_password` / `password_updated_at` are updated in `ov`. The core does
    /// this, not the UI (data-model.md §2.4). Returns whether anything changed. The caller updates
    /// `updated_at` / `updated_by` and the revision.
    pub fn set_password(
        &mut self,
        ov: &mut LoginOverview,
        new: Option<SecretString>,
        now: Ms,
        reason: HistoryReason,
        via: Option<HistoryVia>,
    ) -> bool {
        let same = match (&self.password, &new) {
            (None, None) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        if same {
            return false;
        }
        if let Some(old) = self.password.take() {
            push_history(
                self,
                HistoryEntry {
                    password: old,
                    retired_at: now,
                    reason,
                    via,
                    extra: Extra::default(),
                },
            );
        }
        ov.has_password = new.is_some();
        ov.password_updated_at = Some(now);
        self.password = new;
        true
    }

    /// Saves a rotation candidate before it is submitted (rotation-agent.md §2.6): sets
    /// `has_candidate` and `sub_step = candidate_saved`. The item must be in the queue and hold no
    /// candidate. The commit must be acknowledged by the server before any fill (api.md §5.6).
    pub fn save_candidate(
        &mut self,
        ov: &mut LoginOverview,
        candidate: Candidate,
    ) -> Result<(), InvariantError> {
        let r = ov.rotation.as_mut().ok_or(InvariantError::NotInQueue)?;
        let secret = self
            .rotation_secret
            .get_or_insert_with(RotationDetails::default);
        if secret.candidate.is_some() {
            return Err(InvariantError::CandidateExists);
        }
        secret.candidate = Some(candidate);
        r.has_candidate = true;
        r.sub_step = Some(SubStep::CandidateSaved);
        Ok(())
    }

    /// Promotes the candidate to `password`; the old password goes to history as `rotated`. Clears
    /// `has_candidate` and a candidate sub-step, sets `last_rotated_at`. The queue `state` is left to
    /// the caller (rotation-agent.md §2.3).
    pub fn promote_candidate(
        &mut self,
        ov: &mut LoginOverview,
        now: Ms,
        via: Option<HistoryVia>,
    ) -> Result<(), InvariantError> {
        let c = self.take_candidate(ov)?;
        self.set_password(ov, Some(c.password), now, HistoryReason::Rotated, via);
        clear_candidate_sub_step(ov);
        if let Some(r) = ov.rotation.as_mut() {
            r.last_rotated_at = Some(now);
        }
        Ok(())
    }

    /// Moves the candidate to history with the reason for `fate` (`unused_candidate`,
    /// `rejected_candidate`, `unresolved_candidate`); a candidate is never just dropped.
    pub fn retire_candidate(
        &mut self,
        ov: &mut LoginOverview,
        fate: CandidateFate,
        now: Ms,
        via: Option<HistoryVia>,
    ) -> Result<(), InvariantError> {
        let c = self.take_candidate(ov)?;
        push_history(
            self,
            HistoryEntry {
                password: c.password,
                retired_at: now,
                reason: fate.history_reason(),
                via,
                extra: Extra::default(),
            },
        );
        clear_candidate_sub_step(ov);
        Ok(())
    }

    fn take_candidate(&mut self, ov: &LoginOverview) -> Result<Candidate, InvariantError> {
        if ov.rotation.is_none() {
            return Err(InvariantError::NotInQueue);
        }
        self.rotation_secret
            .as_mut()
            .and_then(|r| r.candidate.take())
            .ok_or(InvariantError::NoCandidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AttemptId, RotationOverview, RotationReason};

    fn id(b: u8) -> ItemId {
        ItemId::from_bytes([b; 16])
    }

    #[test]
    fn folder_cycles_go_to_top_level() {
        // 1 -> 2 -> 3 -> 1 (cycle), 4 -> 3 (into the cycle), 5 -> 5 (self), 6 -> 9 (missing), 7 top.
        let input = [
            (id(1), Some(id(2))),
            (id(2), Some(id(3))),
            (id(3), Some(id(1))),
            (id(4), Some(id(3))),
            (id(5), Some(id(5))),
            (id(6), Some(id(9))),
            (id(7), None),
            (id(8), Some(id(7))),
        ];
        let out = effective_folder_parents(&input);
        assert_eq!(out[&id(1)], None);
        assert_eq!(out[&id(2)], None);
        assert_eq!(out[&id(3)], None);
        assert_eq!(out[&id(4)], Some(id(3)));
        assert_eq!(out[&id(5)], None);
        assert_eq!(out[&id(6)], None);
        assert_eq!(out[&id(7)], None);
        assert_eq!(out[&id(8)], Some(id(7)));
        assert_eq!(out.len(), 8);
    }

    #[test]
    fn long_folder_chain_is_linear() {
        let n = 20_000u32;
        let ids: Vec<ItemId> = (0..n)
            .map(|i| {
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&i.to_be_bytes());
                ItemId::from_bytes(b)
            })
            .collect();
        let input: Vec<_> = (0..n as usize)
            .map(|i| (ids[i], Some(ids[(i + 1) % n as usize])))
            .collect();
        let out = effective_folder_parents(&input);
        assert!(out.values().all(Option::is_none));
    }

    #[test]
    fn vault_settings_lowest_id() {
        let plain = CommonOverview::new("Personal", 1);
        let mut copy = CommonOverview::new("Personal", 2);
        copy.conflict_of = Some(id(3));
        let mut trashed = CommonOverview::new("Personal", 3);
        trashed.trashed_at = Some(4);
        assert_eq!(
            canonical_vault_settings([(id(3), &plain), (id(1), &plain), (id(2), &plain)]),
            Some(id(1))
        );
        // A conflict copy or a trashed item is never canonical, even with the lowest id.
        assert_eq!(
            canonical_vault_settings([(id(3), &plain), (id(1), &copy), (id(2), &trashed)]),
            Some(id(3))
        );
        assert_eq!(canonical_vault_settings([(id(1), &copy)]), None);
        assert_eq!(canonical_vault_settings([]), None);
    }

    fn pw(s: &str) -> SecretString {
        SecretString::from_str_copy(s)
    }

    #[test]
    fn password_history_and_candidates() {
        let mut ov = LoginOverview::default();
        let mut det = LoginDetails::default();
        assert!(det.set_password(
            &mut ov,
            Some(pw("synthetic-1")),
            10,
            HistoryReason::Edited,
            None
        ));
        assert!(det.history.is_empty());
        assert!(!det.set_password(
            &mut ov,
            Some(pw("synthetic-1")),
            11,
            HistoryReason::Edited,
            None
        ));
        assert!(det.set_password(
            &mut ov,
            Some(pw("synthetic-2")),
            12,
            HistoryReason::Edited,
            None
        ));
        assert_eq!(det.history.len(), 1);
        assert_eq!(det.history[0].password, pw("synthetic-1"));
        assert_eq!(ov.password_updated_at, Some(12));
        check_login_invariants(&ov, &det).unwrap();

        let cand = || Candidate {
            password: pw("synthetic-candidate"),
            generated_at: 20,
            attempt_id: AttemptId::from_bytes([7; 16]),
            origin: "https://example.test".into(),
            extra: Extra::default(),
        };
        assert_eq!(
            det.save_candidate(&mut ov, cand()),
            Err(InvariantError::NotInQueue)
        );
        ov.rotation = Some(RotationOverview::queued(vec![RotationReason::Imported]));
        // A candidate outside `in_progress` breaks the rules (a stray left by a merge).
        det.save_candidate(&mut ov, cand()).unwrap();
        assert_eq!(
            check_login_invariants(&ov, &det),
            Err(InvariantError::CandidateOutsideInProgress)
        );
        assert_eq!(
            InvariantError::CandidateOutsideInProgress.code(),
            "candidate_outside_in_progress"
        );
        det.retire_candidate(&mut ov, CandidateFate::Unused, 19, None)
            .unwrap();
        ov.rotation.as_mut().unwrap().state = RotationState::InProgress;
        det.save_candidate(&mut ov, cand()).unwrap();
        check_login_invariants(&ov, &det).unwrap();
        assert_eq!(
            det.save_candidate(&mut ov, cand()),
            Err(InvariantError::CandidateExists)
        );

        det.promote_candidate(&mut ov, 30, Some(HistoryVia::Manual))
            .unwrap();
        assert_eq!(det.password, Some(pw("synthetic-candidate")));
        assert_eq!(det.history[0].password, pw("synthetic-2"));
        assert_eq!(det.history[0].reason, HistoryReason::Rotated);
        let r = ov.rotation.as_ref().unwrap();
        assert!(!r.has_candidate && r.sub_step.is_none() && r.last_rotated_at == Some(30));
        check_login_invariants(&ov, &det).unwrap();
        assert_eq!(
            det.promote_candidate(&mut ov, 31, None),
            Err(InvariantError::NoCandidate)
        );

        det.save_candidate(&mut ov, cand()).unwrap();
        det.retire_candidate(&mut ov, CandidateFate::Rejected, 40, None)
            .unwrap();
        assert_eq!(det.history[0].reason, HistoryReason::RejectedCandidate);
        assert_eq!(det.history.len(), 4);
        check_login_invariants(&ov, &det).unwrap();

        // Mirror violations.
        ov.rotation.as_mut().unwrap().has_candidate = true;
        assert_eq!(
            check_login_invariants(&ov, &det),
            Err(InvariantError::HasCandidateMismatch)
        );
        ov.rotation.as_mut().unwrap().has_candidate = false;
        ov.rotation.as_mut().unwrap().sub_step = Some(SubStep::Submitted);
        assert_eq!(
            check_login_invariants(&ov, &det),
            Err(InvariantError::SubStepWithoutCandidate)
        );
        ov.rotation.as_mut().unwrap().sub_step = None;
        ov.has_password = false;
        assert_eq!(
            check_login_invariants(&ov, &det),
            Err(InvariantError::HasPasswordMismatch)
        );
    }

    #[test]
    fn history_is_capped() {
        let mut ov = LoginOverview::default();
        let mut det = LoginDetails::default();
        for i in 0..150u64 {
            det.set_password(
                &mut ov,
                Some(pw(&format!("synthetic-{i}"))),
                i,
                HistoryReason::Edited,
                None,
            );
        }
        assert_eq!(det.history.len(), MAX_HISTORY);
        assert_eq!(det.history[0].password, pw("synthetic-148"));
        assert_eq!(det.history[99].password, pw("synthetic-49"));
    }
}
