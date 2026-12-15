//! Rotation-queue writes (rotation-agent.md §2.3, §2.6; api.md §5.6): one method per transition of
//! [`crate::rotation::transition`]. Each one takes the edit base, applies the pure transition to
//! the decoded parts, sets `updated_at` / `updated_by`, and commits (with the usual conflict
//! handling of §5.5). Each commit is its own request with its own `Idempotency-Key`.

use super::Client;
use super::device::DeviceSigner;
use super::error::Result;
use super::items::{CommitNote, CommitReport, ItemEdit};
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::model::{
    AttemptId, ClosedReason, Details, DetailsBody, FoundBy, GeneratorPolicy, Ms, Overview,
    OverviewBody, QueueSettings, RotationReason, SubStep,
};
use crate::rng::OsRng;
use crate::rotation::{Category, Snooze, Subtask, TransitionError, Works, transition};
use crate::secret::SecretString;

/// Largest `vault_settings.rotation.daily_goal` accepted by
/// [`Client::rotation_set_daily_goal`] (PHASE6-IPC §1).
pub const MAX_DAILY_GOAL: u64 = 500;

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// Edit → transition → commit. `None` from `f` means nothing changed: no commit.
    async fn rotation_edit<R>(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        f: impl FnOnce(&mut Overview, &mut Details, Ms) -> Result<Option<R>, TransitionError>,
    ) -> Result<Option<(R, CommitReport)>> {
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, mut det) = base.parts()?;
        let now = self.config.now();
        let Some(out) = f(&mut ov, &mut det, now)? else {
            return Ok(None);
        };
        ov.common.updated_at = now;
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        let report = self.commit(vault_id, vec![edit], vec![]).await?;
        Ok(Some((out, report)))
    }

    async fn rotation_simple(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        f: impl FnOnce(&mut Overview, &mut Details, Ms) -> Result<(), TransitionError>,
    ) -> Result<CommitReport> {
        let r = self
            .rotation_edit(vault_id, item_id, |o, d, now| f(o, d, now).map(Some))
            .await?;
        // `f` always asks for a commit.
        r.map(|(_, rep)| rep).ok_or(super::error::Error::Protocol(
            "rotation edit did not commit",
        ))
    }

    /// Starts the item (§2.3 `pending → in_progress`, or the manual retry of `site_broken`): a new
    /// attempt with a fresh id, sub-step `locating`. Returns the attempt id.
    pub async fn rotation_start(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<(AttemptId, CommitReport)> {
        let attempt_id = AttemptId::random(&mut OsRng)?;
        let rep = self
            .rotation_simple(vault_id, item_id, |o, d, now| {
                transition::start(o, d, attempt_id, now)
            })
            .await?;
        Ok((attempt_id, rep))
    }

    /// Moves to `signing_in` / `locating`, `submitted` (§2.6 step 4: retry until acknowledged; a
    /// failure leaves `candidate_saved`, which means "might be live") or `verifying`.
    pub async fn rotation_set_sub_step(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        step: SubStep,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, _| {
            transition::set_sub_step(o, d, step)
        })
        .await
    }

    /// §2.6 step 3: saves the candidate on the server **before** anything is typed (M14).
    ///
    /// `password` is the candidate the caller already generated under
    /// [`resolve_for_item`](crate::rotation::resolve_for_item) **and checked against HIBP** (§2.6
    /// step 2, the health module's candidate check, a padded batch of its own): a hit means
    /// generate again, before this call. `origin` is the change form's `https://` origin.
    ///
    /// Returns only when the server acknowledged a revision of this item that holds **this**
    /// candidate. If a differing remote candidate won the merge
    /// ([`CommitNote::RotationAborted`]), the item was purged or the edit became a conflict copy,
    /// or the stored candidate isn't this one, it fails with
    /// [`TransitionError::CandidateNotSaved`]: the caller must not fill. Any other error (offline,
    /// conflict retries exhausted) also means: stop, nothing was sent to the site.
    pub async fn rotation_save_candidate(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        password: SecretString,
        origin: &str,
    ) -> Result<CommitReport> {
        let ours = password.clone_secret();
        let rep = self
            .rotation_simple(vault_id, item_id, |o, d, now| {
                transition::save_candidate(o, d, password, origin, now)
            })
            .await?;
        let not_saved = || super::error::Error::from(TransitionError::CandidateNotSaved);
        let aborted = rep.notes.iter().any(|n| match n {
            CommitNote::RotationAborted { item_id: i }
            | CommitNote::ConflictCopy { item_id: i, .. }
            | CommitNote::Recreated { old_id: i, .. } => *i == item_id,
            _ => false,
        });
        if aborted || !rep.written.iter().any(|(i, _)| *i == item_id) {
            return Err(not_saved());
        }
        // The acknowledged revision (the local view now holds what the server accepted).
        let (_, det) = self.item(&vault_id, &item_id)?;
        let kept = match &det.body {
            DetailsBody::Login(l) => l
                .rotation_secret
                .as_ref()
                .and_then(|r| r.candidate.as_ref())
                .is_some_and(|c| c.password == ours),
            _ => false,
        };
        if !kept {
            return Err(not_saved());
        }
        Ok(rep)
    }

    /// Abandons the attempt before `submitted` (§2.3); a saved candidate goes to history as
    /// `unused_candidate`. See [`transition::abandon`] for the two `candidate_saved` cases.
    pub async fn rotation_abandon(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, transition::abandon)
            .await
    }

    /// Confirms the candidate works (§2.6 step 6): one atomic update to `rotated`.
    pub async fn rotation_confirm(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, transition::confirm_rotated)
            .await
    }

    /// The site rejected the candidate (§2.6 step 7): it goes to history as `rejected_candidate`.
    pub async fn rotation_reject_candidate(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, transition::reject_candidate)
            .await
    }

    /// Resolves an unconfirmed change (§2.6 step 8).
    pub async fn rotation_resolve_unconfirmed(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        works: Works,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, now| {
            transition::resolve_unconfirmed(o, d, works, now)
        })
        .await
    }

    /// Skips / snoozes the item (§2.3, §3.1).
    pub async fn rotation_skip(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        snooze: Snooze,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, now| {
            transition::skip(o, d, snooze, now)
        })
        .await
    }

    /// Marks the site broken (§2.3): retry in 7 days, `attempt_count += 1`.
    pub async fn rotation_site_broken(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, transition::site_broken)
            .await
    }

    /// Marks the account closed or abandoned; the item is archived (§3.1).
    pub async fn rotation_account_closed(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        reason: ClosedReason,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, now| {
            transition::account_closed(o, d, reason, now)
        })
        .await
    }

    /// Writes the timed `skipped` / `site_broken → pending` transition if it is due; `None` when
    /// nothing was due (no commit).
    pub async fn rotation_apply_due(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<Option<CommitReport>> {
        let r = self
            .rotation_edit(vault_id, item_id, |o, d, now| {
                Ok(transition::apply_due(o, d, now)?.then_some(()))
            })
            .await?;
        Ok(r.map(|(_, rep)| rep))
    }

    /// Queues or re-flags the item with `reason` (health's "Add to rotation queue", §3.2).
    pub async fn rotation_flag(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        reason: RotationReason,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, now| {
            transition::flag(o, d, reason, now)
        })
        .await
    }

    /// Pins or unpins the item (tier 0).
    pub async fn rotation_pin(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        pinned: bool,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, _| transition::pin(o, d, pinned))
            .await
    }

    /// Sets or clears the category override.
    pub async fn rotation_set_category(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        category: Option<Category>,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, _| {
            transition::set_category_override(o, d, category)
        })
        .await
    }

    /// Stores or clears the learned change-password URL (`https://` only).
    pub async fn rotation_set_change_url(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: Option<&str>,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, _| {
            transition::set_change_url(o, d, url)
        })
        .await
    }

    /// Sets or clears the item's generator policy override.
    pub async fn rotation_set_generator_policy(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        policy: Option<GeneratorPolicy>,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, _| {
            transition::set_generator_policy(o, d, policy)
        })
        .await
    }

    /// Marks a §2.7 sub-task done or dismissed.
    pub async fn rotation_dismiss_subtask(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        which: Subtask,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, _| {
            transition::dismiss_subtask(o, d, which)
        })
        .await
    }

    /// Sets `vault_settings.rotation.daily_goal` of `vault_id` (rotation-agent §2.8, §3.2): 1 to
    /// [`MAX_DAILY_GOAL`]; anything else is refused with [`TransitionError::UnknownValue`] and
    /// nothing is written. `Ok(None)` when the goal is already that value (no commit).
    pub async fn rotation_set_daily_goal(
        &mut self,
        vault_id: VaultId,
        goal: u64,
    ) -> Result<Option<CommitReport>> {
        if !(1..=MAX_DAILY_GOAL).contains(&goal) {
            return Err(TransitionError::UnknownValue.into());
        }
        let item_id = self
            .settings_item_id(&vault_id)?
            .ok_or(super::error::Error::UnknownItem)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let OverviewBody::VaultSettings(s) = &mut ov.body else {
            return Err(super::error::Error::Protocol(
                "vault_settings item has another type",
            ));
        };
        let q = s.rotation.get_or_insert_with(QueueSettings::default);
        if q.daily_goal == goal {
            return Ok(None);
        }
        q.daily_goal = goal;
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(self.commit(vault_id, vec![edit], vec![]).await?))
    }

    /// Records how the change page was found and how long locating took (§2.4, D50).
    pub async fn rotation_record_discovery(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        found_by: FoundBy,
        locating_ms: Option<u64>,
    ) -> Result<CommitReport> {
        self.rotation_simple(vault_id, item_id, |o, d, _| {
            transition::record_discovery(o, d, found_by, locating_ms)
        })
        .await
    }
}
