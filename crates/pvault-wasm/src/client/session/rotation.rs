//! The rotation queue and vault health in the standalone extension (Phase 6, docs/PHASE6-IPC.md §2,
//! §4, §5, §6). Every rule is `pvault_core`'s (`rotation`, `health`, `Client::rotation_*`,
//! `Client::rotation_generate`, `Client::personal_vault_id`) and every JSON shape is the core view's,
//! shared with the daemon's native-messaging kinds, so the extension has one code path for both modes.
//!
//! - **RAM only** ([`Ram`], dropped with the session on lock or close): the attempt ids this session
//!   started (§4 "unconfirmed"), the HIBP results (D3) and the running full check.
//! - **Fills** (`rotation_fill_values`, `fill_values_which`) go through the same matcher / D49 frame /
//!   D24 checks as `fill_values` ([`Session::fill_parts`]). A learned change URL, a candidate's
//!   `origin` or a quirk / discovery URL never authorises a fill or widens where one goes (M2,
//!   security review): only the item's own URL rules decide.
//! - **HIBP pacing** (§2): `hibp_check_step` sends at most one batch per call and says when to call
//!   again (≥ [`HIBP_MIN_INTERVAL_MS`], so ≤ 20 requests a minute; longer after a retryable error);
//!   the extension's background script keeps the timer. A full check runs once per unlock, then every
//!   [`HIBP_RECHECK_MS`]. D24 sensitive items are skipped (health's "no details" path).

use std::collections::BTreeSet;

use pvault_core::client::{Error, Transport, hibp_retryable};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::generator::PageHints;
use pvault_core::health::view::{CheckState, HealthViewItem, health_json};
use pvault_core::health::{
    BreachResults, HealthItem, HealthReport, HibpCheck, expiring_cards, health_report,
};
use pvault_core::matcher::normalise;
use pvault_core::matcher::view::{RotationFlags, matches_json_with_rotation};
use pvault_core::model::{
    AttemptId, ClosedReason, Details, DetailsBody, FoundBy, Ms, Overview, OverviewBody,
    RotationState, SubStep,
};
use pvault_core::rng::OsRng;
use pvault_core::rotation::policy_from_json;
use pvault_core::rotation::view::{
    QueueInput, ViewItem, current_attempt, current_json, generate_json, item_unconfirmed,
    learn_url_json, queue_json, typed_json, vault_queue_settings,
};
use pvault_core::rotation::{QueueContext, Snooze, Works};
use pvault_core::secret::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Session, ce, now_ms, secret_json};
use crate::Code;
use crate::client::view::{self, Use};

/// Least time between two HIBP requests of the full check (§2: ≤ 20 a minute).
pub(crate) const HIBP_MIN_INTERVAL_MS: u64 = 3_000;
/// A full check runs once per unlock, then this long after the last one finished (§2).
pub(crate) const HIBP_RECHECK_MS: u64 = 24 * 60 * 60 * 1_000;
/// Back-off after `502 upstream_unavailable` (§2).
pub(crate) const HIBP_BACKOFF_UPSTREAM_MS: u64 = 5 * 60 * 1_000;
/// Back-off after another retryable failure (no response, `503`) and after a failed check.
pub(crate) const HIBP_BACKOFF_OTHER_MS: u64 = 60 * 1_000;

/// A full HIBP check in progress.
struct Run {
    check: HibpCheck,
    /// Index of the next batch to send.
    next: usize,
    /// Items in the check.
    total: usize,
}

/// The session's rotation and health state, in RAM only (D3; gone with the session).
#[derive(Default)]
pub(crate) struct Ram {
    /// Attempt ids this session started (PHASE6-IPC §4). Per unlock and per connection by
    /// construction (review 2 M-2): the session *is* the unlock and the extension's only
    /// "connection", and this set goes with it on lock or close, so a `candidate_saved` item left
    /// by a crashed browser shows as unconfirmed after the next unlock. The daemon keeps the same
    /// rule with an explicit connection id (`backend::rotation::Started`).
    started: BTreeSet<AttemptId>,
    /// HIBP results per item, for the current passwords.
    breaches: BreachResults,
    /// The running full check.
    run: Option<Run>,
    /// When the last full check finished.
    checked_at: Option<Ms>,
    /// Items in the last full check (what `hibp_check_step` reports while idle).
    last_total: usize,
    /// No HIBP request before this time (pacing and back-off).
    not_before: Ms,
    /// The last check stopped on this non-retryable error.
    failed: Option<Code>,
}

/// One item read for a view: id, revision, overview, details when read.
type Loaded = (ItemId, u64, Overview, Option<Details>);

/// `{passwordrules, min_length, max_length}` from the change form (§3 `page_hints`).
#[derive(Deserialize, Default)]
struct Hints {
    passwordrules: Option<String>,
    min_length: Option<usize>,
    max_length: Option<usize>,
}

/// `hibp_check_step`'s answer.
#[derive(Serialize)]
struct StepOut {
    done: usize,
    total: usize,
    next_after_ms: u64,
}

fn login_rotation_state(ov: &Overview) -> Option<&RotationState> {
    match &ov.body {
        OverviewBody::Login(l) => l.rotation.as_ref().map(|r| &r.state),
        _ => None,
    }
}

fn is_login(ov: &Overview) -> bool {
    matches!(ov.body, OverviewBody::Login(_))
}

impl<T: Transport> Session<T> {
    // --- reads ---------------------------------------------------------------------------------

    /// `vault` or, when `None`, the personal vault (`Client::personal_vault_id`). `unknown_vault` for
    /// a vault not in the verified account head.
    fn view_vault(&self, vault: Option<VaultId>) -> Result<VaultId, Code> {
        match vault {
            Some(v) if self.client.vault_ids().contains(&v) => Ok(v),
            Some(_) => Err("unknown_vault"),
            None => self.client.personal_vault_id().map_err(|e| e.code()),
        }
    }

    /// Every item of `vault` with its revision; details for the items `want` picks.
    fn load(&self, vault: &VaultId, want: impl Fn(&Overview) -> bool) -> Result<Vec<Loaded>, Code> {
        let revisions = &self.client.vault(vault).map_err(ce)?.records;
        let mut out = Vec::new();
        for (id, ov) in self.client.overviews(vault).map_err(ce)? {
            let rev = revisions.get(&id).map_or(0, |r| r.revision);
            let det = if want(&ov) {
                Some(self.parts(vault, &id)?.1)
            } else {
                None
            };
            out.push((id, rev, ov, det));
        }
        Ok(out)
    }

    /// Details for health: logins whose details don't need the D24 re-auth.
    fn load_for_health(&self, vault: &VaultId) -> Result<Vec<Loaded>, Code> {
        self.load(vault, |ov| {
            is_login(ov) && !ov.common.is_trashed() && !ov.common.details_need_reauth()
        })
    }

    fn report_of(&self, loaded: &[Loaded]) -> HealthReport {
        let items: Vec<HealthItem<'_>> = loaded
            .iter()
            .map(|(id, _, ov, det)| HealthItem {
                item_id: *id,
                overview: ov,
                details: det.as_ref(),
            })
            .collect();
        health_report(&items, &self.rotation.breaches, now_ms(&self.client))
    }

    fn check_state(&self) -> CheckState {
        match (&self.rotation.run, self.rotation.failed) {
            (Some(r), _) => CheckState::Running {
                done: r.total - r.check.remaining(),
                total: r.total,
            },
            (None, Some(code)) => CheckState::Failed { code },
            (None, None) => CheckState::Idle,
        }
    }

    /// `rotationQueue`: the queue view of `vault` (the personal vault when `None`), PHASE6-IPC §6.1.
    /// `day_start_ms` = the owner's local midnight. Metadata only.
    pub(crate) fn rotation_queue(
        &self,
        day_start_ms: u64,
        vault: Option<VaultId>,
    ) -> Result<String, Code> {
        let vault = self.view_vault(vault)?;
        // Details of the items in rotation (attempts; nothing secret leaves this function), plus the
        // health report for the breached / reuse order keys.
        let loaded = self.load(&vault, |ov| login_rotation_state(ov).is_some())?;
        let report = self.report_of(&self.load_for_health(&vault)?);
        let ctx = QueueContext {
            breached: report.breached_ids(),
            reuse_group_size: report.reuse_group_sizes(),
        };
        let items: Vec<ViewItem<'_>> = loaded
            .iter()
            .map(|(id, rev, ov, det)| ViewItem {
                item_id: *id,
                revision: *rev,
                overview: ov,
                details: det.as_ref(),
            })
            .collect();
        Ok(queue_json(&QueueInput {
            vault_id: vault,
            items: &items,
            settings: vault_queue_settings(&items),
            ctx: &ctx,
            started_here: &self.rotation.started,
            now: now_ms(&self.client),
            day_start: day_start_ms,
            health_checked_at: self.rotation.checked_at,
        }))
    }

    /// `healthReport`: the health view of `vault` (the personal vault when `None`), PHASE6-IPC §6.4,
    /// from this session's HIBP results. Metadata only.
    pub(crate) fn health_report(&self, vault: Option<VaultId>) -> Result<String, Code> {
        let vault = self.view_vault(vault)?;
        let loaded = self.load_for_health(&vault)?;
        let report = self.report_of(&loaded);
        let items: Vec<HealthViewItem<'_>> = loaded
            .iter()
            .map(|(id, rev, ov, _)| HealthViewItem {
                item_id: *id,
                revision: *rev,
                overview: ov,
            })
            .collect();
        let ovs = self.client.overviews(&vault).map_err(ce)?;
        let cards = expiring_cards(ovs.iter().map(|(id, ov)| (*id, ov)), now_ms(&self.client));
        Ok(health_json(
            &vault,
            &report,
            &items,
            &cards,
            self.rotation.checked_at,
            self.check_state(),
        ))
    }

    /// The view item of `(vault, item)` with its details (for §4).
    fn loaded_one(&self, vault: &VaultId, item: &ItemId) -> Result<Loaded, Code> {
        let (ov, det) = self.parts(vault, item)?;
        let rev = self
            .client
            .vault(vault)
            .map_err(ce)?
            .records
            .get(item)
            .map_or(0, |r| r.revision);
        Ok((*item, rev, ov, Some(det)))
    }

    fn unconfirmed_here(&self, l: &Loaded) -> bool {
        item_unconfirmed(
            &ViewItem {
                item_id: l.0,
                revision: l.1,
                overview: &l.2,
                details: l.3.as_ref(),
            },
            &self.rotation.started,
        )
    }

    /// `rotationCurrent`: the rotation for this tab, PHASE6-IPC §6.2, or `null`. Standalone mode has
    /// no desktop open target, so it is the best-ranked fill match for `url` (the item's own rules,
    /// not a sibling, not a `copy_only` frame) that is `in_progress`, else the best-ranked one shown
    /// as unconfirmed (§4).
    pub(crate) fn rotation_current(
        &self,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<String, Code> {
        let rows = self.rows()?;
        let m = view::match_web(&self.matcher, &rows, url, top_url);
        let mut pick: Option<(VaultId, Loaded)> = None;
        let mut fallback: Option<(VaultId, Loaded)> = None;
        for (r, _, _) in &m.matches {
            let Some(state) = login_rotation_state(&r.overview) else {
                continue;
            };
            // Only a fill match, not a `copy_only` frame (review 2 L-4, as the daemon).
            if !matches!(
                view::use_of(&self.matcher, &rows, &r.vault_id, &r.item_id, url, top_url),
                Use::Fill
            ) {
                continue;
            }
            let l = self.loaded_one(&r.vault_id, &r.item_id)?;
            if *state == RotationState::InProgress {
                pick = Some((r.vault_id, l));
                break;
            }
            if fallback.is_none() && self.unconfirmed_here(&l) {
                fallback = Some((r.vault_id, l));
            }
        }
        let pick = pick.or(fallback);
        Ok(match &pick {
            Some((v, (id, rev, ov, det))) => current_json(
                v,
                Some(&ViewItem {
                    item_id: *id,
                    revision: *rev,
                    overview: ov,
                    details: det.as_ref(),
                }),
                &self.rotation.started,
            ),
            None => current_json(&VaultId::from_bytes([0; 16]), None, &self.rotation.started),
        })
    }

    /// `matchWeb` with each entry's `rotation: {in_progress, unconfirmed}` (PHASE6-IPC §3).
    pub(crate) fn match_web_rotation(
        &self,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<String, Code> {
        let rows = self.rows()?;
        let m = view::match_web(&self.matcher, &rows, url, top_url);
        Ok(matches_json_with_rotation(&m, |r| {
            let in_progress = login_rotation_state(&r.overview) == Some(&RotationState::InProgress);
            let unconfirmed = login_rotation_state(&r.overview).is_some()
                && self
                    .loaded_one(&r.vault_id, &r.item_id)
                    .is_ok_and(|l| self.unconfirmed_here(&l));
            RotationFlags {
                in_progress,
                unconfirmed,
            }
        }))
    }

    // --- fills -----------------------------------------------------------------------------------

    /// `rotationFillValues`: `{username, current, candidate}` for the change form in `url` (tab
    /// `top_url`). **A secret.** The same checks as `fill_values` (`no_match`, `copy_only`,
    /// `not_fill_eligible`, `reauth_required`), and only with a saved candidate (`no_candidate`).
    pub(crate) fn rotation_fill_values(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<Zeroizing<String>, Code> {
        let (ov, det) = self.fill_parts(vault_id, item_id, url, top_url, false)?;
        let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
            return Err("not_fill_eligible");
        };
        let candidate = ld
            .rotation_secret
            .as_ref()
            .and_then(|r| r.candidate.as_ref())
            .ok_or("no_candidate")?;
        #[derive(Serialize)]
        struct Out<'a> {
            username: Option<&'a str>,
            current: Option<&'a str>,
            candidate: &'a str,
        }
        let out = Out {
            username: lo.username.as_deref(),
            current: ld.password.as_ref().map(SecretString::expose_secret),
            candidate: candidate.password.expose_secret(),
        };
        let len = out.username.map_or(0, str::len)
            + out.current.map_or(0, str::len)
            + out.candidate.len();
        Ok(secret_json(&out, len))
    }

    /// `fillValues` with `which` (PHASE6-IPC §3): `"current"` (or `None`) = `fill_values`;
    /// `"candidate"` = `{username, password}` with the saved candidate as `password` (`no_candidate`
    /// without one), after the same checks. Anything else is `bad_which`.
    pub(crate) fn fill_values_which(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
        allow_sibling: bool,
        which: Option<&str>,
    ) -> Result<Zeroizing<String>, Code> {
        match which {
            None | Some("current") => {
                return self.fill_values(vault_id, item_id, url, top_url, allow_sibling);
            }
            Some("candidate") => {}
            Some(_) => return Err("bad_which"),
        }
        let (ov, det) = self.fill_parts(vault_id, item_id, url, top_url, allow_sibling)?;
        let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
            return Err("not_fill_eligible");
        };
        let c = ld
            .rotation_secret
            .as_ref()
            .and_then(|r| r.candidate.as_ref())
            .ok_or("no_candidate")?;
        #[derive(Serialize)]
        struct Out<'a> {
            username: Option<&'a str>,
            password: &'a str,
        }
        let out = Out {
            username: lo.username.as_deref(),
            password: c.password.expose_secret(),
        };
        let len = out.username.map_or(0, str::len) + out.password.len();
        Ok(secret_json(&out, len))
    }

    // --- writes ----------------------------------------------------------------------------------

    fn revision_after(rep: &pvault_core::client::CommitReport, item_id: &ItemId) -> u64 {
        rep.written
            .iter()
            .find(|(i, _)| i == item_id)
            .map_or(0, |(_, r)| *r)
    }

    /// `rotationStart`: `{attempt_id, revision}`; the attempt id is remembered as started here (§4).
    pub(crate) async fn rotation_start(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<String, Code> {
        let (attempt_id, rep) = self
            .client
            .rotation_start(vault_id, item_id)
            .await
            .map_err(ce)?;
        self.rotation.started.insert(attempt_id);
        Ok(view::to_json(&serde_json::json!({
            "attempt_id": attempt_id.to_b64url(),
            "revision": Self::revision_after(&rep, &item_id),
        })))
    }

    /// `rotationRecordDiscovery`: `found_by` ∈ `learned`, `quirks`, `well_known`, `heuristics`,
    /// `by_hand` (else `unknown_value`).
    pub(crate) async fn rotation_record_discovery(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        found_by: &str,
        locating_ms: Option<u64>,
    ) -> Result<(), Code> {
        self.client
            .rotation_record_discovery(
                vault_id,
                item_id,
                FoundBy::parse(found_by.to_owned()),
                locating_ms,
            )
            .await
            .map(drop)
            .map_err(ce)
    }

    /// `rotationSetSubStep`: `signing_in` or `verifying` only (§3; else `bad_sub_step`).
    pub(crate) async fn rotation_set_sub_step(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        sub_step: &str,
    ) -> Result<(), Code> {
        let step = match sub_step {
            "signing_in" => SubStep::SigningIn,
            "verifying" => SubStep::Verifying,
            _ => return Err("bad_sub_step"),
        };
        self.client
            .rotation_set_sub_step(vault_id, item_id, step)
            .await
            .map(drop)
            .map_err(ce)
    }

    /// `rotationSubmitted`: sub-step `submitted` (§2.6 step 4; the extension retries until this
    /// succeeds).
    pub(crate) async fn rotation_submitted(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<(), Code> {
        self.client
            .rotation_set_sub_step(vault_id, item_id, SubStep::Submitted)
            .await
            .map(drop)
            .map_err(ce)
    }

    /// `rotationGenerate`: PHASE6-IPC §6.3, only after the server acknowledged the candidate.
    /// `url` must be a fillable match of the item by its own rules (M2: `no_match`, `copy_only`, like
    /// `fill_values`); its origin is the candidate's `origin`. `hints_json` = `{passwordrules,
    /// min_length, max_length}` or `None` (`bad_page_hints` if it doesn't parse; a malformed
    /// `passwordrules` is ignored and reported as `page_rules_ignored`). Never the password.
    pub(crate) async fn rotation_generate(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
        hints_json: Option<&str>,
    ) -> Result<String, Code> {
        let hints: Hints = match hints_json {
            None => Hints::default(),
            Some(s) => serde_json::from_str(s).map_err(|_| "bad_page_hints")?,
        };
        let rows = self.rows()?;
        match view::use_of(&self.matcher, &rows, &vault_id, &item_id, url, top_url) {
            Use::Fill => {}
            Use::CopyOnly => return Err("copy_only"),
            Use::SiblingFill | Use::NoMatch => return Err("no_match"),
        }
        drop(rows);
        let origin = normalise(url, false).map_err(|e| e.code())?.origin_string();
        let page = PageHints {
            passwordrules: hints.passwordrules,
            min_length: hints.min_length,
            max_length: hints.max_length,
        };
        let c = self
            .client
            .rotation_generate(vault_id, item_id, Some(&page), &origin)
            .await
            .map_err(|e| e.code())?;
        Ok(generate_json(c.revision, &c.resolved))
    }

    /// `rotationSaveTyped`: a password the owner typed in the side panel (never in the page)
    /// becomes the candidate (rotation-agent §2.5, §10 Q8). `url` must be a fillable match of the
    /// item by its own rules (`no_match`, `copy_only`, as `rotationGenerate`; M2) and https; its
    /// origin is the candidate's. A D24 sensitive item needs its re-auth grant (`reauth_required`).
    /// Then core's `rotation_save_typed`: the state check, the HIBP check in its own padded batch (a
    /// hit is `candidate_breached`, no override; an HIBP failure fails closed), the save. Returns
    /// PHASE6-IPC §6.3 + `weak` (`policy_source: "typed"`) only after the server acknowledged it;
    /// never the password. No generator floor. `empty_password` for an empty one.
    pub(crate) async fn rotation_save_typed(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
        password: SecretString,
    ) -> Result<String, Code> {
        let rows = self.rows()?;
        match view::use_of(&self.matcher, &rows, &vault_id, &item_id, url, top_url) {
            Use::Fill => {}
            Use::CopyOnly => return Err("copy_only"),
            Use::SiblingFill | Use::NoMatch => return Err("no_match"),
        }
        drop(rows);
        let page = normalise(url, false).map_err(|e| e.code())?;
        if page.scheme != pvault_core::matcher::Scheme::Https {
            return Err("bad_candidate_origin");
        }
        let origin = page.origin_string();
        let (ov, _) = self.parts(&vault_id, &item_id)?;
        self.gate(&vault_id, &item_id, &ov)?;
        let t = self
            .client
            .rotation_save_typed(vault_id, item_id, password, &origin)
            .await
            .map_err(|e| e.code())?;
        Ok(typed_json(&t))
    }

    /// `rotationOutcome`: `rotated`, `rejected`, `abandon`, `skip` (`snooze` `day` | `week` | `month`
    /// | `never`), `site_broken`, `account_closed` (`reason` `closed` | `abandoned`), `resolve`
    /// (`works` `current` | `candidate`). `bad_outcome` / `bad_snooze` / `bad_reason` / `bad_works`
    /// otherwise. `rotated` and `resolve` / `candidate` on a D24 sensitive item need the item's
    /// re-auth grant (`reauth_required`).
    pub(crate) async fn rotation_outcome(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        outcome: &str,
        snooze: Option<&str>,
        reason: Option<&str>,
        works: Option<&str>,
    ) -> Result<(), Code> {
        let (v, i) = (vault_id, item_id);
        // D24 (crypto §10, review 2 M-1): `rotated` and `resolve` with `works: candidate` make the
        // candidate the password, so a sensitive login needs the re-auth grant first, as
        // `updatePassword` (P4B-2/3). Checked (and the grant used up) only for a valid request.
        if outcome == "rotated" || (outcome == "resolve" && works == Some("candidate")) {
            let (ov, _) = self.parts(&v, &i)?;
            self.gate(&v, &i, &ov)?;
        }
        let c = &mut self.client;
        let r = match outcome {
            "rotated" => c.rotation_confirm(v, i).await,
            "rejected" => c.rotation_reject_candidate(v, i).await,
            "abandon" => c.rotation_abandon(v, i).await,
            "skip" => {
                let s = match snooze {
                    Some("day") => Snooze::Day,
                    Some("week") => Snooze::Week,
                    Some("month") => Snooze::Month,
                    Some("never") => Snooze::Never,
                    _ => return Err("bad_snooze"),
                };
                c.rotation_skip(v, i, s).await
            }
            "site_broken" => c.rotation_site_broken(v, i).await,
            "account_closed" => {
                let r = match reason {
                    Some("closed") => ClosedReason::Closed,
                    Some("abandoned") => ClosedReason::Abandoned,
                    _ => return Err("bad_reason"),
                };
                c.rotation_account_closed(v, i, r).await
            }
            "resolve" => {
                let w = match works {
                    Some("current") => Works::Current,
                    Some("candidate") => Works::Candidate,
                    _ => return Err("bad_works"),
                };
                c.rotation_resolve_unconfirmed(v, i, w).await
            }
            _ => return Err("bad_outcome"),
        };
        r.map(drop).map_err(ce)
    }

    /// `rotationLearnUrl`: stores the tab's URL as the learned change URL (https only, else
    /// `bad_change_url`) and returns `{other_host}` (PHASE6-IPC §6.5) so the UI can warn. The learned
    /// URL is only navigated to; it never authorises a fill.
    pub(crate) async fn rotation_learn_url(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
    ) -> Result<String, Code> {
        let (ov, _) = self.parts(&vault_id, &item_id)?;
        self.client
            .rotation_set_change_url(vault_id, item_id, Some(url))
            .await
            .map_err(ce)?;
        Ok(learn_url_json(&ov, url))
    }

    /// `rotationSetGeneratorPolicy` (rotation-agent §2.5 presets in the side panel): `policy_json`
    /// = the `GeneratorPolicyView` map or `null` (clear), checked by core `policy_from_json`
    /// (`bad_request` if refused) and stored as the item override through core
    /// `rotation_set_generator_policy`, as the desktop's `SetGeneratorPolicy` does. Only for the
    /// item whose open attempt this session started (§4 "started here"), else `not_started_here`.
    pub(crate) async fn rotation_set_generator_policy(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        policy_json: &str,
    ) -> Result<(), Code> {
        let policy = policy_from_json(policy_json).map_err(|_| "bad_request")?;
        let (_, det) = self.parts(&vault_id, &item_id)?;
        if !current_attempt(&det).is_some_and(|a| self.rotation.started.contains(&a)) {
            return Err("not_started_here");
        }
        self.client
            .rotation_set_generator_policy(vault_id, item_id, policy)
            .await
            .map(drop)
            .map_err(ce)
    }

    // --- HIBP ------------------------------------------------------------------------------------

    fn step_out(done: usize, total: usize, next_after_ms: u64) -> String {
        view::to_json(&StepOut {
            done,
            total,
            next_after_ms,
        })
    }

    /// Plans a full check over every login with a password, in every vault (D24 sensitive items
    /// skipped). The personal vault gets its decoy key first if it has none.
    async fn hibp_start(&mut self) -> Result<Run, Code> {
        let personal = self.client.personal_vault_id().map_err(|e| e.code())?;
        if self.client.hibp_decoy_key(&personal).map_err(ce)?.is_none() {
            self.client
                .ensure_hibp_decoy_key(personal)
                .await
                .map_err(ce)?;
        }
        let key = self
            .client
            .hibp_decoy_key(&personal)
            .map_err(ce)?
            .ok_or("no_hibp_decoy_key")?;
        let mut pw: Vec<(ItemId, SecretString)> = Vec::new();
        for v in self.client.vault_ids() {
            for (id, _, ov, det) in self.load_for_health(&v)? {
                if ov.common.is_trashed() {
                    continue;
                }
                if let Some(DetailsBody::Login(l)) = det.map(|d| d.body)
                    && let Some(p) = l.password
                {
                    pw.push((id, p));
                }
            }
        }
        let check = HibpCheck::new(&key, pw.iter().map(|(i, p)| (*i, p)), &mut OsRng)
            .map_err(|e| e.code())?;
        drop(pw);
        let total = check.remaining();
        Ok(Run {
            check,
            next: 0,
            total,
        })
    }

    /// `hibpCheckStep`: at most one HIBP request per call (§2). Returns `{done, total,
    /// next_after_ms}`: call again after `next_after_ms`. While idle (the last check finished less
    /// than 24 h ago) nothing is sent and `next_after_ms` is the time to the next full check. A
    /// retryable failure (`hibp_retryable`) keeps the check and backs off (429: `retry_after_s`, 502:
    /// 5 min, else 1 min); any other error stops it (the error code; `health_report` shows `check:
    /// failed`) and the next call after 1 min starts a new one.
    pub(crate) async fn hibp_check_step(&mut self) -> Result<String, Code> {
        let now = now_ms(&self.client);
        let ram = &self.rotation;
        if now < ram.not_before {
            let (done, total) = ram
                .run
                .as_ref()
                .map_or((ram.last_total, ram.last_total), |r| {
                    (r.total - r.check.remaining(), r.total)
                });
            return Ok(Self::step_out(done, total, ram.not_before - now));
        }
        if ram.run.is_none() {
            if let Some(t) = ram.checked_at {
                let due = t.saturating_add(HIBP_RECHECK_MS);
                if now < due {
                    return Ok(Self::step_out(ram.last_total, ram.last_total, due - now));
                }
            }
            match self.hibp_start().await {
                Ok(r) => {
                    self.rotation.run = Some(r);
                    self.rotation.failed = None;
                }
                Err(code) => return Err(self.hibp_fail(code, now)),
            }
        }
        let Some(run) = self.rotation.run.as_mut() else {
            unreachable!("started above")
        };
        if let Some(batch) = run.check.batches().get(run.next).cloned() {
            match self.client.hibp_ranges(&batch).await {
                Ok(ranges) => {
                    let Some(run) = self.rotation.run.as_mut() else {
                        unreachable!("still running")
                    };
                    run.next += 1;
                    if let Err(e) = run.check.absorb(&ranges, &mut self.rotation.breaches, now) {
                        return Err(self.hibp_fail(e.code(), now));
                    }
                }
                Err(e) => return self.hibp_backoff(&e, now),
            }
        }
        let Some(run) = self.rotation.run.as_ref() else {
            unreachable!("still running")
        };
        let (done, total) = (run.total - run.check.remaining(), run.total);
        if run.next >= run.check.batches().len() {
            // Every batch sent: the check is over (items whose answer was missing stay unchecked).
            self.rotation.run = None;
            self.rotation.checked_at = Some(now);
            self.rotation.last_total = total;
            self.rotation.not_before = now;
            return Ok(Self::step_out(done, total, HIBP_RECHECK_MS));
        }
        self.rotation.not_before = now.saturating_add(HIBP_MIN_INTERVAL_MS);
        Ok(Self::step_out(done, total, HIBP_MIN_INTERVAL_MS))
    }

    fn hibp_fail(&mut self, code: Code, now: Ms) -> Code {
        self.rotation.run = None;
        self.rotation.failed = Some(code);
        self.rotation.not_before = now.saturating_add(HIBP_BACKOFF_OTHER_MS);
        code
    }

    fn hibp_backoff(&mut self, e: &Error, now: Ms) -> Result<String, Code> {
        if !hibp_retryable(e) {
            return Err(self.hibp_fail(ce(e.clone()), now));
        }
        let wait = if e.is_api("rate_limited") {
            e.retry_after_s()
                .map_or(HIBP_BACKOFF_OTHER_MS, |s| s.saturating_mul(1_000))
                .max(HIBP_MIN_INTERVAL_MS)
        } else if e.is_api("upstream_unavailable") {
            HIBP_BACKOFF_UPSTREAM_MS
        } else {
            HIBP_BACKOFF_OTHER_MS
        };
        self.rotation.not_before = now.saturating_add(wait);
        let (done, total) = self
            .rotation
            .run
            .as_ref()
            .map_or((0, 0), |r| (r.total - r.check.remaining(), r.total));
        Ok(Self::step_out(done, total, wait))
    }
}
