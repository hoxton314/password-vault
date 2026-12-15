//! The rotation queue for the desktop app (`docs/PHASE6-IPC.md` §1, §4; rotation-agent §2–§3).
//!
//! A thin layer over `pvault_core::rotation` and the `Client::rotation_*` methods: every
//! transition, the order, the policy and the discovery plan are core's. This file parses the IPC
//! codes, checks the revision the UI acted on, maps refusals to [`ErrorCode::Rotation`] (message =
//! the core code) and announces [`Event::RotationChanged`]. No reply here carries a password; the
//! candidate goes from the generator through the HIBP check to the server and nowhere else.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use pvault_core::client::{
    CommitReport, Error as ClientError, GenerateError, TypedCandidate, hibp_retryable,
};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::matcher::{Scheme, normalise};
use pvault_core::model::{
    AttemptId, ClosedReason, Details, FoundBy, LoginOverview, Overview, OverviewBody,
    RotationReason, RotationState, SubStep, UrlEntry, WebMode,
};
use pvault_core::rotation::view::{
    QueueInput, ViewItem, generate_value, on_item_host, plan_value, queue_json, typed_value,
    vault_queue_settings,
};
use pvault_core::rotation::{
    Category, QueueContext, ResolvedForItem, Snooze, Subtask, Works, discovery_plan,
    policy_from_json, resolve_for_item,
};
use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    ErrorCode, Event, IpcError, Reply, Request, RotationAction, RotationCandidateView,
    RotationFailed, RotationPlanStep, RotationQueueView, RotationSaved, RotationTarget,
};
use serde::Deserialize;

use super::errors::{bad, ce, internal};
use super::health::{self, OpenTarget, vault_of};
use super::vault::{DaemonClient, Vault, now_ms};
use super::{DaemonTransport, lock};
use crate::daemon::Prompter;

/// Most items in one `RotationBulk` / `HealthAddToQueue`.
pub const MAX_BULK: usize = 500;

/// The attempts "started here" (PHASE6-IPC §4), **per unlock and per connection** (review 2, M-2):
/// each attempt id with the IPC connection that started it (the paired extension's NM connection
/// for `rotation_start` / `rotation_generate`, the desktop owner connection for `Start` /
/// `RotationGenerate`). An unconfirmed change whose attempt is one of these, at `candidate_saved`,
/// is still a live flow's own and not shown as unconfirmed. Kept in the unlock's RAM
/// ([`super::health::RotRam`], cleared on lock); a connection's attempts go when it closes
/// ([`Started::drop_connection`]), so a `candidate_saved` item left by a crashed browser shows as
/// unconfirmed. An attempt the desktop started and the extension then fills stays "started here"
/// while the desktop connection is open (intended).
#[derive(Default)]
pub(crate) struct Started(Mutex<BTreeMap<AttemptId, u64>>);

impl Started {
    /// Remembers `id` as started by the connection whose request is being handled (0 outside a
    /// request: tests).
    pub(crate) fn add(&self, id: AttemptId) {
        let conn = crate::daemon::request_connection().unwrap_or(0);
        self.add_for(id, conn);
    }

    /// Remembers `id` as started by connection `conn`.
    pub(crate) fn add_for(&self, id: AttemptId, conn: u64) {
        lock(&self.0).insert(id, conn);
    }

    /// The ids started here (for core's `shown_unconfirmed`).
    pub(crate) fn snapshot(&self) -> BTreeSet<AttemptId> {
        lock(&self.0).keys().copied().collect()
    }

    /// Whether connection `conn` started attempt `id` (NM `rotation_set_generator_policy`: only
    /// for the item the owner has open in that panel).
    // The paired extension (`crate::nm`) is Linux only for now.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn started_by(&self, id: &AttemptId, conn: u64) -> bool {
        lock(&self.0).get(id) == Some(&conn)
    }

    /// Connection `conn` closed: its attempts are no longer "started here".
    pub(crate) fn drop_connection(&self, conn: u64) {
        lock(&self.0).retain(|_, c| *c != conn);
    }

    /// Forgets everything (lock).
    pub(crate) fn clear(&self) {
        lock(&self.0).clear();
    }
}

/// A core transition refusal as [`ErrorCode::Rotation`] (message = the core code); `None` for any
/// other error.
pub(crate) fn rotation_error(e: &ClientError) -> Option<IpcError> {
    match e {
        ClientError::Core(b) => match &**b {
            pvault_core::Error::Rotation(t) => Some(IpcError::new(ErrorCode::Rotation, t.code())),
            pvault_core::Error::Invariant(i) => Some(IpcError::new(ErrorCode::Rotation, i.code())),
            _ => None,
        },
        _ => None,
    }
}

fn refused(code: &str) -> IpcError {
    IpcError::new(ErrorCode::Rotation, code)
}

async fn client_err<T: DaemonTransport>(
    vault: &Vault<T>,
    c: &DaemonClient<T>,
    e: ClientError,
) -> IpcError {
    match rotation_error(&e) {
        Some(r) => r,
        None => vault.note_error(c, &e).await,
    }
}

fn parse_item(s: &str) -> Result<ItemId, IpcError> {
    ItemId::from_b64url(s).map_err(|_| bad("bad item id"))
}

pub(crate) fn revision<T: DaemonTransport>(c: &DaemonClient<T>, v: &VaultId, id: &ItemId) -> u64 {
    c.vault(v)
        .ok()
        .and_then(|vv| vv.records.get(id).map(|r| r.revision))
        .unwrap_or(0)
}

/// The item in `v` (a `NotFound` otherwise), and its revision.
fn find<T: DaemonTransport>(
    c: &DaemonClient<T>,
    v: &VaultId,
    id: &ItemId,
) -> Result<u64, IpcError> {
    let vv = c.vault(v).map_err(ce)?;
    vv.records
        .get(id)
        .map(|r| r.revision)
        .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such item"))
}

fn check_revision(current: u64, base: u64) -> Result<(), IpcError> {
    if current == base {
        Ok(())
    } else {
        Err(IpcError::new(
            ErrorCode::Conflict,
            "the item changed since it was shown; reload the queue",
        ))
    }
}

fn login_of(ov: &Overview) -> Result<&LoginOverview, IpcError> {
    match &ov.body {
        OverviewBody::Login(l) => Ok(l),
        _ => Err(refused("not_a_login")),
    }
}

fn known<E>(v: E, is_known: bool) -> Result<E, IpcError> {
    if is_known {
        Ok(v)
    } else {
        Err(bad("unknown value"))
    }
}

fn parse_sub_step(s: &str) -> Result<SubStep, IpcError> {
    let st = SubStep::parse(s.to_owned());
    // `submitted` is the extension's (it filled); `candidate_saved` only by a saved candidate.
    match st {
        SubStep::Locating | SubStep::SigningIn | SubStep::Verifying => Ok(st),
        _ => Err(bad("sub_step must be locating, signing_in or verifying")),
    }
}

fn parse_snooze(s: &str) -> Result<Snooze, IpcError> {
    Ok(match s {
        "day" => Snooze::Day,
        "week" => Snooze::Week,
        "month" => Snooze::Month,
        "never" => Snooze::Never,
        _ => return Err(bad("snooze must be day, week, month or never")),
    })
}

fn parse_works(s: &str) -> Result<Works, IpcError> {
    Ok(match s {
        "current" => Works::Current,
        "candidate" => Works::Candidate,
        _ => return Err(bad("works must be current or candidate")),
    })
}

fn parse_closed(s: &str) -> Result<ClosedReason, IpcError> {
    let r = ClosedReason::parse(s.to_owned());
    let ok = r.is_known();
    known(r, ok)
}

/// A flag reason the desktop may set: `reused`, `weak`, `breached`, `manual` (`imported` only by an
/// import, `agent_exposure` reserved).
pub(crate) fn parse_flag(s: &str) -> Result<RotationReason, IpcError> {
    match RotationReason::parse(s.to_owned()) {
        r @ (RotationReason::Reused
        | RotationReason::Weak
        | RotationReason::Breached
        | RotationReason::Manual) => Ok(r),
        _ => Err(bad("reason must be reused, weak, breached or manual")),
    }
}

fn parse_found_by(s: &str) -> Result<FoundBy, IpcError> {
    let f = FoundBy::parse(s.to_owned());
    let ok = f.is_known();
    known(f, ok)
}

fn parse_subtask(s: &str) -> Result<Subtask, IpcError> {
    match s {
        "totp_seed_exposed" => Ok(Subtask::TotpSeedExposed),
        "notes_review" => Ok(Subtask::NotesReview),
        _ => Err(bad("subtask must be totp_seed_exposed or notes_review")),
    }
}

fn parse_category(s: Option<&str>) -> Result<Option<Category>, IpcError> {
    s.map(|s| Category::parse(s).ok_or_else(|| bad("unknown category")))
        .transpose()
}

// --- actions -------------------------------------------------------------------------------------

/// Applies one action to `(v, id)` (the caller checked the revision). The attempt id of a start is
/// remembered in `started`.
async fn apply<T: DaemonTransport>(
    c: &mut DaemonClient<T>,
    v: VaultId,
    id: ItemId,
    action: &RotationAction,
    started: &Started,
) -> Result<Result<CommitReport, ClientError>, IpcError> {
    Ok(match action {
        RotationAction::Start => match c.rotation_start(v, id).await {
            Ok((a, rep)) => {
                started.add(a);
                Ok(rep)
            }
            Err(e) => Err(e),
        },
        RotationAction::SetSubStep { sub_step } => {
            c.rotation_set_sub_step(v, id, parse_sub_step(sub_step)?)
                .await
        }
        RotationAction::Abandon => c.rotation_abandon(v, id).await,
        RotationAction::Confirm => c.rotation_confirm(v, id).await,
        RotationAction::RejectCandidate => c.rotation_reject_candidate(v, id).await,
        RotationAction::ResolveUnconfirmed { works } => {
            c.rotation_resolve_unconfirmed(v, id, parse_works(works)?)
                .await
        }
        RotationAction::Skip { snooze } => c.rotation_skip(v, id, parse_snooze(snooze)?).await,
        RotationAction::SiteBroken => c.rotation_site_broken(v, id).await,
        RotationAction::AccountClosed { reason } => {
            c.rotation_account_closed(v, id, parse_closed(reason)?)
                .await
        }
        RotationAction::Flag { reason } => c.rotation_flag(v, id, parse_flag(reason)?).await,
        RotationAction::Pin(p) => c.rotation_pin(v, id, *p).await,
        RotationAction::SetCategory(cat) => {
            c.rotation_set_category(v, id, parse_category(cat.as_deref())?)
                .await
        }
        RotationAction::SetChangeUrl(url) => c.rotation_set_change_url(v, id, url.as_deref()).await,
        RotationAction::SetGeneratorPolicy(p) => {
            // The same check as the NM / WASM kind (core `policy_from_json`, PHASE6-IPC §3): unknown
            // keys are refused when the request is decoded (`GeneratorPolicyView` denies them), and
            // a map the generator can't build above its floor here, as `invalid_generator_policy`.
            let json = serde_json::to_string(p).map_err(|_| internal("policy encoding"))?;
            let gp = policy_from_json(&json).map_err(|_| refused("invalid_generator_policy"))?;
            c.rotation_set_generator_policy(v, id, gp).await
        }
        RotationAction::DismissSubtask { subtask } => {
            c.rotation_dismiss_subtask(v, id, parse_subtask(subtask)?)
                .await
        }
        RotationAction::RecordDiscovery {
            found_by,
            locating_ms,
        } => {
            c.rotation_record_discovery(v, id, parse_found_by(found_by)?, *locating_ms)
                .await
        }
        RotationAction::Unknown => return Err(bad("unknown rotation action")),
    })
}

/// One action on one item, under the client lock: revision check, apply, save, announce.
/// Returns the new revision.
async fn act_one<T: DaemonTransport>(
    vault: &Vault<T>,
    c: &mut DaemonClient<T>,
    v: VaultId,
    target: &RotationTarget,
    action: &RotationAction,
    started: &Started,
) -> Result<(String, u64), IpcError> {
    let id = parse_item(&target.item_id)?;
    check_revision(find(c, &v, &id)?, target.base_revision)?;
    match apply(c, v, id, action, started).await? {
        Ok(_) => {
            vault.save(c)?;
            vault.changed(c);
            Ok((id.to_b64url(), revision(c, &v, &id)))
        }
        Err(e) => Err(client_err(vault, c, e).await),
    }
}

/// One action on `(v, id)` for the paired extension (no revision check: it acts on the item as it
/// is now). Saves, announces; returns the new revision.
// The paired extension (`crate::nm`) is Linux only for now.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) async fn act_now<T: DaemonTransport>(
    vault: &Vault<T>,
    started: &Started,
    v: VaultId,
    id: ItemId,
    action: &RotationAction,
) -> Result<u64, IpcError> {
    let mut c = vault.client().await;
    find(&c, &v, &id)?;
    match apply(&mut c, v, id, action, started).await? {
        Ok(_) => {
            vault.save(&c)?;
            vault.changed(&c);
            changed(vault, &v);
            Ok(revision(&c, &v, &id))
        }
        Err(e) => Err(client_err(vault, &c, e).await),
    }
}

/// §2.6 step 4: sub-step `submitted` (the extension filled and submitted; it retries until this
/// is acknowledged). Returns the new revision.
// The paired extension (`crate::nm`) is Linux only for now.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) async fn set_submitted<T: DaemonTransport>(
    vault: &Vault<T>,
    v: VaultId,
    id: ItemId,
) -> Result<u64, IpcError> {
    let mut c = vault.client().await;
    find(&c, &v, &id)?;
    match c.rotation_set_sub_step(v, id, SubStep::Submitted).await {
        Ok(_) => {
            vault.save(&c)?;
            vault.changed(&c);
            changed(vault, &v);
            Ok(revision(&c, &v, &id))
        }
        Err(e) => Err(client_err(vault, &c, e).await),
    }
}

/// `rotation_start` for the paired extension: `(attempt_id, revision)`.
// The paired extension (`crate::nm`) is Linux only for now.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) async fn start_now<T: DaemonTransport>(
    vault: &Vault<T>,
    started: &Started,
    v: VaultId,
    id: ItemId,
) -> Result<(AttemptId, u64), IpcError> {
    let mut c = vault.client().await;
    find(&c, &v, &id)?;
    match c.rotation_start(v, id).await {
        Ok((a, _)) => {
            started.add(a);
            vault.save(&c)?;
            vault.changed(&c);
            changed(vault, &v);
            Ok((a, revision(&c, &v, &id)))
        }
        Err(e) => Err(client_err(vault, &c, e).await),
    }
}

fn changed(vault: &impl Emit, v: &VaultId) {
    vault.emit_rotation(v);
}

/// Anything that can announce a rotation change (the vault; a test double).
trait Emit {
    fn emit_rotation(&self, v: &VaultId);
}

impl<T: DaemonTransport> Emit for Vault<T> {
    fn emit_rotation(&self, v: &VaultId) {
        self.emit(Event::RotationChanged {
            vault_id: v.to_b64url(),
        });
    }
}

/// The JSON `{steps}` of core's plan view, decoded.
#[derive(Deserialize)]
struct PlanOut {
    steps: Vec<RotationPlanStep>,
}

fn decode<D: serde::de::DeserializeOwned>(json: &serde_json::Value) -> Result<D, IpcError> {
    serde_json::from_value(json.clone()).map_err(|e| internal(format!("view: {e}")))
}

/// Whether `action` makes the candidate the item's password (`Confirm`, `ResolveUnconfirmed`
/// with `works: candidate`): a password change, so a D24 sensitive item needs the re-auth first,
/// as `UpdateItem` / `update_password` do (crypto §10, review 2 M-1).
pub(crate) fn changes_password(action: &RotationAction) -> bool {
    match action {
        RotationAction::Confirm => true,
        RotationAction::ResolveUnconfirmed { works } => works == "candidate",
        _ => false,
    }
}

/// The Phase 6 requests (owner connection only; the daemon checked).
pub(crate) async fn handle<T: DaemonTransport>(
    vault: &Vault<T>,
    started: &Started,
    request: Request,
    prompts: &Prompter,
) -> Result<Reply, IpcError> {
    match request {
        Request::RotationQueue {
            vault_id,
            day_start_ms,
        } => Ok(Reply::RotationQueue(
            queue(vault, started, vault_id.as_deref(), day_start_ms).await?,
        )),
        Request::RotationDiscoveryPlan { vault_id, item_id } => {
            let c = vault.client().await;
            let v = vault_of(&c, vault_id.as_deref())?;
            let id = parse_item(&item_id)?;
            find(&c, &v, &id)?;
            let (ov, _) = c.item(&v, &id).map_err(ce)?;
            let mut plan: PlanOut = decode(&plan_value(&discovery_plan(login_of(&ov)?)))?;
            // A learned change URL on another host: the desktop warns before Open, as the
            // extension does when it is learned (the same core rule). It never fills there (M2).
            for step in &mut plan.steps {
                if let RotationPlanStep::Learned { url, other_host } = step {
                    *other_host = !pvault_core::rotation::view::on_item_host(&ov, url);
                }
            }
            Ok(Reply::RotationPlan { steps: plan.steps })
        }
        Request::RotationOpen {
            vault_id,
            item_id,
            step,
        } => {
            let c = vault.client().await;
            let v = vault_of(&c, vault_id.as_deref())?;
            let id = parse_item(&item_id)?;
            find(&c, &v, &id)?;
            let (ov, _) = c.item(&v, &id).map_err(ce)?;
            login_of(&ov)?;
            *lock(&vault.rot.open_target) = Some(OpenTarget {
                vault: v,
                item: id,
                step,
                pending_open: true,
            });
            Ok(Reply::Ok)
        }
        Request::RotationGenerate {
            vault_id,
            item_id,
            base_revision,
            origin,
        } => Ok(Reply::RotationCandidate(
            generate(
                vault,
                started,
                vault_id.as_deref(),
                &item_id,
                base_revision,
                origin,
            )
            .await?,
        )),
        Request::RotationAction {
            vault_id,
            item_id,
            base_revision,
            action,
        } => {
            if changes_password(&action) {
                // D24 (crypto §10): before the client lock (`gate` takes it).
                vault.gate(&parse_item(&item_id)?, prompts).await?;
            }
            let mut c = vault.client().await;
            let v = vault_of(&c, vault_id.as_deref())?;
            let target = RotationTarget {
                item_id,
                base_revision,
            };
            let other_host = match &action {
                RotationAction::SetChangeUrl(Some(url)) => {
                    let id = parse_item(&target.item_id)?;
                    find(&c, &v, &id)?;
                    let (ov, _) = c.item(&v, &id).map_err(ce)?;
                    login_of(&ov)?;
                    Some(!on_item_host(&ov, url))
                }
                RotationAction::SetChangeUrl(None) => Some(false),
                _ => None,
            };
            let (item_id, revision) = act_one(vault, &mut c, v, &target, &action, started).await?;
            changed(vault, &v);
            Ok(match other_host {
                Some(other_host) => Reply::RotationChangeUrlSaved {
                    item_id,
                    revision,
                    other_host,
                },
                None => Reply::ItemSaved {
                    item: item_id,
                    revision,
                },
            })
        }
        Request::RotationBulk {
            vault_id,
            items,
            action,
        } => {
            if !action.is_bulk() {
                return Err(bad(
                    "bulk takes only skip, account closed, flag, pin and category",
                ));
            }
            bulk(vault, started, vault_id.as_deref(), &items, &action).await
        }
        Request::HealthAddToQueue {
            vault_id,
            items,
            reason,
        } => {
            parse_flag(&reason)?;
            bulk(
                vault,
                started,
                vault_id.as_deref(),
                &items,
                &RotationAction::Flag { reason },
            )
            .await
        }
        Request::HealthReport { vault_id } => Ok(Reply::Health(
            health::health_view(vault, vault_id.as_deref()).await?,
        )),
        Request::HealthCheckNow { vault_id } => {
            health::check_now(vault, vault_id.as_deref()).await?;
            Ok(Reply::Ok)
        }
        Request::RotationSaveTypedCandidate {
            vault_id,
            item_id,
            base_revision,
            password,
        } => {
            let password = password
                .into_secret_string()
                .ok_or_else(|| bad("the password must be UTF-8"))?;
            // D24 (crypto §10): a sensitive login's new password needs the re-auth, as
            // `UpdateItem`; before the client lock (`gate` takes it).
            vault.gate(&parse_item(&item_id)?, prompts).await?;
            Ok(Reply::RotationCandidate(
                save_typed(
                    vault,
                    started,
                    vault_id.as_deref(),
                    &item_id,
                    base_revision,
                    password,
                )
                .await?,
            ))
        }
        Request::SetRotationDailyGoal { vault_id, goal } => {
            let mut c = vault.client().await;
            let v = vault_of(&c, vault_id.as_deref())?;
            match c.rotation_set_daily_goal(v, goal).await {
                Ok(Some(_)) => {
                    vault.save(&c)?;
                    vault.changed(&c);
                    changed(vault, &v);
                }
                Ok(None) => {}
                Err(e) if rotation_error(&e).is_some() => {
                    return Err(bad("the daily goal must be 1 to 500"));
                }
                Err(e) => return Err(vault.note_error(&c, &e).await),
            }
            Ok(Reply::Ok)
        }
        r => Err(internal(format!("not a rotation request: {}", r.name()))),
    }
}

async fn bulk<T: DaemonTransport>(
    vault: &Vault<T>,
    started: &Started,
    v: Option<&str>,
    items: &[RotationTarget],
    action: &RotationAction,
) -> Result<Reply, IpcError> {
    if items.len() > MAX_BULK {
        return Err(bad("at most 500 items at once"));
    }
    validate(action)?;
    let v = vault_of(&*vault.client().await, v)?;
    let mut saved = Vec::new();
    let mut failed = Vec::new();
    for (n, t) in items.iter().enumerate() {
        // The client lock per item (review 2, L-5): other requests run between the commits.
        let r = {
            let mut c = vault.client().await;
            act_one(vault, &mut c, v, t, action, started).await
        };
        match r {
            Ok((item_id, revision)) => saved.push(RotationSaved { item_id, revision }),
            Err(e) => {
                failed.push(RotationFailed {
                    item_id: t.item_id.clone(),
                    code: failed_code(&e),
                });
                // A gone session or the network: the rest would fail the same way.
                if matches!(e.code, ErrorCode::Network | ErrorCode::Locked) {
                    for rest in &items[n + 1..] {
                        failed.push(RotationFailed {
                            item_id: rest.item_id.clone(),
                            code: failed_code(&e),
                        });
                    }
                    break;
                }
            }
        }
    }
    if !saved.is_empty() {
        changed(vault, &v);
    }
    Ok(Reply::RotationBulkResult { saved, failed })
}

/// Parses the action's codes once (a bad one is the same for every item of a bulk).
fn validate(action: &RotationAction) -> Result<(), IpcError> {
    match action {
        RotationAction::Skip { snooze } => parse_snooze(snooze).map(drop),
        RotationAction::AccountClosed { reason } => parse_closed(reason).map(drop),
        RotationAction::Flag { reason } => parse_flag(reason).map(drop),
        RotationAction::SetCategory(c) => parse_category(c.as_deref()).map(drop),
        _ => Ok(()),
    }
}

fn failed_code(e: &IpcError) -> String {
    match e.code {
        ErrorCode::Rotation => e.message.clone(),
        ErrorCode::Conflict => "conflict".into(),
        ErrorCode::NotFound => "not_found".into(),
        ErrorCode::Network | ErrorCode::Timeout => "network".into(),
        ErrorCode::Locked => "locked".into(),
        ErrorCode::BadRequest => "bad_request".into(),
        ErrorCode::Server => e.server_code.clone().unwrap_or_else(|| "server".into()),
        _ => "internal".into(),
    }
}

// --- the queue -----------------------------------------------------------------------------------

/// The queued items of `v` and their revisions (for [`Event::RotationChanged`] after a sync).
fn queued_items<T: DaemonTransport>(c: &DaemonClient<T>, v: &VaultId) -> Vec<(ItemId, u64)> {
    let Ok(ovs) = c.overviews(v) else {
        return Vec::new();
    };
    ovs.iter()
        .filter(|(_, o)| match &o.body {
            OverviewBody::Login(l) => l.rotation.is_some(),
            _ => false,
        })
        .map(|(id, _)| (*id, revision(c, v, id)))
        .collect()
}

/// After a sync: [`Event::RotationChanged`] for every vault whose queued items (or their
/// revisions) changed since the last look.
pub(crate) async fn after_sync<T: DaemonTransport>(vault: &Vault<T>) {
    let c = vault.client().await;
    let now: BTreeMap<VaultId, Vec<(ItemId, u64)>> = c
        .vault_ids()
        .into_iter()
        .map(|v| {
            let q = queued_items(&c, &v);
            (v, q)
        })
        .collect();
    drop(c);
    let mut last = lock(&vault.rot.queued);
    let first = last.is_empty();
    for (v, q) in &now {
        if !first && last.get(v) != Some(q) {
            changed(vault, v);
        }
    }
    *last = now;
}

/// One item for core's views: id, revision, overview, details (logins in rotation only).
type ViewPart = (ItemId, u64, Overview, Option<Details>);

/// The view items of vault `v`: every overview, with details for the logins in rotation (their
/// attempts: progress, discovery, §4). Details stay inside the daemon; the views read only
/// metadata from them.
fn view_parts<T: DaemonTransport>(
    c: &DaemonClient<T>,
    v: &VaultId,
) -> Result<Vec<ViewPart>, IpcError> {
    let ovs = c.overviews(v).map_err(ce)?;
    Ok(ovs
        .into_iter()
        .map(|(id, ov)| {
            let in_rotation = matches!(&ov.body, OverviewBody::Login(l) if l.rotation.is_some());
            let det = (in_rotation && !ov.common.is_trashed())
                .then(|| c.item(v, &id).ok().map(|(_, d)| d))
                .flatten();
            (id, revision(c, v, &id), ov, det)
        })
        .collect())
}

async fn queue<T: DaemonTransport>(
    vault: &Vault<T>,
    started: &Started,
    v: Option<&str>,
    day_start_ms: u64,
) -> Result<RotationQueueView, IpcError> {
    let json = queue_json_for(vault, started, v, day_start_ms).await?;
    serde_json::from_str(&json).map_err(|e| internal(format!("queue view: {e}")))
}

/// Core's queue view (PHASE6-IPC §6.1) of vault `v` (absent: the personal vault), as JSON: the
/// desktop decodes it, the paired extension gets it as is.
pub(crate) async fn queue_json_for<T: DaemonTransport>(
    vault: &Vault<T>,
    started: &Started,
    v: Option<&str>,
    day_start_ms: u64,
) -> Result<String, IpcError> {
    let c = vault.client().await;
    let v = vault_of(&c, v)?;
    let report = health::report(vault, &c, &v)?;
    let ctx = QueueContext {
        breached: report.breached_ids(),
        reuse_group_size: report.reuse_group_sizes(),
    };
    let parts = view_parts(&c, &v)?;
    drop(c);
    let items: Vec<ViewItem<'_>> = parts
        .iter()
        .map(|(id, rev, ov, det)| ViewItem {
            item_id: *id,
            revision: *rev,
            overview: ov,
            details: det.as_ref(),
        })
        .collect();
    let started_here = started.snapshot();
    let json = queue_json(&QueueInput {
        vault_id: v,
        items: &items,
        settings: vault_queue_settings(&items),
        ctx: &ctx,
        started_here: &started_here,
        now: now_ms(),
        day_start: day_start_ms,
        health_checked_at: lock(&vault.rot.hibp).checked_at(),
    });
    Ok(json)
}

// --- generate ------------------------------------------------------------------------------------

/// The candidate's origin when the caller gave none: the learned change URL's origin, else the
/// item's first `https` URL's. Only the candidate's record (`candidate.origin`); it never decides
/// where a fill may go (M2).
pub(crate) fn default_origin(l: &LoginOverview) -> Option<String> {
    if let Some(u) = l.rotation.as_ref().and_then(|r| r.change_url.as_deref())
        && let Ok(n) = normalise(u, false)
        && n.scheme == Scheme::Https
    {
        return Some(n.origin_string());
    }
    l.urls.iter().find_map(|e| match e {
        UrlEntry::Web(w) if !matches!(w.mode, WebMode::Regex | WebMode::Never) => {
            normalise(&w.value, true)
                .ok()
                .filter(|n| n.scheme == Scheme::Https)
                .map(|n| n.origin_string())
        }
        _ => None,
    })
}

fn breach_check_down() -> IpcError {
    IpcError::new(
        ErrorCode::Network,
        "the breach check can't run now; nothing was saved",
    )
}

/// Rotation-agent §2.6 steps 1–3 for one item: start the attempt if it is `pending` /
/// `site_broken`, then core's `Client::rotation_generate` (policy, generate, HIBP candidate check in
/// its own padded batch, regenerate on a hit, save, server acknowledgement). Fails closed: a HIBP
/// check that can't run saves nothing and answers `Network` (choice made, owner to confirm). The
/// caller has checked the page against the item's own rules (M2) when there is a page.
pub(crate) async fn generate_candidate<T: DaemonTransport>(
    vault: &Vault<T>,
    c: &mut DaemonClient<T>,
    started: &Started,
    v: VaultId,
    id: ItemId,
    origin: Option<String>,
    page: Option<&pvault_core::generator::PageHints>,
) -> Result<(u64, ResolvedForItem), IpcError> {
    let (ov, _) = c.item(&v, &id).map_err(ce)?;
    let l = login_of(&ov)?;
    let state = l
        .rotation
        .as_ref()
        .map(|r| r.state.clone())
        .ok_or_else(|| refused("not_in_queue"))?;
    let origin = match origin {
        Some(o) => o,
        None => default_origin(l).ok_or_else(|| {
            bad("the item has no https URL or learned change URL: give the change form's origin")
        })?,
    };
    // An unsatisfiable policy changes nothing on the item (core resolves it again).
    resolve_for_item(l, page).map_err(|e| refused(e.code()))?;
    start_if_waiting(vault, c, started, v, id, &state).await?;
    let r = c.rotation_generate(v, id, page, &origin).await;
    let _ = vault.save(c);
    vault.changed(c);
    match r {
        Ok(g) => {
            vault.emit_rotation(&v);
            Ok((g.revision, g.resolved))
        }
        Err(e) => Err(no_candidate(vault, c, &e).await),
    }
}

/// Starts the attempt of an item that is `pending` / `site_broken` (Generate and a typed candidate
/// start it themselves); remembers it as started here.
async fn start_if_waiting<T: DaemonTransport>(
    vault: &Vault<T>,
    c: &mut DaemonClient<T>,
    started: &Started,
    v: VaultId,
    id: ItemId,
    state: &RotationState,
) -> Result<(), IpcError> {
    if matches!(state, RotationState::Pending | RotationState::SiteBroken) {
        match c.rotation_start(v, id).await {
            Ok((a, _)) => {
                started.add(a);
                vault.save(c)?;
                vault.changed(c);
            }
            Err(e) => return Err(client_err(vault, c, e).await),
        }
    }
    Ok(())
}

/// Why no candidate was saved, as an IPC error (fail closed: a breach check that can't run is
/// `Network`).
async fn no_candidate<T: DaemonTransport>(
    vault: &Vault<T>,
    c: &DaemonClient<T>,
    e: &GenerateError,
) -> IpcError {
    tracing::info!(code = e.code(), "rotation: no candidate saved");
    match e {
        GenerateError::Policy(p) => refused(p.code()),
        GenerateError::CandidateBreached => refused("candidate_breached"),
        GenerateError::EmptyPassword => refused("empty_password"),
        GenerateError::NoDecoyKey | GenerateError::Hibp => breach_check_down(),
        GenerateError::PersonalVault(_) => IpcError::new(
            ErrorCode::NotFound,
            "no personal vault for the breach check",
        ),
        GenerateError::Client(ce) => match rotation_error(ce) {
            Some(r) => r,
            None if hibp_retryable(ce) => {
                let _ = vault.note_error(c, ce).await;
                breach_check_down()
            }
            None => vault.note_error(c, ce).await,
        },
        _ => internal(format!("generate: {}", e.code())),
    }
}

/// A candidate the owner typed by hand (rotation-agent §2.5, §10 Q8): starts the attempt if it is
/// `pending` / `site_broken`, then core's `Client::rotation_save_typed` (the HIBP check in its own
/// padded batch, a hit refused with `candidate_breached` and no override, save, server
/// acknowledgement). No generator floor. Fails closed like [`generate_candidate`]. The caller has
/// done the D24 gate and, for a page, the M2 check; `origin` as for Generate.
pub(crate) async fn save_typed_candidate<T: DaemonTransport>(
    vault: &Vault<T>,
    c: &mut DaemonClient<T>,
    started: &Started,
    v: VaultId,
    id: ItemId,
    origin: Option<String>,
    password: SecretString,
) -> Result<TypedCandidate, IpcError> {
    if password.is_empty() {
        return Err(refused("empty_password"));
    }
    let (ov, _) = c.item(&v, &id).map_err(ce)?;
    let l = login_of(&ov)?;
    let state = l
        .rotation
        .as_ref()
        .map(|r| r.state.clone())
        .ok_or_else(|| refused("not_in_queue"))?;
    let origin = match origin {
        Some(o) => o,
        None => default_origin(l).ok_or_else(|| {
            bad("the item has no https URL or learned change URL: give the change form's origin")
        })?,
    };
    start_if_waiting(vault, c, started, v, id, &state).await?;
    let r = c.rotation_save_typed(v, id, password, &origin).await;
    let _ = vault.save(c);
    vault.changed(c);
    match r {
        Ok(t) => {
            vault.emit_rotation(&v);
            Ok(t)
        }
        Err(e) => Err(no_candidate(vault, c, &e).await),
    }
}

async fn save_typed<T: DaemonTransport>(
    vault: &Vault<T>,
    started: &Started,
    v: Option<&str>,
    item: &str,
    base_revision: u64,
    password: SecretString,
) -> Result<RotationCandidateView, IpcError> {
    let mut c = vault.client().await;
    let v = vault_of(&c, v)?;
    let id = parse_item(item)?;
    check_revision(find(&c, &v, &id)?, base_revision)?;
    let t = save_typed_candidate(vault, &mut c, started, v, id, None, password).await?;
    let mut j = typed_value(&t);
    j["vault_id"] = v.to_b64url().into();
    j["item_id"] = id.to_b64url().into();
    decode(&j)
}

async fn generate<T: DaemonTransport>(
    vault: &Vault<T>,
    started: &Started,
    v: Option<&str>,
    item: &str,
    base_revision: u64,
    origin: Option<String>,
) -> Result<RotationCandidateView, IpcError> {
    let mut c = vault.client().await;
    let v = vault_of(&c, v)?;
    let id = parse_item(item)?;
    check_revision(find(&c, &v, &id)?, base_revision)?;
    let (revision, resolved) =
        generate_candidate(vault, &mut c, started, v, id, origin, None).await?;
    let mut j = generate_value(revision, &resolved);
    j["vault_id"] = v.to_b64url().into();
    j["item_id"] = id.to_b64url().into();
    decode(&j)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transition_errors_map_to_rotation() {
        let e = ClientError::from(pvault_core::rotation::TransitionError::UnresolvedCandidate);
        let i = rotation_error(&e).unwrap();
        assert_eq!(i.code, ErrorCode::Rotation);
        assert_eq!(i.message, "unresolved_candidate");
        let e = ClientError::from(pvault_core::rotation::TransitionError::CandidateNotSaved);
        assert_eq!(rotation_error(&e).unwrap().message, "candidate_not_saved");
        let e = ClientError::from(pvault_core::model::InvariantError::NotInQueue);
        assert_eq!(rotation_error(&e).unwrap().message, "not_in_queue");
        assert!(rotation_error(&ClientError::UnknownItem).is_none());
    }

    /// Review 2, M-2: "started here" is per connection (a closed connection's attempts go) and
    /// per unlock (cleared on lock).
    #[test]
    fn started_here_is_per_connection_and_per_unlock() {
        let s = Started::default();
        let a = AttemptId::from_bytes([1; 16]);
        let b = AttemptId::from_bytes([2; 16]);
        s.add_for(a, 7);
        s.add_for(b, 9);
        assert_eq!(s.snapshot(), BTreeSet::from([a, b]));
        s.drop_connection(7);
        assert_eq!(s.snapshot(), BTreeSet::from([b]));
        s.clear();
        assert!(s.snapshot().is_empty());
        let ram = super::super::health::RotRam::default();
        ram.started.add_for(a, 1);
        ram.clear();
        assert!(ram.started.snapshot().is_empty(), "lock clears the set");
    }

    #[test]
    fn password_changing_actions() {
        assert!(changes_password(&RotationAction::Confirm));
        assert!(changes_password(&RotationAction::ResolveUnconfirmed {
            works: "candidate".into()
        }));
        assert!(!changes_password(&RotationAction::ResolveUnconfirmed {
            works: "current".into()
        }));
        assert!(!changes_password(&RotationAction::RejectCandidate));
        assert!(!changes_password(&RotationAction::Abandon));
    }

    #[test]
    fn codes_parse() {
        assert!(parse_sub_step("submitted").is_err());
        assert!(parse_sub_step("candidate_saved").is_err());
        assert_eq!(parse_sub_step("verifying").unwrap(), SubStep::Verifying);
        assert!(parse_flag("imported").is_err());
        assert!(parse_flag("agent_exposure").is_err());
        assert_eq!(parse_flag("weak").unwrap(), RotationReason::Weak);
        assert!(parse_snooze("year").is_err());
        assert!(parse_found_by("magic").is_err());
        assert!(parse_closed("closed").is_ok());
        assert!(parse_category(Some("nope")).is_err());
        assert!(parse_category(None).unwrap().is_none());
    }

    #[test]
    fn origins_and_hosts() {
        let mut l = LoginOverview {
            urls: vec![
                UrlEntry::web("http://plain.example.test/"),
                UrlEntry::web("https://shop.example.test/login"),
            ],
            ..Default::default()
        };
        assert_eq!(
            default_origin(&l).as_deref(),
            Some("https://shop.example.test")
        );
        let mut r = pvault_core::model::RotationOverview::queued(vec![]);
        r.change_url = Some("https://account.other.test/pw".into());
        l.rotation = Some(r);
        assert_eq!(
            default_origin(&l).as_deref(),
            Some("https://account.other.test")
        );
    }
}
