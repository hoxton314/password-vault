//! Vault health and the HIBP driver (`docs/PHASE6-IPC.md` §1, §2; PLAN §4 "Vault health", D21).
//!
//! The findings, batches, decoys and range parsing are `pvault_core::health`'s; this file keeps the
//! per-unlock state in RAM ([`RotRam`], dropped with the vault on lock, D3) and paces the requests:
//!
//! - after unlock (the first sync already ran), the personal vault gets its `hibp_decoy_key` if it
//!   has none, then a full check ([`HibpCheck`]) of every live login with a password, in every
//!   vault. D24 sensitive items are left out (health's "no details" path; they count as
//!   `breach_unchecked`). Then every 24 h while unlocked, or at once on `HealthCheckNow`;
//! - at most one request per [`MIN_INTERVAL_MS`] (20 a minute; the server allows 30);
//! - a retryable failure ([`hibp_retryable`]) waits (`429`: `retry_after_s`; otherwise
//!   [`RETRY_MS`]) and resumes the same batch; anything else stops the check (`failed`) until the
//!   next 24 h or `HealthCheckNow`.
//!
//! The driver is [`HibpState::next_step`] (pure, tested with a scripted transport) and
//! [`hibp_tick`], which `Daemon::tick` runs: it never sends anything but core's planned batches
//! (decoys and padding included), never with an item id.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pvault_core::client::{Error as ClientError, HeadFingerprints, hibp_retryable};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::health::hibp::HibpPrefix;
use pvault_core::health::view::{CheckState, HealthViewItem, check_value, health_json};
use pvault_core::health::{
    BreachResults, HealthItem, HealthReport, HibpCheck, HibpRanges, expiring_cards, health_report,
};
use pvault_core::model::{Details, DetailsBody, Ms, Overview, OverviewBody};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use pvault_native::ipc::{ErrorCode, Event, HealthCheckState, HealthView, IpcError};

use super::errors::{bad, ce};
use super::vault::{DaemonClient, Vault, now_ms};
use super::{DaemonTransport, lock};

/// Shortest gap between two full-check requests: 20 a minute.
pub const MIN_INTERVAL_MS: u64 = 3_000;
/// A full check runs again this long after the last one finished.
pub const RECHECK_MS: u64 = 24 * 3600 * 1000;
/// Wait after a retryable failure other than `429` (502 `upstream_unavailable`, offline, …).
pub const RETRY_MS: u64 = 5 * 60 * 1000;
/// Wait after a `429` that names no `retry_after_s`.
pub const RATE_LIMITED_MS: u64 = 60 * 1000;

// --- per-unlock state ----------------------------------------------------------------------------

/// What the rotation and health features keep for one unlock (RAM only; dropped on lock).
#[derive(Default)]
pub(crate) struct RotRam {
    /// The HIBP results and the running check.
    pub(crate) hibp: Mutex<HibpState>,
    /// The desktop's "Open" target (PHASE6-IPC §1 `RotationOpen`): vault, item, plan step.
    pub(crate) open_target: Mutex<Option<OpenTarget>>,
    /// Per vault: the queued items and their revisions at the last look, for
    /// [`Event::RotationChanged`] after a sync.
    pub(crate) queued: Mutex<BTreeMap<VaultId, Vec<(ItemId, u64)>>>,
    /// The last health report (it costs one `zxcvbn` run per login), by what it was built from.
    report: Mutex<Option<(ReportKey, Arc<HealthReport>)>>,
    /// The attempts started here, per connection (PHASE6-IPC §4, review 2 M-2).
    pub(crate) started: super::rotation::Started,
}

/// The desktop's open target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenTarget {
    /// The vault.
    pub(crate) vault: VaultId,
    /// The item.
    pub(crate) item: ItemId,
    /// The plan step to open first.
    pub(crate) step: Option<u32>,
    /// Not yet taken by NM `rotation_pending_open` (PHASE6-IPC §3): the extension opens the tab
    /// once. `rotation_current` still prefers the target after that.
    pub(crate) pending_open: bool,
}

#[derive(Clone, PartialEq)]
struct ReportKey {
    vault: VaultId,
    heads: Option<HeadFingerprints>,
    results_gen: u64,
    /// The report's "old" finding depends on the time: rebuilt at least hourly.
    hour: u64,
}

impl RotRam {
    /// Forgets everything (lock).
    pub(crate) fn clear(&self) {
        lock(&self.hibp).clear();
        lock(&self.open_target).take();
        lock(&self.queued).clear();
        lock(&self.report).take();
        self.started.clear();
    }
}

// --- the HIBP state machine ----------------------------------------------------------------------

/// The HIBP check of one unlock: results, the running check and its pacing (PHASE6-IPC §2).
#[derive(Default)]
pub(crate) struct HibpState {
    results: BreachResults,
    /// Bumped whenever `results` change (the report cache's key).
    results_gen: u64,
    run: Option<Run>,
    status: Status,
    checked_at: Option<Ms>,
    /// When the next full check is due; `None` = now (first tick after unlock).
    next_full_at: Option<u64>,
    /// No request before this (pacing, back-off).
    next_request_at: u64,
    /// A step is running (planning or one request).
    in_flight: bool,
    /// `HealthCheckNow` asked for a check.
    want_now: bool,
}

struct Run {
    check: HibpCheck,
    next: usize,
    /// Items in the check (core's `running{done,total}` counts items).
    items: usize,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    #[default]
    Idle,
    Running,
    Failed(&'static str),
}

/// What the driver does next.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Nothing now.
    Wait,
    /// Plan a full check (decoy key, passwords → [`HibpCheck`]).
    Plan,
    /// Send this batch (the `index`-th of the running check).
    Send {
        /// The prefixes.
        batch: Vec<HibpPrefix>,
        /// Its index.
        index: usize,
    },
}

/// How a request or the planning failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    /// Worth retrying later as is.
    pub(crate) retryable: bool,
    /// `retry_after_s` of a `429`.
    pub(crate) retry_after_s: Option<u64>,
    /// `429 rate_limited`.
    pub(crate) rate_limited: bool,
    /// The error's code (shown as `failed{code}`).
    pub(crate) code: &'static str,
}

impl Failure {
    pub(crate) fn of(e: &ClientError) -> Self {
        Self {
            retryable: hibp_retryable(e),
            retry_after_s: e.retry_after_s(),
            rate_limited: e.is_api("rate_limited"),
            code: e.code(),
        }
    }

    fn wait_ms(&self) -> u64 {
        if self.rate_limited {
            self.retry_after_s
                .map_or(RATE_LIMITED_MS, |s| s.saturating_mul(1000))
                .max(MIN_INTERVAL_MS)
        } else {
            RETRY_MS
        }
    }
}

impl HibpState {
    /// Forgets results and the running check (lock).
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    /// The results (RAM only).
    pub(crate) fn results(&self) -> &BreachResults {
        &self.results
    }

    /// The check's state (core's `CheckState`: items answered of the total).
    pub(crate) fn status(&self) -> CheckState {
        match (self.status, &self.run) {
            (Status::Running, Some(r)) => CheckState::Running {
                done: r.items - r.check.remaining(),
                total: r.items,
            },
            (Status::Failed(code), _) => CheckState::Failed { code },
            _ => CheckState::Idle,
        }
    }

    /// When the last full check finished.
    pub(crate) fn checked_at(&self) -> Option<Ms> {
        self.checked_at
    }

    /// `HealthCheckNow`: a full check as soon as the running one (if any) is done; nothing new
    /// while one runs.
    pub(crate) fn request_now(&mut self) {
        if self.run.is_none() {
            self.want_now = true;
        }
    }

    /// The next step at `now`; marks it in flight (answer with one of the `on_*` methods).
    pub(crate) fn next_step(&mut self, now: u64) -> Step {
        if self.in_flight {
            return Step::Wait;
        }
        if let Some(run) = &self.run {
            if now < self.next_request_at {
                return Step::Wait;
            }
            let Some(batch) = run.check.batches().get(run.next) else {
                // Unreachable: a finished run is dropped in `on_ranges`.
                self.finish(now);
                return Step::Wait;
            };
            self.in_flight = true;
            return Step::Send {
                batch: batch.clone(),
                index: run.next,
            };
        }
        if self.want_now || self.next_full_at.is_none_or(|t| now >= t) {
            self.in_flight = true;
            self.want_now = false;
            return Step::Plan;
        }
        Step::Wait
    }

    /// The planning finished: run `check` (no batches = nothing to check, done at once).
    pub(crate) fn on_planned(&mut self, check: HibpCheck, now: u64) {
        self.in_flight = false;
        let total = check.batches().len();
        if total == 0 {
            self.finish(now);
            return;
        }
        self.status = Status::Running;
        let items = check.remaining();
        self.run = Some(Run {
            check,
            next: 0,
            items,
        });
        // `next_request_at` is kept (review 2, L-2): a check started right after the last one
        // (`HealthCheckNow`) still waits the gap after the previous request.
        self.next_request_at = self.next_request_at.max(now);
    }

    /// The planning failed (decoy key not written, sync error).
    pub(crate) fn on_plan_failed(&mut self, f: &Failure, now: u64) {
        self.in_flight = false;
        if f.retryable {
            self.next_full_at = Some(now.saturating_add(f.wait_ms()));
        } else {
            self.status = Status::Failed(f.code);
            self.next_full_at = Some(now.saturating_add(RECHECK_MS));
        }
    }

    /// The answer to batch `index`.
    pub(crate) fn on_ranges(&mut self, index: usize, ranges: &HibpRanges, now: u64) {
        self.in_flight = false;
        let Some(run) = self.run.as_mut().filter(|r| r.next == index) else {
            return;
        };
        if let Err(e) = run.check.absorb(ranges, &mut self.results, now) {
            // The other items of the batch are recorded; these stay unchecked this round.
            tracing::info!(code = e.code(), "hibp: a range body did not parse");
        }
        self.results_gen += 1;
        run.next += 1;
        let total = run.check.batches().len();
        // The gap after every request, also the last one of a check (the next check's first
        // request waits for it too).
        self.next_request_at = now.saturating_add(MIN_INTERVAL_MS);
        if run.next >= total {
            self.finish(now);
        }
    }

    /// The request for batch `index` failed.
    pub(crate) fn on_request_failed(&mut self, index: usize, f: &Failure, now: u64) {
        self.in_flight = false;
        if self.run.as_ref().is_none_or(|r| r.next != index) {
            return;
        }
        if f.retryable {
            self.next_request_at = now.saturating_add(f.wait_ms());
        } else {
            self.next_request_at = now.saturating_add(MIN_INTERVAL_MS);
            self.run = None;
            self.status = Status::Failed(f.code);
            self.next_full_at = Some(now.saturating_add(RECHECK_MS));
        }
    }

    fn finish(&mut self, now: u64) {
        self.run = None;
        self.status = Status::Idle;
        self.checked_at = Some(now);
        self.next_full_at = Some(now.saturating_add(RECHECK_MS));
        self.results_gen += 1;
    }
}

// --- the driver ----------------------------------------------------------------------------------

/// The personal vault (core's `Client::personal_vault_id`).
pub(crate) fn personal_vault<T: DaemonTransport>(c: &DaemonClient<T>) -> Result<VaultId, IpcError> {
    use pvault_core::client::PersonalVaultError as P;
    c.personal_vault_id().map_err(|e| match e {
        P::NoOwnedVault => IpcError::new(ErrorCode::NotFound, "no personal vault"),
        P::VaultChoiceRequired => bad("more than one vault: name the vault"),
        P::Client(e) => ce(e),
        other => bad(other.code()),
    })
}

/// `vault` from a request, or the personal vault.
pub(crate) fn vault_of<T: DaemonTransport>(
    c: &DaemonClient<T>,
    vault: Option<&str>,
) -> Result<VaultId, IpcError> {
    match vault {
        Some(s) => {
            let v = VaultId::from_b64url(s).map_err(|_| bad("bad vault id"))?;
            c.vault(&v).map_err(ce)?;
            Ok(v)
        }
        None => personal_vault(c),
    }
}

/// The decoy key of the personal vault, creating it if it is missing (one commit). Errors as the
/// client gave them.
pub(crate) async fn decoy_key<T: DaemonTransport>(
    vault: &Vault<T>,
    c: &mut DaemonClient<T>,
) -> Result<pvault_core::secret::SecretKey, ClientError> {
    // `no_owned_vault` / `vault_choice_required` keep their codes for the log.
    let pv = c.personal_vault_id().map_err(ClientError::from)?;
    if let Some(k) = c.hibp_decoy_key(&pv)? {
        return Ok(k);
    }
    if c.ensure_hibp_decoy_key(pv).await?.is_some() {
        if let Err(e) = vault.save(c) {
            // The commit is on the server; the next save or sync stores it here.
            tracing::info!(code = ?e.code, "hibp: decoy key committed, saving the device state failed");
        }
        vault.changed(c);
    }
    c.hibp_decoy_key(&pv)?.ok_or(ClientError::UnknownItem)
}

/// Every live login with a password, not sensitive, in every vault: `(item, password)`.
fn checkable<T: DaemonTransport>(c: &DaemonClient<T>) -> Vec<(ItemId, SecretString)> {
    let mut out = Vec::new();
    for v in c.vault_ids() {
        let Ok(ovs) = c.overviews(&v) else { continue };
        for (id, ov) in ovs {
            let OverviewBody::Login(l) = &ov.body else {
                continue;
            };
            if ov.common.is_trashed() || ov.common.sensitive || !l.has_password {
                continue;
            }
            let Ok((_, det)) = c.item(&v, &id) else {
                continue;
            };
            if let DetailsBody::Login(d) = det.body
                && let Some(pw) = d.password.filter(|p| !p.is_empty())
            {
                out.push((id, pw));
            }
        }
    }
    out
}

/// One driver step for `vault` at wall-clock `now`, if one is due (called from `Daemon::tick`).
/// The future owns what it needs; the daemon drops it if the vault locks meanwhile.
pub(crate) fn hibp_tick<T: DaemonTransport>(
    vault: &Arc<Vault<T>>,
    now: u64,
) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'static>>> {
    if vault.is_dead() {
        return None;
    }
    let step = lock(&vault.rot.hibp).next_step(now);
    let v = vault.clone();
    match step {
        Step::Wait => None,
        Step::Plan => Some(Box::pin(async move { plan(&v).await })),
        Step::Send { batch, index } => Some(Box::pin(async move { send(&v, batch, index).await })),
    }
}

/// Plans a full check. Holds the client lock throughout: `ensure_hibp_decoy_key` commits (a write
/// that must not interleave with other requests' edits) and runs at most once per vault, and the
/// rest is local work (no network). The batches themselves are sent without the lock ([`send`]).
async fn plan<T: DaemonTransport>(vault: &Vault<T>) {
    let mut c = vault.client().await;
    let planned = match decoy_key(vault, &mut c).await {
        Ok(key) => {
            let items = checkable(&c);
            HibpCheck::new(&key, items.iter().map(|(id, pw)| (*id, pw)), &mut OsRng)
                .map_err(|e| ClientError::from(pvault_core::Error::from(e)))
        }
        Err(e) => Err(e),
    };
    drop(c);
    if vault.is_dead() {
        return;
    }
    let now = now_ms();
    {
        let mut st = lock(&vault.rot.hibp);
        match planned {
            Ok(check) => st.on_planned(check, now),
            Err(e) => {
                let f = Failure::of(&e);
                tracing::info!(code = %f.code, retry = f.retryable, "hibp: check not started");
                st.on_plan_failed(&f, now);
            }
        }
    }
    announce(vault).await;
}

/// Sends batch `index`. The client lock is held only to build the request (review 2, L-1): the
/// network round trip runs without it, so other requests don't wait for HIBP and
/// [`Vault::wipe`]'s `try_lock` reaches `forget_secrets` at once. The detached request holds a copy
/// of the session token until it is sent or dropped (the daemon drops the step on lock; the
/// request is wiped on drop). A result that arrives after the lock is ignored.
async fn send<T: DaemonTransport>(vault: &Vault<T>, batch: Vec<HibpPrefix>, index: usize) {
    let req = vault.client().await.hibp_request(&batch);
    let r = match req {
        Ok(req) => req.send().await,
        Err(e) => Err(e),
    };
    if vault.is_dead() {
        return;
    }
    let now = now_ms();
    {
        let mut st = lock(&vault.rot.hibp);
        match r {
            Ok(ranges) => st.on_ranges(index, &ranges, now),
            Err(e) => {
                let f = Failure::of(&e);
                tracing::info!(code = %f.code, retry = f.retryable, "hibp: request failed");
                st.on_request_failed(index, &f, now);
            }
        }
    }
    announce(vault).await;
}

/// [`Event::HealthUpdated`] for the personal vault.
async fn announce<T: DaemonTransport>(vault: &Vault<T>) {
    let Ok(pv) = personal_vault(&*vault.client().await) else {
        return;
    };
    let (checked_at, check) = {
        let st = lock(&vault.rot.hibp);
        (st.checked_at(), st.status())
    };
    vault.emit(Event::HealthUpdated {
        vault_id: pv.to_b64url(),
        checked_at,
        check: check_view(check),
    });
}

// --- the report ----------------------------------------------------------------------------------

/// The health report of vault `v` (cached until the heads, the results or the hour change).
/// D24 sensitive items get no details (their password findings are skipped).
pub(crate) fn report<T: DaemonTransport>(
    vault: &Vault<T>,
    c: &DaemonClient<T>,
    v: &VaultId,
) -> Result<Arc<HealthReport>, IpcError> {
    let now = now_ms();
    let results_gen = lock(&vault.rot.hibp).results_gen;
    let key = ReportKey {
        vault: *v,
        heads: c.head_fingerprints().ok(),
        results_gen,
        hour: now / 3_600_000,
    };
    if let Some((k, r)) = lock(&vault.rot.report).as_ref()
        && *k == key
    {
        return Ok(r.clone());
    }
    let ovs = c.overviews(v).map_err(ce)?;
    let mut parts: Vec<(ItemId, Overview, Option<Details>)> = Vec::new();
    for (id, ov) in ovs {
        if !matches!(ov.body, OverviewBody::Login(_)) {
            continue;
        }
        let det = if ov.common.sensitive || ov.common.is_trashed() {
            None
        } else {
            c.item(v, &id).ok().map(|(_, d)| d)
        };
        parts.push((id, ov, det));
    }
    let items: Vec<HealthItem<'_>> = parts
        .iter()
        .map(|(id, ov, det)| HealthItem {
            item_id: *id,
            overview: ov,
            details: det.as_ref(),
        })
        .collect();
    let r = {
        let st = lock(&vault.rot.hibp);
        Arc::new(health_report(&items, st.results(), now))
    };
    *lock(&vault.rot.report) = Some((key, r.clone()));
    Ok(r)
}

/// Core's check state as the IPC enum (through core's JSON, so the shapes can't drift).
pub(crate) fn check_view(c: CheckState) -> HealthCheckState {
    serde_json::from_value(check_value(c)).unwrap_or(HealthCheckState::Unknown)
}

/// The `HealthReport` request: core's `health_json` for the vault, decoded.
pub(crate) async fn health_view<T: DaemonTransport>(
    vault: &Vault<T>,
    v: Option<&str>,
) -> Result<HealthView, IpcError> {
    let c = vault.client().await;
    let v = vault_of(&c, v)?;
    let r = report(vault, &c, &v)?;
    let ovs = c.overviews(&v).map_err(ce)?;
    let view = c.vault(&v).map_err(ce)?;
    let items: Vec<HealthViewItem<'_>> = ovs
        .iter()
        .map(|(id, ov)| HealthViewItem {
            item_id: *id,
            revision: view.records.get(id).map_or(0, |r| r.revision),
            overview: ov,
        })
        .collect();
    let cards = expiring_cards(ovs.iter().map(|(id, ov)| (*id, ov)), now_ms());
    let (checked_at, check) = {
        let st = lock(&vault.rot.hibp);
        (st.checked_at(), st.status())
    };
    let json = health_json(&v, &r, &items, &cards, checked_at, check);
    serde_json::from_str(&json).map_err(|e| super::errors::internal(format!("health view: {e}")))
}

/// `HealthCheckNow`.
pub(crate) async fn check_now<T: DaemonTransport>(
    vault: &Vault<T>,
    v: Option<&str>,
) -> Result<(), IpcError> {
    vault_of(&*vault.client().await, v)?;
    lock(&vault.rot.hibp).request_now();
    Ok(())
}

/// Whether a finding code is a `Finding` (for tests and the view).
#[cfg(test)]
fn code_known(s: &str) -> bool {
    pvault_core::health::Finding::ALL
        .iter()
        .any(|f| f.code() == s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_core::client::{ApiError, TransportError};
    use pvault_core::secret::SecretKey;

    fn key() -> SecretKey {
        SecretKey::from_array([7; 32])
    }

    fn check(n: usize) -> HibpCheck {
        // Synthetic passwords (obviously fake), distinct prefixes; 40 real prefixes → ≥ 3 batches.
        let pws: Vec<(ItemId, SecretString)> = (0..n)
            .map(|i| {
                (
                    ItemId::random(&mut OsRng).unwrap(),
                    SecretString::from_str_copy(&format!("fake-test-password-{i}")),
                )
            })
            .collect();
        HibpCheck::new(&key(), pws.iter().map(|(i, p)| (*i, p)), &mut OsRng).unwrap()
    }

    /// The fake transport: answers every prefix with an empty range.
    fn answer(batch: &[HibpPrefix]) -> HibpRanges {
        batch.iter().map(|p| (*p, String::new())).collect()
    }

    fn api(status: u16, code: &str, retry: Option<u64>) -> ClientError {
        ClientError::from(ApiError {
            status,
            code: code.into(),
            message: String::new(),
            retry_after_s: retry,
            details: serde_json::Value::Null,
        })
    }

    #[test]
    fn first_tick_plans_then_paces_twenty_a_minute() {
        let mut st = HibpState::default();
        assert_eq!(st.next_step(1_000), Step::Plan);
        // In flight: nothing else.
        assert_eq!(st.next_step(1_000), Step::Wait);
        let c = check(40);
        let total = c.batches().len();
        assert!(total >= 3, "{total}");
        st.on_planned(c, 1_000);
        assert_eq!(st.status(), CheckState::Running { done: 0, total: 40 });
        // Drive with a fake clock; record when each request goes out.
        let mut t = 1_000;
        let mut sent = Vec::new();
        while sent.len() < total {
            match st.next_step(t) {
                Step::Send { batch, index } => {
                    assert_eq!(index, sent.len());
                    sent.push(t);
                    st.on_ranges(index, &answer(&batch), t);
                }
                Step::Wait => {}
                Step::Plan => panic!("no plan while running"),
            }
            t += 100;
        }
        for w in sent.windows(2) {
            assert!(w[1] - w[0] >= MIN_INTERVAL_MS, "paced: {w:?}");
        }
        // ≤ 20 in any minute.
        for (i, s) in sent.iter().enumerate() {
            assert!(sent[i..].iter().take_while(|x| **x < s + 60_000).count() <= 20);
        }
        assert_eq!(st.status(), CheckState::Idle);
        let done = st.checked_at().unwrap();
        // Nothing until 24 h later.
        assert_eq!(st.next_step(done + RECHECK_MS - 1), Step::Wait);
        assert_eq!(st.next_step(done + RECHECK_MS), Step::Plan);
    }

    /// Review 2, L-2: `HealthCheckNow` right after a check finished still waits the 3 s gap after
    /// the last request; so does a check after a hard failure.
    #[test]
    fn check_now_keeps_the_gap_after_the_last_request() {
        let mut st = HibpState::default();
        assert_eq!(st.next_step(0), Step::Plan);
        st.on_planned(check(3), 0);
        let Step::Send { batch, index } = st.next_step(0) else {
            panic!()
        };
        st.on_ranges(index, &answer(&batch), 10_000);
        assert_eq!(st.status(), CheckState::Idle, "one batch: done");
        st.request_now();
        assert_eq!(st.next_step(10_001), Step::Plan, "planning sends nothing");
        st.on_planned(check(3), 10_002);
        assert_eq!(
            st.next_step(10_002),
            Step::Wait,
            "the gap after the last request"
        );
        assert_eq!(st.next_step(10_000 + MIN_INTERVAL_MS - 1), Step::Wait);
        let Step::Send { index, .. } = st.next_step(10_000 + MIN_INTERVAL_MS) else {
            panic!("sent once the gap is over")
        };
        st.on_request_failed(index, &Failure::of(&api(403, "forbidden", None)), 20_000);
        st.request_now();
        assert_eq!(st.next_step(20_001), Step::Plan);
        st.on_planned(check(3), 20_001);
        assert_eq!(st.next_step(20_001), Step::Wait);
        assert!(matches!(
            st.next_step(20_000 + MIN_INTERVAL_MS),
            Step::Send { .. }
        ));
    }

    #[test]
    fn backoff_on_429_and_502_then_resume_same_batch() {
        let mut st = HibpState::default();
        assert_eq!(st.next_step(0), Step::Plan);
        st.on_planned(check(40), 0);
        let Step::Send { index, .. } = st.next_step(0) else {
            panic!()
        };
        assert_eq!(index, 0);
        st.on_request_failed(index, &Failure::of(&api(429, "rate_limited", Some(42))), 0);
        assert_eq!(st.next_step(41_999), Step::Wait);
        let Step::Send { index, .. } = st.next_step(42_000) else {
            panic!("resumes after retry_after_s")
        };
        assert_eq!(index, 0, "same batch");
        st.on_request_failed(
            index,
            &Failure::of(&api(502, "upstream_unavailable", None)),
            42_000,
        );
        assert_eq!(st.next_step(42_000 + RETRY_MS - 1), Step::Wait);
        assert!(matches!(
            st.next_step(42_000 + RETRY_MS),
            Step::Send { index: 0, .. }
        ));
        st.on_request_failed(
            0,
            &Failure::of(&ClientError::Transport(TransportError::Timeout)),
            50_000_000,
        );
        assert!(matches!(st.status(), CheckState::Running { .. }));
    }

    #[test]
    fn a_hard_failure_stops_until_check_now() {
        let mut st = HibpState::default();
        assert_eq!(st.next_step(0), Step::Plan);
        st.on_planned(check(5), 0);
        let Step::Send { index, .. } = st.next_step(0) else {
            panic!()
        };
        st.on_request_failed(index, &Failure::of(&api(403, "forbidden", None)), 10);
        assert!(matches!(st.status(), CheckState::Failed { .. }));
        assert_eq!(st.next_step(20), Step::Wait);
        st.request_now();
        assert_eq!(st.next_step(20), Step::Plan);
    }

    #[test]
    fn plan_failures_back_off_or_fail() {
        let mut st = HibpState::default();
        assert_eq!(st.next_step(0), Step::Plan);
        st.on_plan_failed(
            &Failure::of(&ClientError::Transport(TransportError::Timeout)),
            0,
        );
        assert_eq!(st.next_step(RETRY_MS - 1), Step::Wait);
        assert_eq!(st.next_step(RETRY_MS), Step::Plan);
        st.on_plan_failed(&Failure::of(&ClientError::UnknownVault), RETRY_MS);
        assert!(matches!(st.status(), CheckState::Failed { .. }));
    }

    #[test]
    fn empty_vault_finishes_at_once_and_clear_forgets() {
        let mut st = HibpState::default();
        assert_eq!(st.next_step(5), Step::Plan);
        st.on_planned(check(0), 5);
        assert_eq!(st.checked_at(), Some(5));
        st.clear();
        assert_eq!(st.checked_at(), None);
        assert!(st.results().is_empty());
        assert_eq!(check_view(CheckState::Idle), HealthCheckState::Idle);
        assert_eq!(
            check_view(CheckState::Running { done: 1, total: 2 }),
            HealthCheckState::Running { done: 1, total: 2 }
        );
        assert_eq!(st.next_step(6), Step::Plan, "a new unlock checks again");
    }

    #[test]
    fn results_are_recorded() {
        let mut st = HibpState::default();
        let _ = st.next_step(0);
        st.on_planned(check(3), 0);
        while let Step::Send { batch, index } = st.next_step(u64::MAX / 2) {
            st.on_ranges(index, &answer(&batch), 0);
        }
        assert_eq!(st.results().len(), 3);
        assert!(code_known("breached"));
    }
}
