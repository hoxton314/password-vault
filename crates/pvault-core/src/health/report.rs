//! The vault health report (PLAN §4, D11; rotation-agent.md §3.2; owner answers 2026-11-18).
//!
//! Per login, six findings:
//!
//! | Finding | Rule |
//! |---|---|
//! | [`Leaked`](Finding::Leaked) | imported: `rotation.reasons` contains `imported` and `rotation.state` isn't `rotated` |
//! | [`Breached`](Finding::Breached) | HIBP count > 0 for the **current** password ([`BreachResults::count_for`]) |
//! | [`Reused`](Finding::Reused) | the exact same password is on ≥ 2 reported items |
//! | [`Weak`](Finding::Weak) | [`estimate_password_bits`] < [`WEAK_BITS`] (60), username as a known input |
//! | [`Old`](Finding::Old) | `now − password_updated_at ≥` [`OLD_AFTER_MS`] (3 years) |
//! | [`Missing2fa`](Finding::Missing2fa) | a web URL on a listed 2FA site ([`super::two_factor`]), no `otp_kind`, no passkeys |
//!
//! Leaked and breached stay separate (the UI may merge them). Which items count:
//!
//! - Only `login` items; `keyring_secret` and every other type are left out.
//! - Trashed items are left out; archived ones too (rotation-agent §3.1 `account_closed`/`closed`),
//!   **except** `account_closed` with `closed_reason: abandoned`, which stays as "abandoned with a
//!   leaked password", low priority ([`ItemHealth::abandoned`]).
//! - A login without a password (`has_password` false, or details without one) gets no password
//!   finding (leaked, breached, reused, weak, old); missing 2FA still applies.
//! - When the caller passes no details for an item (e.g. a `sensitive` one without a fresh re-auth),
//!   the findings that need the password itself (breached, reused, weak) are skipped for it; the
//!   overview-only ones (leaked, old, missing 2FA) still apply.
//! - No `password_updated_at`: not reported as old (its age is unknown); counted in
//!   [`HealthCounts::password_age_unknown`].
//!
//! Reuse is found by comparing the passwords themselves, in RAM, grouped through a hash map that
//! borrows them (no copy, no hash of a password is kept). A group id is assigned in the order of each
//! group's smallest item id, so neither ids nor order say anything about the passwords.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::hibp::BreachResults;
use super::two_factor::url_offers_2fa;
use crate::encoding::ItemId;
use crate::model::{
    ClosedReason, Details, DetailsBody, Ms, Overview, OverviewBody, RotationReason, RotationState,
    UrlEntry, WebMode,
};
use crate::secret::SecretString;
use crate::strength::{WEAK_BITS, estimate_password_bits};

/// "Old" threshold: 3 years of 365.25 days, in ms.
pub const OLD_AFTER_MS: Ms = 3 * 36_525 * 864_000; // 3 × 365.25 d × 86 400 000 ms

/// One health finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Finding {
    /// Imported from a plaintext file and not rotated since (rotation-agent §3.2).
    Leaked,
    /// In a known breach (HIBP, D21).
    Breached,
    /// The same password is on another item.
    Reused,
    /// Estimated under 60 bits.
    Weak,
    /// Unchanged for 3 years.
    Old,
    /// The site offers 2FA the vault could hold, and the item has none.
    Missing2fa,
}

impl Finding {
    /// Every finding, in report order.
    pub const ALL: [Self; 6] = [
        Self::Leaked,
        Self::Breached,
        Self::Reused,
        Self::Weak,
        Self::Old,
        Self::Missing2fa,
    ];

    /// Stable snake_case code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Leaked => "leaked",
            Self::Breached => "breached",
            Self::Reused => "reused",
            Self::Weak => "weak",
            Self::Old => "old",
            Self::Missing2fa => "missing_2fa",
        }
    }
}

/// One item handed to [`health_report`]: its overview, and its details when the caller has them.
#[derive(Clone, Copy)]
pub struct HealthItem<'a> {
    /// The item.
    pub item_id: ItemId,
    /// Its overview.
    pub overview: &'a Overview,
    /// Its details (`None`: the password checks that need the password are skipped for this item).
    pub details: Option<&'a Details>,
}

impl core::fmt::Debug for HealthItem<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HealthItem")
            .field("item_id", &self.item_id)
            .field("has_details", &self.details.is_some())
            .finish_non_exhaustive()
    }
}

/// The findings for one item. Holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemHealth {
    /// The item.
    pub item_id: ItemId,
    /// Its findings, in [`Finding::ALL`] order, never empty.
    pub findings: Vec<Finding>,
    /// Its reuse group ([`ReuseGroup::id`]) when [`Finding::Reused`].
    pub reuse_group: Option<u32>,
    /// The HIBP count for its current password, when a current result exists (0 = checked, clean).
    pub breach_count: Option<u64>,
    /// `account_closed` + `abandoned`: still in health, low priority (rotation-agent §3.1).
    pub abandoned: bool,
}

impl ItemHealth {
    /// Whether the item has `f`.
    pub fn has(&self, f: Finding) -> bool {
        self.findings.contains(&f)
    }
}

/// Items sharing one password. Holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReuseGroup {
    /// Group id, `0..`, in the order of each group's smallest member.
    pub id: u32,
    /// Members, sorted, at least 2.
    pub members: Vec<ItemId>,
}

/// Counts per finding, plus coverage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthCounts {
    /// Logins the report covered (after the exclusions).
    pub logins: usize,
    /// [`Finding::Leaked`] items.
    pub leaked: usize,
    /// [`Finding::Breached`] items.
    pub breached: usize,
    /// [`Finding::Reused`] items (members of all groups).
    pub reused: usize,
    /// Reuse groups.
    pub reuse_groups: usize,
    /// [`Finding::Weak`] items.
    pub weak: usize,
    /// [`Finding::Old`] items.
    pub old: usize,
    /// [`Finding::Missing2fa`] items.
    pub missing_2fa: usize,
    /// Reported items that are abandoned (low priority).
    pub abandoned: usize,
    /// Logins with a password but no current HIBP result (not checked yet, or the password changed
    /// since, or no details were passed).
    pub breach_unchecked: usize,
    /// Logins with a password but no `password_updated_at`.
    pub password_age_unknown: usize,
}

/// The health report. Holds no secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthReport {
    /// Every item with at least one finding, sorted by item id.
    pub items: Vec<ItemHealth>,
    /// Reuse groups, by id.
    pub reuse_groups: Vec<ReuseGroup>,
    /// Counts.
    pub counts: HealthCounts,
}

impl HealthReport {
    /// The items with finding `f`, sorted.
    pub fn with(&self, f: Finding) -> Vec<ItemId> {
        self.items
            .iter()
            .filter(|i| i.has(f))
            .map(|i| i.item_id)
            .collect()
    }

    /// One item's findings, if it has any.
    pub fn item(&self, id: &ItemId) -> Option<&ItemHealth> {
        self.items
            .binary_search_by(|i| i.item_id.cmp(id))
            .ok()
            .map(|n| &self.items[n])
    }

    /// The breached items: the rotation queue's `breached` input (rotation-agent §2.2 key 2).
    pub fn breached_ids(&self) -> BTreeSet<ItemId> {
        self.with(Finding::Breached).into_iter().collect()
    }

    /// Item → size of its reuse group, for every reused item: the rotation queue's `reuse_group_size`
    /// input (rotation-agent §2.2 key 3). Items not reused are absent (size 1).
    pub fn reuse_group_sizes(&self) -> BTreeMap<ItemId, usize> {
        self.reuse_groups
            .iter()
            .flat_map(|g| g.members.iter().map(|m| (*m, g.members.len())))
            .collect()
    }
}

/// Builds the report over `items` (any item types; only logins count) with the HIBP `breaches` at
/// device time `now` (ms). Pure: no network, no clock, nothing stored. Costs one `zxcvbn` run per login
/// password (weak check).
pub fn health_report(items: &[HealthItem<'_>], breaches: &BreachResults, now: Ms) -> HealthReport {
    struct Row<'a> {
        id: ItemId,
        findings: BTreeSet<Finding>,
        breach_count: Option<u64>,
        abandoned: bool,
        password: Option<&'a SecretString>,
    }

    let mut counts = HealthCounts::default();
    let mut rows: Vec<Row<'_>> = Vec::new();
    for it in items {
        let ov = it.overview;
        let OverviewBody::Login(login) = &ov.body else {
            continue;
        };
        let rotation = login.rotation.as_ref();
        let abandoned = rotation.is_some_and(|r| {
            r.state == RotationState::AccountClosed
                && r.closed_reason == Some(ClosedReason::Abandoned)
        });
        if ov.common.is_trashed() || (ov.common.is_archived() && !abandoned) {
            continue;
        }
        counts.logins += 1;
        let details_pw = it.details.map(|d| match &d.body {
            DetailsBody::Login(l) => l.password.as_ref().filter(|p| !p.is_empty()),
            _ => None,
        });
        // Password present: the overview says so and, when details were passed, they have one.
        let has_password = login.has_password && details_pw.is_none_or(|p| p.is_some());
        let password = details_pw.flatten().filter(|_| has_password);

        let mut findings = BTreeSet::new();
        let mut breach_count = None;
        if has_password {
            if rotation.is_some_and(|r| {
                r.reasons.contains(&RotationReason::Imported) && r.state != RotationState::Rotated
            }) {
                findings.insert(Finding::Leaked);
            }
            match login.password_updated_at {
                Some(t) if now.saturating_sub(t) >= OLD_AFTER_MS => {
                    findings.insert(Finding::Old);
                }
                Some(_) => {}
                None => counts.password_age_unknown += 1,
            }
            match password.and_then(|p| breaches.count_for(&it.item_id, p)) {
                Some(c) => {
                    breach_count = Some(c);
                    if c > 0 {
                        findings.insert(Finding::Breached);
                    }
                }
                None => counts.breach_unchecked += 1,
            }
            if let Some(p) = password {
                let inputs: Vec<&str> = login.username.as_deref().into_iter().collect();
                if estimate_password_bits(p, &inputs) < WEAK_BITS {
                    findings.insert(Finding::Weak);
                }
            }
        }
        let has_second_factor = login.otp_kind.is_some() || !login.passkeys.is_empty();
        if !has_second_factor
            && login.urls.iter().any(|u| match u {
                UrlEntry::Web(w) => {
                    !matches!(w.mode, WebMode::Never | WebMode::Regex) && url_offers_2fa(&w.value)
                }
                _ => false,
            })
        {
            findings.insert(Finding::Missing2fa);
        }
        rows.push(Row {
            id: it.item_id,
            findings,
            breach_count,
            abandoned,
            password,
        });
    }

    // Reuse: group by the password itself (borrowed, never copied).
    let mut by_password: HashMap<&str, Vec<usize>> = HashMap::new();
    for (n, r) in rows.iter().enumerate() {
        if let Some(p) = r.password {
            by_password.entry(p.expose_secret()).or_default().push(n);
        }
    }
    let mut groups: Vec<Vec<usize>> = by_password.into_values().filter(|g| g.len() > 1).collect();
    for g in &mut groups {
        g.sort_by_key(|n| rows[*n].id);
    }
    groups.sort_by_key(|g| rows[g[0]].id);
    let mut group_of: HashMap<usize, u32> = HashMap::new();
    let mut reuse_groups = Vec::with_capacity(groups.len());
    for (gid, g) in groups.iter().enumerate() {
        let gid = u32::try_from(gid).unwrap_or(u32::MAX);
        for n in g {
            group_of.insert(*n, gid);
            rows[*n].findings.insert(Finding::Reused);
        }
        reuse_groups.push(ReuseGroup {
            id: gid,
            members: g.iter().map(|n| rows[*n].id).collect(),
        });
    }

    let mut out: Vec<ItemHealth> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.findings.is_empty())
        .map(|(n, r)| ItemHealth {
            item_id: r.id,
            findings: r.findings.iter().copied().collect(),
            reuse_group: group_of.get(&n).copied(),
            breach_count: r.breach_count,
            abandoned: r.abandoned,
        })
        .collect();
    out.sort_by_key(|i| i.item_id);
    for i in &out {
        for f in &i.findings {
            match f {
                Finding::Leaked => counts.leaked += 1,
                Finding::Breached => counts.breached += 1,
                Finding::Reused => counts.reused += 1,
                Finding::Weak => counts.weak += 1,
                Finding::Old => counts.old += 1,
                Finding::Missing2fa => counts.missing_2fa += 1,
            }
        }
        if i.abandoned {
            counts.abandoned += 1;
        }
    }
    counts.reuse_groups = reuse_groups.len();
    HealthReport {
        items: out,
        reuse_groups,
        counts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::hibp::PasswordHash;
    use crate::model::{
        CommonDetails, CommonOverview, KeyringSecretDetails, KeyringSecretOverview, LoginDetails,
        LoginOverview, OtpKind, PasskeyRef, RotationOverview, SecureNoteDetails,
    };
    use crate::secret::SecretBytes;

    const NOW: Ms = 2_000_000_000_000;
    const DAY: Ms = 86_400_000;

    fn id(b: u8) -> ItemId {
        ItemId::from_bytes([b; 16])
    }

    struct L {
        url: Option<&'static str>,
        password: Option<&'static str>,
        updated: Option<Ms>,
        rotation: Option<RotationOverview>,
        otp: bool,
        archived: bool,
        trashed: bool,
    }

    fn l(url: &'static str, password: &'static str) -> L {
        L {
            url: Some(url),
            password: Some(password),
            updated: Some(NOW - DAY),
            rotation: None,
            otp: false,
            archived: false,
            trashed: false,
        }
    }

    fn build(x: L) -> (Overview, Details) {
        let mut common = CommonOverview::new("Fixture", NOW - 10 * DAY);
        common.archived_at = x.archived.then_some(NOW - DAY);
        common.trashed_at = x.trashed.then_some(NOW - DAY);
        let ov = Overview::new(
            common,
            OverviewBody::Login(LoginOverview {
                urls: x.url.map(UrlEntry::web).into_iter().collect(),
                username: Some("fixture-user".into()),
                has_password: x.password.is_some(),
                password_updated_at: x.updated,
                otp_kind: x.otp.then_some(OtpKind::Totp),
                rotation: x.rotation,
                ..Default::default()
            }),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::Login(LoginDetails {
                password: x.password.map(SecretString::from_str_copy),
                ..Default::default()
            }),
        );
        (ov, det)
    }

    fn report(parts: &[(Overview, Details)], breaches: &BreachResults) -> HealthReport {
        let items: Vec<HealthItem<'_>> = parts
            .iter()
            .enumerate()
            .map(|(n, (o, d))| HealthItem {
                item_id: id(u8::try_from(n).unwrap() + 1),
                overview: o,
                details: Some(d),
            })
            .collect();
        health_report(&items, breaches, NOW)
    }

    const STRONG_A: &str = "Fx7#qLm2!vR9zT@w4Kp8";
    const STRONG_B: &str = "Gy8$rMn3@wS0aU#x5Lq9";
    const STRONG_C: &str = "Hz9%sNo4#xT1bV$y6Mr0";

    fn findings(r: &HealthReport, n: u8) -> Vec<Finding> {
        r.item(&id(n))
            .map(|i| i.findings.clone())
            .unwrap_or_default()
    }

    #[test]
    fn each_finding() {
        let mut imported = RotationOverview::queued(vec![RotationReason::Imported]);
        let mut parts = vec![
            build(l("https://example.invalid/", STRONG_A)), // 1: clean
            build(l("https://example.invalid/", "password123")), // 2: weak
            build(L {
                updated: Some(NOW - OLD_AFTER_MS),
                ..l("https://example.invalid/", STRONG_B)
            }), // 3: old (exactly 3 years)
            build(L {
                rotation: Some(imported.clone()),
                ..l("https://example.invalid/", STRONG_C)
            }), // 4: leaked
            build(l("https://github.com/login", "Jq1&tPo5$yU2cW%z7Ns1")), // 5: missing 2FA
            build(L {
                otp: true,
                ..l("https://github.com/login", "Kr2*uQp6%zV3dX&a8Ot2")
            }), // 6: has TOTP
            build(L {
                updated: Some(NOW - OLD_AFTER_MS + 1),
                ..l("https://example.invalid/", "Ls3(vRq7&aW4eY*b9Pu3")
            }), // 7: one ms short of old
        ];
        imported.state = RotationState::Rotated;
        parts.push(build(L {
            rotation: Some(imported),
            ..l("https://example.invalid/", "Mt4)wSr8*bX5fZ(c0Qv4")
        })); // 8: imported but rotated
        let r = report(&parts, &BreachResults::new());
        assert_eq!(findings(&r, 1), []);
        assert_eq!(findings(&r, 2), [Finding::Weak]);
        assert_eq!(findings(&r, 3), [Finding::Old]);
        assert_eq!(findings(&r, 4), [Finding::Leaked]);
        assert_eq!(findings(&r, 5), [Finding::Missing2fa]);
        assert_eq!(findings(&r, 6), []);
        assert_eq!(findings(&r, 7), []);
        assert_eq!(findings(&r, 8), []);
        assert_eq!(r.counts.logins, 8);
        assert_eq!(r.counts.breach_unchecked, 8);
        assert_eq!(
            (
                r.counts.weak,
                r.counts.old,
                r.counts.leaked,
                r.counts.missing_2fa
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(r.with(Finding::Weak), [id(2)]);
        assert!(r.reuse_groups.is_empty());
    }

    #[test]
    fn reuse_groups() {
        let parts = vec![
            build(l("https://a.example.invalid/", STRONG_A)),
            build(l("https://b.example.invalid/", STRONG_B)),
            build(l("https://c.example.invalid/", STRONG_A)),
            build(l("https://d.example.invalid/", STRONG_B)),
            build(l("https://e.example.invalid/", STRONG_B)),
            build(l("https://f.example.invalid/", STRONG_C)),
        ];
        let r = report(&parts, &BreachResults::new());
        assert_eq!(
            r.reuse_groups,
            [
                ReuseGroup {
                    id: 0,
                    members: vec![id(1), id(3)]
                },
                ReuseGroup {
                    id: 1,
                    members: vec![id(2), id(4), id(5)]
                },
            ]
        );
        assert_eq!(r.item(&id(4)).unwrap().reuse_group, Some(1));
        assert_eq!(findings(&r, 6), []);
        assert_eq!(r.counts.reused, 5);
        assert_eq!(r.counts.reuse_groups, 2);
        let sizes = r.reuse_group_sizes();
        assert_eq!(sizes.get(&id(1)), Some(&2));
        assert_eq!(sizes.get(&id(5)), Some(&3));
        assert_eq!(sizes.get(&id(6)), None);
        // No password text anywhere in the report's Debug output.
        let dbg = format!("{r:?}");
        for s in [STRONG_A, STRONG_B, STRONG_C] {
            assert!(!dbg.contains(s));
        }
    }

    #[test]
    fn breached_uses_current_password_only() {
        let parts = vec![
            build(l("https://a.example.invalid/", STRONG_A)),
            build(l("https://b.example.invalid/", STRONG_B)),
            build(l("https://c.example.invalid/", STRONG_C)),
        ];
        let mut b = BreachResults::new();
        b.record(
            id(1),
            PasswordHash::of(&SecretString::from_str_copy(STRONG_A)),
            12,
            1,
        );
        b.record(
            id(2),
            PasswordHash::of(&SecretString::from_str_copy(STRONG_B)),
            0,
            1,
        );
        // Stale: recorded for an older password of item 3.
        b.record(
            id(3),
            PasswordHash::of(&SecretString::from_str_copy("old-fixture")),
            9,
            1,
        );
        let r = report(&parts, &b);
        assert_eq!(findings(&r, 1), [Finding::Breached]);
        assert_eq!(r.item(&id(1)).unwrap().breach_count, Some(12));
        assert!(r.item(&id(2)).is_none());
        assert!(r.item(&id(3)).is_none());
        assert_eq!(r.counts.breach_unchecked, 1);
        assert_eq!(r.breached_ids(), BTreeSet::from([id(1)]));
    }

    #[test]
    fn exclusions() {
        let mut closed = RotationOverview::queued(vec![RotationReason::Imported]);
        closed.state = RotationState::AccountClosed;
        closed.closed_reason = Some(ClosedReason::Closed);
        let mut abandoned = closed.clone();
        abandoned.closed_reason = Some(ClosedReason::Abandoned);
        let parts = vec![
            build(L {
                trashed: true,
                ..l("https://a.example.invalid/", "password123")
            }), // 1: trashed
            build(L {
                archived: true,
                ..l("https://a.example.invalid/", "password123")
            }), // 2: archived
            build(L {
                archived: true,
                rotation: Some(closed),
                ..l("https://a.example.invalid/", "password123")
            }), // 3: closed
            build(L {
                archived: true,
                rotation: Some(abandoned),
                ..l("https://a.example.invalid/", "password123")
            }), // 4: abandoned → kept
            build(L {
                password: None,
                updated: None,
                ..l("https://github.com/", "")
            }), // 5: no password: only 2FA
            build(L {
                updated: None,
                ..l("https://example.invalid/", STRONG_A)
            }), // 6: unknown age
        ];
        let mut parts = parts;
        // 7: a secure note and 8: a keyring secret are ignored.
        parts.push((
            Overview::new(CommonOverview::new("n", 0), OverviewBody::SecureNote),
            Details::new(
                CommonDetails::default(),
                DetailsBody::SecureNote(SecureNoteDetails {
                    body: SecretString::from_str_copy("fixture"),
                }),
            ),
        ));
        parts.push((
            Overview::new(
                CommonOverview::new("k", 0),
                OverviewBody::KeyringSecret(KeyringSecretOverview::default()),
            ),
            Details::new(
                CommonDetails::default(),
                DetailsBody::KeyringSecret(KeyringSecretDetails::new(SecretBytes::from_slice(
                    b"fixture",
                ))),
            ),
        ));
        let r = report(&parts, &BreachResults::new());
        assert_eq!(r.counts.logins, 3);
        assert!(r.item(&id(1)).is_none());
        assert!(r.item(&id(2)).is_none());
        assert!(r.item(&id(3)).is_none());
        let a = r.item(&id(4)).unwrap();
        assert!(a.abandoned);
        assert_eq!(a.findings, [Finding::Leaked, Finding::Weak]);
        assert_eq!(findings(&r, 5), [Finding::Missing2fa]);
        assert!(r.item(&id(6)).is_none());
        assert_eq!(r.counts.password_age_unknown, 1);
        assert_eq!(r.counts.abandoned, 1);
        // The trashed/archived duplicates of "password123" don't form a reuse group with item 4.
        assert!(r.reuse_groups.is_empty());
    }

    #[test]
    fn without_details_and_passkeys() {
        let (o1, _) = build(L {
            rotation: Some(RotationOverview::queued(vec![RotationReason::Imported])),
            ..l("https://github.com/", "password123")
        });
        let (mut o2, _) = build(l("https://github.com/", STRONG_A));
        if let OverviewBody::Login(lo) = &mut o2.body {
            lo.passkeys.push(PasskeyRef {
                credential_id: vec![1],
                rp_id: "github.com".into(),
                user_handle: vec![2],
                user_name: "fixture-user".into(),
                user_display_name: None,
                created_at: 0,
                label: None,
                extra: Default::default(),
            });
        }
        let items = [
            HealthItem {
                item_id: id(1),
                overview: &o1,
                details: None,
            },
            HealthItem {
                item_id: id(2),
                overview: &o2,
                details: None,
            },
        ];
        let r = health_report(&items, &BreachResults::new(), NOW);
        // No details: leaked and 2FA from the overview, no weak check.
        assert_eq!(findings(&r, 1), [Finding::Leaked, Finding::Missing2fa]);
        // A passkey counts as a second factor.
        assert!(r.item(&id(2)).is_none());
        assert_eq!(r.counts.breach_unchecked, 2);
        assert!(!format!("{:?}", items[0]).contains("password"));
    }

    #[test]
    fn never_and_regex_urls_are_not_sites() {
        let (mut o, d) = build(l("https://example.invalid/", STRONG_A));
        if let OverviewBody::Login(lo) = &mut o.body {
            lo.urls = vec![
                UrlEntry::Web(crate::model::WebEntry {
                    value: "https://github.com/".into(),
                    mode: WebMode::Never,
                    extra: Default::default(),
                }),
                UrlEntry::Web(crate::model::WebEntry {
                    value: "github.com".into(),
                    mode: WebMode::Regex,
                    extra: Default::default(),
                }),
            ];
        }
        let r = report(&[(o, d)], &BreachResults::new());
        assert!(r.items.is_empty());
        assert_eq!(OLD_AFTER_MS, 94_672_800_000);
    }
}
