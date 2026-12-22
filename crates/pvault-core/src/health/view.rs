//! The JSON view of the vault health report (docs/PHASE6-IPC.md §6.4), shared by the Linux daemon
//! (desktop IPC `HealthReport`) and `pvault-wasm` (`healthReport`), so both answer with the same
//! shape (the D65 precedent of [`crate::matcher::view`]). Pure: no I/O, no clock.
//!
//! Nothing here is a secret: titles, hosts, finding codes, counts and item ids.

use serde_json::{Value, json};

use super::cards::ExpiringCard;
use super::report::{HealthCounts, HealthReport, ItemHealth};
use crate::encoding::{ItemId, VaultId};
use crate::matcher::normalise;
use crate::matcher::view::to_json;
use crate::model::{Ms, Overview, OverviewBody, UrlEntry, WebMode};

/// The state of the HIBP check driver (PHASE6-IPC §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    /// No check running.
    Idle,
    /// A full check is running: `done` of `total` items answered.
    Running {
        /// Items answered.
        done: usize,
        /// Items in the check.
        total: usize,
    },
    /// The last check stopped on a non-retryable error (`code`).
    Failed {
        /// The error code.
        code: &'static str,
    },
}

/// The `check` object: `{state: "idle"}`, `{state: "running", done, total}` or
/// `{state: "failed", code}`.
pub fn check_value(c: CheckState) -> Value {
    match c {
        CheckState::Idle => json!({"state": "idle"}),
        CheckState::Running { done, total } => {
            json!({"state": "running", "done": done, "total": total})
        }
        CheckState::Failed { code } => json!({"state": "failed", "code": code}),
    }
}

/// One item of the vault as the view reads it (title, host, queue state, revision).
#[derive(Clone, Copy)]
pub struct HealthViewItem<'a> {
    /// The item.
    pub item_id: ItemId,
    /// Its current revision (the `base_revision` of "Add to rotation queue").
    pub revision: u64,
    /// Its decrypted overview.
    pub overview: &'a Overview,
}

impl core::fmt::Debug for HealthViewItem<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HealthViewItem")
            .field("item_id", &self.item_id)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

fn counts_json(c: &HealthCounts) -> Value {
    json!({
        "logins": c.logins,
        "leaked": c.leaked,
        "breached": c.breached,
        "reused": c.reused,
        "reuse_groups": c.reuse_groups,
        "weak": c.weak,
        "old": c.old,
        "missing_2fa": c.missing_2fa,
        "abandoned": c.abandoned,
        "breach_unchecked": c.breach_unchecked,
        "password_age_unknown": c.password_age_unknown,
    })
}

/// The first web URL's host of a login (the queue's `host`), if any.
fn first_host(ov: &Overview) -> Option<String> {
    let OverviewBody::Login(l) = &ov.body else {
        return None;
    };
    l.urls.iter().find_map(|u| match u {
        UrlEntry::Web(w) if !matches!(w.mode, WebMode::Never | WebMode::Regex) => {
            normalise(&w.value, true).ok().map(|n| n.host.to_string())
        }
        _ => None,
    })
}

fn in_queue(ov: &Overview) -> bool {
    match &ov.body {
        OverviewBody::Login(l) => l.rotation.as_ref().is_some_and(|r| r.needs_rotation),
        _ => false,
    }
}

fn item_json(vault_id: &VaultId, h: &ItemHealth, it: Option<&HealthViewItem<'_>>) -> Value {
    json!({
        "vault_id": vault_id.to_b64url(),
        "item_id": h.item_id.to_b64url(),
        "revision": it.map(|i| i.revision),
        "title": it.map(|i| i.overview.common.title.as_str()),
        "host": it.and_then(|i| first_host(i.overview)),
        "findings": h.findings.iter().map(|f| f.code()).collect::<Vec<_>>(),
        "reuse_group": h.reuse_group,
        "breach_count": h.breach_count,
        "abandoned": h.abandoned,
        "in_queue": it.is_some_and(|i| in_queue(i.overview)),
    })
}

/// The health view of one vault (desktop `Health`, WASM `healthReport`), PHASE6-IPC §6.4:
/// `{vault_id, counts, items, reuse_groups, cards, checked_at, check}`. `cards` are
/// [`expiring_cards`](super::expiring_cards) of the vault. `items` are the report's items
/// (sorted by item id) with title / host / revision / `in_queue` from `items`; `checked_at` is when
/// the last full HIBP check finished (`null`: none since unlock).
pub fn health_json(
    vault_id: &VaultId,
    report: &HealthReport,
    items: &[HealthViewItem<'_>],
    cards: &[ExpiringCard],
    checked_at: Option<Ms>,
    check: CheckState,
) -> String {
    let find = |id: &ItemId| items.iter().find(|i| i.item_id == *id);
    to_json(&json!({
        "vault_id": vault_id.to_b64url(),
        "counts": counts_json(&report.counts),
        "items": report
            .items
            .iter()
            .map(|h| item_json(vault_id, h, find(&h.item_id)))
            .collect::<Vec<_>>(),
        "reuse_groups": report
            .reuse_groups
            .iter()
            .map(|g| json!({
                "id": g.id,
                "members": g.members.iter().map(ItemId::to_b64url).collect::<Vec<_>>(),
            }))
            .collect::<Vec<_>>(),
        "cards": cards
            .iter()
            .map(|c| json!({
                "item_id": c.item_id.to_b64url(),
                "title": c.title,
                "last4": c.last4,
                "exp_month": c.exp_month,
                "exp_year": c.exp_year,
                "expired": c.expired,
            }))
            .collect::<Vec<_>>(),
        "checked_at": checked_at,
        "check": check_value(check),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{BreachResults, HealthItem, health_report};
    use crate::model::{
        CommonDetails, CommonOverview, Details, DetailsBody, LoginDetails, LoginOverview,
    };
    use crate::secret::SecretString;

    fn pair(title: &str, url: &str, pw: &str) -> (Overview, Details) {
        let mut lo = LoginOverview {
            urls: vec![UrlEntry::web(url)],
            ..LoginOverview::default()
        };
        let mut ld = LoginDetails::default();
        ld.set_password(
            &mut lo,
            Some(SecretString::from_str_copy(pw)),
            1,
            crate::model::HistoryReason::Edited,
            None,
        );
        (
            Overview::new(CommonOverview::new(title, 1), OverviewBody::Login(lo)),
            Details::new(CommonDetails::default(), DetailsBody::Login(ld)),
        )
    }

    #[test]
    fn health_shape() {
        let (a, da) = pair("A", "https://a.example.test/", "fake-reused-1");
        let (b, db) = pair("B", "https://b.example.test/", "fake-reused-1");
        let ids = [ItemId::from_bytes([1; 16]), ItemId::from_bytes([2; 16])];
        let report = health_report(
            &[
                HealthItem {
                    item_id: ids[0],
                    overview: &a,
                    details: Some(&da),
                },
                HealthItem {
                    item_id: ids[1],
                    overview: &b,
                    details: Some(&db),
                },
            ],
            &BreachResults::new(),
            2,
        );
        let items = [
            HealthViewItem {
                item_id: ids[0],
                revision: 4,
                overview: &a,
            },
            HealthViewItem {
                item_id: ids[1],
                revision: 5,
                overview: &b,
            },
        ];
        let text = health_json(
            &VaultId::from_bytes([9; 16]),
            &report,
            &items,
            &[ExpiringCard {
                item_id: ids[1],
                title: "Bank".into(),
                last4: "4242".into(),
                exp_month: 8,
                exp_year: 2028,
                expired: false,
            }],
            None,
            CheckState::Running { done: 1, total: 2 },
        );
        assert!(!text.contains("fake-reused"), "never a secret");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["counts"]["reused"], 2);
        assert_eq!(v["counts"]["reuse_groups"], 1);
        assert_eq!(v["items"][0]["title"], "A");
        assert_eq!(v["items"][0]["host"], "a.example.test");
        assert_eq!(v["items"][1]["revision"], 5);
        assert_eq!(v["items"][0]["reuse_group"], 0);
        assert_eq!(v["items"][0]["in_queue"], false);
        assert!(
            v["items"][0]["findings"]
                .as_array()
                .unwrap()
                .contains(&json!("reused"))
        );
        assert_eq!(v["reuse_groups"][0]["members"].as_array().unwrap().len(), 2);
        assert_eq!(
            v["cards"],
            json!([{"item_id": ids[1].to_b64url(), "title": "Bank", "last4": "4242",
                    "exp_month": 8, "exp_year": 2028, "expired": false}])
        );
        assert_eq!(v["checked_at"], Value::Null);
        assert_eq!(
            v["check"],
            json!({"state": "running", "done": 1, "total": 2})
        );
        assert_eq!(
            check_value(CheckState::Failed { code: "x" }),
            json!({"state": "failed", "code": "x"})
        );
    }
}
