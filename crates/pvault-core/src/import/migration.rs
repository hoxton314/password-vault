//! `otpauth-migration://` import (data-model.md §21.4, D111 AP-D7, audit C3/C4): the planner rows the
//! preview shows before anything is written.
//!
//! - Payloads are parsed with [`crate::otp::migration`]; entries the format can't express exactly are
//!   listed as [`MigrationRefused`] with a reason, never changed.
//! - A multi-QR export (`batch_size` > 1) is collected by `batch_id`; a part scanned twice counts
//!   once. Missing parts are listed ([`MigrationPlan::missing_parts`]); the rest can still be
//!   imported after the preview's warning.
//! - Each entry becomes a [`MigrationRow`]: added to an existing login that has no `otp` and whose
//!   title or a URL host matches the issuer (case-folded), else a new login (title = issuer, else the
//!   account name). A login that already has an `otp` is **never overwritten**: the row is a
//!   [`MigrationTarget::Conflict`] for the owner to resolve ([`MigrationChoice`]); the same seed
//!   already there is [`MigrationTarget::AlreadyPresent`] and skipped.
//! - Rows carry issuer, account name and kind only. The seed stays private to this module and goes
//!   from the plan into the item (AP-D1: no API returns it).

use std::collections::BTreeMap;

use subtle::ConstantTimeEq;

use super::plan::{ParsedUrl, classify_url};
use crate::encoding::ItemId;
use crate::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, Extra, ImportSource, LoginDetails,
    LoginOverview, Ms, Otp, OtpKind, Overview, OverviewBody, SourceKind, UrlEntry,
};
use crate::otp::OtpConfig;
use crate::otp::migration::{EntryRefusal, MigrationError, parse_migration_uri};
use crate::secret::SecretString;

/// Title of a new login whose entry has neither an issuer nor an account name.
pub const MIGRATION_UNTITLED: &str = "Untitled";

/// A login already in the vault, as the migration planner needs it. The caller passes the target
/// vault's logins that are not trashed.
#[derive(Clone, Copy, Debug)]
pub struct OtpVaultLogin<'a> {
    /// The item.
    pub id: ItemId,
    /// Its title.
    pub title: &'a str,
    /// Its URL entries.
    pub urls: &'a [UrlEntry],
    /// Its username (matched against the entry's account name).
    pub username: Option<&'a str>,
    /// Its `otp`, if it has one (compared with the incoming seed, never shown).
    pub otp: Option<&'a Otp>,
}

/// What the owner picked for a [`MigrationTarget::Conflict`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MigrationChoice {
    /// Leave the login as it is; the entry is not imported.
    #[default]
    Skip,
    /// Import the entry as a new login; the existing login is left as it is.
    NewLogin,
}

/// Where one entry goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MigrationTarget {
    /// A new login with this title.
    NewLogin {
        /// Issuer, else account name, else [`MIGRATION_UNTITLED`].
        title: String,
    },
    /// Into this existing login, which has no `otp`.
    AddTo {
        /// The login.
        item: ItemId,
    },
    /// The matching login already has a different `otp`: never overwritten; the owner chooses.
    Conflict {
        /// The login.
        item: ItemId,
        /// The choice, [`MigrationChoice::Skip`] until changed.
        choice: MigrationChoice,
        /// The title a new login would get ([`MigrationChoice::NewLogin`]).
        title: String,
    },
    /// The matching login already has this very seed: nothing to do.
    AlreadyPresent {
        /// The login.
        item: ItemId,
    },
}

/// One importable entry, for the preview: issuer, account and kind only (never the seed).
#[derive(Debug)]
pub struct MigrationRow {
    /// Which payload (index into the payloads given) and which entry in it.
    pub source: (usize, usize),
    /// The service.
    pub issuer: Option<String>,
    /// The account name.
    pub account: Option<String>,
    /// TOTP or HOTP.
    pub kind: OtpKind,
    /// Where it goes.
    pub target: MigrationTarget,
    otp: OtpConfig,
}

/// An entry that is not imported (data-model §21.4: refused per entry with a reason).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationRefused {
    /// Which payload and which entry in it.
    pub source: (usize, usize),
    /// The service, for the list.
    pub issuer: Option<String>,
    /// The account name, for the list.
    pub account: Option<String>,
    /// Why.
    pub reason: EntryRefusal,
}

/// A multi-QR export as far as it was scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationBatch {
    /// `batch_id`.
    pub batch_id: i32,
    /// `batch_size`.
    pub batch_size: u32,
    /// The `batch_index` values seen, ascending.
    pub seen: Vec<u32>,
}

impl MigrationBatch {
    /// The `batch_index` values not scanned (0-based; the UI shows them 1-based).
    pub fn missing(&self) -> Vec<u32> {
        (0..self.batch_size)
            .filter(|i| !self.seen.contains(i))
            .collect()
    }
}

/// The migration import plan: plain data for the preview; nothing is written until the client
/// commits it.
#[derive(Debug, Default)]
pub struct MigrationPlan {
    /// Importable entries, in payload order.
    pub rows: Vec<MigrationRow>,
    /// Refused entries.
    pub refused: Vec<MigrationRefused>,
    /// Batches seen (one per `batch_id`; a single-QR export is a batch of 1).
    pub batches: Vec<MigrationBatch>,
    /// Payloads that didn't parse at all (index into the payloads given).
    pub payload_errors: Vec<(usize, MigrationError)>,
    /// Payloads skipped as a repeat of a part already read (index into the payloads given).
    pub repeated_payloads: Vec<usize>,
}

impl MigrationPlan {
    /// Whether a multi-QR export is incomplete: the preview warns and lists
    /// [`missing_parts`](Self::missing_parts) before the owner may import (audit C4).
    pub fn is_partial(&self) -> bool {
        self.batches.iter().any(|b| !b.missing().is_empty())
    }

    /// `(batch_id, missing batch_index values)` of every incomplete batch.
    pub fn missing_parts(&self) -> Vec<(i32, Vec<u32>)> {
        self.batches
            .iter()
            .map(|b| (b.batch_id, b.missing()))
            .filter(|(_, m)| !m.is_empty())
            .collect()
    }

    /// Sets a conflict row's choice (by index into [`rows`](Self::rows)); `false` if that row is not
    /// a conflict.
    pub fn set_choice(&mut self, row: usize, choice: MigrationChoice) -> bool {
        match self.rows.get_mut(row).map(|r| &mut r.target) {
            Some(MigrationTarget::Conflict { choice: c, .. }) => {
                *c = choice;
                true
            }
            _ => false,
        }
    }
}

impl MigrationRow {
    /// The new login this row creates (a [`MigrationTarget::NewLogin`], or a conflict resolved as
    /// [`MigrationChoice::NewLogin`]), else `None`: title, the `otp`, `source: {kind: "import",
    /// imported_at}` (data-model §21.4). `created_at` / `updated_at` = `imported_at`. The caller
    /// assigns the item id, sets `updated_by` and encrypts.
    pub fn to_new_item(&self, imported_at: Ms) -> Option<(Overview, Details)> {
        let title = match &self.target {
            MigrationTarget::NewLogin { title }
            | MigrationTarget::Conflict {
                choice: MigrationChoice::NewLogin,
                title,
                ..
            } => title.clone(),
            _ => return None,
        };
        let otp = self.otp.to_model();
        let lo = LoginOverview {
            otp_kind: Some(otp.kind.clone()),
            source: Some(ImportSource {
                kind: SourceKind::Import,
                imported_at,
                extra: Extra::default(),
            }),
            ..LoginOverview::default()
        };
        let ld = LoginDetails {
            otp: Some(otp),
            ..LoginDetails::default()
        };
        Some((
            Overview::new(
                CommonOverview::new(title, imported_at),
                OverviewBody::Login(lo),
            ),
            Details::new(CommonDetails::default(), DetailsBody::Login(ld)),
        ))
    }

    /// The existing login this row writes into ([`MigrationTarget::AddTo`]), if any.
    pub fn add_to(&self) -> Option<ItemId> {
        match self.target {
            MigrationTarget::AddTo { item } => Some(item),
            _ => None,
        }
    }

    /// Sets the login's `otp` (and the `otp_kind` mirror) from this row, **only if it has none**:
    /// returns `false` and changes nothing otherwise (never overwrite, audit C3; the vault may have
    /// moved since the plan).
    pub fn apply_to_existing(&self, lo: &mut LoginOverview, ld: &mut LoginDetails) -> bool {
        if ld.otp.is_some() {
            return false;
        }
        let otp = self.otp.to_model();
        lo.otp_kind = Some(otp.kind.clone());
        ld.otp = Some(otp);
        true
    }
}

/// Builds the plan from scanned payloads (each an `otpauth-migration://` URI) against the target
/// vault's logins.
pub fn build_migration_plan(
    payloads: &[SecretString],
    vault: &[OtpVaultLogin<'_>],
) -> MigrationPlan {
    let mut plan = MigrationPlan::default();
    let mut batches: BTreeMap<i32, MigrationBatch> = BTreeMap::new();
    let mut single_seen: Vec<&str> = Vec::new();
    // Logins a row of this plan already fills.
    let mut taken: Vec<ItemId> = Vec::new();
    for (pi, uri) in payloads.iter().enumerate() {
        let p = match parse_migration_uri(uri.expose_secret()) {
            Ok(p) => p,
            Err(e) => {
                plan.payload_errors.push((pi, e));
                continue;
            }
        };
        let batch = batches.entry(p.batch_id).or_insert_with(|| MigrationBatch {
            batch_id: p.batch_id,
            batch_size: p.batch_size,
            seen: Vec::new(),
        });
        let repeat = if p.batch_size > 1 {
            batch.seen.contains(&p.batch_index)
        } else {
            let t = uri.expose_secret().trim();
            let r = single_seen.contains(&t);
            single_seen.push(t);
            r
        };
        if repeat {
            plan.repeated_payloads.push(pi);
            continue;
        }
        batch.batch_size = batch.batch_size.max(p.batch_size);
        batch.seen.push(p.batch_index);
        batch.seen.sort_unstable();
        for e in p.entries {
            match e.otp {
                Err(reason) => plan.refused.push(MigrationRefused {
                    source: (pi, e.index),
                    issuer: e.issuer,
                    account: e.account,
                    reason,
                }),
                Ok(otp) => {
                    // The same seed earlier in this import (another scan, another part): once.
                    if plan.rows.iter().any(|r| {
                        bool::from(
                            r.otp
                                .secret
                                .expose_secret()
                                .ct_eq(otp.secret.expose_secret()),
                        )
                    }) {
                        plan.refused.push(MigrationRefused {
                            source: (pi, e.index),
                            issuer: e.issuer,
                            account: e.account,
                            reason: EntryRefusal::DuplicateInImport,
                        });
                        continue;
                    }
                    let target = target_for(&otp, e.issuer.as_deref(), &e.account, vault, &taken);
                    if let MigrationTarget::AddTo { item } = target {
                        taken.push(item);
                    }
                    plan.rows.push(MigrationRow {
                        source: (pi, e.index),
                        kind: otp.to_model().kind,
                        issuer: e.issuer,
                        account: e.account,
                        target,
                        otp,
                    });
                }
            }
        }
    }
    plan.batches = batches.into_values().collect();
    plan
}

fn new_title(issuer: Option<&str>, account: &Option<String>) -> String {
    issuer
        .or(account.as_deref())
        .map(|t| t.chars().take(crate::model::MAX_TITLE_CHARS).collect())
        .unwrap_or_else(|| MIGRATION_UNTITLED.to_owned())
}

fn target_for(
    otp: &OtpConfig,
    issuer: Option<&str>,
    account: &Option<String>,
    vault: &[OtpVaultLogin<'_>],
    taken: &[ItemId],
) -> MigrationTarget {
    // The same seed already in any login of the vault: nothing to import (review F4).
    if let Some(l) = vault
        .iter()
        .find(|l| l.otp.is_some_and(|o| same_seed(o, otp)))
    {
        return MigrationTarget::AlreadyPresent { item: l.id };
    }
    let title = new_title(issuer, account);
    let Some(issuer) = issuer else {
        return MigrationTarget::NewLogin { title };
    };
    let fold = |s: &str| s.trim().to_lowercase();
    let account = account.as_deref().map(fold).filter(|a| !a.is_empty());
    let user = |l: &OtpVaultLogin<'_>| l.username.map(fold).filter(|u| !u.is_empty());
    // Review F3: a login whose username differs from the entry's account is not this account.
    let candidates: Vec<&OtpVaultLogin<'_>> = vault
        .iter()
        .filter(|l| issuer_matches(l, issuer))
        .filter(|l| match (&account, user(l)) {
            (Some(a), Some(u)) => *a == u,
            _ => true,
        })
        .collect();
    let same_user = |l: &OtpVaultLogin<'_>| account.is_some() && user(l) == account;
    let free: Vec<&&OtpVaultLogin<'_>> = candidates
        .iter()
        .filter(|l| l.otp.is_none() && !taken.contains(&l.id))
        .collect();
    if let Some(l) = free.iter().find(|l| same_user(l)).or(free.first()) {
        return MigrationTarget::AddTo { item: l.id };
    }
    let with_otp: Vec<&&OtpVaultLogin<'_>> =
        candidates.iter().filter(|l| l.otp.is_some()).collect();
    match with_otp.iter().find(|l| same_user(l)).or(with_otp.first()) {
        Some(l) => MigrationTarget::Conflict {
            item: l.id,
            choice: MigrationChoice::Skip,
            title,
        },
        // Every match is taken by an earlier entry of this import: a new login (review F3).
        None => MigrationTarget::NewLogin { title },
    }
}

fn same_seed(stored: &Otp, cfg: &OtpConfig) -> bool {
    bool::from(
        stored
            .secret
            .expose_secret()
            .ct_eq(cfg.secret.expose_secret()),
    )
}

/// data-model §21.4: the login's title or one of its URL hosts matches the issuer, case-folded. A
/// host matches as a whole, by its registrable domain, or by the registrable domain's first label
/// (`GitHub` ~ `github.com`).
// Choice made, to confirm: "a URL host matches the issuer" read as these three comparisons.
pub fn issuer_matches(login: &OtpVaultLogin<'_>, issuer: &str) -> bool {
    let want = issuer.trim().to_lowercase();
    if want.is_empty() {
        return false;
    }
    if login.title.trim().to_lowercase() == want {
        return true;
    }
    login.urls.iter().any(|u| {
        let UrlEntry::Web(w) = u else { return false };
        let ParsedUrl::Web { host, reg, .. } = classify_url(&w.value) else {
            return false;
        };
        host == want
            || reg.as_deref().is_some_and(|r| {
                r == want || r.split('.').next().is_some_and(|label| label == want)
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otp::migration::encode::{payload, uri};

    const SEED_A: &[u8] = b"AAAAAAAAAAAAAAAAAAAA";
    const SEED_B: &[u8] = b"BBBBBBBBBBBBBBBBBBBB";
    const SEED_C: &[u8] = b"CCCCCCCCCCCCCCCCCCCC";
    const SEED_D: &[u8] = b"DDDDDDDDDDDDDDDDDDDD";
    const SEED_E: &[u8] = b"EEEEEEEEEEEEEEEEEEEE";
    const SEED_F: &[u8] = b"FFFFFFFFFFFFFFFFFFFF";
    const SEED_G: &[u8] = b"GGGGGGGGGGGGGGGGGGGG";

    fn id(n: u8) -> ItemId {
        ItemId::from_bytes([n; 16])
    }

    fn s(u: String) -> SecretString {
        SecretString::from_string(u)
    }

    fn otp_of(seed: &[u8]) -> Otp {
        OtpConfig {
            kind: crate::otp::OtpKind::Totp {
                period: crate::otp::Period::DEFAULT,
            },
            secret: crate::otp::OtpSecret::from_bytes(crate::secret::SecretBytes::from_slice(seed))
                .unwrap(),
            algorithm: crate::otp::OtpAlgorithm::Sha1,
            digits: crate::otp::Digits::SIX,
            issuer: None,
            label: None,
        }
        .to_model()
    }

    #[test]
    fn rows_match_conflict_and_refuse() {
        let gh_urls = [UrlEntry::web("https://github.com/login")];
        let otp_b = otp_of(SEED_B);
        let otp_a = otp_of(SEED_A);
        let vault = [
            OtpVaultLogin {
                id: id(1),
                title: "Code host",
                urls: &gh_urls,
                username: None,
                otp: None,
            },
            OtpVaultLogin {
                id: id(2),
                title: "example",
                urls: &[],
                username: None,
                otp: Some(&otp_b),
            },
            OtpVaultLogin {
                id: id(3),
                title: "Same",
                urls: &[],
                username: None,
                otp: Some(&otp_a),
            },
        ];
        let p = payload(
            &[
                (SEED_C, "alice@example.com", "GitHub", 1, 1, 2, 0),
                (SEED_D, "bob", "Example", 1, 1, 2, 0),
                (SEED_A, "carol", "same", 1, 1, 2, 0),
                (SEED_E, "dave", "Nowhere", 1, 1, 2, 0),
                (SEED_F, "eve", "Md5Co", 4, 1, 2, 0),
                (SEED_G, "", "", 1, 1, 1, 3),
            ],
            (1, 0, 42),
        );
        let mut plan = build_migration_plan(&[s(uri(&p))], &vault);
        let targets: Vec<_> = plan.rows.iter().map(|r| r.target.clone()).collect();
        assert_eq!(
            targets,
            vec![
                MigrationTarget::AddTo { item: id(1) },
                MigrationTarget::Conflict {
                    item: id(2),
                    choice: MigrationChoice::Skip,
                    title: "Example".into()
                },
                MigrationTarget::AlreadyPresent { item: id(3) },
                MigrationTarget::NewLogin {
                    title: "Nowhere".into()
                },
                MigrationTarget::NewLogin {
                    title: MIGRATION_UNTITLED.into()
                },
            ]
        );
        assert_eq!(plan.rows[4].kind, OtpKind::Hotp);
        assert_eq!(plan.refused.len(), 1);
        assert_eq!(plan.refused[0].reason, EntryRefusal::Md5);
        assert_eq!(plan.refused[0].issuer.as_deref(), Some("Md5Co"));
        assert!(!plan.is_partial());

        // Conflict: skipped by default, a new login on request; never into the existing login.
        assert!(plan.rows[1].to_new_item(5).is_none());
        assert!(plan.set_choice(1, MigrationChoice::NewLogin));
        assert!(!plan.set_choice(0, MigrationChoice::NewLogin));
        let (ov, det) = plan.rows[1].to_new_item(5).unwrap();
        assert_eq!(ov.common.title, "Example");
        let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
            panic!()
        };
        assert_eq!(lo.source.as_ref().unwrap().kind, SourceKind::Import);
        assert_eq!(lo.otp_kind, Some(OtpKind::Totp));
        let o = ld.otp.as_ref().unwrap();
        assert_eq!((o.period, o.label.as_deref()), (Some(30), Some("bob")));

        // AddTo never overwrites.
        let mut lo = LoginOverview::default();
        let mut ld = LoginDetails {
            otp: Some(otp_of(SEED_B)),
            ..LoginDetails::default()
        };
        assert!(!plan.rows[0].apply_to_existing(&mut lo, &mut ld));
        assert_eq!(ld.otp.as_ref().unwrap().secret.expose_secret(), SEED_B);
        ld.otp = None;
        assert!(plan.rows[0].apply_to_existing(&mut lo, &mut ld));
        assert_eq!(ld.otp.as_ref().unwrap().secret.expose_secret(), SEED_C);
        assert_eq!(lo.otp_kind, Some(OtpKind::Totp));
    }

    #[test]
    fn one_login_takes_one_entry() {
        let vault = [OtpVaultLogin {
            id: id(1),
            title: "Svc",
            urls: &[],
            username: None,
            otp: None,
        }];
        let p = payload(
            &[
                (SEED_A, "one", "Svc", 1, 1, 2, 0),
                (SEED_B, "two", "Svc", 1, 1, 2, 0),
            ],
            (1, 0, 1),
        );
        let plan = build_migration_plan(&[s(uri(&p))], &vault);
        assert_eq!(plan.rows[0].target, MigrationTarget::AddTo { item: id(1) });
        // Every match taken: a new login, not a silent skip (review F3).
        assert_eq!(
            plan.rows[1].target,
            MigrationTarget::NewLogin {
                title: "Svc".into()
            }
        );
    }

    #[test]
    fn account_name_picks_the_login() {
        // Two accounts of one service, one login (alice's): bob's seed never goes into it.
        let vault = [OtpVaultLogin {
            id: id(1),
            title: "Google",
            urls: &[],
            username: Some("Alice@Example.com"),
            otp: None,
        }];
        let p = payload(
            &[
                (SEED_A, "bob@example.com", "Google", 1, 1, 2, 0),
                (SEED_B, "alice@example.com", "Google", 1, 1, 2, 0),
            ],
            (1, 0, 1),
        );
        let plan = build_migration_plan(&[s(uri(&p))], &vault);
        assert_eq!(
            plan.rows[0].target,
            MigrationTarget::NewLogin {
                title: "Google".into()
            }
        );
        assert_eq!(plan.rows[1].target, MigrationTarget::AddTo { item: id(1) });
    }

    #[test]
    fn same_seed_is_never_imported_twice() {
        let otp_a = otp_of(SEED_A);
        let vault = [OtpVaultLogin {
            id: id(5),
            title: "Elsewhere",
            urls: &[],
            username: None,
            otp: Some(&otp_a),
        }];
        // No issuer, seed already in the vault; and one seed twice in one import.
        let p1 = payload(
            &[(SEED_A, "x", "", 1, 1, 2, 0), (SEED_B, "y", "", 1, 1, 2, 0)],
            (1, 0, 1),
        );
        let p2 = payload(&[(SEED_B, "y again", "Other", 1, 1, 2, 0)], (1, 0, 2));
        let plan = build_migration_plan(&[s(uri(&p1)), s(uri(&p2))], &vault);
        assert_eq!(
            plan.rows[0].target,
            MigrationTarget::AlreadyPresent { item: id(5) }
        );
        assert_eq!(plan.rows.len(), 2);
        assert_eq!(plan.refused.len(), 1);
        assert_eq!(plan.refused[0].reason, EntryRefusal::DuplicateInImport);
        assert_eq!(plan.refused[0].source, (1, 0));
    }

    #[test]
    fn batches_collect_and_warn() {
        let part = |i: i32, seed: &'static [u8]| {
            s(uri(&payload(&[(seed, "a", "S", 1, 1, 2, 0)], (3, i, 9))))
        };
        let plan = build_migration_plan(
            &[
                part(0, SEED_A),
                part(2, SEED_B),
                part(0, SEED_A),
                s("otpauth-migration://offline?data=%%".into()),
            ],
            &[],
        );
        assert_eq!(plan.rows.len(), 2);
        assert_eq!(plan.repeated_payloads, vec![2]);
        assert_eq!(plan.payload_errors, vec![(3, MigrationError::BadEncoding)]);
        assert!(plan.is_partial());
        assert_eq!(plan.missing_parts(), vec![(9, vec![1])]);
    }

    #[test]
    fn rows_never_print_the_seed() {
        let p = payload(&[(SEED_A, "a", "S", 1, 1, 2, 0)], (1, 0, 1));
        let plan = build_migration_plan(&[s(uri(&p))], &[]);
        let dbg = format!("{plan:?}");
        assert!(!dbg.contains("AAAAAAAAAA"), "{dbg}");
        assert!(!dbg.contains("65, 65, 65"), "{dbg}");
    }
}
