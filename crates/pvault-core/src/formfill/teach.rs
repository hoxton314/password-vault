//! The write rules of "teach this field" (form-fill.md §10.5, D68 F2), shared by every writer: the
//! WASM session (standalone extension, [`Client::add_field_correction_prepare`](crate::client::Client))
//! and the Linux daemon (paired mode, NM `add_field_correction`), which commits through its request
//! layer instead of the [`Client`](crate::client::Client).
//!
//! The rules: an `https` frame; the item is a **match** for the frame (D7; a sibling is not); a login
//! this reader may edit, neither trashed nor archived, in a writable vault; a valid anchor and a known
//! kind; at most [`MAX_CORRECTIONS`] per item; at most [`RATE_MAX`] writes per [`RATE_WINDOW_MS`] per
//! extension instance / NM connection ([`CorrectionRateLimiter`]). No prompt, D24 items included: a
//! correction never releases a value, it only routes the item's values between fields on that host.

use std::collections::VecDeque;

use serde::Serialize;

use super::anchor::FieldAnchor;
use super::corrections::{APPLY_AT, CorrectionKind, MAX_CORRECTIONS, score};
use crate::encoding::{ItemId, VaultId};
use crate::matcher::view::WebMatches;
use crate::matcher::{Scheme, normalise};
use crate::model::{
    CorrectionId, FieldCorrection, FieldCorrectionEntry, LoginOverview, Ms, Overview, OverviewBody,
};

/// Most correction writes per window.
pub const RATE_MAX: usize = 10;
/// The rate window.
pub const RATE_WINDOW_MS: Ms = 60_000;

/// Why a correction write was refused (codes are the NM refusal codes of form-fill.md §10.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CorrectionError {
    /// The frame isn't an `https` page.
    #[error("corrections are only taught on https pages")]
    NotHttps,
    /// The item isn't a match for the frame (a sibling or nothing).
    #[error("the item doesn't match this frame")]
    NoMatch,
    /// Not a login this reader may edit, trashed, archived, or in a read-only vault.
    #[error("the item can't be changed")]
    ReadOnlyItem,
    /// A malformed anchor or an unknown kind.
    #[error("bad field anchor or kind")]
    BadAnchor,
    /// The item already holds [`MAX_CORRECTIONS`].
    #[error("too many corrections on this item")]
    TooMany,
    /// Over [`RATE_MAX`] writes per minute.
    #[error("too many corrections in a minute")]
    RateLimited,
}

impl CorrectionError {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotHttps => "not_https",
            Self::NoMatch => "no_match",
            Self::ReadOnlyItem => "read_only_item",
            Self::BadAnchor => "bad_anchor",
            Self::TooMany => "too_many",
            Self::RateLimited => "rate_limited",
        }
    }
}

/// The url-matching §4 host of an `https` frame URL: what a correction is stored under and what
/// [`for_host`] compares.
///
/// # Errors
/// [`CorrectionError::NotHttps`] for anything but a parseable `https` URL.
pub fn teach_host(frame_url: &str) -> Result<String, CorrectionError> {
    let u = normalise(frame_url, false).map_err(|_| CorrectionError::NotHttps)?;
    if u.scheme != Scheme::Https {
        return Err(CorrectionError::NotHttps);
    }
    Ok(u.host.to_string())
}

/// The url-matching §4 host of an `http(s)` page, as "Never here" (D115) stores and compares it.
/// `None` for anything that isn't a web page.
pub fn never_save_host(url: &str) -> Option<String> {
    let u = normalise(url, false).ok()?;
    matches!(u.scheme, Scheme::Https | Scheme::Http).then(|| u.host.to_string())
}

/// The item's valid corrections for frames of `frame_url`'s host (none for a non-https URL).
pub fn for_host<'a>(lo: &'a LoginOverview, frame_url: &str) -> Vec<&'a FieldCorrection> {
    let Ok(host) = teach_host(frame_url) else {
        return Vec::new();
    };
    lo.corrections().filter(|c| c.host == host).collect()
}

/// A correction as the match rows and the item views carry it (no host: the rows are already for
/// one host; the item view adds it).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CorrectionView {
    /// `CorrectionId`, base64url.
    pub id: String,
    /// The kind (wire name, may be unknown).
    pub kind: String,
    /// The anchor.
    pub field: FieldAnchor,
    /// The host it applies on.
    pub host: String,
    /// When taught.
    pub created_at: Ms,
}

impl From<&FieldCorrection> for CorrectionView {
    fn from(c: &FieldCorrection) -> Self {
        Self {
            id: c.id.to_b64url(),
            kind: c.kind.clone(),
            field: c.field.clone(),
            host: c.host.clone(),
            created_at: c.created_at,
        }
    }
}

/// The item must be one of the frame's **matches** (not a sibling), found by `(vault, item)`.
///
/// # Errors
/// [`CorrectionError::NoMatch`].
pub fn check_match(
    m: &WebMatches<'_>,
    vault_id: &VaultId,
    item_id: &ItemId,
) -> Result<(), CorrectionError> {
    if m.matches
        .iter()
        .any(|(r, _, _)| r.vault_id == *vault_id && r.item_id == *item_id)
    {
        Ok(())
    } else {
        Err(CorrectionError::NoMatch)
    }
}

/// A login this reader may edit, neither trashed nor archived (the vault's role is the caller's).
///
/// # Errors
/// [`CorrectionError::ReadOnlyItem`].
pub fn check_item(ov: &Overview) -> Result<&LoginOverview, CorrectionError> {
    let OverviewBody::Login(lo) = &ov.body else {
        return Err(CorrectionError::ReadOnlyItem);
    };
    if !ov.editable() || ov.common.trashed_at.is_some() || ov.common.archived_at.is_some() {
        return Err(CorrectionError::ReadOnlyItem);
    }
    Ok(lo)
}

/// Whether two anchors name the same field (re-teaching replaces): the new anchor is the page's own
/// field, so the stored one would be placed on it.
fn same_field(stored: &FieldAnchor, page: &FieldAnchor) -> bool {
    let (s, strong) = score(stored, page);
    strong && s >= APPLY_AT
}

/// The item's new `field_corrections` after teaching `field` as `kind` on `host`: an existing
/// correction of that host for the same field is replaced (keeping its place and id), otherwise one
/// is added.
///
/// # Errors
/// [`CorrectionError::BadAnchor`] for an invalid anchor or an unknown kind,
/// [`CorrectionError::TooMany`] past [`MAX_CORRECTIONS`].
pub fn taught(
    lo: &LoginOverview,
    host: &str,
    field: FieldAnchor,
    kind: &str,
    id: CorrectionId,
    now: Ms,
) -> Result<Vec<FieldCorrectionEntry>, CorrectionError> {
    let kind = CorrectionKind::parse(kind).ok_or(CorrectionError::BadAnchor)?;
    // A kind that could never apply to this input (a password kind on a text input, review F1-1) is
    // refused rather than saved inert.
    if !kind.fits(&field.input_type) {
        return Err(CorrectionError::BadAnchor);
    }
    let new = FieldCorrection {
        id,
        host: host.to_owned(),
        field,
        field_extra: Default::default(),
        kind: kind.as_str().to_owned(),
        created_at: now,
        extra: Default::default(),
    };
    if !new.well_formed() {
        return Err(CorrectionError::BadAnchor);
    }
    let mut out = lo.field_corrections.clone();
    let existing = out.iter().position(|e| {
        e.valid()
            .is_some_and(|c| c.host == host && same_field(&c.field, &new.field))
    });
    match existing {
        Some(i) => {
            // Same element, edited: keeps its id, so a concurrent edit merges per element.
            let mut new = new;
            if let Some(c) = out[i].valid() {
                new.id = c.id;
            }
            out[i] = FieldCorrectionEntry::Valid(new);
        }
        None => {
            if out.len() >= MAX_CORRECTIONS {
                return Err(CorrectionError::TooMany);
            }
            out.push(FieldCorrectionEntry::Valid(new));
        }
    }
    Ok(out)
}

/// The item's `field_corrections` without `id`; `None` when it has no such correction.
pub fn removed(lo: &LoginOverview, id: &CorrectionId) -> Option<Vec<FieldCorrectionEntry>> {
    let before = lo.field_corrections.len();
    let out: Vec<FieldCorrectionEntry> = lo
        .field_corrections
        .iter()
        .filter(|e| e.valid().is_none_or(|c| c.id != *id))
        .cloned()
        .collect();
    (out.len() != before).then_some(out)
}

/// [`RATE_MAX`] correction writes per [`RATE_WINDOW_MS`], held by the caller (one per extension
/// instance / NM connection).
#[derive(Debug, Default)]
pub struct CorrectionRateLimiter {
    recent: VecDeque<Ms>,
}

impl CorrectionRateLimiter {
    /// An empty limiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts a write at `now` when it is allowed.
    ///
    /// # Errors
    /// [`CorrectionError::RateLimited`].
    pub fn try_acquire(&mut self, now: Ms) -> Result<(), CorrectionError> {
        while let Some(t) = self.recent.front() {
            if *t <= now && now - *t >= RATE_WINDOW_MS {
                self.recent.pop_front();
            } else {
                break;
            }
        }
        if self.recent.len() >= RATE_MAX {
            return Err(CorrectionError::RateLimited);
        }
        self.recent.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(label: &str, ordinal: u32) -> FieldAnchor {
        FieldAnchor {
            label: label.into(),
            ordinal,
            count: 3,
            input_type: "text".into(),
            intent: "login".into(),
            name: String::new(),
            id: String::new(),
        }
    }

    #[test]
    fn host_is_https_only() {
        assert_eq!(
            teach_host("https://Login.Example.test:443/x?y").unwrap(),
            "login.example.test"
        );
        assert_eq!(
            teach_host("http://example.test/"),
            Err(CorrectionError::NotHttps)
        );
        assert_eq!(teach_host("nonsense"), Err(CorrectionError::NotHttps));
    }

    #[test]
    fn teach_replaces_same_field_and_caps() {
        let mut lo = LoginOverview::default();
        let id = |n| CorrectionId::from_bytes([n; 16]);
        lo.field_corrections =
            taught(&lo, "a.test", anchor("numer", 0), "username", id(1), 1).unwrap();
        // Same field again: replaced, not added.
        lo.field_corrections =
            taught(&lo, "a.test", anchor("numer", 0), "ignore", id(2), 2).unwrap();
        assert_eq!(lo.field_corrections.len(), 1);
        assert_eq!(lo.corrections().next().unwrap().kind, "ignore");
        assert_eq!(lo.corrections().next().unwrap().id, id(1), "keeps its id");
        // Another host: added.
        lo.field_corrections = taught(&lo, "b.test", anchor("numer", 0), "otp", id(3), 3).unwrap();
        assert_eq!(lo.field_corrections.len(), 2);
        assert_eq!(
            taught(&lo, "a.test", anchor("x", 0), "password", id(4), 4),
            Err(CorrectionError::BadAnchor),
            "unknown kinds are never written"
        );
        assert_eq!(
            taught(&lo, "a.test", anchor("x", 0), "current_password", id(4), 4),
            Err(CorrectionError::BadAnchor),
            "a password kind never on a text input"
        );
        let mut bad = anchor("x", 0);
        bad.count = 0;
        assert_eq!(
            taught(&lo, "a.test", bad, "otp", id(4), 4),
            Err(CorrectionError::BadAnchor)
        );
        for n in 10..40u8 {
            lo.field_corrections =
                taught(&lo, &format!("h{n}.test"), anchor("x", 0), "otp", id(n), 5).unwrap();
        }
        assert_eq!(lo.field_corrections.len(), MAX_CORRECTIONS);
        assert_eq!(
            taught(&lo, "new.test", anchor("x", 0), "otp", id(99), 6),
            Err(CorrectionError::TooMany)
        );
        let after = removed(&lo, &id(3)).unwrap();
        assert_eq!(after.len(), MAX_CORRECTIONS - 1);
        assert!(removed(&lo, &id(98)).is_none());
    }

    #[test]
    fn for_host_filters() {
        let mut lo = LoginOverview::default();
        lo.field_corrections = taught(
            &lo,
            "a.test",
            anchor("x", 0),
            "otp",
            CorrectionId::from_bytes([1; 16]),
            1,
        )
        .unwrap();
        assert_eq!(for_host(&lo, "https://a.test/login").len(), 1);
        assert!(for_host(&lo, "https://www.a.test/login").is_empty());
        assert!(for_host(&lo, "http://a.test/login").is_empty());
    }

    #[test]
    fn rate_limit_window() {
        let mut r = CorrectionRateLimiter::new();
        for i in 0..RATE_MAX as u64 {
            r.try_acquire(1000 + i).unwrap();
        }
        assert_eq!(r.try_acquire(2000), Err(CorrectionError::RateLimited));
        r.try_acquire(1000 + RATE_WINDOW_MS).unwrap();
    }
}
