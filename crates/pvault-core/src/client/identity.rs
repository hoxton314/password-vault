//! Identity fill and save (form-fill.md §11, phase F3) on the client: the identities a page may be
//! filled from, their fillable values, one ID number (the caller's PIN / re-auth step first, §11.3),
//! and the writes behind "Save address" / "Update `<identity>`". Used by the standalone extension (WASM)
//! and the Linux daemon (paired, D65) alike, so both apply the same rules.

use serde::Serialize;

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::formfill::identity::{
    Candidate, Captured, IdentitySaveError, IdentityValues, changes, country_by_code,
};
use crate::formfill::recipe::RecipeError;
use crate::formfill::teach::never_save_host;
use crate::formfill::template::site_matches;
use crate::model::{
    Address, CommonDetails, CommonOverview, Details, DetailsBody, IdentityDetails,
    IdentityOverview, Ms, Overview, OverviewBody,
};
use crate::secret::SecretString;

/// One identity for the popup and the preview's picker (no secret values: a sensitive identity shows
/// its title and overview e-mail only).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IdentityRow {
    /// Vault id (b64url).
    pub vault_id: String,
    /// Item id (b64url).
    pub item_id: String,
    /// Title.
    pub title: String,
    /// The overview e-mail.
    pub email: Option<String>,
    /// The city (non-sensitive identities only).
    pub city: Option<String>,
    /// The host it is tied to (D122); `None` = everywhere.
    pub site: Option<String>,
    /// D24 sensitive: values only after the re-auth.
    pub sensitive: bool,
    /// The value kinds it has (non-sensitive only; [`IdentityValues::kinds`]).
    pub kinds: Vec<&'static str>,
}

/// Which ID number (§11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdNumber {
    /// `national_id` (PESEL).
    NationalId,
    /// `passport_no`.
    Passport,
    /// `licence_no`.
    Licence,
}

impl IdNumber {
    /// Parses the wire name (`national_id`, `passport_no`, `licence_no`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "national_id" => Some(IdNumber::NationalId),
            "passport_no" => Some(IdNumber::Passport),
            "licence_no" => Some(IdNumber::Licence),
            _ => None,
        }
    }
}

fn s(v: &Option<SecretString>) -> String {
    v.as_ref()
        .map(|x| x.expose_secret().to_owned())
        .unwrap_or_default()
}

/// The fillable values of an identity's details (never the ID numbers).
pub fn values_of(d: &IdentityDetails) -> IdentityValues {
    let mut v = IdentityValues::default();
    v.given_name = s(&d.given_name);
    v.middle_name = s(&d.middle_name);
    v.family_name = s(&d.family_name);
    v.emails = d
        .emails
        .iter()
        .map(|e| e.expose_secret().to_owned())
        .collect();
    v.phones = d
        .phones
        .iter()
        .map(|e| e.expose_secret().to_owned())
        .collect();
    if let Some(a) = &d.address {
        v.line1 = a.line1.expose_secret().to_owned();
        v.line2 = s(&a.line2);
        v.city = a.city.expose_secret().to_owned();
        v.region = s(&a.region);
        v.postal_code = a.postal_code.expose_secret().to_owned();
        v.country = a.country.clone();
    }
    v.company = s(&d.company);
    v.birth_date = s(&d.birth_date);
    v
}

fn secret(v: &str) -> Option<SecretString> {
    let t = v.trim();
    (!t.is_empty()).then(|| SecretString::from_str_copy(t))
}

fn address_of(c: &Captured) -> Result<Address> {
    let country = country_by_code(&c.country)
        .map(str::to_owned)
        .or_else(|| {
            let u = c.country.trim().to_ascii_uppercase();
            (u.len() == 2 && u.bytes().all(|b| b.is_ascii_uppercase())).then_some(u)
        })
        .ok_or(IdentitySaveError::BadCountry)?;
    Ok(Address {
        line1: SecretString::from_str_copy(c.line1.trim()),
        line2: secret(&c.line2),
        city: SecretString::from_str_copy(c.city.trim()),
        region: secret(&c.region),
        postal_code: SecretString::from_str_copy(c.postal_code.trim()),
        country,
        extra: Default::default(),
    })
}

/// A new identity from a capture (§11.7 "Save address").
pub fn new_identity(c: &Captured, title: &str, now: Ms) -> Result<(Overview, Details)> {
    if !c.has_address() {
        return Err(IdentitySaveError::NoAddress.into());
    }
    let address = address_of(c)?;
    let det = IdentityDetails {
        given_name: secret(&c.given_name),
        family_name: secret(&c.family_name),
        emails: secret(&c.email).into_iter().collect(),
        phones: secret(&c.phone).into_iter().collect(),
        address: Some(address),
        company: secret(&c.company),
        birth_date: secret(&c.birth_date),
        ..IdentityDetails::default()
    };
    let name = format!("{} {}", c.given_name.trim(), c.family_name.trim())
        .trim()
        .to_owned();
    let ov = IdentityOverview {
        display_name: (!name.is_empty()).then_some(name),
        email: (!c.email.trim().is_empty()).then(|| c.email.trim().to_owned()),
        site: None,
    };
    let title = if title.trim().is_empty() {
        format!("Address, {}", c.city.trim())
    } else {
        title.trim().chars().take(256).collect()
    };
    Ok((
        Overview::new(CommonOverview::new(title, now), OverviewBody::Identity(ov)),
        Details::new(CommonDetails::default(), DetailsBody::Identity(det)),
    ))
}

/// Applies the accepted changes (keys of [`changes`]) of a capture to an identity (§11.7
/// "Update `<identity>`"). Returns whether anything changed.
pub fn apply_update(
    ov: &mut IdentityOverview,
    d: &mut IdentityDetails,
    c: &Captured,
    accepted: &[String],
) -> Result<bool> {
    let current = values_of(d);
    let mut changed = false;
    for ch in changes(c, &current) {
        if !accepted.contains(&ch.key) {
            continue;
        }
        changed = true;
        match ch.key.as_str() {
            "name" => {
                d.given_name = secret(&c.given_name);
                d.family_name = secret(&c.family_name);
                // The captured name is whole: a stored middle name would be filled twice.
                d.middle_name = None;
                let name = format!("{} {}", c.given_name.trim(), c.family_name.trim())
                    .trim()
                    .to_owned();
                ov.display_name = (!name.is_empty()).then_some(name);
            }
            "email" => {
                d.emails.push(SecretString::from_str_copy(c.email.trim()));
                if ov.email.is_none() {
                    ov.email = Some(c.email.trim().to_owned());
                }
            }
            "phone" => d.phones.push(SecretString::from_str_copy(c.phone.trim())),
            "company" => d.company = secret(&c.company),
            "birth_date" => d.birth_date = secret(&c.birth_date),
            "address" => {
                let mut cc = c.clone();
                if cc.country.trim().is_empty() {
                    cc.country = current.country.clone();
                }
                let mut a = address_of(&cc)?;
                let old = d.address.as_ref();
                // No line-2 field on the form: keep the stored line 2 (review M4).
                if a.line2.is_none() {
                    a.line2 = old.and_then(|o| o.line2.as_ref().map(SecretString::clone_secret));
                }
                // No region field: keep the stored region only while the place is the same.
                let same_place = current.city.trim().eq_ignore_ascii_case(cc.city.trim())
                    && current.postal_code.trim() == cc.postal_code.trim()
                    && current.country.eq_ignore_ascii_case(&a.country);
                if a.region.is_none() && same_place {
                    a.region = old.and_then(|o| o.region.as_ref().map(SecretString::clone_secret));
                }
                if let Some(old) = &d.address {
                    a.extra = old.extra.clone();
                }
                d.address = Some(a);
            }
            _ => changed = false,
        }
    }
    Ok(changed)
}

/// A prepared identity write: nothing is sent until [`Client::commit_identity`].
pub struct IdentityWrite {
    vault_id: VaultId,
    item_id: ItemId,
    edit: ItemEdit,
}

impl IdentityWrite {
    /// The item written.
    pub fn ids(&self) -> (VaultId, ItemId) {
        (self.vault_id, self.item_id)
    }
}

impl core::fmt::Debug for IdentityWrite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentityWrite").finish_non_exhaustive()
    }
}

/// Whether an identity fills on the page (§16.1). A URL without a web host is nobody's.
fn fills_on(io: &IdentityOverview, url: &str) -> bool {
    io.site.is_none() || never_save_host(url).is_some_and(|h| site_matches(io.site.as_deref(), &h))
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    fn identity_writable(&self, vault_id: &VaultId) -> bool {
        self.vault(vault_id)
            .is_ok_and(|v| matches!(v.role.as_str(), "owner" | "write"))
    }

    /// The identities the page `url` may be filled from (§11.6, §16.1): not trashed or archived,
    /// readable here, not tied to another site.
    pub fn identity_rows(&self, url: &str) -> Result<Vec<IdentityRow>> {
        let mut out = Vec::new();
        for vid in self.vault_ids() {
            for (iid, ov) in self.overviews(&vid)? {
                let OverviewBody::Identity(io) = &ov.body else {
                    continue;
                };
                if ov.common.hidden_from_fill() || !ov.editable() || !fills_on(io, url) {
                    continue;
                }
                let sensitive = ov.common.details_need_reauth();
                let (city, kinds) = if sensitive {
                    (None, Vec::new())
                } else {
                    match self.item(&vid, &iid) {
                        Ok((_, d)) => match &d.body {
                            DetailsBody::Identity(det) => {
                                let v = values_of(det);
                                ((!v.city.is_empty()).then(|| v.city.clone()), v.kinds())
                            }
                            _ => (None, Vec::new()),
                        },
                        Err(_) => (None, Vec::new()),
                    }
                };
                out.push(IdentityRow {
                    vault_id: vid.to_b64url(),
                    item_id: iid.to_b64url(),
                    title: ov.common.title.clone(),
                    email: io.email.clone(),
                    city,
                    site: io.site.clone(),
                    sensitive,
                    kinds,
                });
            }
        }
        out.sort_by(|a, b| {
            a.title
                .cmp(&b.title)
                .then_with(|| a.item_id.cmp(&b.item_id))
        });
        Ok(out)
    }

    fn identity_parts(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
    ) -> Result<(Overview, IdentityDetails)> {
        let (ov, det) = self.item(vault_id, item_id)?;
        if !matches!(ov.body, OverviewBody::Identity(_))
            || ov.common.hidden_from_fill()
            || !ov.editable()
        {
            return Err(Error::UnknownItem);
        }
        match det.body {
            DetailsBody::Identity(d) => Ok((ov, d)),
            _ => Err(Error::UnknownItem),
        }
    }

    /// [`Self::identity_parts`] of an identity that fills on the page `url` (§16.1).
    fn identity_on(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
        url: &str,
    ) -> Result<(Overview, IdentityDetails)> {
        let (ov, d) = self.identity_parts(vault_id, item_id)?;
        match &ov.body {
            OverviewBody::Identity(io) if fills_on(io, url) => Ok((ov, d)),
            _ => Err(RecipeError::OriginMismatch.into()),
        }
    }

    /// Whether the identity is D24 sensitive (the caller's re-auth gate). It must be one that fills on
    /// the page `url`.
    pub fn identity_sensitive(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
        url: &str,
    ) -> Result<bool> {
        let (ov, _) = self.identity_on(vault_id, item_id, url)?;
        Ok(ov.common.details_need_reauth())
    }

    /// The fillable values of one identity for the page `url` (never the ID numbers). The caller
    /// applies D24 first.
    pub fn identity_values(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
        url: &str,
    ) -> Result<IdentityValues> {
        let (_, d) = self.identity_on(vault_id, item_id, url)?;
        Ok(values_of(&d))
    }

    /// The values a saved form's link takes its part from (§14.3): the link names the identity, on
    /// whatever site it is used.
    pub(super) fn linked_identity(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
    ) -> Result<IdentityValues> {
        let (_, d) = self.identity_parts(vault_id, item_id)?;
        Ok(values_of(&d))
    }

    /// One ID number (§11.3). The caller runs the PIN / MP step first, every time. `None` when the
    /// identity has no such number.
    pub fn identity_id_value(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
        which: IdNumber,
        url: &str,
    ) -> Result<Option<SecretString>> {
        let (_, d) = self.identity_on(vault_id, item_id, url)?;
        Ok(match which {
            IdNumber::NationalId => d.national_id,
            IdNumber::Passport => d.passport_no,
            IdNumber::Licence => d.licence_no,
        })
    }

    /// The identities an update from the page `url` may target (writable vaults, not trashed, archived
    /// or tied to another site), with their
    /// values for the dedup of [`save_offer`](crate::formfill::identity::save_offer). A sensitive
    /// identity takes part in the comparison, but its stored values never leave the core: the offer
    /// shows no "old" value for it (the caller strips them).
    pub fn identity_candidates(&self, url: &str) -> Result<Vec<Candidate>> {
        let mut out = Vec::new();
        for vid in self.vault_ids() {
            if !self.identity_writable(&vid) {
                continue;
            }
            for (iid, ov) in self.overviews(&vid)? {
                if !matches!(&ov.body, OverviewBody::Identity(io) if fills_on(io, url))
                    || ov.common.hidden_from_fill()
                    || !ov.editable()
                {
                    continue;
                }
                let Ok((_, d)) = self.identity_parts(&vid, &iid) else {
                    continue;
                };
                out.push(Candidate {
                    vault_id: vid.to_b64url(),
                    item_id: iid.to_b64url(),
                    title: ov.common.title.clone(),
                    sensitive: ov.common.details_need_reauth(),
                    values: values_of(&d),
                });
            }
        }
        Ok(out)
    }

    /// "Save address": a new identity in `vault_id` (a writable vault; the caller picks it as for a
    /// login save).
    pub fn save_identity_prepare(
        &self,
        vault_id: VaultId,
        c: &Captured,
        title: &str,
        now: Ms,
    ) -> Result<IdentityWrite> {
        if !self.identity_writable(&vault_id) {
            return Err(IdentitySaveError::ReadOnly.into());
        }
        let (mut ov, det) = new_identity(c, title, now)?;
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::new_item(vault_id, &ov, &det)?;
        Ok(IdentityWrite {
            vault_id,
            item_id: edit.item_id,
            edit,
        })
    }

    /// "Update `<identity>`": the accepted changes of `c` written into the identity. `Ok(None)` when
    /// nothing changes. The caller applies D24 (re-auth) first for a sensitive identity.
    pub fn update_identity_prepare(
        &self,
        vault_id: VaultId,
        item_id: ItemId,
        c: &Captured,
        accepted: &[String],
        now: Ms,
    ) -> Result<Option<IdentityWrite>> {
        if !self.identity_writable(&vault_id) {
            return Err(IdentitySaveError::ReadOnly.into());
        }
        self.identity_parts(&vault_id, &item_id)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, mut det) = base.parts()?;
        let (OverviewBody::Identity(io), DetailsBody::Identity(d)) = (&mut ov.body, &mut det.body)
        else {
            return Err(Error::UnknownItem);
        };
        if !apply_update(io, d, c, accepted)? {
            return Ok(None);
        }
        ov.common.updated_at = now;
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(IdentityWrite {
            vault_id,
            item_id,
            edit,
        }))
    }

    /// Commits an [`IdentityWrite`].
    pub async fn commit_identity(&mut self, w: IdentityWrite) -> Result<CommitReport> {
        self.commit(w.vault_id, vec![w.edit], vec![]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap() -> Captured {
        let mut c = Captured::default();
        c.given_name = "Jan".into();
        c.family_name = "Kowalski".into();
        c.email = "jan@example.test".into();
        c.phone = "+48 600 100 200".into();
        c.line1 = "Marszałkowska 10/5".into();
        c.city = "Warszawa".into();
        c.postal_code = "00-950".into();
        c.country = "PL".into();
        c
    }

    #[test]
    fn new_and_update() {
        let (ov, det) = new_identity(&cap(), "", 1).unwrap_or_else(|_| unreachable!());
        assert_eq!(ov.common.title, "Address, Warszawa");
        let (OverviewBody::Identity(mut io), DetailsBody::Identity(mut d)) = (ov.body, det.body)
        else {
            unreachable!()
        };
        assert_eq!(values_of(&d).line1, "Marszałkowska 10/5");
        let mut c = cap();
        c.phone = "+48 700 000 000".into();
        c.line1 = "Długa 3".into();
        // Only the accepted change is written.
        let changed = apply_update(&mut io, &mut d, &c, &["phone".to_owned()])
            .unwrap_or_else(|_| unreachable!());
        assert!(changed);
        let v = values_of(&d);
        assert_eq!(v.phones.len(), 2);
        assert_eq!(v.line1, "Marszałkowska 10/5");
        let changed = apply_update(&mut io, &mut d, &c, &["address".to_owned()])
            .unwrap_or_else(|_| unreachable!());
        assert!(changed);
        assert_eq!(values_of(&d).line1, "Długa 3");
        // No country → refused.
        let mut c = cap();
        c.country = String::new();
        assert!(new_identity(&c, "x", 1).is_err());
    }
}
