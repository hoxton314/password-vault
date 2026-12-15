//! Passkeys over the unlocked vault (PLAN §4 "Passkeys (D5b)", data-model.md §2.4): the operations
//! every client's passkey provider runs, on the client level so the extension, iOS and Android share
//! them. The authenticator (keys, `authenticatorData`, signatures) is [`crate::passkey`].
//!
//! The caller brings what its platform knows: the RP ID it has already checked against the caller (the
//! extension with [`crate::passkey::check_rp_id`] on the calling frame, TM-R26; mobile from the OS),
//! the `clientDataHash` (the OS's on mobile, [`crate::passkey::client_data_hash`] of the extension's
//! own `clientDataJSON`), whether the user was verified (UV) and whether a fresh D24 re-auth was
//! granted for this use.
//!
//! - Only logins offered for passkeys are used: not archived, not trashed, no newer-reader part
//!   (data-model.md §3.1); a login whose `passkeys` / `passkey_secrets` sets differ is unusable
//!   (§2.4, `passkey_inconsistent`). Sensitive logins (D24) need `reauth`.
//! - Synced credentials: sign count always 0, nothing is written on an assertion (§2.4).
//! - A new passkey goes into the given login (added next to any it already has; credentials are never
//!   overwritten) or into a new login in the given vault, else the account's only writable vault
//!   (review P4B-5), not counting the daemon's Keyring vault (D63/D64,
//!   [`KEYRING_VAULT_NAME`](super::KEYRING_VAULT_NAME); orchestrator 2026-11-18).

use super::Client;
use super::device::DeviceSigner;
use super::error::Result;
use super::items::ItemEdit;
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, Extra, LoginDetails, LoginOverview,
    Overview, OverviewBody, PasskeyRef, UrlEntry, WebEntry, WebMode, passkeys_consistent,
};
use crate::passkey::{self, PasskeyError};
use crate::rng::OsRng;

/// Longest title of a new passkey login (data-model.md §2.1).
const MAX_TITLE_CHARS: usize = 256;

/// One stored passkey, metadata only (identity stores, candidate lists).
#[derive(Debug, Clone, PartialEq)]
pub struct PasskeyEntry {
    /// The vault.
    pub vault_id: VaultId,
    /// The login holding it.
    pub item_id: ItemId,
    /// The login's title.
    pub title: String,
    /// The login is sensitive (D24): an assertion needs a re-auth.
    pub sensitive: bool,
    /// The public part.
    pub reference: PasskeyRef,
}

/// What [`Client::passkey_create`] makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyTarget {
    /// Add to this login.
    Item(VaultId, ItemId),
    /// A new login in this vault, or (`None`) in the account's only writable vault other than the
    /// daemon's Keyring vault.
    NewLogin(Option<VaultId>),
}

/// The input of [`Client::passkey_create`] (WebAuthn `PublicKeyCredentialCreationOptions`, already
/// checked by the platform).
#[derive(Debug, Clone)]
pub struct PasskeyCreate<'a> {
    /// The checked RP ID.
    pub rp_id: &'a str,
    /// `user.id`, 1–64 bytes.
    pub user_handle: &'a [u8],
    /// `user.name`.
    pub user_name: &'a str,
    /// `user.displayName`.
    pub display_name: Option<&'a str>,
    /// SHA-256 of the `clientDataJSON`.
    pub client_data_hash: &'a [u8; 32],
    /// `pubKeyCredParams` algorithms (empty = ES256 + RS256).
    pub algs: &'a [i64],
    /// `excludeCredentials` ids.
    pub exclude: &'a [Vec<u8>],
    /// Where it goes.
    pub target: PasskeyTarget,
    /// UV flag (the user was verified by the platform).
    pub uv: bool,
    /// A fresh D24 re-auth for this use (needed to add to a sensitive login).
    pub reauth: bool,
    /// A new login's URL entry (`host` mode, D7): the extension passes the calling frame's origin;
    /// default `https://<rp_id>/`.
    pub login_url: Option<&'a str>,
    /// A new login's title (default the RP ID).
    pub title: Option<&'a str>,
}

/// What [`Client::passkey_create`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCreated {
    /// Where it was stored.
    pub vault_id: VaultId,
    /// The login.
    pub item_id: ItemId,
    /// The new credential id.
    pub credential_id: Vec<u8>,
    /// The `"none"` attestation object.
    pub attestation_object: Vec<u8>,
    /// The attested `authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// The public key as SPKI DER.
    pub public_key_spki: Vec<u8>,
}

/// A passkey made and its item edit built, not yet committed ([`Client::passkey_create_prepare`]).
#[derive(Debug)]
pub struct PasskeyPrepared {
    edit: ItemEdit,
    new_login: bool,
    /// What the commit returns.
    pub created: PasskeyCreated,
}

impl PasskeyPrepared {
    /// What [`Client::passkey_create_undo`] needs to take this passkey out again once committed.
    pub fn undo(&self) -> PasskeyUndo {
        PasskeyUndo {
            vault_id: self.created.vault_id,
            item_id: self.created.item_id,
            credential_id: self.created.credential_id.clone(),
            new_login: self.new_login,
        }
    }
}

/// A committed passkey to take out again ([`Client::passkey_create_undo`]): the create's caller went
/// away before it got the credential, so the RP never registered it (review P78D-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyUndo {
    /// The vault.
    pub vault_id: VaultId,
    /// The login it went into.
    pub item_id: ItemId,
    /// The credential.
    pub credential_id: Vec<u8>,
    /// The create made that login: the whole item goes.
    pub new_login: bool,
}

/// What [`Client::passkey_assert`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyAssertion {
    /// The vault of the login used.
    pub vault_id: VaultId,
    /// The login used.
    pub item_id: ItemId,
    /// The signature and its parts.
    pub assertion: passkey::Assertion,
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    fn passkey_writable(&self, vault_id: &VaultId) -> bool {
        self.vault(vault_id)
            .is_ok_and(|v| matches!(v.role.as_str(), "owner" | "write"))
    }

    /// Every stored passkey (metadata only) of logins offered for passkeys, in vault and item order.
    pub fn all_passkey_refs(&self) -> Result<Vec<PasskeyEntry>> {
        let mut out = Vec::new();
        for v in self.vault_ids() {
            for (item_id, ov) in self.overviews(&v)? {
                if !ov.fill_eligible() {
                    continue;
                }
                let OverviewBody::Login(l) = &ov.body else {
                    continue;
                };
                for r in &l.passkeys {
                    out.push(PasskeyEntry {
                        vault_id: v,
                        item_id,
                        title: ov.common.title.clone(),
                        sensitive: ov.common.details_need_reauth(),
                        reference: r.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    /// The stored passkeys of one RP ID (metadata only).
    pub fn passkey_refs(&self, rp_id: &str) -> Result<Vec<PasskeyEntry>> {
        let mut all = self.all_passkey_refs()?;
        all.retain(|e| e.reference.rp_id == rp_id);
        Ok(all)
    }

    /// The writable login that already holds a passkey for this RP ID and user handle (WebAuthn's
    /// "same account"): where a new one for that account should go.
    pub fn passkey_account(&self, rp_id: &str, user_handle: &[u8]) -> Result<Option<PasskeyEntry>> {
        Ok(self
            .passkey_refs(rp_id)?
            .into_iter()
            .find(|e| e.reference.user_handle == user_handle && self.passkey_writable(&e.vault_id)))
    }

    /// Whether the vault holds a passkey of `rp_id` listed in `exclude`.
    pub fn passkey_excluded(&self, rp_id: &str, exclude: &[Vec<u8>]) -> Result<bool> {
        if exclude.is_empty() {
            return Ok(false);
        }
        Ok(self
            .passkey_refs(rp_id)?
            .iter()
            .any(|e| exclude.contains(&e.reference.credential_id)))
    }

    /// The vault a new passkey login goes to (review P4B-5): `chosen` if it is writable, else the
    /// only writable vault other than the daemon's Keyring vault
    /// ([`is_keyring_vault`](Self::is_keyring_vault); it can still be chosen by name).
    pub fn passkey_vault(&self, chosen: Option<VaultId>) -> Result<VaultId> {
        let writable: Vec<VaultId> = self
            .vault_ids()
            .into_iter()
            .filter(|v| self.passkey_writable(v))
            .collect();
        Ok(match chosen {
            Some(v) if writable.contains(&v) => v,
            Some(_) => return Err(PasskeyError::NotWritable.into()),
            None => match self.default_vault_candidates(writable)?.as_slice() {
                [only] => *only,
                [] => return Err(PasskeyError::NoWritableVault.into()),
                _ => return Err(PasskeyError::VaultChoiceRequired.into()),
            },
        })
    }

    /// `authenticatorMakeCredential` into the vault: refuses an excluded credential
    /// (`passkey_excluded`), makes the ES256 passkey ([`passkey::make_credential`]: fmt `none`, BE/BS,
    /// sign count 0) and commits it into `req.target`. Adding to a sensitive login needs `req.reauth`.
    /// = [`passkey_create_prepare`](Self::passkey_create_prepare) +
    /// [`passkey_create_commit`](Self::passkey_create_commit).
    pub async fn passkey_create(&mut self, req: PasskeyCreate<'_>) -> Result<PasskeyCreated> {
        let prepared = self.passkey_create_prepare(req)?;
        self.passkey_create_commit(prepared).await
    }

    /// Commits a [`PasskeyPrepared`] (review P4C-4: the caller checks that its request is still live
    /// first). The vault's state may have moved since the prepare; the commit merges like any edit.
    pub async fn passkey_create_commit(&mut self, p: PasskeyPrepared) -> Result<PasskeyCreated> {
        let PasskeyPrepared { edit, created, .. } = p;
        self.commit(created.vault_id, vec![edit], vec![]).await?;
        Ok(created)
    }

    /// Takes a committed passkey out again (review P78D-3): a login the create made is purged; in a
    /// login that existed, only that credential's reference and secret go (one commit either way,
    /// so no half-written item). An item or credential already gone is fine.
    pub async fn passkey_create_undo(&mut self, undo: &PasskeyUndo) -> Result<()> {
        if undo.new_login {
            if self
                .vault(&undo.vault_id)?
                .records
                .contains_key(&undo.item_id)
            {
                self.purge(undo.vault_id, vec![undo.item_id]).await?;
            }
            return Ok(());
        }
        let base = match self.edit_base(&undo.vault_id, &undo.item_id) {
            Ok(b) => b,
            Err(super::error::Error::UnknownItem) => return Ok(()),
            Err(e) => return Err(e),
        };
        let (mut ov, mut det) = base.parts()?;
        let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut ov.body, &mut det.body)
        else {
            return Ok(());
        };
        let (refs, secrets) = (lo.passkeys.len(), ld.passkey_secrets.len());
        lo.passkeys
            .retain(|r| r.credential_id != undo.credential_id);
        ld.passkey_secrets
            .retain(|k| k.credential_id != undo.credential_id);
        if lo.passkeys.len() == refs && ld.passkey_secrets.len() == secrets {
            return Ok(());
        }
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        self.commit(undo.vault_id, vec![edit], vec![]).await?;
        Ok(())
    }

    /// Every step of [`passkey_create`](Self::passkey_create) but the commit: the checks, the new key
    /// and the item edit. Nothing is written; dropping the result discards the passkey (review
    /// P4C-4).
    pub fn passkey_create_prepare(&self, req: PasskeyCreate<'_>) -> Result<PasskeyPrepared> {
        if self.passkey_excluded(req.rp_id, req.exclude)? {
            return Err(PasskeyError::Excluded.into());
        }
        let now = (self.config().clock)();
        let device_id = self.device_state().device_id;
        let (vault_id, base) = match req.target {
            PasskeyTarget::Item(v, i) => {
                if !self.passkey_writable(&v) {
                    return Err(PasskeyError::NotWritable.into());
                }
                (v, Some((i, self.edit_base(&v, &i)?)))
            }
            PasskeyTarget::NewLogin(v) => (self.passkey_vault(v)?, None),
        };
        let made = passkey::make_credential(
            &mut OsRng,
            req.rp_id,
            req.user_handle,
            req.user_name,
            req.display_name,
            req.client_data_hash,
            req.algs,
            req.uv,
            now,
        )?;
        let passkey::MadeCredential {
            reference,
            secret,
            attestation_object,
            authenticator_data,
            public_key_spki,
        } = made;
        let created = |item_id| PasskeyCreated {
            vault_id,
            item_id,
            credential_id: reference.credential_id.clone(),
            attestation_object,
            authenticator_data,
            public_key_spki,
        };
        let edit = match base {
            Some((item_id, base)) => {
                let (mut ov, mut det) = base.parts()?;
                if !ov.fill_eligible() || !det.fill_eligible() {
                    return Err(PasskeyError::NotALogin.into());
                }
                if ov.common.details_need_reauth() && !req.reauth {
                    return Err(PasskeyError::ReauthRequired.into());
                }
                let (OverviewBody::Login(lo), DetailsBody::Login(ld)) =
                    (&mut ov.body, &mut det.body)
                else {
                    return Err(PasskeyError::NotALogin.into());
                };
                if !passkeys_consistent(lo, ld) {
                    return Err(PasskeyError::Inconsistent.into());
                }
                let out = created(item_id);
                lo.passkeys.push(reference);
                ld.passkey_secrets.push(secret);
                ov.common.updated_at = now;
                ov.common.updated_by = Some(device_id);
                (out, ItemEdit::update(base, &ov, &det)?, false)
            }
            None => {
                let title: String = req
                    .title
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .unwrap_or(req.rp_id)
                    .chars()
                    .take(MAX_TITLE_CHARS)
                    .collect();
                let mut common = CommonOverview::new(title, now);
                common.updated_by = Some(device_id);
                let lo = LoginOverview {
                    urls: vec![UrlEntry::Web(WebEntry {
                        value: req
                            .login_url
                            .map_or_else(|| format!("https://{}/", req.rp_id), str::to_owned),
                        mode: WebMode::Host,
                        extra: Extra::default(),
                    })],
                    username: (!req.user_name.is_empty()).then(|| req.user_name.to_owned()),
                    passkeys: vec![reference.clone()],
                    ..LoginOverview::default()
                };
                let ld = LoginDetails {
                    passkey_secrets: vec![secret],
                    ..LoginDetails::default()
                };
                let ov = Overview::new(common, OverviewBody::Login(lo));
                let det = Details::new(CommonDetails::default(), DetailsBody::Login(ld));
                let edit = ItemEdit::new_item(vault_id, &ov, &det)?;
                (created(edit.item_id), edit, true)
            }
        };
        let (created, edit, new_login) = edit;
        Ok(PasskeyPrepared {
            edit,
            new_login,
            created,
        })
    }

    /// `authenticatorGetAssertion` from the vault: the first stored passkey of `rp_id` that is
    /// `credential_id` (when given) and in `allow` (when not empty), from a login offered for passkeys
    /// (never trashed or archived). A sensitive login needs `reauth` (D24, `reauth_required`). Signs
    /// `authenticatorData ‖ client_data_hash`; writes nothing.
    ///
    /// Several logins can hold one credential id (a conflict copy, an import, a shared-vault
    /// co-writer, review P4C-5): this takes the first. Callers that know which login the user picked
    /// use [`passkey_assert_from`](Self::passkey_assert_from).
    pub fn passkey_assert(
        &self,
        rp_id: &str,
        credential_id: Option<&[u8]>,
        allow: &[Vec<u8>],
        client_data_hash: &[u8; 32],
        uv: bool,
        reauth: bool,
    ) -> Result<PasskeyAssertion> {
        let e = self
            .passkey_refs(rp_id)?
            .into_iter()
            .find(|e| {
                let id = &e.reference.credential_id;
                credential_id.is_none_or(|c| c == id.as_slice())
                    && (allow.is_empty() || allow.contains(id))
            })
            .ok_or(PasskeyError::NoCredential)?;
        self.passkey_sign(rp_id, e, client_data_hash, uv, reauth)
    }

    /// Like [`passkey_assert`](Self::passkey_assert), but the user's choice decides (review P4C-5):
    /// with `from = Some((vault, item))` only that login's passkey `credential_id` signs; with `None`
    /// a credential id held by more than one login is refused (`passkey_ambiguous`) instead of taking
    /// the first, so the caller lets the user pick.
    #[allow(clippy::too_many_arguments)]
    pub fn passkey_assert_from(
        &self,
        from: Option<(VaultId, ItemId)>,
        rp_id: &str,
        credential_id: &[u8],
        allow: &[Vec<u8>],
        client_data_hash: &[u8; 32],
        uv: bool,
        reauth: bool,
    ) -> Result<PasskeyAssertion> {
        let mut found: Vec<PasskeyEntry> = self
            .passkey_refs(rp_id)?
            .into_iter()
            .filter(|e| {
                let id = &e.reference.credential_id;
                id.as_slice() == credential_id
                    && (allow.is_empty() || allow.contains(id))
                    && from.is_none_or(|(v, i)| e.vault_id == v && e.item_id == i)
            })
            .collect();
        let e = match found.len() {
            0 => return Err(PasskeyError::NoCredential.into()),
            1 => found.remove(0),
            _ => return Err(PasskeyError::Ambiguous.into()),
        };
        self.passkey_sign(rp_id, e, client_data_hash, uv, reauth)
    }

    fn passkey_sign(
        &self,
        rp_id: &str,
        e: PasskeyEntry,
        client_data_hash: &[u8; 32],
        uv: bool,
        reauth: bool,
    ) -> Result<PasskeyAssertion> {
        let (ov, det) = self.item(&e.vault_id, &e.item_id)?;
        let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
            return Err(PasskeyError::NoCredential.into());
        };
        if !ov.fill_eligible() || !det.fill_eligible() {
            return Err(PasskeyError::NoCredential.into());
        }
        if !passkeys_consistent(lo, ld) {
            return Err(PasskeyError::Inconsistent.into());
        }
        if ov.common.details_need_reauth() && !reauth {
            return Err(PasskeyError::ReauthRequired.into());
        }
        let id = &e.reference.credential_id;
        let reference = lo
            .passkeys
            .iter()
            .find(|r| &r.credential_id == id)
            .ok_or(PasskeyError::Inconsistent)?;
        let secret = ld
            .passkey_secrets
            .iter()
            .find(|s| &s.credential_id == id)
            .ok_or(PasskeyError::Inconsistent)?;
        Ok(PasskeyAssertion {
            vault_id: e.vault_id,
            item_id: e.item_id,
            assertion: passkey::get_assertion(rp_id, reference, secret, client_data_hash, uv)?,
        })
    }
}
