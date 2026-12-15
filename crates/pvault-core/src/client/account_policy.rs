//! The signed account policy in the personal vault (install-policy.md §5, data-model.md §20.1) and
//! the effective policy every client applies (install-policy.md §8).
//!
//! The device remembers the last record it accepted in its [`super::DeviceState`]
//! (`remembered_policy`: revision, record hash and values; orchestrator decision 2026-11-25, IP-1
//! Q3). Each sync's record is checked against it ([`AccountPolicy::check_update`]): no rollback, the
//! `prev_hash` chain at +1, and evidence for every field looser than the remembered values.

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::sync::open_overview;
use super::transport::Transport;
use crate::model::OverviewBody;
use crate::policy::{
    AccountPolicy, EffectivePolicy, LooseningEvidence, PolicyRecordError, PolicyUpdate,
    RememberedPolicy, ServerAccount, ServerPolicy,
};

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The `account_policy` of the personal vault's `vault_settings`, as stored: `Ok(None)` when
    /// there is none (or no personal vault / settings item yet), `Ok(Some(Err))` when the value
    /// isn't a record this core reads (the client then keeps what it remembers).
    pub fn account_policy_raw(
        &self,
    ) -> Result<Option<core::result::Result<AccountPolicy, PolicyRecordError>>> {
        let Ok(vault_id) = self.personal_vault_id() else {
            return Ok(None);
        };
        let Some(item_id) = self.settings_item_id(&vault_id)? else {
            return Ok(None);
        };
        let v = self.vault(&vault_id)?;
        let r = v.records.get(&item_id).ok_or(Error::UnknownItem)?;
        match open_overview(v, r)?.body {
            OverviewBody::VaultSettings(s) => {
                Ok(s.account_policy.as_ref().map(AccountPolicy::from_value))
            }
            _ => Ok(None),
        }
    }

    /// Checks the stored record against the one this device remembers
    /// ([`AccountPolicy::check_update`]) and, when it is accepted, remembers it in the device state
    /// (persist the state afterwards, as after every sync). `evidence`: what the client looked up for
    /// the record's `loosened_by_action` (`GET /v1/actions`, or the account events), `None` when it
    /// has none. `Ok(None)`: no usable record in the vault (the remembered values stay in force).
    /// A refusal ([`PolicyUpdate::alert`]) keeps the remembered values: the client alerts and logs
    /// field names and the chain error's code, never values.
    pub fn vet_account_policy(
        &mut self,
        evidence: Option<&LooseningEvidence>,
    ) -> Result<Option<PolicyUpdate>> {
        self.vet_account_policy_with(evidence, &std::collections::BTreeSet::new())
    }

    /// [`vet_account_policy`](Self::vet_account_policy) with the key removals this device proved
    /// ([`key_removal_evidence`](Self::key_removal_evidence); IP-9 weakness 3, D97): an unproven
    /// removal alerts.
    pub fn vet_account_policy_with(
        &mut self,
        evidence: Option<&LooseningEvidence>,
        proven_removals: &std::collections::BTreeSet<Vec<u8>>,
    ) -> Result<Option<PolicyUpdate>> {
        self.vet_account_policy_proofs(
            evidence,
            &super::trusted_keys::RemovalProofs {
                keys: proven_removals.clone(),
                downgraded: None,
                server_lists_no_key: false,
            },
        )
    }

    /// [`vet_account_policy_with`](Self::vet_account_policy_with) with the proofs of
    /// [`key_removal_proofs`](Self::key_removal_proofs): a downgrade proven by its key's own
    /// entry also proves `security_mode` (D97 review F4,
    /// [`AccountPolicy::check_update_full`]).
    pub fn vet_account_policy_proofs(
        &mut self,
        evidence: Option<&LooseningEvidence>,
        proofs: &super::trusted_keys::RemovalProofs,
    ) -> Result<Option<PolicyUpdate>> {
        let next = match self.account_policy_raw()? {
            Some(Ok(p)) => p,
            _ => return Ok(None),
        };
        let remembered = self.device.remembered_policy()?;
        let u = vet_record(remembered.as_ref(), &next, evidence, proofs);
        if let Some(r) = &u.remember {
            self.device.remembered_policy = Some(r.to_bytes());
        }
        Ok(Some(u))
    }

    /// The remembered record's values (the last accepted ones), if any.
    pub fn remembered_account_policy(&self) -> Result<Option<AccountPolicy>> {
        Ok(self.device.remembered_policy()?.map(|r| r.values))
    }

    /// The policy to apply now: [`crate::policy::effective`] of the compiled anchors, the remembered
    /// record (as [`vet_account_policy`](Self::vet_account_policy) left it) and the server's values
    /// (`GET /v1/meta` → `policy`, `GET /v1/session`). An unreadable remembered record counts as
    /// none (the compiled anchors only).
    pub fn effective_policy(
        &self,
        server: Option<&ServerPolicy>,
        account: Option<&ServerAccount>,
    ) -> EffectivePolicy {
        let remembered = self.remembered_account_policy().ok().flatten();
        crate::policy::effective(
            &crate::policy::COMPILED,
            remembered.as_ref(),
            server,
            account,
        )
    }

    /// Writes `fields` as the personal vault's next `account_policy` and commits it (online, D3):
    /// `revision` = the stored record's + 1 and `prev_hash` = its hash
    /// ([`AccountPolicy::successor`]). Tightening needs nothing; a loosening must already carry
    /// `loosened_by_action` (the finished `policy` action, or the `policy` step-up event), and
    /// `security_mode` is written only by the transitions of crypto §26.6. The written record becomes
    /// the remembered one.
    ///
    /// The write passes the same loosening check as a synced record (D94, IP-9 review L3): against
    /// the record this device accepted, every loosened field needs the evidence its
    /// `loosened_by_action` names, as far as this device has it: an account event (a `policy`
    /// step-up made for exactly this record, or the keyless downgrade) that **this** device made,
    /// this device being a native app ([`own_write_evidence`](Self::own_write_evidence)).
    /// Otherwise nothing is sent ([`Error::PolicyLooseningUnproven`]).
    pub async fn write_account_policy(
        &mut self,
        fields: &AccountPolicy,
    ) -> Result<Option<CommitReport>> {
        Box::pin(self.write_account_policy_proven(fields, &std::collections::BTreeSet::new())).await
    }

    /// [`write_account_policy`](Self::write_account_policy) with the key removals the caller
    /// verified (their `removed_evidence`, e.g. [`find_removal_evidence`](Self::find_removal_evidence)).
    /// Other devices need them to accept the downgrade (D97 review F1); this device's own write
    /// doesn't: an unproven removal never refuses it (D101, review M1).
    pub async fn write_account_policy_proven(
        &mut self,
        fields: &AccountPolicy,
        proven_removals: &std::collections::BTreeSet<Vec<u8>>,
    ) -> Result<Option<CommitReport>> {
        let current = match self.account_policy_raw()? {
            Some(Ok(p)) => Some(p),
            Some(Err(_)) => return Err(Error::Protocol("the stored account policy is unreadable")),
            None => None,
        };
        let next = AccountPolicy::successor(current.as_ref(), fields);
        let evidence = if self.loosens_remembered(&next)? {
            Box::pin(self.own_write_evidence(&next)).await
        } else {
            None
        };
        self.commit_account_policy(next, None, evidence.as_ref(), proven_removals)
            .await
    }

    /// Whether `next` loosens a field of the record this device accepted (none remembered: no).
    fn loosens_remembered(&self, next: &AccountPolicy) -> Result<bool> {
        Ok(self
            .device
            .remembered_policy()?
            .is_some_and(|r| !next.loosened_from(&r.values).is_empty()))
    }

    /// The evidence this device has for its own write of `next` (D94): the account event
    /// `next.loosened_by_action` names, when this device made it (`device_id`), this device is a
    /// native app, and a `policy` step-up's target is `next`'s
    /// [`params_hash`](AccountPolicy::params_hash). `None` otherwise (or when the lookup fails).
    /// The step-up's assertion isn't verified here: this device made it in this flow, and the check
    /// guards against a stale or buggy writer, not against the server (install-policy §5).
    pub async fn own_write_evidence(&mut self, next: &AccountPolicy) -> Option<LooseningEvidence> {
        let id = next.loosened_by_action?;
        let event = Box::pin(self.account_event(&id)).await.ok()?;
        if event.event_id != id || event.device_id != Some(self.device.device_id) {
            return None;
        }
        if event.kind == crate::policy::POLICY_STEP_UP_EVENT
            && event.target.as_deref() != Some(next.params_hash().as_slice())
        {
            return None;
        }
        Some(LooseningEvidence::Event {
            event_id: event.event_id,
            kind: event.kind,
            by_native_device: self.device.platform.is_native(),
            target: event.target,
        })
    }

    /// The keyless loosening's finish (IP-4 Q3, orchestrator decision 2026-11-25): writes `fields`
    /// as the next record with `loosened_by_action` = `action`, sending the action id with the
    /// commit. Refused before anything is sent unless `action` is a `ready` `policy` action this
    /// device started whose `summary.params_hash` equals the hash of exactly this record
    /// ([`policy_claim_record`]).
    pub async fn write_account_policy_claimed(
        &mut self,
        fields: &AccountPolicy,
        action: &super::keyless::Action,
    ) -> Result<Option<CommitReport>> {
        super::keyless::require_keyless_build()?;
        let current = match self.account_policy_raw()? {
            Some(Ok(p)) => Some(p),
            Some(Err(_)) => return Err(Error::Protocol("the stored account policy is unreadable")),
            None => None,
        };
        let next = policy_claim_record(current.as_ref(), fields, action, &self.device.device_id)?;
        let hash = next.params_hash();
        // The evidence this write has (D94): the `ready` `policy` action this device started for
        // exactly this record ([`policy_claim_record`] checked it), which this very commit finishes
        // (the server applies the claim with the commit or refuses both).
        let evidence = LooseningEvidence::Action {
            action_id: *action.action_id.as_bytes(),
            kind: action.kind_name.clone(),
            state: "finished".to_owned(),
            params_hash: Some(hash),
        };
        self.commit_account_policy(
            next,
            Some((action.action_id, hash)),
            Some(&evidence),
            &std::collections::BTreeSet::new(),
        )
        .await
    }

    /// [`write_account_policy`](Self::write_account_policy) for a record whose `params_hash` a
    /// keyed `policy` step-up was made for (crypto §8.2): refuses
    /// ([`Error::Protocol`]) when the stored record moved since, so the successor's hash is no
    /// longer `params_hash` (the evidence wouldn't prove it).
    pub async fn write_account_policy_for(
        &mut self,
        fields: &AccountPolicy,
        params_hash: [u8; 32],
    ) -> Result<Option<CommitReport>> {
        if self.intended_account_policy(fields)?.params_hash() != params_hash {
            return Err(Error::Protocol(
                "the account policy changed meanwhile: try again",
            ));
        }
        self.write_account_policy(fields).await
    }

    /// The record a loosening will write (`fields` after `current`), for
    /// [`Client::start_policy_loosening`]: its [`AccountPolicy::params_hash`] is what the action
    /// fixes at start.
    pub fn intended_account_policy(&self, fields: &AccountPolicy) -> Result<AccountPolicy> {
        let current = match self.account_policy_raw()? {
            Some(Ok(p)) => Some(p),
            Some(Err(_)) => return Err(Error::Protocol("the stored account policy is unreadable")),
            None => None,
        };
        let mut f = fields.clone();
        f.loosened_by_action = None;
        Ok(AccountPolicy::successor(current.as_ref(), &f))
    }

    async fn commit_account_policy(
        &mut self,
        next: AccountPolicy,
        claim: Option<(crate::encoding::ActionId, [u8; 32])>,
        evidence: Option<&LooseningEvidence>,
        proven_removals: &std::collections::BTreeSet<Vec<u8>>,
    ) -> Result<Option<CommitReport>> {
        // D94 (IP-9 review L3): the same loosening check as a synced record, before anything is
        // sent.
        // A key removal may stay unproven here (a recovery, a key the server no longer lists): it
        // only takes trust away; other devices alert unless its entry names its evidence (IP-9
        // weakness 3, D97).
        // For the same reason those removals don't hold up this device's own downgrade write: the
        // downgrade's binding counts them as proven here, the writer writes the record, and a
        // device that can't prove them stays keyed and alerts (D101, review M1; D97 choice 1).
        if let Some(r) = self.device.remembered_policy()? {
            let mut proven = proven_removals.clone();
            proven.extend(next.keys_newly_removed_from(&r.values));
            if AccountPolicy::check_loosening_with(&r.values, &next, evidence, &proven)
                .rejected
                .iter()
                .any(|f| !f.own_write_may_leave_unproven())
            {
                return Err(Error::PolicyLooseningUnproven);
            }
        }
        let vault_id = self.personal_vault_id().map_err(Error::from)?;
        let item_id = self
            .settings_item_id(&vault_id)?
            .ok_or(Error::UnknownItem)?;
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, det) = base.parts()?;
        let OverviewBody::VaultSettings(s) = &mut ov.body else {
            return Err(Error::Protocol("vault_settings item has another type"));
        };
        s.account_policy = Some(next.to_value());
        ov.common.updated_at = self.config.now();
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        let report = self
            .commit_with_action(vault_id, vec![edit], vec![], claim)
            .await?;
        self.device.remembered_policy = Some(
            RememberedPolicy {
                revision: next.revision.unwrap_or(1),
                hash: next.record_hash(),
                values: next,
            }
            .to_bytes(),
        );
        Ok(Some(report))
    }
}

/// [`AccountPolicy::check_update_full`] with `proofs`, plus the gap rule (D101, review M2): a
/// device that skipped the record before a keyless switch can't tell which keys that record held,
/// so the switch stands only when the server lists no key
/// ([`RemovalProofs::server_lists_no_key`](super::trusted_keys::RemovalProofs::server_lists_no_key));
/// otherwise `security_mode` stays as remembered and the update alerts.
pub(crate) fn vet_record(
    remembered: Option<&RememberedPolicy>,
    next: &AccountPolicy,
    evidence: Option<&LooseningEvidence>,
    proofs: &super::trusted_keys::RemovalProofs,
) -> PolicyUpdate {
    let mut u = AccountPolicy::check_update_full(
        remembered,
        next,
        evidence,
        &proofs.keys,
        proofs.downgraded.as_deref(),
    );
    if let Some(r) = remembered
        && next.switches_keyless_over_a_gap(r)
        && !proofs.server_lists_no_key
    {
        u.refuse_field(crate::policy::LoosenedField::SecurityMode, &r.values);
    }
    u
}

/// The record a keyless `policy` claim writes (IP-4 Q3): `fields` after `current`, with
/// `loosened_by_action` = the action. Refused unless the action is a `ready` `policy` action started
/// by `me` whose `summary.params_hash` (base64url, 32 B) equals that record's
/// [`AccountPolicy::params_hash`].
pub fn policy_claim_record(
    current: Option<&AccountPolicy>,
    fields: &AccountPolicy,
    action: &super::keyless::Action,
    me: &crate::encoding::DeviceId,
) -> Result<AccountPolicy> {
    use super::keyless::{ActionKind, ActionState};
    if action.kind() != Some(ActionKind::Policy) {
        return Err(Error::Protocol("not a policy action"));
    }
    if action.started_by.device_id != *me {
        return Err(Error::Protocol(
            "the policy action was started by another device",
        ));
    }
    if action.state != ActionState::Ready {
        return Err(Error::Protocol("the policy action isn't ready"));
    }
    let want = action
        .summary
        .get("params_hash")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| crate::encoding::decode_b64url_array::<32>(s).ok())
        .ok_or(Error::Protocol("the policy action carries no params_hash"))?;
    let mut f = fields.clone();
    f.loosened_by_action = None;
    let mut next = AccountPolicy::successor(current, &f);
    if next.params_hash() != want {
        return Err(Error::Protocol(
            "this record isn't the one the policy action was started for",
        ));
    }
    next.loosened_by_action = Some(*action.action_id.as_bytes());
    Ok(next)
}
