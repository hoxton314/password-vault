//! The rotation "Generate" step (rotation-agent.md §2.5, §2.6 steps 2–3; PHASE6-IPC §1 / §3 / §5),
//! shared by the daemon (desktop `RotationGenerate`, NM `rotation_generate`) and the WASM session
//! (`rotationGenerate`): resolve the item's policy, generate, check the candidate against HIBP in a
//! padded batch of its own (api.md §7.1, CR-9), generate again on a hit (at most
//! [`MAX_REGENERATIONS`] times), then save it on the server (M14). Returns only after the server
//! acknowledged the candidate, and never returns the password.
//!
//! **Fails closed:** nothing is saved when the policy can't be resolved, the item isn't at a step
//! that takes a candidate, the decoy key is missing after one
//! [`ensure_hibp_decoy_key`](Client::ensure_hibp_decoy_key), the HIBP request fails, or every
//! candidate was breached. The caller then stops (nothing was typed into the site).
//!
//! **Typed by hand** ([`Client::rotation_save_typed`], §2.5 "or types a password by hand", owner
//! answer Q8 2026-11-18): when the generator can't meet a site's rules, the owner types the new
//! password in the desktop window or the extension side panel (never in the page). Same path as a
//! generated candidate: the state check, the HIBP check in its own padded batch (a hit is refused
//! with `candidate_breached`, no override; an HIBP failure fails closed), then the save,
//! acknowledged before it returns. No generator floor: the result carries the strength estimate
//! ([`estimate_password_bits`]) and `weak` for the UI's warning, never the password.

use super::Client;
use super::device::DeviceSigner;
use super::error::Error;
use super::personal_vault::PersonalVaultError;
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::generator::{GeneratorError, PageHints, PolicyError, generate_password};
use crate::health::{CandidateCheck, HibpError, HibpPrefix, HibpRanges};
use crate::model::{OverviewBody, RotationState, SubStep};
use crate::rng::OsRng;
use crate::rotation::{ResolvedForItem, TransitionError, resolve_for_item};
use crate::secret::{SecretKey, SecretString};
use crate::strength::{WEAK_BITS, estimate_password_bits};

/// Generations after a breached candidate (§2.6 step 2: "a hit → generate again, at most 3
/// times"): at most `1 + MAX_REGENERATIONS` candidates are checked.
pub const MAX_REGENERATIONS: usize = 3;

/// A candidate saved and acknowledged by the server. Holds no secret.
#[derive(Debug, Clone, PartialEq)]
pub struct GeneratedCandidate {
    /// The acknowledged revision of the item holding the candidate.
    pub revision: u64,
    /// The policy it was generated under (length, entropy, source; for the result view
    /// [`generate_json`](crate::rotation::view::generate_json)).
    pub resolved: ResolvedForItem,
}

/// A typed-by-hand candidate saved and acknowledged by the server ([`Client::rotation_save_typed`]).
/// Holds no secret.
#[derive(Debug, Clone, PartialEq)]
pub struct TypedCandidate {
    /// The acknowledged revision of the item holding the candidate.
    pub revision: u64,
    /// Its length in Unicode scalar values.
    pub length: usize,
    /// Its estimated strength ([`estimate_password_bits`], the item's username as a known input).
    pub entropy_bits: f64,
    /// `entropy_bits < WEAK_BITS` (the UI warns; nothing is refused for it).
    pub weak: bool,
}

/// Why no candidate was saved. Nothing was written to the item in any case except a commit
/// failure inside [`Client::rotation_save_candidate`], which reports its own error.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum GenerateError {
    /// The policy stops the generator (below the floor, unsatisfiable): the user picks a preset or
    /// types a password by hand.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// The generator failed (RNG).
    #[error(transparent)]
    Generator(#[from] GeneratorError),
    /// The personal vault (the decoy key's home) can't be picked.
    #[error(transparent)]
    PersonalVault(#[from] PersonalVaultError),
    /// The personal vault still has no `hibp_decoy_key` after one attempt to create it.
    #[error("no HIBP decoy key")]
    NoDecoyKey,
    /// The HIBP answer for the candidate didn't parse, or lacked its prefix.
    #[error("HIBP answer unusable")]
    Hibp,
    /// Every generated candidate was in a breach (a typed one: it was in a breach).
    #[error("every candidate was breached")]
    CandidateBreached,
    /// A typed candidate is empty.
    #[error("the typed password is empty")]
    EmptyPassword,
    /// A client error: the HIBP request (see [`hibp_retryable`](super::hibp_retryable)), a refused
    /// transition (`wrong_rotation_state`, `not_in_queue`, …), the save itself
    /// (`candidate_not_saved`: don't fill), …
    #[error(transparent)]
    Client(#[from] Error),
}

impl From<HibpError> for GenerateError {
    fn from(_: HibpError) -> Self {
        Self::Hibp
    }
}

impl From<TransitionError> for GenerateError {
    fn from(e: TransitionError) -> Self {
        Self::Client(e.into())
    }
}

impl GenerateError {
    /// Stable snake_case code (`no_hibp_decoy_key`, `hibp_unusable`, `candidate_breached`,
    /// `empty_password`, or the wrapped error's).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Policy(e) => e.code(),
            Self::Generator(e) => e.code(),
            Self::PersonalVault(e) => e.code(),
            Self::NoDecoyKey => "no_hibp_decoy_key",
            Self::Hibp => "hibp_unusable",
            Self::CandidateBreached => "candidate_breached",
            Self::EmptyPassword => "empty_password",
            Self::Client(e) => e.code(),
        }
    }

    /// The client error, if it is one (for `hibp_retryable`, `retry_after_s`).
    pub fn client(&self) -> Option<&Error> {
        match self {
            Self::Client(e) | Self::PersonalVault(PersonalVaultError::Client(e)) => Some(e),
            _ => None,
        }
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// Generates, HIBP-checks and saves a rotation candidate for an `in_progress` item at
    /// `locating` / `signing_in` (module docs). `page` = the change form's `passwordrules` /
    /// `minlength` / `maxlength` (`None` from the desktop); `origin` = the change form's `https://`
    /// origin. The caller has already checked that `origin`'s page matches the item by its own rules
    /// (M2); the origin never widens where a fill may go.
    pub async fn rotation_generate(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        page: Option<&PageHints>,
        origin: &str,
    ) -> Result<GeneratedCandidate, GenerateError> {
        let (ov, _) = self.item(&vault_id, &item_id)?;
        let lo = takes_candidate(&ov)?;
        let resolved = resolve_for_item(lo, page)?;
        drop(ov);

        let key = self.candidate_decoy_key().await?;
        let policy = &resolved.policy;
        let this = &*self;
        let password = first_clean_candidate(
            &key,
            || Ok(generate_password(&mut OsRng, policy)?.secret),
            |batch| async move { this.hibp_ranges(&batch).await },
        )
        .await?;
        let revision = self
            .save_candidate_acked(vault_id, item_id, password, origin)
            .await?;
        Ok(GeneratedCandidate { revision, resolved })
    }

    /// Saves a candidate the owner **typed by hand** (§2.5, module docs) for an `in_progress` item
    /// at `locating` / `signing_in` with no candidate: the state check, the HIBP check of
    /// `password` in a padded batch of its own (a hit → [`GenerateError::CandidateBreached`], no
    /// override; any HIBP failure fails closed), then
    /// [`rotation_save_candidate`](Self::rotation_save_candidate); returns only after the server
    /// acknowledged it. No generator floor: the result's `weak` is for the UI's warning. An empty
    /// password is [`GenerateError::EmptyPassword`]. `origin` as for
    /// [`rotation_generate`](Self::rotation_generate): the caller checked the page (M2).
    pub async fn rotation_save_typed(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        password: SecretString,
        origin: &str,
    ) -> Result<TypedCandidate, GenerateError> {
        let (ov, _) = self.item(&vault_id, &item_id)?;
        let lo = takes_candidate(&ov)?;
        if password.is_empty() {
            return Err(GenerateError::EmptyPassword);
        }
        let inputs: Vec<&str> = lo.username.as_deref().into_iter().collect();
        let entropy_bits = estimate_password_bits(&password, &inputs);
        drop(ov);
        let length = password.expose_secret().chars().count();

        let key = self.candidate_decoy_key().await?;
        let this = &*self;
        check_candidate(&key, &password, |batch| async move {
            this.hibp_ranges(&batch).await
        })
        .await?;
        let revision = self
            .save_candidate_acked(vault_id, item_id, password, origin)
            .await?;
        Ok(TypedCandidate {
            revision,
            length,
            entropy_bits,
            weak: entropy_bits < WEAK_BITS,
        })
    }

    /// The personal vault's decoy key, created once if it is missing.
    async fn candidate_decoy_key(&mut self) -> Result<SecretKey, GenerateError> {
        let personal = self.personal_vault_id()?;
        Ok(match self.hibp_decoy_key(&personal)? {
            Some(k) => k,
            None => {
                self.ensure_hibp_decoy_key(personal).await?;
                self.hibp_decoy_key(&personal)?
                    .ok_or(GenerateError::NoDecoyKey)?
            }
        })
    }

    /// [`rotation_save_candidate`](Self::rotation_save_candidate) → the acknowledged revision.
    async fn save_candidate_acked(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        password: SecretString,
        origin: &str,
    ) -> Result<u64, GenerateError> {
        let rep = self
            .rotation_save_candidate(vault_id, item_id, password, origin)
            .await?;
        rep.written
            .iter()
            .find(|(i, _)| *i == item_id)
            .map(|(_, r)| *r)
            .ok_or_else(|| TransitionError::CandidateNotSaved.into())
    }
}

/// The cheap state check, before anything reaches the network: a login `in_progress` at
/// `locating` / `signing_in` with no candidate (the save re-checks it).
fn takes_candidate(
    ov: &crate::model::Overview,
) -> Result<&crate::model::LoginOverview, GenerateError> {
    let OverviewBody::Login(lo) = &ov.body else {
        return Err(TransitionError::NotALogin.into());
    };
    let ready = lo.rotation.as_ref().is_some_and(|r| {
        r.state == RotationState::InProgress
            && !r.has_candidate
            && matches!(
                r.sub_step,
                None | Some(SubStep::Locating | SubStep::SigningIn)
            )
    });
    if ready {
        Ok(lo)
    } else {
        Err(TransitionError::WrongState.into())
    }
}

/// One candidate's HIBP check in a padded batch of its own: `Ok` when it is in no breach,
/// [`GenerateError::CandidateBreached`] on a hit, [`GenerateError::Hibp`] for an unusable answer,
/// the request's error otherwise (fail closed).
async fn check_candidate<R, Fut>(
    key: &SecretKey,
    password: &SecretString,
    ranges: R,
) -> Result<(), GenerateError>
where
    R: FnOnce(Vec<HibpPrefix>) -> Fut,
    Fut: Future<Output = Result<HibpRanges, Error>>,
{
    let check = CandidateCheck::new(key, password, &mut OsRng)
        .map_err(|e| GenerateError::Client(e.into()))?;
    let answer = ranges(check.batch().to_vec()).await?;
    match check.breach_count(&answer)? {
        None => Err(GenerateError::Hibp),
        Some(0) => Ok(()),
        Some(_) => Err(GenerateError::CandidateBreached),
    }
}

/// §2.6 step 2: candidates from `next` until one is in no breach, checked through `ranges` (one
/// padded batch of its own per candidate, `POST /v1/hibp/ranges`); at most
/// `1 + MAX_REGENERATIONS` candidates, then [`GenerateError::CandidateBreached`]. Any HIBP failure
/// stops it (fail closed). Generic over both so the regeneration is testable without a server.
async fn first_clean_candidate<G, R, Fut>(
    key: &SecretKey,
    mut next: G,
    mut ranges: R,
) -> Result<SecretString, GenerateError>
where
    G: FnMut() -> Result<SecretString, GenerateError>,
    R: FnMut(Vec<HibpPrefix>) -> Fut,
    Fut: Future<Output = Result<HibpRanges, Error>>,
{
    for _ in 0..=MAX_REGENERATIONS {
        let password = next()?;
        match check_candidate(key, &password, &mut ranges).await {
            Ok(()) => return Ok(password),
            Err(GenerateError::CandidateBreached) => {}
            Err(e) => return Err(e),
        }
    }
    Err(GenerateError::CandidateBreached)
}

#[cfg(test)]
mod tests {
    use core::task::{Context, Poll, Waker};
    use std::cell::RefCell;

    use super::*;
    use crate::health::PasswordHash;

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = Box::pin(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    fn key() -> SecretKey {
        SecretKey::from_array([7; 32])
    }

    /// A fake proxy: answers every prefix of the batch; `breached` passwords are listed with a count.
    fn answer(batch: &[HibpPrefix], breached: &[&str]) -> HibpRanges {
        batch
            .iter()
            .map(|p| {
                let mut body = String::from("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0");
                for b in breached {
                    let h = PasswordHash::of(&SecretString::from_str_copy(b));
                    if h.prefix() == *p {
                        body.push_str(&format!("\r\n{}:9", h.suffix()));
                    }
                }
                (*p, body)
            })
            .collect()
    }

    /// Runs the loop over fixed synthetic candidates; returns the result and how many were drawn.
    fn run(
        candidates: &[&str],
        breached: &[&str],
        fail: bool,
    ) -> (Result<String, &'static str>, usize, usize) {
        let drawn = RefCell::new(0usize);
        let sent = RefCell::new(0usize);
        let r = block_on(first_clean_candidate(
            &key(),
            || {
                let n = *drawn.borrow();
                *drawn.borrow_mut() += 1;
                Ok(SecretString::from_str_copy(candidates[n]))
            },
            |batch| {
                *sent.borrow_mut() += 1;
                assert_eq!(batch.len(), 16, "a padded batch of its own");
                let out = if fail {
                    Err(Error::Protocol("fake proxy down"))
                } else {
                    Ok(answer(&batch, breached))
                };
                async move { out }
            },
        ));
        (
            r.map(|p| p.expose_secret().to_owned())
                .map_err(|e| e.code()),
            drawn.into_inner(),
            sent.into_inner(),
        )
    }

    const C: [&str; 5] = [
        "fake-candidate-one",
        "fake-candidate-two",
        "fake-candidate-three",
        "fake-candidate-four",
        "fake-candidate-five",
    ];

    #[test]
    fn clean_first_candidate_is_kept() {
        assert_eq!(run(&C, &[], false), (Ok(C[0].to_owned()), 1, 1));
    }

    #[test]
    fn breached_candidate_is_replaced() {
        assert_eq!(run(&C, &[C[0]], false), (Ok(C[1].to_owned()), 2, 2));
        assert_eq!(
            run(&C, &[C[0], C[1], C[2]], false),
            (Ok(C[3].to_owned()), 4, 4),
            "the third regeneration is the last"
        );
    }

    #[test]
    fn four_hits_stop_with_nothing_returned() {
        assert_eq!(
            run(&C, &C[..4], false),
            (Err("candidate_breached"), 1 + MAX_REGENERATIONS, 4)
        );
    }

    /// The typed candidate's check (Q8): one padded batch of 16; a hit is refused (no
    /// regeneration, no override); an HIBP failure or an unusable answer fails closed.
    #[test]
    fn typed_candidate_check() {
        let typed = SecretString::from_str_copy("fake-typed-password");
        let sent = RefCell::new(0usize);
        let check = |breached: &'static [&'static str], fail: bool| {
            block_on(check_candidate(&key(), &typed, |batch| {
                *sent.borrow_mut() += 1;
                assert_eq!(batch.len(), 16, "a padded batch of its own");
                let out = if fail {
                    Err(Error::Protocol("fake proxy down"))
                } else {
                    Ok(answer(&batch, breached))
                };
                async move { out }
            }))
            .map_err(|e| e.code())
        };
        assert_eq!(check(&[], false), Ok(()));
        assert_eq!(
            check(&["fake-typed-password"], false),
            Err("candidate_breached")
        );
        assert_eq!(check(&[], true), Err("protocol"));
        assert_eq!(*sent.borrow(), 3, "one request per check");
        let r = block_on(check_candidate(&key(), &typed, |_| async {
            Ok(HibpRanges::new())
        }));
        assert_eq!(r.err().map(|e| e.code()), Some("hibp_unusable"));
    }

    /// The state check runs before anything else (no network for an item that can't take one).
    #[test]
    fn typed_candidate_needs_the_right_step() {
        use crate::model::{
            CommonOverview, LoginOverview, Overview, RotationOverview, RotationReason,
        };
        let mut r = RotationOverview::queued(vec![RotationReason::Manual]);
        let mk = |r: Option<RotationOverview>| {
            Overview::new(
                CommonOverview::new("Synthetic", 1),
                OverviewBody::Login(LoginOverview {
                    rotation: r,
                    ..LoginOverview::default()
                }),
            )
        };
        assert_eq!(
            takes_candidate(&mk(Some(r.clone())))
                .err()
                .map(|e| e.code()),
            Some("wrong_rotation_state"),
            "pending"
        );
        r.state = RotationState::InProgress;
        r.sub_step = Some(SubStep::SigningIn);
        assert!(takes_candidate(&mk(Some(r.clone()))).is_ok());
        r.has_candidate = true;
        assert!(
            takes_candidate(&mk(Some(r.clone()))).is_err(),
            "one per attempt"
        );
        r.has_candidate = false;
        r.sub_step = Some(SubStep::Submitted);
        assert!(takes_candidate(&mk(Some(r))).is_err());
        assert!(takes_candidate(&mk(None)).is_err(), "not in the queue");
    }

    #[test]
    fn hibp_failure_fails_closed() {
        assert_eq!(run(&C, &[], true), (Err("protocol"), 1, 1));
        // An answer without the candidate's prefix is unusable.
        let r = block_on(first_clean_candidate(
            &key(),
            || Ok(SecretString::from_str_copy(C[0])),
            |_| async { Ok(HibpRanges::new()) },
        ));
        assert_eq!(r.err().map(|e| e.code()), Some("hibp_unusable"));
    }
}
