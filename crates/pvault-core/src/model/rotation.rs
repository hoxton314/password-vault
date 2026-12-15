//! The rotation block (data-model.md §3.2, rotation-agent.md §2.8), split across the two parts: queue
//! fields in the overview, the candidate and the attempts in the details.

use ciborium::Value;

use super::cbor::{self, Extra, MapW, ZVal};
use super::enums::{AttemptVia, ClosedReason, FoundBy, RotationReason, RotationState, SubStep};
use super::{Ctx, MAX_ATTEMPTS, ModelError, Ms, invalid};
use crate::secret::SecretString;

type Result<T> = core::result::Result<T, ModelError>;

crate::encoding::define_id!(
    /// Rotation attempt id (data-model.md §1.3, §3.2).
    AttemptId
);

/// `generator_policy`: `{ * tstr => any }`, schema owned by rotation-agent.md §2.5 (the generator
/// module). Kept as decoded, entry order preserved.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GeneratorPolicy(pub Vec<(String, Value)>);

impl GeneratorPolicy {
    fn read(z: ZVal) -> Result<Self> {
        Ok(Self(z.fields()?.finish().into_entries()))
    }

    fn value(&self) -> Value {
        Value::Map(
            self.0
                .iter()
                .map(|(k, v)| (Value::Text(k.clone()), v.clone()))
                .collect(),
        )
    }
}

/// `subtasks` (rotation-agent.md §2.7).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RotationSubtasks {
    /// The TOTP seed was in the plaintext import file.
    pub totp_seed_exposed: bool,
    /// The notes were in the plaintext import file.
    pub notes_review: bool,
    /// Unknown keys.
    pub extra: Extra,
}

/// `RotationOverview` (overview part).
#[derive(Clone, Debug, PartialEq)]
pub struct RotationOverview {
    /// Queue membership.
    pub needs_rotation: bool,
    /// Why it is queued.
    pub reasons: Vec<RotationReason>,
    /// Queue state.
    pub state: RotationState,
    /// Sub-step of `in_progress`.
    pub sub_step: Option<SubStep>,
    /// Mirror of `RotationDetails.candidate.is_some()` (invariant, [`check_login_invariants`]).
    ///
    /// [`check_login_invariants`]: super::check_login_invariants
    pub has_candidate: bool,
    /// Category chosen by the user.
    pub category_override: Option<String>,
    /// Pinned to the top of the queue.
    pub pinned: bool,
    /// Learned change-password URL.
    pub change_url: Option<String>,
    /// Per-site generator policy.
    pub generator_policy: Option<GeneratorPolicy>,
    /// Snoozed until; [`SNOOZE_NEVER`](super::SNOOZE_NEVER) = never.
    pub snooze_until: Option<Ms>,
    /// Retry not before.
    pub retry_after: Option<Ms>,
    /// Attempts made (may exceed the stored, capped attempt list).
    pub attempt_count: u64,
    /// Why closed.
    pub closed_reason: Option<ClosedReason>,
    /// Last successful rotation.
    pub last_rotated_at: Option<Ms>,
    /// Extra sub-tasks for imported items.
    pub subtasks: Option<RotationSubtasks>,
    /// Unknown keys.
    pub extra: Extra,
}

impl RotationOverview {
    /// A fresh queue entry: `needs_rotation`, state `pending`, the given reasons.
    pub fn queued(reasons: Vec<RotationReason>) -> Self {
        Self {
            needs_rotation: true,
            reasons,
            state: RotationState::Pending,
            sub_step: None,
            has_candidate: false,
            category_override: None,
            pinned: false,
            change_url: None,
            generator_policy: None,
            snooze_until: None,
            retry_after: None,
            attempt_count: 0,
            closed_reason: None,
            last_rotated_at: None,
            subtasks: None,
            extra: Extra::default(),
        }
    }

    pub(crate) fn read(z: ZVal) -> Result<Self> {
        let mut f = z.fields()?;
        Ok(Self {
            needs_rotation: f.req("needs_rotation", ZVal::boolean)?,
            reasons: f.list("reasons", RotationReason::read)?,
            state: f.req("state", RotationState::read)?,
            sub_step: f.opt("sub_step", SubStep::read)?,
            has_candidate: f.req("has_candidate", ZVal::boolean)?,
            category_override: f.opt("category_override", ZVal::text)?,
            pinned: f.opt("pinned", ZVal::boolean)?.unwrap_or(false),
            change_url: f.opt("change_url", ZVal::text)?,
            generator_policy: f.opt("generator_policy", GeneratorPolicy::read)?,
            snooze_until: f.opt("snooze_until", ZVal::uint)?,
            retry_after: f.opt("retry_after", ZVal::uint)?,
            attempt_count: f.req("attempt_count", ZVal::uint)?,
            closed_reason: f.opt("closed_reason", ClosedReason::read)?,
            last_rotated_at: f.opt("last_rotated_at", ZVal::uint)?,
            subtasks: f.opt("subtasks", |z| {
                let mut f = z.fields()?;
                Ok(RotationSubtasks {
                    totp_seed_exposed: f.req("totp_seed_exposed", ZVal::boolean)?,
                    notes_review: f.req("notes_review", ZVal::boolean)?,
                    extra: f.finish(),
                })
            })?,
            extra: f.finish(),
        })
    }

    pub(crate) fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put("needs_rotation", Value::Bool(self.needs_rotation));
        // `reasons` has no `?` in the CDDL, so it is written even when empty.
        w.put(
            "reasons",
            Value::Array(self.reasons.iter().map(RotationReason::value).collect()),
        );
        w.put("state", self.state.value());
        w.put_opt("sub_step", self.sub_step.as_ref().map(SubStep::value));
        w.put("has_candidate", Value::Bool(self.has_candidate));
        w.put_opt(
            "category_override",
            self.category_override.as_deref().map(cbor::text),
        );
        if self.pinned {
            w.put("pinned", Value::Bool(true));
        }
        w.put_opt("change_url", self.change_url.as_deref().map(cbor::text));
        w.put_opt(
            "generator_policy",
            self.generator_policy.as_ref().map(GeneratorPolicy::value),
        );
        w.put_opt("snooze_until", self.snooze_until.map(cbor::uint));
        w.put_opt("retry_after", self.retry_after.map(cbor::uint));
        w.put("attempt_count", cbor::uint(self.attempt_count));
        w.put_opt(
            "closed_reason",
            self.closed_reason.as_ref().map(ClosedReason::value),
        );
        w.put_opt("last_rotated_at", self.last_rotated_at.map(cbor::uint));
        w.put_opt(
            "subtasks",
            self.subtasks.as_ref().map(|s| {
                let mut w = MapW::new();
                w.put("totp_seed_exposed", Value::Bool(s.totp_seed_exposed));
                w.put("notes_review", Value::Bool(s.notes_review));
                w.finish(&s.extra)
            }),
        );
        w.finish(&self.extra)
    }
}

/// `candidate`: a generated password saved before it is submitted (rotation-agent.md §2.6).
#[derive(Debug, PartialEq)]
pub struct Candidate {
    /// The candidate password.
    pub password: SecretString,
    /// When generated.
    pub generated_at: Ms,
    /// The attempt it belongs to.
    pub attempt_id: AttemptId,
    /// Origin of the change form.
    pub origin: String,
    /// Unknown keys.
    pub extra: Extra,
}

/// One rotation attempt.
#[derive(Clone, Debug, PartialEq)]
pub struct Attempt {
    /// Its id.
    pub attempt_id: AttemptId,
    /// Start.
    pub started_at: Ms,
    /// End.
    pub ended_at: Option<Ms>,
    /// Outcome (rotation-agent.md §3.1).
    pub outcome: String,
    /// Who.
    pub via: AttemptVia,
    /// How the change page was found.
    pub found_by: Option<FoundBy>,
    /// Time spent finding the change page (D50 measurement).
    pub locating_ms: Option<u64>,
    /// Free note.
    pub note: Option<String>,
    /// Unknown keys.
    pub extra: Extra,
}

/// `RotationDetails` (details part).
#[derive(Debug, Default, PartialEq)]
pub struct RotationDetails {
    /// The saved candidate, if any.
    pub candidate: Option<Candidate>,
    /// Newest first, at most [`MAX_ATTEMPTS`] (oldest dropped on write).
    pub attempts: Vec<Attempt>,
    /// Unknown keys.
    pub extra: Extra,
}

impl RotationDetails {
    pub(crate) fn read(z: ZVal, ctx: Ctx) -> Result<Self> {
        let mut f = z.fields()?;
        let candidate = f.opt("candidate", |z| {
            let mut f = z.fields()?;
            Ok(Candidate {
                password: f.req("password", ZVal::secret_text)?,
                generated_at: f.req("generated_at", ZVal::uint)?,
                attempt_id: f.req("attempt_id", ZVal::id)?,
                origin: f.req("origin", ZVal::text)?,
                extra: f.finish(),
            })
        })?;
        let attempts = f.list("attempts", |z| {
            let mut f = z.fields()?;
            Ok(Attempt {
                attempt_id: f.req("attempt_id", ZVal::id)?,
                started_at: f.req("started_at", ZVal::uint)?,
                ended_at: f.opt("ended_at", ZVal::uint)?,
                outcome: f.req("outcome", ZVal::text)?,
                via: f.req("via", AttemptVia::read)?,
                found_by: f.opt("found_by", FoundBy::read)?,
                locating_ms: f.opt("locating_ms", ZVal::uint)?,
                note: f.opt("note", ZVal::text)?,
                extra: f.finish(),
            })
        })?;
        if ctx.strict && attempts.len() > MAX_ATTEMPTS {
            return Err(invalid("attempts", "more than 50 entries"));
        }
        Ok(Self {
            candidate,
            attempts,
            extra: f.finish(),
        })
    }

    pub(crate) fn value(&self) -> Value {
        let mut w = MapW::new();
        w.put_opt(
            "candidate",
            self.candidate.as_ref().map(|c| {
                let mut w = MapW::new();
                w.put("password", cbor::text(c.password.expose_secret()));
                w.put("generated_at", cbor::uint(c.generated_at));
                w.put("attempt_id", cbor::id(&c.attempt_id));
                w.put("origin", cbor::text(&c.origin));
                w.finish(&c.extra)
            }),
        );
        w.put_list(
            "attempts",
            self.attempts
                .iter()
                .take(MAX_ATTEMPTS)
                .map(|a| {
                    let mut w = MapW::new();
                    w.put("attempt_id", cbor::id(&a.attempt_id));
                    w.put("started_at", cbor::uint(a.started_at));
                    w.put_opt("ended_at", a.ended_at.map(cbor::uint));
                    w.put("outcome", cbor::text(&a.outcome));
                    w.put("via", a.via.value());
                    w.put_opt("found_by", a.found_by.as_ref().map(FoundBy::value));
                    w.put_opt("locating_ms", a.locating_ms.map(cbor::uint));
                    w.put_opt("note", a.note.as_deref().map(cbor::text));
                    w.finish(&a.extra)
                })
                .collect(),
        );
        w.finish(&self.extra)
    }
}
