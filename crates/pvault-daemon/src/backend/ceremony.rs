//! YubiKey ceremonies with the user in the loop: the FIDO2 PIN through a
//! [`SecurityKeyPin`](PromptKind::SecurityKeyPin) prompt, the CTAP call on a blocking thread while a
//! [`TouchSecurityKey`](PromptKind::TouchSecurityKey) prompt is shown (a UI may answer it with
//! `Cancel`), and the fingerprint check of a new key (TM-R53).
//!
//! **PIN budget (P3B-3).** A FIDO2 key blocks its PIN after 8 wrong PINs in all (3 in a row need a
//! re-plug), and a blocked PIN means a reset that wipes every credential on the key. So one
//! ceremony or approval sends at most **one** wrong PIN to the key and then stops; the PIN prompt
//! shows the retries the key reports; and when the key has 3 retries or fewer, the user must answer
//! a [`PinRetriesLow`](PromptKind::PinRetriesLow) prompt ("I understand") before the PIN is asked.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::AbortHandle;

use pvault_core::client::{Ceremony, DeviceSigner, Transport, key_fingerprint_text};
use pvault_core::device::StepUpPurpose;
use pvault_core::secret::SecretString;
use pvault_native::ipc::{ErrorCode, IpcError, PromptAnswer, PromptKind};

use super::errors::ce;
use super::fingerprint::Finger;
use super::seams::{KeyError, SecurityKeys, TouchApproval, TouchOutcome};
use crate::daemon::{LivePrompt, Prompter};

/// How long the user has to type a PIN or answer a confirmation.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a touch may take (libfido2 times out on its own too).
const TOUCH_TIMEOUT: Duration = Duration::from_secs(60);
/// At this many PIN retries or fewer the user confirms before a PIN is asked.
const LOW_PIN_RETRIES: u8 = 3;

/// The origin this platform's ceremonies carry (api.md §2): Linux's, or Windows' in the Windows
/// build.
pub(crate) fn origin() -> &'static str {
    super::PLATFORM
        .ceremony_origin()
        .unwrap_or(pvault_core::client::LINUX_ORIGIN)
}

#[derive(Clone, Copy)]
enum Op {
    Register,
    Assert,
}

fn cancelled() -> IpcError {
    IpcError::new(ErrorCode::Cancelled, "cancelled")
}

/// Asks for the PIN, once. `attempts_left` = what the key reported (a failed attempt, or
/// [`SecurityKeys::pin_retries`]); at [`LOW_PIN_RETRIES`] or fewer the user confirms first.
async fn ask_pin(
    keys: &Arc<dyn SecurityKeys>,
    prompts: &Prompter,
    attempts_left: Option<u8>,
    purpose: Option<&str>,
) -> Result<SecretString, IpcError> {
    let attempts_left = match attempts_left {
        Some(n) => Some(n),
        None => {
            let k = keys.clone();
            tokio::task::spawn_blocking(move || k.pin_retries())
                .await
                .map_err(|_| IpcError::new(ErrorCode::Internal, "security key task failed"))?
                .map_err(key_error)?
        }
    };
    ask_pin_known(prompts, attempts_left, purpose).await
}

/// [`ask_pin`] with the retry count already known (`None`: unknown, nothing to confirm).
/// `purpose`: what the PIN is for, shown on the prompt (the touch prompt's text).
async fn ask_pin_known(
    prompts: &Prompter,
    attempts_left: Option<u8>,
    purpose: Option<&str>,
) -> Result<SecretString, IpcError> {
    match attempts_left {
        Some(0) => return Err(key_error(KeyError::PinBlocked)),
        Some(n) if n <= LOW_PIN_RETRIES => {
            match prompts
                .ask(
                    PromptKind::PinRetriesLow { attempts_left: n },
                    PROMPT_TIMEOUT,
                )
                .await?
            {
                PromptAnswer::Approve => {}
                _ => return Err(cancelled()),
            }
        }
        _ => {}
    }
    match prompts
        .ask(
            PromptKind::SecurityKeyPin {
                attempts_left,
                purpose: purpose.map(str::to_owned),
            },
            PROMPT_TIMEOUT,
        )
        .await?
    {
        PromptAnswer::Secret(s) => s
            .into_secret_string()
            .ok_or_else(|| IpcError::new(ErrorCode::BadRequest, "PIN is not UTF-8")),
        _ => Err(cancelled()),
    }
}

fn key_error(e: KeyError) -> IpcError {
    match e {
        KeyError::WrongPin {
            attempts_left: Some(n),
        } => IpcError::new(
            ErrorCode::WrongCredentials,
            format!("wrong security key PIN ({n} retries left on the key)"),
        ),
        KeyError::WrongPin { .. } => {
            IpcError::new(ErrorCode::WrongCredentials, "wrong security key PIN")
        }
        KeyError::PinBlocked => IpcError::new(ErrorCode::WrongCredentials, e.to_string()),
        KeyError::NoDevice | KeyError::NoCredentials => {
            IpcError::new(ErrorCode::NotFound, e.to_string())
        }
        KeyError::PinNotSet => IpcError::new(ErrorCode::BadRequest, e.to_string()),
        KeyError::AlreadyRegistered => IpcError::new(ErrorCode::Conflict, e.to_string()),
        KeyError::Timeout => IpcError::new(ErrorCode::Timeout, e.to_string()),
        KeyError::PinRequired | KeyError::Other(_) => {
            IpcError::new(ErrorCode::Internal, e.to_string())
        }
    }
}

/// Calls [`SecurityKeys::cancel`] when dropped while armed: the daemon stopped waiting for a
/// blocking key call that is still running (timeout, cancel, a fingerprint match, or the request's
/// future dropped). Not cancelled, the call would keep the key blinking and take the touch meant
/// for the next request. The keys are this call's own ([`for_one`]).
struct CancelOnDrop(Arc<dyn SecurityKeys>, bool, Option<AbortHandle>);

/// `keys` for one blocking call ([`SecurityKeys::for_one`]).
fn for_one(keys: &Arc<dyn SecurityKeys>) -> Arc<dyn SecurityKeys> {
    keys.for_one().unwrap_or_else(|| keys.clone())
}

impl CancelOnDrop {
    fn finished(&mut self) {
        self.1 = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.1 {
            // A call still queued for a blocking thread never starts; a running one is cancelled.
            if let Some(queued) = &self.2 {
                queued.abort();
            }
            self.0.cancel();
        }
    }
}

async fn run(
    keys: &Arc<dyn SecurityKeys>,
    prompts: &Prompter,
    op: Op,
    options: &serde_json::Value,
    purpose: &str,
) -> Result<serde_json::Value, IpcError> {
    // One PIN, one try (P3B-3): a wrong PIN ends the ceremony. On Windows the system dialog asks.
    let pin = if keys.platform_collects_pin() {
        SecretString::from_str_copy("")
    } else {
        ask_pin(keys, prompts, None, Some(purpose)).await?
    };
    // With several keys plugged in the first touch only picks the key (pvault-native `ctap`
    // touch-to-select); the prompt says so.
    let several_keys = {
        let k = keys.clone();
        tokio::task::spawn_blocking(move || k.key_count())
            .await
            .ok()
            .flatten()
            .is_some_and(|n| n > 1)
    };
    let (handle, answered) = prompts.notice(
        PromptKind::TouchSecurityKey {
            purpose: purpose.to_owned(),
            several_keys,
        },
        TOUCH_TIMEOUT,
    )?;
    let mine = for_one(keys);
    let k = mine.clone();
    let opts = options.clone();
    let task = tokio::task::spawn_blocking(move || match op {
        Op::Register => k.register(&opts, origin(), &pin),
        Op::Assert => k.assert(&opts, origin(), &pin),
    });
    // A UI answering the touch prompt means "stop": the key is told to (Windows: the system dialog
    // closes).
    let mut abandon = CancelOnDrop(mine, true, Some(task.abort_handle()));
    let r = tokio::select! {
        r = task => {
            abandon.finished();
            r.map_err(|_| IpcError::new(ErrorCode::Internal, "security key task failed"))
        }
        _ = answered => Err(cancelled()),
        _ = tokio::time::sleep(TOUCH_TIMEOUT) => Err(IpcError::new(ErrorCode::Timeout, "no touch")),
    };
    drop(abandon);
    drop(handle);
    r?.map_err(key_error)
}

/// `makeCredential` on a plugged-in key.
pub(crate) async fn register(
    keys: &Arc<dyn SecurityKeys>,
    prompts: &Prompter,
    options: &serde_json::Value,
    purpose: &str,
) -> Result<serde_json::Value, IpcError> {
    run(keys, prompts, Op::Register, options, purpose).await
}

/// `getAssertion` on a plugged-in key.
pub(crate) async fn assert(
    keys: &Arc<dyn SecurityKeys>,
    prompts: &Prompter,
    options: &serde_json::Value,
    purpose: &str,
) -> Result<serde_json::Value, IpcError> {
    run(keys, prompts, Op::Assert, options, purpose).await
}

/// Shows a new key's fingerprint (first 8 bytes of `SHA-256(credential_id)`, api.md §4.5); `Ok` only
/// when the user approves.
pub(crate) async fn confirm_fingerprint(
    prompts: &Prompter,
    fingerprint: String,
    model: Option<String>,
) -> Result<(), IpcError> {
    match prompts
        .ask(
            PromptKind::ConfirmFingerprint { fingerprint, model },
            PROMPT_TIMEOUT,
        )
        .await?
    {
        PromptAnswer::Approve => Ok(()),
        _ => Err(cancelled()),
    }
}

/// The fingerprint text of a credential (same rendering as the server's `credential_fingerprint`).
pub(crate) fn credential_fingerprint(credential: &serde_json::Value) -> Result<String, IpcError> {
    let id = pvault_core::client::credential_id_of(credential).map_err(ce)?;
    Ok(key_fingerprint_text(&id))
}

/// A YubiKey step-up (crypto §8.2) for `purpose` / `target`, answered on a plugged-in key.
pub(crate) async fn stepup<T: Transport, S: DeviceSigner>(
    keys: &Arc<dyn SecurityKeys>,
    prompts: &Prompter,
    c: &mut pvault_core::client::Client<T, S>,
    purpose: StepUpPurpose,
    target: Option<&[u8]>,
    label: &str,
) -> Result<(), IpcError> {
    let cer: Ceremony = c.begin_stepup(purpose, target).await.map_err(ce)?;
    let cred = assert(keys, prompts, &cer.options, label).await?;
    c.answer_ceremony(&cer, &cred).await.map_err(ce)?;
    Ok(())
}

/// The downgrade's step-up (crypto §26.6): the last key `credential_id` removes itself, so the
/// ceremony may name only that key (core `begin_downgrade_stepup`, D97 review F3).
pub(crate) async fn downgrade_stepup<T: Transport, S: DeviceSigner>(
    keys: &Arc<dyn SecurityKeys>,
    prompts: &Prompter,
    c: &mut pvault_core::client::Client<T, S>,
    credential_id: &[u8],
    label: &str,
) -> Result<(), IpcError> {
    let cer: Ceremony = c.begin_downgrade_stepup(credential_id).await.map_err(ce)?;
    let cred = assert(keys, prompts, &cer.options, label).await?;
    c.answer_ceremony(&cer, &cred).await.map_err(ce)?;
    Ok(())
}

/// The next content change of `live` (never, without one).
async fn changed(live: &mut Option<LivePrompt>) -> Result<(), ()> {
    match live {
        Some(l) => l.changes.changed().await.map_err(|_| ()),
        None => std::future::pending().await,
    }
}

/// At most this many revisions of a live prompt are remembered to match a UI's confirmation
/// against: a UI confirming an older one is not counted (fails closed). Bounds the work a UI that
/// spams `PromptShown` can cause.
const SENT_MAX: usize = 16;

/// Remembers that the prompt now shows revision `rev` as `kind` (each revision once, the newest
/// [`SENT_MAX`]).
fn remember_sent(sent: &mut Vec<(u32, PromptKind)>, rev: u32, kind: PromptKind) {
    if sent.iter().any(|(r, _)| *r == rev) {
        return;
    }
    sent.push((rev, kind));
    if sent.len() > SENT_MAX {
        sent.remove(0);
    }
}

/// When the approving assertion of `outcome` completed: the seam's own instant for a PIN approval
/// (before it made an approval key with a second touch), else when the seam returned.
fn approved_at(outcome: &TouchOutcome, returned: std::time::Instant) -> tokio::time::Instant {
    let at = match outcome {
        TouchOutcome::Verified {
            approved_at: Some(at),
            ..
        } => (*at).min(returned),
        _ => returned,
    };
    tokio::time::Instant::from_std(at)
}

/// The revision whose prompt is exactly `shown` (the newest, if several are).
fn revision_shown(sent: &[(u32, PromptKind)], shown: &PromptKind) -> Option<u32> {
    let shown = serde_json::to_value(shown).ok()?;
    sent.iter()
        .rev()
        .find(|(_, k)| serde_json::to_value(k).is_ok_and(|v| v == shown))
        .map(|(r, _)| *r)
}

/// How long an approval waits for the touch.
pub(crate) const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// How often an approval waiting for a security key to be plugged in looks for one.
const KEY_POLL: Duration = Duration::from_millis(500);

/// A look for a plugged-in key after [`KEY_POLL`]: `true` when one is there (or the seam can't
/// tell: then the touch is simply tried again).
type KeyLook = std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>;

fn look_for_key(keys: &Arc<dyn SecurityKeys>) -> KeyLook {
    let k = keys.clone();
    Box::pin(async move {
        tokio::time::sleep(KEY_POLL).await;
        tokio::task::spawn_blocking(move || k.key_present())
            .await
            .ok()
            .flatten()
            .unwrap_or(true)
    })
}

/// What ended an approval prompt's wait.
enum Won {
    /// The key call returned (an outcome or an error), then.
    Key((Result<TouchOutcome, KeyError>, std::time::Instant)),
    /// The fingerprint matched, then.
    Finger(std::time::Instant),
}

/// What approved a prompt of [`approve_with_touch`].
#[derive(Debug)]
pub(crate) enum Approved {
    /// A security key, and the challenge it answered. Not approved before the check
    /// ([`Vault::finish_approval`](super::Vault::finish_approval)).
    Touch(TouchOutcome, [u8; 32]),
    /// A fingerprint match (D114): nothing left to check.
    Fingerprint,
}

/// The D46 approval (ssh-agent signatures, Secret Service access; TM-R40). Shows `request` (an
/// [`ApproveSshUse`](PromptKind::ApproveSshUse) or
/// [`ApproveSecretAccess`](PromptKind::ApproveSecretAccess) prompt, in the prompt overlay or,
/// failing that, the owner's desktop window) and waits for a touch on one of `credential_ids`
/// through [`SecurityKeys::approve_with_touch`]. A click is never enough: the UI may only **deny** (`Deny`/`Cancel` stop at once; an `Approve` answer is
/// ignored and the touch is still needed). If the key needs its PIN, the approval prompt is closed,
/// a [`SecurityKeyPin`](PromptKind::SecurityKeyPin) prompt asked, and the approval shown again.
/// `approval_ids` = this device's local approval keys (crypto.md §8.4): a touch on one of them
/// approves without the PIN; after a PIN approval the seam makes one (one more touch).
///
/// `finger` (D114, `docs/spec/fingerprint.md` §2): where a fingerprint counts, a match approves
/// too, whichever comes first; the other is cancelled. It is started for each approval prompt
/// once a trusted UI confirmed that the prompt is **on screen** (a prompt queued behind another one
/// must not take the finger given to that one), also while the prompt waits for a key to be plugged
/// in, and it is off while the security key's PIN is asked (that prompt doesn't show what would be
/// approved).
///
/// Returns what approved ([`Approved`]). A touch is **not yet approved**: an
/// [`TouchOutcome::ApprovalKey`] answer must still pass the signature check
/// ([`Vault::finish_approval`](super::Vault::finish_approval)).
///
/// This is the single entry point for approvals: the CTAP backend only implements the seam.
///
/// `live` (D62): the content can grow while the prompt is open. Each change is shown in place
/// ([`Prompter::update`], same prompt id); what a UI then confirms showing
/// ([`Request::PromptShown`](pvault_native::ipc::Request::PromptShown)) and what a new prompt
/// (after the PIN) shows is reported back through `live.shown`. The touch itself doesn't know
/// what was on screen: the caller decides what it covers. When the touch (or the match) approves, `live.touched`
/// gets the instant the approving assertion completed (for a PIN approval: before the second touch
/// that makes an approval key); confirmations handled after the touch carry later times, so the
/// caller can leave them out.
pub(crate) async fn approve_with_touch(
    keys: &Arc<dyn SecurityKeys>,
    prompts: &Prompter,
    finger: &mut Finger<'_>,
    request: PromptKind,
    mut live: Option<LivePrompt>,
    credential_ids: Vec<Vec<u8>>,
    approval_ids: Vec<Vec<u8>>,
) -> Result<Approved, IpcError> {
    use pvault_core::rng::SecureRng;
    if credential_ids.is_empty() {
        return Err(IpcError::new(
            ErrorCode::NotFound,
            "no security keys known for this account",
        ));
    }
    let challenge = pvault_core::rng::OsRng
        .array::<32>()
        .map_err(|_| IpcError::new(ErrorCode::Internal, "rng"))?;
    let touch = TouchApproval {
        rp_id: pvault_core::client::RP_ID.to_owned(),
        credential_ids,
        challenge,
        origin: origin().to_owned(),
        approval_ids,
        create_approval_key: true,
    };
    // At most two rounds: without a PIN, then (if the key needs one) with one PIN, one try.
    let mut pin: Option<SecretString> = None;
    let mut first = true;
    loop {
        // What this prompt shows, by revision (a UI's confirmation names a kind).
        let mut sent: Vec<(u32, PromptKind)> = Vec::new();
        let kind = match &mut live {
            Some(l) => {
                l.changes.mark_unchanged();
                let (rev, kind) = (l.render)();
                if !first {
                    // A new prompt (after the PIN) shows the content as it is now.
                    (l.shown)(rev);
                }
                remember_sent(&mut sent, rev, kind.clone());
                kind
            }
            None => {
                remember_sent(&mut sent, 0, request.clone());
                request.clone()
            }
        };
        first = false;
        let (handle, mut answered, mut acks) = prompts.notice_shown(kind, APPROVAL_TIMEOUT)?;
        let spawn = || {
            let mine = for_one(keys);
            let k = mine.clone();
            let t = touch.clone();
            let p = pin
                .as_ref()
                .map(|p| SecretString::from_str_copy(p.expose_secret()));
            let task = tokio::task::spawn_blocking(move || {
                let r = k.approve_with_touch(&t, p.as_ref());
                (r, std::time::Instant::now())
            });
            let abandon = CancelOnDrop(mine, true, Some(task.abort_handle()));
            (task, abandon)
        };
        let (task_now, mut abandon) = spawn();
        let mut task = Some(task_now);
        // The reader starts at the first confirmation that this prompt is on screen.
        let mut on_screen = false;
        // No key plugged in (owner report 2026-11-24): the prompt says "insert your security key"
        // and the key is looked for again every `KEY_POLL` until the round's time runs out; then
        // the round ends like one nobody touched in (the Secret Service asks again, TM-R21 row
        // "approvals wait instead of failing").
        let mut retry: Option<KeyLook> = None;
        let deadline = tokio::time::sleep(APPROVAL_TIMEOUT);
        tokio::pin!(deadline);
        let mut ui_answered = false;
        let r = loop {
            // Biased: a finished touch wins over a confirmation or a change that is ready at the
            // same time (those then never run for this round).
            tokio::select! {
                biased;
                r = async { task.as_mut().expect("guarded").await }, if task.is_some() => {
                    task = None;
                    abandon.finished();
                    match r {
                        Ok((Err(KeyError::NoDevice), _)) => {
                            prompts.set_key_missing(handle.id(), true);
                            retry = Some(look_for_key(keys));
                        }
                        r => break r
                            .map(Won::Key)
                            .map_err(|_| IpcError::new(ErrorCode::Internal, "security key task failed")),
                    }
                }
                present = async { retry.as_mut().expect("guarded").await }, if retry.is_some() => {
                    retry = None;
                    if present {
                        prompts.set_key_missing(handle.id(), false);
                        let (again, its) = spawn();
                        // The one before finished (no key), so this cancels nothing.
                        abandon = its;
                        task = Some(again);
                    } else {
                        retry = Some(look_for_key(keys));
                    }
                }
                a = &mut answered, if !ui_answered => match a {
                    // A click doesn't approve (TM-R40): keep waiting for the touch. The answer closed
                    // the prompt, so no fingerprint counts any more (D114).
                    Ok(PromptAnswer::Approve) => {
                        ui_answered = true;
                        finger.stop();
                    }
                    _ => break Err(cancelled()),
                },
                // After the answer: a Deny that is ready at the same time wins.
                at = finger.matched(prompts, handle.id()) => break Ok(Won::Finger(at)),
                () = &mut deadline => break Err(IpcError::new(ErrorCode::Timeout, "no touch")),
                Ok(()) = changed(&mut live) => {
                    if let Some(l) = &live {
                        let (rev, kind) = (l.render)();
                        prompts.update(handle.id(), kind.clone());
                        remember_sent(&mut sent, rev, kind);
                    }
                }
                Some(k) = acks.recv() => {
                    if let Some(rev) = revision_shown(&sent, &k) {
                        if let Some(l) = &live {
                            (l.shown)(rev);
                        }
                        if !on_screen && !ui_answered {
                            on_screen = true;
                            finger.start();
                        }
                    }
                }
            }
        };
        // The one that lost: the key stops waiting, the reader is released.
        drop(abandon);
        finger.stop();
        drop(handle);
        let (r, returned) = match r? {
            Won::Key(r) => r,
            Won::Finger(at) => {
                if let Some(l) = &live {
                    (l.touched)(tokio::time::Instant::from_std(at));
                }
                return Ok(Approved::Fingerprint);
            }
        };
        match r {
            Ok(outcome) => {
                if let Some(l) = &live {
                    (l.touched)(approved_at(&outcome, returned));
                }
                return Ok(Approved::Touch(outcome, challenge));
            }
            Err(KeyError::PinRequired) if pin.is_none() => {
                pin = Some(if keys.platform_collects_pin() {
                    SecretString::from_str_copy("")
                } else {
                    // The key may have been pulled since: then the PIN prompt shows without the
                    // retry count, and the next round waits for a key with the PIN kept.
                    let k = keys.clone();
                    let left = match tokio::task::spawn_blocking(move || k.pin_retries())
                        .await
                        .map_err(|_| {
                            IpcError::new(ErrorCode::Internal, "security key task failed")
                        })? {
                        Ok(n) => n,
                        Err(KeyError::NoDevice) => None,
                        Err(e) => return Err(key_error(e)),
                    };
                    ask_pin_known(prompts, left, None).await?
                });
            }
            Err(e) => return Err(key_error(e)),
        }
    }
}

#[cfg(test)]
mod cancel_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[derive(Default)]
    struct Counting(AtomicU32);

    impl SecurityKeys for Counting {
        fn register(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &SecretString,
        ) -> Result<serde_json::Value, KeyError> {
            Err(KeyError::Timeout)
        }
        fn assert(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &SecretString,
        ) -> Result<serde_json::Value, KeyError> {
            Err(KeyError::Timeout)
        }
        fn cancel(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// P9B-3: an abandoned key call is cancelled; a finished one is not.
    #[test]
    fn abandoned_calls_are_cancelled() {
        let c = Arc::new(Counting::default());
        let keys: Arc<dyn SecurityKeys> = c.clone();
        drop(CancelOnDrop(keys.clone(), true, None));
        assert_eq!(c.0.load(Ordering::SeqCst), 1);
        let mut g = CancelOnDrop(keys, true, None);
        g.finished();
        drop(g);
        assert_eq!(c.0.load(Ordering::SeqCst), 1);
    }
}
