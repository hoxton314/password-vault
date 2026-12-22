//! D114, `docs/spec/fingerprint.md`: when a fingerprint counts beside a key touch or the PIN
//! ([`DaemonBackend::finger`], §1), and following the reader while a prompt is open ([`Finger`]).
//! The reader itself is the seam [`FingerprintReader`] (Linux: `crate::fprintd`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use pvault_core::policy::{AccountPolicy, Approval, COMPILED, CompiledPolicy};
use pvault_native::ipc::FingerprintState;
use tokio::sync::mpsc::UnboundedReceiver;

use super::seams::{FingerprintEvent, FingerprintReader};
use super::vault::Vault;
use super::{DaemonBackend, DaemonTransport};
use crate::daemon::Prompter;
use crate::live_policy::LivePolicy;

/// Fingers that didn't match before the reader is off (§4).
const MAX_FAILED: u8 = 3;
/// How long a prompt is on screen before the reader starts, as long as the prompt overlay ignores
/// keys (`INPUT_GUARD_MS`): a finger still on the reader from the prompt before, or on its way when
/// this one appeared, isn't an answer to it.
const SETTLE: std::time::Duration = std::time::Duration::from_millis(600);

/// The answer to "does a fingerprint count now?": the reader if so.
type Asked<'a> = Pin<Box<dyn Future<Output = Option<Arc<dyn FingerprintReader>>> + Send + 'a>>;
type Gate<'a> = Box<dyn Fn() -> Asked<'a> + Send + Sync + 'a>;

/// The fingerprint side of one approval or verification, over the prompts it shows one after the
/// other. [`start`](Self::start) it when a prompt is on screen, wait for [`matched`](Self::matched)
/// beside whatever else ends the prompt, and [`stop`](Self::stop) it (or drop it) with the prompt.
pub(crate) struct Finger<'a> {
    gate: Option<Gate<'a>>,
    /// Fingers that didn't match so far. Kept over the prompts of this approval or verification,
    /// so asking again (a wrong PIN) doesn't give more tries.
    failed: u8,
    now: Now<'a>,
}

enum Now<'a> {
    /// No fingerprint on this prompt (any more).
    Off,
    /// Asking the gate.
    Asking(Asked<'a>),
    /// The reader runs.
    Reading(UnboundedReceiver<FingerprintEvent>),
}

impl<'a> Finger<'a> {
    /// No fingerprint counts.
    pub(crate) fn none() -> Self {
        Self {
            gate: None,
            failed: 0,
            now: Now::Off,
        }
    }

    /// `gate` is asked anew for every prompt, while the prompt is open: it delays nothing.
    pub(crate) fn when(gate: impl Fn() -> Asked<'a> + Send + Sync + 'a) -> Self {
        Self {
            gate: Some(Box::new(gate)),
            ..Self::none()
        }
    }

    /// A prompt that a match may answer is **on screen** (a UI said so).
    pub(crate) fn start(&mut self) {
        self.now = match &self.gate {
            Some(gate) if self.failed < MAX_FAILED => {
                let asked = gate();
                Now::Asking(Box::pin(async move {
                    tokio::time::sleep(SETTLE).await;
                    asked.await
                }))
            }
            _ => Now::Off,
        };
    }

    /// The prompt is over: the reader is released.
    pub(crate) fn stop(&mut self) {
        self.now = Now::Off;
    }

    /// Waits for a match, and shows on the prompt `prompt_id` what the reader says meanwhile. Never
    /// returns when no fingerprint counts here or the reader is of no use (any more). Cancel-safe:
    /// call it again to go on.
    pub(crate) async fn matched(&mut self, prompts: &Prompter, prompt_id: u64) -> Instant {
        loop {
            let event = match &mut self.now {
                Now::Off => std::future::pending().await,
                Now::Asking(asked) => {
                    self.now = match asked.await {
                        Some(reader) => Now::Reading(reader.start()),
                        None => Now::Off,
                    };
                    continue;
                }
                Now::Reading(events) => events.recv().await,
            };
            let state = match event {
                Some(FingerprintEvent::Match(at)) => {
                    self.stop();
                    return at;
                }
                Some(FingerprintEvent::Ready) => Some(FingerprintState::Ready),
                Some(FingerprintEvent::ScanAgain) => Some(FingerprintState::ScanAgain),
                Some(FingerprintEvent::NoMatch) => {
                    self.failed += 1;
                    if self.failed < MAX_FAILED {
                        Some(FingerprintState::NoMatch)
                    } else {
                        self.stop();
                        Some(FingerprintState::Failed)
                    }
                }
                None => {
                    self.stop();
                    None
                }
            };
            prompts.set_fingerprint(prompt_id, state);
        }
    }
}

/// Condition 2 of §1: the effective install-policy option 11. The server has no value for it.
fn policy_allows(compiled: &CompiledPolicy, record: Option<&AccountPolicy>) -> bool {
    LivePolicy::from_sources(compiled, record, None, None).approval == Approval::TouchOrBiometric
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// The fingerprint side of an approval, or of a passkey's user verification.
    pub(crate) fn finger<'a>(&'a self, vault: &'a Vault<T>) -> Finger<'a> {
        // Without a reader, or in a build that never takes one, nothing is asked at all.
        if self.fingerprint.get().is_none() || !policy_allows(&COMPILED, None) {
            return Finger::none();
        }
        Finger::when(move || Box::pin(self.fingerprint_for(vault)))
    }

    /// Conditions 1 and 2 of §1 now, and the reader if they hold (condition 3 is the reader's).
    /// Anything that can't be read says no.
    async fn fingerprint_for(&self, vault: &Vault<T>) -> Option<Arc<dyn FingerprintReader>> {
        let reader = self.fingerprint.get()?;
        let record = vault.client().await.remembered_account_policy().ok()?;
        let counts = policy_allows(&COMPILED, record.as_ref())
            && !vault.credential_ids().await.ok()?.is_empty()
            && !self.keyless_now(vault).await;
        counts.then(|| reader.clone())
    }
}

/// A reader for tests: each verification is a sender the test speaks through.
#[cfg(test)]
#[derive(Default)]
struct FakeReader(std::sync::Mutex<Vec<tokio::sync::mpsc::UnboundedSender<FingerprintEvent>>>);

#[cfg(test)]
impl FingerprintReader for FakeReader {
    fn start(&self) -> UnboundedReceiver<FingerprintEvent> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.0.lock().unwrap().push(tx);
        rx
    }
}

#[cfg(test)]
mod tests;
