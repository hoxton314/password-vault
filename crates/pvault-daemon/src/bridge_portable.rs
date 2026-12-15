//! The daemon-wide D46 approval gate on platforms without the Secret Service and ssh-agent
//! bridges (Windows, Phase 9). Same type and function as `bridge.rs` on Linux, so `daemon.rs`
//! calls `crate::bridge::approval_gate()` unchanged.
// A copy of bridge.rs's `ApprovalGate` (a dozen lines), not a move: bridge.rs is being edited by the
// Linux UI session tonight. Fold the two into one module when both land.

/// One D46 approval at a time, daemon-wide (P3B-8): one prompt, one security-key request, so the
/// touch the owner gives answers the request the prompt shows. Fair (FIFO).
pub struct ApprovalGate(tokio::sync::Mutex<()>);

impl ApprovalGate {
    /// A new gate.
    pub const fn new() -> Self {
        Self(tokio::sync::Mutex::const_new(()))
    }

    /// Waits for the turn; the approval runs while the guard lives.
    pub async fn enter(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.lock().await
    }
}

impl Default for ApprovalGate {
    fn default() -> Self {
        Self::new()
    }
}

/// The daemon's gate (one daemon per process).
pub fn approval_gate() -> &'static ApprovalGate {
    static GATE: ApprovalGate = ApprovalGate::new();
    &GATE
}
