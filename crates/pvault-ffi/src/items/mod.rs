//! Items between core's model and the records the apps see: [`model`] is the Linux daemon's
//! mapping (same field ids and draft rules on every platform), [`crate::types`] the UniFFI shapes.

pub(crate) mod model;

/// The two error helpers the copied [`model`] uses.
mod errors {
    use pvault_native::ipc::{ErrorCode, IpcError};

    pub(crate) fn bad(message: impl Into<String>) -> IpcError {
        IpcError::new(ErrorCode::BadRequest, message)
    }

    pub(crate) fn internal(message: impl Into<String>) -> IpcError {
        IpcError::new(ErrorCode::Internal, message)
    }
}
