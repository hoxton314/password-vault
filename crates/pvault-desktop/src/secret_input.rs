//! [`SecretInput`]: text the user types that is a secret (master password, PIN, setup token,
//! recovery kit).
//!
//! iced's `text_input` hands each edit over as a `String`, so the value passes through iced's own
//! buffers (and its text layout cache) too; we can't wipe those. What we own is wiped: the state
//! keeps the value in a `Zeroizing<String>`, messages carry this type (never a bare `String`), and
//! `Debug` never prints it. A screen drops its inputs (and so wipes them) when the user leaves it or
//! the vault locks.

use std::fmt;
use std::sync::Arc;

use pvault_native::ipc::SecretField;
use zeroize::Zeroizing;

/// A typed secret. Cheap to clone (shared), wiped when the last clone drops.
#[derive(Clone, Default)]
pub struct SecretInput(Arc<Zeroizing<String>>);

impl SecretInput {
    /// Takes the text from an `on_input` callback.
    pub fn new(s: String) -> Self {
        Self(Arc::new(Zeroizing::new(s)))
    }

    /// The text, for the input widget and local checks only.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A copy for an IPC request.
    pub fn to_field(&self) -> SecretField {
        SecretField::from_str_copy(self.expose())
    }

    /// A copy as a core secret string (for the local strength estimate).
    pub fn to_core(&self) -> pvault_core::secret::SecretString {
        pvault_core::secret::SecretString::from_str_copy(self.expose())
    }

    /// Equal to `other` (confirm fields).
    pub fn same_as(&self, other: &Self) -> bool {
        self.expose() == other.expose()
    }
}

impl fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretInput([REDACTED; {}])", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_the_value() {
        let s = SecretInput::new("hunter2-synthetic".into());
        let d = format!("{s:?}");
        assert!(!d.contains("hunter2"));
        assert_eq!(s.to_field().expose(), b"hunter2-synthetic");
    }
}
