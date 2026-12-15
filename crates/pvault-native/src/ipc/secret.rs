//! [`SecretField`]: a secret inside an IPC message.

use std::fmt;

use pvault_core::secret::{SecretBytes, SecretString};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Secret bytes in a frame (a master password, a PIN, a revealed password, a recovery kit). CBOR byte
/// string on the wire; wiped on drop; `Debug` prints only the length. Text secrets are UTF-8.
pub struct SecretField(SecretBytes);

impl SecretField {
    /// Copies `s` (the caller still owns and should wipe its copy).
    pub fn from_str_copy(s: &str) -> Self {
        Self(SecretBytes::from_slice(s.as_bytes()))
    }

    /// Takes a core secret string.
    pub fn from_secret_string(s: &SecretString) -> Self {
        Self::from_str_copy(s.expose_secret())
    }

    /// Takes core secret bytes.
    pub fn from_secret_bytes(b: SecretBytes) -> Self {
        Self(b)
    }

    /// Copies a byte slice.
    pub fn from_slice(b: &[u8]) -> Self {
        Self(SecretBytes::from_slice(b))
    }

    /// The bytes.
    pub fn expose(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// The bytes as UTF-8 text, if they are.
    pub fn expose_str(&self) -> Option<&str> {
        std::str::from_utf8(self.expose()).ok()
    }

    /// Converts into a core secret string (`None` if not UTF-8; the bytes are wiped either way).
    pub fn into_secret_string(self) -> Option<SecretString> {
        SecretString::from_utf8(self.0).ok()
    }

    /// Converts into core secret bytes.
    pub fn into_secret_bytes(self) -> SecretBytes {
        self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretField([REDACTED; {}])", self.len())
    }
}

impl Serialize for SecretField {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.expose())
    }
}

struct SecretVisitor;

impl<'de> Visitor<'de> for SecretVisitor {
    type Value = SecretField;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a byte string")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<SecretField, E> {
        Ok(SecretField::from_slice(v))
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<SecretField, E> {
        Ok(SecretField(SecretBytes::from_vec(v)))
    }
}

impl<'de> Deserialize<'de> for SecretField {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_bytes(SecretVisitor)
    }
}
