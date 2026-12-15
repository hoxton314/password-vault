//! 16-byte ids (crypto.md §1.1, data-model.md §1.3).
//!
//! Client-generated ids are UUIDv4 from the core RNG. Ids read from the wire are accepted as any 16
//! bytes (the pre-login decoy `account_id` is an HMAC output, crypto.md §2.4), so only
//! [`random`](AccountId::random) sets the version bits. Ids are not secret: `Debug` and `Display` show
//! them as base64url, the wire form.

use core::fmt;

use crate::rng::{RngError, SecureRng};

/// Anything that encodes as a 16 B id; lets [`Encoder::id`](super::Encoder::id) take every id type.
pub trait IdBytes {
    /// The 16 raw bytes.
    fn id_bytes(&self) -> &[u8; 16];
}

impl IdBytes for [u8; 16] {
    fn id_bytes(&self) -> &[u8; 16] {
        self
    }
}

/// Defines a 16-byte id newtype with the shared behaviour, so every id type in the crate (these, the
/// model's custom-field and attempt ids, step-up session ids) behaves the same. Usable anywhere in the
/// crate: every path it names is public (`$crate::encoding::…`).
macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Wraps 16 raw bytes (any value is accepted).
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// The 16 raw bytes.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// A fresh UUIDv4 (RFC 9562 §5.4) from the core RNG.
            pub fn random<R: $crate::rng::SecureRng + ?Sized>(
                rng: &mut R,
            ) -> ::core::result::Result<Self, $crate::rng::RngError> {
                $crate::encoding::random_uuid_v4(rng).map(Self)
            }

            /// Parses the wire form: base64url without padding (22 characters).
            pub fn from_b64url(s: &str) -> ::core::result::Result<Self, $crate::encoding::EncodingError> {
                $crate::encoding::decode_b64url_array::<16>(s).map(Self)
            }

            /// The wire form: base64url without padding.
            pub fn to_b64url(&self) -> ::std::string::String {
                $crate::encoding::encode_b64url(&self.0)
            }
        }

        impl $crate::encoding::IdBytes for $name {
            fn id_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl ::core::convert::From<[u8; 16]> for $name {
            fn from(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }
        }

        impl ::core::convert::From<$name> for [u8; 16] {
            fn from(id: $name) -> [u8; 16] {
                id.0
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.to_b64url())
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(&self.to_b64url())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> ::core::result::Result<S::Ok, S::Error> {
                $crate::encoding::serialize_id(&self.0, s)
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> ::core::result::Result<Self, D::Error> {
                $crate::encoding::deserialize_id(d).map(Self)
            }
        }
    };
}
pub(crate) use define_id;

define_id!(
    /// `account_id`.
    AccountId
);
define_id!(
    /// `vault_id`.
    VaultId
);
define_id!(
    /// `item_id`.
    ItemId
);
define_id!(
    /// `device_id`.
    DeviceId
);
define_id!(
    /// `attachment_id`.
    AttachmentId
);
define_id!(
    /// `recovery_id`.
    RecoveryId
);
define_id!(
    /// `approval_id` (keyless device approval, crypto.md §26.4, api.md §19.3).
    ApprovalId
);
define_id!(
    /// `action_id` (keyless delayed action, crypto.md §26.3, api.md §19.2).
    ActionId
);

#[doc(hidden)]
pub fn random_uuid_v4<R: SecureRng + ?Sized>(rng: &mut R) -> Result<[u8; 16], RngError> {
    let bytes: [u8; 16] = rng.array()?;
    Ok(uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .into_bytes())
}

/// Serde: bytes in binary formats (CBOR `bstr`), base64url text in human-readable ones (JSON).
#[doc(hidden)]
pub fn serialize_id<S: serde::Serializer>(bytes: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        s.serialize_str(&super::encode_b64url(bytes))
    } else {
        s.serialize_bytes(bytes)
    }
}

#[doc(hidden)]
pub fn deserialize_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
    struct V;
    impl serde::de::Visitor<'_> for V {
        type Value = [u8; 16];
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a 16-byte id (bytes, or base64url text)")
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<[u8; 16], E> {
            <[u8; 16]>::try_from(v).map_err(|_| E::invalid_length(v.len(), &self))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<[u8; 16], E> {
            super::decode_b64url_array::<16>(v)
                .map_err(|_| E::invalid_value(serde::de::Unexpected::Str(v), &self))
        }
    }
    if d.is_human_readable() {
        d.deserialize_str(V)
    } else {
        d.deserialize_bytes(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::FixedRng;

    #[test]
    fn random_sets_uuid_v4_bits_only() {
        let mut rng = FixedRng::new([vec![0xff; 16]]);
        let id = VaultId::random(&mut rng).unwrap();
        let b = id.as_bytes();
        assert_eq!(b[6] >> 4, 4, "version 4");
        assert_eq!(b[8] >> 6, 0b10, "RFC 9562 variant");
        assert_eq!(b[6] & 0x0f, 0x0f);
        assert_eq!(b[8] & 0x3f, 0x3f);
        assert!(rng.is_exhausted());

        let mut rng = FixedRng::new([vec![0x00; 16]]);
        let id = ItemId::random(&mut rng).unwrap();
        assert_eq!(id.as_bytes()[6], 0x40);
        assert_eq!(id.as_bytes()[8], 0x80);
    }

    #[test]
    fn wire_form_is_22_char_base64url() {
        let id = AccountId::from_bytes([0xfb; 16]);
        let s = id.to_b64url();
        assert_eq!(s.len(), 22);
        assert!(!s.contains(['+', '/', '=']));
        assert_eq!(AccountId::from_b64url(&s).unwrap(), id);
        assert_eq!(format!("{id}"), s);
        assert_eq!(format!("{id:?}"), format!("AccountId({s})"));
        assert!(AccountId::from_b64url("AAAA").is_err());
    }

    #[test]
    fn serde_bytes_in_cbor_text_in_json() {
        let id = DeviceId::from_bytes(*b"0123456789abcdef");
        let mut cbor = Vec::new();
        ciborium::into_writer(&id, &mut cbor).unwrap();
        assert_eq!(cbor[0], 0x50, "CBOR bstr of length 16");
        assert_eq!(&cbor[1..], id.as_bytes());
        let back: DeviceId = ciborium::from_reader(&cbor[..]).unwrap();
        assert_eq!(back, id);

        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{}\"", id.to_b64url()));
        let back: DeviceId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);

        assert!(serde_json::from_str::<DeviceId>("\"AAAA\"").is_err());
        let mut short = Vec::new();
        ciborium::into_writer(&ciborium::Value::Bytes(vec![1; 15]), &mut short).unwrap();
        assert!(ciborium::from_reader::<DeviceId, _>(&short[..]).is_err());
    }

    #[test]
    fn ordering_is_bytewise() {
        let a = VaultId::from_bytes([0; 16]);
        let mut b = [0; 16];
        b[15] = 1;
        assert!(a < VaultId::from_bytes(b));
    }
}
