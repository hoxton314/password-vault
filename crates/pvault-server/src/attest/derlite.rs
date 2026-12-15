//! A minimal DER TLV reader for the attestation extensions whose ASN.1 uses long-form context tags
//! (Android KeyDescription's `[709]`, …), which the `der` derive doesn't model conveniently. Parsing
//! only: definite lengths, minimal encodings, no indefinite form.

/// A tag: class (0 universal, 1 application, 2 context, 3 private), constructed, number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    /// Class bits.
    pub class: u8,
    /// Constructed.
    pub constructed: bool,
    /// Number.
    pub number: u32,
}

impl Tag {
    /// `SEQUENCE`.
    pub const SEQUENCE: Tag = Tag {
        class: 0,
        constructed: true,
        number: 16,
    };
    /// `SET`.
    pub const SET: Tag = Tag {
        class: 0,
        constructed: true,
        number: 17,
    };
    /// `INTEGER`.
    pub const INTEGER: Tag = Tag {
        class: 0,
        constructed: false,
        number: 2,
    };
    /// `OCTET STRING`.
    pub const OCTET_STRING: Tag = Tag {
        class: 0,
        constructed: false,
        number: 4,
    };
    /// `ENUMERATED`.
    pub const ENUMERATED: Tag = Tag {
        class: 0,
        constructed: false,
        number: 10,
    };
    /// `BOOLEAN`.
    pub const BOOLEAN: Tag = Tag {
        class: 0,
        constructed: false,
        number: 1,
    };
    /// `NULL`.
    pub const NULL: Tag = Tag {
        class: 0,
        constructed: false,
        number: 5,
    };

    /// `[n] EXPLICIT` (context, constructed).
    pub const fn ctx(number: u32) -> Tag {
        Tag {
            class: 2,
            constructed: true,
            number,
        }
    }
}

/// Malformed DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerError;

/// A cursor over DER bytes.
#[derive(Debug, Clone, Copy)]
pub struct Der<'a> {
    b: &'a [u8],
}

impl<'a> Der<'a> {
    /// Reads `b`.
    pub fn new(b: &'a [u8]) -> Self {
        Self { b }
    }

    /// No bytes left.
    pub fn is_empty(&self) -> bool {
        self.b.is_empty()
    }

    /// The next TLV: tag and contents.
    pub fn next_tlv(&mut self) -> Result<(Tag, &'a [u8]), DerError> {
        let b = self.b;
        let first = *b.first().ok_or(DerError)?;
        let class = first >> 6;
        let constructed = first & 0x20 != 0;
        let mut i = 1;
        let mut number = u32::from(first & 0x1f);
        if number == 0x1f {
            number = 0;
            loop {
                let c = *b.get(i).ok_or(DerError)?;
                i += 1;
                if number > (u32::MAX >> 7) {
                    return Err(DerError);
                }
                number = (number << 7) | u32::from(c & 0x7f);
                if c & 0x80 == 0 {
                    break;
                }
            }
            if number < 0x1f {
                return Err(DerError);
            }
        }
        let l0 = *b.get(i).ok_or(DerError)?;
        i += 1;
        let len = if l0 & 0x80 == 0 {
            usize::from(l0)
        } else {
            let n = usize::from(l0 & 0x7f);
            if n == 0 || n > 4 {
                return Err(DerError);
            }
            let mut len = 0usize;
            for _ in 0..n {
                len = (len << 8) | usize::from(*b.get(i).ok_or(DerError)?);
                i += 1;
            }
            if len < 0x80 {
                return Err(DerError);
            }
            len
        };
        let end = i.checked_add(len).ok_or(DerError)?;
        let contents = b.get(i..end).ok_or(DerError)?;
        self.b = &b[end..];
        Ok((
            Tag {
                class,
                constructed,
                number,
            },
            contents,
        ))
    }

    /// The next TLV, which must have tag `t`.
    pub fn expect(&mut self, t: Tag) -> Result<&'a [u8], DerError> {
        let (tag, c) = self.next_tlv()?;
        if tag == t { Ok(c) } else { Err(DerError) }
    }
}

/// A non-negative `INTEGER` that fits `u64`.
pub fn uint(contents: &[u8]) -> Result<u64, DerError> {
    if contents.is_empty() || contents.len() > 9 || contents[0] & 0x80 != 0 {
        return Err(DerError);
    }
    let c = if contents.len() > 1 && contents[0] == 0 {
        &contents[1..]
    } else {
        contents
    };
    if c.len() > 8 {
        return Err(DerError);
    }
    Ok(c.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_form_tags_and_lengths() {
        // [709] EXPLICIT { OCTET STRING "ab" }: BF 85 45 04 04 02 61 62
        let b = [0xBF, 0x85, 0x45, 0x04, 0x04, 0x02, 0x61, 0x62];
        let mut d = Der::new(&b);
        let inner = d.expect(Tag::ctx(709)).unwrap();
        assert!(d.is_empty());
        assert_eq!(Der::new(inner).expect(Tag::OCTET_STRING).unwrap(), b"ab");
        assert_eq!(uint(&[0x00, 0x80]).unwrap(), 128);
        assert!(uint(&[0x80]).is_err());
        // Non-minimal long length refused.
        assert!(Der::new(&[0x04, 0x81, 0x01, 0x00]).next_tlv().is_err());
    }
}
