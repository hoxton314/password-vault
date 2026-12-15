//! TPM 2.0 structures the server reads (TPM 2.0 Library Part 2, "Structures", big-endian
//! marshalling): `TPMT_PUBLIC` (RSA and ECC), `TPMS_ATTEST` of a `TPM2_Certify`, `TPMT_SIGNATURE`.
//! Parsing is strict: every length is checked, trailing bytes are refused.

use sha2::{Digest, Sha256, Sha384};

/// `TPM_ALG_RSA`.
pub const ALG_RSA: u16 = 0x0001;
/// `TPM_ALG_SHA256`.
pub const ALG_SHA256: u16 = 0x000B;
/// `TPM_ALG_SHA384`.
pub const ALG_SHA384: u16 = 0x000C;
/// `TPM_ALG_NULL`.
pub const ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_RSASSA`.
pub const ALG_RSASSA: u16 = 0x0014;
/// `TPM_ALG_RSAPSS`.
pub const ALG_RSAPSS: u16 = 0x0016;
/// `TPM_ALG_ECDSA`.
pub const ALG_ECDSA: u16 = 0x0018;
/// `TPM_ALG_ECC`.
pub const ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_AES`.
pub const ALG_AES: u16 = 0x0006;
/// `TPM_ALG_CFB`.
pub const ALG_CFB: u16 = 0x0043;
/// `TPM_ECC_NIST_P256`.
pub const ECC_NIST_P256: u16 = 0x0003;
/// `TPM_GENERATED_VALUE`.
pub const TPM_GENERATED: u32 = 0xff54_4347;
/// `TPM_ST_ATTEST_CERTIFY`.
pub const ST_ATTEST_CERTIFY: u16 = 0x8017;

/// `TPMA_OBJECT` bits (Part 2 §8.3).
pub mod attr {
    /// `fixedTPM`.
    pub const FIXED_TPM: u32 = 1 << 1;
    /// `fixedParent`.
    pub const FIXED_PARENT: u32 = 1 << 4;
    /// `sensitiveDataOrigin`.
    pub const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    /// `userWithAuth`.
    pub const USER_WITH_AUTH: u32 = 1 << 6;
    /// `adminWithPolicy`.
    pub const ADMIN_WITH_POLICY: u32 = 1 << 7;
    /// `restricted`.
    pub const RESTRICTED: u32 = 1 << 16;
    /// `decrypt`.
    pub const DECRYPT: u32 = 1 << 17;
    /// `sign` / `encrypt`.
    pub const SIGN: u32 = 1 << 18;
}

/// A structure that doesn't parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireError;

/// A big-endian reader over a byte slice.
pub struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reads from `b`.
    pub fn new(b: &'a [u8]) -> Self {
        Self { b }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.b.len() < n {
            return Err(WireError);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }

    /// `UINT8`.
    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    /// `UINT16`.
    pub fn u16(&mut self) -> Result<u16, WireError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    /// `UINT32`.
    pub fn u32(&mut self) -> Result<u32, WireError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// `UINT64`.
    pub fn u64(&mut self) -> Result<u64, WireError> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }

    /// A `TPM2B_*`: `UINT16` size, then that many bytes.
    pub fn tpm2b(&mut self) -> Result<&'a [u8], WireError> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    /// Refuses trailing bytes.
    pub fn end(&self) -> Result<(), WireError> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(WireError)
        }
    }
}

/// `TPMT_SYM_DEF_OBJECT` (only AES-CFB, or NULL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymDef {
    /// AES key bits (128 / 256); 0 for NULL.
    pub aes_bits: u16,
}

/// The type-specific part of a `TPMT_PUBLIC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyParams {
    /// RSA: modulus and exponent (0 in the structure = 65537).
    Rsa {
        /// `keyBits`.
        bits: u16,
        /// `exponent` as stored (0 = default).
        exponent: u32,
        /// `unique.rsa`.
        modulus: Vec<u8>,
    },
    /// ECC: curve and point.
    Ecc {
        /// `curveID`.
        curve: u16,
        /// `unique.ecc.x`.
        x: Vec<u8>,
        /// `unique.ecc.y`.
        y: Vec<u8>,
    },
}

/// A parsed `TPMT_PUBLIC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    /// `type`.
    pub alg: u16,
    /// `nameAlg`.
    pub name_alg: u16,
    /// `objectAttributes`.
    pub attributes: u32,
    /// `authPolicy` (empty = no policy). An EK has one; an AK and a certified key must not
    /// (`tpm::check_ak`, `tpm::check_certified`).
    pub auth_policy: Vec<u8>,
    /// `parameters.*.symmetric` (storage keys like the EK; NULL for signing keys).
    pub symmetric: SymDef,
    /// `parameters.*.scheme` algorithm.
    pub scheme: u16,
    /// `parameters.*.scheme` hash, when the scheme has one.
    pub scheme_hash: Option<u16>,
    /// The key.
    pub key: KeyParams,
}

fn sym_def(r: &mut Reader<'_>) -> Result<SymDef, WireError> {
    match r.u16()? {
        ALG_NULL => Ok(SymDef { aes_bits: 0 }),
        ALG_AES => {
            let bits = r.u16()?;
            if r.u16()? != ALG_CFB || !(bits == 128 || bits == 256) {
                return Err(WireError);
            }
            Ok(SymDef { aes_bits: bits })
        }
        _ => Err(WireError),
    }
}

fn scheme(r: &mut Reader<'_>) -> Result<(u16, Option<u16>), WireError> {
    let s = r.u16()?;
    if s == ALG_NULL {
        Ok((s, None))
    } else {
        Ok((s, Some(r.u16()?)))
    }
}

/// Parses a `TPMT_PUBLIC` (the whole byte string must be the structure).
pub fn parse_public(b: &[u8]) -> Result<Public, WireError> {
    let mut r = Reader::new(b);
    let alg = r.u16()?;
    let name_alg = r.u16()?;
    let attributes = r.u32()?;
    let auth_policy = r.tpm2b()?.to_vec();
    let p = match alg {
        ALG_RSA => {
            let symmetric = sym_def(&mut r)?;
            let (scheme, scheme_hash) = scheme(&mut r)?;
            let bits = r.u16()?;
            let exponent = r.u32()?;
            let modulus = r.tpm2b()?.to_vec();
            if usize::from(bits) != modulus.len() * 8
                || !(bits == 2048 || bits == 3072 || bits == 4096)
            {
                return Err(WireError);
            }
            Public {
                alg,
                name_alg,
                attributes,
                auth_policy,
                symmetric,
                scheme,
                scheme_hash,
                key: KeyParams::Rsa {
                    bits,
                    exponent,
                    modulus,
                },
            }
        }
        ALG_ECC => {
            let symmetric = sym_def(&mut r)?;
            let (scheme, scheme_hash) = scheme(&mut r)?;
            let curve = r.u16()?;
            let (kdf, _) = self::scheme(&mut r)?;
            if kdf != ALG_NULL {
                return Err(WireError);
            }
            let x = r.tpm2b()?.to_vec();
            let y = r.tpm2b()?.to_vec();
            Public {
                alg,
                name_alg,
                attributes,
                auth_policy,
                symmetric,
                scheme,
                scheme_hash,
                key: KeyParams::Ecc { curve, x, y },
            }
        }
        _ => return Err(WireError),
    };
    r.end()?;
    Ok(p)
}

/// `H(data)` with the TPM hash algorithm `alg` (SHA-256 / SHA-384).
pub fn hash(alg: u16, data: &[u8]) -> Result<Vec<u8>, WireError> {
    match alg {
        ALG_SHA256 => Ok(Sha256::digest(data).to_vec()),
        ALG_SHA384 => Ok(Sha384::digest(data).to_vec()),
        _ => Err(WireError),
    }
}

/// The digest size of `alg`.
pub fn digest_len(alg: u16) -> Result<usize, WireError> {
    match alg {
        ALG_SHA256 => Ok(32),
        ALG_SHA384 => Ok(48),
        _ => Err(WireError),
    }
}

/// An object's Name: `nameAlg ‖ H_nameAlg(TPMT_PUBLIC)` (Part 1 §16).
pub fn name(public_area: &[u8]) -> Result<Vec<u8>, WireError> {
    let p = parse_public(public_area)?;
    let mut n = p.name_alg.to_be_bytes().to_vec();
    n.extend(hash(p.name_alg, public_area)?);
    Ok(n)
}

/// A parsed `TPMS_ATTEST` of type `TPM_ST_ATTEST_CERTIFY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifyInfo {
    /// `extraData` (the `qualifyingData` the caller passed).
    pub extra_data: Vec<u8>,
    /// `attested.certify.name`: the certified object's Name.
    pub name: Vec<u8>,
}

/// Parses `TPMS_ATTEST`: magic `TPM_GENERATED_VALUE`, type certify (else an error).
pub fn parse_certify(b: &[u8]) -> Result<CertifyInfo, WireError> {
    let mut r = Reader::new(b);
    if r.u32()? != TPM_GENERATED || r.u16()? != ST_ATTEST_CERTIFY {
        return Err(WireError);
    }
    let _qualified_signer = r.tpm2b()?;
    let extra_data = r.tpm2b()?.to_vec();
    let _clock = r.u64()?;
    let _reset = r.u32()?;
    let _restart = r.u32()?;
    let _safe = r.u8()?;
    let _firmware = r.u64()?;
    let name = r.tpm2b()?.to_vec();
    let _qualified_name = r.tpm2b()?;
    r.end()?;
    Ok(CertifyInfo { extra_data, name })
}

/// A parsed `TPMT_SIGNATURE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// `TPM_ALG_ECDSA`: hash, r, s.
    Ecdsa {
        /// `hash`.
        hash: u16,
        /// `signatureR`.
        r: Vec<u8>,
        /// `signatureS`.
        s: Vec<u8>,
    },
    /// `TPM_ALG_RSASSA` (PKCS#1 v1.5): hash, signature.
    RsaSsa {
        /// `hash`.
        hash: u16,
        /// `sig`.
        sig: Vec<u8>,
    },
}

/// Parses a `TPMT_SIGNATURE` (ECDSA or RSASSA).
pub fn parse_signature(b: &[u8]) -> Result<Signature, WireError> {
    let mut r = Reader::new(b);
    let alg = r.u16()?;
    let hash = r.u16()?;
    let s = match alg {
        ALG_ECDSA => Signature::Ecdsa {
            hash,
            r: r.tpm2b()?.to_vec(),
            s: r.tpm2b()?.to_vec(),
        },
        ALG_RSASSA => Signature::RsaSsa {
            hash,
            sig: r.tpm2b()?.to_vec(),
        },
        _ => return Err(WireError),
    };
    r.end()?;
    Ok(s)
}
