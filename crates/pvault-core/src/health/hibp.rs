//! HIBP k-anonymity, client side (api.md §7.1, D21, TM-R28, CR-9).
//!
//! ```text
//! H          = upper-case hex of SHA-1(UTF-8 password)          (40 chars)
//! prefix     = H[0..5], suffix = H[5..40]
//! decoy_i(P) = first 5 hex of HMAC-SHA256(hibp_decoy_key, "pvault/v1/hibp-decoy"\0 ‖ P ‖ u8 i), i = 1..3
//! pool_j     = first 5 hex of HMAC-SHA256(hibp_decoy_key, "pvault/v1/hibp-decoy"\0 ‖ "pool" ‖ u16 j), j = 0..63
//! ```
//!
//! `P` is the 5 ASCII characters of the prefix; integers are big-endian (crypto §1.1); "first 5 hex"
//! is the first 5 characters of the MAC's upper-case hex encoding (2½ bytes). P and `"pool"` are fixed
//! width, so they carry no length prefix.
//!
//! **Batches** ([`plan_batches`]): every real prefix travels with its 3 companions, always the same
//! ones (its **group**). The groups are put in a random order with the core RNG, drawn anew for every
//! check, then a batch is filled with whole groups in that order up to [`MAX_PREFIXES_PER_REQUEST`],
//! padded to the next multiple of [`BATCH_QUANTUM`] with pool members taken in order (`pool_0`,
//! `pool_1`, …, skipping any already in the batch), and shuffled. So which groups share a batch
//! changes from check to check, and a batch's real prefixes are spread over the whole prefix space
//! like its decoys (packing them in sorted order would cluster each batch's real prefixes in a narrow
//! range, which the server could use to strip the decoys; Phase 6 review). A group never splits, so
//! intersecting runs still can't separate a real prefix from its companions or from the pool. A
//! batch never contains an item id. A rotation candidate gets its own batch of 16 ([`CandidateCheck`]).
//!
//! **Memory**: the real prefixes are 20 bits of each password's SHA-1. [`HibpPrefix`] is `Copy`; the
//! working sets of [`plan_batches`] and the batches held by [`HibpCheck`] / [`CandidateCheck`] are
//! zeroized when dropped. Copies the caller makes (`batches().to_vec()`, the request body, the
//! [`HibpRanges`] keys) are not: those prefixes are on the wire anyway.
//!
//! **Results** ([`BreachResults`]) live in RAM only (D3), keyed by item id with the SHA-1 of the
//! password that was checked (zeroized on drop), so a result for a password that has since changed
//! is never reported: [`BreachResults::count_for`] compares against the current password.

use std::collections::BTreeMap;

use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{Encoder, ItemId, tags};
use crate::generator::uniform_index;
use crate::model::Ms;
use crate::rng::{RngError, SecureRng};
use crate::secret::{SecretKey, SecretString};

/// Characters in a range prefix.
pub const PREFIX_LEN: usize = 5;
/// Characters in a range suffix (40 − 5).
pub const SUFFIX_LEN: usize = 35;
/// Companions per real prefix (`k = 3`).
pub const DECOYS_PER_PREFIX: u8 = 3;
/// Members of the padding pool (`j = 0..63`).
pub const POOL_SIZE: u16 = 64;
/// Batches are padded to a multiple of this.
pub const BATCH_QUANTUM: usize = 16;
/// Most prefixes per `POST /v1/hibp/ranges` (api.md §7.1).
pub const MAX_PREFIXES_PER_REQUEST: usize = 64;

/// The proxy's answer: prefix → upstream range body (api.md §7.1 `ranges`).
pub type HibpRanges = BTreeMap<HibpPrefix, String>;

/// Errors of range parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HibpError {
    /// A range body line isn't `SUFFIX:COUNT` (35 hex characters, a colon, a decimal count).
    #[error("malformed HIBP range body")]
    MalformedRange,
}

impl HibpError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedRange => "malformed_range",
        }
    }
}

// --- prefixes and hashes ---------------------------------------------------------------------------

/// A range prefix: exactly 5 upper-case hex characters (api.md §7.1). `Debug` doesn't show it (a real
/// prefix is 20 bits of a password hash, never logged).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HibpPrefix([u8; PREFIX_LEN]);

impl HibpPrefix {
    /// Parses 5 upper-case hex characters (`0-9A-F`), as the server requires; anything else is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != PREFIX_LEN || !b.iter().all(|c| is_upper_hex(*c)) {
            return None;
        }
        let mut out = [0u8; PREFIX_LEN];
        out.copy_from_slice(b);
        Some(Self(out))
    }

    /// The prefix as sent on the wire.
    pub fn as_str(&self) -> &str {
        // Only ever built from upper-case hex ASCII.
        core::str::from_utf8(&self.0).unwrap_or_else(|_| unreachable!("prefix is ASCII hex"))
    }

    /// The 5 ASCII bytes.
    pub fn as_bytes(&self) -> &[u8; PREFIX_LEN] {
        &self.0
    }

    /// The first 5 upper-case hex characters of `h`.
    fn from_digest(h: &[u8]) -> Self {
        Self([
            HEX[usize::from(h[0] >> 4)],
            HEX[usize::from(h[0] & 0x0f)],
            HEX[usize::from(h[1] >> 4)],
            HEX[usize::from(h[1] & 0x0f)],
            HEX[usize::from(h[2] >> 4)],
        ])
    }
}

impl core::fmt::Debug for HibpPrefix {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HibpPrefix(..)")
    }
}

/// Wipes the 5 bytes (they become NUL characters; a wiped prefix is never sent).
impl Zeroize for HibpPrefix {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn is_upper_hex(c: u8) -> bool {
    c.is_ascii_digit() || (b'A'..=b'F').contains(&c)
}

/// SHA-1 of a password as HIBP splits it: [`prefix`](Self::prefix) (sent, with decoys) and the
/// 35-character suffix (kept in RAM, matched against the range). Zeroized on drop; `Debug` is redacted.
pub struct PasswordHash {
    prefix: HibpPrefix,
    suffix: [u8; SUFFIX_LEN],
}

impl PasswordHash {
    /// Hashes `password` (its UTF-8 bytes, as stored; no normalisation).
    pub fn of(password: &SecretString) -> Self {
        let mut digest: Zeroizing<[u8; 20]> =
            Zeroizing::new(Sha1::digest(password.expose_secret().as_bytes()).into());
        let mut hex = Zeroizing::new([0u8; 40]);
        for (i, b) in digest.iter().enumerate() {
            hex[2 * i] = HEX[usize::from(b >> 4)];
            hex[2 * i + 1] = HEX[usize::from(b & 0x0f)];
        }
        digest.zeroize();
        let mut prefix = [0u8; PREFIX_LEN];
        prefix.copy_from_slice(&hex[..PREFIX_LEN]);
        let mut suffix = [0u8; SUFFIX_LEN];
        suffix.copy_from_slice(&hex[PREFIX_LEN..]);
        Self {
            prefix: HibpPrefix(prefix),
            suffix,
        }
    }

    /// The range prefix.
    pub fn prefix(&self) -> HibpPrefix {
        self.prefix
    }

    /// The 35 upper-case hex characters after the prefix.
    pub fn suffix(&self) -> &str {
        core::str::from_utf8(&self.suffix).unwrap_or_else(|_| unreachable!("suffix is ASCII hex"))
    }

    /// Constant-time comparison of the whole hash.
    fn same(&self, other: &Self) -> bool {
        let p: bool = self.prefix.0.ct_eq(&other.prefix.0).into();
        let s: bool = self.suffix.ct_eq(&other.suffix).into();
        p & s
    }

    /// The breach count for this hash in `body`, the upstream range of [`Self::prefix`]: the count of
    /// the line whose suffix matches (case-insensitive), 0 when there is none. Padding lines (count 0,
    /// `Add-Padding: true`) count as no match.
    pub fn count_in(&self, body: &str) -> Result<u64, HibpError> {
        let mut found = 0u64;
        for line in body.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line).trim();
            if line.is_empty() {
                continue;
            }
            let (suffix, count) = line.split_once(':').ok_or(HibpError::MalformedRange)?;
            let count = count.trim();
            if suffix.len() != SUFFIX_LEN
                || !suffix.bytes().all(|c| c.is_ascii_hexdigit())
                || count.is_empty()
                || !count.bytes().all(|c| c.is_ascii_digit())
            {
                return Err(HibpError::MalformedRange);
            }
            let count: u64 = count.parse().map_err(|_| HibpError::MalformedRange)?;
            if count > 0 && suffix.as_bytes().eq_ignore_ascii_case(&self.suffix) {
                found = count;
            }
        }
        Ok(found)
    }
}

impl Drop for PasswordHash {
    fn drop(&mut self) {
        self.prefix.0.zeroize();
        self.suffix.zeroize();
    }
}

impl core::fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PasswordHash([REDACTED])")
    }
}

// --- decoys and pool (CR-9) ------------------------------------------------------------------------

/// `decoy_i(P)` for `i = 1..3`: the companions that always travel with `prefix`.
pub fn decoys(key: &SecretKey, prefix: &HibpPrefix) -> [HibpPrefix; DECOYS_PER_PREFIX as usize] {
    core::array::from_fn(|n| {
        // n = 0..3 → i = 1..=3; DECOYS_PER_PREFIX fits a u8.
        let i = u8::try_from(n).unwrap_or(0) + 1;
        let mut e = Encoder::hmac_sha256(key);
        e.tag(tags::HIBP_DECOY).fixed(prefix.as_bytes()).u8(i);
        HibpPrefix::from_digest(mac(e).as_slice())
    })
}

/// `pool_j` for `j = 0..63`, in order.
pub fn pool(key: &SecretKey) -> Vec<HibpPrefix> {
    (0..POOL_SIZE)
        .map(|j| {
            let mut e = Encoder::hmac_sha256(key);
            e.tag(tags::HIBP_DECOY).fixed(b"pool").u16(j);
            HibpPrefix::from_digest(mac(e).as_slice())
        })
        .collect()
}

fn mac(e: Encoder<crate::encoding::HmacSha256Sink>) -> Zeroizing<[u8; 32]> {
    // Only fixed-width writes: the encoder can't fail.
    Zeroizing::new(
        e.finish()
            .unwrap_or_else(|_| unreachable!("HMAC encoder with fixed fields only")),
    )
}

/// The request batches for a set of real prefixes (module docs): each real prefix with its 3
/// companions as one group, the groups in a fresh random order, at most [`MAX_PREFIXES_PER_REQUEST`]
/// distinct prefixes per batch, each batch padded to a multiple of [`BATCH_QUANTUM`] from the pool
/// and shuffled. Duplicate real prefixes are checked once. No real prefix → no batch.
///
/// RNG draws: the group order (Fisher–Yates, one [`uniform_index`] per step), then each batch's
/// shuffle in turn.
pub fn plan_batches<R: SecureRng>(
    key: &SecretKey,
    real: impl IntoIterator<Item = HibpPrefix>,
    rng: &mut R,
) -> Result<Vec<Vec<HibpPrefix>>, RngError> {
    let mut real: Zeroizing<Vec<HibpPrefix>> = Zeroizing::new(real.into_iter().collect());
    real.sort_unstable();
    real.dedup();
    if real.is_empty() {
        return Ok(Vec::new());
    }
    let pool = pool(key);
    let mut groups: Zeroizing<Vec<Vec<HibpPrefix>>> =
        Zeroizing::new(real.iter().map(|p| group_of(key, p)).collect());
    real.zeroize();
    shuffle(&mut groups, rng)?;
    let mut batches = Zeroizing::new(Vec::new());
    let mut cur: Zeroizing<Vec<HibpPrefix>> =
        Zeroizing::new(Vec::with_capacity(MAX_PREFIXES_PER_REQUEST));
    for group in groups.iter() {
        let new = group.iter().filter(|g| !cur.contains(g)).count();
        if cur.len() + new > MAX_PREFIXES_PER_REQUEST {
            let full = core::mem::replace(&mut *cur, Vec::with_capacity(MAX_PREFIXES_PER_REQUEST));
            batches.push(finish_batch(full, &pool, rng)?);
        }
        for g in group {
            if !cur.contains(g) {
                cur.push(*g);
            }
        }
    }
    let last = core::mem::take(&mut *cur);
    batches.push(finish_batch(last, &pool, rng)?);
    Ok(core::mem::take(&mut *batches))
}

/// A real prefix and its distinct companions.
fn group_of(key: &SecretKey, p: &HibpPrefix) -> Vec<HibpPrefix> {
    let mut group = Vec::with_capacity(1 + usize::from(DECOYS_PER_PREFIX));
    group.push(*p);
    for d in decoys(key, p) {
        if !group.contains(&d) {
            group.push(d);
        }
    }
    group
}

/// Fisher–Yates with uniform indices from the core RNG.
fn shuffle<T, R: SecureRng>(v: &mut [T], rng: &mut R) -> Result<(), RngError> {
    for i in (1..v.len()).rev() {
        let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let j = uniform_index(rng, n)? as usize;
        v.swap(i, j);
    }
    Ok(())
}

/// Pads `batch` to the next multiple of [`BATCH_QUANTUM`] with pool members in order (skipping ones it
/// already holds) and shuffles it. The pool always has enough distinct members unless pool members
/// collide with each other and the batch's own prefixes, which a 64-member pool from a 2^20 space makes
/// negligible; then the batch is left short rather than repeating a prefix. The batch is wiped if the
/// shuffle fails.
fn finish_batch<R: SecureRng>(
    batch: Vec<HibpPrefix>,
    pool: &[HibpPrefix],
    rng: &mut R,
) -> Result<Vec<HibpPrefix>, RngError> {
    let mut batch = Zeroizing::new(batch);
    let target = batch.len().div_ceil(BATCH_QUANTUM).max(1) * BATCH_QUANTUM;
    for p in pool {
        if batch.len() >= target {
            break;
        }
        if !batch.contains(p) {
            batch.push(*p);
        }
    }
    shuffle(&mut batch, rng)?;
    Ok(core::mem::take(&mut *batch))
}

// --- a full check over the vault -------------------------------------------------------------------

/// One full HIBP check over a set of items (once per unlock, then every 24 h; the driver paces the
/// requests). Holds the passwords' SHA-1 (zeroized) until each answer is [absorbed](Self::absorb).
///
/// ```text
/// let mut check = HibpCheck::new(&key, items, &mut OsRng)?;
/// for batch in check.batches().to_vec() {
///     let ranges = client.hibp_ranges(&batch).await?;   // ≤ 20 requests a minute
///     check.absorb(&ranges, &mut results, now)?;
/// }
/// ```
pub struct HibpCheck {
    pending: Vec<(ItemId, PasswordHash)>,
    batches: Zeroizing<Vec<Vec<HibpPrefix>>>,
}

impl HibpCheck {
    /// Plans the check for `items` (item id, current password). Empty passwords are skipped. The batch
    /// grouping is drawn from `rng` anew on every call (module docs).
    pub fn new<'a, R: SecureRng>(
        key: &SecretKey,
        items: impl IntoIterator<Item = (ItemId, &'a SecretString)>,
        rng: &mut R,
    ) -> Result<Self, RngError> {
        let pending: Vec<(ItemId, PasswordHash)> = items
            .into_iter()
            .filter(|(_, pw)| !pw.is_empty())
            .map(|(id, pw)| (id, PasswordHash::of(pw)))
            .collect();
        let batches = Zeroizing::new(plan_batches(
            key,
            pending.iter().map(|(_, h)| h.prefix()),
            rng,
        )?);
        Ok(Self { pending, batches })
    }

    /// The request batches, in order. Send each as one `POST /v1/hibp/ranges`.
    pub fn batches(&self) -> &[Vec<HibpPrefix>] {
        &self.batches
    }

    /// Records into `results` every pending item whose prefix `ranges` answers, and returns how many.
    /// Items whose range body is malformed stay pending and the call returns
    /// [`HibpError::MalformedRange`] after recording the rest.
    pub fn absorb(
        &mut self,
        ranges: &HibpRanges,
        results: &mut BreachResults,
        now: Ms,
    ) -> Result<usize, HibpError> {
        let mut recorded = 0;
        let mut error = None;
        let mut keep = Vec::with_capacity(self.pending.len());
        for (id, hash) in self.pending.drain(..) {
            match ranges.get(&hash.prefix()).map(|b| hash.count_in(b)) {
                Some(Ok(count)) => {
                    results.record(id, hash, count, now);
                    recorded += 1;
                }
                Some(Err(e)) => {
                    error = Some(e);
                    keep.push((id, hash));
                }
                None => keep.push((id, hash)),
            }
        }
        self.pending = keep;
        match error {
            Some(e) => Err(e),
            None => Ok(recorded),
        }
    }

    /// Items not answered yet.
    pub fn remaining(&self) -> usize {
        self.pending.len()
    }

    /// Whether every item has been answered.
    pub fn is_done(&self) -> bool {
        self.pending.is_empty()
    }
}

impl core::fmt::Debug for HibpCheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HibpCheck")
            .field("pending", &self.pending.len())
            .field("batches", &self.batches.len())
            .finish()
    }
}

/// The check of one new candidate password (rotation-agent §2.6 step 2), sent at once in its own
/// padded batch of 16 (api.md §7.1).
pub struct CandidateCheck {
    hash: PasswordHash,
    batch: Zeroizing<Vec<HibpPrefix>>,
}

impl CandidateCheck {
    /// Plans the batch for `password`.
    pub fn new<R: SecureRng>(
        key: &SecretKey,
        password: &SecretString,
        rng: &mut R,
    ) -> Result<Self, RngError> {
        let hash = PasswordHash::of(password);
        let mut batches = Zeroizing::new(plan_batches(key, [hash.prefix()], rng)?);
        let batch = Zeroizing::new(batches.pop().unwrap_or_default());
        Ok(Self { hash, batch })
    }

    /// The one request batch (16 prefixes).
    pub fn batch(&self) -> &[HibpPrefix] {
        &self.batch
    }

    /// The breach count from the answer; `Ok(None)` if `ranges` lacks the candidate's prefix.
    pub fn breach_count(&self, ranges: &HibpRanges) -> Result<Option<u64>, HibpError> {
        ranges
            .get(&self.hash.prefix())
            .map(|b| self.hash.count_in(b))
            .transpose()
    }
}

impl core::fmt::Debug for CandidateCheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CandidateCheck([REDACTED])")
    }
}

// --- results (RAM only, D3) ------------------------------------------------------------------------

struct BreachEntry {
    hash: PasswordHash,
    count: u64,
    checked_at: Ms,
}

/// HIBP results per item, in RAM only (D3; never persisted, dropped on lock). Each result remembers the
/// SHA-1 of the password it was computed for, so it no longer applies once the password changes.
#[derive(Default)]
pub struct BreachResults {
    entries: BTreeMap<ItemId, BreachEntry>,
}

impl BreachResults {
    /// No results.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `count` for `item`'s password with hash `hash` (replacing an earlier result).
    pub fn record(&mut self, item: ItemId, hash: PasswordHash, count: u64, now: Ms) {
        self.entries.insert(
            item,
            BreachEntry {
                hash,
                count,
                checked_at: now,
            },
        );
    }

    /// The breach count for `item` if its result was computed for `password` (the current one);
    /// `None` when there is no result or it is for another password (stale).
    pub fn count_for(&self, item: &ItemId, password: &SecretString) -> Option<u64> {
        let e = self.entries.get(item)?;
        e.hash.same(&PasswordHash::of(password)).then_some(e.count)
    }

    /// When `item` was last checked (whatever the password then).
    pub fn checked_at(&self, item: &ItemId) -> Option<Ms> {
        self.entries.get(item).map(|e| e.checked_at)
    }

    /// Keeps only the results `keep` accepts (e.g. drop purged items).
    pub fn retain(&mut self, mut keep: impl FnMut(&ItemId) -> bool) {
        self.entries.retain(|id, _| keep(id));
    }

    /// Forgets `item`.
    pub fn remove(&mut self, item: &ItemId) {
        self.entries.remove(item);
    }

    /// Forgets everything (lock).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Number of results.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl core::fmt::Debug for BreachResults {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BreachResults")
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{FixedRng, OsRng};
    use std::collections::BTreeSet;

    fn key() -> SecretKey {
        SecretKey::from_array(core::array::from_fn(|i| u8::try_from(i).unwrap()))
    }

    fn p(s: &str) -> HibpPrefix {
        HibpPrefix::parse(s).unwrap()
    }

    fn strs(v: &[HibpPrefix]) -> Vec<&str> {
        v.iter().map(HibpPrefix::as_str).collect()
    }

    fn pw(s: &str) -> SecretString {
        SecretString::from_str_copy(s)
    }

    #[test]
    fn sha1_split() {
        // HIBP's documented example (`P@ssw0rd`) and the empty string; independently computed.
        let h = PasswordHash::of(&pw("P@ssw0rd"));
        assert_eq!(h.prefix().as_str(), "21BD1");
        assert_eq!(h.suffix(), "2DC183F740EE76F27B78EB39C8AD972A757");
        let h = PasswordHash::of(&pw(""));
        assert_eq!(h.prefix().as_str(), "DA39A");
        assert_eq!(h.suffix(), "3EE5E6B4B0D3255BFEF95601890AFD80709");
        assert_eq!(format!("{h:?}"), "PasswordHash([REDACTED])");
        assert_eq!(format!("{:?}", h.prefix()), "HibpPrefix(..)");
    }

    #[test]
    fn prefix_parse() {
        assert!(HibpPrefix::parse("21BD1").is_some());
        assert!(HibpPrefix::parse("21bd1").is_none());
        assert!(HibpPrefix::parse("21BD").is_none());
        assert!(HibpPrefix::parse("21BD1F").is_none());
        assert!(HibpPrefix::parse("21BG1").is_none());
    }

    // Vectors: key = 00 01 … 1f, computed with Python's hmac/hashlib (CR-9 formula, big-endian u16).
    #[test]
    fn decoy_vectors() {
        assert_eq!(
            strs(&decoys(&key(), &p("21BD1"))),
            ["31EF4", "32B72", "2BC4C"]
        );
        assert_eq!(
            strs(&decoys(&key(), &p("00000"))),
            ["F71A6", "6BEED", "A8433"]
        );
        // Another key, other decoys.
        assert_ne!(
            decoys(&SecretKey::from_array([9; 32]), &p("21BD1")),
            decoys(&key(), &p("21BD1"))
        );
    }

    #[test]
    fn pool_vector() {
        let expect = [
            "DEE29", "1ABE0", "00721", "0A8FE", "EAC6B", "687A3", "A6008", "E1A6B", "4682E",
            "FAC47", "24DDB", "8A33F", "561C8", "60CFB", "F9E14", "A8817", "E21B4", "647F5",
            "34FC0", "67397", "12B22", "A3FB0", "32DD0", "5EBB5", "49A5B", "27EF6", "013B1",
            "D72B6", "1A520", "A35EC", "ABE2F", "32E37", "D3282", "EE9E1", "E96ED", "B74E4",
            "CF3BA", "E9E71", "920AF", "D1522", "DE16D", "293CD", "9BEDF", "5C9BD", "2BF22",
            "1D713", "9C096", "91842", "BD49E", "EF3B8", "86733", "1B1B0", "55B8E", "4B593",
            "2CBB8", "3B586", "90C35", "F27DB", "23FDB", "11ED7", "2C4F2", "65968", "02E00",
            "DE551",
        ];
        assert_eq!(strs(&pool(&key())), expect);
    }

    fn sorted(v: &[HibpPrefix]) -> Vec<HibpPrefix> {
        let mut v = v.to_vec();
        v.sort();
        v
    }

    #[test]
    fn candidate_batch_is_group_plus_pool() {
        let c = CandidateCheck::new(&key(), &pw("P@ssw0rd"), &mut OsRng).unwrap();
        let b = c.batch();
        assert_eq!(b.len(), 16);
        let mut expect = vec![p("21BD1")];
        expect.extend(decoys(&key(), &p("21BD1")));
        expect.extend(pool(&key()).into_iter().take(12));
        assert_eq!(sorted(b), sorted(&expect));
        // Deterministic contents, random order.
        let again = CandidateCheck::new(&key(), &pw("P@ssw0rd"), &mut OsRng).unwrap();
        assert_eq!(sorted(again.batch()), sorted(b));
        assert_eq!(format!("{c:?}"), "CandidateCheck([REDACTED])");
    }

    #[test]
    fn batches_pack_groups_and_pad() {
        let k = key();
        // 20 distinct real prefixes → 80 distinct group members → 64 + 16 (4 groups per 16).
        let real: Vec<HibpPrefix> = (0..20u32)
            .map(|i| p(&format!("{:05X}", i * 4099 + 7)))
            .collect();
        let batches = plan_batches(&k, real.iter().copied(), &mut OsRng).unwrap();
        assert_eq!(batches.len(), 2);
        for b in &batches {
            assert!(b.len() <= MAX_PREFIXES_PER_REQUEST);
            assert_eq!(b.len() % BATCH_QUANTUM, 0);
            let set: BTreeSet<_> = b.iter().collect();
            assert_eq!(set.len(), b.len(), "no prefix twice in a batch");
        }
        assert_eq!(batches[0].len(), 64);
        assert_eq!(batches[1].len(), 16);
        // Each real prefix shares a batch with all its companions.
        for r in &real {
            let b = batches.iter().find(|b| b.contains(r)).unwrap();
            for d in decoys(&k, r) {
                assert!(b.contains(&d));
            }
        }
        // Padding is the pool's head, in order: the second batch holds 4 groups (16), no padding;
        // one more real prefix needs 12 pool members.
        let mut more = real.clone();
        more.push(p("FFFFF"));
        let b = plan_batches(&k, more, &mut OsRng).unwrap();
        let last = b.last().unwrap();
        assert_eq!(last.len(), 32);
        let pool_used: Vec<_> = pool(&k).into_iter().filter(|x| last.contains(x)).collect();
        assert_eq!(pool_used, pool(&k)[..12].to_vec());
        // Duplicates collapse (same members overall, same batch sizes); empty input, no batch.
        let again = plan_batches(&k, real.iter().chain(real.iter()).copied(), &mut OsRng).unwrap();
        assert_eq!(again.len(), 2);
        assert_eq!((again[0].len(), again[1].len()), (64, 16));
        let all = |bs: &[Vec<HibpPrefix>]| -> BTreeSet<HibpPrefix> {
            bs.iter().flatten().copied().collect()
        };
        assert_eq!(all(&again), all(&batches));
        assert!(
            plan_batches(&k, core::iter::empty(), &mut OsRng)
                .unwrap()
                .is_empty()
        );
    }

    /// A deterministic stream for [`FixedRng`]: SHA-256(seed ‖ counter) blocks.
    fn seeded(seed: u8) -> FixedRng {
        let bytes: Vec<u8> = (0..4096u32)
            .flat_map(|i| {
                let mut h = sha2::Sha256::new();
                sha2::Digest::update(&mut h, [seed]);
                sha2::Digest::update(&mut h, i.to_be_bytes());
                sha2::Digest::finalize(h).to_vec()
            })
            .collect();
        FixedRng::new([bytes])
    }

    /// 64 synthetic real prefixes spread evenly over the prefix space (none is a decoy or pool
    /// member of the test key, checked below).
    fn spread_prefixes() -> Vec<HibpPrefix> {
        (0..64u32)
            .map(|i| p(&format!("{:05X}", i * 0x4000 + 0x123)))
            .collect()
    }

    fn value(x: &HibpPrefix) -> u32 {
        u32::from_str_radix(x.as_str(), 16).unwrap()
    }

    fn span<'a>(xs: impl IntoIterator<Item = &'a HibpPrefix>) -> u32 {
        let v: Vec<u32> = xs.into_iter().map(value).collect();
        v.iter().max().unwrap() - v.iter().min().unwrap()
    }

    #[test]
    fn real_prefixes_are_not_clustered_per_batch() {
        // Phase 6 review: packed in sorted order, batch 0 held the 16 lowest real prefixes (a quarter
        // of the space) next to decoys spread over all of it. With the groups in random order, each
        // batch's real prefixes cover about as much of the space as its decoys.
        let k = key();
        let real = spread_prefixes();
        let others: BTreeSet<HibpPrefix> = real
            .iter()
            .flat_map(|r| decoys(&k, r))
            .chain(pool(&k))
            .collect();
        assert!(real.iter().all(|r| !others.contains(r)));
        for seed in 0..8u8 {
            let batches = plan_batches(&k, real.iter().copied(), &mut seeded(seed)).unwrap();
            assert_eq!(batches.len(), 4);
            for b in &batches {
                let reals: Vec<&HibpPrefix> = b.iter().filter(|x| real.contains(x)).collect();
                let fakes: Vec<&HibpPrefix> = b.iter().filter(|x| !real.contains(x)).collect();
                assert_eq!(reals.len(), 16);
                let (rs, fs) = (span(reals.iter().copied()), span(fakes.iter().copied()));
                // Sorted packing gives rs ≈ fs / 4; random grouping gives rs close to fs.
                assert!(
                    u64::from(rs) * 2 >= u64::from(fs),
                    "seed {seed}: real span {rs:#x} vs decoy span {fs:#x}"
                );
            }
        }
    }

    #[test]
    fn grouping_is_drawn_anew_and_groups_stay_whole() {
        let k = key();
        let real = spread_prefixes();
        let grouping = |rng: &mut FixedRng| -> Vec<BTreeSet<HibpPrefix>> {
            let batches = plan_batches(&k, real.iter().copied(), rng).unwrap();
            // Every group intact: a real prefix and all its companions in one batch.
            for r in &real {
                let holders: Vec<_> = batches.iter().filter(|b| b.contains(r)).collect();
                assert_eq!(holders.len(), 1);
                for d in decoys(&k, r) {
                    assert!(holders[0].contains(&d));
                }
            }
            batches
                .iter()
                .map(|b| b.iter().filter(|x| real.contains(x)).copied().collect())
                .collect()
        };
        let a = grouping(&mut seeded(1));
        let b = grouping(&mut seeded(2));
        assert_eq!(a.len(), 4);
        // Different RNG state → a different split of the real prefixes into batches.
        let mut sa = a.clone();
        let mut sb = b.clone();
        sa.sort();
        sb.sort();
        assert_ne!(sa, sb);
        // Same RNG state → same split (the grouping comes only from the RNG).
        assert_eq!(grouping(&mut seeded(1)), a);
    }

    #[test]
    fn shuffle_uses_the_rng() {
        // A strict FixedRng that runs dry fails the plan instead of returning an unshuffled batch.
        let mut rng = FixedRng::strict([[0u8; 4]]);
        assert!(CandidateCheck::new(&key(), &pw("P@ssw0rd"), &mut rng).is_err());
    }

    fn range_for(h: &PasswordHash, count: u64) -> String {
        format!(
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{}:{count}\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n",
            h.suffix().to_ascii_lowercase()
        )
    }

    #[test]
    fn range_parsing() {
        let h = PasswordHash::of(&pw("P@ssw0rd"));
        assert_eq!(h.count_in(&range_for(&h, 52579)), Ok(52579));
        // Padding line (count 0) for our suffix is no match.
        assert_eq!(h.count_in(&range_for(&h, 0)), Ok(0));
        assert_eq!(h.count_in(""), Ok(0));
        assert_eq!(h.count_in("0018A45C4D1DEF81644B54AB7F969B88D65:1\n"), Ok(0));
        assert_eq!(h.count_in("nonsense"), Err(HibpError::MalformedRange));
        assert_eq!(
            h.count_in("0018A45C4D1DEF81644B54AB7F969B88D6:1"),
            Err(HibpError::MalformedRange)
        );
        assert_eq!(
            h.count_in("0018A45C4D1DEF81644B54AB7F969B88D65:-1"),
            Err(HibpError::MalformedRange)
        );
    }

    fn id(b: u8) -> ItemId {
        ItemId::from_bytes([b; 16])
    }

    #[test]
    fn full_check_and_stale_results() {
        let k = key();
        let (a, b) = (pw("fixture-alpha-1"), pw("fixture-beta-2"));
        let empty = pw("");
        let mut check =
            HibpCheck::new(&k, [(id(1), &a), (id(2), &b), (id(3), &empty)], &mut OsRng).unwrap();
        assert_eq!(check.remaining(), 2);
        let (ha, hb) = (PasswordHash::of(&a), PasswordHash::of(&b));
        let mut results = BreachResults::new();
        // Answer only a's prefix first.
        let mut r = HibpRanges::new();
        r.insert(ha.prefix(), range_for(&ha, 3));
        assert_eq!(check.absorb(&r, &mut results, 10), Ok(1));
        assert_eq!(check.remaining(), 1);
        // A malformed body for b leaves it pending.
        let mut bad = HibpRanges::new();
        bad.insert(hb.prefix(), "garbage".into());
        assert_eq!(
            check.absorb(&bad, &mut results, 11),
            Err(HibpError::MalformedRange)
        );
        assert_eq!(check.remaining(), 1);
        let mut r = HibpRanges::new();
        r.insert(hb.prefix(), range_for(&hb, 0));
        assert_eq!(check.absorb(&r, &mut results, 12), Ok(1));
        assert!(check.is_done());

        assert_eq!(results.count_for(&id(1), &a), Some(3));
        assert_eq!(results.count_for(&id(2), &b), Some(0));
        assert_eq!(results.checked_at(&id(1)), Some(10));
        // Changed password → stale → None.
        assert_eq!(
            results.count_for(&id(1), &pw("fixture-alpha-CHANGED")),
            None
        );
        assert_eq!(results.count_for(&id(9), &a), None);
        results.retain(|i| *i != id(2));
        assert_eq!(results.len(), 1);
        assert_eq!(format!("{results:?}"), "BreachResults { len: 1, .. }");
        results.clear();
        assert!(results.is_empty());
    }

    #[test]
    fn candidate_count() {
        let c = CandidateCheck::new(&key(), &pw("P@ssw0rd"), &mut OsRng).unwrap();
        let h = PasswordHash::of(&pw("P@ssw0rd"));
        let mut r = HibpRanges::new();
        assert_eq!(c.breach_count(&r), Ok(None));
        r.insert(h.prefix(), range_for(&h, 7));
        assert_eq!(c.breach_count(&r), Ok(Some(7)));
    }
}
