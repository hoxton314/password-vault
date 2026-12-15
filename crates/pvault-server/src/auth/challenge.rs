//! `DeviceSignKP` challenges (api.md §4.2, crypto §8.1's purpose table): 32 bytes from the server RNG,
//! single use, bound server-side to `(account, device, purpose)`, with the TTLs of api.md §4.2.
//! Unknown accounts and devices get a well-formed challenge too (it can never verify: there is no key).

use pvault_core::device::Purpose;
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::Connection;

use crate::db::challenges;
use crate::error::{ApiError, ApiResult};
use crate::rng::{ServerRng, random_array};

/// TTL per purpose (api.md §4.2).
pub const fn ttl_ms(purpose: Purpose) -> i64 {
    match purpose {
        Purpose::Login | Purpose::Unlock | Purpose::Op => 60_000,
        Purpose::Refresh => 10 * 60_000,
        Purpose::Enrol => 5 * 60_000,
        Purpose::Signup => 15 * 60_000,
        Purpose::Recover => 30 * 60_000,
    }
}

/// A freshly issued challenge.
#[derive(Debug, Clone, Copy)]
pub struct IssuedChallenge {
    /// The 32 bytes (send base64url).
    pub challenge: [u8; 32],
    /// Expiry, ms.
    pub expires_at: i64,
}

/// Issues and stores a challenge for `(account, device, purpose)`.
pub fn issue(
    conn: &Connection,
    rng: &dyn ServerRng,
    now: i64,
    account_id: &AccountId,
    device_id: &DeviceId,
    purpose: Purpose,
) -> ApiResult<IssuedChallenge> {
    let challenge = random_array::<32>(rng)?;
    let expires_at = now + ttl_ms(purpose);
    challenges::insert(
        conn,
        &challenge,
        account_id,
        device_id,
        purpose.code(),
        expires_at,
    )?;
    Ok(IssuedChallenge {
        challenge,
        expires_at,
    })
}

/// Why a challenge was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeError {
    /// Never issued (or already deleted).
    Unknown,
    /// Already used.
    Used,
    /// Past its TTL.
    Expired,
    /// Issued for another purpose.
    WrongPurpose,
    /// Issued for another account or device.
    WrongBinding,
}

impl ChallengeError {
    /// `401 signature_invalid` (device-signature endpoints, api.md §1.7).
    pub fn signature_invalid(self) -> ApiError {
        ApiError::signature_invalid()
    }

    /// `401 invalid_credentials` (`auth/login`: "bad challenge" shares the code with a wrong `AuthKey`).
    pub fn invalid_credentials(self) -> ApiError {
        ApiError::invalid_credentials()
    }
}

/// Consumes a challenge: it must exist, be unused, unexpired, of `purpose` and bound to
/// `(account, device)`. A challenge that exists is **burnt** whatever the outcome (run this inside a
/// [`crate::db::Db::write_always`] transaction so the burn commits even when the request fails).
pub fn consume(
    conn: &Connection,
    now: i64,
    challenge: &[u8; 32],
    purpose: Purpose,
    account_id: &AccountId,
    device_id: &DeviceId,
) -> ApiResult<Result<(), ChallengeError>> {
    consume_inner(
        conn, now, challenge, purpose, account_id, device_id, None, true,
    )
}

/// [`consume`] for a challenge reserved for `approval_id` (crypto §26.4: only the approval's
/// finishing call can consume it). A reserved challenge is refused by [`consume`], and a challenge
/// reserved for another approval (or none) is refused here.
pub fn consume_reserved(
    conn: &Connection,
    now: i64,
    challenge: &[u8; 32],
    purpose: Purpose,
    account_id: &AccountId,
    device_id: &DeviceId,
    approval_id: &[u8; 16],
) -> ApiResult<Result<(), ChallengeError>> {
    consume_inner(
        conn,
        now,
        challenge,
        purpose,
        account_id,
        device_id,
        Some(approval_id),
        true,
    )
}

/// [`consume_reserved`]'s checks without spending the challenge (a challenge reserved for another
/// approval, or none, is still burnt). The keyless web sign-in's second call checks with this first
/// and consumes in the session transaction, after the approval was taken, so a call before the
/// approval is granted doesn't kill it (review 2026-11-26).
pub fn check_reserved(
    conn: &Connection,
    now: i64,
    challenge: &[u8; 32],
    purpose: Purpose,
    account_id: &AccountId,
    device_id: &DeviceId,
    approval_id: &[u8; 16],
) -> ApiResult<Result<(), ChallengeError>> {
    consume_inner(
        conn,
        now,
        challenge,
        purpose,
        account_id,
        device_id,
        Some(approval_id),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn consume_inner(
    conn: &Connection,
    now: i64,
    challenge: &[u8; 32],
    purpose: Purpose,
    account_id: &AccountId,
    device_id: &DeviceId,
    approval: Option<&[u8; 16]>,
    spend: bool,
) -> ApiResult<Result<(), ChallengeError>> {
    let Some(row) = challenges::get(conn, challenge)? else {
        return Ok(Err(ChallengeError::Unknown));
    };
    let reserved = challenges::reserved_for(conn, challenge)?;
    if reserved.as_ref() != approval {
        // Burn it either way: a reserved challenge used for anything else is spent.
        challenges::mark_used(conn, challenge, now)?;
        return Ok(Err(ChallengeError::Used));
    }
    let marked = if spend {
        challenges::mark_used(conn, challenge, now)?
    } else {
        row.used_at.is_none()
    };
    if row.used_at.is_some() || !marked {
        return Ok(Err(ChallengeError::Used));
    }
    if now >= row.expires_at {
        return Ok(Err(ChallengeError::Expired));
    }
    if row.purpose != purpose.code() {
        return Ok(Err(ChallengeError::WrongPurpose));
    }
    if row.account_id != *account_id || row.device_id != *device_id {
        return Ok(Err(ChallengeError::WrongBinding));
    }
    Ok(Ok(()))
}

// --- attestation challenges (api.md §19.3 row 71, D92 Q-A) ---------------------------------------

/// TTL of a row-71 attestation challenge before `begin` / `start` takes it: the client makes its
/// keys in between (a StrongBox key takes a second or two).
pub const ATTEST_TTL_MS: i64 = 10 * 60_000;

/// The purposes row 71 issues for.
pub fn attest_purpose(word: &str) -> Option<Purpose> {
    match word {
        "enrol" => Some(Purpose::Enrol),
        "signup" => Some(Purpose::Signup),
        "recover" => Some(Purpose::Recover),
        _ => None,
    }
}

/// Row 71: an attestation challenge for `(account, device, purpose)`. Nothing about the account is
/// checked (an unknown account gets one too: only a `begin` / `start` that verifies spends it).
pub fn issue_attest(
    conn: &Connection,
    rng: &dyn ServerRng,
    now: i64,
    account_id: &AccountId,
    device_id: &DeviceId,
    purpose: Purpose,
) -> ApiResult<IssuedChallenge> {
    let challenge = random_array::<32>(rng)?;
    let expires_at = now + ATTEST_TTL_MS;
    conn.execute(
        "INSERT INTO attest_challenges (challenge, account_id, device_id, purpose, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![
            &challenge[..],
            &account_id.as_bytes()[..],
            &device_id.as_bytes()[..],
            purpose.code(),
            expires_at
        ],
    )?;
    Ok(IssuedChallenge {
        challenge,
        expires_at,
    })
}

/// Spends a row-71 challenge in the `begin` / `start` that names it: it must exist, be unused,
/// unexpired, of `purpose` and bound to `(account, device)`; else `400 bad_request` with
/// `details.field = "attest_challenge"`. A challenge that exists is burnt whatever the outcome.
pub fn take_attest(
    conn: &Connection,
    now: i64,
    challenge: &[u8; 32],
    purpose: Purpose,
    account_id: &AccountId,
    device_id: &DeviceId,
) -> ApiResult<()> {
    use rusqlite::OptionalExtension;
    let bad =
        || ApiError::bad_request().with_details(serde_json::json!({ "field": "attest_challenge" }));
    type Row = (Vec<u8>, Vec<u8>, u8, i64, Option<i64>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT account_id, device_id, purpose, expires_at, used_at FROM attest_challenges
             WHERE challenge = ?1",
            [&challenge[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((a, d, p, expires_at, used_at)) = row else {
        return Err(bad());
    };
    conn.execute(
        "UPDATE attest_challenges SET used_at = ?2 WHERE challenge = ?1 AND used_at IS NULL",
        rusqlite::params![&challenge[..], now],
    )?;
    if used_at.is_some()
        || now >= expires_at
        || p != purpose.code()
        || a.as_slice() != account_id.as_bytes()
        || d.as_slice() != device_id.as_bytes()
    {
        return Err(bad());
    }
    Ok(())
}

/// Spends a row-71 challenge ([`take_attest`]) in a transaction of its own that commits whatever
/// the outcome (api row 71: a challenge is spent even when the request fails). The `begin` /
/// `start` naming it calls this before its own transaction, then [`issue_for_flow`].
pub async fn spend_attest(
    db: &crate::db::Db,
    now: i64,
    challenge: [u8; 32],
    purpose: Purpose,
    account_id: AccountId,
    device_id: DeviceId,
) -> ApiResult<()> {
    db.write_always(move |c| take_attest(c, now, &challenge, purpose, &account_id, &device_id))
        .await
}

/// `begin`'s flow challenge: the row-71 one when the body names it (already spent and checked by
/// [`spend_attest`]; the flow's challenge becomes that value, so keys made with it carry the flow's
/// challenge), else a fresh one.
#[allow(clippy::too_many_arguments)]
pub fn issue_for_flow(
    conn: &Connection,
    rng: &dyn ServerRng,
    now: i64,
    account_id: &AccountId,
    device_id: &DeviceId,
    purpose: Purpose,
    attest: Option<&[u8; 32]>,
) -> ApiResult<IssuedChallenge> {
    let Some(ch) = attest else {
        return issue(conn, rng, now, account_id, device_id, purpose);
    };
    let expires_at = now + ttl_ms(purpose);
    challenges::insert(conn, ch, account_id, device_id, purpose.code(), expires_at)?;
    Ok(IssuedChallenge {
        challenge: *ch,
        expires_at,
    })
}
