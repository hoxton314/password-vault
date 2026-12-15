// The in-page one-time-code row's countdown ring (lead-approved addition to board 14 E-InPage): numbers
// only, never the code. TOTP periods are counted from the Unix epoch (RFC 6238 T0 = 0; the core's
// `otp::totp_seconds_remaining`), so after one known (period, seconds left) pair the ring can go on
// counting and wrapping locally: no new request, and no code, is needed to draw it.

/** Longest period the ring draws (s); the core's `Period` allows more, but nothing real uses it. */
export const RING_MAX_PERIOD = 300;

/**
 * The ring `elapsedMs` after a moment when `remaining0` of `period` seconds were left: seconds left (1 …
 * period) and the fraction of the period left (0 < f ≤ 1). Null for numbers outside the range. Pure.
 */
export function ringState(period: number, remaining0: number, elapsedMs: number): { left: number; fraction: number } | null {
  if (!Number.isInteger(period) || period < 1 || period > RING_MAX_PERIOD) return null;
  if (!Number.isInteger(remaining0) || remaining0 < 1 || remaining0 > period || !Number.isFinite(elapsedMs)) return null;
  const p = period * 1000;
  let r = (((remaining0 * 1000 - elapsedMs) % p) + p) % p;
  if (r === 0) r = p;
  return { left: Math.ceil(r / 1000), fraction: r / p };
}
