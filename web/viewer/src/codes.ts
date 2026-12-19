// The codes list and the passkey list (D111, AP-D4; api.md §22): pure logic, no DOM, no WASM.
// Codes, never seeds (AP-D1, TM-R61): the list holds only the current codes `otpList()` gives, and a
// D24 sensitive row has none until the owner re-authenticates and copies it. HOTP is never listed.

import { CLIPBOARD_CLEAR_MS } from "./logic.js";

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

function num(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

// ---- the codes list ------------------------------------------------------------------------------

export interface OtpRow {
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly issuer: string | null;
  readonly label: string | null;
  readonly sensitive: boolean;
  /** The current code (**a secret**: shown, never logged); null for a sensitive row or none to make. */
  readonly code: string | null;
  /** Seconds the code has left when the list was read; null with `code`. */
  readonly remainingS: number | null;
}

/** `WebSession.otpList()` JSON → rows (malformed rows left out); `null` if malformed. */
export function parseOtpList(json: string): OtpRow[] | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!Array.isArray(v)) return null;
  const rows: OtpRow[] = [];
  for (const r of v) {
    if (!isObject(r)) continue;
    const vaultId = str(r["vault_id"]);
    const itemId = str(r["item_id"]);
    const title = str(r["title"]);
    if (vaultId === null || itemId === null || title === null) continue;
    const sensitive = r["sensitive"] === true;
    const code = sensitive ? null : str(r["code"]);
    const remainingS = code === null ? null : num(r["remaining_s"]);
    rows.push({
      vaultId,
      itemId,
      title,
      issuer: str(r["issuer"]),
      label: str(r["label"]),
      sensitive,
      code: remainingS === null ? null : code,
      remainingS,
    });
  }
  return rows;
}

/** The line under a code's title: issuer and account label, when known. */
export function otpSubline(r: OtpRow): string {
  return [r.issuer, r.label].filter((x): x is string => x !== null && x !== "").join(" · ");
}

/** Rows whose title, issuer or label contains the query (case-insensitive), in the list's order. */
export function filterOtp(rows: readonly OtpRow[], query: string): OtpRow[] {
  const q = query.trim().toLowerCase();
  if (q === "") return [...rows];
  return rows.filter((r) => [r.title, r.issuer, r.label].some((x) => x !== null && x.toLowerCase().includes(q)));
}

export function codesHead(query: string, count: number): string {
  if (query.trim() === "") return count === 1 ? "1 code" : `${count} codes`;
  return `${count === 1 ? "1 result" : `${count} results`} for “${query.trim()}”`;
}

/** Seconds a row's code has left `now`, from when the list was read (`readAt`, ms); null = no code. */
export function secondsLeft(r: OtpRow, readAt: number, now: number): number | null {
  if (r.remainingS === null) return null;
  return r.remainingS - Math.floor(Math.max(0, now - readAt) / 1000);
}

/** Whether some code ran out, so `otpList()` is read again. */
export function listStale(rows: readonly OtpRow[], readAt: number, now: number): boolean {
  return rows.some((r) => {
    const s = secondsLeft(r, readAt, now);
    return s !== null && s <= 0;
  });
}

/**
 * When a copied code leaves the clipboard (TM-R62): at the end of its period if that comes before the
 * usual 30 s (D22). `remainingS` = what the code had left when copied.
 */
export function codeClearMs(remainingS: number): number {
  return Math.max(1000, Math.min(CLIPBOARD_CLEAR_MS, remainingS * 1000));
}

/** The note after a copy that is cleared after `ms`. */
export function copiedNote(ms: number = CLIPBOARD_CLEAR_MS): string {
  const s = Math.ceil(ms / 1000);
  return `Copied. The clipboard is cleared after ${s === 1 ? "1 second" : `${s} seconds`}, when this page has focus.`;
}

// ---- passkeys (read only) ------------------------------------------------------------------------

export interface PasskeyView {
  readonly credentialId: string;
  readonly rpId: string;
  readonly userName: string;
  readonly userDisplayName: string | null;
  readonly label: string | null;
  /** ms */
  readonly createdAt: number;
  /** A UTC day in ms, or null (no sign-in recorded). */
  readonly lastUsedAt: number | null;
}

/** `WebSession.passkeys()` JSON → views (malformed entries left out); `null` if malformed. */
export function parsePasskeys(json: string): PasskeyView[] | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!Array.isArray(v)) return null;
  const out: PasskeyView[] = [];
  for (const p of v) {
    if (!isObject(p)) continue;
    const credentialId = str(p["credential_id_b64"]);
    const rpId = str(p["rp_id"]);
    const userName = str(p["user_name"]);
    const createdAt = num(p["created_at"]);
    if (credentialId === null || rpId === null || userName === null || createdAt === null) continue;
    out.push({
      credentialId,
      rpId,
      userName,
      userDisplayName: str(p["user_display_name"]),
      label: str(p["label"]),
      createdAt,
      lastUsedAt: num(p["last_used_at"]),
    });
  }
  return out;
}

/** A day as `YYYY-MM-DD` (UTC: `last_used_at` is a UTC day); "" for an out-of-range value. */
export function utcDay(ms: number): string {
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString().slice(0, 10);
}

/** The passkey's name in the list: the owner's label, else the account's display name, else its user name. */
export function passkeyName(p: PasskeyView): string {
  for (const x of [p.label, p.userDisplayName]) if (x !== null && x.trim() !== "") return x;
  return p.userName;
}

/** The line under it: the site and, when the name isn't already it, the user name. */
export function passkeySubline(p: PasskeyView): string {
  return passkeyName(p) === p.userName ? p.rpId : `${p.rpId} · ${p.userName}`;
}

/** "Created 2026-12-01 · Last used 2026-12-18" (or "· No sign-in recorded"). */
export function passkeyDates(p: PasskeyView): string {
  const used = p.lastUsedAt === null ? "No sign-in recorded" : `Last used ${utcDay(p.lastUsedAt)}`;
  return `Created ${utcDay(p.createdAt)} · ${used}`;
}
