// Keyless mode (crypto §26.4): the approval the server answers enrol/begin with on an account without
// security keys. Pure: parsing and the texts, shared by the setup page and its unit tests.

/** The desktop app's line above the code (word for word). */
export const TYPE_CODE_HERE = "Type this code on a device that is already signed in";

/**
 * D94: the approving device labels this side's name and platform as reported by it, and shows the
 * network address the server saw prominently; the new side says what to check there.
 */
export const CHECK_ADDRESS_THERE =
  "The other device shows this browser's name as this browser reported it, and the network address your server sees: check that the address is this computer's.";

/** The new side polls `GET /v1/approvals/{id}/state` every 2 s (api.md §19.1). */
export const APPROVAL_POLL_MS = 2_000;

/** An approval id: 16 bytes, unpadded base64url. */
export const APPROVAL_ID = /^[A-Za-z0-9_-]{22}$/;

export interface Approval {
  /** The server's approval id (22 base64url characters): binds this tab to its own enrolment. */
  readonly approvalId: string;
  /** Display form `ABCD-EFGH` (8 Crockford base32 characters). */
  readonly code: string;
  /** ms */
  readonly expiresAt: number;
  readonly fingerprint: string;
}

/** Parses the WASM's `approvalJson()`: `{approval_id, code, expires_at, fingerprint}`, or null. */
export function parseApproval(json: string): Approval | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const id = o["approval_id"];
  const code = o["code"];
  const exp = o["expires_at"];
  const fp = o["fingerprint"];
  if (typeof id !== "string" || !APPROVAL_ID.test(id)) return null;
  if (typeof code !== "string" || !/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/.test(code)) return null;
  if (typeof exp !== "number" || !Number.isSafeInteger(exp) || exp <= 0) return null;
  if (typeof fp !== "string" || fp.length < 1 || fp.length > 128) return null;
  return { approvalId: id, code, expiresAt: exp, fingerprint: fp };
}

/** Why the approval ended (the desktop app's texts), or null while it can still be approved. */
export function approvalEndedText(state: string): string | null {
  switch (state) {
    case "denied":
      return "The sign-in was denied on another device. Start again if it was you.";
    case "expired":
      return "The code expired before it was approved. Start again for a new code.";
    case "used":
      return "This approval was already used. Start again.";
    case "waiting":
    case "approved":
      return null;
    default:
      return "This approval can't continue. Start again.";
  }
}

/**
 * The "set up again" lead (IP-9 L7): YubiKeys only in a build without keyless mode; a keyless-allowing
 * build (or an unknown answer) says it neutrally, since the account may confirm by approval instead.
 */
export function reenrolLead(keyless: boolean | null): string {
  return keyless === false
    ? "Your master password was changed on another device. Enter the new one; you'll need one of your YubiKeys."
    : "Your master password was changed on another device. Enter the new one; then confirm this browser the way your account asks.";
}
