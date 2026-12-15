// D65 paired mode, review B concern C3: the desktop app makes the passkey response, but the extension
// checks it before the page gets it, so a daemon bug (or a relay) can't silently hand out a response
// for another RP, without user verification, or for a credential nobody offered. Pure.
//
// Checked (WebAuthn L3 §6.1 authenticator data; pvault-core passkey `authenticator_data`):
// - `rpIdHash` (bytes 0..32) = SHA-256(rpId) of the request, as the extension read it (passkey.ts
//   `precheck`), not as the daemon reports it;
// - flags: UP and UV set (D66: the desktop app always verifies; TM-R26);
// - get: `id` = `rawId` = the credential the owner picked from the offered candidates, and one of the
//   request's `allowCredentials` when it names any;
// - create: AT set and the attested credential id = `id` = `rawId`.

import { b64UrlToBytes } from "../shared/b64.js";
import { isObj, isStr } from "../shared/validate.js";

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

function bytes(v: unknown, max: number): Uint8Array | null {
  if (!isStr(v, max, 1) || !/^[A-Za-z0-9_-]+$/.test(v)) return null;
  try {
    return b64UrlToBytes(v);
  } catch {
    return null;
  }
}

function same(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** The `allowCredentials` ids of get options (base64url), or [] when none are named. */
function allowedIds(optionsJson: string): string[] | null {
  let o: unknown;
  try {
    o = JSON.parse(optionsJson);
  } catch {
    return null;
  }
  if (!isObj(o)) return null;
  const pk = isObj(o["publicKey"]) ? o["publicKey"] : o;
  const list = pk["allowCredentials"];
  if (list === undefined || list === null) return [];
  if (!Array.isArray(list)) return null;
  const out: string[] = [];
  for (const c of list as unknown[]) if (isObj(c) && isStr(c["id"], 2048, 1)) out.push(c["id"]);
  return out;
}

/**
 * Whether a paired `credentialJson` may go to the page. `expect.credentialId`: get only, the picked
 * candidate's id (base64url); `expect.optionsJson`: the page's options (for `allowCredentials`).
 */
export async function pairedCredentialOk(
  op: "create" | "get",
  credentialJson: string,
  rpId: string,
  expect: { readonly credentialId?: string; readonly optionsJson?: string } = {},
): Promise<boolean> {
  let c: unknown;
  try {
    c = JSON.parse(credentialJson);
  } catch {
    return false;
  }
  if (!isObj(c) || c["type"] !== "public-key" || !isStr(c["id"], 2048, 1) || c["id"] !== c["rawId"] || !isObj(c["response"])) return false;
  const id = bytes(c["id"], 2048);
  const ad = bytes(c["response"]["authenticatorData"], 16 * 1024);
  if (!id || !ad || ad.length < 37) return false;
  const want = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)));
  if (!same(ad.subarray(0, 32), want)) return false;
  const flags = ad[32]!;
  if ((flags & FLAG_UP) === 0 || (flags & FLAG_UV) === 0) return false;
  if (op === "get") {
    if (expect.credentialId === undefined) return false;
    const picked = bytes(expect.credentialId, 2048);
    if (!picked || !same(picked, id)) return false;
    if (expect.optionsJson !== undefined) {
      const allowed = allowedIds(expect.optionsJson);
      if (allowed === null) return false;
      if (allowed.length > 0 && !allowed.some((a) => { const b = bytes(a, 2048); return b !== null && same(b, id); })) return false;
    }
    return true;
  }
  // create: attested credential data = AAGUID (16) ‖ id length (2, BE) ‖ id ‖ COSE key.
  if ((flags & FLAG_AT) === 0 || ad.length < 55) return false;
  const n = (ad[53]! << 8) | ad[54]!;
  return ad.length >= 55 + n && same(ad.subarray(55, 55 + n), id);
}
