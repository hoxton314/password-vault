// WebAuthn L3 JSON ↔ the ArrayBuffer forms `navigator.credentials.get` takes and returns (api.md §2
// "WebAuthn policy": the server sends `PublicKeyCredentialRequestOptions` JSON, base64url binary, and
// takes the credential's `toJSON()` form). The setup page prefers the browser's own
// `PublicKeyCredential.parseRequestOptionsFromJSON` / `credential.toJSON()`; these hand-written
// conversions are the fallback (and are what the unit tests pin).

import { b64UrlToBytes, bytesToB64Url } from "./b64.js";
import { isObj, isStr } from "./validate.js";

export interface RequestOptionsJSON {
  readonly challenge: string;
  readonly timeout?: number;
  readonly rpId?: string;
  readonly allowCredentials?: ReadonlyArray<{ readonly type: string; readonly id: string; readonly transports?: readonly string[] }>;
  readonly userVerification?: string;
  readonly hints?: readonly string[];
  readonly extensions?: Record<string, unknown>;
}

/** The ceremony object of api.md §2, as `Enrolment.ceremonyJson()` returns it. */
export interface Ceremony {
  readonly ceremonyId: string;
  readonly kind: string;
  readonly options: RequestOptionsJSON;
}

function buf(b64url: string): ArrayBuffer {
  const b = b64UrlToBytes(b64url);
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
}

/** Parses the ceremony JSON. Accepts `options` either as the `publicKey` member or wrapped in `{publicKey}`. */
export function parseCeremony(json: string): Ceremony | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!isObj(v) || !isStr(v["ceremony_id"], 128, 1) || !isStr(v["kind"], 64, 1)) return null;
  let options = v["options"];
  if (isObj(options) && isObj(options["publicKey"])) options = options["publicKey"];
  if (!isObj(options) || !isStr(options["challenge"], 1024, 1)) return null;
  if (options["allowCredentials"] !== undefined) {
    const ac = options["allowCredentials"];
    if (!Array.isArray(ac) || !ac.every((c) => isObj(c) && isStr(c["id"], 1024, 1) && isStr(c["type"], 32))) return null;
  }
  return { ceremonyId: v["ceremony_id"], kind: v["kind"], options: options as unknown as RequestOptionsJSON };
}

/** JSON request options → `PublicKeyCredentialRequestOptions` (binary members as ArrayBuffers). */
export function requestOptionsFromJSON(o: RequestOptionsJSON): PublicKeyCredentialRequestOptions {
  const out: PublicKeyCredentialRequestOptions & { hints?: readonly string[] } = {
    challenge: buf(o.challenge),
  };
  if (o.timeout !== undefined) out.timeout = o.timeout;
  if (o.rpId !== undefined) out.rpId = o.rpId;
  if (o.userVerification !== undefined) out.userVerification = o.userVerification as UserVerificationRequirement;
  if (o.allowCredentials !== undefined) {
    out.allowCredentials = o.allowCredentials.map((c) => {
      const d: PublicKeyCredentialDescriptor = { type: c.type as PublicKeyCredentialType, id: buf(c.id) };
      if (c.transports !== undefined) d.transports = [...c.transports] as AuthenticatorTransport[];
      return d;
    });
  }
  if (o.hints !== undefined) out.hints = [...o.hints];
  if (o.extensions !== undefined) out.extensions = { ...o.extensions } as AuthenticationExtensionsClientInputs;
  return out;
}

/** The parts of a `PublicKeyCredential` (assertion) the JSON form needs. */
export interface AssertionLike {
  readonly id: string;
  readonly rawId: ArrayBuffer;
  readonly type: string;
  readonly authenticatorAttachment?: string | null;
  readonly response: {
    readonly clientDataJSON: ArrayBuffer;
    readonly authenticatorData: ArrayBuffer;
    readonly signature: ArrayBuffer;
    readonly userHandle: ArrayBuffer | null;
  };
  getClientExtensionResults(): Record<string, unknown>;
}

/** An assertion → its WebAuthn L3 `toJSON()` form (AuthenticationResponseJSON). */
export function assertionToJSON(c: AssertionLike): Record<string, unknown> {
  const enc = (b: ArrayBuffer): string => bytesToB64Url(new Uint8Array(b));
  const response: Record<string, unknown> = {
    clientDataJSON: enc(c.response.clientDataJSON),
    authenticatorData: enc(c.response.authenticatorData),
    signature: enc(c.response.signature),
  };
  if (c.response.userHandle !== null) response["userHandle"] = enc(c.response.userHandle);
  const out: Record<string, unknown> = {
    id: c.id,
    rawId: enc(c.rawId),
    type: c.type,
    response,
    clientExtensionResults: c.getClientExtensionResults(),
  };
  if (c.authenticatorAttachment) out["authenticatorAttachment"] = c.authenticatorAttachment;
  return out;
}
