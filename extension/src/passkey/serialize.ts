// WebAuthn options → L3 JSON (once, at entry: every member is read exactly once, so page getters
// can't change a value between our read and the browser's, TM-R26), and the L3 JSON of our
// credential → objects the page can use like the browser's own `PublicKeyCredential`.
//
// Runs in the MAIN world (the page's realm): the functions it relies on are captured when the shim
// loads, before any page script runs. A page that patches built-ins later can only corrupt its own
// request; the checks that matter (RP ID, origin) are made from browser data in the core.

import { b64UrlToBytes, bytesToB64Url } from "../shared/b64.js";

type Rec = Record<string, unknown>;

const isArrayBuffer = (v: unknown): v is ArrayBuffer => v instanceof ArrayBuffer;
const isView = ArrayBuffer.isView.bind(ArrayBuffer);

/** A `BufferSource` → base64url of a copy of its bytes. Throws TypeError on anything else. */
export function bufferToB64Url(v: unknown): string {
  if (isArrayBuffer(v)) return bytesToB64Url(new Uint8Array(v.slice(0)));
  if (isView(v)) {
    const view = v as ArrayBufferView;
    return bytesToB64Url(new Uint8Array(view.buffer, view.byteOffset, view.byteLength).slice());
  }
  throw new TypeError("not a BufferSource");
}

function rec(v: unknown): Rec {
  if (typeof v !== "object" || v === null) throw new TypeError("not a dictionary");
  return v as Rec;
}

/** Copies a string member (read once) when present. */
function str(out: Rec, src: Rec, key: string): void {
  const v = src[key];
  if (v === undefined) return;
  if (typeof v !== "string") throw new TypeError(`${key}: not a string`);
  out[key] = v;
}

function descriptors(v: unknown): Rec[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError("not a sequence");
  const items: unknown[] = Array.from(v);
  return items.map((d) => {
    const s = rec(d);
    const out: Rec = { type: String(s["type"]), id: bufferToB64Url(s["id"]) };
    const t = s["transports"];
    if (Array.isArray(t)) out["transports"] = Array.from(t as unknown[], String);
    return out;
  });
}

function extensions(v: unknown): Rec | undefined {
  if (v === undefined) return undefined;
  const e = rec(v);
  // Only credProps is answered (pvault_core::passkey); other extension inputs may hold buffers and
  // are not forwarded.
  return e["credProps"] === true ? { credProps: true } : {};
}

// ---------------------------------------------------------------------------------------------------
// Snapshots (review P4C-1): the page's options are read exactly once, into plain objects with copied
// buffers. Both the JSON for the extension and the browser's own call on the native fallback use the
// snapshot, never the page's object, so a page getter can't tell whether (or how often) anyone looked
// again. Members are the WebAuthn L3 dictionary members; unknown members are dropped.

/** A copy of a `BufferSource`'s bytes as a new `ArrayBuffer`. Throws TypeError on anything else. */
function copyBuffer(v: unknown): ArrayBuffer {
  if (isArrayBuffer(v)) return v.slice(0);
  if (isView(v)) {
    const view = v as ArrayBufferView;
    return new Uint8Array(view.buffer, view.byteOffset, view.byteLength).slice().buffer;
  }
  throw new TypeError("not a BufferSource");
}

/** DOMString conversion, once. */
function domString(v: unknown): string {
  if (typeof v === "symbol") throw new TypeError("not a string");
  return typeof v === "string" ? v : String(v);
}

/** A sequence, iterated once into an array. */
function sequence(v: unknown): unknown[] {
  if (typeof v !== "object" || v === null) throw new TypeError("not a sequence");
  return Array.from(v as Iterable<unknown>);
}

/** Copies the members of `src` named in `keys` (each read once) through `conv`, skipping undefined. */
function members(src: Rec, keys: readonly string[], conv: (v: unknown) => unknown): Rec {
  const out: Rec = {};
  for (const k of keys) {
    const v = src[k];
    if (v !== undefined) out[k] = conv(v);
  }
  return out;
}

/** A plain deep copy of an `extensions` value: enumerable members, buffers copied, no functions. */
function cloneExtension(v: unknown, depth: number): unknown {
  if (typeof v === "function" || typeof v === "symbol") return undefined;
  if (typeof v !== "object" || v === null) return v;
  if (isArrayBuffer(v) || isView(v)) return copyBuffer(v);
  if (depth > 8) throw new TypeError("extensions too deep");
  if (Array.isArray(v)) return Array.from(v as unknown[], (x) => cloneExtension(x, depth + 1));
  const out: Rec = {};
  for (const k in v) {
    const x = cloneExtension((v as Rec)[k], depth + 1);
    if (x !== undefined) out[k] = x;
  }
  return out;
}

function descriptorsSnapshot(v: unknown): Rec[] {
  return sequence(v).map((d) => {
    const s = rec(d);
    const out: Rec = { type: domString(s["type"]), id: copyBuffer(s["id"]) };
    const t = s["transports"];
    if (t !== undefined) out["transports"] = sequence(t).map(domString);
    return out;
  });
}

/** Snapshot of `PublicKeyCredentialCreationOptions` (every member read once). */
export function snapshotCreation(o: unknown): Rec {
  const src = rec(o);
  const out: Rec = {};
  out["rp"] = members(rec(src["rp"]), ["id", "name"], domString);
  const user = rec(src["user"]);
  out["user"] = { id: copyBuffer(user["id"]), ...members(user, ["name", "displayName"], domString) };
  out["challenge"] = copyBuffer(src["challenge"]);
  out["pubKeyCredParams"] = sequence(src["pubKeyCredParams"]).map((p) => {
    const r = rec(p);
    return { type: domString(r["type"]), alg: Number(r["alg"]) };
  });
  const timeout = src["timeout"];
  if (timeout !== undefined) out["timeout"] = Number(timeout);
  const ex = src["excludeCredentials"];
  if (ex !== undefined) out["excludeCredentials"] = descriptorsSnapshot(ex);
  const sel = src["authenticatorSelection"];
  if (sel !== undefined) {
    const s = rec(sel);
    const so = members(s, ["authenticatorAttachment", "residentKey", "userVerification"], domString);
    const rr = s["requireResidentKey"];
    if (rr !== undefined) so["requireResidentKey"] = Boolean(rr);
    out["authenticatorSelection"] = so;
  }
  const hints = src["hints"];
  if (hints !== undefined) out["hints"] = sequence(hints).map(domString);
  const att = src["attestation"];
  if (att !== undefined) out["attestation"] = domString(att);
  const fmts = src["attestationFormats"];
  if (fmts !== undefined) out["attestationFormats"] = sequence(fmts).map(domString);
  const ext = src["extensions"];
  if (ext !== undefined) out["extensions"] = cloneExtension(rec(ext), 0);
  return out;
}

/** Snapshot of `PublicKeyCredentialRequestOptions` (every member read once). */
export function snapshotRequest(o: unknown): Rec {
  const src = rec(o);
  const out: Rec = { challenge: copyBuffer(src["challenge"]) };
  const timeout = src["timeout"];
  if (timeout !== undefined) out["timeout"] = Number(timeout);
  const rpId = src["rpId"];
  if (rpId !== undefined) out["rpId"] = domString(rpId);
  const allow = src["allowCredentials"];
  if (allow !== undefined) out["allowCredentials"] = descriptorsSnapshot(allow);
  const uv = src["userVerification"];
  if (uv !== undefined) out["userVerification"] = domString(uv);
  const hints = src["hints"];
  if (hints !== undefined) out["hints"] = sequence(hints).map(domString);
  const ext = src["extensions"];
  if (ext !== undefined) out["extensions"] = cloneExtension(rec(ext), 0);
  return out;
}

/** `PublicKeyCredentialCreationOptions` → `PublicKeyCredentialCreationOptionsJSON` string. */
export function creationOptionsToJSON(o: unknown): string {
  const src = rec(o);
  const out: Rec = {};
  const rp = rec(src["rp"]);
  const rpOut: Rec = {};
  str(rpOut, rp, "id");
  str(rpOut, rp, "name");
  out["rp"] = rpOut;
  const user = rec(src["user"]);
  const userOut: Rec = { id: bufferToB64Url(user["id"]) };
  str(userOut, user, "name");
  str(userOut, user, "displayName");
  out["user"] = userOut;
  out["challenge"] = bufferToB64Url(src["challenge"]);
  const params = src["pubKeyCredParams"];
  if (!Array.isArray(params)) throw new TypeError("pubKeyCredParams");
  out["pubKeyCredParams"] = Array.from(params as unknown[], (p) => {
    const r = rec(p);
    return { type: String(r["type"]), alg: Number(r["alg"]) };
  });
  const timeout = src["timeout"];
  if (typeof timeout === "number") out["timeout"] = timeout;
  const ex = descriptors(src["excludeCredentials"]);
  if (ex) out["excludeCredentials"] = ex;
  const sel = src["authenticatorSelection"];
  if (sel !== undefined) {
    const s = rec(sel);
    const so: Rec = {};
    str(so, s, "authenticatorAttachment");
    str(so, s, "residentKey");
    str(so, s, "userVerification");
    const rr = s["requireResidentKey"];
    if (typeof rr === "boolean") so["requireResidentKey"] = rr;
    out["authenticatorSelection"] = so;
  }
  str(out, src, "attestation");
  const ext = extensions(src["extensions"]);
  if (ext) out["extensions"] = ext;
  return JSON.stringify(out);
}

/** `PublicKeyCredentialRequestOptions` → `PublicKeyCredentialRequestOptionsJSON` string. */
export function requestOptionsToJSON(o: unknown): string {
  const src = rec(o);
  const out: Rec = { challenge: bufferToB64Url(src["challenge"]) };
  const timeout = src["timeout"];
  if (typeof timeout === "number") out["timeout"] = timeout;
  str(out, src, "rpId");
  const allow = descriptors(src["allowCredentials"]);
  if (allow) out["allowCredentials"] = allow;
  str(out, src, "userVerification");
  const ext = extensions(src["extensions"]);
  if (ext) out["extensions"] = ext;
  return JSON.stringify(out);
}

// ---------------------------------------------------------------------------------------------------
// Credential JSON → objects

function buf(s: unknown): ArrayBuffer {
  if (typeof s !== "string") throw new TypeError("bad credential");
  const b = b64UrlToBytes(s);
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
}

/** Prototypes the objects get, so `instanceof PublicKeyCredential` etc. hold. */
export interface Protos {
  readonly credential: object;
  readonly attestation: object;
  readonly assertion: object;
}

function define(o: object, props: Rec): void {
  for (const [k, value] of Object.entries(props)) {
    Object.defineProperty(o, k, { value, enumerable: true, configurable: false, writable: false });
  }
}

/** A `PublicKeyCredential`-like object from our registration or assertion JSON. */
export function credentialFromJSON(json: string, op: "create" | "get", protos: Protos): object {
  const j = rec(JSON.parse(json));
  const r = rec(j["response"]);
  const ext = rec(j["clientExtensionResults"] ?? {});
  const clientDataJSON = buf(r["clientDataJSON"]);
  const authenticatorData = buf(r["authenticatorData"]);
  const response = Object.create(op === "create" ? protos.attestation : protos.assertion) as object;
  if (op === "create") {
    const attestationObject = buf(r["attestationObject"]);
    const publicKey = buf(r["publicKey"]);
    const alg = Number(r["publicKeyAlgorithm"]);
    const transports = Array.isArray(r["transports"]) ? (r["transports"] as unknown[]).map(String) : [];
    define(response, {
      clientDataJSON,
      attestationObject,
      getAuthenticatorData: () => authenticatorData.slice(0),
      getPublicKey: () => publicKey.slice(0),
      getPublicKeyAlgorithm: () => alg,
      getTransports: () => transports.slice(),
    });
  } else {
    define(response, {
      clientDataJSON,
      authenticatorData,
      signature: buf(r["signature"]),
      userHandle: r["userHandle"] === undefined || r["userHandle"] === null ? null : buf(r["userHandle"]),
    });
  }
  const cred = Object.create(protos.credential) as object;
  const snapshot = JSON.stringify(j);
  define(cred, {
    id: String(j["id"]),
    rawId: buf(j["rawId"]),
    type: "public-key",
    authenticatorAttachment: typeof j["authenticatorAttachment"] === "string" ? j["authenticatorAttachment"] : null,
    response,
    getClientExtensionResults: () => JSON.parse(JSON.stringify(ext)) as unknown,
    toJSON: () => JSON.parse(snapshot) as unknown,
  });
  return cred;
}
