// The pure parts of the /ceremony page (api.md §4.5): fragment parsing, the WebAuthn JSON forms,
// the callback URL, the texts. No DOM access here, so node:test can run it (test/unit/).

/** The custom-scheme return (api.md §4.5): delivered only to the app that started the ceremony. */
export const CALLBACK_BASE = "pvault-auth://ceremony-done";

// ---- base64url (crypto §1.1: no padding) ---------------------------------------------------------

const B64URL = /^[A-Za-z0-9_-]*$/;

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strict base64url without padding; `null` on anything else (including non-canonical tails). */
export function b64urlDecode(s: string): Uint8Array | null {
  if (!B64URL.test(s) || s.length % 4 === 1) return null;
  let bin: string;
  try {
    bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  } catch {
    return null;
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return b64urlEncode(out) === s ? out : null;
}

function bytes(v: ArrayBuffer | ArrayBufferView): Uint8Array {
  return v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
}

// ---- the ceremony id -----------------------------------------------------------------------------

/**
 * The ceremony id from the URL fragment (`#id=<22 base64url chars>` = 16 bytes, api.md §1.3/§4.5).
 * Only the fragment is read: the id never travels in a query string, path or `Referer`. `null` if
 * missing or malformed.
 */
export function parseFragment(hash: string): string | null {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  if (raw === "") return null;
  let params: URLSearchParams;
  try {
    params = new URLSearchParams(raw);
  } catch {
    return null;
  }
  const ids = params.getAll("id");
  if (ids.length !== 1) return null;
  const id = ids[0] ?? "";
  if (id.length !== 22) return null;
  const decoded = b64urlDecode(id);
  return decoded !== null && decoded.length === 16 ? id : null;
}

/** `pvault-auth://ceremony-done?id=<id>` (api.md §4.5); carries nothing secret. */
export function callbackUrl(id: string): string {
  if (parseFragment(`id=${id}`) !== id) throw new Error("not a ceremony id");
  return `${CALLBACK_BASE}?id=${id}`;
}

// ---- the server's ceremony object ----------------------------------------------------------------

export type Kind = "enrol" | "stepup" | "login" | "key_add" | "signup_register";

export interface Registered {
  readonly credentialId: string;
  readonly credentialFingerprint: string;
  readonly aaguid: string;
  readonly model: string;
}

export interface Ceremony {
  readonly kind: Kind;
  readonly purpose: string | null;
  readonly deviceName: string | null;
  readonly platform: string | null;
  readonly fingerprint: string | null;
  readonly options: Record<string, unknown>;
  readonly expiresAt: number;
  readonly satisfied: boolean;
  readonly registered: Registered | null;
}

const KINDS: readonly Kind[] = ["enrol", "stepup", "login", "key_add", "signup_register"];

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function optString(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

export function parseRegistered(v: unknown): Registered | null {
  if (!isObject(v)) return null;
  const { credential_id, credential_fingerprint, aaguid, model } = v;
  if (typeof credential_id !== "string" || typeof credential_fingerprint !== "string") return null;
  return {
    credentialId: credential_id,
    credentialFingerprint: credential_fingerprint,
    aaguid: typeof aaguid === "string" ? aaguid : "",
    model: typeof model === "string" ? model : "",
  };
}

/** `GET /v1/ceremonies/{id}` (api.md §4.5); `null` if the shape is wrong. Unknown fields are ignored (§1.3). */
export function parseCeremony(v: unknown): Ceremony | null {
  if (!isObject(v)) return null;
  const kind = v["kind"];
  if (typeof kind !== "string" || !(KINDS as readonly string[]).includes(kind)) return null;
  const options = v["options"];
  const expiresAt = v["expires_at"];
  if (!isObject(options) || typeof expiresAt !== "number" || typeof v["satisfied"] !== "boolean") return null;
  return {
    kind: kind as Kind,
    purpose: optString(v["purpose"]),
    deviceName: optString(v["device_name"]),
    platform: optString(v["platform"]),
    fingerprint: optString(v["fingerprint"]),
    options,
    expiresAt,
    satisfied: v["satisfied"],
    registered: parseRegistered(v["registered"]),
  };
}

export function isRegistration(kind: Kind): boolean {
  return kind === "key_add" || kind === "signup_register";
}

/**
 * `registered` from this page's own `POST` answer, only if it names the credential this page's own
 * `create()` returned (`ownId` = base64url of its `rawId`); otherwise `null` and the page says not to
 * confirm anything in the app (api.md §4.5 "Who answered a registration", review P78G-1). Both sides
 * are canonical unpadded base64url, so equal ids are equal strings.
 */
export function ownRegistration(registered: Registered | null, ownId: string): Registered | null {
  if (registered === null) return null;
  const mine = b64urlDecode(ownId);
  if (mine === null || mine.length === 0) return null;
  return registered.credentialId === ownId ? registered : null;
}

/**
 * What the page does after a successful POST (api.md §4.5, §16 feedback row; orchestrator
 * 2026-11-17). Registrations wait for a tap on "Back to the app", so the user can read
 * `credential_fingerprint` + `model` and compare them in the app (TM-R53, "Who answered a
 * registration"). Assertions return to the app at once, with the same button as a fallback.
 */
export function afterSuccess(kind: Kind): "confirm" | "redirect" {
  return isRegistration(kind) ? "confirm" : "redirect";
}

// ---- WebAuthn options: JSON → the forms navigator.credentials takes ------------------------------

function decodeField(v: unknown, what: string): Uint8Array<ArrayBuffer> {
  const b = typeof v === "string" ? b64urlDecode(v) : null;
  if (b === null) throw new Error(`options: ${what} is not base64url`);
  return new Uint8Array(b);
}

function descriptors(v: unknown, what: string): PublicKeyCredentialDescriptor[] | undefined {
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v)) throw new Error(`options: ${what} is not a list`);
  return v.map((d, i) => {
    if (!isObject(d)) throw new Error(`options: ${what}[${i}]`);
    const out: PublicKeyCredentialDescriptor = { type: "public-key", id: decodeField(d["id"], `${what}[${i}].id`) };
    if (Array.isArray(d["transports"])) out.transports = d["transports"].filter((t): t is AuthenticatorTransport => typeof t === "string");
    return out;
  });
}

/**
 * `PublicKeyCredential.parseCreationOptionsFromJSON` for browsers without it (WebAuthn L3 §5.1.7):
 * the binary members (`challenge`, `user.id`, `excludeCredentials[].id`) are decoded, everything else
 * (`userVerification: "required"`, `hints`, `attestation`, `extensions`, …) is passed through as the
 * server sent it.
 */
export function creationOptionsFromJSON(json: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const user = json["user"];
  if (!isObject(user)) throw new Error("options: user");
  const out = {
    ...json,
    challenge: decodeField(json["challenge"], "challenge"),
    user: { ...user, id: decodeField(user["id"], "user.id") },
  } as unknown as PublicKeyCredentialCreationOptions;
  const exclude = descriptors(json["excludeCredentials"], "excludeCredentials");
  if (exclude !== undefined) out.excludeCredentials = exclude;
  else delete (out as { excludeCredentials?: unknown }).excludeCredentials;
  return out;
}

/** `PublicKeyCredential.parseRequestOptionsFromJSON` for browsers without it. */
export function requestOptionsFromJSON(json: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const out = { ...json, challenge: decodeField(json["challenge"], "challenge") } as unknown as PublicKeyCredentialRequestOptions;
  const allow = descriptors(json["allowCredentials"], "allowCredentials");
  if (allow !== undefined) out.allowCredentials = allow;
  else delete (out as { allowCredentials?: unknown }).allowCredentials;
  return out;
}

// ---- the credential → its toJSON() form ----------------------------------------------------------

/** The members of a `PublicKeyCredential` the manual `toJSON()` reads (structural, so tests can fake it). */
export interface CredentialLike {
  readonly id: string;
  readonly rawId: ArrayBuffer;
  readonly type: string;
  readonly authenticatorAttachment?: string | null;
  readonly response: {
    readonly clientDataJSON: ArrayBuffer;
    readonly attestationObject?: ArrayBuffer;
    readonly authenticatorData?: ArrayBuffer;
    readonly signature?: ArrayBuffer;
    readonly userHandle?: ArrayBuffer | null;
    getTransports?(): string[];
  };
  getClientExtensionResults(): Record<string, unknown>;
}

function extensionResultsToJSON(r: Record<string, unknown>): Record<string, unknown> {
  // Binary outputs (e.g. prf, largeBlob) become base64url, as toJSON() does; plain values stay.
  const conv = (v: unknown): unknown => {
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return b64urlEncode(bytes(v as ArrayBuffer));
    if (Array.isArray(v)) return v.map(conv);
    if (isObject(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, conv(x)]));
    return v;
  };
  return conv(r) as Record<string, unknown>;
}

/**
 * `PublicKeyCredential.toJSON()` (WebAuthn L3 `RegistrationResponseJSON` / `AuthenticationResponseJSON`)
 * for browsers without it. The server reads `id`, `rawId`, `type`, `response.*` and
 * `clientExtensionResults`; extra members are ignored (api.md §2).
 */
export function credentialToJSON(c: CredentialLike): Record<string, unknown> {
  const r = c.response;
  const response: Record<string, unknown> = { clientDataJSON: b64urlEncode(bytes(r.clientDataJSON)) };
  if (r.attestationObject !== undefined) {
    response["attestationObject"] = b64urlEncode(bytes(r.attestationObject));
    if (typeof r.getTransports === "function") response["transports"] = r.getTransports();
  } else {
    if (r.authenticatorData === undefined || r.signature === undefined) throw new Error("credential: not an assertion or attestation");
    response["authenticatorData"] = b64urlEncode(bytes(r.authenticatorData));
    response["signature"] = b64urlEncode(bytes(r.signature));
    if (r.userHandle) response["userHandle"] = b64urlEncode(bytes(r.userHandle));
  }
  const out: Record<string, unknown> = {
    id: c.id,
    rawId: b64urlEncode(bytes(c.rawId)),
    type: c.type,
    response,
    clientExtensionResults: extensionResultsToJSON(c.getClientExtensionResults()),
  };
  if (c.authenticatorAttachment) out["authenticatorAttachment"] = c.authenticatorAttachment;
  return out;
}

// ---- texts ---------------------------------------------------------------------------------------

const PURPOSES: Readonly<Record<string, string>> = {
  key_add: "add a security key",
  key_remove: "remove a security key",
  kit_regen: "make a new recovery kit",
  rotate_keys: "rotate the account keys",
  revoke: "sign out another device",
  recover_cancel: "cancel an account recovery",
  policy: "change the account policy",
  mp_change: "change the master password",
  restore: "restore from a backup",
  reanchor: "re-anchor a vault",
  export: "export the vault",
};

const PLATFORMS: Readonly<Record<string, string>> = {
  android: "Android",
  ios: "iPhone / iPad",
  linux: "Linux",
  cli: "Linux (command line)",
  extension: "browser extension",
  web: "web viewer",
  macos: "macOS",
  windows: "Windows",
};

export function platformLabel(p: string | null): string {
  if (p === null) return "unknown";
  return PLATFORMS[p] ?? p;
}

/** Heading and one-line explanation of what the security key is asked to do. */
export function describe(c: Pick<Ceremony, "kind" | "purpose">): { title: string; what: string } {
  switch (c.kind) {
    case "enrol":
      return { title: "Add a new device", what: "Your security key confirms that this device may join your vault." };
    case "stepup": {
      const p = c.purpose !== null ? PURPOSES[c.purpose] : undefined;
      return {
        title: "Confirm with your security key",
        what: p !== undefined ? `The app asks for your security key to ${p}.` : "The app asks for your security key to confirm an action.",
      };
    }
    case "login":
      return { title: "Sign in", what: "Your security key confirms this sign-in." };
    case "key_add":
      return { title: "Register a security key", what: "The security key you touch is added to your account." };
    case "signup_register":
      return { title: "Register a security key", what: "The security key you touch is registered for your new account." };
  }
}

/** The JSON error body of api.md §1.7, reduced to what the texts need. */
export interface ApiErrorInfo {
  readonly status: number;
  readonly code: string | null;
  readonly reason: string | null;
  readonly retryAfterS: number | null;
}

export function parseApiError(status: number, body: unknown): ApiErrorInfo {
  const e = isObject(body) && isObject(body["error"]) ? body["error"] : null;
  const details = e !== null && isObject(e["details"]) ? e["details"] : null;
  return {
    status,
    code: e !== null ? optString(e["code"]) : null,
    reason: details !== null ? optString(details["reason"]) : null,
    retryAfterS: e !== null && typeof e["retry_after_s"] === "number" ? e["retry_after_s"] : null,
  };
}

const WEBAUTHN_REASONS: Readonly<Record<string, string>> = {
  wrong_origin: "The answer came from the wrong address. Close this page and start again in the app.",
  wrong_rp_id: "The security key answered for another site. Try again.",
  uv_missing: "Your security key didn't check its PIN. Set a PIN on the key and try again.",
  synced_credential: "That was a synced passkey, not a hardware security key. Use your YubiKey.",
  // api.md §20.1 (install policy: certified models from the FIDO MDS, or YubiKeys only): IP-8.
  not_allowed_authenticator:
    "This security key isn't one of the models this server accepts. Use another hardware key (a YubiKey 5 always works), and allow the browser to see its make and model when it asks.",
  not_certified: "This security key model isn't FIDO certified to the level this server asks for. Use another model.",
  compromised_model: "This security key model has a known security problem, so this server refuses it. Use another model.",
  excluded_credential: "This security key is already registered. Use another one.",
  unknown_credential: "This security key isn't one of the keys allowed here. Use another registered key.",
  possible_clone: "The server refused this security key (its counter went backwards). Use your other key.",
  invalid_response: "The security key's answer wasn't accepted. Try again.",
};

/**
 * What went wrong, for the user. `final` = the ceremony can't be answered any more (start again in
 * the app); otherwise the page offers to try again (a failed answer leaves the ceremony open, §2).
 */
export function apiErrorText(e: ApiErrorInfo): { text: string; final: boolean } {
  switch (e.code) {
    case "ceremony_expired":
      return { text: "This request has expired or was already answered. Start again in the app.", final: true };
    case "not_found":
      return { text: "This request doesn't exist. Start again in the app.", final: true };
    case "bad_request":
      return { text: "This link is broken. Start again in the app.", final: true };
    case "webauthn_failed":
      return {
        text: (e.reason !== null ? WEBAUTHN_REASONS[e.reason] : undefined) ?? "The security key's answer wasn't accepted. Try again.",
        final: false,
      };
    case "rate_limited": {
      const wait = e.retryAfterS !== null && e.retryAfterS > 0 ? `${Math.ceil(e.retryAfterS)} seconds` : "a minute";
      return { text: `Too many attempts. Wait ${wait} and try again.`, final: false };
    }
    case "gate_denied":
      return { text: "This device isn't allowed to reach Password Vault.", final: true };
    case "client_too_old":
      return { text: "This page is out of date. Reload it.", final: true };
    case "unavailable":
      return { text: "Password Vault is unavailable right now. Try again in a moment.", final: false };
    case "mds_unavailable":
      // api.md §20.2: no verified list of certified key models on the server yet.
      return { text: "Password Vault can't check security key models right now. Try again later.", final: false };
    default:
      if (e.status === 404) return { text: "This request doesn't exist. Start again in the app.", final: true };
      if (e.status === 410) return { text: "This request has expired or was already answered. Start again in the app.", final: true };
      if (e.status === 400) return { text: "This link is broken. Start again in the app.", final: true };
      return { text: `Password Vault refused the request (HTTP ${e.status}). Try again.`, final: false };
  }
}

/** A `navigator.credentials` failure, by `DOMException.name`. */
export function webauthnErrorText(name: string, registration: boolean): string {
  switch (name) {
    case "NotAllowedError":
      return "Cancelled, or the security key wasn't touched in time. Try again.";
    case "InvalidStateError":
      return registration
        ? "This security key is already registered. Use another one."
        : "This security key can't answer this request. Use a registered key.";
    case "SecurityError":
      return "This browser won't use a security key on this page. Open the link in Chrome or Safari.";
    case "NotSupportedError":
      return "This browser can't use this security key. Use a YubiKey 5 with Chrome or Safari.";
    case "AbortError":
      return "Cancelled. Try again.";
    case "ConstraintError":
      return "Your security key needs a PIN. Set one and try again.";
    default:
      return "The security key step failed. Try again.";
  }
}

/** `HH:MM` local time of `ms`. */
export function clockTime(ms: number): string {
  const d = new Date(ms);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

// ---- the account's UI theme (data-model §2.9) ----------------------------------------------------

export type ThemeId = "graphite" | "signal" | "kreatura";

/**
 * The theme this page is drawn in, from the value the web viewer cached on this origin (`theme` in its
 * IndexedDB): the same rule as pvault-wasm's `themeFromCache` (this page loads no WASM), so exactly
 * "signal" or "kreatura" is that theme and anything else, a missing value included, is graphite. Never from the URL.
 */
export function themeFromCached(v: unknown): ThemeId {
  return v === "signal" || v === "kreatura" ? v : "graphite";
}

/** The viewer's database and the one key this page reads from it (read-only; web/viewer/src/device.ts). */
export const VIEWER_DB = "pvault-viewer";
export const VIEWER_STORE = "device";
export const THEME_KEY = "theme";
