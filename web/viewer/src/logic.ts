// The pure parts of the web viewer (D38, api.md §4.16): error texts, the idle timer (D22), the
// clipboard clear rule, the list state, the WebAuthn JSON forms, the device name, small formatting.
// No DOM access here, so node:test can run it (test/unit/).

import { allowedPasteCall } from "./paste-logic.js";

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

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// ---- the ceremony (WebEnrolment / WebLogin `ceremonyJson()`) -------------------------------------

export interface CeremonyInfo {
  readonly ceremonyId: string;
  readonly kind: string;
  readonly options: Record<string, unknown>;
  readonly expiresAt: number;
}

/** `{ceremony_id, kind, options, expires_at}`; `null` if the shape is wrong. */
export function parseCeremony(json: string): CeremonyInfo | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!isObject(v)) return null;
  const { ceremony_id, kind, options, expires_at } = v;
  if (typeof ceremony_id !== "string" || typeof kind !== "string" || !isObject(options) || typeof expires_at !== "number") return null;
  return { ceremonyId: ceremony_id, kind, options, expiresAt: expires_at };
}

// ---- WebAuthn options JSON → navigator.credentials.get (as web/ceremony/src/logic.ts) -------------

function decodeField(v: unknown, what: string): Uint8Array<ArrayBuffer> {
  const b = typeof v === "string" ? b64urlDecode(v) : null;
  if (b === null) throw new Error(`options: ${what} is not base64url`);
  return new Uint8Array(b);
}

/**
 * `PublicKeyCredential.parseRequestOptionsFromJSON` for browsers without it (WebAuthn L3 §5.1.7): the
 * binary members (`challenge`, `allowCredentials[].id`) are decoded, everything else
 * (`userVerification: "required"`, `hints`, `extensions`, …) is passed through as the server sent it.
 */
export function requestOptionsFromJSON(json: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const out = { ...json, challenge: decodeField(json["challenge"], "challenge") } as unknown as PublicKeyCredentialRequestOptions;
  const allow = json["allowCredentials"];
  if (allow === undefined || allow === null) {
    delete (out as { allowCredentials?: unknown }).allowCredentials;
    return out;
  }
  if (!Array.isArray(allow)) throw new Error("options: allowCredentials is not a list");
  out.allowCredentials = allow.map((d, i) => {
    if (!isObject(d)) throw new Error(`options: allowCredentials[${i}]`);
    const c: PublicKeyCredentialDescriptor = { type: "public-key", id: decodeField(d["id"], `allowCredentials[${i}].id`) };
    if (Array.isArray(d["transports"])) c.transports = d["transports"].filter((t): t is AuthenticatorTransport => typeof t === "string");
    return c;
  });
  return out;
}

/** The members of an assertion `PublicKeyCredential` the manual `toJSON()` reads. */
export interface AssertionLike {
  readonly id: string;
  readonly rawId: ArrayBuffer;
  readonly type: string;
  readonly authenticatorAttachment?: string | null;
  readonly response: {
    readonly clientDataJSON: ArrayBuffer;
    readonly authenticatorData: ArrayBuffer;
    readonly signature: ArrayBuffer;
    readonly userHandle?: ArrayBuffer | null;
  };
  getClientExtensionResults(): Record<string, unknown>;
}

function extensionResultsToJSON(r: Record<string, unknown>): Record<string, unknown> {
  const conv = (v: unknown): unknown => {
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return b64urlEncode(bytes(v as ArrayBuffer));
    if (Array.isArray(v)) return v.map(conv);
    if (isObject(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, conv(x)]));
    return v;
  };
  return conv(r) as Record<string, unknown>;
}

/** `PublicKeyCredential.toJSON()` of an assertion (`AuthenticationResponseJSON`) for browsers without it. */
export function assertionToJSON(c: AssertionLike): Record<string, unknown> {
  const r = c.response;
  if (r.authenticatorData === undefined || r.signature === undefined) throw new Error("credential: not an assertion");
  const response: Record<string, unknown> = {
    clientDataJSON: b64urlEncode(bytes(r.clientDataJSON)),
    authenticatorData: b64urlEncode(bytes(r.authenticatorData)),
    signature: b64urlEncode(bytes(r.signature)),
  };
  if (r.userHandle) response["userHandle"] = b64urlEncode(bytes(r.userHandle));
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

// ---- errors → words ------------------------------------------------------------------------------

/**
 * What the page does after an error:
 * - `retry`: say it, stay where the user is (try again);
 * - `mp`: back to the sign-in form, the master password typed again;
 * - `reenrol`: set this browser up again (MP + one touch, `WebEnrolment` with the stored state);
 * - `session`: the session is over: lock, reload, the sign-in shows "Your session ended";
 * - `native`: stop; only a native app can help ("Open Password Vault on your computer");
 * - `verify`: the server's data didn't verify: lock and reload, then say so (crypto §5, TM-R3).
 */
export type ErrorAction = "retry" | "mp" | "reenrol" | "session" | "native" | "verify";

export interface ErrorInfo {
  readonly text: string;
  readonly action: ErrorAction;
}

export const OPEN_NATIVE = "Open Password Vault on your computer.";
export const REENROL_TEXT = "Set up this browser again: enter your master password and touch your key.";
/** An item a newer version saved: shown, but no value from it (choice made, owner to confirm). */
export const NEWER_VERSION_TEXT = "This item was saved by a newer version. Open it in the desktop app.";

const SESSION_CODES = new Set([
  "session_expired",
  "session_ended",
  "session_node_mismatch",
  "unauthenticated",
  "locked",
  "not_signed_in",
  "device_revoked",
  "csrf",
  "not_a_web_session",
  "unexpected_token",
]);

/** Core verification failures of the synced data (pvault-core manifest / chain / restore checks). */
const VERIFY_CODES = new Set([
  "rollback",
  "fork",
  "wrong_chain",
  "chain_gap",
  "bad_signature",
  "bad_prev_signature",
  "head_mismatch",
  "head_key_mismatch",
  "checkpoint_mismatch",
  "missing_checkpoint",
  "epoch_decreased",
  "vault_key_epoch_decreased",
  "vault_epoch_mismatch",
  "epoch_jump",
  "epoch_mismatch",
  "epoch_key_conflict",
  "stale_epoch",
  "unknown_epoch",
  "item_hash_mismatch",
  "item_missing",
  "item_revision_mismatch",
  "item_unlisted",
  "item_vault_mismatch",
  "vault_missing",
  "vault_unlisted",
  "grant_hash_mismatch",
  "bundle_hash_mismatch",
  "key_mismatch",
  "recovery_gen_decreased",
  "recovery_gen_not_bumped",
  "reanchor_refused",
  "duplicate_item",
  "unsorted",
  "manifest_invalid",
  "protocol",
]);

/** Restore / rollback situations only a native app can confirm (api.md §5.2a, crypto §5.5). */
const NATIVE_CODES = new Set([
  "native_reanchor_required",
  "chain_unavailable",
  "restore_below_hwm",
  "restore_not_confirmed",
  "restore_not_needed",
  "restore_replayed",
  "restore_unknown_epoch",
  "native_app_required",
  "account_id_changed",
  "kdf_below_floor",
  "kdf_downgraded",
  "kdf_mismatch",
  "state_newer_version",
  "forbidden",
]);

/** The words for an error code (`Error.message` of a WASM call, or the page's own codes). */
export function errorText(code: string): ErrorInfo {
  switch (code) {
    case "invalid_credentials":
      return { text: "Wrong username or master password. Try again.", action: "mp" };
    case "kdf_changed_mp_refused":
      return { text: "Your master password was changed on another device. Sign in with the new one.", action: "mp" };
    case "not_utf8":
      return { text: "The master password couldn't be read. Type it again.", action: "mp" };
    case "reenrol_required":
    case "bad_device_state":
    case "bad_device_key":
      return { text: REENROL_TEXT, action: "reenrol" };
    case "reauth_locked":
      return { text: "Too many wrong master passwords. Signing out.", action: "session" };
    case "webauthn_failed":
      return { text: "Your security key's answer wasn't accepted. Try again.", action: "mp" };
    case "webauthn_required":
    case "ceremony_expired":
    case "login_used":
    case "enrolment_used":
    case "already_processed":
      return { text: "The security key step expired. Sign in again.", action: "mp" };
    case "bad_credential_json":
      return { text: "This browser's security key answer couldn't be read. Try again.", action: "mp" };
    // Keyless mode (crypto §26.4, IP-8): the approval by a signed-in device. Texts as the desktop app's.
    case "approval_denied":
      return { text: "The sign-in was denied on another device. Start again if it was you.", action: "mp" };
    case "approval_expired":
      return { text: "The code expired before it was approved. Start again for a new code.", action: "mp" };
    case "approval_used":
      return { text: "This approval was already used. Start again.", action: "mp" };
    case "approval_required":
    case "no_approval":
    case "approval_ended":
      return { text: "This approval can't continue. Start again.", action: "mp" };
    case "source_not_allowed":
      return { text: "Password Vault doesn't accept a sign-in from this network. Connect through your usual network, then try again.", action: "retry" };
    case "keyless_not_allowed":
      return { text: "This installation doesn't allow accounts without security keys. Use the desktop app.", action: "native" };
    case "signer_failed":
      return { text: "This browser couldn't use its device key. Try again.", action: "mp" };
    case "transport":
      return { text: "Could not reach Password Vault. Check that Tailscale is connected, then try again.", action: "retry" };
    case "rate_limited":
      return { text: "Too many attempts. Wait a minute and try again.", action: "retry" };
    case "gate_denied":
      return { text: "This device isn't allowed to reach Password Vault.", action: "retry" };
    case "client_too_old":
      return { text: "This page is out of date. Reload it.", action: "retry" };
    case "unavailable":
    case "upstream_unavailable":
    case "internal":
      return { text: "Password Vault is unavailable right now. Try again in a moment.", action: "retry" };
    case "busy":
      return { text: "Still working on the last step. Try again in a moment.", action: "retry" };
    case "reauth_required":
      return { text: "Enter your master password to copy from this item.", action: "retry" };
    case "binary_value":
      return { text: "This value isn't text. Copy it in the desktop app.", action: "retry" };
    case "newer_version":
      return { text: NEWER_VERSION_TEXT, action: "retry" };
    case "no_totp":
      return { text: "This item has no one-time code.", action: "retry" };
    case "no_such_field":
    case "unknown_item":
    case "unknown_vault":
      return { text: "This item isn't there any more.", action: "retry" };
    case "clipboard":
      return { text: "Couldn't copy: the browser didn't allow it.", action: "retry" };
    case "no_webauthn":
      return { text: "This browser can't use a security key. Use Chrome, Edge, Firefox or Safari.", action: "native" };
    case "storage":
      return { text: "This browser won't let the page keep its sign-in data (private window?). Use a normal window.", action: "native" };
    default:
      if (SESSION_CODES.has(code)) return { text: "Your session ended. Sign in again.", action: "session" };
      if (NATIVE_CODES.has(code)) return { text: OPEN_NATIVE, action: "native" };
      if (VERIFY_CODES.has(code)) {
        return { text: "The vault data from the server didn't verify, so the viewer stopped. " + OPEN_NATIVE, action: "verify" };
      }
      return { text: `Something went wrong (${code}). Try again.`, action: "retry" };
  }
}

/** A `navigator.credentials.get` failure, by `DOMException.name`. */
export function webauthnErrorText(name: string): string {
  switch (name) {
    case "NotAllowedError":
      return "Cancelled, or the security key wasn't touched in time. Try again.";
    case "InvalidStateError":
      return "This security key can't answer this request. Use a registered key.";
    case "SecurityError":
      return "This browser won't use a security key on this page.";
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

/** The code of a WASM error (`Error.message`), or `"unknown"`. */
export function codeOf(e: unknown): string {
  const m = e instanceof Error ? e.message : typeof e === "string" ? e : "";
  return /^[a-z][a-z0-9_]{0,63}$/.test(m) ? m : "unknown";
}

// ---- why the last session ended (carried across the reload) ---------------------------------------

/**
 * The only thing the page keeps in `sessionStorage`: why it reloaded, as one of these codes (no
 * secret, no id). The sign-in screen reads it once, removes it and shows the banner.
 */
export type EndReason = "idle" | "absolute" | "session" | "verify" | "native" | "forgotten" | "forgotten_offline" | "forgotten_blocked";

const END_REASONS: readonly EndReason[] = ["idle", "absolute", "session", "verify", "native", "forgotten", "forgotten_offline", "forgotten_blocked"];

export function parseEndReason(v: string | null): EndReason | null {
  return v !== null && (END_REASONS as readonly string[]).includes(v) ? (v as EndReason) : null;
}

/** The sign-in banner for a reason: a bold first sentence and the rest. */
export function endReasonText(r: EndReason, idleMinutes: number): { strong: string; rest: string; tone: "attention" | "danger" | "safe" } {
  switch (r) {
    case "idle":
      return {
        strong: `Signed out after ${idleMinutes} minutes without activity.`,
        rest: "The web viewer keeps short sessions. Sign in again to continue.",
        tone: "attention",
      };
    case "absolute":
      return { strong: "Your 12-hour web session ended.", rest: "Sign in again.", tone: "attention" };
    case "session":
      return { strong: "Your session ended.", rest: "Sign in again to continue.", tone: "attention" };
    case "verify":
      return {
        strong: "The viewer stopped: the vault data from the server didn't verify.",
        rest: "Open Password Vault on your computer before you sign in here again.",
        tone: "danger",
      };
    case "native":
      return { strong: "The web viewer can't open this vault right now.", rest: OPEN_NATIVE, tone: "danger" };
    case "forgotten":
      return { strong: "This browser was forgotten.", rest: "Signing in here sets it up again (master password + security key).", tone: "safe" };
    case "forgotten_offline":
      return {
        strong: "This browser's data was deleted, but the server couldn't be told.",
        rest: "The old device stays in the desktop app's device list until you revoke it there.",
        tone: "attention",
      };
    case "forgotten_blocked":
      return {
        strong: "This browser's device was revoked, but another Password Vault tab is keeping its data.",
        rest: "Close the other Password Vault tabs; the data is deleted once they are closed.",
        tone: "attention",
      };
  }
}

// ---- idle lock (D22: 15 min) and the session's end ------------------------------------------------

/** D22: the desktop/web idle lock (owner, 2026-11-18: 15 minutes for the viewer). */
export const IDLE_LIMIT_MS = 15 * 60 * 1000;

/** What the page must do at `now`: keep going, or end the session for one of these reasons. */
export function sessionVerdict(now: number, lastActivity: number, absoluteExpiresAt: number, idleLimitMs = IDLE_LIMIT_MS): "ok" | "idle" | "absolute" {
  if (now >= absoluteExpiresAt) return "absolute";
  if (now - lastActivity >= idleLimitMs) return "idle";
  return "ok";
}

/** Whole minutes left before the idle lock, rounded up (≥ 1 while the session runs). */
export function idleMinutesLeft(now: number, lastActivity: number, idleLimitMs = IDLE_LIMIT_MS): number {
  const left = idleLimitMs - (now - lastActivity);
  return Math.max(1, Math.ceil(left / 60_000));
}

/** The header line: "Read-only · signs out in N min". */
export function statusLine(minutes: number): string {
  return `Read-only · signs out in ${minutes} min`;
}

// ---- clipboard (D22: cleared after 30 s, best effort in a page) ------------------------------------

export const CLIPBOARD_CLEAR_MS = 30_000;

/** The page's newest copy: the SHA-256 of the value (never the value, review I1) and when it was made. */
export interface CopyRecord {
  readonly digest: string;
  readonly at: number;
  /** When it is due, after `at` (ms): 30 s (D22), sooner for a TOTP code whose period ends first (TM-R62). */
  readonly ttl?: number;
}

/**
 * What the page does with its copy record (D22, best effort), checked when the 30 s are up, whenever
 * the page gets focus back or becomes visible, and at lock / sign out / forget (`ending`):
 *
 * - `"forget"`: the clipboard (when the page may read it) holds something else: drop the record.
 * - `"wait"`: less than 30 s passed (and not ending), or the page has no focus (a page can only write
 *   the clipboard while focused): keep the record, try again at the next focus.
 * - `"clear"`: write the empty string; the record goes once that write succeeded.
 *
 * `current` is the clipboard's SHA-256, `undefined` when the page can't read it.
 */
export function clipboardStep(o: {
  readonly record: CopyRecord;
  readonly now: number;
  readonly ending: boolean;
  readonly hasFocus: boolean;
  readonly current: string | undefined;
}): "forget" | "wait" | "clear" {
  if (o.current !== undefined && o.current !== o.record.digest) return "forget";
  if (!o.ending && o.now - o.record.at < (o.record.ttl ?? CLIPBOARD_CLEAR_MS)) return "wait";
  if (!o.hasFocus) return "wait";
  return "clear";
}

// ---- the list --------------------------------------------------------------------------------------

export type ItemType = "login" | "secure_note" | "card" | "identity" | "ssh_key" | "keyring_secret" | "form_recipe" | "unknown";

export interface ListRow {
  readonly vaultId: string;
  readonly itemId: string;
  readonly type: ItemType;
  readonly title: string;
  readonly subtitle: string | null;
  readonly hosts: readonly string[];
  readonly sensitive: boolean;
  /** Item icons (data-model §17): a login's icon key (hex SHA-256) or null (letter tile). */
  readonly icon: string | null;
}

const TYPES: readonly ItemType[] = ["login", "secure_note", "card", "identity", "ssh_key", "keyring_secret", "form_recipe", "unknown"];

function str(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

/** `WebSession.search()` JSON → rows; malformed entries are dropped. */
export function parseList(json: string): ListRow[] {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return [];
  }
  if (!Array.isArray(v)) return [];
  const out: ListRow[] = [];
  for (const r of v) {
    if (!isObject(r)) continue;
    const vaultId = str(r["vault_id"]);
    const itemId = str(r["item_id"]);
    const title = str(r["title"]);
    const type = str(r["type"]);
    if (vaultId === null || itemId === null || title === null || type === null) continue;
    out.push({
      vaultId,
      itemId,
      type: (TYPES as readonly string[]).includes(type) ? (type as ItemType) : "unknown",
      title,
      subtitle: str(r["subtitle"]),
      hosts: Array.isArray(r["hosts"]) ? r["hosts"].filter((h): h is string => typeof h === "string") : [],
      sensitive: r["sensitive"] === true,
      icon: iconKeyOf(r["icon"]),
    });
  }
  return out;
}

/** The second line of a list row (board: "alice · git.example.com"). */
export function rowSubline(r: ListRow): string {
  const parts = [r.subtitle, r.hosts[0] ?? null].filter((p): p is string => p !== null && p !== "");
  if (parts.length > 0) return parts.join(" · ");
  return TYPE_LABELS[r.type];
}

export const TYPE_LABELS: Readonly<Record<ItemType, string>> = {
  login: "Login",
  secure_note: "Secure note",
  card: "Card",
  identity: "Identity",
  ssh_key: "SSH key",
  keyring_secret: "Keyring secret",
  form_recipe: "Form recipe",
  unknown: "Item",
};

/** The text above the list: "3 results for “for”", or the item count when there is no query. */
export function listHead(query: string, count: number): string {
  const q = query.trim();
  if (q === "") return count === 1 ? "1 item" : `${count} items`;
  return `${count} ${count === 1 ? "result" : "results"} for “${q}”`;
}

/** The search box's placeholder: "Search 412 items". */
export function searchPlaceholder(total: number): string {
  return total === 1 ? "Search 1 item" : `Search ${total} items`;
}

// ---- item icons (data-model §17; read-only, D38) ------------------------------------------------------

/** 64 × 64 × 4: the RGBA the core hands out for a stored icon (ICONS stage 3, icons-sharp). */
export const ICON_RGBA_LEN = 64 * 64 * 4;
/** 32 × 32 × 4: a legacy (stage 2) stored icon, still shown, scaled smoothly. */
export const LEGACY_ICON_RGBA_LEN = 32 * 32 * 4;

/**
 * The edge of a square RGBA from `WebSession.itemIcon`: 64 (16384 bytes) or 32 (4096 bytes, legacy),
 * else null (letter tile).
 */
export function iconSide(rgba: Uint8Array): number | null {
  if (rgba.length === ICON_RGBA_LEN) return 64;
  if (rgba.length === LEGACY_ICON_RGBA_LEN) return 32;
  return null;
}

/** A list row's icon key, or null (absent, null or malformed: the letter tile). */
export function iconKeyOf(v: unknown): string | null {
  return typeof v === "string" && /^[0-9a-f]{64}$/.test(v) ? v : null;
}

/** At most this many decoded icons are kept in the page's memory. */
export const ICON_CACHE_MAX = 500;

/**
 * A row's icon pixels from the page cache, decoded once per key by `load` (the core's
 * `WebSession.itemIcon`): null = no key, no icon or anything wrong (letter tile). Never throws. An
 * error (`busy` during a sync, `unknown_item`) isn't remembered, so the next render asks again. The
 * cache is RAM only and goes with the session.
 */
export function cachedIcon(cache: Map<string, Uint8Array | null>, key: string | null, load: () => Uint8Array | undefined | null): Uint8Array | null {
  if (key === null) return null;
  if (cache.has(key)) return cache.get(key) ?? null;
  let v: Uint8Array | null;
  try {
    const r = load();
    v = r instanceof Uint8Array && iconSide(r) !== null ? r : null;
  } catch {
    return null;
  }
  cache.set(key, v);
  while (cache.size > ICON_CACHE_MAX) {
    const first = cache.keys().next();
    if (first.done) break;
    cache.delete(first.value);
  }
  return v;
}

/** Largest canvas backing store edge for an icon tile. */
export const MAX_BACKING_PX = 512;

/**
 * The canvas backing store edge for a tile of `cssPx` CSS pixels at `dpr` (devicePixelRatio): the
 * tile's size in physical pixels, rounded, 1..MAX_BACKING_PX. Non-finite or non-positive inputs count as 1.
 */
export function backingPx(cssPx: number, dpr: number): number {
  const c = Number.isFinite(cssPx) && cssPx > 0 ? cssPx : 1;
  const d = Number.isFinite(dpr) && dpr > 0 ? dpr : 1;
  return Math.min(MAX_BACKING_PX, Math.max(1, Math.round(c * d)));
}

/** The 2D context parts `paintIcon` uses. */
export interface IconContext {
  imageSmoothingEnabled: boolean;
  imageSmoothingQuality: ImageSmoothingQuality;
  clearRect(x: number, y: number, w: number, h: number): void;
  putImageData(img: ImageData, x: number, y: number): void;
  drawImage(src: CanvasImageSource, sx: number, sy: number, sw: number, sh: number, dx: number, dy: number, dw: number, dh: number): void;
}

/** The canvas parts `paintIcon` uses. */
export interface IconCanvas {
  width: number;
  height: number;
  getContext(kind: "2d"): IconContext | null;
}

/** What `paintIcon` needs from the page (main.ts gives the DOM ones; tests give fakes). */
export interface PaintDeps {
  /** A `side` × `side` scratch canvas, off the DOM. */
  readonly scratch: (side: number) => (IconCanvas & CanvasImageSource) | null;
  readonly makeImage: (data: Uint8ClampedArray<ArrayBuffer>, w: number, h: number) => ImageData;
}

/**
 * Draws a stored icon (64×64, or 32×32 legacy) on `canvas` for a tile of `cssPx` CSS pixels at `dpr`:
 * backing store `backingPx(cssPx, dpr)` (the CSS size stays the tile class's), the pixels put on a
 * scratch canvas at their own size and drawn scaled with smoothing on, quality "high" (ICONS stage 3:
 * never nearest neighbour). False (the letter stays) for a wrong length or no 2D context.
 */
export function paintIcon(canvas: IconCanvas, rgba: Uint8Array, cssPx: number, dpr: number, deps: PaintDeps): boolean {
  const side = iconSide(rgba);
  if (side === null) return false;
  const src = deps.scratch(side);
  const sctx = src?.getContext("2d") ?? null;
  if (!src || !sctx) return false;
  sctx.putImageData(deps.makeImage(new Uint8ClampedArray(rgba), side, side), 0, 0);
  const px = backingPx(cssPx, dpr);
  canvas.width = px;
  canvas.height = px;
  const ctx = canvas.getContext("2d");
  if (!ctx) return false;
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = "high";
  ctx.clearRect(0, 0, px, px);
  ctx.drawImage(src, 0, 0, side, side, 0, 0, px, px);
  return true;
}

/** The media query that stops matching when devicePixelRatio moves away from `dpr`. */
export function dprQuery(dpr: number): string {
  return `(resolution: ${dpr}dppx)`;
}

/** The board's five tile hues; an item gets one from its title (stable, no meaning). */
export const HUES = ["sky", "lime", "rose", "lilac", "sand"] as const;
export type Hue = (typeof HUES)[number];

export function hueOf(title: string): Hue {
  let h = 0;
  for (const ch of title.toLowerCase()) h = (h * 31 + (ch.codePointAt(0) ?? 0)) >>> 0;
  return HUES[h % HUES.length] ?? "sky";
}

/** The tile letter: the title's first letter or digit, upper-cased ("?" when there is none). */
export function tileLetter(title: string): string {
  for (const ch of title) if (/[\p{L}\p{N}]/u.test(ch)) return ch.toLocaleUpperCase();
  return "?";
}

/**
 * The list/detail state (one responsive page): the query, the open item, and on a narrow screen
 * whether the item or the results are shown ("← Results" goes back).
 */
export interface ViewState {
  readonly query: string;
  readonly open: { readonly vaultId: string; readonly itemId: string } | null;
  /** Narrow layout: the item is shown instead of the list. Ignored when wide. */
  readonly showItem: boolean;
}

export type ViewAction =
  | { readonly kind: "query"; readonly query: string }
  | { readonly kind: "open"; readonly vaultId: string; readonly itemId: string }
  | { readonly kind: "back" }
  | { readonly kind: "gone" };

export const INITIAL_VIEW: ViewState = { query: "", open: null, showItem: false };

export function reduceView(s: ViewState, a: ViewAction): ViewState {
  switch (a.kind) {
    case "query":
      return { ...s, query: a.query, showItem: false };
    case "open":
      return { ...s, open: { vaultId: a.vaultId, itemId: a.itemId }, showItem: true };
    case "back":
      return { ...s, showItem: false };
    case "gone":
      return { ...s, open: null, showItem: false };
  }
}

// ---- the item ---------------------------------------------------------------------------------------

export interface FieldView {
  readonly id: string;
  readonly label: string;
  readonly kind: string;
  readonly concealed: boolean;
  readonly copyable: boolean;
  /** Set only for a non-secret (overview) value. */
  readonly value: string | null;
}

export interface ItemView {
  readonly vaultId: string;
  readonly itemId: string;
  readonly type: ItemType;
  readonly title: string;
  readonly subtitle: string | null;
  readonly urls: readonly string[];
  readonly hosts: readonly string[];
  readonly hasTotp: boolean;
  readonly sensitive: boolean;
  readonly newerVersion: boolean;
  readonly attachmentCount: number;
  readonly fields: readonly FieldView[];
}

/** `WebSession.item()` JSON → the view; `null` if malformed. */
export function parseItem(json: string): ItemView | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!isObject(v)) return null;
  const vaultId = str(v["vault_id"]);
  const itemId = str(v["item_id"]);
  const title = str(v["title"]);
  const type = str(v["type"]);
  if (vaultId === null || itemId === null || title === null || type === null || !Array.isArray(v["fields"])) return null;
  const fields: FieldView[] = [];
  for (const f of v["fields"]) {
    if (!isObject(f)) continue;
    const id = str(f["id"]);
    const label = str(f["label"]);
    if (id === null || label === null) continue;
    const concealed = f["concealed"] !== false;
    fields.push({
      id,
      label,
      kind: str(f["kind"]) ?? "text",
      concealed,
      copyable: f["copyable"] !== false,
      value: concealed ? null : str(f["value"]),
    });
  }
  const strings = (x: unknown): string[] => (Array.isArray(x) ? x.filter((h): h is string => typeof h === "string") : []);
  return {
    vaultId,
    itemId,
    type: (TYPES as readonly string[]).includes(type) ? (type as ItemType) : "unknown",
    title,
    subtitle: str(v["subtitle"]),
    urls: strings(v["urls"]),
    hosts: strings(v["hosts"]),
    hasTotp: v["has_totp"] === true,
    sensitive: v["sensitive"] === true,
    newerVersion: v["newer_version"] === true,
    attachmentCount: typeof v["attachment_count"] === "number" ? v["attachment_count"] : 0,
    fields,
  };
}

/** The line under the item title (board: the host). */
export function itemSubline(i: ItemView): string | null {
  return i.hosts[0] ?? i.subtitle ?? null;
}

/** A concealed value as the board draws it: a fixed run of dots (never the value's length). */
export const MASK = "••••••••••••••";

/** A TOTP code grouped for reading: "482913" → "482 913", "12345678" → "1234 5678". */
export function groupCode(code: string): string {
  if (code.length < 6 || code.length % 2 !== 0) return code;
  const h = code.length / 2;
  return `${code.slice(0, h)} ${code.slice(h)}`;
}

export interface TotpNow {
  readonly code: string;
  readonly period: number;
  readonly remainingS: number;
}

/** `WebSession.totp()` JSON; `null` if malformed. The code is a secret: shown, never logged. */
export function parseTotp(json: string): TotpNow | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!isObject(v) || typeof v["code"] !== "string" || typeof v["period"] !== "number" || typeof v["remaining_s"] !== "number") return null;
  return { code: v["code"], period: v["period"], remainingS: v["remaining_s"] };
}

// ---- the sync report ---------------------------------------------------------------------------------

/** Whether the sync report shows a recovery in progress (`recovery` is pending or claimed, §4.12). */
export function recoveryPending(syncJson: string): boolean {
  let v: unknown;
  try {
    v = JSON.parse(syncJson);
  } catch {
    return false;
  }
  if (!isObject(v) || !isObject(v["recovery"])) return false;
  const s = v["recovery"]["state"];
  return s === "pending" || s === "claimed";
}

export const RECOVERY_TEXT = "A recovery of this account is pending. If you didn't start it, cancel it in the desktop app.";

// ---- device name (enrolment) -------------------------------------------------------------------------

interface UaBrand {
  readonly brand: string;
  readonly version?: string;
}

/**
 * A plain device name for the enrolment ("Chrome on Linux"), from `navigator.userAgentData` where the
 * browser has it, else the user-agent string. No user input (the board has none).
 */
export function deviceName(uaData: { readonly brands?: readonly UaBrand[]; readonly platform?: string } | undefined, ua: string): string {
  let browser: string | null = null;
  let os: string | null = null;
  if (uaData?.brands) {
    const names = uaData.brands.map((b) => b.brand);
    const pick = ["Microsoft Edge", "Opera", "Brave", "Vivaldi", "Google Chrome", "Chromium"].find((n) => names.includes(n));
    if (pick !== undefined) browser = pick === "Google Chrome" ? "Chrome" : pick === "Microsoft Edge" ? "Edge" : pick;
  }
  if (uaData?.platform) os = osName(uaData.platform);
  if (browser === null) {
    if (/Edg\//.test(ua)) browser = "Edge";
    else if (/OPR\//.test(ua)) browser = "Opera";
    else if (/Firefox\/|FxiOS\//.test(ua)) browser = "Firefox";
    else if (/Chrome\/|CriOS\//.test(ua)) browser = /Chromium\//.test(ua) ? "Chromium" : "Chrome";
    else if (/Safari\//.test(ua)) browser = "Safari";
    else browser = "Browser";
  }
  if (os === null || os === "") {
    if (/iPhone|iPad|iPod/.test(ua)) os = /iPad/.test(ua) ? "iPad" : "iPhone";
    else if (/Android/.test(ua)) os = "Android";
    else if (/Mac OS X|Macintosh/.test(ua)) os = "macOS";
    else if (/Windows/.test(ua)) os = "Windows";
    else if (/CrOS/.test(ua)) os = "ChromeOS";
    else if (/Linux/.test(ua)) os = "Linux";
    else os = null;
  }
  return os !== null ? `${browser} on ${os}` : browser;
}

function osName(p: string): string {
  switch (p) {
    case "macOS":
    case "Windows":
    case "Linux":
    case "Android":
    case "Chrome OS":
    case "ChromeOS":
      return p === "Chrome OS" ? "ChromeOS" : p;
    case "iOS":
      return "iPhone";
    default:
      return p.slice(0, 32);
  }
}

// ---- the transport's path rule -----------------------------------------------------------------------

/** Accepts `/v1/...` paths with an optional query; no fragments, no dot segments, no `//`. */
export function isApiPath(path: string): boolean {
  if (!path.startsWith("/v1/") || path.length > 4096) return false;
  if (path.includes("#") || path.includes("\\") || path.includes("//")) return false;
  const p = path.split("?")[0] ?? "";
  return !p.split("/").some((seg) => seg === "." || seg === ".." || /%2e/i.test(seg) || /%2f/i.test(seg));
}

/** Request headers the core may not set: the browser owns these, and the viewer never sends a token. */
export const FORBIDDEN_HEADERS: ReadonlySet<string> = new Set(["host", "cookie", "origin", "referer", "connection", "content-length", "authorization"]);

/**
 * The read-only allowlist (D38, api.md §4.16), enforced by the transport as well as by the core and
 * the server (review L4): reads, the sign-in / enrolment of this browser, the ceremony answer, the
 * session's refresh and end, (only while "Forget this browser" runs) one device revoke, which the
 * core sends for this device's own id only, and the paste routes (D72 P6, `allowedPasteCall`).
 */
export function allowedCall(method: string, path: string, selfRevoke: boolean): boolean {
  if (!isApiPath(path)) return false;
  // D72 P6 (api.md §18.1): the paste store's routes, the viewer's one write exception (never items).
  if (allowedPasteCall(method, path)) return true;
  const [p, query] = path.split("?", 2) as [string, string | undefined];
  if (method === "GET") {
    // Keyless mode (IP-8): the approval's state while a sign-in or enrolment waits for it (api.md
    // §19.1, row 65), and the delayed actions for the read-only banners (§19.2, row 60): the open
    // ones (`?open=1`) and, for the ended-action notices (D89, IP-9 L7), the full list (no query).
    // Every other query is refused.
    if (query === undefined && /^\/v1\/approvals\/[A-Za-z0-9_-]{22}\/state$/.test(p)) return true;
    if (p === "/v1/actions") return query === "open=1" || query === undefined;
    return p === "/v1/meta" || p === "/v1/sync" || /^\/v1\/vaults\/[A-Za-z0-9_-]{1,64}\/(items|manifests)$/.test(p);
  }
  if (method !== "POST" || query !== undefined) return false;
  if (POSTS.has(p)) return true;
  if (/^\/v1\/ceremonies\/[A-Za-z0-9_-]{22}$/.test(p)) return true;
  return selfRevoke && /^\/v1\/devices\/[A-Za-z0-9_-]{22}\/revoke$/.test(p);
}

const POSTS: ReadonlySet<string> = new Set([
  "/v1/prelogin",
  "/v1/auth/challenge",
  "/v1/auth/login",
  "/v1/enrol/begin",
  "/v1/enrol/finish",
  "/v1/session/refresh",
  "/v1/session/end",
]);

// ---- the account's UI theme (data-model §2.9) ----------------------------------------------------

export type ThemeId = "graphite" | "signal" | "kreatura";

/** Names as the desktop and phone apps show them. */
export const THEME_LABEL: Readonly<Record<ThemeId, string>> = { graphite: "Graphite", signal: "Signal", kreatura: "Kreatura" };

/**
 * A theme id from WebSession.theme() / themeFromCache (already parsed, but the page trusts only these
 * three strings): anything else is graphite.
 */
export function themeId(v: unknown): ThemeId {
  return v === "signal" || v === "kreatura" ? v : "graphite";
}

/**
 * The theme a `WebSession.theme()` value gives: `null` while the session doesn't know it yet (undefined
 * before the first sync), so the page keeps the cached theme and never draws the default for a moment
 * (owner report 2026-11-19); otherwise `themeId`.
 */
export function sessionThemeOf(v: unknown): ThemeId | null {
  return v === undefined || v === null ? null : themeId(v);
}

/** The viewer can't change the theme (read-only, api.md §4.16): it says where to. */
export function themeNote(t: ThemeId): string {
  return `Theme: ${THEME_LABEL[t]}. Change it in the desktop or phone app.`;
}
