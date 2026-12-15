// The passkey provider's message shapes (PLAN §4 "Passkeys (D5b)", TM-R26):
//
//   page's navigator.credentials (MAIN-world shim, src/passkey/main-world.ts)
//     ──MessageChannel port (handed over once at document_start, event.source checked)──▶
//   isolated content script (src/content/passkey.ts)
//     ──runtime.sendMessage (`passkey.request`)──▶ service worker (src/background/passkey.ts)
//     ──tabs.sendMessage (`passkey.bubbleShow`, one-time token)──▶ the same content script, which
//       inserts the in-page bubble (passkey-bubble.html, extension origin, DC-7) and posts the token in
//     bubble ──runtime.Port `pvault-passkey-bubble` (`pkb.*`)──▶ worker
//     (standalone "Verify", or the fallback where no bubble can be shown)
//     ──windows.create──▶ passkey window (pages/passkey.html, extension origin) ──`passkey.*`──▶ worker
//
// Nothing a page sends says which page it is: the worker takes the frame and top URLs from the
// browser's MessageSender. The options are data for the core's checks (pvault_core::passkey), which
// redo every check against those URLs. Every shape here is validated before use.

import { type Obj, hasExactly, isB64Url, isBool, isInt, isObj, isStr } from "../shared/validate.js";

/** The handshake message the isolated script posts (with the port) to its own window. No data. */
export const PORT_MARKER = "pvault-passkey-port-v1";

/** Longest options JSON (the core's MAX_OPTIONS_JSON). */
export const MAX_OPTIONS_JSON = 64 * 1024;
/** Longest credential JSON coming back. */
export const MAX_CREDENTIAL_JSON = 16 * 1024;
/** Longest MP (messages.ts MAX.mp). */
const MAX_MP = 1024;

export type PasskeyOp = "create" | "get";

/** The DOMException names the shim may reject with. */
export type PasskeyErrorName = "NotAllowedError" | "InvalidStateError" | "AbortError";
const ERROR_NAMES: readonly PasskeyErrorName[] = ["NotAllowedError", "InvalidStateError", "AbortError"];

function isOp(v: unknown): v is PasskeyOp {
  return v === "create" || v === "get";
}

// ---------------------------------------------------------------------------------------------------
// Shim ↔ isolated content script (over the MessageChannel)

export interface ShimRequest {
  readonly id: number;
  readonly op: PasskeyOp;
  /** The `publicKey` member as WebAuthn L3 JSON (serialised once, at entry). */
  readonly options: string;
}

export function parseShimRequest(m: unknown): ShimRequest | null {
  if (!isObj(m) || !hasExactly(m, ["id", "op", "options"])) return null;
  if (!isInt(m["id"], 1, 2 ** 31) || !isOp(m["op"]) || !isStr(m["options"], MAX_OPTIONS_JSON, 2)) return null;
  return m as unknown as ShimRequest;
}

/** Abort of a pending request (the page's AbortSignal). */
export interface ShimAbort {
  readonly id: number;
  readonly abort: true;
}

export function parseShimAbort(m: unknown): ShimAbort | null {
  if (!isObj(m) || !hasExactly(m, ["id", "abort"]) || !isInt(m["id"], 1, 2 ** 31) || m["abort"] !== true) return null;
  return m as unknown as ShimAbort;
}

export type Outcome =
  /** Let the browser do it: call the original `navigator.credentials` function. */
  | { readonly action: "native" }
  /** The credential's L3 `toJSON()` form. */
  | { readonly action: "credential"; readonly credentialJson: string }
  | { readonly action: "error"; readonly name: PasskeyErrorName };

export function parseOutcome(v: unknown): Outcome | null {
  if (!isObj(v)) return null;
  switch (v["action"]) {
    case "native":
      return hasExactly(v, ["action"]) ? { action: "native" } : null;
    case "credential":
      return hasExactly(v, ["action", "credentialJson"]) && isStr(v["credentialJson"], MAX_CREDENTIAL_JSON, 2)
        ? { action: "credential", credentialJson: v["credentialJson"] }
        : null;
    case "error":
      return hasExactly(v, ["action", "name"]) && ERROR_NAMES.includes(v["name"] as PasskeyErrorName)
        ? { action: "error", name: v["name"] as PasskeyErrorName }
        : null;
    default:
      return null;
  }
}

export type ShimReply = Outcome & { readonly id: number };

export function parseShimReply(m: unknown): ShimReply | null {
  if (!isObj(m) || !isInt(m["id"], 1, 2 ** 31)) return null;
  const { id, ...rest } = m;
  const o = parseOutcome(rest);
  return o ? { ...o, id: id as number } : null;
}

// ---------------------------------------------------------------------------------------------------
// Content script → service worker

export type PasskeyContentRequest =
  | {
      readonly type: "passkey.request";
      readonly op: PasskeyOp;
      readonly optionsJson: string;
      /**
       * The frame's permissions policy allows `publickey-credentials-<op>` (read in the isolated
       * world, where the page can't patch `document.permissionsPolicy`). Only consulted for a
       * cross-origin frame (the worker decides that from browser URLs).
       */
      readonly delegated: boolean;
      /**
       * The frame's ancestor origins, nearest first, the top page's last (Chromium
       * `location.ancestorOrigins`, read in the isolated world; `[]` in the top page). The worker checks
       * the last one against the browser's top URL; any cross-origin ancestor makes the request
       * cross-origin (review P4C-6).
       */
      readonly ancestors: readonly string[];
    }
  /** The page aborted its pending request in this document. */
  | { readonly type: "passkey.abort" };

export function isPasskeyContentType(m: unknown): boolean {
  return isObj(m) && (m["type"] === "passkey.request" || m["type"] === "passkey.abort");
}

export function parsePasskeyContentRequest(m: unknown): PasskeyContentRequest | null {
  if (!isObj(m)) return null;
  if (m["type"] === "passkey.abort") return hasExactly(m, ["type"]) ? { type: "passkey.abort" } : null;
  if (m["type"] !== "passkey.request" || !hasExactly(m, ["type", "op", "optionsJson", "delegated", "ancestors"])) return null;
  return isOp(m["op"]) && isStr(m["optionsJson"], MAX_OPTIONS_JSON, 2) && isBool(m["delegated"]) && isAncestors(m["ancestors"])
    ? (m as unknown as PasskeyContentRequest)
    : null;
}

/** Most ancestor origins a request may carry (deeper nesting goes native). */
export const MAX_ANCESTORS = 32;

function isAncestors(v: unknown): v is string[] {
  return Array.isArray(v) && v.length <= MAX_ANCESTORS && v.every((x: unknown) => isStr(x, 2048));
}

/**
 * The frame's ancestor origins (review P4C-6), from the isolated world's `location` (the page can't
 * patch it there). `null` when the browser has no `ancestorOrigins` or reports too many: the caller
 * then lets the browser answer.
 */
export function readAncestorOrigins(loc: unknown): string[] | null {
  const list = (loc as { ancestorOrigins?: { length: number; item(i: number): string | null } } | null)?.ancestorOrigins;
  if (!list || typeof list.length !== "number" || list.length > MAX_ANCESTORS) return null;
  const out: string[] = [];
  for (let i = 0; i < list.length; i++) out.push(String(list.item(i) ?? "null").slice(0, 2048));
  return out;
}

/**
 * Whether this document is a fenced frame (WebAuthn is off there; review P4C-6): Chromium exposes a
 * non-null `window.fence` only inside one.
 */
export function isFencedFrame(win: unknown): boolean {
  try {
    const f = (win as { fence?: unknown } | null)?.fence;
    return f !== undefined && f !== null;
  } catch {
    return true;
  }
}

// ---------------------------------------------------------------------------------------------------
// Confirm window (pages/passkey.html) → service worker

export type PasskeyAnswer = "confirm" | "native" | "cancel";
const ANSWERS: readonly PasskeyAnswer[] = ["confirm", "native", "cancel"];

export type PasskeyPageRequest =
  | { readonly type: "passkey.prompt"; readonly token: string }
  | {
      readonly type: "passkey.answer";
      readonly token: string;
      readonly answer: PasskeyAnswer;
      /** get: the index of the chosen candidate. */
      readonly choice: number | null;
      /** The MP (UV, D24), when the window asked for it. */
      readonly mp: string | null;
      /** create: the vault picked when there is more than one writable vault. */
      readonly vaultId: string | null;
    };

function isToken(v: unknown): v is string {
  return isStr(v, 64, 32) && /^[0-9a-f]+$/.test(v);
}

export function isPasskeyPageType(m: unknown): boolean {
  return isObj(m) && typeof m["type"] === "string" && m["type"].startsWith("passkey.");
}

export function parsePasskeyPageRequest(m: unknown): PasskeyPageRequest | null {
  if (!isObj(m)) return null;
  if (m["type"] === "passkey.prompt") {
    return hasExactly(m, ["type", "token"]) && isToken(m["token"]) ? (m as unknown as PasskeyPageRequest) : null;
  }
  if (m["type"] !== "passkey.answer" || !hasExactly(m, ["type", "token", "answer", "choice", "mp", "vaultId"])) return null;
  const ok =
    isToken(m["token"]) &&
    ANSWERS.includes(m["answer"] as PasskeyAnswer) &&
    (m["choice"] === null || isInt(m["choice"], 0, 255)) &&
    (m["mp"] === null || isStr(m["mp"], MAX_MP, 1)) &&
    (m["vaultId"] === null || isB64Url(m["vaultId"], 64));
  return ok ? (m as unknown as PasskeyPageRequest) : null;
}

/** One passkey the window offers for a `get` (no secret). */
export interface CandidateView {
  readonly userName: string;
  readonly title: string;
  readonly sensitive: boolean;
}

/** What the confirm window shows (no secret). */
export interface PromptView {
  readonly op: PasskeyOp;
  readonly rpId: string;
  /** The calling frame's origin (browser-reported). */
  readonly origin: string;
  /** The top page's origin when the request comes from a cross-origin frame. */
  readonly topOrigin: string | null;
  readonly uvRequired: boolean;
  /** create */
  readonly userName: string | null;
  readonly excluded: boolean;
  /** create: the login the passkey is added to, or null for a new login. */
  readonly addTo: string | null;
  /** create: the account's writable vaults when the owner must pick one. */
  readonly vaults: ReadonlyArray<{ readonly vaultId: string; readonly name: string }> | null;
  /** create: the target login is sensitive (D24): the MP is needed. */
  readonly sensitive: boolean;
  /** get */
  readonly candidates: readonly CandidateView[];
  /** get: the account picked in the bubble (the window starts on it). */
  readonly choice: number;
  /**
   * The vault is locked (review P4C-1: the window opens anyway, so a page can't learn the lock state);
   * the window asks the owner to unlock from the toolbar and asks again.
   */
  readonly locked: boolean;
  /**
   * Why the vault can't answer (`no_passkey`, a core check code like `passkey_rp_id_invalid`): the
   * window offers "Use another device" and Cancel only.
   */
  readonly problem: string | null;
}

export function parsePromptView(v: unknown): PromptView | null {
  if (!isObj(v)) return null;
  const keys = ["op", "rpId", "origin", "topOrigin", "uvRequired", "userName", "excluded", "addTo", "vaults", "sensitive", "candidates", "choice", "locked", "problem"];
  if (!hasExactly(v, keys)) return null;
  const strOrNull = (x: unknown, max = 2048): boolean => x === null || isStr(x, max);
  if (!isOp(v["op"]) || !isStr(v["rpId"], 256, 1) || !isStr(v["origin"], 2048, 1) || !strOrNull(v["topOrigin"])) return null;
  if (!isBool(v["uvRequired"]) || !isBool(v["excluded"]) || !isBool(v["sensitive"]) || !strOrNull(v["userName"]) || !strOrNull(v["addTo"])) return null;
  if (!isBool(v["locked"]) || !strOrNull(v["problem"], 64) || !isInt(v["choice"], 0, 255)) return null;
  const vaults = v["vaults"];
  if (vaults !== null && !(Array.isArray(vaults) && vaults.every((x) => isObj(x) && hasExactly(x, ["vaultId", "name"]) && isB64Url(x["vaultId"], 64) && isStr(x["name"], 1024)))) {
    return null;
  }
  const c = v["candidates"];
  if (!Array.isArray(c) || c.length > 256) return null;
  if (!c.every((x: unknown) => isObj(x) && hasExactly(x as Obj, ["userName", "title", "sensitive"]) && isStr((x as Obj)["userName"], 2048) && isStr((x as Obj)["title"], 2048) && isBool((x as Obj)["sensitive"]))) {
    return null;
  }
  return v as unknown as PromptView;
}

/**
 * Whether this document's permissions policy lets it use WebAuthn `op` (delegation to a frame). Read
 * in the isolated world; a missing policy API counts as "not delegated".
 */
export function policyAllows(doc: unknown, op: PasskeyOp): boolean {
  const feature = op === "create" ? "publickey-credentials-create" : "publickey-credentials-get";
  type Policy = { allowsFeature(f: string): boolean };
  const d = doc as { permissionsPolicy?: Policy; featurePolicy?: Policy };
  const policy = d.permissionsPolicy ?? d.featurePolicy;
  try {
    return policy !== undefined && policy.allowsFeature(feature) === true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------
// The in-page bubble (passkey-bubble.html; DC-7, TM-R27). "Use passkey?" / "Save passkey?" in an
// extension-origin iframe the content script of the calling frame inserts; its context comes only from
// the worker over the port, after it redeems the one-time token the content script posts in.

/** Port the bubble opens to the service worker. */
export const BUBBLE_PORT = "pvault-passkey-bubble";
/** Packaged path of the bubble (web-accessible, use_dynamic_url). */
export const BUBBLE_PATH = "passkey-bubble.html";
/** The window message the content script posts the one-time token with. */
export const BUBBLE_TOKEN_MESSAGE = "pvault-passkey-bubble-token";
/** The content script's "your place or size changed" message: the arming clock starts again. */
export const BUBBLE_MOVED_MESSAGE = "pvault-passkey-bubble-moved";

/** Worker → the calling document's content script (tabs.sendMessage by documentId). */
export type BubbleCommand = { readonly type: "passkey.bubbleShow"; readonly token: string } | { readonly type: "passkey.bubbleClose" };

export function parseBubbleCommand(m: unknown): BubbleCommand | null {
  if (!isObj(m)) return null;
  if (m["type"] === "passkey.bubbleClose") return hasExactly(m, ["type"]) ? { type: "passkey.bubbleClose" } : null;
  if (m["type"] === "passkey.bubbleShow") return hasExactly(m, ["type", "token"]) && isToken(m["token"]) ? { type: "passkey.bubbleShow", token: m["token"] } : null;
  return null;
}

/**
 * What the owner chose in the bubble. `verify` (standalone): open the passkey window to type the MP
 * there (never in the page, DC-7). `confirm`: paired (the desktop app asks), or the OK of an excluded
 * create (nothing is made). `native`: "Use another device". `cancel`.
 */
export type BubbleAnswer = "verify" | "confirm" | "native" | "cancel";
const BUBBLE_ANSWERS: readonly BubbleAnswer[] = ["verify", "confirm", "native", "cancel"];

/** Bubble → worker. */
export type BubbleMessage =
  /** `origin`: the origin of the window that posted the token (the calling frame's), checked by the worker. */
  | { readonly type: "pkb.hello"; readonly token: string; readonly origin: string }
  /** Ask for the view again (the bubble polls while the vault is locked). */
  | { readonly type: "pkb.refresh" }
  | { readonly type: "pkb.answer"; readonly answer: BubbleAnswer; readonly choice: number | null; readonly vaultId: string | null };

export function parseBubbleMessage(m: unknown): BubbleMessage | null {
  if (!isObj(m)) return null;
  switch (m["type"]) {
    case "pkb.hello":
      return hasExactly(m, ["type", "token", "origin"]) && isToken(m["token"]) && isStr(m["origin"], 2048, 1) ? (m as unknown as BubbleMessage) : null;
    case "pkb.refresh":
      return hasExactly(m, ["type"]) ? { type: "pkb.refresh" } : null;
    case "pkb.answer":
      return hasExactly(m, ["type", "answer", "choice", "vaultId"]) &&
        BUBBLE_ANSWERS.includes(m["answer"] as BubbleAnswer) &&
        (m["choice"] === null || isInt(m["choice"], 0, 255)) &&
        (m["vaultId"] === null || isB64Url(m["vaultId"], 64))
        ? (m as unknown as BubbleMessage)
        : null;
    default:
      return null;
  }
}

/**
 * Worker → bubble. `pkb.view`: what to show (no secret; `paired`: the desktop app verifies).
 * `pkb.status`: `window` (standalone: type the MP in the passkey window), `desktop` (paired: confirm in
 * the desktop app). `pkb.error`: a retryable error of the last answer.
 */
export type BubbleUpdate =
  | { readonly type: "pkb.view"; readonly view: PromptView; readonly paired: boolean }
  | { readonly type: "pkb.status"; readonly status: "window" | "desktop" }
  | { readonly type: "pkb.error"; readonly error: string };

export function parseBubbleUpdate(m: unknown): BubbleUpdate | null {
  if (!isObj(m)) return null;
  switch (m["type"]) {
    case "pkb.view": {
      if (!hasExactly(m, ["type", "view", "paired"]) || !isBool(m["paired"])) return null;
      const view = parsePromptView(m["view"]);
      return view ? { type: "pkb.view", view, paired: m["paired"] } : null;
    }
    case "pkb.status":
      return hasExactly(m, ["type", "status"]) && (m["status"] === "window" || m["status"] === "desktop") ? { type: "pkb.status", status: m["status"] } : null;
    case "pkb.error":
      return hasExactly(m, ["type", "error"]) && isStr(m["error"], 64, 1) ? { type: "pkb.error", error: m["error"] } : null;
    default:
      return null;
  }
}
