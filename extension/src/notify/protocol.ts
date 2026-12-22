// Message shapes of the save/update feature that aren't page or content requests (those are in
// src/shared/messages.ts): the save bar's port, service worker → content messages, and the pending
// save view. Every parser refuses extra keys and bounds every string (TM-R27).

import { MAX } from "../shared/messages.js";
import { hasExactly, isBool, isObj, isStr } from "../shared/validate.js";
import { isCountryCode, parseAccepted } from "../shared/identity.js";
import { parseCardAccepted } from "../shared/card.js";

/** Port the save bar iframe (notify.html) opens to the service worker. */
export const NOTIFY_PORT = "pvault-notify";
/** Packaged path of the save bar (web-accessible, use_dynamic_url). */
export const NOTIFY_PATH = "notify.html";
/** The window message the content script posts the one-time token with (DC-7). */
export const NOTIFY_TOKEN_MESSAGE = "pvault-notify-token";
/**
 * The save bar's box (board 14 E-InPage "Save login?" / "Update password?"): a fixed bubble at the top
 * right of the top frame. Its size never depends on what the bar shows (the content script sets it before
 * the bar knows), so the page learns nothing from it.
 */
export const NOTIFY_W = 340;
export const NOTIFY_H = 172;
export const NOTIFY_MARGIN = 12;
/** The content script's "your geometry changed" message: restart the 500 ms visibility clock (P4A-1). */
export const NOTIFY_MOVED_MESSAGE = "pvault-notify-moved";

// ---------------------------------------------------------------------------------------------------
// Save bar iframe → service worker

export type NotifyMessage =
  /** `origin`: the origin of the window that posted the token (the page's), checked by the worker (P4A-9). */
  | { readonly type: "notify.hello"; readonly token: string; readonly origin: string }
  | { readonly type: "notify.refresh" }
  | { readonly type: "notify.save" }
  | { readonly type: "notify.update" }
  /** D115 (form-fill.md §13.3): "Save as new" on an "Update password?" prompt. */
  | { readonly type: "notify.saveNew" }
  /** D115 (§13.2): "Never here" on a "Save login?" prompt. */
  | { readonly type: "notify.never" }
  | { readonly type: "notify.dismiss" }
  /** F3 (form-fill.md §11.7): "Save address" / "Save as new"; `country` when the form had none. */
  | { readonly type: "notify.idSave"; readonly accepted: readonly string[]; readonly country: string | null }
  /** F3: "Update <identity>" with the changes kept ticked. */
  | { readonly type: "notify.idUpdate"; readonly accepted: readonly string[]; readonly country: string | null }
  /** F4 (form-fill.md §12.7): "Save card"; `saveCvv` = "Also save the security code" (unticked by default). */
  | { readonly type: "notify.cardSave"; readonly accepted: readonly string[]; readonly saveCvv: boolean }
  /** F4: "Update <card>" with the changes kept ticked (`cvv` only when ticked). */
  | { readonly type: "notify.cardUpdate"; readonly accepted: readonly string[]; readonly saveCvv: boolean };

export function parseNotifyMessage(m: unknown): NotifyMessage | null {
  if (!isObj(m) || !isStr(m["type"], 32)) return null;
  switch (m["type"]) {
    case "notify.hello":
      return hasExactly(m, ["type", "token", "origin"]) && isStr(m["token"], MAX.token, 32) && /^[0-9a-f]+$/.test(m["token"]) && isStr(m["origin"], 2048, 1)
        ? (m as NotifyMessage)
        : null;
    case "notify.refresh":
    case "notify.save":
    case "notify.update":
    case "notify.saveNew":
    case "notify.never":
    case "notify.dismiss":
      return hasExactly(m, ["type"]) ? (m as NotifyMessage) : null;
    case "notify.idSave":
    case "notify.idUpdate":
      return hasExactly(m, ["type", "accepted", "country"]) && parseAccepted(m["accepted"]) !== null && (m["country"] === null || isCountryCode(m["country"])) ? (m as NotifyMessage) : null;
    case "notify.cardSave":
    case "notify.cardUpdate":
      return hasExactly(m, ["type", "accepted", "saveCvv"]) && parseCardAccepted(m["accepted"]) !== null && typeof m["saveCvv"] === "boolean" ? (m as NotifyMessage) : null;
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------------------------------
// The pending save as the bar and the popup see it (no secrets)

export interface PendingSave {
  readonly host: string;
  readonly username: string;
  readonly action: "new" | "update";
  /** The password came from the generator, not from a submitted form. */
  readonly generated: boolean;
  /** An update of a sensitive (D24) item: only the popup commits it, after asking for the MP. */
  readonly sensitive: boolean;
}

export function parsePendingSave(v: unknown): PendingSave | null {
  if (!isObj(v) || !hasExactly(v, ["host", "username", "action", "generated", "sensitive"])) return null;
  if (!isStr(v["host"], 256, 1) || !isStr(v["username"], MAX.username) || !isBool(v["generated"]) || !isBool(v["sensitive"])) return null;
  if (v["action"] !== "new" && v["action"] !== "update") return null;
  return v as unknown as PendingSave;
}

/** Service worker → bar. */
export type NotifyUpdate =
  | { readonly type: "notify.context"; readonly pending: PendingSave | null; readonly identity?: unknown; readonly card?: unknown }
  | { readonly type: "notify.result"; readonly done: "saved" | "updated" | "same" | "dismissed" | "never" }
  | { readonly type: "notify.error"; readonly error: string };

// ---------------------------------------------------------------------------------------------------
// Service worker → content script (tabs.sendMessage; documentId except for the ping)

/** Remove the save bar from this document. */
export interface SaveBarClose {
  readonly type: "save.barClose";
}

/** Fill a generated password into this (top) document's new-password fields. */
export interface GeneratedApply {
  readonly type: "generated.apply";
  /** The origin the service worker addressed; re-checked against `location.origin` (DC-8). */
  readonly origin: string;
  readonly password: string;
}

/**
 * Asks the tab's top frame to introduce itself (it answers with a `content.savePending` request, which
 * carries its browser-set documentId). No data; addressed by frameId 0 because the documentId is what
 * we're asking for.
 */
export interface SavePing {
  readonly type: "save.ping";
}

export function parseSaveBarClose(m: unknown): SaveBarClose | null {
  return isObj(m) && m["type"] === "save.barClose" && hasExactly(m, ["type"]) ? { type: "save.barClose" } : null;
}

export function parseSavePing(m: unknown): SavePing | null {
  return isObj(m) && m["type"] === "save.ping" && hasExactly(m, ["type"]) ? { type: "save.ping" } : null;
}

export function parseGeneratedApply(m: unknown): GeneratedApply | null {
  if (!isObj(m) || m["type"] !== "generated.apply" || !hasExactly(m, ["type", "origin", "password"])) return null;
  return isStr(m["origin"], 2048, 1) && isStr(m["password"], MAX.password, 1) ? (m as unknown as GeneratedApply) : null;
}
