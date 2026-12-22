// Shapes of the JSON strings the WASM binding returns (BRIEF-P4 "WASM API contract"), with parsers.
// The binding is ours, but its output is still checked before anything renders it: a parse failure is
// an error code (`bad_wasm_output`), never a half-rendered object.

import { type RotationFlags, parseRotationFlags } from "./rotation-autofill.js";
import { type Obj, hasOnly, isB64Url, isBool, isInt, isObj, isStr } from "./validate.js";
import { iconKeyOf } from "./item-icon.js";

export interface MatchFlags {
  readonly copy_only: boolean;
  readonly cross_origin_frame: boolean;
  readonly insecure_page: boolean;
  /** Further flags the core may add; booleans only. */
  readonly [flag: string]: boolean;
}

export interface MatchEntry {
  readonly vault_id: string;
  readonly item_id: string;
  readonly title: string;
  readonly username: string | null;
  /** Match tier; null for siblings (the binding leaves `tier` out there). */
  readonly tier: string | null;
  readonly flags: MatchFlags;
  readonly has_totp: boolean;
  /** D24: the password/code needs the MP again (`reauthenticate`). */
  readonly sensitive: boolean;
  /** Siblings only: the host the item is stored for. */
  readonly stored_host: string | null;
  /** Phase 6 (PHASE6-IPC §3, §4): always set by the parser (absent in the JSON = not rotating). */
  readonly rotation?: RotationFlags;
  /**
   * F2 (form-fill.md §10.6): matches only, the item's field corrections for the frame's host. Always
   * set by the parser ([] when absent or malformed: a bad element never hides the row).
   */
  readonly field_corrections?: readonly FieldCorrection[];
}

/** A field's anchor (form-fill.md §10.1): what the core compares; built by the core only. */
export interface FieldAnchor {
  readonly label: string;
  readonly ordinal: number;
  readonly count: number;
  readonly input_type: string;
  readonly intent: string;
  readonly name?: string;
  readonly id?: string;
}

/** One correction on a match row. */
export interface FieldCorrection {
  readonly id: string;
  readonly kind: string;
  readonly field: FieldAnchor;
}

/** The core's anchor JSON, checked (limits of form-fill.md §10.1), or null. */
export function parseFieldAnchor(v: unknown): FieldAnchor | null {
  if (!isObj(v)) return null;
  const optStr = (x: unknown, max: number): boolean => x === undefined || isStr(x, max);
  if (
    // The core counts 128 characters; UTF-16 units can be twice that.
    !isStr(v["label"], 256) ||
    !isInt(v["ordinal"], 0, 199) ||
    !isInt(v["count"], 1, 200) ||
    !isStr(v["input_type"], 32) ||
    !isStr(v["intent"], 32) ||
    !optStr(v["name"], 128) ||
    !optStr(v["id"], 128)
  ) {
    return null;
  }
  return v as unknown as FieldAnchor;
}

/** One element the extension can't read is left out (inert), never the item's other corrections. */
function parseCorrections(v: unknown): FieldCorrection[] {
  if (!Array.isArray(v)) return [];
  const out: FieldCorrection[] = [];
  for (const c of v.slice(0, 64)) {
    if (!isObj(c) || !isB64Url(c["id"], 32) || !isStr(c["kind"], 32, 1)) continue;
    const field = parseFieldAnchor(c["field"]);
    if (field) out.push({ id: c["id"], kind: c["kind"], field });
  }
  return out;
}

export interface MatchResult {
  readonly matches: readonly MatchEntry[];
  readonly siblings: readonly MatchEntry[];
  readonly context_warning: string | null;
}

export interface SearchEntry {
  readonly vault_id: string;
  readonly item_id: string;
  readonly title: string;
  readonly username: string | null;
  readonly hosts: readonly string[];
  readonly has_totp: boolean;
  /** Item icons (data-model §17): the login's icon key (hex SHA-256) or null; malformed = null. */
  readonly icon: string | null;
}

export interface TotpCode {
  readonly code: string;
  readonly period: number;
  readonly remaining_s: number;
}

export type SaveDecision =
  | { readonly action: "new" }
  | { readonly action: "same" }
  /** D115 "Never here": the page's host is on the account's list. */
  | { readonly action: "never" }
  /** `sensitive`: a D24 item, never compared by password (P4B-2); updating it needs the MP. */
  | { readonly action: "update"; readonly vault_id: string; readonly item_id: string; readonly sensitive?: boolean };

const MAX_LIST = 5000;

function strOrNull(v: unknown, max: number): v is string | null {
  return v === null || isStr(v, max);
}

function parseFlags(v: unknown): MatchFlags | null {
  if (!isObj(v)) return null;
  for (const x of Object.values(v)) if (!isBool(x)) return null;
  return {
    ...v,
    copy_only: v["copy_only"] === true,
    cross_origin_frame: v["cross_origin_frame"] === true,
    insecure_page: v["insecure_page"] === true,
  } as MatchFlags;
}

function parseMatchEntry(v: unknown): MatchEntry | null {
  if (!isObj(v)) return null;
  const flags = parseFlags(v["flags"]);
  const rotation = parseRotationFlags(v["rotation"]);
  if (
    !flags ||
    !rotation ||
    !isB64Url(v["vault_id"], 64) ||
    !isB64Url(v["item_id"], 64) ||
    !isStr(v["title"], 1024) ||
    !strOrNull(v["username"] ?? null, 1024) ||
    !strOrNull(v["tier"] ?? null, 64) ||
    !isBool(v["has_totp"]) ||
    !isBool(v["sensitive"] ?? false) ||
    !strOrNull(v["stored_host"] ?? null, 1024)
  ) {
    return null;
  }
  return {
    vault_id: v["vault_id"],
    item_id: v["item_id"],
    title: v["title"],
    username: (v["username"] as string | null | undefined) ?? null,
    tier: (v["tier"] as string | null | undefined) ?? null,
    flags,
    has_totp: v["has_totp"],
    sensitive: v["sensitive"] === true,
    stored_host: (v["stored_host"] as string | null | undefined) ?? null,
    rotation,
    field_corrections: parseCorrections(v["field_corrections"]),
  };
}

function parseList<T>(v: unknown, one: (x: unknown) => T | null): T[] | null {
  if (!Array.isArray(v) || v.length > MAX_LIST) return null;
  const out: T[] = [];
  for (const x of v) {
    const p = one(x);
    if (p === null) return null;
    out.push(p);
  }
  return out;
}

function json(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return undefined;
  }
}

export function parseMatchResult(s: string): MatchResult | null {
  const v = json(s);
  if (!isObj(v)) return null;
  const matches = parseList(v["matches"], parseMatchEntry);
  const siblings = parseList(v["siblings"] ?? [], parseMatchEntry);
  const warning = v["context_warning"] ?? null;
  if (!matches || !siblings || !strOrNull(warning, 256)) return null;
  return { matches, siblings, context_warning: warning };
}

function parseSearchEntry(v: unknown): SearchEntry | null {
  if (!isObj(v)) return null;
  const hosts = parseList(v["hosts"] ?? [], (h) => (isStr(h, 1024) ? h : null));
  if (
    !hosts ||
    !isB64Url(v["vault_id"], 64) ||
    !isB64Url(v["item_id"], 64) ||
    !isStr(v["title"], 1024) ||
    !strOrNull(v["username"] ?? null, 1024) ||
    !isBool(v["has_totp"])
  ) {
    return null;
  }
  return {
    vault_id: v["vault_id"],
    item_id: v["item_id"],
    title: v["title"],
    username: (v["username"] as string | null | undefined) ?? null,
    hosts,
    has_totp: v["has_totp"],
    icon: iconKeyOf(v["icon"]),
  };
}

export function parseSearchResult(s: string): SearchEntry[] | null {
  return parseList(json(s), parseSearchEntry);
}

export function parseTotp(s: string): TotpCode | null {
  const v = json(s);
  if (!isObj(v) || !isStr(v["code"], 16, 1) || !isInt(v["period"], 1, 3600) || !isInt(v["remaining_s"], 0, 3600)) {
    return null;
  }
  return { code: v["code"], period: v["period"], remaining_s: v["remaining_s"] };
}

export function parseSaveDecision(s: string): SaveDecision | null {
  const v = json(s);
  if (!isObj(v)) return null;
  if ((v["action"] === "new" || v["action"] === "same" || v["action"] === "never") && hasOnly(v, ["action"])) {
    return { action: v["action"] };
  }
  if (v["action"] === "update" && isB64Url(v["vault_id"], 64) && isB64Url(v["item_id"], 64)) {
    if (v["sensitive"] !== undefined && !isBool(v["sensitive"])) return null;
    return { action: "update", vault_id: v["vault_id"], item_id: v["item_id"], sensitive: v["sensitive"] === true };
  }
  return null;
}

export interface FillValues {
  readonly username: string | null;
  readonly password: string | null;
}

export function parseFillValues(s: string): FillValues | null {
  const v: unknown = json(s);
  if (!isObj(v)) return null;
  const o: Obj = v;
  if (!strOrNull(o["username"] ?? null, 1024) || !strOrNull(o["password"] ?? null, 4096)) return null;
  return {
    username: (o["username"] as string | null | undefined) ?? null,
    password: (o["password"] as string | null | undefined) ?? null,
  };
}

/** `writableVaults()`: where a new login may go (`vault_choice_required`, review P4B-5). */
export interface WritableVault {
  readonly vault_id: string;
  readonly name: string;
}

export function parseWritableVaults(s: string): WritableVault[] | null {
  const v = json(s);
  if (!Array.isArray(v) || v.length > 1000) return null;
  const out: WritableVault[] = [];
  for (const x of v) {
    if (!isObj(x) || !isB64Url(x["vault_id"], 64) || !isStr(x["name"], 1024)) return null;
    out.push({ vault_id: x["vault_id"], name: x["name"] });
  }
  return out;
}
