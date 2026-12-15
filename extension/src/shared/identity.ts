// F3 identity and address fill + save (docs/spec/form-fill.md §11): the shapes the core, the worker,
// the inline iframe, the save bar and the popup exchange, with their parsers. Every parser refuses
// extra keys where the shape is ours and bounds every string (TM-R27). Values (names, addresses) are
// owner data: they appear only inside extension-origin UI and in the one fill message to the frame.

import { hasExactly, isB64Url, isBool, isInt, isObj, isStr } from "./validate.js";

export const ID_TYPES = [
  "name_full",
  "name_given",
  "name_family",
  "email",
  "phone",
  "phone_cc",
  "phone_national",
  "street_line1",
  "street_line2",
  "street_name",
  "house_number",
  "flat_number",
  "house_flat",
  "postcode",
  "postcode_1",
  "postcode_2",
  "city",
  "region",
  "country",
  "company",
  "birth_date",
  "birth_day",
  "birth_month",
  "birth_year",
  "national_id",
  "passport_no",
  "licence_no",
] as const;

export type IdType = (typeof ID_TYPES)[number];

/** §11.3: the ID numbers, filled only per field from that field's own button, behind the PIN / MP. */
export type IdNumberType = "national_id" | "passport_no" | "licence_no";
export const ID_NUMBER_TYPES: readonly IdNumberType[] = ["national_id", "passport_no", "licence_no"];

export function isIdType(v: unknown): v is IdType {
  return typeof v === "string" && (ID_TYPES as readonly string[]).includes(v);
}

export function isIdNumberType(v: unknown): v is IdNumberType {
  return typeof v === "string" && (ID_NUMBER_TYPES as readonly string[]).includes(v);
}

/** How the preview names an ID number. */
export const ID_NUMBER_LABEL: Readonly<Record<IdNumberType, string>> = {
  national_id: "National ID (PESEL)",
  passport_no: "Passport number",
  licence_no: "Driving licence number",
};

/** The value kinds an identity has (core `IdentityValues::kinds`). */
const KINDS = ["name", "email", "phone", "street", "postcode", "city", "region", "country", "company", "birth"] as const;

// ---------------------------------------------------------------------------------------------------
// Identities (`identities` / WASM `identities`)

export interface IdentityRow {
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly email: string | null;
  readonly city: string | null;
  /** D24: values only after the re-auth (standalone: the MP in the popup; paired: the desktop prompt). */
  readonly sensitive: boolean;
  readonly kinds: readonly string[];
}

export const MAX_IDENTITIES = 500;

function parseIdentityRow(v: unknown): IdentityRow | null {
  if (!isObj(v) || !isB64Url(v["vault_id"], 64) || !isB64Url(v["item_id"], 64) || !isStr(v["title"], 1024)) return null;
  const optStr = (x: unknown, max: number): string | null | undefined => (x === undefined || x === null ? null : isStr(x, max) ? x : undefined);
  const email = optStr(v["email"], 1024);
  const city = optStr(v["city"], 1024);
  if (email === undefined || city === undefined || !isBool(v["sensitive"])) return null;
  const kinds = v["kinds"];
  if (!Array.isArray(kinds) || kinds.length > KINDS.length || !kinds.every((k) => (KINDS as readonly unknown[]).includes(k))) return null;
  return { vaultId: v["vault_id"], itemId: v["item_id"], title: v["title"], email, city, sensitive: v["sensitive"], kinds: kinds as string[] };
}

/** A list of identity rows (a JSON string from the WASM, or the daemon's parsed answer). */
export function parseIdentityRows(v: unknown): IdentityRow[] | null {
  let x = v;
  if (typeof x === "string") {
    try {
      x = JSON.parse(x) as unknown;
    } catch {
      return null;
    }
  }
  if (!Array.isArray(x) || x.length > MAX_IDENTITIES) return null;
  const out: IdentityRow[] = [];
  for (const r of x) {
    const p = parseIdentityRow(r);
    if (!p) return null;
    out.push(p);
  }
  return out;
}

/** The wire form of a row again (worker → iframe / popup). */
export function identityRowWire(r: IdentityRow): Record<string, unknown> {
  return { vault_id: r.vaultId, item_id: r.itemId, title: r.title, email: r.email, city: r.city, sensitive: r.sensitive, kinds: [...r.kinds] };
}

// ---------------------------------------------------------------------------------------------------
// Values (`identityValues` / `identity_values`): a secret, validated like any WASM output

export interface IdentityValues {
  readonly given_name: string;
  readonly middle_name: string;
  readonly family_name: string;
  readonly emails: readonly string[];
  readonly phones: readonly string[];
  readonly line1: string;
  readonly line2: string;
  readonly city: string;
  readonly region: string;
  readonly postal_code: string;
  readonly country: string;
  readonly company: string;
  readonly birth_date: string;
}

const VALUE_KEYS = ["given_name", "middle_name", "family_name", "line1", "line2", "city", "region", "postal_code", "country", "company", "birth_date"] as const;
const MAX_VALUE = 1024;

export function parseIdentityValues(v: unknown): IdentityValues | null {
  let x = v;
  if (typeof x === "string") {
    try {
      x = JSON.parse(x) as unknown;
    } catch {
      return null;
    }
  }
  if (!isObj(x)) return null;
  const out: Record<string, unknown> = {};
  for (const k of VALUE_KEYS) {
    const s = x[k];
    if (s === undefined || s === null) out[k] = "";
    else if (isStr(s, MAX_VALUE)) out[k] = s;
    else return null;
  }
  for (const k of ["emails", "phones"] as const) {
    const a = x[k];
    if (a === undefined || a === null) out[k] = [];
    else if (Array.isArray(a) && a.length <= 32 && a.every((s) => isStr(s, MAX_VALUE))) out[k] = [...(a as string[])];
    else return null;
  }
  return out as unknown as IdentityValues;
}

// ---------------------------------------------------------------------------------------------------
// The plan (`identityPlan`, core `identity_plan`)

export type Skip = "no_option" | "date_format" | "street_unsplit" | "postcode_unsplit" | "one_per_group" | "pin_field";
const SKIPS: readonly Skip[] = ["no_option", "date_format", "street_unsplit", "postcode_unsplit", "one_per_group", "pin_field"];

export interface PlanRow {
  readonly field: number;
  readonly id: IdType;
  readonly label: string;
  readonly value: string | null;
  readonly option: number | null;
  readonly skip: Skip | null;
}

export function parsePlan(v: unknown): PlanRow[] | null {
  let x = v;
  if (typeof x === "string") {
    try {
      x = JSON.parse(x) as unknown;
    } catch {
      return null;
    }
  }
  if (!Array.isArray(x) || x.length > 200) return null;
  const out: PlanRow[] = [];
  for (const r of x) {
    if (!isObj(r) || !isInt(r["field"], 0, 199) || !isIdType(r["id"]) || !isStr(r["label"], 512)) return null;
    const value = r["value"] === undefined || r["value"] === null ? null : isStr(r["value"], MAX_VALUE) ? r["value"] : undefined;
    const option = r["option"] === undefined || r["option"] === null ? null : isInt(r["option"], 0, 299) ? r["option"] : undefined;
    const skip = r["skip"] === undefined || r["skip"] === null ? null : SKIPS.includes(r["skip"] as Skip) ? (r["skip"] as Skip) : undefined;
    if (value === undefined || option === undefined || skip === undefined) return null;
    out.push({ field: r["field"], id: r["id"], label: r["label"], value, option, skip });
  }
  return out;
}

export const SKIP_TEXT: Readonly<Record<Skip, string>> = {
  no_option: "No matching choice on the page",
  date_format: "Date format unknown",
  street_unsplit: "Can't split the street line",
  postcode_unsplit: "Postcode can't be split",
  one_per_group: "Only the first field gets it",
  pin_field: "Fill from the field's own button (PIN)",
};

/** What the owner picked in the preview (indices into the identity's e-mail and phone lists). */
export interface PlanChoice {
  readonly email: number;
  readonly phone: number;
}

export function parseChoice(v: unknown): PlanChoice | null {
  if (!isObj(v) || !hasExactly(v, ["email", "phone"]) || !isInt(v["email"], 0, 31) || !isInt(v["phone"], 0, 31)) return null;
  return { email: v["email"], phone: v["phone"] };
}

/**
 * The default identity of the preview (§11.6): the one that fills the most fields of the group, ties
 * by title (and then by item id, so the order is stable). `coverage[i]` belongs to `rows[i]`.
 */
export function defaultIdentity(rows: readonly IdentityRow[], coverage: readonly number[]): number {
  let best = -1;
  for (let i = 0; i < rows.length; i++) {
    if (best < 0) {
      best = i;
      continue;
    }
    const a = coverage[i] ?? 0;
    const b = coverage[best] ?? 0;
    const r = rows[i]!;
    const q = rows[best]!;
    if (a > b || (a === b && (r.title < q.title || (r.title === q.title && r.itemId < q.itemId)))) best = i;
  }
  return best;
}

// ---------------------------------------------------------------------------------------------------
// Fill messages (worker → the one frame, DC-8)

/** One value for one field of the previewed group. */
export interface IdentityWrite {
  readonly field: number;
  readonly id: IdType;
  readonly value: string;
  /** A select: the option index (its text must still equal `value`). */
  readonly option: number | null;
}

/** `identity.apply`: the previewed rows that have a value, for the group the preview was built on. */
export interface IdentityApply {
  readonly type: "identity.apply";
  readonly fillId: string;
  readonly origin: string;
  readonly writes: readonly IdentityWrite[];
}

/** `identity.applyOne`: one ID number into the one field its own menu was opened on (§11.3). */
export interface IdentityApplyOne {
  readonly type: "identity.applyOne";
  readonly fillId: string;
  readonly origin: string;
  readonly id: IdNumberType;
  readonly value: string;
}

function isFillIdLike(v: unknown): v is string {
  return isStr(v, 64, 16) && /^[0-9a-f]+$/.test(v);
}

export function parseIdentityApply(m: unknown): IdentityApply | null {
  if (!isObj(m) || m["type"] !== "identity.apply" || !hasExactly(m, ["type", "fillId", "origin", "writes"])) return null;
  if (!isFillIdLike(m["fillId"]) || !isStr(m["origin"], 2048, 1) || !Array.isArray(m["writes"]) || m["writes"].length > 200) return null;
  const writes: IdentityWrite[] = [];
  for (const w of m["writes"] as unknown[]) {
    if (!isObj(w) || !hasExactly(w, ["field", "id", "value", "option"]) || !isInt(w["field"], 0, 199) || !isIdType(w["id"]) || isIdNumberType(w["id"])) return null;
    if (!isStr(w["value"], MAX_VALUE) || !(w["option"] === null || isInt(w["option"], 0, 299))) return null;
    writes.push({ field: w["field"], id: w["id"], value: w["value"], option: w["option"] as number | null });
  }
  return { type: "identity.apply", fillId: m["fillId"], origin: m["origin"], writes };
}

export function parseIdentityApplyOne(m: unknown): IdentityApplyOne | null {
  if (!isObj(m) || m["type"] !== "identity.applyOne" || !hasExactly(m, ["type", "fillId", "origin", "id", "value"])) return null;
  return isFillIdLike(m["fillId"]) && isStr(m["origin"], 2048, 1) && isIdNumberType(m["id"]) && isStr(m["value"], MAX_VALUE, 1)
    ? { type: "identity.applyOne", fillId: m["fillId"], origin: m["origin"], id: m["id"], value: m["value"] }
    : null;
}

/** Results acked for identity fills. */
export type IdentityFillResult = "filled" | "page_changed" | "no_field" | "origin_changed" | "field_hidden" | "field_transparent" | "field_offscreen" | "field_covered" | "field_too_small";

// ---------------------------------------------------------------------------------------------------
// Save (`identityCapture` / `identitySaveOffer`)

/**
 * A capture (core `Captured`): plain strings, never an ID number; `filled` (set by the core) lists the
 * change keys whose values were all vault fills left unchanged (matching only, never a change).
 */
export type Captured = { readonly [K in (typeof CAPTURED_KEYS)[number]]: string } & { readonly filled?: readonly string[] };

const CAPTURED_KEYS = ["given_name", "family_name", "email", "phone", "company", "line1", "line2", "city", "region", "postal_code", "country", "birth_date"] as const;

export function parseCaptured(v: unknown): Captured | null {
  let x = v;
  if (typeof x === "string") {
    try {
      x = JSON.parse(x) as unknown;
    } catch {
      return null;
    }
  }
  if (!isObj(x)) return null;
  const out: Record<string, string> = {};
  for (const k of CAPTURED_KEYS as readonly string[]) {
    const s = x[k];
    if (s === undefined || s === null) out[k] = "";
    else if (isStr(s, MAX_VALUE)) out[k] = s;
    else return null;
  }
  for (const k of Object.keys(x)) if (!(CAPTURED_KEYS as readonly string[]).includes(k) && k !== "filled") return null;
  const f = x["filled"];
  if (f === undefined || f === null) return out as unknown as Captured;
  if (!Array.isArray(f) || f.length > 16 || !f.every((k) => typeof k === "string" && CHANGE_KEYS.includes(k))) return null;
  return { ...(out as unknown as Captured), filled: [...(f as string[])] };
}

export interface Change {
  readonly key: string;
  readonly mode: "replace" | "add" | "fill";
  readonly old: string | null;
  readonly new: string;
}

export interface SaveOffer {
  readonly kind: "none" | "new" | "update";
  readonly newTitle: string;
  readonly needsCountry: boolean;
  readonly update: { readonly vaultId: string; readonly itemId: string; readonly title: string; readonly sensitive: boolean; readonly changes: readonly Change[] } | null;
}

const CHANGE_KEYS = ["name", "email", "phone", "company", "birth_date", "address"];

export function parseSaveOffer(v: unknown): SaveOffer | null {
  let x = v;
  if (typeof x === "string") {
    try {
      x = JSON.parse(x) as unknown;
    } catch {
      return null;
    }
  }
  if (!isObj(x) || (x["kind"] !== "none" && x["kind"] !== "new" && x["kind"] !== "update") || !isStr(x["new_title"], 1024) || !isBool(x["needs_country"])) return null;
  let update: SaveOffer["update"] = null;
  const u = x["update"];
  if (u !== undefined && u !== null) {
    if (!isObj(u) || !isB64Url(u["vault_id"], 64) || !isB64Url(u["item_id"], 64) || !isStr(u["title"], 1024) || !isBool(u["sensitive"]) || !Array.isArray(u["changes"]) || u["changes"].length > 16) return null;
    const changes: Change[] = [];
    for (const c of u["changes"] as unknown[]) {
      if (!isObj(c) || !isStr(c["key"], 32) || !CHANGE_KEYS.includes(c["key"]) || (c["mode"] !== "replace" && c["mode"] !== "add" && c["mode"] !== "fill") || !isStr(c["new"], 2048)) return null;
      const old = c["old"] === undefined || c["old"] === null ? null : isStr(c["old"], 2048) ? c["old"] : undefined;
      if (old === undefined) return null;
      changes.push({ key: c["key"], mode: c["mode"], old, new: c["new"] });
    }
    update = { vaultId: u["vault_id"], itemId: u["item_id"], title: u["title"], sensitive: u["sensitive"], changes };
  }
  if (x["kind"] === "update" && update === null) return null;
  return { kind: x["kind"], newTitle: x["new_title"], needsCountry: x["needs_country"], update };
}

export const CHANGE_LABEL: Readonly<Record<string, string>> = {
  name: "Name",
  email: "E-mail",
  phone: "Phone",
  company: "Company",
  birth_date: "Birth date",
  address: "Address",
};

/** The countries the save bar offers when the form had none (ISO code, name); any code is accepted by the core. */
export const COUNTRY_CHOICES: ReadonlyArray<readonly [string, string]> = [
  ["PL", "Poland"],
  ["DE", "Germany"],
  ["GB", "United Kingdom"],
  ["IE", "Ireland"],
  ["US", "United States"],
  ["CZ", "Czechia"],
  ["SK", "Slovakia"],
  ["UA", "Ukraine"],
  ["LT", "Lithuania"],
  ["NL", "Netherlands"],
  ["FR", "France"],
  ["ES", "Spain"],
  ["IT", "Italy"],
  ["AT", "Austria"],
];

export function isCountryCode(v: unknown): v is string {
  return typeof v === "string" && /^[A-Z]{2}$/.test(v);
}

/** The accepted change keys of an update (bounded, known keys only). */
export function parseAccepted(v: unknown): string[] | null {
  if (!Array.isArray(v) || v.length > CHANGE_KEYS.length || !v.every((k) => typeof k === "string" && CHANGE_KEYS.includes(k))) return null;
  return [...new Set(v as string[])];
}

/** The typed fields a content script sends with a capture. */
export interface TypedField {
  readonly field: number;
  readonly value: string;
  readonly option_text: string;
  /** A vault fill left unchanged (the core uses it for matching only, never as a change). */
  readonly filled: boolean;
}

export function parseTyped(v: unknown): TypedField[] | null {
  if (!Array.isArray(v) || v.length > 200) return null;
  const out: TypedField[] = [];
  for (const t of v) {
    if (!isObj(t) || !hasExactly(t, ["field", "value", "option_text", "filled"]) || !isInt(t["field"], 0, 199) || !isStr(t["value"], MAX_VALUE) || !isStr(t["option_text"], 256) || !isBool(t["filled"])) return null;
    out.push(t as unknown as TypedField);
  }
  return out;
}

