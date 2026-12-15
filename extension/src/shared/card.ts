// F4 payment-card fill + save (docs/spec/form-fill.md §12; D69, D70): the shapes the core, the worker,
// the inline iframe, the save bar and the popup exchange, with their parsers. Every parser bounds every
// string and refuses unknown names (TM-R27). The card number and CVC appear only in the values the
// worker gets after the PIN / MP, in the one `card.apply` message to the frame the fill started in, and
// in a save capture (offscreen stash only); never in a preview, a row, an offer or our iframe.

import { hasExactly, isB64Url, isBool, isInt, isObj, isStr } from "./validate.js";

export const CC_TYPES = ["cc_number", "cc_number_part", "cc_exp", "cc_exp_month", "cc_exp_year", "cc_cvc", "cc_name", "cc_brand"] as const;
export type CcType = (typeof CC_TYPES)[number];

export function isCcType(v: unknown): v is CcType {
  return typeof v === "string" && (CC_TYPES as readonly string[]).includes(v);
}

/** The value kinds `card_values` / `cardValues` release (core `KINDS`): never the card's PIN or "valid from". */
export const CARD_KINDS = ["number", "expiry", "cardholder", "brand", "cvv"] as const;
export type CardKind = (typeof CARD_KINDS)[number];

export function isCardKind(v: unknown): v is CardKind {
  return typeof v === "string" && (CARD_KINDS as readonly string[]).includes(v);
}

/** The kind a card type takes (core `kind_of`). */
export function kindOf(t: CcType): CardKind {
  switch (t) {
    case "cc_number":
    case "cc_number_part":
      return "number";
    case "cc_exp":
    case "cc_exp_month":
    case "cc_exp_year":
      return "expiry";
    case "cc_cvc":
      return "cvv";
    case "cc_name":
      return "cardholder";
    case "cc_brand":
      return "brand";
  }
}

/**
 * The CVC row of the preview starts ticked (spec §12.6, "proposed: yes when stored"; the orchestrator's
 * decision is pending). One constant so the default can flip without touching the views.
 */
export const CVC_TICKED_DEFAULT = true;

/** How the preview names a card field. */
export const CC_LABEL: Readonly<Record<CcType, string>> = {
  cc_number: "Card number",
  cc_number_part: "Card number (part)",
  cc_exp: "Expiry",
  cc_exp_month: "Expiry month",
  cc_exp_year: "Expiry year",
  cc_cvc: "Security code",
  cc_name: "Name on card",
  cc_brand: "Card type",
};

function parseJson(v: unknown): unknown {
  if (typeof v !== "string") return v;
  try {
    return JSON.parse(v) as unknown;
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------------------------------
// Card rows (`cards` / WASM `cards`): overview facts + two facts about the number, never the number

export interface CardRow {
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly sensitive: boolean;
  readonly brand: string;
  readonly last4: string;
  readonly expMonth: number | null;
  readonly expYear: number | null;
  readonly cardholder: string;
  readonly hasCvv: boolean;
  /** Digits in the stored CVV, 0 when none (the preview checks it fits the field). */
  readonly cvvLen: number;
  readonly numberLen: number;
  readonly numberOk: boolean;
}

export const MAX_CARDS = 500;

function optInt(v: unknown, min: number, max: number): number | null | undefined {
  return v === undefined || v === null ? null : isInt(v, min, max) ? v : undefined;
}

function parseCardRow(v: unknown): CardRow | null {
  if (!isObj(v) || !isB64Url(v["vault_id"], 64) || !isB64Url(v["item_id"], 64) || !isStr(v["title"], 1024) || !isBool(v["sensitive"])) return null;
  if (!isStr(v["brand"], 64) || !isStr(v["last4"], 8) || !/^[0-9]*$/.test(v["last4"]) || !isStr(v["cardholder"] ?? "", 256)) return null;
  const m = optInt(v["exp_month"], 1, 12);
  const y = optInt(v["exp_year"], 0, 9999);
  const cvvLen = v["cvv_len"] === undefined ? 0 : v["cvv_len"];
  if (m === undefined || y === undefined || !isBool(v["has_cvv"]) || !isInt(cvvLen, 0, 8) || !isInt(v["number_len"], 0, 64) || !isBool(v["number_ok"])) return null;
  return {
    vaultId: v["vault_id"],
    itemId: v["item_id"],
    title: v["title"],
    sensitive: v["sensitive"],
    brand: v["brand"],
    last4: v["last4"],
    expMonth: m,
    expYear: y,
    cardholder: (v["cardholder"] as string | undefined) ?? "",
    hasCvv: v["has_cvv"],
    cvvLen,
    numberLen: v["number_len"],
    numberOk: v["number_ok"],
  };
}

/** A list of card rows (a JSON string from the WASM, or the daemon's parsed answer). */
export function parseCardRows(v: unknown): CardRow[] | null {
  const x = parseJson(v);
  if (!Array.isArray(x) || x.length > MAX_CARDS) return null;
  const out: CardRow[] = [];
  for (const r of x) {
    const p = parseCardRow(r);
    if (!p) return null;
    out.push(p);
  }
  return out;
}

/** The wire form of a row again (worker → iframe / popup / core `CardMeta`). */
export function cardRowWire(r: CardRow): Record<string, unknown> {
  return {
    vault_id: r.vaultId,
    item_id: r.itemId,
    title: r.title,
    sensitive: r.sensitive,
    brand: r.brand,
    last4: r.last4,
    exp_month: r.expMonth,
    exp_year: r.expYear,
    cardholder: r.cardholder,
    has_cvv: r.hasCvv,
    cvv_len: r.cvvLen,
    number_len: r.numberLen,
    number_ok: r.numberOk,
  };
}

/** The core's `CardMeta` of a row (what `cardPreview` may know). */
export function cardMeta(r: CardRow): Record<string, unknown> {
  return { brand: r.brand, last4: r.last4, exp_month: r.expMonth, exp_year: r.expYear, cardholder: r.cardholder, has_cvv: r.hasCvv, cvv_len: r.cvvLen, number_len: r.numberLen, number_ok: r.numberOk };
}

const BRAND_NAMES: Readonly<Record<string, string>> = {
  visa: "Visa",
  mastercard: "Mastercard",
  amex: "Amex",
  maestro: "Maestro",
  discover: "Discover",
  jcb: "JCB",
  diners: "Diners Club",
  unionpay: "UnionPay",
};

/** "Visa •••• 4242" (picker rows, never more of the number). */
export function maskedCard(brand: string, last4: string): string {
  const b = BRAND_NAMES[brand.toLowerCase()] ?? brand.trim();
  return b ? `${b} •••• ${last4}` : `•••• ${last4}`;
}

/** "08/28" or "". */
export function expiryText(m: number | null, y: number | null): string {
  if (m === null || y === null) return "";
  return `${String(m).padStart(2, "0")}/${String(y % 100).padStart(2, "0")}`;
}

/** The card expired before this month (`now` = Date.now()). */
export function cardExpired(m: number | null, y: number | null, now: number): boolean {
  if (m === null || y === null) return false;
  const d = new Date(now);
  const yy = y < 100 ? 2000 + y : y;
  return yy < d.getUTCFullYear() || (yy === d.getUTCFullYear() && m < d.getUTCMonth() + 1);
}

// ---------------------------------------------------------------------------------------------------
// The preview (`cardPreview`, core `card_preview`): no secret in it

export type CardSkip = "no_option" | "bad_number" | "doesnt_fit";
const SKIPS: readonly CardSkip[] = ["no_option", "bad_number", "doesnt_fit"];

export const CARD_SKIP_TEXT: Readonly<Record<CardSkip, string>> = {
  no_option: "No matching choice on the page",
  bad_number: "The card number in the vault fails its check digit",
  doesnt_fit: "The card number doesn't fit this field",
};

export interface PreviewRow {
  readonly field: number;
  readonly cc: CcType;
  readonly label: string;
  readonly kind: CardKind;
  readonly display: string;
  readonly skip: CardSkip | null;
}

export interface CardPreview {
  readonly rows: readonly PreviewRow[];
  readonly expired: boolean;
  readonly fillable: boolean;
}

export function parseCardPreview(v: unknown): CardPreview | null {
  const x = parseJson(v);
  if (!isObj(x) || !Array.isArray(x["rows"]) || x["rows"].length > 200 || !isBool(x["expired"]) || !isBool(x["fillable"])) return null;
  const rows: PreviewRow[] = [];
  for (const r of x["rows"] as unknown[]) {
    if (!isObj(r) || !isInt(r["field"], 0, 199) || !isCcType(r["cc"]) || !isStr(r["label"], 512) || !isCardKind(r["kind"]) || !isStr(r["display"], 512)) return null;
    const skip = r["skip"] === undefined || r["skip"] === null ? null : SKIPS.includes(r["skip"] as CardSkip) ? (r["skip"] as CardSkip) : undefined;
    if (skip === undefined) return null;
    rows.push({ field: r["field"], cc: r["cc"], label: r["label"], kind: r["kind"], display: r["display"], skip });
  }
  return { rows, expired: x["expired"], fillable: x["fillable"] };
}

// ---------------------------------------------------------------------------------------------------
// Values (`cardValues` / `card_values`): a secret, validated like any WASM output

export interface CardValues {
  readonly number: string;
  readonly exp_month: number | null;
  readonly exp_year: number | null;
  readonly cardholder: string;
  readonly brand: string;
  readonly cvv: string;
}

export function parseCardValues(v: unknown): CardValues | null {
  const x = parseJson(v);
  if (!isObj(x)) return null;
  const s = (k: string, max: number): string | undefined => {
    const t = x[k];
    return t === undefined || t === null ? "" : isStr(t, max) ? t : undefined;
  };
  const number = s("number", 64);
  const cardholder = s("cardholder", 256);
  const brand = s("brand", 64);
  const cvv = s("cvv", 8);
  const m = optInt(x["exp_month"], 1, 12);
  const y = optInt(x["exp_year"], 0, 9999);
  if (number === undefined || cardholder === undefined || brand === undefined || cvv === undefined || m === undefined || y === undefined) return null;
  return { number, exp_month: m, exp_year: y, cardholder, brand, cvv };
}

// ---------------------------------------------------------------------------------------------------
// The fill (`cardFill`, core `card_fill`) and the message to the frame (DC-8)

export interface CardWrite {
  readonly field: number;
  readonly cc: CcType;
  readonly value: string;
  /** A select: the option index (its text must still equal `value`). */
  readonly option: number | null;
}

/** `{rows}` or `{error}` (nothing is filled). */
export function parseCardFill(v: unknown): { rows: CardWrite[] } | { error: string } | null {
  const x = parseJson(v);
  if (!isObj(x)) return null;
  if (x["error"] !== undefined) return isStr(x["error"], 32) ? { error: x["error"] } : null;
  if (!Array.isArray(x["rows"]) || x["rows"].length > 32) return null;
  const rows: CardWrite[] = [];
  for (const r of x["rows"] as unknown[]) {
    if (!isObj(r) || !isInt(r["field"], 0, 199) || !isCcType(r["cc"]) || !isStr(r["value"], 256)) return null;
    const option = r["option"] === undefined || r["option"] === null ? null : isInt(r["option"], 0, 299) ? r["option"] : undefined;
    if (option === undefined) return null;
    rows.push({ field: r["field"], cc: r["cc"], value: r["value"], option });
  }
  return { rows };
}

/** `card.apply`: the values of the previewed fields, for the group the preview was built on. */
export interface CardApply {
  readonly type: "card.apply";
  readonly fillId: string;
  readonly origin: string;
  readonly writes: readonly CardWrite[];
}

function isFillIdLike(v: unknown): v is string {
  return isStr(v, 64, 16) && /^[0-9a-f]+$/.test(v);
}

export function parseCardApply(m: unknown): CardApply | null {
  if (!isObj(m) || m["type"] !== "card.apply" || !hasExactly(m, ["type", "fillId", "origin", "writes"])) return null;
  if (!isFillIdLike(m["fillId"]) || !isStr(m["origin"], 2048, 1) || !Array.isArray(m["writes"]) || m["writes"].length === 0 || m["writes"].length > 32) return null;
  const writes: CardWrite[] = [];
  for (const w of m["writes"] as unknown[]) {
    if (!isObj(w) || !hasExactly(w, ["field", "cc", "value", "option"]) || !isInt(w["field"], 0, 199) || !isCcType(w["cc"])) return null;
    if (!isStr(w["value"], 256, 1) || !(w["option"] === null || isInt(w["option"], 0, 299))) return null;
    writes.push({ field: w["field"], cc: w["cc"], value: w["value"], option: w["option"] as number | null });
  }
  return { type: "card.apply", fillId: m["fillId"], origin: m["origin"], writes };
}

/** Results acked for card fills. */
export type CardFillResult = "filled" | "page_changed" | "no_field" | "origin_changed" | "field_hidden" | "field_transparent" | "field_offscreen" | "field_covered" | "field_too_small";

/** The kinds of the previewed fields the owner left ticked: exactly what `card_values` may release. */
export function kindsFor(rows: readonly PreviewRow[], fields: readonly number[]): CardKind[] {
  const out: CardKind[] = [];
  for (const k of CARD_KINDS) {
    if (rows.some((r) => fields.includes(r.field) && r.kind === k && r.skip === null)) out.push(k);
  }
  // The brand selects formatting of the number too (the core reads it with the number).
  return out;
}

/** The fields the owner may fill from a preview: rows with no skip, the CVC only when ticked. */
export function fillFields(rows: readonly PreviewRow[], cvcTicked: boolean): number[] {
  return rows.filter((r) => r.skip === null && (r.cc !== "cc_cvc" || cvcTicked)).map((r) => r.field);
}

// ---------------------------------------------------------------------------------------------------
// Save (`cardCapture` / `cardSaveOffer`)

/** A capture (core `CardCaptured`): holds the number and a typed CVC; offscreen stash only. */
export interface CardCaptured {
  readonly number: string;
  readonly exp_month: number;
  readonly exp_year: number;
  readonly cardholder: string;
  readonly cvv: string;
  readonly brand: string;
}

export function parseCardCaptured(v: unknown): CardCaptured | null {
  const x = parseJson(v);
  if (!isObj(x) || !hasExactly(x, ["number", "exp_month", "exp_year", "cardholder", "cvv", "brand"])) return null;
  if (!isStr(x["number"], 19, 12) || !/^[0-9]+$/.test(x["number"]) || !isInt(x["exp_month"], 1, 12) || !isInt(x["exp_year"], 2000, 2099)) return null;
  if (!isStr(x["cardholder"], 256) || !isStr(x["cvv"], 4) || !/^[0-9]*$/.test(x["cvv"]) || !isStr(x["brand"], 32)) return null;
  return x as unknown as CardCaptured;
}

export interface CardChange {
  readonly key: "expiry" | "cardholder" | "cvv";
  readonly mode: "replace" | "fill";
  readonly old: string | null;
  readonly new: string;
  readonly ticked: boolean;
}

export interface CardSaveOffer {
  readonly kind: "none" | "new" | "update";
  readonly newTitle: string;
  readonly hasCvv: boolean;
  readonly update: { readonly vaultId: string; readonly itemId: string; readonly title: string; readonly sensitive: boolean; readonly changes: readonly CardChange[] } | null;
}

const CHANGE_KEYS = ["expiry", "cardholder", "cvv"] as const;

export const CARD_CHANGE_LABEL: Readonly<Record<string, string>> = { expiry: "Expiry", cardholder: "Name on card", cvv: "Security code" };

export function parseCardSaveOffer(v: unknown): CardSaveOffer | null {
  const x = parseJson(v);
  if (!isObj(x) || (x["kind"] !== "none" && x["kind"] !== "new" && x["kind"] !== "update") || !isStr(x["new_title"], 1024) || !isBool(x["has_cvv"])) return null;
  if (!Array.isArray(x["changes"] ?? []) || ((x["changes"] as unknown[] | undefined)?.length ?? 0) > 8) return null;
  const changes: CardChange[] = [];
  for (const c of (x["changes"] as unknown[] | undefined) ?? []) {
    if (!isObj(c) || !(CHANGE_KEYS as readonly unknown[]).includes(c["key"]) || (c["mode"] !== "replace" && c["mode"] !== "fill") || !isStr(c["new"], 256) || !isBool(c["ticked"])) return null;
    const old = c["old"] === undefined || c["old"] === null ? null : isStr(c["old"], 256) ? c["old"] : undefined;
    if (old === undefined) return null;
    changes.push({ key: c["key"] as CardChange["key"], mode: c["mode"], old, new: c["new"], ticked: c["ticked"] });
  }
  let update: CardSaveOffer["update"] = null;
  if (x["kind"] === "update") {
    if (!isB64Url(x["vault_id"], 64) || !isB64Url(x["item_id"], 64) || !isStr(x["title"], 1024) || !isBool(x["sensitive"])) return null;
    update = { vaultId: x["vault_id"], itemId: x["item_id"], title: x["title"], sensitive: x["sensitive"], changes };
  }
  return { kind: x["kind"], newTitle: x["new_title"], hasCvv: x["has_cvv"], update };
}

/** The accepted change keys of an update (bounded, known keys only). */
export function parseCardAccepted(v: unknown): string[] | null {
  if (!Array.isArray(v) || v.length > CHANGE_KEYS.length || !v.every((k) => typeof k === "string" && (CHANGE_KEYS as readonly string[]).includes(k))) return null;
  return [...new Set(v as string[])];
}

/** The pending card save as the bar and the popup see it (no number, no CVC). */
export interface CardPendingView {
  readonly host: string;
  readonly kind: "new" | "update";
  readonly new_title: string;
  /** A CVC was typed: the "Also save the security code" box (unticked) is shown. */
  readonly has_cvv: boolean;
  readonly summary: { readonly card: string; readonly expiry: string; readonly holder: string };
  readonly update: { readonly title: string; readonly sensitive: boolean; readonly changes: ReadonlyArray<{ key: string; mode: string; old: string | null; new: string; ticked: boolean }> } | null;
}

export function parseCardPendingView(v: unknown): CardPendingView | null {
  if (!isObj(v) || (v["kind"] !== "new" && v["kind"] !== "update") || !isStr(v["host"], 256) || !isStr(v["new_title"], 1024) || !isBool(v["has_cvv"]) || !isObj(v["summary"])) return null;
  const s = v["summary"];
  if (!isStr(s["card"], 128) || !isStr(s["expiry"], 16) || !isStr(s["holder"], 256)) return null;
  let update: CardPendingView["update"] = null;
  const u = v["update"];
  if (isObj(u)) {
    if (!isStr(u["title"], 1024) || !isBool(u["sensitive"]) || !Array.isArray(u["changes"]) || u["changes"].length > 8) return null;
    const changes: Array<{ key: string; mode: string; old: string | null; new: string; ticked: boolean }> = [];
    for (const c of u["changes"] as unknown[]) {
      if (!isObj(c) || !isStr(c["key"], 16) || !isStr(c["mode"], 16) || !isStr(c["new"], 256) || !(c["old"] === null || isStr(c["old"], 256)) || !isBool(c["ticked"])) return null;
      changes.push({ key: c["key"], mode: c["mode"], old: c["old"] as string | null, new: c["new"], ticked: c["ticked"] });
    }
    update = { title: u["title"], sensitive: u["sensitive"], changes };
  }
  if (v["kind"] === "update" && !update) return null;
  return { host: v["host"], kind: v["kind"], new_title: v["new_title"], has_cvv: v["has_cvv"], summary: { card: s["card"], expiry: s["expiry"], holder: s["holder"] }, update };
}
