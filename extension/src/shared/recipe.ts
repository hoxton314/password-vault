// Custom form recipes (docs/spec/form-fill.md §14, phase F5): the shapes the worker, the offscreen
// document, the content script and the popup pass around, and their parsers. The rules (which fields may be in a
// recipe, how its rows land on a page) are the core's (`formfill::recipe`), never repeated here.
//
// Values are the owner's own form values: they go core → worker → our popup (the preview) and into the
// one frame that is filled, and are never logged.

import { CodeError } from "./port-rpc.js";
import { type Obj, hasExactly, isB64Url, isBool, isInt, isObj, isStr } from "./validate.js";
import { type FieldAnchor, parseFieldAnchor } from "./vault-types.js";

/** The core's `MAX_RECIPE_FIELDS`. */
export const MAX_RECIPE_FIELDS = 64;
/** The core's `MAX_RECIPE_TEXT` (code points; twice that in UTF-16 units). */
export const MAX_RECIPE_TEXT = 2048;
const MAX_VALUE = MAX_RECIPE_TEXT * 2;
export const MAX_RECIPE_TITLE = 200;

function json(v: unknown): unknown {
  if (typeof v !== "string") return v;
  try {
    return JSON.parse(v) as unknown;
  } catch {
    return null;
  }
}

function list<T>(v: unknown, max: number, one: (x: unknown) => T | null): T[] | null {
  const a = json(v);
  if (!Array.isArray(a) || a.length > max) return null;
  const out: T[] = [];
  for (const x of a as unknown[]) {
    const p = one(x);
    if (p === null) return null;
    out.push(p);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------
// The list (`recipes`): no values

export interface RecipeRow {
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  /** Its host; null = a profile for any page. */
  readonly site: string | null;
  readonly fieldCount: number;
  readonly sensitive: boolean;
}

export function parseRecipeRows(v: unknown): RecipeRow[] | null {
  return list(v, 5000, (r) => {
    if (!isObj(r) || !isB64Url(r["vault_id"], 64) || !isB64Url(r["item_id"], 64) || !isStr(r["title"], 1024) || !isInt(r["field_count"], 0, 1 << 20) || !isBool(r["sensitive"])) return null;
    const site = r["site"] ?? null;
    if (site !== null && !isStr(site, 300, 1)) return null;
    return { vaultId: r["vault_id"], itemId: r["item_id"], title: r["title"], site, fieldCount: r["field_count"], sensitive: r["sensitive"] };
  });
}

/** The wire shape both modes answer with (and the popup parses again). */
export function recipeRowWire(r: RecipeRow): Record<string, unknown> {
  return { vault_id: r.vaultId, item_id: r.itemId, title: r.title, site: r.site, field_count: r.fieldCount, sensitive: r.sensitive };
}

// ---------------------------------------------------------------------------------------------------
// The preview (`recipePlan`)

export const RECIPE_SKIPS = ["no_field", "blocked", "link_gone", "link_sensitive", "link_empty", "no_option", "date_format"] as const;
export type RecipeSkip = (typeof RECIPE_SKIPS)[number];

export interface RecipePlanRow {
  readonly label: string;
  readonly group: number | null;
  readonly field: number | null;
  readonly value: string | null;
  readonly option: number | null;
  readonly skip: RecipeSkip | null;
}

function intOrNull(v: unknown, max: number): number | null | undefined {
  return v === undefined || v === null ? null : isInt(v, 0, max) ? v : undefined;
}

export function parseRecipePlan(v: unknown): RecipePlanRow[] | null {
  return list(v, MAX_RECIPE_FIELDS, (r) => {
    if (!isObj(r) || !isStr(r["label"], 512)) return null;
    const group = intOrNull(r["group"], 49);
    const field = intOrNull(r["field"], 199);
    const option = intOrNull(r["option"], 299);
    const value = r["value"] ?? null;
    const skip = r["skip"] ?? null;
    if (group === undefined || field === undefined || option === undefined) return null;
    if (value !== null && (!isStr(value, MAX_VALUE) || group === null || field === null || skip !== null)) return null;
    if (skip !== null && !(RECIPE_SKIPS as readonly unknown[]).includes(skip)) return null;
    return { label: r["label"], group, field, value, option, skip: skip as RecipeSkip | null };
  });
}

export const RECIPE_SKIP_TEXT: Readonly<Record<RecipeSkip, string>> = {
  no_field: "No such field on this page",
  blocked: "Never filled by a recipe: a password, code, card or ID number field",
  link_gone: "The linked item is gone",
  link_sensitive: "The linked item is sensitive: fill it from the item itself",
  link_empty: "The linked item has no such value",
  no_option: "The list has no such option",
  date_format: "The page doesn't show which date format it wants",
};

// ---------------------------------------------------------------------------------------------------
// Making one (`recipeDraft`, `recipeLinks`)

export interface RecipeDraftRow {
  readonly group: number;
  readonly field: number;
  readonly label: string;
  readonly anchor: FieldAnchor;
  readonly value: string;
}

export function parseRecipeDraft(v: unknown): RecipeDraftRow[] | null {
  return list(v, MAX_RECIPE_FIELDS, (r) => {
    if (!isObj(r) || !isInt(r["group"], 0, 49) || !isInt(r["field"], 0, 199) || !isStr(r["label"], 512) || !isStr(r["value"], MAX_VALUE, 1)) return null;
    const anchor = parseFieldAnchor(r["anchor"]);
    return anchor ? { group: r["group"], field: r["field"], label: r["label"], anchor, value: r["value"] } : null;
  });
}

/** "From <item>" for a value that equals a saved item's field. */
export interface RecipeLink {
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly field: string;
}

/** One entry per value asked about; null = nothing saved equals it. */
export function parseRecipeLinks(v: unknown, count: number): Array<RecipeLink | null> | null {
  const a = json(v);
  if (!Array.isArray(a) || a.length !== count) return null;
  const out: Array<RecipeLink | null> = [];
  for (const l of a as unknown[]) {
    if (l === null) {
      out.push(null);
      continue;
    }
    if (!isObj(l) || !isB64Url(l["vault_id"], 64) || !isB64Url(l["item_id"], 64) || !isStr(l["title"], 1024) || !isStr(l["field"], 32, 1)) return null;
    out.push({ vaultId: l["vault_id"], itemId: l["item_id"], title: l["title"], field: l["field"] });
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------
// Content script messages

/** Worker → every frame of a tab: say whether you have a form (`content.recipeForm`). */
export interface RecipeProbe {
  readonly type: "recipe.probe";
  readonly probeId: string;
}

/** Worker → one document: the frame's record (`recipe.where`), or the values of one form (`recipe.values`). */
export interface RecipeRead {
  readonly type: "recipe.where" | "recipe.values";
}

export interface RecipeWrite {
  readonly group: number;
  readonly field: number;
  readonly value: string;
  /** A select: the option index (its text must still equal `value`). */
  readonly option: number | null;
}

/** Worker → one document: write the previewed rows (DC-8). */
export interface RecipeApply {
  readonly type: "recipe.apply";
  readonly fillId: string;
  readonly origin: string;
  readonly writes: readonly RecipeWrite[];
}

function isHexId(v: unknown): v is string {
  return isStr(v, 64, 16) && /^[0-9a-f]+$/.test(v);
}

export function parseRecipeControl(m: unknown): RecipeProbe | RecipeRead | null {
  if (!isObj(m)) return null;
  if (m["type"] === "recipe.probe") return hasExactly(m, ["type", "probeId"]) && isHexId(m["probeId"]) ? (m as unknown as RecipeProbe) : null;
  return (m["type"] === "recipe.where" || m["type"] === "recipe.values") && hasExactly(m, ["type"]) ? (m as unknown as RecipeRead) : null;
}

export function parseRecipeApply(m: unknown): RecipeApply | null {
  if (!isObj(m) || m["type"] !== "recipe.apply" || !hasExactly(m, ["type", "fillId", "origin", "writes"])) return null;
  if (!isHexId(m["fillId"]) || !isStr(m["origin"], 2048, 1)) return null;
  const writes = list(m["writes"], MAX_RECIPE_FIELDS, (w) =>
    isObj(w) &&
    hasExactly(w, ["group", "field", "value", "option"]) &&
    isInt(w["group"], 0, 49) &&
    isInt(w["field"], 0, 199) &&
    isStr(w["value"], MAX_VALUE, 1) &&
    (w["option"] === null || isInt(w["option"], 0, 299))
      ? (w as unknown as RecipeWrite)
      : null,
  );
  return writes ? { type: "recipe.apply", fillId: m["fillId"], origin: m["origin"], writes } : null;
}

/** Content → worker, the answer to a probe. Counts only: no label, no value. */
export interface RecipeFormReport {
  readonly type: "content.recipeForm";
  readonly probeId: string;
  /** Visible fields a recipe could be about (never a password input). */
  readonly fields: number;
  /** How many of them hold something. */
  readonly filled: number;
  /** When the owner last used one of them (Unix ms), or null. */
  readonly used: number | null;
}

export function parseRecipeFormReport(m: Obj): RecipeFormReport | null {
  return hasExactly(m, ["type", "probeId", "fields", "filled", "used"]) &&
    isHexId(m["probeId"]) &&
    isInt(m["fields"], 1, 200) &&
    isInt(m["filled"], 0, 200) &&
    (m["used"] === null || isInt(m["used"], 0, Number.MAX_SAFE_INTEGER))
    ? (m as unknown as RecipeFormReport)
    : null;
}

/** One field's current value (`recipe.values`), as the core's `recipeDraft` takes it. */
export interface RecipeFieldValue {
  readonly group: number;
  readonly field: number;
  readonly value: string;
}

export function parseRecipeFieldValues(v: unknown): RecipeFieldValue[] | null {
  return list(v, 200, (x) =>
    isObj(x) && hasExactly(x, ["group", "field", "value"]) && isInt(x["group"], 0, 49) && isInt(x["field"], 0, 199) && isStr(x["value"], MAX_VALUE, 1) ? (x as unknown as RecipeFieldValue) : null,
  );
}

// ---------------------------------------------------------------------------------------------------
// Popup requests

/** A row kept ticked in "Save this form as a recipe": its index in the draft, and "From <item>". */
export interface RecipeSaveRow {
  readonly row: number;
  readonly link: boolean;
}

export type RecipePageRequest =
  /** The recipes for the active tab's forms and whether its form can be saved as one. */
  | { readonly type: "tab.recipes" }
  | { readonly type: "recipe.preview"; readonly vaultId: string; readonly itemId: string; readonly documentId: string }
  /** Fill exactly the last preview (the same recipe and document). */
  | { readonly type: "recipe.fill"; readonly vaultId: string; readonly itemId: string; readonly documentId: string }
  /** "Save this form as a recipe": the form's fields and values, for the tick list. */
  | { readonly type: "recipe.draft"; readonly documentId: string }
  | {
      readonly type: "recipe.save";
      readonly documentId: string;
      readonly title: string;
      readonly siteOnly: boolean;
      readonly rows: readonly RecipeSaveRow[];
      readonly vaultId: string | null;
    };

export const RECIPE_PAGE_TYPES = ["tab.recipes", "recipe.preview", "recipe.fill", "recipe.draft", "recipe.save"] as const satisfies ReadonlyArray<RecipePageRequest["type"]>;

/** Chromium's documentId: hex digits (messages.ts `isDocumentId`; here to keep the imports one way). */
function isDocId(v: unknown): v is string {
  return isStr(v, 64, 16) && /^[0-9A-F]+$/i.test(v);
}

export function parseRecipePageRequest(m: Obj): RecipePageRequest | null {
  switch (m["type"]) {
    case "tab.recipes":
      return hasExactly(m, ["type"]) ? (m as unknown as RecipePageRequest) : null;
    case "recipe.preview":
    case "recipe.fill":
      return hasExactly(m, ["type", "vaultId", "itemId", "documentId"]) && isB64Url(m["vaultId"], 64) && isB64Url(m["itemId"], 64) && isDocId(m["documentId"]) ? (m as unknown as RecipePageRequest) : null;
    case "recipe.draft":
      return hasExactly(m, ["type", "documentId"]) && isDocId(m["documentId"]) ? (m as unknown as RecipePageRequest) : null;
    case "recipe.save": {
      if (!hasExactly(m, ["type", "documentId", "title", "siteOnly", "rows", "vaultId"])) return null;
      const rows = list(m["rows"], MAX_RECIPE_FIELDS, (r) => (isObj(r) && hasExactly(r, ["row", "link"]) && isInt(r["row"], 0, MAX_RECIPE_FIELDS - 1) && isBool(r["link"]) ? (r as unknown as RecipeSaveRow) : null));
      return rows !== null &&
        rows.length > 0 &&
        new Set(rows.map((r) => r.row)).size === rows.length &&
        isDocId(m["documentId"]) &&
        isStr(m["title"], MAX_RECIPE_TITLE) &&
        isBool(m["siteOnly"]) &&
        (m["vaultId"] === null || isB64Url(m["vaultId"], 64))
        ? (m as unknown as RecipePageRequest)
        : null;
    }
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------------------------------
// The recipe that is written (`saveRecipe` / `save_recipe`)

export interface NewRecipe {
  readonly title: string;
  readonly site_only: boolean;
  readonly fields: ReadonlyArray<{
    readonly field: FieldAnchor;
    readonly value: { readonly text: string } | { readonly link: { readonly vault_id: string; readonly item_id: string; readonly field: string } };
  }>;
}

/** The ticked rows of a draft as the core's `NewRecipe`; it runs its own checks again. */
export function newRecipe(draft: readonly RecipeDraftRow[], links: ReadonlyArray<RecipeLink | null>, title: string, siteOnly: boolean, rows: readonly RecipeSaveRow[]): NewRecipe {
  return {
    title,
    site_only: siteOnly,
    fields: [...rows]
      .sort((a, b) => a.row - b.row)
      .map((r) => {
        const d = draft[r.row];
        if (!d) throw new CodeError("bad_request");
        const l = r.link ? links[r.row] : null;
        if (r.link && !l) throw new CodeError("bad_request");
        return { field: d.anchor, value: l ? { link: { vault_id: l.vaultId, item_id: l.itemId, field: l.field } } : { text: d.value } };
      }),
  };
}
