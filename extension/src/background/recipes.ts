// F5 custom form recipes, service worker side (docs/spec/form-fill.md §14; D71, D118). Only the toolbar
// popup starts anything here (§14.3: no in-page icon):
//
// - `tab.recipes`: every frame of the active tab says whether it has a form (counts only); the frame the
//   owner used last, else the top frame, else the one with the most fields, gets the recipes of its host
//   and the profiles; other https frames add only their own hosts' recipes;
// - `recipe.preview`: that document's record, the recipe's values (standalone WASM or the daemon) and
//   the core's plan (offscreen, pure); the worker keeps that one preview;
// - `recipe.fill`: exactly the last preview's rows with a value, into that one document (DC-8 ack);
// - `recipe.draft` / `recipe.save`: "Save this form as a recipe". The core cuts passwords, codes, cards
//   and ID numbers from the form, and checks again on the save.
//
// The frame's URL and document come from the browser's sender data, never from the page. Values are held
// for the last preview and draft only, and go on lock.

import {
  type RecipeApply,
  type RecipeDraftRow,
  type RecipeFieldValue,
  type RecipeFormReport,
  type RecipeLink,
  type RecipePageRequest,
  type RecipePlanRow,
  type RecipeRow,
  type RecipeSaveRow,
  newRecipe,
  parseRecipeDraft,
  parseRecipeFieldValues,
  parseRecipeLinks,
  parseRecipePlan,
  parseRecipeRows,
  recipeRowWire,
} from "../shared/recipe.js";
import { CodeError, errorCode } from "../shared/port-rpc.js";
import { isInt, isObj } from "../shared/validate.js";
import { displayHost, frameUrls, originOf } from "./fill-policy.js";

export interface RecipeDeps {
  /** Offscreen (standalone) or daemon (paired) vault RPC; throws `locked` when not unlocked. */
  readonly vault: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  /** The offscreen document's pure methods (`recipePlan`, `recipeDraft`). */
  readonly pure: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  readonly sessionState: () => string;
  readonly sendToTab: (tabId: number, message: unknown) => Promise<void>;
  readonly sendToDocument: (tabId: number, documentId: string, message: unknown) => Promise<unknown>;
  readonly activeTab: () => Promise<{ tabId: number; url: string | undefined } | undefined>;
  readonly expectAck: (fillId: string, documentId: string, ms: number) => Promise<string>;
  readonly cancelAck: (fillId: string, result: string) => void;
  /** Standalone: the device state after a write. */
  readonly persistDeviceState: (deviceState: unknown) => Promise<void>;
  readonly randomId: () => string;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

/** How long the frames of the tab have to answer the probe. */
export const PROBE_MS = 250;
/** How long a preview made just before the popup closed (the desktop's prompt took the focus) is shown again. */
export const PREVIEW_MS = 120_000;
const MAX_FRAMES = 32;
/** Subframes of other hosts asked for their own recipes. */
const MAX_OTHER_FRAMES = 4;
const ACK_MS = 8_000;
const PROMPT_MS = 150_000;

interface Frame {
  readonly tabId: number;
  readonly frameId: number;
  readonly documentId: string;
  readonly url: string;
  readonly topUrl: string | undefined;
  readonly fields: number;
  readonly filled: number;
  readonly used: number | null;
}

interface Preview {
  readonly frame: Frame;
  readonly vaultId: string;
  readonly itemId: string;
  readonly rows: readonly RecipePlanRow[];
  readonly at: number;
}

interface Draft {
  readonly frame: Frame;
  readonly rows: readonly RecipeDraftRow[];
  readonly links: ReadonlyArray<RecipeLink | null>;
}

function isHttps(f: Frame): boolean {
  return originOf(f.url)?.startsWith("https:") === true;
}

/** The frame "this form" means (§14.2): used last, else the top frame, else the one with the most fields. */
export function pickFrame<T extends { readonly frameId: number; readonly fields: number; readonly used: number | null }>(frames: readonly T[]): T | null {
  const used = frames.filter((f) => f.used !== null).sort((a, b) => b.used! - a.used!)[0];
  return used ?? frames.find((f) => f.frameId === 0) ?? [...frames].sort((a, b) => b.fields - a.fields)[0] ?? null;
}

function previewView(p: Preview): Record<string, unknown> {
  return {
    document_id: p.frame.documentId,
    vault_id: p.vaultId,
    item_id: p.itemId,
    host: displayHost(p.frame.url),
    rows: p.rows.map((r) => ({ label: r.label, value: r.value, skip: r.skip })),
  };
}

export class RecipeService {
  private probe: { readonly id: string; readonly tabId: number; readonly frames: Map<string, Frame> } | null = null;
  /** The frames of the last `tab.recipes`: later steps name one of these documents. */
  private frames = new Map<string, Frame>();
  private last: Preview | null = null;
  private draft: Draft | null = null;
  private epoch = 0;

  constructor(private readonly d: RecipeDeps) {}

  onLock(): void {
    this.epoch++;
    this.probe = null;
    this.frames.clear();
    this.last = null;
    this.draft = null;
  }

  /** `content.recipeForm`: a frame's answer to the open probe. */
  onReport(c: { tabId: number; frameId: number; documentId: string; url: string; topUrl: string | undefined }, r: RecipeFormReport): null {
    const p = this.probe;
    if (p && p.id === r.probeId && p.tabId === c.tabId && p.frames.size < MAX_FRAMES) {
      p.frames.set(c.documentId, { tabId: c.tabId, frameId: c.frameId, documentId: c.documentId, url: c.url, topUrl: c.topUrl, fields: r.fields, filled: r.filled, used: r.used });
    }
    return null;
  }

  async handlePage(req: RecipePageRequest): Promise<unknown> {
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    switch (req.type) {
      case "tab.recipes":
        return this.list();
      case "recipe.preview":
        return this.preview(req.vaultId, req.itemId, req.documentId);
      case "recipe.fill":
        return this.fill(req.vaultId, req.itemId, req.documentId);
      case "recipe.draft":
        return this.makeDraft(req.documentId);
      case "recipe.save":
        return this.save(req);
    }
  }

  /** The last preview while it is fresh; an old one is forgotten with its values. */
  private freshPreview(): Preview | null {
    if (this.last && this.d.now() - this.last.at >= PREVIEW_MS) this.last = null;
    return this.last;
  }

  private async tabId(): Promise<number> {
    const t = await this.d.activeTab();
    if (!t?.url) throw new CodeError("no_tab_url");
    return t.tabId;
  }

  /** A document of the last list, still in the active tab. */
  private async frame(documentId: string): Promise<Frame> {
    const f = this.frames.get(documentId);
    if (!f || f.tabId !== (await this.tabId())) throw new CodeError("frame_gone");
    if (!isHttps(f)) throw new CodeError("not_https");
    return f;
  }

  private urls(f: Frame): { url: string; topUrl: string | null } {
    const u = frameUrls(f.frameId, f.url, f.topUrl);
    if (!u) throw new CodeError("no_top_url");
    return u;
  }

  /** Throws when a lock came in between: nothing of the old unlock is kept or shown. */
  private same(epoch: number): void {
    if (epoch !== this.epoch || this.d.sessionState() !== "unlocked") throw new CodeError("locked");
  }

  private async rowsFor(f: Frame): Promise<RecipeRow[]> {
    let v: unknown;
    try {
      v = await this.d.vault("recipes", this.urls(f));
    } catch (e) {
      // An older desktop app has no recipes: nothing to list ("Save this form" says why).
      if (errorCode(e) === "unsupported") return [];
      throw e;
    }
    const rows = parseRecipeRows(v);
    if (!rows) throw new CodeError("bad_wasm_output");
    return rows;
  }

  private async list(): Promise<unknown> {
    const epoch = this.epoch;
    const tabId = await this.tabId();
    const probe = { id: this.d.randomId(), tabId, frames: new Map<string, Frame>() };
    this.probe = probe;
    await this.d.sendToTab(tabId, { type: "recipe.probe", probeId: probe.id }).catch(() => undefined);
    await this.d.sleep(PROBE_MS);
    this.same(epoch);
    if (this.probe === probe) this.probe = null;
    const all = [...probe.frames.values()];
    this.frames = probe.frames;
    const best = pickFrame(all);
    if (!best) return { form: false };
    const out: Array<Record<string, unknown>> = [];
    const seen = new Set<string>();
    const add = (f: Frame, rows: readonly RecipeRow[]): void => {
      for (const r of rows) {
        const key = `${r.vaultId}/${r.itemId}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ ...recipeRowWire(r), document_id: f.documentId });
      }
    };
    if (isHttps(best)) add(best, await this.rowsFor(best));
    const hosts = new Set([displayHost(best.url)]);
    for (const f of all) {
      if (hosts.size > MAX_OTHER_FRAMES) break;
      const host = displayHost(f.url);
      if (!isHttps(f) || hosts.has(host) || frameUrls(f.frameId, f.url, f.topUrl) === null) continue;
      hosts.add(host);
      add(f, (await this.rowsFor(f)).filter((r) => r.site !== null));
    }
    this.same(epoch);
    const p = this.freshPreview();
    return {
      form: true,
      host: displayHost(best.url),
      document_id: best.documentId,
      can_save: isHttps(best) && best.filled > 0,
      recipes: out,
      preview: p && p.frame.tabId === tabId && this.frames.has(p.frame.documentId) ? previewView(p) : null,
    };
  }

  private async read(f: Frame, type: "recipe.where" | "recipe.values"): Promise<Record<string, unknown>> {
    const r = await this.d.sendToDocument(f.tabId, f.documentId, { type }).catch(() => null);
    const v = isObj(r) && r["ok"] === true ? r["result"] : null;
    if (!isObj(v) || !isObj(v["record"])) throw new CodeError("frame_gone");
    return v;
  }

  private async preview(vaultId: string, itemId: string, documentId: string): Promise<unknown> {
    const epoch = this.epoch;
    this.last = null;
    const f = await this.frame(documentId);
    const record = (await this.read(f, "recipe.where"))["record"];
    const values = await this.d.vault("recipeValues", { vaultId, itemId, ...this.urls(f) }, PROMPT_MS);
    const rows = parseRecipePlan(await this.d.pure("recipePlan", { record, rows: values }, 5_000));
    if (!rows) throw new CodeError("bad_wasm_output");
    this.same(epoch);
    this.last = { frame: f, vaultId, itemId, rows, at: this.d.now() };
    return previewView(this.last);
  }

  private async fill(vaultId: string, itemId: string, documentId: string): Promise<{ skipped: number }> {
    const f = await this.frame(documentId);
    const p = this.freshPreview();
    if (!p || p.vaultId !== vaultId || p.itemId !== itemId || p.frame.documentId !== documentId) throw new CodeError("no_preview");
    const writes = p.rows
      .filter((r) => r.value !== null && r.value !== "" && r.skip === null)
      .map((r) => ({ group: r.group!, field: r.field!, value: r.value!, option: r.option }))
      .sort((a, b) => a.group - b.group || a.field - b.field);
    if (writes.length === 0) throw new CodeError("nothing_to_fill");
    const origin = originOf(f.url);
    if (origin === null) throw new CodeError("no_match");
    if (this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const fillId = this.d.randomId();
    const acked = this.d.expectAck(fillId, documentId, ACK_MS);
    const m: RecipeApply = { type: "recipe.apply", fillId, origin, writes };
    let reply: unknown = null;
    try {
      reply = await this.d.sendToDocument(f.tabId, documentId, m);
    } catch {
      this.d.cancelAck(fillId, "frame_gone");
    }
    const result = await acked;
    if (result !== "filled") throw new CodeError(result);
    this.last = null;
    return { skipped: isObj(reply) && isObj(reply["result"]) && isInt(reply["result"]["skipped"], 0, 200) ? reply["result"]["skipped"] : 0 };
  }

  private async makeDraft(documentId: string): Promise<unknown> {
    const epoch = this.epoch;
    this.draft = null;
    const f = await this.frame(documentId);
    const got = await this.read(f, "recipe.values");
    const values = parseRecipeFieldValues(got["values"]);
    if (!values) throw new CodeError("bad_reply");
    const rows = parseRecipeDraft(await this.d.pure("recipeDraft", { record: got["record"], values }, 5_000));
    if (!rows) throw new CodeError("bad_wasm_output");
    if (rows.length === 0) throw new CodeError("nothing_to_save");
    // Only what the core let through is compared with the vault.
    const asked: RecipeFieldValue[] = rows.map((r) => ({ group: r.group, field: r.field, value: r.value }));
    const links = parseRecipeLinks(await this.d.vault("recipeLinks", { ...this.urls(f), form: { record: got["record"], values: asked } }), rows.length);
    if (!links) throw new CodeError("bad_wasm_output");
    this.same(epoch);
    this.draft = { frame: f, rows, links };
    return { host: displayHost(f.url), rows: rows.map((r, i) => ({ label: r.label, value: r.value, link: links[i]?.title ?? null })) };
  }

  private async save(req: { documentId: string; title: string; siteOnly: boolean; rows: readonly RecipeSaveRow[]; vaultId: string | null }): Promise<null> {
    const f = await this.frame(req.documentId);
    const d = this.draft;
    if (!d || d.frame.documentId !== req.documentId) throw new CodeError("no_draft");
    const recipe = newRecipe(d.rows, d.links, req.title.trim(), req.siteOnly, req.rows);
    const r = await this.d.vault("saveRecipe", { ...this.urls(f), recipe, vaultId: req.vaultId }, PROMPT_MS);
    if (this.draft === d) this.draft = null;
    if (isObj(r) && r["deviceState"]) await this.d.persistDeviceState(r["deviceState"]);
    return null;
  }
}
