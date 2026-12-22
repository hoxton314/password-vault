// F5 custom form recipes (docs/spec/form-fill.md §14): the shared parsers, the worker's service (which
// frame, preview before fill, exactly the previewed rows, lock), the save, and the paired mapping. The
// rules of a recipe are the core's (crates/pvault-core). Synthetic data only.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { pairedVault } from "../../src/background/paired-vault.js";
import { RecipeService, pickFrame } from "../../src/background/recipes.js";
import { PAGE_ALLOWED } from "../../src/background/senders.js";
import { parseContentRequest, parsePageRequest } from "../../src/shared/messages.js";
import { CodeError } from "../../src/shared/port-rpc.js";
import {
  RECIPE_PAGE_TYPES,
  newRecipe,
  parseRecipeApply,
  parseRecipeControl,
  parseRecipeDraft,
  parseRecipeFieldValues,
  parseRecipeLinks,
  parseRecipePlan,
  parseRecipeRows,
} from "../../src/shared/recipe.js";

const V = "dmF1bHQtMDAwMDAwMDAwMQ";
const I = "aXRlbS0wMDAwMDAwMDAwMQ";
const I2 = "aXRlbS0wMDAwMDAwMDAwMg";
const DOC = "0123456789ABCDEF0123456789ABCDEF";
const DOC2 = "FEDCBA9876543210FEDCBA9876543210";
const HEX = "0123456789abcdef";
const ANCHOR = { label: "kod paczkomatu", ordinal: 0, count: 3, input_type: "text", intent: "other" };

const row = (item: string, title: string, site: string | null, sensitive = false) => ({ vault_id: V, item_id: item, title, site, field_count: 2, sensitive });

describe("recipes: shared parsers", () => {
  it("rows, plan, draft, links", () => {
    assert.equal(parseRecipeRows([row(I, "Parcel", "shop.test"), row(I2, "Any", null)])!.length, 2);
    assert.equal(parseRecipeRows([{ ...row(I, "Parcel", null), sensitive: "no" }]), null);
    const p = parseRecipePlan([{ id: "x", label: "Locker", group: 0, field: 1, value: "WAW01A" }, { id: "y", label: "City", skip: "link_gone" }])!;
    assert.deepEqual([p[0]!.value, p[0]!.option, p[1]!.skip], ["WAW01A", null, "link_gone"]);
    assert.equal(parseRecipePlan([{ id: "x", label: "Locker", value: "WAW01A" }]), null, "a value without a field");
    assert.equal(parseRecipePlan([{ id: "x", label: "Locker", skip: "nope" }]), null);
    assert.equal(parseRecipeDraft([{ group: 0, field: 0, label: "Locker", anchor: ANCHOR, value: "WAW01A" }])!.length, 1);
    assert.equal(parseRecipeDraft([{ group: 0, field: 0, label: "Locker", anchor: null, value: "WAW01A" }]), null);
    assert.equal(parseRecipeLinks([null], 2), null, "one answer per value");
    assert.equal(parseRecipeLinks([null, { vault_id: V, item_id: I, title: "Home", field: "city" }], 2)![1]!.title, "Home");
    assert.equal(parseRecipeFieldValues([{ group: 0, field: 0, value: "" }]), null);
  });

  it("messages: exact shapes only", () => {
    const apply = { type: "recipe.apply", fillId: HEX, origin: "https://a.test", writes: [{ group: 0, field: 1, value: "x", option: null }] };
    assert.ok(parseRecipeApply(apply));
    assert.equal(parseRecipeApply({ ...apply, extra: 1 }), null);
    assert.equal(parseRecipeApply({ ...apply, writes: [{ group: 0, field: 1, value: "", option: null }] }), null);
    assert.ok(parseRecipeControl({ type: "recipe.probe", probeId: HEX }));
    assert.equal(parseRecipeControl({ type: "recipe.probe", probeId: "nope" }), null);
    assert.ok(parseRecipeControl({ type: "recipe.values" }));
    assert.ok(parseContentRequest({ type: "content.recipeForm", probeId: HEX, fields: 3, filled: 1, used: null }));
    assert.equal(parseContentRequest({ type: "content.recipeForm", probeId: HEX, fields: 3, filled: 1, used: null, label: "x" }), null);
    const save = { type: "recipe.save", documentId: DOC, title: "", siteOnly: true, rows: [{ row: 0, link: false }], vaultId: null };
    assert.ok(parsePageRequest(save));
    assert.equal(parsePageRequest({ ...save, rows: [] }), null);
    assert.equal(parsePageRequest({ ...save, rows: [{ row: 0, link: false }, { row: 0, link: true }] }), null);
    assert.ok(parsePageRequest({ type: "recipe.fill", vaultId: V, itemId: I, documentId: DOC }));
  });

  it("only the toolbar popup may ask", () => {
    for (const t of RECIPE_PAGE_TYPES) {
      assert.ok(PAGE_ALLOWED.popup.includes(t), t);
      for (const page of ["setup", "passkey", "sidepanel"] as const) assert.ok(!PAGE_ALLOWED[page].includes(t), `${page} ${t}`);
    }
  });

  it("newRecipe: ticked rows in the form's order; a link instead of the text", () => {
    const draft = parseRecipeDraft([
      { group: 0, field: 0, label: "Locker", anchor: ANCHOR, value: "WAW01A" },
      { group: 0, field: 1, label: "City", anchor: { ...ANCHOR, label: "miasto" }, value: "Warszawa" },
    ])!;
    const links = [null, { vaultId: V, itemId: I, title: "Home", field: "city" }];
    const r = newRecipe(draft, links, "Parcel", true, [{ row: 1, link: true }, { row: 0, link: false }]);
    assert.deepEqual(r.fields.map((f) => f.value), [{ text: "WAW01A" }, { link: { vault_id: V, item_id: I, field: "city" } }]);
    assert.throws(() => newRecipe(draft, links, "", true, [{ row: 0, link: true }]), /bad_request/, "no link offered there");
    assert.throws(() => newRecipe(draft, links, "", true, [{ row: 5, link: false }]), /bad_request/);
  });
});

interface F {
  readonly frameId: number;
  readonly documentId: string;
  readonly url: string;
  readonly topUrl?: string;
  readonly fields: number;
  readonly filled: number;
  readonly used: number | null;
}

const TOP: F = { frameId: 0, documentId: DOC, url: "https://shop.test/order", fields: 3, filled: 2, used: null };

function service(o: { frames?: readonly F[]; sensitive?: boolean; unsupported?: boolean; ack?: string } = {}) {
  const calls: Array<[string, unknown]> = [];
  const sent: Array<Record<string, unknown>> = [];
  const saved: unknown[] = [];
  let state = "unlocked";
  let now = 1_000;
  let tab = 7;
  let granted = false;
  let ack: ((r: string) => void) | null = null;
  const svc: RecipeService = new RecipeService({
    vault: async (method, params) => {
      calls.push([method, params]);
      const p = params as Record<string, unknown>;
      if (o.unsupported) throw new CodeError("unsupported");
      switch (method) {
        case "recipes": {
          const host = new URL(p["url"] as string).hostname;
          return [row(host === "shop.test" ? I : I2, `Of ${host}`, host, o.sensitive === true), row("cHJvZmlsZS0x", "Profile", null)];
        }
        case "recipeValues":
          if (o.sensitive && !granted) throw new CodeError("reauth_required");
          return [{ id: "a", field: ANCHOR, text: "WAW01A" }];
        case "recipeLinks":
          return [null, { vault_id: V, item_id: I, title: "Home", field: "city" }];
        case "saveRecipe":
          return { item: { vault_id: V, item_id: I }, deviceState: "ZHM" };
        default:
          throw new CodeError("bad_request");
      }
    },
    pure: async (method, params) => {
      calls.push([method, params]);
      if (method === "recipePlan")
        return [
          { id: "b", label: "Uwagi", group: 0, field: 2, value: "Gate 7" },
          { id: "a", label: "Kod", group: 0, field: 0, value: "WAW01A" },
          { id: "c", label: "City", skip: "link_gone" },
        ];
      return [
        { group: 0, field: 0, label: "Kod", anchor: ANCHOR, value: "WAW01A" },
        { group: 0, field: 1, label: "Miasto", anchor: ANCHOR, value: "Warszawa" },
      ];
    },
    sessionState: () => state,
    sendToTab: async (tabId, m) => {
      const probeId = (m as { probeId: string }).probeId;
      for (const f of o.frames ?? [TOP]) svc.onReport({ tabId, topUrl: undefined, ...f }, { type: "content.recipeForm", probeId, fields: f.fields, filled: f.filled, used: f.used });
      // An answer to another probe, or from another tab, is dropped.
      svc.onReport({ tabId: tabId + 1, topUrl: undefined, ...TOP, documentId: DOC2 }, { type: "content.recipeForm", probeId, fields: 9, filled: 9, used: 9 });
      svc.onReport({ tabId, topUrl: undefined, ...TOP, documentId: DOC2 }, { type: "content.recipeForm", probeId: "f".repeat(16), fields: 9, filled: 9, used: 9 });
    },
    sendToDocument: async (_t, documentId, m) => {
      const msg = m as Record<string, unknown>;
      sent.push({ ...msg, documentId });
      if (msg["type"] === "recipe.where") return { ok: true, result: { record: { groups: [] } } };
      if (msg["type"] === "recipe.values") return { ok: true, result: { record: { groups: [] }, values: [{ group: 0, field: 0, value: "WAW01A" }, { group: 0, field: 1, value: "Warszawa" }] } };
      setTimeout(() => ack?.(o.ack ?? "filled"), 0);
      return { ok: true, result: { skipped: 1 } };
    },
    activeTab: async () => ({ tabId: tab, url: "https://shop.test/order" }),
    expectAck: () => new Promise((r) => (ack = r)),
    cancelAck: (_id, r) => ack?.(r),
    persistDeviceState: async (ds) => void saved.push(ds),
    randomId: () => HEX,
    now: () => now,
    sleep: async () => undefined,
  });
  return {
    svc,
    calls,
    sent,
    saved,
    grant: () => (granted = true),
    later: (ms: number) => (now += ms),
    otherTab: () => (tab = 8),
    lock: () => {
      state = "locked";
      svc.onLock();
    },
  };
}

type List = { form: boolean; host: string; can_save: boolean; document_id: string; recipes: Array<Record<string, unknown>>; preview: Record<string, unknown> | null };
const PREVIEW = { type: "recipe.preview", vaultId: V, itemId: I, documentId: DOC } as const;
const FILL = { type: "recipe.fill", vaultId: V, itemId: I, documentId: DOC } as const;
const DRAFT = { type: "recipe.draft", documentId: DOC } as const;
const SAVE = { type: "recipe.save", documentId: DOC, title: " Parcel ", siteOnly: true, rows: [{ row: 0, link: false }, { row: 1, link: true }], vaultId: null } as const;

describe("recipes: worker service", () => {
  it("the frame used last, else the top frame, else the one with the most fields", () => {
    const f = (frameId: number, fields: number, used: number | null) => ({ frameId, fields, used });
    assert.equal(pickFrame([f(0, 1, 5), f(3, 9, 9)])!.frameId, 3);
    assert.equal(pickFrame([f(3, 9, null), f(0, 1, null)])!.frameId, 0);
    assert.equal(pickFrame([f(3, 2, null), f(4, 9, null)])!.frameId, 4);
    assert.equal(pickFrame([]), null);
  });

  it("the list: this form's recipes and the profiles; another frame adds only its own host's", async () => {
    const s = service({ frames: [TOP, { ...TOP, frameId: 4, documentId: DOC2, url: "https://pay.test/f", topUrl: "https://shop.test/order" }, { ...TOP, frameId: 5, documentId: "A".repeat(32), url: "http://plain.test/", topUrl: "https://shop.test/order" }] });
    const l = (await s.svc.handlePage({ type: "tab.recipes" })) as List;
    assert.deepEqual(l.recipes.map((r) => [r["title"], r["document_id"]]), [["Of shop.test", DOC], ["Profile", DOC], ["Of pay.test", DOC2]]);
    assert.deepEqual([l.host, l.can_save, l.document_id], ["shop.test", true, DOC]);
    const none = (await service({ frames: [] }).svc.handlePage({ type: "tab.recipes" })) as List;
    assert.equal(none.form, false);
  });

  it("http: no recipes and no save; an older desktop app lists nothing", async () => {
    const s = service({ frames: [{ ...TOP, url: "http://shop.test/order" }] });
    const l = (await s.svc.handlePage({ type: "tab.recipes" })) as List;
    assert.deepEqual([l.recipes, l.can_save], [[], false]);
    assert.equal(s.calls.length, 0);
    await assert.rejects(s.svc.handlePage(PREVIEW), /not_https/);
    const old = service({ unsupported: true });
    assert.deepEqual(((await old.svc.handlePage({ type: "tab.recipes" })) as List).recipes, []);
    await assert.rejects(old.svc.handlePage(DRAFT), /unsupported/);
  });

  it("Fill sends exactly the preview's rows with a value, in the form's order, once", async () => {
    const s = service();
    await assert.rejects(s.svc.handlePage(PREVIEW), /frame_gone/, "a document of no list");
    await s.svc.handlePage({ type: "tab.recipes" });
    await assert.rejects(s.svc.handlePage(FILL), /no_preview/);
    const p = (await s.svc.handlePage(PREVIEW)) as { rows: unknown[]; host: string };
    assert.deepEqual(p.rows[2], { label: "City", value: null, skip: "link_gone" });
    assert.equal(p.host, "shop.test");
    await assert.rejects(s.svc.handlePage({ ...FILL, itemId: I2 }), /no_preview/, "another recipe than the preview's");
    assert.deepEqual(await s.svc.handlePage(FILL), { skipped: 1 });
    const apply = s.sent.at(-1)!;
    assert.deepEqual(apply, { type: "recipe.apply", fillId: HEX, origin: "https://shop.test", documentId: DOC, writes: [{ group: 0, field: 0, value: "WAW01A", option: null }, { group: 0, field: 2, value: "Gate 7", option: null }] });
    await assert.rejects(s.svc.handlePage(FILL), /no_preview/, "used up");
  });

  it("a refused fill keeps the preview; another tab or a lock ends it", async () => {
    const s = service({ ack: "page_changed" });
    await s.svc.handlePage({ type: "tab.recipes" });
    await s.svc.handlePage(PREVIEW);
    await assert.rejects(s.svc.handlePage(FILL), /page_changed/);
    // The popup closed and opened again (the desktop's prompt): the preview is still there, for a while.
    assert.ok(((await s.svc.handlePage({ type: "tab.recipes" })) as List).preview);
    s.later(121_000);
    assert.equal(((await s.svc.handlePage({ type: "tab.recipes" })) as List).preview, null);
    await assert.rejects(s.svc.handlePage(FILL), /no_preview/, "too old to fill");
    s.otherTab();
    await assert.rejects(s.svc.handlePage(FILL), /frame_gone/);
    s.lock();
    await assert.rejects(s.svc.handlePage(FILL), /locked/);
  });

  it("a sensitive recipe: the re-auth code reaches the popup, then the preview works", async () => {
    const s = service({ sensitive: true });
    await s.svc.handlePage({ type: "tab.recipes" });
    await assert.rejects(s.svc.handlePage(PREVIEW), /reauth_required/);
    s.grant();
    assert.ok(await s.svc.handlePage(PREVIEW));
  });

  it("save: only what the core let through is compared, the ticked rows are written, once", async () => {
    const s = service();
    await s.svc.handlePage({ type: "tab.recipes" });
    await assert.rejects(s.svc.handlePage(SAVE), /no_draft/);
    const d = (await s.svc.handlePage(DRAFT)) as { rows: Array<Record<string, unknown>> };
    assert.deepEqual(d.rows, [{ label: "Kod", value: "WAW01A", link: null }, { label: "Miasto", value: "Warszawa", link: "Home" }]);
    assert.equal(await s.svc.handlePage(SAVE), null);
    const [, p] = s.calls.find(([m]) => m === "saveRecipe")! as [string, { recipe: { title: string; fields: unknown[] }; url: string }];
    assert.equal(p.recipe.title, "Parcel");
    assert.equal(p.recipe.fields.length, 2);
    assert.equal(p.url, "https://shop.test/order", "the browser's URL of the frame");
    assert.deepEqual(s.saved, ["ZHM"]);
    await assert.rejects(s.svc.handlePage(SAVE), /no_draft/);
  });
});

describe("recipes: paired mapping", () => {
  it("the daemon's request names; no device state; a malformed answer is refused", async () => {
    const asked: Array<[string, Record<string, unknown>]> = [];
    const answers: Record<string, unknown> = {
      recipes: [row(I, "Parcel", "shop.test")],
      recipe_values: [{ id: "a", field: ANCHOR, text: "x" }],
      recipe_links: [null],
      save_recipe: { vault_id: V, item_id: I },
    };
    const d = {
      request: async (type: string, fields: Record<string, unknown>) => {
        asked.push([type, fields]);
        return answers[type];
      },
      activeTabUrl: async () => null,
      copyToClipboard: async () => null,
    };
    const u = { url: "https://shop.test/order", topUrl: null };
    assert.deepEqual(await pairedVault(d, "recipes", u), [row(I, "Parcel", "shop.test")]);
    assert.ok(Array.isArray(await pairedVault(d, "recipeValues", { vaultId: V, itemId: I, ...u })));
    assert.deepEqual(await pairedVault(d, "recipeLinks", { ...u, form: { record: {}, values: [1] } }), [null]);
    assert.deepEqual(await pairedVault(d, "saveRecipe", { ...u, recipe: { title: "" }, vaultId: null }), { item: { vault_id: V, item_id: I }, deviceState: null });
    assert.ok(!("vault_id" in asked.at(-1)![1]));
    await assert.rejects(pairedVault(d, "recipeLinks", { ...u, form: { record: {}, values: [1, 2] } }), /bad_daemon_output/);
    answers["recipes"] = [{ title: 1 }];
    await assert.rejects(pairedVault(d, "recipes", u), /bad_daemon_output/);
  });
});
