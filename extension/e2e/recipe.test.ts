// F5 custom form recipes (docs/spec/form-fill.md §14), standalone (real server + WASM) and paired (the
// fake daemon keeps the saved recipe; the draft, the plan and the content script are real either way):
//
// - "Save this form as a recipe" lists the visible filled-in fields and never a password, an ID number or
//   a card number; a value that equals a saved identity's follows that identity;
// - on another page of the host the popup shows the preview, and Fill writes exactly that, by label, not
//   by position; the password field stays empty;
// - a form that changed after the preview gets nothing; another host doesn't see the recipe;
// - an older desktop app: the popup says it needs an update.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type Vault, startVault } from "./flows.js";
import { shot } from "./shots.js";
import { html } from "./sites.js";

const HOST = "parcel.example.org";
const OTHER = "other.example.net";

const F = {
  lk: '<p><label for="lk">Kod paczkomatu</label> <input id="lk" type="text"></p>',
  nr: '<p><label for="nr">Numer klienta</label> <input id="nr" type="text"></p>',
  ci: '<p><label for="ci">Miasto</label> <input id="ci" type="text"></p>',
  wh: '<p><label for="wh">Pora odbioru</label> <select id="wh"><option value="">Wybierz</option><option value="a">Rano</option><option value="b">Wieczorem</option></select></p>',
  uw: '<p><label for="uw">Uwagi</label> <textarea id="uw"></textarea></p>',
  pw: '<p><label for="pw">Hasło</label> <input id="pw" type="password"></p>',
  pe: '<p><label for="pe">PESEL</label> <input id="pe" type="text"></p>',
  cd: '<p><label for="cd">Numer karty</label> <input id="cd" type="text"></p>',
} as const;

const form = (rows: readonly string[]): string => `<!doctype html><html><head><meta charset="utf-8"><title>Odbiór</title></head><body><form action="/done" method="post"><h1>Zlecenie odbioru</h1>${rows.join("")}<button type="submit">Wyślij</button></form></body></html>`;
const ROUTES = {
  "/order": html(form([F.lk, F.nr, F.ci, F.wh, F.uw, F.pw, F.pe, F.cd])),
  // The same questions in another order.
  "/again": html(form([F.wh, F.pw, F.ci, F.uw, F.nr, F.lk])),
  "/done": html("<!doctype html><title>Done</title><p>Thank you.</p>"),
};

async function type(p: Page, sel: string, value: string): Promise<void> {
  await p.click(sel);
  await p.keyboard.type(value);
}

/** Fills the first page's form as its owner would and saves it as a recipe from the popup. */
async function makeRecipe(v: Vault): Promise<void> {
  const p = await v.openSite("https", HOST, "/order");
  await type(p, "#lk", "WAW01A");
  await type(p, "#nr", "K-2210");
  await type(p, "#ci", "Warszawa");
  await p.selectOption("#wh", "b");
  await type(p, "#uw", "Dzwonek nie dziala");
  await type(p, "#pw", "synthetic-Recipe-1");
  await type(p, "#pe", "90040712345");
  await type(p, "#cd", "4242424242424242");
  const popup = await v.openPopup(p);
  await popup.getByTestId("recipe-draft").click({ timeout: 15_000 });
  const rows = popup.getByTestId("recipe-draft-row");
  await rows.first().waitFor({ state: "visible", timeout: 15_000 });
  const texts = await rows.allTextContents();
  assert.equal(texts.length, 5, JSON.stringify(texts.map((t) => t.split(":")[0])));
  const all = texts.join("\n");
  for (const secret of ["synthetic-Recipe-1", "90040712345", "4242"]) assert.ok(!all.includes(secret), "a password, ID number or card number was listed");
  assert.match(texts[3]!, /Pora odbioru: Wieczorem/, "a select shows its option");
  assert.match(texts[2]!, /From Dom/);
  assert.equal(await popup.getByTestId("recipe-link-0").count(), 0);
  await popup.getByTestId("recipe-tick-4").uncheck();
  await popup.getByTestId("recipe-title").fill("Odbiór paczki");
  await shot(popup, "recipe-save");
  await popup.getByTestId("recipe-commit").click();
  await popup.getByTestId("recipe-saved").waitFor({ state: "visible", timeout: 20_000 });
  await popup.close();
  await p.close();
}

/** Opens the preview of the one recipe for `p`. */
async function openPreview(v: Vault, p: Page): Promise<Page> {
  const popup = await v.openPopup(p);
  const row = popup.getByTestId("recipe-row");
  await row.first().waitFor({ state: "visible", timeout: 15_000 });
  assert.equal(await row.count(), 1);
  assert.match((await row.textContent()) ?? "", /Odbiór paczki/);
  await shot(popup, "recipe-list");
  await popup.getByTestId("recipe-open").click();
  await popup.getByTestId("recipe-preview").waitFor({ state: "visible", timeout: 15_000 });
  return popup;
}

async function fillFlow(v: Vault): Promise<void> {
  const p = await v.openSite("https", HOST, "/again");
  const popup = await openPreview(v, p);
  assert.deepEqual((await popup.getByTestId("recipe-value").allTextContents()).sort(), ["K-2210", "WAW01A", "Warszawa", "Wieczorem"]);
  assert.equal(await p.locator("#lk").inputValue(), "", "a preview writes nothing");
  await shot(popup, "recipe-preview");
  await p.bringToFront();
  await popup.getByTestId("recipe-fill").click();
  await p.waitForFunction(() => document.documentElement.dataset["pvaultLastRecipeFill"] === "filled/0", undefined, { timeout: 15_000 });
  const val = (s: string): Promise<string> => p.locator(s).inputValue();
  assert.deepEqual([await val("#lk"), await val("#nr"), await val("#ci"), await val("#wh")], ["WAW01A", "K-2210", "Warszawa", "b"]);
  assert.deepEqual([await val("#uw"), await val("#pw")], ["", ""], "the unticked field and the password stay empty");
  await p.close();

  // The page swaps a field after the preview: nothing at all is written.
  const q = await v.openSite("https", HOST, "/again");
  const popup2 = await openPreview(v, q);
  await q.evaluate(() => {
    const old = document.querySelector("#lk")!;
    old.replaceWith(old.cloneNode(true));
  });
  await q.bringToFront();
  await popup2.getByTestId("recipe-fill").click();
  await popup2.getByText("The page changed. Nothing was filled.").waitFor({ timeout: 15_000 });
  assert.deepEqual([await q.locator("#nr").inputValue(), await q.locator("#ci").inputValue()], ["", ""]);
  await popup2.close();
  await q.close();

  // Another host: the recipe isn't offered, and an empty form can't be saved.
  const o = await v.openSite("https", OTHER, "/again");
  const popup3 = await v.openPopup(o);
  await popup3.waitForTimeout(2_000);
  assert.equal(await popup3.getByTestId("recipe-row").count(), 0);
  assert.equal(await popup3.getByTestId("recipe-draft").count(), 0);
  await popup3.close();
  await o.close();
}

describe("custom form recipes (F5), standalone", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: [HOST, OTHER],
      routes: ROUTES,
      seed: () => [{ type: "identity", title: "Dom", given_name: "Jan", family_name: "Kowalski", emails: ["jan@example.test"], phones: ["+48 600 100 200"], address: { line1: "ul. Marszałkowska 10/5", city: "Warszawa", postal_code: "00-950", country: "PL" } }],
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("save a form, then preview and fill it on another page of the host", async () => {
    await makeRecipe(v);
    await fillFlow(v);
  });
});

describe("custom form recipes (F5), paired", () => {
  const V = "dmF1bHQtMQ";
  const I = "cmVjaXBlLTE";
  const DOM = "aWRlbnRpdHktMQ";
  const d = new FakeDaemon();
  const forHost = (f: Record<string, unknown>): boolean => typeof f["url"] === "string" && new URL(f["url"]).hostname === HOST;
  type Saved = { title: string; site_only: boolean; fields: Array<{ field: Record<string, unknown>; value: { text?: string; link?: Record<string, unknown> } }> };
  let saved: Saved | null = null;
  const daemon: FakeDaemon["answers"] = {
    recipes: (f) => ({ result: saved && forHost(f) ? [{ vault_id: V, item_id: I, title: saved.title, site: HOST, field_count: saved.fields.length, sensitive: false }] : [] }),
    recipe_values: (f) => (saved && forHost(f) && f["item_id"] === I ? { result: saved.fields.map((x, i) => ({ id: `r${i}`, field: x.field, text: x.value.text ?? "Warszawa" })) } : { error: "origin_mismatch" }),
    recipe_links: (f) => ({ result: (f["form"] as { values: Array<{ value: string }> }).values.map((x) => (x.value === "Warszawa" ? { vault_id: V, item_id: DOM, title: "Dom", field: "city" } : null)) }),
    save_recipe: (f) => {
      saved = f["recipe"] as Saved;
      return { result: { vault_id: V, item_id: I } };
    },
  };
  d.answers["match"] = () => ({ result: { matches: [], siblings: [], context_warning: null } });
  let v: Vault;

  before(async () => {
    v = await startVault({ nativeDaemon: d, hosts: [HOST, OTHER], routes: ROUTES });
    await pair(v, d);
  });

  after(async () => {
    await v?.close();
  });

  it("an older desktop app: nothing listed, and saving says it needs an update", async () => {
    for (const kind of Object.keys(daemon)) d.answers[kind] = () => ({ error: "unsupported" });
    const p = await v.openSite("https", HOST, "/order");
    await type(p, "#lk", "WAW01A");
    const popup = await v.openPopup(p);
    await popup.getByTestId("recipe-draft").click({ timeout: 15_000 });
    await popup.getByText("needs an update for form recipes").waitFor({ timeout: 15_000 });
    assert.equal(await popup.getByTestId("recipe-row").count(), 0);
    await popup.close();
    await p.close();
  });

  it("save a form, then preview and fill it on another page of the host (through the daemon)", async () => {
    Object.assign(d.answers, daemon);
    await makeRecipe(v);
    assert.equal(saved!.site_only, true);
    assert.deepEqual(saved!.fields[2]!.value, { link: { vault_id: V, item_id: DOM, field: "city" } });
    // Only what may go into a recipe reached the daemon, on either request.
    const wire = JSON.stringify(d.log.map((x) => x.msg).filter((m) => typeof m["type"] === "string" && m["type"].includes("recipe")));
    for (const secret of ["synthetic-Recipe-1", "90040712345", "4242424242424242"]) assert.ok(!wire.includes(secret), "a password, ID number or card number went to the daemon");
    await fillFlow(v);
  });
});

// --- pairing (as paired.test.ts) ------------------------------------------------------------------

async function pair(v: Vault, d: FakeDaemon): Promise<void> {
  const p = await v.openSetup();
  await p.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
  await p.getByTestId("pair-start").click();
  const codeEl = p.getByTestId("pair-code");
  await codeEl.waitFor({ state: "visible", timeout: 15_000 });
  const code = (await codeEl.textContent()) ?? "";
  await d.waitFor(() => d.pending !== null && d.pending.code !== null, 5_000, "pair_begin + pair_reveal");
  assert.equal(d.typeCode(code), "paired");
  await p.getByTestId("pair-confirm-form").waitFor({ state: "visible", timeout: 15_000 });
  await p.getByTestId("pair-code2").fill((d.pending?.code2 ?? "").toLowerCase());
  await p.getByTestId("pair-confirm").click();
  await p.getByTestId("pair-done").waitFor({ state: "visible", timeout: 15_000 });
  await p.close();
}
