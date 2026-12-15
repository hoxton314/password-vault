// F3 identity and address fill + save (docs/spec/form-fill.md §11), through the enrolled dev extension
// with the real WASM classifier and plan (pure, offscreen) and, paired (D65), the fake daemon holding
// one synthetic identity:
//
// - preview + fill on a Polish split delivery form (ulica / nr domu / nr lokalu, NN-NNN split, a +48
//   select, a country select) and an English checkout (address lines, ZIP, country select): the preview
//   shows what goes where inside our iframe, Fill writes only the previewed, visible fields;
// - hidden / honeypot address fields (display:none, off-screen, opacity:0) are never filled; a field the
//   page hides between preview and Fill makes the whole fill refuse (all or nothing, F0);
// - an ID number (PESEL) only from that field's own button, through the daemon's PIN step, never in the
//   group fill;
// - save: a typed new address → "Save address?" in the bar; a known name with a new address →
//   "Update <identity>?" with tick boxes; only the ticked changes are written; never silently;
// - the popup's Identities section opens the in-page preview on that identity.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";

const HOST = "sklep.example.test";

const PL_FORM = `<!doctype html><html lang="pl"><head><meta charset="utf-8"><title>Sklep</title>
<style>body{font-family:sans-serif;margin:30px}label{display:block;margin:10px 0 4px}input,select{width:260px;height:28px}
.row{display:flex;gap:8px}.row input{width:80px}.hp{position:absolute;left:-9999px}</style></head><body>
<form action="/done" method="post"><h1>Adres dostawy</h1>
<label for="im">Imię</label><input id="im" name="im" type="text">
<label for="na">Nazwisko</label><input id="na" name="na" type="text">
<label for="ul">Ulica</label><input id="ul" name="ul" type="text">
<div class="row"><div><label for="nd">Nr domu</label><input id="nd" name="nd" type="text"></div>
<div><label for="nl">Nr lokalu</label><input id="nl" name="nl" type="text"></div></div>
<label for="k1">Kod pocztowy</label><div class="row"><input id="k1" name="k1" type="text" maxlength="2"> – <input id="k2" name="k2" type="text" maxlength="3"></div>
<label for="mi">Miejscowość</label><input id="mi" name="mi" type="text">
<label for="kr">Kraj</label><select id="kr" name="kr"><option value="">— wybierz —</option><option value="DE">Niemcy</option><option value="PL">Polska</option></select>
<label for="te">Telefon</label><div class="row"><select id="pr" name="pr" aria-label="Numer kierunkowy"><option value="49">+49</option><option value="48">+48</option></select><input id="te" name="te" type="tel" maxlength="9" placeholder="123 456 789"></div>
<label for="pe">PESEL</label><input id="pe" name="pe" type="text" maxlength="11">
<div style="display:none"><label for="h1">Ulica</label><input id="h1" name="h1" type="text"></div>
<div class="hp"><label for="h2">Miasto</label><input id="h2" name="h2" type="text"></div>
<p><button type="submit">Zamawiam</button></p></form></body></html>`;

const EN_FORM = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Checkout</title>
<style>body{font-family:sans-serif;margin:30px}label{display:block;margin:10px 0 4px}input,select{width:280px;height:28px}</style></head><body>
<form action="/done" method="post"><h2>Shipping address</h2>
<label for="fn">First name</label><input id="fn" name="fn" type="text" autocomplete="given-name">
<label for="ln">Last name</label><input id="ln" name="ln" type="text" autocomplete="family-name">
<label for="a1">Address line 1</label><input id="a1" name="a1" type="text">
<label for="a2">Address line 2 (optional)</label><input id="a2" name="a2" type="text">
<label for="ci">City</label><input id="ci" name="ci" type="text">
<label for="zi">ZIP / Postal code</label><input id="zi" name="zi" type="text">
<label for="co">Country</label><select id="co" name="co"><option value="US">United States</option><option value="PL">Poland</option></select>
<label for="ph">Phone</label><input id="ph" name="ph" type="tel">
<label for="em">Email</label><input id="em" name="em" type="email">
<p style="opacity:0"><label for="h3">Phone</label><input id="h3" name="h3" type="tel"></p>
<p><button type="submit">Place order</button></p></form></body></html>`;

/** M1 (review): a form several viewports tall; each field is scrolled into view before its own write. */
const TALL_FORM = EN_FORM.replace("<title>Checkout</title>", "<title>Checkout</title><style>label{margin-top:420px!important}</style>");

const DONE = html("<!doctype html><title>Done</title><p>Thank you.</p>");
const ROUTES = { "/pl": html(PL_FORM), "/en": html(EN_FORM), "/tall": html(TALL_FORM), "/done": DONE };

const V = "dmF1bHQtMQ";
const I = "aWRlbnRpdHktMQ";
const VALUES = {
  given_name: "Jan",
  middle_name: "",
  family_name: "Kowalski",
  emails: ["jan@example.test"],
  phones: ["+48 600 100 200"],
  line1: "ul. Marszałkowska 10/5",
  line2: "",
  city: "Warszawa",
  region: "",
  postal_code: "00-950",
  country: "PL",
  company: "",
  birth_date: "1990-04-07",
};

async function classified(p: Page, sel: string, id: string): Promise<void> {
  await p.waitForFunction(([s, w]) => document.querySelector(s as string)?.getAttribute("data-pvault-id") === w, [sel, id] as const, { timeout: 15_000 });
}

async function inlineFrame(p: Page): Promise<Frame> {
  await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
  for (let i = 0; i < 100; i++) {
    const f = p.frames().find((x) => x.url().endsWith("/inline.html"));
    if (f) return f;
    await p.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

/** A trusted click on the field, then on our icon once it has been visible long enough (P4A-1, P4A-3). */
async function openInline(p: Page, selector: string): Promise<Frame> {
  // The icon needs the worker's answer to the frame's report first: click again until it shows.
  for (let i = 0; ; i++) {
    await p.click(selector);
    try {
      await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 4_000 });
      break;
    } catch (e) {
      if (i >= 3) throw e;
      await p.locator("body").click({ position: { x: 5, y: 5 } });
    }
  }
  const box = (await p.locator(selector).boundingBox())!;
  await p.waitForTimeout(600);
  await p.mouse.click(box.x + box.width - 6 - 9, box.y + box.height / 2);
  return inlineFrame(p);
}

/** The preview's value for a row with this identity type, or null. */
async function previewValue(f: Frame, id: string): Promise<string | null> {
  const v = f.locator(`[data-testid="inline-identity-value"][data-id="${id}"]`);
  return (await v.count()) > 0 ? v.first().textContent() : null;
}

async function waitPreview(f: Frame): Promise<void> {
  await f.locator('[data-testid="inline-identity-value"]').first().waitFor({ state: "visible", timeout: 15_000 });
}

async function lastFill(p: Page): Promise<string> {
  await p.waitForFunction(() => document.documentElement.dataset["pvaultLastIdentityFill"] !== undefined, undefined, { timeout: 15_000 });
  return (await p.evaluate(() => document.documentElement.dataset["pvaultLastIdentityFill"])) ?? "";
}

async function barFrame(page: Page, timeoutMs = 15_000): Promise<Frame> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const f = page.frames().find((x) => x.url().includes("/notify.html"));
    if (f) {
      try {
        await f.getByTestId("message").waitFor({ state: "visible", timeout: Math.max(1, deadline - Date.now()) });
        return f;
      } catch {
        // fall through
      }
    }
    if (Date.now() > deadline) throw new Error("no save bar");
    await new Promise((r) => setTimeout(r, 100));
  }
}

describe("identity fill + save (F3), paired", () => {
  const d = new FakeDaemon();
  const forHost = (f: Record<string, unknown>): boolean => typeof f["url"] === "string" && new URL(f["url"]).hostname === HOST;
  let offer: Record<string, unknown> = { kind: "new", new_title: "Ewa Nowak", needs_country: false };
  d.answers["match"] = () => ({ result: { matches: [], siblings: [], context_warning: null } });
  d.answers["identities"] = (f) => (forHost(f) ? { result: [{ vault_id: V, item_id: I, title: "Dom", email: "jan@example.test", city: "Warszawa", sensitive: false, kinds: ["name", "email", "phone", "street", "postcode", "city", "country", "birth"] }] } : { error: "not_https" });
  d.answers["identity_values"] = (f) => (forHost(f) && f["item_id"] === I ? { result: VALUES } : { error: "unknown_item" });
  d.answers["identity_id_value"] = (f) => (forHost(f) && f["field"] === "national_id" ? { result: { value: "90040712345" } } : { error: "bad_field" });
  d.answers["identity_save_offer"] = () => ({ result: offer });
  d.answers["save_identity"] = () => ({ result: { vault_id: V, item_id: "aWRlbnRpdHktMg" } });
  d.answers["update_identity"] = () => ({ result: null });
  let v: Vault;

  before(async () => {
    v = await startVault({ nativeDaemon: d, hosts: [HOST], routes: ROUTES });
    await pair(v, d);
  });

  after(async () => {
    await v?.close();
  });

  it("Polish split form: preview, then Fill writes only the previewed visible fields; never the PESEL or a honeypot", async () => {
    const p = await v.openSite("https", HOST, "/pl");
    await classified(p, "#im", "name_given");
    await classified(p, "#k2", "postcode_2");
    assert.equal(await p.locator("#h1").getAttribute("data-pvault-id"), null, "a hidden field has no identity type");
    const f = await openInline(p, "#im");
    await waitPreview(f);
    assert.equal(await previewValue(f, "street_name"), "Marszałkowska");
    assert.equal(await previewValue(f, "house_number"), "10");
    assert.equal(await previewValue(f, "flat_number"), "5");
    assert.equal(await previewValue(f, "postcode_1"), "00");
    assert.equal(await previewValue(f, "postcode_2"), "950");
    assert.equal(await f.locator('[data-skip="pin_field"]').count(), 1, "the PESEL row points at its own button");
    // Nothing is in the page before Fill.
    assert.equal(await p.locator("#ul").inputValue(), "");
    await p.waitForTimeout(700);
    await f.getByTestId("inline-identity-fill").click();
    assert.equal(await lastFill(p), "filled/0");
    assert.equal(await p.locator("#im").inputValue(), "Jan");
    assert.equal(await p.locator("#na").inputValue(), "Kowalski");
    assert.equal(await p.locator("#ul").inputValue(), "Marszałkowska");
    assert.equal(await p.locator("#nd").inputValue(), "10");
    assert.equal(await p.locator("#nl").inputValue(), "5");
    assert.equal(await p.locator("#k1").inputValue(), "00");
    assert.equal(await p.locator("#k2").inputValue(), "950");
    assert.equal(await p.locator("#mi").inputValue(), "Warszawa");
    assert.equal(await p.locator("#kr").inputValue(), "PL");
    assert.equal(await p.locator("#pr").inputValue(), "48");
    assert.equal(await p.locator("#te").inputValue(), "600100200");
    assert.equal(await p.locator("#pe").inputValue(), "", "an ID number is never in the group fill");
    assert.equal(await p.locator("#h1").inputValue(), "", "display:none field never filled");
    assert.equal(await p.locator("#h2").inputValue(), "", "off-screen field never filled");
    assert.equal(d.log.some(({ msg }) => msg["type"] === "identity_id_value"), false);
    await p.close();
  });

  it("the PESEL only from its own field's button, through the daemon's PIN step", async () => {
    const p = await v.openSite("https", HOST, "/pl");
    await classified(p, "#pe", "national_id");
    const f = await openInline(p, "#pe");
    await f.getByTestId("inline-identity-id").first().waitFor({ state: "visible", timeout: 10_000 });
    await p.waitForTimeout(700);
    await f.getByTestId("inline-identity-id").first().click();
    assert.equal(await lastFill(p), "filled/0");
    assert.equal(await p.locator("#pe").inputValue(), "90040712345");
    assert.equal(await p.locator("#im").inputValue(), "", "nothing else filled");
    assert.ok(d.log.some(({ msg }) => msg["type"] === "identity_id_value" && msg["field"] === "national_id"));
    await p.close();
  });

  it("English checkout: country select and lines; an opacity:0 phone stays empty", async () => {
    const p = await v.openSite("https", HOST, "/en");
    await classified(p, "#a1", "street_line1");
    const f = await openInline(p, "#fn");
    await waitPreview(f);
    assert.equal(await previewValue(f, "street_line1"), "ul. Marszałkowska 10/5");
    assert.equal(await previewValue(f, "country"), "Poland");
    await p.waitForTimeout(700);
    await f.getByTestId("inline-identity-fill").click();
    assert.equal(await lastFill(p), "filled/0");
    assert.equal(await p.locator("#a1").inputValue(), "ul. Marszałkowska 10/5");
    assert.equal(await p.locator("#zi").inputValue(), "00-950");
    assert.equal(await p.locator("#co").inputValue(), "PL");
    assert.equal(await p.locator("#ph").inputValue(), "+48 600100200");
    assert.equal(await p.locator("#em").inputValue(), "jan@example.test");
    assert.equal(await p.locator("#h3").inputValue(), "", "opacity:0 field never filled");
    await p.close();
  });

  it("a form taller than the window fills: each field is checked in view right before its write", async () => {
    const p = await v.openSite("https", HOST, "/tall");
    await classified(p, "#em", "email");
    const f = await openInline(p, "#fn");
    await waitPreview(f);
    await p.waitForTimeout(700);
    await f.getByTestId("inline-identity-fill").click();
    assert.equal(await lastFill(p), "filled/0");
    assert.equal(await p.locator("#fn").inputValue(), "Jan");
    assert.equal(await p.locator("#zi").inputValue(), "00-950");
    assert.equal(await p.locator("#em").inputValue(), "jan@example.test", "the last field, several viewports down");
    assert.equal(await p.locator("#h3").inputValue(), "", "opacity:0 field never filled");
    await p.close();
  });

  it("all or nothing: a field hidden between the preview and Fill refuses the whole fill", async () => {
    const p = await v.openSite("https", HOST, "/en");
    await classified(p, "#a1", "street_line1");
    const f = await openInline(p, "#fn");
    await waitPreview(f);
    await p.evaluate(() => document.getElementById("ci")!.style.setProperty("visibility", "hidden"));
    await p.waitForTimeout(700);
    await f.getByTestId("inline-identity-fill").click();
    assert.notEqual(await lastFill(p), "filled/0");
    assert.equal(await p.locator("#fn").inputValue(), "", "nothing filled");
    await p.close();
  });

  it("save: a new address is offered, never written silently; Save writes it", async () => {
    offer = { kind: "new", new_title: "Ewa Nowak", needs_country: false };
    const p = await v.openSite("https", HOST, "/en");
    await classified(p, "#a1", "street_line1");
    await p.locator("#fn").fill("Ewa");
    await p.locator("#ln").fill("Nowak");
    await p.locator("#a1").fill("Krótka 1");
    await p.locator("#ci").fill("Gdańsk");
    await p.locator("#zi").fill("80-001");
    await p.click('button[type="submit"]');
    await p.waitForURL(/\/done/, { timeout: 15_000 });
    const bar = await barFrame(p);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "id-new");
    assert.equal(d.log.some(({ msg }) => msg["type"] === "save_identity"), false, "never silent");
    const cap = d.log.find(({ msg }) => msg["type"] === "identity_save_offer")!.msg["captured"] as Record<string, string>;
    assert.equal(cap["line1"], "Krótka 1");
    assert.equal(cap["given_name"], "Ewa");
    assert.equal(cap["country"], "PL", "an NN-NNN postcode without a country field is Polish");
    await p.waitForTimeout(800);
    await bar.getByTestId("id-save").click();
    await d.waitFor(() => d.log.some(({ msg }) => msg["type"] === "save_identity"), 10_000, "save_identity");
    await p.close();
  });

  it("update: only the ticked changes are written", async () => {
    offer = {
      kind: "update",
      new_title: "Jan Kowalski",
      needs_country: false,
      update: {
        vault_id: V,
        item_id: I,
        title: "Dom",
        sensitive: false,
        changes: [
          { key: "address", mode: "replace", old: "ul. Marszałkowska 10/5, 00-950 Warszawa", new: "Długa 3, 31-042 Kraków" },
          { key: "phone", mode: "add", new: "+48 700 000 000" },
        ],
      },
    };
    const p = await v.openSite("https", HOST, "/en");
    await classified(p, "#a1", "street_line1");
    await p.locator("#fn").fill("Jan");
    await p.locator("#ln").fill("Kowalski");
    await p.locator("#a1").fill("Długa 3");
    await p.locator("#ci").fill("Kraków");
    await p.locator("#zi").fill("31-042");
    await p.locator("#ph").fill("+48 700 000 000");
    await p.click('button[type="submit"]');
    await p.waitForURL(/\/done/, { timeout: 15_000 });
    const bar = await barFrame(p);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "id-update");
    await p.waitForTimeout(800);
    await bar.getByTestId("id-change-phone").uncheck();
    await bar.getByTestId("id-update").click();
    await d.waitFor(() => d.log.some(({ msg }) => msg["type"] === "update_identity"), 10_000, "update_identity");
    const up = d.log.find(({ msg }) => msg["type"] === "update_identity")!.msg;
    assert.deepEqual(up["accepted"], ["address"]);
    await p.close();
  });

  it("popup: Identities lists the identity; Fill opens the in-page preview on it (never fills by itself)", async () => {
    const p = await v.openSite("https", HOST, "/pl");
    await classified(p, "#im", "name_given");
    const popup = await v.openPopup(p);
    const row = popup.getByTestId("identity-row");
    await row.first().waitFor({ state: "visible", timeout: 15_000 });
    await row.first().getByTestId("identity-fill").click();
    await p.bringToFront();
    const f = await inlineFrame(p);
    await waitPreview(f);
    assert.equal(await p.locator("#im").inputValue(), "", "the popup's Fill only opens the preview");
    await p.close();
  });
});

describe("identity fill + save (F3), standalone", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: [HOST],
      routes: ROUTES,
      seed: () => [
        {
          type: "identity",
          title: "Dom",
          given_name: "Jan",
          family_name: "Kowalski",
          emails: ["jan@example.test"],
          phones: ["+48 600 100 200"],
          address: { line1: "ul. Marszałkowska 10/5", city: "Warszawa", postal_code: "00-950", country: "PL" },
          birth_date: "1990-04-07",
          national_id: "90040712345",
        },
        {
          type: "identity",
          title: "Tajne",
          sensitive: true,
          given_name: "Anna",
          family_name: "Tajna",
          address: { line1: "Krótka 1", city: "Gdańsk", postal_code: "80-001", country: "PL" },
        },
      ],
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("preview + fill from the vault (the default is the identity that fills most fields)", async () => {
    const p = await v.openSite("https", HOST, "/pl");
    await classified(p, "#im", "name_given");
    const f = await openInline(p, "#im");
    await waitPreview(f);
    assert.equal(await previewValue(f, "name_given"), "Jan");
    await p.waitForTimeout(700);
    await f.getByTestId("inline-identity-fill").click();
    assert.equal(await lastFill(p), "filled/0");
    assert.equal(await p.locator("#ul").inputValue(), "Marszałkowska");
    assert.equal(await p.locator("#k2").inputValue(), "950");
    assert.equal(await p.locator("#pe").inputValue(), "");
    assert.equal(await p.locator("#h1").inputValue(), "");
    await p.close();
  });

  it("the PESEL: the master password in the toolbar popup, every time; a sensitive identity's preview too", async () => {
    const p = await v.openSite("https", HOST, "/pl");
    await classified(p, "#pe", "national_id");
    for (let round = 0; round < 2; round++) {
      await p.locator("#pe").fill("");
      const f = await openInline(p, "#pe");
      const row = f.getByTestId("inline-identity-id").filter({ hasText: "Dom" });
      await row.waitFor({ state: "visible", timeout: 10_000 });
      await p.waitForTimeout(700);
      await row.click();
      await f.getByText(/toolbar button/).waitFor({ timeout: 10_000 });
      const popup = await v.openPopup(p);
      await popup.getByTestId("identity-pending-what").waitFor({ state: "visible", timeout: 15_000 });
      assert.match((await popup.getByTestId("identity-pending-what").textContent()) ?? "", /PESEL/);
      await popup.getByTestId("identity-mp").fill(v.harness.mp());
      await popup.getByTestId("identity-continue").click();
      await popup.getByText("Filled.").waitFor({ timeout: 20_000 });
      await popup.close();
      assert.equal(await p.locator("#pe").inputValue(), "90040712345", `round ${round}`);
    }
    // A sensitive identity: no values until the MP.
    const f = await openInline(p, "#im");
    await f.getByTestId("inline-identity-pick").selectOption({ label: "Tajne" });
    await f.getByText(/marked sensitive/).waitFor({ timeout: 10_000 });
    assert.equal(await f.locator('[data-testid="inline-identity-value"]').count(), 0);
    const popup = await v.openPopup(p);
    await popup.getByTestId("identity-mp").fill(v.harness.mp());
    await popup.getByTestId("identity-continue").click();
    await popup.getByText(/Shown/).waitFor({ timeout: 20_000 });
    await popup.close();
    await waitPreview(f);
    assert.equal(await previewValue(f, "name_given"), "Anna");
    await p.close();
  });

  it("save: a typed new address → Save address in the bar → a new identity in the vault", async () => {
    const p = await v.openSite("https", HOST, "/en");
    await classified(p, "#a1", "street_line1");
    await p.locator("#fn").fill("Ewa");
    await p.locator("#ln").fill("Nowak");
    await p.locator("#a1").fill("Polna 7");
    await p.locator("#ci").fill("Poznań");
    await p.locator("#zi").fill("60-001");
    await p.click('button[type="submit"]');
    await p.waitForURL(/\/done/, { timeout: 15_000 });
    const bar = await barFrame(p);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "id-new");
    await p.waitForTimeout(800);
    await bar.getByTestId("id-save").click();
    // Saved: the bar goes away (save.ts closes it after the write).
    await p.waitForFunction(() => document.querySelector("[data-pvault-save-bar]") === null, undefined, { timeout: 20_000 });
    // The new identity is offered from now on.
    const q = await v.openSite("https", HOST, "/pl");
    await classified(q, "#im", "name_given");
    const f = await openInline(q, "#im");
    await waitPreview(f);
    const titles = await f.getByTestId("inline-identity-pick").locator("option").allTextContents();
    assert.ok(titles.includes("Ewa Nowak"), titles.join(","));
    // The same address again: nothing to offer.
    await f.getByTestId("inline-identity-pick").selectOption({ label: "Ewa Nowak" });
    await q.close();
    const r = await v.openSite("https", HOST, "/en");
    await classified(r, "#a1", "street_line1");
    await r.locator("#fn").fill("Ewa");
    await r.locator("#ln").fill("Nowak");
    await r.locator("#a1").fill("Polna 7");
    await r.locator("#ci").fill("Poznań");
    await r.locator("#zi").fill("60-001");
    await r.click('button[type="submit"]');
    await r.waitForURL(/\/done/, { timeout: 15_000 });
    await r.waitForTimeout(2_500);
    assert.equal(await r.evaluate(() => document.querySelector("[data-pvault-save-bar]") !== null), false, "nothing new: no offer");
    await r.close();
    await p.close();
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
