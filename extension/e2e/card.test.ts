// F4 payment-card fill + save (docs/spec/form-fill.md §12; D69, D70), through the enrolled dev extension
// with the real WASM classifier, preview and fill (pure, offscreen) and, paired (D65), the fake daemon
// holding one synthetic card:
//
// - a merchant page with plain card fields: the preview shows masked values inside our iframe; Fill asks
//   the daemon's `card_values` (its PIN prompt) for the previewed kinds only, every time; a wrong PIN fills
//   nothing; an off-screen honeypot card field is never filled;
// - processor frames (one cross-origin frame per field, Stripe-style): a fill started in the number frame
//   fills that frame only; the expiry-only and CVC-only frames each fill from their own icon (the
//   processor-frame card group, subframes only), the preview naming the frame origin;
// - a CVC-only field in the top frame gets no icon (no card group there without a number);
// - save: a typed card → "Save card?" in the bar, "Also save the security code" unticked; an update
//   writes only the ticked changes; never silently;
// - standalone: a card saved from the bar, then filled: the master password in the toolbar popup for
//   every fill (two fills → two prompts).

import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";

const HOST = "sklep.example.test";
const PAY = "js.pay.example.test";

const MERCHANT = `<!doctype html><html lang="pl"><head><meta charset="utf-8"><title>Płatność</title>
<style>body{font-family:sans-serif;margin:30px}label{display:block;margin:10px 0 4px}input,select{width:260px;height:30px}.hp{position:absolute;left:-9999px}</style></head><body>
<h1>Płatność kartą</h1><form action="/done" method="post">
<div class="hp"><label for="hp">Numer karty</label><input id="hp" name="card_number"></div>
<label for="cn">Numer karty</label><input id="cn" name="cn" inputmode="numeric" placeholder="1234 1234 1234 1234">
<label for="ex">Data ważności</label><input id="ex" name="ex" placeholder="MM/RR" maxlength="5">
<label for="cv">Kod CVV/CVC</label><input id="cv" name="cv" maxlength="3" inputmode="numeric">
<label for="ho">Imię i nazwisko na karcie</label><input id="ho" name="ho">
<p><button type="submit">Zapłać 129,00 zł</button></p></form></body></html>`;

const TOP_CVC = `<!doctype html><html lang="pl"><head><meta charset="utf-8"><title>Potwierdź</title>
<style>body{font-family:sans-serif;margin:30px}input{width:120px;height:30px}</style></head><body>
<h1>Potwierdź płatność</h1><p>Karta Visa •••• 4242</p><form action="/done" method="post">
<label for="c">Kod CVV</label><input id="c" name="cvv" maxlength="3" inputmode="numeric">
<p><button type="submit">Zapłać</button></p></form></body></html>`;

const FRAME_CSS = "body{margin:0;font-family:sans-serif}input{border:0;width:100%;height:40px;font-size:16px}";
const NUMBER_FRAME = `<!doctype html><html><head><meta charset="utf-8"><style>${FRAME_CSS}</style></head><body>
<input id="f" class="InputElement" autocomplete="cc-number" type="text" name="cardnumber" inputmode="numeric" aria-label="Credit or debit card number" placeholder="1234 1234 1234 1234"></body></html>`;
const EXPIRY_FRAME = `<!doctype html><html><head><meta charset="utf-8"><style>${FRAME_CSS}</style></head><body>
<input id="f" class="InputElement" autocomplete="cc-exp" type="text" name="exp-date" inputmode="numeric" aria-label="Credit or debit card expiration date" placeholder="MM / YY"></body></html>`;
const CVC_FRAME = `<!doctype html><html><head><meta charset="utf-8"><style>${FRAME_CSS}</style></head><body>
<input id="f" class="InputElement" autocomplete="cc-csc" type="text" name="cvc" inputmode="numeric" aria-label="Credit or debit card CVC/CVV" placeholder="CVC"></body></html>`;

/** The merchant page embedding one processor frame per field (their own origin). */
function processorPage(req: IncomingMessage, res: ServerResponse): void {
  const port = (req.headers.host ?? "").split(":")[1] ?? "443";
  const src = (p: string): string => `https://${PAY}:${port}${p}`;
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Checkout</title>
<style>body{font-family:sans-serif;margin:30px}iframe{border:1px solid #bbb;width:360px;height:300px;display:block;margin:4px 0 14px}</style></head><body>
<h1>Payment</h1><form action="/done" method="post">
<div>Card number</div><iframe id="n" src="${src("/number")}" title="Secure card number input frame"></iframe>
<div>Expiry</div><iframe id="e" src="${src("/expiry")}" title="Secure expiration date input frame"></iframe>
<div>CVC</div><iframe id="c" src="${src("/cvc")}" title="Secure CVC input frame"></iframe>
<p><button type="submit">Pay</button></p></form></body></html>`);
}

const DONE = html("<!doctype html><title>Done</title><p>Thank you.</p>");
const ROUTES = { "/pay": html(MERCHANT), "/top-cvc": html(TOP_CVC), "/checkout": processorPage, "/number": html(NUMBER_FRAME), "/expiry": html(EXPIRY_FRAME), "/cvc": html(CVC_FRAME), "/done": DONE };

const V = "dmF1bHQtMQ";
const C = "Y2FyZC0x";
const CARD_ROW = { vault_id: V, item_id: C, title: "Visa", sensitive: false, brand: "visa", last4: "4242", exp_month: 8, exp_year: 2028, cardholder: "Jan Kowalski", has_cvv: true, number_len: 16, number_ok: true };
const VALUES = { number: "4242424242424242", exp_month: 8, exp_year: 2028, cardholder: "Jan Kowalski", brand: "visa", cvv: "123" };

type Ctx = Page | Frame;

async function classified(f: Ctx, sel: string, cc: string): Promise<void> {
  await f.waitForFunction(([s, w]) => document.querySelector(s as string)?.getAttribute("data-pvault-cc") === w, [sel, cc] as const, { timeout: 15_000 });
}

function pageOf(f: Ctx): Page {
  return "page" in f && typeof (f as Frame).page === "function" ? (f as Frame).page() : (f as Page);
}

async function inlineFrame(f: Ctx): Promise<Frame> {
  await f.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
  const p = pageOf(f);
  const parent = "parentFrame" in f ? (f as Frame) : (f as Page).mainFrame();
  for (let i = 0; i < 100; i++) {
    const x = p
      .frames()
      .filter((y) => y.url().endsWith("/inline.html") && y.parentFrame() === parent && !y.isDetached())
      .at(-1);
    if (x) return x;
    await p.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

/** A trusted click on the field, then on our icon once it has been visible long enough (P4A-1, P4A-3). */
async function openInline(f: Ctx, selector: string): Promise<Frame> {
  const p = pageOf(f);
  for (let i = 0; ; i++) {
    await f.click(selector);
    try {
      await f.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 4_000 });
      break;
    } catch (e) {
      if (i >= 3) throw e;
      await p.locator("body").click({ position: { x: 5, y: 5 } });
    }
  }
  const box = (await f.locator(selector).boundingBox())!;
  await p.waitForTimeout(600);
  await p.mouse.click(box.x + box.width - 6 - 9, box.y + box.height / 2);
  return inlineFrame(f);
}

async function waitPreview(f: Frame): Promise<void> {
  await f.locator('[data-testid="inline-card-value"]').first().waitFor({ state: "visible", timeout: 15_000 });
}

async function lastFill(f: Ctx, before = ""): Promise<string> {
  await f.waitForFunction((b) => {
    const v = document.documentElement.dataset["pvaultLastCardFill"];
    return v !== undefined && v !== b;
  }, before, { timeout: 20_000 });
  return (await f.evaluate(() => document.documentElement.dataset["pvaultLastCardFill"])) ?? "";
}

async function clearLastFill(f: Ctx): Promise<void> {
  await f.evaluate(() => delete document.documentElement.dataset["pvaultLastCardFill"]);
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

function payFrame(p: Page, path: string): Frame {
  const f = p.frames().find((x) => x.url().includes(`${PAY}`) && x.url().endsWith(path));
  if (!f) throw new Error(`no frame ${path}`);
  return f;
}

async function typeCard(p: Page, number: string, exp: string, cvv: string, holder: string): Promise<void> {
  await p.locator("#cn").fill(number);
  await p.locator("#ex").fill(exp);
  await p.locator("#cv").fill(cvv);
  await p.locator("#ho").fill(holder);
}

describe("card fill + save (F4), paired", () => {
  const d = new FakeDaemon();
  let wrongPin = false;
  let offer: Record<string, unknown> = { kind: "new", new_title: "Mastercard •••• 4444", has_cvv: true, sensitive: false, changes: [] };
  d.answers["match"] = () => ({ result: { matches: [], siblings: [], context_warning: null } });
  d.answers["identities"] = () => ({ result: [] });
  d.answers["cards"] = () => ({ result: [CARD_ROW] });
  d.answers["card_values"] = (f) => {
    if (wrongPin) return { error: "reauth_required" };
    const kinds = f["fields"] as string[];
    return { result: { ...VALUES, number: kinds.includes("number") ? VALUES.number : "", cvv: kinds.includes("cvv") ? VALUES.cvv : "", exp_month: kinds.includes("expiry") ? 8 : null, exp_year: kinds.includes("expiry") ? 2028 : null } };
  };
  d.answers["card_save_offer"] = () => ({ result: offer });
  d.answers["save_card"] = () => ({ result: { vault_id: V, item_id: "Y2FyZC0y" } });
  d.answers["update_card"] = () => ({ result: null });
  let v: Vault;
  const cardValues = (): Array<Record<string, unknown>> => d.log.filter(({ msg }) => msg["type"] === "card_values").map(({ msg }) => msg);

  before(async () => {
    v = await startVault({ nativeDaemon: d, hosts: [HOST, PAY], routes: ROUTES });
    await pair(v, d);
  });

  after(async () => {
    await v?.close();
  });

  it("merchant form: masked preview; every Fill asks card_values for the previewed kinds; never the honeypot", async () => {
    const p = await v.openSite("https", HOST, "/pay");
    await classified(p, "#cn", "cc_number");
    assert.equal(await p.locator("#hp").getAttribute("data-pvault-cc"), null, "an off-screen field has no card type");
    for (let round = 0; round < 2; round++) {
      for (const s of ["#cn", "#ex", "#cv", "#ho"]) await p.locator(s).fill("");
      await clearLastFill(p);
      const f = await openInline(p, "#cn");
      await waitPreview(f);
      const shown = (await f.getByTestId("inline-card-preview").textContent()) ?? "";
      assert.match(shown, /•••• 4242/);
      assert.ok(!shown.includes("4242424242"), "the preview never shows the number");
      assert.equal(await f.getByTestId("inline-card-cvc").isChecked(), true, "the CVC row starts ticked");
      assert.equal(await p.locator("#cn").inputValue(), "", "nothing in the page before Fill");
      const before = cardValues().length;
      await p.waitForTimeout(700);
      await f.getByTestId("inline-card-fill").click();
      assert.equal(await lastFill(p), "filled/0");
      assert.equal(cardValues().length, before + 1, `round ${round}: one card_values (one PIN prompt) per fill`);
      assert.deepEqual([...(cardValues().at(-1)!["fields"] as string[])].sort(), ["cardholder", "cvv", "expiry", "number"]);
      assert.equal(await p.locator("#cn").inputValue(), "4242 4242 4242 4242");
      assert.equal(await p.locator("#ex").inputValue(), "08/28");
      assert.equal(await p.locator("#cv").inputValue(), "123");
      assert.equal(await p.locator("#ho").inputValue(), "Jan Kowalski");
      assert.equal(await p.locator("#hp").inputValue(), "", "honeypot never filled");
    }
    await p.close();
  });

  it("an unticked CVC isn't asked or filled; a wrong PIN fills nothing and the preview stays", async () => {
    const p = await v.openSite("https", HOST, "/pay");
    await classified(p, "#cn", "cc_number");
    const f = await openInline(p, "#cn");
    await waitPreview(f);
    await f.getByTestId("inline-card-cvc").uncheck();
    await p.waitForTimeout(700);
    await f.getByTestId("inline-card-fill").click();
    assert.equal(await lastFill(p), "filled/0");
    assert.equal((cardValues().at(-1)!["fields"] as string[]).includes("cvv"), false);
    assert.equal(await p.locator("#cv").inputValue(), "");
    // Wrong PIN.
    wrongPin = true;
    for (const s of ["#cn", "#ex", "#ho"]) await p.locator(s).fill("");
    const g = await openInline(p, "#cn");
    await waitPreview(g);
    await p.waitForTimeout(700);
    await g.getByTestId("inline-card-fill").click();
    await g.getByText(/not confirmed/i).waitFor({ timeout: 15_000 });
    assert.equal(await p.locator("#cn").inputValue(), "");
    assert.equal(await g.getByTestId("inline-card-fill").isVisible(), true, "the preview stays open");
    wrongPin = false;
    await p.close();
  });

  it("processor frames: a fill started in the number frame fills that frame only; expiry and CVC frames from their own icon", async () => {
    const p = await v.openSite("https", HOST, "/checkout");
    await p.waitForFunction(() => document.querySelectorAll("iframe").length === 3);
    await p.waitForTimeout(500);
    const nf = payFrame(p, "/number");
    const ef = payFrame(p, "/expiry");
    const cf = payFrame(p, "/cvc");
    await classified(nf, "#f", "cc_number");
    await classified(ef, "#f", "cc_exp");
    await classified(cf, "#f", "cc_cvc");
    const f = await openInline(nf, "#f");
    await waitPreview(f);
    assert.match((await f.getByTestId("inline-card-frame").textContent()) ?? "", new RegExp(`Fills into https://${PAY.replace(/\./g, "\\.")}`));
    assert.equal(await f.locator('[data-testid="inline-card-value"]').count(), 1, "this frame gets the number only");
    await f.getByTestId("inline-card-elsewhere").waitFor({ timeout: 5_000 });
    await p.waitForTimeout(700);
    await f.getByTestId("inline-card-fill").click();
    assert.equal(await lastFill(nf), "filled/0");
    assert.deepEqual(cardValues().at(-1)!["fields"], ["number"]);
    assert.equal(await nf.locator("#f").inputValue(), "4242 4242 4242 4242");
    assert.equal(await ef.locator("#f").inputValue(), "", "another frame is never filled by this start");
    assert.equal(await cf.locator("#f").inputValue(), "");
    // The expiry-only frame: its own start, its own PIN step.
    const before = cardValues().length;
    const g = await openInline(ef, "#f");
    await waitPreview(g);
    assert.match((await g.getByTestId("inline-card-frame").textContent()) ?? "", /Fills into/);
    await p.waitForTimeout(700);
    await g.getByTestId("inline-card-fill").click();
    assert.equal(await lastFill(ef), "filled/0");
    assert.equal(cardValues().length, before + 1);
    assert.deepEqual(cardValues().at(-1)!["fields"], ["expiry"]);
    assert.equal(await ef.locator("#f").inputValue(), "08 / 28");
    assert.equal(await cf.locator("#f").inputValue(), "");
    // The CVC-only frame.
    const h = await openInline(cf, "#f");
    await waitPreview(h);
    await p.waitForTimeout(700);
    await h.getByTestId("inline-card-fill").click();
    assert.equal(await lastFill(cf), "filled/0");
    assert.deepEqual(cardValues().at(-1)!["fields"], ["cvv"]);
    assert.equal(await cf.locator("#f").inputValue(), "123");
    await p.close();
  });

  it("a CVC-only field in the top frame gets no icon", async () => {
    const p = await v.openSite("https", HOST, "/top-cvc");
    await p.waitForFunction(() => Number(document.documentElement.dataset["pvaultClassified"] ?? "0") > 0, undefined, { timeout: 15_000 });
    await p.click("#c");
    await p.waitForTimeout(2_000);
    assert.notEqual(await p.evaluate(() => document.documentElement.dataset["pvaultInline"]), "icon");
    await p.close();
  });

  it("save: a typed card → Save card? (CVC unticked) → save_card without the CVC; never silent", async () => {
    offer = { kind: "new", new_title: "Mastercard •••• 4444", has_cvv: true, sensitive: false, changes: [] };
    const p = await v.openSite("https", HOST, "/pay");
    await classified(p, "#cn", "cc_number");
    await typeCard(p, "5555 5555 5555 4444", "09/30", "321", "Ewa Nowak");
    await p.click('button[type="submit"]');
    await p.waitForURL(/\/done/, { timeout: 15_000 });
    const bar = await barFrame(p);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "card-new");
    assert.equal(await bar.getByTestId("card-save-cvv").isChecked(), false);
    assert.ok(!((await bar.locator("body").textContent()) ?? "").includes("5555555555554444"));
    assert.equal(d.log.some(({ msg }) => msg["type"] === "save_card"), false, "never silent");
    const cap = d.log.findLast(({ msg }) => msg["type"] === "card_save_offer")!.msg["captured"] as Record<string, unknown>;
    assert.equal(cap["number"], "5555555555554444");
    assert.equal(cap["exp_month"], 9);
    assert.equal(cap["exp_year"], 2030);
    await p.waitForTimeout(800);
    await bar.getByTestId("card-save").click();
    await d.waitFor(() => d.log.some(({ msg }) => msg["type"] === "save_card"), 10_000, "save_card");
    assert.equal(d.log.findLast(({ msg }) => msg["type"] === "save_card")!.msg["save_cvv"], false);
    await p.close();
  });

  it("update: only the ticked changes are written", async () => {
    offer = {
      kind: "update",
      new_title: "Visa •••• 4242",
      has_cvv: true,
      vault_id: V,
      item_id: C,
      title: "Visa",
      sensitive: false,
      changes: [
        { key: "expiry", mode: "replace", old: "08/28", new: "09/31", ticked: true },
        { key: "cardholder", mode: "replace", old: "Jan Kowalski", new: "J Kowalski", ticked: true },
        { key: "cvv", mode: "replace", old: null, new: "•••", ticked: false },
      ],
    };
    const p = await v.openSite("https", HOST, "/pay");
    await classified(p, "#cn", "cc_number");
    await typeCard(p, "4242 4242 4242 4242", "09/31", "999", "J Kowalski");
    await p.click('button[type="submit"]');
    await p.waitForURL(/\/done/, { timeout: 15_000 });
    const bar = await barFrame(p);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "card-update");
    assert.equal(await bar.getByTestId("card-change-cvv").isChecked(), false);
    await p.waitForTimeout(800);
    await bar.getByTestId("card-change-cardholder").uncheck();
    await bar.getByTestId("card-update").click();
    await d.waitFor(() => d.log.some(({ msg }) => msg["type"] === "update_card"), 10_000, "update_card");
    assert.deepEqual(d.log.findLast(({ msg }) => msg["type"] === "update_card")!.msg["accepted"], ["expiry"]);
    await p.close();
  });
});

describe("card fill + save (F4), standalone", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({ hosts: [HOST], routes: ROUTES });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("save from the bar (CVC ticked), then fill: the master password in the popup for every fill", async () => {
    const p = await v.openSite("https", HOST, "/pay");
    await classified(p, "#cn", "cc_number");
    await typeCard(p, "4242 4242 4242 4242", "08/28", "123", "Jan Kowalski");
    await p.click('button[type="submit"]');
    await p.waitForURL(/\/done/, { timeout: 15_000 });
    const bar = await barFrame(p);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "card-new");
    await p.waitForTimeout(800);
    await bar.getByTestId("card-save-cvv").check();
    await bar.getByTestId("card-save").click();
    await p.waitForFunction(() => document.querySelector("[data-pvault-save-bar]") === null, undefined, { timeout: 20_000 });
    await p.close();

    const q = await v.openSite("https", HOST, "/pay");
    await classified(q, "#cn", "cc_number");
    for (let round = 0; round < 2; round++) {
      for (const s of ["#cn", "#ex", "#cv", "#ho"]) await q.locator(s).fill("");
      await clearLastFill(q);
      const f = await openInline(q, "#cn");
      await waitPreview(f);
      await q.waitForTimeout(700);
      await f.getByTestId("inline-card-fill").click();
      await f.getByText(/toolbar button/).waitFor({ timeout: 10_000 });
      assert.equal(await q.locator("#cn").inputValue(), "", "nothing before the MP");
      const popup = await v.openPopup(q);
      await popup.getByTestId("card-pending-what").waitFor({ state: "visible", timeout: 15_000 });
      if (round === 0) {
        // A wrong MP: refused, nothing filled.
        await popup.getByTestId("card-mp").fill("not-the-master-password");
        await popup.getByTestId("card-continue").click();
        await popup.locator(".dng").first().waitFor({ timeout: 15_000 });
        assert.equal(await q.locator("#cn").inputValue(), "");
      }
      await popup.getByTestId("card-mp").fill(v.harness.mp());
      await popup.getByTestId("card-continue").click();
      await popup.getByText("Filled.").waitFor({ timeout: 20_000 });
      await popup.close();
      assert.equal(await lastFill(q), "filled/0");
      assert.equal(await q.locator("#cn").inputValue(), "4242 4242 4242 4242", `round ${round}`);
      assert.equal(await q.locator("#ex").inputValue(), "08/28");
      assert.equal(await q.locator("#cv").inputValue(), "123");
      assert.equal(await q.locator("#hp").inputValue(), "");
    }
    await q.close();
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
