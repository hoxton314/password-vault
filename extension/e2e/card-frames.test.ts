// F4: realistic payment-processor frames (docs/spec/form-fill.md §12.3; D69). Real Stripe / Adyen /
// Braintree / PayU frames are one borderless, transparent input filling a frame 40–48 px high and
// 200–350 px wide, with the merchant's label outside the frame; the all-in-one variants put number,
// MM/YY and CVC on one 44 px line. Cross-origin via the e2e host mapping.
//
// What this checks (D69, orchestrator 2026-11-22): the 340 × 212 inline iframe can't fit a 40–48 px
// frame (DV3-4), so a trusted click on our icon there (F0's checks passed: dev marker `pvaultIconClick`
// = "ok") opens the card preview in the toolbar popup, else a small extension window (the e2e forces the
// window with the dev hook `cardPopoutUi("window")`: Playwright can't drive the toolbar popup). The
// preview names the frame's and the top page's origins and shows masked values only; Fill asks the
// daemon's `card_values` (its PIN prompt) every time; the values go to that frame alone; the window
// closes after the fill. A wrong PIN fills nothing; a frame that navigated meanwhile refuses.

import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";

const HOST = "sklep.example.test";
const PAY = "js.pay.example.test";

// Processor-style frame documents: transparent, borderless inputs filling the frame.
const BASE = "html,body{margin:0;padding:0;background:transparent;overflow:hidden}input{all:unset;box-sizing:border-box;width:100%;height:100%;padding:0 12px;font:16px/1.2 -apple-system,Segoe UI,Roboto,sans-serif;color:#30313d}input::placeholder{color:#87909d}";
const one = (input: string): string => `<!doctype html><html><head><meta charset="utf-8"><style>${BASE}</style></head><body style="height:100vh">${input}</body></html>`;
const STRIPE_NUMBER = one('<input id="f" class="InputElement" autocomplete="cc-number" type="text" name="cardnumber" inputmode="numeric" aria-label="Credit or debit card number" placeholder="1234 1234 1234 1234">');
const ADYEN_EXPIRY = one('<input id="f" type="text" data-fieldtype="encryptedExpiryDate" inputmode="numeric" aria-label="Expiry date" autocomplete="cc-exp" placeholder="MM/YY" maxlength="5">');
const BRAINTREE_CVC = `<!doctype html><html><head><meta charset="utf-8"><style>${BASE}.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)}</style></head><body style="height:100vh"><form action="#" style="height:100%"><label for="f" class="sr-only">CVV</label><input id="f" name="cvv" type="tel" autocomplete="cc-csc" placeholder="CVV" maxlength="4"></form></body></html>`;
const ALL_IN_ONE = `<!doctype html><html><head><meta charset="utf-8"><style>${BASE}.row{display:flex;height:100vh}.n{flex:3}.e,.c{flex:1}</style></head><body>
<div class="row"><span class="n"><input id="n" autocomplete="cc-number" name="cardnumber" inputmode="numeric" aria-label="Credit or debit card number" placeholder="Card number"></span>
<span class="e"><input id="e" autocomplete="cc-exp" name="exp-date" aria-label="Credit or debit card expiration date" placeholder="MM / YY"></span>
<span class="c"><input id="c" autocomplete="cc-csc" name="cvc" aria-label="Credit or debit card CVC/CVV" placeholder="CVC"></span></div></body></html>`;

/** Frame sizes as real processors draw them (CSS px). */
const FRAMES = [
  { id: "stripe", path: "/f-stripe", w: 320, h: 44, sel: "#f", cc: "cc_number" },
  { id: "adyen", path: "/f-adyen", w: 220, h: 40, sel: "#f", cc: "cc_exp" },
  { id: "braintree", path: "/f-braintree", w: 260, h: 48, sel: "#f", cc: "cc_cvc" },
  { id: "allinone", path: "/f-all", w: 350, h: 44, sel: "#n", cc: "cc_number" },
] as const;

function checkout(req: IncomingMessage, res: ServerResponse): void {
  const port = (req.headers.host ?? "").split(":")[1] ?? "443";
  const frames = FRAMES.map(
    (f) => `<label class="lbl">${f.id === "allinone" ? "Card" : f.cc === "cc_number" ? "Card number" : f.cc === "cc_exp" ? "Expiry" : "Security code"}</label>
<div class="box"><iframe id="${f.id}" src="https://${PAY}:${port}${f.path}" title="Secure payment input frame" style="width:${f.w}px;height:${f.h}px"></iframe></div>`,
  ).join("\n");
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Checkout</title>
<style>body{font-family:sans-serif;margin:30px}.lbl{display:block;font-size:13px;color:#444;margin:12px 0 4px}.box{display:inline-block;border:1px solid #c9ced6;border-radius:6px;padding:0;background:#fff}iframe{border:0;display:block;background:transparent}</style></head><body>
<h1>Payment</h1><form action="/done" method="post">${frames}<p><button type="submit">Pay</button></p></form></body></html>`);
}

const ROUTES = { "/checkout": checkout, "/f-stripe": html(STRIPE_NUMBER), "/f-adyen": html(ADYEN_EXPIRY), "/f-braintree": html(BRAINTREE_CVC), "/f-all": html(ALL_IN_ONE), "/done": html("<!doctype html><p>Thanks</p>") };

const CARD_ROW = { vault_id: "dmF1bHQtMQ", item_id: "Y2FyZC0x", title: "Visa", sensitive: false, brand: "visa", last4: "4242", exp_month: 8, exp_year: 2028, cardholder: "", has_cvv: true, cvv_len: 3, number_len: 16, number_ok: true };

function frameOf(p: Page, path: string): Frame {
  const f = p.frames().find((x) => x.url().includes(PAY) && x.url().endsWith(path));
  if (!f) throw new Error(`no frame ${path}`);
  return f;
}

describe("card fill in realistic processor frames (40–48 px), paired", () => {
  const d = new FakeDaemon();
  let wrongPin = false;
  d.answers["match"] = () => ({ result: { matches: [], siblings: [], context_warning: null } });
  d.answers["identities"] = () => ({ result: [] });
  d.answers["cards"] = () => ({ result: [CARD_ROW] });
  d.answers["card_values"] = () => (wrongPin ? { error: "reauth_required" } : { result: { number: "4242424242424242", exp_month: 8, exp_year: 2028, cardholder: "", brand: "visa", cvv: "123" } });
  let v: Vault;
  const cardValues = (): number => d.log.filter(({ msg }) => msg["type"] === "card_values").length;

  before(async () => {
    v = await startVault({ nativeDaemon: d, hosts: [HOST, PAY], routes: ROUTES });
    await pair(v, d);
    await v.sw.evaluate(() => (globalThis as unknown as { __pvaultDebug: { cardPopoutUi(x: string): void } }).__pvaultDebug.cardPopoutUi("window"));
  });

  after(async () => {
    await v?.close();
  });

  async function openCheckout(): Promise<Page> {
    const p = await v.openSite("https", HOST, "/checkout");
    await p.waitForFunction((n) => document.querySelectorAll("iframe").length === n, FRAMES.length);
    await p.waitForTimeout(500);
    return p;
  }

  /** Icon click in the frame (F0 checked) → the popout window. */
  async function popout(p: Page, spec: (typeof FRAMES)[number]): Promise<{ f: Frame; w: Page }> {
    const f = frameOf(p, spec.path);
    await f.waitForFunction(([s, w]) => document.querySelector(s as string)?.getAttribute("data-pvault-cc") === w, [spec.sel, spec.cc] as const, { timeout: 15_000 });
    const vp = await f.evaluate(() => ({ w: window.innerWidth, h: window.innerHeight }));
    assert.deepEqual(vp, { w: spec.w, h: spec.h }, `${spec.id}: frame viewport`);
    for (let i = 0; ; i++) {
      await f.click(spec.sel);
      try {
        await f.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 4_000 });
        break;
      } catch (e) {
        if (i >= 3) throw e;
        await p.locator("body").click({ position: { x: 5, y: 5 } });
      }
    }
    const box = (await f.locator(spec.sel).boundingBox())!;
    await p.waitForTimeout(700);
    const opened = v.context.waitForEvent("page", { predicate: (x) => x.url().includes("popup.html?card="), timeout: 15_000 });
    await p.mouse.click(box.x + box.width - 6 - 9, box.y + box.height / 2);
    const w = await opened;
    assert.equal(await f.evaluate(() => document.documentElement.dataset["pvaultIconClick"]), "ok", `${spec.id}: F0 passed`);
    assert.equal(await f.evaluate(() => document.documentElement.dataset["pvaultFrameRefused"]), `popout ${spec.w}x${spec.h}`);
    assert.notEqual(await f.evaluate(() => document.documentElement.dataset["pvaultInline"]), "open", "no inline iframe in a frame this small");
    await w
      .getByTestId("card-popout-value")
      .first()
      .waitFor({ state: "visible", timeout: 15_000 })
      .catch(async (e: unknown) => {
        console.log(`popout window (${spec.id}): ${w.url()} :: ${((await w.locator("body").textContent()) ?? "").slice(0, 600)}`);
        throw e;
      });
    return { f, w };
  }

  const WANT: Record<string, Record<string, string>> = {
    stripe: { "#f": "4242 4242 4242 4242" },
    adyen: { "#f": "08/28" },
    braintree: { "#f": "123" },
    allinone: { "#n": "4242424242424242", "#e": "08 / 28", "#c": "123" },
  };

  it("each frame: icon → preview in the window (both origins, masked) → PIN → fill into that frame only; the window closes", async () => {
    const p = await openCheckout();
    for (const spec of FRAMES) {
      const before = cardValues();
      const { f, w } = await popout(p, spec);
      assert.equal(await w.getByTestId("card-popout-frame").textContent(), `Into the payment field from https://${PAY}:${new URL(f.url()).port}`.replace(/:443$/, ""));
      assert.match((await w.getByTestId("card-popout-top").textContent()) ?? "", new RegExp(`On the page https://${HOST.replace(/\./g, "\\.")}`));
      const shown = (await w.getByTestId("card-popout-preview").textContent()) ?? "";
      assert.ok(!shown.includes("4242424242"), "masked preview only");
      const closed = w.waitForEvent("close", { timeout: 15_000 });
      await w.getByTestId("card-popout-fill").click();
      await closed;
      assert.equal(cardValues(), before + 1, `${spec.id}: one card_values (PIN) for this fill`);
      for (const [sel, val] of Object.entries(WANT[spec.id]!)) assert.equal(await f.locator(sel).inputValue(), val, `${spec.id} ${sel}`);
      // Every other frame untouched by this fill.
      for (const other of FRAMES) {
        if (other.id === spec.id || FRAMES.indexOf(other) < FRAMES.indexOf(spec)) continue;
        for (const sel of Object.keys(WANT[other.id]!)) assert.equal(await frameOf(p, other.path).locator(sel).inputValue(), "", `${other.id} untouched by ${spec.id}`);
      }
    }
    assert.equal(await p.locator("input").count(), 0, "the top page has no fields to touch");
    await p.close();
  });

  it("a wrong PIN fills nothing and the window stays; a frame that navigates between preview and Fill refuses", async () => {
    const p = await openCheckout();
    const spec = FRAMES[0];
    const { f, w } = await popout(p, spec);
    wrongPin = true;
    await w.getByTestId("card-popout-fill").click();
    await w.getByText(/not confirmed/i).waitFor({ timeout: 15_000 });
    assert.equal(await f.locator(spec.sel).inputValue(), "");
    wrongPin = false;
    await w.close();
    // Navigate the frame after the preview: its document is gone, nothing is filled.
    const second = await popout(p, spec);
    await second.f.evaluate(() => location.reload());
    await p.waitForTimeout(1_500);
    const g = frameOf(p, spec.path);
    await second.w.getByTestId("card-popout-fill").click();
    await second.w.getByText(/changed or is gone|page changed|frame/i).waitFor({ timeout: 15_000 });
    assert.equal(await g.locator(spec.sel).inputValue(), "", "the new document is never filled");
    await second.w.close();
    await p.close();
  });
});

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
