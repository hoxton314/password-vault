// Fill feature against the real server (ext-harness) and synthetic sites (url-matching §7.1, §8;
// TM-R25; DC-7; DC-8): inline fill on the top frame (auth.example.org: `.test` hosts are non-unique, so
// their matches are flagged and popup-only, DC-7), no offer on another host or on http for an https
// item, cross-origin frame → copy-only in the popup → allow → fill, a hidden/covered inline iframe
// ignores clicks, a fill to a document that navigated away is dropped, and the TOTP code is offered
// after a login fill. Hosts are those of the harness seed example (login.example.test,
// auth.example.org); `.test` hosts are port-strict, so their rules carry the sites' ports.

import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { type SeedLogin, type Vault, startVault } from "./flows.js";
import { shot } from "./shots.js";
import { LOGIN_PAGE, type Sites, html } from "./sites.js";

const OTP_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Code</title></head><body>
<form action="/done" method="post"><label>Code <input name="code" autocomplete="one-time-code" inputmode="numeric" maxlength="6"></label>
<button type="submit">Verify</button></form></body></html>`;

// Six boxes that say what they are in every way but `maxlength`, kept by the page's script the way React
// does it: one state, and every box drawn again from it after each input. `digits` takes what is typed box
// by box; `paste` takes only a whole code, in any box, and wipes single digits.
function boxesPage(mode: "digits" | "paste"): string {
  const box = (n: number): string => `<input id="b${n}" type="text" inputmode="numeric" autocomplete="one-time-code" aria-label="Cyfra ${n} z 6" style="width:44px;height:52px;box-sizing:border-box">`;
  return `<!doctype html><html lang="pl"><head><meta charset="utf-8"><title>Kod</title></head><body>
<h1>Podaj kod wysłany na adres a***e@e*****e.com</h1><form action="/done" method="post"><div style="display:flex;gap:12px">${[1, 2, 3, 4, 5, 6].map(box).join("")}</div>
<button type="submit">Dalej</button></form><script>
const boxes = [...document.querySelectorAll("input")]; const state = Array(6).fill("");
boxes.forEach((b, i) => b.addEventListener("input", () => {
  if (${mode === "digits"}) { state[i] = b.value.slice(-1); boxes[i + 1]?.focus(); }
  else if (/^\\d{6}$/.test(b.value)) [...b.value].forEach((d, k) => (state[k] = d));
  boxes.forEach((x, k) => (x.value = state[k]));
}));</script></body></html>`;
}

// The top page embeds the auth.example.org login in a cross-origin iframe (same https port).
function embed(req: IncomingMessage, res: ServerResponse): void {
  const port = req.socket.localPort;
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Embed</title></head><body>
<h1>Shop</h1><iframe id="auth" src="https://auth.example.org:${port}/login" width="500" height="260"></iframe></body></html>`);
}

// A login page whose script attacks our open inline iframe (the DC-7 clickjacking pattern): opens a
// click-through page popover over it (the only way above our top-layer host) or fades our host. Either
// way the iframe must close (F0, in-page-guard.ts) and nothing is filled. It waits for the iframe (the
// dev build's page marker) because the icon itself refuses to open while covered or faded (P4A-1).
function attack(mode: "cover" | "fade"): (req: IncomingMessage, res: ServerResponse) => void {
  // Acts 400 ms after the iframe opened, so the test sees it open first.
  const open = `(document.documentElement.dataset.pvaultInline === "open" && (window.__t ??= Date.now()) && Date.now() - window.__t > 400)`;
  const script =
    mode === "fade"
      ? `setInterval(() => { const h = document.querySelector("pvault-inline"); if (h && ${open}) h.style.opacity = "0.01"; }, 20);`
      : `setInterval(() => { if (!document.getElementById("cover") && ${open}) {
           const d = document.createElement("div"); d.id = "cover"; d.popover = "manual";
           d.style.cssText = "position:fixed;inset:0;margin:0;width:100vw;height:100vh;border:0;background:#fff;pointer-events:none";
           d.textContent = "Close cookie banner"; document.body.append(d); d.showPopover(); } }, 20);`;
  return html(LOGIN_PAGE.replace("</body>", `<script>${script}</script></body>`));
}

function seed(sites: Sites): SeedLogin[] {
  return [
    {
      title: "Example Login",
      username: "alice@example.test",
      password: "synthetic-Kq7!vRw2-pass",
      urls: [{ mode: "host", value: `https://login.example.test:${sites.httpsPort}/` }],
      totp_uri: "otpauth://totp/Example:alice@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Example",
    },
    {
      title: "Embedded sign-in",
      username: "framed-user",
      password: "synthetic-Frame-9z2",
      urls: [{ mode: "host", value: "https://auth.example.org/" }],
      totp_uri: "otpauth://totp/Auth:framed-user?secret=JBSWY3DPEHPK3PXP&issuer=Auth",
    },
  ];
}

async function waitOffer(page: Page | Frame): Promise<{ state: string; inline: number; otp: boolean }> {
  await page.waitForFunction(() => document.documentElement.dataset["pvaultOffer"] !== undefined, undefined, { timeout: 15_000 });
  return JSON.parse((await page.evaluate(() => document.documentElement.dataset["pvaultOffer"]))!) as { state: string; inline: number; otp: boolean };
}

/**
 * Clicks a field (a trusted pointer event: the icon never answers a scripted focus, P4A-3), then our
 * icon at its right edge once it has been visible long enough (P4A-1), returns the inline iframe.
 */
async function openInline(page: Page, selector: string): Promise<Frame> {
  await page.click(selector);
  await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
  const box = (await page.locator(selector).boundingBox())!;
  await page.waitForTimeout(600); // the icon's own visibility gate (≥ 300 ms of IntersectionObserver v2)
  await page.mouse.click(box.x + box.width - 6 - 9, box.y + box.height / 2);
  await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
  for (let i = 0; i < 100; i++) {
    const f = page.frames().find((x) => x.url().endsWith("/inline.html"));
    if (f) return f;
    await page.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

const value = (p: Page | Frame, sel: string): Promise<string> => p.locator(sel).inputValue();

describe("fill", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: ["login.example.test", "auth.example.org", "other.example.test", "shop.example.test"],
      seed,
      routes: { "/otp": html(OTP_PAGE), "/boxes": html(boxesPage("digits")), "/boxes-paste": html(boxesPage("paste")), "/embed": embed, "/cover": attack("cover"), "/fade": attack("fade") },
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("inline: fills the top frame after a click in the iframe, then offers the TOTP code on the next page", async () => {
    const page = await v.openSite("https", "auth.example.org");
    assert.deepEqual(await waitOffer(page), { state: "unlocked", inline: 1, otp: false });
    // Nothing on load.
    assert.equal(await value(page, "input[name=password]"), "");
    const frame = await openInline(page, "input[name=email]");
    const row = frame.getByTestId("inline-match");
    await row.waitFor({ state: "visible", timeout: 10_000 });
    assert.match((await row.textContent()) ?? "", /Embedded sign-in/);
    await page.waitForTimeout(800); // DC-7: ≥ 500 ms visible
    await row.click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.equal(await value(page, "input[name=email]"), "framed-user");
    assert.equal(await value(page, "input[name=password]"), "synthetic-Frame-9z2");
    // A full login still gets its password (F1 drops it only on an identifier-only step).
    assert.equal(await page.evaluate(() => document.documentElement.dataset["pvaultLastFillHadPassword"]), "true");

    // The next page in the tab asks for the code.
    await page.goto(v.sites.url("https", "auth.example.org", "/otp"));
    assert.deepEqual(await waitOffer(page), { state: "unlocked", inline: 0, otp: true });
    const otpFrame = await openInline(page, "input[name=code]");
    const otp = otpFrame.getByTestId("inline-otp");
    await otp.waitFor({ state: "visible", timeout: 10_000 });
    await page.waitForTimeout(800);
    await otp.click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.match(await value(page, "input[name=code]"), /^\d{6}$/);
    await page.close();
  });

  for (const path of ["/boxes", "/boxes-paste"]) {
    it(`a code typed one digit per box, without maxlength (${path})`, async () => {
      const page = await v.openSite("https", "auth.example.org");
      await waitOffer(page);
      const login = (await openInline(page, "input[name=email]")).getByTestId("inline-match");
      await login.waitFor({ state: "visible", timeout: 10_000 });
      await page.waitForTimeout(800); // DC-7: ≥ 500 ms visible
      await login.click();
      await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });

      await page.goto(v.sites.url("https", "auth.example.org", path));
      await page.waitForFunction(() => document.querySelectorAll('input[data-pvault-type="otp"]').length === 6, undefined, { timeout: 15_000 });
      // Opened on the third box: the code still starts at the first.
      const otp = (await openInline(page, "#b3")).getByTestId("inline-otp");
      await otp.waitFor({ state: "visible", timeout: 10_000 });
      await shot(page, `code-boxes${path.slice(1)}-offer`);
      await page.waitForTimeout(800);
      await otp.click();
      await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
      const digits = await page.locator("form input").evaluateAll((bs) => bs.map((b) => (b as HTMLInputElement).value));
      assert.equal(digits.length, 6);
      for (const d of digits) assert.match(d, /^\d$/);
      await page.close();
    });
  }

  it("a .test (non-unique) host is popup-only: no inline icon, the popup fills with the reason shown", async () => {
    const page = await v.openSite("https", "login.example.test");
    assert.deepEqual(await waitOffer(page), { state: "unlocked", inline: 0, otp: false });
    const popup = await v.openPopup(page);
    const top = popup.getByTestId("frame-top");
    await top.getByTestId("fill").waitFor({ state: "visible", timeout: 15_000 });
    assert.match((await top.textContent()) ?? "", /isn't unique to one site/);
    await popup.close();
    await page.close();
  });

  it("no offer on a host the item isn't for: the same icon, the iframe says there is nothing (P4A-3)", async () => {
    const page = await v.openSite("https", "other.example.test");
    assert.deepEqual(await waitOffer(page), { state: "unlocked", inline: 0, otp: false });
    // A scripted focus shows nothing; the user's click shows the same icon as anywhere else.
    await page.focus("input[name=email]");
    await page.waitForTimeout(500);
    assert.notEqual(await page.evaluate(() => document.documentElement.dataset["pvaultInline"]), "icon");
    const frame = await openInline(page, "input[name=email]");
    await frame.getByText("No logins to fill here.", { exact: false }).waitFor({ state: "visible", timeout: 10_000 });
    assert.equal(await frame.getByTestId("inline-match").count(), 0);
    const popup = await v.openPopup(page);
    await popup.getByText("No logins for this page.").waitFor({ state: "visible", timeout: 15_000 });
    await popup.close();
    await page.close();
  });

  it("an http page gets nothing for an https item (D39)", async () => {
    const page = await v.openSite("http", "auth.example.org");
    assert.deepEqual(await waitOffer(page), { state: "unlocked", inline: 0, otp: false });
    const popup = await v.openPopup(page);
    await popup.getByText("No logins for this page.").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await popup.getByTestId("fill").count(), 0);
    await popup.close();
    // The same item does match its https site (port ignored on a public host).
    const ok = await v.openSite("https", "auth.example.org");
    assert.equal((await waitOffer(ok)).inline, 1);
    await ok.close();
    await page.close();
  });

  it("cross-origin frame: no inline offer, popup copy-only, allow → fill works", async () => {
    const page = await v.openSite("https", "login.example.test", "/embed");
    const frame = page.frames().find((f) => f.url().includes("auth.example.org"))!;
    assert.ok(frame, "auth frame");
    const offer = await waitOffer(frame);
    assert.equal(offer.inline, 0, "copy-only matches are never offered in the page");

    let popup = await v.openPopup(page);
    const sub = popup.getByTestId("frame-sub");
    await sub.waitFor({ state: "visible", timeout: 15_000 });
    const row = sub.getByTestId("match");
    assert.match((await row.textContent()) ?? "", /Embedded sign-in/);
    assert.match((await row.textContent()) ?? "", /auth\.example\.org:\d+, inside login\.example\.test:\d+\. Copy only\./);
    assert.equal(await row.getByTestId("fill").count(), 0);
    assert.equal(await row.getByTestId("copy-password").count(), 1);
    // Design v3: the selected copy-only row copies; the D49 allow sits in the frame's banner.
    assert.match((await sub.getByTestId("frame-banner").textContent()) ?? "", /Login form is in a frame from auth\.example\.org:\d+/);
    await shot(popup, "13-cross-origin-frame");
    await sub.getByTestId("allow-frame").click();
    const sheet = sub.getByTestId("allow-sheet");
    assert.match((await sheet.textContent()) ?? "", /Allow filling auth\.example\.org:\d+ when it is inside login\.example\.test:\d+\?/);
    await sheet.getByTestId("allow-sheet-yes").click();
    // Re-listed without copy_only: Fill is there, with the cross-origin reason.
    const fill = popup.getByTestId("frame-sub").getByTestId("fill");
    await fill.waitFor({ state: "visible", timeout: 30_000 });
    await fill.click();
    await frame.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.equal(await value(frame, "input[name=email]"), "framed-user");
    assert.equal(await value(frame, "input[name=password]"), "synthetic-Frame-9z2");
    // Still not offered inline (cross_origin_frame stays set, DC-7).
    await frame.evaluate(() => {
      delete document.documentElement.dataset["pvaultOffer"];
    });
    await popup.close().catch(() => undefined);
    popup = await v.openPopup(page); // announce → the frame reports again
    assert.equal((await waitOffer(frame)).inline, 0);
    await popup.close();
    await page.close();
  });

  for (const mode of ["cover", "fade"] as const) {
    it(`a ${mode === "cover" ? "covered" : "faded"} inline iframe closes, nothing is filled (DC-7, F0)`, async () => {
      const page = await v.openSite("https", "auth.example.org", `/${mode}`);
      await waitOffer(page);
      await openInline(page, "input[name=email]");
      await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] !== "open", undefined, { timeout: 5_000 });
      await page.waitForTimeout(800);
      assert.equal(await page.evaluate(() => document.documentElement.dataset["pvaultLastFill"]), undefined);
      assert.equal(await value(page, "input[name=password]"), "");
      await page.close();
    });
  }

  it("a fill to a document that navigated away is dropped (DC-8)", async () => {
    const page = await v.openSite("https", "login.example.test");
    await waitOffer(page);
    const popup = await v.openPopup(page);
    const fill = popup.getByTestId("frame-top").getByTestId("fill");
    await fill.waitFor({ state: "visible", timeout: 15_000 });
    // Same tab, same origin, new document (no login form, so it doesn't register as a fill target).
    await page.goto(v.sites.url("https", "login.example.test", "/plain"));
    await fill.click();
    await popup.getByText("The page changed. Nothing was filled.").waitFor({ state: "visible", timeout: 15_000 });
    await popup.close();
    await page.close();
  });

  it("popup fill into the top frame, and copy of the TOTP code", async () => {
    const page = await v.openSite("https", "login.example.test");
    await waitOffer(page);
    const popup = await v.openPopup(page);
    // Design v3: copies live in the item quick view (a click on the row).
    const top = popup.getByTestId("frame-top");
    await top.getByTestId("match").getByTestId("row-open").click({ timeout: 15_000 });
    const item = popup.getByTestId("item-view");
    const totp = item.getByTestId("copy-totp");
    await totp.getByText(/^\d{3} \d{3}$/).waitFor({ state: "visible", timeout: 10_000 });
    await totp.click();
    await item.getByTestId("copy-status").getByText(/^One-time code copied · clears in \d+ s$/).waitFor({ state: "visible", timeout: 10_000 });
    await item.getByTestId("fill").click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.equal(await value(page, "input[name=password]"), "synthetic-Kq7!vRw2-pass");
    await popup.close().catch(() => undefined);
    await page.close();
  });

  it("sibling: listed apart, \"Fill once\" only after the sheet naming both hosts (url-matching §8)", async () => {
    const page = await v.openSite("https", "shop.example.test");
    assert.equal((await waitOffer(page)).inline, 0);
    const popup = await v.openPopup(page);
    const sib = popup.getByTestId("siblings");
    await sib.waitFor({ state: "visible", timeout: 15_000 });
    await sib.locator("summary").click();
    await sib.getByTestId("fill-once").click();
    const sheet = sib.getByTestId("sibling-sheet");
    assert.match((await sheet.textContent()) ?? "", /This login is for login\.example\.test(:\d+)?\. You are on shop\.example\.test:\d+\./);
    assert.equal(await value(page, "input[name=password]"), "");
    await sheet.getByTestId("sibling-sheet-yes").click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.equal(await value(page, "input[name=password]"), "synthetic-Kq7!vRw2-pass");
    await popup.close().catch(() => undefined);
    await page.close();
  });

  it("manual fill of a search result on a non-matching host needs the warning sheet (TM-R25)", async () => {
    const page = await v.openSite("https", "shop.example.test");
    await waitOffer(page);
    const popup = await v.openPopup(page);
    await popup.getByTestId("frame-top").waitFor({ state: "visible", timeout: 15_000 });
    await popup.getByTestId("search").fill("Embedded");
    const result = popup.getByTestId("result");
    await result.waitFor({ state: "visible", timeout: 10_000 });
    await result.getByTestId("fill-manual").click();
    const sheet = result.getByTestId("manual-sheet");
    assert.match((await sheet.textContent()) ?? "", /This login is not for shop\.example\.test:\d+\./);
    // A sheet focuses Cancel, never the confirm (an Enter that opened it can't also confirm it).
    assert.equal(await popup.evaluate(() => document.activeElement?.getAttribute("data-testid")), "manual-sheet-no");
    await sheet.getByTestId("manual-sheet-yes").click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.equal(await value(page, "input[name=email]"), "framed-user");
    await popup.close().catch(() => undefined);
    await page.close();
  });
});
