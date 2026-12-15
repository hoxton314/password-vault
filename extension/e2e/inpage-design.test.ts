// Design v3, board 14 E-InPage ("always our surface"), against the real server and synthetic light and
// dark sites: one check per board element that is built (docs/DESIGN-IMPLEMENTATION.md "Extension
// (board 14)" → in-page). What the surfaces may do is tested in fill/save/passkey/review-a; here only
// what they show:
//
// - field icon: the key mark, no text, pixel-identical on a matching and a non-matching site and with
//   the vault locked (P4A-3);
// - suggestion dropdown: the frame host in mono, plain matches only (no sensitive item, no "Review"
//   row, lead decision 7), in Space Grotesk / Fira Code whatever the site's fonts;
// - one-time code: "Fill code · <title>", no digits in the page-embedded UI (decision 12);
// - "Save login?": Site / User / a fixed mask, Save + Not now, no "Never here" (decision 8);
// - "Update password?": user · host · "the old one stays in history", Update + Not now, no "Save as
//   new" (decision 9);
// - cross-origin frame: nothing that says "copy only" in the page (decision 11).
// Screenshots go to PVAULT_SHOTS (shots.ts) for comparing with the board by eye.

import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { type SeedLogin, type Vault, startVault } from "./flows.js";
import { shot, siteTheme } from "./shots.js";
import { type Sites, html } from "./sites.js";

const OTP_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Code</title></head><body>
<h2>Two-factor authentication</h2>
<form action="/done" method="post"><label>Authentication code <input name="code" autocomplete="one-time-code" inputmode="numeric" maxlength="6"></label>
<button type="submit">Verify</button></form></body></html>`;

function embed(req: IncomingMessage, res: ServerResponse): void {
  const port = req.socket.localPort;
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Checkout</title></head><body>
<h1>Checkout</h1><iframe id="auth" src="https://auth.example.org:${port}/login" width="500" height="300"></iframe></body></html>`);
}

function seed(_sites: Sites): SeedLogin[] {
  return [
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

/** Clicks the field (trusted), waits for the icon and its visibility gate; returns the field's box. */
async function showIcon(page: Page, where: Page | Frame, selector: string): Promise<{ x: number; y: number; width: number; height: number }> {
  await where.click(selector);
  await where.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
  await page.waitForTimeout(600);
  return (await where.locator(selector).boundingBox())!;
}

/** The icon's square (26 px, 6 px in from the field's right edge, vertically centred). */
function iconClip(box: { x: number; y: number; width: number; height: number }): { x: number; y: number; width: number; height: number } {
  return { x: Math.round(box.x + box.width - 6 - 26), y: Math.round(box.y + (box.height - 26) / 2), width: 26, height: 26 };
}

async function openInline(page: Page, where: Page | Frame, selector: string): Promise<Frame> {
  const box = await showIcon(page, where, selector);
  await page.mouse.click(box.x + box.width - 6 - 13, box.y + box.height / 2);
  await where.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
  for (let i = 0; i < 100; i++) {
    const f = page.frames().find((x) => x.url().endsWith("/inline.html"));
    if (f) return f;
    await page.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

async function barFrame(page: Page): Promise<Frame> {
  for (let i = 0; i < 150; i++) {
    const f = page.frames().find((x) => x.url().includes("/notify.html"));
    if (f && (await f.getByTestId("message").count().catch(() => 0)) > 0) return f;
    await page.waitForTimeout(100);
  }
  throw new Error("no save bar");
}

/** The computed font family of the first element matching `sel` in an extension frame. */
async function fontOf(f: Frame, sel: string): Promise<string> {
  await f.evaluate(() => document.fonts.ready.then(() => undefined));
  return f.locator(sel).first().evaluate((e) => getComputedStyle(e).fontFamily);
}

/**
 * Types a login and presses Enter (trusted). An email-type field refuses a username without "@" (form
 * validation, no navigation): the bar then shows on the same page, as for a fetch-driven login.
 */
async function submitLogin(v: Vault, host: string, user: string, pw: string, theme: "light" | "dark"): Promise<Page> {
  const page = await v.openSite("https", host);
  await siteTheme(page, theme);
  await page.locator('input[type="email"]').fill(user);
  await page.locator('input[type="password"]').fill(pw);
  await page.waitForTimeout(300);
  await page.locator('input[type="password"]').press("Enter");
  if (user.includes("@")) await page.waitForURL(/\/done$/, { timeout: 30_000 });
  await siteTheme(page, theme);
  return page;
}

describe("in-page UI design (board 14 E-InPage)", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: ["auth.example.org", "fresh.example.org", "login.example.test", "other.example.test"],
      seed,
      routes: { "/otp": html(OTP_PAGE), "/embed": embed, "/done": html("<!doctype html><title>Done</title><p>Signed in.</p>") },
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("field icon: the same mark, pixel for pixel, matching or not, unlocked or locked (P4A-3)", async () => {
    const icon = async (host: string, theme: "light" | "dark", name: string): Promise<Buffer> => {
      const page = await v.openSite("https", host);
      await siteTheme(page, theme);
      await waitOffer(page);
      const box = await showIcon(page, page, "input[name=email]");
      await shot(page, name);
      const png = await page.screenshot({ clip: iconClip(box) });
      await page.close();
      return png;
    };
    const match = await icon("auth.example.org", "light", "icon-light-unlocked");
    const none = await icon("fresh.example.org", "light", "icon-light-nomatch");
    assert.ok(match.equals(none), "a match changes nothing about the icon");
    const darkMatch = await icon("auth.example.org", "dark", "icon-dark-unlocked");
    await v.lock();
    const darkLocked = await icon("auth.example.org", "dark", "icon-dark-locked");
    assert.ok(darkMatch.equals(darkLocked), "the lock state changes nothing about the icon");
    await v.unlock();
    await v.waitForState("unlocked");
    // The vault is loaded again once a matching page gets its offer back.
    for (let i = 0; i < 30; i++) {
      const p = await v.openSite("https", "auth.example.org");
      const inline = (await waitOffer(p)).inline;
      await p.close();
      if (inline === 1) break;
      await new Promise((r) => setTimeout(r, 500));
    }
  });

  for (const theme of ["light", "dark"] as const) {
    it(`dropdown (${theme} site): host in mono, plain matches only, our fonts`, async () => {
      const page = await v.openSite("https", "auth.example.org");
      await siteTheme(page, theme);
      assert.equal((await waitOffer(page)).inline, 1);
      const f = await openInline(page, page, "input[name=email]");
      const row = f.getByTestId("inline-match");
      await row.waitFor({ state: "visible", timeout: 10_000 });
      assert.match((await f.getByTestId("inline-host").textContent()) ?? "", /^auth\.example\.org(:\d+)?$/);
      assert.equal(await row.locator(".c-row-t").textContent(), "Embedded sign-in");
      assert.equal(await row.locator(".c-row-s").textContent(), "framed-user");
      assert.equal(await row.locator(".c-av").textContent(), "E");
      // Decision 7: no sensitive marker, no "Review" row for another host, nothing but plain matches.
      assert.equal(await f.locator(".c-dash").count(), 0);
      assert.doesNotMatch((await f.locator("body").textContent()) ?? "", /Review|sensitive|copy/i);
      assert.match(await fontOf(f, ".c-row-t"), /^"?Space Grotesk"?,/);
      assert.match(await fontOf(f, "[data-testid=inline-host]"), /^"?Fira Code"?,/);
      await page.waitForTimeout(300);
      await shot(page, `dropdown-${theme}`);
      await page.close();
    });
  }

  it("one-time code (light site): 'Fill code · <title>', no digits in the page", async () => {
    const page = await v.openSite("https", "auth.example.org");
    await waitOffer(page);
    const f = await openInline(page, page, "input[name=email]");
    const row = f.getByTestId("inline-match");
    await row.waitFor({ state: "visible", timeout: 10_000 });
    await page.waitForTimeout(800);
    await row.click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    await page.goto(v.sites.url("https", "auth.example.org", "/otp"));
    await siteTheme(page, "light");
    assert.equal((await waitOffer(page)).otp, true);
    const of = await openInline(page, page, "input[name=code]");
    const otp = of.getByTestId("inline-otp");
    await otp.waitFor({ state: "visible", timeout: 10_000 });
    assert.equal((await otp.textContent())?.trim(), "Fill code · Embedded sign-in");
    // Decision 12: no code digits anywhere in the frame (the host line carries only the port).
    const shown = ((await of.locator("body").textContent()) ?? "").replace(/auth\.example\.org:\d+/, "");
    assert.doesNotMatch(shown, /\d/, "decision 12: no digits");
    // No TOTP result seen in this session yet: no ring (no code is fetched just to draw one).
    assert.equal(await of.getByTestId("inline-otp-ring").count(), 0);
    await page.waitForTimeout(300);
    await shot(page, "otp-light");
    await page.close();
  });

  it("one-time code ring: counts down with no digits; the code never reaches the iframe or the page", async () => {
    const page = await v.openSite("https", "auth.example.org");
    await waitOffer(page);
    // The popup's quick view shows the code (a TOTP result the worker relays): the ring's period source.
    const popup = await v.openPopup(page);
    await popup.getByTestId("frame-top").getByTestId("match").getByTestId("row-open").click({ timeout: 15_000 });
    const codeText = popup.getByTestId("copy-totp").getByText(/^\d{3} \d{3}$/);
    await codeText.waitFor({ timeout: 10_000 });
    const code = ((await codeText.textContent()) ?? "").replace(/\s/g, "");
    assert.match(code, /^\d{6}$/);
    await popup.close();
    await page.bringToFront();
    const f = await openInline(page, page, "input[name=email]");
    const row = f.getByTestId("inline-match");
    await row.waitFor({ state: "visible", timeout: 10_000 });
    await page.waitForTimeout(800);
    await row.click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    await page.goto(v.sites.url("https", "auth.example.org", "/otp"));
    await siteTheme(page, "dark");
    assert.equal((await waitOffer(page)).otp, true);
    const of = await openInline(page, page, "input[name=code]");
    const ring = of.getByTestId("inline-otp-ring");
    await ring.waitFor({ state: "visible", timeout: 10_000 });
    assert.equal(await ring.getAttribute("aria-hidden"), "true");
    assert.equal((await ring.textContent()) ?? "", "", "the ring has no text");
    const offset = (): Promise<number> => of.locator(".inl-ring-arc").evaluate((e) => Number(e.getAttribute("stroke-dashoffset")));
    const a = await offset();
    await page.waitForTimeout(2_200);
    const b = await offset();
    assert.notEqual(a, b, "counts down locally");
    // Decision 12 + the ring: no digits in the frame's text, and the code nowhere in either document.
    const shown = ((await of.locator("body").textContent()) ?? "").replace(/auth\.example\.org:\d+/, "");
    assert.doesNotMatch(shown, /\d/, "no digits");
    const frameHtml = await of.evaluate(() => document.documentElement.outerHTML);
    const pageHtml = await page.evaluate(() => document.documentElement.outerHTML);
    assert.ok(!frameHtml.includes(code), "the code is not in the iframe");
    assert.ok(!pageHtml.includes(code), "the code is not in the page");
    await page.waitForTimeout(300);
    await shot(page, "otp-ring-dark");
    await page.close();
  });

  it("narrow window (360 px, scrollbar): the suggestion iframe and the save bubble stay inside and arm (review DV3-4)", async () => {
    const inside = async (page: Page, f: Frame): Promise<{ box: { x: number; width: number }; vw: number }> => {
      const box = (await (await f.frameElement()).boundingBox())!;
      const vw = await page.evaluate(() => document.documentElement.clientWidth);
      assert.ok(box.x >= 0 && box.x + box.width <= vw, `inside 0…${vw}: ${JSON.stringify(box)}`);
      return { box, vw };
    };
    const tall = (page: Page): Promise<void> => page.evaluate(() => void (document.body.style.minHeight = "3000px"));
    // The suggestion iframe: capped at viewport − 24 px, and a click on its row fills (fully visible).
    const page = await v.openSite("https", "auth.example.org");
    await page.setViewportSize({ width: 360, height: 700 });
    await tall(page);
    assert.equal((await waitOffer(page)).inline, 1);
    const f = await openInline(page, page, "input[name=email]");
    const row = f.getByTestId("inline-match");
    await row.waitFor({ state: "visible", timeout: 10_000 });
    const { box, vw } = await inside(page, f);
    assert.ok(box.width <= vw - 24 + 1, `width ${box.width} ≤ ${vw} − 24`);
    await page.waitForTimeout(800);
    await row.click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    await shot(page, "narrow-360-dropdown");
    await page.close();
    // The save bubble: the same cap, measured without the scrollbar; Not now works (armed).
    const s = await v.openSite("https", "fresh.example.org");
    await s.setViewportSize({ width: 360, height: 700 });
    await tall(s);
    await s.locator('input[type="email"]').fill("narrow");
    await s.locator('input[type="password"]').fill("synthetic-Narrow-2x");
    await s.waitForTimeout(300);
    await s.locator('input[type="password"]').press("Enter");
    const bar = await barFrame(s);
    await inside(s, bar);
    await shot(s, "narrow-360-save");
    await s.waitForTimeout(900);
    await bar.getByTestId("not-now").click();
    await s.waitForFunction(() => document.querySelector("[data-pvault-save-bar]") === null, undefined, { timeout: 10_000 });
    await s.close();
  });

  it("too narrow for the surfaces (250 px): neither the suggestion iframe nor the save bubble is shown (fail closed)", async () => {
    const page = await v.openSite("https", "auth.example.org");
    await page.setViewportSize({ width: 250, height: 700 });
    assert.equal((await waitOffer(page)).inline, 1);
    const box = await showIcon(page, page, "input[name=email]");
    await page.mouse.click(box.x + box.width - 6 - 13, box.y + box.height / 2);
    await page.waitForTimeout(1_500);
    assert.equal(await page.evaluate(() => document.documentElement.dataset["pvaultInline"]), "icon", "the iframe didn't open");
    assert.equal(page.frames().some((x) => x.url().endsWith("/inline.html")), false);
    await page.close();
    const s = await v.openSite("https", "fresh.example.org");
    await s.setViewportSize({ width: 250, height: 700 });
    await s.locator('input[type="email"]').fill("tiny");
    await s.locator('input[type="password"]').fill("synthetic-Tiny-5q");
    await s.waitForTimeout(300);
    await s.locator('input[type="password"]').press("Enter");
    await s.waitForTimeout(2_500);
    assert.equal(await s.evaluate(() => document.querySelector("[data-pvault-save-bar]") !== null), false, "no save bubble");
    // The popup still has the pending save.
    const popup = await v.openPopup(s);
    await popup.getByTestId("pending-save").waitFor({ state: "visible", timeout: 10_000 });
    await popup.close();
    await s.close();
  });

  it("'Save login?' (light site): site, user, a fixed mask; Save and Not now only", async () => {
    const page = await submitLogin(v, "fresh.example.org", "alice@example.org", "synthetic-Fresh-4k4", "light");
    const bar = await barFrame(page);
    const msg = bar.getByTestId("message");
    assert.equal(await msg.getAttribute("data-action"), "new");
    assert.equal((await msg.textContent())?.trim(), "Save login?");
    assert.equal(await bar.getByTestId("host").textContent(), "fresh.example.org");
    assert.equal(await bar.getByTestId("username").textContent(), "alice@example.org");
    assert.deepEqual(await bar.locator("button").allTextContents(), ["Save", "Not now"], "decision 8: no 'Never here'");
    assert.doesNotMatch((await bar.locator("body").textContent()) ?? "", /synthetic-Fresh/, "never the password");
    assert.match(await fontOf(bar, "[data-testid=host]"), /^"?Fira Code"?,/);
    await page.waitForTimeout(300);
    await shot(page, "save-light");
    await page.waitForTimeout(500);
    await bar.getByTestId("not-now").click();
    await page.waitForFunction(() => document.querySelector("[data-pvault-save-bar]") === null, undefined, { timeout: 15_000 });
    await page.close();
  });

  it("'Update password?' (dark site): user · host · history caption; Update and Not now only", async () => {
    const page = await submitLogin(v, "auth.example.org", "framed-user", "synthetic-Frame-new-7p7", "dark");
    const bar = await barFrame(page);
    const msg = bar.getByTestId("message");
    assert.equal(await msg.getAttribute("data-action"), "update");
    assert.equal((await msg.textContent())?.trim(), "Update password?");
    assert.match((await bar.locator("body").textContent()) ?? "", /framed-user · auth\.example\.org · the old one stays in history/);
    assert.deepEqual(await bar.locator("button").allTextContents(), ["Update", "Not now"], "decision 9: no 'Save as new'");
    await page.waitForTimeout(300);
    await shot(page, "update-dark");
    await page.waitForTimeout(500);
    await bar.getByTestId("not-now").click();
    await page.waitForFunction(() => document.querySelector("[data-pvault-save-bar]") === null, undefined, { timeout: 15_000 });
    await page.close();
  });

  it("cross-origin frame (dark site): nothing in the page says copy only (decision 11)", async () => {
    const page = await v.openSite("https", "login.example.test", "/embed");
    await siteTheme(page, "dark");
    const frame = page.frames().find((f) => f.url().includes("auth.example.org"))!;
    assert.ok(frame, "auth frame");
    assert.equal((await waitOffer(frame)).inline, 0);
    const f = await openInline(page, frame, "input[name=email]");
    await f.getByTestId("inline-empty").waitFor({ state: "visible", timeout: 10_000 });
    assert.doesNotMatch((await f.locator("body").textContent()) ?? "", /copy|another site|frame/i);
    await page.waitForTimeout(300);
    await shot(page, "crossorigin-dark");
    await page.close();
  });
});
