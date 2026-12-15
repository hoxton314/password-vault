// Item icons (data-model §17) against the real server (ext-harness), the real WASM and the browser's
// own favicon cache: a popup fill on the top frame of an https page stores the page's favicon (read
// from `_favicon/`, never from the page or the network by us); the popup's search row and item header
// draw it on a canvas; so do the popup's match rows (owner 2026-11-19); the in-page inline dropdown keeps the letter tile. Stage 3
// (icons-sharp): the icon is stored 64×64 and drawn with a backing store of the tile's CSS size ×
// devicePixelRatio, redrawn when the ratio changes.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { type SeedLogin, type Vault, startVault } from "./flows.js";
import { ICON_LOGIN_PAGE, type Sites, html, solidPng } from "./sites.js";

const FAVICON = solidPng(200, 40, 90, 64);

function seed(_sites: Sites): SeedLogin[] {
  return [
    { title: "Iconic sign-in", username: "icon-user", password: "synthetic-Icon-4k2", urls: [{ mode: "host", value: "https://auth.example.org/" }] },
    { title: "Plain sign-in", username: "plain-user", password: "synthetic-Plain-7m1", urls: [{ mode: "host", value: "https://noicon.example.org/" }] },
  ];
}

/** The canvas's backing store, CSS size, stored icon edge, devicePixelRatio and centre pixel. */
async function canvasInfo(page: Page, selector: string): Promise<{ w: number; h: number; css: number; src: string | null; dpr: number; px: number[] }> {
  return page.evaluate((sel) => {
    const c = document.querySelector(sel) as HTMLCanvasElement;
    const px = Array.from(c.getContext("2d")!.getImageData(Math.floor(c.width / 2), Math.floor(c.height / 2), 1, 1).data);
    return { w: c.width, h: c.height, css: c.getBoundingClientRect().width, src: c.getAttribute("data-icon-px"), dpr: window.devicePixelRatio, px };
  }, selector);
}

describe("item icons", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: ["auth.example.org", "noicon.example.org"],
      seed,
      routes: {
        "/iconlogin": html(ICON_LOGIN_PAGE),
        "/favicon.png": (_req, res) => {
          res.writeHead(200, { "content-type": "image/png" });
          res.end(FAVICON);
        },
      },
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("a popup fill stores the favicon; search row, match row + item header show it; inline stays letters", async () => {
    const page = await v.openSite("https", "auth.example.org", "/iconlogin");
    // Let the browser load and cache the page's favicon.
    await page.waitForTimeout(1_500);
    let popup = await v.openPopup(page);
    const top = popup.getByTestId("frame-top");
    await top.getByTestId("fill").waitFor({ state: "visible", timeout: 15_000 });
    await top.getByTestId("fill").click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    await popup.close().catch(() => undefined);

    // The capture runs after the fill: poll the popup's search until the row shows the icon.
    let found = false;
    for (let i = 0; i < 20 && !found; i++) {
      popup = await v.openPopup(page);
      await popup.getByTestId("frame-top").waitFor({ state: "visible", timeout: 15_000 });
      await popup.getByTestId("search").fill("Iconic");
      const row = popup.getByTestId("result").first();
      await row.waitFor({ state: "visible", timeout: 10_000 });
      found = (await row.getByTestId("item-icon").count()) > 0 || (await row.getByTestId("item-icon").waitFor({ timeout: 1_000 }).then(() => true, () => false));
      if (!found) {
        await popup.close();
        await page.waitForTimeout(500);
      }
    }
    assert.ok(found, "the search row shows the stored icon");
    const sel = '[data-testid="result"] canvas[data-testid="item-icon"]';
    const at1 = await canvasInfo(popup, sel);
    assert.equal(at1.src, "64", "stored and served as 64×64");
    assert.equal(at1.w, Math.round(at1.css * at1.dpr), "backing store = CSS size × devicePixelRatio");
    assert.equal(at1.h, at1.w);
    assert.deepEqual(at1.px, [200, 40, 90, 255]);
    // A HiDPI screen (or zoom): the ratio changes, the canvas is drawn again at the new physical size.
    const cdp = await popup.context().newCDPSession(popup);
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 0, height: 0, deviceScaleFactor: 2, mobile: false });
    await popup.waitForFunction((s) => window.devicePixelRatio === 2 && (document.querySelector(s) as HTMLCanvasElement).width === Math.round((document.querySelector(s) as HTMLCanvasElement).getBoundingClientRect().width * 2), sel, { timeout: 5_000 });
    const at2 = await canvasInfo(popup, sel);
    assert.equal(at2.css, at1.css, "the CSS size stays");
    assert.equal(at2.w, Math.round(at1.css * 2));
    assert.deepEqual(at2.px, [200, 40, 90, 255]);
    await cdp.send("Emulation.clearDeviceMetricsOverride");
    await cdp.detach();
    // The popup's match row for this page shows it too (owner 2026-11-19), with title and host text.
    const matchIcon = popup.getByTestId("frame-top").getByTestId("match").first().getByTestId("item-icon");
    await matchIcon.waitFor({ state: "visible", timeout: 10_000 });
    assert.equal(await matchIcon.getAttribute("data-icon-px"), "64");
    // The item header shows it too, title and host next to it.
    await popup.getByTestId("result").first().getByTestId("row-open").click();
    const view = popup.getByTestId("item-view");
    await view.getByTestId("item-icon").waitFor({ state: "visible", timeout: 10_000 });
    assert.match((await view.textContent()) ?? "", /Iconic sign-in/);
    await popup.close();

    // A second fill within 30 days writes nothing new (the core's iconWanted says no).
    const before = v.apiRequests.length;
    popup = await v.openPopup(page);
    await popup.getByTestId("frame-top").getByTestId("fill").click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    await page.waitForTimeout(1_500);
    assert.ok(!v.apiRequests.slice(before).some((r) => r.method !== "GET"), "no commit for a fresh icon");
    await popup.close().catch(() => undefined);
    await page.close();
  });

  it("a page without a favicon gets the browser's default icon: nothing is stored", async () => {
    const page = await v.openSite("https", "noicon.example.org");
    await page.waitForTimeout(1_000);
    const before = v.apiRequests.length;
    const popup = await v.openPopup(page);
    await popup.getByTestId("frame-top").getByTestId("fill").click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    await page.waitForTimeout(2_000);
    assert.ok(!v.apiRequests.slice(before).some((r) => r.method !== "GET"), "no commit");
    await popup.close().catch(() => undefined);
    const p2 = await v.openPopup(page);
    await p2.getByTestId("search").fill("Plain");
    await p2.getByTestId("result").first().waitFor({ state: "visible", timeout: 10_000 });
    await p2.waitForTimeout(500);
    assert.equal(await p2.locator("canvas").count(), 0);
    // "Iconic sign-in" has an icon but isn't saved for this page: in this fill context ("Fill…" → the
    // TM-R25 warning) neither its row nor its quick view header draws it.
    await p2.getByTestId("search").fill("Iconic");
    const row = p2.getByTestId("result").first();
    await row.getByTestId("fill-manual").waitFor({ state: "visible", timeout: 10_000 });
    await p2.waitForTimeout(800);
    assert.equal(await row.locator("canvas").count(), 0);
    await row.getByTestId("row-open").click();
    const view = p2.getByTestId("item-view");
    await view.waitFor({ state: "visible", timeout: 10_000 });
    await p2.waitForTimeout(800);
    assert.equal(await view.locator("canvas").count(), 0);
    assert.match((await view.textContent()) ?? "", /Not saved for noicon\.example\.org/);
    await p2.close();
    await page.close();
  });

  it("the in-page dropdown never draws an icon", async () => {
    const page = await v.openSite("https", "auth.example.org", "/iconlogin");
    await page.waitForFunction(() => document.documentElement.dataset["pvaultOffer"] !== undefined, undefined, { timeout: 15_000 });
    await page.click("input[name=email]");
    await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
    const box = (await page.locator("input[name=email]").boundingBox())!;
    await page.waitForTimeout(600);
    await page.mouse.click(box.x + box.width - 6 - 9, box.y + box.height / 2);
    await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
    let frame = page.frames().find((x) => x.url().endsWith("/inline.html"));
    for (let i = 0; i < 100 && !frame; i++) {
      await page.waitForTimeout(50);
      frame = page.frames().find((x) => x.url().endsWith("/inline.html"));
    }
    assert.ok(frame);
    await frame.getByTestId("inline-match").waitFor({ state: "visible", timeout: 10_000 });
    assert.equal(await frame.locator("canvas").count(), 0);
    await page.close();
  });
});
