// Owner feedback 2026-12-11 (internal development note): the popup's Logins / Paste tabs are centred, and
// the in-page save/update card stays fully inside what the user sees at any window width, page zoom or
// pinch zoom. Screenshots go to PVAULT_SHOTS (shots.ts).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { type Vault, startVault } from "./flows.js";
import { shot, siteTheme } from "./shots.js";
import { html } from "./sites.js";

interface Fit {
  readonly host: { x: number; y: number; w: number; h: number };
  readonly vv: { x: number; y: number; w: number; h: number; scale: number };
  readonly clientW: number;
  readonly innerW: number;
}

/** The save bar host's box and the visual viewport, both in layout-viewport CSS px. */
function measure(page: Page): Promise<Fit | null> {
  return page.evaluate(() => {
    const h = document.querySelector("[data-pvault-save-bar]");
    if (!h) return null;
    const r = h.getBoundingClientRect();
    const v = window.visualViewport!;
    return {
      host: { x: r.x, y: r.y, w: r.width, h: r.height },
      vv: { x: v.offsetLeft, y: v.offsetTop, w: v.width, h: v.height, scale: v.scale },
      clientW: document.documentElement.clientWidth,
      innerW: window.innerWidth,
    };
  });
}

function assertInside(f: Fit, what: string): void {
  const right = Math.min(f.vv.x + f.vv.w, f.clientW);
  assert.ok(f.host.w > 0, `${what}: shown ${JSON.stringify(f)}`);
  assert.ok(f.host.x >= f.vv.x + 11.5 && f.host.x + f.host.w <= right - 11.5, `${what}: inside horizontally with 12 px margins ${JSON.stringify(f)}`);
  assert.ok(f.host.y >= f.vv.y + 11.5 && f.host.y + f.host.h <= f.vv.y + f.vv.h, `${what}: inside vertically ${JSON.stringify(f)}`);
}

async function barFrame(page: Page): Promise<Frame> {
  for (let i = 0; i < 150; i++) {
    const f = page.frames().find((x) => x.url().includes("/notify.html"));
    if (f && (await f.getByTestId("message").count().catch(() => 0)) > 0) return f;
    await page.waitForTimeout(100);
  }
  throw new Error("no save bar");
}

/** A new password for the seeded login: the "Update password?" card on the same page (no navigation). */
async function update(v: Vault, width: number, prep?: (p: Page) => Promise<void>): Promise<{ page: Page; bar: Frame }> {
  const page = await v.openSite("https", "login.example.test");
  await page.setViewportSize({ width, height: 720 });
  await siteTheme(page, "light");
  await page.locator('input[type="email"]').fill("alice@example.test");
  await page.locator('input[type="password"]').fill("synthetic-Upd8-fit-3k");
  await page.waitForTimeout(300);
  await page.locator('input[type="password"]').press("Enter");
  await page.waitForURL(/\/done$/, { timeout: 30_000 });
  await siteTheme(page, "light");
  if (prep) await prep(page);
  const bar = await barFrame(page);
  assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "update");
  await page.waitForTimeout(400);
  return { page, bar };
}

describe("owner feedback 2026-12-11: centred tabs, in-page card inside the viewport", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({ routes: { "/done": html("<!doctype html><title>Done</title><p>Signed in.</p>") } });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("popup: the Logins / Paste tabs split the bar equally, centred with equal side gaps", async () => {
    const site = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(site);
    await popup.setViewportSize({ width: 380, height: 600 });
    const logins = popup.getByTestId("tab-logins");
    await logins.waitFor({ state: "visible", timeout: 10_000 });
    await popup.getByTestId("match").first().waitFor({ state: "visible", timeout: 10_000 });
    await shot(popup, "popup-tabs-logins");
    const geo = await popup.evaluate(() => {
      const r = (e: Element): DOMRect => e.getBoundingClientRect();
      const bar = document.querySelector(".p-tabs .p-seg")!;
      const [a, b] = Array.from(bar.querySelectorAll("button")).map(r);
      return { bar: r(bar), a: a!, b: b!, w: document.body.getBoundingClientRect().width };
    });
    assert.ok(Math.abs(geo.a.width - geo.b.width) <= 1, `equal tabs ${geo.a.width} / ${geo.b.width}`);
    assert.ok(Math.abs(geo.bar.left - (geo.w - geo.bar.right)) <= 1, `bar centred: ${geo.bar.left} / ${geo.w - geo.bar.right}`);
    assert.ok(Math.abs(geo.a.left - geo.bar.left - (geo.bar.right - geo.b.right)) <= 1, "tabs fill the bar symmetrically");
    await popup.getByTestId("tab-paste").click();
    await popup.waitForTimeout(300);
    await shot(popup, "popup-tabs-paste");
    await popup.close();
    await site.close();
  });

  for (const width of [1280, 520, 360]) {
    it(`"Update password?" at ${width} px: fully inside, with its text inside the card`, async () => {
      const { page, bar } = await update(v, width);
      await shot(page, `update-${width}`);
      assertInside((await measure(page))!, `${width} px`);
      // The card's own content isn't wider than the card.
      const over = await bar.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(over <= 0, `notify content overflows by ${over}px`);
      await page.waitForTimeout(500);
      await bar.getByTestId("not-now").click();
      await page.close();
    });
  }

  it('"Update password?" with the page pinch-zoomed: inside the visible part of the page', async () => {
    const { page, bar } = await update(v, 1280);
    const cdp = await page.context().newCDPSession(page);
    // As a touchpad pinch: visual viewport scale 2 at the top left, so the layout viewport's top right
    // corner (where the card was fixed) isn't on screen any more.
    await cdp.send("Emulation.setPageScaleFactor", { pageScaleFactor: 2 });
    await page.waitForTimeout(1_200);
    const f = (await measure(page))!;
    await shot(page, "update-pinch-2x");
    assert.ok(f.vv.scale > 1.5, `pinch applied ${JSON.stringify(f.vv)}`);
    assertInside(f, "pinch 2×");
    await page.waitForTimeout(600);
    await bar.getByTestId("not-now").click();
    await page.close();
  });

  it('"Update password?" on a page that zooms its own root (html { zoom: 1.5 })', async () => {
    const { page, bar } = await update(v, 1000, (p) => p.evaluate(() => void document.documentElement.style.setProperty("zoom", "1.5")));
    await shot(page, "update-html-zoom");
    assertInside((await measure(page))!, "html zoom 1.5");
    await page.waitForTimeout(600);
    await bar.getByTestId("not-now").click();
    await page.close();
  });
});
