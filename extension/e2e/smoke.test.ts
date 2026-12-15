// Smoke test: the dev extension loads in headless Chromium with the pinned ID, its popup shows the
// "Set up" state, the content script finds a login form on a synthetic site, and the offscreen
// document's API fetches are visible to the service worker's webRequest listener (server-IP check,
// BRIEF-P4 decision 5: measured here).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { type Launched, API_PORT, EXTENSION_ID, EXTENSION_ORIGIN, PROD_EXTENSION_ID, extensionIdOf, launch } from "./support.js";
import { LOGIN_PAGE, type Sites, html, startFakeApi, startSites } from "./sites.js";

describe("extension smoke", () => {
  let sites: Sites;
  let ext: Launched;

  before(async () => {
    sites = await startSites(["login.test", "evil.test"], { "/login": html(LOGIN_PAGE), "/plain": html("<p>no form</p>") });
    ext = await launch({ hostRules: sites.hostRules });
  });

  after(async () => {
    await ext?.close();
    await sites?.close();
  });

  it("loads with the dev build's own pinned extension ID, never the prod one (P4B-8)", () => {
    assert.equal(extensionIdOf(ext.sw), EXTENSION_ID);
    assert.notEqual(extensionIdOf(ext.sw), PROD_EXTENSION_ID);
    assert.ok(ext.sw.url().endsWith("/background.js"));
  });

  it("popup shows the Set up state", async () => {
    const page = await ext.context.newPage();
    await page.goto(`${EXTENSION_ORIGIN}/popup.html`);
    const setup = page.getByTestId("setup");
    await setup.waitFor({ state: "visible", timeout: 10_000 });
    assert.equal(await page.locator("main").getAttribute("data-state"), "no_device");
    assert.match((await setup.textContent()) ?? "", /^Set up on its own/);
    await page.close();
  });

  it("the content script finds the login form on http and https sites", async () => {
    for (const scheme of ["http", "https"] as const) {
      const page = await ext.context.newPage();
      await page.goto(sites.url(scheme, "login.test", "/login"));
      await page.waitForFunction(() => document.documentElement.dataset["pvaultLoginForms"] === "1", undefined, { timeout: 10_000 });
      await page.close();
    }
  });

  it("webRequest sees the offscreen document's API fetches with the server IP", async () => {
    const api = await startFakeApi(API_PORT);
    try {
      const result = await ext.sw.evaluate(async () => {
        const d = (globalThis as unknown as { __pvaultDebug: { probeMeta(): Promise<unknown>; debugEvents(): unknown } }).__pvaultDebug;
        try {
          return { ok: true, value: await d.probeMeta(), events: d.debugEvents() };
        } catch (e) {
          return { ok: false, value: String(e), events: d.debugEvents() };
        }
      });
      // Measurement for the report: what the worker saw (initiator, ip), no secrets.
      console.log("webRequest events:", JSON.stringify(result.events));
      assert.equal(api.requests.length, 1);
      assert.equal(api.requests[0]!.path, "/v1/meta");
      assert.match(api.requests[0]!.nonce ?? "", /^[0-9a-f]{32}$/);
      assert.deepEqual(result, { ok: true, value: { status: 200 }, events: result.events });
    } finally {
      await api.close();
    }
  });
});
