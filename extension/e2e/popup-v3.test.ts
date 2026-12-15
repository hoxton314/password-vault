// Design v3 toolbar popup (board 14 E-Popup), standalone against the real server (ext-harness): each
// board state that maps to real behaviour renders (key text and roles), the keys (Enter fills the
// selected match, "/" search, Alt+G, Alt+U/P/T), "Clear now", and "Open desktop app" hidden without a
// pairing. The paired states (locked, desktop app not reachable, Open desktop app → `open_app`) are in
// paired.test.ts, the cross-origin banner in fill.test.ts, re-enrol in vault.test.ts.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { type Vault, startVault } from "./flows.js";
import { shot } from "./shots.js";

async function value(page: import("playwright-core").Page, sel: string): Promise<string> {
  return page.inputValue(sel);
}

describe("design v3 popup (standalone)", () => {
  let v: Vault;

  before(async () => {
    v = await startVault();
  });

  after(async () => {
    await v?.close();
  });

  it("not set up: header, the standalone card only (no desktop app answers), no footer", async () => {
    const popup = await v.openPopup();
    await popup.getByTestId("setup").waitFor({ timeout: 10_000 });
    assert.equal(await popup.getByTestId("status-chip").textContent(), "Not set up");
    assert.equal(await popup.locator(".p-tab-l").textContent(), "THIS TAB");
    assert.equal(await popup.getByRole("heading", { name: "Set up this browser" }).count(), 1);
    assert.equal(await popup.getByTestId("setup-desktop").count(), 0, "no desktop app on native messaging");
    assert.equal(await popup.getByTestId("lock").count(), 0);
    assert.equal(await popup.locator("footer").count(), 0);
    await shot(popup, "01-not-set-up");
    await popup.close();
    await v.enrol();
  });

  it("home: host, Connected, MATCHES with Fill on the selected row; Enter fills; '/' focuses search; no Open desktop app", async () => {
    const page = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(page);
    const top = popup.getByTestId("frame-top");
    const fill = top.getByTestId("fill");
    await fill.waitFor({ state: "visible", timeout: 15_000 });
    assert.match((await popup.getByTestId("tab-host").textContent()) ?? "", /^login\.example\.test:\d+$/);
    assert.equal(await popup.getByTestId("status-chip").textContent(), "Connected");
    assert.equal(await popup.getByRole("button", { name: "Lock" }).count(), 1);
    assert.equal(await top.getByRole("heading").textContent(), "Matches · 1");
    assert.match((await fill.textContent()) ?? "", /^FillEnter$/);
    assert.equal(await top.locator(".p-row.sel").count(), 1);
    // Footer: Generate (Alt+G) only; "Open desktop app" is paired only (decision 6).
    assert.equal(await popup.getByTestId("footer-generate").getAttribute("aria-keyshortcuts"), "Alt+G");
    assert.equal(await popup.getByTestId("open-app").count(), 0);
    await shot(popup, "02-home-standalone");
    // "/" focuses search (board), Esc-free: then back to the row and Enter fills.
    await popup.keyboard.press("/");
    assert.equal(await popup.evaluate(() => document.activeElement?.getAttribute("data-testid")), "search");
    await top.getByTestId("match").getByTestId("row-open").focus();
    await popup.keyboard.press("Enter");
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.equal(await value(page, "input[name=password]"), "synthetic-Kq7!vRw2-pass");
    await popup.close().catch(() => undefined);
    await page.close();
  });

  it("siblings: the dashed 'N login(s) for <host> · Review' row opens the sibling list", async () => {
    const page = await v.openSite("https", "shop.example.test");
    const popup = await v.openPopup(page);
    const sib = popup.getByTestId("siblings");
    await sib.waitFor({ state: "visible", timeout: 15_000 });
    assert.match((await sib.locator("summary").textContent()) ?? "", /^\d logins? for (\S+|other subdomains)Review$/);
    await sib.locator("summary").click();
    await sib.getByTestId("fill-once").first().waitFor({ state: "visible", timeout: 5_000 });
    await shot(popup, "03-home-siblings");
    await popup.close();
    await page.close();
  });

  it("item quick view: masked password, code shown, Alt+U/P/T copy with the countdown, Clear now, Esc back", async () => {
    const page = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(page);
    await popup.getByTestId("frame-top").getByTestId("match").getByTestId("row-open").click({ timeout: 15_000 });
    const item = popup.getByTestId("item-view");
    await item.waitFor({ timeout: 5_000 });
    assert.equal(await item.getByRole("button", { name: "Back" }).count(), 1);
    assert.match((await item.getByTestId("fill").textContent()) ?? "", /Fill this page/);
    const pw = item.getByTestId("copy-password");
    assert.equal(await pw.getAttribute("aria-keyshortcuts"), "Alt+P");
    assert.ok(!((await pw.textContent()) ?? "").includes("synthetic"), "the password is never shown");
    await item.getByTestId("copy-totp").getByText(/^\d{3} \d{3}$/).waitFor({ timeout: 10_000 });
    const status = popup.getByRole("status").filter({ has: popup.getByTestId("clear-now") });
    await popup.keyboard.press("Alt+KeyP");
    await status.getByText(/^Password copied · clears in \d+ s$/).waitFor({ timeout: 10_000 });
    assert.ok(await pw.evaluate((b) => b.classList.contains("sel")));
    await shot(popup, "04-item-copied");
    await popup.keyboard.press("Alt+KeyU");
    await status.getByText(/^Username copied · clears in \d+ s$/).waitFor({ timeout: 10_000 });
    await popup.keyboard.press("Alt+KeyT");
    await status.getByText(/^One-time code copied · clears in \d+ s$/).waitFor({ timeout: 10_000 });
    // Clear now: the offscreen document's clear (P4A-5 path), then the bar says so.
    await popup.getByTestId("clear-now").click();
    await popup.getByTestId("copy-status").getByText("Clipboard cleared.").waitFor({ timeout: 10_000 });
    assert.equal(await popup.getByTestId("clear-now").isVisible(), false);
    await popup.keyboard.press("Escape");
    await popup.getByTestId("frame-top").waitFor({ timeout: 10_000 });
    assert.equal(await popup.getByTestId("item-view").count(), 0);
    await popup.close();
    await page.close();
  });

  it("generator: Alt+G, Random / Passphrase (aria-pressed, no PIN), the binding's entropy, Again", async () => {
    const page = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(page);
    await popup.getByTestId("frame-top").waitFor({ timeout: 15_000 });
    await popup.keyboard.press("Alt+KeyG");
    const gen = popup.getByTestId("generator");
    await gen.waitFor({ timeout: 5_000 });
    const mode = gen.getByRole("group", { name: "Generator mode" });
    assert.deepEqual(await mode.getByRole("button").allTextContents(), ["Random", "Passphrase"]);
    assert.equal(await gen.getByTestId("gen-mode-password").getAttribute("aria-pressed"), "true");
    await popup.waitForFunction(() => (document.querySelector("[data-testid=gen-value]")?.textContent ?? "").length === 24);
    assert.match((await gen.getByTestId("gen-bits").textContent()) ?? "", /^≈ \d+ bits$/);
    assert.ok(Number(/\d+/.exec((await gen.getByTestId("gen-bits").textContent()) ?? "")![0]) >= 64);
    await shot(popup, "05-generator");
    const first = (await gen.getByTestId("gen-value").textContent()) ?? "";
    await gen.getByTestId("gen-again").click();
    await popup.waitForFunction((f) => {
      const t = document.querySelector("[data-testid=gen-value]")?.textContent ?? "";
      return t.length === 24 && t !== f;
    }, first);
    await gen.getByTestId("gen-mode-passphrase").click();
    assert.equal(await gen.getByTestId("gen-mode-passphrase").getAttribute("aria-pressed"), "true");
    assert.equal(await gen.getByTestId("gen-mode-password").getAttribute("aria-pressed"), "false");
    await popup.waitForFunction(() => /\s|-/.test(document.querySelector("[data-testid=gen-value]")?.textContent ?? ""));
    await gen.getByTestId("gen-copy").click();
    await popup.getByTestId("gen-note").getByText(/^Password copied · clears in \d+ s$/).waitFor({ timeout: 10_000 });
    await popup.keyboard.press("Escape");
    await popup.getByTestId("frame-top").waitFor({ timeout: 10_000 });
    await popup.close();
    await page.close();
  });

  it("standalone locked: the MP field; server unreachable names the server's host; Try again goes back", async () => {
    await v.lock();
    const popup = await v.openPopup();
    await popup.getByLabel("Master password").waitFor({ timeout: 10_000 });
    assert.equal(await popup.getByTestId("status-chip").textContent(), "Locked");
    assert.equal(await popup.getByRole("heading", { name: "Locked" }).count(), 1);
    assert.equal(await popup.locator("footer").count(), 0);
    assert.equal(await popup.getByTestId("lock").count(), 0);
    await shot(popup, "06-standalone-locked");
    v.setApiDown(true);
    try {
      await popup.getByTestId("mp").fill(v.harness.mp());
      await popup.getByTestId("unlock").click();
      const problem = popup.getByTestId("problem");
      await problem.waitFor({ timeout: 60_000 });
      assert.equal(await problem.getAttribute("data-problem"), "server");
      assert.equal(await popup.getByTestId("status-chip").textContent(), "Unreachable");
      const host = new URL(v.harness.state.api_base).hostname;
      assert.match((await problem.textContent()) ?? "", new RegExp(`Can't reach the server.*${host.replace(/\./g, "\\.")}:\\d+ isn't answering`));
      await shot(popup, "07-server-unreachable");
      await popup.getByTestId("try-again").click();
      await popup.getByTestId("mp").waitFor({ timeout: 5_000 });
    } finally {
      v.setApiDown(false);
    }
    await popup.close();
    await v.unlock();
  });
});
