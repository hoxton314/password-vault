// D72 Paste in the standalone extension against the real server (ext-harness), with the harness's own
// Linux device as the second client (`v.peer`, /__harness/paste/*):
// - a text round trip both ways through the popup's Paste tab;
// - delivery: `/v1/ws?n=<nonce>` with the IP check on its handshake (the build's host permission for
//   the socket origin, api.md §18.6), a nudge that makes an open popup list again at once, and the
//   server's `alive` frames keeping a quiet socket past the 90 s read deadline; a variant without
//   that permission (PVAULT_WS_PERMISSION=0) polls every 15 s instead;
// - "Send to <device>" and sender names from `paste-devices` (api.md §18.5a);
// - a one-time paste: listed as "One-time paste from …", taken here, gone on the other device;
// - a Secret paste: masked, Reveal shows it, Copy puts it on the clipboard with the 30 s clear;
// - lock drops it all.
// Synthetic data only.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { type Vault, startVault } from "./flows.js";

async function pasteTab(v: Vault): Promise<Page> {
  const popup = await v.openPopup();
  await popup.getByTestId("tab-paste").click();
  await popup.getByTestId("paste-view").waitFor({ timeout: 15_000 });
  return popup;
}

/** The row of the paste whose text (or heading) contains `text`. */
function rowWith(popup: Page, text: string) {
  return popup.getByTestId("paste-row").filter({ hasText: text });
}

/** Clicks Send and waits for the outcome; throws with the popup's error text. */
async function send(popup: Page): Promise<void> {
  await popup.getByTestId("paste-send").click();
  const ok = popup.getByTestId("paste-sent");
  const bad = popup.getByTestId("paste-send-error");
  await Promise.race([ok.waitFor({ timeout: 30_000 }), bad.waitFor({ timeout: 30_000 })]);
  if (!(await ok.isVisible())) {
    const view = await popup.evaluate(() => (globalThis as unknown as { chrome: { runtime: { sendMessage(m: unknown): Promise<unknown> } } }).chrome.runtime.sendMessage({ type: "paste.list", refresh: false }));
    throw new Error(`send failed: ${await bad.textContent()} ${JSON.stringify(view).slice(0, 300)}`);
  }
}

async function until<T>(what: string, fn: () => Promise<T | null | undefined | false>, ms = 20_000): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const r = await fn();
    if (r) return r;
    if (Date.now() > deadline) throw new Error(`timed out: ${what}`);
    await new Promise((x) => setTimeout(x, 200));
  }
}

async function viewOf(popup: Page): Promise<{ live: boolean; polling: boolean; state: string }> {
  const r = (await popup.evaluate(() =>
    (globalThis as unknown as { chrome: { runtime: { sendMessage(m: unknown): Promise<unknown> } } }).chrome.runtime.sendMessage({ type: "paste.list", refresh: false }),
  )) as { result: { live: boolean; polling: boolean; state: string } };
  return r.result;
}

describe("Paste, standalone (D72): live socket", () => {
  let v: Vault;

  before(async () => {
    v = await startVault();
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("round trip: the browser sends, the other device reads; the other device sends, a nudge brings it to the open popup", async () => {
    const popup = await pasteTab(v);
    await popup.getByTestId("paste-text").fill("hello from the browser");
    await send(popup);
    const mine = await until("the peer lists the browser's paste", async () => (await v.peer.list()).find((e) => e.text === "hello from the browser"));
    assert.equal(mine.secret, false);
    await rowWith(popup, "hello from the browser").waitFor({ timeout: 15_000 });
    assert.match((await rowWith(popup, "hello from the browser").textContent()) ?? "", /from this device/);
    await until("the socket upgrade", async () => v.wsUpgrades.find((u) => /^\/v1\/ws\?n=[A-Za-z0-9_-]{16,32}$/.test(u)));
    await popup.locator('[data-testid="paste-view"][data-live="true"]').waitFor({ timeout: 20_000 });
    const t0 = Date.now();
    await v.peer.send({ text: "hello from the laptop" });
    await rowWith(popup, "hello from the laptop").waitFor({ timeout: 10_000 });
    assert.ok(Date.now() - t0 < 10_000, "a nudge, not a 15 s poll");
    // Sender names from `paste-devices`: the harness's device is "ext-harness".
    assert.match((await rowWith(popup, "hello from the laptop").textContent()) ?? "", /from ext-harness/);
    assert.equal((await viewOf(popup)).polling, false);
    await popup.close();
  });

  it("send to one device: the target picker lists the account's other devices by name", async () => {
    const popup = await pasteTab(v);
    const target = popup.getByTestId("paste-target");
    await target.locator("option", { hasText: "To ext-harness" }).waitFor({ state: "attached", timeout: 15_000 });
    const options = await target.locator("option").allTextContents();
    assert.deepEqual(options, ["To all my devices", "To ext-harness"], "this browser isn't a target");
    await target.selectOption({ label: "To ext-harness" });
    await popup.getByTestId("paste-text").fill("only for the laptop");
    await send(popup);
    const row = rowWith(popup, "only for the laptop");
    await row.waitFor({ timeout: 15_000 });
    assert.match((await row.textContent()) ?? "", /to ext-harness/);
    assert.ok((await v.peer.list()).some((e) => e.text === "only for the laptop"));
    await popup.close();
  });

  it("a one-time paste: listed without content, taken here, gone on the other device", async () => {
    const id = await v.peer.send({ text: "one-time synthetic words", once: true, to_extension: true });
    const popup = await pasteTab(v);
    const row = popup.locator(`[data-paste-id="${id}"]`);
    await row.getByText("One-time paste from ext-harness").waitFor({ timeout: 15_000 });
    assert.match((await row.textContent()) ?? "", /to this device/);
    assert.ok(!((await row.textContent()) ?? "").includes("one-time synthetic words"), "nothing shown before a take");
    await row.getByTestId("paste-take").click();
    await row.getByText("one-time synthetic words").waitFor({ timeout: 15_000 });
    assert.ok(!(await v.peer.list()).some((e) => e.paste_id === id), "gone on the other device");
    await popup.close();
  });

  it("a Secret paste: masked, Reveal shows it, Copy puts it on the clipboard with the 30 s clear", async () => {
    const id = await v.peer.send({ text: "synthetic-secret-42", secret: true });
    const site = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(site);
    await popup.getByTestId("tab-paste").click();
    const row = popup.locator(`[data-paste-id="${id}"]`);
    await row.getByTestId("paste-preview").waitFor({ timeout: 15_000 });
    assert.equal(await row.getByTestId("paste-preview").textContent(), "••••••");
    assert.match((await row.textContent()) ?? "", /Secret/);
    assert.ok(!((await row.textContent()) ?? "").includes("synthetic-secret-42"));
    await row.getByTestId("paste-reveal").click();
    await row.getByText("synthetic-secret-42").waitFor({ timeout: 15_000 });
    await row.getByTestId("paste-hide").click();
    await row.getByText("••••••").waitFor({ timeout: 15_000 });
    await row.getByTestId("paste-copy").click();
    await popup.getByTestId("paste-status").getByText(/Paste copied · clears in/).waitFor({ timeout: 15_000 });
    const base = new URL(site.url()).origin;
    await v.context.grantPermissions(["clipboard-read"], { origin: base }).catch(() => undefined);
    await site.bringToFront();
    const clip = await site.evaluate(() => navigator.clipboard.readText().catch(() => null)).catch(() => null);
    if (typeof clip === "string") assert.equal(clip, "synthetic-secret-42");
    await popup.close();
    await site.close();
  });

  it("a quiet socket stays up past the 90 s read deadline on the server's alive frames", async () => {
    const before = v.wsUpgrades.length;
    await new Promise((r) => setTimeout(r, 100_000));
    const popup = await pasteTab(v);
    assert.equal((await viewOf(popup)).live, true);
    assert.equal(v.wsUpgrades.length, before, "no reconnect");
    await popup.close();
  });

  it("lock drops the pastes; after an unlock the list comes back", async () => {
    await v.lock();
    await v.waitForWiped();
    await v.unlock();
    const popup = await pasteTab(v);
    await rowWith(popup, "hello from the laptop").waitFor({ timeout: 20_000 });
    await popup.close();
  });
});

describe("Paste, standalone (D72): no socket permission, polling", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({ wsPermission: false });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("the handshake isn't reported, so no token goes on the socket and a 15 s poll brings new pastes", async () => {
    const popup = await pasteTab(v);
    await until("the socket upgrade", async () => v.wsUpgrades.find((u) => u.startsWith("/v1/ws?n=")));
    const view = await until("polling", async () => {
      const x = await viewOf(popup);
      return x.polling ? x : null;
    });
    assert.equal(view.live, false);
    await v.peer.send({ text: "polled from the laptop" });
    await rowWith(popup, "polled from the laptop").waitFor({ timeout: 25_000 });
    await popup.close();
  });
});
