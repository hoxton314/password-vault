// Review "Phase 4 passkey review C" (docs/spec/review/phase4-passkeys-c.md): regression tests. Each
// `it` started as the reviewer's proof of a weakness and now asserts the fixed behaviour.
//
// - P4C-1: with no user interaction a page can't tell whether the vault is unlocked or holds a
//   passkey of its RP ID (or one of the credential ids it lists): every case opens the window, reads
//   the page's options exactly once, and ends the same way on the page's abort.
// - P4C-2: the confirm window has no focused button and its buttons arm only after 600 ms, so a
//   single Enter right after it appears does nothing; a background tab's request is refused.
// - P4C-3: the third wrong MP in the confirm window locks the vault (P4B-6).
//
// These run on the passkey **window** (forced with the dev hook `__pvaultDebug.passkeyUi("window")`,
// as where no in-page bubble can be shown); the bubble's own versions of P4C-1/P4C-2 are in
// passkey.test.ts. Since C2 every create and sign-in in the window needs the MP.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";
import { clickClosing } from "./support.js";

const RP = "example.test";

const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>P4C</title></head><body><h1>P4C</h1>
<script>
const enc = new TextEncoder();
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
window.p4c = {
  async create(uv) {
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { id: ${JSON.stringify(RP)}, name: "P4C" }, user: { id: enc.encode("u-p4c"), name: "dave", displayName: "Dave" },
      challenge: crypto.getRandomValues(new Uint8Array(32)), pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { userVerification: uv } } });
    window.storedId = cred.rawId;
    return b64u(cred.rawId);
  },
  // Counts how often the page's own options object is read; aborts after waitMs. No user involved.
  async probe(useStored, waitMs) {
    let reads = 0;
    const ids = useStored ? [window.storedId] : [crypto.getRandomValues(new Uint8Array(32)).buffer];
    const publicKey = { rpId: ${JSON.stringify(RP)}, allowCredentials: ids.map((id) => ({ type: "public-key", id })),
      get challenge() { reads++; return new Uint8Array(32); } };
    const ctl = new AbortController();
    const p = navigator.credentials.get({ publicKey, signal: ctl.signal }).then(() => "resolved", (e) => e.name);
    await new Promise((r) => setTimeout(r, waitMs));
    const seen = reads;
    ctl.abort();
    return { reads: seen, outcome: await p };
  },
  startGet() {
    window.focusAtCall = { hasFocus: document.hasFocus(), visibility: document.visibilityState };
    window.getResult = navigator.credentials.get({ publicKey: { rpId: ${JSON.stringify(RP)},
      challenge: crypto.getRandomValues(new Uint8Array(32)), userVerification: "preferred" } })
      .then((c) => "credential:" + b64u(c.rawId), (e) => "error:" + e.name);
    return window.focusAtCall;
  },
};
</script></body></html>`;

let v: Vault;
let windows = 0;

function confirmWindow(): Promise<Page> {
  return v.context.waitForEvent("page", { predicate: (p) => p.url().includes("/pages/passkey.html"), timeout: 30_000 });
}

async function openSite(): Promise<Page> {
  const page = await v.context.newPage();
  await page.goto(v.sites.url("https", "login.example.test", "/p4c"));
  await page.waitForFunction(() => (window as unknown as { p4c?: unknown }).p4c !== undefined);
  return page;
}

type P4c = {
  create(uv: string): Promise<string>;
  probe(useStored: boolean, waitMs: number): Promise<{ reads: number; outcome: string }>;
  startGet(): { hasFocus: boolean; visibility: string };
};

describe("review P4C proofs (real server, synthetic site)", () => {
  let site: Page;
  let storedId = "";

  before(async () => {
    v = await startVault({ routes: { "/p4c": html(PAGE) } });
    await v.enrol();
    await v.sw.evaluate(() => (globalThis as unknown as { __pvaultDebug: { passkeyUi(x: string): void } }).__pvaultDebug.passkeyUi("window"));
    v.context.on("page", (p) => {
      if (p.url().includes("/pages/passkey.html")) windows++;
    });
    site = await openSite();
    const win = confirmWindow();
    const created = site.evaluate(() => (window as unknown as { p4c: P4c }).p4c.create("preferred"));
    const w = await win;
    await w.getByTestId("pk-mp").fill(v.harness.mp());
    await clickClosing(w, w.getByTestId("pk-confirm"));
    storedId = await created;
    assert.ok(storedId.length > 0);
  });

  after(async () => {
    await v?.close();
  });

  it("P4C-2: the window opens with its primary button focused; one Enter keypress (no click, no delay) signs", async () => {
    // A tab in the background is refused at once, with no window.
    const other = await v.context.newPage();
    await other.goto(v.sites.url("https", "other.example.test", "/p4c"));
    await other.bringToFront();
    const before = windows;
    const bg = await site.evaluate(() => {
      (window as unknown as { p4c: P4c }).p4c.startGet();
      return (window as unknown as { getResult: Promise<string> }).getResult;
    });
    assert.equal(bg, "error:NotAllowedError", "a background tab is refused");
    assert.equal(windows, before, "no window for a background tab");
    await other.close();

    await site.bringToFront();
    const site2 = await openSite();
    const win = confirmWindow();
    await site2.evaluate(() => (window as unknown as { p4c: P4c }).p4c.startGet());
    const w = await win;
    await w.getByTestId("pk-form").waitFor({ state: "visible" });
    // No button has focus, and the action buttons start disabled.
    assert.notEqual(await w.evaluate(() => document.activeElement?.getAttribute("data-testid") ?? null), "pk-confirm");
    assert.equal(await w.getByTestId("pk-confirm").isDisabled(), true);
    await w.keyboard.press("Enter");
    await w.keyboard.press("Space");
    await new Promise((r) => setTimeout(r, 300));
    const pending = await site2.evaluate(() => Promise.race([(window as unknown as { getResult: Promise<string> }).getResult, new Promise((r) => setTimeout(() => r("pending"), 200))]));
    assert.equal(pending, "pending", "a stray keypress signs nothing");
    // A click once armed, with the MP (C2), signs (Playwright waits for the button to be enabled).
    await w.getByTestId("pk-mp").fill(v.harness.mp());
    await clickClosing(w, w.getByTestId("pk-confirm"));
    const r = await site2.evaluate(() => (window as unknown as { getResult: Promise<string> }).getResult);
    assert.equal(r, `credential:${storedId}`);
    await site2.close();
  });

  it("P4C-1: with no user action, the page learns whether the vault holds one of the listed credentials", async () => {
    // Each probe in a fresh tab (the per-tab cooldown counts aborts).
    const run = async (useStored: boolean): Promise<{ reads: number; outcome: string }> => {
      const page = await openSite();
      await page.evaluate((id) => {
        const bytes = Uint8Array.from(atob(id.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
        (window as unknown as { storedId: ArrayBuffer }).storedId = bytes.buffer;
      }, storedId);
      const before = windows;
      const r = await page.evaluate((s) => (window as unknown as { p4c: P4c }).p4c.probe(s, 1500), useStored);
      assert.equal(windows, before + 1, "the window opened in every case");
      await page.close();
      return r;
    };
    const unknown = await run(false);
    const known = await run(true);
    await v.lock();
    await v.waitForState("locked");
    const locked = await run(true);
    await v.unlock();
    await v.waitForState("unlocked");
    // Every case: the options read once, the window opened, the page's abort → AbortError.
    for (const [name, r] of Object.entries({ unknown, known, locked })) {
      assert.deepEqual(r, { reads: 1, outcome: "AbortError" }, name);
    }
  });

  it("P4C-3: three wrong MPs in the confirm window leave the vault unlocked", async () => {
    const page = await openSite();
    const win = confirmWindow();
    const res = page.evaluate(async () => {
      try {
        await navigator.credentials.get({ publicKey: { rpId: "example.test", challenge: new Uint8Array(32), userVerification: "required" } });
        return "resolved";
      } catch (e) {
        return (e as Error).name;
      }
    });
    const w = await win;
    await w.getByTestId("pk-form").waitFor({ state: "visible" });
    for (let i = 0; i < 3; i++) {
      await w.getByTestId("pk-mp").fill(`wrong-synthetic-${i}`);
      await w.getByTestId("pk-confirm").click();
      if (i === 2) break; // the third one ends the request and locks
      await w.waitForFunction(() => !(document.querySelector('[data-testid="pk-confirm"]') as HTMLButtonElement).disabled, undefined, { timeout: 60_000 });
      assert.ok(((await w.locator(".status.danger").textContent()) ?? "").length > 0);
    }
    assert.equal(await res, "NotAllowedError");
    await v.waitForState("locked");
    assert.equal((await v.view()).state, "locked", "the third wrong MP locks the vault (P4B-6)");
    await v.unlock();
    await v.waitForState("unlocked");
    await page.close();
  });
});
