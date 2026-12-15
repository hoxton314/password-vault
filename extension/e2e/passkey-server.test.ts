// WebAuthn on the vault server's own origin is never intercepted (owner report 2026-11-18, lead
// decision 1): the web viewer's "Continue with security key" (D5a) must reach the security key, not
// the extension's "Sign in with a passkey?" bubble.
//
// The dev build's API base is plain http, where the shim never runs; so the device is enrolled against
// the harness as usual, then the browser restarts on a dev variant whose API base is this test's https
// site origin (`https://vault.localhost:<port>`), standing in for https://vault.example.com. It is a
// dotted loopback name on purpose: the worker's RP ID precheck would let its requests through to the
// bubble, so only the server-origin check keeps the bubble away. On that origin
// `navigator.credentials.create/get` must be the browser's own functions (the shim wraps nothing, the
// isolated script hands over no port), and a security key (a CDP virtual authenticator) answers
// create + get with no bubble and no passkey window. The same build still wraps them on another site.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { DEFAULT_HOSTS, type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";

const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Vault server</title>
<script>
// Review PKS-3: any message carrying a port that reaches the page's own listeners (the bridge's
// handover, if it ever ran here without the shim to take and stop it).
window.ports = 0;
window.addEventListener("message", (e) => { if (e.ports.length > 0) window.ports++; }, true);
</script></head><body>
<h1>Vault server</h1>
<script>
const enc = new TextEncoder();
// Records any bubble host the extension inserts, from before the first WebAuthn call (lead: the
// server-origin check happens before any DOM change).
window.inserted = 0;
new MutationObserver((rs) => { for (const r of rs) for (const n of r.addedNodes)
  if (n.nodeType === 1 && (n.matches("[data-pvault-passkey-bubble]") || n.querySelector("[data-pvault-passkey-bubble]"))) window.inserted++; })
  .observe(document, { childList: true, subtree: true });
window.probe = {
  natives() {
    const src = (f) => Function.prototype.toString.call(f);
    return { get: src(navigator.credentials.get).includes("[native code]"), create: src(navigator.credentials.create).includes("[native code]") };
  },
  async roundTrip(rpId) {
    try {
      const created = await navigator.credentials.create({ publicKey: {
        rp: { id: rpId, name: "Vault" }, user: { id: enc.encode("owner"), name: "owner", displayName: "Owner" },
        challenge: crypto.getRandomValues(new Uint8Array(32)), pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        // No authenticatorAttachment (review PKS-2): "cross-platform" alone would already send it native.
        authenticatorSelection: { residentKey: "discouraged", userVerification: "discouraged" } },
        signal: AbortSignal.timeout(15000) });
      const got = await navigator.credentials.get({ publicKey: { rpId, challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ type: "public-key", id: created.rawId }], userVerification: "discouraged" },
        signal: AbortSignal.timeout(15000) });
      const same = new Uint8Array(got.rawId).every((b, i) => b === new Uint8Array(created.rawId)[i]);
      return { created: created.authenticatorAttachment, got: got.authenticatorAttachment, same };
    } catch (e) {
      return { error: e.name };
    }
  },
};
</script></body></html>`;

type Probe = {
  natives(): { get: boolean; create: boolean };
  roundTrip(rpId: string): Promise<{ created?: string; got?: string; same?: boolean; error?: string }>;
};

let v: Vault;
let windows = 0;

async function open(host: string): Promise<Page> {
  const page = await v.context.newPage();
  await page.goto(v.sites.url("https", host, "/vault"));
  await page.waitForFunction(() => (window as unknown as { probe?: unknown }).probe !== undefined);
  return page;
}

async function hasBubble(page: Page): Promise<boolean> {
  for (const f of page.frames()) {
    if (await f.evaluate(() => document.querySelector("[data-pvault-passkey-bubble]") !== null).catch(() => false)) return true;
  }
  return false;
}

describe("passkeys: the vault server's own origin is the browser's", () => {
  before(async () => {
    v = await startVault({ hosts: [...DEFAULT_HOSTS, "vault.localhost"], routes: { "/vault": html(PAGE) } });
    await v.enrol();
    // The device stays set up (locked after the restart); only the API base changes.
    await v.restart({ apiBase: `https://vault.localhost:${v.sites.httpsPort}` });
    v.context.on("page", (p) => {
      if (p.url().includes("/pages/passkey.html")) windows++;
    });
  });

  after(async () => {
    await v?.close();
  });

  it("on the server origin create/get are the browser's own, and a security key answers both: no bubble, no window", async () => {
    const page = await open("vault.localhost");
    assert.deepEqual(await page.evaluate(() => (window as unknown as { probe: Probe }).probe.natives()), { get: true, create: true });
    const cdp = await v.context.newCDPSession(page);
    await cdp.send("WebAuthn.enable", { enableUI: false });
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "usb", hasResidentKey: false, hasUserVerification: false, automaticPresenceSimulation: true },
    });
    const r = await page.evaluate(() => (window as unknown as { probe: Probe }).probe.roundTrip("vault.localhost"));
    assert.deepEqual(r, { created: "cross-platform", got: "cross-platform", same: true });
    assert.equal(await hasBubble(page), false, "no bubble");
    assert.equal(await page.evaluate(() => (window as unknown as { inserted: number }).inserted), 0, "no bubble host was ever inserted");
    assert.equal(await page.evaluate(() => (window as unknown as { ports: number }).ports), 0, "no port reached the page");
    assert.equal(windows, 0, "no passkey window");
    await page.close();
  });

  it("a plain get() on the server origin (no authenticator, page aborts) never inserts a bubble", async () => {
    const page = await open("vault.localhost");
    const r = await page.evaluate(async () => {
      const ctl = new AbortController();
      const p = navigator.credentials.get({ publicKey: { rpId: "vault.localhost", challenge: new Uint8Array(32) }, signal: ctl.signal }).then(() => "resolved", (e: Error) => e.name);
      await new Promise((res) => setTimeout(res, 2_500));
      ctl.abort();
      return { outcome: await p, inserted: (window as unknown as { inserted: number }).inserted };
    });
    assert.equal(r.inserted, 0, "no [data-pvault-passkey-bubble] inserted");
    assert.equal(await hasBubble(page), false);
    assert.equal(windows, 0, "no passkey window");
    await page.close();
  });

  it("control: the same build still wraps create/get on another site, and shows its bubble there (locked)", async () => {
    const page = await open("login.example.test");
    assert.deepEqual(await page.evaluate(() => (window as unknown as { probe: Probe }).probe.natives()), { get: false, create: false });
    // There the shim takes the bridge's port and stops the event, so the page never sees it either.
    assert.equal(await page.evaluate(() => (window as unknown as { ports: number }).ports), 0, "the page's listeners never see the port");
    const r = page.evaluate(async () => {
      const ctl = new AbortController();
      const p = navigator.credentials.get({ publicKey: { rpId: "example.test", challenge: new Uint8Array(32) }, signal: ctl.signal }).then(() => "resolved", (e: Error) => e.name);
      await new Promise((res) => setTimeout(res, 2_500));
      const seen = (window as unknown as { inserted: number }).inserted;
      ctl.abort();
      return { outcome: await p, inserted: seen };
    });
    assert.deepEqual(await r, { outcome: "AbortError", inserted: 1 }, "the bubble is shown on another site");
    await page.close();
  });
});
