// Real-server e2e (ext-harness): enrolment in the setup tab with a virtual YubiKey (RP ID claimed
// through the host permission), the popup's matches on synthetic sites, lock (TM-R19), unlock with a
// wrong and the right MP, a browser restart on the same profile, the WebCrypto device key in IndexedDB
// (crypto §8.1), and "set up this browser again" when that key is gone.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { type Vault, RP_ID, startVault } from "./flows.js";
import { shot } from "./shots.js";
import { EXTENSION_ORIGIN } from "./support.js";

async function popupTitles(v: Vault, scheme: "http" | "https", host: string): Promise<string[]> {
  const site = await v.openSite(scheme, host);
  const popup = await v.openPopup(site);
  const box = popup.getByRole("region", { name: "Logins for this page" });
  await box.locator("ul, p").first().waitFor({ state: "visible", timeout: 15_000 });
  await popup.waitForFunction(() => !document.body.textContent?.includes("Loading…"), undefined, { timeout: 15_000 });
  const titles = await box.locator('li[data-testid="match"] .c-row-t').allTextContents();
  await popup.close();
  await site.close();
  return titles;
}

async function assertWiped(v: Vault): Promise<void> {
  assert.deepEqual(await v.sessionStorage(), {}, "storage.session must be empty when locked");
  assert.equal(await v.offscreenCount(), 0, "no offscreen document when locked");
}

describe("vault with the real server", () => {
  let v: Vault;

  before(async () => {
    v = await startVault();
  });

  after(async () => {
    await v?.close();
  });

  it("Chromium lets the extension page claim the RP ID of a host it has permission for", async () => {
    // Measurement (BRIEF-P4 decision 1): navigator.credentials.get from chrome-extension://<id> with
    // rpId vault.example.com (host permission) works; a host without permission is refused.
    const page = await v.openSetup();
    const auth = await v.addAuthenticator(page);
    const cred = v.harness.state.credentials[0]!;
    const result = await page.evaluate(
      async ({ rpId, id }) => {
        const get = async (rp: string): Promise<{ ok: boolean; name?: string; origin?: string; type?: string }> => {
          try {
            const c = (await navigator.credentials.get({
              publicKey: {
                challenge: crypto.getRandomValues(new Uint8Array(32)),
                rpId: rp,
                allowCredentials: [{ type: "public-key", id: Uint8Array.from(atob(id.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0)) }],
                userVerification: "required",
                timeout: 10_000,
              },
            })) as PublicKeyCredential;
            const cd = JSON.parse(new TextDecoder().decode((c.response as AuthenticatorAssertionResponse).clientDataJSON)) as { origin: string; type: string };
            return { ok: true, origin: cd.origin, type: cd.type };
          } catch (e) {
            return { ok: false, name: (e as Error).name };
          }
        };
        return { allowed: await get(rpId), other: await get("example.com"), ua: navigator.userAgent };
      },
      { rpId: RP_ID, id: cred.credential_id },
    );
    console.log("RP-ID claim:", JSON.stringify(result));
    assert.deepEqual(result.allowed, { ok: true, origin: EXTENSION_ORIGIN, type: "webauthn.get" });
    assert.equal(result.other.ok, false);
    assert.equal(result.other.name, "SecurityError");
    await auth.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: auth.authenticatorId });
    await page.close();
  });

  it("popup offers Set up before enrolment", async () => {
    const popup = await v.openPopup();
    assert.equal(await popup.locator("main").getAttribute("data-state"), "no_device");
    await popup.close();
  });

  it("enrols in the setup tab and ends unlocked", async () => {
    const fingerprint = await v.enrol();
    assert.match(fingerprint, /^[0-9a-f]{4}( [0-9a-f]{4}){3}$/);
    const view = await v.view();
    assert.equal(view.state, "unlocked");
    assert.equal(view.username, v.harness.state.username);
    const popup = await v.openPopup();
    assert.ok(await popup.locator('main[data-state="unlocked"]').isVisible());
    await popup.close();
    // The enrolment went through the server's ceremony.
    const paths = v.apiRequests.map((r) => r.path.split("?")[0]);
    assert.ok(paths.includes("/v1/meta"));
    assert.ok(paths.some((p) => p!.includes("enrol")), `no enrol request in ${paths.join(" ")}`);
  });

  it("popup shows the seeded matches for the active site", async () => {
    assert.deepEqual(await popupTitles(v, "https", "login.example.test"), ["Example Login"]);
    assert.deepEqual((await popupTitles(v, "https", "shop.example.test")).sort(), ["Example Shop A", "Example Shop B"]);
    assert.deepEqual(await popupTitles(v, "http", "plain.example.test"), ["Plain HTTP site"]);
    assert.deepEqual(await popupTitles(v, "https", "other.example.test"), []);
    assert.deepEqual(await popupTitles(v, "https", "never.example.test"), []);
  });

  it("lock: popup locked, storage.session empty, offscreen document gone (TM-R19)", async () => {
    await v.lock();
    const view = await v.view();
    assert.equal(view.state, "locked");
    assert.equal(view.lockReason, "user");
    await assertWiped(v);
  });

  it("unlock with a wrong MP fails cleanly; the right MP unlocks", async () => {
    await assert.rejects(v.unlock("not the master password at all"), /Wrong username or master password\./);
    assert.equal((await v.view()).state, "locked");
    await assertWiped(v);
    await v.unlock();
    assert.equal((await v.view()).state, "unlocked");
    assert.equal(await v.offscreenCount(), 1);
    assert.deepEqual(await popupTitles(v, "https", "login.example.test"), ["Example Login"]);
  });

  it("the device survives a browser restart; a fresh unlock works", async () => {
    await v.restart();
    const view = await v.view();
    assert.equal(view.state, "locked");
    await assertWiped(v);
    await v.unlock();
    assert.equal((await v.view()).state, "unlocked");
    assert.deepEqual(await popupTitles(v, "https", "login.example.test"), ["Example Login"]);
  });
  it("the device key is a non-extractable WebCrypto key in IndexedDB (crypto §8.1)", async () => {
    const k = await v.sw.evaluate(async () => {
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const r = indexedDB.open("pvault-device", 1);
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
      const e = await new Promise<{ alg: number; privateKey: CryptoKey; publicKey: Uint8Array } | undefined>((resolve, reject) => {
        const r = db.transaction("keys", "readonly").objectStore("keys").get("active");
        r.onsuccess = () => resolve(r.result as never);
        r.onerror = () => reject(r.error);
      });
      db.close();
      if (!e) return null;
      return { alg: e.alg, extractable: e.privateKey.extractable, name: e.privateKey.algorithm.name, type: e.privateKey.type, pubLen: e.publicKey.length };
    });
    assert.ok(k, "an active device key");
    assert.equal(k.extractable, false, "non-extractable");
    assert.equal(k.type, "private");
    // Chromium ≥ 137 has Ed25519 (P-256 only where it is missing).
    assert.deepEqual([k.alg, k.name, k.pubLen], [1, "Ed25519", 32]);
  });

  it("without its device key the browser is set up again, keeping its device state (reenrol_required)", async () => {
    await v.lock();
    await v.sw.evaluate(async () => {
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const r = indexedDB.open("pvault-device", 1);
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
      await new Promise<void>((resolve, reject) => {
        const r = db.transaction("keys", "readwrite").objectStore("keys").delete("active");
        r.onsuccess = () => resolve();
        r.onerror = () => reject(r.error);
      });
      db.close();
    });
    const before = v.apiRequests.length;
    await assert.rejects(v.unlock(), /Set up this browser again/);
    assert.equal(v.apiRequests.length, before, "refused before any request");
    assert.equal((await v.view()).state, "locked");
    const popup = await v.openPopup();
    assert.ok(await popup.getByTestId("reenrol").isVisible(), "the popup offers to set up again");
    // Design v3 "Re-enrol required".
    assert.equal(await popup.getByTestId("problem").getAttribute("data-problem"), "reenrol");
    assert.equal(await popup.getByTestId("status-chip").textContent(), "No session");
    assert.match((await popup.getByTestId("problem").textContent()) ?? "", /Set up this browser again.*Your items are safe on the server\./);
    await shot(popup, "12-reenrol");
    await popup.close();
    // A fresh virtual authenticator: its sign counter must move past the first enrolment's.
    await v.enrol(v.harness.state.credentials.map((c) => ({ ...c, sign_count: c.sign_count + 1000 })));
    assert.equal((await v.view()).state, "unlocked");
    await v.lock();
    await v.unlock();
    const after = await v.view();
    assert.equal(after.state, "unlocked", `lock reason ${String(after.lockReason)}, alert ${String(after.alert)}`);
    assert.deepEqual(await popupTitles(v, "https", "login.example.test"), ["Example Login"]);
  });

  it("losing the key-holding offscreen document locks the session (offscreen_gone, crypto §11)", async () => {
    assert.equal((await v.view()).state, "unlocked");
    // As if the browser killed it: closed behind the worker's back.
    await v.sw.evaluate(() => (globalThis as unknown as { chrome: { offscreen: { closeDocument(): Promise<void> } } }).chrome.offscreen.closeDocument());
    const end = Date.now() + 10_000;
    let view = await v.view();
    while (view.state !== "locked" && Date.now() < end) {
      await new Promise((r) => setTimeout(r, 100));
      view = await v.view();
    }
    assert.equal(view.state, "locked");
    assert.equal(view.lockReason, "offscreen_gone");
  });
});
