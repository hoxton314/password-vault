// Real-server e2e for the guards around the session: the server-IP check (api.md §2, BRIEF-P4
// decision 5) and the native-messaging lock follow (TM-R47, decision 2).
//
// Not covered here: the 15-minute idle lock (D22). chrome.idle reads the OS input idle time, which
// headless Chromium can't be made to report (CDP's Emulation.setIdleOverride only affects the web
// IdleDetector API); the state machine and timer wiring are unit-tested instead.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { type Vault, startVault } from "./flows.js";

describe("server-IP check", () => {
  let v: Vault;

  before(async () => {
    v = await startVault();
    await v.enrol();
    await v.lock();
  });

  after(async () => {
    await v?.close();
  });

  it("unlock is refused before the AuthKey is sent when the server answers from an unexpected IP", async () => {
    // Same profile and extension ID, but a build that expects the API only at 10.0.0.1.
    await v.restart({ expectedIps: ["10.0.0.1"] });
    assert.equal((await v.view()).state, "locked");
    v.apiRequests.length = 0;
    await assert.rejects(v.unlock(), /unexpected address/);
    // Only the identity probe reached the server: no prelogin, no login (AuthKey), no token use.
    assert.deepEqual(
      v.apiRequests.map((r) => `${r.method} ${r.path}`),
      ["GET /v1/meta"],
    );
    await v.waitForWiped();
    const view = await v.view();
    assert.equal(view.alert, "server_ip_mismatch");
    assert.equal(view.lockReason, "server_ip_mismatch");
    // The popup shows the alert.
    const popup = await v.openPopup();
    const banner = popup.locator(".c-ban.dng[role=alert]");
    assert.ok(await banner.isVisible());
    assert.match((await banner.textContent()) ?? "", /unexpected address/);
    await popup.close();
  });

  it("back on the expected IP, unlock waits for the alert to be dismissed, then works", async () => {
    await v.restart({ expectedIps: ["127.0.0.1", "::1"] });
    // Review A C1: no unlock while the mismatch alert is unacknowledged (no request reaches the server).
    v.apiRequests.length = 0;
    await assert.rejects(v.unlock(), /dismiss the warning/);
    assert.deepEqual(v.apiRequests, []);
    const popup = await v.openPopup();
    await popup.getByRole("button", { name: "Dismiss" }).click();
    await popup.locator(".c-ban.dng").waitFor({ state: "detached", timeout: 10_000 });
    await popup.close();
    assert.equal((await v.view()).alert, null);
    await v.unlock();
    assert.equal((await v.view()).state, "unlocked");
    await v.lock();
  });

  it("an unpinned build (no server address in the profile) has no ip check and says so", async () => {
    // api.md §21.3: without a pin, DNS + Web PKI only; no identity probe before the AuthKey.
    await v.restart({ expectedIps: [] });
    v.apiRequests.length = 0;
    await v.unlock();
    assert.equal((await v.view()).state, "unlocked");
    // The first request is the prelogin itself, not an identity probe.
    assert.equal(`${v.apiRequests[0]?.method} ${v.apiRequests[0]?.path}`, "POST /v1/prelogin");
    const popup = await v.openPopup();
    const line = popup.getByTestId("server-identity");
    assert.match((await line.textContent()) ?? "", /HTTPS certificate only \(DNS \+ Web PKI\)/);
    await popup.close();
  });
});

describe("native-messaging lock follow", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({ nativeHost: true });
  });

  after(async () => {
    await v?.close();
  });

  it("connects to the host on unlock and sends hello", async () => {
    assert.equal(v.native!.connections(), 0, "no host while there is no unlocked session");
    await v.enrol();
    await v.native!.waitFor("hello");
    // The setup tab's D65 probe (`hello{protocol:2}`) comes first; the lock follow says protocol 1.
    const v1 = JSON.stringify({ type: "hello", id: 1, protocol: 1 });
    const until = Date.now() + 15_000;
    while (!v.native!.received.some((m) => JSON.stringify(m) === v1)) {
      if (Date.now() > until) throw new Error("no protocol-1 hello from the lock follow");
      await new Promise((r) => setTimeout(r, 200));
    }
    // P4B-9: the popup says the lock follows the Linux session (the fake host answered `welcome`).
    const popup = await v.openPopup();
    await popup.getByTestId("native-lock").getByText("Lock follows the Linux session: connected").waitFor({ timeout: 10_000 });
    await popup.close();
  });

  it("locks when the host pushes a locked event", async () => {
    assert.equal((await v.view()).state, "unlocked");
    v.native!.push({ type: "event", event: "locked", reason: "screen_locked" });
    await v.waitForWiped();
    assert.equal((await v.view()).lockReason, "daemon_locked");
  });

  it("follows again after the next unlock", async () => {
    // Count the lock follow's protocol-1 hellos (the popup's D65 probe also starts the host).
    const v1Hellos = (): number => v.native!.received.filter((m) => JSON.stringify(m) === JSON.stringify({ type: "hello", id: 1, protocol: 1 })).length;
    const before = v1Hellos();
    await v.unlock();
    const deadline = Date.now() + 15_000;
    while (v1Hellos() === before) {
      if (Date.now() > deadline) throw new Error("host not started again after unlock");
      await new Promise((r) => setTimeout(r, 200));
    }
    await new Promise((r) => setTimeout(r, 500));
    // daemon_unavailable does not lock (native-lock.ts SPEC-DEVIATION); `locked` does.
    v.native!.push({ type: "event", event: "daemon_unavailable" });
    await new Promise((r) => setTimeout(r, 1_000));
    assert.equal((await v.view()).state, "unlocked");
    v.native!.push({ type: "event", event: "locked", reason: "user" });
    await v.waitForWiped();
  });
});
