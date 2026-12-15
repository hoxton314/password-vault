// Phase 4 review A (docs/spec/review/phase4-extension-a.md): the reviewer's proof tests, turned into
// regression tests after the fixes. Each now passes when the weakness is FIXED. Synthetic data only.

import assert from "node:assert/strict";
import { join } from "node:path";
import { describe, it } from "node:test";
import { build } from "esbuild";
import { VaultHost } from "../../src/offscreen/vault-host.js";
import { VisibilityGate } from "../../src/inline/visibility.js";
import { IID, VID, fakeDeviceKeys, fakeWasm } from "./fake-wasm.js";

describe("phase 4 review A proofs", () => {
  // P4A-5: the offscreen wipe used to clear the clipboard only after `session.lock()` (a server call)
  // returned; the worker closes the document after 3 s, so with a hanging server the copied password
  // stayed. Fixed: the clipboard is cleared first, before any network call.
  it("P4A-5: lock with a hanging server call still clears a copied password at once", async () => {
    const { api } = fakeWasm();
    const unlock = api.VaultSession.unlock.bind(api.VaultSession);
    api.VaultSession.unlock = async (...a: Parameters<typeof unlock>) => {
      const s = await unlock(...a);
      return { ...s, lock: () => new Promise<void>(() => undefined) }; // the server never answers
    };
    const clipboard: string[] = [];
    const h = new VaultHost({
      wasm: async () => api,
      send: async () => {
        throw new Error("transport");
      },
      clientHeader: "extension/0.0.0",
      deviceKeys: fakeDeviceKeys(),
      writeClipboard: (t) => {
        clipboard.push(t);
        return true;
      },
      setTimer: () => 1, // the 30 s timer never fires: the document is closed before it would
      clearTimer: () => undefined,
      clipboardClearMs: 30_000,
    });
    await h.handlers["unlock"]!({ mp: [120], deviceState: "AQID" });
    await h.handlers["copy"]!({ vaultId: VID, itemId: IID, field: "password" });
    // background/index.ts wipe(): r.call("lock", {}, 3_000), then closeOffscreenDocument() regardless.
    const r = await Promise.race([h.handlers["lock"]!({}).then(() => "done"), new Promise((res) => setTimeout(() => res("timeout"), 50))]);
    assert.equal(r, "timeout");
    assert.ok(!h.unlocked, "keys dropped from the host");
    assert.deepEqual(clipboard, ["synthetic-pw", ""], "cleared before the server call");
  });

  // P4A-4: a dataset attribute on every http(s) page's <html> that the prod build wrote (only the other
  // page markers were behind __PVAULT_DEV__): any page could detect the extension. Fixed: dev only, and
  // build.mjs refuses any page marker or loopback string in any prod bundle.
  it("P4A-4: the prod content script writes no page-visible markers", async () => {
    const root = process.cwd();
    const r = await build({
      absWorkingDir: root,
      entryPoints: [join(root, "src/content/index.ts")],
      bundle: true,
      write: false,
      format: "iife",
      platform: "browser",
      minifySyntax: true,
      treeShaking: true,
      logLevel: "silent",
      define: {
        __PVAULT_BUILD__: JSON.stringify({ name: "prod", apiBase: "https://vault.example.com", expectedIps: [], pinned: false, version: "0.0.0", extensionId: "x" }),
        __PVAULT_DEV__: "false",
      },
    });
    const js = r.outputFiles[0]!.text;
    assert.ok(!js.includes("pvaultLoginForms"), "no data-pvault-login-forms in prod");
    assert.ok(!js.includes("data-pvault"), "no data-pvault-* attribute in prod");
    assert.ok(!js.includes("pvaultOffer"), "the dev-only markers are stripped");
  });
  // P4A-1: the 500 ms are about one place on the screen: a move (reported by the content script, a
  // resize, or an observer entry with other geometry) restarts the clock even while `isVisible` stays true.
  it("P4A-1: the visibility gate restarts on any move or size change", () => {
    const g = new VisibilityGate();
    g.update(true, 1, 0, "a");
    assert.ok(g.interactive(600));
    g.moved(600);
    assert.ok(!g.interactive(900), "moved: 500 ms again");
    assert.ok(g.interactive(1_100));
    g.update(true, 1, 1_200, "b");
    assert.ok(!g.interactive(1_500), "other geometry: 500 ms again");
    assert.ok(g.interactive(1_700));
    g.update(true, 0.9, 1_800, "b");
    assert.ok(!g.interactive(5_000), "partly out of view");
    g.moved(5_000);
    assert.ok(!g.interactive(9_000), "a move doesn't make an invisible frame visible");
  });
});
