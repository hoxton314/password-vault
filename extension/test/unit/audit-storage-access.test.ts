// Audit run 1, N1: the worker restricts chrome.storage.local to trusted contexts at start, and a
// browser that refuses the call doesn't stop the worker.
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import * as platform from "../../src/platform/index.js";

function stub(setAccessLevel: (o: { accessLevel: string }) => Promise<void>): void {
  (globalThis as Record<string, unknown>)["chrome"] = { storage: { local: { setAccessLevel } } };
}

describe("chrome.storage.local access level (audit run 1, N1)", () => {
  it("asks for TRUSTED_CONTEXTS", async () => {
    const calls: string[] = [];
    stub(async (o) => {
      calls.push(o.accessLevel);
    });
    await platform.restrictLocalStorage();
    assert.deepEqual(calls, ["TRUSTED_CONTEXTS"]);
  });
  it("a refusal is logged, not thrown", async () => {
    stub(async () => {
      throw new Error("not supported");
    });
    const warn = console.warn;
    let warned = 0;
    console.warn = () => {
      warned += 1;
    };
    try {
      await platform.restrictLocalStorage();
    } finally {
      console.warn = warn;
      delete (globalThis as Record<string, unknown>)["chrome"];
    }
    assert.equal(warned, 1);
  });
});
