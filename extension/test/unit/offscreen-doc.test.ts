import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { OffscreenDoc, lockIfOffscreenGone } from "../../src/background/offscreen-doc.js";

/**
 * A fake of the browser's offscreen API with the property that matters here: a document being
 * created isn't listed (`runtime.getContexts`) until its creation has finished.
 */
function fakeBrowser() {
  const b = {
    exists: false,
    log: [] as string[],
    gate: null as null | (() => void),
    platform: {
      has: async () => b.exists,
      create: async () => {
        b.log.push("create start");
        await new Promise<void>((r) => (b.gate = r));
        b.exists = true;
        b.log.push("create done");
      },
      close: async () => {
        b.exists = false;
        b.log.push("close");
      },
    },
    /** Lets the creation in flight finish. */
    finishCreate(): void {
      assert.ok(b.gate, "a creation in flight");
      b.gate();
      b.gate = null;
    },
  };
  return b;
}

/** The worker's one-operation-at-a-time chain (index.ts `serial`). */
function serialChain(): <T>(fn: () => Promise<T>) => Promise<T> {
  let chain: Promise<unknown> = Promise.resolve();
  return <T>(fn: () => Promise<T>): Promise<T> => {
    const p = chain.then(fn, fn);
    chain = p.catch(() => undefined);
    return p;
  };
}

const tick = (): Promise<void> => new Promise((r) => setImmediate(r));

describe("offscreen_gone (crypto §11)", () => {
  it("an old document's port disconnect during the next unlock's document creation doesn't lock it", async () => {
    // lock closed document A (its port's disconnect starts the 1 s grace); unlock is now creating B,
    // slowly; the grace ends before B is listed.
    const b = fakeBrowser();
    const doc = new OffscreenDoc(b.platform);
    const serial = serialChain();
    let state: "locked" | "unlocking" | "unlocked" = "unlocking";
    let locks = 0;
    const unlock = serial(async () => {
      await doc.ensure();
      state = "unlocked";
    });
    await tick();
    assert.deepEqual(b.log, ["create start"]);
    const check = lockIfOffscreenGone({
      sessionLive: () => state === "unlocked" || state === "unlocking",
      doc,
      serial: (fn) => serial(fn),
      lock: async () => {
        locks++;
        state = "locked";
      },
    });
    await tick();
    b.finishCreate();
    await unlock;
    assert.equal(await check, false);
    assert.equal(locks, 0);
    assert.equal(state, "unlocked");
  });

  it("a real loss of the document still locks", async () => {
    const b = fakeBrowser();
    b.exists = true;
    const doc = new OffscreenDoc(b.platform);
    let state: "locked" | "unlocked" = "unlocked";
    await b.platform.close(); // the browser killed it
    const locked = await lockIfOffscreenGone({
      sessionLive: () => state === "unlocked",
      doc,
      serial: serialChain(),
      lock: async () => {
        state = "locked";
      },
    });
    assert.equal(locked, true);
    assert.equal(state, "locked");
  });

  it("no lock without a live session", async () => {
    const doc = new OffscreenDoc(fakeBrowser().platform);
    let locks = 0;
    const locked = await lockIfOffscreenGone({ sessionLive: () => false, doc, serial: serialChain(), lock: async () => void locks++ });
    assert.equal(locked, false);
    assert.equal(locks, 0);
  });

  it("create, close and the existence check run in the order they were asked", async () => {
    const b = fakeBrowser();
    const doc = new OffscreenDoc(b.platform);
    const created = doc.ensure();
    const seen = doc.exists();
    const closed = doc.close();
    await tick();
    assert.deepEqual(b.log, ["create start"], "the close waits for the creation in flight");
    b.finishCreate();
    await created;
    assert.equal(await seen, true, "asked during the creation: answered once it is done");
    await closed;
    assert.deepEqual(b.log, ["create start", "create done", "close"]);
    assert.equal(await doc.exists(), false);
  });
});
