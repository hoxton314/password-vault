// Design v3 review fixes (docs/spec/review/design-v3-extension.md): DV3-2 (the popup's one-time code is
// hidden and the refresh loop stops on a failed refresh), DV3-4 (in-page surfaces fit the viewport or
// aren't shown), and the in-page code row's countdown ring (numbers only, never the code).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { type CodeResult, CodeRefresher, type Timers } from "../../src/popup/code-refresh.js";
import { cornerBox, cornerCss, fitWidth } from "../../src/content/in-page-style.js";
import { ringState } from "../../src/shared/totp-ring.js";

/** Manual timers: `tick()` runs one second of intervals and due timeouts. */
function fakeTimers(): Timers & { tick(): void; active(): number } {
  let n = 0;
  const intervals = new Map<number, () => void>();
  const timeouts = new Map<number, () => void>();
  return {
    setInterval: (f) => (intervals.set(++n, f), n),
    clearInterval: (h) => void intervals.delete(h as number),
    setTimeout: (f) => (timeouts.set(++n, f), n),
    clearTimeout: (h) => void timeouts.delete(h as number),
    tick() {
      const due = [...timeouts.entries()];
      timeouts.clear();
      for (const [, f] of due) f();
      for (const f of [...intervals.values()]) f();
    },
    active: () => intervals.size + timeouts.size,
  };
}

const flush = (): Promise<void> => new Promise((r) => setImmediate(r));

describe("DV3-2: popup one-time code refresh", () => {
  it("hides the code at once on a failed refresh, retries once, then stops", async () => {
    const t = fakeTimers();
    const answers: Array<CodeResult | null> = [{ code: "123456", remaining_s: 2 }, null, null, { code: "654321", remaining_s: 30 }];
    let calls = 0;
    const log: string[] = [];
    const r = new CodeRefresher(
      () => Promise.resolve(answers[calls++] ?? null),
      { shown: (c, l) => log.push(`shown ${c} ${l}`), tick: (l) => log.push(`tick ${l}`), unavailable: () => log.push("unavailable") },
      t,
    );
    r.start();
    await flush();
    assert.deepEqual(log, ["shown 123456 2"]);
    t.tick(); // 1 s left
    t.tick(); // wraps → refresh (fails)
    await flush();
    assert.equal(calls, 2);
    assert.equal(log.at(-1), "unavailable", "the old code is replaced at once");
    t.tick(); // the one retry (fails too)
    await flush();
    assert.equal(calls, 3);
    for (let i = 0; i < 10; i++) {
      t.tick();
      await flush();
    }
    assert.equal(calls, 3, "no more requests until the popup is opened again");
    assert.equal(t.active(), 0, "no timer left running");
  });

  it("a successful retry resumes the countdown", async () => {
    const t = fakeTimers();
    const answers: Array<CodeResult | null> = [null, { code: "111222", remaining_s: 5 }];
    let calls = 0;
    const log: string[] = [];
    const r = new CodeRefresher(() => Promise.resolve(answers[calls++] ?? null), { shown: (c) => log.push(c), tick: () => undefined, unavailable: () => log.push("x") }, t);
    r.start();
    await flush();
    t.tick();
    await flush();
    assert.deepEqual(log, ["x", "111222"]);
    r.dispose();
    assert.equal(t.active(), 0);
  });

  it("a thrown fetch counts as a failure", async () => {
    const t = fakeTimers();
    let shownUnavailable = false;
    const r = new CodeRefresher(() => Promise.reject(new Error("locked")), { shown: () => undefined, tick: () => undefined, unavailable: () => (shownUnavailable = true) }, t);
    r.start();
    await flush();
    assert.equal(shownUnavailable, true);
  });
});

describe("DV3-4: in-page surfaces fit the viewport", () => {
  it("caps the width at viewport − 24 px, refuses below the minimum", () => {
    assert.equal(fitWidth(340, 1280, 240), 340);
    assert.equal(fitWidth(340, 360, 240), 336);
    assert.equal(fitWidth(340, 300, 240), 276);
    assert.equal(fitWidth(340, 263, 240), null, "fails closed: not shown");
    assert.equal(fitWidth(340, 0, 240), null);
  });

  // Owner 2026-12-11: the save card was cut off by the window's right edge. It goes into the part of the
  // page that is on screen (the visual viewport under pinch zoom), at its own size.
  it("places a top-right surface 12 px inside the on-screen view, or nowhere", () => {
    const full = { left: 0, top: 0, width: 1280, height: 720 };
    assert.deepEqual(cornerBox(340, 172, full), { left: 1280 - 12 - 340, top: 12, width: 340 });
    // Pinch zoom 2× panned to (100, 50): the visible quarter only.
    assert.deepEqual(cornerBox(340, 172, { left: 100, top: 50, width: 640, height: 360 }), { left: 100 + 640 - 12 - 340, top: 62, width: 340 });
    // Narrow: capped at view − 24 px, left edge 12 px in.
    assert.deepEqual(cornerBox(340, 172, { left: 0, top: 0, width: 300, height: 720 }), { left: 12, top: 12, width: 276 });
    assert.equal(cornerBox(340, 172, { left: 0, top: 0, width: 263, height: 720 }), null, "too narrow");
    assert.equal(cornerBox(340, 172, { left: 0, top: 0, width: 1280, height: 195 }), null, "too short");
    // The passkey bubble keeps its full width (min = design width).
    assert.equal(cornerBox(340, 280, { left: 0, top: 0, width: 363, height: 720 }, 340), null);
    assert.deepEqual(cornerBox(340, 280, { left: 0, top: 0, width: 364, height: 720 }, 340), { left: 12, top: 12, width: 340 });
  });

  it("undoes a page's root zoom on the host", () => {
    const box = { left: 928, top: 12, width: 340 };
    assert.equal(cornerCss(box, 172, 1), "position:fixed;top:12px;left:928px;right:auto;bottom:auto;width:340px;height:172px;zoom:1;");
    assert.match(cornerCss(box, 172, 2), /;zoom:0\.5;$/);
  });
});

describe("in-page one-time code ring", () => {
  it("is numbers only, counts down and wraps locally (epoch-aligned periods)", () => {
    assert.deepEqual(ringState(30, 30, 0), { left: 30, fraction: 1 });
    assert.deepEqual(ringState(30, 30, 15_000), { left: 15, fraction: 0.5 });
    assert.deepEqual(ringState(30, 10, 10_000), { left: 30, fraction: 1 }, "wraps to a full period, no request");
    assert.deepEqual(ringState(30, 10, 12_000), { left: 28, fraction: 28 / 30 });
    assert.equal(ringState(0, 10, 0), null);
    assert.equal(ringState(30, 31, 0), null);
    assert.equal(ringState(30, 0, 0), null);
    assert.equal(ringState(301, 10, 0), null);
  });
});
