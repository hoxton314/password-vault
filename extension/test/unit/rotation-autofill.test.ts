// Phase 6, ordinary autofill during rotation (rotation-autofill.ts; PHASE6-IPC §3, §4, §6.5; rotation-
// agent §2.6): the `rotation` flags on match rows, `which: "candidate"` through the plumbing, the
// "Update password?" suppression for an item in progress, "Current" / "New (unconfirmed)" rows, and
// the standalone HIBP pacing loop (hibp-pacer.ts) with a fake clock. Synthetic data only.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { FillService } from "../../src/background/fill.js";
import { inlineRows, whichOffered } from "../../src/background/fill-policy.js";
import type { FrameContext } from "../../src/background/inline-tokens.js";
import { pairedVault } from "../../src/background/paired-vault.js";
import { HIBP_ERROR_BACKOFF_MS, HIBP_WAIT_MS, HibpPacer, nextWait, parseHibpStep, withHibpWait } from "../../src/offscreen/hibp-pacer.js";
import { SaveStash } from "../../src/offscreen/save-stash.js";
import { VaultHost } from "../../src/offscreen/vault-host.js";
import type { Port, Sender } from "../../src/platform/index.js";
import { parseInlineMessage, parsePageRequest } from "../../src/shared/messages.js";
import { fillChoices, flaggedOf, parseRotationFlags, suppressUpdate } from "../../src/shared/rotation-autofill.js";
import { type MatchEntry, type MatchResult, parseMatchResult } from "../../src/shared/vault-types.js";
import { parseFrames } from "../../src/popup/matches.js";
import { IID, VID, fakeDeviceKeys, fakeWasm } from "./fake-wasm.js";

const V = "dmF1bHQtMDAwMDAwMDAwMQ";
const I1 = "aXRlbS0wMDAwMDAwMDAwMQ";
const I2 = "aXRlbS0wMDAwMDAwMDAwMg";
const DOC = "0123456789ABCDEF0123456789ABCDEF";
const DOC_INLINE = "FEDCBA9876543210FEDCBA9876543210";

const UNCONFIRMED = { in_progress: true, unconfirmed: true };
const IN_PROGRESS = { in_progress: true, unconfirmed: false };

function entry(itemId: string, extra: Partial<MatchEntry> = {}): MatchEntry {
  return {
    vault_id: V,
    item_id: itemId,
    title: `t-${itemId.slice(-2)}`,
    username: "u",
    tier: "host",
    flags: { copy_only: false, cross_origin_frame: false, insecure_page: false },
    has_totp: false,
    sensitive: false,
    stored_host: null,
    rotation: { in_progress: false, unconfirmed: false },
    ...extra,
  };
}

const raw = (rotation?: unknown): unknown => ({
  vault_id: V,
  item_id: I1,
  title: "A",
  username: "a",
  tier: "host",
  flags: { copy_only: false },
  has_totp: false,
  sensitive: false,
  ...(rotation === undefined ? {} : { rotation }),
});

describe("rotation flags on match rows (PHASE6-IPC §3)", () => {
  it("parses matches and siblings alike; absent = not rotating; malformed is refused", () => {
    const r = parseMatchResult(JSON.stringify({ matches: [raw(UNCONFIRMED)], siblings: [{ ...(raw(IN_PROGRESS) as object), stored_host: "b.test" }], context_warning: null }));
    assert.ok(r);
    assert.deepEqual(r.matches[0]!.rotation, UNCONFIRMED);
    assert.deepEqual(r.siblings[0]!.rotation, IN_PROGRESS);
    assert.deepEqual(parseMatchResult(JSON.stringify({ matches: [raw()], siblings: [], context_warning: null }))!.matches[0]!.rotation, { in_progress: false, unconfirmed: false });
    for (const bad of [{ in_progress: 1, unconfirmed: false }, { in_progress: true }, { in_progress: true, unconfirmed: false, extra: true }, "yes"]) {
      assert.equal(parseMatchResult(JSON.stringify({ matches: [raw(bad)], siblings: [], context_warning: null })), null, JSON.stringify(bad));
    }
    assert.deepEqual(parseRotationFlags(null), { in_progress: false, unconfirmed: false });
  });

  it("the popup's frames keep the flags", () => {
    const f = parseFrames({ frames: [{ documentId: DOC, top: true, url: "https://a.test/", host: "a.test", topHost: "a.test", login: true, matches: [raw(UNCONFIRMED)], siblings: [] }] });
    assert.deepEqual(f![0]!.matches[0]!.rotation, UNCONFIRMED);
  });

  it("an unconfirmed item offers Current and New (unconfirmed); anything else only the current password", () => {
    assert.deepEqual(fillChoices(entry(I1, { rotation: UNCONFIRMED })), ["current", "candidate"]);
    assert.deepEqual(fillChoices(entry(I1, { rotation: IN_PROGRESS })), ["current"]);
    assert.deepEqual(fillChoices(entry(I1)), ["current"]);
    assert.equal(whichOffered(entry(I1, { rotation: IN_PROGRESS }), "candidate"), false);
    assert.equal(whichOffered(entry(I1, { rotation: UNCONFIRMED }), "candidate"), true);
  });
});

describe('"Update password?" suppressed while the item is in progress (rotation-agent §2.6)', () => {
  const update = { action: "update", vault_id: V, item_id: I1 };

  it("pure rule: only an update of that item, matches or siblings; never a new login", () => {
    assert.equal(suppressUpdate(update, flaggedOf({ matches: [entry(I1, { rotation: IN_PROGRESS })], siblings: [] })), true);
    assert.equal(suppressUpdate(update, flaggedOf({ matches: [], siblings: [entry(I1, { rotation: UNCONFIRMED })] })), true);
    assert.equal(suppressUpdate(update, flaggedOf({ matches: [entry(I1)], siblings: [] })), false);
    assert.equal(suppressUpdate(update, flaggedOf({ matches: [entry(I2, { rotation: IN_PROGRESS })], siblings: [] })), false, "another item");
    assert.equal(suppressUpdate({ action: "new" }, flaggedOf({ matches: [entry(I1, { rotation: IN_PROGRESS })], siblings: [] })), false);
  });

  function stash(decision: unknown, matches: unknown[]) {
    return new SaveStash({
      vault: {
        unlocked: () => true,
        findForSave: async () => decision,
        match: async () => ({ matches, siblings: [], context_warning: null }),
        saveLogin: async () => ({ deviceState: null }),
        updatePassword: async () => ({ deviceState: null }),
        setNeverSave: async () => null,
        reauthenticate: async () => null,
      },
      now: () => 0,
      setTimer: () => 1,
      clearTimer: () => undefined,
    });
  }

  it("save stash: no bar and no pending update for it; others unaffected", async () => {
    const s = stash(update, [entry(I1, { rotation: IN_PROGRESS })]);
    assert.deepEqual(await s.capture(1, "https://a.test/change", "u", "synthetic-new", false), { action: "same" });
    assert.equal(await s.peek(1), null);
    assert.equal(s.size, 0, "nothing kept for the popup");
    const plain = stash(update, [entry(I1)]);
    assert.deepEqual(await plain.capture(1, "https://a.test/change", "u", "synthetic-new", false), { action: "update" });
    const fresh = stash({ action: "new" }, [entry(I1, { rotation: IN_PROGRESS })]);
    assert.deepEqual(await fresh.capture(1, "https://a.test/signup", "v", "synthetic-new", false), { action: "new" });
  });
});

describe("in-page rows (DC-7 gates unchanged)", () => {
  it("two rows for an unconfirmed plain match, labelled by `which`; flagged/sensitive ones stay out", () => {
    const r: MatchResult = {
      matches: [entry(I1, { rotation: UNCONFIRMED }), entry(I2, { rotation: UNCONFIRMED, sensitive: true })],
      siblings: [entry(I2, { rotation: UNCONFIRMED })],
      context_warning: null,
    };
    assert.deepEqual(inlineRows(r), [
      { vault_id: V, item_id: I1, title: "t-MQ", username: "u", which: "current" },
      { vault_id: V, item_id: I1, title: "t-MQ", username: "u", which: "candidate" },
    ]);
    const copyOnly = entry(I1, { rotation: UNCONFIRMED, flags: { copy_only: true, cross_origin_frame: true, insecure_page: false } });
    assert.deepEqual(inlineRows({ matches: [copyOnly], siblings: [], context_warning: null }), []);
  });

  it("messages: `which` is optional and checked", () => {
    assert.ok(parseInlineMessage({ type: "inline.fill", vaultId: V, itemId: I1, which: "candidate" }));
    assert.ok(parseInlineMessage({ type: "inline.fill", vaultId: V, itemId: I1 }));
    assert.equal(parseInlineMessage({ type: "inline.fill", vaultId: V, itemId: I1, which: "both" }), null);
    assert.equal(parseInlineMessage({ type: "inline.fillOtp", vaultId: V, itemId: I1, which: "candidate" }), null);
    assert.ok(parsePageRequest({ type: "tab.fillFrame", vaultId: V, itemId: I1, documentId: DOC, mode: "match", which: "candidate" }));
    assert.ok(parsePageRequest({ type: "tab.fillFrame", vaultId: V, itemId: I1, documentId: DOC, mode: "match" }));
    assert.equal(parsePageRequest({ type: "tab.fillFrame", vaultId: V, itemId: I1, documentId: DOC, mode: "match", which: 1 }), null);
    // P6E-6 (lead decision 4): the candidate is fill-only; there is no request that copies it.
    assert.equal(parsePageRequest({ type: "vault.copyCandidate", vaultId: V, itemId: I1, documentId: null }), null);
    assert.equal(parsePageRequest({ type: "vault.copyCandidate", vaultId: V, itemId: I1, documentId: DOC }), null);
  });
});

// ---------------------------------------------------------------------------------------------------
// FillService: `which` through the plumbing

function service(match: MatchResult) {
  const calls: Array<[string, Record<string, unknown>]> = [];
  const sent: Array<Record<string, unknown>> = [];
  let ctx: FrameContext | null = null;
  let svc: FillService;
  svc = new FillService({
    vault: async (method, params) => {
      const p = params as Record<string, unknown>;
      calls.push([method, p]);
      if (method === "match") return match;
      if (method === "fillValues") return { username: "u", password: p["which"] === "candidate" ? "synthetic-candidate" : "synthetic-pw" };
      if (method === "copyText") return { clearInMs: 30_000 };
      throw new Error("unexpected");
    },
    sessionState: () => "unlocked",
    lockNow: async () => undefined,
    sendToDocument: async (tabId, documentId, message) => {
      const m = message as Record<string, unknown>;
      sent.push(m);
      if (m["type"] === "fill.apply") svc.onAck({ tabId, frameId: 0, documentId, url: "https://x/", topUrl: undefined }, m["fillId"] as string, "filled");
      return { ok: true };
    },
    sendToTab: async () => undefined,
    activeTab: async () => ({ tabId: 1, url: "https://login.example.test/login" }),
    redeem: () => ctx,
    persistDeviceState: async () => undefined,
    randomId: () => "00112233445566778899aabbccddeeff",
    now: () => 0,
    sleep: async () => undefined,
    setTimer: () => 1,
    clearTimer: () => undefined,
    pure: async () => null,
    allTabIds: async () => [],
  });
  return {
    svc,
    calls,
    sent,
    setCtx: (c: FrameContext) => {
      ctx = c;
    },
  };
}

function port(): { port: Port; posted: unknown[]; send(m: unknown): Promise<void> } {
  let handler: (m: unknown) => void = () => undefined;
  const posted: unknown[] = [];
  const sender: Sender = { id: "x", origin: undefined, url: "chrome-extension://x/inline.html", tabId: 1, tabUrl: undefined, frameId: 9, documentId: DOC_INLINE, documentLifecycle: undefined };
  return {
    port: { name: "pvault-inline", sender, post: (m) => posted.push(m), onMessage: (fn) => (handler = fn), onDisconnect: () => undefined, disconnect: () => undefined },
    posted,
    async send(m) {
      handler(m);
      for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
    },
  };
}

const TOP: FrameContext = { tabId: 1, frameId: 0, documentId: DOC, url: "https://login.example.test/login", topUrl: "https://login.example.test/login" };

describe("FillService with `which`", () => {
  it("inline: the New (unconfirmed) row fills the candidate; refused for an item that isn't unconfirmed", async () => {
    const f = service({ matches: [entry(I1, { rotation: UNCONFIRMED }), entry(I2, { rotation: IN_PROGRESS })], siblings: [], context_warning: null });
    f.setCtx(TOP);
    await f.svc.frameState(TOP, true, false);
    const p = port();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    const ctx = p.posted[0] as { matches: Array<Record<string, unknown>> };
    assert.deepEqual(
      ctx.matches.map((m) => [m["item_id"], m["which"]]),
      [
        [I1, "current"],
        [I1, "candidate"],
        [I2, undefined],
      ],
    );
    await p.send({ type: "inline.fill", vaultId: V, itemId: I2, which: "candidate" });
    assert.deepEqual(p.posted.at(-1), { type: "inline.result", ok: false, error: "not_offered_inline" });
    await p.send({ type: "inline.fill", vaultId: V, itemId: I1, which: "candidate" });
    assert.deepEqual(p.posted.at(-1), { type: "inline.result", ok: true });
    const fv = f.calls.filter(([m]) => m === "fillValues");
    assert.equal(fv.length, 1);
    assert.deepEqual(fv[0]![1], { vaultId: V, itemId: I1, url: TOP.url, topUrl: null, allowSibling: false, which: "candidate" });
    assert.equal(f.sent.find((m) => m["type"] === "fill.apply")!["password"], "synthetic-candidate");
    // The current row: the ordinary call, no `which` at all.
    await p.send({ type: "inline.fill", vaultId: V, itemId: I1 });
    assert.deepEqual(f.calls.filter(([m]) => m === "fillValues")[1]![1], { vaultId: V, itemId: I1, url: TOP.url, topUrl: null, allowSibling: false });
  });

  it("popup: fillFrame with the candidate (match mode only); no copy of the candidate (P6E-6)", async () => {
    const f = service({ matches: [entry(I1, { rotation: UNCONFIRMED }), entry(I2)], siblings: [], context_warning: null });
    await f.svc.frameState(TOP, true, false);
    assert.deepEqual(await f.svc.fillFrame(V, I1, DOC, "match", "candidate"), { filled: true });
    assert.equal(f.calls.filter(([m]) => m === "fillValues").at(-1)![1]["which"], "candidate");
    await assert.rejects(f.svc.fillFrame(V, I2, DOC, "match", "candidate"), /no_candidate/);
    await assert.rejects(f.svc.fillFrame(V, I1, DOC, "sibling", "candidate"), /bad_request/);
    assert.equal("copyCandidate" in f.svc, false);
    assert.ok(!f.calls.some(([m]) => m === "copyText"), "nothing put the candidate on the clipboard");
  });
});

describe("`which` in both modes", () => {
  it("standalone (VaultHost): passed to the binding only for the candidate; bad values refused", async () => {
    const { api, log } = fakeWasm();
    const h = new VaultHost({
      wasm: async () => api,
      send: async () => {
        throw new Error("transport");
      },
      clientHeader: "x",
      deviceKeys: fakeDeviceKeys(),
      writeClipboard: () => true,
      setTimer: () => 1,
      clearTimer: () => undefined,
      clipboardClearMs: 30_000,
    });
    await h.handlers["unlock"]!({ mp: [1, 2, 3], deviceState: "AQID" });
    const base = { vaultId: VID, itemId: IID, url: "https://login.example/", topUrl: null, allowSibling: false };
    assert.deepEqual(await h.handlers["fillValues"]!({ ...base, which: "candidate" }), { username: "alice", password: "synthetic-candidate" });
    assert.deepEqual(await h.handlers["fillValues"]!(base), { username: "alice", password: "synthetic-pw" });
    assert.deepEqual(
      log.calls.filter((c) => c.startsWith("fillValues")),
      ["fillValues:candidate"],
    );
    await assert.rejects(h.handlers["fillValues"]!({ ...base, which: "next" }), /bad_request/);
  });

  it("paired: `which` goes to fill_values only when given", async () => {
    const sent: Array<Record<string, unknown>> = [];
    const deps = {
      request: async (_t: string, fields: Record<string, unknown>) => {
        sent.push(fields);
        return { username: "u", password: "synthetic-candidate" };
      },
      activeTabUrl: async () => null,
      copyToClipboard: async () => null,
    };
    const base = { vaultId: V, itemId: I1, url: "https://a.test/", topUrl: null, allowSibling: false };
    await pairedVault(deps, "fillValues", { ...base, which: "candidate" });
    await pairedVault(deps, "fillValues", base);
    assert.equal(sent[0]!["which"], "candidate");
    assert.equal("which" in sent[1]!, false);
    await assert.rejects(pairedVault(deps, "fillValues", { ...base, which: "both" }), /bad_request/);
  });
});

// ---------------------------------------------------------------------------------------------------
// Standalone HIBP pacing with a fake clock

class FakeClock {
  now = 0;
  private seq = 0;
  readonly timers = new Map<number, { at: number; fn: () => void }>();
  setTimer = (fn: () => void, ms: number): unknown => {
    const id = ++this.seq;
    this.timers.set(id, { at: this.now + ms, fn });
    return id;
  };
  clearTimer = (t: unknown): void => {
    this.timers.delete(t as number);
  };
  /** Advances to the next timer and runs it, then lets promises settle. */
  async next(): Promise<number> {
    const [id, t] = [...this.timers].sort((a, b) => a[1].at - b[1].at)[0] ?? [];
    if (id === undefined || !t) throw new Error("no timer");
    this.timers.delete(id);
    const waited = t.at - this.now;
    this.now = t.at;
    t.fn();
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    return waited;
  }
}

describe("standalone HIBP pacing (PHASE6-IPC §2, §6.5)", () => {
  it("parses steps; waits as told, with a floor; errors back off", () => {
    assert.deepEqual(parseHibpStep('{"done":1,"total":4,"next_after_ms":3000}'), { done: 1, total: 4, next_after_ms: 3000 });
    assert.equal(parseHibpStep('{"done":1}'), null);
    assert.equal(nextWait({ ok: true, json: '{"done":1,"total":4,"next_after_ms":3000}' }), 3000);
    assert.equal(nextWait({ ok: true, json: '{"done":1,"total":4,"next_after_ms":0}' }), 1000);
    assert.equal(nextWait({ ok: true, json: "nope" }), HIBP_ERROR_BACKOFF_MS);
    assert.equal(nextWait({ ok: false }), HIBP_ERROR_BACKOFF_MS);
  });

  it("first step at once, then after next_after_ms, one at a time; a lock stops it", async () => {
    const clock = new FakeClock();
    const answers: Array<string | Error> = [
      JSON.stringify({ done: 0, total: 3, next_after_ms: 3000 }),
      JSON.stringify({ done: 1, total: 3, next_after_ms: 3000 }),
      new Error("hibp_failed"),
      JSON.stringify({ done: 0, total: 3, next_after_ms: 300_000 }),
      JSON.stringify({ done: 3, total: 3, next_after_ms: 86_400_000 }),
    ];
    let inFlight = 0;
    let maxInFlight = 0;
    let steps = 0;
    const step = async (): Promise<string> => {
      steps++;
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setImmediate(r));
      inFlight--;
      const a = answers.shift();
      if (a instanceof Error) throw a;
      return a ?? "{}";
    };
    const p = new HibpPacer(clock);
    p.start(step);
    assert.equal(await clock.next(), 0, "the first step right after unlock");
    assert.deepEqual(p.progress, { done: 0, total: 3, steps: 1 });
    assert.equal(await clock.next(), 3000);
    assert.equal(await clock.next(), 3000);
    assert.equal(await clock.next(), HIBP_ERROR_BACKOFF_MS, "a failed step backs off");
    assert.equal(await clock.next(), 300_000, "a retryable error's next_after_ms");
    assert.deepEqual(p.progress, { done: 3, total: 3, steps: 5 });
    assert.equal(maxInFlight, 1);
    assert.equal(clock.timers.size, 1, "the 24 h re-check is scheduled");
    p.stop();
    assert.equal(clock.timers.size, 0, "stopped on lock");
    assert.equal(p.running, false);
    assert.equal(steps, 5);
  });

  it("a step in flight when the lock comes schedules nothing; `locked` from the binding stops it too", async () => {
    const clock = new FakeClock();
    let release: (v: string) => void = () => undefined;
    const p = new HibpPacer(clock);
    p.start(() => new Promise<string>((r) => (release = r)));
    await clock.next();
    assert.equal(p.running, true);
    let settled = false;
    void p.settled().then(() => (settled = true));
    p.stop();
    release(JSON.stringify({ done: 1, total: 2, next_after_ms: 3000 }));
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    assert.equal(settled, true, "handlers waiting for the step go on");
    assert.equal(clock.timers.size, 0);

    const q = new HibpPacer(clock);
    q.start(async () => {
      throw new Error("locked");
    });
    await clock.next();
    assert.equal(clock.timers.size, 0);
    assert.equal(q.running, false);
  });

  it("VaultHost: started with the session (first step at once), stopped by lock; paired has no session here", async () => {
    const clock = new FakeClock();
    const hibp = new HibpPacer(clock);
    const { api, log } = fakeWasm();
    const h = new VaultHost({
      wasm: async () => api,
      send: async () => {
        throw new Error("transport");
      },
      clientHeader: "x",
      deviceKeys: fakeDeviceKeys(),
      writeClipboard: () => true,
      setTimer: () => 1,
      clearTimer: () => undefined,
      clipboardClearMs: 30_000,
      hibp,
    });
    assert.equal(hibp.running, false, "nothing before unlock (and nothing in paired mode, which never unlocks here)");
    await h.handlers["unlock"]!({ mp: [1, 2, 3], deviceState: "AQID" });
    await clock.next();
    assert.equal(log.calls.filter((c) => c === "hibpCheckStep").length, 1);
    assert.equal(await clock.next(), 86_400_000, "idle: the next full check in 24 h");
    assert.equal(log.calls.filter((c) => c === "hibpCheckStep").length, 2);
    await h.handlers["lock"]!({});
    assert.equal(hibp.running, false);
    assert.equal(clock.timers.size, 0);
  });
});

describe("P6E-7: a stuck HIBP step never hangs the offscreen handlers or the lock", () => {
  it("handlers give up with `busy` after HIBP_WAIT_MS; the lock path never waits; a finished step lets them through", async () => {
    const clock = new FakeClock();
    let release: (v: string) => void = () => undefined;
    const p = new HibpPacer(clock);
    p.start(() => new Promise<string>((r) => (release = r)));
    await clock.next();
    assert.equal(p.running, true, "a step is in flight and stays there");
    const ran: string[] = [];
    const handlers: Record<string, (x: unknown) => Promise<unknown>> = {
      match: async () => (ran.push("match"), "m"),
      lock: async () => (ran.push("lock"), null),
    };
    withHibpWait(handlers, p, ["lock"]);
    // The lock runs at once, while the step is still stuck.
    assert.equal(await handlers["lock"]!({}), null);
    assert.deepEqual(ran, ["lock"]);
    // An ordinary handler waits, but only HIBP_WAIT_MS (its own timer, not the transport's 30 s).
    let outcome: string | null = null;
    void handlers["match"]!({}).then(
      () => (outcome = "ran"),
      (e: Error) => (outcome = e.message),
    );
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    assert.equal(outcome, null, "still waiting for the step");
    assert.equal(await clock.next(), HIBP_WAIT_MS);
    assert.equal(outcome, "busy");
    assert.deepEqual(ran, ["lock"], "the handler itself never ran on a busy session");
    // Once the step ends, handlers go through at once.
    release(JSON.stringify({ done: 1, total: 2, next_after_ms: 3000 }));
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    assert.equal(await handlers["match"]!({}), "m");
    p.stop();
  });

  it("the lock aborts the requests in flight before it locks the session (keys dropped at once)", async () => {
    const { api, log } = fakeWasm();
    const order: string[] = [];
    const h = new VaultHost({
      wasm: async () => api,
      send: async () => ({ status: 200, headers: [], body: new Uint8Array() }),
      clientHeader: "x",
      deviceKeys: fakeDeviceKeys(),
      writeClipboard: () => true,
      setTimer: () => 0,
      clearTimer: () => undefined,
      clipboardClearMs: 30_000,
      abortRequests: () => void order.push(`abort (locked ${log.locked})`),
    });
    await h.handlers["unlock"]!({ mp: [1, 2, 3], deviceState: "AQID" });
    assert.deepEqual(order, [], "a fresh unlock has nothing to abort");
    await h.handlers["lock"]!({});
    assert.deepEqual(order, ["abort (locked 0)"], "aborted before the session's lock");
    assert.equal(log.locked, 1);
    assert.equal(log.freed, 1);
  });
});
